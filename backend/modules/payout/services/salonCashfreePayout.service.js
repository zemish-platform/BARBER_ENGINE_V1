/**
 * BARBER ENGINE V1
 * backend/modules/payout/services/salonCashfreePayout.service.js
 *
 * KYC Phase 1 — Phase 3: automatic Cashfree Payout for SALON OWNERS.
 *
 * The salon counterpart of modules/fieldAgent/services/
 * fieldAgentAutoPayout.service.js, built from the same parts, unchanged:
 *   - CashfreePayoutProvider (beneficiary reuse/create + transfer, with
 *     unknown-outcome → PENDING), called with salon ids SAP_/SAB_;
 *   - the central payout-eligibility engine (payoutKycResolver) at the
 *     moment of dispatch — verified KYC beneficiary only, bank snapshot
 *     cross-check, KYC rejected/expired since the request → nothing sent;
 *   - the salon wallet's existing LOCKED → PROCESSING → PAID / AVAILABLE
 *     moves (WalletBalanceService), with deterministic idempotency keys
 *     shared with the manual SettlementEngine path, so no ledger entry can
 *     be written twice;
 *   - the existing HMAC-verified Cashfree payout webhook and the existing
 *     reconciliation job (they now also route SAP_ transfers here).
 *
 * WHEN does a salon payout go automatic? Exactly when a Field Agent one
 * does: Revenue Settings → "Auto Payout Enabled" ON (published commercial
 * policy) AND Cashfree Payout credentials configured. Otherwise the
 * request stays REQUESTED for the existing admin manual (UTR) approval —
 * unchanged behaviour. Never calls Cashfree when not configured.
 */

import mongoose from "mongoose";
import PayoutRequest, { PAYOUT_PROVIDER, PAYOUT_STATUS } from "../../../models/PayoutRequest.js";
import WalletBalanceService from "../../../services/WalletBalanceService.js";
import PayoutProviderResolver from "../../../services/settlement/PayoutProviderResolver.js";
import { CASHFREE_PROVIDER_NAME } from "../../../services/settlement/providers/CashfreePayoutProvider.js";
import { buildBeneficiaryId, buildTransferId, isCashfreePayoutConfigured } from "../../../services/settlement/cashfree/cashfreePayoutClient.js";
import { assertValidProviderResult } from "../../../services/settlement/PayoutProvider.js";
import { SETTLEMENT_STATUS } from "../../../services/settlement/SettlementEnums.js";
import { isAutoPayoutEnabled } from "../../fieldAgent/services/fieldAgentAutoPayout.service.js";
import { PAYOUT_ENTITY_TYPE } from "../constants/genericPayoutRequest.constants.js";
import { resolveDispatchDestinationForEntity } from "./payoutKycResolver.service.js";
import logger from "../../../utils/logger.js";

export const SALON_TRANSFER_PREFIX = "SAP";
export const SALON_BENEFICIARY_PREFIX = "SAB";
const MAX_ATTEMPTS = 6;

const isTransientConflict = (err) =>
  err?.hasErrorLabel?.("TransientTransactionError") || err?.code === 112 || err?.codeName === "WriteConflict";

const withTxn = async (fn) => {
  let lastErr;
  for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
    const session = await mongoose.startSession();
    try {
      session.startTransaction();
      const out = await fn(session);
      await session.commitTransaction();
      return out;
    } catch (err) {
      if (session.inTransaction()) await session.abortTransaction();
      lastErr = err;
      if (isTransientConflict(err) && attempt < MAX_ATTEMPTS - 1) {
        await new Promise((r) => setTimeout(r, 200 * (attempt + 1)));
        continue;
      }
      throw err;
    } finally {
      session.endSession();
    }
  }
  throw lastErr;
};

const retryOnConflict = async (fn) => {
  let lastErr;
  for (let attempt = 0; attempt < 5; attempt++) {
    try { return await fn(); } catch (err) {
      lastErr = err;
      if (!isTransientConflict(err)) throw err;
      await new Promise((r) => setTimeout(r, 50 * (attempt + 1)));
    }
  }
  throw lastErr;
};

// Same idempotency keys the manual SettlementEngine path uses for the same
// payout — a ledger move can never be applied twice, whichever path runs.
const walletMove = (payout, extra) => ({
  salonId:       payout.salonId,
  amountInPaise: payout.amountInPaise,
  refType:       "WITHDRAWAL",
  refId:         payout._id,
  triggeredBy:   "SYSTEM",
  ...extra,
});

/** Is automatic payout on for salons right now? (same switch as Field Agents) */
export const isSalonAutoPayoutActive = async () => isCashfreePayoutConfigured() && (await isAutoPayoutEnabled());

// ─── OUTCOME (immediate response, webhook, reconciliation) ───────────
export const applySalonTransferOutcome = async ({ payoutId, outcome, utr = null, providerPayoutId = null, providerStatus = null, failureReason = null, providerResponse = null }) => {
  if (!mongoose.isValidObjectId(payoutId)) return { applied: false, reason: "INVALID_ID" };

  return withTxn(async (session) => {
    const payout = await PayoutRequest.findById(payoutId).session(session);
    if (!payout || payout.payoutProvider !== PAYOUT_PROVIDER.CASHFREE) return { applied: false, reason: "NOT_A_CASHFREE_PAYOUT" };

    if (outcome === SETTLEMENT_STATUS.SUCCESS) {
      if (payout.status === PAYOUT_STATUS.PAID) return { applied: false, reason: "ALREADY_PAID", payout };
      if (payout.status !== PAYOUT_STATUS.PROCESSING) {
        // Money reported sent for a payout we already failed/released — never auto-resolve.
        logger.error("[SalonCashfreePayout] SUCCESS reported for a payout that is not PROCESSING — needs manual review", { payoutId: String(payout._id), status: payout.status });
        return { applied: false, reason: `STATUS_${payout.status}`, payout };
      }
      payout.status = PAYOUT_STATUS.PAID;
      payout.utr = utr || payout.utr;
      payout.providerStatus = providerStatus || "SUCCESS";
      if (providerPayoutId) payout.providerPayoutId = providerPayoutId;
      if (providerResponse) payout.providerResponse = providerResponse;
      await payout.save({ session });
      await WalletBalanceService.completePayout(walletMove(payout, {
        idempotencyKey: `payout:complete:${payout._id}`,
        session,
        remarks: utr ? `Cashfree UTR: ${utr}` : "Cashfree payout confirmed",
      }));
      return { applied: true, payout };
    }

    if (payout.status === PAYOUT_STATUS.FAILED) return { applied: false, reason: "ALREADY_FAILED", payout };
    if (payout.status !== PAYOUT_STATUS.PROCESSING) {
      logger.error("[SalonCashfreePayout] FAILED reported for a payout that is not PROCESSING — needs manual review", { payoutId: String(payout._id), status: payout.status });
      return { applied: false, reason: `STATUS_${payout.status}`, payout };
    }
    payout.status = PAYOUT_STATUS.FAILED;
    payout.failureReason = String(failureReason || "Cashfree transfer failed").slice(0, 500);
    payout.fundsReleased = true;
    payout.providerStatus = providerStatus || "FAILED";
    if (providerPayoutId) payout.providerPayoutId = providerPayoutId;
    if (providerResponse) payout.providerResponse = providerResponse;
    await payout.save({ session });
    // PROCESSING → AVAILABLE: the owner can request again.
    await WalletBalanceService.failPayout(walletMove(payout, {
      idempotencyKey: `payout:fail:${payout._id}`,
      session,
      remarks: payout.failureReason,
    }));
    return { applied: true, payout };
  });
};

// ─── DISPATCH ────────────────────────────────────────────────────────
/** Destination for a PROCESSING salon payout — central eligibility + snapshot match, or null. */
const resolveSalonDestination = async (payout) => {
  const d = await resolveDispatchDestinationForEntity({
    entityType: PAYOUT_ENTITY_TYPE.SALON,
    entityId: payout.salonId,
    bankSnapshot: payout.bankSnapshot,
  });
  return d ? { name: d.accountHolder, accountNumber: d.accountNumber, ifsc: d.ifsc, phone: d.phone, email: d.email } : null;
};

/**
 * Sends a PROCESSING/CASHFREE salon payout. Safe to call repeatedly:
 * deterministic transfer + beneficiary ids make Cashfree de-duplicate.
 */
export const dispatchSalonCashfreeTransfer = async (payoutId) => {
  if (!isCashfreePayoutConfigured()) return { dispatched: false, reason: "CASHFREE_PAYOUT_NOT_CONFIGURED" };
  const payout = await PayoutRequest.findById(payoutId);
  if (!payout || payout.status !== PAYOUT_STATUS.PROCESSING || payout.payoutProvider !== PAYOUT_PROVIDER.CASHFREE) {
    return { dispatched: false, reason: "NOT_IN_FLIGHT" };
  }

  // Fresh central eligibility at the moment money would move.
  const destination = await resolveSalonDestination(payout);
  if (!destination) {
    const r = await applySalonTransferOutcome({ payoutId, outcome: SETTLEMENT_STATUS.FAILED, failureReason: "Payout eligibility or bank details could not be verified for automatic payout", providerStatus: "NOT_SENT" });
    return { dispatched: false, reason: "DESTINATION_UNAVAILABLE", ...r };
  }

  const ids = {
    transferId: buildTransferId(payout._id, SALON_TRANSFER_PREFIX),
    beneficiaryId: buildBeneficiaryId({ ownerKey: payout.salonId, accountNumber: destination.accountNumber, ifsc: destination.ifsc, prefix: SALON_BENEFICIARY_PREFIX }),
  };
  const result = await PayoutProviderResolver.resolve(CASHFREE_PROVIDER_NAME).execute({ payout, destination, ids });
  assertValidProviderResult(result);
  const common = { payoutId, providerPayoutId: result.providerPayoutId, providerResponse: result.providerResponse };

  if (result.status === SETTLEMENT_STATUS.SUCCESS) {
    await retryOnConflict(() => PayoutRequest.updateOne({ _id: payoutId }, { $set: { providerBeneficiaryId: ids.beneficiaryId } }));
    return { dispatched: true, ...(await applySalonTransferOutcome({ ...common, outcome: SETTLEMENT_STATUS.SUCCESS, utr: result.utr, providerStatus: "SUCCESS" })) };
  }
  if (result.status === SETTLEMENT_STATUS.FAILED) {
    return { dispatched: true, ...(await applySalonTransferOutcome({ ...common, outcome: SETTLEMENT_STATUS.FAILED, failureReason: result.failureReason, providerStatus: "FAILED" })) };
  }
  // PENDING (accepted, or outcome unknown): stays PROCESSING; webhook / reconciliation resolves it.
  await retryOnConflict(() => PayoutRequest.updateOne(
    { _id: payoutId, status: PAYOUT_STATUS.PROCESSING },
    { $set: {
        providerStatus: result.providerResponse?.unknownOutcome ? "UNKNOWN" : String(result.providerResponse?.status || "RECEIVED").slice(0, 60),
        ...(result.providerPayoutId ? { providerPayoutId: result.providerPayoutId } : {}),
        providerBeneficiaryId: ids.beneficiaryId,
        providerResponse: result.providerResponse,
    } }
  ));
  return { dispatched: true, applied: false, reason: "PENDING" };
};

/**
 * Post-request hook (called by POST /api/payouts/withdraw after its own
 * transaction commits). REQUESTED → PROCESSING/CASHFREE (LOCKED →
 * PROCESSING in the wallet) and dispatch — only when automatic payout is
 * active. Never throws; on any problem the payout is left for the admin
 * queue (still REQUESTED) or for reconciliation (PROCESSING).
 */
export const dispatchSalonPayoutAfterRequest = async (payoutId) => {
  try {
    if (!(await isSalonAutoPayoutActive())) return { dispatched: false, reason: "AUTO_PAYOUT_OFF" };
    const moved = await withTxn(async (session) => {
      const payout = await PayoutRequest.findById(payoutId).session(session);
      if (!payout || payout.status !== PAYOUT_STATUS.REQUESTED) return null;
      if (!payout.bankSnapshot?.maskedAccount) return null; // pre-Phase-3 request: admin queue
      payout.status = PAYOUT_STATUS.PROCESSING;
      payout.payoutProvider = PAYOUT_PROVIDER.CASHFREE;
      payout.approvedAt = new Date();
      payout.adminNote = "Automatic Cashfree payout";
      await payout.save({ session });
      await WalletBalanceService.moveToProcessing(walletMove(payout, {
        idempotencyKey: `payout:processing:${payout._id}`,
        session,
        remarks: "Automatic Cashfree payout — moved to processing",
      }));
      return payout;
    });
    if (!moved) return { dispatched: false, reason: "NOT_REQUESTED" };
    return await dispatchSalonCashfreeTransfer(moved._id);
  } catch (err) {
    logger.error("[SalonCashfreePayout] automatic dispatch failed — payout left for admin queue / reconciliation", { payoutId: String(payoutId), message: err.message });
    return { dispatched: false, reason: "ERROR" };
  }
};

// ─── WEBHOOK (routed here for SAP_ transfer ids) ─────────────────────
const WEBHOOK_SUCCESS = new Set(["SUCCESS", "TRANSFER_SUCCESS"]);
const WEBHOOK_FAILED  = new Set(["FAILED", "REJECTED", "REVERSED", "TRANSFER_FAILED", "TRANSFER_REJECTED", "TRANSFER_REVERSED"]);

export const handleSalonPayoutWebhookEvent = async (payload) => {
  const data = payload?.data || {};
  const transferId = String(data.transfer_id || payload?.transfer_id || "");
  const event = String(payload?.event || payload?.type || "").toUpperCase();
  const state = String(data.status || event).toUpperCase();
  if (!transferId.startsWith(`${SALON_TRANSFER_PREFIX}_`)) return { handled: false, reason: "NOT_A_SALON_TRANSFER" };
  const payoutId = transferId.slice(SALON_TRANSFER_PREFIX.length + 1);
  if (!mongoose.isValidObjectId(payoutId)) return { handled: false, reason: "BAD_TRANSFER_ID" };

  const isSuccess = WEBHOOK_SUCCESS.has(state) || WEBHOOK_SUCCESS.has(event);
  const isFailed  = WEBHOOK_FAILED.has(state) || WEBHOOK_FAILED.has(event);
  if (!isSuccess && !isFailed) {
    await retryOnConflict(() => PayoutRequest.updateOne(
      { _id: payoutId, status: PAYOUT_STATUS.PROCESSING, payoutProvider: PAYOUT_PROVIDER.CASHFREE },
      { $set: { providerStatus: state.slice(0, 60) } }
    ));
    return { handled: true, reason: "INTERMEDIATE" };
  }
  const payout = await PayoutRequest.findById(payoutId).lean();
  if (!payout) return { handled: false, reason: "UNKNOWN_PAYOUT" };
  if (isSuccess && data.transfer_amount !== undefined && Math.round(Number(data.transfer_amount) * 100) !== payout.amountInPaise) {
    logger.error("[SalonCashfreePayout] webhook amount mismatch — ignored", { payoutId, expected: payout.amountInPaise });
    return { handled: false, reason: "AMOUNT_MISMATCH" };
  }
  const res = await applySalonTransferOutcome({
    payoutId,
    outcome: isSuccess ? SETTLEMENT_STATUS.SUCCESS : SETTLEMENT_STATUS.FAILED,
    utr: data.transfer_utr || null,
    providerPayoutId: data.cf_transfer_id != null ? String(data.cf_transfer_id) : null,
    providerStatus: state.slice(0, 60),
    failureReason: data.status_description || data.reason || `Cashfree ${state}`,
  });
  return { handled: true, ...res };
};

// ─── RECONCILIATION (run by the existing Cashfree reconcile job) ─────
export const reconcileSalonCashfreePayouts = async ({ olderThanMs = 5 * 60 * 1000, limit = 25 } = {}) => {
  if (!isCashfreePayoutConfigured()) return { checked: 0, resolved: 0 };
  const cutoff = new Date(Date.now() - olderThanMs);
  const stuck = await PayoutRequest.find({
    payoutProvider: PAYOUT_PROVIDER.CASHFREE,
    status: PAYOUT_STATUS.PROCESSING,
    updatedAt: { $lt: cutoff },
  }).sort({ updatedAt: 1 }).limit(limit).select("_id").lean();

  let resolved = 0;
  for (const { _id } of stuck) {
    try {
      const st = await PayoutProviderResolver.resolve(CASHFREE_PROVIDER_NAME).fetchStatus(_id, { transferIdPrefix: SALON_TRANSFER_PREFIX });
      if (!st.known) continue;
      // Create never landed → (re)send; dispatch re-checks eligibility first.
      if (st.notFound) { await dispatchSalonCashfreeTransfer(_id); continue; }
      if (st.status === SETTLEMENT_STATUS.SUCCESS || st.status === SETTLEMENT_STATUS.FAILED) {
        const r = await applySalonTransferOutcome({
          payoutId: _id, outcome: st.status, utr: st.utr, providerPayoutId: st.providerPayoutId,
          providerStatus: String(st.providerResponse?.status || st.status).slice(0, 60),
          failureReason: st.failureReason, providerResponse: st.providerResponse,
        });
        if (r.applied) resolved++;
      } else {
        await retryOnConflict(() => PayoutRequest.updateOne({ _id }, { $set: { providerStatus: String(st.providerResponse?.status || "PENDING").slice(0, 60) } }));
      }
    } catch (err) {
      logger.error("[SalonCashfreePayout] reconcile failed for a payout", { payoutId: String(_id), message: err.message });
    }
  }
  return { checked: stuck.length, resolved };
};
