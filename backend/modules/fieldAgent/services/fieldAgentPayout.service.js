/**
 * BARBER ENGINE V1
 * backend/modules/fieldAgent/services/fieldAgentPayout.service.js
 *
 * FA-14 — Field Agent Payout / Withdrawal / Disbursement (V1, MANUAL
 * only, no automatic/RazorpayX provider).
 *
 * FA-P4-C Step 1 — WALLET-BACKED. Money now moves through the same
 * WalletBalanceService / WalletLedger wallet a salon uses (entityType
 * FIELD_AGENT), with the same lifecycle:
 *   request  → hold      AVAILABLE → LOCKED
 *   cancel / reject → release  LOCKED → AVAILABLE
 *   approve  → moveToProcessing  LOCKED → PROCESSING
 *   paid     → completePayout    PROCESSING debited
 *   failed / retry → no wallet move (funds stay PROCESSING until an
 *                     admin retries, matching FAILED-is-still-reserving)
 * Earnings are mirrored into the wallet by fieldAgentWalletBridge.service.js
 * inside the withdrawal transaction. The minimum is ₹500.
 *
 * The on-demand computation below (FA-14 Option A) is kept, unchanged,
 * for read-only surfaces such as the dashboard's availablePayout; while
 * every earning is mirrored it equals the wallet's AVAILABLE bucket.
 *
 * Original FA-14 note — available balance computed fresh as:
 *
 *   SUM(FieldAgentEarningLedger.creditedAmountInPaise WHERE
 *       creditOutcome = CREDITED)                          [FA-9, read-only]
 *   minus
 *   SUM(FieldAgentPayoutRequest.amountInPaise WHERE
 *       status IN FIELD_AGENT_PAYOUT_RESERVING_STATUSES)    [this module]
 *
 * FieldAgentEarningLedger (FA-9) is NEVER written to by this file —
 * confirmed by inspection: every reference below is a read-only
 * aggregate. FA-9's own crediting service/job/models are not imported
 * here at all beyond the ledger model itself.
 *
 * Identity is derived exclusively from the authenticated user's own
 * id (req.user._id, passed in as `userId` by the controller) via
 * FieldAgent.findOne({userRef}) — the same resolution shape
 * fieldAgentProfile.service.js#getFieldAgentByUserId already
 * establishes (that exact read-only helper has no session parameter,
 * so this file queries FieldAgent directly for the session-aware
 * cases, without modifying that service).
 *
 * Bank/KYC data is read-only from modules/kyc/models/KYC.js (frozen,
 * shared, already used by Field Agent KYC per FA-3.2) — never via
 * kyc.service.js#getOrCreateKYC, which has a side effect (creates a
 * DRAFT KYC record if none exists); a missing KYC record here is a
 * hard rejection, never an auto-created one.
 */

import mongoose from "mongoose";
import { Errors } from "../../../utils/response.js";
import { buildPagination, paginatedQuery } from "../../../utils/pagination.js";
import User from "../../../models/User.js";
import FieldAgent from "../models/FieldAgent.js";
import FieldAgentEarningLedger from "../models/FieldAgentEarningLedger.js";
import FieldAgentAuditEvent from "../models/FieldAgentAuditEvent.js";
import FieldAgentPayoutRequest, {
  FIELD_AGENT_PAYOUT_STATUS,
  FIELD_AGENT_PAYOUT_TRANSITIONS,
  FIELD_AGENT_PAYOUT_RESERVING_STATUSES,
  FIELD_AGENT_PAYOUT_PROVIDER,
} from "../models/FieldAgentPayoutRequest.js";
import { AUDIT_ACTOR_TYPE, AUDIT_ACTION, AUDIT_ENTITY_TYPE } from "../constants/fieldAgent.constants.js";
import { EARNING_CREDIT_OUTCOME } from "../constants/fieldAgentEarning.constants.js";
import { APPLICANT_TYPE } from "../../kyc/constants/kyc.constants.js";
import { assertPayoutEligibilityForUser, assertPayoutSnapshotMatchesVerifiedBank, bankSnapshotFromKyc, bankSnapshotMatchesVerifiedBank, checkPayoutEligibilityForUser } from "../../payout/services/payoutKycResolver.service.js";
import { assertMeetsPayoutMinimum, getActivePayoutMinimum } from "./commercialPolicy.service.js";
import WalletBalanceService from "../../../services/WalletBalanceService.js";
import {
  FIELD_AGENT_WALLET_ENTITY_TYPE,
  findUnbridgedEarnings,
  syncEarningsIntoWallet,
} from "./fieldAgentWalletBridge.service.js";
import { selectPayoutProvider } from "./fieldAgentAutoPayout.service.js";

const MAX_ATTEMPTS = 3;
const DUPLICATE_KEY_ERROR_CODE = 11000;

const isTransientConflict = (err) =>
  err.hasErrorLabel?.("TransientTransactionError") || err.code === 112 || err.codeName === "WriteConflict";

const TERMINAL_STATUSES = new Set([
  FIELD_AGENT_PAYOUT_STATUS.PAID,
  FIELD_AGENT_PAYOUT_STATUS.REJECTED,
  FIELD_AGENT_PAYOUT_STATUS.CANCELLED,
]);

// ─────────────────────────────────────────────────────────────────
// IDENTITY / ELIGIBILITY (read-only)
// ─────────────────────────────────────────────────────────────────

const resolveFieldAgentForPayout = async (userId, session) => {
  const fieldAgent = await FieldAgent.findOne({ userRef: userId }).session(session);
  if (!fieldAgent) throw Errors.notFound("Field Agent profile not found");
  return fieldAgent;
};

/**
 * Eligibility check. The locked V1 rule names FieldAgent.operationalStatus
 * as the gate. FA-9's own established precedent
 * (fieldAgentEarning.service.js's isFieldAgentActive) additionally
 * gates financial eligibility on User.accountStatus — a DIFFERENT
 * field, reflecting current account standing (suspension/block) rather
 * than onboarding completion.
 *
 * Verified against the real middleware chain: User.accountStatus only
 * has 3 possible values (ACTIVE/SUSPENDED/BLOCKED — models/User.js),
 * and middlewares/auth.middleware.js#protect ALREADY rejects every
 * SUSPENDED/BLOCKED account with 403 before any route handler runs.
 * So in this codebase the accountStatus check below can never actually
 * fire — it is a defense-in-depth redundant safety net, not a live
 * gap, and is kept only because it mirrors the exact same
 * "check accountStatus independently, even though another layer
 * already does" philosophy protect() itself documents at its own
 * SECURITY (P0-2) comment. It costs one extra read inside the
 * transaction; disclosed explicitly in the implementation report
 * rather than silently left looking like it does more than it does.
 */
const assertFieldAgentEligibleForPayout = async (fieldAgent, session) => {
  if (fieldAgent.operationalStatus !== "ACTIVE") {
    throw Errors.forbidden("Field Agent is not yet operational");
  }
  const user = await User.findById(fieldAgent.userRef).select("accountStatus").session(session).lean();
  if (!user || user.accountStatus !== "ACTIVE") {
    throw Errors.forbidden("Field Agent account is not active");
  }
};

/**
 * Resolves and returns the safe, snapshot-ready bank fields from the
 * Field Agent's own verified KYC record. Throws if KYC/bank/penny-drop
 * is missing or incomplete. Never returns the encrypted account
 * number — only the already-masked value KYC.js itself stores.
 */
const resolveVerifiedBankSnapshot = async (fieldAgent, session) => {
  // KYC Phase 1 (P0 payout security) — the central payout-eligibility
  // engine (overall KYC VERIFIED + unexpired, PAN/Aadhaar/Bank/Face/
  // Liveness genuinely verified, bank still the verified one) replaces
  // the old penny-drop-only check. Same rules as every other payout role.
  const { kyc } = await assertPayoutEligibilityForUser({
    ownerUserId: fieldAgent.userRef,
    applicantType: APPLICANT_TYPE.FIELD_AGENT,
    session,
  });
  return bankSnapshotFromKyc(kyc);
};

/**
 * Fresh central eligibility check for an existing payout request, used
 * by the admin approve and retry paths immediately before money can
 * move. Throws AppError 403 PAYOUT_KYC_INELIGIBLE (errors.reasons).
 */
// KYC bank-change policy — when releasing an existing request (approve /
// retry) pass its bankSnapshot: it must still be the current verified
// bank, or 409 PAYOUT_BANK_CHANGED (checked before any provider choice
// or status change, so neither Cashfree nor the MANUAL path can pay it).
const assertFieldAgentPayoutEligible = async (fieldAgentRef, session, bankSnapshot) => {
  const fieldAgent = await FieldAgent.findById(fieldAgentRef).select("userRef").session(session || null).lean();
  const { kyc } = await assertPayoutEligibilityForUser({
    ownerUserId: fieldAgent?.userRef ?? null,
    applicantType: APPLICANT_TYPE.FIELD_AGENT,
    session,
  });
  if (bankSnapshot !== undefined) assertPayoutSnapshotMatchesVerifiedBank(kyc, bankSnapshot);
};

// Bank-change policy (M1/M2) — the agent's central KYC record (loaded by
// the central resolver; eligibility itself is not required here), used
// only to compare a request's bankSnapshot with the CURRENT verified bank.
const loadFieldAgentKyc = async (fieldAgentRef, session) => {
  const fieldAgent = await FieldAgent.findById(fieldAgentRef).select("userRef").session(session || null).lean();
  const { kyc } = await checkPayoutEligibilityForUser({
    ownerUserId: fieldAgent?.userRef ?? null,
    applicantType: APPLICANT_TYPE.FIELD_AGENT,
    session,
  });
  return kyc;
};
// Statuses in which an admin can still pay / approve / retry a request.
const PAYABLE_STATUSES = [FIELD_AGENT_PAYOUT_STATUS.REQUESTED, FIELD_AGENT_PAYOUT_STATUS.PROCESSING, FIELD_AGENT_PAYOUT_STATUS.FAILED];

// ─────────────────────────────────────────────────────────────────
// AVAILABLE BALANCE (pure, read-only aggregation)
// ─────────────────────────────────────────────────────────────────

/**
 * Reads FieldAgentEarningLedger (FA-9, read-only) and this module's
 * own FieldAgentPayoutRequest collection. Never writes anything.
 * Callable with or without a session — pass a session when called
 * from inside a transaction that needs a consistent read.
 */
export const computeAvailableBalance = async (fieldAgentRef, session = null) => {
  const agentObjectId = new mongoose.Types.ObjectId(fieldAgentRef);

  const creditedAggQuery = FieldAgentEarningLedger.aggregate([
    { $match: { fieldAgentRef: agentObjectId, creditOutcome: EARNING_CREDIT_OUTCOME.CREDITED } },
    { $group: { _id: null, total: { $sum: "$creditedAmountInPaise" } } },
  ]);
  const reservedAggQuery = FieldAgentPayoutRequest.aggregate([
    // fundsReleased (FA-P4-D): an automatic Cashfree failure returned its funds to
    // AVAILABLE, so it no longer reserves anything.
    { $match: { fieldAgentRef: agentObjectId, status: { $in: FIELD_AGENT_PAYOUT_RESERVING_STATUSES }, fundsReleased: { $ne: true } } },
    { $group: { _id: null, total: { $sum: "$amountInPaise" } } },
  ]);
  if (session) {
    creditedAggQuery.session(session);
    reservedAggQuery.session(session);
  }

  const [[creditedAgg], [reservedAgg]] = await Promise.all([creditedAggQuery, reservedAggQuery]);

  const totalCreditedInPaise = creditedAgg?.total || 0;
  const totalReservedInPaise = reservedAgg?.total || 0;
  // Math.max(0, ...) is a defensive floor only — under correct operation
  // reserved can never exceed credited, since every reservation was
  // itself validated against available balance at its own creation time.
  const availableInPaise = Math.max(0, totalCreditedInPaise - totalReservedInPaise);

  return { totalCreditedInPaise, totalReservedInPaise, availableInPaise };
};

export const getMyBalanceSummary = async (userId) => {
  const fieldAgent = await FieldAgent.findOne({ userRef: userId }).select("_id").lean();
  if (!fieldAgent) throw Errors.notFound("Field Agent profile not found");
  return computeAvailableBalance(fieldAgent._id);
};

// ─────────────────────────────────────────────────────────────────
// WALLET (FA-P4-C Step 1) — same engine as Salon, entityType FIELD_AGENT
// ─────────────────────────────────────────────────────────────────

const walletOwner = (fieldAgentRef) => ({
  entityType: FIELD_AGENT_WALLET_ENTITY_TYPE,
  entityId:   fieldAgentRef,
});

const walletMove = (payout, extra) => ({
  ...walletOwner(payout.fieldAgentRef),
  amountInPaise: payout.amountInPaise,
  refType:       "WITHDRAWAL",
  refId:         payout._id,
  ...extra,
});

/**
 * Read-only wallet summary for the withdraw screen. Never writes: the
 * spendable amount is the wallet's AVAILABLE bucket plus any credited
 * earning not yet mirrored into it (which the next withdrawal mirrors).
 */
export const getMyWalletSummary = async (userId) => {
  const fieldAgent = await FieldAgent.findOne({ userRef: userId }).select("_id").lean();
  if (!fieldAgent) throw Errors.notFound("Field Agent profile not found");

  // KYC Phase 6 — the central payout resolver decides once; the same
  // decision gives the reasons (shown to the agent) and the verified
  // beneficiary snapshot. No separate eligibility logic here.
  const [wallet, unbridged, openPayout, eligibility] = await Promise.all([
    WalletBalanceService.getWallet(walletOwner(fieldAgent._id)),
    findUnbridgedEarnings(fieldAgent._id),
    FieldAgentPayoutRequest.exists({ fieldAgentRef: fieldAgent._id, isOpen: true }),
    checkPayoutEligibilityForUser({ ownerUserId: userId, applicantType: APPLICANT_TYPE.FIELD_AGENT }),
  ]);
  const bankAccountSnapshot = eligibility.eligible ? bankSnapshotFromKyc(eligibility.kyc) : null;

  const unbridgedInPaise = unbridged.reduce((sum, r) => sum + r.creditedAmountInPaise, 0);

  return {
    availableBalance:    (wallet?.availableBalanceInPaise || 0) + unbridgedInPaise,
    minimumPayout:       await getActivePayoutMinimum().then((p) => p.minimumPayoutInPaise, () => null),
    bankAccountSnapshot, // null until the central payout eligibility passes
    hasPendingRequest:   !!openPayout,
    payoutKyc:           { eligible: eligibility.eligible, reasons: eligibility.reasons },
  };
};

// ─────────────────────────────────────────────────────────────────
// CREATE — the critical atomic flow (locked §16, steps 1-11)
// ─────────────────────────────────────────────────────────────────

export const createWithdrawalRequest = async ({ userId, amountInPaise, idempotencyKey }) => {
  if (typeof idempotencyKey !== "string" || idempotencyKey.trim().length === 0) {
    throw Errors.badRequest("idempotencyKey is required");
  }
  if (!Number.isInteger(amountInPaise) || amountInPaise <= 0) {
    throw Errors.badRequest("amountInPaise must be a positive whole number of paise");
  }
  // KYC Phase 1 — central minimum (published commercial policy).
  await assertMeetsPayoutMinimum(amountInPaise);

  let lastErr = null;
  for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
    const session = await mongoose.startSession();
    try {
      session.startTransaction();

      // 1-3. Resolve identity + eligibility.
      const fieldAgent = await resolveFieldAgentForPayout(userId, session);
      await assertFieldAgentEligibleForPayout(fieldAgent, session);

      // Idempotency pre-check, inside this transaction's own snapshot —
      // the real backstop is the {fieldAgentRef,idempotencyKey} unique
      // index below; this just lets a genuine repeat return cleanly
      // instead of always hitting the duplicate-key exception path.
      const existing = await FieldAgentPayoutRequest.findOne({
        fieldAgentRef: fieldAgent._id,
        idempotencyKey,
      }).session(session);
      if (existing) {
        await session.commitTransaction();
        return { payout: existing, idempotentReplay: true };
      }

      // 8. Read verified bank details (server-derived only).
      const bankSnapshot = await resolveVerifiedBankSnapshot(fieldAgent, session);

      // One open request only — explicit pre-check for a clean 409; the
      // isOpen partial unique index below remains the real backstop.
      const openExisting = await FieldAgentPayoutRequest.exists({ fieldAgentRef: fieldAgent._id, isOpen: true }).session(session);
      if (openExisting) {
        throw Errors.conflict("You already have an active withdrawal request. Please wait for it to be resolved before creating a new one.");
      }

      // 4-7. Mirror any not-yet-credited earnings into the wallet, then
      // validate against the wallet's AVAILABLE bucket — all inside the
      // SAME transaction as the hold below, so a concurrent second
      // request cannot spend the same balance.
      await syncEarningsIntoWallet({ fieldAgentRef: fieldAgent._id, session });
      const wallet = await WalletBalanceService.getWallet({ ...walletOwner(fieldAgent._id), session });
      const availableInPaise = wallet?.availableBalanceInPaise || 0;
      if (amountInPaise > availableInPaise) {
        throw Errors.badRequest(
          `Requested amount exceeds available balance (₹${Math.floor(availableInPaise / 100)} available)`
        );
      }

      // 9-10. Create the request with the bank snapshot + idempotency key.
      const [payout] = await FieldAgentPayoutRequest.create(
        [{
          fieldAgentRef: fieldAgent._id,
          amountInPaise,
          bankSnapshot,
          idempotencyKey,
          status: FIELD_AGENT_PAYOUT_STATUS.REQUESTED,
          isOpen: true,
        }],
        { session }
      );

      // AVAILABLE → LOCKED (two immutable WalletLedger rows).
      await WalletBalanceService.hold(walletMove(payout, {
        idempotencyKey: `payout:hold:${payout._id}`,
        session,
        triggeredBy:    "FIELD_AGENT",
        triggeredById:  userId,
        remarks:        "Withdrawal requested",
      }));

      await FieldAgentAuditEvent.create(
        [{
          entityType: AUDIT_ENTITY_TYPE.FIELD_AGENT_PAYOUT_REQUEST,
          entityId:   payout._id,
          actorRef:   userId,
          actorType:  AUDIT_ACTOR_TYPE.AGENT,
          action:     AUDIT_ACTION.FIELD_AGENT_PAYOUT_REQUESTED,
          newValue:   { amountInPaise, status: FIELD_AGENT_PAYOUT_STATUS.REQUESTED },
        }],
        { session }
      );

      // 11. Commit.
      await session.commitTransaction();
      return { payout, idempotentReplay: false };
    } catch (err) {
      if (session.inTransaction()) await session.abortTransaction();

      if (err.code === DUPLICATE_KEY_ERROR_CODE) {
        // Lost a real race against another request from the same agent.
        if (err.keyPattern?.idempotencyKey) {
          // The other request used the SAME idempotency key and won —
          // re-read and return its row (idempotent success, not an error).
          const fieldAgent = await FieldAgent.findOne({ userRef: userId }).select("_id").lean();
          const winner = fieldAgent
            ? await FieldAgentPayoutRequest.findOne({ fieldAgentRef: fieldAgent._id, idempotencyKey }).lean()
            : null;
          session.endSession();
          if (winner) return { payout: winner, idempotentReplay: true };
          throw err;
        }
        // The one-active-withdrawal (isOpen) index was violated — a
        // genuinely different, concurrent withdrawal attempt already
        // has an open request for this agent.
        session.endSession();
        throw Errors.conflict("You already have an active withdrawal request. Please wait for it to be resolved before creating a new one.");
      }

      if (isTransientConflict(err) && attempt < MAX_ATTEMPTS - 1) {
        session.endSession();
        continue;
      }

      session.endSession();
      throw err;
    } finally {
      // Session may already be ended in a branch above; Mongoose's
      // endSession() is a safe no-op if called on an already-ended
      // session, matching the defensive style already used elsewhere
      // in this codebase's own transaction-retry loops.
      if (session.hasEnded !== true) session.endSession();
    }
  }
  throw lastErr;
};

// ─────────────────────────────────────────────────────────────────
// AGENT — read/list/cancel (own records only)
// ─────────────────────────────────────────────────────────────────

const AGENT_SAFE_FIELDS = "fieldAgentRef amountInPaise currency status payoutProvider utr bankSnapshot failureReason approvedAt adminNote cancelledAt createdAt updatedAt";

export const listMyPayouts = async ({ userId, query }) => {
  const fieldAgent = await FieldAgent.findOne({ userRef: userId }).select("_id").lean();
  if (!fieldAgent) throw Errors.notFound("Field Agent profile not found");

  const pagination = buildPagination(query);
  const filter = { fieldAgentRef: fieldAgent._id };
  if (query?.status && Object.values(FIELD_AGENT_PAYOUT_STATUS).includes(query.status)) {
    filter.status = query.status;
  }

  return paginatedQuery(FieldAgentPayoutRequest, filter, pagination, {
    sort: { createdAt: -1 },
    select: AGENT_SAFE_FIELDS,
  });
};

export const getMyPayoutDetail = async ({ userId, payoutId }) => {
  if (!mongoose.isValidObjectId(payoutId)) throw Errors.notFound("Payout request not found");
  const fieldAgent = await FieldAgent.findOne({ userRef: userId }).select("_id").lean();
  if (!fieldAgent) throw Errors.notFound("Field Agent profile not found");

  const payout = await FieldAgentPayoutRequest.findById(payoutId).select(AGENT_SAFE_FIELDS).lean();
  if (!payout) throw Errors.notFound("Payout request not found");
  if (payout.fieldAgentRef.toString() !== fieldAgent._id.toString()) {
    throw Errors.forbidden("This payout request does not belong to you");
  }
  return payout;
};

export const cancelMyPayout = async ({ userId, payoutId }) => {
  if (!mongoose.isValidObjectId(payoutId)) throw Errors.notFound("Payout request not found");

  const session = await mongoose.startSession();
  try {
    session.startTransaction();

    const fieldAgent = await resolveFieldAgentForPayout(userId, session);
    const payout = await FieldAgentPayoutRequest.findById(payoutId).session(session);
    if (!payout) throw Errors.notFound("Payout request not found");
    if (payout.fieldAgentRef.toString() !== fieldAgent._id.toString()) {
      throw Errors.forbidden("This payout request does not belong to you");
    }
    if (payout.status !== FIELD_AGENT_PAYOUT_STATUS.REQUESTED) {
      throw Errors.conflict(`Cannot cancel — current status is ${payout.status}`);
    }

    payout.status      = FIELD_AGENT_PAYOUT_STATUS.CANCELLED;
    payout.cancelledAt = new Date();
    payout.isOpen       = false;
    await payout.save({ session });

    // LOCKED → AVAILABLE
    await WalletBalanceService.release(walletMove(payout, {
      idempotencyKey: `payout:cancel:${payout._id}`,
      session,
      triggeredBy:    "FIELD_AGENT",
      triggeredById:  userId,
      remarks:        "Withdrawal cancelled by Field Agent",
    }));

    await FieldAgentAuditEvent.create(
      [{
        entityType: AUDIT_ENTITY_TYPE.FIELD_AGENT_PAYOUT_REQUEST,
        entityId:   payout._id,
        actorRef:   userId,
        actorType:  AUDIT_ACTOR_TYPE.AGENT,
        action:     AUDIT_ACTION.FIELD_AGENT_PAYOUT_CANCELLED,
        oldValue:   { status: FIELD_AGENT_PAYOUT_STATUS.REQUESTED },
        newValue:   { status: FIELD_AGENT_PAYOUT_STATUS.CANCELLED },
      }],
      { session }
    );

    await session.commitTransaction();
    return payout;
  } catch (err) {
    if (session.inTransaction()) await session.abortTransaction();
    throw err;
  } finally {
    session.endSession();
  }
};

// ─────────────────────────────────────────────────────────────────
// ADMIN — scope, list/detail, approve/reject/process/retry
// ─────────────────────────────────────────────────────────────────

/**
 * Territory scope check for admin Field Agent payout actions.
 *
 * V1 = INDIA-ONLY, by explicit product decision (asked and confirmed
 * mid-implementation), NOT the originally locked "INDIA and STATE."
 * Reason: unlike a salon (which always has one authoritative
 * location.territory.stateRef), a Field Agent has no single field that
 * gives every agent one authoritative state —
 *   - FieldAgent.js deliberately excludes all territory fields (see
 *     that model's own header comment);
 *   - FieldAgentApplication.stateRef/districtRef do NOT exist at the
 *     top level — only requestedZone.stateRef/districtRef, which that
 *     sub-object's own comment documents as "the applicant's REQUEST
 *     only... grants no authority over that geography";
 *   - TerritoryAssignment -> CommercialTerritory.stateRef exists only
 *     for the TERRITORY_PARTNER commercial path;
 *   - ACQUISITION_AGENT-path agents have no single-territory record at
 *     all, only a stateRef/districtRef on each individual
 *     AcquisitionClaim (one agent can hold many claims across states).
 * Rather than key a real money-approval boundary off a field the code
 * itself documents as carrying no authority, or an incomplete
 * path-specific split, STATE-level admin approval is deferred to a
 * future phase once a real universal Field Agent territory concept
 * exists. Only INDIA-level admins may act on Field Agent payouts.
 */
export const isFieldAgentWithinPayoutScope = (admin) => admin?.adminLevel === "INDIA";

const resolvePayoutWithScope = async ({ admin, payoutId, session = null }) => {
  if (!mongoose.isValidObjectId(payoutId)) throw Errors.notFound("Payout request not found");
  if (!isFieldAgentWithinPayoutScope(admin)) {
    throw Errors.forbidden("Out of your authorized scope");
  }

  const query = FieldAgentPayoutRequest.findById(payoutId);
  if (session) query.session(session);
  const payout = await query;
  if (!payout) throw Errors.notFound("Payout request not found");
  return payout;
};

// Admin read-only views populate fieldAgentRef (agentCode) and its
// nested userRef (name/phone) — an admin approving a real money
// transfer needs to know WHO they're paying, not a bare ObjectId. Only
// these two read paths populate; resolvePayoutWithScope (used by every
// write action below) stays a plain, unpopulated document, since a
// populated path adds no value to a status-transition write and this
// keeps the write path identical to how it was already verified.
const ADMIN_POPULATE_FIELD_AGENT = {
  path: "fieldAgentRef",
  select: "agentCode operationalStatus commercialPath userRef",
  populate: { path: "userRef", select: "name phone" },
};

export const listPayoutsForAdmin = async ({ admin, query }) => {
  if (!isFieldAgentWithinPayoutScope(admin)) {
    throw Errors.forbidden("Out of your authorized scope");
  }

  const pagination = buildPagination(query);
  const filter = {};
  if (typeof query?.status === "string") {
    // FA-P4-C Step 2 — accepts one status or a comma-separated list.
    const wanted = query.status.split(",").filter((st) => Object.values(FIELD_AGENT_PAYOUT_STATUS).includes(st));
    if (wanted.length === 1) filter.status = wanted[0];
    else if (wanted.length > 1) filter.status = { $in: wanted };
  }

  return paginatedQuery(FieldAgentPayoutRequest, filter, pagination, {
    sort: { createdAt: -1 },
    populate: [ADMIN_POPULATE_FIELD_AGENT],
  });
};

export const getPayoutDetailForAdmin = async ({ admin, payoutId }) => {
  if (!mongoose.isValidObjectId(payoutId)) throw Errors.notFound("Payout request not found");
  if (!isFieldAgentWithinPayoutScope(admin)) {
    throw Errors.forbidden("Out of your authorized scope");
  }
  const payout = await FieldAgentPayoutRequest.findById(payoutId).populate(ADMIN_POPULATE_FIELD_AGENT).lean();
  if (!payout) throw Errors.notFound("Payout request not found");
  // Bank-change policy (M2) — tell the admin, before any manual payment,
  // whether this request's bank is still the agent's verified bank (same
  // central rule the release guards enforce). Never returns bank secrets.
  if (PAYABLE_STATUSES.includes(payout.status)) {
    const kyc = await loadFieldAgentKyc(payout.fieldAgentRef?._id ?? payout.fieldAgentRef, null);
    const matches = bankSnapshotMatchesVerifiedBank(kyc, payout.bankSnapshot ?? null);
    payout.bankCheck = { snapshotMatchesVerifiedBank: matches, bankChangedSinceRequest: !matches };
  } else {
    payout.bankCheck = null;
  }
  return payout;
};

export const approvePayout = async ({ admin, payoutId }) => {
  // FA-P4-D Step 1 — provider is chosen at approval from Revenue Settings ->
  // Auto Payout Enabled: OFF -> MANUAL (this function's original behaviour,
  // untouched), ON -> CASHFREE (only if configured and the bank destination is
  // still provably the requested one; otherwise falls back to MANUAL).
  let provider = FIELD_AGENT_PAYOUT_PROVIDER.MANUAL;
  if (mongoose.isValidObjectId(payoutId) && isFieldAgentWithinPayoutScope(admin)) {
    const pre = await FieldAgentPayoutRequest.findById(payoutId).lean();
    if (pre && pre.status === FIELD_AGENT_PAYOUT_STATUS.REQUESTED) provider = await selectPayoutProvider(pre);
  }

  const session = await mongoose.startSession();
  try {
    session.startTransaction();

    const payout = await resolvePayoutWithScope({ admin, payoutId, session });
    // Deliberately a direct equality check, NOT a
    // FIELD_AGENT_PAYOUT_TRANSITIONS[...] membership check — PROCESSING
    // is reachable from BOTH REQUESTED (approve) and FAILED (retry) in
    // that table, so a membership check here would wrongly also accept
    // a FAILED payout through this endpoint (a real defect found and
    // fixed in the FA-14 final audit). Approve is REQUESTED-only, full
    // stop; FAILED->PROCESSING exists exclusively via retryFailedPayout
    // below, mirroring that function's own already-correct direct
    // `!== FAILED` check.
    if (payout.status !== FIELD_AGENT_PAYOUT_STATUS.REQUESTED) {
      throw Errors.conflict(`Cannot approve — current status is ${payout.status}`);
    }
    // KYC Phase 1 — fresh eligibility at approval (KYC may have been
    // rejected/expired since the request); nothing moves if it fails.
    // Bank-change policy — and the request's bank must still be the
    // verified one (otherwise the MANUAL fallback could pay the old bank).
    await assertFieldAgentPayoutEligible(payout.fieldAgentRef, session, payout.bankSnapshot ?? null);

    const fromStatus = payout.status;
    payout.status     = FIELD_AGENT_PAYOUT_STATUS.PROCESSING;
    if (provider === FIELD_AGENT_PAYOUT_PROVIDER.CASHFREE) {
      payout.payoutProvider = FIELD_AGENT_PAYOUT_PROVIDER.CASHFREE;
      payout.providerStatus = "INITIATED";
    }
    payout.approvedBy = admin._id;
    payout.approvedAt = new Date();
    await payout.save({ session });

    // LOCKED → PROCESSING
    await WalletBalanceService.moveToProcessing(walletMove(payout, {
      idempotencyKey: `payout:processing:${payout._id}`,
      session,
      triggeredBy:    "ADMIN",
      triggeredById:  admin._id,
      remarks:        "Admin approved — moved to processing",
    }));

    await FieldAgentAuditEvent.create(
      [{
        entityType: AUDIT_ENTITY_TYPE.FIELD_AGENT_PAYOUT_REQUEST,
        entityId:   payout._id,
        actorRef:   admin._id,
        actorType:  AUDIT_ACTOR_TYPE.ADMIN,
        action:     AUDIT_ACTION.FIELD_AGENT_PAYOUT_APPROVED,
        oldValue:   { status: fromStatus },
        newValue:   { status: FIELD_AGENT_PAYOUT_STATUS.PROCESSING },
      }],
      { session }
    );

    await session.commitTransaction();
    return payout;
  } catch (err) {
    if (session.inTransaction()) await session.abortTransaction();
    throw err;
  } finally {
    session.endSession();
  }
};

export const rejectPayout = async ({ admin, payoutId, reason }) => {
  if (typeof reason !== "string" || reason.trim().length === 0) {
    throw Errors.badRequest("A rejection reason is required");
  }

  const session = await mongoose.startSession();
  try {
    session.startTransaction();

    const payout = await resolvePayoutWithScope({ admin, payoutId, session });
    if (!FIELD_AGENT_PAYOUT_TRANSITIONS[payout.status]?.includes(FIELD_AGENT_PAYOUT_STATUS.REJECTED)) {
      throw Errors.conflict(`Cannot reject — current status is ${payout.status}`);
    }

    const fromStatus = payout.status;
    payout.status    = FIELD_AGENT_PAYOUT_STATUS.REJECTED;
    payout.adminNote = reason.trim();
    payout.isOpen     = false;
    await payout.save({ session });

    // LOCKED → AVAILABLE (only REQUESTED is rejectable, so funds are LOCKED)
    await WalletBalanceService.release(walletMove(payout, {
      idempotencyKey: `payout:reject:${payout._id}`,
      session,
      triggeredBy:    "ADMIN",
      triggeredById:  admin._id,
      remarks:        `Admin rejected — ${reason.trim()}`.slice(0, 500),
    }));

    await FieldAgentAuditEvent.create(
      [{
        entityType: AUDIT_ENTITY_TYPE.FIELD_AGENT_PAYOUT_REQUEST,
        entityId:   payout._id,
        actorRef:   admin._id,
        actorType:  AUDIT_ACTOR_TYPE.ADMIN,
        action:     AUDIT_ACTION.FIELD_AGENT_PAYOUT_REJECTED,
        oldValue:   { status: fromStatus },
        newValue:   { status: FIELD_AGENT_PAYOUT_STATUS.REJECTED, reason: reason.trim() },
        reason:     reason.trim(),
      }],
      { session }
    );

    await session.commitTransaction();
    return payout;
  } catch (err) {
    if (session.inTransaction()) await session.abortTransaction();
    throw err;
  } finally {
    session.endSession();
  }
};

/**
 * Records the result of a MANUAL payout the admin actually performed
 * outside this system (bank transfer). Never claims a provider
 * succeeded on its own initiative — the admin explicitly reports
 * success or failure, matching the locked V1 rule that this file must
 * never pretend an external provider was called when none was.
 */
export const recordManualPayoutResult = async ({ admin, payoutId, success, utr, failureReason }) => {
  if (success && (typeof utr !== "string" || utr.trim().length === 0)) {
    throw Errors.badRequest("UTR/reference is required to record a successful manual payout");
  }
  if (!success && (typeof failureReason !== "string" || failureReason.trim().length === 0)) {
    throw Errors.badRequest("A failure reason is required to record a failed manual payout");
  }

  const session = await mongoose.startSession();
  try {
    session.startTransaction();

    const payout = await resolvePayoutWithScope({ admin, payoutId, session });
    if (payout.payoutProvider === FIELD_AGENT_PAYOUT_PROVIDER.CASHFREE) {
      throw Errors.conflict("This payout is being paid automatically through Cashfree — its result cannot be recorded manually");
    }
    const targetStatus = success ? FIELD_AGENT_PAYOUT_STATUS.PAID : FIELD_AGENT_PAYOUT_STATUS.FAILED;
    if (!FIELD_AGENT_PAYOUT_TRANSITIONS[payout.status]?.includes(targetStatus)) {
      throw Errors.conflict(`Cannot record ${targetStatus} — current status is ${payout.status}`);
    }
    // M1 + revocation race — a manual payment may only be recorded as PAID
    // while the agent is STILL payout-eligible (central resolver: KYC
    // VERIFIED, unexpired, all checks current — else 403
    // PAYOUT_KYC_INELIGIBLE) AND the request's bank is still the verified
    // bank (else 409 PAYOUT_BANK_CHANGED). Same guard as approve / retry.
    // On refusal nothing is written and no funds move (the transaction
    // aborts); recording a FAILED result stays allowed.
    if (success) {
      await assertFieldAgentPayoutEligible(payout.fieldAgentRef, session, payout.bankSnapshot ?? null);
    }

    const fromStatus = payout.status;
    payout.status         = targetStatus;
    payout.payoutProvider = FIELD_AGENT_PAYOUT_PROVIDER.MANUAL;
    if (success) {
      payout.utr = utr.trim();
      payout.isOpen = false; // PAID is genuinely resolved — releases the "open" slot
      // PROCESSING debited for good — the money has left the platform.
      await WalletBalanceService.completePayout(walletMove(payout, {
        idempotencyKey: `payout:complete:${payout._id}`,
        session,
        triggeredBy:    "ADMIN",
        triggeredById:  admin._id,
        remarks:        `UTR: ${utr.trim()}`,
      }));
    } else {
      payout.failureReason = failureReason.trim();
      // Deliberately NOT setting isOpen=false here — a FAILED manual
      // attempt is meant to be explicitly retried (locked V1 rule),
      // so it keeps blocking a second new withdrawal until an admin
      // resolves it (either a successful retry, or a separate reject
      // is not modeled in V1 — FAILED can only go back to PROCESSING).
    }
    await payout.save({ session });

    await FieldAgentAuditEvent.create(
      [{
        entityType: AUDIT_ENTITY_TYPE.FIELD_AGENT_PAYOUT_REQUEST,
        entityId:   payout._id,
        actorRef:   admin._id,
        actorType:  AUDIT_ACTOR_TYPE.ADMIN,
        action:     success ? AUDIT_ACTION.FIELD_AGENT_PAYOUT_PAID : AUDIT_ACTION.FIELD_AGENT_PAYOUT_FAILED,
        oldValue:   { status: fromStatus },
        newValue:   { status: targetStatus, utr: payout.utr, failureReason: payout.failureReason },
      }],
      { session }
    );

    await session.commitTransaction();
    return payout;
  } catch (err) {
    if (session.inTransaction()) await session.abortTransaction();
    throw err;
  } finally {
    session.endSession();
  }
};

/**
 * Explicit admin retry of a FAILED manual payout — FAILED -> PROCESSING
 * only. Idempotent: retrying a payout that is no longer FAILED (e.g.
 * a concurrent retry already moved it to PROCESSING) is rejected with
 * a clean conflict, never silently re-processed twice.
 */
export const retryFailedPayout = async ({ admin, payoutId }) => {
  const session = await mongoose.startSession();
  try {
    session.startTransaction();

    const payout = await resolvePayoutWithScope({ admin, payoutId, session });
    if (payout.status !== FIELD_AGENT_PAYOUT_STATUS.FAILED) {
      throw Errors.conflict(`Cannot retry — current status is ${payout.status}, not FAILED`);
    }
    if (payout.payoutProvider === FIELD_AGENT_PAYOUT_PROVIDER.CASHFREE || payout.fundsReleased) {
      throw Errors.conflict("This payout failed automatically and its funds were returned to the agent — it cannot be retried; the agent can request a new withdrawal");
    }
    // KYC Phase 1 — a retry re-sends money: check eligibility again.
    // Bank-change policy — never to a bank that is no longer verified.
    await assertFieldAgentPayoutEligible(payout.fieldAgentRef, session, payout.bankSnapshot ?? null);

    payout.status        = FIELD_AGENT_PAYOUT_STATUS.PROCESSING;
    payout.failureReason = null;
    await payout.save({ session });

    await FieldAgentAuditEvent.create(
      [{
        entityType: AUDIT_ENTITY_TYPE.FIELD_AGENT_PAYOUT_REQUEST,
        entityId:   payout._id,
        actorRef:   admin._id,
        actorType:  AUDIT_ACTOR_TYPE.ADMIN,
        action:     AUDIT_ACTION.FIELD_AGENT_PAYOUT_RETRIED,
        oldValue:   { status: FIELD_AGENT_PAYOUT_STATUS.FAILED },
        newValue:   { status: FIELD_AGENT_PAYOUT_STATUS.PROCESSING },
      }],
      { session }
    );

    await session.commitTransaction();
    return payout;
  } catch (err) {
    if (session.inTransaction()) await session.abortTransaction();
    throw err;
  } finally {
    session.endSession();
  }
};
