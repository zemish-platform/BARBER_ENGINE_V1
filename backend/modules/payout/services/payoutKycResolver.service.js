/**
 * BARBER ENGINE V1
 * backend/modules/payout/services/payoutKycResolver.service.js
 *
 * STEP 6.3 — Generic PayoutRequest Engine. The "Universal KYC resolver"
 * the ticket asks for: ONE function that, given a wallet's own
 * {entityType, entityId} (the SAME identity STEP 6.2's Unified Wallet
 * Engine already uses), resolves the correct KYC record and returns an
 * immutable bank snapshot — or throws if not verified/incomplete.
 *
 * WHY THIS IS NEEDED (read-only audit finding, STEP 6.3's own audit):
 * KYC.ownerId is keyed to a User, never to a Salon or a FieldAgent
 * document directly — so a wallet's entityId is NOT the same ID space
 * as KYC.ownerId for either entity kind:
 *   - SALON:               entityId = Salon._id  → Salon.ownerId (User)
 *   - ACQUISITION_AGENT /
 *     TERRITORY_PARTNER:   entityId = FieldAgent._id → FieldAgent.userRef (User)
 * Two existing call sites (controllers/payout.controller.js for SALON,
 * modules/fieldAgent/services/fieldAgentPayout.service.js for
 * FIELD_AGENT) each hand-roll this resolution independently — this
 * file is the first SHARED resolver, used by all three entity types
 * this engine supports, so they can never diverge from each other.
 *
 * "VERIFIED" RECONCILIATION (read-only audit finding): the two existing
 * call sites also check two DIFFERENT fields for "is the bank verified":
 *   - SALON path checks   KYC.verification.bank.verified === true
 *   - FIELD_AGENT path checks KYC.bank.pennyDropStatus === "SUCCESS"
 * This resolver treats EITHER signal as sufficient (verified = either
 * flag is true) — deliberately inclusive, not a silent pick of one over
 * the other, since either one represents a real, already-established
 * verification event for that record. This is a documented reconciliation
 * decision, not an accident: STEP 6.3 does not change what either
 * existing flow itself checks (controllers/payout.controller.js and
 * fieldAgentPayout.service.js are both untouched by this step), it only
 * defines what THIS NEW engine accepts.
 *
 * READ-ONLY against Salon, FieldAgent, and KYC — never writes to any of
 * them. modules/kyc/ itself is completely untouched by this step.
 *
 * CENTRAL PAYOUT ELIGIBILITY (KYC Phase 1 — P0 payout security): this
 * file is now the ONE place that decides whether a person may receive
 * money from ZEMISH, for every payout role (SALON owner, ACQUISITION_
 * AGENT, TERRITORY_PARTNER, any future one). Every payout path —
 * request, admin approval, retry, automatic dispatch and the
 * reconciliation re-send — calls it immediately before it would move
 * money. It supersedes the earlier "either bank signal is enough" rule
 * described above: a payout now needs, all at once,
 *   - an overall KYC status of exactly VERIFIED (REJECTED, EXPIRED,
 *     REVERIFY_REQUIRED, DRAFT, PENDING... all fail, whatever stale
 *     per-field flags say),
 *   - an unexpired approval (expiresAt in the future),
 *   - every component in PAYOUT_REQUIRED_VERIFICATIONS genuinely
 *     verified (verified === true AND status VERIFIED AND a source AND
 *     a verifiedAt that is newer than the latest rejection; a MANUAL
 *     verification must name the admin who made it and cite evidence),
 *   - a bank account that is still the one that was verified
 *     (pennyDropStatus SUCCESS — reset to NOT_INITIATED whenever the
 *     account is changed — plus complete holder/account/IFSC fields).
 * Fail closed: anything missing, ambiguous or inconsistent blocks.
 * evaluatePayoutEligibility() is pure (no I/O) so the rules are unit
 * tested directly; everything else here only loads the record and
 * applies it. Customer discovery and booking never import this file.
 */

import Salon from "../../../models/Salon.js";
import FieldAgent from "../../fieldAgent/models/FieldAgent.js";
import User from "../../../models/User.js";
import KYC from "../../kyc/models/KYC.js";
import {
  APPLICANT_TYPE,
  KYC_STATUS,
  PAYOUT_INELIGIBILITY_REASON as R,
  PAYOUT_REQUIRED_VERIFICATIONS,
  VERIFICATION_SOURCE,
  VERIFICATION_STATUS,
} from "../../kyc/constants/kyc.constants.js";
import { decrypt } from "../../kyc/services/encryption.service.js";
import { evaluateVerifiedHolder, normalizeHolderName, verifiedBeneficiaryName } from "../../kyc/services/bankHolderName.service.js";
import { AppError, Errors } from "../../../utils/response.js";
import { PAYOUT_ENTITY_TYPE } from "../constants/genericPayoutRequest.constants.js";

/**
 * Resolves {entityType, entityId} -> the User this wallet's KYC record
 * belongs to, plus the applicantType that record is filed under.
 * Read-only. Throws Errors.notFound if the underlying Salon/FieldAgent
 * document itself does not exist (defensive — should not occur in
 * practice for a real wallet).
 */
const resolveKycOwner = async ({ entityType, entityId, session }) => {
  if (entityType === PAYOUT_ENTITY_TYPE.SALON) {
    const salon = await Salon.findById(entityId).select("ownerId").session(session || null).lean();
    if (!salon) throw Errors.notFound("Salon not found for this wallet");
    return { ownerUserId: salon.ownerId, applicantType: APPLICANT_TYPE.OWNER };
  }

  // ACQUISITION_AGENT and TERRITORY_PARTNER are both FieldAgent
  // documents — KYC itself only ever files a FieldAgent's record under
  // the single generic APPLICANT_TYPE.FIELD_AGENT (KYC has no separate
  // "acquisition" vs "territory" applicant type — a FieldAgent's
  // commercialPath is a Field-Agent-module concept, not a KYC one).
  const fieldAgent = await FieldAgent.findById(entityId).select("userRef").session(session || null).lean();
  if (!fieldAgent) throw Errors.notFound("Field Agent not found for this wallet");
  return { ownerUserId: fieldAgent.userRef, applicantType: APPLICANT_TYPE.FIELD_AGENT };
};

// Fields every eligibility decision reads — one projection, used by
// every loader below so no caller can evaluate a partial record.
export const PAYOUT_KYC_PROJECTION = "status expiresAt rejectedAt isDeleted applicantType bank verification";

const isValidDate = (d) => d instanceof Date ? !Number.isNaN(d.getTime()) : (d != null && !Number.isNaN(new Date(d).getTime()));
const toTime = (d) => (d instanceof Date ? d.getTime() : new Date(d).getTime());

/**
 * PURE component check shared by payout eligibility and KYC approval
 * (kyc.service.js approveKYC): every required verification genuinely
 * verified, none due for re-verification, none older than the latest
 * rejection, every MANUAL one attributed to an admin, and — when bank
 * is required — the bank still the verified, complete one. Returns the
 * list of failed rules (empty = all good).
 */
export const evaluateRequiredVerifications = (kyc, { now = new Date(), required = PAYOUT_REQUIRED_VERIFICATIONS } = {}) => {
  const reasons = [];
  if (!kyc) return [{ code: R.KYC_NOT_FOUND }];
  const nowMs = toTime(now);
  const rejectedAtMs = isValidDate(kyc.rejectedAt) ? toTime(kyc.rejectedAt) : null;
  const knownSources = Object.values(VERIFICATION_SOURCE);

  for (const field of required) {
    const v = kyc.verification?.[field];
    const genuinelyVerified =
      v?.verified === true &&
      v?.status === VERIFICATION_STATUS.VERIFIED &&
      isValidDate(v?.verifiedAt) &&
      knownSources.includes(v?.verificationSource);
    if (!genuinelyVerified) {
      reasons.push({ code: R.COMPONENT_NOT_VERIFIED, field });
      continue;
    }
    if (isValidDate(v.reverifyAfter) && toTime(v.reverifyAfter) <= nowMs) {
      reasons.push({ code: R.COMPONENT_REVERIFY_DUE, field });
    }
    if (rejectedAtMs !== null && toTime(v.verifiedAt) <= rejectedAtMs) {
      reasons.push({ code: R.COMPONENT_PREDATES_REJECTION, field });
    }
    if (v.verificationSource === VERIFICATION_SOURCE.MANUAL && !v.verifiedBy) {
      reasons.push({ code: R.MANUAL_VERIFICATION_UNATTRIBUTED, field });
    }
    // KYC Phase 1 — a hand verification must cite the documents it was
    // based on (MANUAL_EVIDENCE_REQUIREMENTS, enforced when it is made).
    if (v.verificationSource === VERIFICATION_SOURCE.MANUAL && !(Array.isArray(v.evidenceDocumentIds) && v.evidenceDocumentIds.length > 0)) {
      reasons.push({ code: R.MANUAL_VERIFICATION_NO_EVIDENCE, field });
    }
  }

  if (required.includes("bank")) {
    const bank = kyc.bank || {};
    if (bank.pennyDropStatus !== "SUCCESS") {
      reasons.push({ code: R.BANK_NOT_VERIFIED });
    }
    if (!bank.accountHolder || !bank.maskedAccount || !bank.ifsc || !bank.encryptedAccount) {
      reasons.push({ code: R.BANK_DETAILS_INCOMPLETE });
    }
    // Bank holder-name fix — a verified holder name bound to THIS
    // account (provider exact match, or an admin review with evidence).
    // A valid account alone never proves the name.
    reasons.push(...evaluateVerifiedHolder(bank));
  }

  return reasons;
};

/**
 * PURE payout-eligibility decision. No database, no network, no clock
 * of its own (pass `now`). Returns every failed rule, not just the
 * first, so the app and Admin Panel can show the complete list.
 *
 * @param {object|null} kyc  a KYC document (lean or hydrated) carrying PAYOUT_KYC_PROJECTION
 * @param {{ now?: Date, required?: readonly string[] }} [opts]
 * @returns {{ eligible: boolean, reasons: Array<{ code: string, field?: string, status?: string }> }}
 */
export const evaluatePayoutEligibility = (kyc, { now = new Date(), required = PAYOUT_REQUIRED_VERIFICATIONS } = {}) => {
  const reasons = [];
  if (!kyc || kyc.isDeleted === true) {
    return { eligible: false, reasons: [{ code: R.KYC_NOT_FOUND }] };
  }
  const nowMs = toTime(now);

  if (kyc.status !== KYC_STATUS.VERIFIED) {
    reasons.push({ code: R.KYC_STATUS_NOT_VERIFIED, status: kyc.status ?? null });
  }
  if (!isValidDate(kyc.expiresAt)) {
    reasons.push({ code: R.KYC_EXPIRY_MISSING });
  } else if (toTime(kyc.expiresAt) <= nowMs) {
    reasons.push({ code: R.KYC_EXPIRED });
  }

  reasons.push(...evaluateRequiredVerifications(kyc, { now, required }));

  return { eligible: reasons.length === 0, reasons };
};

const ineligibleError = (reasons) =>
  new AppError(
    "Payout is not allowed until your KYC verification is complete",
    403,
    "PAYOUT_KYC_INELIGIBLE",
    { reasons }
  );

/**
 * Loads the KYC record for a payout recipient (a User + the applicant
 * type the record is filed under) and evaluates it. Never throws for an
 * ineligible record — returns the decision; use assertPayoutEligibility*
 * to throw.
 */
export const checkPayoutEligibilityForUser = async ({ ownerUserId, applicantType, session, now } = {}) => {
  if (!ownerUserId || !applicantType) {
    return { eligible: false, reasons: [{ code: R.KYC_NOT_FOUND }], kyc: null };
  }
  const kyc = await KYC.findOne({ ownerId: ownerUserId, applicantType, isDeleted: { $ne: true } })
    .select(PAYOUT_KYC_PROJECTION)
    .session(session || null)
    .lean();
  return { ...evaluatePayoutEligibility(kyc, { now }), kyc };
};

/** Same check, keyed by a payout wallet identity {entityType, entityId}. */
export const checkPayoutEligibilityForEntity = async ({ entityType, entityId, session, now } = {}) => {
  if (!Object.values(PAYOUT_ENTITY_TYPE).includes(entityType)) {
    throw Errors.badRequest(`Unknown payout entityType: ${entityType}`);
  }
  const owner = await resolveKycOwner({ entityType, entityId, session });
  return { ...(await checkPayoutEligibilityForUser({ ...owner, session, now })), ...owner };
};

/** Throws AppError 403 PAYOUT_KYC_INELIGIBLE (errors.reasons) unless eligible. */
export const assertPayoutEligibilityForUser = async (params) => {
  const result = await checkPayoutEligibilityForUser(params);
  if (!result.eligible) throw ineligibleError(result.reasons);
  return result;
};

/** Throws AppError 403 PAYOUT_KYC_INELIGIBLE (errors.reasons) unless eligible. */
export const assertPayoutEligibilityForEntity = async (params) => {
  const result = await checkPayoutEligibilityForEntity(params);
  if (!result.eligible) throw ineligibleError(result.reasons);
  return result;
};

/** Immutable, display-safe bank snapshot from an already-eligible KYC record. */
// `accountHolder` here is the VERIFIED bank-holder name (bank holder-name
// fix), never the applicant-submitted name — every payout request
// snapshot and every beneficiary is built from it.
export const bankSnapshotFromKyc = (kyc) => ({
  accountHolder: verifiedBeneficiaryName(kyc.bank),
  maskedAccount: kyc.bank.maskedAccount,
  ifsc: kyc.bank.ifsc,
  bankName: kyc.bank.bankName || null,
});

/**
 * The main entry point. Resolves the entity's KYC record and returns a
 * ready-to-snapshot bank object, or throws Errors.forbidden with a
 * clear reason if the entity has no verified, complete bank KYC yet.
 * Never returns the encrypted account number — only the fields
 * KYC.js itself already stores in masked/display form.
 *
 * @param {{ entityType: string, entityId: import("mongoose").Types.ObjectId|string, session?: import("mongoose").ClientSession }} params
 * @returns {Promise<{ accountHolder: string, maskedAccount: string, ifsc: string, bankName: string|null }>}
 */
export const resolveVerifiedBankSnapshotForEntity = async ({ entityType, entityId, session }) => {
  // Central eligibility first — the bank snapshot is only ever taken
  // from a record that passes every payout rule (see file header).
  const { kyc } = await assertPayoutEligibilityForEntity({ entityType, entityId, session });
  return bankSnapshotFromKyc(kyc);
};

/**
 * STEP 6.4 — Razorpay Route Settlement Engine. The dispatch-time
 * counterpart to resolveVerifiedBankSnapshotForEntity above: decrypts
 * the entity's LIVE bank account number and returns everything a
 * gateway call needs to actually send money — ACCOUNT_NUMBER, phone —
 * ONLY at the moment of dispatch, never persisted anywhere.
 *
 * SECURITY CROSS-CHECK (mirrors modules/fieldAgent/services/
 * fieldAgentAutoPayout.service.js#resolveDestination exactly): the
 * live KYC bank record must still match the IMMUTABLE bankSnapshot
 * captured on the GenericPayoutRequest at request time (same IFSC,
 * same masked account, and the decrypted account number's last 4
 * digits agreeing with the snapshot's masked value). If the bank
 * details have changed since the request was made, this returns null
 * — the caller must fail safe (PROCESSING -> AVAILABLE), never guess
 * which account is correct.
 *
 * Returns null (never throws) when the destination cannot be safely
 * resolved — same "fail safe, don't guess" discipline as the proven
 * precedent.
 */
export const resolveDispatchDestinationForEntity = async ({ entityType, entityId, bankSnapshot }) => {
  const { ownerUserId, applicantType } = await resolveKycOwner({ entityType, entityId });

  const [eligibility, user] = await Promise.all([
    checkPayoutEligibilityForUser({ ownerUserId, applicantType }),
    User.findById(ownerUserId).select("phone email").lean(),
  ]);

  // Fresh central check at the moment money would move — covers
  // auto-dispatch, admin retry and the reconciliation re-send alike.
  if (!eligibility.eligible) return null;
  const beneficiary = beneficiaryFromEligibleKyc(eligibility.kyc, bankSnapshot);
  if (!beneficiary) return null;

  const phone = String(user?.phone || "").replace(/\D/g, "").slice(-10);
  if (phone.length !== 10) return null;

  return { ...beneficiary, phone, email: user?.email || undefined };
};

/**
 * Bank holder-name fix — the ONE beneficiary rule shared by every
 * dispatch path (generic payouts, salon Cashfree payouts and the Field
 * Agent auto-payout). From a KYC record that already passed central
 * eligibility, returns { accountHolder, accountNumber, ifsc } — the
 * verified holder name, never the applicant-submitted one — or null when
 * the live record no longer matches the request's immutable snapshot
 * (account, IFSC or verified holder name changed since the request):
 * the caller must fail safe, never guess.
 */
export const beneficiaryFromEligibleKyc = (kyc, bankSnapshot) => {
  const bank = kyc?.bank;
  if (!bank) return null;
  const name = verifiedBeneficiaryName(bank);
  if (!name) return null;

  const accountNumber = decrypt(bank.encryptedAccount);
  if (!accountNumber) return null;

  const snap = bankSnapshot || {};
  if (bank.ifsc !== snap.ifsc || bank.maskedAccount !== snap.maskedAccount) return null;
  if (!String(snap.maskedAccount || "").endsWith(accountNumber.slice(-4))) return null;
  if (normalizeHolderName(snap.accountHolder) !== normalizeHolderName(name)) return null;

  return { accountHolder: name, accountNumber, ifsc: bank.ifsc };
};

/**
 * KYC bank-change policy — before ANY admin release of an already-made
 * payout request (salon approve, Field Agent approve / retry): the
 * request's immutable bankSnapshot must still be the CURRENT verified
 * bank (same account, IFSC and verified holder name — the exact rule of
 * beneficiaryFromEligibleKyc above). A request made before the user
 * changed their bank therefore can never be paid to the old account,
 * by Cashfree or by hand. Nothing is changed here: the caller refuses
 * with 409 PAYOUT_BANK_CHANGED and the request keeps its held funds, so
 * the admin can reject it (which returns the money) as usual.
 */
export const PAYOUT_BANK_CHANGED = "PAYOUT_BANK_CHANGED";
export const bankSnapshotMatchesVerifiedBank = (kyc, bankSnapshot) => !!beneficiaryFromEligibleKyc(kyc, bankSnapshot);
export const assertPayoutSnapshotMatchesVerifiedBank = (kyc, bankSnapshot) => {
  if (!bankSnapshotMatchesVerifiedBank(kyc, bankSnapshot)) {
    throw new AppError(
      "This payout was requested to a bank account that is no longer the verified payout account. Reject it to return the funds; a new withdrawal will use the current verified account.",
      409,
      PAYOUT_BANK_CHANGED
    );
  }
};
