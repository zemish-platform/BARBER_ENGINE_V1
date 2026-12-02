/**
 * BARBER ENGINE V1
 * backend/modules/kyc/services/verification.service.js
 * Verification Engine — Phase 6B
 * Controller never talks directly to providers — only this service does
 */

import mongoose from "mongoose";
import {
    BANK_HOLDER_CHECK,
    BANK_HOLDER_SOURCE,
    KYC_STATUS,
    VERIFICATION_ACTION,
    VERIFICATION_SOURCE,
    VERIFICATION_STATUS,
} from "../constants/kyc.constants.js";
import VerificationLog from "../models/VerificationLog.js";
import { verifyAadhaarManual, verifyBankManual, verifyPANManual } from "../providers/manual.provider.js";
import { verifyPANSurepass } from "../providers/surepass.provider.js";
import {
    initiateAadhaarOTPCashfree,
    verifyAadhaarOTPCashfree,
    verifyBankCashfree,
    verifyFaceMatchCashfree,
    verifyGSTCashfree,
    verifyLivenessCashfree,
    verifyPANCashfree,
} from "../providers/cashfree.provider.js";
import { encrypt } from "./encryption.service.js";
import { classifyProviderNameMatch, decideManualHolderReview } from "./bankHolderName.service.js";
import { bankChangeMeta, compareBankSubmission, invalidateBankVerification, retireChequeAfterAccountChange } from "./bankAccountChange.service.js";
import { AppError } from "../../../utils/response.js";
import { maskAadhaar, maskAccount, maskGST, maskPAN } from "./masking.service.js";

// Cashfree is configured only when both credentials are present — same
// "presence of env var decides provider" convention already used for
// Surepass (`!!process.env.SUREPASS_TOKEN`).
const cashfreeConfigured = () => !!(process.env.CASHFREE_CLIENT_ID && process.env.CASHFREE_CLIENT_SECRET);
export const isAutomatedVerificationConfigured = cashfreeConfigured;

// KYC Phase 1 — returned (never thrown) to a self-serve caller when no
// automated provider exists; nothing is written to the KYC record.
const automatedUnavailable = (what) => ({
  success: false,
  source: null,
  status: VERIFICATION_STATUS.FAILED,
  remarks: `Instant ${what} verification is not available right now. Please upload your documents for manual review.`,
  providerRef: null,
  data: null,
});

// ─── Log Helper ───────────────────────────────────────────
const log = async (session, payload) => {
  await VerificationLog.create([payload], { session });
};

// ─── Level Calculator ─────────────────────────────────────
const calcLevel = (verification = {}) => {
  const checks = [
    verification.phone?.verified,
    verification.email?.verified,
    verification.pan?.verified,
    verification.aadhaar?.verified,
    verification.bank?.verified,
    verification.ocr?.verified,
    verification.face?.verified,
    verification.manualReview?.verified,
  ];
  return checks.filter(Boolean).length;
};

// ─── KYC Status from level ───────────────────────────────

// KYC Phase 1 — stamps an ADMIN verification with its evidence trail.
// `evidence` = { documentIds, reason } already validated by
// manualVerification.service.js. No-op for non-admin / no evidence.
const stampEvidence = (target, { actorIsAdmin, actorRole, evidence }) => {
  if (!actorIsAdmin) return;
  target.verifiedByRole = actorRole ?? null;
  if (evidence) {
    target.evidenceDocumentIds = evidence.documentIds;
    target.remarks = evidence.reason;
  }
};
const evidenceMeta = (evidence) =>
  evidence ? { evidenceDocumentIds: evidence.documentIds.map(String), reason: evidence.reason } : null;

const calcKYCStatus = (level, currentStatus) => {
  if (currentStatus === KYC_STATUS.VERIFIED)  return KYC_STATUS.VERIFIED;
  if (currentStatus === KYC_STATUS.REJECTED)  return KYC_STATUS.REJECTED;
  // KYC Phase 5 — a re-upload request is only cleared by the applicant
  // resubmitting; a verification step in between must not move it out.
  if (currentStatus === KYC_STATUS.REVERIFY_REQUIRED) return KYC_STATUS.REVERIFY_REQUIRED;
  if (level === 0) return KYC_STATUS.DRAFT;
  if (level <= 2)  return KYC_STATUS.PARTIALLY_VERIFIED;
  if (level <= 6)  return KYC_STATUS.PARTIALLY_VERIFIED;
  return KYC_STATUS.UNDER_REVIEW;
};

/**
 * ─── VERIFY PAN ──────────────────────────────────────────
 * Uses Surepass if token available, else manual
 *
 * FA-3.2 — added optional actorId/actorRole/actorIsAdmin, all
 * defaulting to the existing adminId/adminLevel/true so every existing
 * (admin) caller is completely unaffected and produces byte-identical
 * verifiedBy/triggeredBy/triggeredByRole output. A non-admin caller
 * (Field Agent self-serve verification) passes actorIsAdmin:false so
 * this KYC record's verifiedBy is NOT falsely credited to a non-admin
 * actor — the true source of truth for "how was this verified" remains
 * verification.pan.verificationSource (SUREPASS/MANUAL), untouched by
 * any of these actor-attribution parameters. Provider selection
 * (useAPI below) and the resulting success/source/status are entirely
 * unaffected by who the actor is.
 */
export const verifyPAN = async ({
  kyc, panNumber, nameOnPAN, requestId,
  adminId, adminLevel,
  actorId = adminId,
  actorRole = adminLevel,
  actorIsAdmin = true,
  evidence = null,
}) => {
  const session = await mongoose.startSession();
  try {
    session.startTransaction();

    // Choose provider — Cashfree → Surepass → Manual (Phase 7A).
    // Selection is by CONFIGURATION presence, exactly like the existing
    // `useAPI` check below — never a "retry with a weaker provider on
    // failure" chain, so a genuine Cashfree rejection (bad PAN) is
    // final, not silently re-attempted against Manual. This preserves
    // the pre-existing Surepass/Manual either-or semantics exactly;
    // Cashfree is simply inserted ahead of it as a third, higher-
    // priority configuration state.
    let result;
    if (cashfreeConfigured()) {
      result = await verifyPANCashfree({ panNumber, nameOnPAN });
    } else {
      const useAPI = !!process.env.SUREPASS_TOKEN;
      // KYC Phase 1 — the MANUAL "provider" is a format check that only an
      // admin, with evidence, may turn into a verification. A self-serve
      // (non-admin) caller with no automated provider configured gets a
      // clean "unavailable" and NOTHING is written.
      if (!useAPI && !actorIsAdmin) {
        await session.abortTransaction();
        return { success: false, unavailable: true, result: automatedUnavailable("PAN"), kyc };
      }
      result = useAPI
        ? await verifyPANSurepass({ panNumber })
        : await verifyPANManual({ panNumber, name: nameOnPAN });
    }

    // Encrypt + mask — never store plaintext PAN (identity.pan.number stays null)
    const encryptedPAN = encrypt(panNumber);
    const maskedPAN    = maskPAN(panNumber);

    // Update KYC
    kyc.identity.pan.encryptedNumber   = encryptedPAN;
    kyc.identity.pan.maskedNumber      = maskedPAN;

    kyc.verification.pan.status            = result.status;
    kyc.verification.pan.verified          = result.success;
    kyc.verification.pan.verifiedAt        = result.success ? new Date() : null;
    kyc.verification.pan.verifiedBy        = actorIsAdmin ? actorId : null;
    kyc.verification.pan.verificationSource = result.source;
    kyc.verification.pan.remarks           = result.remarks;
    stampEvidence(kyc.verification.pan, { actorIsAdmin, actorRole, evidence });

    // Update level + status
    kyc.verificationLevel = calcLevel(kyc.verification);
    kyc.status            = calcKYCStatus(kyc.verificationLevel, kyc.status);
    if (kyc.status !== KYC_STATUS.DRAFT) kyc.submittedAt = kyc.submittedAt || new Date();

    await kyc.save({ session });

    await log(session, {
      kycId:           kyc._id,
      ownerId:         kyc.ownerId,
      action:          result.success ? VERIFICATION_ACTION.PAN_VERIFIED : VERIFICATION_ACTION.DOCUMENT_REJECTED,
      source:          result.source,
      triggeredBy:     actorId,
      triggeredByRole: actorRole,
      field:           "pan",
      newValue:        maskedPAN,
      success:         result.success,
      errorMsg:        result.success ? null : result.remarks,
      providerRef:     result.providerRef ?? null,
      requestId,
      remarks:         evidence?.reason ?? result.remarks,
      riskScoreAfter:  kyc.risk?.score ?? 0,
      metadata:        evidenceMeta(evidence),
    });

    await session.commitTransaction();
    return { success: result.success, result, kyc };
  } catch (err) {
    await session.abortTransaction();
    throw err;
  } finally {
    session.endSession();
  }
};

/**
 * ─── VERIFY AADHAAR ──────────────────────────────────────
 */
export const verifyAadhaar = async ({ kyc, aadhaarNumber, adminId, adminLevel, evidence, requestId }) => {
  // KYC Phase 1 — ADMIN manual Aadhaar verification. The caller
  // (adminKyc.controller.js) has already proven the FULL 12-digit number
  // passes the Verhoeff checksum and equals the applicant's own submitted
  // (encrypted) Aadhaar, and validated the evidence documents + reason.
  // The applicant's stored identity.aadhaar is no longer overwritten.
  const session = await mongoose.startSession();
  try {
    session.startTransaction();

    const result     = await verifyAadhaarManual({ last4: String(aadhaarNumber).slice(-4) });
    const maskedAadh = maskAadhaar(String(aadhaarNumber));

    kyc.verification.aadhaar.status             = result.status;
    kyc.verification.aadhaar.verified           = result.success;
    kyc.verification.aadhaar.verifiedAt         = result.success ? new Date() : null;
    kyc.verification.aadhaar.verifiedBy         = adminId;
    kyc.verification.aadhaar.verificationSource = result.source;
    kyc.verification.aadhaar.remarks            = result.remarks;
    stampEvidence(kyc.verification.aadhaar, { actorIsAdmin: true, actorRole: adminLevel, evidence });

    kyc.verificationLevel = calcLevel(kyc.verification);
    kyc.status            = calcKYCStatus(kyc.verificationLevel, kyc.status);

    await kyc.save({ session });

    await log(session, {
      kycId: kyc._id, ownerId: kyc.ownerId,
      action: result.success ? VERIFICATION_ACTION.AADHAAR_VERIFIED : VERIFICATION_ACTION.DOCUMENT_REJECTED,
      source: result.source,
      triggeredBy: adminId, triggeredByRole: adminLevel,
      field: "aadhaar", newValue: maskedAadh,
      success: result.success, requestId, remarks: evidence?.reason ?? result.remarks,
      metadata: evidenceMeta(evidence),
    });

    await session.commitTransaction();
    return { success: result.success, result, kyc };
  } catch (err) {
    await session.abortTransaction();
    throw err;
  } finally {
    session.endSession();
  }
};

/**
 * ─── MANUAL FACE / LIVENESS — KYC Phase 1 (admin only) ─────────────
 * For an applicant who could not use the automated Cashfree Face Match /
 * Liveness. The admin reviews the cited evidence (face: selfie + a photo
 * ID; liveness: the uploaded liveness VIDEO — never a still image) and
 * records the decision. Evidence + reason are validated by the caller.
 */
export const verifyComponentManually = async ({ kyc, component, adminId, adminLevel, evidence, requestId }) => {
  if (!["face", "liveness"].includes(component)) throw new Error(`Unsupported manual component: ${component}`);
  if (!evidence?.documentIds?.length || !evidence?.reason) throw new Error("Manual verification requires evidence and a reason");
  const session = await mongoose.startSession();
  try {
    session.startTransaction();
    const v = kyc.verification[component];
    v.status             = VERIFICATION_STATUS.VERIFIED;
    v.verified           = true;
    v.verifiedAt         = new Date();
    v.verifiedBy         = adminId;
    v.verificationSource = VERIFICATION_SOURCE.MANUAL;
    stampEvidence(v, { actorIsAdmin: true, actorRole: adminLevel, evidence });

    kyc.verificationLevel = calcLevel(kyc.verification);
    kyc.status            = calcKYCStatus(kyc.verificationLevel, kyc.status);
    await kyc.save({ session });

    await log(session, {
      kycId: kyc._id, ownerId: kyc.ownerId,
      action: component === "face" ? VERIFICATION_ACTION.FACE_VERIFIED : VERIFICATION_ACTION.LIVENESS_VERIFIED,
      source: VERIFICATION_SOURCE.MANUAL,
      triggeredBy: adminId, triggeredByRole: adminLevel,
      field: component, newValue: null,
      success: true, requestId, remarks: evidence.reason,
      metadata: { ...evidenceMeta(evidence), manual: true },
    });
    await session.commitTransaction();
    return { success: true, kyc };
  } catch (err) {
    await session.abortTransaction();
    throw err;
  } finally {
    session.endSession();
  }
};

/**
 * ─── VERIFY BANK ─────────────────────────────────────────
 * Phase 7A — added Cashfree ahead of Manual (no Surepass bank product
 * exists in this codebase, so the priority here is Cashfree → Manual,
 * not a 3-way chain — nothing to preserve beyond Manual, which is left
 * completely unmodified for the case Cashfree isn't configured).
 * Also added the same optional actorId/actorRole/actorIsAdmin triple
 * verifyPAN already uses, so a Field Agent self-serve call attributes
 * correctly without touching admin's existing call sites (all of which
 * omit these and get byte-identical adminId/adminLevel-based behavior).
 */
export const verifyBank = async ({
  kyc, accountNumber, ifsc, bankName, accountHolder, requestId,
  adminId, adminLevel,
  actorId = adminId,
  actorRole = adminLevel,
  actorIsAdmin = true,
  evidence = null,
  // Bank holder-name fix — admin only: { nameOnEvidence, exceptionType }.
  holderReview = null,
}) => {
  // Bank holder-name fix — whose name is checked. A self-serve applicant
  // submits their own name in this call; an admin NEVER supplies or
  // overwrites it: the admin path checks the name the applicant already
  // submitted (kyc.bank.accountHolder), and the account number / IFSC
  // were already asserted to be the applicant's own by the caller.
  const submittedName = actorIsAdmin ? (kyc.bank?.accountHolder ?? null) : accountHolder;
  if (actorIsAdmin && !String(submittedName ?? "").trim()) {
    throw new AppError("The applicant has not submitted the account holder name yet", 409, "BANK_HOLDER_NOT_SUBMITTED");
  }
  // An admin decision on the holder name is only ever made with evidence.
  if (actorIsAdmin && holderReview && !(evidence?.documentIds?.length && evidence?.reason)) {
    throw new AppError("A holder-name review needs bank evidence and a reason", 400, "BANK_HOLDER_EVIDENCE_REQUIRED");
  }

  // KYC Phase 1 — see verifyPAN: no self-serve MANUAL bank "verification".
  // (Checked before anything is written: nothing changes when unavailable.)
  if (!cashfreeConfigured() && !actorIsAdmin) {
    return { success: false, unavailable: true, result: automatedUnavailable("Bank"), kyc };
  }

  // KYC bank-change policy — a genuine change of account / IFSC / name by
  // the applicant takes effect IMMEDIATELY, before Cashfree is called: the
  // new details are stored and the old bank's verification, verified
  // holder (payout beneficiary), penny drop and name check are cleared in
  // their own transaction, with an audit entry. From this moment no
  // payout can use the old bank (pending requests are refused by the
  // snapshot check at release), and if Cashfree then fails, times out or
  // is inconclusive the account simply stays unverified. Re-sending the
  // same details is not a change and writes nothing here.
  if (!actorIsAdmin) {
    const change = compareBankSubmission(kyc.bank, { accountNumber, ifsc, accountHolder });
    if (change.identityChanged) {
      const hadPreviousAccount = !!kyc.bank?.encryptedAccount;
      const pre = await mongoose.startSession();
      try {
        await pre.withTransaction(async () => {
          invalidateBankVerification(kyc);
          kyc.bank.accountHolder    = accountHolder;
          kyc.bank.encryptedAccount = encrypt(accountNumber);
          kyc.bank.maskedAccount    = maskAccount(accountNumber);
          kyc.bank.ifsc             = ifsc;
          kyc.bank.bankName         = bankName;
          kyc.verificationLevel     = calcLevel(kyc.verification);
          kyc.status                = calcKYCStatus(kyc.verificationLevel, kyc.status);
          await kyc.save({ session: pre });
          await retireChequeAfterAccountChange({ kyc, change, hadPreviousAccount, session: pre, triggeredBy: actorId, triggeredByRole: actorRole, requestId });
          await log(pre, {
            kycId: kyc._id, ownerId: kyc.ownerId,
            action: VERIFICATION_ACTION.BANK_SUBMITTED,
            triggeredBy: actorId, triggeredByRole: actorRole,
            field: "bank", newValue: maskAccount(accountNumber), requestId,
            remarks: hadPreviousAccount
              ? "Bank details changed — the previous bank is no longer eligible for payouts until the new one is verified"
              : "Bank details submitted for verification",
            metadata: { ...bankChangeMeta(change, kyc.bank.maskedAccount), bankChangeStarted: true, previousAccountReplaced: hadPreviousAccount },
          });
        });
      } finally {
        pre.endSession();
      }
    }
  }

  const session = await mongoose.startSession();
  try {
    session.startTransaction();

    const providerOn = cashfreeConfigured();
    const result = providerOn
      ? await verifyBankCashfree({ accountNumber, ifsc, accountHolder: submittedName })
      : await verifyBankManual({ accountNumber, ifsc, bankName, accountHolder: submittedName });

    // The applicant's OWN submission (self-serve only). Admin calls leave
    // every applicant-submitted bank field exactly as it was.
    if (!actorIsAdmin) {
      // KYC Phase 6 — a different account / IFSC / name than the one on
      // record: nothing verified for the old account (holder, name check,
      // bank verification) may survive, even if this attempt fails.
      if (compareBankSubmission(kyc.bank, { accountNumber, ifsc, accountHolder }).identityChanged) {
        invalidateBankVerification(kyc);
      }
      kyc.bank.accountHolder    = accountHolder;
      kyc.bank.encryptedAccount = encrypt(accountNumber);
      kyc.bank.maskedAccount    = maskAccount(accountNumber);
      kyc.bank.ifsc             = ifsc;
      kyc.bank.bankName         = bankName;
    }
    const boundTo = { maskedAccount: kyc.bank.maskedAccount, ifsc: kyc.bank.ifsc };

    // ── Holder name decision ──
    //   account invalid               → FAILED; holder untouched
    //   provider DIRECT_MATCH         → verified, holder = bank's name
    //   provider partial / no name    → INCONCLUSIVE: PENDING manual review
    //   provider NO_MATCH             → MISMATCH: FAILED unless an admin
    //                                   records an evidence-based exception
    //   no provider (manual, admin)   → admin review with evidence required
    let check = BANK_HOLDER_CHECK.NOT_CHECKED;
    let why = null;
    let holder = null;
    const pd = result.data ?? {};
    if (result.success && providerOn) {
      ({ check, why } = classifyProviderNameMatch(pd));
      kyc.bank.nameCheck = {
        result: check,
        nameAtBank:      pd.nameAtBank ? String(pd.nameAtBank).slice(0, 200) : null,
        nameMatchScore:  pd.nameMatchScore != null ? String(pd.nameMatchScore).slice(0, 20) : null,
        nameMatchResult: pd.nameMatchResult ? String(pd.nameMatchResult).slice(0, 40) : null,
        providerRef:     result.providerRef ?? null,
        checkedAt:       new Date(),
        ...boundTo,
      };
      if (check === BANK_HOLDER_CHECK.MATCH) {
        holder = { name: String(pd.nameAtBank).trim(), source: BANK_HOLDER_SOURCE.PROVIDER_NAME_MATCH, exceptionType: null };
      }
    } else if (result.success && !providerOn && !holderReview) {
      throw new AppError(
        "Manual bank verification needs the account holder name as shown on the bank evidence",
        400, "BANK_HOLDER_NAME_REQUIRED"
      );
    }
    if (result.success && !holder && actorIsAdmin && holderReview) {
      holder = decideManualHolderReview({
        nameOnEvidence: holderReview.nameOnEvidence,
        submittedName,
        providerCheck:  providerOn ? check : null,
        nameAtBank:     providerOn ? pd.nameAtBank : null,
        exceptionType:  holderReview.exceptionType ?? null,
      });
    }

    const verified = result.success && !!holder;
    let status, remarks;
    if (!result.success) {
      status = result.status; remarks = result.remarks;
    } else if (verified) {
      status = VERIFICATION_STATUS.VERIFIED;
      remarks = holder.source === BANK_HOLDER_SOURCE.PROVIDER_NAME_MATCH ? result.remarks
        : `Bank verified by ${actorRole ?? "admin"} — holder name ${holder.source === BANK_HOLDER_SOURCE.MANUAL_EXCEPTION ? `exception (${holder.exceptionType})` : "confirmed"} from evidence`;
    } else if (check === BANK_HOLDER_CHECK.MISMATCH) {
      status = VERIFICATION_STATUS.FAILED;
      remarks = "Bank account is valid, but the name on the account does not match the submitted name. An admin can review it with a cancelled cheque or passbook.";
    } else {
      status = VERIFICATION_STATUS.PENDING;
      remarks = `Bank account is valid, but the account holder name could not be confirmed automatically (${why}). It needs a manual review with a cancelled cheque or passbook.`;
    }

    kyc.verification.bank.status            = status;
    kyc.verification.bank.verified          = verified;
    kyc.verification.bank.verifiedAt        = verified ? new Date() : null;
    kyc.verification.bank.verifiedBy        = actorIsAdmin ? actorId : null;
    kyc.verification.bank.verificationSource = result.source;
    kyc.verification.bank.remarks           = remarks;
    stampEvidence(kyc.verification.bank, { actorIsAdmin, actorRole, evidence });

    // A failed or inconclusive attempt never touches the verified holder.
    if (verified) {
      const manual = holder.source !== BANK_HOLDER_SOURCE.PROVIDER_NAME_MATCH;
      kyc.bank.verifiedHolder = {
        name:                holder.name,
        source:              holder.source,
        exceptionType:       holder.exceptionType ?? null,
        ...boundTo,
        providerRef:         result.providerRef ?? null,
        verifiedBy:          actorIsAdmin ? actorId : null,
        verifiedByRole:      actorRole ?? null,
        verifiedAt:          new Date(),
        evidenceDocumentIds: manual || actorIsAdmin ? (evidence?.documentIds ?? []) : [],
        reason:              manual || actorIsAdmin ? (evidence?.reason ?? null) : null,
      };
    }

    kyc.bank.pennyDropStatus = verified ? "SUCCESS" : (result.success && check !== BANK_HOLDER_CHECK.MISMATCH ? "PENDING" : "FAILED");
    kyc.bank.pennyDropRef    = result.providerRef ?? kyc.bank.pennyDropRef;

    kyc.verificationLevel = calcLevel(kyc.verification);
    kyc.status            = calcKYCStatus(kyc.verificationLevel, kyc.status);

    await kyc.save({ session });

    await log(session, {
      kycId: kyc._id, ownerId: kyc.ownerId,
      action: verified ? VERIFICATION_ACTION.BANK_VERIFIED : VERIFICATION_ACTION.DOCUMENT_REJECTED,
      source: result.source,
      triggeredBy: actorId, triggeredByRole: actorRole,
      field: "bank", newValue: maskAccount(accountNumber),
      success: verified, requestId, remarks: evidence?.reason ?? remarks,
      providerRef: result.providerRef ?? null,
      // Audit of the holder-name decision — results and flags only, no
      // names or account numbers in the log.
      metadata: {
        ...(evidenceMeta(evidence) ?? {}),
        holderName: {
          accountValid:    !!result.success,
          check,
          nameMatchResult: pd.nameMatchResult ?? null,
          nameMatchScore:  pd.nameMatchScore != null ? String(pd.nameMatchScore) : null,
          decision:        verified ? holder.source : (result.success ? (check === BANK_HOLDER_CHECK.MISMATCH ? "MISMATCH" : "MANUAL_REVIEW_REQUIRED") : "ACCOUNT_INVALID"),
          exceptionType:   verified ? (holder.exceptionType ?? null) : null,
          manualReview:    !!(verified && holder.source !== BANK_HOLDER_SOURCE.PROVIDER_NAME_MATCH),
        },
      },
    });

    await session.commitTransaction();
    return {
      success: verified,
      result: { ...result, status, remarks },
      kyc,
      holderCheck: check,
      reviewRequired: result.success && !verified,
    };
  } catch (err) {
    await session.abortTransaction();
    throw err;
  } finally {
    session.endSession();
  }
};

/**
 * ─── AADHAAR OTP (2-step, Cashfree only) — Phase 7A ────────────────
 * Deliberately SEPARATE from verifyAadhaar() above (the existing
 * admin-only manual last-4-digit check, which stays completely
 * untouched and remains the admin's own emergency manual-override
 * tool). An OTP exchange needs a fundamentally different call shape
 * (full Aadhaar number + a pending ref/OTP round-trip) that cannot be
 * retrofitted onto verifyAadhaar()'s {last4} signature without risking
 * that existing admin path. No Surepass equivalent exists in this
 * codebase for Aadhaar, so there is no fallback chain here — only
 * Cashfree, or a clear "not available" result that leaves the
 * applicant free to fall back to the existing manual-admin-review path
 * (same non-blocking philosophy as every other verification step).
 *
 * Phase 2B — the pending session (Cashfree's own refId/verificationId,
 * plus a small lifecycle status) now lives on the KYC document itself,
 * under kyc.aadhaar.* (see KYC.js's own header for why: a LATER,
 * separate self-serve call — Face Match/Liveness — needs to read
 * verificationId, and this document is already loaded by every one of
 * those calls, unlike a Redis key scoped to this one flow). This
 * replaces the previous Redis-based session store; no business rule
 * changed — a caller still cannot verify without first initiating, and
 * a session is still single-use (sessionStatus leaves "OTP_SENT"
 * permanently on the first verify attempt, success or failure).
 */
export const initiateAadhaarOTP = async ({ kyc, aadhaarNumber, requestId, actorId, actorRole }) => {
  const result = await initiateAadhaarOTPCashfree({ aadhaarNumber });

  if (result.success) {
    const session = await mongoose.startSession();
    try {
      session.startTransaction();

      // Masked/encrypted value stored now (at generate time, since this
      // is when the raw number is available) — same "store what the
      // applicant entered, independent of eventual verification outcome"
      // precedent verifyPAN() already established for identity.pan.
      const maskedAadh = maskAadhaar(aadhaarNumber);
      kyc.identity.aadhaar.maskedNumber    = maskedAadh;
      kyc.identity.aadhaar.encryptedNumber = encrypt(aadhaarNumber);

      kyc.aadhaar.refId          = result.data?.refId ?? result.providerRef ?? null;
      kyc.aadhaar.verificationId = result.data?.verificationId ?? kyc.aadhaar.refId;
      kyc.aadhaar.sessionStatus  = "OTP_SENT";
      kyc.aadhaar.otpGeneratedAt = new Date();

      await kyc.save({ session });
      await session.commitTransaction();
    } catch (err) {
      await session.abortTransaction();
      throw err;
    } finally {
      session.endSession();
    }
  }

  // Initiation is deliberately NOT logged to VerificationLog — unchanged
  // from before (no KYC verification-outcome state changes yet; only
  // the eventual verify outcome below is audit-worthy).
  return { success: result.success, result };
};

export const verifyAadhaarOTP = async ({ kyc, refId, otp, requestId, actorId, actorRole, actorIsAdmin = false }) => {
  const session = await mongoose.startSession();
  try {
    session.startTransaction();

    const result = await verifyAadhaarOTPCashfree({ refId, otp });

    kyc.verification.aadhaar.status             = result.status;
    kyc.verification.aadhaar.verified           = result.success;
    kyc.verification.aadhaar.verifiedAt         = result.success ? new Date() : null;
    kyc.verification.aadhaar.verifiedBy         = actorIsAdmin ? actorId : null;
    kyc.verification.aadhaar.verificationSource = result.source;
    kyc.verification.aadhaar.remarks            = result.remarks;

    // Session finalized either way — single-use, matches the previous
    // Redis-delete-after-one-attempt behavior exactly.
    kyc.aadhaar.sessionStatus = result.success ? "VERIFIED" : "FAILED";

    kyc.verificationLevel = calcLevel(kyc.verification);
    kyc.status            = calcKYCStatus(kyc.verificationLevel, kyc.status);

    await kyc.save({ session });

    await log(session, {
      kycId: kyc._id, ownerId: kyc.ownerId,
      action: result.success ? VERIFICATION_ACTION.AADHAAR_VERIFIED : VERIFICATION_ACTION.DOCUMENT_REJECTED,
      source: result.source,
      triggeredBy: actorId, triggeredByRole: actorRole,
      field: "aadhaar", newValue: kyc.identity.aadhaar.maskedNumber,
      success: result.success, requestId, remarks: result.remarks,
      providerRef: result.providerRef ?? null,
    });

    await session.commitTransaction();
    return { success: result.success, result, kyc };
  } catch (err) {
    await session.abortTransaction();
    throw err;
  } finally {
    session.endSession();
  }
};

/**
 * ─── FACE MATCH — Phase 7A (Cashfree only, new capability) ─────────
 * Phase 2C — confirmed via live audit that Cashfree's real /face-match
 * requires the verification_id from the existing Aadhaar OTP session
 * (kyc.aadhaar.verificationId, Phase 2B), not two arbitrary image URLs.
 * The precondition check (verificationId present) lives in the caller
 * (fieldAgentKyc.service.js::verifyFieldAgentFaceMatch) — this function
 * assumes it has already been validated, matching the existing
 * convention where ownership/editability guards live in that wrapper,
 * not here.
 */
export const verifyFaceMatch = async ({ kyc, selfieUrl, requestId, actorId, actorRole, actorIsAdmin = false }) => {
  const session = await mongoose.startSession();
  try {
    session.startTransaction();

    const result = await verifyFaceMatchCashfree({ verificationId: kyc.aadhaar.verificationId, selfieUrl });

    kyc.verification.face.status             = result.status;
    kyc.verification.face.verified           = result.success;
    kyc.verification.face.verifiedAt         = result.success ? new Date() : null;
    kyc.verification.face.verifiedBy         = actorIsAdmin ? actorId : null;
    kyc.verification.face.verificationSource = result.source;
    kyc.verification.face.remarks            = result.remarks;

    kyc.verificationLevel = calcLevel(kyc.verification);
    kyc.status            = calcKYCStatus(kyc.verificationLevel, kyc.status);

    await kyc.save({ session });

    await log(session, {
      kycId: kyc._id, ownerId: kyc.ownerId,
      action: result.success ? VERIFICATION_ACTION.FACE_VERIFIED : VERIFICATION_ACTION.DOCUMENT_REJECTED,
      source: result.source,
      triggeredBy: actorId, triggeredByRole: actorRole,
      field: "face", newValue: null,
      success: result.success, requestId, remarks: result.remarks,
      providerRef: result.providerRef ?? null,
    });

    await session.commitTransaction();
    return { success: result.success, result, kyc };
  } catch (err) {
    await session.abortTransaction();
    throw err;
  } finally {
    session.endSession();
  }
};

/**
 * ─── LIVENESS — Phase 7A (Cashfree only, new capability) ───────────
 * Phase 2D — confirmed via live audit that Cashfree's real
 * /face-liveness requires the verification_id from the existing
 * Aadhaar OTP session (kyc.aadhaar.verificationId, Phase 2B), same as
 * Face Match. The precondition check (verificationId present) lives in
 * the caller (fieldAgentKyc.service.js::verifyFieldAgentLiveness) —
 * this function assumes it has already been validated.
 */
export const verifyLiveness = async ({ kyc, selfieUrl, requestId, actorId, actorRole, actorIsAdmin = false }) => {
  const session = await mongoose.startSession();
  try {
    session.startTransaction();

    const result = await verifyLivenessCashfree({ verificationId: kyc.aadhaar.verificationId, selfieUrl });

    kyc.verification.liveness.status             = result.status;
    kyc.verification.liveness.verified           = result.success;
    kyc.verification.liveness.verifiedAt         = result.success ? new Date() : null;
    kyc.verification.liveness.verifiedBy         = actorIsAdmin ? actorId : null;
    kyc.verification.liveness.verificationSource = result.source;
    kyc.verification.liveness.remarks            = result.remarks;

    // Deliberately NOT fed into calcLevel()/calcKYCStatus() — that
    // shared function also serves the Owner flow, which has no
    // liveness concept. Field Agent's own mandatory checklist
    // (fieldAgentKyc.service.js) reads kyc.verification.liveness.verified
    // directly instead.
    await kyc.save({ session });

    await log(session, {
      kycId: kyc._id, ownerId: kyc.ownerId,
      action: result.success ? VERIFICATION_ACTION.LIVENESS_VERIFIED : VERIFICATION_ACTION.DOCUMENT_REJECTED,
      source: result.source,
      triggeredBy: actorId, triggeredByRole: actorRole,
      field: "liveness", newValue: null,
      success: result.success, requestId, remarks: result.remarks,
      providerRef: result.providerRef ?? null,
    });

    await session.commitTransaction();
    return { success: result.success, result, kyc };
  } catch (err) {
    await session.abortTransaction();
    throw err;
  } finally {
    session.endSession();
  }
};

/**
 * ─── GST (optional) — Phase 7A (Cashfree only, new capability) ─────
 * Never touches verificationLevel/status — GST is explicitly optional
 * and must never gate progression for any applicant type.
 *
 * Audit fix — no `verification.gst` sub-document exists on KYC.js (see
 * that file's own header for why: GST never gates anything, so its
 * outcome doesn't need a fast in-memory-checkable stored field — it is
 * read back from this call's own VerificationLog row instead, on
 * demand, by fieldAgentKyc.controller.js's DTO). Only the pre-existing
 * identity.gst.{maskedNumber,encryptedNumber} value fields are written
 * here now; the VerificationLog entry below is the sole record of
 * whether this specific attempt succeeded.
 */
export const verifyGST = async ({ kyc, gstNumber, requestId, actorId, actorRole }) => {
  const session = await mongoose.startSession();
  try {
    session.startTransaction();

    const result = await verifyGSTCashfree({ gstNumber });
    const maskedGST = maskGST(gstNumber);

    kyc.identity.gst.maskedNumber    = maskedGST;
    kyc.identity.gst.encryptedNumber = encrypt(gstNumber);

    await kyc.save({ session });

    await log(session, {
      kycId: kyc._id, ownerId: kyc.ownerId,
      action: result.success ? VERIFICATION_ACTION.GST_VERIFIED : VERIFICATION_ACTION.DOCUMENT_REJECTED,
      source: result.source,
      triggeredBy: actorId, triggeredByRole: actorRole,
      field: "gst", newValue: maskedGST,
      success: result.success, requestId, remarks: result.remarks,
      providerRef: result.providerRef ?? null,
    });

    await session.commitTransaction();
    return { success: result.success, result, kyc };
  } catch (err) {
    await session.abortTransaction();
    throw err;
  } finally {
    session.endSession();
  }
};