/**
 * BARBER ENGINE V1
 * backend/modules/kyc/services/ownerKyc.service.js
 * Owner-Facing KYC Submission Service — Phase 6C
 *
 * Mirrors the transaction + audit-log pattern already used in
 * kyc.service.js (admin side). The controller never talks to the
 * KYC/KYCDocument/VerificationLog models directly — only this service
 * (and kyc.service.js's getOrCreateKYC) does, exactly like the admin
 * module's existing layering (Controller → Service → Model).
 */

import crypto from "crypto";
import mongoose from "mongoose";
import {
    APPLICANT_TYPE,
    KYC_STATUS,
    OWNER_DOCUMENT_KEY_MAP,
    REQUIRED_DOCUMENT_KEYS,
    VERIFICATION_ACTION,
    VERIFICATION_STATUS,
} from "../constants/kyc.constants.js";
import KYCDocument from "../models/KYCDocument.js";
import VerificationLog from "../models/VerificationLog.js";
import { encrypt } from "./encryption.service.js";
import { bankChangeMeta, compareBankSubmission, invalidateBankVerification, retireChequeAfterAccountChange } from "./bankAccountChange.service.js";
import { maskAadhaar, maskAccount, maskGST, maskPAN } from "./masking.service.js";
import { providerReadableKycDocumentUrl } from "./kycDocumentStorage.service.js";
import { approveKYC } from "./kyc.service.js";
import {
  assertNoOpenReuploads,
  fulfillReuploadRequests,
  resubmissionStatus,
  reuploadBlocksAutoApproval,
} from "./kycReupload.service.js";
import {
    initiateAadhaarOTP,
    verifyAadhaarOTP,
    verifyBank,
    verifyFaceMatch,
    verifyLiveness,
    verifyPAN,
} from "./verification.service.js";
import { evaluateRequiredVerifications } from "../../payout/services/payoutKycResolver.service.js";

// ─── Log Helper — same shape as kyc.service.js's internal log() ──
const log = async (session, { kycId, ownerId, action, triggeredBy, field, requestId, remarks, metadata }) => {
  await VerificationLog.create([{
    kycId, ownerId, action,
    triggeredBy:     triggeredBy ?? null,
    triggeredByRole: "OWNER",
    field:           field   ?? null,
    requestId:       requestId ?? null,
    remarks:         remarks  ?? null,
    metadata:        metadata ?? null,
    success: true,
  }], { session });
};

// ─── Editable Guard (Lock Rule from the approved Business Review) ──
// Owner can only edit identity/bank/documents while DRAFT or REJECTED.
// Everything from PENDING onward is read-only to the owner — matches
// the admin's existing review workflow exactly.
export const assertKYCEditable = (kyc) => {
  const EDITABLE = [KYC_STATUS.DRAFT, KYC_STATUS.REJECTED];
  if (!EDITABLE.includes(kyc.status)) {
    const err = new Error(`KYC cannot be edited while status is ${kyc.status}`);
    err.status = 400;
    throw err;
  }
};

/**
 * ─── SUBMIT IDENTITY (PAN / Aadhaar / GST) ──────────────────
 * Stores ONLY masked + AES-encrypted values — never plaintext,
 * matching the hard security rule from the approved plan.
 */
export const submitIdentity = async ({ kyc, panNumber, nameOnPAN, aadhaarNumber, gstNumber, requestId }) => {
  assertKYCEditable(kyc);

  // ✅ Optimization — skip the transaction entirely if nothing identity-
  // related was actually provided (e.g. owner sends only nameOnPAN with
  // no panNumber/aadhaarNumber/gstNumber). Avoids an unnecessary write +
  // audit log entry. Note: the controller-level validator already
  // requires at least one of pan/aadhaar/gst to be present, so this is
  // a defensive second check, not the primary guard.
  const changed = !!(panNumber?.trim() || aadhaarNumber?.trim() || gstNumber?.trim());
  if (!changed) return kyc;

  const session = await mongoose.startSession();
  try {
    session.startTransaction();

    if (panNumber) {
      kyc.identity.pan.encryptedNumber = encrypt(panNumber);
      kyc.identity.pan.maskedNumber    = maskPAN(panNumber);
    }
    if (aadhaarNumber) {
      kyc.identity.aadhaar.encryptedNumber = encrypt(aadhaarNumber);
      kyc.identity.aadhaar.maskedNumber    = maskAadhaar(aadhaarNumber);
    }
    if (gstNumber) {
      // GST is not classified as sensitive PII the way PAN/Aadhaar are
      // (it's a public business registration number), but we still
      // encrypt+mask for consistency with the rest of the identity block.
      kyc.identity.gst.encryptedNumber = encrypt(gstNumber);
      kyc.identity.gst.maskedNumber    = maskGST(gstNumber);
    }

    await kyc.save({ session });

    await log(session, {
      kycId: kyc._id, ownerId: kyc.ownerId,
      action: VERIFICATION_ACTION.IDENTITY_SUBMITTED,
      triggeredBy: kyc.ownerId,
      requestId,
      remarks: "Owner submitted identity details",
      metadata: {
        panSubmitted:     !!panNumber,
        aadhaarSubmitted: !!aadhaarNumber,
        gstSubmitted:     !!gstNumber,
        // nameOnPAN isn't written onto the KYC record itself — it's
        // reserved for the admin-side PAN verification call (mirrors
        // adminKyc.controller.js's verifyPANHandler, which accepts the
        // same field and forwards it to the Surepass/manual provider
        // for name-match checking). Captured here in the audit trail so
        // it isn't silently dropped before that step runs.
        nameOnPAN: nameOnPAN || null,
      },
    });

    await session.commitTransaction();
    return kyc;
  } catch (err) {
    await session.abortTransaction();
    throw err;
  } finally {
    session.endSession();
  }
};

/**
 * ─── SUBMIT BANK DETAILS ─────────────────────────────────────
 */
export const submitBank = async ({ kyc, accountHolder, accountNumber, ifsc, bankName, requestId }) => {
  assertKYCEditable(kyc);

  const session = await mongoose.startSession();
  try {
    session.startTransaction();

    // KYC Phase 6 — re-sending the SAME account / IFSC / name keeps a
    // valid bank verification (e.g. the Owner app's "Continue" after a
    // successful instant check). A genuinely different account, IFSC or
    // submitted name is a NEW, unverified account: clear the bank
    // verification, penny drop, verified holder (payout beneficiary) and
    // provider name check together (bankAccountChange.service.js). The
    // previous result stays in VerificationLog history.
    const change = compareBankSubmission(kyc.bank, { accountNumber, ifsc, accountHolder });
    const hadPreviousAccount = !!kyc.bank?.encryptedAccount;
    kyc.bank.bankName = bankName;
    if (change.identityChanged) {
      kyc.bank.accountHolder    = accountHolder;
      kyc.bank.encryptedAccount = encrypt(accountNumber);
      kyc.bank.maskedAccount    = maskAccount(accountNumber);
      kyc.bank.ifsc             = ifsc;
      invalidateBankVerification(kyc);
      // Bank-change policy — the cheque on file proves the OLD account.
      await retireChequeAfterAccountChange({ kyc, change, hadPreviousAccount, session, triggeredBy: kyc.ownerId, triggeredByRole: "OWNER", requestId });
    }

    await kyc.save({ session });

    await log(session, {
      kycId: kyc._id, ownerId: kyc.ownerId,
      action: VERIFICATION_ACTION.BANK_SUBMITTED,
      triggeredBy: kyc.ownerId,
      requestId,
      remarks: change.identityChanged
        ? "Owner submitted bank details"
        : "Owner re-submitted the same bank details — existing verification kept",
      metadata: bankChangeMeta(change, kyc.bank.maskedAccount),
    });

    await session.commitTransaction();
    return kyc;
  } catch (err) {
    await session.abortTransaction();
    throw err;
  } finally {
    session.endSession();
  }
};

/**
 * ─── ATTACH DOCUMENT (after Cloudinary upload) ───────────────
 * Always creates a NEW version — never overwrites. Matches the
 * versioning design already built into the KYCDocument model.
 *
 * `documentKey` is the camelCase key (e.g. "panCard") — mapped to the
 * DOCUMENT_TYPE enum via OWNER_DOCUMENT_KEY_MAP (single source of truth,
 * shared with admin's reupload validator).
 */
// KYC Phase 1 (Phase 3) — documents are versioned and every manual
// decision cites exact document ids, so a NEW upload can never alter
// evidence already used. Uploads are therefore allowed in every status
// except VERIFIED (re-upload after an admin request — REVERIFY_REQUIRED —
// and the selfie / liveness video needed mid-way through automated
// verification were impossible before). Identity / bank edits keep the
// stricter assertKYCEditable rule.
export const assertDocumentUploadAllowed = (kyc) => {
  if (kyc.status === KYC_STATUS.VERIFIED) {
    const err = new Error("KYC is already verified — documents can no longer be changed");
    err.status = 400;
    throw err;
  }
};

export const attachDocument = async ({ kyc, documentKey, storage, mimeType, sizeBytes, fileBuffer, requestId }) => {
  assertDocumentUploadAllowed(kyc);

  const documentType = OWNER_DOCUMENT_KEY_MAP[documentKey];
  if (!documentType) {
    const err = new Error(`Unknown document key: ${documentKey}`);
    err.status = 400;
    throw err;
  }

  if (!storage?.publicId) {
    const err = new Error("Document upload failed — no stored file reference");
    err.status = 400;
    throw err;
  }

  const session = await mongoose.startSession();
  try {
    session.startTransaction();

    const previousDocId = kyc.documents?.[documentKey] ?? null;
    const previousDoc    = previousDocId
      ? await KYCDocument.findById(previousDocId).session(session)
      : null;

    const sha256Hash = fileBuffer
      ? crypto.createHash("sha256").update(fileBuffer).digest("hex")
      : null;

    const [newDoc] = await KYCDocument.create([{
      ownerId:          kyc.ownerId,
      kycId:            kyc._id,
      documentType,
      originalUrl:      null,    // KYC Phase 1 — private storage, no URL kept
      storage,
      mimeType:         mimeType ?? null,
      sizeBytes:        sizeBytes ?? 0,
      sha256Hash,
      status:           "UPLOADED",
      version:          previousDoc ? previousDoc.version + 1 : 1,
      isCurrentVersion: true,
      uploadedBy:       kyc.ownerId,
    }], { session });

    if (previousDoc) {
      previousDoc.isCurrentVersion = false;
      previousDoc.replacedBy       = newDoc._id;
      previousDoc.replacedAt       = new Date();
      await previousDoc.save({ session });
    }

    kyc.documents[documentKey] = newDoc._id;
    // KYC Phase 5 — an upload answers any open admin re-upload request
    // for this document (the request itself stays in history).
    const answeredRequests = fulfillReuploadRequests(kyc, documentKey, newDoc._id);
    await kyc.save({ session });

    await log(session, {
      kycId: kyc._id, ownerId: kyc.ownerId,
      action: VERIFICATION_ACTION.DOCUMENT_UPLOADED,
      triggeredBy: kyc.ownerId,
      field: documentKey,
      requestId,
      remarks: answeredRequests
        ? `Requested re-upload received: ${documentKey} (v${newDoc.version})`
        : `Document uploaded: ${documentKey} (v${newDoc.version})`,
      metadata: {
        documentId: newDoc._id, version: newDoc.version,
        replacesDocumentId: previousDoc?._id ?? null,
        reuploadRequestAnswered: answeredRequests > 0,
      },
    });

    await session.commitTransaction();
    return { kyc, document: newDoc };
  } catch (err) {
    await session.abortTransaction();
    throw err;
  } finally {
    session.endSession();
  }
};

/**
 * ─── SUBMIT KYC (DRAFT/REJECTED → PENDING) ───────────────────
 * Gated on completeness — all REQUIRED_DOCUMENT_KEYS must be present
 * and identity.pan + bank.ifsc must be filled in.
 */
export const submitKYC = async ({ kyc, requestId }) => {
  // KYC Phase 5 — after an admin re-upload request (REVERIFY_REQUIRED)
  // the owner resubmits once every requested document has a new
  // version. Identity / bank editing keeps the stricter rule.
  const isResubmission = kyc.status === KYC_STATUS.REVERIFY_REQUIRED;
  if (isResubmission) assertNoOpenReuploads(kyc, "resubmit your KYC");
  else assertKYCEditable(kyc);

  const missingDocs = REQUIRED_DOCUMENT_KEYS.filter(key => !kyc.documents?.[key]);
  const missingFields = [];
  if (!kyc.identity?.pan?.maskedNumber)     missingFields.push("identity.pan");
  if (!kyc.identity?.aadhaar?.maskedNumber) missingFields.push("identity.aadhaar");
  // ✅ Fix — bank completeness now checks all 3 fields together, not
  // just ifsc. Previously an owner could fill in only the IFSC code
  // (with no account number or holder name) and still pass this check.
  if (!kyc.bank?.accountHolder) missingFields.push("bank.accountHolder");
  if (!kyc.bank?.maskedAccount) missingFields.push("bank.maskedAccount");
  if (!kyc.bank?.ifsc)          missingFields.push("bank.ifsc");

  if (missingDocs.length || missingFields.length) {
    const err = new Error(
      `KYC incomplete. Missing documents: ${missingDocs.join(", ") || "none"}. ` +
      `Missing fields: ${missingFields.join(", ") || "none"}.`
    );
    err.status = 400;
    err.details = { missingDocs, missingFields };
    throw err;
  }

  const session = await mongoose.startSession();
  try {
    session.startTransaction();

    const answered = isResubmission
      ? (kyc.reuploadRequests ?? []).filter((r) => r.fulfilledAt && (!kyc.resubmittedAt || r.fulfilledAt > kyc.resubmittedAt)).map((r) => r.documentKey)
      : [];

    kyc.status      = isResubmission ? resubmissionStatus(kyc) : KYC_STATUS.PENDING;
    kyc.submittedAt = kyc.submittedAt || new Date();
    if (isResubmission) kyc.resubmittedAt = new Date();
    // Clear any previous rejection reason — this is a fresh submission
    kyc.review.rejectReason = null;

    await kyc.save({ session });

    await log(session, {
      kycId: kyc._id, ownerId: kyc.ownerId,
      action: VERIFICATION_ACTION.KYC_SUBMITTED,
      triggeredBy: kyc.ownerId,
      requestId,
      remarks: isResubmission
        ? `Owner resubmitted KYC after re-upload (${[...new Set(answered)].join(", ") || "documents"})`
        : "Owner submitted KYC for review",
      metadata: isResubmission ? { resubmission: true, reuploadedDocuments: [...new Set(answered)], status: kyc.status } : null,
    });

    await session.commitTransaction();
    return kyc;
  } catch (err) {
    await session.abortTransaction();
    throw err;
  } finally {
    session.endSession();
  }
};
// ═════════════════════════════════════════════════════════════════════
// KYC Phase 1 — SALON OWNER SELF-SERVE AUTOMATED VERIFICATION
// ═════════════════════════════════════════════════════════════════════
// The owner counterpart of the Field Agent self-serve flow
// (fieldAgentKyc.service.js): the SAME shared verification.service.js
// functions, writing to the SAME central KYC record. Only the actor
// attribution (OWNER, actorIsAdmin:false) differs. A self-serve call can
// never produce a MANUAL verification (verification.service refuses
// it), so every success here is a trusted provider result.

const assertOwnsOwnerKYC = (kyc, userId) => {
  const kycOwnerId = kyc.ownerId?._id?.toString() || kyc.ownerId?.toString();
  if (kycOwnerId !== userId.toString() || (kyc.applicantType ?? APPLICANT_TYPE.OWNER) !== APPLICANT_TYPE.OWNER) {
    const err = new Error("Not authorized to verify this KYC record");
    err.status = 403;
    throw err;
  }
};

// Same idea as the Field Agent auto-approval: once every component the
// central payout rule needs is genuinely verified by a provider, approve
// automatically (SYSTEM). approveKYC() re-checks the same shared rule.
export const attemptOwnerAutoApproval = async (kyc) => {
  if ((kyc.applicantType ?? APPLICANT_TYPE.OWNER) !== APPLICANT_TYPE.OWNER) return null;
  if (kyc.status === KYC_STATUS.VERIFIED) return null;
  if (reuploadBlocksAutoApproval(kyc)) return null; // KYC Phase 5 — admin asked for a re-upload
  if (evaluateRequiredVerifications(kyc).length > 0) return null;
  return approveKYC({
    kyc,
    adminId:    null,
    adminLevel: "SYSTEM",
    notes:      "Auto-verified — PAN, Aadhaar, Bank, Face Match and Liveness all passed automated verification",
    requestId:  null,
  });
};

const afterSuccess = async (outcome) => {
  if (outcome?.success) await attemptOwnerAutoApproval(outcome.kyc);
  return outcome;
};

export const verifyOwnerPAN = async ({ kyc, userId, panNumber, nameOnPAN, requestId }) => {
  assertOwnsOwnerKYC(kyc, userId);
  return afterSuccess(await verifyPAN({
    kyc, panNumber, nameOnPAN, requestId,
    actorId: userId, actorRole: "OWNER", actorIsAdmin: false,
  }));
};

export const verifyOwnerAadhaarInitiate = async ({ kyc, userId, aadhaarNumber, requestId }) => {
  assertOwnsOwnerKYC(kyc, userId);
  return initiateAadhaarOTP({ kyc, aadhaarNumber, requestId, actorId: userId, actorRole: "OWNER" });
};

export const verifyOwnerAadhaarComplete = async ({ kyc, userId, otp, requestId }) => {
  assertOwnsOwnerKYC(kyc, userId);
  // refId is recovered server-side, never trusted from the client; a
  // session is single-use (same guard as the Field Agent flow).
  if (kyc.aadhaar?.sessionStatus !== "OTP_SENT" || !kyc.aadhaar?.refId) {
    const err = new Error("No pending Aadhaar OTP request found, or it has expired — please generate a new OTP");
    err.status = 400;
    throw err;
  }
  return afterSuccess(await verifyAadhaarOTP({
    kyc, refId: kyc.aadhaar.refId, otp, requestId,
    actorId: userId, actorRole: "OWNER", actorIsAdmin: false,
  }));
};

export const verifyOwnerBank = async ({ kyc, userId, accountHolder, accountNumber, ifsc, bankName, requestId }) => {
  assertOwnsOwnerKYC(kyc, userId);
  return afterSuccess(await verifyBank({
    kyc, accountNumber, ifsc, bankName, accountHolder, requestId,
    actorId: userId, actorRole: "OWNER", actorIsAdmin: false,
  }));
};

// Face Match and Liveness both need the Aadhaar OTP session's
// verification_id and an uploaded selfie; the provider fetches the
// selfie through a short-lived signed URL (documents are private).
const selfieForProvider = async (kyc, purpose) => {
  if (!kyc.aadhaar?.verificationId) {
    const err = new Error("Complete Aadhaar verification first.");
    err.status = 400;
    throw err;
  }
  await kyc.populate({ path: "documents.selfie", select: "originalUrl storage" });
  const selfieUrl = providerReadableKycDocumentUrl(kyc.documents?.selfie);
  if (!selfieUrl) {
    const err = new Error(`Upload a selfie before requesting ${purpose}`);
    err.status = 400;
    throw err;
  }
  return selfieUrl;
};

export const verifyOwnerFaceMatch = async ({ kyc, userId, requestId }) => {
  assertOwnsOwnerKYC(kyc, userId);
  const selfieUrl = await selfieForProvider(kyc, "face match");
  return afterSuccess(await verifyFaceMatch({
    kyc, selfieUrl, requestId, actorId: userId, actorRole: "OWNER", actorIsAdmin: false,
  }));
};

export const verifyOwnerLiveness = async ({ kyc, userId, requestId }) => {
  assertOwnsOwnerKYC(kyc, userId);
  const selfieUrl = await selfieForProvider(kyc, "a liveness check");
  return afterSuccess(await verifyLiveness({
    kyc, selfieUrl, requestId, actorId: userId, actorRole: "OWNER", actorIsAdmin: false,
  }));
};
