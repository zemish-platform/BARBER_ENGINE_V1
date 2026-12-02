/**
 * BARBER ENGINE V1
 * backend/modules/kyc/controllers/ownerKyc.controller.js
 * Owner-Facing KYC Controller — Phase 6C
 */

import { Errors, successResponse } from "../../../utils/response.js";
import { kycDocumentStorageState } from "../services/kycDocumentStorage.service.js";
import { applicantHolderStatus } from "../services/bankHolderName.service.js";
import { getOrCreateKYC } from "../services/kyc.service.js";
import { openReuploadRequests } from "../services/kycReupload.service.js";
import { KYC_STATUS } from "../constants/kyc.constants.js";
import {
    attachDocument,
    submitBank,
    submitIdentity,
    submitKYC,
    verifyOwnerAadhaarComplete,
    verifyOwnerAadhaarInitiate,
    verifyOwnerBank,
    verifyOwnerFaceMatch,
    verifyOwnerLiveness,
    verifyOwnerPAN,
} from "../services/ownerKyc.service.js";
import {
    validateBank,
    validateDocumentKey,
    validateIdentity,
} from "../validators/ownerKyc.validator.js";

// ─── Helper — map service-thrown errors to the right HTTP response ──
// Services throw plain Error objects with an optional `.status` (400
// for validation/state errors). This keeps the service layer framework
// agnostic while controllers stay consistent with the rest of the app's
// Errors.* + next(err) convention.
const forwardServiceError = (err, next) => {
  if (err.status === 400) return next(Errors.badRequest(err.message));
  if (err.status === 403) return next(Errors.forbidden(err.message));
  return next(err);
};

// ─── Document fields we link on the KYC record ─────────────
// Mirrors OWNER_DOCUMENT_KEY_MAP's keys (minus "other", which is a
// free-form array not part of the fixed checklist).
const DOCUMENT_FIELDS = [
  "panCard", "aadhaarFront", "aadhaarBack",
  "cancelledCheque", "gstCertificate", "selfie", "livenessVideo",
];

// ─── Minimal owner-safe DTO ────────────────────────────────
// Owner should see their own submission progress, masked values, and
// document statuses — but NOT internal admin-only fields like
// risk.score, risk.flags, or review.assignedTo/notes (those are for
// admin eyes only, same separation of concerns as the rest of the app).
//
// ✅ v1.1 — now populates each document ref so the response includes
// version / status / rejectedReason / uploadedAt, not just a boolean.
// Previously the mobile app had no way to show "v1 • 27 Jun 2026" or a
// rejection reason per document — this was a real gap found while
// building the KYC screen UI, fixed here additively (no existing
// field removed or renamed).
const reuploadState = (kyc) => {
  const open = openReuploadRequests(kyc).map((r) => ({
    documentKey: r.documentKey,
    reason:      r.reason ?? null,
    requestedAt: r.requestedAt ?? null,
  }));
  const required = kyc.status === KYC_STATUS.REVERIFY_REQUIRED;
  return {
    required,
    pendingDocuments: [...new Set(open.map((r) => r.documentKey))],
    requests:         open,
    canResubmit:      required && open.length === 0,
  };
};

const toOwnerKYCDTO = async (kyc) => {
  await kyc.populate(
    DOCUMENT_FIELDS.map((field) => ({
      path:   `documents.${field}`,
      select: "version status rejectedReason originalUrl storage createdAt",
    }))
  );

  return {
    id:                kyc._id,
    status:            kyc.status,
    verificationLevel: kyc.verificationLevel,

    identity: {
      pan:     { maskedNumber: kyc.identity?.pan?.maskedNumber ?? null,     verified: kyc.verification?.pan?.verified ?? false },
      aadhaar: { maskedNumber: kyc.identity?.aadhaar?.maskedNumber ?? null, verified: kyc.verification?.aadhaar?.verified ?? false },
      gst:     { maskedNumber: kyc.identity?.gst?.maskedNumber ?? null },
    },

    // KYC Phase 1 — every payout component, so the app can show exactly
    // what is still needed (verified + how, never any raw value).
    verification: Object.fromEntries(
      ["pan", "aadhaar", "bank", "face", "liveness"].map((f) => [f, {
        verified: kyc.verification?.[f]?.verified === true,
        status:   kyc.verification?.[f]?.status ?? "NOT_SUBMITTED",
        source:   kyc.verification?.[f]?.verificationSource ?? null,
      }])
    ),

    bank: {
      accountHolder: kyc.bank?.accountHolder ?? null,
      maskedAccount: kyc.bank?.maskedAccount ?? null,
      ifsc:          kyc.bank?.ifsc ?? null,
      bankName:      kyc.bank?.bankName ?? null,
      verified:      kyc.verification?.bank?.verified ?? false,
      // KYC Phase 6 — holder-name state (safe: status, the verified payout
      // name once verified, the check result — never the bank's name for
      // an unconfirmed match, an account number or a URL).
      ...applicantHolderStatus(kyc),
    },

    documents: Object.fromEntries(
      DOCUMENT_FIELDS.map((key) => {
        const doc = kyc.documents?.[key];
        if (!doc) return [key, { uploaded: false }];
        return [key, {
          uploaded:      true,
          documentId:    doc._id,
          version:       doc.version ?? 1,
          status:        doc.status ?? "UPLOADED",
          rejectedReason: doc.rejectedReason ?? null,
          storage:       kycDocumentStorageState(doc), // never a URL (KYC Phase 1)
          uploadedAt:    doc.createdAt ?? null,
        }];
      })
    ),

    // KYC Phase 5 — what the admin asked to be re-uploaded, so the app
    // can highlight it and know when "Resubmit" is allowed.
    reupload: reuploadState(kyc),

    rejectReason: kyc.review?.rejectReason ?? null,
    submittedAt:  kyc.submittedAt ?? null,
    approvedAt:   kyc.approvedAt ?? null,
    rejectedAt:   kyc.rejectedAt ?? null,
  };
};

/**
 * GET /api/salon/kyc
 * Lazy-creates a DRAFT KYC record if the owner doesn't have one yet.
 */
export const getMyKYC = async (req, res, next) => {
  try {
    const ownerId = req.user._id;
    const kyc = await getOrCreateKYC(ownerId);
    return successResponse(res, {
      message: "KYC status fetched",
      data: await toOwnerKYCDTO(kyc),
    });
  } catch (err) { next(err); }
};

/**
 * POST /api/salon/kyc/identity
 */
export const submitIdentityHandler = async (req, res, next) => {
  try {
    const ownerId = req.user._id;
    const errors = validateIdentity(req.body);
    if (errors.length) return next(Errors.badRequest(errors.join(", ")));

    const kyc = await getOrCreateKYC(ownerId);

    const updated = await submitIdentity({
      kyc,
      panNumber:     req.body.panNumber?.trim().toUpperCase() || null,
      nameOnPAN:     req.body.nameOnPAN?.trim() || null,
      aadhaarNumber: req.body.aadhaarNumber?.trim() || null,
      gstNumber:     req.body.gstNumber?.trim().toUpperCase() || null,
      requestId:     req.requestId ?? null,
    });

    return successResponse(res, {
      message: "Identity details submitted",
      data: await toOwnerKYCDTO(updated),
    });
  } catch (err) { forwardServiceError(err, next); }
};

/**
 * POST /api/salon/kyc/bank
 */
export const submitBankHandler = async (req, res, next) => {
  try {
    const ownerId = req.user._id;
    const errors = validateBank(req.body);
    if (errors.length) return next(Errors.badRequest(errors.join(", ")));

    const kyc = await getOrCreateKYC(ownerId);

    const updated = await submitBank({
      kyc,
      accountHolder: req.body.accountHolder.trim(),
      accountNumber: req.body.accountNumber.trim(),
      ifsc:          req.body.ifsc.trim().toUpperCase(),
      bankName:      req.body.bankName.trim(),
      requestId:     req.requestId ?? null,
    });

    return successResponse(res, {
      message: "Bank details submitted",
      data: await toOwnerKYCDTO(updated),
    });
  } catch (err) { forwardServiceError(err, next); }
};

/**
 * POST /api/salon/kyc/documents/:documentType
 *
 * IMPORTANT: the actual multer + Cloudinary upload happens in the route
 * file (mirroring the exact inline pattern already used in
 * routes/user.routes.js for profile photo upload) — by the time this
 * handler runs, req.kycDocumentStorage (private ref), req.file.mimetype/size/buffer are
 * already set. This handler only persists the KYCDocument + KYC link.
 */
export const uploadDocumentHandler = async (req, res, next) => {
  try {
    const ownerId = req.user._id;
    const documentKey = req.params.documentType;

    const errors = validateDocumentKey(documentKey);
    if (errors.length) return next(Errors.badRequest(errors.join(", ")));

    if (!req.kycDocumentStorage?.publicId) {
      return next(Errors.badRequest("Document upload failed — no stored file reference"));
    }

    const kyc = await getOrCreateKYC(ownerId);

    const { document } = await attachDocument({
      kyc,
      documentKey,
      storage:       req.kycDocumentStorage,
      mimeType:      req.file?.mimetype ?? null,
      sizeBytes:     req.file?.size ?? 0,
      fileBuffer:    req.file?.buffer ?? null,
      requestId:     req.requestId ?? null,
    });

    return successResponse(res, {
      message: "Document uploaded successfully",
      data: {
        documentType: documentKey,
        documentId:   document._id,
        version:      document.version,
        storage:      "PRIVATE",
        status:       document.status,
      },
    });
  } catch (err) { forwardServiceError(err, next); }
};

/**
 * POST /api/salon/kyc/submit
 * DRAFT/REJECTED → PENDING (gated on completeness — see ownerKyc.service.js)
 */
export const submitKYCHandler = async (req, res, next) => {
  try {
    const ownerId = req.user._id;
    const kyc = await getOrCreateKYC(ownerId);

    const updated = await submitKYC({ kyc, requestId: req.requestId ?? null });

    return successResponse(res, {
      message: "KYC submitted for review",
      data: await toOwnerKYCDTO(updated),
    });
  } catch (err) { forwardServiceError(err, next); }
};
// ═════════════════════════════════════════════════════════════════════
// KYC Phase 1 — owner self-serve automated verification (Cashfree)
// Same request/response shape as the Field Agent endpoints. A failed or
// unavailable automatic check never blocks Manual KYC.
// ═════════════════════════════════════════════════════════════════════
const verifyResponse = (res, { success, result, unavailable }, okMsg, failMsg, extra = {}) =>
  successResponse(res, {
    message: success ? okMsg : failMsg,
    data: { success, unavailable: !!unavailable, source: result?.source ?? null, remarks: result?.remarks ?? null, ...extra },
  });

/** POST /api/salon/kyc/verify/pan */
export const verifyOwnerPANHandler = async (req, res, next) => {
  try {
    const kyc = await getOrCreateKYC(req.user._id);
    const outcome = await verifyOwnerPAN({ kyc, userId: req.user._id, panNumber: req.body.panNumber, nameOnPAN: req.body.nameOnPAN || null, requestId: req.requestId ?? null });
    return verifyResponse(res, outcome, "PAN verified successfully", "Automatic PAN verification did not succeed — you can continue with Manual KYC");
  } catch (err) { forwardServiceError(err, next); }
};

/** POST /api/salon/kyc/aadhaar/initiate */
export const verifyOwnerAadhaarInitiateHandler = async (req, res, next) => {
  try {
    const kyc = await getOrCreateKYC(req.user._id);
    const outcome = await verifyOwnerAadhaarInitiate({ kyc, userId: req.user._id, aadhaarNumber: req.body.aadhaarNumber, requestId: req.requestId ?? null });
    return verifyResponse(res, outcome, "OTP sent to your Aadhaar-linked mobile number", "Could not send Aadhaar OTP — you can continue with Manual KYC");
  } catch (err) { forwardServiceError(err, next); }
};

/** POST /api/salon/kyc/aadhaar/verify */
export const verifyOwnerAadhaarCompleteHandler = async (req, res, next) => {
  try {
    const kyc = await getOrCreateKYC(req.user._id);
    const outcome = await verifyOwnerAadhaarComplete({ kyc, userId: req.user._id, otp: req.body.otp, requestId: req.requestId ?? null });
    return verifyResponse(res, outcome, "Aadhaar verified successfully", "Aadhaar OTP verification failed — you can continue with Manual KYC");
  } catch (err) { forwardServiceError(err, next); }
};

/** POST /api/salon/kyc/verify/bank */
export const verifyOwnerBankHandler = async (req, res, next) => {
  try {
    const kyc = await getOrCreateKYC(req.user._id);
    const outcome = await verifyOwnerBank({
      kyc, userId: req.user._id,
      accountHolder: req.body.accountHolder, accountNumber: req.body.accountNumber,
      ifsc: req.body.ifsc, bankName: req.body.bankName, requestId: req.requestId ?? null,
    });
    return verifyResponse(res, outcome, "Bank account verified successfully", "Automatic bank verification did not succeed — you can continue with Manual KYC");
  } catch (err) { forwardServiceError(err, next); }
};

/** POST /api/salon/kyc/verify/face */
export const verifyOwnerFaceMatchHandler = async (req, res, next) => {
  try {
    const kyc = await getOrCreateKYC(req.user._id);
    const outcome = await verifyOwnerFaceMatch({ kyc, userId: req.user._id, requestId: req.requestId ?? null });
    return verifyResponse(res, outcome, "Face match successful", "Face match did not succeed — you can continue with Manual KYC");
  } catch (err) { forwardServiceError(err, next); }
};

/** POST /api/salon/kyc/verify/liveness */
export const verifyOwnerLivenessHandler = async (req, res, next) => {
  try {
    const kyc = await getOrCreateKYC(req.user._id);
    const outcome = await verifyOwnerLiveness({ kyc, userId: req.user._id, requestId: req.requestId ?? null });
    return verifyResponse(res, outcome, "Liveness check passed", "Liveness check did not succeed — you can continue with Manual KYC");
  } catch (err) { forwardServiceError(err, next); }
};
