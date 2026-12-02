/**
 * BARBER ENGINE V1
 * backend/modules/kyc/services/kycReupload.service.js
 *
 * KYC Phase 5 — admin "request re-upload" lifecycle, shared by the
 * Salon Owner and Field Agent flows (one central KYC record, one rule).
 *
 *   admin requests re-upload ── KYC → REVERIFY_REQUIRED, an open entry in
 *                                kyc.reuploadRequests, and any component
 *                                verification that cited the rejected
 *                                document as evidence is reset
 *   applicant uploads v2      ── the matching open request is fulfilled
 *                                (old version kept, replacedBy → v2)
 *   applicant resubmits       ── allowed only once EVERY open request is
 *                                fulfilled; KYC returns to the review queue
 *                                (PENDING, or PARTIALLY_VERIFIED when some
 *                                components are still verified)
 *
 * While a request is open the KYC cannot be approved and cannot drift
 * into another status through a verification step (see calcKYCStatus).
 * Nothing here deletes or rewrites history: documents keep every
 * version, and every step is written to the immutable VerificationLog by
 * the callers.
 */

import { AppError } from "../../../utils/response.js";
import { KYC_STATUS, VERIFICATION_STATUS } from "../constants/kyc.constants.js";

// Components whose verification can cite uploaded documents as evidence.
export const EVIDENCE_COMPONENTS = Object.freeze(["pan", "aadhaar", "bank", "face", "liveness"]);

const sameId = (a, b) => a != null && b != null && String(a) === String(b);

/** Re-upload requests the applicant has not answered yet. */
export const openReuploadRequests = (kyc) =>
  (kyc?.reuploadRequests ?? []).filter((r) => !r.fulfilledAt);

/** Document keys still waiting for a new upload (deduplicated, request order). */
export const pendingReuploadKeys = (kyc) =>
  [...new Set(openReuploadRequests(kyc).map((r) => r.documentKey))];

/**
 * Record an admin re-upload request on the KYC (in memory — the caller
 * saves inside its own transaction).
 */
export const addReuploadRequest = (kyc, { documentKey, reason, adminId, adminLevel, previousDocumentId }) => {
  if (!Array.isArray(kyc.reuploadRequests)) kyc.reuploadRequests = [];
  kyc.reuploadRequests.push({
    documentKey,
    reason,
    requestedBy:        adminId ?? null,
    requestedByRole:    adminLevel ?? null,
    requestedAt:        new Date(),
    previousDocumentId: previousDocumentId ?? null,
    fulfilledDocumentId: null,
    fulfilledAt:        null,
  });
};

/**
 * A new document version was uploaded: close every open request for that
 * key. Returns how many requests it fulfilled (0 = an ordinary upload).
 */
export const fulfillReuploadRequests = (kyc, documentKey, documentId) => {
  let fulfilled = 0;
  for (const r of kyc.reuploadRequests ?? []) {
    if (!r.fulfilledAt && r.documentKey === documentKey) {
      r.fulfilledAt         = new Date();
      r.fulfilledDocumentId = documentId;
      fulfilled += 1;
    }
  }
  return fulfilled;
};

/**
 * Reset every component verification that cited `documentId` as
 * evidence — that evidence is no longer trusted, so the verification
 * built on it must be redone against the replacement document.
 * Returns [{ field, previousStatus, previousSource, previousVerifiedBy }]
 * so the caller can write an audit entry per reset component.
 */
export const invalidateVerificationsCitingDocument = (kyc, documentId, reason) => {
  if (!documentId) return [];
  const reset = [];
  for (const field of EVIDENCE_COMPONENTS) {
    const v = kyc.verification?.[field];
    if (!v) continue;
    const cites = (v.evidenceDocumentIds ?? []).some((id) => sameId(id, documentId));
    if (!cites) continue;
    reset.push({
      field,
      previousStatus:     v.status ?? null,
      previousSource:     v.verificationSource ?? null,
      previousVerifiedBy: v.verifiedBy ?? null,
      previousVerifiedAt: v.verifiedAt ?? null,
    });
    v.verified   = false;
    v.status     = VERIFICATION_STATUS.PENDING;
    v.verifiedAt = null;
    v.remarks    = `Re-verification needed — evidence document re-upload requested: ${reason}`.slice(0, 500);
  }
  if (reset.length && typeof kyc.markModified === "function") kyc.markModified("verification");
  return reset;
};

/** Thrown when an action needs every requested document re-uploaded first. */
export const assertNoOpenReuploads = (kyc, action = "continue") => {
  const keys = pendingReuploadKeys(kyc);
  if (keys.length > 0) {
    throw new AppError(
      `Cannot ${action} — waiting for the applicant to re-upload: ${keys.join(", ")}`,
      409,
      "KYC_REUPLOAD_PENDING",
      { pendingDocuments: keys }
    );
  }
};

/** Approval is refused while a re-upload is outstanding or not yet resubmitted. */
export const assertApprovalNotBlockedByReupload = (kyc) => {
  assertNoOpenReuploads(kyc, "approve this KYC");
  if (kyc.status === KYC_STATUS.REVERIFY_REQUIRED) {
    throw new AppError(
      "Cannot approve this KYC — the applicant has not resubmitted after the re-upload request",
      409,
      "KYC_REUPLOAD_PENDING",
      { pendingDocuments: [] }
    );
  }
};

/** True when an automatic (SYSTEM) approval must not run. */
export const reuploadBlocksAutoApproval = (kyc) =>
  kyc?.status === KYC_STATUS.REVERIFY_REQUIRED || pendingReuploadKeys(kyc).length > 0;

/**
 * Status the KYC returns to when the applicant resubmits after a
 * re-upload: back into the admin review queue. PARTIALLY_VERIFIED when
 * any component is still verified (so the admin sees progress), PENDING
 * otherwise. Both are listed in the Admin KYC queue filters.
 */
export const resubmissionStatus = (kyc) => {
  const anyVerified = EVIDENCE_COMPONENTS.some((f) => kyc.verification?.[f]?.verified === true);
  return anyVerified ? KYC_STATUS.PARTIALLY_VERIFIED : KYC_STATUS.PENDING;
};
