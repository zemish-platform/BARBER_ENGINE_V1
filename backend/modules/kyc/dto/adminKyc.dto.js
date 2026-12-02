/**
 * BARBER ENGINE V1
 * backend/modules/kyc/dto/adminKyc.dto.js
 * Admin KYC DTOs — Phase 6A
 */

import { kycDocumentStorageState } from "../services/kycDocumentStorage.service.js";
import { applicantHolderStatus, evaluateVerifiedHolder } from "../services/bankHolderName.service.js";

// ─── Verification field DTO ───────────────────────────────
const verificationField = (v = {}) => ({
  status:             v.status             ?? null,
  verified:           v.verified           ?? false,
  verifiedAt:         v.verifiedAt         ?? null,
  verificationSource: v.verificationSource ?? null,
  remarks:            v.remarks            ?? null,
  reverifyAfter:      v.reverifyAfter      ?? null,
  // KYC Phase 1 — manual-verification audit fields
  verifiedBy:          v.verifiedBy          ?? null,
  verifiedByRole:      v.verifiedByRole      ?? null,
  evidenceDocumentIds: Array.isArray(v.evidenceDocumentIds) ? v.evidenceDocumentIds : [],
})

// ─── Document ref DTO ────────────────────────────────────
const documentRef = (doc) => {
  if (!doc) return null
  return {
    id:               doc._id,
    documentType:     doc.documentType     ?? null,
    status:           doc.status           ?? null,
    // KYC Phase 1 — no document URL in any list/detail response. The
    // Admin Panel opens a document through GET /admin/kyc/:id/documents/
    // :documentKey/view (scoped, signed, short-lived, audit-logged).
    storage:          kycDocumentStorageState(doc),
    isCurrentVersion: doc.isCurrentVersion ?? true,
    version:          doc.version          ?? 1,
    rejectedReason:   doc.rejectedReason   ?? null,
    uploadedAt:       doc.createdAt        ?? null,
  }
}

/**
 * Summary DTO
 */
export const toSummaryDTO = (data = {}) => ({
  total:            data.total            ?? 0,
  draft:            data.draft            ?? 0,
  pending:          data.pending          ?? 0,
  underReview:      data.underReview      ?? 0,
  partiallyVerified:data.partiallyVerified?? 0,
  verified:         data.verified         ?? 0,
  rejected:         data.rejected         ?? 0,
  expired:          data.expired          ?? 0,
  reverifyRequired: data.reverifyRequired ?? 0,
  highRisk:         data.highRisk         ?? 0,
  manualReviewQueue:data.manualReviewQueue?? 0,
  bankHolderMissing:data.bankHolderMissing?? 0, // KYC Phase 6
})

/**
 * List Item DTO
 */

// KYC Phase 5 — admin re-upload requests (open and answered), never a URL.
const toReuploadDTO = (kyc) => {
  const requests = (kyc.reuploadRequests ?? []).map((r) => ({
    documentKey:         r.documentKey,
    reason:              r.reason ?? null,
    requestedByRole:     r.requestedByRole ?? null,
    requestedAt:         r.requestedAt ?? null,
    previousDocumentId:  r.previousDocumentId ?? null,
    fulfilledDocumentId: r.fulfilledDocumentId ?? null,
    fulfilledAt:         r.fulfilledAt ?? null,
  }))
  const pending = [...new Set(requests.filter((r) => !r.fulfilledAt).map((r) => r.documentKey))]
  return { requests, pendingDocuments: pending, resubmittedAt: kyc.resubmittedAt ?? null }
}

export const toListDTO = (kyc) => {
  const owner = kyc.ownerId || {}
  return {
    id:                kyc._id,
    status:            kyc.status            ?? null,
    verificationLevel: kyc.verificationLevel ?? 0,
    submittedAt:       kyc.submittedAt       ?? null,
    reuploadPending:   toReuploadDTO(kyc).pendingDocuments,
    // KYC Phase 6 — bank account holder (payout name) state, separate
    // from the overall status and the five payout checks.
    bankHolderStatus:  applicantHolderStatus(kyc).holderStatus,
    createdAt:         kyc.createdAt         ?? null,
    updatedAt:         kyc.updatedAt         ?? null,

    risk: {
      score:                kyc.risk?.score                ?? 0,
      manualReviewRequired: kyc.risk?.manualReviewRequired ?? false,
      flags:                kyc.risk?.flags                ?? [],
    },

    owner: {
      id:    owner._id   ?? null,
      name:  owner.name  ?? null,
      phone: owner.phone ?? null,
      email: owner.email ?? null,
      accountStatus: owner.accountStatus ?? null,
    },

    verification: {
      phone:   kyc.verification?.phone?.verified   ?? false,
      email:   kyc.verification?.email?.verified   ?? false,
      pan:     kyc.verification?.pan?.verified     ?? false,
      aadhaar: kyc.verification?.aadhaar?.verified ?? false,
      bank:    kyc.verification?.bank?.verified    ?? false,
    },

    review: {
      assignedTo: kyc.review?.assignedTo ?? null,
      reviewedBy: kyc.review?.reviewedBy ?? null,
      reviewedAt: kyc.review?.reviewedAt ?? null,
    },
  }
}

/**
 * Detail DTO
 */
export const toDetailDTO = (kyc) => {
  const owner = kyc.ownerId || {}
  return {
    id:                kyc._id,
    status:            kyc.status            ?? null,
    verificationLevel: kyc.verificationLevel ?? 0,

    owner: {
      id:            owner._id            ?? null,
      name:          owner.name           ?? null,
      phone:         owner.phone          ?? null,
      email:         owner.email          ?? null,
      accountStatus: owner.accountStatus  ?? null,
      createdAt:     owner.createdAt      ?? null,
    },

    contact: {
      phone: kyc.contact?.phone ?? null,
      email: kyc.contact?.email ?? null,
    },

    identity: {
      pan: {
        maskedNumber: kyc.identity?.pan?.maskedNumber ?? null,
      },
      aadhaar: {
        maskedNumber: kyc.identity?.aadhaar?.maskedNumber ?? null,
      },
      gst: {
        maskedNumber: kyc.identity?.gst?.maskedNumber ?? null,
      },
    },

    bank: {
      accountHolder: kyc.bank?.accountHolder ?? null,
      maskedAccount: kyc.bank?.maskedAccount ?? null,
      ifsc:          kyc.bank?.ifsc          ?? null,
      bankName:      kyc.bank?.bankName      ?? null,
      pennyDropStatus: kyc.bank?.pennyDropStatus ?? null,
      verified:      kyc.bank ? (kyc.verification?.bank?.verified ?? false) : false,
      // Bank holder-name fix — `accountHolder` above is the applicant's
      // submitted name; these are the provider check and the verified
      // payout beneficiary name, each bound to the account it was made on.
      nameCheck: kyc.bank?.nameCheck ? {
        result:          kyc.bank.nameCheck.result          ?? "NOT_CHECKED",
        nameAtBank:      kyc.bank.nameCheck.nameAtBank      ?? null,
        nameMatchScore:  kyc.bank.nameCheck.nameMatchScore  ?? null,
        nameMatchResult: kyc.bank.nameCheck.nameMatchResult ?? null,
        checkedAt:       kyc.bank.nameCheck.checkedAt       ?? null,
        currentAccount:  !!kyc.bank.nameCheck.maskedAccount && kyc.bank.nameCheck.maskedAccount === kyc.bank.maskedAccount && kyc.bank.nameCheck.ifsc === kyc.bank.ifsc,
      } : null,
      // KYC Phase 6 — holder state as the payout engine sees it.
      holderStatus:    applicantHolderStatus(kyc).holderStatus,
      holderPayoutReady: evaluateVerifiedHolder(kyc.bank ?? {}).length === 0,
      verifiedHolder: kyc.bank?.verifiedHolder?.name ? {
        name:           kyc.bank.verifiedHolder.name,
        source:         kyc.bank.verifiedHolder.source         ?? null,
        exceptionType:  kyc.bank.verifiedHolder.exceptionType  ?? null,
        verifiedByRole: kyc.bank.verifiedHolder.verifiedByRole ?? null,
        verifiedAt:     kyc.bank.verifiedHolder.verifiedAt     ?? null,
        reason:         kyc.bank.verifiedHolder.reason         ?? null,
        evidenceCount:  (kyc.bank.verifiedHolder.evidenceDocumentIds ?? []).length,
        currentAccount: kyc.bank.verifiedHolder.maskedAccount === kyc.bank.maskedAccount && kyc.bank.verifiedHolder.ifsc === kyc.bank.ifsc,
      } : null,
    },

    documents: {
      panCard:         documentRef(kyc.documents?.panCard),
      aadhaarFront:    documentRef(kyc.documents?.aadhaarFront),
      aadhaarBack:     documentRef(kyc.documents?.aadhaarBack),
      cancelledCheque: documentRef(kyc.documents?.cancelledCheque),
      gstCertificate:  documentRef(kyc.documents?.gstCertificate),
      selfie:          documentRef(kyc.documents?.selfie),
      livenessVideo:   documentRef(kyc.documents?.livenessVideo),
      other:           (kyc.documents?.other || []).map(documentRef),
    },

    verification: {
      phone:        verificationField(kyc.verification?.phone),
      email:        verificationField(kyc.verification?.email),
      pan:          verificationField(kyc.verification?.pan),
      aadhaar:      verificationField(kyc.verification?.aadhaar),
      bank:         verificationField(kyc.verification?.bank),
      ocr:          verificationField(kyc.verification?.ocr),
      face:         verificationField(kyc.verification?.face),
      liveness:     verificationField(kyc.verification?.liveness),
      manualReview: verificationField(kyc.verification?.manualReview),
    },

    risk: {
      score:                kyc.risk?.score                ?? 0,
      flags:                kyc.risk?.flags                ?? [],
      manualReviewRequired: kyc.risk?.manualReviewRequired ?? false,
      lastUpdatedAt:        kyc.risk?.lastUpdatedAt        ?? null,
    },

    review: {
      assignedTo:   kyc.review?.assignedTo  ?? null,
      assignedAt:   kyc.review?.assignedAt  ?? null,
      reviewedBy:   kyc.review?.reviewedBy  ?? null,
      reviewedAt:   kyc.review?.reviewedAt  ?? null,
      rejectReason: kyc.review?.rejectReason?? null,
      notes:        kyc.review?.notes       ?? null,
    },

    reupload: toReuploadDTO(kyc),

    timeline: {
      submittedAt: kyc.submittedAt ?? null,
      approvedAt:  kyc.approvedAt  ?? null,
      rejectedAt:  kyc.rejectedAt  ?? null,
      expiresAt:   kyc.expiresAt   ?? null,
      createdAt:   kyc.createdAt   ?? null,
      updatedAt:   kyc.updatedAt   ?? null,
    },
  }
}