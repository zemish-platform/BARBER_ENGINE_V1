/**
 * BARBER ENGINE V1
 * backend/modules/kyc/constants/kyc.constants.js
 * Enterprise KYC Constants — FROZEN
 *
 * v1.1 — Added 3 new VERIFICATION_ACTION values for the owner-facing
 * submission flow (IDENTITY_SUBMITTED, BANK_SUBMITTED, KYC_SUBMITTED).
 * Purely additive — every existing constant and value is unchanged.
 *
 * FA-3.1 — Added APPLICANT_TYPE (OWNER default, FIELD_AGENT new).
 * Purely additive, same pattern as v1.1 above — every existing
 * constant and value is unchanged.
 */

// ─── Applicant Type ──────────────────────────────────────
// ← NEW (FA-3.1). The KYC module was originally Salon-Owner-only
// (every record implicitly assumed to belong to an OWNER). This
// discriminator lets a KYC record belong to a different actor type
// without renaming/removing the existing `ownerId` field or its
// uniqueness constraint — see models/KYC.js.
export const APPLICANT_TYPE = {
  OWNER:       "OWNER",
  FIELD_AGENT: "FIELD_AGENT",
};

// ─── KYC Status ──────────────────────────────────────────
export const KYC_STATUS = {
  DRAFT:               "DRAFT",
  PENDING:             "PENDING",
  UNDER_REVIEW:        "UNDER_REVIEW",
  PARTIALLY_VERIFIED:  "PARTIALLY_VERIFIED",
  VERIFIED:            "VERIFIED",
  REJECTED:            "REJECTED",
  EXPIRED:             "EXPIRED",
  REVERIFY_REQUIRED:   "REVERIFY_REQUIRED",
};

// ─── Verification Status ──────────────────────────────────
export const VERIFICATION_STATUS = {
  NOT_SUBMITTED: "NOT_SUBMITTED",
  PENDING:       "PENDING",
  VERIFIED:      "VERIFIED",
  FAILED:        "FAILED",
  EXPIRED:       "EXPIRED",
};

// ─── Verification Sources ─────────────────────────────────
export const VERIFICATION_SOURCE = {
  MANUAL:     "MANUAL",
  OCR:        "OCR",
  SYSTEM:     "SYSTEM",
  SIGNZY:     "SIGNZY",
  KARZA:      "KARZA",
  DIGILOCKER: "DIGILOCKER",
  SUREPASS:   "SUREPASS",
  CASHFREE:   "CASHFREE",
  UIDAI:      "UIDAI",
  NPCI:       "NPCI",
};

// ─── Verification Levels ──────────────────────────────────
export const VERIFICATION_LEVEL = {
  LEVEL_0: 0, // Phone
  LEVEL_1: 1, // Email
  LEVEL_2: 2, // PAN
  LEVEL_3: 3, // Aadhaar
  LEVEL_4: 4, // Bank
  LEVEL_5: 5, // OCR
  LEVEL_6: 6, // Face
  LEVEL_7: 7, // Manual Review → Full Verified
};

// ─── Document Types ───────────────────────────────────────
export const DOCUMENT_TYPE = {
  PAN_CARD:          "PAN_CARD",
  AADHAAR_FRONT:     "AADHAAR_FRONT",
  AADHAAR_BACK:      "AADHAAR_BACK",
  CANCELLED_CHEQUE:  "CANCELLED_CHEQUE",
  GST_CERTIFICATE:   "GST_CERTIFICATE",
  TRADE_LICENSE:     "TRADE_LICENSE",
  SELFIE:            "SELFIE",
  // KYC Phase 1 — short selfie video, the evidence an admin reviews for
  // MANUAL liveness (a still selfie is not liveness evidence). Optional;
  // only needed when the automated Cashfree liveness check is not used.
  LIVENESS_VIDEO:    "LIVENESS_VIDEO",
  OTHER:             "OTHER",
};

// ─── Document Status ──────────────────────────────────────
export const DOCUMENT_STATUS = {
  UPLOADED:  "UPLOADED",
  UNDER_REVIEW: "UNDER_REVIEW",
  APPROVED:  "APPROVED",
  REJECTED:  "REJECTED",
};

// ─── Risk Flags ───────────────────────────────────────────
export const RISK_FLAG = {
  FRAUD:              "FRAUD",
  DUPLICATE_PAN:      "DUPLICATE_PAN",
  DUPLICATE_AADHAAR:  "DUPLICATE_AADHAAR",
  NAME_MISMATCH:      "NAME_MISMATCH",
  BANK_MISMATCH:      "BANK_MISMATCH",
  SUSPICIOUS_UPLOAD:  "SUSPICIOUS_UPLOAD",
  MULTIPLE_ACCOUNTS:  "MULTIPLE_ACCOUNTS",
  MANUAL_REVIEW:      "MANUAL_REVIEW",
};

// ─── Identity Types ───────────────────────────────────────
export const IDENTITY_TYPE = {
  PAN:      "PAN",
  AADHAAR:  "AADHAAR",
  GST:      "GST",
};

// ─── Verification Log Actions ─────────────────────────────
export const VERIFICATION_ACTION = {
  KYC_INITIATED:       "KYC_INITIATED",
  DOCUMENT_UPLOADED:   "DOCUMENT_UPLOADED",
  DOCUMENT_REJECTED:   "DOCUMENT_REJECTED",
  OCR_COMPLETED:       "OCR_COMPLETED",
  PHONE_VERIFIED:      "PHONE_VERIFIED",
  EMAIL_VERIFIED:      "EMAIL_VERIFIED",
  PAN_VERIFIED:        "PAN_VERIFIED",
  AADHAAR_VERIFIED:    "AADHAAR_VERIFIED",
  BANK_VERIFIED:       "BANK_VERIFIED",
  FACE_VERIFIED:       "FACE_VERIFIED",
  ADMIN_APPROVED:      "ADMIN_APPROVED",
  ADMIN_REJECTED:      "ADMIN_REJECTED",
  RISK_SCORE_UPDATED:  "RISK_SCORE_UPDATED",
  KYC_EXPIRED:         "KYC_EXPIRED",
  REVERIFY_TRIGGERED:  "REVERIFY_TRIGGERED",
  KYC_ASSIGNED:        "KYC_ASSIGNED",
  // ← NEW (v1.1) — owner-facing submission flow
  IDENTITY_SUBMITTED:  "IDENTITY_SUBMITTED",
  BANK_SUBMITTED:      "BANK_SUBMITTED",
  KYC_SUBMITTED:       "KYC_SUBMITTED",
  // ← NEW (Phase 7A — Cashfree Secure ID)
  LIVENESS_VERIFIED:   "LIVENESS_VERIFIED",
  GST_VERIFIED:        "GST_VERIFIED",
  AUTO_VERIFIED:       "AUTO_VERIFIED",
  // ← NEW (KYC Phase 1 — P0 payout security)
  DOCUMENT_VIEWED:     "DOCUMENT_VIEWED",     // admin opened a private KYC document
  MANUAL_VERIFIED:     "MANUAL_VERIFIED",     // admin verified a component with evidence
};

// ─── Penny Drop Config ────────────────────────────────────
export const PENNY_DROP = {
  AMOUNT_PAISE: 100, // ₹1
  DESCRIPTION:  "Barber Engine KYC Verification",
};

// ─── KYC Expiry ───────────────────────────────────────────
export const KYC_EXPIRY_DAYS = 365; // 1 year

// ─── Risk Score Thresholds ────────────────────────────────
export const RISK_THRESHOLD = {
  LOW:    30,
  MEDIUM: 60,
  HIGH:   80,
};

// ─── Document Categories ──────────────────────────────────
export const DOCUMENT_CATEGORY = {
  IDENTITY: "IDENTITY",
  BANK:     "BANK",
  BUSINESS: "BUSINESS",
  LICENSE:  "LICENSE",
  SELFIE:   "SELFIE",
  OTHER:    "OTHER",
};

// ─── Verification Provider (Method vs Vendor) ─────────────
export const VERIFICATION_PROVIDER = {
  MANUAL: "MANUAL",
  OCR:    "OCR",
  API:    "API",
};

// ─── Owner-Submittable Document Keys ──────────────────────
// ← NEW (v1.1). Maps the camelCase keys used in URLs/request bodies
// (and already used by admin's validateRequestReupload) to the
// DOCUMENT_TYPE enum values stored on KYCDocument. Single source of
// truth — both the owner upload route and the admin reupload validator
// should reference this instead of maintaining separate lists.
export const OWNER_DOCUMENT_KEY_MAP = {
  panCard:         DOCUMENT_TYPE.PAN_CARD,
  aadhaarFront:    DOCUMENT_TYPE.AADHAAR_FRONT,
  aadhaarBack:     DOCUMENT_TYPE.AADHAAR_BACK,
  cancelledCheque: DOCUMENT_TYPE.CANCELLED_CHEQUE,
  gstCertificate:  DOCUMENT_TYPE.GST_CERTIFICATE,
  selfie:          DOCUMENT_TYPE.SELFIE,
  livenessVideo:   DOCUMENT_TYPE.LIVENESS_VIDEO, // KYC Phase 1 — optional, manual liveness evidence
};

// ─── Documents required before KYC can be submitted ───────
// ← NEW (v1.1). Derived dynamically from OWNER_DOCUMENT_KEY_MAP rather
// than maintained as a separate hardcoded list — if a document key is
// ever renamed/added/removed above, this list updates automatically
// instead of silently drifting out of sync. GST certificate is the
// only key marked optional — not every salon owner has GST registration.
export const OPTIONAL_DOCUMENT_KEYS = ["gstCertificate", "livenessVideo"];

export const REQUIRED_DOCUMENT_KEYS = Object.keys(OWNER_DOCUMENT_KEY_MAP)
  .filter((key) => !OPTIONAL_DOCUMENT_KEYS.includes(key));

// ─── Field Agent-Submittable Document Keys ────────────────
// FA-3.2 — deliberately NOT derived from OWNER_DOCUMENT_KEY_MAP: Field
// Agent is an individual applicant, not a Salon business, so GST
// certificate and cancelled cheque (both Salon-business concepts) are
// excluded by design, not by accident.
//
// Phase 1A — locked product decision: Cashfree Secure ID (PAN Verify +
// Aadhaar OTP) is now the identity source for Field Agent, replacing
// manual photo review for panCard/aadhaarFront/aadhaarBack. This map
// itself is UNCHANGED on purpose — POST /kyc/documents/:documentType
// still accepts all four documentType values (no API contract change;
// uploading a legacy photo still works if ever called). Only the
// COMPLETENESS gate below narrows to what submitFieldAgentKYC() should
// now actually require.
export const FIELD_AGENT_DOCUMENT_KEY_MAP = {
  panCard:      DOCUMENT_TYPE.PAN_CARD,
  aadhaarFront: DOCUMENT_TYPE.AADHAAR_FRONT,
  aadhaarBack:  DOCUMENT_TYPE.AADHAAR_BACK,
  selfie:       DOCUMENT_TYPE.SELFIE,
  livenessVideo: DOCUMENT_TYPE.LIVENESS_VIDEO, // KYC Phase 1 — optional, manual liveness evidence
  // KYC Phase 6 — optional; the bank evidence an admin needs for a
  // manual bank / holder-name review (MANUAL_EVIDENCE_REQUIREMENTS.bank)
  // when the instant check is inconclusive or does not match.
  cancelledCheque: DOCUMENT_TYPE.CANCELLED_CHEQUE,
};

// Same "derive, don't hardcode" pattern already used by
// REQUIRED_DOCUMENT_KEYS above — panCard/aadhaarFront/aadhaarBack move
// to optional (verification for these now happens via Cashfree, not a
// photo), selfie stays the one required document (Face Match +
// Liveness still need it).
export const FIELD_AGENT_OPTIONAL_DOCUMENT_KEYS = ["panCard", "aadhaarFront", "aadhaarBack", "livenessVideo", "cancelledCheque"];

export const FIELD_AGENT_REQUIRED_DOCUMENT_KEYS = Object.keys(FIELD_AGENT_DOCUMENT_KEY_MAP)
  .filter((key) => !FIELD_AGENT_OPTIONAL_DOCUMENT_KEYS.includes(key));
// ─── PAYOUT ELIGIBILITY (central, every payout-receiving role) ────────
//
// The ONE list of verification components a person must have before
// ZEMISH sends them money — Salon Owner, Acquisition Agent, Territory
// Partner and any future payout role alike. Read only by
// modules/payout/services/payoutKycResolver.service.js
// (evaluatePayoutEligibility) and kyc.service.js's approveKYC(); no
// controller keeps its own copy. Same five fields the Field Agent
// auto-approval already treats as mandatory (fieldAgentKyc.service.js
// MANDATORY_AUTO_VERIFY_FIELDS), so the Cashfree Secure ID flow that
// already exists produces exactly what this list asks for.
// Customer discovery / booking never read this list.
export const PAYOUT_REQUIRED_VERIFICATIONS = Object.freeze(["pan", "aadhaar", "bank", "face", "liveness"]);

// Machine-readable reasons returned (never thrown as free text alone)
// when a payout is refused. Stable strings — apps and the Admin Panel
// may branch on them.
export const PAYOUT_INELIGIBILITY_REASON = Object.freeze({
  KYC_NOT_FOUND:                 "KYC_NOT_FOUND",
  KYC_STATUS_NOT_VERIFIED:       "KYC_STATUS_NOT_VERIFIED",
  KYC_EXPIRY_MISSING:            "KYC_EXPIRY_MISSING",
  KYC_EXPIRED:                   "KYC_EXPIRED",
  COMPONENT_NOT_VERIFIED:        "COMPONENT_NOT_VERIFIED",
  COMPONENT_REVERIFY_DUE:        "COMPONENT_REVERIFY_DUE",
  COMPONENT_PREDATES_REJECTION:  "COMPONENT_PREDATES_REJECTION",
  MANUAL_VERIFICATION_UNATTRIBUTED: "MANUAL_VERIFICATION_UNATTRIBUTED",
  MANUAL_VERIFICATION_NO_EVIDENCE:  "MANUAL_VERIFICATION_NO_EVIDENCE",
  BANK_NOT_VERIFIED:             "BANK_NOT_VERIFIED",
  BANK_DETAILS_INCOMPLETE:       "BANK_DETAILS_INCOMPLETE",
  // Bank holder-name fix — the payout beneficiary name must come from a
  // verified holder record bound to the current account.
  BANK_HOLDER_NOT_VERIFIED:      "BANK_HOLDER_NOT_VERIFIED",
  BANK_HOLDER_ACCOUNT_MISMATCH:  "BANK_HOLDER_ACCOUNT_MISMATCH",
  BANK_HOLDER_UNATTRIBUTED:      "BANK_HOLDER_UNATTRIBUTED",
});

// ─── MANUAL VERIFICATION EVIDENCE (KYC Phase 1) ───────────────────────
// Which uploaded documents an admin must cite (KYCDocument ids of THIS
// KYC record, current version) before verifying a component by hand.
// `anyOf` = at least one of these keys; `allOf` = every one of them.
export const MANUAL_EVIDENCE_REQUIREMENTS = Object.freeze({
  pan:      { allOf: ["panCard"] },
  aadhaar:  { allOf: ["aadhaarFront", "aadhaarBack"] },
  bank:     { allOf: ["cancelledCheque"] },
  face:     { allOf: ["selfie"], anyOf: ["panCard", "aadhaarFront"] },
  liveness: { allOf: ["livenessVideo"] },
});
export const MANUAL_VERIFICATION_REASON_MIN = 10;


// ─── BANK ACCOUNT HOLDER NAME (bank holder-name security fix) ─────────
// Cashfree Secure ID "Bank Account Verification Sync V2" documents these
// five `name_match_result` values (BAV v2 response description). Cashfree
// documents NO acceptance threshold, so only DIRECT_MATCH ("matches
// exactly") counts as a match and only NO_MATCH as a mismatch; every
// partial result, a missing name or a malformed score is INCONCLUSIVE and
// needs an authorised manual review. `name_match_score` is recorded and
// validated (a number 0–100) but never compared against a threshold.
export const BANK_NAME_MATCH_RESULT = Object.freeze({
  DIRECT_MATCH:           "DIRECT_MATCH",
  GOOD_PARTIAL_MATCH:     "GOOD_PARTIAL_MATCH",
  MODERATE_PARTIAL_MATCH: "MODERATE_PARTIAL_MATCH",
  POOR_PARTIAL_MATCH:     "POOR_PARTIAL_MATCH",
  NO_MATCH:               "NO_MATCH",
});

// Outcome of the latest provider name check on the current account.
export const BANK_HOLDER_CHECK = Object.freeze({
  NOT_CHECKED:  "NOT_CHECKED",
  MATCH:        "MATCH",
  MISMATCH:     "MISMATCH",
  INCONCLUSIVE: "INCONCLUSIVE",
});

// How the verified beneficiary (bank holder) name was established.
export const BANK_HOLDER_SOURCE = Object.freeze({
  PROVIDER_NAME_MATCH: "PROVIDER_NAME_MATCH", // Cashfree DIRECT_MATCH, name_at_bank
  MANUAL_REVIEW:       "MANUAL_REVIEW",       // admin + evidence; same name as submitted
  MANUAL_EXCEPTION:    "MANUAL_EXCEPTION",    // admin + evidence + explicit exception type
});

// The only accepted reasons for a holder name that differs from the
// applicant's submitted name. Each needs evidence, a reason and an admin.
export const BANK_HOLDER_EXCEPTION = Object.freeze({
  NAME_VARIATION: "NAME_VARIATION", // initials, spelling, order, surname change
  JOINT_ACCOUNT:  "JOINT_ACCOUNT",  // applicant is one of the joint holders
  PROPRIETORSHIP: "PROPRIETORSHIP", // account in the applicant's sole-proprietor business name
});
