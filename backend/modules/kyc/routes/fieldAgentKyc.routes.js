/**
 * BARBER ENGINE V1
 * backend/modules/kyc/routes/fieldAgentKyc.routes.js
 * Field Agent-Facing KYC Routes — FA-3.2
 *
 * Mounted in app.js as:
 *   app.use("/api/field-agent/kyc", protect, onboardingBypass, fieldAgentKycRoutes);
 * (same protect + onboardingBypass pattern already used for
 * /api/salon/kyc and /api/field-agent).
 */

import express from "express";
import { idempotency } from "../../../middlewares/idempotency.middleware.js";
import {
    fieldAgentKycDocumentRateLimiter,
    fieldAgentKycProviderRateLimiter,
    fieldAgentKycSubmissionRateLimiter,
} from "../../../middlewares/rateLimit.middleware.js";
import { requireRole } from "../../../middlewares/role.middleware.js";
import { validate } from "../../../middlewares/validate.middleware.js";
import {
    getMyFieldAgentKYC,
    submitFieldAgentBankHandler,
    submitFieldAgentIdentityHandler,
    submitFieldAgentKYCHandler,
    uploadFieldAgentDocumentHandler,
    verifyFieldAgentAadhaarCompleteHandler,
    verifyFieldAgentAadhaarInitiateHandler,
    verifyFieldAgentBankHandler,
    verifyFieldAgentFaceMatchHandler,
    verifyFieldAgentGSTHandler,
    verifyFieldAgentLivenessHandler,
    verifyFieldAgentPANHandler,
} from "../controllers/fieldAgentKyc.controller.js";
import { fieldAgentKycSchemas } from "../validators/fieldAgentKyc.validator.js";
import { kycDocumentUploadMiddlewares } from "../services/kycDocumentStorage.service.js";

const router = express.Router();

// ─── Role Lock ──────────────────────────────────────────────
// protect() already applied at the app.js mount level. Field Agent
// must never reach Owner's KYC routes and vice versa — each router
// locks to exactly one role, mirroring ownerKyc.routes.js's own
// router.use(requireRole("OWNER")) pattern.
router.use(requireRole("FIELD_AGENT"));

// ─── Multer (memory storage) — same allowlist/size cap as
// ownerKyc.routes.js, kept independent so a future change to Owner's
// upload config cannot silently affect Field Agent or vice versa.

router.get("/", getMyFieldAgentKYC);

router.post(
  "/identity",
  fieldAgentKycSubmissionRateLimiter,
  idempotency,
  validate(fieldAgentKycSchemas.identity),
  submitFieldAgentIdentityHandler
);

router.post(
  "/bank",
  fieldAgentKycSubmissionRateLimiter,
  idempotency,
  validate(fieldAgentKycSchemas.bank),
  submitFieldAgentBankHandler
);

// ─── Document Upload ────────────────────────────────────────
// KYC Phase 1 — shared private-upload middleware (kycDocumentStorage.
// service.js), the same one ownerKyc.routes.js uses.
router.post(
  "/documents/:documentType",
  fieldAgentKycDocumentRateLimiter,
  validate(fieldAgentKycSchemas.documentTypeParam, "params"),
  // KYC Phase 1 — PRIVATE Cloudinary storage (type "authenticated"); no
  // URL is stored or returned (shared with the owner route).
  ...kycDocumentUploadMiddlewares((req) => `kyc/field-agent/${req.params.documentType}`),
  uploadFieldAgentDocumentHandler
);

router.post(
  "/verify/pan",
  fieldAgentKycProviderRateLimiter,
  idempotency,
  validate(fieldAgentKycSchemas.verifyPan),
  verifyFieldAgentPANHandler
);

// ─── Phase 7A — Cashfree Secure ID self-serve routes ────────────────
// Same protect/requireRole (applied above)/rate-limiter/idempotency
// pattern as the existing /verify/pan route — each may hit a real,
// billed Cashfree API call.
router.post(
  "/aadhaar/initiate",
  fieldAgentKycProviderRateLimiter,
  idempotency,
  validate(fieldAgentKycSchemas.aadhaarInitiate),
  verifyFieldAgentAadhaarInitiateHandler
);

router.post(
  "/aadhaar/verify",
  fieldAgentKycProviderRateLimiter,
  idempotency,
  validate(fieldAgentKycSchemas.aadhaarVerify),
  verifyFieldAgentAadhaarCompleteHandler
);

router.post(
  "/verify/bank",
  fieldAgentKycProviderRateLimiter,
  idempotency,
  validate(fieldAgentKycSchemas.verifyBank),
  verifyFieldAgentBankHandler
);

router.post(
  "/verify/face",
  fieldAgentKycProviderRateLimiter,
  idempotency,
  verifyFieldAgentFaceMatchHandler
);

router.post(
  "/verify/liveness",
  fieldAgentKycProviderRateLimiter,
  idempotency,
  verifyFieldAgentLivenessHandler
);

router.post(
  "/verify/gst",
  fieldAgentKycProviderRateLimiter,
  idempotency,
  validate(fieldAgentKycSchemas.verifyGst),
  verifyFieldAgentGSTHandler
);

router.post("/submit", fieldAgentKycSubmissionRateLimiter, idempotency, submitFieldAgentKYCHandler);

export default router;
