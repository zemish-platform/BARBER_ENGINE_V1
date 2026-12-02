/**
 * BARBER ENGINE V1
 * backend/modules/kyc/routes/ownerKyc.routes.js
 * Owner-Facing KYC Routes — Phase 6C
 *
 * Mounted in app.js as:
 *   app.use("/api/salon/kyc", protect, onboardingBypass, ownerKycRoutes);
 * (same protect + onboardingBypass pattern already used for
 * /api/payments, /api/payouts, /api/reports, etc.)
 */

import express from "express";
import { idempotency } from "../../../middlewares/idempotency.middleware.js";
import {
  fieldAgentKycDocumentRateLimiter as kycDocumentRateLimiter,
  fieldAgentKycProviderRateLimiter as kycProviderRateLimiter,
  fieldAgentKycSubmissionRateLimiter as kycSubmissionRateLimiter,
} from "../../../middlewares/rateLimit.middleware.js";
import { requireRole } from "../../../middlewares/role.middleware.js";
import { validate } from "../../../middlewares/validate.middleware.js";
import {
    getMyKYC,
    submitBankHandler,
    submitIdentityHandler,
    submitKYCHandler,
    uploadDocumentHandler,
    verifyOwnerAadhaarCompleteHandler,
    verifyOwnerAadhaarInitiateHandler,
    verifyOwnerBankHandler,
    verifyOwnerFaceMatchHandler,
    verifyOwnerLivenessHandler,
    verifyOwnerPANHandler,
} from "../controllers/ownerKyc.controller.js";
import { kycDocumentUploadMiddlewares } from "../services/kycDocumentStorage.service.js";
import { validateDocumentKey } from "../validators/ownerKyc.validator.js";
// Request-body shapes are identical for owner and Field Agent self-serve
// verification — reuse the existing Joi schemas, never a second copy.
import { fieldAgentKycSchemas as verifySchemas } from "../validators/fieldAgentKyc.validator.js";

const router = express.Router();

router.use(requireRole("OWNER"));

// KYC Phase 1 — the per-user rate limiters (keyed by req.user._id) and
// the Redis Idempotency-Key middleware the Field Agent KYC routes
// already use are reused here unchanged: no second implementation.
//   submissions / uploads : 10 per minute per user
//   provider calls (billed Cashfree checks): 5 per hour per user

router.get("/", getMyKYC);
router.post("/identity", kycSubmissionRateLimiter, idempotency, submitIdentityHandler);
router.post("/bank", kycSubmissionRateLimiter, idempotency, submitBankHandler);

// Document upload — PRIVATE Cloudinary storage (type "authenticated");
// no URL is stored or returned. Key validated before any upload.
router.post(
  "/documents/:documentType",
  kycDocumentRateLimiter,
  (req, res, next) => {
    const errors = validateDocumentKey(req.params.documentType);
    if (errors.length) return res.status(400).json({ success: false, message: errors.join(", ") });
    return next();
  },
  ...kycDocumentUploadMiddlewares((req) => `kyc/owner/${req.params.documentType}`),
  uploadDocumentHandler
);

// ─── Self-serve automated verification (Cashfree Secure ID) ──────────
// Same shared verification.service.js functions the Field Agent flow
// and the admin flow use; results land on the SAME central KYC record.
router.post("/verify/pan",       kycProviderRateLimiter, idempotency, validate(verifySchemas.verifyPan),       verifyOwnerPANHandler);
router.post("/aadhaar/initiate", kycProviderRateLimiter, idempotency, validate(verifySchemas.aadhaarInitiate), verifyOwnerAadhaarInitiateHandler);
router.post("/aadhaar/verify",   kycProviderRateLimiter, idempotency, validate(verifySchemas.aadhaarVerify),   verifyOwnerAadhaarCompleteHandler);
router.post("/verify/bank",      kycProviderRateLimiter, idempotency, validate(verifySchemas.verifyBank),      verifyOwnerBankHandler);
router.post("/verify/face",      kycProviderRateLimiter, idempotency, verifyOwnerFaceMatchHandler);
router.post("/verify/liveness",  kycProviderRateLimiter, idempotency, verifyOwnerLivenessHandler);

router.post("/submit", kycSubmissionRateLimiter, idempotency, submitKYCHandler);

export default router;
