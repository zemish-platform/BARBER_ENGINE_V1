/**
 * BARBER ENGINE V1
 * backend/modules/kyc/services/kycDocumentStorage.service.js
 *
 * KYC Phase 1 (P0 — secure KYC documents). The ONE place KYC documents
 * (PAN, Aadhaar, cancelled cheque, selfie, liveness video…) are written
 * to and read from Cloudinary.
 *
 * Same pattern the codebase already uses for private Field Agent
 * training media (modules/fieldAgentTraining/services/mediaDelivery.
 * service.js): upload with `type: "authenticated"` — Cloudinary never
 * serves such an asset from a bare URL — and mint a short-lived signed
 * URL only at the moment an authorised caller needs to see it.
 *
 *   - New uploads store NO URL (KYCDocument.originalUrl stays null);
 *     only KYCDocument.storage {publicId, resourceType, deliveryType}.
 *   - Admin viewing: signedKycDocumentUrl() — a few minutes, never
 *     logged, never stored, only returned by the scoped admin endpoint.
 *   - Provider calls (Cashfree Face Match / Liveness need to fetch the
 *     selfie): providerReadableKycDocumentUrl() — same signed URL,
 *     slightly longer TTL to cover the provider's fetch.
 *   - LEGACY documents uploaded before this change are public
 *     (`type: "upload"`, originalUrl set). They are NOT moved, renamed
 *     or deleted here (no destructive migration). They are flagged
 *     `legacyPublic: true` wherever they surface so the gap stays
 *     visible; converting them is a separate, approved operation.
 */

import crypto from "crypto";
import multer from "multer";
import cloudinary from "../../../config/cloudinary.js";

export const KYC_DOCUMENT_DELIVERY_TYPE = "authenticated";
export const ADMIN_VIEW_URL_TTL_SECONDS = 5 * 60;      // admin "View document"
export const PROVIDER_FETCH_URL_TTL_SECONDS = 10 * 60; // Cashfree fetches the selfie

// mime → Cloudinary resource_type. Images for documents/selfies; mp4 only
// for the LIVENESS_VIDEO evidence (see kyc.constants.js).
export const KYC_UPLOAD_MIME_RESOURCE = Object.freeze({
  "image/jpeg": "image",
  "image/png": "image",
  "image/webp": "image",
  "video/mp4": "video",
});

/**
 * Uploads a buffer as an AUTHENTICATED (private) asset and returns only
 * the storage reference KYCDocument keeps. Never returns a URL.
 */
export const uploadPrivateKycDocument = async ({ buffer, mimetype, folder }) => {
  const resourceType = KYC_UPLOAD_MIME_RESOURCE[mimetype];
  if (!resourceType) {
    const err = new Error("Unsupported document type");
    err.status = 400;
    throw err;
  }
  const result = await new Promise((resolve, reject) => {
    const stream = cloudinary.uploader.upload_stream(
      {
        folder,
        resource_type: resourceType,
        type: KYC_DOCUMENT_DELIVERY_TYPE,
        // Unguessable name — the folder path already says what it is.
        public_id: crypto.randomBytes(16).toString("hex"),
      },
      (err, uploadResult) => (err ? reject(err) : resolve(uploadResult))
    );
    stream.end(buffer);
  });
  return {
    provider: "cloudinary",
    publicId: result.public_id,
    resourceType,
    deliveryType: KYC_DOCUMENT_DELIVERY_TYPE,
  };
};

/** true when the document is stored privately (new uploads). */
export const isPrivateKycDocument = (doc) =>
  !!doc?.storage?.publicId && doc.storage.deliveryType === KYC_DOCUMENT_DELIVERY_TYPE;

/** true for a document uploaded before private storage (public URL). */
export const isLegacyPublicKycDocument = (doc) => !isPrivateKycDocument(doc) && !!doc?.originalUrl;

const signedUrl = (doc, ttlSeconds) => {
  const expiresAt = Math.floor(Date.now() / 1000) + ttlSeconds;
  const url = cloudinary.url(doc.storage.publicId, {
    resource_type: doc.storage.resourceType || "image",
    type: KYC_DOCUMENT_DELIVERY_TYPE,
    sign_url: true,
    secure: true,
    expires_at: expiresAt,
  });
  return { url, expiresAt: new Date(expiresAt * 1000) };
};

/**
 * Short-lived URL for an AUTHORISED viewer (admin endpoint only).
 * Returns null when the document has no stored file at all.
 */
export const signedKycDocumentUrl = (doc, { ttlSeconds = ADMIN_VIEW_URL_TTL_SECONDS } = {}) => {
  if (isPrivateKycDocument(doc)) return { ...signedUrl(doc, ttlSeconds), legacyPublic: false };
  if (isLegacyPublicKycDocument(doc)) return { url: doc.originalUrl, expiresAt: null, legacyPublic: true };
  return null;
};

/** URL a verification provider can fetch (selfie for Face Match / Liveness). */
export const providerReadableKycDocumentUrl = (doc) =>
  signedKycDocumentUrl(doc, { ttlSeconds: PROVIDER_FETCH_URL_TTL_SECONDS })?.url ?? null;

/** Storage state for API responses — never a URL. */
export const kycDocumentStorageState = (doc) =>
  isPrivateKycDocument(doc) ? "PRIVATE" : isLegacyPublicKycDocument(doc) ? "LEGACY_PUBLIC" : "MISSING";

/**
 * Express middleware factory replacing the old inline public upload in
 * the owner and Field Agent KYC routes. Sets req.kycDocumentStorage
 * (and leaves req.cloudinaryUrl unset). Error responses never echo the
 * provider's raw error text.
 */
export const privateKycDocumentUpload = (folderFor) => async (req, res, next) => {
  try {
    if (!req.file) {
      return res.status(400).json({ success: false, message: "No file uploaded" });
    }
    req.kycDocumentStorage = await uploadPrivateKycDocument({
      buffer: req.file.buffer,
      mimetype: req.file.mimetype,
      folder: folderFor(req),
    });
    return next();
  } catch (err) {
    if (err?.status === 400) return res.status(400).json({ success: false, message: err.message });
    console.error("❌ KYC document upload failed:", err?.name || "Error");
    return res.status(500).json({ success: false, message: "Document upload failed. Please try again." });
  }
};

// ─── Shared multer for both KYC upload routes ─────────────────────────
// Images (jpeg/png/webp, ≤ 5 MB) for every document; mp4 (≤ 20 MB) ONLY
// for the livenessVideo evidence key.
const IMAGE_MAX_BYTES = 5 * 1024 * 1024;
const VIDEO_MAX_BYTES = 20 * 1024 * 1024;
const IMAGE_MIMES = ["image/jpeg", "image/png", "image/webp"];
const LIVENESS_VIDEO_KEY = "livenessVideo";

const kycMulter = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: VIDEO_MAX_BYTES },
  fileFilter: (req, file, cb) => {
    const isVideoKey = req.params?.documentType === LIVENESS_VIDEO_KEY;
    const allowed = isVideoKey ? file.mimetype === "video/mp4" : IMAGE_MIMES.includes(file.mimetype);
    if (allowed) return cb(null, true);
    return cb(new Error(isVideoKey ? "Only video/mp4 files are allowed for the liveness video" : `Only ${IMAGE_MIMES.join(", ")} files are allowed`), false);
  },
});

const enforceImageSize = (req, res, next) => {
  if (req.file && req.file.mimetype !== "video/mp4" && req.file.size > IMAGE_MAX_BYTES) {
    return res.status(400).json({ success: false, message: "Image must be 5 MB or smaller" });
  }
  return next();
};

// Multer rejections (wrong type, too large) are the client's mistake: 400, not 500.
const kycMulterSingle = (req, res, next) =>
  kycMulter.single("document")(req, res, (err) => {
    if (!err) return next();
    const message = err.code === "LIMIT_FILE_SIZE" ? "File is too large" : (err.message || "Invalid upload");
    return res.status(400).json({ success: false, message });
  });

/** [multer, size guard, private upload] — spread into a KYC upload route. */
export const kycDocumentUploadMiddlewares = (folderFor) => [
  kycMulterSingle,
  enforceImageSize,
  privateKycDocumentUpload(folderFor),
];
