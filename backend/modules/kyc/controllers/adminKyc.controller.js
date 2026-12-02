/**
 * BARBER ENGINE V1
 * backend/modules/kyc/controllers/adminKyc.controller.js
 * Admin KYC Controller — Phase 6A — 10/10 FROZEN
 *
 * v1.1 — Extracted repeated admin-level permission checks into a single
 * assertAdminLevel() helper (maintainability improvement only — no
 * behavior change, no response/message change, no route change).
 */

import Salon from "../../../models/Salon.js";
import User from "../../../models/User.js";
import NotificationService from "../../../services/NotificationService.js";
import { NOTIFICATION_CHANNEL } from "../../../constants/notification.constants.js";
import { NOTIFICATION_EVENTS } from "../../notifications/constants/notificationEvents.constants.js";
import { Errors, successResponse } from "../../../utils/response.js";
import { APPLICANT_TYPE, FIELD_AGENT_DOCUMENT_KEY_MAP, KYC_STATUS, OWNER_DOCUMENT_KEY_MAP, VERIFICATION_ACTION } from "../constants/kyc.constants.js";
import { toDetailDTO, toListDTO, toSummaryDTO } from "../dto/adminKyc.dto.js";
import KYC from "../models/KYC.js";
import { syncFieldAgentApplicationOnApproval, syncFieldAgentApplicationOnRejection } from "../services/fieldAgentKyc.service.js";
import { approveKYC, assignKYC, getKYCLogs, rejectKYC, requestReupload } from "../services/kyc.service.js";
import { verifyAadhaar, verifyBank, verifyComponentManually, verifyPAN } from "../services/verification.service.js";
import {
  assertManualReason,
  assertMatchesSubmittedAadhaar,
  assertMatchesSubmittedBank,
  assertMatchesSubmittedPAN,
  resolveManualEvidence,
} from "../services/manualVerification.service.js";
import { kycDocumentStorageState, signedKycDocumentUrl } from "../services/kycDocumentStorage.service.js";
import KYCDocument from "../models/KYCDocument.js";
import VerificationLog from "../models/VerificationLog.js";
import { validateApprove, validateAssign, validateReject, validateRequestReupload } from "../validators/kyc.validator.js";

const isValidId = (id) => /^[0-9a-fA-F]{24}$/.test(id);

// ─── KYC Salon-Notification Ambiguity Guard ───────────────
// KYC has no salon reference of its own (ownerId is the only link,
// unique per owner — see models/KYC.js) and models/Salon.js's own
// comment confirms this is intentional/unlinked by design. The old
// `Salon.findOne({ ownerId: kyc.ownerId })` below picked an arbitrary
// one of an owner's salons to notify when the owner has 2+ real
// ones — never a cross-owner leak (ownerId was always the KYC
// subject's own), but a wrong-salon-notified risk for that owner.
// Fails closed instead of guessing, same convention already used for
// resolveSensitiveOwnerSalon/getSalonByOwner elsewhere this session —
// but unlike those, this is a non-blocking, best-effort notification
// path (the surrounding `if (kycSalon) {...}` block already silently
// skips when no salon is found), so "ambiguous" is folded into that
// same existing skip rather than a new 409/error response: the KYC
// decision itself is never affected, only whether a SALON
// notification row gets created for this event. Deliberately NOT
// filtered on approval.status — KYC approval routinely happens while
// a salon is still DRAFT/PENDING, and filtering on APPROVED would
// silently stop notifying the common single-salon case too.
const resolveKycNotificationSalon = async (ownerId) => {
  const candidates = await Salon.find({ ownerId, isDeleted: false }).select("_id").limit(2).lean();
  return candidates.length === 1 ? candidates[0] : null;
};

// ─── Admin Level Guard ─────────────────────────────────────
// ✅ Maintainability fix — was previously repeated inline as
//   if (!["INDIA", "STATE"].includes(admin.adminLevel)) return next(Errors.forbidden("Insufficient privileges"));
// in every write endpoint below. Centralized here so the allowed-levels
// list only needs to change in one place, and every handler stays
// shorter. Throws (rather than returning a value) so it composes with
// the existing `try { ... } catch (err) { next(err) }` pattern already
// present in every handler — no control-flow change at the call sites.
const assertAdminLevel = (admin, allowedLevels, message = "Insufficient privileges") => {
  if (!allowedLevels.includes(admin.adminLevel)) {
    throw Errors.forbidden(message);
  }
};

// ─── Scope Helper ─────────────────────────────────────────
// P0 scalability fix — was `Salon.find(salonFilter).select("ownerId")`
// followed by a JS-side `.map()` + `new Set()` dedup: at PAN-India scale
// (5M+ salons) this pulled every matching salon DOCUMENT into Node
// memory (many salons sharing one owner), then deduped in the
// application process before the real KYC query even ran. Replaced
// with `Salon.distinct("ownerId", salonFilter)`, which pushes both the
// filter AND the deduplication down into MongoDB itself — the database
// returns only the unique ownerId values, never the intervening salon
// documents, and never materializes duplicates in this process at all.
// Same filter, same admin-level branching, same return shape
// (Array<string> | null) — every caller (assertKYCInScope,
// getKYCSummary, listKYCForAdmin) is unaffected.
const getScopedOwnerIds = async (admin) => {
  if (admin.adminLevel === "INDIA") return null;
  const salonFilter = { isDeleted: { $ne: true } };
  if (admin.adminLevel === "STATE")    salonFilter["location.territory.stateRef"]    = admin.stateRef;
  if (admin.adminLevel === "DISTRICT") salonFilter["location.territory.districtRef"] = admin.districtRef;
  const ownerIds = await Salon.distinct("ownerId", salonFilter);
  return ownerIds.filter(Boolean).map((id) => id.toString());
};

// ✅ Fix 2 — Reusable scope guard for write operations
//
// FA-3.1 — getScopedOwnerIds() resolves territory via Salon documents
// (Salon.location.territory.*) — a Field Agent owns no Salon, so that
// resolution can never correctly include a Field Agent's ownerId.
// Field Agent geo-scoping depends on FA-5's zone assignment, which
// does not exist yet. Rather than let a STATE/DISTRICT admin be
// silently excluded (Salon lookup returns nothing, `ownerIds` never
// contains the id, guard would already throw "outside scope" as a
// side effect) or guess an incorrect scoping rule, this fails
// CLOSED explicitly and says why — same net effect as before for a
// STATE/DISTRICT admin, but intentional and documented rather than
// incidental. INDIA-level admins are unaffected (early return above,
// unchanged). OWNER records take the exact original code path,
// byte-for-byte.
const assertKYCInScope = async (kyc, admin) => {
  if (admin.adminLevel === "INDIA") return; // no restriction — unchanged
  if (kyc.applicantType === APPLICANT_TYPE.FIELD_AGENT) {
    throw Errors.forbidden("Field Agent KYC scoping is not yet available at this admin level");
  }
  const ownerIds = await getScopedOwnerIds(admin);
  const ownerId  = kyc.ownerId?._id?.toString() || kyc.ownerId?.toString();
  if (!ownerIds?.includes(ownerId)) {
    throw Errors.forbidden("KYC is outside your admin scope");
  }
};


// ─── KYC Phase 1 — manual verification evidence ───────────────────────
// manualVerification.service.js throws plain Errors with .status; turn
// them into the module's AppErrors so they reach the client as 400/409.
const asHttp = async (fn) => {
  try { return await fn(); } catch (e) {
    if (e?.status === 400) throw Errors.badRequest(e.message);
    if (e?.status === 409) throw Errors.conflict(e.message);
    throw e;
  }
};
// Reads + validates { evidenceDocumentIds, reason } from the body.
const manualEvidenceFrom = (req, kyc, component) => asHttp(async () => ({
  documentIds: await resolveManualEvidence({ kyc, component, evidenceDocumentIds: req.body?.evidenceDocumentIds }),
  reason:      assertManualReason(req.body?.reason),
}));

/**
 * GET /admin/kyc/summary
 */
export const getKYCSummary = async (req, res, next) => {
  try {
    const admin    = req.user;
    const ownerIds = await getScopedOwnerIds(admin);
    const filter   = { isDeleted: { $ne: true } };
    if (ownerIds) filter.ownerId = { $in: ownerIds };

    const [agg] = await KYC.aggregate([
      { $match: filter },
      {
        $group: {
          _id:               null,
          total:             { $sum: 1 },
          draft:             { $sum: { $cond: [{ $eq: ["$status", KYC_STATUS.DRAFT]              }, 1, 0] } },
          pending:           { $sum: { $cond: [{ $eq: ["$status", KYC_STATUS.PENDING]            }, 1, 0] } },
          underReview:       { $sum: { $cond: [{ $eq: ["$status", KYC_STATUS.UNDER_REVIEW]       }, 1, 0] } },
          partiallyVerified: { $sum: { $cond: [{ $eq: ["$status", KYC_STATUS.PARTIALLY_VERIFIED] }, 1, 0] } },
          verified:          { $sum: { $cond: [{ $eq: ["$status", KYC_STATUS.VERIFIED]           }, 1, 0] } },
          rejected:          { $sum: { $cond: [{ $eq: ["$status", KYC_STATUS.REJECTED]           }, 1, 0] } },
          expired:           { $sum: { $cond: [{ $eq: ["$status", KYC_STATUS.EXPIRED]            }, 1, 0] } },
          reverifyRequired:  { $sum: { $cond: [{ $eq: ["$status", KYC_STATUS.REVERIFY_REQUIRED]  }, 1, 0] } },
          highRisk:          { $sum: { $cond: [{ $gt: ["$risk.score", 60]                        }, 1, 0] } },
          manualReviewQueue: { $sum: { $cond: [{ $eq: ["$risk.manualReviewRequired", true]       }, 1, 0] } },
          // KYC Phase 6 — bank verified before the holder-name fix (no
          // verified payout name): payouts blocked until re-verified.
          bankHolderMissing: { $sum: { $cond: [{ $and: [
            { $eq: ["$verification.bank.verified", true] },
            { $in: [{ $ifNull: ["$bank.verifiedHolder.name", null] }, [null, ""]] },
          ] }, 1, 0] } },
        },
      },
    ]);

    return successResponse(res, {
      message: "KYC summary fetched",
      data:    toSummaryDTO(agg || {}),
    });
  } catch (err) { next(err) }
};

/**
 * GET /admin/kyc
 * ✅ Fix 3 — Search in DB before pagination
 */
export const listKYCForAdmin = async (req, res, next) => {
  try {
    const admin = req.user;
    const {
      page      = 1,
      limit     = 20,
      status    = "ALL",
      search    = "",
      bankHolder = "ALL",
      sortBy    = "submittedAt",
      sortOrder = "desc",
    } = req.query;

    const pageNumber  = Math.max(parseInt(page,  10), 1);
    const limitNumber = Math.min(Math.max(parseInt(limit, 10), 1), 100);
    const skip        = (pageNumber - 1) * limitNumber;

    const ownerIds = await getScopedOwnerIds(admin);

    // ✅ Fix 3 — If search, find matching owners first
    let filteredOwnerIds = ownerIds;
    if (search?.trim()) {
      const s = search.trim();
      const ownerFilter = {
        // FA-3.1 — widened from ["OWNER"] so Field Agent KYC records
        // become findable by name/phone/email search once they exist.
        // Purely additive to the search predicate; the route's own
        // requireRole/requireAdminLevel authorization is unchanged.
        role:      { $in: ["OWNER", "FIELD_AGENT"] },
        isDeleted: { $ne: true },
        $or: [
          { name:  { $regex: s, $options: "i" } },
          { phone: { $regex: s, $options: "i" } },
          { email: { $regex: s, $options: "i" } },
        ],
      };
      if (ownerIds) ownerFilter._id = { $in: ownerIds };
      const matchedOwners = await User.find(ownerFilter).select("_id").lean();
      const matchedIds    = matchedOwners.map(o => o._id.toString());
      // Intersection with scope
      filteredOwnerIds = ownerIds
        ? matchedIds.filter(id => ownerIds.includes(id))
        : matchedIds;
    }

    const filter = { isDeleted: { $ne: true } };
    if (filteredOwnerIds) filter.ownerId = { $in: filteredOwnerIds };
    if (status !== "ALL") filter.status  = status;
    // KYC Phase 6 — legacy records: bank verified but no verified payout
    // (holder) name, so payouts are blocked until the bank is re-verified.
    // Same territory scope as every other filter (ownerId above).
    if (bankHolder === "MISSING") {
      filter["verification.bank.verified"] = true;
      filter["bank.verifiedHolder.name"]   = { $in: [null, ""] };
    }

    const SORT_WHITELIST = ["submittedAt", "createdAt"];
    const sortField = SORT_WHITELIST.includes(sortBy) ? sortBy : "submittedAt";
    const sort = { [sortField]: sortOrder === "asc" ? 1 : -1 };

    const [kycs, total] = await Promise.all([
      KYC.find(filter)
        .populate("ownerId",           "name phone email accountStatus")
        .populate("review.assignedTo", "name adminLevel")
        .populate("review.reviewedBy", "name adminLevel")
        .sort(sort)
        .skip(skip)
        .limit(limitNumber)
        .lean(),
      KYC.countDocuments(filter),
    ]);

    return successResponse(res, {
      message: "KYC list fetched",
      data:    kycs.map(toListDTO),
      pagination: {
        page:       pageNumber,
        limit:      limitNumber,
        total,
        totalPages: Math.ceil(total / limitNumber) || 1,
      },
    });
  } catch (err) { next(err) }
};

/**
 * GET /admin/kyc/:id
 * ✅ Fix 1 — use req.user consistently
 */
export const getKYCDetail = async (req, res, next) => {
  try {
    const admin = req.user; // ✅ Fix 1 — was undefined before
    if (!isValidId(req.params.id)) return next(Errors.badRequest("Invalid KYC ID"));

    const kyc = await KYC.findOne({ _id: req.params.id, isDeleted: { $ne: true } })
      .populate("ownerId",                   "name phone email accountStatus createdAt")
      .populate("documents.panCard",         "documentType status originalUrl storage version isCurrentVersion rejectedReason createdAt")
      .populate("documents.aadhaarFront",    "documentType status originalUrl storage version isCurrentVersion rejectedReason createdAt")
      .populate("documents.aadhaarBack",     "documentType status originalUrl storage version isCurrentVersion rejectedReason createdAt")
      .populate("documents.cancelledCheque", "documentType status originalUrl storage version isCurrentVersion rejectedReason createdAt")
      .populate("documents.gstCertificate",  "documentType status originalUrl storage version isCurrentVersion rejectedReason createdAt")
      .populate("documents.selfie",          "documentType status originalUrl storage version isCurrentVersion rejectedReason createdAt")
      .populate("documents.livenessVideo",   "documentType status originalUrl storage version isCurrentVersion rejectedReason createdAt")
      .populate("review.assignedTo",         "name adminLevel")
      .populate("review.reviewedBy",         "name adminLevel")
      .lean();

    if (!kyc) return next(Errors.notFound("KYC not found"));

    // Scope guard
    await assertKYCInScope(kyc, admin);

    const logs = await getKYCLogs(kyc._id);

    return successResponse(res, {
      message: "KYC detail fetched",
      data: {
        ...toDetailDTO(kyc),
        auditLogs: logs.map(l => ({
          id:          l._id,
          action:      l.action,
          source:      l.source,
          field:       l.field       ?? null,
          remarks:     l.remarks     ?? null,
          success:     l.success     ?? true,
          requestId:   l.requestId   ?? null,
          triggeredBy: l.triggeredBy
            ? { id: l.triggeredBy._id, name: l.triggeredBy.name, adminLevel: l.triggeredBy.adminLevel }
            : null,
          // KYC Phase 1 — reviewer role + cited evidence (ids only; never a URL)
          triggeredByRole:     l.triggeredByRole ?? null,
          evidenceDocumentIds: Array.isArray(l.metadata?.evidenceDocumentIds) ? l.metadata.evidenceDocumentIds : [],
          createdAt: l.createdAt,
        })),
      },
    });
  } catch (err) { next(err) }
};

/**
 * PATCH /admin/kyc/:id/approve
 * ✅ Fix 2 — scope check before write
 */
export const approveKYCHandler = async (req, res, next) => {
  try {
    const admin = req.user;
    assertAdminLevel(admin, ["INDIA", "STATE"]);
    if (!isValidId(req.params.id)) return next(Errors.badRequest("Invalid KYC ID"));

    const errors = validateApprove(req.body);
    if (errors.length) return next(Errors.badRequest(errors.join(", ")));

    const kyc = await KYC.findOne({ _id: req.params.id, isDeleted: { $ne: true } });
    if (!kyc) return next(Errors.notFound("KYC not found"));
    if (kyc.status === KYC_STATUS.VERIFIED) return next(Errors.badRequest("KYC already verified"));

    // ✅ Fix 2 — scope guard
    await assertKYCInScope(kyc, admin);

    const updated = await approveKYC({
      kyc,
      adminId:    admin._id,
      adminLevel: admin.adminLevel,
      notes:      req.body.notes?.trim() || null,
      requestId:  req.requestId ?? null,
    });

    //////////////////////////////////////////////////////
    // 📬 NOTIFICATION (non-blocking, after write)
    //////////////////////////////////////////////////////

    // FA-3.1 — explicitly OWNER-only: a Field Agent has no Salon, so
    // this lookup would already return null and skip silently for
    // one, but gating on applicantType makes that intentional rather
    // than incidental. Field Agent's own notification path is a
    // future phase (FA-3.2+), not implemented here.
    // ✅ Fix — resolveKycNotificationSalon() fails closed (null) when
    // the owner has 0 or 2+ real salons, instead of the old unscoped
    // Salon.findOne({ownerId}) guessing one. See its own comment above.
    const kycSalon = kyc.applicantType === APPLICANT_TYPE.OWNER
      ? await resolveKycNotificationSalon(kyc.ownerId)
      : null;
    if (kycSalon) {
      await NotificationService.send({
        recipientId:   kycSalon._id,
        recipientType: "SALON",
        templateKey:   NOTIFICATION_EVENTS.KYC_APPROVED,
        variables:     {},
        title:         "KYC Approved ✅",
        message:       "Your KYC verification has been approved.",
        type:          "SYSTEM",
        priority:      "HIGH",
        actionType:    "OPEN_PROFILE",
        actionUrl:     "/kyc",
        meta:          { kycId: updated._id },
      });
    }

    //////////////////////////////////////////////////////
    // 📬 FA-P2-A — FIELD AGENT NOTIFICATION (non-blocking, after write)
    // The OWNER-only gating above is untouched; this is a separate,
    // additive branch. recipientId is kyc.ownerId directly (the
    // applicant's own User._id — same field OWNER KYC already uses to
    // resolve a Salon above) since no FieldAgent document exists yet
    // at this stage of the applicant journey — see PushProvider/
    // Notification model comments for the full rationale.
    //////////////////////////////////////////////////////
    if (updated.applicantType === APPLICANT_TYPE.FIELD_AGENT) {
      await NotificationService.send(
        {
          recipientId:   kyc.ownerId,
          recipientType: "FIELD_AGENT",
          templateKey:   NOTIFICATION_EVENTS.KYC_APPROVED,
          variables:     {},
          title:         "KYC Approved ✅",
          message:       "Your KYC verification has been approved.",
          type:          "SYSTEM",
          priority:      "HIGH",
          actionType:    "OPEN_PROFILE",
          actionUrl:     "/field-agent/application-status",
          entityType:    "SYSTEM",
          entityId:      updated._id,
          meta:          { kycId: updated._id },
        },
        [NOTIFICATION_CHANNEL.IN_APP, NOTIFICATION_CHANNEL.PUSH]
      );
    }

    //////////////////////////////////////////////////////
    // 🔗 FA-3.2 — FIELD AGENT APPLICATION LIFECYCLE SYNC (durable event,
    // not a direct mutation — the actual FieldAgentApplication
    // transition happens later in modules/kyc/jobs/fieldAgentKycSync
    // .job.js's consumer. Non-blocking, after write — mirrors the
    // notification block above. See fieldAgentKyc.service.js's file
    // header for the full rationale.)
    //////////////////////////////////////////////////////
    if (updated.applicantType === APPLICANT_TYPE.FIELD_AGENT) {
      await syncFieldAgentApplicationOnApproval(updated);
    }

    return successResponse(res, {
      message: "KYC approved successfully",
      data: { id: updated._id, status: updated.status, approvedAt: updated.approvedAt, expiresAt: updated.expiresAt },
    });
  } catch (err) { next(err) }
};

/**
 * PATCH /admin/kyc/:id/reject
 * ✅ Fix 2 — scope check before write
 */
export const rejectKYCHandler = async (req, res, next) => {
  try {
    const admin = req.user;
    assertAdminLevel(admin, ["INDIA", "STATE"]);
    if (!isValidId(req.params.id)) return next(Errors.badRequest("Invalid KYC ID"));

    const errors = validateReject(req.body);
    if (errors.length) return next(Errors.badRequest(errors.join(", ")));

    const kyc = await KYC.findOne({ _id: req.params.id, isDeleted: { $ne: true } });
    if (!kyc) return next(Errors.notFound("KYC not found"));
    if (kyc.status === KYC_STATUS.REJECTED) return next(Errors.badRequest("KYC already rejected"));

    // ✅ Fix 2 — scope guard
    await assertKYCInScope(kyc, admin);

    const updated = await rejectKYC({
      kyc,
      adminId:    admin._id,
      adminLevel: admin.adminLevel,
      reason:     req.body.reason.trim(),
      requestId:  req.requestId ?? null,
    });

    //////////////////////////////////////////////////////
    // 📬 NOTIFICATION (non-blocking, after write)
    //////////////////////////////////////////////////////

    // FA-3.1 — explicitly OWNER-only: a Field Agent has no Salon, so
    // this lookup would already return null and skip silently for
    // one, but gating on applicantType makes that intentional rather
    // than incidental. Field Agent's own notification path is a
    // future phase (FA-3.2+), not implemented here.
    // ✅ Fix — resolveKycNotificationSalon() fails closed (null) when
    // the owner has 0 or 2+ real salons, instead of the old unscoped
    // Salon.findOne({ownerId}) guessing one. See its own comment above.
    const kycSalon = kyc.applicantType === APPLICANT_TYPE.OWNER
      ? await resolveKycNotificationSalon(kyc.ownerId)
      : null;
    if (kycSalon) {
      await NotificationService.send({
        recipientId:   kycSalon._id,
        recipientType: "SALON",
        templateKey:   NOTIFICATION_EVENTS.KYC_REJECTED,
        variables:     { reason: req.body.reason.trim() },
        title:         "KYC Rejected",
        message:       `Your KYC verification was rejected. Reason: ${req.body.reason.trim()}`,
        type:          "SYSTEM",
        priority:      "HIGH",
        actionType:    "OPEN_PROFILE",
        actionUrl:     "/kyc",
        meta:          { kycId: updated._id },
      });
    }

    //////////////////////////////////////////////////////
    // 📬 FA-P2-A — FIELD AGENT NOTIFICATION (non-blocking, after write)
    // See approveKYCHandler's identical block above for the full
    // rationale on recipientId/recipientType.
    //////////////////////////////////////////////////////
    if (updated.applicantType === APPLICANT_TYPE.FIELD_AGENT) {
      await NotificationService.send(
        {
          recipientId:   kyc.ownerId,
          recipientType: "FIELD_AGENT",
          templateKey:   NOTIFICATION_EVENTS.KYC_REJECTED,
          variables:     { reason: req.body.reason.trim() },
          title:         "KYC Rejected",
          message:       `Your KYC verification was rejected. Reason: ${req.body.reason.trim()}`,
          type:          "SYSTEM",
          priority:      "HIGH",
          actionType:    "OPEN_PROFILE",
          actionUrl:     "/field-agent/application-status",
          entityType:    "SYSTEM",
          entityId:      updated._id,
          meta:          { kycId: updated._id },
        },
        [NOTIFICATION_CHANNEL.IN_APP, NOTIFICATION_CHANNEL.PUSH]
      );
    }

    //////////////////////////////////////////////////////
    // 🔗 FA-3.2 — FIELD AGENT APPLICATION LIFECYCLE SYNC
    // (non-blocking, after write — see approveKYCHandler's identical
    // comment above for the full rationale.)
    //////////////////////////////////////////////////////
    if (updated.applicantType === APPLICANT_TYPE.FIELD_AGENT) {
      await syncFieldAgentApplicationOnRejection(updated);
    }

    return successResponse(res, {
      message: "KYC rejected",
      data: { id: updated._id, status: updated.status, rejectedAt: updated.rejectedAt, reason: req.body.reason.trim() },
    });
  } catch (err) { next(err) }
};

/**
 * PATCH /admin/kyc/:id/assign
 * ✅ Fix 2 — scope check before write
 */
export const assignKYCHandler = async (req, res, next) => {
  try {
    const admin = req.user;
    assertAdminLevel(admin, ["INDIA", "STATE"]);
    if (!isValidId(req.params.id)) return next(Errors.badRequest("Invalid KYC ID"));

    const errors = validateAssign(req.body);
    if (errors.length) return next(Errors.badRequest(errors.join(", ")));

    const kyc = await KYC.findOne({ _id: req.params.id, isDeleted: { $ne: true } });
    if (!kyc) return next(Errors.notFound("KYC not found"));

    // ✅ Fix 2 — scope guard
    await assertKYCInScope(kyc, admin);

    const updated = await assignKYC({
      kyc,
      assignToId: req.body.assignTo,
      adminId:    admin._id,
      adminLevel: admin.adminLevel,
      requestId:  req.requestId ?? null,
    });

    return successResponse(res, {
      message: "KYC assigned successfully",
      data: { id: updated._id, status: updated.status, assignedTo: updated.review.assignedTo },
    });
  } catch (err) { next(err) }
};

/**
 * PATCH /admin/kyc/:id/request-reupload
 * ✅ Fix 2 — scope check before write
 */
export const requestReuploadHandler = async (req, res, next) => {
  try {
    const admin = req.user;
    assertAdminLevel(admin, ["INDIA", "STATE"]);
    if (!isValidId(req.params.id)) return next(Errors.badRequest("Invalid KYC ID"));

    const errors = validateRequestReupload(req.body);
    if (errors.length) return next(Errors.badRequest(errors.join(", ")));

    const kyc = await KYC.findOne({ _id: req.params.id, isDeleted: { $ne: true } });
    if (!kyc) return next(Errors.notFound("KYC not found"));

    // ✅ Fix 2 — scope guard
    await assertKYCInScope(kyc, admin);

    const updated = await requestReupload({
      kyc,
      documentType: req.body.documentType,
      reason:       req.body.reason.trim(),
      adminId:      admin._id,
      adminLevel:   admin.adminLevel,
      requestId:    req.requestId ?? null,
    });

    return successResponse(res, {
      message: "Re-upload requested successfully",
      data: {
        id:           updated._id,
        status:       updated.status,
        documentType: req.body.documentType,
        reason:       req.body.reason.trim(),
      },
    });
  } catch (err) { next(err) }
};

// ─── Phase 6B — Verification Endpoints ───────────────────
/**
 * PATCH /admin/kyc/:id/verify-pan
 */
export const verifyPANHandler = async (req, res, next) => {
  try {
    const admin = req.user;
    assertAdminLevel(admin, ["INDIA", "STATE"]);
    if (!isValidId(req.params.id)) return next(Errors.badRequest("Invalid KYC ID"));

    const { panNumber, nameOnPAN } = req.body;
    if (!panNumber?.trim()) return next(Errors.badRequest("panNumber is required"));
    if (!/^[A-Z]{5}[0-9]{4}[A-Z]{1}$/.test(panNumber.trim().toUpperCase())) {
      return next(Errors.badRequest("Invalid PAN format. Expected: ABCDE1234F"));
    }

    const kyc = await KYC.findOne({ _id: req.params.id, isDeleted: { $ne: true } });
    if (!kyc) return next(Errors.notFound("KYC not found"));
    await assertKYCInScope(kyc, admin);

    // KYC Phase 1 — evidence + reason + the applicant's own PAN only.
    const evidence = await manualEvidenceFrom(req, kyc, "pan");
    await asHttp(async () => assertMatchesSubmittedPAN(kyc, panNumber.trim().toUpperCase()));

    const { success, result } = await verifyPAN({
      kyc, panNumber: panNumber.trim().toUpperCase(),
      nameOnPAN: nameOnPAN?.trim() || null,
      adminId: admin._id, adminLevel: admin.adminLevel,
      requestId: req.requestId ?? null,
      evidence,
    });

    return successResponse(res, {
      message: success ? "PAN verified successfully" : "PAN verification failed",
      data: {
        id:          kyc._id,
        status:      kyc.status,
        level:       kyc.verificationLevel,
        panVerified: kyc.verification.pan.verified,
        maskedPAN:   kyc.identity.pan.maskedNumber,
        source:      result.source,
        remarks:     result.remarks,
      },
    });
  } catch (err) { next(err) }
};

/**
 * PATCH /admin/kyc/:id/verify-aadhaar
 */
export const verifyAadhaarHandler = async (req, res, next) => {
  try {
    const admin = req.user;
    assertAdminLevel(admin, ["INDIA", "STATE"]);
    if (!isValidId(req.params.id)) return next(Errors.badRequest("Invalid KYC ID"));

    // KYC Phase 1 — the FULL 12-digit Aadhaar (Verhoeff-checked) that must
    // equal the applicant's own submitted number; last-four matching is gone.
    const aadhaarNumber = String(req.body?.aadhaarNumber ?? "").replace(/\s/g, "");
    if (!/^\d{12}$/.test(aadhaarNumber)) {
      return next(Errors.badRequest("aadhaarNumber (all 12 digits) is required — last-four-digit verification is no longer accepted"));
    }

    const kyc = await KYC.findOne({ _id: req.params.id, isDeleted: { $ne: true } });
    if (!kyc) return next(Errors.notFound("KYC not found"));
    await assertKYCInScope(kyc, admin);

    const evidence = await manualEvidenceFrom(req, kyc, "aadhaar");
    await asHttp(async () => assertMatchesSubmittedAadhaar(kyc, aadhaarNumber));

    const { success, result } = await verifyAadhaar({
      kyc, aadhaarNumber,
      adminId: admin._id, adminLevel: admin.adminLevel,
      evidence,
      requestId: req.requestId ?? null,
    });

    return successResponse(res, {
      message: success ? "Aadhaar verified successfully" : "Aadhaar verification failed",
      data: {
        id:              kyc._id,
        status:          kyc.status,
        level:           kyc.verificationLevel,
        aadhaarVerified: kyc.verification.aadhaar.verified,
        maskedAadhaar:   kyc.identity.aadhaar.maskedNumber,
        source:          result.source,
        remarks:         result.remarks,
      },
    });
  } catch (err) { next(err) }
};

/**
 * PATCH /admin/kyc/:id/verify-bank
 */
export const verifyBankHandler = async (req, res, next) => {
  try {
    const admin = req.user;
    assertAdminLevel(admin, ["INDIA", "STATE"]);
    if (!isValidId(req.params.id)) return next(Errors.badRequest("Invalid KYC ID"));

    // Bank holder-name fix — the admin never supplies the applicant's
    // name. `holderNameOnEvidence` (older panels send it as
    // `accountHolder`) is the name the admin reads on the bank evidence;
    // it is only used for an evidence-based holder review and never
    // overwrites the applicant's submitted name. `bankName` is ignored
    // (the applicant's submitted bank name is kept).
    const { accountNumber, ifsc } = req.body;
    const nameOnEvidence = (req.body.holderNameOnEvidence ?? req.body.accountHolder ?? "").toString().trim();
    const exceptionType  = req.body.holderNameException ?? null;
    if (!accountNumber?.trim()) return next(Errors.badRequest("accountNumber is required"));
    if (accountNumber.trim().replace(/\D/g,'').length < 9 || accountNumber.trim().replace(/\D/g,'').length > 18) {
      return next(Errors.badRequest("Account number must be 9–18 digits"));
    }
    if (!ifsc?.trim()) return next(Errors.badRequest("ifsc is required"));
    if (!/^[A-Z]{4}0[A-Z0-9]{6}$/.test(ifsc.trim().toUpperCase())) {
      return next(Errors.badRequest("Invalid IFSC format. Expected: ABCD0123456"));
    }

    const kyc = await KYC.findOne({ _id: req.params.id, isDeleted: { $ne: true } });
    if (!kyc) return next(Errors.notFound("KYC not found"));
    await assertKYCInScope(kyc, admin);

    // KYC Phase 1 — evidence + reason, and ONLY the applicant's own
    // submitted account (an admin can never verify, i.e. redirect
    // payouts to, a different account).
    const evidence = await manualEvidenceFrom(req, kyc, "bank");
    await asHttp(async () => assertMatchesSubmittedBank(kyc, { accountNumber: accountNumber.trim(), ifsc: ifsc.trim() }));

    const { success, result, holderCheck, reviewRequired } = await verifyBank({
      kyc,
      accountNumber:  accountNumber.trim(),
      ifsc:           ifsc.trim().toUpperCase(),
      bankName:       kyc.bank?.bankName ?? null,
      adminId:        admin._id,
      adminLevel:     admin.adminLevel,
      requestId:      req.requestId ?? null,
      evidence,
      holderReview:   nameOnEvidence ? { nameOnEvidence, exceptionType } : null,
    });

    return successResponse(res, {
      message: success ? "Bank verified successfully"
        : reviewRequired ? "Bank account is valid, but the holder name needs an evidence-based review"
        : "Bank verification failed",
      data: {
        id:            kyc._id,
        status:        kyc.status,
        level:         kyc.verificationLevel,
        bankVerified:  kyc.verification.bank.verified,
        maskedAccount: kyc.bank.maskedAccount,
        pennyDrop:     kyc.bank.pennyDropStatus,
        source:        result.source,
        remarks:       result.remarks,
        holderCheck,
        holderReviewRequired: !!reviewRequired,
        verifiedHolderName:   kyc.bank.verifiedHolder?.name ?? null,
        verifiedHolderSource: kyc.bank.verifiedHolder?.source ?? null,
      },
    });
  } catch (err) { next(err) }
};
/**
 * PATCH /admin/kyc/:id/verify-face      body: { evidenceDocumentIds, reason }
 * PATCH /admin/kyc/:id/verify-liveness  body: { evidenceDocumentIds, reason }
 * KYC Phase 1 — authorised MANUAL face / liveness verification, for an
 * applicant who could not use the automated Cashfree check. Evidence:
 * face = selfie + a photo ID (PAN card or Aadhaar front); liveness = the
 * applicant's uploaded liveness VIDEO (a still image is never accepted).
 * INDIA/STATE admins within territory scope, same as the other verifies.
 */
const manualComponentHandler = (component) => async (req, res, next) => {
  try {
    const admin = req.user;
    assertAdminLevel(admin, ["INDIA", "STATE"]);
    if (!isValidId(req.params.id)) return next(Errors.badRequest("Invalid KYC ID"));

    const kyc = await KYC.findOne({ _id: req.params.id, isDeleted: { $ne: true } });
    if (!kyc) return next(Errors.notFound("KYC not found"));
    await assertKYCInScope(kyc, admin);
    if (kyc.verification?.[component]?.verified === true) {
      return next(Errors.conflict(`${component} is already verified`));
    }

    const evidence = await manualEvidenceFrom(req, kyc, component);
    await verifyComponentManually({
      kyc, component, adminId: admin._id, adminLevel: admin.adminLevel, evidence, requestId: req.requestId ?? null,
    });

    return successResponse(res, {
      message: `${component === "face" ? "Face" : "Liveness"} verified manually`,
      data: {
        id: kyc._id,
        status: kyc.status,
        [`${component}Verified`]: true,
        source: "MANUAL",
        evidenceDocumentIds: evidence.documentIds,
      },
    });
  } catch (err) { next(err) }
};
export const verifyFaceManualHandler = manualComponentHandler("face");
export const verifyLivenessManualHandler = manualComponentHandler("liveness");

/**
 * GET /admin/kyc/:id/documents/:documentKey/view
 * KYC Phase 1 — the ONLY way to see a KYC document. Same level + territory
 * scope as the KYC detail itself; returns a signed URL valid for a few
 * minutes (never stored, never logged). Every view is written to the
 * immutable VerificationLog (who, when, which document — not the URL).
 */
export const viewKycDocumentHandler = async (req, res, next) => {
  try {
    const admin = req.user;
    assertAdminLevel(admin, ["INDIA", "STATE", "DISTRICT"]);
    if (!isValidId(req.params.id)) return next(Errors.badRequest("Invalid KYC ID"));
    const documentKey = req.params.documentKey;
    if (!OWNER_DOCUMENT_KEY_MAP[documentKey] && !FIELD_AGENT_DOCUMENT_KEY_MAP[documentKey]) {
      return next(Errors.badRequest("Unknown document"));
    }

    const kyc = await KYC.findOne({ _id: req.params.id, isDeleted: { $ne: true } }).select("ownerId applicantType documents");
    if (!kyc) return next(Errors.notFound("KYC not found"));
    await assertKYCInScope(kyc, admin);

    const docId = kyc.documents?.[documentKey];
    const doc = docId ? await KYCDocument.findOne({ _id: docId, kycId: kyc._id, isDeleted: { $ne: true } }).select("originalUrl storage documentType mimeType version").lean() : null;
    const view = doc ? signedKycDocumentUrl(doc) : null;
    if (!view) return next(Errors.notFound("Document not uploaded"));

    await VerificationLog.create({
      kycId: kyc._id, ownerId: kyc.ownerId,
      action: VERIFICATION_ACTION.DOCUMENT_VIEWED,
      triggeredBy: admin._id, triggeredByRole: admin.adminLevel,
      field: documentKey, success: true, requestId: req.requestId ?? null,
      metadata: { documentId: String(doc._id), version: doc.version ?? 1, storage: kycDocumentStorageState(doc) },
    });

    res.set("Cache-Control", "no-store");
    return successResponse(res, {
      message: "Document link created",
      data: {
        documentKey,
        documentId: doc._id,
        mimeType:   doc.mimeType ?? null,
        url:        view.url,
        expiresAt:  view.expiresAt,
        storage:    kycDocumentStorageState(doc),
        legacyPublic: view.legacyPublic,
      },
    });
  } catch (err) { next(err) }
};
