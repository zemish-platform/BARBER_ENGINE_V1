///////////////////////////////////////////////////////////
// SALON ONBOARDING CONTROLLER — FINAL ZOMATO GRADE
///////////////////////////////////////////////////////////

import mongoose from "mongoose";
import Chair from "../models/Chair.js";
import Salon from "../models/Salon.js";
import SalonMedia from "../models/SalonMedia.js";
import Service, { SERVICE_ABOUT_ICONS, SERVICE_BENEFIT_ICONS } from "../models/Service.js";
import Staff from "../models/Staff.js";
import User from "../models/User.js";
import { assignAdminByDistrict } from "../services/adminAssign.service.js";
import geoService from "../services/geo.service.js";
import { invalidateAllNextSlotCache } from "../services/slotEngine.service.js";
import logger from "../utils/logger.js";

///////////////////////////////////////////////////////////
// MULTI-SALON ONBOARDING IDENTITY — Phase 1 (additive)
//
// ZEMISH's confirmed business rule: one owner may legitimately own
// multiple independent salons. Every wizard step below used to
// resolve "the" salon purely via Salon.findOne({ownerId}) — correct
// only while an owner has exactly one. buildOnboardingSalonFilter()
// is the single shared resolution rule every step now uses:
//
//   - salonId provided (new clients, via POST startOnboarding below)
//     → {_id: salonId, ownerId, isDeleted:false}. A foreign or
//     invalid salonId matches nothing — every call site's EXISTING
//     "Salon not found" handling covers this unchanged, so an invalid
//     ID and someone else's real ID are indistinguishable in the
//     response. This is the authorization check — not a separate
//     step, but a property of the query itself.
//
//   - salonId absent (every current real caller — this field does
//     not exist in any shipped client yet) → {ownerId}, BYTE-
//     IDENTICAL to this file's behavior before this change. Nothing
//     changes for an unmigrated client or an owner with one salon.
///////////////////////////////////////////////////////////

const buildOnboardingSalonFilter = ({ ownerId, salonId }) => {
  if (salonId === undefined || salonId === null || salonId === "") {
    return { ownerId }; // unchanged legacy fallback
  }
  if (!mongoose.Types.ObjectId.isValid(salonId)) {
    return { _id: null }; // deliberately matches nothing
  }
  return { _id: salonId, ownerId, isDeleted: false };
};

///////////////////////////////////////////////////////////
// SERVICES-MODULE SALON RESOLUTION (F-3)
//
// Used ONLY by the Services catalogue operations (saveServices, and
// getReview when the Services screen asks for includeInactive=true).
//
//   - salonId provided → buildOnboardingSalonFilter() above: the query
//     itself enforces {_id, ownerId, isDeleted:false}, so a foreign or
//     invalid id simply matches nothing (404).
//   - salonId absent  → NEVER an arbitrary Salon.findOne({ownerId}).
//     Resolves only when the owner has exactly ONE non-deleted salon
//     (every single-salon owner and every old installed app keeps
//     working unchanged); two or more fails closed with
//     AMBIGUOUS_SALON (409) instead of writing to a guessed salon.
//
// Returns { filter } or { error: "NOT_FOUND" | "AMBIGUOUS" }.
///////////////////////////////////////////////////////////
const resolveServicesSalonFilter = async ({ ownerId, salonId, session = null }) => {
  if (salonId !== undefined && salonId !== null && salonId !== "") {
    return { filter: buildOnboardingSalonFilter({ ownerId, salonId }) };
  }
  let query = Salon.find({ ownerId, isDeleted: { $ne: true } }).select("_id").limit(2);
  if (session) query = query.session(session);
  const candidates = await query.lean();
  if (candidates.length === 0) return { error: "NOT_FOUND" };
  if (candidates.length > 1) return { error: "AMBIGUOUS" };
  return { filter: { _id: candidates[0]._id } };
};

const AMBIGUOUS_SALON_BODY = {
  success: false,
  code: "AMBIGUOUS_SALON",
  message: "You own more than one salon. Specify salonId to select which one.",
};

// Same {isClosed:true}-for-every-day default already proven and
// shipped in controllers/salon.controller.js#onboardSalon (Phase 0)
// — Salon.js's DayScheduleSchema requires open/close on every day
// unless isClosed, so a genuinely new Salon.create() call needs this
// to pass validation. Not an invented working-hours value — saveTimings
// below overwrites it with the owner's real hours in the normal flow.
const DRAFT_TIMINGS = {
  monday: { isClosed: true }, tuesday: { isClosed: true }, wednesday: { isClosed: true },
  thursday: { isClosed: true }, friday: { isClosed: true }, saturday: { isClosed: true }, sunday: { isClosed: true },
};

///////////////////////////////////////////////////////////
// STEP 0 — START A NEW SALON ONBOARDING (explicit identity)
// Endpoint: POST /api/salon/onboarding/start
//
// Creates ONE new, independent DRAFT Salon and returns its salonId —
// the client then carries that id through every subsequent step
// (basic-info, location, ..., submit). This is a DELIBERATE action:
// the client must only call this when the owner explicitly chooses
// "Add a new salon" — never automatically on login/app-resume (an
// owner resuming an unfinished draft already has its salonId in
// local storage from when it was created, and should reuse that,
// not call this again). Idempotency-Key (existing middleware, see
// routes/salon.onboarding.routes.js) protects a double-tap/retry of
// the SAME "start" action from creating two drafts; omitting the
// header means every call is treated as a genuinely new, deliberate
// start — consistent with how onboardSalon's own Idempotency-Key
// usage already works (Phase 0).
///////////////////////////////////////////////////////////

export const startOnboarding = async (req, res) => {
  try {
    const ownerId = req.user?._id;

    if (!ownerId) {
      return res.status(401).json({
        success: false,
        message: "Authentication required",
      });
    }

    // onboarding.step has a schema floor of min:1 (models/Salon.js) —
    // there is no "step 0" state in this schema's design, so this
    // omits the field entirely and lets the schema default (1) apply,
    // same floor saveBasicInfo's own $max:{"onboarding.step":1} already
    // assumes.
    const salon = await Salon.create({
      ownerId,
      basicInfo: { shopName: "Untitled Salon Draft", category: "UNISEX" },
      timings: DRAFT_TIMINGS,
      approval: { status: "DRAFT" },
      isDeleted: false,
    });

    return res.status(201).json({
      success: true,
      message: "New salon draft created",
      data: {
        salonId: salon._id,
        onboardingStep: salon.onboarding.step,
        status: salon.approval.status,
      },
    });

  } catch (error) {
    console.error("START_ONBOARDING_ERROR:", error);

    return res.status(500).json({
      success: false,
      message: error.message || "Internal server error",
    });
  }
};

///////////////////////////////////////////////////////////
// STEP 1 — SAVE BASIC INFO (UNCHANGED — PERFECT)
///////////////////////////////////////////////////////////

export const saveBasicInfo = async (req, res) => {
  try {
    const ownerId = req.user?._id;

    if (!ownerId) {
      return res.status(401).json({
        success: false,
        message: "Authentication required",
      });
    }

    const {
      salonId,
      shopName,
      category,
      tagline,
      since,
      amenities,
      tier,
      setupType,
      specializations,
      capabilities,
      privacySetup,
      whatsapp,
      brandName,
      branchCode,
      experience,
      gstStatus,
    } = req.body;

    if (!shopName || !category) {
      return res.status(400).json({
        success: false,
        message: "shopName and category required",
      });
    }

    const cleanName = shopName.trim();
    const cleanCategory = category.trim().toUpperCase();
    const cleanTagline = tagline?.trim() || null;

    if (cleanName.length < 3) {
      return res.status(400).json({
        success: false,
        message: "Shop name too short",
      });
    }

    const allowedCategories = [
      "MEN_ONLY",
      "WOMEN_ONLY",
      "UNISEX",
    ];
    const finalCategory = allowedCategories.includes(cleanCategory)
      ? cleanCategory
      : "UNISEX";

    const allowedSalonTypes = [
      "STANDARD",
      "PREMIUM",
      "LUXURY",
    ];
    const finalTier = allowedSalonTypes.includes(tier)
      ? tier
      : "STANDARD";

    const allowedSetupTypes = ["PROPER_SHOP", "OPEN_SETUP"];
    const finalSetupType = allowedSetupTypes.includes(setupType)
      ? setupType
      : "PROPER_SHOP";

    const allowedPrivacy = ["SEPARATE", "MIXED"];
    const finalPrivacy = allowedPrivacy.includes(privacySetup)
      ? privacySetup
      : "MIXED";

    // SALON GST — same allow-list-with-safe-default pattern as
    // setupType/privacySetup above. Any value other than exactly
    // "REGISTERED" (including undefined/omitted) defaults to
    // UNREGISTERED — never silently becomes REGISTERED.
    const finalGstStatus = gstStatus === "REGISTERED" ? "REGISTERED" : "UNREGISTERED";

    const updatePayload = {
      "basicInfo.shopName": cleanName,
      "basicInfo.category": finalCategory,
      "basicInfo.tagline": cleanTagline,
      "basicInfo.since": since ?? null,
      "basicInfo.tier": finalTier,
      "basicInfo.whatsapp": whatsapp ?? null,
      "basicInfo.brandName": brandName ?? null,
      "basicInfo.branchCode": branchCode ?? null,
      "basicInfo.experience": experience ?? null,

      "specializations": Array.isArray(specializations)
        ? specializations
        : [],

      "capabilities": Array.isArray(capabilities)
        ? capabilities
        : [],
      "basicInfo.setupType": finalSetupType,
      "basicInfo.privacySetup": finalPrivacy,
      "basicInfo.gstStatus": finalGstStatus,

      "basicInfo.amenities.hasAC": amenities?.hasAC ?? false,
      "basicInfo.amenities.hasParking": amenities?.hasParking ?? false,
      "basicInfo.amenities.hasWifi": amenities?.hasWifi ?? false,
      "basicInfo.amenities.waitingArea": amenities?.waitingArea ?? false,
      "basicInfo.amenities.restroom": amenities?.restroom ?? false,

      "location.geo.type": "Point",
      "location.geo.coordinates": [0, 0],
      "approval.status": "DRAFT",

      $max: {
        "onboarding.step": 1,
      },
    };

    // salonId provided → this owner must already own that exact,
    // non-deleted salon (created via startOnboarding). NEVER upsert
    // here — upsert:true would recreate the exact silent-overwrite /
    // wrong-document risk this phase exists to close. salonId absent
    // → unchanged legacy path (upsert on {ownerId} alone), for any
    // client not yet updated to send one.
    const salon = salonId
      ? await Salon.findOneAndUpdate(
          buildOnboardingSalonFilter({ ownerId, salonId }),
          { $set: updatePayload },
          { new: true, runValidators: false }
        )
      : await Salon.findOneAndUpdate(
          { ownerId },
          { $set: updatePayload, $setOnInsert: { ownerId } },
          { new: true, upsert: true, runValidators: false }
        );

    if (!salon) {
      return res.status(404).json({
        success: false,
        message: "Salon not found",
      });
    }

    return res.status(200).json({
      success: true,
      message: "Basic info saved successfully",
      data: {
        salonId: salon._id,
        onboardingStep: salon.onboarding?.step,
        status: salon.approval?.status,
        basicInfo: salon.basicInfo,
      },
    });

  } catch (error) {
    console.error("SAVE_BASIC_INFO_ERROR:", error);

    return res.status(500).json({
      success: false,
      message: error.message || "Internal server error"
    });
  }
};

///////////////////////////////////////////////////////////
// 🔥 STEP 2 — SAVE LOCATION (FINAL ZOMATO VERSION)
///////////////////////////////////////////////////////////

export const saveLocation = async (req, res) => {
  try {
    const ownerId = req.user?._id;

    if (!ownerId) {
      return res.status(401).json({
        success: false,
        message: "Authentication required",
      });
    }

    const { salonId, address, lat, lng } = req.body;

    //////////////////////////////////////////////////////
    // VALIDATION
    //////////////////////////////////////////////////////

    const latNum = Number(lat);
    const lngNum = Number(lng);

    if (
      isNaN(latNum) ||
      isNaN(lngNum) ||
      latNum < -90 ||
      latNum > 90 ||
      lngNum < -180 ||
      lngNum > 180
    ) {
      return res.status(400).json({
        success: false,
        message: "Valid lat & lng required",
      });
    }

    //////////////////////////////////////////////////////
    // 🔥 GEO DETECT (PINCODE + REDIS BASED)
    //////////////////////////////////////////////////////

    const location = await geoService.detectLocation(latNum, lngNum);
    if (!location) {
      return res.status(400).json({
        success: false,
        message: "Service not available in this area",
      });
    }

    //////////////////////////////////////////////////////
    // 🔥 ADMIN ASSIGN (FIXED)
    //////////////////////////////////////////////////////

    const existingSalon = await Salon.findOne(buildOnboardingSalonFilter({ ownerId, salonId })).select('assignedAdmin').lean();
    if (salonId && !existingSalon) {
      return res.status(404).json({ success: false, message: "Salon not found" });
    }
    if (existingSalon?.assignedAdmin) {
      await User.findByIdAndUpdate(
        existingSalon.assignedAdmin,
        { $unset: { lastAssignedAt: 1 } }
      );
    }
    

    const admin = await assignAdminByDistrict({
      districtRef: location.districtRef,
      stateRef: location.stateRef,
    });

    //////////////////////////////////////////////////////
    // 💾 SAVE LOCATION
    //////////////////////////////////////////////////////

    // ✅ FIRST DEFINE
    const validAdmin =
      admin && mongoose.Types.ObjectId.isValid(admin)
        ? admin
        : null;

    // 💾 THEN SAVE — same upsert-only-when-salonId-absent rule as
    // saveBasicInfo above; never upsert once a salonId is supplied.
    const locationSet = {
      "location.address": address?.trim() || null,

      "location.geo": {
        type: "Point",
        coordinates: [lngNum, latNum],
      },

      "location.territory.countryRef": location.countryRef,
      "location.territory.stateRef": location.stateRef,
      "location.territory.districtRef": location.districtRef,
      "location.territory.cityRef": location.cityRef,
      "location.territory.pincodeRef": location.pincodeRef,

      assignedAdmin: validAdmin,
    };

    const salon = salonId
      ? await Salon.findOneAndUpdate(
          buildOnboardingSalonFilter({ ownerId, salonId }),
          { $set: locationSet, $max: { "onboarding.step": 2 } },
          { new: true, runValidators: false }
        )
      : await Salon.findOneAndUpdate(
          { ownerId },
          { $set: locationSet, $setOnInsert: { ownerId }, $max: { "onboarding.step": 2 } },
          { new: true, upsert: true, runValidators: false }
        );

    if (!salon) {
      return res.status(404).json({
        success: false,
        message: "Salon not found",
      });
    }

    //////////////////////////////////////////////////////
    // RESPONSE
    //////////////////////////////////////////////////////

    return res.status(200).json({
      success: true,
      message: "Location saved successfully",
      data: {
        cityRef: location.cityRef,
        districtRef: location.districtRef,
        stateRef: location.stateRef,
        pincodeRef: location.pincodeRef,
        onboardingStep: salon?.onboarding?.step || 2,
        ////////////////////////////////////////////////////////
        // 🧑‍💼 ADMIN RESPONSE (PRO)
        ////////////////////////////////////////////////////////
        assignedAdmin: validAdmin,
      },
    });

  } catch (error) {
    console.error("SAVE_LOCATION_ERROR:", {
      message: error.message,
      stack: error.stack,
    });

    return res.status(500).json({
      success: false,
      message: "Internal server error",
    });
  }
};

///////////////////////////////////////////////////////////
// SEARCH TAGS — auto-generated from name + category +
// applicableFor (see Service model NOTE 3). Never accept
// owner-entered tags — spam risk.
///////////////////////////////////////////////////////////

const generateSearchTags = (name, category, applicableFor) => {
  const tags = new Set();

  const nameWords = name.toLowerCase().trim().split(/\s+/).filter((w) => w.length > 1);
  nameWords.forEach((w) => tags.add(w));
  if (nameWords.length > 1) tags.add(name.toLowerCase().trim());

  if (category) tags.add(category.toLowerCase().replace(/_/g, " "));

  if (applicableFor === "MEN")   tags.add("men");
  if (applicableFor === "WOMEN") tags.add("women");

  return Array.from(tags);
};

///////////////////////////////////////////////////////////
// 🔥 STEP 3 — SAVE SERVICES (TRANSACTION SAFE)
///////////////////////////////////////////////////////////

export const saveServices = async (req, res) => {
  const session = await mongoose.startSession();

  try {
    session.startTransaction();

    const ownerId = req.user?._id;

    //////////////////////////////////////////////////////
    // 🔒 AUTH CHECK
    //////////////////////////////////////////////////////
    if (!ownerId) {
      await session.abortTransaction();
      session.endSession();

      return res.status(401).json({
        success: false,
        message: "Authentication required",
      });
    }

    const { salonId, services } = req.body;

    // F-1 — true only from a client that loaded the FULL catalogue
    // (active + inactive, via GET /review?includeInactive=true). Only
    // then does "an inactive service is missing from the payload" mean
    // the owner deleted it. Older clients never saw inactive services,
    // so their omission must never be treated as a delete.
    const includesInactive = req.body?.includesInactive === true;

    //////////////////////////////////////////////////////
    // 📦 VALIDATION
    //////////////////////////////////////////////////////
    if (!Array.isArray(services) || services.length === 0) {
      await session.abortTransaction();
      session.endSession();

      return res.status(400).json({
        success: false,
        message: "Services array required",
      });
    }

    //////////////////////////////////////////////////////
    // 🚫 DUPLICATE CHECK (REQUEST LEVEL)
    //////////////////////////////////////////////////////
    // Active services only — mirrors the Service unique index
    // ({salonId,name}, partial on isActive:true). An inactive service
    // may legitimately share a name with an active one, and the full
    // catalogue (F-1) now carries both.
    const names = services
      .filter((s) => s?.isActive !== false)
      .map((s) => s.name?.trim().toLowerCase());

    if (new Set(names).size !== names.length) {
      await session.abortTransaction();
      session.endSession();

      return res.status(400).json({
        success: false,
        message: "Duplicate service names in request",
      });
    }

    //////////////////////////////////////////////////////
    // 🔍 GET SALON
    //////////////////////////////////////////////////////
    // F-3 — verified salonId, or the owner's only salon; never a guess.
    const resolved = await resolveServicesSalonFilter({ ownerId, salonId, session });

    if (resolved.error === "AMBIGUOUS") {
      await session.abortTransaction();
      session.endSession();

      return res.status(409).json(AMBIGUOUS_SALON_BODY);
    }

    const salon = resolved.filter
      ? await Salon.findOne(resolved.filter).session(session)
      : null;

    if (!salon) {
      await session.abortTransaction();
      session.endSession();

      return res.status(404).json({
        success: false,
        message: "Salon not found",
      });
    }

    //////////////////////////////////////////////////////
    // 🚫 STATUS CHECK
    //////////////////////////////////////////////////////
    if (!["DRAFT", "APPROVED"].includes(salon.approval?.status)) {
      await session.abortTransaction();
      session.endSession();

      return res.status(400).json({
        success: false,
        message: "Salon not editable",
      });
    }

    //////////////////////////////////////////////////////
    // 🚫 STEP CHECK
    //////////////////////////////////////////////////////
    if (salon.onboarding?.step < 2) {
      await session.abortTransaction();
      session.endSession();

      return res.status(400).json({
        success: false,
        message: "Complete previous steps first",
      });
    }

    //////////////////////////////////////////////////////
    // 🔍 FETCH EXISTING SERVICES — needed to diff against
    // the incoming array instead of destroying everything.
    //////////////////////////////////////////////////////
    // .select("_id") + .lean() — only _id is ever read from these
    // documents below (existingById.get(...)._id / removedIds mapping);
    // hydrating full Mongoose documents (description, images[], etc.)
    // here was pure unnecessary overhead with zero behavioral difference.
    // F-1/F-2 — isActive (delete guard) + the current buffer/grace
    // values, so a field the client did not send is preserved instead
    // of being reset to a default or null.
    const existingServices = await Service.find(
      { salonId: salon._id, isDeleted: false }
    )
      .select("_id isActive buffer bufferMin bufferMax autoCompleteGraceMinutes autoNoShowGraceMinutes tagline originalPrice aboutIcon aboutImage benefitIcons stepDetails brandLogos introVideoSeconds stepVideos preCare postCare safetyNotes")
      .session(session)
      .lean();

    const existingById = new Map(
      existingServices.map((s) => [s._id.toString(), s])
    );

    //////////////////////////////////////////////////////
    // 🛠 VALIDATE + SPLIT INCOMING SERVICES
    // Item has a matching existing _id  → update in place
    // Item has no (or unrecognized) _id → insert as new
    // PRESERVES _id + bookingCount for every edited service
    // — Booking.serviceRefs and discovery ranking depend on
    // the _id never changing under an edit/toggle.
    //////////////////////////////////////////////////////
    const updateOps = [];
    const newDocs   = [];
    const keptIds   = new Set();

    for (const item of services) {
      // Number(item.price) / Number(item.duration) — NOT typeof checks —
      // to preserve existing behavior for numeric strings (e.g. "300",
      // which already worked via JS's implicit coercion in the original
      // `<= 0` comparisons and in Math.round below). This only closes the
      // gap where a genuinely non-numeric value (e.g. "abc") previously
      // slipped past `"abc" <= 0` (always false — NaN comparisons are
      // never true) and was written to Mongo as a literal NaN via
      // Math.round(NaN) / a bare NaN duration.
      if (
        !item.name ||
        isNaN(Number(item.price))    || Number(item.price)    <= 0 ||
        isNaN(Number(item.duration)) || Number(item.duration) <= 0
      ) {
        throw new Error("Invalid service data");
      }

      if (
        item.bufferMin !== undefined &&
        item.bufferMax !== undefined &&
        item.bufferMin > item.bufferMax
      ) {
        throw new Error("Invalid buffer range");
      }

      // Booking Engine V2 — Phase 5 — optional, only validated if
      // present (null/undefined both skip this, same "optional field"
      // pattern as the buffer check above).
      for (const graceField of ["autoCompleteGraceMinutes", "autoNoShowGraceMinutes"]) {
        const value = item[graceField];
        if (value !== undefined && value !== null) {
          if (!Number.isInteger(value) || value < 0 || value > 120) {
            throw new Error(`Invalid ${graceField} — must be a whole number between 0 and 120`);
          }
        }
      }

      // Original price / MRP — optional; when sent it must be a number
      // above the selling price and at most 1,00,000.
      if (item.originalPrice !== undefined && item.originalPrice !== null) {
        const mrp = Number(item.originalPrice);
        if (typeof item.originalPrice === "boolean" || !Number.isFinite(mrp)) {
          throw new Error("Invalid original price — must be a number");
        }
        if (mrp > 100000) {
          throw new Error("Original price cannot exceed ₹1,00,000");
        }
        if (Math.round(mrp) <= Math.round(Number(item.price))) {
          throw new Error("Original price must be more than the selling price");
        }
      }

      // About-tile icon — "" (automatic) or one of the fixed icons.
      if (item.aboutIcon !== undefined && item.aboutIcon !== null && item.aboutIcon !== "") {
        if (typeof item.aboutIcon !== "string" || !SERVICE_ABOUT_ICONS.includes(item.aboutIcon)) {
          throw new Error("Invalid aboutIcon — choose one of the listed icons");
        }
      }

      // About-tile photo — optional https URL.
      if (item.aboutImage !== undefined && item.aboutImage !== null && item.aboutImage !== "") {
        if (typeof item.aboutImage !== "string" || !/^https:\/\/\S+$/.test(item.aboutImage.trim()) || item.aboutImage.length > 500) {
          throw new Error("Invalid aboutImage — must be an https image URL");
        }
      }

      // Key-benefit icons — [{ benefit, icon }] with icons from the fixed set.
      if (item.benefitIcons !== undefined && item.benefitIcons !== null) {
        if (!Array.isArray(item.benefitIcons) || item.benefitIcons.length > 20) {
          throw new Error("Invalid benefitIcons — must be a list of up to 20 entries");
        }
        for (const e of item.benefitIcons) {
          if (!e || typeof e.benefit !== "string" || !e.benefit.trim() || e.benefit.trim().length > 60 ||
              typeof e.icon !== "string" || !SERVICE_BENEFIT_ICONS.includes(e.icon)) {
            throw new Error("Invalid benefitIcons entry — choose one of the listed icons");
          }
        }
      }

      // Need to Know lists — optional, ≤6 points, each 1–120 chars of text.
      for (const careField of ["preCare", "postCare", "safetyNotes"]) {
        const list = item[careField];
        if (list === undefined || list === null) continue;
        if (!Array.isArray(list)) throw new Error(`${careField} must be a list of points`);
        // Blank points are simply dropped on save; only real points count.
        if (list.some((pt) => typeof pt !== "string")) throw new Error(`Each ${careField} point must be text`);
        const real = list.map((pt) => pt.trim()).filter(Boolean);
        if (real.length > 6) throw new Error(`${careField} can have at most 6 points`);
        if (real.some((pt) => pt.length > 120)) throw new Error(`Each ${careField} point can be up to 120 characters`);
      }

      // Cover photo + gallery — https image URLs only, gallery at most 8
      // (the limit used to be enforced by the app only).
      {
        // http(s) both accepted so older saved photos never block a whole-catalogue save.
        const httpsImgUrl = (u) => typeof u === "string" && /^https?:\/\/\S+$/.test(u.trim()) && u.length <= 500 && !/\/video\/upload\//.test(u);
        if (item.thumbnailImage !== undefined && item.thumbnailImage !== null && item.thumbnailImage !== "" && !httpsImgUrl(item.thumbnailImage)) {
          throw new Error("Invalid cover photo — must be an image link");
        }
        if (item.images !== undefined && item.images !== null) {
          if (!Array.isArray(item.images) || item.images.length > 8) throw new Error("Gallery can have at most 8 photos");
          if (!item.images.every(httpsImgUrl)) throw new Error("Invalid gallery photo — must be an image link");
        }
      }

      // Before & After — up to 4 complete pairs of https image URLs.
      if (item.beforeAfterImages !== undefined && item.beforeAfterImages !== null) {
        if (!Array.isArray(item.beforeAfterImages) || item.beforeAfterImages.length > 4) {
          throw new Error("Invalid beforeAfterImages — up to 4 pairs");
        }
        // http(s): older saved pairs must never block a whole-catalogue save.
        const httpsImg = (u) => typeof u === "string" && /^https?:\/\/\S+$/.test(u.trim()) && u.length <= 500;
        for (const pr of item.beforeAfterImages) {
          if (!pr || !httpsImg(pr.before) || !httpsImg(pr.after)) {
            throw new Error("Each Before & After pair needs both photos");
          }
        }
      }

      // Intro video length — optional whole seconds 1–300.
      if (item.introVideoSeconds !== undefined && item.introVideoSeconds !== null) {
        const sec = Number(item.introVideoSeconds);
        if (!Number.isInteger(sec) || sec < 1 || sec > 300) throw new Error("Invalid introVideoSeconds — whole seconds from 1 to 300");
      }

      // Step videos — up to 5 × { title ≤40, https url, durationSeconds 1–120 }.
      if (item.stepVideos !== undefined && item.stepVideos !== null) {
        if (!Array.isArray(item.stepVideos) || item.stepVideos.length > 5) {
          throw new Error("Invalid stepVideos — up to 5 videos");
        }
        for (const v of item.stepVideos) {
          const t = typeof v?.title === "string" ? v.title.trim() : "";
          if (!t || t.length > 40) throw new Error("Each step video needs a title of up to 40 characters");
          if (typeof v.url !== "string" || !/^https:\/\/\S+$/.test(v.url.trim()) || v.url.length > 500) {
            throw new Error("Invalid step video — must be an https video URL");
          }
          if (v.durationSeconds !== undefined && v.durationSeconds !== null) {
            const d = Number(v.durationSeconds);
            if (!Number.isInteger(d) || d < 1 || d > 120) throw new Error("Step video length must be 1 to 120 seconds");
          }
        }
      }

      // Brand logos — [{ brand, logoUrl (https) }], up to 20.
      if (item.brandLogos !== undefined && item.brandLogos !== null) {
        if (!Array.isArray(item.brandLogos) || item.brandLogos.length > 20) {
          throw new Error("Invalid brandLogos — up to 20 entries");
        }
        for (const e of item.brandLogos) {
          if (!e || typeof e.brand !== "string" || !e.brand.trim() || e.brand.trim().length > 60 ||
              typeof e.logoUrl !== "string" || !/^https:\/\/\S+$/.test(e.logoUrl.trim()) || e.logoUrl.length > 500) {
            throw new Error("Invalid brand logo — must be an https image URL for a listed brand");
          }
        }
      }

      // Step details — up to 10 × { title ≤40, minutes 1–120, description ≤160, https image }.
      if (item.stepDetails !== undefined && item.stepDetails !== null) {
        if (!Array.isArray(item.stepDetails) || item.stepDetails.length > 10) {
          throw new Error("Invalid stepDetails — up to 10 steps");
        }
        for (const st of item.stepDetails) {
          const t = typeof st?.title === "string" ? st.title.trim() : "";
          if (!t || t.length > 40) throw new Error("Each step needs a title of up to 40 characters");
          if (st.minutes !== undefined && st.minutes !== null && st.minutes !== "") {
            const m = Number(st.minutes);
            if (!Number.isInteger(m) || m < 1 || m > 120) throw new Error("Step time must be a whole number from 1 to 120 minutes");
          }
          if (st.description !== undefined && st.description !== null && (typeof st.description !== "string" || st.description.trim().length > 160)) {
            throw new Error("Step description cannot exceed 160 characters");
          }
          if (st.imageUrl !== undefined && st.imageUrl !== null && st.imageUrl !== "" &&
              (typeof st.imageUrl !== "string" || !/^https:\/\/\S+$/.test(st.imageUrl.trim()) || st.imageUrl.length > 500)) {
            throw new Error("Invalid step photo — must be an https image URL");
          }
        }
      }

      // Tagline (service sub-heading) — optional string, max 80 chars.
      if (item.tagline !== undefined && item.tagline !== null) {
        if (typeof item.tagline !== "string") {
          throw new Error("Invalid tagline — must be text");
        }
        if (item.tagline.trim().length > 80) {
          throw new Error("Tagline cannot exceed 80 characters");
        }
      }

      const existing = item._id && existingById.get(item._id.toString());

      // F-2 — field absent (undefined) on an existing service → keep
      // the stored value. An explicit null still clears a grace
      // override (the edit form sends null when the owner blanks it).
      // New services keep the original defaults.
      const keep = (field, fallback) => {
        if (item[field] !== undefined) return item[field];
        if (existing && existing[field] !== undefined) return existing[field];
        return fallback;
      };

      const name = item.name.trim().toLowerCase();
      const category = item.category
        ? item.category.trim().toUpperCase()
        : "OTHER";
      const applicableFor = item.applicableFor || "BOTH";

      const fields = {
        name,

        price: Math.round(item.price),

        // MRP: same F-2 rule — omitted (older apps) keeps the stored value,
        // null clears it. A kept MRP that is no longer above the new price
        // is dropped so a "discount" can never show a negative/zero %.
        originalPrice: (() => {
          const v = keep("originalPrice", null);
          if (v === null || v === undefined) return null;
          const mrp = Math.round(Number(v));
          return mrp > Math.round(item.price) ? mrp : null;
        })(),

        duration: item.duration,

        buffer:    keep("buffer", 5) ?? 5,
        bufferMin: keep("bufferMin", 5) ?? 5,
        bufferMax: keep("bufferMax", 15) ?? 15,

        // Booking Engine V2 — Phase 5 — optional per-service grace
        // override. null means "no override — jobs fall back to the
        // platform-wide default." Never a fixed default here, unlike
        // buffer above — there is no sane single number to assume.
        autoCompleteGraceMinutes: keep("autoCompleteGraceMinutes", null) ?? null,
        autoNoShowGraceMinutes:   keep("autoNoShowGraceMinutes",   null) ?? null,

        category,

        applicableFor,

        // Was silently dropped by the old insertMany-only path —
        // every service always ended up isActive:true regardless
        // of what the owner toggled. Fixed as part of this rewrite.
        isActive: item.isActive !== false,

        thumbnailImage: item.thumbnailImage || null,

        description: item.description || "",

        // Same F-2 rule: omitted (older apps) → keep the stored tagline;
        // "" or null → clear it.
        tagline: (keep("tagline", "") ?? "").trim(),

        // About-tile icon: omitted keeps the stored choice; ""/null = automatic.
        aboutIcon: keep("aboutIcon", "") ?? "",

        // About photo: omitted keeps the stored one; ""/null removes it.
        aboutImage: (keep("aboutImage", null) || "").trim() || null,

        // Need to Know lists: omitted (older apps) keeps the stored points;
        // [] clears them. Trimmed, blank and duplicate points dropped.
        ...Object.fromEntries(["preCare", "postCare", "safetyNotes"].map((f) => {
          const seen = new Set();
          const list = (keep(f, []) || []).map((x) => String(x).trim()).filter((x) => x && !seen.has(x.toLowerCase()) && seen.add(x.toLowerCase()));
          return [f, list];
        })),

        // Brand logos: omitted keeps the stored list; entries for brands no
        // longer in brandsUsed are dropped (no stale logos).
        brandLogos: (() => {
          const list = keep("brandLogos", []) || [];
          const current = new Set((Array.isArray(item.brandsUsed) ? item.brandsUsed : []).map((b) => String(b).trim()));
          const seen = new Set();
          return list
            .map((e) => ({ brand: String(e.brand || "").trim(), logoUrl: String(e.logoUrl || "").trim() }))
            .filter((e) => e.brand && e.logoUrl && current.has(e.brand) && !seen.has(e.brand) && seen.add(e.brand));
        })(),

        // Benefit icons: omitted keeps the stored list. Entries for benefits
        // that no longer exist are dropped, so a renamed/removed benefit never
        // carries a stale icon (and the list stays small).
        benefitIcons: (() => {
          const list = keep("benefitIcons", []) || [];
          const current = new Set((Array.isArray(item.benefits) ? item.benefits : []).map((b) => String(b).trim()));
          const seen = new Set();
          return list
            .map((e) => ({ benefit: String(e.benefit || "").trim(), icon: e.icon }))
            .filter((e) => e.benefit && current.has(e.benefit) && !seen.has(e.benefit) && seen.add(e.benefit));
        })(),

        benefits: Array.isArray(item.benefits)
          ? item.benefits
          : [],

        suitableFor: Array.isArray(item.suitableFor)
          ? item.suitableFor
          : [],

        brandsUsed: Array.isArray(item.brandsUsed)
          ? item.brandsUsed
          : [],

        // Steps: a new app sends stepDetails (titles mirrored into `steps`).
        // An older app sends only `steps` → rebuild details from those titles,
        // keeping the stored time/description/photo of any step whose title
        // still matches, so an old app never wipes them.
        ...(() => {
          const clean = (st) => {
            const m = st.minutes === "" || st.minutes === null || st.minutes === undefined ? null : Number(st.minutes);
            return {
              title: String(st.title).trim(),
              minutes: m,
              description: typeof st.description === "string" ? st.description.trim() : "",
              imageUrl: typeof st.imageUrl === "string" && st.imageUrl.trim() ? st.imageUrl.trim() : null,
            };
          };
          if (Array.isArray(item.stepDetails)) {
            const details = item.stepDetails.map(clean);
            return { stepDetails: details, steps: details.map((d) => d.title) };
          }
          const titles = (Array.isArray(item.steps) ? item.steps : []).map((t) => String(t).trim()).filter(Boolean);
          const stored = (existing && Array.isArray(existing.stepDetails)) ? existing.stepDetails : [];
          const details = titles.map((t) => {
            const old = stored.find((d) => d && d.title === t);
            return old ? clean(old) : { title: t, minutes: null, description: "", imageUrl: null };
          });
          return { steps: titles, stepDetails: details };
        })(),

        resultsDurationText:
          item.resultsDurationText || "",

        // Gallery: trimmed, duplicates removed, order kept.
        images: Array.isArray(item.images)
          ? [...new Set(item.images.map((u) => String(u).trim()))]
          : [],

        beforeAfterImages: Array.isArray(item.beforeAfterImages)
          ? item.beforeAfterImages
          : [],

        introVideo: item.introVideo || null,

        // Intro length: omitted keeps the stored value; no video → null.
        introVideoSeconds: item.introVideo ? (keep("introVideoSeconds", null) ?? null) : null,

        // Step videos: omitted (older apps) keeps the stored list.
        stepVideos: (keep("stepVideos", []) || []).map((v) => ({
          title: String(v.title).trim(),
          url: String(v.url).trim(),
          durationSeconds: v.durationSeconds == null ? null : Number(v.durationSeconds),
        })),

        // Auto-generated, never taken from the request — owners
        // manually entering tags is a spam vector (see model note).
        searchTags: generateSearchTags(name, category, applicableFor),

        isFeatured: item.isFeatured || false,

        updatedBy: ownerId,
      };

      if (existing) {
        keptIds.add(existing._id.toString());
        updateOps.push({ id: existing._id, fields });
      } else {
        newDocs.push({
          ...fields,
          salonId: salon._id,
          createdBy: ownerId,
        });
      }
    }

    //////////////////////////////////////////////////////
    // 🗑️ SOFT-DELETE — existing services no longer present
    // in the incoming array (owner pressed Delete). Never
    // hard-delete: Booking.serviceRefs and bookingCount must
    // keep resolving for historical bookings. isDeleted:false
    // is already respected everywhere that matters (discovery,
    // slot engine, booking populate) — isActive:false alongside
    // it frees up the unique {salonId,name} slot so the name
    // can be reused by a future service.
    //////////////////////////////////////////////////////
    // F-1 — an INACTIVE service missing from the payload is only
    // deleted when the client declared it sent the full catalogue
    // (includesInactive). Otherwise it is kept untouched.
    const removedIds = existingServices
      .filter((s) => !keptIds.has(s._id.toString()))
      .filter((s) => includesInactive || s.isActive !== false)
      .map((s) => s._id.toString());

    if (removedIds.length > 0) {
      await Service.updateMany(
        { _id: { $in: removedIds }, salonId: salon._id },
        { $set: { isDeleted: true, isActive: false, updatedBy: ownerId } },
        { session }
      );
    }

    //////////////////////////////////////////////////////
    // 💾 APPLY UPDATES + INSERTS (VALIDATION SAFE)
    //
    // Sequential findOneAndUpdate, NOT bulkWrite — verified directly
    // that bulkWrite's per-operation `runValidators: true` does NOT
    // actually enforce Mongoose schema validation (confirmed via a
    // live test: an invalid category + out-of-range duration were
    // both silently written to Mongo through bulkWrite). findOneAndUpdate
    // with runValidators:true was verified to correctly reject the
    // same invalid input. Slower (N round-trips vs 1 bulk op) but a
    // salon's service catalog is small — correctness over micro-perf
    // here. This also makes the schema's own pre("findOneAndUpdate")
    // buffer-range hook fire again, which bulkWrite was silently
    // skipping too.
    //////////////////////////////////////////////////////

    for (const { id, fields } of updateOps) {
      const updated = await Service.findOneAndUpdate(
        { _id: id, salonId: salon._id },
        { $set: fields },
        { session, runValidators: true }
      );

      // updateOps is built exclusively from existingById (fetched under
      // this same salonId, isDeleted:false a moment ago), so this filter
      // should always match. A null here means the document vanished
      // between that read and this write (e.g. a genuinely concurrent
      // transaction) — surface it as an explicit error and abort rather
      // than silently reporting success for a write that never happened.
      if (!updated) {
        throw new Error(`Service not found for update: ${id}`);
      }
    }

    if (newDocs.length > 0) {
      await Service.insertMany(newDocs, { session, ordered: true });
    }

    const totalProcessed = updateOps.length + newDocs.length;

    // Success-path visibility — mirrors the existing logger.error(...)
    // call in the catch block below (same logger, same call shape).
    // Previously only failures were logged for this endpoint; a mutation
    // this consequential (an owner's entire service catalog) is worth an
    // audit-trail entry on the happy path too, for support/debugging.
    logger.info("SAVE_SERVICES_SUCCESS", {
      salonId: salon._id.toString(),
      updated: updateOps.length,
      created: newDocs.length,
      removed: removedIds.length,
    });

    //////////////////////////////////////////////////////
    // 🔄 UPDATE ONBOARDING STEP → 3
    //////////////////////////////////////////////////////
    if (salon.onboarding.step < 3) {
      salon.onboarding.step = 3;
      await salon.save({ session, validateBeforeSave: false });
    }

    //////////////////////////////////////////////////////
    // ✅ COMMIT
    //////////////////////////////////////////////////////
    await session.commitTransaction();
    session.endSession();

    return res.status(200).json({
      success: true,
      message: "Services saved successfully",
      data: {
        totalServices: totalProcessed,
        onboardingStep: salon.onboarding.step,
      },
    });

  } catch (error) {
    await session.abortTransaction();
    session.endSession();

    logger.error("SAVE_SERVICES_ERROR", {
      message: error.message,
      stack: error.stack,
    });

    if (error.code === 11000) {
      return res.status(400).json({
        success: false,
        message: "Duplicate service name",
      });
    }

    return res.status(400).json({
      success: false,
      message: error.message || "Internal server error",
    });
  }
};


export const saveChairs = async (req, res) => {
  const session = await mongoose.startSession();

  try {
    session.startTransaction();

    const ownerId = req.user?._id;

    //////////////////////////////////////////////////////
    // 🔒 AUTH
    //////////////////////////////////////////////////////
    if (!ownerId) {
      throw new Error("Authentication required");
    }

    const { salonId, chairCount } = req.body;

    //////////////////////////////////////////////////////
    // 📦 VALIDATION
    //////////////////////////////////////////////////////
    if (
      !chairCount ||
      Number(chairCount) < 1 ||
      Number(chairCount) > 50
    ) {
      throw new Error("Valid chairCount required");
    }

    //////////////////////////////////////////////////////
    // 🚫 DUPLICATE CHECK (REQUEST LEVEL)
    //////////////////////////////////////////////////////
    //const names = chairs.map((c) =>
    //  c.name?.trim().toLowerCase()
    //);

    //if (new Set(names).size !== names.length) {
    //  throw new Error("Duplicate chair names in request");
    //}

    //const positions = chairs.map((c, i) => c.position || i + 1);

    //if (new Set(positions).size !== positions.length) {
    //  throw new Error("Duplicate chair positions in request");
    //}

    //////////////////////////////////////////////////////
    // 🔍 GET SALON
    //////////////////////////////////////////////////////
    const salon = await Salon.findOne(buildOnboardingSalonFilter({ ownerId, salonId })).session(session);

    if (!salon) throw new Error("Salon not found");

    if (!["DRAFT", "APPROVED"].includes(salon.approval?.status)) {
      throw new Error("Salon not editable");
    }

    if (salon.onboarding?.step < 3) {
      throw new Error("Complete previous steps first");
    }

    //////////////////////////////////////////////////////
    // 🛠 PREPARE DATA
    //////////////////////////////////////////////////////
    //const allowedTypes = ["NORMAL", "VIP", "PREMIUM"];

    const chairDocs = Array.from(
      { length: Number(chairCount) },
      (_, index) => ({
        salonId: salon._id,
        chairCode: `${salon._id.toString().slice(-6)}-CHR-${String(index + 1).padStart(3, "0")}`,
        name: `Chair ${index + 1}`,
        position: index + 1,
        photo: {
          url: null,
          publicId: null,
        },
        barberId: null,
        skills: [],
        priority: 1,
        createdBy: ownerId,
      })
    );
    //////////////////////////////////////////////////////
    // 💾 DELETE + INSERT (TRANSACTION FIX)
    //////////////////////////////////////////////////////

    // Transaction abort karo — delete transaction ke bahar hoga
    await session.abortTransaction();
    session.endSession();

    // Transaction ke BAHAR delete karo — index conflict nahi hoga
    await Chair.deleteMany({
      salonId: salon._id
    });

    // Step update karo — targets the exact salon doc already resolved
    // above (salon._id), not a fresh {ownerId} lookup, so this stays
    // correct even once the owner has more than one salon.
    await Salon.findOneAndUpdate(
      { _id: salon._id },
      {
        $max: { "onboarding.step": 4 },
        $set: { chairCount: Number(chairCount) },
      },
      { runValidators: false }
    );

    //////////////////////////////////////////////////////
    // TODO:
    // Current onboarding uses delete + recreate.
    //
    // After Owner Chair Management release,
    // replace with diff-based update logic.
    //
    // Reason:
    // Chair photos, skills, barber assignment,
    // and analytics data should not be lost when
    // owner changes chair count later.
    //
    //////////////////////////////////////////////////////
  
    // Naye session mein insert karo
    const session2 = await mongoose.startSession();
    session2.startTransaction();

    try {
      await Chair.insertMany(chairDocs, { session: session2, ordered: true });
      await session2.commitTransaction();
      session2.endSession();
    } catch (insertErr) {
      await session2.abortTransaction();
      session2.endSession();
      throw insertErr;
    }

    return res.status(200).json({
      success: true,
      message: "Chairs created successfully",
      data: {
        totalChairs:    chairDocs.length,
        onboardingStep: 4,
        chairs: chairDocs.map((c) => ({
          chairCode: c.chairCode,
          name:      c.name,
          position:  c.position,
        })),
      },
    });

  } catch (error) {
    try {
      await session.abortTransaction();
      session.endSession();
    } catch {}

    console.error("SAVE_CHAIRS_ERROR:", error);

    if (error.code === 11000) {
      return res.status(400).json({
        success: false,
        message: "Duplicate chair name or position",
      });
    }

    return res.status(400).json({
      success: false,
      message: error.message || "Internal server error",
    });
  }
};

///////////////////////////////////////////////////////////
// 🔥 STEP 5 — SAVE TIMINGS (ADVANCED)
///////////////////////////////////////////////////////////

export const saveTimings = async (req, res) => {
  try {
    const ownerId = req.user?._id;

    if (!ownerId) {
      return res.status(401).json({
        success: false,
        message: "Authentication required",
      });
    }

    let { salonId, timings } = req.body;

    // Time comparison helper — prevents string comparison bugs
    const toMinutes = (time) => {
      const [h, m] = time.split(':').map(Number);
      return h * 60 + m;
    };

    if (!timings || typeof timings !== "object") {
      return res.status(400).json({
        success: false,
        message: "Timings object required",
      });
    }

    //////////////////////////////////////////////////////
    // 🔍 GET SALON
    //////////////////////////////////////////////////////
    const salon = await Salon.findOne(buildOnboardingSalonFilter({ ownerId, salonId }));

    if (!salon) {
      return res.status(404).json({
        success: false,
        message: "Salon not found",
      });
    }

    if (!["DRAFT", "APPROVED"].includes(salon.approval?.status)) {
      return res.status(400).json({
        success: false,
        message: "Salon not editable",
      });
    }

    if (salon.onboarding?.step < 4) {
      return res.status(400).json({
        success: false,
        message: "Complete previous steps first",
      });
    }

    //////////////////////////////////////////////////////
    // 🧠 FORCE FULL WEEK (CRITICAL FIX)
    //////////////////////////////////////////////////////
    const days = [
      "monday","tuesday","wednesday",
      "thursday","friday","saturday","sunday"
    ];

    const finalTimings = {};

    for (const day of days) {
      const d = timings[day];

      // 👉 if not provided → mark closed
      if (!d) {
        finalTimings[day] = { isClosed: true };
        continue;
      }

      // 🛑 CLOSED DAY
      if (d.isClosed) {
        finalTimings[day] = { isClosed: true };
        continue;
      }

      //////////////////////////////////////////////////////
      // 🌐 OPEN 24 HOURS — server owns the actual open/close
      // values here, not the client. Every existing consumer
      // (slotEngine, salonReady.guard, discovery projections)
      // keeps reading plain open/close strings unchanged.
      //////////////////////////////////////////////////////
      const isOpen24Hours = !!d.isOpen24Hours;
      const dayOpen  = isOpen24Hours ? "00:00" : d.open;
      const dayClose = isOpen24Hours ? "23:59" : d.close;

      //////////////////////////////////////////////////////
      // ❗ VALIDATION
      //////////////////////////////////////////////////////
      if (!isOpen24Hours) {
        if (!dayOpen || !dayClose) {
          return res.status(400).json({
            success: false,
            message: `${day}: open & close required`,
          });
        }
      }

      // "00:00" as a close time means "closes at midnight" (end of day),
      // not start-of-day — compare against 24:00 (1440 min) instead of 0
      // so a normal late-closing business (e.g. 18:00-00:00) validates
      // correctly. For isOpen24Hours days dayClose is already "23:59", so
      // this only ever changes behavior for the literal "00:00" case.
      const closeMinutesForCompare = dayClose === "00:00" ? 24 * 60 : toMinutes(dayClose);

      if (!isOpen24Hours) {
        if (toMinutes(dayOpen) >= closeMinutesForCompare) {
          return res.status(400).json({
            success: false,
            message: `${day}: open must be before close`,
          });
        }
      }

      //////////////////////////////////////////////////////
      // 🔥 BREAK VALIDATION
      //////////////////////////////////////////////////////
      const breaks = Array.isArray(d.breaks) ? d.breaks : [];

      for (let i = 0; i < breaks.length; i++) {
        const b = breaks[i];

        if (!b.start || !b.end) {
          return res.status(400).json({
            success: false,
            message: `${day}: invalid break`,
          });
        }

        if (toMinutes(b.start) >= toMinutes(b.end)) {
          return res.status(400).json({
            success: false,
            message: `${day}: break start must be before end`,
          });
        }

        if (toMinutes(b.start) < toMinutes(dayOpen) || toMinutes(b.end) > closeMinutesForCompare) {
          return res.status(400).json({
            success: false,
            message: `${day}: break must be within working hours`,
          });
        }

        // overlap check
        for (let j = i + 1; j < breaks.length; j++) {
          const next = breaks[j];

          if (!(toMinutes(b.end) <= toMinutes(next.start) || toMinutes(b.start) >= toMinutes(next.end))) {
            return res.status(400).json({
              success: false,
              message: `${day}: overlapping breaks`,
            });
          }
        }
      }

      //////////////////////////////////////////////////////
      // ✅ SAVE CLEAN DATA
      //////////////////////////////////////////////////////
      finalTimings[day] = {
        open: dayOpen,
        close: dayClose,
        isClosed: false,
        isOpen24Hours,
        breaks,
      };
    }

    //////////////////////////////////////////////////////
    // 💾 SAVE FINAL
    //////////////////////////////////////////////////////
    salon.timings = finalTimings;

    if (salon.onboarding.step < 5) {
      salon.onboarding.step = 5;
    }

    await salon.save();

    //////////////////////////////////////////////////////
    // 🗑️ CACHE INVALIDATION — timings changed, ALL future
    // dates' next-slot cache for this salon is now stale
    //////////////////////////////////////////////////////
    await invalidateAllNextSlotCache(salon._id.toString());


    //////////////////////////////////////////////////////
    // ✅ RESPONSE
    //////////////////////////////////////////////////////
    return res.status(200).json({
      success: true,
      message: "Timings saved successfully",
      data: {
        onboardingStep: salon.onboarding.step,
      },
    });

  } catch (error) {
    console.error("SAVE_TIMINGS_ERROR:", {
      message: error.message,
      stack: error.stack,
    });

    return res.status(400).json({
      success: false,
      message: error.message || "Internal server error",
    });
  }
};

///////////////////////////////////////////////////////////
// 🔥 STEP 6 — SAVE STAFF (ADVANCED)
///////////////////////////////////////////////////////////


export const saveStaff = async (req, res) => {
  const session = await mongoose.startSession();

  try {
    session.startTransaction();

    const ownerId = req.user?._id;
    const { salonId, staff = [], isOwnerOnly } = req.body;

    //////////////////////////////////////////////////////
    // 🔒 AUTH
    //////////////////////////////////////////////////////
    if (!ownerId) {
      throw new Error("Authentication required");
    }

    //////////////////////////////////////////////////////
    // 🔍 GET SALON
    //////////////////////////////////////////////////////
    const salon = await Salon.findOne(buildOnboardingSalonFilter({ ownerId, salonId })).session(session);

    if (!salon) throw new Error("Salon not found");

    //////////////////////////////////////////////////////
    // 🔒 SALON STATUS LOCK
    //////////////////////////////////////////////////////
    if (!["DRAFT", "APPROVED"].includes(salon.approval?.status)) {
      throw new Error("Salon not editable");
    }

    //////////////////////////////////////////////////////
    // 🔁 STEP CHECK
    //////////////////////////////////////////////////////
    if (salon.onboarding?.step < 5) {
      throw new Error("Complete previous steps first");
    }

    //////////////////////////////////////////////////////
    // ❌ BOTH MODE CHECK
    //////////////////////////////////////////////////////
    if (isOwnerOnly && staff.length > 0) {
      throw new Error("Choose either owner-only or add staff");
    }

    //////////////////////////////////////////////////////
    // ❌ BLOCK SWITCH (STAFF → OWNER)
    //////////////////////////////////////////////////////
    if (isOwnerOnly) {
      // Soft delete existing staff — allow re-save in owner-only mode
      await Staff.updateMany(
        { salonId: salon._id, isDeleted: false },
        { $set: { isDeleted: true, updatedBy: ownerId } },
        { session }
      );
    }

    //////////////////////////////////////////////////////
    // 🧠 OWNER ONLY MODE
    //////////////////////////////////////////////////////
    if (isOwnerOnly === true) {
      const existingOwner = await Staff.findOne({
        salonId:   salon._id,
        createdBy: ownerId,
        isOwner:   true,
        isDeleted: false,
      }).session(session);

      if (!existingOwner) {
        // Get all salon services — owner barber can perform all services
        const allSalonServices = await Service.find({
          salonId: salon._id,
          isDeleted: false,
          isActive: true,
        }).select("_id").session(session).lean();

        const ownerSkills = allSalonServices.map(s => s._id);

        await Staff.create(
          [
            {
              salonId:   salon._id,
              name:      req.user.name?.trim() || "Owner",
              phone:     req.user.phone?.replace(/^\+91/, "").replace(/\D/g, "").slice(-10) || null,
              role:      "BARBER",
              skills:    ownerSkills,
              chairId:   null,
              createdBy: ownerId,
              updatedBy: ownerId,
              isOwner:   true,
            },
          ],
          { session }
        );
      }
    }

    //////////////////////////////////////////////////////
    // 👨‍🔧 NORMAL STAFF MODE
    //////////////////////////////////////////////////////
    else {
      if (!Array.isArray(staff) || staff.length === 0) {
        throw new Error("Staff array required");
      }

      //////////////////////////////////////////////////////
      // 🔁 DUPLICATE NAME CHECK
      //////////////////////////////////////////////////////
      const names = staff.map((s) =>
        s.name?.trim().toLowerCase()
      );

      if (new Set(names).size !== names.length) {
        throw new Error("Duplicate staff names in request");
      }

      //////////////////////////////////////////////////////
      // 🔁 DUPLICATE PHONE CHECK
      //////////////////////////////////////////////////////
      const phones = staff
        .map((s) => s.phone?.trim())
        .filter(Boolean);

      if (new Set(phones).size !== phones.length) {
        throw new Error("Duplicate phone numbers in request");
      }

      //////////////////////////////////////////////////////
      // 🛠 OBJECT ID VALIDATION
      //////////////////////////////////////////////////////
      const isValidObjectId = mongoose.Types.ObjectId.isValid;

      //////////////////////////////////////////////////////
      // 🛠 PREPARE DATA
      //////////////////////////////////////////////////////

      const normalizeStaffPhone = (p) => {
        if (!p) return null;
        let c = p.replace(/\D/g, "");
        if (c.startsWith("91") && c.length === 12) c = c.slice(2);
        return /^[6-9]\d{9}$/.test(c) ? c : null;
      };

      const allowedRoles = ["BARBER", "HELPER", "MANAGER"];

      // FIX: Duplicate chair assignment check
      const assignedChairs = staff.map(s => s.chairId).filter(Boolean);
      if (new Set(assignedChairs.map(String)).size !== assignedChairs.length) {
        throw new Error('Same chair cannot be assigned to multiple staff');
      }

      // FIX: Chair ownership validation
      if (assignedChairs.length > 0) {
        const validChairs = await Chair.countDocuments({
          _id: { $in: assignedChairs },
          salonId: salon._id,
          isDeleted: false,
          isActive: true,
        }).session(session);
        if (validChairs !== assignedChairs.length) {
          throw new Error('Invalid chair assignment');
        }
      }

      // FIX: Service ownership validation
      const allSkills = staff.flatMap(s => Array.isArray(s.skills) ? s.skills : []);
      if (allSkills.length > 0) {
        const validServices = await Service.countDocuments({
          _id: { $in: allSkills },
          salonId: salon._id,
          isDeleted: false,
          isActive: true,
        }).session(session);
        if (validServices !== allSkills.length) {
          throw new Error('Invalid service assignment');
        }
      }

      const staffDocs = staff.map((s) => {
        if (!s.name || !s.name.trim()) {
          throw new Error("Staff name required");
        }

        const role = allowedRoles.includes(s.role)
          ? s.role
          : "BARBER";

        if (role === "BARBER" && (!s.skills || s.skills.length === 0)) {
          throw new Error("Barber must have at least one skill");
        }

        if (s.chairId && !isValidObjectId(s.chairId)) {
          throw new Error("Invalid chairId");
        }

        if (Array.isArray(s.skills)) {
          for (const skill of s.skills) {
            if (!isValidObjectId(skill)) {
              throw new Error("Invalid serviceId in skills");
            }
          }
        }

        return {
          salonId: salon._id,
          name: s.name.trim(),
          phone: normalizeStaffPhone(s.phone),
          role,
          skills: Array.isArray(s.skills) ? s.skills : [],
          chairId:   s.chairId || null,
          createdBy: ownerId,
          updatedBy: ownerId,
        };
      });

      //////////////////////////////////////////////////////
      // 💾 INSERT
      //////////////////////////////////////////////////////
      // Soft delete existing staff before re-save
      await Staff.updateMany(
        { salonId: salon._id, isDeleted: false },
        { $set: { isDeleted: true, updatedBy: ownerId } },
        { session }
      );

      await Staff.insertMany(staffDocs, {
        session,
        ordered: true,
      });
    }

    //////////////////////////////////////////////////////
    // 🔄 UPDATE STEP → 6
    //////////////////////////////////////////////////////
    if (salon.onboarding.step < 6) {
      salon.onboarding.step = 6;
      await salon.save({ session, validateBeforeSave: false });
    }

    //////////////////////////////////////////////////////
    // ✅ COMMIT
    //////////////////////////////////////////////////////
    await session.commitTransaction();
    session.endSession();

    //////////////////////////////////////////////////////
    // 📤 RESPONSE (PRO LEVEL)
    //////////////////////////////////////////////////////
    return res.status(200).json({
      success: true,
      message: "Staff saved successfully",
      data: {
        onboardingStep: salon.onboarding.step,
        mode: isOwnerOnly ? "OWNER_ONLY" : "STAFF_ADDED",
      },
    });

  } catch (error) {
    await session.abortTransaction();
    session.endSession();

    console.error("SAVE_STAFF_ERROR:", error);

    if (error.code === 11000) {
      return res.status(400).json({
        success: false,
        message: "Duplicate staff (name or phone)",
      });
    }

    return res.status(400).json({
      success: false,
      message: error.message || "Internal server error",
    });
  }
};

///////////////////////////////////////////////////////////
// 🔥 STEP -7 — SAVE SALON MEDIA (ADVANCED)
///////////////////////////////////////////////////////////

export const savePhotos = async (req, res) => {
  const session = await mongoose.startSession();

  try {
    session.startTransaction();

    const ownerId = req.user?._id;
    const { salonId, photos } = req.body;

    //////////////////////////////////////////////////////
    // 🔒 AUTH
    //////////////////////////////////////////////////////
    if (!ownerId) throw new Error("Authentication required");

    if (!Array.isArray(photos) || photos.length === 0) {
      throw new Error("Photos array required");
    }
    if (photos.length > 20) {
      throw new Error("Maximum 20 photos allowed");
    }

    //////////////////////////////////////////////////////
    // 🔍 GET SALON
    //////////////////////////////////////////////////////
    const salon = await Salon.findOne(buildOnboardingSalonFilter({ ownerId, salonId })).session(session);

    if (!salon) throw new Error("Salon not found");

    if (!["DRAFT", "APPROVED"].includes(salon.approval?.status)) {
      throw new Error("Salon not editable");
    }

    if (salon.onboarding.step < 6) {
      throw new Error("Complete previous steps first");
    }

    //////////////////////////////////////////////////////
    // 🧠 VALIDATION
    //////////////////////////////////////////////////////
    const coverCount = photos.filter(p => p.type === "COVER").length;

    if (coverCount > 1) {
      throw new Error("Only one cover image allowed");
    }

    // ✅ URL validation + normalize
    const urls = photos.map(p => {
      if (!p.url) throw new Error("Image URL required");
      try { new URL(p.url.trim()); } catch { throw new Error("Invalid image URL: " + p.url); }
      return p.url.trim();
    });

    if (new Set(urls).size !== urls.length) {
      throw new Error("Duplicate image URLs in request");
    }

    //////////////////////////////////////////////////////
    // 🧠 PREPARE DATA
    //////////////////////////////////////////////////////
    const allowedTypes = ["COVER", "SHOP", "WORK", "CERTIFICATE"];

    const mediaDocs = photos.map((p, index) => {
      const type = allowedTypes.includes(p.type)
        ? p.type
        : "SHOP";

      return {
        salonId: salon._id,
        url: p.url.trim(),
        type,
        order: index + 1, // ✅ always safe sequential order
        createdBy: ownerId,
      };
    });

    //////////////////////////////////////////////////////
    // 🔄 SOFT DELETE OLD MEDIA (REPLACE MODE)
    //////////////////////////////////////////////////////
    await SalonMedia.updateMany(
      { salonId: salon._id, isDeleted: false },
      {
        $set: {
          isDeleted: true,
          isActive: false,
        },
      },
      { session }
    );

    //////////////////////////////////////////////////////
    // 💾 INSERT NEW MEDIA
    //////////////////////////////////////////////////////
    await SalonMedia.insertMany(mediaDocs, { session });

    //////////////////////////////////////////////////////
    // 🔄 UPDATE STEP → 7
    //////////////////////////////////////////////////////
    if (salon.onboarding.step < 7) {
      salon.onboarding.step = 7;
      await salon.save({ session, validateBeforeSave: false });
    }

    //////////////////////////////////////////////////////
    // ✅ COMMIT
    //////////////////////////////////////////////////////
    await session.commitTransaction();
    session.endSession();

    //////////////////////////////////////////////////////
    // 📤 RESPONSE (PRO LEVEL)
    //////////////////////////////////////////////////////
    return res.status(200).json({
      success: true,
      message: "Photos saved successfully",
      data: {
        totalPhotos: mediaDocs.length,
        onboardingStep: salon.onboarding.step,
        mode: "PHOTOS_UPDATED",
      },
    });

  } catch (error) {
    try {
      if (session.inTransaction()) await session.abortTransaction();
      session.endSession();
    } catch {}

    console.error("SAVE_PHOTOS_ERROR:", error);

    return res.status(400).json({
      success: false,
      message: error.message || "Internal server error",
    });
  }
};

///////////////////////////////////////////////////////////
// 🔥 STEP -7 — GET REVIEW  (ADVANCED)
///////////////////////////////////////////////////////////

export const getReview = async (req, res) => {
  try {
    const ownerId = req.user?._id;
    const { salonId } = req.query;

    // F-1 — opt-in, sent only by the Services catalogue screen. Without
    // it this endpoint behaves exactly as before for every other caller
    // (Staff, Chairs, onboarding review, readiness): active services only.
    const includeInactive = req.query?.includeInactive === "true";

    //////////////////////////////////////////////////////
    // 🔒 AUTH CHECK
    //////////////////////////////////////////////////////
    if (!ownerId) {
      return res.status(401).json({
        success: false,
        message: "Authentication required",
      });
    }

    //////////////////////////////////////////////////////
    // 🔍 GET SALON (SAFE + LEAN)
    // Services-catalogue mode (includeInactive) uses the F-3 resolver:
    // verified salonId or the owner's only salon, never a guess.
    //////////////////////////////////////////////////////
    let salonFilter = buildOnboardingSalonFilter({ ownerId, salonId });

    if (includeInactive) {
      const resolved = await resolveServicesSalonFilter({ ownerId, salonId });
      if (resolved.error === "AMBIGUOUS") {
        return res.status(409).json(AMBIGUOUS_SALON_BODY);
      }
      salonFilter = resolved.filter || { _id: null };
    }

    const salon = await Salon.findOne(salonFilter)
      .lean();

    if (!salon || !salon._id) {
      return res.status(404).json({
        success: false,
        message: "Salon not found",
      });
    }

    //////////////////////////////////////////////////////
    // 🔥 FETCH RELATED DATA (PARALLEL + OPTIMIZED)
    //////////////////////////////////////////////////////
    const [services, staff, media, chairs] = await Promise.all([
      Service.find(
        includeInactive
          ? { salonId: salon._id, isDeleted: false }
          : { salonId: salon._id, isDeleted: false, isActive: true }
      )
        // F-2 — isActive + bufferMin/bufferMax + both grace overrides
        // added (additive) so the edit form opens with the real stored
        // values instead of blanks that would be saved back as null.
        .select(
        "_id name price duration buffer bufferMin bufferMax autoCompleteGraceMinutes autoNoShowGraceMinutes isActive category bookingCount description tagline originalPrice aboutIcon aboutImage benefitIcons stepDetails brandLogos preCare postCare safetyNotes benefits suitableFor brandsUsed steps resultsDurationText thumbnailImage images beforeAfterImages introVideo introVideoSeconds stepVideos applicableFor isFeatured"
        )
        .sort({ createdAt: 1 })
        .lean(),

      Staff.find({ salonId: salon._id, isDeleted: false })
        .select("_id name role chairId skills")
        .sort({ createdAt: 1 })
        .lean(),

      SalonMedia.find({ salonId: salon._id, isDeleted: false })
        .select("_id url type order")
        .sort({ order: 1 })
        .lean(),

      Chair.find({ salonId: salon._id, isDeleted: false, isActive: true })
          .select("_id name position")
          .sort({ position: 1 })
          .lean(),
    ]);
    

    //////////////////////////////////////////////////////
    // 📤 RESPONSE (CLEAN + SAFE)
    //////////////////////////////////////////////////////
    return res.status(200).json({
      success: true,
      data: {
        salon,
        services: services.length ? services : [],
        staff: staff.length ? staff : [],
        media: media.length ? media : [],
        chairs:   chairs.length   ? chairs   : [],  // ← ADD
      },
    });

  } catch (error) {
    console.error("GET_REVIEW_ERROR:", error);

    return res.status(400).json({
      success: false,
      message: error.message || "Internal server error",
    });
  }
};

///////////////////////////////////////////////////////////
// 🔥 STEP -8 — SUBMIT FOR APPOVAL  (ADVANCED)
///////////////////////////////////////////////////////////

export const submitSalon = async (req, res) => {
  const session = await mongoose.startSession();

  try {
    session.startTransaction();

    const ownerId = req.user?._id;
    const { salonId } = req.body;

    //////////////////////////////////////////////////////
    // 🔒 AUTH
    //////////////////////////////////////////////////////
    if (!ownerId) {
      throw new Error("Authentication required");
    }

    //////////////////////////////////////////////////////
    // 🔍 GET SALON (LIGHTWEIGHT)
    //////////////////////////////////////////////////////
    const salon = await Salon.findOne(buildOnboardingSalonFilter({ ownerId, salonId }))
      .select("_id onboarding approval")
      .session(session);

    if (!salon) {
      throw new Error("Salon not found");
    }

    //////////////////////////////////////////////////////
    // 🚫 STATUS CHECK (EARLY EXIT)
    //////////////////////////////////////////////////////
    if (!["DRAFT", "APPROVED"].includes(salon.approval?.status)) {
      throw new Error("Already submitted or not editable");
    }

    //////////////////////////////////////////////////////
    // 🚫 STEP CHECK
    //////////////////////////////////////////////////////
    if (salon.onboarding?.step < 7) {
      throw new Error("Complete all steps before submit");
    }

    //////////////////////////////////////////////////////
    // 🔥 DATA COMPLETENESS CHECK (CONSISTENT READ)
    //////////////////////////////////////////////////////
    const [servicesCount, staffCount, mediaCount, chairsCount] = await Promise.all([
      Service.countDocuments({ salonId: salon._id, isDeleted: false }).session(session),
      Staff.countDocuments({ salonId: salon._id, isDeleted: false }).session(session),
      SalonMedia.countDocuments({ salonId: salon._id, isDeleted: false }).session(session),
      Chair.countDocuments({ salonId: salon._id, isDeleted: false, isActive: true }).session(session),
    ]);

    if (servicesCount === 0 || staffCount === 0 || mediaCount === 0 || chairsCount === 0) {
      throw new Error("Complete all required data before submission");
    }

    //////////////////////////////////////////////////////
    // 🔥 ATOMIC UPDATE (NO DOUBLE SUBMIT) — targets the exact
    // salon doc already resolved above (salon._id), not a fresh
    // {ownerId} lookup, so this stays correct with multiple salons.
    //////////////////////////////////////////////////////
    const updatedSalon = await Salon.findOneAndUpdate(
      {
        _id: salon._id,
        "approval.status": "DRAFT",
      },
      {
        $set: {
          "approval.status": "PENDING",
          "approval.submittedAt": new Date(),
          "onboarding.completed": true,
        },
      },
      {
        new: true,
        session,
      }
    );

    if (!updatedSalon) {
      throw new Error("Already submitted or not editable");
    }

    //////////////////////////////////////////////////////
    // ✅ COMMIT
    //////////////////////////////////////////////////////
    await session.commitTransaction();
    session.endSession();

    //////////////////////////////////////////////////////
    // 📤 RESPONSE (FINAL)
    //////////////////////////////////////////////////////
    return res.status(200).json({
      success: true,
      message: "Salon submitted for approval",
      data: {
        status: updatedSalon.approval.status,
        completed: true,
      },
    });

  } catch (error) {
    await session.abortTransaction();
    session.endSession();

    console.error("SUBMIT_SALON_ERROR:", error);

    return res.status(400).json({
      success: false,
      message: error.message || "Internal server error",
    });
  }
};

///////////////////////////////////////////////////////////
// 🔥 REJECTED → RESUBMIT — reopen a rejected application
// for editing. Only flips approval.status back to DRAFT so
// the existing onboarding flow (Review screen, Edit buttons,
// submitSalon) can run again unmodified. Rejection history
// (rejectionReason/rejectedBy/rejectedAt) and onboarding
// data/step are left untouched — nothing here duplicates
// or replaces the existing onboarding logic.
///////////////////////////////////////////////////////////

export const resubmitOnboarding = async (req, res) => {
  try {
    const ownerId = req.user?._id;
    const { salonId } = req.body;

    if (!ownerId) {
      return res.status(401).json({
        success: false,
        message: "Authentication required",
      });
    }

    const salon = await Salon.findOne(buildOnboardingSalonFilter({ ownerId, salonId }));

    if (!salon) {
      return res.status(404).json({
        success: false,
        message: "Salon not found",
      });
    }

    if (salon.approval?.status !== "REJECTED") {
      return res.status(400).json({
        success: false,
        message: "Salon is not in a rejected state",
      });
    }

    salon.approval.status = "DRAFT";
    await salon.save({ validateBeforeSave: false });

    return res.status(200).json({
      success: true,
      message: "Application reopened for editing",
      data: {
        status: salon.approval.status,
        onboardingStep: salon.onboarding?.step ?? 0,
      },
    });

  } catch (error) {
    console.error("RESUBMIT_ONBOARDING_ERROR:", error);

    return res.status(500).json({
      success: false,
      message: "Internal server error",
    });
  }
};