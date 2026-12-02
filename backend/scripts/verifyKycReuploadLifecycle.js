/**
 * BARBER ENGINE V1
 * backend/scripts/verifyKycReuploadLifecycle.js
 *
 * KYC Phase 5 — full admin re-upload lifecycle, end to end over HTTP:
 * request re-upload → owner sees reason → owner uploads v2 → owner
 * resubmits → admin queue shows the case → admin re-verifies → approval
 * → payout eligibility. Plus: history preserved, superseded evidence
 * refused, unauthorised admins blocked, applicant isolation, approval
 * still needs every component, central ₹500 minimum unchanged.
 *
 * Hermetic (same contract as verifyKycOwnerVerificationAndEvidence.js):
 * loopback ztest_ MongoDB + Redis only, Cloudinary/Cashfree stubbed,
 * drops its own database at the end.
 *
 *   ZTEST_MONGO_URI=mongodb://127.0.0.1:37217/ztest_kyc_reupload?replicaSet=rsz \
 *   ZTEST_REDIS_URL=redis://127.0.0.1:36479 \
 *   node scripts/verifyKycReuploadLifecycle.js
 */

import crypto from "crypto";

// ─── connection-target safety (BEFORE anything connects) ───────────
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost"]);
const TEST_DB_NAME_RE = /^ztest_[A-Za-z0-9_]{1,50}$/;
const refuse = (reason) => { console.error(`Refusing to run: ${reason}`); process.exit(2); };
const parseTarget = (raw, scheme) => {
  const value = String(raw ?? "").trim();
  if (!value) return { error: "is not set" };
  if (!value.startsWith(`${scheme}://`)) return { error: `must use the plain ${scheme}:// scheme` };
  let url;
  try { url = new URL(value); } catch { return { error: "could not be parsed" }; }
  if (url.username || url.password) return { error: "must not contain credentials" };
  if (!LOOPBACK_HOSTS.has(url.hostname)) return { error: "must point at 127.0.0.1 or localhost" };
  if (!/^\d+$/.test(url.port)) return { error: "must name an explicit port" };
  return { url, port: Number(url.port) };
};
const mongoTarget = parseTarget(process.env.ZTEST_MONGO_URI, "mongodb");
if (mongoTarget.error) refuse(`ZTEST_MONGO_URI ${mongoTarget.error}.`);
if (mongoTarget.port === 27017) refuse("ZTEST_MONGO_URI uses the default port 27017.");
const TEST_DB_NAME = decodeURIComponent(mongoTarget.url.pathname.replace(/^\//, ""));
if (!TEST_DB_NAME_RE.test(TEST_DB_NAME)) refuse("ZTEST_MONGO_URI must name a database starting with ztest_.");
const redisTarget = parseTarget(process.env.ZTEST_REDIS_URL, "redis");
if (redisTarget.error) refuse(`ZTEST_REDIS_URL ${redisTarget.error}.`);
if (redisTarget.port === 6379) refuse("ZTEST_REDIS_URL uses the default port 6379.");

process.env.NODE_ENV = "test";
process.env.MONGODB_URI = process.env.ZTEST_MONGO_URI;
process.env.REDIS_URL = process.env.ZTEST_REDIS_URL;
process.env.RAZORPAY_KEY_ID = "rzp_test_ztestdummykey";
process.env.RAZORPAY_KEY_SECRET = "ztest_key_secret_not_real";
process.env.KYC_ENCRYPTION_KEY = crypto.randomBytes(32).toString("hex");
process.env.CLOUDINARY_CLOUD_NAME = "ztest-cloud";
process.env.CLOUDINARY_API_KEY = "000000000000000";
process.env.CLOUDINARY_API_SECRET = "ztest_cloudinary_secret_not_real";
process.env.JWT_ACCESS_SECRET = process.env.JWT_ACCESS_SECRET || "ztest_jwt_access_secret";
process.env.JWT_SECRET = process.env.JWT_SECRET || "ztest_jwt_secret";
process.env.JWT_REFRESH_SECRET = process.env.JWT_REFRESH_SECRET || "ztest_jwt_refresh_secret";
for (const k of ["CASHFREE_CLIENT_ID", "CASHFREE_CLIENT_SECRET", "CASHFREE_PAYOUT_CLIENT_ID", "CASHFREE_PAYOUT_CLIENT_SECRET", "SUREPASS_TOKEN", "RAZORPAY_ROUTE_ACCOUNT_NUMBER"]) delete process.env[k];
delete process.env.CASHFREE_ENV; // → sandbox base URL (never production)

// ─── Cashfree Secure ID stub (only *.cashfree.com; everything else real) ──
const realFetch = globalThis.fetch;
const cashfreeCalls = [];
let cashfreeAnswers = {};
globalThis.fetch = async (url, init = {}) => {
  const u = String(url);
  if (!/cashfree\.com/.test(u)) return realFetch(url, init);
  const path = new URL(u).pathname.replace(/^\/verification/, "");
  cashfreeCalls.push(path);
  const body = cashfreeAnswers[path] ?? { message: "ztest: no answer" };
  return new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });
};
const VERIFIED_CASHFREE = {
  "/pan": { valid: true, registered_name: "ZTEST OWNER", reference_id: "zt-pan" },
  "/offline-aadhaar/otp": { ref_id: "zt-ref-1", verification_id: "zt-vid-1", message: "OTP sent" },
  "/offline-aadhaar/verify": { valid: true, name: "ZTEST OWNER", ref_id: "zt-ref-1" },
  "/bank-account/sync": { account_status: "VALID", name_at_bank: "ZTEST OWNER", reference_id: "zt-bank" },
  "/face-match": { status: "VALID", match_score: 0.97, reference_id: "zt-face" },
  "/face-liveness": { is_live: true, liveness_score: 0.98, reference_id: "zt-live" },
};

const mongoose = (await import("mongoose")).default;
const { default: cloudinary } = await import("../config/cloudinary.js");
// Upload stub: answers like Cloudinary would for an authenticated asset; records the options used.
const uploads = [];
cloudinary.uploader.upload_stream = (options, cb) => ({
  end: () => { uploads.push(options); cb(null, { public_id: `${options.folder}/${options.public_id}`, secure_url: "https://res.cloudinary.com/ztest/never-used" }); },
});
const { default: app } = await import("../app.js");
const { default: connectDB } = await import("../config/db.js");
const { default: redis } = await import("../config/redis.js");
const { generateAccessToken } = await import("../services/token.service.js");
const { default: NotificationService } = await import("../services/NotificationService.js");
const { default: WalletBalanceService } = await import("../services/WalletBalanceService.js");
const { default: User } = await import("../models/User.js");
const { default: Salon } = await import("../models/Salon.js");
const { default: KYC } = await import("../modules/kyc/models/KYC.js");
const { default: KYCDocument } = await import("../modules/kyc/models/KYCDocument.js");
const { default: VerificationLog } = await import("../modules/kyc/models/VerificationLog.js");
const { encrypt } = await import("../modules/kyc/services/encryption.service.js");
const { maskAccount, maskPAN, maskAadhaar } = await import("../modules/kyc/services/masking.service.js");
const { isValidAadhaarNumber } = await import("../modules/kyc/services/manualVerification.service.js");
const { checkPayoutEligibilityForUser } = await import("../modules/payout/services/payoutKycResolver.service.js");

NotificationService.send = async () => ({ ok: true });
const hardFail = (e) => { console.log(`  ❌ UNCAUGHT ${e?.message}`); process.exit(1); };
process.on("uncaughtException", hardFail);
process.on("unhandledRejection", hardFail);
setTimeout(() => { console.log("  ❌ TIMEOUT after 240s"); process.exit(1); }, 240000).unref();

let pass = 0, fail = 0;
const check = (id, name, cond, detail) => {
  if (cond) { pass++; console.log(`  ✅ ${id} ${name}`); }
  else { fail++; console.log(`  ❌ ${id} ${name}${detail !== undefined ? " — " + JSON.stringify(detail) : ""}`); }
};
const section = (t) => console.log(`\n── ${t} ──`);
let seq = 0;
const uniq = () => `${Date.now().toString(36)}${(++seq).toString(36)}`;
const phone = () => `9${Math.floor(100000000 + Math.random() * 899999999)}`;
const oid = () => new mongoose.Types.ObjectId();

// Verhoeff check digit → a structurally valid, obviously fake Aadhaar.
const V_D = [[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],[4,0,1,2,3,9,5,6,7,8],[5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],[8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0]];
const V_P = [[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],[9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]];
const V_INV = [0,4,3,2,1,5,6,7,8,9];
const withCheckDigit = (eleven) => { let c = 0; const d = (eleven + "0").split("").reverse().map(Number); for (let i = 1; i < d.length; i++) c = V_D[c][V_P[i % 8][d[i]]]; return eleven + V_INV[c]; };

await connectDB();
{
  const c = mongoose.connection;
  if (!(c.readyState === 1 && c.name === TEST_DB_NAME && LOOPBACK_HOSTS.has(String(c.host)) && Number(c.port) === mongoTarget.port)) {
    console.error("Refusing to run: the live MongoDB connection is not the validated ztest_ target.");
    process.exit(2);
  }
}
// Start clean: this validated ztest_ database may hold leftovers from an interrupted earlier run.
await mongoose.connection.db.dropDatabase();
for (const m of Object.values(mongoose.models)) { await m.createCollection().catch(() => {}); await m.init().catch(() => {}); }
for (let i = 0; i < 50 && !redis.isReady; i++) await new Promise((r) => setTimeout(r, 100));
const server = app.listen(0, "127.0.0.1");
await new Promise((r) => server.once("listening", r));
const port = server.address().port;
const call = (path, token, { method = "GET", body, form } = {}) =>
  realFetch(`http://127.0.0.1:${port}${path}`, {
    method,
    headers: { ...(body ? { "Content-Type": "application/json" } : {}), ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: form ?? (body ? JSON.stringify(body) : undefined),
  }).then(async (r) => ({ status: r.status, data: await r.json().catch(() => ({})), raw: r }));
const fileForm = (mime, bytes = 2048, name = "doc") => {
  const f = new FormData();
  f.append("document", new Blob([crypto.randomBytes(bytes)], { type: mime }), `${name}.${mime.split("/")[1]}`);
  return f;
};

const stateA = oid(), stateB = oid(), districtA = oid(), districtB = oid(), country = oid();
const DAYS = Object.fromEntries(["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"].map((d) => [d, { open: "00:00", close: "23:59", isClosed: false }]));
const mkOwner = async ({ districtRef = districtA, stateRef = stateA } = {}) => {
  const owner = await User.create({ name: `ZTEST_RUO_${uniq()}`, phone: phone(), role: "OWNER", accountStatus: "ACTIVE" });
  const salon = await Salon.create({
    ownerId: owner._id, basicInfo: { shopName: `ZTEST KYC Salon ${uniq()}`, category: "UNISEX" }, manager: { phone: phone() },
    timings: DAYS, approval: { status: "APPROVED" }, business: { isForceClosed: false, isShopOpen: true }, onboarding: { step: 8, completed: true },
    location: { territory: { stateRef, districtRef } },
  });
  return { owner, salon, token: generateAccessToken({ _id: owner._id, role: "OWNER", tokenVersion: 0 }) };
};
const mkAdmin = async (adminLevel, extra = {}) => {
  const a = await User.create({ name: `ZTEST_RUA_${uniq()}`, email: `ztest.rua.${uniq()}@example.invalid`, phone: phone(), role: "ADMIN", adminLevel, countryRef: country, accountStatus: "ACTIVE", isActive: true, mustChangePassword: false, adminAssignedAt: new Date(), adminSubRole: adminLevel === "INDIA" ? undefined : "PRIMARY", ...extra });
  return { admin: a, token: generateAccessToken({ _id: a._id, role: "ADMIN", tokenVersion: 0 }) };
};
const fund = async (salonId, amountInPaise) => {
  const session = await mongoose.startSession();
  try { await session.withTransaction(async () => { await WalletBalanceService.credit({ salonId, amountInPaise, action: "BONUS", refType: "ADJUSTMENT", refId: oid(), idempotencyKey: `ztest:fund:${uniq()}`, session, triggeredBy: "SYSTEM", remarks: "ZTEST" }); }); } finally { session.endSession(); }
};
const containsUrl = (obj) => /res\.cloudinary\.com|https?:\/\//.test(JSON.stringify(obj));
const noRawSecret = (obj, ...values) => !values.some((v) => JSON.stringify(obj).includes(v));

const india = await mkAdmin("INDIA");
// Phase 3 — payouts read the published policy minimum (₹500); Auto Payout OFF.
const { updateRevenueSettings } = await import("../modules/fieldAgent/services/revenueConfig.service.js");
await updateRevenueSettings({ adminId: india.admin._id, acquisitionRewardInPaise: 50000, recoveryPercentage: 10, minimumPayoutInPaise: 50000, autoPayoutEnabled: false });
const stateAdminB = await mkAdmin("STATE", { stateRef: stateB });
const districtAdminA = await mkAdmin("DISTRICT", { stateRef: stateA, districtRef: districtA });

try {
  const { getActivePayoutMinimum } = await import("../modules/fieldAgent/services/commercialPolicy.service.js");
  const T = india.token;
  const reason = "Checked original document against submitted details";
  const o = await mkOwner();
  const pan = "PQRSX6789K", aadhaar = withCheckDigit("34567890123"), acct = "987654321012";
  const docs = [["panCard", "image/jpeg"], ["aadhaarFront", "image/jpeg"], ["aadhaarBack", "image/jpeg"], ["cancelledCheque", "image/jpeg"], ["selfie", "image/jpeg"], ["livenessVideo", "video/mp4"]];
  const kycOf = () => KYC.findOne({ ownerId: o.owner._id }).lean();

  section("R0 setup — manual KYC submitted and fully verified once");
  await call("/api/salon/kyc/identity", o.token, { method: "POST", body: { panNumber: pan, nameOnPAN: "ZTEST RU", aadhaarNumber: aadhaar } });
  await call("/api/salon/kyc/bank", o.token, { method: "POST", body: { accountHolder: "ZTEST RU", accountNumber: acct, ifsc: "ICIC0000002", bankName: "ZTEST Bank" } });
  for (const [key, mime] of docs) await call(`/api/salon/kyc/documents/${key}`, o.token, { method: "POST", form: fileForm(mime) });
  let r = await call("/api/salon/kyc/submit", o.token, { method: "POST", body: {} });
  let k = await kycOf();
  check("R0a", "manual KYC submitted → PENDING", r.status === 200 && k.status === "PENDING", { status: r.status, kyc: k?.status });
  const base = `/api/admin/kyc/${k._id}`;
  const v1 = k.documents;
  await call(`${base}/verify-pan`, T, { method: "PATCH", body: { panNumber: pan, evidenceDocumentIds: [v1.panCard], reason } });
  await call(`${base}/verify-aadhaar`, T, { method: "PATCH", body: { aadhaarNumber: aadhaar, evidenceDocumentIds: [v1.aadhaarFront, v1.aadhaarBack], reason } });
  await call(`${base}/verify-bank`, T, { method: "PATCH", body: { accountNumber: acct, ifsc: "ICIC0000002", bankName: "ZTEST Bank", accountHolder: "ZTEST RU", evidenceDocumentIds: [v1.cancelledCheque], reason } });
  await call(`${base}/verify-face`, T, { method: "PATCH", body: { evidenceDocumentIds: [v1.selfie, v1.panCard], reason } });
  await call(`${base}/verify-liveness`, T, { method: "PATCH", body: { evidenceDocumentIds: [v1.livenessVideo], reason } });
  k = await kycOf();
  check("R0b", "all five components verified with v1 evidence", ["pan", "aadhaar", "bank", "face", "liveness"].every((f) => k.verification[f].verified === true), Object.fromEntries(["pan", "aadhaar", "bank", "face", "liveness"].map((f) => [f, k.verification[f].status])));

  section("R1 admin requests a re-upload (PAN card)");
  r = await call(`${base}/request-reupload`, T, { method: "PATCH", body: { documentType: "panCard" } });
  check("R1a", "request without a reason → 400", r.status === 400, { status: r.status });
  r = await call(`${base}/request-reupload`, districtAdminA.token, { method: "PATCH", body: { documentType: "panCard", reason: "PAN image is blurry, upload again" } });
  check("R1b", "DISTRICT admin cannot request a re-upload → 403", r.status === 403, { status: r.status });
  r = await call(`${base}/request-reupload`, stateAdminB.token, { method: "PATCH", body: { documentType: "panCard", reason: "PAN image is blurry, upload again" } });
  check("R1c", "STATE admin of another state → 403", r.status === 403, { status: r.status });
  const askReason = "PAN image is blurry, please upload a clear photo";
  r = await call(`${base}/request-reupload`, T, { method: "PATCH", body: { documentType: "panCard", reason: askReason } });
  k = await kycOf();
  const oldPan = await KYCDocument.findById(v1.panCard).lean();
  check("R1d", "INDIA admin request → REVERIFY_REQUIRED with one open request (key, reason, admin, previous doc)", r.status === 200 && k.status === "REVERIFY_REQUIRED" && k.reuploadRequests?.length === 1 && k.reuploadRequests[0].documentKey === "panCard" && k.reuploadRequests[0].reason === askReason && String(k.reuploadRequests[0].requestedBy) === String(india.admin._id) && String(k.reuploadRequests[0].previousDocumentId) === String(v1.panCard) && !k.reuploadRequests[0].fulfilledAt, { status: r.status, kyc: k.status, req: k.reuploadRequests });
  check("R1e", "old PAN card kept as history: REJECTED with reason, no longer current", oldPan?.status === "REJECTED" && oldPan?.rejectedReason === askReason && oldPan?.isCurrentVersion === false, { status: oldPan?.status, current: oldPan?.isCurrentVersion });
  check("R1f", "verifications that cited the rejected PAN card (PAN, Face) are reset; the others stay verified", k.verification.pan.verified === false && k.verification.face.verified === false && k.verification.pan.status === "PENDING" && ["aadhaar", "bank", "liveness"].every((f) => k.verification[f].verified === true), Object.fromEntries(["pan", "aadhaar", "bank", "face", "liveness"].map((f) => [f, k.verification[f].status])));
  const reqLogs = await VerificationLog.find({ kycId: k._id, action: { $in: ["DOCUMENT_REJECTED", "REVERIFY_TRIGGERED"] } }).lean();
  check("R1g", "audit: DOCUMENT_REJECTED (reason, admin role) + REVERIFY_TRIGGERED for pan and face", reqLogs.some((l) => l.action === "DOCUMENT_REJECTED" && l.field === "panCard" && l.remarks === askReason && l.triggeredByRole === "INDIA" && l.metadata?.reuploadRequested === true) && ["pan", "face"].every((f) => reqLogs.some((l) => l.action === "REVERIFY_TRIGGERED" && l.field === f)), reqLogs.map((l) => [l.action, l.field]));

  section("R2 admin queue keeps the case visible");
  r = await call("/api/admin/kyc?status=REVERIFY_REQUIRED", T);
  const row = (r.data?.data?.kycs || r.data?.data?.items || r.data?.data || []).find?.((x) => String(x.id) === String(k._id));
  check("R2a", "queue filter REVERIFY_REQUIRED lists it, showing what is awaited", r.status === 200 && row && row.reuploadPending?.[0] === "panCard", { status: r.status, keys: Object.keys(r.data?.data || {}), row });
  const s = await call("/api/admin/kyc/summary", T);
  check("R2b", "summary counts it under reverifyRequired", s.status === 200 && (s.data?.data?.reverifyRequired ?? 0) >= 1, s.data?.data);
  const det = await call(base, T);
  check("R2c", "admin detail opens normally and shows the open request with its reason", det.status === 200 && det.data?.data?.reupload?.pendingDocuments?.[0] === "panCard" && det.data?.data?.reupload?.requests?.[0]?.reason === askReason, det.data?.data?.reupload);
  const dist = await call("/api/admin/kyc?status=REVERIFY_REQUIRED", districtAdminA.token);
  const other = await call("/api/admin/kyc?status=REVERIFY_REQUIRED", stateAdminB.token);
  const listOf = (x) => { const d = x.data?.data; return Array.isArray(d) ? d : (d?.kycs || d?.items || []); };
  check("R2d", "territory unchanged: same-district admin sees it, another state's admin does not", listOf(dist).some((x) => String(x.id) === String(k._id)) && !listOf(other).some((x) => String(x.id) === String(k._id)), { dist: listOf(dist).length, other: listOf(other).length });

  section("R3 owner sees the request; nothing can skip it");
  let g = await call("/api/salon/kyc", o.token);
  const ru = g.data?.data?.reupload;
  check("R3a", "owner GET shows the requested document and the admin's reason; resubmit not yet allowed", g.status === 200 && ru?.required === true && ru?.pendingDocuments?.[0] === "panCard" && ru?.requests?.[0]?.reason === askReason && ru?.canResubmit === false && g.data?.data?.documents?.panCard?.status === "REJECTED", ru);
  r = await call("/api/salon/kyc/submit", o.token, { method: "POST", body: {} });
  check("R3b", "resubmit before uploading → 409 KYC_REUPLOAD_PENDING, status unchanged", r.status === 409 && (await kycOf()).status === "REVERIFY_REQUIRED", { status: r.status, msg: r.data?.message });
  r = await call(`${base}/approve`, T, { method: "PATCH", body: { notes: "ztest" } });
  check("R3c", "admin approve while a re-upload is open → 409, not approved", r.status === 409 && (await kycOf()).status === "REVERIFY_REQUIRED", { status: r.status, code: r.data?.code, msg: r.data?.message });
  r = await call(`${base}/verify-pan`, T, { method: "PATCH", body: { panNumber: pan, evidenceDocumentIds: [v1.panCard], reason } });
  check("R3d", "the rejected (superseded) PAN card cannot be used as evidence → 400", r.status === 400, { status: r.status, msg: r.data?.message });
  r = await call(`${base}/verify-face`, T, { method: "PATCH", body: { evidenceDocumentIds: [v1.selfie, v1.aadhaarFront], reason } });
  check("R3e", "a verification step in between does not move the case out of REVERIFY_REQUIRED", r.status === 200 && (await kycOf()).status === "REVERIFY_REQUIRED", { status: r.status, kyc: (await kycOf()).status });
  r = await call("/api/salon/kyc/identity", o.token, { method: "POST", body: { panNumber: "ABCDE1234F", nameOnPAN: "X" } });
  check("R3f", "identity details stay locked during re-upload → 400", r.status === 400, { status: r.status });

  section("R4 applicant isolation");
  const o2 = await mkOwner();
  r = await call("/api/salon/kyc/documents/panCard", o2.token, { method: "POST", form: fileForm("image/jpeg") });
  k = await kycOf();
  const k2 = await KYC.findOne({ ownerId: o2.owner._id }).lean();
  check("R4a", "another owner's upload lands on THEIR KYC only; this request stays open", r.status === 200 && String(k2.documents.panCard) !== String(k.documents.panCard) && !k.reuploadRequests[0].fulfilledAt && String(k.documents.panCard) === String(v1.panCard), { status: r.status });
  r = await call("/api/salon/kyc/submit", o2.token, { method: "POST", body: {} });
  check("R4b", "another owner's submit cannot touch this KYC", (await kycOf()).status === "REVERIFY_REQUIRED", { other: r.status });

  section("R5 owner uploads v2 and resubmits");
  r = await call("/api/salon/kyc/documents/panCard", o.token, { method: "POST", form: fileForm("image/jpeg") });
  k = await kycOf();
  const v2 = await KYCDocument.findById(k.documents.panCard).lean();
  const v1After = await KYCDocument.findById(v1.panCard).lean();
  check("R5a", "v2 stored for the same applicant + document type, current, private", r.status === 200 && v2.version === 2 && v2.isCurrentVersion === true && String(v2.kycId) === String(k._id) && String(v2.ownerId) === String(o.owner._id) && v2.documentType === "PAN_CARD" && v2.originalUrl === null && v2.storage?.deliveryType === "authenticated", { status: r.status, v2: { v: v2?.version, cur: v2?.isCurrentVersion, type: v2?.documentType } });
  check("R5b", "v1 preserved: still REJECTED with its reason, replacedBy → v2", v1After.status === "REJECTED" && v1After.rejectedReason === askReason && String(v1After.replacedBy) === String(v2._id) && v1After.isCurrentVersion === false);
  check("R5c", "request fulfilled by v2; case still REVERIFY_REQUIRED until resubmitted", String(k.reuploadRequests[0].fulfilledDocumentId) === String(v2._id) && !!k.reuploadRequests[0].fulfilledAt && k.status === "REVERIFY_REQUIRED");
  g = await call("/api/salon/kyc", o.token);
  check("R5d", "owner can now resubmit", g.data?.data?.reupload?.canResubmit === true && g.data?.data?.reupload?.pendingDocuments?.length === 0, g.data?.data?.reupload);
  r = await call(`${base}/approve`, T, { method: "PATCH", body: { notes: "ztest" } });
  check("R5e", "admin still cannot approve before the owner resubmits → 409", r.status === 409, { status: r.status, msg: r.data?.message });
  r = await call("/api/salon/kyc/submit", o.token, { method: "POST", body: {} });
  k = await kycOf();
  check("R5f", "resubmit → back in the review queue (PARTIALLY_VERIFIED: some checks still verified), resubmittedAt set", r.status === 200 && k.status === "PARTIALLY_VERIFIED" && !!k.resubmittedAt, { status: r.status, kyc: k.status, msg: r.data?.message });
  const q = await call("/api/admin/kyc?status=PARTIALLY_VERIFIED", T);
  check("R5g", "admin queue (Partially Verified) shows the resubmitted case", listOf(q).some((x) => String(x.id) === String(k._id)));

  section("R6 admin re-verifies with v2 → approval → payout");
  r = await call(`${base}/approve`, T, { method: "PATCH", body: { notes: "ztest" } });
  check("R6a", "approval still needs every component (PAN was reset) → 409 KYC_COMPONENTS_INCOMPLETE", r.status === 409 && (await kycOf()).status !== "VERIFIED", { status: r.status, code: r.data?.code });
  r = await call(`${base}/verify-pan`, T, { method: "PATCH", body: { panNumber: pan, evidenceDocumentIds: [v2._id], reason } });
  check("R6b", "PAN re-verified citing v2", r.status === 200 && (await kycOf()).verification.pan.verified === true && String((await kycOf()).verification.pan.evidenceDocumentIds?.[0]) === String(v2._id), { status: r.status, msg: r.data?.message });
  r = await call(`${base}/approve`, T, { method: "PATCH", body: { notes: "ztest approve after re-upload" } });
  k = await kycOf();
  check("R6c", "approve → VERIFIED", r.status === 200 && k.status === "VERIFIED", { status: r.status, msg: r.data?.message, errors: r.data?.errors });
  const elig = await checkPayoutEligibilityForUser({ ownerUserId: o.owner._id, applicantType: "OWNER" }).catch((e) => ({ error: e.message }));
  check("R6d", "payout eligibility: eligible", elig?.eligible === true, elig);
  check("R6e", "central minimum unchanged at ₹500", (await getActivePayoutMinimum())?.minimumPayoutInPaise === 50000 || (await getActivePayoutMinimum()) === 50000, await getActivePayoutMinimum());
  await fund(o.salon._id, 100000);
  r = await call("/api/payouts/withdraw", o.token, { method: "POST", body: { amountInPaise: 49900 } });
  check("R6f", "₹499 still refused (PAYOUT_BELOW_MINIMUM)", r.status >= 400 && r.data?.code === "PAYOUT_BELOW_MINIMUM", { status: r.status, code: r.data?.code });
  r = await call("/api/payouts/withdraw", o.token, { method: "POST", body: { amountInPaise: 60000 } });
  check("R6g", "₹600 accepted through the normal payout flow", r.status === 200, { status: r.status, msg: r.data?.message, reasons: r.data?.errors?.reasons });

  section("R7 audit history is complete and in order");
  const trail = (await VerificationLog.find({ kycId: k._id }).sort({ createdAt: 1, _id: 1 }).lean()).map((l) => `${l.action}:${l.field ?? ""}`);
  const idx = (s, from = 0) => trail.indexOf(s, from);
  const iReq = idx("DOCUMENT_REJECTED:panCard"), iUp = trail.findIndex((x, i) => i > iReq && x === "DOCUMENT_UPLOADED:panCard"), iSub = trail.findIndex((x, i) => i > iUp && x === "KYC_SUBMITTED:"), iPan = trail.findIndex((x, i) => i > iSub && x === "PAN_VERIFIED:pan"), iApp = trail.findIndex((x, i) => i > iPan && x === "ADMIN_APPROVED:");
  check("R7a", "request → v2 upload → resubmission → PAN re-verified → approved", iReq >= 0 && iUp > iReq && iSub > iUp && iPan > iSub && iApp > iPan, trail);
  const subLog = await VerificationLog.findOne({ kycId: k._id, action: "KYC_SUBMITTED", "metadata.resubmission": true }).lean();
  const upLog = await VerificationLog.findOne({ kycId: k._id, action: "DOCUMENT_UPLOADED", field: "panCard", "metadata.version": 2 }).lean();
  check("R7b", "resubmission and v2 upload are logged with what they answered", subLog?.metadata?.reuploadedDocuments?.includes("panCard") && upLog?.metadata?.reuploadRequestAnswered === true && String(upLog?.metadata?.replacesDocumentId) === String(v1.panCard), { sub: subLog?.metadata, up: upLog?.metadata });
  const allLogs = await VerificationLog.find({ kycId: k._id }).lean();
  check("R7c", "no raw PAN / Aadhaar / account number anywhere in the trail", noRawSecret(allLogs, pan, aadhaar, acct));

  section("R8 re-upload requested on an already VERIFIED KYC");
  r = await call(`${base}/request-reupload`, T, { method: "PATCH", body: { documentType: "selfie", reason: "Selfie does not match the latest photo ID" } });
  const elig2 = await checkPayoutEligibilityForUser({ ownerUserId: o.owner._id, applicantType: "OWNER" }).catch((e) => ({ error: e.message }));
  k = await kycOf();
  check("R8a", "VERIFIED → REVERIFY_REQUIRED; Face (cited the selfie) reset; payouts blocked until re-approved", r.status === 200 && k.status === "REVERIFY_REQUIRED" && k.verification.face.verified === false && elig2?.eligible === false, { status: r.status, kyc: k.status, elig: elig2?.reasons });
  r = await call("/api/payouts/withdraw", o.token, { method: "POST", body: { amountInPaise: 60000 } });
  check("R8b", "withdrawal refused while re-upload is pending", r.status >= 400, { status: r.status, code: r.data?.code });
} catch (err) {
  fail++;
  console.log(`  ❌ UNEXPECTED ${err?.name}: ${err?.message}`);
  console.log(err?.stack?.split("\n").slice(0, 6).join("\n"));
} finally {
  if (mongoose.connection.readyState === 1 && mongoose.connection.name === TEST_DB_NAME && TEST_DB_NAME_RE.test(mongoose.connection.name)) {
    await mongoose.connection.db.dropDatabase().catch(() => {});
  }
  await new Promise((r) => server.close(r));
  await mongoose.disconnect().catch(() => {});
  try { await redis.quit(); } catch { /* ignore */ }
}

console.log(`\nKYC RE-UPLOAD LIFECYCLE: ${fail === 0 ? "ALL PASS" : "SOME FAILED"} — ${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
