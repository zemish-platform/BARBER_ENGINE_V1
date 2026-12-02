/**
 * BARBER ENGINE V1
 * backend/scripts/verifyKycOwnerVerificationAndEvidence.js
 *
 * KYC Phase 1 — integration suite for the work that makes Salon Owners
 * payable through the ONE central KYC record:
 *
 *   A  Private KYC documents — owner upload goes to authenticated storage,
 *      no URL stored or returned; only mp4 for the liveness video.
 *   B  Owner self-serve automated verification (Cashfree Secure ID, stubbed):
 *      PAN → Aadhaar OTP → Bank → Face → Liveness → auto-approval → payout.
 *      No automated provider → "unavailable", nothing written.
 *   C  Admin MANUAL verification with evidence: reason + cited documents +
 *      same-person binding (PAN / full Aadhaar with Verhoeff / own bank);
 *      manual face + liveness (liveness only from a VIDEO); approval →
 *      the manually verified owner gets the same payout.
 *   D  Admin document viewing — signed short-lived URL, territory scope,
 *      audit log; legacy public documents flagged, never deleted.
 *   E  Owner KYC provider rate limit.
 *
 * Hermetic: throwaway MongoDB replica set + Redis on loopback (ZTEST_*
 * contract, refuses anything else); Cashfree answered by an in-process
 * fetch stub (only *.cashfree.com URLs); Cloudinary upload stubbed and
 * URLs signed locally with a dummy secret — no network. Drops its own
 * ztest_ database at the end.
 *
 *   ZTEST_MONGO_URI=mongodb://127.0.0.1:37217/ztest_kyc_owner?replicaSet=rsz \
 *   ZTEST_REDIS_URL=redis://127.0.0.1:36479 \
 *   node scripts/verifyKycOwnerVerificationAndEvidence.js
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
  "/bank-account/sync": { account_status: "VALID", name_at_bank: "ZTEST OWNER", name_match_score: "100.00", name_match_result: "DIRECT_MATCH", reference_id: "zt-bank" },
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
  const owner = await User.create({ name: `ZTEST_KYCO_${uniq()}`, phone: phone(), role: "OWNER", accountStatus: "ACTIVE" });
  const salon = await Salon.create({
    ownerId: owner._id, basicInfo: { shopName: `ZTEST KYC Salon ${uniq()}`, category: "UNISEX" }, manager: { phone: phone() },
    timings: DAYS, approval: { status: "APPROVED" }, business: { isForceClosed: false, isShopOpen: true }, onboarding: { step: 8, completed: true },
    location: { territory: { stateRef, districtRef } },
  });
  return { owner, salon, token: generateAccessToken({ _id: owner._id, role: "OWNER", tokenVersion: 0 }) };
};
const mkAdmin = async (adminLevel, extra = {}) => {
  const a = await User.create({ name: `ZTEST_KYCA_${uniq()}`, email: `ztest.kyca.${uniq()}@example.invalid`, phone: phone(), role: "ADMIN", adminLevel, countryRef: country, accountStatus: "ACTIVE", isActive: true, mustChangePassword: false, adminAssignedAt: new Date(), adminSubRole: adminLevel === "INDIA" ? undefined : "PRIMARY", ...extra });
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
  // ── A private documents ───────────────────────────────────────────
  section("A private KYC document storage (owner)");
  const o1 = await mkOwner();
  {
    const r = await call("/api/salon/kyc/documents/panCard", o1.token, { method: "POST", form: fileForm("image/jpeg") });
    const kyc = await KYC.findOne({ ownerId: o1.owner._id }).lean();
    const doc = await KYCDocument.findById(kyc?.documents?.panCard).lean();
    const lastUpload = uploads.at(-1);
    check("A1", "upload accepted; stored as Cloudinary type 'authenticated' with a random public id", r.status === 200 && lastUpload?.type === "authenticated" && /^[0-9a-f]{32}$/.test(lastUpload?.public_id || "") && doc?.storage?.deliveryType === "authenticated", { status: r.status, opts: lastUpload, storage: doc?.storage });
    check("A2", "no URL is stored (originalUrl null) and none is returned", doc?.originalUrl === null && !containsUrl(r.data), { originalUrl: doc?.originalUrl, data: r.data?.data });
    const r2 = await call("/api/salon/kyc/documents/selfie", o1.token, { method: "POST", form: fileForm("video/mp4") });
    check("A3", "a video is refused for a photo document (selfie) → 400", r2.status === 400 && /allowed/i.test(r2.data?.message || ""), { status: r2.status, msg: r2.data?.message });
    const r3 = await call("/api/salon/kyc/documents/livenessVideo", o1.token, { method: "POST", form: fileForm("video/mp4", 4096, "live") });
    check("A4", "mp4 accepted only for the liveness video, uploaded as a private video", r3.status === 200 && uploads.at(-1)?.resource_type === "video" && uploads.at(-1)?.type === "authenticated", { status: r3.status, msg: r3.data?.message });
    const r4 = await call("/api/salon/kyc/documents/notARealKey", o1.token, { method: "POST", form: fileForm("image/png") });
    check("A5", "unknown document key refused before any upload", r4.status === 400, { status: r4.status });
    const g = await call("/api/salon/kyc", o1.token);
    check("A6", "owner GET /api/salon/kyc returns document state, never a URL", g.status === 200 && g.data?.data?.documents?.panCard?.storage === "PRIVATE" && !containsUrl(g.data), { status: g.status, pan: g.data?.data?.documents?.panCard });
  }

  // ── B owner self-serve automated (Cashfree stub) ──────────────────
  section("B owner self-serve automated verification");
  {
    const o = await mkOwner();
    const pan = "ABCDE1234F";
    // No automated provider configured → refused cleanly, nothing written.
    const r0 = await call("/api/salon/kyc/verify/pan", o.token, { method: "POST", body: { panNumber: pan, nameOnPAN: "ZTEST OWNER" } });
    const k0 = await KYC.findOne({ ownerId: o.owner._id }).lean();
    check("B1", "no Cashfree/Surepass → 'unavailable', PAN NOT marked verified (no self-serve MANUAL)", r0.status === 200 && r0.data?.data?.success === false && r0.data?.data?.unavailable === true && k0?.verification?.pan?.verified !== true, { status: r0.status, data: r0.data?.data, pan: k0?.verification?.pan });

    process.env.CASHFREE_CLIENT_ID = "ztest-cf-id"; process.env.CASHFREE_CLIENT_SECRET = "ztest-cf-secret";
    cashfreeAnswers = { ...VERIFIED_CASHFREE, "/pan": { valid: false, message: "Invalid PAN" } };
    const rBad = await call("/api/salon/kyc/verify/pan", o.token, { method: "POST", body: { panNumber: pan } });
    check("B2", "provider says invalid → not verified", rBad.data?.data?.success === false && (await KYC.findOne({ ownerId: o.owner._id }).lean()).verification.pan.verified === false);

    cashfreeAnswers = { ...VERIFIED_CASHFREE };
    // The selfie is uploaded while the KYC is still editable (DRAFT): existing
    // owner rule — documents can only change in DRAFT/REJECTED.
    const f1 = await call("/api/salon/kyc/verify/face", o.token, { method: "POST" });
    check("B3", "face match refused until a selfie is uploaded", f1.status === 400 && /selfie|Aadhaar/i.test(f1.data?.message || ""), { status: f1.status, msg: f1.data?.message });
    const up = await call("/api/salon/kyc/documents/selfie", o.token, { method: "POST", form: fileForm("image/jpeg") });
    const before = cashfreeCalls.length;
    const s1 = await call("/api/salon/kyc/verify/pan", o.token, { method: "POST", body: { panNumber: pan, nameOnPAN: "ZTEST OWNER" } });
    const s2 = await call("/api/salon/kyc/aadhaar/initiate", o.token, { method: "POST", body: { aadhaarNumber: withCheckDigit("23456789012") } });
    const s3 = await call("/api/salon/kyc/aadhaar/verify", o.token, { method: "POST", body: { otp: "123456" } });
    const s4 = await call("/api/salon/kyc/verify/bank", o.token, { method: "POST", body: { accountHolder: "ZTEST OWNER", accountNumber: "123456781234", ifsc: "HDFC0000001", bankName: "ZTEST Bank" } });
    const s5 = await call("/api/salon/kyc/verify/face", o.token, { method: "POST" });
    const s6 = await call("/api/salon/kyc/verify/liveness", o.token, { method: "POST" });
    check("B4", "PAN, Aadhaar OTP, bank, face, liveness all succeed through the provider", [s1, s2, s3, s4, s5, s6].every((x) => x.status === 200 && x.data?.data?.success === true), [s1, s2, s3, s4, s5, s6].map((x) => [x.status, x.data?.data?.success, x.data?.message]));
    check("B5", "each step called Cashfree (6 provider calls)", cashfreeCalls.length - before === 6, cashfreeCalls.slice(before));
    const k = await KYC.findOne({ ownerId: o.owner._id }).lean();
    check("B6", "every component VERIFIED by CASHFREE on the ONE central KYC record", ["pan", "aadhaar", "bank", "face", "liveness"].every((f) => k.verification[f].verified === true && k.verification[f].verificationSource === "CASHFREE"), Object.fromEntries(["pan", "aadhaar", "bank", "face", "liveness"].map((f) => [f, [k.verification[f].verified, k.verification[f].verificationSource]])));
    check("B7", "owner KYC auto-approved (VERIFIED, future expiry) once all five passed", k.status === "VERIFIED" && new Date(k.expiresAt) > new Date(), { status: k.status });
    const e = await checkPayoutEligibilityForUser({ ownerUserId: o.owner._id, applicantType: "OWNER" });
    check("B8", "central payout engine: eligible", e.eligible === true, e.reasons);
    await fund(o.salon._id, 100000);
    const w = await call("/api/payouts/withdraw", o.token, { method: "POST", body: { amountInPaise: 60000 } });
    check("B9", "automated-KYC owner can withdraw", w.status === 200, { status: w.status, msg: w.data?.message });
    const selfieDoc = k.documents?.selfie ? await KYCDocument.findById(k.documents.selfie).lean() : null;
    check("B10", "selfie stays private (no stored URL) even after the provider used it", selfieDoc?.originalUrl === null && selfieDoc?.storage?.deliveryType === "authenticated");
    delete process.env.CASHFREE_CLIENT_ID; delete process.env.CASHFREE_CLIENT_SECRET;
  }

  // ── C admin manual verification with evidence ─────────────────────
  section("C admin manual verification (evidence, reason, same-person binding)");
  {
    const o = await mkOwner();
    const pan = "PQRSX6789K", aadhaar = withCheckDigit("34567890123"), acct = "987654321012";
    check("C0", "fixture Aadhaar passes Verhoeff; a one-digit change fails", isValidAadhaarNumber(aadhaar) && !isValidAadhaarNumber(aadhaar.slice(0, 11) + ((Number(aadhaar[11]) + 1) % 10)));
    // Owner submits identity + bank + documents (manual route).
    await call("/api/salon/kyc/identity", o.token, { method: "POST", body: { panNumber: pan, nameOnPAN: "ZTEST MANUAL", aadhaarNumber: aadhaar } });
    await call("/api/salon/kyc/bank", o.token, { method: "POST", body: { accountHolder: "ZTEST MANUAL", accountNumber: acct, ifsc: "ICIC0000002", bankName: "ZTEST Bank" } });
    for (const [key, mime] of [["panCard", "image/jpeg"], ["aadhaarFront", "image/jpeg"], ["aadhaarBack", "image/jpeg"], ["cancelledCheque", "image/jpeg"], ["selfie", "image/jpeg"], ["livenessVideo", "video/mp4"]]) {
      await call(`/api/salon/kyc/documents/${key}`, o.token, { method: "POST", form: fileForm(mime) });
    }
    const kyc = await KYC.findOne({ ownerId: o.owner._id }).lean();
    const d = kyc.documents;
    const base = `/api/admin/kyc/${kyc._id}`;
    const T = india.token;
    const reason = "Checked original document against submitted details";

    let r = await call(`${base}/verify-pan`, T, { method: "PATCH", body: { panNumber: pan } });
    check("C1", "verify-pan without evidence/reason → 400", r.status === 400, { status: r.status, msg: r.data?.message });
    r = await call(`${base}/verify-pan`, T, { method: "PATCH", body: { panNumber: pan, evidenceDocumentIds: [d.aadhaarFront], reason } });
    check("C2", "verify-pan citing the wrong document (Aadhaar for PAN) → 400", r.status === 400, { status: r.status, msg: r.data?.message });
    r = await call(`${base}/verify-pan`, T, { method: "PATCH", body: { panNumber: pan, evidenceDocumentIds: [d.panCard], reason: "ok" } });
    check("C3", "verify-pan with a too-short reason → 400", r.status === 400);
    r = await call(`${base}/verify-pan`, T, { method: "PATCH", body: { panNumber: "ZZZZZ9999Z", evidenceDocumentIds: [d.panCard], reason } });
    check("C4", "verify-pan with a PAN that is not the applicant's own → 400 (no raw PAN echoed)", r.status === 400 && noRawSecret(r.data, "ZZZZZ9999Z", pan), { status: r.status, msg: r.data?.message });
    const other = await mkOwner();
    await call("/api/salon/kyc/documents/panCard", other.token, { method: "POST", form: fileForm("image/jpeg") });
    const otherDoc = (await KYC.findOne({ ownerId: other.owner._id }).lean()).documents.panCard;
    r = await call(`${base}/verify-pan`, T, { method: "PATCH", body: { panNumber: pan, evidenceDocumentIds: [otherDoc], reason } });
    check("C5", "evidence document from ANOTHER applicant → 400", r.status === 400, { status: r.status, msg: r.data?.message });
    r = await call(`${base}/verify-pan`, T, { method: "PATCH", body: { panNumber: pan, evidenceDocumentIds: [d.panCard], reason } });
    check("C6", "verify-pan with own PAN + PAN card evidence + reason → verified", r.status === 200 && r.data?.data?.panVerified === true, { status: r.status, msg: r.data?.message });

    r = await call(`${base}/verify-aadhaar`, T, { method: "PATCH", body: { last4: aadhaar.slice(-4), evidenceDocumentIds: [d.aadhaarFront, d.aadhaarBack], reason } });
    check("C7", "old last-four Aadhaar verification → 400", r.status === 400, { status: r.status });
    r = await call(`${base}/verify-aadhaar`, T, { method: "PATCH", body: { aadhaarNumber: aadhaar, evidenceDocumentIds: [d.aadhaarFront], reason } });
    check("C8", "Aadhaar with only the front (back missing) → 400", r.status === 400);
    r = await call(`${base}/verify-aadhaar`, T, { method: "PATCH", body: { aadhaarNumber: withCheckDigit("45678901234"), evidenceDocumentIds: [d.aadhaarFront, d.aadhaarBack], reason } });
    check("C9", "a different (valid) Aadhaar → 400", r.status === 400);
    r = await call(`${base}/verify-aadhaar`, T, { method: "PATCH", body: { aadhaarNumber: aadhaar, evidenceDocumentIds: [d.aadhaarFront, d.aadhaarBack], reason } });
    const kA = await KYC.findById(kyc._id).lean();
    check("C10", "full Aadhaar matching the applicant's own + front/back evidence → verified; submitted Aadhaar kept", r.status === 200 && kA.verification.aadhaar.verified === true && !!kA.identity.aadhaar.encryptedNumber, { status: r.status, msg: r.data?.message });

    r = await call(`${base}/verify-bank`, T, { method: "PATCH", body: { accountNumber: "111122223333", ifsc: "ICIC0000002", bankName: "ZTEST Bank", accountHolder: "ZTEST MANUAL", evidenceDocumentIds: [d.cancelledCheque], reason } });
    check("C11", "admin cannot verify a DIFFERENT bank account than the applicant's (no payout redirect) → 400", r.status === 400, { status: r.status, msg: r.data?.message });
    r = await call(`${base}/verify-bank`, T, { method: "PATCH", body: { accountNumber: acct, ifsc: "ICIC0000002", bankName: "ZTEST Bank", accountHolder: "ZTEST MANUAL", evidenceDocumentIds: [d.cancelledCheque], reason } });
    check("C12", "own account + cancelled cheque evidence → verified", r.status === 200 && r.data?.data?.bankVerified === true, { status: r.status, msg: r.data?.message });

    r = await call(`${base}/verify-face`, T, { method: "PATCH", body: { evidenceDocumentIds: [d.selfie], reason } });
    check("C13", "manual face with a selfie only (no photo ID) → 400", r.status === 400, { status: r.status, msg: r.data?.message });
    r = await call(`${base}/verify-face`, T, { method: "PATCH", body: { evidenceDocumentIds: [d.selfie, d.panCard], reason } });
    check("C14", "manual face with selfie + PAN card → verified", r.status === 200, { status: r.status, msg: r.data?.message });
    r = await call(`${base}/verify-liveness`, T, { method: "PATCH", body: { evidenceDocumentIds: [d.selfie], reason } });
    check("C15", "manual liveness from a still selfie → 400 (never marked live without video)", r.status === 400, { status: r.status, msg: r.data?.message });
    r = await call(`${base}/verify-liveness`, stateAdminB.token, { method: "PATCH", body: { evidenceDocumentIds: [d.livenessVideo], reason } });
    check("C16", "STATE admin of another state → 403 (territory scope)", r.status === 403, { status: r.status });
    r = await call(`${base}/verify-liveness`, districtAdminA.token, { method: "PATCH", body: { evidenceDocumentIds: [d.livenessVideo], reason } });
    check("C17", "DISTRICT admin cannot verify (INDIA/STATE only) → 403", r.status === 403, { status: r.status });
    r = await call(`${base}/verify-liveness`, T, { method: "PATCH", body: { evidenceDocumentIds: [d.livenessVideo], reason } });
    check("C18", "manual liveness with the liveness VIDEO → verified", r.status === 200, { status: r.status, msg: r.data?.message });

    const km = await KYC.findById(kyc._id).lean();
    check("C19", "every manual component records admin, role, evidence ids and reason", ["pan", "aadhaar", "bank", "face", "liveness"].every((f) => String(km.verification[f].verifiedBy) === String(india.admin._id) && km.verification[f].verifiedByRole === "INDIA" && km.verification[f].evidenceDocumentIds?.length > 0 && km.verification[f].remarks === reason), Object.fromEntries(["pan", "aadhaar", "bank", "face", "liveness"].map((f) => [f, [km.verification[f].verifiedByRole, km.verification[f].evidenceDocumentIds?.length, km.verification[f].verificationSource]])));
    const logs = await VerificationLog.find({ kycId: kyc._id, field: { $in: ["pan", "aadhaar", "bank", "face", "liveness"] }, success: true }).lean();
    check("C20", "immutable VerificationLog entry for each, with evidence ids and reason, no raw numbers", logs.length >= 5 && logs.every((l) => l.metadata?.evidenceDocumentIds?.length > 0 && l.remarks === reason) && noRawSecret(logs, pan, aadhaar, acct), { n: logs.length });

    // Approval → payout (manual KYC user, same flow)
    r = await call(`${base}/approve`, T, { method: "PATCH", body: { notes: "ztest manual approval" } });
    check("C21", "admin approve after all five manual verifications → VERIFIED", r.status === 200 && (await KYC.findById(kyc._id).lean()).status === "VERIFIED", { status: r.status, msg: r.data?.message, errors: r.data?.errors });
    await fund(o.salon._id, 100000);
    const w = await call("/api/payouts/withdraw", o.token, { method: "POST", body: { amountInPaise: 60000 } });
    check("C22", "manually verified owner withdraws through the same payout flow", w.status === 200, { status: w.status, reasons: w.data?.errors?.reasons });

    // A manual component with no evidence (legacy record) blocks payout + approval.
    const o2 = await mkOwner();
    const legacy = await KYC.create({
      ownerId: o2.owner._id, applicantType: "OWNER", status: "UNDER_REVIEW",
      bank: { accountHolder: "L", encryptedAccount: encrypt("555566667777"), maskedAccount: maskAccount("555566667777"), ifsc: "SBIN0000001", pennyDropStatus: "SUCCESS" },
      verification: Object.fromEntries(["pan", "aadhaar", "bank", "face", "liveness"].map((f) => [f, { status: "VERIFIED", verified: true, verifiedAt: new Date(), verificationSource: "MANUAL", verifiedBy: india.admin._id }])),
    });
    r = await call(`/api/admin/kyc/${legacy._id}/approve`, T, { method: "PATCH", body: {} });
    check("C23", "approval refused when manual components carry no evidence (409 KYC_COMPONENTS_INCOMPLETE)", r.status === 409 && (r.data?.errors?.reasons || []).some((x) => x.code === "MANUAL_VERIFICATION_NO_EVIDENCE"), { status: r.status, code: r.data?.code });
  }

  // ── D document viewing ────────────────────────────────────────────
  section("D admin document viewing");
  {
    const kyc = await KYC.findOne({ ownerId: o1.owner._id }).lean();
    const base = `/api/admin/kyc/${kyc._id}`;
    const det = await call(base, india.token);
    check("D1", "KYC detail lists documents with storage state but NO URL anywhere", det.status === 200 && det.data?.data?.documents?.panCard?.storage === "PRIVATE" && !containsUrl(det.data), { status: det.status, pan: det.data?.data?.documents?.panCard });
    const v = await call(`${base}/documents/panCard/view`, india.token);
    const url = v.data?.data?.url || "";
    check("D2", "view → signed, authenticated, short-lived URL (≤ 5 min), no-store", v.status === 200 && /\/image\/authenticated\/s--[A-Za-z0-9_-]{8}--\//.test(url) && new Date(v.data?.data?.expiresAt) - Date.now() <= 5 * 60 * 1000 + 2000 && v.raw.headers.get("cache-control") === "no-store", { status: v.status, url: url.replace(/s--[^/]+--/, "s--***--"), exp: v.data?.data?.expiresAt });
    const log = await VerificationLog.findOne({ kycId: kyc._id, action: "DOCUMENT_VIEWED" }).lean();
    check("D3", "the view is audit-logged (who/which document) without the URL", !!log && String(log.triggeredBy) === String(india.admin._id) && !JSON.stringify(log).includes("cloudinary"), log && { by: log.triggeredBy, meta: log.metadata });
    const vOut = await call(`${base}/documents/panCard/view`, stateAdminB.token);
    check("D4", "STATE admin of another state → 403", vOut.status === 403, { status: vOut.status });
    const vIn = await call(`${base}/documents/panCard/view`, districtAdminA.token);
    check("D5", "DISTRICT admin of the salon's own district → allowed to view", vIn.status === 200, { status: vIn.status });
    const vOwner = await call(`${base}/documents/panCard/view`, o1.token);
    check("D6", "salon owner cannot use the admin viewer → 403", vOwner.status === 403, { status: vOwner.status });
    const vMissing = await call(`${base}/documents/gstCertificate/view`, india.token);
    check("D7", "document not uploaded → 404", vMissing.status === 404, { status: vMissing.status });

    // Legacy public document: flagged, never moved/deleted.
    const lo = await mkOwner();
    const lk = await KYC.create({ ownerId: lo.owner._id, applicantType: "OWNER", status: "PENDING" });
    const ld = await KYCDocument.create({ ownerId: lo.owner._id, kycId: lk._id, documentType: "PAN_CARD", originalUrl: "https://res.cloudinary.com/ztest/image/upload/v1/kyc/PAN_CARD/legacy.jpg", status: "UPLOADED" });
    await KYC.updateOne({ _id: lk._id }, { $set: { "documents.panCard": ld._id } });
    const ldet = await call(`/api/admin/kyc/${lk._id}`, india.token);
    const lv = await call(`/api/admin/kyc/${lk._id}/documents/panCard/view`, india.token);
    check("D8", "legacy public document: detail shows LEGACY_PUBLIC (no URL); viewer flags legacyPublic", ldet.data?.data?.documents?.panCard?.storage === "LEGACY_PUBLIC" && !containsUrl(ldet.data) && lv.status === 200 && lv.data?.data?.legacyPublic === true, { det: ldet.data?.data?.documents?.panCard, view: lv.data?.data?.legacyPublic });
    check("D9", "legacy document untouched (not deleted, URL unchanged)", (await KYCDocument.findById(ld._id).lean())?.originalUrl === ld.originalUrl);
  }

  // ── E rate limit ──────────────────────────────────────────────────
  section("E owner provider rate limit");
  {
    const o = await mkOwner();
    const statuses = [];
    for (let i = 0; i < 6; i++) statuses.push((await call("/api/salon/kyc/verify/pan", o.token, { method: "POST", body: { panNumber: "ABCDE1234F" } })).status);
    check("E1", "6th PAN attempt within the hour → 429 (5/hour per user per check)", statuses.slice(0, 5).every((s) => s === 200) && statuses[5] === 429, statuses);
    const other = await call("/api/salon/kyc/aadhaar/initiate", o.token, { method: "POST", body: { aadhaarNumber: withCheckDigit("56789012345") } });
    check("E2", "…but a different check (Aadhaar) is still allowed — the full flow is never blocked", other.status === 200, { status: other.status });
  }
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

console.log(`\nKYC OWNER VERIFICATION + MANUAL EVIDENCE + PRIVATE DOCUMENTS: ${fail === 0 ? "ALL PASS" : "SOME FAILED"} — ${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
