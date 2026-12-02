/**
 * BARBER ENGINE V1
 * backend/scripts/verifyPayoutKycGate.js
 *
 * KYC Phase 1 — P0 payout security. Integration suite for the central
 * payout-eligibility engine across every payout path, run through the
 * REAL Express app and real MongoDB transactions:
 *
 *   SALON              POST /api/payouts/withdraw, PATCH /api/payouts/admin/approve/:id,
 *                      PATCH /api/payouts/admin/reject/:id, POST /api/wallet/payout/request (refused)
 *   ACQUISITION_AGENT  POST /api/wallet/payout/request (+ auto-dispatch, + re-send)
 *   TERRITORY_PARTNER  POST /api/wallet/payout/request
 *   FIELD AGENT        fieldAgentPayout.service approvePayout / retryFailedPayout
 *   KYC lifecycle      approveKYC component gate, owner bank change reset
 *
 * Hermetic: a throwaway MongoDB replica set + Redis on loopback (the same
 * ZTEST_* contract as verifyWalletTopupCredit.js / verifyAdminActivation.js),
 * and the Razorpay Route payout API answered by a local stub server through
 * the existing non-production RAZORPAYX_ROUTE_BASE_URL override — no real
 * provider is ever called. Drops its own ztest_ database at the end.
 *
 *   ZTEST_MONGO_URI=mongodb://127.0.0.1:37217/ztest_payout_kyc?replicaSet=rsz \
 *   ZTEST_REDIS_URL=redis://127.0.0.1:36479 \
 *   node scripts/verifyPayoutKycGate.js
 */

import crypto from "crypto";
import http from "http";

// ─── connection-target safety (BEFORE anything connects) ───────────
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost"]);
const TEST_DB_NAME_RE = /^ztest_[A-Za-z0-9_]{1,50}$/;
const refuse = (reason) => { console.error(`Refusing to run: ${reason}`); process.exit(2); };
const parseTarget = (raw, scheme) => {
  const value = String(raw ?? "").trim();
  if (!value) return { error: "is not set" };
  if (!value.startsWith(`${scheme}://`)) return { error: `must use the plain ${scheme}:// scheme` };
  if (value.slice(scheme.length + 3).split(/[/?]/)[0].includes(",")) return { error: "must name exactly one host" };
  let url;
  try { url = new URL(value); } catch { return { error: "could not be parsed" }; }
  if (url.username || url.password) return { error: "must not contain credentials" };
  if (!LOOPBACK_HOSTS.has(url.hostname)) return { error: "must point at 127.0.0.1 or localhost" };
  if (!/^\d+$/.test(url.port)) return { error: "must name an explicit port" };
  return { url, port: Number(url.port) };
};
const mongoTarget = parseTarget(process.env.ZTEST_MONGO_URI, "mongodb");
if (mongoTarget.error) refuse(`ZTEST_MONGO_URI ${mongoTarget.error}.`);
if (mongoTarget.port === 27017) refuse("ZTEST_MONGO_URI uses MongoDB's default port 27017 — use a throwaway mongod on another port.");
const TEST_DB_NAME = decodeURIComponent(mongoTarget.url.pathname.replace(/^\//, ""));
if (!TEST_DB_NAME_RE.test(TEST_DB_NAME)) refuse("ZTEST_MONGO_URI must name a database starting with ztest_.");
const redisTarget = parseTarget(process.env.ZTEST_REDIS_URL, "redis");
if (redisTarget.error) refuse(`ZTEST_REDIS_URL ${redisTarget.error}.`);
if (redisTarget.port === 6379) refuse("ZTEST_REDIS_URL uses Redis's default port 6379 — use a throwaway redis-server on another port.");

// ─── local Razorpay Route stub (no real provider) ──────────────────
const routeCalls = [];
const stub = http.createServer((req, res) => {
  let body = "";
  req.on("data", (c) => { body += c; });
  req.on("end", () => {
    const path = req.url.split("?")[0];
    routeCalls.push({ method: req.method, path });
    res.setHeader("Content-Type", "application/json");
    if (req.method === "GET" && path.endsWith("/contacts")) return res.end(JSON.stringify({ items: [] }));
    if (req.method === "GET" && /\/payouts/.test(path)) return res.end(JSON.stringify({ items: [] }));
    if (req.method === "POST" && path.endsWith("/contacts")) return res.end(JSON.stringify({ id: `cont_zt${routeCalls.length}` }));
    if (req.method === "POST" && path.endsWith("/fund_accounts")) return res.end(JSON.stringify({ id: `fa_zt${routeCalls.length}` }));
    if (req.method === "POST" && path.endsWith("/payouts")) return res.end(JSON.stringify({ id: `pout_zt${routeCalls.length}`, status: "processing" }));
    res.statusCode = 404; res.end(JSON.stringify({ error: { description: "ztest stub: unknown path" } }));
  });
});
await new Promise((r) => stub.listen(0, "127.0.0.1", r));
const payoutCreates = () => routeCalls.filter((c) => c.method === "POST" && c.path.endsWith("/payouts")).length;

process.env.NODE_ENV = "test";
process.env.MONGODB_URI = process.env.ZTEST_MONGO_URI;
process.env.REDIS_URL = process.env.ZTEST_REDIS_URL;
process.env.RAZORPAY_KEY_ID = "rzp_test_ztestdummykey";
process.env.RAZORPAY_KEY_SECRET = "ztest_key_secret_not_real";
process.env.RAZORPAY_WEBHOOK_SECRET = "ztest_webhook_secret_not_real";
process.env.RAZORPAY_ROUTE_ACCOUNT_NUMBER = "0000000000000000";
process.env.RAZORPAYX_ROUTE_BASE_URL = `http://127.0.0.1:${stub.address().port}`;
process.env.KYC_ENCRYPTION_KEY = crypto.randomBytes(32).toString("hex"); // throwaway, this process only
process.env.JWT_ACCESS_SECRET = process.env.JWT_ACCESS_SECRET || "ztest_jwt_access_secret";
process.env.JWT_SECRET = process.env.JWT_SECRET || "ztest_jwt_secret";
process.env.JWT_REFRESH_SECRET = process.env.JWT_REFRESH_SECRET || "ztest_jwt_refresh_secret";
for (const k of ["CASHFREE_CLIENT_ID", "CASHFREE_CLIENT_SECRET", "CASHFREE_PAYOUT_CLIENT_ID", "CASHFREE_PAYOUT_CLIENT_SECRET", "SUREPASS_TOKEN"]) delete process.env[k];

const mongoose = (await import("mongoose")).default;
const { default: app } = await import("../app.js");
const { default: connectDB } = await import("../config/db.js");
const { default: redis } = await import("../config/redis.js");
const { generateAccessToken } = await import("../services/token.service.js");
const { default: NotificationService } = await import("../services/NotificationService.js");
const { default: WalletBalanceService } = await import("../services/WalletBalanceService.js");
const { default: User } = await import("../models/User.js");
const { default: Salon } = await import("../models/Salon.js");
const { default: PayoutRequest } = await import("../models/PayoutRequest.js");
const { default: KYC } = await import("../modules/kyc/models/KYC.js");
const { default: FieldAgent } = await import("../modules/fieldAgent/models/FieldAgent.js");
const { default: FieldAgentPayoutRequest } = await import("../modules/fieldAgent/models/FieldAgentPayoutRequest.js");
const { default: GenericPayoutRequest } = await import("../modules/payout/models/GenericPayoutRequest.js");
const { PAYOUT_ENTITY_TYPE } = await import("../modules/payout/constants/genericPayoutRequest.constants.js");
const { encrypt } = await import("../modules/kyc/services/encryption.service.js");
const { maskAccount } = await import("../modules/kyc/services/masking.service.js");
const { approveKYC, rejectKYC } = await import("../modules/kyc/services/kyc.service.js");
const { submitBank } = await import("../modules/kyc/services/ownerKyc.service.js");
const { dispatchToGateway } = await import("../modules/payout/services/genericPayoutDispatch.service.js");
const { approvePayout: approveFaPayout, retryFailedPayout } = await import("../modules/fieldAgent/services/fieldAgentPayout.service.js");
const { evaluatePayoutEligibility } = await import("../modules/payout/services/payoutKycResolver.service.js");
const { FIELD_AGENT_WALLET_ENTITY_TYPE: FA_WALLET } = await import("../modules/fieldAgent/services/fieldAgentWalletBridge.service.js");
const { PAYOUT_REQUIRED_VERIFICATIONS } = await import("../modules/kyc/constants/kyc.constants.js");

NotificationService.send = async () => ({ ok: true });
// The app logger swallows uncaught errors without exiting — never hang a test run.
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
const oid = () => new mongoose.Types.ObjectId();
let seq = 0;
const uniq = () => `${Date.now().toString(36)}${(++seq).toString(36)}`;
const phone = () => `9${Math.floor(100000000 + Math.random() * 899999999)}`;
const DAY = 24 * 60 * 60 * 1000;

await connectDB();
{
  const c = mongoose.connection;
  if (!(c.readyState === 1 && c.name === TEST_DB_NAME && LOOPBACK_HOSTS.has(String(c.host)) && Number(c.port) === mongoTarget.port)) {
    console.error("Refusing to run: the live MongoDB connection is not the validated ztest_ target.");
    await mongoose.disconnect().catch(() => {});
    process.exit(2);
  }
}
// Build every collection + index BEFORE any transaction runs: a collection
// or index created mid-run makes an in-transaction read fail spuriously.
// (Per model, errors ignored: an unrelated pre-existing index definition elsewhere —
// Country.iso3 mixes sparse + partialFilterExpression — must not abort this suite.)
for (const m of Object.values(mongoose.models)) {
  await m.createCollection().catch(() => {});
  await m.init().catch(() => {});
}
for (let i = 0; i < 50 && !redis.isReady; i++) await new Promise((r) => setTimeout(r, 100));
const server = app.listen(0, "127.0.0.1");
await new Promise((r) => server.once("listening", r));
const port = server.address().port;
const call = (path, token, { method = "GET", body } = {}) =>
  fetch(`http://127.0.0.1:${port}${path}`, {
    method,
    headers: { ...(body ? { "Content-Type": "application/json" } : {}), ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  }).then(async (r) => ({ status: r.status, data: await r.json().catch(() => ({})) }));

// ─── fixtures ──────────────────────────────────────────────────────
const ACCOUNT = "123456781234";
const comp = (over = {}) => ({ status: "VERIFIED", verified: true, verifiedAt: new Date(Date.now() - 2 * DAY), verificationSource: "CASHFREE", ...over });
const kycDoc = (ownerId, applicantType, over = {}) => ({
  ownerId,
  applicantType,
  status: "VERIFIED",
  approvedAt: new Date(Date.now() - DAY),
  expiresAt: new Date(Date.now() + 300 * DAY),
  bank: { accountHolder: "ZTEST Holder", encryptedAccount: encrypt(ACCOUNT), maskedAccount: maskAccount(ACCOUNT), ifsc: "HDFC0000001", bankName: "ZTEST Bank", pennyDropStatus: "SUCCESS",
    // Bank holder-name fix — verified holder bound to this account.
    verifiedHolder: { name: "ZTEST HOLDER", source: "PROVIDER_NAME_MATCH", maskedAccount: maskAccount(ACCOUNT), ifsc: "HDFC0000001" } },
  verification: Object.fromEntries(PAYOUT_REQUIRED_VERIFICATIONS.map((f) => [f, comp()])),
  ...over,
});
const fullKyc = (ownerId, applicantType, over) => KYC.create(kycDoc(ownerId, applicantType, over));
const without = (field) => ({ verification: Object.fromEntries(PAYOUT_REQUIRED_VERIFICATIONS.filter((f) => f !== field).map((f) => [f, comp()])) });

const DAYS = Object.fromEntries(["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"].map((d) => [d, { open: "00:00", close: "23:59", isClosed: false }]));
const mkOwner = async () => {
  const owner = await User.create({ name: `ZTEST_PAYOUT_OWNER_${uniq()}`, phone: phone(), role: "OWNER", accountStatus: "ACTIVE" });
  const salon = await Salon.create({
    ownerId: owner._id,
    basicInfo: { shopName: `ZTEST Payout Salon ${uniq()}`, category: "UNISEX" },
    manager: { phone: phone() },
    timings: DAYS,
    approval: { status: "APPROVED" },
    business: { isForceClosed: false, isShopOpen: true },
    onboarding: { step: 8, completed: true },
  });
  return { owner, salon, token: generateAccessToken({ _id: owner._id, role: "OWNER", tokenVersion: 0 }) };
};
const fund = async ({ salonId, entityType, entityId }, amountInPaise) => {
  const session = await mongoose.startSession();
  try {
    await session.withTransaction(async () => {
      await WalletBalanceService.credit({
        ...(salonId ? { salonId } : { entityType, entityId }),
        amountInPaise, action: "BONUS", refType: "ADJUSTMENT", refId: oid(),
        idempotencyKey: `ztest:fund:${uniq()}`, session, triggeredBy: "SYSTEM", remarks: "ZTEST fixture",
      });
    });
  } finally { session.endSession(); }
};
const salonWallet = (salonId) => WalletBalanceService.getWallet(salonId);
const entityWallet = (entityType, entityId) => WalletBalanceService.getWallet({ entityType, entityId });
const mkAgent = async (commercialPath) => {
  const user = await User.create({ name: `ZTEST_PAYOUT_FA_${uniq()}`, phone: phone(), role: "FIELD_AGENT", accountStatus: "ACTIVE", isActive: true });
  const agent = await FieldAgent.create({ userRef: user._id, applicationRef: oid(), agentCode: `FA-99999999-${Math.floor(Math.random() * 900000) + 100000}`, operationalStatus: "ACTIVE", commercialPath });
  return { user, agent, token: generateAccessToken({ _id: user._id, role: "FIELD_AGENT", tokenVersion: 0 }) };
};
const admin = await User.create({ name: `ZTEST_PAYOUT_ADMIN_${uniq()}`, email: `ztest.payout.${uniq()}@example.invalid`, phone: phone(), role: "ADMIN", adminLevel: "INDIA", countryRef: oid(), accountStatus: "ACTIVE", isActive: true, mustChangePassword: false });
const adminToken = generateAccessToken({ _id: admin._id, role: "ADMIN", tokenVersion: 0 });
// Phase 3 — every payout path reads the published policy's minimum (₹500);
// publish one through the existing Revenue Settings service (Auto Payout OFF).
const { updateRevenueSettings } = await import("../modules/fieldAgent/services/revenueConfig.service.js");
await updateRevenueSettings({ adminId: admin._id, acquisitionRewardInPaise: 50000, recoveryPercentage: 10, minimumPayoutInPaise: 50000, autoPayoutEnabled: false });
const rejectNow = async (ownerId) => {
  const kyc = await KYC.findOne({ ownerId });
  await rejectKYC({ kyc, adminId: admin._id, adminLevel: "INDIA", reason: "ZTEST rejection after request", requestId: null });
};
const reasonFields = (r) => (r.data?.errors?.reasons || []).map((x) => x.code + (x.field ? `:${x.field}` : ""));

try {
  // ── SALON ───────────────────────────────────────────────────────
  section("S1 salon owner — /api/payouts/withdraw");
  {
    const a = await mkOwner(); await fullKyc(a.owner._id, "OWNER"); await fund({ salonId: a.salon._id }, 1000000);
    const r = await call("/api/payouts/withdraw", a.token, { method: "POST", body: { amountInPaise: 200000 } });
    const w = await salonWallet(a.salon._id);
    check("S1.1", "all components verified → withdrawal accepted (200) and 200000 held", r.status === 200 && w.lockedBalanceInPaise === 200000, { status: r.status, w: w && { a: w.availableBalanceInPaise, l: w.lockedBalanceInPaise } });

    for (const field of PAYOUT_REQUIRED_VERIFICATIONS) {
      const b = await mkOwner(); await fullKyc(b.owner._id, "OWNER", without(field)); await fund({ salonId: b.salon._id }, 1000000);
      const rb = await call("/api/payouts/withdraw", b.token, { method: "POST", body: { amountInPaise: 200000 } });
      const n = await PayoutRequest.countDocuments({ salonId: b.salon._id });
      const wb = await salonWallet(b.salon._id);
      check(`S1.missing.${field}`, `missing ${field} → 403 PAYOUT_KYC_INELIGIBLE, no request, nothing held`, rb.status === 403 && rb.data?.code === "PAYOUT_KYC_INELIGIBLE" && reasonFields(rb).includes(`COMPONENT_NOT_VERIFIED:${field}`) && n === 0 && wb.lockedBalanceInPaise === 0, { status: rb.status, code: rb.data?.code, msg: rb.data?.message, reasons: reasonFields(rb), n });
    }

    const c = await mkOwner(); await fullKyc(c.owner._id, "OWNER", { status: "REJECTED", rejectedAt: new Date() }); await fund({ salonId: c.salon._id }, 1000000);
    const rc = await call("/api/payouts/withdraw", c.token, { method: "POST", body: { amountInPaise: 200000 } });
    check("S1.rejected", "REJECTED KYC with stale verified:true flags → 403", rc.status === 403 && reasonFields(rc).includes("KYC_STATUS_NOT_VERIFIED"), { status: rc.status, reasons: reasonFields(rc) });

    const d = await mkOwner(); await fullKyc(d.owner._id, "OWNER", { expiresAt: new Date(Date.now() - DAY) }); await fund({ salonId: d.salon._id }, 1000000);
    const rd = await call("/api/payouts/withdraw", d.token, { method: "POST", body: { amountInPaise: 200000 } });
    check("S1.expired", "expired KYC (status still VERIFIED, flags true) → 403 KYC_EXPIRED", rd.status === 403 && reasonFields(rd).includes("KYC_EXPIRED"), { status: rd.status, reasons: reasonFields(rd) });

    const e = await mkOwner(); await fullKyc(e.owner._id, "OWNER", { status: "REVERIFY_REQUIRED" }); await fund({ salonId: e.salon._id }, 1000000);
    const re = await call("/api/payouts/withdraw", e.token, { method: "POST", body: { amountInPaise: 200000 } });
    check("S1.reverify", "REVERIFY_REQUIRED with stale flags → 403", re.status === 403, { status: re.status });

    const f = await mkOwner(); await fullKyc(f.owner._id, "OWNER", { bank: { ...kycDoc(null, "OWNER").bank, pennyDropStatus: "NOT_INITIATED" } }); await fund({ salonId: f.salon._id }, 1000000);
    const rf = await call("/api/payouts/withdraw", f.token, { method: "POST", body: { amountInPaise: 200000 } });
    check("S1.bankChanged", "bank changed after verification (penny-drop reset) → 403 BANK_NOT_VERIFIED", rf.status === 403 && reasonFields(rf).includes("BANK_NOT_VERIFIED"), { status: rf.status, reasons: reasonFields(rf) });

    const g = await mkOwner(); await fund({ salonId: g.salon._id }, 1000000);
    const rg = await call("/api/payouts/withdraw", g.token, { method: "POST", body: { amountInPaise: 200000 } });
    check("S1.noKyc", "no KYC record at all → 403 KYC_NOT_FOUND", rg.status === 403 && reasonFields(rg).includes("KYC_NOT_FOUND"), { status: rg.status, msg: rg.data?.message, reasons: reasonFields(rg) });

    const h = await mkOwner();
    await fullKyc(h.owner._id, "OWNER", { verification: Object.fromEntries(PAYOUT_REQUIRED_VERIFICATIONS.map((x) => [x, comp({ verificationSource: "MANUAL", verifiedBy: admin._id, evidenceDocumentIds: [oid()] })])) });
    await fund({ salonId: h.salon._id }, 1000000);
    const rh = await call("/api/payouts/withdraw", h.token, { method: "POST", body: { amountInPaise: 200000 } });
    check("S1.manual", "every component verified by an attributed admin (manual KYC) → same flow, accepted", rh.status === 200, { status: rh.status, reasons: reasonFields(rh) });
  }

  section("S2 salon admin approval re-checks eligibility");
  {
    const a = await mkOwner(); await fullKyc(a.owner._id, "OWNER"); await fund({ salonId: a.salon._id }, 1000000);
    const r1 = await call("/api/payouts/withdraw", a.token, { method: "POST", body: { amountInPaise: 300000 } });
    const payoutId = r1.data?.data?.payout?._id || r1.data?.data?._id || (await PayoutRequest.findOne({ salonId: a.salon._id }).lean())?._id;
    await rejectNow(a.owner._id);
    const r2 = await call(`/api/payouts/admin/approve/${payoutId}`, adminToken, { method: "PATCH", body: { utr: "ZTESTUTR0001", adminNote: "ztest" } });
    const p = await PayoutRequest.findById(payoutId).lean();
    const w = await salonWallet(a.salon._id);
    check("S2.1", "KYC rejected after the request → admin approve refused 409 PAYOUT_KYC_INELIGIBLE", r2.status === 409 && r2.data?.code === "PAYOUT_KYC_INELIGIBLE", { status: r2.status, code: r2.data?.code, msg: r2.data?.message });
    check("S2.2", "…request stays REQUESTED, money still held (nothing settled)", p?.status === "REQUESTED" && w.lockedBalanceInPaise === 300000, { status: p?.status, locked: w.lockedBalanceInPaise });
    const r3 = await call(`/api/payouts/admin/reject/${payoutId}`, adminToken, { method: "PATCH", body: { reason: "ZTEST KYC rejected — releasing funds" } });
    const w2 = await salonWallet(a.salon._id);
    check("S2.3", "admin can still reject it, which releases the hold back to available", r3.status === 200 && w2.lockedBalanceInPaise === 0 && w2.availableBalanceInPaise === 1000000, { status: r3.status, w: { a: w2.availableBalanceInPaise, l: w2.lockedBalanceInPaise } });

    const b = await mkOwner(); await fullKyc(b.owner._id, "OWNER"); await fund({ salonId: b.salon._id }, 1000000);
    await call("/api/payouts/withdraw", b.token, { method: "POST", body: { amountInPaise: 300000 } });
    const pb = await PayoutRequest.findOne({ salonId: b.salon._id }).lean();
    const r4 = await call(`/api/payouts/admin/approve/${pb._id}`, adminToken, { method: "PATCH", body: { utr: "ZTESTUTR0002", adminNote: "ztest" } });
    const pb2 = await PayoutRequest.findById(pb._id).lean();
    check("S2.4", "still-eligible owner → admin approve settles (manual UTR)", r4.status === 200 && pb2.status === "PAID", { status: r4.status, payout: pb2?.status, body: r4.data?.message });
  }

  section("S3 concurrent withdrawals");
  {
    const a = await mkOwner(); await fullKyc(a.owner._id, "OWNER"); await fund({ salonId: a.salon._id }, 500000);
    const rs = await Promise.all([1, 2, 3].map(() => call("/api/payouts/withdraw", a.token, { method: "POST", body: { amountInPaise: 400000 } })));
    const n = await PayoutRequest.countDocuments({ salonId: a.salon._id });
    const w = await salonWallet(a.salon._id);
    check("S3.1", "3 parallel withdrawals of 400000 from 500000 → exactly one request, 400000 held, no overdraft", n === 1 && w.lockedBalanceInPaise === 400000 && w.availableBalanceInPaise === 100000 && rs.filter((r) => r.status === 200).length === 1, { statuses: rs.map((r) => r.status), n, w: { a: w.availableBalanceInPaise, l: w.lockedBalanceInPaise } });
  }

  section("S4 one salon payout path");
  {
    const a = await mkOwner(); await fullKyc(a.owner._id, "OWNER"); await fund({ salonId: a.salon._id }, 1000000);
    const before = payoutCreates();
    const r = await call("/api/wallet/payout/request", a.token, { method: "POST", body: { amountInPaise: 200000 } });
    const n = await GenericPayoutRequest.countDocuments({ entityType: "SALON", entityId: a.salon._id });
    check("S4.1", "salon owner on /api/wallet/payout/request → 403 SALON_PAYOUT_PATH_NOT_ALLOWED, nothing created or sent", r.status === 403 && r.data?.code === "SALON_PAYOUT_PATH_NOT_ALLOWED" && n === 0 && payoutCreates() === before, { status: r.status, code: r.data?.code, n });
  }

  // ── FIELD AGENT / TERRITORY PARTNER (generic engine) ──────────────
  section("S5 Acquisition Agent and Territory Partner — /api/wallet/payout/request");
  for (const path of ["ACQUISITION_AGENT", "TERRITORY_PARTNER"]) {
    const a = await mkAgent(path); await fullKyc(a.user._id, "FIELD_AGENT"); await fund({ entityType: path, entityId: a.agent._id }, 1000000);
    const before = payoutCreates();
    const r = await call("/api/wallet/payout/request", a.token, { method: "POST", body: { amountInPaise: 250000, idempotencyKey: `ztest-${uniq()}` } });
    check(`S5.${path}.ok`, `${path}: all components verified → request accepted and dispatched once`, r.status === 201 && payoutCreates() === before + 1, { status: r.status, sent: payoutCreates() - before, msg: r.data?.message });

    const b = await mkAgent(path);
    await fullKyc(b.user._id, "FIELD_AGENT", { verification: { bank: comp() } }); // the OLD bar: bank only
    await fund({ entityType: path, entityId: b.agent._id }, 1000000);
    const before2 = payoutCreates();
    const rb = await call("/api/wallet/payout/request", b.token, { method: "POST", body: { amountInPaise: 250000, idempotencyKey: `ztest-${uniq()}` } });
    const wb = await entityWallet(path, b.agent._id);
    check(`S5.${path}.bankOnly`, `${path}: bank-only KYC (old rule) → 403, nothing held, nothing sent`, rb.status === 403 && rb.data?.code === "PAYOUT_KYC_INELIGIBLE" && wb.lockedBalanceInPaise === 0 && payoutCreates() === before2, { status: rb.status, code: rb.data?.code, locked: wb.lockedBalanceInPaise });

    const c = await mkAgent(path);
    await fullKyc(c.user._id, "FIELD_AGENT", { verification: { ...kycDoc(null, "FIELD_AGENT").verification, bank: comp({ verified: false, status: "PENDING", verifiedAt: null, verificationSource: null }) } });
    await fund({ entityType: path, entityId: c.agent._id }, 1000000);
    const rc = await call("/api/wallet/payout/request", c.token, { method: "POST", body: { amountInPaise: 250000, idempotencyKey: `ztest-${uniq()}` } });
    check(`S5.${path}.pennyOnly`, `${path}: penny-drop SUCCESS alone (weaker generic rule) → 403`, rc.status === 403, { status: rc.status, reasons: reasonFields(rc) });
  }

  section("S6 idempotency + dispatch-time re-check (auto-dispatch and reconciliation re-send)");
  {
    const a = await mkAgent("ACQUISITION_AGENT"); await fullKyc(a.user._id, "FIELD_AGENT"); await fund({ entityType: "ACQUISITION_AGENT", entityId: a.agent._id }, 1000000);
    const key = `ztest-idem-${uniq()}`;
    const before = payoutCreates();
    const r1 = await call("/api/wallet/payout/request", a.token, { method: "POST", body: { amountInPaise: 250000, idempotencyKey: key } });
    const r2 = await call("/api/wallet/payout/request", a.token, { method: "POST", body: { amountInPaise: 250000, idempotencyKey: key } });
    const n = await GenericPayoutRequest.countDocuments({ entityId: a.agent._id });
    const w = await entityWallet("ACQUISITION_AGENT", a.agent._id);
    check("S6.1", "same idempotency key twice → one payout request, one provider send, 250000 moved once", n === 1 && payoutCreates() === before + 1 && w.availableBalanceInPaise === 750000, { statuses: [r1.status, r2.status], n, sent: payoutCreates() - before, available: w.availableBalanceInPaise });

    const p = await GenericPayoutRequest.findOne({ entityId: a.agent._id }).lean();
    check("S6.2", "provider answered 'processing' → payout is PROCESSING (in flight)", p.status === "PROCESSING", { status: p.status });
    await rejectNow(a.user._id);
    const before2 = payoutCreates();
    const d = await dispatchToGateway(p._id); // exactly what reconciliation does on a "not found" re-send
    const p2 = await GenericPayoutRequest.findById(p._id).lean();
    const w2 = await entityWallet("ACQUISITION_AGENT", a.agent._id);
    check("S6.3", "KYC rejected while in flight → re-send refused, nothing sent to the provider", d.dispatched === false && payoutCreates() === before2, { d, sent: payoutCreates() - before2 });
    check("S6.4", "…payout FAILED and the money returned to the agent's available balance", p2.status === "FAILED" && w2.availableBalanceInPaise === 1000000, { status: p2.status, available: w2.availableBalanceInPaise });
  }

  // ── FIELD AGENT admin queue (FieldAgentPayoutRequest) ─────────────
  section("S7 Field Agent admin approve / retry re-check eligibility");
  {
    const a = await mkAgent("ACQUISITION_AGENT"); await fullKyc(a.user._id, "FIELD_AGENT");
    const snap = { accountHolder: "ZTEST Holder", maskedAccount: maskAccount(ACCOUNT), ifsc: "HDFC0000001", bankName: "ZTEST Bank" };
    // Same fixture shape createWithdrawalRequest itself produces: the request row plus its held (LOCKED) funds.
    const p1 = await FieldAgentPayoutRequest.create({ fieldAgentRef: a.agent._id, amountInPaise: 60000, bankSnapshot: snap, idempotencyKey: `ztest-${uniq()}` });
    await fund({ entityType: FA_WALLET, entityId: a.agent._id }, 60000);
    {
      const session = await mongoose.startSession();
      try {
        await session.withTransaction(async () => {
          await WalletBalanceService.hold({ entityType: FA_WALLET, entityId: a.agent._id, amountInPaise: 60000, refType: "WITHDRAWAL", refId: p1._id, idempotencyKey: `payout:hold:${p1._id}`, session, triggeredBy: "SYSTEM", remarks: "ZTEST fixture" });
        });
      } finally { session.endSession(); }
    }
    const ok = await approveFaPayout({ admin, payoutId: p1._id }).then(() => true, (e) => e);
    const p1b = await FieldAgentPayoutRequest.findById(p1._id).lean();
    check("S7.1", "eligible agent → admin approve moves the payout to PROCESSING", ok === true && p1b.status === "PROCESSING", { ok: ok === true ? true : ok?.message, status: p1b.status });

    const b = await mkAgent("ACQUISITION_AGENT"); await fullKyc(b.user._id, "FIELD_AGENT");
    const p2 = await FieldAgentPayoutRequest.create({ fieldAgentRef: b.agent._id, amountInPaise: 60000, bankSnapshot: snap, idempotencyKey: `ztest-${uniq()}` });
    await rejectNow(b.user._id);
    const err = await approveFaPayout({ admin, payoutId: p2._id }).then(() => null, (e) => e);
    const p2b = await FieldAgentPayoutRequest.findById(p2._id).lean();
    check("S7.2", "KYC rejected after request → admin approve throws 403 PAYOUT_KYC_INELIGIBLE, stays REQUESTED", err?.statusCode === 403 && err?.code === "PAYOUT_KYC_INELIGIBLE" && p2b.status === "REQUESTED", { code: err?.code, status: p2b.status });

    const c = await mkAgent("ACQUISITION_AGENT"); await fullKyc(c.user._id, "FIELD_AGENT");
    const p3 = await FieldAgentPayoutRequest.create({ fieldAgentRef: c.agent._id, amountInPaise: 60000, bankSnapshot: snap, idempotencyKey: `ztest-${uniq()}`, status: "FAILED", payoutProvider: "MANUAL", failureReason: "ztest bank bounce" });
    await KYC.updateOne({ ownerId: c.user._id }, { $set: { expiresAt: new Date(Date.now() - DAY) } });
    const err3 = await retryFailedPayout({ admin, payoutId: p3._id }).then(() => null, (e) => e);
    const p3b = await FieldAgentPayoutRequest.findById(p3._id).lean();
    check("S7.3", "KYC expired → admin retry refused, payout stays FAILED (no re-send)", err3?.code === "PAYOUT_KYC_INELIGIBLE" && p3b.status === "FAILED", { code: err3?.code, message: err3?.message, status: p3b.status });
  }

  // ── KYC lifecycle ─────────────────────────────────────────────────
  section("S8 approveKYC requires every component; bank change resets bank verification");
  {
    const u = await User.create({ name: `ZTEST_PAYOUT_KYCA_${uniq()}`, phone: phone(), role: "OWNER", accountStatus: "ACTIVE" });
    const k = await KYC.create(kycDoc(u._id, "OWNER", { status: "UNDER_REVIEW", approvedAt: null, expiresAt: null, ...without("liveness") }));
    const err = await approveKYC({ kyc: k, adminId: admin._id, adminLevel: "INDIA", notes: null, requestId: null }).then(() => null, (e) => e);
    const k2 = await KYC.findById(k._id).lean();
    check("S8.1", "approveKYC with liveness missing → 409 KYC_COMPONENTS_INCOMPLETE and nothing written", err?.statusCode === 409 && err?.code === "KYC_COMPONENTS_INCOMPLETE" && k2.status === "UNDER_REVIEW" && !k2.approvedAt, { code: err?.code, status: k2.status });

    const u2 = await User.create({ name: `ZTEST_PAYOUT_KYCB_${uniq()}`, phone: phone(), role: "OWNER", accountStatus: "ACTIVE" });
    const k3 = await KYC.create(kycDoc(u2._id, "OWNER", { status: "UNDER_REVIEW", approvedAt: null, expiresAt: null }));
    const ok = await approveKYC({ kyc: k3, adminId: admin._id, adminLevel: "INDIA", notes: null, requestId: null }).then(() => true, (e) => e);
    const k4 = await KYC.findById(k3._id).lean();
    check("S8.2", "approveKYC with every component verified → VERIFIED with a future expiresAt", ok === true && k4.status === "VERIFIED" && new Date(k4.expiresAt) > new Date(), { ok: ok === true ? true : ok?.message, status: k4.status });

    const u3 = await User.create({ name: `ZTEST_PAYOUT_KYCC_${uniq()}`, phone: phone(), role: "OWNER", accountStatus: "ACTIVE" });
    const k5 = await KYC.create(kycDoc(u3._id, "OWNER", { status: "REJECTED", rejectedAt: new Date() }));
    await submitBank({ kyc: k5, accountHolder: "ZTEST New Holder", accountNumber: "999988887777", ifsc: "ICIC0000001", bankName: "ZTEST Other Bank", requestId: null });
    const k6 = await KYC.findById(k5._id).lean();
    check("S8.3", "owner submits a NEW bank account → verification.bank cleared (verified:false, PENDING) and penny-drop reset", k6.verification.bank.verified === false && k6.verification.bank.status === "PENDING" && k6.bank.pennyDropStatus === "NOT_INITIATED", { bank: k6.verification.bank, pd: k6.bank.pennyDropStatus });
    const ev = evaluatePayoutEligibility({ ...k6, status: "VERIFIED" });
    check("S8.4", "…so even a later VERIFIED status cannot pay out to the new account until it is re-verified", ev.eligible === false && ev.reasons.some((x) => x.code === "COMPONENT_NOT_VERIFIED" && x.field === "bank"), ev.reasons);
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
  await new Promise((r) => stub.close(r));
  await mongoose.disconnect().catch(() => {});
  try { await redis.quit(); } catch { /* ignore */ }
}

console.log(`\nPAYOUT KYC GATE (integration, every payout path): ${fail === 0 ? "ALL PASS" : "SOME FAILED"} — ${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
