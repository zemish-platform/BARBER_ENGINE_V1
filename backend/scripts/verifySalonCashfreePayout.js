/**
 * BARBER ENGINE V1
 * backend/scripts/verifySalonCashfreePayout.js
 *
 * KYC Phase 1 — Phase 3. Integration suite for:
 *   M  the central ₹500 minimum payout (published CommercialPolicyVersion.
 *      minimumPayoutInPaise) on EVERY payout path — salon, Field Agent,
 *      generic wallet — and fail-safe when no policy is published;
 *   S  automatic Cashfree payout for SALON OWNERS (automated and manual
 *      KYC): success, failure, pending → webhook, unknown outcome →
 *      reconciliation re-send, KYC rejected before dispatch, duplicate /
 *      concurrent requests, Auto Payout OFF → admin manual queue unchanged.
 *
 * Hermetic: throwaway MongoDB replica set + Redis on loopback (ZTEST_*
 * contract), Cashfree Payout API answered by a local stub server through
 * the existing non-production CASHFREE_PAYOUT_BASE_URL override — no live
 * payout call is possible. Drops its own ztest_ database.
 *
 *   ZTEST_MONGO_URI=mongodb://127.0.0.1:37217/ztest_salon_cf?replicaSet=rsz \
 *   ZTEST_REDIS_URL=redis://127.0.0.1:36479 \
 *   node scripts/verifySalonCashfreePayout.js
 */

import crypto from "crypto";
import http from "http";

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost"]);
const TEST_DB_NAME_RE = /^ztest_[A-Za-z0-9_]{1,50}$/;
const refuse = (reason) => { console.error(`Refusing to run: ${reason}`); process.exit(2); };
const parseTarget = (raw, scheme) => {
  const value = String(raw ?? "").trim();
  if (!value.startsWith(`${scheme}://`)) return { error: "is not a plain " + scheme + ":// URL" };
  let url; try { url = new URL(value); } catch { return { error: "could not be parsed" }; }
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

// ─── Cashfree Payout stub (local; amount picks the outcome) ─────────
const stub = { benGets: [], benCreates: [], creates: [], gets: [], transfers: new Map(), lostOnce: new Set() };
const send = (res, code, body) => { res.statusCode = code; res.setHeader("Content-Type", "application/json"); res.end(JSON.stringify(body)); };
const stubServer = http.createServer((req, res) => {
  let raw = ""; req.on("data", (c) => { raw += c; }); req.on("end", () => {
    const url = new URL(req.url, "http://x");
    const b = raw ? JSON.parse(raw) : {};
    if (req.method === "GET" && url.pathname === "/beneficiary") { stub.benGets.push(url.searchParams.get("beneficiary_id")); return send(res, 404, { code: "beneficiary_not_found" }); }
    if (req.method === "POST" && url.pathname === "/beneficiary") { stub.benCreates.push(b); return send(res, 200, { beneficiary_id: b.beneficiary_id }); }
    if (req.method === "POST" && url.pathname === "/transfers") {
      stub.creates.push(b);
      const make = (status, extra = {}) => { const t = { transfer_id: b.transfer_id, cf_transfer_id: `cf_${stub.creates.length}`, status, transfer_amount: b.transfer_amount, ...extra }; stub.transfers.set(b.transfer_id, t); return t; };
      const amt = Number(b.transfer_amount);
      if (amt === 600) return send(res, 200, make("SUCCESS", { transfer_utr: "UTRZT600" }));
      if (amt === 700) return send(res, 200, make("REJECTED", { status_description: "Beneficiary bank offline" }));
      if (amt === 900) { // first attempt lost (unknown outcome), later re-send succeeds
        if (!stub.lostOnce.has(b.transfer_id)) { stub.lostOnce.add(b.transfer_id); return send(res, 500, { message: "Internal error" }); }
        return send(res, 200, make("SUCCESS", { transfer_utr: "UTRZT900" }));
      }
      return send(res, 200, make("RECEIVED"));
    }
    if (req.method === "GET" && url.pathname === "/transfers") {
      const id = url.searchParams.get("transfer_id"); stub.gets.push(id);
      const t = stub.transfers.get(id);
      return t ? send(res, 200, t) : send(res, 404, { code: "transfer_not_found" });
    }
    return send(res, 404, {});
  });
});
await new Promise((r) => stubServer.listen(0, "127.0.0.1", r));

process.env.NODE_ENV = "test";
process.env.MONGODB_URI = process.env.ZTEST_MONGO_URI;
process.env.REDIS_URL = process.env.ZTEST_REDIS_URL;
process.env.RAZORPAY_KEY_ID = "rzp_test_ztestdummykey";
process.env.RAZORPAY_KEY_SECRET = "ztest_key_secret_not_real";
process.env.KYC_ENCRYPTION_KEY = crypto.randomBytes(32).toString("hex");
process.env.JWT_ACCESS_SECRET = process.env.JWT_ACCESS_SECRET || "ztest_jwt_access_secret";
process.env.JWT_SECRET = process.env.JWT_SECRET || "ztest_jwt_secret";
process.env.JWT_REFRESH_SECRET = process.env.JWT_REFRESH_SECRET || "ztest_jwt_refresh_secret";
process.env.CASHFREE_PAYOUT_CLIENT_ID = "ztest_payout_client_id";
process.env.CASHFREE_PAYOUT_CLIENT_SECRET = "ztest_payout_client_secret";
process.env.CASHFREE_PAYOUT_WEBHOOK_SECRET = "ztest_payout_webhook_secret";
process.env.CASHFREE_PAYOUT_BASE_URL = `http://127.0.0.1:${stubServer.address().port}`;
delete process.env.CASHFREE_ENV; // never PRODUCTION → the base-URL override is honoured
for (const k of ["CASHFREE_CLIENT_ID", "CASHFREE_CLIENT_SECRET", "RAZORPAY_ROUTE_ACCOUNT_NUMBER"]) delete process.env[k];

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
const { default: WalletLedger } = await import("../models/WalletLedger.js");
const { default: KYC } = await import("../modules/kyc/models/KYC.js");
const { default: FieldAgent } = await import("../modules/fieldAgent/models/FieldAgent.js");
const { default: CommercialPolicyVersion } = await import("../modules/fieldAgent/models/CommercialPolicyVersion.js");
const { updateRevenueSettings } = await import("../modules/fieldAgent/services/revenueConfig.service.js");
const { encrypt } = await import("../modules/kyc/services/encryption.service.js");
const { maskAccount } = await import("../modules/kyc/services/masking.service.js");
const { rejectKYC } = await import("../modules/kyc/services/kyc.service.js");
const { PAYOUT_REQUIRED_VERIFICATIONS } = await import("../modules/kyc/constants/kyc.constants.js");
const { signWebhookForTest } = await import("../services/settlement/cashfree/cashfreePayoutClient.js");
const { reconcileSalonCashfreePayouts, dispatchSalonPayoutAfterRequest } = await import("../modules/payout/services/salonCashfreePayout.service.js");
const { requestGenericPayout } = await import("../modules/payout/services/GenericPayoutRequestService.js");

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
const DAY = 86400000;

await connectDB();
{
  const c = mongoose.connection;
  if (!(c.readyState === 1 && c.name === TEST_DB_NAME && LOOPBACK_HOSTS.has(String(c.host)) && Number(c.port) === mongoTarget.port)) refuse("live MongoDB connection is not the validated ztest_ target");
}
await mongoose.connection.db.dropDatabase();
for (const m of Object.values(mongoose.models)) { await m.createCollection().catch(() => {}); await m.init().catch(() => {}); }
for (let i = 0; i < 50 && !redis.isReady; i++) await new Promise((r) => setTimeout(r, 100));
const server = app.listen(0, "127.0.0.1");
await new Promise((r) => server.once("listening", r));
const port = server.address().port;
const call = (path, token, { method = "GET", body, raw, headers = {} } = {}) =>
  fetch(`http://127.0.0.1:${port}${path}`, {
    method,
    headers: { ...(body ? { "Content-Type": "application/json" } : {}), ...(token ? { Authorization: `Bearer ${token}` } : {}), ...headers },
    body: raw ?? (body ? JSON.stringify(body) : undefined),
  }).then(async (r) => ({ status: r.status, data: await r.json().catch(() => ({})) }));

const ACCT = "123456781234";
const comp = (over = {}) => ({ status: "VERIFIED", verified: true, verifiedAt: new Date(Date.now() - DAY), verificationSource: "CASHFREE", ...over });
const kycDoc = (ownerId, applicantType, over = {}) => ({
  ownerId, applicantType, status: "VERIFIED", approvedAt: new Date(Date.now() - DAY), expiresAt: new Date(Date.now() + 300 * DAY),
  bank: { accountHolder: "ZTEST Holder", encryptedAccount: encrypt(ACCT), maskedAccount: maskAccount(ACCT), ifsc: "HDFC0000001", bankName: "ZTEST Bank", pennyDropStatus: "SUCCESS",
    // Bank holder-name fix — verified holder bound to this account.
    verifiedHolder: { name: "ZTEST HOLDER", source: "PROVIDER_NAME_MATCH", maskedAccount: maskAccount(ACCT), ifsc: "HDFC0000001" } },
  verification: Object.fromEntries(PAYOUT_REQUIRED_VERIFICATIONS.map((f) => [f, comp()])),
  ...over,
});
const DAYS = Object.fromEntries(["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"].map((d) => [d, { open: "00:00", close: "23:59", isClosed: false }]));
const mkOwner = async (kycOver) => {
  const owner = await User.create({ name: `ZTEST_SCF_${uniq()}`, phone: phone(), role: "OWNER", accountStatus: "ACTIVE" });
  const salon = await Salon.create({ ownerId: owner._id, basicInfo: { shopName: `ZTEST SCF ${uniq()}`, category: "UNISEX" }, manager: { phone: phone() }, timings: DAYS, approval: { status: "APPROVED" }, business: { isForceClosed: false, isShopOpen: true }, onboarding: { step: 8, completed: true } });
  if (kycOver !== null) await KYC.create(kycDoc(owner._id, "OWNER", kycOver || {}));
  const session = await mongoose.startSession();
  try { await session.withTransaction(async () => { await WalletBalanceService.credit({ salonId: salon._id, amountInPaise: 500000, action: "BONUS", refType: "ADJUSTMENT", refId: oid(), idempotencyKey: `ztest:fund:${uniq()}`, session, triggeredBy: "SYSTEM", remarks: "ZTEST" }); }); } finally { session.endSession(); }
  return { owner, salon, token: generateAccessToken({ _id: owner._id, role: "OWNER", tokenVersion: 0 }) };
};
const wallet = (salonId) => WalletBalanceService.getWallet(salonId);
const withdraw = (o, rupees) => call("/api/payouts/withdraw", o.token, { method: "POST", body: { amountInPaise: rupees * 100 } });
const latest = (salonId) => PayoutRequest.findOne({ salonId }).sort({ createdAt: -1 }).lean();
const admin = await User.create({ name: `ZTEST_SCF_ADMIN_${uniq()}`, email: `ztest.scf.${uniq()}@example.invalid`, phone: phone(), role: "ADMIN", adminLevel: "INDIA", countryRef: oid(), accountStatus: "ACTIVE", isActive: true, mustChangePassword: false });
const adminToken = generateAccessToken({ _id: admin._id, role: "ADMIN", tokenVersion: 0 });
const setPolicy = (minimumPayoutRupees, autoPayoutEnabled) => updateRevenueSettings({
  adminId: admin._id, acquisitionRewardInPaise: 50000, recoveryPercentage: 10,
  minimumPayoutInPaise: minimumPayoutRupees * 100, autoPayoutEnabled,
});
const webhook = async (payload) => {
  const raw = JSON.stringify(payload); const ts = Math.floor(Date.now() / 1000);
  return call("/api/webhooks/cashfree/payout", null, { method: "POST", raw, headers: { "content-type": "application/json", "x-webhook-timestamp": String(ts), "x-webhook-signature": signWebhookForTest(raw, ts) } });
};

try {
  // ── M central minimum ─────────────────────────────────────────────
  section("M central ₹500 minimum — every payout role, one setting");
  {
    const o = await mkOwner();
    const r0 = await withdraw(o, 600);
    check("M1", "no published payout policy → 503 PAYOUT_POLICY_UNAVAILABLE (fail safe), nothing held", r0.status === 503 && r0.data?.code === "PAYOUT_POLICY_UNAVAILABLE" && (await wallet(o.salon._id)).lockedBalanceInPaise === 0, { status: r0.status, code: r0.data?.code });
    const fa = await User.create({ name: `ZTEST_SCF_FA_${uniq()}`, phone: phone(), role: "FIELD_AGENT", accountStatus: "ACTIVE", isActive: true });
    const agent = await FieldAgent.create({ userRef: fa._id, applicationRef: oid(), agentCode: `FA-99999999-${Math.floor(Math.random() * 900000) + 100000}`, operationalStatus: "ACTIVE", commercialPath: "TERRITORY_PARTNER" });
    await KYC.create(kycDoc(fa._id, "FIELD_AGENT"));
    const g0 = await requestGenericPayout({ entityType: "TERRITORY_PARTNER", entityId: agent._id, amountInPaise: 60000, idempotencyKey: `zt-${uniq()}`, triggeredBy: "FIELD_AGENT", triggeredById: fa._id }).then(() => null, (e) => e);
    check("M2", "Territory Partner (generic wallet) with no policy → 503 as well", g0?.statusCode === 503, { code: g0?.code });

    await setPolicy(500, false);
    const v = await CommercialPolicyVersion.findOne({ status: "PUBLISHED" }).lean();
    check("M3", "policy published via the existing Revenue Settings service: minimum ₹500", v?.minimumPayoutInPaise === 50000);
    const r1 = await withdraw(o, 499);
    check("M4", "salon ₹499 → 400 PAYOUT_BELOW_MINIMUM (message ₹500)", r1.status === 400 && r1.data?.code === "PAYOUT_BELOW_MINIMUM" && /₹500/.test(r1.data?.message || ""), { status: r1.status, msg: r1.data?.message });
    const g1 = await requestGenericPayout({ entityType: "TERRITORY_PARTNER", entityId: agent._id, amountInPaise: 49999, idempotencyKey: `zt-${uniq()}`, triggeredBy: "FIELD_AGENT", triggeredById: fa._id }).then(() => null, (e) => e);
    check("M5", "Territory Partner ₹499.99 → 400 PAYOUT_BELOW_MINIMUM (generic wallet had NO minimum before)", g1?.statusCode === 400 && g1?.code === "PAYOUT_BELOW_MINIMUM", { code: g1?.code });
    const w = await call("/api/payouts/wallet", o.token);
    check("M6", "salon Wallet screen gets minimumPayoutInPaise 50000 + KYC eligibility", w.status === 200 && w.data?.data?.minimumPayoutInPaise === 50000 && w.data?.data?.payoutKyc?.eligible === true, { min: w.data?.data?.minimumPayoutInPaise, kyc: w.data?.data?.payoutKyc });
    await setPolicy(800, false);
    const r2 = await withdraw(o, 600);
    check("M7", "admin raises the minimum to ₹800 in Revenue Settings → ₹600 now refused (no code change)", r2.status === 400 && /₹800/.test(r2.data?.message || ""), { status: r2.status, msg: r2.data?.message });
    await setPolicy(500, false);
    const r3 = await withdraw(o, 600);
    const p3 = await latest(o.salon._id);
    check("M8", "Auto Payout OFF → request stays REQUESTED/MANUAL for the admin queue; Cashfree never called", r3.status === 200 && p3.status === "REQUESTED" && p3.payoutProvider === "MANUAL" && stub.creates.length === 0, { status: r3.status, p: p3?.status });
    check("M9", "the request already carries the verified KYC bank snapshot (masked only)", p3.bankSnapshot?.maskedAccount === maskAccount(ACCT) && p3.bankSnapshot?.ifsc === "HDFC0000001");
    const ap = await call(`/api/payouts/admin/approve/${p3._id}`, adminToken, { method: "PATCH", body: { utr: "ZTESTMANUALUTR1", adminNote: "manual" } });
    check("M10", "existing manual approval still settles it (PAID)", ap.status === 200 && (await PayoutRequest.findById(p3._id).lean()).status === "PAID", { status: ap.status, msg: ap.data?.message });
  }

  await setPolicy(500, true); // Auto Payout ON
  // ── S automatic salon Cashfree payout ─────────────────────────────
  section("S automatic Cashfree payout — Salon Owners");
  {
    const o = await mkOwner();
    const r = await withdraw(o, 600);
    const p = await latest(o.salon._id);
    const w = await wallet(o.salon._id);
    check("S1", "₹600 → dispatched automatically, Cashfree SUCCESS → PAID with UTR", r.status === 200 && r.data?.data?.automatic === true && p.status === "PAID" && p.payoutProvider === "CASHFREE" && p.utr === "UTRZT600", { status: r.status, data: r.data?.data, p: [p?.status, p?.payoutProvider, p?.utr] });
    check("S2", "wallet: ₹600 left the wallet exactly once (available 4400, locked 0, processing 0)", w.availableBalanceInPaise === 440000 && w.lockedBalanceInPaise === 0 && w.processingBalanceInPaise === 0, { a: w.availableBalanceInPaise, l: w.lockedBalanceInPaise, p: w.processingBalanceInPaise });
    const tr = stub.creates.at(-1);
    const ben = stub.benCreates.at(-1);
    check("S3", "transfer id SAP_<payout>, beneficiary SAB_<salon>_…, to the VERIFIED KYC account", tr?.transfer_id === `SAP_${p._id}` && tr?.beneficiary_details?.beneficiary_id?.startsWith(`SAB_${o.salon._id}_`) && ben?.beneficiary_instrument_details?.bank_account_number === ACCT, { tr: tr?.transfer_id, ben: tr?.beneficiary_details?.beneficiary_id });
    const ledger = await WalletLedger.countDocuments({ refId: p._id });
    const r2 = await webhook({ type: "TRANSFER_SUCCESS", data: { transfer_id: `SAP_${p._id}`, status: "SUCCESS", transfer_amount: 600, transfer_utr: "UTRZT600" } });
    check("S4", "duplicate SUCCESS webhook → no second ledger entry", r2.status === 200 && (await WalletLedger.countDocuments({ refId: p._id })) === ledger, { status: r2.status, before: ledger });
  }
  {
    const o = await mkOwner();
    await withdraw(o, 700);
    const p = await latest(o.salon._id);
    const w = await wallet(o.salon._id);
    check("S5", "provider REJECTED → FAILED, money back to available (5000), reason kept", p.status === "FAILED" && p.fundsReleased === true && w.availableBalanceInPaise === 500000 && w.lockedBalanceInPaise === 0 && w.processingBalanceInPaise === 0 && /offline/i.test(p.failureReason || ""), { p: [p.status, p.failureReason], w: [w.availableBalanceInPaise, w.lockedBalanceInPaise, w.processingBalanceInPaise] });
    const r = await withdraw(o, 600);
    check("S6", "after a failure the owner can request again", r.status === 200 && (await latest(o.salon._id)).status === "PAID");
  }
  {
    const o = await mkOwner();
    await withdraw(o, 800);
    const p = await latest(o.salon._id);
    check("S7", "provider RECEIVED → stays PROCESSING (in flight), funds in processing", p.status === "PROCESSING" && (await wallet(o.salon._id)).processingBalanceInPaise === 80000, { p: p.status });
    const bad = await webhook({ type: "TRANSFER_SUCCESS", data: { transfer_id: `SAP_${p._id}`, status: "SUCCESS", transfer_amount: 1, transfer_utr: "X" } });
    check("S8", "webhook with a different amount is ignored (still PROCESSING)", bad.status === 200 && (await PayoutRequest.findById(p._id).lean()).status === "PROCESSING");
    const raw = JSON.stringify({ type: "TRANSFER_SUCCESS", data: { transfer_id: `SAP_${p._id}`, status: "SUCCESS", transfer_amount: 800 } });
    const forged = await call("/api/webhooks/cashfree/payout", null, { method: "POST", raw, headers: { "content-type": "application/json", "x-webhook-timestamp": String(Math.floor(Date.now() / 1000)), "x-webhook-signature": "forged" } });
    check("S9", "unsigned/forged webhook → 401, nothing changes", forged.status === 401 && (await PayoutRequest.findById(p._id).lean()).status === "PROCESSING");
    const ok = await webhook({ type: "TRANSFER_SUCCESS", data: { transfer_id: `SAP_${p._id}`, status: "SUCCESS", transfer_amount: 800, transfer_utr: "UTRZT800" } });
    const pd = await PayoutRequest.findById(p._id).lean();
    check("S10", "signed SUCCESS webhook → PAID with UTR, funds completed", ok.status === 200 && pd.status === "PAID" && pd.utr === "UTRZT800" && (await wallet(o.salon._id)).processingBalanceInPaise === 0, { status: ok.status, p: pd.status });
  }
  {
    const o = await mkOwner();
    await withdraw(o, 900); // first create lost (HTTP 500 → unknown outcome)
    const p = await latest(o.salon._id);
    check("S11", "unknown outcome (provider 500) → stays PROCESSING, never failed", p.status === "PROCESSING" && p.providerStatus === "UNKNOWN", { p: [p.status, p.providerStatus] });
    await PayoutRequest.updateOne({ _id: p._id }, { $set: { updatedAt: new Date(Date.now() - 10 * 60 * 1000) } }, { timestamps: false });
    const rc = await reconcileSalonCashfreePayouts({ olderThanMs: 60 * 1000 });
    const pr = await PayoutRequest.findById(p._id).lean();
    check("S12", "reconciliation: transfer not found → re-sent with the SAME transfer id → PAID once", pr.status === "PAID" && pr.utr === "UTRZT900" && stub.creates.filter((c) => c.transfer_id === `SAP_${p._id}`).length === 2, { rc, p: [pr.status, pr.utr] });
  }
  {
    const o = await mkOwner();
    await setPolicy(500, false);
    await withdraw(o, 800);
    const p = await latest(o.salon._id);
    await setPolicy(500, true);
    await rejectKYC({ kyc: await KYC.findOne({ ownerId: o.owner._id }), adminId: admin._id, adminLevel: "INDIA", reason: "ZTEST KYC rejected before dispatch", requestId: null });
    const before = stub.creates.length;
    const d = await dispatchSalonPayoutAfterRequest(p._id);
    const pr = await PayoutRequest.findById(p._id).lean();
    const w = await wallet(o.salon._id);
    check("S13", "KYC rejected before dispatch → nothing sent, payout FAILED, money returned", stub.creates.length === before && d.dispatched === false && pr.status === "FAILED" && w.availableBalanceInPaise === 500000, { d, p: pr.status, a: w.availableBalanceInPaise });
  }
  {
    const o = await mkOwner();
    const rs = await Promise.all([1, 2, 3].map(() => withdraw(o, 800)));
    const n = await PayoutRequest.countDocuments({ salonId: o.salon._id });
    const sent = stub.creates.filter((c) => String(c.transfer_id).startsWith("SAP_")).length;
    check("S14", "3 concurrent withdrawals → one request, one Cashfree transfer", n === 1 && rs.filter((x) => x.status === 200).length === 1, { statuses: rs.map((x) => x.status), n });
    const p = await latest(o.salon._id);
    const again = await dispatchSalonPayoutAfterRequest(p._id);
    check("S15", "dispatching the same payout again → no second transfer", again.dispatched === false && stub.creates.filter((c) => String(c.transfer_id).startsWith("SAP_")).length === sent, again);
  }
  {
    const o = await mkOwner({ verification: Object.fromEntries(PAYOUT_REQUIRED_VERIFICATIONS.map((f) => [f, comp({ verificationSource: "MANUAL", verifiedBy: admin._id, evidenceDocumentIds: [oid()] })])) });
    await withdraw(o, 600);
    const p = await latest(o.salon._id);
    check("S16", "MANUAL-verified (with evidence) owner → same automatic Cashfree payout → PAID", p.status === "PAID" && p.payoutProvider === "CASHFREE", { p: p?.status });
    const o2 = await mkOwner({ status: "REJECTED", rejectedAt: new Date() });
    const before = stub.creates.length;
    const r = await withdraw(o2, 600);
    check("S17", "REJECTED KYC owner → 403, nothing sent", r.status === 403 && stub.creates.length === before, { status: r.status });
    const r2 = await call("/api/payouts/withdraw", o.token, { method: "POST", body: { amountInPaise: 60000, bankAccount: "000011112222", ifsc: "EVIL0000001" } });
    const p2 = await latest(o.salon._id);
    check("S18", "client-supplied bank details are ignored — payout goes to the verified KYC account only", r2.status === 200 && stub.benCreates.every((b) => b.beneficiary_instrument_details?.bank_account_number === ACCT) && p2.bankSnapshot?.maskedAccount === maskAccount(ACCT), { status: r2.status });
  }
  {
    const view = await call(`/api/payouts/history`, (await mkOwner()).token);
    check("S19", "owner payout history never exposes provider response or secrets", view.status === 200 && !JSON.stringify(view.data).includes("providerResponse") && !JSON.stringify(view.data).includes(process.env.CASHFREE_PAYOUT_CLIENT_SECRET), { status: view.status });
  }
} catch (err) {
  fail++;
  console.log(`  ❌ UNEXPECTED ${err?.name}: ${err?.message}`);
  console.log(err?.stack?.split("\n").slice(0, 6).join("\n"));
} finally {
  if (mongoose.connection.readyState === 1 && mongoose.connection.name === TEST_DB_NAME && TEST_DB_NAME_RE.test(mongoose.connection.name)) await mongoose.connection.db.dropDatabase().catch(() => {});
  await new Promise((r) => server.close(r));
  await new Promise((r) => stubServer.close(r));
  await mongoose.disconnect().catch(() => {});
  try { await redis.quit(); } catch { /* ignore */ }
}

console.log(`\nSALON CASHFREE PAYOUT + CENTRAL MINIMUM: ${fail === 0 ? "ALL PASS" : "SOME FAILED"} — ${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
