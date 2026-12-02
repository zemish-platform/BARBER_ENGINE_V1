/**
 * BARBER ENGINE V1
 * backend/scripts/verifyBankHolderNameSecurity.js
 *
 * Bank account holder-name security fix — regression suite.
 *
 *   H0 pure rules: Cashfree name_match_result classification (no threshold)
 *   H1 provider exact match → verified; bank's name becomes the beneficiary
 *   H2 provider NO_MATCH → FAILED, nothing written to the beneficiary
 *   H3 provider partial / missing data → INCONCLUSIVE, manual review needed
 *   H4 a failed re-verification never overwrites the verified beneficiary
 *   H5 an admin can never overwrite the applicant's submitted name
 *   H6 authorised manual review: evidence + reason + admin + audit;
 *      a differing name only through an explicit exception type
 *   H7 provider NO_MATCH resolved only by an evidence-based exception
 *   H8 no provider configured: manual review with evidence
 *   H9 beneficiary integrity: snapshot, dispatch, account binding, legacy
 *      records, approval, every payout path on the same rule, ₹500 policy
 *
 * Hermetic (same contract as verifyKycReuploadLifecycle.js): loopback
 * ztest_ MongoDB + Redis only, Cloudinary/Cashfree stubbed (no network),
 * drops its own database at the end.
 *
 *   ZTEST_MONGO_URI=mongodb://127.0.0.1:37217/ztest_bank_holder?replicaSet=rsz \
 *   ZTEST_REDIS_URL=redis://127.0.0.1:36479 \
 *   node scripts/verifyBankHolderNameSecurity.js
 */

import crypto from "crypto";
import fs from "fs";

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
// Cashfree Secure ID "configured" only while a block below needs the
// provider path; the fetch stub answers — nothing leaves this process.
const providerOn = () => { process.env.CASHFREE_CLIENT_ID = "ztest-cf-id"; process.env.CASHFREE_CLIENT_SECRET = "ztest-cf-secret"; };
const providerOff = () => { delete process.env.CASHFREE_CLIENT_ID; delete process.env.CASHFREE_CLIENT_SECRET; };

// ─── Cashfree Secure ID stub (only *.cashfree.com; everything else real) ──
const realFetch = globalThis.fetch;
const cashfreeCalls = [];
let bankAnswer = null;
globalThis.fetch = async (url, init = {}) => {
  const u = String(url);
  if (!/cashfree\.com/.test(u)) return realFetch(url, init);
  const path = new URL(u).pathname.replace(/^\/verification/, "");
  cashfreeCalls.push({ path, body: init.body ? JSON.parse(init.body) : null });
  const body = path === "/bank-account/sync" && bankAnswer ? bankAnswer : { message: "ztest: no answer" };
  return new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });
};
// Response shapes follow Cashfree's documented BAV v2 sync schema.
const bav = (over = {}) => ({ reference_id: 9001, account_status: "VALID", account_status_code: "ACCOUNT_IS_VALID", bank_name: "ZTEST BANK", utr: "ZTUTR1", ...over });

const mongoose = (await import("mongoose")).default;
const { default: cloudinary } = await import("../config/cloudinary.js");
cloudinary.uploader.upload_stream = (options, cb) => ({
  end: () => { cb(null, { public_id: `${options.folder}/${options.public_id}`, secure_url: "https://res.cloudinary.com/ztest/never-used" }); },
});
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
const { default: VerificationLog } = await import("../modules/kyc/models/VerificationLog.js");
const H = await import("../modules/kyc/services/bankHolderName.service.js");
const {
  checkPayoutEligibilityForUser, resolveDispatchDestinationForEntity, bankSnapshotFromKyc,
} = await import("../modules/payout/services/payoutKycResolver.service.js");
const { PAYOUT_ENTITY_TYPE } = await import("../modules/payout/constants/genericPayoutRequest.constants.js");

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

// ─── H0 pure rules (before any database) ───────────────────────────
section("H0 pure name-match rules (Cashfree documents no threshold)");
{
  const C = (x) => H.classifyProviderNameMatch(x).check;
  check("H0.1", "DIRECT_MATCH + bank name + score '100.00' → MATCH", C({ nameAtBank: "RAVI KUMAR", nameMatchScore: "100.00", nameMatchResult: "DIRECT_MATCH" }) === "MATCH");
  check("H0.2", "NO_MATCH → MISMATCH", C({ nameAtBank: "SOMEONE ELSE", nameMatchScore: "10.00", nameMatchResult: "NO_MATCH" }) === "MISMATCH");
  check("H0.3", "GOOD / MODERATE / POOR partial match → INCONCLUSIVE (never auto-accepted)", ["GOOD_PARTIAL_MATCH", "MODERATE_PARTIAL_MATCH", "POOR_PARTIAL_MATCH"].every((r) => C({ nameAtBank: "RAVI K", nameMatchScore: "95.00", nameMatchResult: r }) === "INCONCLUSIVE"));
  check("H0.4", "a high score alone never makes a match (score '99.00' + GOOD_PARTIAL) → INCONCLUSIVE", C({ nameAtBank: "RAVI K", nameMatchScore: "99.00", nameMatchResult: "GOOD_PARTIAL_MATCH" }) === "INCONCLUSIVE");
  check("H0.5", "account valid but no name_match_result → INCONCLUSIVE", C({ nameAtBank: "RAVI KUMAR", nameMatchScore: "100.00" }) === "INCONCLUSIVE");
  check("H0.6", "no name_at_bank (bank returned no name) → INCONCLUSIVE even with DIRECT_MATCH", C({ nameAtBank: null, nameMatchScore: "100.00", nameMatchResult: "DIRECT_MATCH" }) === "INCONCLUSIVE");
  check("H0.7", "DIRECT_MATCH with a missing or malformed score → INCONCLUSIVE", [null, "", "abc", "101", "-5"].every((s) => C({ nameAtBank: "RAVI KUMAR", nameMatchScore: s, nameMatchResult: "DIRECT_MATCH" }) === "INCONCLUSIVE"));
  check("H0.8", "unknown result value → INCONCLUSIVE", C({ nameAtBank: "RAVI KUMAR", nameMatchScore: "100.00", nameMatchResult: "MAYBE" }) === "INCONCLUSIVE");
  check("H0.9", "name comparison ignores only case / spacing / punctuation — no fuzzy match", H.sameHolderName("Ravi  Kumar.", "RAVI KUMAR") && !H.sameHolderName("RAVI KUMAAR", "RAVI KUMAR") && !H.sameHolderName("", ""));
}

await connectDB();
{
  const c = mongoose.connection;
  if (!(c.readyState === 1 && c.name === TEST_DB_NAME && LOOPBACK_HOSTS.has(String(c.host)) && Number(c.port) === mongoTarget.port)) {
    console.error("Refusing to run: the live MongoDB connection is not the validated ztest_ target.");
    process.exit(2);
  }
}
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
  }).then(async (r) => ({ status: r.status, data: await r.json().catch(() => ({})) }));
const fileForm = (mime) => {
  const f = new FormData();
  f.append("document", new Blob([crypto.randomBytes(2048)], { type: mime }), `doc.${mime.split("/")[1]}`);
  return f;
};

const stateA = oid(), districtA = oid(), country = oid();
const DAYS = Object.fromEntries(["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"].map((d) => [d, { open: "00:00", close: "23:59", isClosed: false }]));
const mkOwner = async () => {
  const owner = await User.create({ name: `ZTEST_BH_${uniq()}`, phone: phone(), role: "OWNER", accountStatus: "ACTIVE" });
  const salon = await Salon.create({
    ownerId: owner._id, basicInfo: { shopName: `ZTEST BH Salon ${uniq()}`, category: "UNISEX" }, manager: { phone: phone() },
    timings: DAYS, approval: { status: "APPROVED" }, business: { isForceClosed: false, isShopOpen: true }, onboarding: { step: 8, completed: true },
    location: { territory: { stateRef: stateA, districtRef: districtA } },
  });
  const token = generateAccessToken({ _id: owner._id, role: "OWNER", tokenVersion: 0 });
  // Bank evidence on file first (a cancelled cheque), as in the manual flow.
  await call("/api/salon/kyc/documents/cancelledCheque", token, { method: "POST", form: fileForm("image/jpeg") });
  const kycOf = () => KYC.findOne({ ownerId: owner._id }).lean();
  return { owner, salon, token, kycOf };
};
const mkAdmin = async (adminLevel, extra = {}) => {
  const a = await User.create({ name: `ZTEST_BHA_${uniq()}`, email: `ztest.bha.${uniq()}@example.invalid`, phone: phone(), role: "ADMIN", adminLevel, countryRef: country, accountStatus: "ACTIVE", isActive: true, mustChangePassword: false, adminAssignedAt: new Date(), adminSubRole: adminLevel === "INDIA" ? undefined : "PRIMARY", ...extra });
  return { admin: a, token: generateAccessToken({ _id: a._id, role: "ADMIN", tokenVersion: 0 }) };
};
const fund = async (salonId, amountInPaise) => {
  const session = await mongoose.startSession();
  try { await session.withTransaction(async () => { await WalletBalanceService.credit({ salonId, amountInPaise, action: "BONUS", refType: "ADJUSTMENT", refId: oid(), idempotencyKey: `ztest:fund:${uniq()}`, session, triggeredBy: "SYSTEM", remarks: "ZTEST" }); }); } finally { session.endSession(); }
};
const selfVerify = (o, accountHolder, acct, answer) => {
  bankAnswer = answer;
  return call("/api/salon/kyc/verify/bank", o.token, { method: "POST", body: { accountHolder, accountNumber: acct, ifsc: "HDFC0000001", bankName: "ZTEST Bank" } });
};
const lastBankLog = async (kycId) => VerificationLog.findOne({ kycId, field: "bank" }).sort({ createdAt: -1, _id: -1 }).lean();

const india = await mkAdmin("INDIA");
const { updateRevenueSettings } = await import("../modules/fieldAgent/services/revenueConfig.service.js");
await updateRevenueSettings({ adminId: india.admin._id, acquisitionRewardInPaise: 50000, recoveryPercentage: 10, minimumPayoutInPaise: 50000, autoPayoutEnabled: false });
const districtAdmin = await mkAdmin("DISTRICT", { stateRef: stateA, districtRef: districtA });
const T = india.token;
const reason = "Checked the cancelled cheque against the bank record";

try {
  section("H1 provider exact match (self-serve)");
  providerOn();
  const a = await mkOwner();
  const ACCT_A = "123456781001";
  let r = await selfVerify(a, "Ravi Kumar", ACCT_A, bav({ name_at_bank: "RAVI KUMAR", name_match_score: "100.00", name_match_result: "DIRECT_MATCH" }));
  let k = await a.kycOf();
  const sent = cashfreeCalls.filter((c) => c.path === "/bank-account/sync").at(-1);
  check("H1.1", "Cashfree is sent the applicant's own submitted name", sent?.body?.name === "Ravi Kumar", sent?.body?.name);
  check("H1.2", "DIRECT_MATCH → bank VERIFIED, penny drop SUCCESS", r.status === 200 && r.data?.data?.success === true && k.verification.bank.verified === true && k.bank.pennyDropStatus === "SUCCESS", { status: r.status, d: r.data?.data });
  check("H1.3", "submitted name kept; beneficiary = bank's name_at_bank, stored separately", k.bank.accountHolder === "Ravi Kumar" && k.bank.verifiedHolder?.name === "RAVI KUMAR" && k.bank.verifiedHolder?.source === "PROVIDER_NAME_MATCH", { holder: k.bank.accountHolder, vh: k.bank.verifiedHolder });
  check("H1.4", "verified holder bound to this account; name_at_bank / score / result captured", k.bank.verifiedHolder.maskedAccount === k.bank.maskedAccount && k.bank.verifiedHolder.ifsc === "HDFC0000001" && k.bank.nameCheck?.result === "MATCH" && k.bank.nameCheck?.nameMatchScore === "100.00" && k.bank.nameCheck?.nameMatchResult === "DIRECT_MATCH" && k.bank.nameCheck?.nameAtBank === "RAVI KUMAR", k.bank.nameCheck);
  let lg = await lastBankLog(k._id);
  check("H1.5", "audit: BANK_VERIFIED with holder-name decision; no account number or names in the log", lg?.action === "BANK_VERIFIED" && lg?.metadata?.holderName?.check === "MATCH" && lg?.metadata?.holderName?.decision === "PROVIDER_NAME_MATCH" && !JSON.stringify(lg).includes(ACCT_A) && !JSON.stringify(lg.metadata).includes("RAVI"), lg?.metadata);

  section("H2 provider NO_MATCH (self-serve)");
  const b = await mkOwner();
  r = await selfVerify(b, "Sunil Sharma", "123456781002", bav({ name_at_bank: "SHARMA TRADERS", name_match_score: "12.00", name_match_result: "NO_MATCH" }));
  k = await b.kycOf();
  check("H2.1", "account valid but name NO_MATCH → not verified, FAILED, penny drop FAILED", r.status === 200 && r.data?.data?.success === false && k.verification.bank.verified === false && k.verification.bank.status === "FAILED" && k.bank.pennyDropStatus === "FAILED", { d: r.data?.data, st: k.verification.bank.status, pd: k.bank.pennyDropStatus });
  check("H2.2", "no beneficiary written; submitted name kept; mismatch recorded", !k.bank.verifiedHolder?.name && k.bank.accountHolder === "Sunil Sharma" && k.bank.nameCheck?.result === "MISMATCH" && k.bank.nameCheck?.nameAtBank === "SHARMA TRADERS", { vh: k.bank.verifiedHolder, nc: k.bank.nameCheck });
  check("H2.3", "the applicant is told the name does not match", /does not match/i.test(r.data?.data?.remarks ?? ""), r.data?.data?.remarks);
  lg = await lastBankLog(k._id);
  check("H2.4", "audit: DOCUMENT_REJECTED with decision MISMATCH", lg?.action === "DOCUMENT_REJECTED" && lg?.success === false && lg?.metadata?.holderName?.decision === "MISMATCH", lg?.metadata);

  section("H3 provider inconclusive (self-serve)");
  const c = await mkOwner();
  r = await selfVerify(c, "Ravi Kumar", "123456781003", bav({ name_at_bank: "RAVI KUMAR S", name_match_score: "92.00", name_match_result: "GOOD_PARTIAL_MATCH" }));
  k = await c.kycOf();
  check("H3.1", "GOOD_PARTIAL_MATCH → not verified, PENDING manual review (not FAILED, not VERIFIED)", r.data?.data?.success === false && k.verification.bank.verified === false && k.verification.bank.status === "PENDING" && k.bank.pennyDropStatus === "PENDING" && k.bank.nameCheck?.result === "INCONCLUSIVE", { st: k.verification.bank.status, nc: k.bank.nameCheck?.result });
  check("H3.2", "no beneficiary written; applicant told a manual review is needed", !k.bank.verifiedHolder?.name && /manual review/i.test(r.data?.data?.remarks ?? ""), r.data?.data?.remarks);
  const c2 = await mkOwner();
  r = await selfVerify(c2, "Meena Iyer", "123456781004", bav({ name_at_bank: null, name_match_score: null, name_match_result: null }));
  k = await c2.kycOf();
  check("H3.3", "account VALID but the bank returned no name / no match data → INCONCLUSIVE, not verified", r.data?.data?.success === false && k.verification.bank.verified === false && k.bank.nameCheck?.result === "INCONCLUSIVE" && !k.bank.verifiedHolder?.name);
  const c3 = await mkOwner();
  r = await selfVerify(c3, "Meena Iyer", "123456781005", bav({ name_at_bank: "MEENA IYER", name_match_result: "DIRECT_MATCH" }));
  k = await c3.kycOf();
  check("H3.4", "DIRECT_MATCH without a name_match_score → INCONCLUSIVE, not verified", r.data?.data?.success === false && k.bank.nameCheck?.result === "INCONCLUSIVE");
  lg = await lastBankLog(k._id);
  check("H3.5", "audit: decision MANUAL_REVIEW_REQUIRED", lg?.metadata?.holderName?.decision === "MANUAL_REVIEW_REQUIRED", lg?.metadata);

  section("H4 a failed re-verification never overwrites the verified beneficiary");
  let ka = await a.kycOf();
  const baseA = `/api/admin/kyc/${ka._id}`;
  bankAnswer = bav({ account_status: "INVALID", account_status_code: "INVALID_ACCOUNT_FAIL", name_at_bank: null, name_match_score: null, name_match_result: null });
  r = await call(`${baseA}/verify-bank`, T, { method: "PATCH", body: { accountNumber: ACCT_A, ifsc: "HDFC0000001", holderNameOnEvidence: "Imposter Name", evidenceDocumentIds: [ka.documents.cancelledCheque], reason } });
  ka = await a.kycOf();
  check("H4.1", "provider says INVALID → bank FAILED", r.status === 200 && ka.verification.bank.verified === false && ka.verification.bank.status === "FAILED", { status: r.status, st: ka.verification.bank.status });
  check("H4.2", "verified beneficiary and submitted name untouched by the failed attempt", ka.bank.verifiedHolder?.name === "RAVI KUMAR" && ka.bank.accountHolder === "Ravi Kumar", { vh: ka.bank.verifiedHolder?.name, sub: ka.bank.accountHolder });
  const eA = await checkPayoutEligibilityForUser({ ownerUserId: a.owner._id, applicantType: "OWNER" });
  check("H4.3", "payout not possible after the failure", eA.eligible === false && eA.reasons.some((x) => x.code === "BANK_NOT_VERIFIED"), eA.reasons);

  section("H5 an admin can never overwrite the applicant's submitted name");
  let kc = await c.kycOf();
  const baseC = `/api/admin/kyc/${kc._id}`;
  bankAnswer = bav({ name_at_bank: "RAVI KUMAR S", name_match_score: "92.00", name_match_result: "GOOD_PARTIAL_MATCH" });
  r = await call(`${baseC}/verify-bank`, T, { method: "PATCH", body: { accountNumber: "123456781003", ifsc: "HDFC0000001", accountHolder: "Someone Else", bankName: "Other Bank", evidenceDocumentIds: [kc.documents.cancelledCheque], reason } });
  kc = await c.kycOf();
  check("H5.1", "old-panel field accountHolder with a different name → 409 (conflicts with the bank's name), nothing verified", r.status === 409 && kc.verification.bank.verified === false && !kc.bank.verifiedHolder?.name, { status: r.status, code: r.data?.code, msg: r.data?.message });
  check("H5.2", "applicant's submitted name and bank name unchanged", kc.bank.accountHolder === "Ravi Kumar" && kc.bank.bankName === "ZTEST Bank", { h: kc.bank.accountHolder, b: kc.bank.bankName });
  r = await call(`${baseC}/verify-bank`, T, { method: "PATCH", body: { accountNumber: "123456781003", ifsc: "HDFC0000001", evidenceDocumentIds: [kc.documents.cancelledCheque], reason } });
  kc = await c.kycOf();
  check("H5.3", "admin re-run without a holder review → still not verified (review required), submitted name unchanged", r.status === 200 && r.data?.data?.holderReviewRequired === true && kc.verification.bank.verified === false && kc.bank.accountHolder === "Ravi Kumar", r.data?.data);
  const sentAdmin = cashfreeCalls.filter((x) => x.path === "/bank-account/sync").at(-1);
  check("H5.4", "the admin path sends the APPLICANT's submitted name to Cashfree, never an admin-typed one", sentAdmin?.body?.name === "Ravi Kumar", sentAdmin?.body?.name);

  section("H6 authorised manual review (inconclusive → admin + evidence)");
  r = await call(`${baseC}/verify-bank`, T, { method: "PATCH", body: { accountNumber: "123456781003", ifsc: "HDFC0000001", holderNameOnEvidence: "RAVI KUMAR S", reason } });
  check("H6.1", "no bank evidence → 400", r.status === 400, { status: r.status, msg: r.data?.message });
  r = await call(`${baseC}/verify-bank`, T, { method: "PATCH", body: { accountNumber: "123456781003", ifsc: "HDFC0000001", holderNameOnEvidence: "RAVI KUMAR S", evidenceDocumentIds: [kc.documents.cancelledCheque] } });
  check("H6.2", "no reason → 400", r.status === 400, { status: r.status });
  r = await call(`${baseC}/verify-bank`, districtAdmin.token, { method: "PATCH", body: { accountNumber: "123456781003", ifsc: "HDFC0000001", holderNameOnEvidence: "RAVI KUMAR S", holderNameException: "NAME_VARIATION", evidenceDocumentIds: [kc.documents.cancelledCheque], reason } });
  check("H6.3", "DISTRICT admin cannot review → 403", r.status === 403, { status: r.status });
  r = await call(`${baseC}/verify-bank`, T, { method: "PATCH", body: { accountNumber: "123456781003", ifsc: "HDFC0000001", holderNameOnEvidence: "RAVI KUMAR S", evidenceDocumentIds: [kc.documents.cancelledCheque], reason } });
  check("H6.4", "evidence name differs from the submitted name and no exception chosen → 409 BANK_HOLDER_EXCEPTION_REQUIRED", r.status === 409 && (await c.kycOf()).verification.bank.verified === false, { status: r.status, msg: r.data?.message });
  r = await call(`${baseC}/verify-bank`, T, { method: "PATCH", body: { accountNumber: "123456781003", ifsc: "HDFC0000001", holderNameOnEvidence: "RAVI KUMAR S", holderNameException: "TYPO_IS_FINE", evidenceDocumentIds: [kc.documents.cancelledCheque], reason } });
  check("H6.5", "unknown exception type → 400", r.status === 400, { status: r.status, msg: r.data?.message });
  r = await call(`${baseC}/verify-bank`, T, { method: "PATCH", body: { accountNumber: "123456781003", ifsc: "HDFC0000001", holderNameOnEvidence: "Ravi Kumar S.", holderNameException: "NAME_VARIATION", evidenceDocumentIds: [kc.documents.cancelledCheque], reason } });
  kc = await c.kycOf();
  const vh = kc.bank.verifiedHolder;
  check("H6.6", "NAME_VARIATION with evidence + reason → VERIFIED", r.status === 200 && kc.verification.bank.verified === true && kc.bank.pennyDropStatus === "SUCCESS", { status: r.status, msg: r.data?.message });
  check("H6.7", "beneficiary record: name, MANUAL_EXCEPTION, type, admin, role, evidence, reason, bound account", vh?.name === "Ravi Kumar S." && vh?.source === "MANUAL_EXCEPTION" && vh?.exceptionType === "NAME_VARIATION" && String(vh?.verifiedBy) === String(india.admin._id) && vh?.verifiedByRole === "INDIA" && vh?.evidenceDocumentIds?.length === 1 && vh?.reason === reason && vh?.maskedAccount === kc.bank.maskedAccount, vh);
  check("H6.8", "original submitted name preserved", kc.bank.accountHolder === "Ravi Kumar");
  lg = await lastBankLog(kc._id);
  check("H6.9", "audit: BANK_VERIFIED by INDIA, evidence + reason, decision MANUAL_EXCEPTION (NAME_VARIATION)", lg?.action === "BANK_VERIFIED" && lg?.triggeredByRole === "INDIA" && lg?.remarks === reason && lg?.metadata?.evidenceDocumentIds?.length === 1 && lg?.metadata?.holderName?.decision === "MANUAL_EXCEPTION" && lg?.metadata?.holderName?.exceptionType === "NAME_VARIATION" && lg?.metadata?.holderName?.manualReview === true, lg?.metadata);
  const det = await call(baseC, T);
  const db = det.data?.data?.bank;
  check("H6.10", "admin detail shows the submitted name and the verified beneficiary separately", det.status === 200 && db?.accountHolder === "Ravi Kumar" && db?.verifiedHolder?.name === "Ravi Kumar S." && db?.verifiedHolder?.source === "MANUAL_EXCEPTION" && db?.nameCheck?.result === "INCONCLUSIVE" && db?.verifiedHolder?.currentAccount === true, db);

  section("H6b manual review, same name as submitted (no exception needed)");
  const d = await mkOwner();
  await selfVerify(d, "Anil Mehta", "123456781006", bav({ name_at_bank: "ANIL MEHTA.", name_match_score: "55.00", name_match_result: "POOR_PARTIAL_MATCH" }));
  let kd = await d.kycOf();
  bankAnswer = bav({ name_at_bank: "ANIL MEHTA.", name_match_score: "55.00", name_match_result: "POOR_PARTIAL_MATCH" });
  r = await call(`/api/admin/kyc/${kd._id}/verify-bank`, T, { method: "PATCH", body: { accountNumber: "123456781006", ifsc: "HDFC0000001", holderNameOnEvidence: "Anil Mehta", evidenceDocumentIds: [kd.documents.cancelledCheque], reason } });
  kd = await d.kycOf();
  check("H6b.1", "evidence shows the submitted name → MANUAL_REVIEW, verified, no exception type", r.status === 200 && kd.verification.bank.verified === true && kd.bank.verifiedHolder?.source === "MANUAL_REVIEW" && kd.bank.verifiedHolder?.exceptionType === null, { status: r.status, vh: kd.bank.verifiedHolder });

  section("H7 provider NO_MATCH resolved only by an evidence-based exception");
  let kb = await b.kycOf();
  const baseB = `/api/admin/kyc/${kb._id}`;
  bankAnswer = bav({ name_at_bank: "SHARMA TRADERS", name_match_score: "12.00", name_match_result: "NO_MATCH" });
  r = await call(`${baseB}/verify-bank`, T, { method: "PATCH", body: { accountNumber: "123456781002", ifsc: "HDFC0000001", holderNameOnEvidence: "SHARMA TRADERS", evidenceDocumentIds: [kb.documents.cancelledCheque], reason } });
  check("H7.1", "NO_MATCH without an exception type → 409", r.status === 409 && (await b.kycOf()).verification.bank.verified === false, { status: r.status });
  r = await call(`${baseB}/verify-bank`, T, { method: "PATCH", body: { accountNumber: "123456781002", ifsc: "HDFC0000001", holderNameOnEvidence: "Sunil Sharma", holderNameException: "PROPRIETORSHIP", evidenceDocumentIds: [kb.documents.cancelledCheque], reason } });
  check("H7.2", "evidence name that is NOT the bank's own name → 409 even with an exception", r.status === 409, { status: r.status, msg: r.data?.message });
  r = await call(`${baseB}/verify-bank`, T, { method: "PATCH", body: { accountNumber: "123456781002", ifsc: "HDFC0000001", holderNameOnEvidence: "SHARMA TRADERS", holderNameException: "PROPRIETORSHIP", evidenceDocumentIds: [kb.documents.cancelledCheque], reason } });
  kb = await b.kycOf();
  check("H7.3", "PROPRIETORSHIP exception → verified; beneficiary is the bank's name; submitted name kept", r.status === 200 && kb.verification.bank.verified === true && kb.bank.verifiedHolder?.name === "SHARMA TRADERS" && kb.bank.verifiedHolder?.exceptionType === "PROPRIETORSHIP" && kb.bank.accountHolder === "Sunil Sharma", { status: r.status, vh: kb.bank.verifiedHolder });

  section("H8 no provider configured — manual review with evidence");
  providerOff();
  const e = await mkOwner();
  await call("/api/salon/kyc/bank", e.token, { method: "POST", body: { accountHolder: "Anita Rao", accountNumber: "123456781008", ifsc: "SBIN0000008", bankName: "ZTEST Bank" } });
  let ke = await e.kycOf();
  const callsBefore = cashfreeCalls.length;
  r = await call(`/api/admin/kyc/${ke._id}/verify-bank`, T, { method: "PATCH", body: { accountNumber: "123456781008", ifsc: "SBIN0000008", evidenceDocumentIds: [ke.documents.cancelledCheque], reason } });
  check("H8.1", "manual verification without the name on the evidence → 400", r.status === 400 && (await e.kycOf()).verification.bank.verified === false, { status: r.status, msg: r.data?.message });
  r = await call(`/api/admin/kyc/${ke._id}/verify-bank`, T, { method: "PATCH", body: { accountNumber: "123456781008", ifsc: "SBIN0000008", holderNameOnEvidence: "Anita Rao", evidenceDocumentIds: [ke.documents.cancelledCheque], reason } });
  ke = await e.kycOf();
  check("H8.2", "with the evidence name → VERIFIED (MANUAL_REVIEW, admin + evidence); no provider call", r.status === 200 && ke.verification.bank.verified === true && ke.bank.verifiedHolder?.source === "MANUAL_REVIEW" && ke.bank.verifiedHolder?.evidenceDocumentIds?.length === 1 && cashfreeCalls.length === callsBefore, { status: r.status, vh: ke.bank.verifiedHolder });
  check("H8.3", "no provider data → name check recorded as NOT_CHECKED", (ke.bank.nameCheck?.result ?? "NOT_CHECKED") === "NOT_CHECKED");

  section("H9 beneficiary integrity across every payout path");
  // Make owner C fully payout-ready (other four components verified
  // directly — this suite is about the bank holder), then approve.
  const comp = { status: "VERIFIED", verified: true, verifiedAt: new Date(Date.now() - 60000), verificationSource: "CASHFREE" };
  await KYC.updateOne({ ownerId: c.owner._id }, { $set: { "verification.pan": comp, "verification.aadhaar": comp, "verification.face": comp, "verification.liveness": comp } });
  r = await call(`${baseC}/approve`, T, { method: "PATCH", body: { notes: "ztest bank holder" } });
  kc = await c.kycOf();
  check("H9.1", "approval passes once the holder is verified → VERIFIED", r.status === 200 && kc.status === "VERIFIED", { status: r.status, msg: r.data?.message, errors: r.data?.errors });
  await fund(c.salon._id, 200000);
  r = await call("/api/payouts/withdraw", c.token, { method: "POST", body: { amountInPaise: 60000 } });
  const pr = await PayoutRequest.findOne({ salonId: c.salon._id }).sort({ createdAt: -1 }).lean();
  check("H9.2", "salon withdrawal snapshot carries the VERIFIED holder name, not the submitted one", r.status === 200 && pr?.bankSnapshot?.accountHolder === "Ravi Kumar S." && pr?.bankSnapshot?.maskedAccount === kc.bank.maskedAccount, { status: r.status, snap: pr?.bankSnapshot, msg: r.data?.message });
  const dest = await resolveDispatchDestinationForEntity({ entityType: PAYOUT_ENTITY_TYPE.SALON, entityId: c.salon._id, bankSnapshot: pr?.bankSnapshot });
  check("H9.3", "dispatch beneficiary = verified holder name + the verified account", dest?.accountHolder === "Ravi Kumar S." && dest?.accountNumber === "123456781003" && dest?.ifsc === "HDFC0000001", dest && { name: dest.accountHolder, ifsc: dest.ifsc });
  const forged = await resolveDispatchDestinationForEntity({ entityType: PAYOUT_ENTITY_TYPE.SALON, entityId: c.salon._id, bankSnapshot: { ...pr.bankSnapshot, accountHolder: "Ravi Kumar" } });
  check("H9.4", "a snapshot whose holder name differs from the verified one → no destination (fail safe)", forged === null);
  r = await call("/api/payouts/withdraw", c.token, { method: "POST", body: { amountInPaise: 49900 } });
  check("H9.5", "₹500 central minimum unchanged (₹499 → PAYOUT_BELOW_MINIMUM)", r.status >= 400 && r.data?.code === "PAYOUT_BELOW_MINIMUM", { status: r.status, code: r.data?.code });

  const reasonsFor = async (set) => {
    await KYC.updateOne({ ownerId: c.owner._id }, set);
    const x = await checkPayoutEligibilityForUser({ ownerUserId: c.owner._id, applicantType: "OWNER" });
    return x.reasons.map((y) => y.code);
  };
  const keep = (await c.kycOf()).bank.verifiedHolder;
  let codes = await reasonsFor({ $set: { "bank.verifiedHolder.maskedAccount": "XXXX0000" } });
  check("H9.6", "verified holder bound to a different account → BANK_HOLDER_ACCOUNT_MISMATCH, payout blocked", codes.includes("BANK_HOLDER_ACCOUNT_MISMATCH"), codes);
  const destGone = await resolveDispatchDestinationForEntity({ entityType: PAYOUT_ENTITY_TYPE.SALON, entityId: c.salon._id, bankSnapshot: pr.bankSnapshot });
  check("H9.7", "…and dispatch refuses (no destination)", destGone === null);
  codes = await reasonsFor({ $set: { "bank.verifiedHolder": { ...keep, evidenceDocumentIds: [] } } });
  check("H9.8", "manual holder record without evidence → BANK_HOLDER_UNATTRIBUTED", codes.includes("BANK_HOLDER_UNATTRIBUTED"), codes);
  codes = await reasonsFor({ $set: { "bank.verifiedHolder": { ...keep, exceptionType: null } } });
  check("H9.9", "MANUAL_EXCEPTION without an exception type → BANK_HOLDER_UNATTRIBUTED", codes.includes("BANK_HOLDER_UNATTRIBUTED"), codes);
  codes = await reasonsFor({ $unset: { "bank.verifiedHolder": "" } });
  check("H9.10", "legacy record (bank verified, no verified holder) → BANK_HOLDER_NOT_VERIFIED, payout blocked", codes.includes("BANK_HOLDER_NOT_VERIFIED"), codes);
  const legacyKyc = await c.kycOf();
  check("H9.11", "legacy record snapshot never falls back to the submitted name", bankSnapshotFromKyc(legacyKyc).accountHolder === null, bankSnapshotFromKyc(legacyKyc));
  r = await call("/api/payouts/withdraw", c.token, { method: "POST", body: { amountInPaise: 60000 } });
  check("H9.12", "legacy record: withdrawal refused PAYOUT_KYC_INELIGIBLE", r.status === 403 && JSON.stringify(r.data).includes("BANK_HOLDER_NOT_VERIFIED"), { status: r.status, code: r.data?.code });
  await KYC.updateOne({ ownerId: c.owner._id }, { $set: { status: "PARTIALLY_VERIFIED" } });
  r = await call(`${baseC}/approve`, T, { method: "PATCH", body: { notes: "ztest" } });
  check("H9.13", "approval refused without a verified holder → 409 KYC_COMPONENTS_INCOMPLETE", r.status === 409 && r.data?.code === "KYC_COMPONENTS_INCOMPLETE" && JSON.stringify(r.data).includes("BANK_HOLDER_NOT_VERIFIED"), { status: r.status, code: r.data?.code });

  // Every payout path builds its beneficiary from the same central rule.
  const src = (p) => fs.readFileSync(new URL(p, import.meta.url), "utf8");
  const resolver = src("../modules/payout/services/payoutKycResolver.service.js");
  const fnBody = (s, start) => { const i = s.indexOf(start); return i < 0 ? "" : s.slice(i, s.indexOf("\n};", i) + 3); };
  const faAuto = src("../modules/fieldAgent/services/fieldAgentAutoPayout.service.js");
  const salonCf = src("../modules/payout/services/salonCashfreePayout.service.js");
  const genDispatch = src("../modules/payout/services/genericPayoutDispatch.service.js");
  const faPayout = src("../modules/fieldAgent/services/fieldAgentPayout.service.js");
  const salonCtl = src("../controllers/payout.controller.js");
  const genReq = src("../modules/payout/services/GenericPayoutRequestService.js");
  check("H9.14", "resolver: snapshot + dispatch use the verified holder name only", /accountHolder: verifiedBeneficiaryName\(kyc\.bank\)/.test(fnBody(resolver, "export const bankSnapshotFromKyc")) && /beneficiaryFromEligibleKyc\(/.test(fnBody(resolver, "export const resolveDispatchDestinationForEntity")) && !/bank\.accountHolder/.test(fnBody(resolver, "export const beneficiaryFromEligibleKyc")));
  check("H9.15", "Field Agent auto-payout, salon Cashfree payout and generic dispatch all go through the central beneficiary rule",
    /beneficiaryFromEligibleKyc\(/.test(fnBody(faAuto, "export const resolveDestination")) && !/bank\.accountHolder/.test(faAuto)
    && /resolveDispatchDestinationForEntity\(/.test(salonCf) && /resolveDispatchDestinationForEntity\(/.test(genDispatch));
  check("H9.16", "every payout request snapshot comes from the central snapshot builder",
    /bankSnapshotFromKyc\(/.test(faPayout) && /bankSnapshotFromKyc\(/.test(salonCtl) && /resolveVerifiedBankSnapshotForEntity\(/.test(genReq));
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

console.log(`\nBANK HOLDER-NAME SECURITY: ${fail === 0 ? "ALL PASS" : "SOME FAILED"} — ${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
