/**
 * BARBER ENGINE V1
 * backend/scripts/verifyKycPhase6Completion.js
 *
 * KYC Phase 6 — KYC-to-payout completion, end to end over HTTP.
 *
 *   P1 Field Agent: verify bank → "Continue" (same details) keeps it VERIFIED;
 *      same-account resubmission; changed account / IFSC / name invalidate the
 *      verification, verified holder and name check; a failed attempt never
 *      leaves stale verified data on a new account
 *   P2 Field Agent: cancelled-cheque upload (private, own record, validated,
 *      role-guarded) → evidence → authorised manual review → verified
 *   P3 Field Agent: NO_MATCH blocks payout; wallet returns the central
 *      payout reasons; withdrawal snapshot carries the verified holder name
 *   P4 Owner: same-account resubmission keeps verification, a changed
 *      account clears it; safe holder-name fields in the Owner KYC API
 *      (never the bank's name for an unconfirmed match, no account number,
 *      no URL); wallet reasons include BANK_HOLDER_*
 *   P5 Admin: payout detail shows the snapshot beneficiary; legacy filter +
 *      count; holder status in list/detail; territory scope unchanged
 *   P6 Bank-change policy for APPROVED users: the old bank is blocked before
 *      Cashfree answers; only a full DIRECT_MATCH re-activates payouts (no
 *      admin step); every failure keeps them blocked; same details change
 *      nothing; old pending requests can never be released or dispatched
 *      to the old bank (salon approve, FA approve / retry / MANUAL
 *      fallback, automatic dispatch); the old cheque cannot be evidence
 *
 * Hermetic: loopback ztest_ MongoDB + Redis only, Cloudinary/Cashfree
 * stubbed (no network), drops its own database at the end.
 *
 *   ZTEST_MONGO_URI=mongodb://127.0.0.1:37217/ztest_kyc_phase6?replicaSet=rsz \
 *   ZTEST_REDIS_URL=redis://127.0.0.1:36479 \
 *   node scripts/verifyKycPhase6Completion.js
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
// Cashfree Secure ID "configured" only while a block below needs the
// provider path; the fetch stub answers — nothing leaves this process.
const providerOn = () => { process.env.CASHFREE_CLIENT_ID = "ztest-cf-id"; process.env.CASHFREE_CLIENT_SECRET = "ztest-cf-secret"; };
const providerOff = () => { delete process.env.CASHFREE_CLIENT_ID; delete process.env.CASHFREE_CLIENT_SECRET; };

// ─── Cashfree Secure ID stub (only *.cashfree.com; everything else real) ──
const realFetch = globalThis.fetch;
const cashfreeCalls = [];
let bankAnswer = null;
// Bank-change policy tests: hold the bank answer (to observe the state
// while Cashfree has not answered yet) or simulate a timeout / network error.
let bankHold = null;
let bankThrow = false;
globalThis.fetch = async (url, init = {}) => {
  const u = String(url);
  if (!/cashfree\.com/.test(u)) return realFetch(url, init);
  const path = new URL(u).pathname.replace(/^\/verification/, "");
  cashfreeCalls.push({ path, body: init.body ? JSON.parse(init.body) : null });
  if (path === "/bank-account/sync") {
    if (bankHold) await bankHold;
    if (bankThrow) throw new Error("ztest: Cashfree request timed out");
  }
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
const { default: KYCDocument } = await import("../modules/kyc/models/KYCDocument.js");
const { default: VerificationLog } = await import("../modules/kyc/models/VerificationLog.js");
const { default: FieldAgent } = await import("../modules/fieldAgent/models/FieldAgent.js");
const { default: FieldAgentApplication } = await import("../modules/fieldAgent/models/FieldAgentApplication.js");
const { default: FieldAgentEarningLedger } = await import("../modules/fieldAgent/models/FieldAgentEarningLedger.js");
const { default: FieldAgentPayoutRequest } = await import("../modules/fieldAgent/models/FieldAgentPayoutRequest.js");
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
const key = () => crypto.randomUUID();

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
const call = (path, token, { method = "GET", body, form, headers = {} } = {}) =>
  realFetch(`http://127.0.0.1:${port}${path}`, {
    method,
    headers: { ...(body ? { "Content-Type": "application/json" } : {}), ...(token ? { Authorization: `Bearer ${token}` } : {}), ...headers },
    body: form ?? (body ? JSON.stringify(body) : undefined),
  }).then(async (r) => ({ status: r.status, data: await r.json().catch(() => ({})) }));
const fileForm = (mime, name = "doc") => {
  const f = new FormData();
  f.append("document", new Blob([crypto.randomBytes(2048)], { type: mime }), `${name}.${mime.split("/")[1]}`);
  return f;
};
const noUrl = (obj) => !/res\.cloudinary\.com|https?:\/\//.test(JSON.stringify(obj));

const stateA = oid(), stateB = oid(), districtA = oid(), country = oid();
const DAYS = Object.fromEntries(["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"].map((d) => [d, { open: "00:00", close: "23:59", isClosed: false }]));
const mkAdmin = async (adminLevel, extra = {}) => {
  const a = await User.create({ name: `ZTEST_P6A_${uniq()}`, email: `ztest.p6a.${uniq()}@example.invalid`, phone: phone(), role: "ADMIN", adminLevel, countryRef: country, accountStatus: "ACTIVE", isActive: true, mustChangePassword: false, adminAssignedAt: new Date(), adminSubRole: adminLevel === "INDIA" ? undefined : "PRIMARY", ...extra });
  return { admin: a, token: generateAccessToken({ _id: a._id, role: "ADMIN", tokenVersion: 0 }) };
};
const mkOwner = async () => {
  const owner = await User.create({ name: `ZTEST_P6O_${uniq()}`, phone: phone(), role: "OWNER", accountStatus: "ACTIVE" });
  const salon = await Salon.create({
    ownerId: owner._id, basicInfo: { shopName: `ZTEST P6 Salon ${uniq()}`, category: "UNISEX" }, manager: { phone: phone() },
    timings: DAYS, approval: { status: "APPROVED" }, business: { isForceClosed: false, isShopOpen: true }, onboarding: { step: 8, completed: true },
    location: { territory: { stateRef: stateA, districtRef: districtA } },
  });
  return { owner, salon, token: generateAccessToken({ _id: owner._id, role: "OWNER", tokenVersion: 0 }), kycOf: () => KYC.findOne({ ownerId: owner._id }).lean() };
};
const mkAgent = async (credit = 300000) => {
  const user = await User.create({ name: `ZTEST_P6F_${uniq()}`, phone: phone(), role: "FIELD_AGENT", accountStatus: "ACTIVE" });
  const application = await FieldAgentApplication.create({ userRef: oid(), phone: phone(), status: "APPROVED", nonTerminal: false });
  const agent = await FieldAgent.create({ userRef: user._id, applicationRef: application._id, agentCode: `ZP6-${uniq()}-${Math.floor(Math.random() * 100000)}`, operationalStatus: "ACTIVE", commercialPath: "ACQUISITION_AGENT" });
  await FieldAgentEarningLedger.create({
    bookingRef: oid(), entitlementType: "ACQUISITION", idempotencyKey: `ZP6_LEDGER_${oid()}`,
    fieldAgentRef: agent._id, policySource: "NATIONAL", policyVersionRef: oid(), appliedRatePercent: 10,
    bookingCommissionAmountInPaise: credit, rawEligibleAmountInPaise: credit, creditedAmountInPaise: credit,
    creditOutcome: "CREDITED", bookingCompletedAt: new Date(),
  });
  return { user, agent, token: generateAccessToken({ _id: user._id, role: "FIELD_AGENT", tokenVersion: 0 }), kycOf: () => KYC.findOne({ ownerId: user._id, applicantType: "FIELD_AGENT" }).lean() };
};
const FA = "/api/field-agent/kyc";
const faVerify = (a, body, answer) => { bankAnswer = answer; return call(`${FA}/verify/bank`, a.token, { method: "POST", body, headers: { "Idempotency-Key": key() } }); };
const faSubmit = (a, body) => call(`${FA}/bank`, a.token, { method: "POST", body, headers: { "Idempotency-Key": key() } });
const MATCH = (name) => bav({ name_at_bank: name, name_match_score: "100.00", name_match_result: "DIRECT_MATCH" });
const comp = { status: "VERIFIED", verified: true, verifiedAt: new Date(Date.now() - 60000), verificationSource: "CASHFREE" };
const makeOtherComponentsVerified = (filter) => KYC.updateOne(filter, { $set: { "verification.pan": comp, "verification.aadhaar": comp, "verification.face": comp, "verification.liveness": comp } });
const fund = async (salonId, amountInPaise) => {
  const session = await mongoose.startSession();
  try { await session.withTransaction(async () => { await WalletBalanceService.credit({ salonId, amountInPaise, action: "BONUS", refType: "ADJUSTMENT", refId: oid(), idempotencyKey: `ztest:fund:${uniq()}`, session, triggeredBy: "SYSTEM", remarks: "ZTEST" }); }); } finally { session.endSession(); }
};

const india = await mkAdmin("INDIA");
const { updateRevenueSettings } = await import("../modules/fieldAgent/services/revenueConfig.service.js");
await updateRevenueSettings({ adminId: india.admin._id, acquisitionRewardInPaise: 50000, recoveryPercentage: 10, minimumPayoutInPaise: 50000, autoPayoutEnabled: false });
const stateOther = await mkAdmin("STATE", { stateRef: stateB });
const districtA_admin = await mkAdmin("DISTRICT", { stateRef: stateA, districtRef: districtA });
const T = india.token;
const reason = "Checked the cancelled cheque against the bank record";

try {
  providerOn();

  section("P1 Field Agent — bank verification preserved / invalidated");
  const f1 = await mkAgent();
  const bank1 = { accountHolder: "Kiran Rao", accountNumber: "222233334444", ifsc: "HDFC0000123", bankName: "HDFC Bank" };
  let r = await faVerify(f1, bank1, MATCH("KIRAN RAO"));
  let k = await f1.kycOf();
  check("P1.1", "Field Agent instant bank check (DIRECT_MATCH) → bank VERIFIED with verified holder", r.status === 200 && r.data?.data?.success === true && k.verification.bank.verified === true && k.bank.verifiedHolder?.name === "KIRAN RAO", { status: r.status, d: r.data?.data });
  r = await faSubmit(f1, bank1);
  k = await f1.kycOf();
  check("P1.2", "\"Continue\" (POST /bank, same details) → still VERIFIED, holder + name check kept", r.status === 200 && k.verification.bank.verified === true && k.verification.bank.status === "VERIFIED" && k.bank.pennyDropStatus === "SUCCESS" && k.bank.verifiedHolder?.name === "KIRAN RAO" && k.bank.nameCheck?.result === "MATCH", { status: r.status, msg: r.data?.message, st: k.verification.bank.status });
  r = await faSubmit(f1, { ...bank1, accountHolder: " kiran  rao ", bankName: "HDFC Bank Ltd" });
  k = await f1.kycOf();
  check("P1.3", "same account resubmitted again (case/spacing differences, new bank name) → verification kept", r.status === 200 && k.verification.bank.verified === true && k.bank.verifiedHolder?.name === "KIRAN RAO" && k.bank.bankName === "HDFC Bank Ltd");
  let lg = await VerificationLog.findOne({ kycId: k._id, action: "BANK_SUBMITTED" }).sort({ _id: -1 }).lean();
  check("P1.4", "audit: resubmission logged with verificationPreserved:true and no account number", lg?.metadata?.verificationPreserved === true && lg?.metadata?.accountChanged === false && !JSON.stringify(lg).includes("222233334444"), lg?.metadata);
  r = await faSubmit(f1, { ...bank1, ifsc: "HDFC0000999" });
  k = await f1.kycOf();
  check("P1.5", "changed IFSC → bank verification, penny drop, verified holder and name check all cleared", r.status === 200 && k.verification.bank.verified === false && k.verification.bank.status === "PENDING" && k.bank.pennyDropStatus === "NOT_INITIATED" && !k.bank.verifiedHolder?.name && k.bank.nameCheck?.result === "NOT_CHECKED" && k.bank.ifsc === "HDFC0000999", { st: k.verification.bank.status, vh: k.bank.verifiedHolder?.name, nc: k.bank.nameCheck?.result });
  lg = await VerificationLog.findOne({ kycId: k._id, action: "BANK_SUBMITTED" }).sort({ _id: -1 }).lean();
  check("P1.6", "audit: change logged (ifscChanged, verificationPreserved:false); earlier BANK_VERIFIED kept in history", lg?.metadata?.ifscChanged === true && lg?.metadata?.verificationPreserved === false && !!(await VerificationLog.findOne({ kycId: k._id, action: "BANK_VERIFIED" }).lean()), lg?.metadata);

  const f2 = await mkAgent();
  await faVerify(f2, bank1, MATCH("KIRAN RAO"));
  r = await faSubmit(f2, { ...bank1, accountNumber: "555566667777" });
  k = await f2.kycOf();
  check("P1.7", "changed account number → verification + holder cleared, new masked account stored", k.verification.bank.verified === false && !k.bank.verifiedHolder?.name && k.bank.maskedAccount?.endsWith("7777"), { vh: k.bank.verifiedHolder?.name, m: k.bank.maskedAccount });
  const f3 = await mkAgent();
  await faVerify(f3, bank1, MATCH("KIRAN RAO"));
  r = await faSubmit(f3, { ...bank1, accountNumber: "999988884444" }); // same last 4 + same IFSC
  k = await f3.kycOf();
  check("P1.8", "different account with the SAME last 4 digits + IFSC → still detected as a change (full number compared)", k.verification.bank.verified === false && !k.bank.verifiedHolder?.name, { v: k.verification.bank.verified });
  r = await faSubmit(f3, { ...bank1, accountNumber: "999988884444", accountHolder: "Someone Else" });
  k = await f3.kycOf();
  check("P1.9", "changed submitted name on the same account → treated as a change (holder cleared)", !k.bank.verifiedHolder?.name && k.bank.accountHolder === "Someone Else");

  const f4 = await mkAgent();
  await faVerify(f4, bank1, MATCH("KIRAN RAO"));
  r = await faVerify(f4, bank1, bav({ account_status: "INVALID", account_status_code: "INVALID_ACCOUNT_FAIL", name_at_bank: null, name_match_score: null, name_match_result: null }));
  k = await f4.kycOf();
  check("P1.10", "failed re-check on the SAME account → FAILED, verified holder untouched (not overwritten)", r.data?.data?.success === false && k.verification.bank.status === "FAILED" && k.bank.verifiedHolder?.name === "KIRAN RAO", { st: k.verification.bank.status, vh: k.bank.verifiedHolder?.name });
  r = await faVerify(f4, { ...bank1, accountNumber: "121212123434" }, bav({ account_status: "INVALID", account_status_code: "INVALID_ACCOUNT_FAIL" }));
  k = await f4.kycOf();
  check("P1.11", "failed check on a DIFFERENT account → old verified holder and name check cleared (nothing stale on the new account)", !k.bank.verifiedHolder?.name && k.bank.maskedAccount?.endsWith("3434") && (k.bank.nameCheck?.result ?? "NOT_CHECKED") === "NOT_CHECKED", { vh: k.bank.verifiedHolder?.name });
  const e4 = await checkPayoutEligibilityForUser({ ownerUserId: f4.user._id, applicantType: "FIELD_AGENT" });
  check("P1.12", "…and payout is blocked", e4.eligible === false && e4.reasons.some((x) => ["BANK_NOT_VERIFIED", "COMPONENT_NOT_VERIFIED"].includes(x.code)), e4.reasons.map((x) => x.code));

  section("P2 Field Agent — cancelled cheque → manual review");
  const f5 = await mkAgent();
  r = await faVerify(f5, { ...bank1, accountHolder: "Kiran Rao" }, bav({ name_at_bank: "KIRAN RAO S", name_match_score: "91.00", name_match_result: "GOOD_PARTIAL_MATCH" }));
  k = await f5.kycOf();
  check("P2.1", "partial match → not verified, PENDING review", r.data?.data?.success === false && k.verification.bank.status === "PENDING" && k.bank.nameCheck?.result === "INCONCLUSIVE");
  let g = await call(FA, f5.token);
  check("P2.2", "Field Agent KYC API: holderStatus REVIEW_REQUIRED, review required, no bank name / URL / account number", g.status === 200 && g.data?.data?.bank?.holderStatus === "REVIEW_REQUIRED" && g.data?.data?.bank?.holderReviewRequired === true && g.data?.data?.bank?.verifiedHolderName === null && !JSON.stringify(g.data).includes("KIRAN RAO S") && !JSON.stringify(g.data).includes("222233334444") && noUrl(g.data), g.data?.data?.bank);
  r = await call(`${FA}/documents/cancelledCheque`, f5.token, { method: "POST", form: fileForm("application/pdf") });
  check("P2.3", "cheque must be an image (PDF refused → 400)", r.status === 400, { status: r.status, msg: r.data?.message });
  const o0 = await mkOwner();
  r = await call(`${FA}/documents/cancelledCheque`, o0.token, { method: "POST", form: fileForm("image/jpeg") });
  check("P2.4", "an Owner token cannot use the Field Agent upload route → 403", r.status === 403, { status: r.status });
  r = await call(`${FA}/documents/cancelledCheque`, f5.token, { method: "POST", form: fileForm("image/jpeg") });
  k = await f5.kycOf();
  const chq = k.documents?.cancelledCheque ? await KYCDocument.findById(k.documents.cancelledCheque).lean() : null;
  check("P2.5", "Field Agent uploads the cheque → stored on THEIR central KYC record, private, CANCELLED_CHEQUE", r.status === 200 && chq && String(chq.kycId) === String(k._id) && String(chq.ownerId) === String(f5.user._id) && chq.documentType === "CANCELLED_CHEQUE" && chq.originalUrl === null && chq.storage?.deliveryType === "authenticated", { status: r.status, msg: r.data?.message, chq: chq && { t: chq.documentType, d: chq.storage?.deliveryType } });
  g = await call(FA, f5.token);
  check("P2.6", "Field Agent KYC API lists the cheque as uploaded (no URL)", g.data?.data?.documents?.cancelledCheque?.uploaded === true && noUrl(g.data?.data?.documents));
  const baseF5 = `/api/admin/kyc/${k._id}`;
  bankAnswer = bav({ name_at_bank: "KIRAN RAO S", name_match_score: "91.00", name_match_result: "GOOD_PARTIAL_MATCH" });
  r = await call(`${baseF5}/verify-bank`, stateOther.token, { method: "PATCH", body: { accountNumber: "222233334444", ifsc: "HDFC0000123", holderNameOnEvidence: "KIRAN RAO S", holderNameException: "NAME_VARIATION", evidenceDocumentIds: [k.documents.cancelledCheque], reason } });
  check("P2.7", "STATE admin cannot review a Field Agent's bank (Field Agent scope is INDIA-only) → 403", r.status === 403, { status: r.status });
  r = await call(`${baseF5}/verify-bank`, T, { method: "PATCH", body: { accountNumber: "222233334444", ifsc: "HDFC0000123", holderNameOnEvidence: "KIRAN RAO S", holderNameException: "NAME_VARIATION", evidenceDocumentIds: [k.documents.cancelledCheque], reason } });
  k = await f5.kycOf();
  check("P2.8", "INDIA admin manual review with the Field Agent's cheque as evidence → VERIFIED (MANUAL_EXCEPTION, evidence = the cheque)", r.status === 200 && k.verification.bank.verified === true && k.bank.verifiedHolder?.source === "MANUAL_EXCEPTION" && String(k.bank.verifiedHolder?.evidenceDocumentIds?.[0]) === String(k.documents.cancelledCheque), { status: r.status, msg: r.data?.message, vh: k.bank.verifiedHolder });
  g = await call(FA, f5.token);
  check("P2.9", "Field Agent KYC API now shows VERIFIED with the verified payout name", g.data?.data?.bank?.holderStatus === "VERIFIED" && g.data?.data?.bank?.verifiedHolderName === "KIRAN RAO S");

  section("P3 Field Agent — NO_MATCH, wallet reasons, withdrawal snapshot");
  const f6 = await mkAgent();
  r = await faVerify(f6, { ...bank1, accountNumber: "303030304040" }, bav({ name_at_bank: "OTHER PERSON", name_match_score: "8.00", name_match_result: "NO_MATCH" }));
  k = await f6.kycOf();
  g = await call(FA, f6.token);
  check("P3.1", "NO_MATCH → FAILED; app status MISMATCH without revealing the bank's name", k.verification.bank.status === "FAILED" && g.data?.data?.bank?.holderStatus === "MISMATCH" && !JSON.stringify(g.data).includes("OTHER PERSON"), g.data?.data?.bank);
  await makeOtherComponentsVerified({ _id: k._id });
  await KYC.updateOne({ _id: k._id }, { $set: { status: "VERIFIED", expiresAt: new Date(Date.now() + 300 * 864e5) } });
  let w = await call("/api/field-agent/payouts/wallet", f6.token);
  check("P3.2", "wallet: payoutKyc.eligible false with central reasons; no bank snapshot", w.status === 200 && w.data?.data?.payoutKyc?.eligible === false && w.data?.data?.payoutKyc?.reasons?.some((x) => x.code === "BANK_HOLDER_NOT_VERIFIED") && w.data?.data?.bankAccountSnapshot === null, { status: w.status, d: w.data?.data?.payoutKyc });
  r = await call("/api/field-agent/payouts/withdraw", f6.token, { method: "POST", body: { amountInPaise: 60000, idempotencyKey: key() } });
  check("P3.3", "withdrawal refused (PAYOUT_KYC_INELIGIBLE)", r.status === 403 && r.data?.code === "PAYOUT_KYC_INELIGIBLE", { status: r.status, code: r.data?.code });
  // f5 was verified by manual review in P2 — make it fully payout-ready.
  const k5 = await f5.kycOf();
  await makeOtherComponentsVerified({ _id: k5._id });
  await KYC.updateOne({ _id: k5._id }, { $set: { status: "VERIFIED", expiresAt: new Date(Date.now() + 300 * 864e5) } });
  w = await call("/api/field-agent/payouts/wallet", f5.token);
  check("P3.4", "eligible agent: wallet payoutKyc.eligible true; snapshot name = verified holder, not the submitted name", w.data?.data?.payoutKyc?.eligible === true && w.data?.data?.bankAccountSnapshot?.accountHolder === "KIRAN RAO S", w.data?.data);
  check("P3.5", "₹500 central minimum served unchanged", w.data?.data?.minimumPayout === 50000, w.data?.data?.minimumPayout);
  r = await call("/api/field-agent/payouts/withdraw", f5.token, { method: "POST", body: { amountInPaise: 60000, idempotencyKey: key() } });
  const fp = await FieldAgentPayoutRequest.findOne({ fieldAgentRef: f5.agent._id }).sort({ createdAt: -1 }).lean();
  check("P3.6", "withdrawal snapshot carries the verified holder name (KIRAN RAO S), never the submitted one", r.status === 201 && fp?.bankSnapshot?.accountHolder === "KIRAN RAO S", { status: r.status, msg: r.data?.message, snap: fp?.bankSnapshot });

  section("P4 Owner — resubmission, safe API fields, reasons");
  providerOff();
  const o1 = await mkOwner();
  const obank = { accountHolder: "Asha Nair", accountNumber: "414141415252", ifsc: "SBIN0000141", bankName: "SBI" };
  await call("/api/salon/kyc/bank", o1.token, { method: "POST", body: obank });
  await call("/api/salon/kyc/documents/cancelledCheque", o1.token, { method: "POST", form: fileForm("image/jpeg") });
  let ko = await o1.kycOf();
  r = await call(`/api/admin/kyc/${ko._id}/verify-bank`, T, { method: "PATCH", body: { accountNumber: obank.accountNumber, ifsc: obank.ifsc, holderNameOnEvidence: "Asha Nair", evidenceDocumentIds: [ko.documents.cancelledCheque], reason } });
  await call(`/api/admin/kyc/${ko._id}/reject`, T, { method: "PATCH", body: { reason: "Other documents unclear — please resubmit" } });
  ko = await o1.kycOf();
  check("P4.0", "setup: bank verified by manual review, then KYC rejected (owner may edit again)", ko.verification.bank.verified === true && ko.status === "REJECTED", { v: ko.verification.bank.verified, s: ko.status });
  r = await call("/api/salon/kyc/bank", o1.token, { method: "POST", body: obank });
  ko = await o1.kycOf();
  check("P4.1", "owner re-submits the SAME account → bank verification + verified holder kept", r.status === 200 && ko.verification.bank.verified === true && ko.bank.verifiedHolder?.name === "Asha Nair", { status: r.status, msg: r.data?.message });
  r = await call("/api/salon/kyc/bank", o1.token, { method: "POST", body: { ...obank, accountNumber: "414141419999" } });
  ko = await o1.kycOf();
  check("P4.2", "owner changes the account → bank verification, verified holder, name check cleared", r.status === 200 && ko.verification.bank.verified === false && !ko.bank.verifiedHolder?.name && (ko.bank.nameCheck?.result ?? "NOT_CHECKED") === "NOT_CHECKED", { v: ko.verification.bank.verified, vh: ko.bank.verifiedHolder?.name });

  providerOn();
  const o2 = await mkOwner();
  bankAnswer = bav({ name_at_bank: "PRIYA MENON K", name_match_score: "70.00", name_match_result: "MODERATE_PARTIAL_MATCH" });
  r = await call("/api/salon/kyc/verify/bank", o2.token, { method: "POST", body: { accountHolder: "Priya Menon", accountNumber: "616161617272", ifsc: "ICIC0000616", bankName: "ICICI" } });
  g = await call("/api/salon/kyc", o2.token);
  const ob = g.data?.data?.bank;
  check("P4.3", "Owner API: inconclusive → holderStatus REVIEW_REQUIRED, holderReviewRequired true, nameCheckResult INCONCLUSIVE", g.status === 200 && ob?.holderStatus === "REVIEW_REQUIRED" && ob?.holderReviewRequired === true && ob?.nameCheckResult === "INCONCLUSIVE" && ob?.verifiedHolderName === null, ob);
  check("P4.4", "Owner API never exposes the bank's name, the account number, the encrypted value or a URL", !JSON.stringify(g.data).includes("PRIYA MENON K") && !JSON.stringify(g.data).includes("616161617272") && !/encryptedAccount|nameAtBank/.test(JSON.stringify(g.data)) && noUrl(g.data));
  check("P4.5", "inconclusive response tells the owner to send a cancelled cheque (the app routes to the cheque upload from holderReviewRequired)", r.data?.data?.success === false && /cancelled cheque/i.test(r.data?.data?.remarks ?? ""), r.data?.data?.remarks);
  r = await call("/api/salon/kyc/documents/cancelledCheque", o2.token, { method: "POST", form: fileForm("image/jpeg") });
  g = await call("/api/salon/kyc", o2.token);
  check("P4.6", "owner can upload the cheque in this state (PARTIALLY_VERIFIED / PENDING review)", r.status === 200 && g.data?.data?.documents?.cancelledCheque?.uploaded === true, { status: r.status, msg: r.data?.message });

  // Legacy owner (bank verified, no verified holder) — wallet reasons.
  const o3 = await mkOwner();
  await call("/api/salon/kyc/bank", o3.token, { method: "POST", body: { accountHolder: "Legacy Owner", accountNumber: "818181819292", ifsc: "UTIB0000818", bankName: "Axis" } });
  const k3 = await o3.kycOf();
  await makeOtherComponentsVerified({ _id: k3._id });
  await KYC.updateOne({ _id: k3._id }, { $set: { status: "VERIFIED", expiresAt: new Date(Date.now() + 300 * 864e5), "bank.pennyDropStatus": "SUCCESS", "verification.bank": comp } });
  w = await call("/api/payouts/wallet", o3.token);
  check("P4.7", "legacy owner wallet: not eligible, reason BANK_HOLDER_NOT_VERIFIED; ₹500 minimum unchanged", w.status === 200 && w.data?.data?.payoutKyc?.eligible === false && w.data?.data?.payoutKyc?.reasons?.some((x) => x.code === "BANK_HOLDER_NOT_VERIFIED") && w.data?.data?.minimumPayoutInPaise === 50000, w.data?.data?.payoutKyc);
  g = await call("/api/salon/kyc", o3.token);
  check("P4.8", "legacy owner API: holderStatus REVIEW_REQUIRED (bank verified but no verified payout name)", g.data?.data?.bank?.holderStatus === "REVIEW_REQUIRED", g.data?.data?.bank);

  section("P5 Admin — payout snapshot, holder status, legacy filter, scope");
  // Owner o4: verified holder differs from submitted name, then a salon withdrawal.
  const o4 = await mkOwner();
  bankAnswer = MATCH("RAHUL VERMA");
  await call("/api/salon/kyc/verify/bank", o4.token, { method: "POST", body: { accountHolder: "Rahul Verma", accountNumber: "727272728383", ifsc: "HDFC0000727", bankName: "HDFC" } });
  const k4 = await o4.kycOf();
  await makeOtherComponentsVerified({ _id: k4._id });
  await KYC.updateOne({ _id: k4._id }, { $set: { status: "VERIFIED", expiresAt: new Date(Date.now() + 300 * 864e5) } });
  await fund(o4.salon._id, 200000);
  r = await call("/api/payouts/withdraw", o4.token, { method: "POST", body: { amountInPaise: 60000 } });
  const pr = await PayoutRequest.findOne({ salonId: o4.salon._id }).sort({ createdAt: -1 }).lean();
  const det = await call(`/api/payouts/admin/detail/${pr?._id}`, T);
  check("P5.1", "admin payout detail returns the request's snapshot: beneficiary = verified holder (RAHUL VERMA)", det.status === 200 && det.data?.data?.bankSnapshot?.accountHolder === "RAHUL VERMA" && det.data?.data?.kyc?.bank?.beneficiaryName === "RAHUL VERMA", { status: det.status, snap: det.data?.data?.bankSnapshot });
  check("P5.2", "…the submitted name is shown separately; no account number / encrypted value", det.data?.data?.kyc?.bank?.accountHolder === "Rahul Verma" && !JSON.stringify(det.data).includes("727272728383") && !/encryptedAccount/.test(JSON.stringify(det.data)));
  const detD = await call(`/api/payouts/admin/detail/${pr?._id}`, districtA_admin.token);
  check("P5.3", "payout detail role rule unchanged (DISTRICT admin → 403)", detD.status === 403, { status: detD.status });
  let list = await call("/api/admin/kyc?status=ALL&bankHolder=MISSING&limit=100", T);
  const ids = (list.data?.data || []).map((x) => String(x.id));
  check("P5.4", "legacy filter lists the legacy record (o3) and not records with a verified holder (o4) or no bank verification (o2)", list.status === 200 && ids.includes(String(k3._id)) && !ids.includes(String(k4._id)) && !ids.includes(String((await o2.kycOf())._id)), { status: list.status, n: ids.length });
  const sum = await call("/api/admin/kyc/summary", T);
  check("P5.5", "summary counts legacy records (bankHolderMissing ≥ 1)", sum.status === 200 && (sum.data?.data?.bankHolderMissing ?? 0) >= 1, sum.data?.data);
  const sumOther = await call("/api/admin/kyc/summary", stateOther.token);
  const listOther = await call("/api/admin/kyc?status=ALL&bankHolder=MISSING&limit=100", stateOther.token);
  check("P5.6", "territory unchanged: another state's admin sees 0 legacy records and none listed", (sumOther.data?.data?.bankHolderMissing ?? 0) === 0 && !(listOther.data?.data || []).some((x) => String(x.id) === String(k3._id)), { sum: sumOther.data?.data?.bankHolderMissing, n: (listOther.data?.data || []).length });
  const listD = await call("/api/admin/kyc?status=ALL&bankHolder=MISSING&limit=100", districtA_admin.token);
  check("P5.7", "same-district admin can see the legacy record (view scope unchanged)", (listD.data?.data || []).some((x) => String(x.id) === String(k3._id)), { status: listD.status });
  list = await call("/api/admin/kyc?status=ALL&limit=100", T);
  const row3 = (list.data?.data || []).find((x) => String(x.id) === String(k3._id));
  const row4 = (list.data?.data || []).find((x) => String(x.id) === String(k4._id));
  check("P5.8", "list rows carry bankHolderStatus (legacy REVIEW_REQUIRED, verified VERIFIED)", row3?.bankHolderStatus === "REVIEW_REQUIRED" && row4?.bankHolderStatus === "VERIFIED", { r3: row3?.bankHolderStatus, r4: row4?.bankHolderStatus });
  const d3 = await call(`/api/admin/kyc/${k3._id}`, T);
  const d4 = await call(`/api/admin/kyc/${k4._id}`, T);
  check("P5.9", "detail: holderPayoutReady false for the legacy record even though the bank check is verified; true for o4", d3.data?.data?.bank?.holderPayoutReady === false && d3.data?.data?.verification?.bank?.verified === true && d4.data?.data?.bank?.holderPayoutReady === true, { d3: d3.data?.data?.bank?.holderPayoutReady, d4: d4.data?.data?.bank?.holderPayoutReady });
  await KYC.updateOne({ _id: k3._id }, { $set: { status: "PARTIALLY_VERIFIED" } });
  r = await call(`/api/admin/kyc/${k3._id}/approve`, T, { method: "PATCH", body: { notes: "ztest" } });
  check("P5.10", "five checks verified but no payout name → approval still refused (409 KYC_COMPONENTS_INCOMPLETE)", r.status === 409 && JSON.stringify(r.data).includes("BANK_HOLDER_NOT_VERIFIED"), { status: r.status, code: r.data?.code });

  section("P6 bank-change policy — approved Salon Owners and Field Agents");
  providerOn();
  const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
  const { resolveDispatchDestinationForEntity } = await import("../modules/payout/services/payoutKycResolver.service.js");
  const { resolveDestination: faResolveDestination } = await import("../modules/fieldAgent/services/fieldAgentAutoPayout.service.js");
  const { PAYOUT_ENTITY_TYPE: PET } = await import("../modules/payout/constants/genericPayoutRequest.constants.js");
  const approveKycFully = async (id) => {
    await makeOtherComponentsVerified({ _id: id });
    await KYC.updateOne({ _id: id }, { $set: { status: "VERIFIED", approvedAt: new Date(), expiresAt: new Date(Date.now() + 300 * 864e5) } });
  };
  const ownerElig = (o) => checkPayoutEligibilityForUser({ ownerUserId: o.owner._id, applicantType: "OWNER" });
  const ownerVerify = (o, body, answer) => { bankAnswer = answer; return call("/api/salon/kyc/verify/bank", o.token, { method: "POST", body }); };
  const verifiedOwner = async (name, acct, withCheque = false) => {
    const o = await mkOwner();
    if (withCheque) await call("/api/salon/kyc/documents/cancelledCheque", o.token, { method: "POST", form: fileForm("image/jpeg") });
    const bank = { accountHolder: name, accountNumber: acct, ifsc: "HDFC0000111", bankName: "HDFC" };
    await ownerVerify(o, bank, MATCH(name.toUpperCase()));
    await approveKycFully((await o.kycOf())._id);
    return { o, bank };
  };

  // ── Owner: immediate invalidation, automatic re-activation, old request ──
  const { o: o7, bank: bankA } = await verifiedOwner("Vikram Joshi", "111122223333", true);
  await fund(o7.salon._id, 300000);
  r = await call("/api/payouts/withdraw", o7.token, { method: "POST", body: { amountInPaise: 60000 } });
  const prOld = await PayoutRequest.findOne({ salonId: o7.salon._id }).sort({ createdAt: -1 }).lean();
  const chequeA = (await o7.kycOf()).documents.cancelledCheque;
  check("P6.0", "setup: VERIFIED owner eligible on bank A with a pending withdrawal snapshotted on A", r.status === 200 && (await ownerElig(o7)).eligible === true && prOld?.bankSnapshot?.maskedAccount?.endsWith("3333") && prOld?.bankSnapshot?.accountHolder === "VIKRAM JOSHI", { status: r.status, snap: prOld?.bankSnapshot });
  let release; bankHold = new Promise((res) => { release = res; });
  bankAnswer = MATCH("VIKRAM JOSHI");
  const bankB = { ...bankA, accountNumber: "444455556666", ifsc: "ICIC0000444" };
  const pendingChange = call("/api/salon/kyc/verify/bank", o7.token, { method: "POST", body: bankB });
  let mid = null;
  for (let i = 0; i < 80; i++) { mid = await o7.kycOf(); if (mid?.bank?.maskedAccount?.endsWith("6666")) break; await sleep(100); }
  const eMid = await ownerElig(o7);
  check("P6.1", "VERIFIED owner changes bank → old bank blocked BEFORE Cashfree answers (new details stored; verification, holder, name check cleared)", mid?.bank?.maskedAccount?.endsWith("6666") && mid.verification.bank.verified === false && !mid.bank.verifiedHolder?.name && (mid.bank.nameCheck?.result ?? "NOT_CHECKED") === "NOT_CHECKED" && eMid.eligible === false, { masked: mid?.bank?.maskedAccount, v: mid?.verification?.bank?.verified, codes: eMid.reasons.map((x) => x.code) });
  check("P6.1b", "…and while Cashfree is still pending, the old pending request cannot be dispatched", (await resolveDispatchDestinationForEntity({ entityType: PET.SALON, entityId: o7.salon._id, bankSnapshot: prOld.bankSnapshot })) === null);
  const startLog = await VerificationLog.findOne({ kycId: mid._id, action: "BANK_SUBMITTED", "metadata.bankChangeStarted": true }).sort({ _id: -1 }).lean();
  check("P6.1c", "audit: the bank change is logged (flags only, no account number) before the provider result", !!startLog && startLog.metadata?.accountChanged === true && startLog.metadata?.previousAccountReplaced === true && /previous bank is no longer eligible/.test(startLog.remarks ?? "") && !JSON.stringify(startLog).includes("444455556666"), startLog?.metadata);
  bankHold = null; release();
  r = await pendingChange;
  let k7 = await o7.kycOf();
  check("P6.3", "DIRECT_MATCH + holder checks on the new bank → eligible automatically, no admin step; KYC stays VERIFIED; holder bound to the new account", r.data?.data?.success === true && k7.status === "VERIFIED" && (await ownerElig(o7)).eligible === true && k7.bank.verifiedHolder?.maskedAccount?.endsWith("6666") && k7.bank.verifiedHolder?.source === "PROVIDER_NAME_MATCH", { d: r.data?.data, st: k7.status });
  const chA = await KYCDocument.findById(chequeA).lean();
  check("P6.E1", "the cheque for the old account is retired (REJECTED + reason), logged, not deleted", chA?.status === "REJECTED" && /previous account/.test(chA?.rejectedReason ?? "") && !!(await VerificationLog.findOne({ kycId: k7._id, action: "DOCUMENT_REJECTED", field: "cancelledCheque", "metadata.bankAccountChanged": true }).lean()), { st: chA?.status });
  r = await call(`/api/admin/kyc/${k7._id}/verify-bank`, T, { method: "PATCH", body: { accountNumber: bankB.accountNumber, ifsc: bankB.ifsc, holderNameOnEvidence: "VIKRAM JOSHI", evidenceDocumentIds: [chequeA], reason } });
  check("P6.E2", "the old cheque can no longer be cited as evidence for the new bank → 400", r.status === 400, { status: r.status, msg: r.data?.message });
  r = await call(`/api/payouts/admin/approve/${prOld._id}`, T, { method: "PATCH", body: { utr: "ZTESTUTROLD", adminNote: "ztest" } });
  let prOldAfter = await PayoutRequest.findById(prOld._id).lean();
  check("P6.9", "old pending salon request (snapshot on bank A) → admin approve 409 PAYOUT_BANK_CHANGED; stays REQUESTED, not PAID", r.status === 409 && r.data?.code === "PAYOUT_BANK_CHANGED" && prOldAfter.status === "REQUESTED" && !prOldAfter.utr, { status: r.status, code: r.data?.code, st: prOldAfter.status });
  check("P6.12a", "automatic salon / generic dispatch with the old snapshot → no destination (nothing can be sent)", (await resolveDispatchDestinationForEntity({ entityType: PET.SALON, entityId: o7.salon._id, bankSnapshot: prOld.bankSnapshot })) === null);
  r = await call(`/api/payouts/admin/reject/${prOld._id}`, T, { method: "PATCH", body: { reason: "Bank account changed after this request", adminNote: "ztest" } });
  prOldAfter = await PayoutRequest.findById(prOld._id).lean();
  check("P6.9b", "the admin can still reject the old request (existing path releases the held funds)", r.status === 200 && prOldAfter.status === "REJECTED", { status: r.status, msg: r.data?.message });
  r = await call("/api/payouts/withdraw", o7.token, { method: "POST", body: { amountInPaise: 60000 } });
  const prNew = await PayoutRequest.findOne({ salonId: o7.salon._id }).sort({ createdAt: -1 }).lean();
  const ap = await call(`/api/payouts/admin/approve/${prNew?._id}`, T, { method: "PATCH", body: { utr: "ZTESTUTRNEW", adminNote: "ztest" } });
  check("P6.13a", "new withdrawal snapshots the NEW verified bank and admin approval succeeds", r.status === 200 && prNew?.bankSnapshot?.maskedAccount?.endsWith("6666") && ap.status === 200, { w: r.status, snap: prNew?.bankSnapshot, ap: ap.status, msg: ap.data?.message });

  // ── Owner: every failure keeps payouts blocked ──
  const failCases = [
    ["P6.4", "NO_MATCH", bav({ name_at_bank: "OTHER PERSON", name_match_score: "10.00", name_match_result: "NO_MATCH" }), false],
    ["P6.5", "partial / inconclusive", bav({ name_at_bank: "RAHUL K", name_match_score: "90.00", name_match_result: "GOOD_PARTIAL_MATCH" }), false],
    ["P6.6", "invalid bank details", bav({ account_status: "INVALID", account_status_code: "INVALID_ACCOUNT_FAIL", name_at_bank: null, name_match_score: null, name_match_result: null }), false],
    ["P6.7", "Cashfree timeout / technical error", null, true],
  ];
  let n = 0;
  for (const [id, label, answer, throwIt] of failCases) {
    const { o, bank } = await verifiedOwner("Rahul Kapoor", `90909090${(1000 + n++).toString()}`);
    bankThrow = throwIt;
    r = await ownerVerify(o, { ...bank, accountNumber: `80808080${(2000 + n).toString()}` }, answer);
    bankThrow = false;
    const k = await o.kycOf();
    const e = await ownerElig(o);
    check(id, `${label} on the new bank → payout stays blocked (not verified, no holder)`, r.data?.data?.success === false && k.verification.bank.verified === false && !k.bank.verifiedHolder?.name && e.eligible === false, { status: r.status, st: k.verification.bank.status, codes: e.reasons.map((x) => x.code) });
  }
  // ── Same details re-sent: nothing changes ──
  const { o: o8, bank: bank8 } = await verifiedOwner("Sana Ali", "121234345656", true);
  const k8Before = await o8.kycOf();
  const changeLogsBefore = await VerificationLog.countDocuments({ kycId: k8Before._id, "metadata.bankChangeStarted": true });
  r = await ownerVerify(o8, bank8, MATCH("SANA ALI"));
  const k8 = await o8.kycOf();
  const ch8 = await KYCDocument.findById(k8.documents.cancelledCheque).lean();
  check("P6.8", "same bank details re-sent → verification preserved, no bank-change write, cheque untouched", r.data?.data?.success === true && (await ownerElig(o8)).eligible === true && k8.bank.verifiedHolder?.name === "SANA ALI" && (await VerificationLog.countDocuments({ kycId: k8._id, "metadata.bankChangeStarted": true })) === changeLogsBefore && ch8.status !== "REJECTED" && String(k8Before.documents.cancelledCheque) === String(k8.documents.cancelledCheque), { st: ch8?.status });

  // ── Field Agent: same policy ──
  const fa9 = await mkAgent();
  const faA = { accountHolder: "Neha Singh", accountNumber: "313131313232", ifsc: "SBIN0000313", bankName: "SBI" };
  await faVerify(fa9, faA, MATCH("NEHA SINGH"));
  await approveKycFully((await fa9.kycOf())._id);
  r = await call("/api/field-agent/payouts/withdraw", fa9.token, { method: "POST", body: { amountInPaise: 60000, idempotencyKey: key() } });
  const fpOld = await FieldAgentPayoutRequest.findOne({ fieldAgentRef: fa9.agent._id }).sort({ createdAt: -1 }).lean();
  check("P6.F0", "setup: VERIFIED Field Agent with a pending withdrawal snapshotted on bank A", r.status === 201 && fpOld?.bankSnapshot?.accountHolder === "NEHA SINGH", { status: r.status, msg: r.data?.message });
  bankHold = new Promise((res) => { release = res; });
  const faB = { ...faA, accountNumber: "727272727373", ifsc: "UTIB0000727" };
  const faPending = faVerify(fa9, faB, MATCH("NEHA SINGH"));
  let fmid = null;
  for (let i = 0; i < 80; i++) { fmid = await fa9.kycOf(); if (fmid?.bank?.maskedAccount?.endsWith("7373")) break; await sleep(100); }
  const fe = await checkPayoutEligibilityForUser({ ownerUserId: fa9.user._id, applicantType: "FIELD_AGENT" });
  check("P6.2", "VERIFIED Field Agent changes bank → old bank blocked BEFORE Cashfree answers", fmid?.bank?.maskedAccount?.endsWith("7373") && fmid.verification.bank.verified === false && !fmid.bank.verifiedHolder?.name && fe.eligible === false, { masked: fmid?.bank?.maskedAccount });
  bankHold = null; release();
  r = await faPending;
  check("P6.3b", "Field Agent DIRECT_MATCH → eligible automatically, no admin step", r.data?.data?.success === true && (await checkPayoutEligibilityForUser({ ownerUserId: fa9.user._id, applicantType: "FIELD_AGENT" })).eligible === true);
  const FADMIN = "/api/admin/field-agent/payouts";
  r = await call(`${FADMIN}/${fpOld._id}/approve`, T, { method: "PATCH" });
  let fpAfter = await FieldAgentPayoutRequest.findById(fpOld._id).lean();
  check("P6.10", "old pending Field Agent request → approve 409 PAYOUT_BANK_CHANGED; stays REQUESTED (MANUAL fallback never reached)", r.status === 409 && r.data?.code === "PAYOUT_BANK_CHANGED" && fpAfter.status === "REQUESTED" && fpAfter.payoutProvider !== "CASHFREE", { status: r.status, code: r.data?.code, st: fpAfter.status, prov: fpAfter.payoutProvider });
  check("P6.11", "Field Agent auto/MANUAL destination for the old snapshot → none (resolveDestination null)", (await faResolveDestination(fpOld)) === null);
  await FieldAgentPayoutRequest.updateOne({ _id: fpOld._id }, { $set: { status: "FAILED", payoutProvider: "MANUAL", fundsReleased: false } });
  r = await call(`${FADMIN}/${fpOld._id}/retry`, T, { method: "PATCH" });
  fpAfter = await FieldAgentPayoutRequest.findById(fpOld._id).lean();
  check("P6.10b", "retry of an old FAILED manual request → 409 PAYOUT_BANK_CHANGED; stays FAILED", r.status === 409 && r.data?.code === "PAYOUT_BANK_CHANGED" && fpAfter.status === "FAILED", { status: r.status, code: r.data?.code, st: fpAfter.status });
  await FieldAgentPayoutRequest.updateOne({ _id: fpOld._id }, { $set: { isOpen: false } });
  r = await call("/api/field-agent/payouts/withdraw", fa9.token, { method: "POST", body: { amountInPaise: 60000, idempotencyKey: key() } });
  const fpNew = await FieldAgentPayoutRequest.findOne({ fieldAgentRef: fa9.agent._id }).sort({ createdAt: -1 }).lean();
  const fap = await call(`${FADMIN}/${fpNew?._id}/approve`, T, { method: "PATCH" });
  check("P6.13b", "new Field Agent withdrawal snapshots the NEW bank and approval succeeds", r.status === 201 && fpNew?.bankSnapshot?.maskedAccount?.endsWith("7373") && fap.status === 200, { w: r.status, msg: r.data?.message, ap: fap.status, apMsg: fap.data?.message });
  check("P6.14", "₹500 central minimum still served", (await call("/api/field-agent/payouts/wallet", fa9.token)).data?.data?.minimumPayout === 50000);

  section("M1/M2 manual payout after a bank change — success refused, admin warned");
  const noSecret = (obj, acct) => !JSON.stringify(obj).includes("encryptedAccount") && !JSON.stringify(obj).includes(acct);
  // M2 salon — the admin detail compares the request snapshot with the current verified bank
  await fund(o8.salon._id, 300000);
  r = await call("/api/payouts/withdraw", o8.token, { method: "POST", body: { amountInPaise: 60000 } });
  const pr8 = await PayoutRequest.findOne({ salonId: o8.salon._id }).sort({ createdAt: -1 }).lean();
  let d = await call(`/api/payouts/admin/detail/${pr8?._id}`, T);
  check("M2.1", "salon detail: bank unchanged → bankCheck says the snapshot matches (no warning), no account secret in the response", r.status === 200 && d.status === 200 && d.data?.data?.bankCheck?.snapshotMatchesVerifiedBank === true && d.data?.data?.bankCheck?.bankChangedSinceRequest === false && noSecret(d.data, bank8.accountNumber), { w: r.status, d: d.status, bc: d.data?.data?.bankCheck });
  await ownerVerify(o8, { ...bank8, accountNumber: "565678781212", ifsc: "ICIC0000565" }, MATCH("SANA ALI"));
  d = await call(`/api/payouts/admin/detail/${pr8?._id}`, T);
  check("M2.2", "salon detail: bank changed (new bank verified by DIRECT_MATCH) → bankChangedSinceRequest true, no account secret", d.status === 200 && d.data?.data?.bankCheck?.bankChangedSinceRequest === true && d.data?.data?.bankCheck?.snapshotMatchesVerifiedBank === false && noSecret(d.data, "565678781212"), { d: d.status, bc: d.data?.data?.bankCheck });
  d = await call(`/api/payouts/admin/detail/${prNew?._id}`, T);
  check("M2.3", "salon detail: a finished (PAID) payout carries no bank warning (bankCheck null)", d.status === 200 && d.data?.data?.bankCheck === null, { bc: d.data?.data?.bankCheck });

  // M1 / M2 Field Agent — PROCESSING (MANUAL) payout, bank changed before the admin records the transfer
  const fa10 = await mkAgent();
  const fa10A = { accountHolder: "Arjun Mehta", accountNumber: "414141414242", ifsc: "SBIN0000414", bankName: "SBI" };
  await faVerify(fa10, fa10A, MATCH("ARJUN MEHTA"));
  await approveKycFully((await fa10.kycOf())._id);
  r = await call("/api/field-agent/payouts/withdraw", fa10.token, { method: "POST", body: { amountInPaise: 60000, idempotencyKey: key() } });
  const fp10 = await FieldAgentPayoutRequest.findOne({ fieldAgentRef: fa10.agent._id }).sort({ createdAt: -1 }).lean();
  const ap10 = await call(`${FADMIN}/${fp10?._id}/approve`, T, { method: "PATCH" });
  let fp10Now = await FieldAgentPayoutRequest.findById(fp10?._id).lean();
  d = await call(`${FADMIN}/${fp10?._id}`, T);
  check("M2.4", "FA detail: PROCESSING (MANUAL) payout on the unchanged bank → no warning, no account secret", r.status === 201 && ap10.status === 200 && fp10Now?.status === "PROCESSING" && fp10Now?.payoutProvider === "MANUAL" && d.status === 200 && d.data?.data?.payout?.bankCheck?.bankChangedSinceRequest === false && noSecret(d.data, fa10A.accountNumber), { w: r.status, ap: ap10.status, st: fp10Now?.status, prov: fp10Now?.payoutProvider, bc: d.data?.data?.payout?.bankCheck });
  r = await faVerify(fa10, { ...fa10A, accountNumber: "858585858686", ifsc: "UTIB0000858" }, MATCH("ARJUN MEHTA"));
  check("M1.0", "setup: the agent's new bank is verified by DIRECT_MATCH (eligible automatically, no admin step)", r.data?.data?.success === true && (await checkPayoutEligibilityForUser({ ownerUserId: fa10.user._id, applicantType: "FIELD_AGENT" })).eligible === true);
  d = await call(`${FADMIN}/${fp10?._id}`, T);
  check("M2.5", "FA detail: bank changed since request → bankChangedSinceRequest true, no account secret", d.status === 200 && d.data?.data?.payout?.bankCheck?.bankChangedSinceRequest === true && noSecret(d.data, "858585858686"), { bc: d.data?.data?.payout?.bankCheck });
  const wal10Before = (await call("/api/field-agent/payouts/wallet", fa10.token)).data?.data;
  const fp10Before = await FieldAgentPayoutRequest.findById(fp10._id).lean();
  r = await call(`${FADMIN}/${fp10._id}/manual-result`, T, { method: "PATCH", body: { success: true, utr: "ZTESTUTRM1OLD" } });
  fp10Now = await FieldAgentPayoutRequest.findById(fp10._id).lean();
  const wal10After = (await call("/api/field-agent/payouts/wallet", fa10.token)).data?.data;
  check("M1.1", "manual SUCCESS for the old-bank snapshot → 409 PAYOUT_BANK_CHANGED", r.status === 409 && r.data?.code === "PAYOUT_BANK_CHANGED", { status: r.status, code: r.data?.code, msg: r.data?.message });
  check("M1.2", "…nothing recorded: still PROCESSING, no UTR, no paidAt, funds flag unchanged", fp10Now.status === "PROCESSING" && !fp10Now.utr && !fp10Now.paidAt && fp10Now.fundsReleased === fp10Before.fundsReleased && String(fp10Now.updatedAt) === String(fp10Before.updatedAt), { st: fp10Now.status, utr: fp10Now.utr });
  check("M1.3", "…wallet unchanged (held funds neither paid out nor released)", !!wal10Before && JSON.stringify(wal10Before) === JSON.stringify(wal10After), { before: wal10Before, after: wal10After });
  r = await call(`${FADMIN}/${fp10._id}/manual-result`, T, { method: "PATCH", body: { success: false, failureReason: "Bank account changed after this request" } });
  fp10Now = await FieldAgentPayoutRequest.findById(fp10._id).lean();
  check("M1.4", "manual FAILURE is still recorded as before (existing failure handling preserved)", r.status === 200 && fp10Now.status === "FAILED" && /Bank account changed/.test(fp10Now.failureReason ?? ""), { status: r.status, st: fp10Now.status, msg: r.data?.message });

  // M1 — new bank not verified (NO_MATCH): the old snapshot still cannot be marked PAID
  const fa11 = await mkAgent();
  const fa11A = { accountHolder: "Kavya Rao", accountNumber: "616161616262", ifsc: "SBIN0000616", bankName: "SBI" };
  await faVerify(fa11, fa11A, MATCH("KAVYA RAO"));
  await approveKycFully((await fa11.kycOf())._id);
  await call("/api/field-agent/payouts/withdraw", fa11.token, { method: "POST", body: { amountInPaise: 60000, idempotencyKey: key() } });
  const fp11 = await FieldAgentPayoutRequest.findOne({ fieldAgentRef: fa11.agent._id }).sort({ createdAt: -1 }).lean();
  await call(`${FADMIN}/${fp11?._id}/approve`, T, { method: "PATCH" });
  await faVerify(fa11, { ...fa11A, accountNumber: "929292929393" }, bav({ name_at_bank: "SOMEONE ELSE", name_match_score: "5.00", name_match_result: "NO_MATCH" }));
  r = await call(`${FADMIN}/${fp11?._id}/manual-result`, T, { method: "PATCH", body: { success: true, utr: "ZTESTUTRM1NOM" } });
  const fp11Now = await FieldAgentPayoutRequest.findById(fp11?._id).lean();
  check("M1.5", "new bank NOT verified (NO_MATCH) → manual SUCCESS refused by the central eligibility check (403 PAYOUT_KYC_INELIGIBLE, bank not verified); stays PROCESSING", r.status === 403 && r.data?.code === "PAYOUT_KYC_INELIGIBLE" && fp11Now?.status === "PROCESSING" && !fp11Now?.utr, { status: r.status, code: r.data?.code, st: fp11Now?.status });

  // P2 #5 — KYC revoked / expired between approval and the manual transfer
  const processingAgent = async (holder, acct) => {
    const a = await mkAgent();
    const bank = { accountHolder: holder, accountNumber: acct, ifsc: "SBIN0000818", bankName: "SBI" };
    await faVerify(a, bank, MATCH(holder.toUpperCase()));
    await approveKycFully((await a.kycOf())._id);
    await call("/api/field-agent/payouts/withdraw", a.token, { method: "POST", body: { amountInPaise: 60000, idempotencyKey: key() } });
    const p = await FieldAgentPayoutRequest.findOne({ fieldAgentRef: a.agent._id }).sort({ createdAt: -1 }).lean();
    await call(`${FADMIN}/${p?._id}/approve`, T, { method: "PATCH" });
    return { a, p: await FieldAgentPayoutRequest.findById(p?._id).lean() };
  };
  for (const [id, label, change] of [
    ["M1.7", "KYC revoked (REJECTED) after approval", { status: "REJECTED", rejectedAt: new Date() }],
    ["M1.8", "KYC expired after approval", { expiresAt: new Date(Date.now() - 864e5) }],
  ]) {
    const { a, p } = await processingAgent(`Ravi Kumar ${id.replace(".", "")}`.replace(/\d/g, (d) => "ABCDEFGHIJ"[d]), `81818181${id === "M1.7" ? "1717" : "1818"}`);
    await KYC.updateOne({ ownerId: a.user._id, applicantType: "FIELD_AGENT" }, { $set: change });
    const walBefore = (await call("/api/field-agent/payouts/wallet", a.token)).data?.data;
    r = await call(`${FADMIN}/${p?._id}/manual-result`, T, { method: "PATCH", body: { success: true, utr: `ZTESTUTR${id.replace(".", "")}` } });
    const pNow = await FieldAgentPayoutRequest.findById(p?._id).lean();
    const walAfter = (await call("/api/field-agent/payouts/wallet", a.token)).data?.data;
    check(id, `${label} → manual SUCCESS 403 PAYOUT_KYC_INELIGIBLE; stays PROCESSING, no UTR, wallet unchanged`, p?.status === "PROCESSING" && r.status === 403 && r.data?.code === "PAYOUT_KYC_INELIGIBLE" && pNow.status === "PROCESSING" && !pNow.utr && !pNow.paidAt && JSON.stringify(walBefore) === JSON.stringify(walAfter), { pre: p?.status, status: r.status, code: r.data?.code, st: pNow.status });
    r = await call(`${FADMIN}/${p?._id}/manual-result`, T, { method: "PATCH", body: { success: false, failureReason: "KYC no longer valid" } });
    check(`${id}b`, `${label} → Mark Failed still recorded`, r.status === 200 && (await FieldAgentPayoutRequest.findById(p?._id).lean()).status === "FAILED", { status: r.status, msg: r.data?.message });
  }

  // M1 control — a payout snapshotted on the CURRENT verified bank is still recorded PAID
  const fpNewNow = await FieldAgentPayoutRequest.findById(fpNew?._id).lean();
  r = await call(`${FADMIN}/${fpNew?._id}/manual-result`, T, { method: "PATCH", body: { success: true, utr: "ZTESTUTRM1NEW" } });
  const fpNewPaid = await FieldAgentPayoutRequest.findById(fpNew?._id).lean();
  check("M1.6", "control: manual SUCCESS for a payout on the current verified bank → 200 PAID with UTR (no extra admin step)", fpNewNow?.status === "PROCESSING" && r.status === 200 && fpNewPaid?.status === "PAID" && fpNewPaid?.utr === "ZTESTUTRM1NEW", { pre: fpNewNow?.status, status: r.status, st: fpNewPaid?.status, msg: r.data?.message });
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

console.log(`\nKYC PHASE 6 COMPLETION: ${fail === 0 ? "ALL PASS" : "SOME FAILED"} — ${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
