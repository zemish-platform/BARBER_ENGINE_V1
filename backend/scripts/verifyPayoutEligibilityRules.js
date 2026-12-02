/**
 * BARBER ENGINE V1
 * backend/scripts/verifyPayoutEligibilityRules.js
 *
 * KYC Phase 1 — P0 payout security. Hermetic checks for the central
 * payout-eligibility engine (modules/payout/services/payoutKycResolver.
 * service.js) and for its wiring into every payout path.
 *
 *   Part A — the PURE rules (evaluatePayoutEligibility /
 *            evaluateRequiredVerifications): a truth table, no database.
 *   Part B — static wiring: every route/service that can create,
 *            approve, retry or dispatch a payout calls the central
 *            engine, and no payout path keeps its own weaker bank check.
 *
 * Never connects to MongoDB, Redis, Cashfree or Razorpay; source files
 * are only read as text.
 *
 *   cd backend && node scripts/verifyPayoutEligibilityRules.js
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

process.env.SKIP_REDIS_AUTOCONNECT = "true";

const here = path.dirname(fileURLToPath(import.meta.url));
const backend = path.resolve(here, "..");
const read = (rel) => fs.readFileSync(path.join(backend, rel), "utf8");

const {
  evaluatePayoutEligibility,
  evaluateRequiredVerifications,
} = await import("../modules/payout/services/payoutKycResolver.service.js");
const {
  PAYOUT_REQUIRED_VERIFICATIONS,
  PAYOUT_INELIGIBILITY_REASON: R,
} = await import("../modules/kyc/constants/kyc.constants.js");

let pass = 0, fail = 0;
const check = (id, name, cond, detail) => {
  if (cond) { pass++; console.log(`  ✅ ${id} ${name}`); }
  else { fail++; console.log(`  ❌ ${id} ${name}${detail !== undefined ? " — " + JSON.stringify(detail) : ""}`); }
};
const section = (t) => console.log(`\n── ${t} ──`);

const NOW = new Date("2026-12-01T10:00:00Z");
const DAY = 24 * 60 * 60 * 1000;
const ago = (days) => new Date(NOW.getTime() - days * DAY);
const ahead = (days) => new Date(NOW.getTime() + days * DAY);
const ADMIN = "64b000000000000000000001";

const comp = (over = {}) => ({ status: "VERIFIED", verified: true, verifiedAt: ago(10), verifiedBy: null, verificationSource: "CASHFREE", remarks: null, reverifyAfter: null, ...over });
const fullKyc = (over = {}) => ({
  status: "VERIFIED",
  expiresAt: ahead(300),
  rejectedAt: null,
  isDeleted: false,
  applicantType: "OWNER",
  bank: {
    accountHolder: "Test Holder", maskedAccount: "XXXX1234", encryptedAccount: "enc:not-real", ifsc: "TEST0000001", bankName: "Test Bank", pennyDropStatus: "SUCCESS",
    // Bank holder-name fix — verified holder bound to this account (provider exact match).
    verifiedHolder: { name: "TEST HOLDER", source: "PROVIDER_NAME_MATCH", maskedAccount: "XXXX1234", ifsc: "TEST0000001" },
  },
  verification: Object.fromEntries(PAYOUT_REQUIRED_VERIFICATIONS.map((f) => [f, comp()])),
  ...over,
});
const withComp = (field, over) => {
  const k = fullKyc();
  k.verification[field] = over === null ? undefined : comp(over);
  return k;
};
const ev = (kyc) => evaluatePayoutEligibility(kyc, { now: NOW });
const codes = (r) => r.reasons.map((x) => x.code + (x.field ? `:${x.field}` : ""));
const has = (r, code, field) => r.reasons.some((x) => x.code === code && (field === undefined || x.field === field));

console.log("Central payout eligibility — pure rules + wiring (hermetic; no DB, no network)");

section("A1 required component list");
check("A1.1", "required list is exactly PAN, Aadhaar, Bank, Face, Liveness", JSON.stringify([...PAYOUT_REQUIRED_VERIFICATIONS]) === JSON.stringify(["pan", "aadhaar", "bank", "face", "liveness"]));
check("A1.2", "required list is frozen", Object.isFrozen(PAYOUT_REQUIRED_VERIFICATIONS));

section("A2 fully verified record");
{
  const r = ev(fullKyc());
  check("A2.1", "all components verified (Cashfree) → eligible", r.eligible === true && r.reasons.length === 0, codes(r));
  const manual = fullKyc();
  for (const f of PAYOUT_REQUIRED_VERIFICATIONS) manual.verification[f] = comp({ verificationSource: "MANUAL", verifiedBy: ADMIN, evidenceDocumentIds: ["64b0000000000000000000aa"] });
  const rm = ev(manual);
  check("A2.2", "all components verified by an attributed admin WITH evidence (MANUAL) → eligible (same flow as Cashfree)", rm.eligible === true, codes(rm));
}

section("A3 each missing component blocks");
for (const f of PAYOUT_REQUIRED_VERIFICATIONS) {
  const r1 = ev(withComp(f, null));
  check(`A3.${f}.absent`, `${f} absent → blocked (COMPONENT_NOT_VERIFIED:${f})`, !r1.eligible && has(r1, R.COMPONENT_NOT_VERIFIED, f), codes(r1));
  const r2 = ev(withComp(f, { verified: false, status: "FAILED" }));
  check(`A3.${f}.failed`, `${f} FAILED → blocked`, !r2.eligible && has(r2, R.COMPONENT_NOT_VERIFIED, f), codes(r2));
  const r3 = ev(withComp(f, { status: "PENDING" }));
  check(`A3.${f}.inconsistent`, `${f} verified:true but status PENDING (inconsistent) → blocked`, !r3.eligible && has(r3, R.COMPONENT_NOT_VERIFIED, f), codes(r3));
}

section("A4 inconsistent / weak component values fail closed");
{
  const r1 = ev(withComp("pan", { verified: "true" }));
  check("A4.1", "verified as the string \"true\" → blocked (strict === true)", !r1.eligible && has(r1, R.COMPONENT_NOT_VERIFIED, "pan"));
  const r2 = ev(withComp("pan", { verified: 1 }));
  check("A4.2", "verified as number 1 → blocked", !r2.eligible && has(r2, R.COMPONENT_NOT_VERIFIED, "pan"));
  const r3 = ev(withComp("aadhaar", { verifiedAt: null }));
  check("A4.3", "no verifiedAt → blocked", !r3.eligible && has(r3, R.COMPONENT_NOT_VERIFIED, "aadhaar"));
  const r4 = ev(withComp("aadhaar", { verificationSource: null }));
  check("A4.4", "no verificationSource → blocked", !r4.eligible && has(r4, R.COMPONENT_NOT_VERIFIED, "aadhaar"));
  const r5 = ev(withComp("face", { verificationSource: "SOMETHING_ELSE" }));
  check("A4.5", "unknown verificationSource → blocked", !r5.eligible && has(r5, R.COMPONENT_NOT_VERIFIED, "face"));
  const r6n = ev(withComp("pan", { verificationSource: "MANUAL", verifiedBy: ADMIN, evidenceDocumentIds: [] }));
  check("A4.6a", "MANUAL verification with no evidence documents → blocked (MANUAL_VERIFICATION_NO_EVIDENCE)", !r6n.eligible && has(r6n, R.MANUAL_VERIFICATION_NO_EVIDENCE, "pan"), codes(r6n));
  const r6 = ev(withComp("liveness", { verificationSource: "MANUAL", verifiedBy: null }));
  check("A4.6", "MANUAL verification with no admin attribution → blocked", !r6.eligible && has(r6, R.MANUAL_VERIFICATION_UNATTRIBUTED, "liveness"));
  const r7 = ev(withComp("pan", { reverifyAfter: ago(1) }));
  check("A4.7", "component past its reverifyAfter → blocked", !r7.eligible && has(r7, R.COMPONENT_REVERIFY_DUE, "pan"));
  const r8 = ev(withComp("pan", { reverifyAfter: ahead(30) }));
  check("A4.8", "component with a future reverifyAfter → still eligible", r8.eligible === true, codes(r8));
}

section("A5 overall status beats stale verified flags");
for (const status of ["REJECTED", "EXPIRED", "REVERIFY_REQUIRED", "DRAFT", "PENDING", "UNDER_REVIEW", "PARTIALLY_VERIFIED", undefined, null, "verified"]) {
  const r = ev(fullKyc({ status }));
  check(`A5.${status}`, `status ${JSON.stringify(status)} with every flag still verified:true → blocked`, !r.eligible && has(r, R.KYC_STATUS_NOT_VERIFIED), codes(r));
}

section("A6 expiry");
{
  const r1 = ev(fullKyc({ expiresAt: ago(1) }));
  check("A6.1", "expiresAt in the past (no expiry job needed) → blocked KYC_EXPIRED", !r1.eligible && has(r1, R.KYC_EXPIRED), codes(r1));
  const r2 = ev(fullKyc({ expiresAt: NOW }));
  check("A6.2", "expiresAt exactly now → blocked", !r2.eligible && has(r2, R.KYC_EXPIRED));
  const r3 = ev(fullKyc({ expiresAt: null }));
  check("A6.3", "no expiresAt → blocked KYC_EXPIRY_MISSING (fail closed)", !r3.eligible && has(r3, R.KYC_EXPIRY_MISSING));
  const r4 = ev(fullKyc({ expiresAt: "not a date" }));
  check("A6.4", "unparseable expiresAt → blocked", !r4.eligible && has(r4, R.KYC_EXPIRY_MISSING));
}

section("A7 rejection history");
{
  const k = fullKyc({ rejectedAt: ago(5) }); // all components verified 10 days ago, rejected 5 days ago
  const r = ev(k);
  check("A7.1", "VERIFIED again but every component predates the last rejection → blocked", !r.eligible && PAYOUT_REQUIRED_VERIFICATIONS.every((f) => has(r, R.COMPONENT_PREDATES_REJECTION, f)), codes(r));
  for (const f of PAYOUT_REQUIRED_VERIFICATIONS) k.verification[f] = comp({ verifiedAt: ago(2) });
  const r2 = ev(k);
  check("A7.2", "every component re-verified after the rejection → eligible", r2.eligible === true, codes(r2));
}

section("A8 bank binding");
{
  const r1 = ev(fullKyc({ bank: { ...fullKyc().bank, pennyDropStatus: "NOT_INITIATED" } }));
  check("A8.1", "bank details changed (pennyDropStatus reset) while verification.bank still true → blocked BANK_NOT_VERIFIED", !r1.eligible && has(r1, R.BANK_NOT_VERIFIED), codes(r1));
  const r2 = ev(fullKyc({ bank: { ...fullKyc().bank, encryptedAccount: null } }));
  check("A8.2", "no stored account number → blocked BANK_DETAILS_INCOMPLETE", !r2.eligible && has(r2, R.BANK_DETAILS_INCOMPLETE));
  const r3 = ev(fullKyc({ bank: { ...fullKyc().bank, ifsc: "" } }));
  check("A8.3", "no IFSC → blocked", !r3.eligible && has(r3, R.BANK_DETAILS_INCOMPLETE));
  const r4 = ev(fullKyc({ bank: undefined }));
  check("A8.4", "no bank sub-document → blocked", !r4.eligible && has(r4, R.BANK_NOT_VERIFIED) && has(r4, R.BANK_DETAILS_INCOMPLETE));
  const k5 = fullKyc(); k5.verification.bank = comp({ verified: false, status: "PENDING", verifiedAt: null, verificationSource: null });
  const r5 = ev(k5);
  check("A8.5", "penny-drop SUCCESS alone (old Field Agent rule) is NOT enough → blocked", !r5.eligible && has(r5, R.COMPONENT_NOT_VERIFIED, "bank"), codes(r5));
}

section("A9 missing / deleted / malformed records");
check("A9.1", "null KYC → blocked KYC_NOT_FOUND", (() => { const r = ev(null); return !r.eligible && has(r, R.KYC_NOT_FOUND); })());
check("A9.2", "undefined KYC → blocked", ev(undefined).eligible === false);
check("A9.3", "soft-deleted KYC → blocked", (() => { const r = ev(fullKyc({ isDeleted: true })); return !r.eligible && has(r, R.KYC_NOT_FOUND); })());
check("A9.4", "empty object → blocked, never throws", (() => { try { return ev({}).eligible === false; } catch { return false; } })());
check("A9.5", "verification sub-document missing → every component blocked", (() => { const r = ev(fullKyc({ verification: undefined })); return !r.eligible && PAYOUT_REQUIRED_VERIFICATIONS.every((f) => has(r, R.COMPONENT_NOT_VERIFIED, f)); })());
check("A9.6", "all failed rules are reported together (not only the first)", (() => { const r = ev(fullKyc({ status: "REJECTED", expiresAt: ago(1), bank: undefined })); return r.reasons.length >= 3; })());
check("A9.7", "evaluateRequiredVerifications(null) → KYC_NOT_FOUND", (() => { const x = evaluateRequiredVerifications(null); return x.length === 1 && x[0].code === R.KYC_NOT_FOUND; })());
check("A9.8", "evaluateRequiredVerifications ignores overall status (used by approveKYC before approval)", evaluateRequiredVerifications(fullKyc({ status: "UNDER_REVIEW", expiresAt: null }), { now: NOW }).length === 0);

// ─── Part B — static wiring ───────────────────────────────────────
section("B1 every payout path calls the central engine");
const resolver = read("modules/payout/services/payoutKycResolver.service.js");
const salonCtl = read("controllers/payout.controller.js");
const salonAdmin = read("controllers/adminPayout.controller.js");
const walletCtl = read("modules/wallet/controllers/wallet.controller.js");
const genericReq = read("modules/payout/services/GenericPayoutRequestService.js");
const genericDispatch = read("modules/payout/services/genericPayoutDispatch.service.js");
const faPayout = read("modules/fieldAgent/services/fieldAgentPayout.service.js");
const faAuto = read("modules/fieldAgent/services/fieldAgentAutoPayout.service.js");
const kycService = read("modules/kyc/services/kyc.service.js");
const ownerKycService = read("modules/kyc/services/ownerKyc.service.js");
const faKycService = read("modules/kyc/services/fieldAgentKyc.service.js");

const fnBody = (src, signature) => {
  const i = src.indexOf(signature);
  if (i === -1) return "";
  const next = src.indexOf("\nexport const ", i + signature.length);
  return src.slice(i, next === -1 ? undefined : next);
};

check("B1.1", "salon withdraw (/api/payouts/withdraw) uses checkPayoutEligibilityForUser", /checkPayoutEligibilityForUser\(/.test(fnBody(salonCtl, "export const requestWithdrawal")));
check("B1.2", "salon withdraw no longer gates on verification.bank.verified alone", !/verification\.bank\.verified/.test(fnBody(salonCtl, "export const requestWithdrawal")));
check("B1.3", "salon admin approve re-checks eligibility before SettlementEngine.execute", (() => { const b = fnBody(salonAdmin, "export const approvePayout"); const c = b.indexOf("checkPayoutEligibilityForEntity("); const s = b.indexOf("SettlementEngine.execute("); return c !== -1 && s !== -1 && c < s; })());
check("B1.4", "generic payout request takes its bank snapshot only via resolveVerifiedBankSnapshotForEntity", /resolveVerifiedBankSnapshotForEntity\(/.test(genericReq));
check("B1.5", "resolveVerifiedBankSnapshotForEntity runs assertPayoutEligibilityForEntity first", /assertPayoutEligibilityForEntity\(/.test(fnBody(resolver, "export const resolveVerifiedBankSnapshotForEntity")));
check("B1.6", "generic dispatch (auto + reconciliation re-send) resolves destination via the resolver", /resolveDispatchDestinationForEntity\(/.test(fnBody(genericDispatch, "export const dispatchToGateway")));
check("B1.7", "resolveDispatchDestinationForEntity runs the central check and returns null when ineligible", (() => { const b = fnBody(resolver, "export const resolveDispatchDestinationForEntity"); return /checkPayoutEligibilityForUser\(/.test(b) && /if \(!eligibility\.eligible\) return null;/.test(b); })());
check("B1.8", "resolver no longer accepts 'bank.verified OR pennyDrop' as enough", !/verified === true \|\| (kyc\.)?bank\.pennyDropStatus === "SUCCESS"/.test(resolver));
check("B1.9", "Field Agent withdrawal snapshot uses assertPayoutEligibilityForUser", /assertPayoutEligibilityForUser\(/.test(fnBody(faPayout, "const resolveVerifiedBankSnapshot")) || /const resolveVerifiedBankSnapshot = async[\s\S]{0,600}assertPayoutEligibilityForUser\(/.test(faPayout));
check("B1.10", "Field Agent admin approve re-checks eligibility", /assertFieldAgentPayoutEligible\(/.test(fnBody(faPayout, "export const approvePayout")));
check("B1.11", "Field Agent admin retry re-checks eligibility", /assertFieldAgentPayoutEligible\(/.test(fnBody(faPayout, "export const retryFailedPayout")));
check("B1.12", "Field Agent Cashfree auto-payout destination (approval, dispatch, reconcile re-send) re-checks eligibility", (() => { const b = fnBody(faAuto, "export const resolveDestination"); return /checkPayoutEligibilityForUser\(/.test(b) && /if \(!eligibility\.eligible\) return null;/.test(b); })());
check("B1.13", "Field Agent auto-payout no longer uses penny-drop alone", !/pennyDropStatus !== "SUCCESS"/.test(fnBody(faAuto, "export const resolveDestination")));
check("B1.14", "no payout file reads KYC directly any more (single source = resolver)", ![salonCtl, faPayout, faAuto, genericReq, genericDispatch].some((s) => /KYC\.findOne\(/.test(s)));

// KYC bank-change policy — an existing request is never released to a bank that is no longer verified.
check("B1.15", "salon admin approve checks the request snapshot against the verified bank BEFORE SettlementEngine.execute", (() => { const b = fnBody(salonAdmin, "export const approvePayout"); const g = b.indexOf("assertPayoutSnapshotMatchesVerifiedBank("); const x = b.indexOf("SettlementEngine.execute("); return g !== -1 && x !== -1 && g < x; })());
check("B1.16", "Field Agent approve and retry pass the request snapshot to the eligibility guard (before any provider/status change)", /assertFieldAgentPayoutEligible\(payout\.fieldAgentRef, session, payout\.bankSnapshot \?\? null\)/.test(fnBody(faPayout, "export const approvePayout")) && /assertFieldAgentPayoutEligible\(payout\.fieldAgentRef, session, payout\.bankSnapshot \?\? null\)/.test(fnBody(faPayout, "export const retryFailedPayout")));
check("B1.17", "the snapshot guard reuses the dispatch beneficiary rule (beneficiaryFromEligibleKyc)", /export const bankSnapshotMatchesVerifiedBank = \(kyc, bankSnapshot\) => !!beneficiaryFromEligibleKyc\(kyc, bankSnapshot\);/.test(resolver));

section("B2 one salon payout path");
check("B2.1", "/api/wallet/payout/request refuses SALON wallets (SALON_PAYOUT_PATH_NOT_ALLOWED) before requestGenericPayout", (() => { const b = fnBody(walletCtl, "export const requestPayoutHandler"); const g = b.indexOf("SALON_PAYOUT_PATH_NOT_ALLOWED"); const r = b.indexOf("requestGenericPayout("); return g !== -1 && r !== -1 && g < r; })());

section("B3 KYC lifecycle fixes");
check("B3.1", "approveKYC refuses unless evaluateRequiredVerifications passes, before any write", (() => { const b = fnBody(kycService, "export const approveKYC"); const c = b.indexOf("evaluateRequiredVerifications("); const w = b.indexOf("startTransaction"); return c !== -1 && w !== -1 && c < w && /KYC_COMPONENTS_INCOMPLETE/.test(b); })());
// KYC Phase 6 — the reset lives in ONE shared helper (bankAccountChange.service.js),
// applied only when the account / IFSC / name genuinely changed.
const bankChange = read("modules/kyc/services/bankAccountChange.service.js");
const invalidateBody = fnBody(bankChange, "export const invalidateBankVerification");
const resetsAll = /verification\.bank\.verified\s+= false/.test(invalidateBody) && /pennyDropStatus = "NOT_INITIATED"/.test(invalidateBody) && /verifiedHolder\s+= \{/.test(invalidateBody) && /nameCheck = \{/.test(invalidateBody);
const wiredOnChange = (b) => /compareBankSubmission\(/.test(b) && /if \(change\.identityChanged\) \{[\s\S]*?invalidateBankVerification\(kyc\)/.test(b);
check("B3.2", "owner bank change clears verification.bank, penny drop, verified holder and name check (shared helper, on a real change)", resetsAll && wiredOnChange(fnBody(ownerKycService, "export const submitBank")));
check("B3.3", "Field Agent bank change clears the same (shared helper, on a real change)", resetsAll && wiredOnChange(fnBody(faKycService, "export const submitFieldAgentBank")));
check("B3.4", "Field Agent auto-approval checks the shared rule before approveKYC", (() => { const b = fnBody(faKycService, "export const attemptFieldAgentAutoApproval"); const c = b.indexOf("evaluateRequiredVerifications("); const a = b.indexOf("await approveKYC("); return c !== -1 && a !== -1 && c < a; })());

section("B4 discovery and booking untouched");
check("B4.1", "discovery controller does not import the payout engine", !/payoutKycResolver|PAYOUT_REQUIRED_VERIFICATIONS/.test(read("controllers/discovery.controller.js")));
check("B4.2", "booking controller does not import the payout engine", !/payoutKycResolver|PAYOUT_REQUIRED_VERIFICATIONS/.test(read("controllers/booking.controller.js")));
check("B4.3", "salon readiness guard does not import the payout engine", !/payoutKycResolver|PAYOUT_REQUIRED_VERIFICATIONS/.test(read("utils/salonReady.guard.js")));

console.log(`\nCENTRAL PAYOUT ELIGIBILITY (rules + wiring): ${fail === 0 ? "ALL PASS" : "SOME FAILED"} — ${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
