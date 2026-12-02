/**
 * BARBER ENGINE V1
 * backend/modules/kyc/services/bankHolderName.service.js
 *
 * Bank holder-name security fix — PURE rules (no database, no network).
 *
 *   kyc.bank.accountHolder   the name the APPLICANT submitted. Source of
 *                            truth for who the applicant says they are;
 *                            never rewritten by an admin or a provider.
 *   kyc.bank.nameCheck       the latest provider name check (Cashfree
 *                            name_at_bank / name_match_score /
 *                            name_match_result) on the current account.
 *   kyc.bank.verifiedHolder  the verified bank-holder name — the ONLY
 *                            name a payout beneficiary may carry, bound to
 *                            the account (masked number + IFSC) it was
 *                            verified on.
 *
 * Cashfree documents five name_match_result values and NO acceptance
 * threshold, so this file never compares the score against a number:
 * DIRECT_MATCH (with a bank name and a well-formed score) is a match,
 * NO_MATCH is a mismatch, anything else is INCONCLUSIVE and needs an
 * authorised manual review with evidence.
 */

import {
  BANK_HOLDER_CHECK,
  BANK_HOLDER_EXCEPTION,
  BANK_HOLDER_SOURCE,
  BANK_NAME_MATCH_RESULT,
  PAYOUT_INELIGIBILITY_REASON as R,
} from "../constants/kyc.constants.js";
import { AppError } from "../../../utils/response.js";

const str = (v) => (typeof v === "string" ? v : v == null ? "" : String(v));

/**
 * Comparison form of a name: case, spacing and the punctuation Cashfree
 * itself allows in a name (. - / &) plus commas and apostrophes are
 * ignored. Exact equality of this form only — no fuzzy matching.
 */
export const normalizeHolderName = (name) =>
  str(name).toUpperCase().replace(/[.,'’\-_/&]+/g, " ").replace(/\s+/g, " ").trim();

export const sameHolderName = (a, b) => {
  const x = normalizeHolderName(a);
  return x.length > 0 && x === normalizeHolderName(b);
};

/** `name_match_score` must be a number from 0 to 100 (Cashfree sends a string such as "90.00"). */
export const isWellFormedMatchScore = (score) => {
  const s = str(score).trim();
  if (!/^\d{1,3}(\.\d+)?$/.test(s)) return false;
  const n = Number(s);
  return Number.isFinite(n) && n >= 0 && n <= 100;
};

/**
 * Classify a provider response that already said the ACCOUNT is valid.
 * @param {{ nameAtBank?: string|null, nameMatchScore?: string|number|null, nameMatchResult?: string|null }} data
 * @returns {{ check: string, why: string }}
 */
export const classifyProviderNameMatch = ({ nameAtBank, nameMatchScore, nameMatchResult } = {}) => {
  const result = str(nameMatchResult).trim().toUpperCase();
  if (!normalizeHolderName(nameAtBank)) {
    return { check: BANK_HOLDER_CHECK.INCONCLUSIVE, why: "The bank did not return the account holder's name" };
  }
  if (!result) {
    return { check: BANK_HOLDER_CHECK.INCONCLUSIVE, why: "The provider did not return a name match result" };
  }
  if (!Object.values(BANK_NAME_MATCH_RESULT).includes(result)) {
    return { check: BANK_HOLDER_CHECK.INCONCLUSIVE, why: `Unrecognised name match result (${result.slice(0, 40)})` };
  }
  if (result === BANK_NAME_MATCH_RESULT.NO_MATCH) {
    return { check: BANK_HOLDER_CHECK.MISMATCH, why: "The name on the bank account does not match the submitted name" };
  }
  if (result !== BANK_NAME_MATCH_RESULT.DIRECT_MATCH) {
    return { check: BANK_HOLDER_CHECK.INCONCLUSIVE, why: `Partial name match (${result}) — needs manual review` };
  }
  if (!isWellFormedMatchScore(nameMatchScore)) {
    return { check: BANK_HOLDER_CHECK.INCONCLUSIVE, why: "The provider's name match score is missing or malformed" };
  }
  return { check: BANK_HOLDER_CHECK.MATCH, why: "Name matches the bank's records exactly" };
};

/**
 * Payout rules for the verified holder record. Returns reason objects
 * (empty = usable). Used by the central payout eligibility engine, so
 * KYC approval and every payout path apply the same rule.
 */
export const evaluateVerifiedHolder = (bank = {}) => {
  const vh = bank?.verifiedHolder;
  if (!vh || !normalizeHolderName(vh.name) || !Object.values(BANK_HOLDER_SOURCE).includes(vh.source)) {
    return [{ code: R.BANK_HOLDER_NOT_VERIFIED }];
  }
  if (!vh.maskedAccount || vh.maskedAccount !== bank.maskedAccount || !vh.ifsc || vh.ifsc !== bank.ifsc) {
    return [{ code: R.BANK_HOLDER_ACCOUNT_MISMATCH }];
  }
  if (vh.source !== BANK_HOLDER_SOURCE.PROVIDER_NAME_MATCH) {
    const hasEvidence = Array.isArray(vh.evidenceDocumentIds) && vh.evidenceDocumentIds.length > 0;
    const exceptionOk = vh.source !== BANK_HOLDER_SOURCE.MANUAL_EXCEPTION
      || Object.values(BANK_HOLDER_EXCEPTION).includes(vh.exceptionType);
    if (!vh.verifiedBy || !hasEvidence || !str(vh.reason).trim() || !exceptionOk) {
      return [{ code: R.BANK_HOLDER_UNATTRIBUTED }];
    }
  }
  return [];
};

/** The payout beneficiary name, or null when there is no usable verified holder. */
export const verifiedBeneficiaryName = (bank = {}) =>
  evaluateVerifiedHolder(bank).length === 0 ? bank.verifiedHolder.name : null;

/**
 * Decide an authorised admin review of the holder name (evidence is
 * checked by the caller). Throws AppError (400/409) on refusal.
 *
 *   nameOnEvidence  the name the admin reads on the bank evidence
 *   submittedName   the applicant's own submitted name (kyc.bank.accountHolder)
 *   providerCheck   the provider classification for this attempt (or null
 *                   when no provider ran)
 *   nameAtBank      the provider's name_at_bank (or null)
 *   exceptionType   one of BANK_HOLDER_EXCEPTION, or null
 *
 * @returns {{ name: string, source: string, exceptionType: string|null }}
 */
export const decideManualHolderReview = ({ nameOnEvidence, submittedName, providerCheck, nameAtBank, exceptionType }) => {
  const refuse = (status, code, message) => { throw new AppError(message, status, code); };
  const name = str(nameOnEvidence).trim().replace(/\s+/g, " ");
  if (!normalizeHolderName(name)) {
    refuse(400, "BANK_HOLDER_NAME_REQUIRED", "Enter the account holder name exactly as it appears on the bank evidence");
  }
  if (name.length > 200) refuse(400, "BANK_HOLDER_NAME_INVALID", "Account holder name is too long");
  // The bank's own record wins over anything typed: when the provider
  // returned a name, the evidence must show that same name.
  if (normalizeHolderName(nameAtBank) && !sameHolderName(name, nameAtBank)) {
    refuse(409, "BANK_HOLDER_EVIDENCE_CONFLICT", "The name on the evidence must match the name the bank returned for this account");
  }
  if (exceptionType != null && exceptionType !== "" && !Object.values(BANK_HOLDER_EXCEPTION).includes(exceptionType)) {
    refuse(400, "BANK_HOLDER_EXCEPTION_INVALID", `exceptionType must be one of: ${Object.values(BANK_HOLDER_EXCEPTION).join(", ")}`);
  }
  const differs = !sameHolderName(name, submittedName) || providerCheck === BANK_HOLDER_CHECK.MISMATCH;
  if (!differs) {
    return { name, source: BANK_HOLDER_SOURCE.MANUAL_REVIEW, exceptionType: null };
  }
  if (!exceptionType) {
    refuse(409, "BANK_HOLDER_EXCEPTION_REQUIRED",
      "The bank holder name differs from the applicant's submitted name — choose an exception type (name variation, joint account or proprietorship) backed by the evidence");
  }
  return { name, source: BANK_HOLDER_SOURCE.MANUAL_EXCEPTION, exceptionType };
};

/**
 * KYC Phase 6 — the applicant-safe view of the holder-name state (Salon
 * Owner and Field Agent apps). Never the bank's name for a failed or
 * partial match (that could reveal who owns an account someone typed in),
 * never an account number, never a URL.
 *
 *   holderStatus  VERIFIED          bank verified with a usable verified holder
 *                 REVIEW_REQUIRED   account valid, name not confirmed (partial
 *                                   match / no name) — or a bank verified before
 *                                   the holder-name fix: needs a cheque review
 *                 MISMATCH          the bank says the name does not match
 *                 FAILED            the account itself could not be verified
 *                 NOT_VERIFIED      nothing verified yet
 */
export const applicantHolderStatus = (kyc) => {
  const bank = kyc?.bank ?? {};
  const vb = kyc?.verification?.bank ?? {};
  const holderOk = evaluateVerifiedHolder(bank).length === 0;
  const nc = bank.nameCheck ?? {};
  const ncCurrent = !!nc.maskedAccount && nc.maskedAccount === bank.maskedAccount && nc.ifsc === bank.ifsc;
  const nameCheckResult = ncCurrent ? (nc.result ?? BANK_HOLDER_CHECK.NOT_CHECKED) : BANK_HOLDER_CHECK.NOT_CHECKED;
  let holderStatus = "NOT_VERIFIED";
  if (vb.verified === true && holderOk) holderStatus = "VERIFIED";
  else if (nameCheckResult === BANK_HOLDER_CHECK.MISMATCH && vb.verified !== true) holderStatus = "MISMATCH";
  else if (nameCheckResult === BANK_HOLDER_CHECK.INCONCLUSIVE || vb.verified === true) holderStatus = "REVIEW_REQUIRED";
  else if (vb.status === "FAILED") holderStatus = "FAILED";
  return {
    holderStatus,
    verifiedHolderName:   holderStatus === "VERIFIED" ? bank.verifiedHolder.name : null,
    nameCheckResult,
    holderReviewRequired: holderStatus === "REVIEW_REQUIRED" || holderStatus === "MISMATCH",
  };
};
