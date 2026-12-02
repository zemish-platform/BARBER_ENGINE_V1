/**
 * BARBER ENGINE V1
 * backend/modules/kyc/services/bankAccountChange.service.js
 *
 * KYC Phase 6 — one rule for "is this the same bank account?", shared
 * by every place an applicant (Salon Owner or Field Agent) writes bank
 * details: the manual bank submission and the self-serve verification.
 *
 *   same account + same IFSC + same submitted name
 *       → the existing bank verification, verified holder and name check
 *         are KEPT (re-sending the same details never undoes a verification)
 *   account, IFSC or submitted name genuinely changed
 *       → bank verification, penny drop, verified holder (payout
 *         beneficiary) and provider name check are ALL cleared, so nothing
 *         verified for the old account can follow the new one
 *
 * The account number is compared in memory against the decrypted stored
 * value (constant-time); it is never logged or returned. The previous
 * state stays in the immutable VerificationLog history (callers log).
 */

import crypto from "crypto";
import { BANK_HOLDER_CHECK, VERIFICATION_ACTION, VERIFICATION_STATUS } from "../constants/kyc.constants.js";
import KYCDocument from "../models/KYCDocument.js";
import VerificationLog from "../models/VerificationLog.js";
import { decrypt } from "./encryption.service.js";
import { normalizeHolderName } from "./bankHolderName.service.js";

const digits = (v) => String(v ?? "").replace(/\D/g, "");
const sameSecret = (a, b) => {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};

/**
 * Compare a new submission with the stored bank record.
 * @returns {{ accountChanged: boolean, ifscChanged: boolean, holderChanged: boolean, identityChanged: boolean }}
 */
export const compareBankSubmission = (bank, { accountNumber, ifsc, accountHolder }) => {
  const stored = bank?.encryptedAccount ? decrypt(bank.encryptedAccount) : null;
  const next = digits(accountNumber);
  const accountChanged = !stored || !next || !sameSecret(digits(stored), next);
  const ifscChanged = String(bank?.ifsc ?? "").trim().toUpperCase() !== String(ifsc ?? "").trim().toUpperCase();
  const holderChanged = normalizeHolderName(bank?.accountHolder) !== normalizeHolderName(accountHolder);
  return { accountChanged, ifscChanged, holderChanged, identityChanged: accountChanged || ifscChanged || holderChanged };
};

/**
 * Clear everything that was verified for the previous account (in
 * memory — the caller saves inside its own transaction and logs).
 */
export const invalidateBankVerification = (kyc) => {
  if (!kyc.bank) kyc.bank = {};
  kyc.bank.pennyDropStatus = "NOT_INITIATED";
  kyc.bank.pennyDropRef    = null;
  kyc.bank.verifiedHolder  = {
    name: null, source: null, exceptionType: null, maskedAccount: null, ifsc: null,
    providerRef: null, verifiedBy: null, verifiedByRole: null, verifiedAt: null,
    evidenceDocumentIds: [], reason: null,
  };
  kyc.bank.nameCheck = {
    result: BANK_HOLDER_CHECK.NOT_CHECKED, nameAtBank: null, nameMatchScore: null,
    nameMatchResult: null, providerRef: null, checkedAt: null, maskedAccount: null, ifsc: null,
  };
  if (!kyc.verification) kyc.verification = {};
  if (!kyc.verification.bank) kyc.verification.bank = {};
  kyc.verification.bank.status             = VERIFICATION_STATUS.PENDING;
  kyc.verification.bank.verified           = false;
  kyc.verification.bank.verifiedAt         = null;
  kyc.verification.bank.verifiedBy         = null;
  kyc.verification.bank.verificationSource = null;
  if (typeof kyc.markModified === "function") { kyc.markModified("bank"); kyc.markModified("verification"); }
};

/** Audit metadata for a bank submission — flags only, never the account number. */
export const bankChangeMeta = (change, maskedAccount) => ({
  maskedAccount,
  accountChanged:        change.accountChanged,
  ifscChanged:           change.ifscChanged,
  holderNameChanged:     change.holderChanged,
  verificationPreserved: !change.identityChanged,
});

/**
 * KYC bank-change policy — a cancelled cheque proves ONE account. When an
 * existing account (or its IFSC) is replaced, the cheque on file shows the
 * PREVIOUS account, so it is marked REJECTED with a reason (the same
 * document state an admin re-upload request uses). The existing evidence
 * rule (manualVerification.service.js resolveManualEvidence) already
 * refuses a REJECTED document, so it can never be cited as evidence for
 * the new account; the applicant uploads a cheque for the new account
 * through the existing document flow. History is kept: nothing deleted.
 * A first-time submission (no previous account) or a holder-name-only
 * change (same account) leaves the cheque as it is.
 * @returns {Promise<boolean>} whether a cheque was retired
 */
export const CHEQUE_RETIRED_REASON = "Bank account changed — this cheque is for the previous account. Upload a cancelled cheque for the new account.";
export const retireChequeAfterAccountChange = async ({ kyc, change, hadPreviousAccount, session, triggeredBy, triggeredByRole, requestId = null }) => {
  if (!hadPreviousAccount || !(change?.accountChanged || change?.ifscChanged)) return false;
  const docId = kyc?.documents?.cancelledCheque?._id ?? kyc?.documents?.cancelledCheque;
  if (!docId) return false;
  const r = await KYCDocument.updateOne(
    { _id: docId, status: { $ne: "REJECTED" } },
    { $set: { status: "REJECTED", rejectedReason: CHEQUE_RETIRED_REASON } },
    { session }
  );
  if (!r.modifiedCount) return false;
  await VerificationLog.create([{
    kycId: kyc._id, ownerId: kyc.ownerId,
    action: VERIFICATION_ACTION.DOCUMENT_REJECTED,
    triggeredBy: triggeredBy ?? null, triggeredByRole: triggeredByRole ?? null,
    field: "cancelledCheque", success: false, requestId,
    remarks: CHEQUE_RETIRED_REASON,
    metadata: { bankAccountChanged: true, documentId: String(docId) },
  }], { session });
  return true;
};
