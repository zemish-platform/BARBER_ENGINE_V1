/**
 * BARBER ENGINE V1
 * backend/modules/kyc/services/manualVerification.service.js
 *
 * KYC Phase 1 (P0 — manual verification evidence). The guard rails an
 * ADMIN must pass before verifying a KYC component by hand. Used only by
 * modules/kyc/controllers/adminKyc.controller.js; the actual write still
 * goes through the shared verification.service.js (one KYC engine).
 *
 *   - Evidence: the admin must cite KYCDocument ids that belong to THIS
 *     KYC record, are the current version, are not deleted or rejected,
 *     and together satisfy MANUAL_EVIDENCE_REQUIREMENTS for the component.
 *   - Reason: a written reason (min MANUAL_VERIFICATION_REASON_MIN chars).
 *   - Same-person binding: what the admin types (PAN, full Aadhaar,
 *     account number + IFSC) must equal what the APPLICANT submitted
 *     (decrypted server-side, never returned). An admin can therefore
 *     never verify — and so never redirect payouts to — a different
 *     identity or bank account than the applicant's own.
 *   - Aadhaar: the full 12-digit number (Verhoeff checksum) instead of
 *     the old last-four-digits match.
 *
 * Errors are plain Error objects with .status (400/409), the existing
 * convention of this module; no raw PAN/Aadhaar/account value is ever
 * placed in an error message or log.
 */

import mongoose from "mongoose";
import {
  MANUAL_EVIDENCE_REQUIREMENTS,
  MANUAL_VERIFICATION_REASON_MIN,
  OWNER_DOCUMENT_KEY_MAP,
  FIELD_AGENT_DOCUMENT_KEY_MAP,
} from "../constants/kyc.constants.js";
import KYCDocument from "../models/KYCDocument.js";
import { decrypt } from "./encryption.service.js";

const fail = (status, message) => {
  const err = new Error(message);
  err.status = status;
  return err;
};

// ─── Verhoeff checksum (UIDAI's Aadhaar check digit) ──────────────────
const V_D = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
  [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
  [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
  [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];
const V_P = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
  [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
  [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];
export const isValidAadhaarNumber = (value) => {
  const s = String(value ?? "");
  if (!/^[2-9]\d{11}$/.test(s)) return false; // 12 digits, never starts with 0/1
  let c = 0;
  const digits = s.split("").reverse().map(Number);
  for (let i = 0; i < digits.length; i++) c = V_D[c][V_P[i % 8][digits[i]]];
  return c === 0;
};

// ─── reason ───────────────────────────────────────────────────────────
export const assertManualReason = (reason) => {
  const r = typeof reason === "string" ? reason.trim() : "";
  if (r.length < MANUAL_VERIFICATION_REASON_MIN) {
    throw fail(400, `reason is required (at least ${MANUAL_VERIFICATION_REASON_MIN} characters) for a manual verification`);
  }
  if (r.length > 500) throw fail(400, "reason must be 500 characters or fewer");
  return r;
};

// ─── evidence ─────────────────────────────────────────────────────────
/**
 * Validates the cited evidence for `component` against this KYC record.
 * @returns {Promise<mongoose.Types.ObjectId[]>} the validated document ids
 */
export const resolveManualEvidence = async ({ kyc, component, evidenceDocumentIds, session = null }) => {
  const rule = MANUAL_EVIDENCE_REQUIREMENTS[component];
  if (!rule) throw fail(400, `Manual verification is not supported for ${component}`);

  const ids = Array.isArray(evidenceDocumentIds) ? evidenceDocumentIds.map(String) : [];
  if (ids.length === 0) throw fail(400, "evidenceDocumentIds is required for a manual verification");
  if (ids.length > 10 || ids.some((id) => !mongoose.isValidObjectId(id))) throw fail(400, "evidenceDocumentIds contains an invalid id");

  const docs = await KYCDocument.find({ _id: { $in: ids } })
    .select("kycId documentType isCurrentVersion isDeleted status")
    .session(session)
    .lean();
  if (docs.length !== new Set(ids).size) throw fail(400, "Some evidence documents were not found");

  const keyByType = Object.fromEntries(
    Object.entries({ ...FIELD_AGENT_DOCUMENT_KEY_MAP, ...OWNER_DOCUMENT_KEY_MAP }).map(([key, type]) => [type, key])
  );
  const citedKeys = new Set();
  for (const d of docs) {
    if (String(d.kycId) !== String(kyc._id)) throw fail(400, "Evidence documents must belong to this KYC record");
    if (d.isDeleted === true || d.isCurrentVersion !== true) throw fail(400, "Evidence must be the current, non-deleted version of each document");
    if (d.status === "REJECTED") throw fail(400, "A rejected document cannot be used as evidence");
    citedKeys.add(keyByType[d.documentType]);
  }

  const missingAll = (rule.allOf || []).filter((k) => !citedKeys.has(k));
  const anyOk = !rule.anyOf || rule.anyOf.some((k) => citedKeys.has(k));
  if (missingAll.length > 0 || !anyOk) {
    const need = [...(rule.allOf || []), ...(rule.anyOf ? [`one of ${rule.anyOf.join("/")}`] : [])].join(", ");
    throw fail(400, `${component} evidence must include: ${need}`);
  }
  return docs.map((d) => d._id);
};

// ─── same-person binding (decrypt server-side, compare, discard) ──────
const submitted = (encrypted) => {
  if (!encrypted) return null;
  try { return decrypt(encrypted); } catch { return null; }
};

export const assertMatchesSubmittedPAN = (kyc, panNumber) => {
  const mine = submitted(kyc.identity?.pan?.encryptedNumber);
  if (!mine) throw fail(409, "The applicant has not submitted a PAN yet");
  if (mine.toUpperCase() !== String(panNumber).toUpperCase()) throw fail(400, "PAN does not match the applicant's submitted PAN");
};

export const assertMatchesSubmittedAadhaar = (kyc, aadhaarNumber) => {
  if (!isValidAadhaarNumber(aadhaarNumber)) throw fail(400, "aadhaarNumber must be a valid 12-digit Aadhaar number");
  const mine = submitted(kyc.identity?.aadhaar?.encryptedNumber);
  if (!mine) throw fail(409, "The applicant has not submitted an Aadhaar number yet");
  if (mine !== String(aadhaarNumber)) throw fail(400, "Aadhaar number does not match the applicant's submitted Aadhaar");
};

export const assertMatchesSubmittedBank = (kyc, { accountNumber, ifsc }) => {
  const mine = submitted(kyc.bank?.encryptedAccount);
  if (!mine || !kyc.bank?.ifsc) throw fail(409, "The applicant has not submitted bank details yet");
  if (mine !== String(accountNumber).replace(/\s/g, "") || kyc.bank.ifsc.toUpperCase() !== String(ifsc).toUpperCase()) {
    throw fail(400, "Bank account does not match the applicant's submitted bank details");
  }
};
