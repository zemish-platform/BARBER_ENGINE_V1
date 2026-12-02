/**
 * BARBER ENGINE V1
 * backend/scripts/reportLegacyPublicKycDocuments.js
 *
 * KYC Phase 1 — READ-ONLY inventory of KYC documents uploaded BEFORE
 * private storage (Cloudinary type "upload" → a permanent public URL).
 * Step 1 of the legacy-document plan: it only COUNTS. It never writes,
 * never moves or deletes anything, never calls Cloudinary, and never
 * prints a URL, a document id or any personal value.
 *
 * Output: totals by document type, by applicant type and by KYC status,
 * how many are the CURRENT version, and how many are cited as manual-
 * verification evidence (those must keep their history intact).
 *
 *   MONGODB_URI=<target> node scripts/reportLegacyPublicKycDocuments.js
 *
 * Running it against Staging/Production needs explicit approval (it is
 * read-only, but it connects to that database).
 */

import mongoose from "mongoose";

const uri = process.env.MONGODB_URI;
if (!uri) { console.error("MONGODB_URI is not set"); process.exit(2); }

await mongoose.connect(uri, { readPreference: "secondaryPreferred" });
const db = mongoose.connection.db;
const legacy = { originalUrl: { $type: "string", $ne: "" }, "storage.publicId": { $in: [null, undefined] } };

const [byType, byCurrent, total, kycRefs, evidenceRefs] = await Promise.all([
  db.collection("kycdocuments").aggregate([{ $match: legacy }, { $group: { _id: "$documentType", n: { $sum: 1 } } }, { $sort: { _id: 1 } }]).toArray(),
  db.collection("kycdocuments").aggregate([{ $match: legacy }, { $group: { _id: { $ifNull: ["$isCurrentVersion", true] }, n: { $sum: 1 } } }]).toArray(),
  db.collection("kycdocuments").countDocuments(legacy),
  db.collection("kycdocuments").aggregate([
    { $match: legacy },
    { $lookup: { from: "kycs", localField: "kycId", foreignField: "_id", as: "k" } },
    { $unwind: { path: "$k", preserveNullAndEmptyArrays: true } },
    { $group: { _id: { applicantType: { $ifNull: ["$k.applicantType", "OWNER"] }, status: { $ifNull: ["$k.status", "NO_KYC"] } }, n: { $sum: 1 } } },
    { $sort: { "_id.applicantType": 1, "_id.status": 1 } },
  ]).toArray(),
  db.collection("kycs").aggregate([
    { $project: { ids: { $concatArrays: ["pan", "aadhaar", "bank", "face", "liveness"].map((f) => ({ $ifNull: [`$verification.${f}.evidenceDocumentIds`, []] })) } } },
    { $unwind: "$ids" },
    { $lookup: { from: "kycdocuments", localField: "ids", foreignField: "_id", as: "d" } },
    { $unwind: "$d" },
    { $match: { "d.originalUrl": { $type: "string", $ne: "" }, "d.storage.publicId": { $in: [null, undefined] } } },
    { $count: "n" },
  ]).toArray(),
]);

console.log("LEGACY PUBLIC KYC DOCUMENTS (read-only report)");
console.log(`  total: ${total}`);
console.log("  by document type:", Object.fromEntries(byType.map((r) => [r._id, r.n])));
console.log("  current version / superseded:", Object.fromEntries(byCurrent.map((r) => [r._id ? "current" : "superseded", r.n])));
console.log("  by applicant type + KYC status:", kycRefs.map((r) => `${r._id.applicantType}/${r._id.status}=${r.n}`).join(", ") || "none");
console.log(`  cited as manual-verification evidence: ${evidenceRefs[0]?.n ?? 0}`);
await mongoose.disconnect();
