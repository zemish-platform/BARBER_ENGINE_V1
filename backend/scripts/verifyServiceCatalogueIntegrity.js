/**
 * BARBER_ENGINE_V1
 * backend/scripts/verifyServiceCatalogueIntegrity.js
 *
 * Hermetic verification of the Services catalogue data-loss fixes, through the REAL Express app:
 *   F-1  inactive services are never deleted by an unrelated catalogue save
 *   F-2  buffer + grace overrides survive load → edit → save
 *   F-3  services load/save use the verified salonId; never an arbitrary salon of the owner
 * plus regressions for the default (non-Services) /review contract.
 *
 * Same safety rules as scripts/verifyWalletTopupCredit.js: refuses unless ZTEST_MONGO_URI / ZTEST_REDIS_URL
 * point at 127.0.0.1 on a NON-default port, no credentials, database named ztest_*; drops only that database.
 *
 * Run (from backend/):
 *   ZTEST_MONGO_URI="mongodb://127.0.0.1:37217/ztest_service_catalogue?replicaSet=rsz" \
 *   ZTEST_REDIS_URL="redis://127.0.0.1:36479" node scripts/verifyServiceCatalogueIntegrity.js
 */

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost"]);
const REFUSED_MONGO_PORTS = new Set([27017]); // the default port — where a real local database lives
const REFUSED_REDIS_PORTS = new Set([6379]);  // likewise for Redis
const TEST_DB_NAME_RE = /^ztest_[A-Za-z0-9_]{1,50}$/;

const refuse = (reason) => {
  console.error(`Refusing to run: ${reason}`);
  process.exit(2);
};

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
if (REFUSED_MONGO_PORTS.has(mongoTarget.port)) refuse("ZTEST_MONGO_URI uses MongoDB's default port 27017 — use a throwaway mongod on another port.");
const TEST_DB_NAME = decodeURIComponent(mongoTarget.url.pathname.replace(/^\//, ""));
if (!TEST_DB_NAME_RE.test(TEST_DB_NAME)) refuse("ZTEST_MONGO_URI must name a database starting with ztest_ (letters, digits, _ only).");
if (mongoTarget.url.searchParams.has("authSource")) refuse("ZTEST_MONGO_URI must not set authSource (a throwaway database needs no authentication).");

const redisTarget = parseTarget(process.env.ZTEST_REDIS_URL, "redis");
if (redisTarget.error) refuse(`ZTEST_REDIS_URL ${redisTarget.error}.`);
if (REFUSED_REDIS_PORTS.has(redisTarget.port)) refuse("ZTEST_REDIS_URL uses Redis's default port 6379 — use a throwaway redis-server on another port.");

process.env.NODE_ENV = "test";
process.env.MONGODB_URI = process.env.ZTEST_MONGO_URI;
process.env.REDIS_URL = process.env.ZTEST_REDIS_URL;
// Throwaway dummies — app.js imports the Razorpay service, which requires keys to exist. Never real.
process.env.RAZORPAY_KEY_ID = "rzp_test_ztestdummykey";
process.env.RAZORPAY_KEY_SECRET = "ztest_key_secret_not_real";
process.env.RAZORPAY_WEBHOOK_SECRET = "ztest_webhook_secret_not_real";
process.env.JWT_ACCESS_SECRET = process.env.JWT_ACCESS_SECRET || "ztest_jwt_access_secret";
process.env.JWT_SECRET = process.env.JWT_SECRET || "ztest_jwt_secret";
process.env.JWT_REFRESH_SECRET = process.env.JWT_REFRESH_SECRET || "ztest_jwt_refresh_secret";

const mongoose = (await import("mongoose")).default;
const { default: app } = await import("../app.js");
const { default: connectDB } = await import("../config/db.js");
const { default: redis } = await import("../config/redis.js");
const { generateAccessToken } = await import("../services/token.service.js");
const { default: User } = await import("../models/User.js");
const { default: Salon } = await import("../models/Salon.js");
const { default: Service } = await import("../models/Service.js");

let pass = 0, fail = 0;
const check = (id, name, cond, detail) => {
  if (cond) { pass++; console.log(`  ✅ ${id} ${name}`); }
  else { fail++; console.log(`  ❌ ${id} ${name}${detail !== undefined ? " — " + JSON.stringify(detail) : ""}`); }
};
const section = (t) => console.log(`\n── ${t} ──`);
let seq = 0;
const uniq = () => `${Date.now().toString(36)}${(++seq).toString(36)}`;
const phone = () => `9${Math.floor(100000000 + Math.random() * 899999999)}`;

await connectDB();
{
  const c = mongoose.connection;
  const sameDb = c.readyState === 1 && c.name === TEST_DB_NAME;
  const sameHost = LOOPBACK_HOSTS.has(String(c.host)) && Number(c.port) === mongoTarget.port;
  if (!sameDb || !sameHost) {
    console.error("Refusing to run: the live MongoDB connection is not the validated ztest_ target.");
    await mongoose.disconnect().catch(() => {});
    process.exit(2);
  }
}
await Promise.all([Service, Salon, User].map((m) => m.init()));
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

const mkOwner = async () => {
  const u = await User.create({ name: `ZTEST_SVC_${uniq()}`, phone: phone(), role: "OWNER", accountStatus: "ACTIVE" });
  return { u, token: generateAccessToken({ _id: u._id, role: "OWNER", tokenVersion: 0 }) };
};
// Raw insert — only the fields the services endpoints read (bypasses the full onboarding wizard).
const mkSalon = async (ownerId, status = "APPROVED", { isDeleted = false } = {}) => {
  const _id = new mongoose.Types.ObjectId();
  await Salon.collection.insertOne({
    _id, ownerId, isDeleted, approval: { status }, onboarding: { step: 6 },
    basicInfo: { name: `ZTEST salon ${uniq()}` }, createdAt: new Date(), updatedAt: new Date(),
  });
  return _id;
};

const review = (o, q = "") => call(`/api/salon/onboarding/review${q}`, o.token);
const save = (o, body) => call("/api/salon/onboarding/services", o.token, { method: "PATCH", body });
const svc = (name, extra = {}) => ({ name, price: 300, duration: 30, category: "HAIRCUT", ...extra });
// Mirrors the Salon App's useServices payload builder (the fields it actually sends).
const asClientPayload = (list) => list.map((s) => ({
  _id: s._id, name: s.name, price: s.price, duration: s.duration,
  ...(s.buffer !== undefined ? { buffer: s.buffer } : {}),
  autoCompleteGraceMinutes: s.autoCompleteGraceMinutes ?? null,
  autoNoShowGraceMinutes: s.autoNoShowGraceMinutes ?? null,
  category: s.category, isActive: s.isActive !== false,
}));
const dbSvc = (salonId, name) => Service.findOne({ salonId, name }).lean();

try {
  //////////////////////////////////////////////////////////////
  section("Setup — single-salon owner, 3 services");
  const A = await mkOwner();
  const salonA = await mkSalon(A.u._id);
  let r = await save(A, { salonId: String(salonA), services: [
    svc("haircut", { buffer: 10, bufferMin: 3, bufferMax: 20, autoCompleteGraceMinutes: 25, autoNoShowGraceMinutes: 40 }),
    svc("beard trim"), svc("facial"),
  ] });
  check("S.1", "initial save 200", r.status === 200, r);

  //////////////////////////////////////////////////////////////
  section("F-2 — review returns stored buffer/grace/isActive");
  r = await review(A, `?salonId=${salonA}`);
  const hc = r.data?.data?.services?.find((s) => s.name === "haircut");
  check("2.1", "review returns autoCompleteGraceMinutes", hc?.autoCompleteGraceMinutes === 25, hc);
  check("2.2", "review returns autoNoShowGraceMinutes", hc?.autoNoShowGraceMinutes === 40, hc);
  check("2.3", "review returns buffer/bufferMin/bufferMax", hc?.buffer === 10 && hc?.bufferMin === 3 && hc?.bufferMax === 20, hc);
  check("2.4", "review returns isActive", hc?.isActive === true, hc);

  section("F-2 — edit another field + save keeps grace/buffer");
  let list = r.data.data.services.map((s) => (s.name === "haircut" ? { ...s, price: 350 } : s));
  r = await save(A, { salonId: String(salonA), services: asClientPayload(list), includesInactive: true });
  check("2.5", "save 200", r.status === 200, r);
  let d = await dbSvc(salonA, "haircut");
  check("2.6", "price updated", d?.price === 350, d?.price);
  check("2.7", "grace overrides preserved (25/40)", d?.autoCompleteGraceMinutes === 25 && d?.autoNoShowGraceMinutes === 40, d);
  check("2.8", "bufferMin/bufferMax preserved though client omits them (3/20)", d?.bufferMin === 3 && d?.bufferMax === 20, d);
  check("2.9", "buffer preserved (10)", d?.buffer === 10, d?.buffer);

  section("F-2 — fields absent entirely (old client) are preserved, explicit null still clears");
  r = await save(A, { salonId: String(salonA), services: [
    { _id: String(d._id), name: "haircut", price: 350, duration: 30, category: "HAIRCUT" },
    ...asClientPayload((await review(A, `?salonId=${salonA}`)).data.data.services.filter((s) => s.name !== "haircut")),
  ] });
  d = await dbSvc(salonA, "haircut");
  check("2.10", "absent grace/buffer keys → stored values kept", r.status === 200 && d.autoCompleteGraceMinutes === 25 && d.autoNoShowGraceMinutes === 40 && d.buffer === 10 && d.bufferMin === 3, d);
  r = await save(A, { salonId: String(salonA), services: (await review(A, `?salonId=${salonA}`)).data.data.services.map((s) => ({
    ...asClientPayload([s])[0], ...(s.name === "haircut" ? { autoCompleteGraceMinutes: null } : {}),
  })) });
  d = await dbSvc(salonA, "haircut");
  check("2.11", "explicit null clears autoCompleteGrace; other override untouched", r.status === 200 && d.autoCompleteGraceMinutes === null && d.autoNoShowGraceMinutes === 40, d);
  r = await save(A, { salonId: String(salonA), services: [svc("haircut", { _id: String(d._id), autoNoShowGraceMinutes: 121 })] });
  check("2.12", "grace > 120 still rejected (400)", r.status === 400, r.status);
  r = await save(A, { salonId: String(salonA), services: [svc("haircut", { _id: String(d._id), duration: 301 })] });
  check("2.13", "duration 301 rejected by schema (400) — client limit now 5–300", r.status === 400, r.status);
  check("2.14", "rejected saves changed nothing (3 services still active)", (await Service.countDocuments({ salonId: salonA, isDeleted: false })) === 3);

  //////////////////////////////////////////////////////////////
  section("F-1 — toggle inactive, then an unrelated save from an OLD client");
  list = (await review(A, `?salonId=${salonA}`)).data.data.services.map((s) => (s.name === "facial" ? { ...s, isActive: false } : s));
  r = await save(A, { salonId: String(salonA), services: asClientPayload(list), includesInactive: true });
  check("1.1", "toggle facial inactive 200", r.status === 200, r);
  r = await review(A); // old client: no params → active only
  check("1.2", "default /review (old clients, Staff/Chairs) still active-only", r.data.data.services.length === 2 && r.data.data.services.every((s) => s.isActive), r.data.data.services.map((s) => s.name));
  // old client saves the 2 it can see (no includesInactive, no salonId)
  r = await save(A, { services: asClientPayload(r.data.data.services.map((s) => ({ ...s, price: 400 }))) });
  check("1.3", "old-client save 200", r.status === 200, r);
  d = await dbSvc(salonA, "facial");
  check("1.4", "inactive facial NOT deleted by old-client save", d && d.isDeleted === false && d.isActive === false, d && { isDeleted: d.isDeleted, isActive: d.isActive });

  section("F-1 — new client sees + keeps inactive services");
  r = await review(A, `?salonId=${salonA}&includeInactive=true`);
  const names = r.data.data.services.map((s) => `${s.name}:${s.isActive}`).sort();
  check("1.5", "includeInactive=true returns inactive too", names.join(",") === "beard trim:true,facial:false,haircut:true", names);
  r = await save(A, { salonId: String(salonA), services: asClientPayload(r.data.data.services.map((s) => ({ ...s, price: 450 }))), includesInactive: true });
  d = await dbSvc(salonA, "facial");
  check("1.6", "full-catalogue save keeps facial inactive (not deleted)", r.status === 200 && d.isDeleted === false && d.isActive === false && d.price === 450, d);

  section("F-1 — explicit Delete still works");
  list = (await review(A, `?salonId=${salonA}&includeInactive=true`)).data.data.services;
  r = await save(A, { salonId: String(salonA), services: asClientPayload(list.filter((s) => s.name !== "facial")), includesInactive: true });
  d = await Service.findOne({ salonId: salonA, name: "facial" }).lean();
  check("1.7", "deleting an INACTIVE service (new client) soft-deletes it", r.status === 200 && d.isDeleted === true, d && d.isDeleted);
  list = (await review(A, `?salonId=${salonA}&includeInactive=true`)).data.data.services;
  r = await save(A, { salonId: String(salonA), services: asClientPayload(list.filter((s) => s.name !== "beard trim")) });
  d = await Service.findOne({ salonId: salonA, name: "beard trim" }).lean();
  check("1.8", "deleting an ACTIVE service (old or new client) soft-deletes it", r.status === 200 && d.isDeleted === true, d && d.isDeleted);
  check("1.9", "soft delete only — documents still exist", (await Service.countDocuments({ salonId: salonA })) === 3);

  section("F-1 — inactive + active may share a name in one payload");
  r = await save(A, { salonId: String(salonA), services: [
    ...asClientPayload((await review(A, `?salonId=${salonA}&includeInactive=true`)).data.data.services),
    svc("Head Massage", { isActive: false }),
  ], includesInactive: true });
  const hm = (await review(A, `?salonId=${salonA}&includeInactive=true`)).data.data.services.find((s) => s.name === "head massage");
  r = await save(A, { salonId: String(salonA), services: [
    ...asClientPayload((await review(A, `?salonId=${salonA}&includeInactive=true`)).data.data.services),
    svc("head massage"),
  ], includesInactive: true });
  check("1.10", "inactive + active same name accepted", r.status === 200 && hm, r);
  r = await save(A, { salonId: String(salonA), services: [svc("x one"), svc("X One")] });
  check("1.11", "two ACTIVE same-name items still rejected", r.status === 400, r.status);

  //////////////////////////////////////////////////////////////
  section("F-3 — multi-salon owner");
  const M = await mkOwner();
  const m1 = await mkSalon(M.u._id, "APPROVED");
  const m2 = await mkSalon(M.u._id, "APPROVED");
  r = await save(M, { salonId: String(m2), services: [svc("m2 cut")], includesInactive: true });
  check("3.1", "save with salonId=m2 writes to m2", r.status === 200 && (await Service.countDocuments({ salonId: m2 })) === 1 && (await Service.countDocuments({ salonId: m1 })) === 0, r);
  r = await save(M, { salonId: String(m1), services: [svc("m1 cut")], includesInactive: true });
  check("3.2", "save with salonId=m1 writes to m1 only; m2 untouched", r.status === 200 && (await dbSvc(m1, "m1 cut")) && (await dbSvc(m2, "m2 cut"))?.isDeleted === false, r);
  r = await review(M, `?salonId=${m2}&includeInactive=true`);
  check("3.3", "load with salonId=m2 returns only m2's services", r.status === 200 && r.data.data.salon._id === String(m2) && r.data.data.services.map((s) => s.name).join() === "m2 cut", r.data?.data?.services);
  r = await save(M, { services: [svc("guess")] });
  check("3.4", "save WITHOUT salonId → 409 AMBIGUOUS_SALON (no guessing)", r.status === 409 && r.data.code === "AMBIGUOUS_SALON", r);
  check("3.5", "…and nothing was written", !(await Service.findOne({ name: "guess" })));
  r = await review(M, "?includeInactive=true");
  check("3.6", "services load WITHOUT salonId → 409 AMBIGUOUS_SALON", r.status === 409 && r.data.code === "AMBIGUOUS_SALON", r);
  r = await review(M);
  check("3.7", "default /review (Staff/Chairs/onboarding) unchanged — still 200 legacy fallback", r.status === 200, r.status);

  section("F-3 — authorization of supplied salonId");
  r = await save(A, { salonId: String(m1), services: [svc("hijack")], includesInactive: true });
  check("3.8", "owner A saving into owner M's salon → 404", r.status === 404 && !(await Service.findOne({ name: "hijack" })), r);
  r = await review(A, `?salonId=${m1}&includeInactive=true`);
  check("3.9", "owner A loading owner M's salon → 404", r.status === 404, r.status);
  r = await save(A, { salonId: "not-an-id", services: [svc("bad id")], includesInactive: true });
  check("3.10", "invalid salonId → 404", r.status === 404, r.status);
  const del = await mkSalon(M.u._id, "APPROVED", { isDeleted: true });
  r = await save(M, { salonId: String(del), services: [svc("on deleted")], includesInactive: true });
  check("3.11", "soft-deleted salon → 404", r.status === 404, r.status);

  section("F-3 — single-salon owner without salonId (old installed app)");
  r = await save(A, { services: asClientPayload((await review(A)).data.data.services) });
  check("3.12", "single-salon owner, no salonId → still works (200)", r.status === 200, r);
  r = await review(A, "?includeInactive=true");
  check("3.13", "single-salon owner services load without salonId → 200, own salon", r.status === 200 && r.data.data.salon._id === String(salonA), r.status);
  const P = await mkOwner();
  await mkSalon(P.u._id, "APPROVED", { isDeleted: true });
  await mkSalon(P.u._id, "APPROVED");
  r = await save(P, { services: [svc("p cut")] });
  check("3.14", "deleted salon is ignored when counting (1 live salon → 200)", r.status === 200, r);

  section("Status / step gates unchanged");
  const Q = await mkOwner();
  const qs = await mkSalon(Q.u._id, "PENDING");
  r = await save(Q, { salonId: String(qs), services: [svc("q")] });
  check("4.1", "PENDING salon → 400 Salon not editable", r.status === 400 && /not editable/i.test(r.data.message), r);
  r = await save(A, { salonId: String(salonA), services: [] });
  check("4.2", "empty array still 400", r.status === 400, r.status);
  r = await call("/api/salon/onboarding/services", null, { method: "PATCH", body: { services: [svc("z")] } });
  check("4.3", "no token → 401", r.status === 401, r.status);

  //////////////////////////////////////////////////////////////
  section("Tagline (service sub-heading) — optional, max 80, kept when omitted");
  const T = await mkOwner();
  const ts = await mkSalon(T.u._id);
  r = await save(T, { salonId: String(ts), services: [svc("plain cut"), svc("men facial", { tagline: "  Deep Cleansing • Oil Control  " })] });
  check("5.1", "save with tagline 200", r.status === 200, r);
  check("5.2", "tagline stored trimmed", (await dbSvc(ts, "men facial"))?.tagline === "Deep Cleansing • Oil Control");
  check("5.3", "service without tagline stores \"\"", (await dbSvc(ts, "plain cut"))?.tagline === "");
  r = await review(T, `?salonId=${ts}&includeInactive=true`);
  const tList = r.data.data.services;
  const tf = tList.find((s) => s.name === "men facial");
  check("5.4", "owner review returns tagline", tf?.tagline === "Deep Cleansing • Oil Control", tf);
  const pub = await call(`/api/discovery/salons/${ts}/services`, null);
  const pf = (pub.data?.services || []).find((s) => s.name === "men facial");
  check("5.5", "customer discovery API returns tagline", pf?.tagline === "Deep Cleansing • Oil Control", { status: pub.status, pf });
  // Old client payload (no tagline key) keeps the stored tagline
  r = await save(T, { salonId: String(ts), services: asClientPayload(tList) });
  check("5.6", "old-client payload without tagline → stored tagline kept", r.status === 200 && (await dbSvc(ts, "men facial"))?.tagline === "Deep Cleansing • Oil Control", r.status);
  // Explicit "" clears it
  r = await save(T, { salonId: String(ts), services: tList.map((s) => ({ ...asClientPayload([s])[0], tagline: s.name === "men facial" ? "" : s.tagline })) });
  check("5.7", "explicit \"\" clears tagline", r.status === 200 && (await dbSvc(ts, "men facial"))?.tagline === "", r.status);
  // Over 80 characters / non-text is rejected, nothing changed
  const tBad = (tagline) => tList.map((s) => ({ ...asClientPayload([s])[0], ...(s.name === "men facial" ? { tagline } : {}) }));
  r = await save(T, { salonId: String(ts), services: tBad("x".repeat(81)) });
  check("5.8", "tagline > 80 chars → 400, not saved", r.status === 400 && /80/.test(r.data.message) && (await dbSvc(ts, "men facial"))?.tagline === "", r);
  r = await save(T, { salonId: String(ts), services: tBad(123) });
  check("5.9", "non-text tagline → 400", r.status === 400, r);
  r = await save(T, { salonId: String(ts), services: tBad("x".repeat(80)) });
  check("5.10", "tagline of exactly 80 chars → 200", r.status === 200 && (await dbSvc(ts, "men facial"))?.tagline.length === 80, r.status);

  //////////////////////////////////////////////////////////////
  section("Original price / MRP — optional, above price, kept when omitted");
  const MP = await mkOwner();
  const ms = await mkSalon(MP.u._id);
  r = await save(MP, { salonId: String(ms), services: [svc("offer facial", { price: 699, originalPrice: 999 }), svc("no offer cut")] });
  check("6.1", "save with MRP 999 / price 699 → 200", r.status === 200, r);
  check("6.2", "MRP stored", (await dbSvc(ms, "offer facial"))?.originalPrice === 999);
  check("6.3", "service without MRP stores null", (await dbSvc(ms, "no offer cut"))?.originalPrice === null);
  r = await review(MP, `?salonId=${ms}&includeInactive=true`);
  const mList = r.data.data.services;
  check("6.4", "owner review returns MRP", mList.find((s) => s.name === "offer facial")?.originalPrice === 999);
  const mPub = await call(`/api/discovery/salons/${ms}/services`, null);
  const mpf = (mPub.data?.services || []).find((s) => s.name === "offer facial");
  check("6.5", "customer discovery API returns MRP + price", mpf?.originalPrice === 999 && mpf?.price === 699, mpf);
  // Old client (no originalPrice key) keeps it
  r = await save(MP, { salonId: String(ms), services: asClientPayload(mList) });
  check("6.6", "old-client payload without MRP → stored MRP kept", r.status === 200 && (await dbSvc(ms, "offer facial"))?.originalPrice === 999, r.status);
  const mWith = (patch) => mList.map((s) => ({ ...asClientPayload([s])[0], ...(s.name === "offer facial" ? patch : {}) }));
  r = await save(MP, { salonId: String(ms), services: mWith({ originalPrice: 699 }) });
  check("6.7", "MRP equal to price → 400, nothing changed", r.status === 400 && /more than/i.test(r.data.message) && (await dbSvc(ms, "offer facial"))?.originalPrice === 999, r);
  r = await save(MP, { salonId: String(ms), services: mWith({ originalPrice: 500 }) });
  check("6.8", "MRP below price → 400", r.status === 400, r.status);
  r = await save(MP, { salonId: String(ms), services: mWith({ originalPrice: 100001 }) });
  check("6.9", "MRP above 1,00,000 → 400", r.status === 400, r.status);
  r = await save(MP, { salonId: String(ms), services: mWith({ originalPrice: "abc" }) });
  check("6.10", "non-number MRP → 400", r.status === 400, r.status);
  // Old client raises the price above the kept MRP → stale MRP dropped, not a negative discount
  r = await save(MP, { salonId: String(ms), services: mWith({ price: 1200 }) });
  const raised = await dbSvc(ms, "offer facial");
  check("6.11", "price raised above kept MRP (MRP omitted) → MRP cleared", r.status === 200 && raised?.price === 1200 && raised?.originalPrice === null, raised);
  r = await save(MP, { salonId: String(ms), services: mWith({ price: 1200, originalPrice: 1500 }) });
  check("6.12", "new MRP above price saves", r.status === 200 && (await dbSvc(ms, "offer facial"))?.originalPrice === 1500, r.status);
  r = await save(MP, { salonId: String(ms), services: mWith({ price: 1200, originalPrice: null }) });
  check("6.13", "explicit null clears MRP", r.status === 200 && (await dbSvc(ms, "offer facial"))?.originalPrice === null, r.status);

  //////////////////////////////////////////////////////////////
  section("About-tile icon — fixed set or automatic, kept when omitted");
  const IC = await mkOwner();
  const ics = await mkSalon(IC.u._id);
  r = await save(IC, { salonId: String(ics), services: [svc("icon facial", { aboutIcon: "face-man-outline" }), svc("auto cut")] });
  check("7.1", "save with aboutIcon 200 + stored", r.status === 200 && (await dbSvc(ics, "icon facial"))?.aboutIcon === "face-man-outline", r);
  check("7.2", "no icon → \"\" (automatic)", (await dbSvc(ics, "auto cut"))?.aboutIcon === "");
  r = await review(IC, `?salonId=${ics}&includeInactive=true`);
  const iList = r.data.data.services;
  check("7.3", "owner review returns aboutIcon", iList.find((s) => s.name === "icon facial")?.aboutIcon === "face-man-outline");
  const iPub = await call(`/api/discovery/salons/${ics}/services`, null);
  check("7.4", "customer API returns aboutIcon", (iPub.data?.services || []).find((s) => s.name === "icon facial")?.aboutIcon === "face-man-outline");
  r = await save(IC, { salonId: String(ics), services: asClientPayload(iList) });
  check("7.5", "old client (no aboutIcon key) keeps the choice", r.status === 200 && (await dbSvc(ics, "icon facial"))?.aboutIcon === "face-man-outline", r.status);
  const iWith = (v) => iList.map((s) => ({ ...asClientPayload([s])[0], ...(s.name === "icon facial" ? { aboutIcon: v } : {}) }));
  r = await save(IC, { salonId: String(ics), services: iWith("rocket") });
  check("7.6", "icon outside the fixed set → 400, nothing changed", r.status === 400 && (await dbSvc(ics, "icon facial"))?.aboutIcon === "face-man-outline", r);
  r = await save(IC, { salonId: String(ics), services: iWith("") });
  check("7.7", "\"\" switches back to automatic", r.status === 200 && (await dbSvc(ics, "icon facial"))?.aboutIcon === "", r.status);

  //////////////////////////////////////////////////////////////
  section("About photo + Key-benefit icons — optional, kept when omitted");
  const BI = await mkOwner();
  const bis = await mkSalon(BI.u._id);
  const IMG = "https://res.cloudinary.com/demo/image/upload/about.jpg";
  r = await save(BI, { salonId: String(bis), services: [svc("rich facial", {
    benefits: ["Deep Cleansing", "Removes dirt."], aboutImage: IMG,
    benefitIcons: [{ benefit: "Deep Cleansing", icon: "water-outline" }, { benefit: "Removes dirt.", icon: "auto-fix" }],
  })] });
  let rf = await dbSvc(bis, "rich facial");
  check("8.1", "aboutImage + benefitIcons stored (benefit text with '.' works)", r.status === 200 && rf?.aboutImage === IMG &&
    JSON.stringify(rf.benefitIcons) === JSON.stringify([{ benefit: "Deep Cleansing", icon: "water-outline" }, { benefit: "Removes dirt.", icon: "auto-fix" }]), rf);
  r = await review(BI, `?salonId=${bis}&includeInactive=true`);
  const bList = r.data.data.services;
  const rv = bList.find((x) => x.name === "rich facial");
  check("8.2", "owner review returns both", rv?.aboutImage === IMG && rv?.benefitIcons?.length === 2, rv);
  const bPub = await call(`/api/discovery/salons/${bis}/services`, null);
  const bp = (bPub.data?.services || []).find((x) => x.name === "rich facial");
  check("8.3", "customer API returns both", bp?.aboutImage === IMG && bp?.benefitIcons?.[1]?.icon === "auto-fix", bp);
  r = await save(BI, { salonId: String(bis), services: bList.map((x) => ({ ...asClientPayload([x])[0], benefits: x.benefits })) });
  rf = await dbSvc(bis, "rich facial");
  check("8.4", "old client (keys omitted) keeps photo + icons", r.status === 200 && rf?.aboutImage === IMG && rf?.benefitIcons?.length === 2, rf);
  r = await save(BI, { salonId: String(bis), services: bList.map((x) => ({ ...asClientPayload([x])[0], benefits: ["Deep Cleansing"] })) });
  rf = await dbSvc(bis, "rich facial");
  check("8.5", "removed benefit drops its icon", r.status === 200 && JSON.stringify(rf?.benefitIcons) === JSON.stringify([{ benefit: "Deep Cleansing", icon: "water-outline" }]), rf?.benefitIcons);
  const bWith = (patch) => bList.map((x) => ({ ...asClientPayload([x])[0], benefits: ["Deep Cleansing"], ...patch }));
  r = await save(BI, { salonId: String(bis), services: bWith({ benefitIcons: [{ benefit: "Deep Cleansing", icon: "rocket" }] }) });
  check("8.6", "benefit icon outside the set → 400", r.status === 400, r);
  r = await save(BI, { salonId: String(bis), services: bWith({ aboutImage: "http://insecure.example/x.jpg" }) });
  check("8.7", "non-https aboutImage → 400", r.status === 400, r);
  r = await save(BI, { salonId: String(bis), services: bWith({ aboutImage: null, benefitIcons: [] }) });
  rf = await dbSvc(bis, "rich facial");
  check("8.8", "null photo + empty icon list clear both", r.status === 200 && rf?.aboutImage === null && rf?.benefitIcons?.length === 0, rf);

  //////////////////////////////////////////////////////////////
  section("What's Included — step details (title, time, description, photo)");
  const SD = await mkOwner();
  const sds = await mkSalon(SD.u._id);
  const STEP_IMG = "https://res.cloudinary.com/demo/image/upload/step1.jpg";
  r = await save(SD, { salonId: String(sds), services: [svc("step facial", { stepDetails: [
    { title: " Cleansing ", minutes: 5, description: "Removes dirt, sweat & excess oil.", imageUrl: STEP_IMG },
    { title: "Exfoliation", minutes: 8, description: "Gently removes dead skin cells." },
    { title: "Massage" },
  ] })] });
  let sf = await dbSvc(sds, "step facial");
  check("9.1", "stepDetails stored (trimmed, order kept) and steps mirror titles", r.status === 200 &&
    JSON.stringify(sf?.steps) === JSON.stringify(["Cleansing", "Exfoliation", "Massage"]) &&
    sf?.stepDetails?.[0]?.minutes === 5 && sf?.stepDetails?.[0]?.imageUrl === STEP_IMG && sf?.stepDetails?.[2]?.minutes === null, sf);
  r = await review(SD, `?salonId=${sds}&includeInactive=true`);
  const sList = r.data.data.services;
  check("9.2", "owner review returns stepDetails", sList[0]?.stepDetails?.length === 3, sList[0]);
  const sPub = await call(`/api/discovery/salons/${sds}/services`, null);
  check("9.3", "customer API returns stepDetails", (sPub.data?.services || [])[0]?.stepDetails?.[1]?.description === "Gently removes dead skin cells.");
  // Old app: sends only `steps` (renames one, drops one) → matching details kept
  r = await save(SD, { salonId: String(sds), services: [{ ...asClientPayload(sList)[0], steps: ["Cleansing", "Face Pack"] }] });
  sf = await dbSvc(sds, "step facial");
  check("9.4", "old app steps-only save keeps details of unchanged steps", r.status === 200 &&
    sf?.stepDetails?.length === 2 && sf.stepDetails[0].minutes === 5 && sf.stepDetails[0].imageUrl === STEP_IMG &&
    sf.stepDetails[1].title === "Face Pack" && sf.stepDetails[1].minutes === null, sf?.stepDetails);
  r = await save(SD, { salonId: String(sds), services: [{ ...asClientPayload(sList)[0] }] });
  sf = await dbSvc(sds, "step facial");
  check("9.5", "neither key sent → steps cleared as before (unchanged legacy behaviour)", r.status === 200 && sf?.steps?.length === 0 && sf?.stepDetails?.length === 0, sf);
  const sBad = (d) => save(SD, { salonId: String(sds), services: [{ ...asClientPayload(sList)[0], stepDetails: d }] });
  check("9.6", "step without title → 400", (await sBad([{ minutes: 5 }])).status === 400);
  check("9.7", "step time 0 / 121 / 2.5 → 400", (await sBad([{ title: "A", minutes: 0 }])).status === 400 && (await sBad([{ title: "A", minutes: 121 }])).status === 400 && (await sBad([{ title: "A", minutes: 2.5 }])).status === 400);
  check("9.8", "description > 160 → 400", (await sBad([{ title: "A", description: "x".repeat(161) }])).status === 400);
  check("9.9", "non-https step photo → 400", (await sBad([{ title: "A", imageUrl: "http://x/y.jpg" }])).status === 400);
  check("9.10", "more than 10 steps → 400", (await sBad(Array.from({ length: 11 }, (_, i) => ({ title: `S${i}` })))).status === 400);

  //////////////////////////////////////////////////////////////
  section("Brand logos — owner-uploaded, kept when omitted, dropped with the brand");
  const BL = await mkOwner();
  const bls = await mkSalon(BL.u._id);
  const LOGO = "https://res.cloudinary.com/demo/image/upload/brand.jpg";
  r = await save(BL, { salonId: String(bls), services: [svc("brand facial", { brandsUsed: ["L'Oréal", "O3+"], brandLogos: [{ brand: "L'Oréal", logoUrl: LOGO }] })] });
  let bf = await dbSvc(bls, "brand facial");
  check("10.1", "brand logo stored", r.status === 200 && JSON.stringify(bf?.brandLogos) === JSON.stringify([{ brand: "L'Oréal", logoUrl: LOGO }]), bf);
  r = await review(BL, `?salonId=${bls}&includeInactive=true`);
  const blList = r.data.data.services;
  check("10.2", "owner review + customer API return brandLogos", blList[0]?.brandLogos?.length === 1 &&
    (await call(`/api/discovery/salons/${bls}/services`, null)).data?.services?.[0]?.brandLogos?.[0]?.logoUrl === LOGO);
  r = await save(BL, { salonId: String(bls), services: [{ ...asClientPayload(blList)[0], brandsUsed: ["L'Oréal", "O3+"] }] });
  check("10.3", "old client (no brandLogos key) keeps logos", r.status === 200 && (await dbSvc(bls, "brand facial"))?.brandLogos?.length === 1);
  r = await save(BL, { salonId: String(bls), services: [{ ...asClientPayload(blList)[0], brandsUsed: ["O3+"] }] });
  check("10.4", "removed brand drops its logo", r.status === 200 && (await dbSvc(bls, "brand facial"))?.brandLogos?.length === 0);
  r = await save(BL, { salonId: String(bls), services: [{ ...asClientPayload(blList)[0], brandsUsed: ["O3+"], brandLogos: [{ brand: "O3+", logoUrl: "http://x/y.png" }] }] });
  check("10.5", "non-https logo → 400", r.status === 400, r.status);

  //////////////////////////////////////////////////////////////
  section("Watch How It's Done — intro length + step videos, customer API");
  const WV = await mkOwner();
  const wvs = await mkSalon(WV.u._id);
  const MAIN = "https://res.cloudinary.com/demo/video/upload/main.mp4";
  const SV1 = "https://res.cloudinary.com/demo/video/upload/s1.mp4";
  r = await save(WV, { salonId: String(wvs), services: [svc("video facial", { introVideo: MAIN, introVideoSeconds: 134,
    stepVideos: [{ title: " Cleansing ", url: SV1, durationSeconds: 22 }, { title: "Massage", url: SV1 }] })] });
  let vf = await dbSvc(wvs, "video facial");
  check("11.1", "intro length + step videos stored (trimmed, order kept)", r.status === 200 && vf?.introVideoSeconds === 134 &&
    vf?.stepVideos?.[0]?.title === "Cleansing" && vf.stepVideos[0].durationSeconds === 22 && vf.stepVideos[1].durationSeconds === null, vf);
  const vPub = (await call(`/api/discovery/salons/${wvs}/services`, null)).data?.services?.[0];
  check("11.2", "customer API now returns introVideo, its length and step videos", vPub?.introVideo === MAIN && vPub?.introVideoSeconds === 134 && vPub?.stepVideos?.length === 2, vPub);
  r = await review(WV, `?salonId=${wvs}&includeInactive=true`);
  const vList = r.data.data.services;
  r = await save(WV, { salonId: String(wvs), services: [{ ...asClientPayload(vList)[0], introVideo: MAIN }] });
  vf = await dbSvc(wvs, "video facial");
  check("11.3", "old client (keys omitted) keeps length + step videos", r.status === 200 && vf?.introVideoSeconds === 134 && vf?.stepVideos?.length === 2, vf);
  r = await save(WV, { salonId: String(wvs), services: [{ ...asClientPayload(vList)[0], introVideo: null }] });
  check("11.4", "removing the intro video clears its length", r.status === 200 && (await dbSvc(wvs, "video facial"))?.introVideoSeconds === null);
  const vBad = (sv) => save(WV, { salonId: String(wvs), services: [{ ...asClientPayload(vList)[0], stepVideos: sv }] });
  check("11.5", "step video without title / non-https / 6 videos → 400", (await vBad([{ url: SV1 }])).status === 400 &&
    (await vBad([{ title: "A", url: "http://x/y.mp4" }])).status === 400 && (await vBad(Array.from({ length: 6 }, (_, i) => ({ title: `S${i}`, url: SV1 })))).status === 400);
  check("11.6", "intro length 0 / 2.5 → 400", (await save(WV, { salonId: String(wvs), services: [{ ...asClientPayload(vList)[0], introVideo: MAIN, introVideoSeconds: 0 }] })).status === 400 &&
    (await save(WV, { salonId: String(wvs), services: [{ ...asClientPayload(vList)[0], introVideo: MAIN, introVideoSeconds: 2.5 }] })).status === 400);

  //////////////////////////////////////////////////////////////
  section("Before & After — up to 4 complete pairs");
  const BA = await mkOwner();
  const bas = await mkSalon(BA.u._id);
  const img = (n) => `https://res.cloudinary.com/demo/image/upload/${n}.jpg`;
  const pairs = [1, 2, 3].map((n) => ({ before: img(`b${n}`), after: img(`a${n}`) }));
  r = await save(BA, { salonId: String(bas), services: [svc("ba facial", { beforeAfterImages: pairs })] });
  check("12.1", "3 pairs stored in order", r.status === 200 && JSON.stringify((await dbSvc(bas, "ba facial"))?.beforeAfterImages) === JSON.stringify(pairs));
  check("12.2", "customer API returns all pairs", (await call(`/api/discovery/salons/${bas}/services`, null)).data?.services?.[0]?.beforeAfterImages?.length === 3);
  const baBad = (v) => save(BA, { salonId: String(bas), services: [svc("ba facial", { beforeAfterImages: v })] });
  check("12.3", "5 pairs / half pair / non-link → 400, nothing changed",
    (await baBad([...pairs, ...pairs.slice(0, 2)])).status === 400 && (await baBad([{ before: img("x") }])).status === 400 &&
    (await baBad([{ before: "javascript:x", after: img("z") }])).status === 400 && (await dbSvc(bas, "ba facial"))?.beforeAfterImages?.length === 3);

  //////////////////////////////////////////////////////////////
  section("Cover photo + gallery — https only, max 8, no duplicates");
  const GL = await mkOwner();
  const gls = await mkSalon(GL.u._id);
  const g = (n) => `https://res.cloudinary.com/demo/image/upload/g${n}.jpg`;
  r = await save(GL, { salonId: String(gls), services: [svc("gallery facial", { thumbnailImage: g(0), images: [g(1), g(2), g(1), g(3)] })] });
  let gf = await dbSvc(gls, "gallery facial");
  check("13.1", "cover + gallery stored in order, duplicate dropped", r.status === 200 && gf?.thumbnailImage === g(0) && JSON.stringify(gf?.images) === JSON.stringify([g(1), g(2), g(3)]), gf);
  const glBad = (patch) => save(GL, { salonId: String(gls), services: [svc("gallery facial", patch)] });
  check("13.2", "9 gallery photos → 400", (await glBad({ images: Array.from({ length: 9 }, (_, i) => g(i)) })).status === 400);
  check("13.3", "non-link / video URL in gallery or cover → 400",
    (await glBad({ images: ["javascript:alert(1)"] })).status === 400 && (await glBad({ thumbnailImage: "https://res.cloudinary.com/x/video/upload/v.mp4" })).status === 400);
  check("13.4", "nothing changed after rejected saves", JSON.stringify((await dbSvc(gls, "gallery facial"))?.images) === JSON.stringify([g(1), g(2), g(3)]));
  r = await glBad({ thumbnailImage: "http://legacy.example/cover.jpg", images: ["http://legacy.example/1.jpg"] });
  check("13.5", "older http photo links still save (never block a catalogue save)", r.status === 200, r.status);

  //////////////////////////////////////////////////////////////
  section("Need to Know — preCare / postCare / safetyNotes (optional, ≤6 × ≤120)");
  const NK = await mkOwner();
  const nks = await mkSalon(NK.u._id);
  r = await save(NK, { salonId: String(nks), services: [svc("care facial", { suitableFor: ["Oily Skin"],
    preCare: [" Arrive with a clean face ", "arrive with a clean face", ""], postCare: ["Avoid sun for 24 hours"], safetyNotes: ["Single-use sponges"] })] });
  let nf = await dbSvc(nks, "care facial");
  check("14.1", "points stored trimmed; blank + duplicate dropped", r.status !== 200 ? false : JSON.stringify(nf?.preCare) === JSON.stringify(["Arrive with a clean face"]) &&
    nf?.postCare?.[0] === "Avoid sun for 24 hours" && nf?.safetyNotes?.[0] === "Single-use sponges", { status: r.status, nf: nf && { preCare: nf.preCare } , msg: r.data?.message });
  r = await review(NK, `?salonId=${nks}&includeInactive=true`);
  const nList = r.data.data.services;
  const nPub = (await call(`/api/discovery/salons/${nks}/services`, null)).data?.services?.[0];
  check("14.2", "owner review + customer API return all three lists (and suitableFor)", nList[0]?.postCare?.length === 1 && nPub?.safetyNotes?.length === 1 && nPub?.preCare?.length === 1 && nPub?.suitableFor?.[0] === "Oily Skin", nPub);
  r = await save(NK, { salonId: String(nks), services: [{ ...asClientPayload(nList)[0], suitableFor: ["Oily Skin"] }] });
  nf = await dbSvc(nks, "care facial");
  check("14.3", "old client (keys omitted) keeps the points", r.status === 200 && nf?.preCare?.length === 1 && nf?.postCare?.length === 1 && nf?.safetyNotes?.length === 1, nf);
  r = await save(NK, { salonId: String(nks), services: [{ ...asClientPayload(nList)[0], preCare: [] }] });
  check("14.4", "explicit [] clears that list only", r.status === 200 && (await dbSvc(nks, "care facial"))?.preCare?.length === 0 && (await dbSvc(nks, "care facial"))?.postCare?.length === 1);
  const nBad = (patch) => save(NK, { salonId: String(nks), services: [{ ...asClientPayload(nList)[0], ...patch }] });
  check("14.5", "7 points / 121 chars / non-text → 400, nothing changed",
    (await nBad({ postCare: Array.from({ length: 7 }, (_, i) => `P${i}`) })).status === 400 && (await nBad({ safetyNotes: ["x".repeat(121)] })).status === 400 &&
    (await nBad({ preCare: [5] })).status === 400 && (await dbSvc(nks, "care facial"))?.postCare?.length === 1);
} catch (e) {
  fail++;
  console.log(`  ❌ suite crashed: ${e.stack}`);
} finally {
  server.close();
  if (mongoose.connection.readyState === 1 && mongoose.connection.name === TEST_DB_NAME && TEST_DB_NAME_RE.test(mongoose.connection.name)) {
    await mongoose.connection.db.dropDatabase()
      .then(() => console.log(`\ncleanup: dropped test database ${TEST_DB_NAME}`))
      .catch((e) => console.log(`\ncleanup: could not drop test database (${e.message})`));
  } else {
    console.log("\ncleanup: skipped — connection is not the validated ztest_ database");
  }
  await mongoose.disconnect().catch(() => {});
  await redis.quit().catch(() => {});
}

console.log(`\n${pass}/${pass + fail} passed`);
process.exit(fail === 0 ? 0 : 1);
