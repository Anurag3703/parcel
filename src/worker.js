import { newVapid, sendPush, validEndpoint } from "./push.js";
import { checkClient, checkAuthData, verifyAssertion } from "./passkey.js";

const DAY = 86400e3;
const CHUNK = 8 * 1024 * 1024;
const MAX_FILE = 500 * 1024 * 1024;
const MAX_STORED = 5 * 1024 ** 3; // stay well inside R2's free allowance
// Hard monthly stops at 80% of R2's free allowance (1M writes, 10M reads), so usage can't turn into a bill.
const MAX_WRITES = 800e3, MAX_READS = 8e6;
const ID = /^[0-9a-f]{32}$/;

const json = (data, status = 200) => Response.json(data, { status, headers: { "Cache-Control": "no-store" } });
class Fail extends Error { constructor(status, msg) { super(msg); this.status = status; } }
const need = (ok, msg, status = 400) => { if (!ok) throw new Fail(status, msg); };
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const rand = (n) => hex(crypto.getRandomValues(new Uint8Array(n)));
const sha = async (s) => hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)));
const str = (v, max) => typeof v === "string" && v.length > 0 && v.length <= max;

let ready;
const init = (db) => (ready ??= db.batch([
  `CREATE TABLE IF NOT EXISTS devices (id TEXT PRIMARY KEY, name TEXT NOT NULL, token TEXT UNIQUE NOT NULL, push TEXT, created INTEGER, seen INTEGER)`,
  `CREATE TABLE IF NOT EXISTS transfers (id TEXT PRIMARY KEY, sender TEXT NOT NULL, targets TEXT NOT NULL, meta TEXT NOT NULL, size INTEGER, chunks INTEGER, status TEXT, created INTEGER, expires INTEGER)`,
  `CREATE TABLE IF NOT EXISTS config (k TEXT PRIMARY KEY, v TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS attempts (ip TEXT, at INTEGER)`,
  `CREATE TABLE IF NOT EXISTS passkeys (id TEXT PRIMARY KEY, spki TEXT NOT NULL, wrapped TEXT NOT NULL, created INTEGER)`,
  `CREATE TABLE IF NOT EXISTS receipts (transfer TEXT, device TEXT, at INTEGER, PRIMARY KEY (transfer, device))`,
  `CREATE TABLE IF NOT EXISTS counters (month TEXT, kind TEXT, n INTEGER, PRIMARY KEY (month, kind))`,
  `CREATE TABLE IF NOT EXISTS joins (id TEXT PRIMARY KEY, secret TEXT NOT NULL, name TEXT NOT NULL, pub TEXT NOT NULL, place TEXT, ip TEXT, status TEXT, wrapped TEXT, expires INTEGER)`,
  `CREATE TABLE IF NOT EXISTS challenges (c TEXT PRIMARY KEY, expires INTEGER)`,
].map((s) => db.prepare(s))).catch((e) => { ready = null; throw e; }));

async function vapidKeys(db) {
  const get = () => db.prepare("SELECT v FROM config WHERE k='vapid'").first("v");
  let v = await get();
  if (!v) {
    await db.prepare("INSERT OR IGNORE INTO config VALUES ('vapid', ?)").bind(JSON.stringify(await newVapid())).run();
    v = await get();
  }
  return JSON.parse(v);
}

async function notify(env, origin, devices, payload) {
  const vapid = await vapidKeys(env.DB);
  return Promise.all(devices.map(async (d) => {
    try {
      const r = await sendPush(JSON.parse(d.push), JSON.stringify(payload), vapid, origin);
      if (r.status === 404 || r.status === 410) await env.DB.prepare("UPDATE devices SET push=NULL WHERE id=?").bind(d.id).run();
      if (!r.ok) console.log("push failed", r.status, await r.text());
      return r.ok;
    } catch (e) { console.log("push error", e.message); return false; }
  }));
}

async function addDevice(db, name) {
  const id = rand(8), token = rand(32), now = Date.now();
  await db.prepare("INSERT INTO devices (id,name,token,created,seen) VALUES (?,?,?,?,?)").bind(id, name, await sha(token), now, now).run();
  return { deviceId: id, token };
}

async function count(db, kind, max) {
  const n = await db.prepare("INSERT INTO counters VALUES (?,?,1) ON CONFLICT DO UPDATE SET n=n+1 RETURNING n")
    .bind(new Date().toISOString().slice(0, 7), kind).first("n");
  need(n <= max, "This month's free allowance is used up. Parcel is paused until next month so you aren't charged.", 429);
}

const keys = (t) => Array.from({ length: t.chunks }, (_, n) => `${t.id}/${n}`);

async function api(req, env, ctx) {
  const db = env.DB, url = new URL(req.url), now = Date.now();
  const [, , a, b, c] = url.pathname.split("/");
  const route = `${req.method} ${a}`;
  const body = async () => {
    need(Number(req.headers.get("content-length") || 0) < 20000, "Request too large", 413);
    const v = await req.json().catch(() => null);
    need(v && typeof v === "object", "Bad request");
    return v;
  };
  await init(db);

  const claimed = async () => (await db.prepare("SELECT COUNT(*) n FROM passkeys").first("n")) > 0;
  // Checks type, origin and a single-use challenge, whatever the ceremony.
  const spend = async (clientData, type) => {
    const c = checkClient(clientData, type, url.origin);
    need(c, "Passkey check failed. Try again.", 403);
    const row = await db.prepare("DELETE FROM challenges WHERE c=? AND expires>? RETURNING c").bind(c, now).first();
    need(row, "That took too long. Try again.", 403);
  };

  const asking = async () => (await db.prepare("SELECT v FROM config WHERE k='asking'").first("v")) !== "0";
  const pushable = async (except = "") => (await db.prepare("SELECT id,push FROM devices WHERE push IS NOT NULL AND id!=?").bind(except).all()).results;

  if (route === "GET status") return json({ claimed: await claimed() });

  if (route === "POST challenge") {
    const ip = req.headers.get("cf-connecting-ip") || "local";
    await db.batch([
      db.prepare("DELETE FROM attempts WHERE at < ?").bind(now - 6e5),
      db.prepare("DELETE FROM challenges WHERE expires < ?").bind(now),
      db.prepare("INSERT INTO attempts VALUES (?,?)").bind(ip, now),
    ]);
    need(await db.prepare("SELECT COUNT(*) n FROM attempts WHERE ip=?").bind(ip).first("n") <= 30, "Too many attempts. Wait 10 minutes.", 429);
    const c = rand(32);
    await db.prepare("INSERT INTO challenges VALUES (?,?)").bind(c, now + 3e5).run();
    return json({ challenge: c });
  }

  // The first passkey claims this Parcel. After that, registration is closed.
  if (route === "POST register") {
    const { id, spki, clientData, authData, wrapped, name } = await body();
    need(str(id, 1400) && str(spki, 400) && str(clientData, 2000) && str(authData, 4000) && str(wrapped, 200) && str(name, 40), "Bad request");
    need(!(await claimed()), "This Parcel already has an owner.", 409);
    await spend(clientData, "webauthn.create");
    need(await checkAuthData(authData, url.hostname), "Passkey check failed. Try again.", 403);
    const r = await db.prepare("INSERT INTO passkeys SELECT ?,?,?,? WHERE NOT EXISTS (SELECT 1 FROM passkeys)").bind(id, spki, wrapped, now).run();
    need(r.meta.changes === 1, "This Parcel already has an owner.", 409);
    return json(await addDevice(db, name));
  }

  if (route === "POST login") {
    const { id, clientData, authData, signature, name } = await body();
    need(str(id, 1400) && str(clientData, 2000) && str(authData, 4000) && str(signature, 400) && str(name, 40), "Bad request");
    await spend(clientData, "webauthn.get");
    const k = await db.prepare("SELECT * FROM passkeys WHERE id=?").bind(id).first();
    need(k && await checkAuthData(authData, url.hostname) && await verifyAssertion(k.spki, authData, clientData, signature), "That passkey doesn't belong to this Parcel.", 403);
    const added = await addDevice(db, name);
    ctx.waitUntil(notify(env, url.origin, await pushable(added.deviceId), { joined: name }));
    return json({ ...added, wrapped: k.wrapped });
  }

  // A device without the passkey asks; someone on a connected device allows or denies it.
  if (route === "POST ask" && !b) {
    const { name, pub } = await body();
    need(str(name, 40) && /^[A-Za-z0-9_-]{87}$/.test(pub || ""), "Bad request");
    need(await claimed(), "Set up Parcel first.", 409);
    need(await asking(), "This Parcel isn't taking new devices right now.", 403);
    const ip = req.headers.get("cf-connecting-ip") || "local", from = now - 6e5;
    need(!(await db.prepare("SELECT 1 FROM attempts WHERE ip=? AND at>?").bind(`deny:${ip}`, now).first()), "This request was denied. Try again later.", 403);
    await db.prepare("INSERT INTO attempts VALUES (?,?)").bind(`ask:${ip}`, now).run();
    const n = await db.prepare("SELECT COUNT(*) everyone, SUM(ip=?) mine FROM attempts WHERE ip LIKE 'ask:%' AND at>?").bind(`ask:${ip}`, from).first();
    need(n.mine <= 3 && n.everyone <= 8, "Too many requests. Wait 10 minutes.", 429);
    const id = rand(16), secret = rand(32);
    const place = [req.cf?.city, req.cf?.country].filter(Boolean).join(", ").slice(0, 80);
    await db.batch([
      db.prepare("DELETE FROM joins WHERE expires<?").bind(now),
      db.prepare("INSERT INTO joins VALUES (?,?,?,?,?,?,'pending',NULL,?)").bind(id, await sha(secret), name, pub, place, ip, now + 6e5),
    ]);
    ctx.waitUntil(notify(env, url.origin, await pushable(), { join: name, place }));
    return json({ id, secret });
  }
  if (route === "POST ask" && ID.test(b) && (c === "check" || c === "cancel")) {
    const { secret } = await body();
    need(str(secret, 64), "Bad request");
    const row = await db.prepare("SELECT * FROM joins WHERE id=? AND secret=? AND expires>?").bind(b, await sha(secret), now).first();
    need(row, "The request expired. Ask again.", 410);
    if (c === "check" && row.status === "pending") return json({ status: "pending" });
    // Deleting first makes an approval usable exactly once.
    const gone = await db.prepare("DELETE FROM joins WHERE id=? AND status=? RETURNING id").bind(b, row.status).first();
    if (c === "cancel" || !gone) return json({ status: "gone" });
    if (row.status !== "allowed") return json({ status: "denied" });
    return json({ status: "allowed", ...(await addDevice(db, row.name)), wrapped: row.wrapped });
  }

  // Everything below needs a paired device.
  const token = (req.headers.get("authorization") || "").replace(/^Bearer /, "");
  const me = token && await db.prepare("SELECT * FROM devices WHERE token=?").bind(await sha(token)).first();
  need(me, "This device isn't paired.", 401);
  if (now - me.seen > 6e4) await db.prepare("UPDATE devices SET seen=? WHERE id=?").bind(now, me.id).run();

  if (route === "GET me") {
    const [d, t, r, u, j] = await db.batch([
      db.prepare("SELECT id,name,seen,push IS NOT NULL AS push FROM devices ORDER BY created"),
      db.prepare(`SELECT id,sender,targets,meta,size,chunks,status,created,expires FROM transfers
        WHERE status!='uploading' AND (sender=?1 OR EXISTS (SELECT 1 FROM json_each(targets) WHERE value=?1))
        ORDER BY created DESC LIMIT 50`).bind(me.id),
      db.prepare("SELECT transfer,device FROM receipts"),
      db.prepare("SELECT COALESCE(SUM(size),0) n FROM transfers WHERE status!='expired'"),
      db.prepare("SELECT id,name,pub,place FROM joins WHERE status='pending' AND expires>? ORDER BY expires").bind(now),
    ]);
    return json({
      id: me.id, devices: d.results, vapid: (await vapidKeys(db)).publicKey, used: u.results[0].n, asks: j.results, asking: await asking(), limit: MAX_STORED,
      transfers: t.results.map((x) => ({ ...x, targets: JSON.parse(x.targets), got: r.results.filter((y) => y.transfer === x.id).map((y) => y.device), status: x.expires <= now ? "expired" : x.status })),
    });
  }

  if (route === "POST answer") {
    const { id, allow, wrapped } = await body();
    need(ID.test(id) && typeof allow === "boolean" && (!allow || str(wrapped, 400)), "Bad request");
    const row = await db.prepare("UPDATE joins SET status=?, wrapped=? WHERE id=? AND status='pending' AND expires>? RETURNING ip")
      .bind(allow ? "allowed" : "denied", allow ? wrapped : null, id, now).first();
    need(row, "That request was already answered or has expired.", 410);
    // A future timestamp keeps the block for an hour.
    if (!allow) await db.prepare("INSERT INTO attempts VALUES (?,?)").bind(`deny:${row.ip}`, now + 36e5).run();
    return json({ ok: true });
  }

  if (route === "POST asking") {
    const { on } = await body();
    await db.prepare("INSERT INTO config VALUES ('asking',?) ON CONFLICT DO UPDATE SET v=excluded.v").bind(on ? "1" : "0").run();
    return json({ ok: true });
  }

  if (route === "POST push") {
    const { sub } = await body();
    need(validEndpoint(sub?.endpoint) && str(sub?.keys?.p256dh, 200) && str(sub?.keys?.auth, 100), "Unsupported push service");
    await db.prepare("UPDATE devices SET push=? WHERE id=?")
      .bind(JSON.stringify({ endpoint: sub.endpoint, keys: { p256dh: sub.keys.p256dh, auth: sub.keys.auth } }), me.id).run();
    return json({ ok: true });
  }

  if (route === "PATCH devices") {
    const { name } = await body();
    need(str(name, 40), "Give this device a name.");
    await db.prepare("UPDATE devices SET name=? WHERE id=?").bind(name, b || "").run();
    return json({ ok: true });
  }

  if (route === "DELETE devices") {
    await db.prepare("DELETE FROM devices WHERE id=?").bind(b || "").run();
    return json({ ok: true });
  }

  if (route === "POST transfers" && !b) {
    const { id, targets, meta, size } = await body();
    need(ID.test(id) && str(meta, 2000) && Number.isInteger(size) && size >= 0, "Bad request");
    need(size <= MAX_FILE, "Files can be up to 500 MB.", 413);
    need(Array.isArray(targets) && targets.length > 0 && targets.length <= 20 && targets.every((x) => str(x, 32)), "Choose a device.");
    const known = (await db.prepare("SELECT id FROM devices").all()).results.map((x) => x.id);
    need(targets.every((x) => known.includes(x)), "One of those devices was removed.");
    const used = await db.prepare("SELECT COALESCE(SUM(size),0) n FROM transfers WHERE status!='expired'").first("n");
    need(used + size <= MAX_STORED, "Too much waiting to be collected. Delete some transfers first.", 507);
    const chunks = Math.max(1, Math.ceil(size / CHUNK));
    const r = await db.prepare("INSERT OR IGNORE INTO transfers VALUES (?,?,?,?,?,?,'uploading',?,?)")
      .bind(id, me.id, JSON.stringify([...new Set(targets)]), meta, size, chunks, now, now + DAY).run();
    need(r.meta.changes === 1, "Duplicate transfer", 409);
    return json({ chunks });
  }

  if (a === "transfers" && ID.test(b || "")) {
    const t = await db.prepare("SELECT * FROM transfers WHERE id=?").bind(b).first();
    const targets = t ? JSON.parse(t.targets) : [];
    need(t && (t.sender === me.id || targets.includes(me.id)), "Not found", 404);
    const n = Number(c);
    const chunkOk = /^\d+$/.test(c || "") && n < t.chunks;

    if (req.method === "DELETE" && !c) {
      await env.FILES.delete(keys(t));
      await db.batch([db.prepare("DELETE FROM transfers WHERE id=?").bind(b), db.prepare("DELETE FROM receipts WHERE transfer=?").bind(b)]);
      return json({ ok: true });
    }
    need(t.expires > now && t.status !== "expired", "This file has expired.", 410);

    if (req.method === "PUT" && chunkOk) {
      need(t.sender === me.id && t.status === "uploading", "Not allowed", 403);
      const plain = n < t.chunks - 1 ? CHUNK : t.size - n * CHUNK;
      need(Number(req.headers.get("content-length")) === plain + 28, "Wrong chunk size"); // 12-byte IV + 16-byte tag
      await count(db, "write", MAX_WRITES);
      await env.FILES.put(`${b}/${n}`, req.body);
      return json({ ok: true });
    }
    if (req.method === "POST" && c === "complete") {
      need(t.sender === me.id && t.status === "uploading", "Not allowed", 403);
      await count(db, "write", MAX_WRITES);
      need((await env.FILES.list({ prefix: `${b}/` })).objects.length === t.chunks, "Upload is incomplete", 409);
      await db.prepare("UPDATE transfers SET status='ready', expires=? WHERE id=?").bind(now + DAY, b).run();
      const to = (await pushable()).filter((d) => targets.includes(d.id));
      const sent = await notify(env, url.origin, to, { id: b, meta: t.meta, from: me.name });
      return json({ notified: sent.filter(Boolean).length, targets: targets.length });
    }
    if (req.method === "POST" && c === "got") {
      need(targets.includes(me.id), "Not allowed", 403);
      await db.prepare("INSERT OR IGNORE INTO receipts VALUES (?,?,?)").bind(b, me.id, now).run();
      return json({ ok: true });
    }
    if (req.method === "GET" && chunkOk) {
      need(t.status === "ready", "Not ready", 409);
      await count(db, "read", MAX_READS);
      const o = await env.FILES.get(`${b}/${n}`);
      need(o, "This file has expired.", 410);
      return new Response(o.body, { headers: { "Content-Type": "application/octet-stream", "Content-Length": String(o.size), "Cache-Control": "no-store" } });
    }
  }
  throw new Fail(404, "Not found");
}

async function cleanup(env) {
  const now = Date.now();
  await init(env.DB);
  const { results } = await env.DB.prepare("SELECT id,chunks FROM transfers WHERE expires<=? AND status!='expired' LIMIT 15").bind(now).all(); // 15 x 63 chunks stays under R2's 1000 keys per delete
  if (results.length) {
    await env.FILES.delete(results.flatMap(keys));
    await env.DB.batch(results.map((t) => env.DB.prepare("UPDATE transfers SET status='expired' WHERE id=?").bind(t.id)));
  }
  await env.DB.batch([
    env.DB.prepare("DELETE FROM transfers WHERE status='expired' AND created<?").bind(now - 7 * DAY),
    env.DB.prepare("DELETE FROM receipts WHERE transfer NOT IN (SELECT id FROM transfers)"),
    env.DB.prepare("DELETE FROM joins WHERE expires<?").bind(now),
  ]);
}

export default {
  async fetch(req, env, ctx) {
    if (!new URL(req.url).pathname.startsWith("/api/")) return env.ASSETS.fetch(req);
    try { return await api(req, env, ctx); }
    catch (e) {
      if (e instanceof Fail) return json({ error: e.message }, e.status);
      console.error(e);
      return json({ error: "Something went wrong on the server." }, 500);
    }
  },
  scheduled: (_e, env, ctx) => ctx.waitUntil(cleanup(env)),
};
