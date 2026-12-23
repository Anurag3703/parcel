const $ = (id) => document.getElementById(id);
const ios = /iPhone|iPad|iPod/.test(navigator.userAgent) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
const standalone = matchMedia("(display-mode: standalone)").matches || navigator.standalone === true;
let me, key, state, reg, busy = false, highlight = "", stream;
const unchecked = new Set(), saved = new Map();

const show = (id, on = true) => { $(id).hidden = !on; };
function say(text, bad = false) { $("msg").textContent = text; $("msg").className = bad ? "bad" : ""; show("msg", !!text); clearTimeout(say.t); if (text && !bad) say.t = setTimeout(() => show("msg", false), 6000); }
const guard = (fn) => async (...a) => { try { await fn(...a); } catch (e) { console.error(e); say(e.message || "Something went wrong.", true); } };
function el(tag, props = {}, ...kids) { const n = Object.assign(document.createElement(tag), props); n.append(...kids); return n; }
const size = (n) => n < 1e3 ? `${n} B` : n < 1e6 ? `${Math.round(n / 1e3)} KB` : `${(n / 1e6).toFixed(1)} MB`;
const ART = {
  phone: '<rect class="body" x="29" y="4" width="46" height="84" rx="9"/><rect class="screen" x="34" y="9" width="36" height="74" rx="4.500"/><path class="tick" d="m43 47 7 7 12-14"/>',
  tablet: '<rect class="body" x="20" y="4" width="64" height="84" rx="7"/><rect class="screen" x="26" y="10" width="52" height="72" rx="2.500"/><path class="tick" d="m43 47 7 7 12-14"/>',
  computer: '<path class="body" d="M16 20a6 6 0 0 1 6-6h60a6 6 0 0 1 6 6v50H16zM2 73h100l-5 9a4 4 0 0 1-3 2H10a4 4 0 0 1-3-2z"/><rect class="screen" x="21" y="19" width="62" height="46" rx="2"/><path class="tick" d="m43 43 7 7 12-14"/>',
};
const art = (k) => `<svg viewBox="0 0 104 92" aria-hidden="true">${ART[k]}</svg>`;
const kind = (name) => /pad|tab/i.test(name) ? "tablet" : /phone|pixel|galaxy|mobile/i.test(name) ? "phone" : "computer";
const isOpen = (d) => Date.now() - d.seen < 12e4; // an open app checks in every 30-60 seconds
function ago(t) { const m = Math.floor((Date.now() - t) / 6e4); return m < 2 ? "just now" : m < 60 ? `${m} min ago` : m < 1440 ? `${Math.floor(m / 60)} h ago` : `${Math.floor(m / 1440)} d ago`; }

async function call(method, path, data, raw) {
  const headers = {};
  if (me) headers.Authorization = `Bearer ${me.token}`;
  if (data && !raw) { headers["Content-Type"] = "application/json"; data = JSON.stringify(data); }
  let r;
  try { r = await fetch(`/api/${path}`, { method, headers, body: data }); }
  catch { throw new Error("Can't reach the server. Check your connection."); }
  if (r.ok) return r;
  const err = Object.assign(new Error((await r.json().catch(() => ({}))).error || `Error ${r.status}`), { status: r.status });
  if (r.status === 401 && me) { await clearIdentity(); me = null; await start(); }
  throw err;
}

// ---- Pairing ----
const deviceName = () => { const n = $("name").value.trim(); if (!n) throw new Error("Give this device a name."); return n; };
async function join(identity) {
  await saveIdentity(identity);
  navigator.storage?.persist?.();
  history.replaceState(null, "", "/");
  say(""); await start();
}
async function pair(input) {
  const code = cleanCode(input);
  if (code.length !== 16) throw new Error("The pairing code has 16 characters.");
  const name = deviceName(), k = await codeKeys(code);
  const r = await (await call("POST", "claim", { lookup: k.lookup, name })).json();
  await join({ id: r.deviceId, token: r.token, key: new Uint8Array(await open_(k.wrap, unb64(r.wrapped), "pair")) });
}
$("pairForm").onsubmit = (e) => { e.preventDefault(); guard(pair)($("code").value); };
const b64url = (b) => b64(b).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const PRF = { prf: { eval: { first: enc.encode("parcel-unlock-v1") } } };
const bio = /iPhone/.test(navigator.userAgent) ? "Face ID" : ios ? "Face ID or Touch ID" : "Touch ID or passkey";
let claimed = false, pending = null;
async function ask(kind, options) {
  if (!window.PublicKeyCredential) throw new Error("This browser doesn't support passkeys. Update it, or use a one-time code.");
  const { challenge } = await (await call("POST", "challenge")).json();
  const publicKey = { challenge: Uint8Array.from(challenge.match(/../g), (x) => parseInt(x, 16)), extensions: PRF, ...options };
  try { return await navigator.credentials[kind]({ publicKey }); }
  catch (e) { throw e.name === "NotAllowedError" ? new Error("That was cancelled or timed out. Tap the button to try again.") : e; }
}
// The passkey itself yields a secret that never reaches the server; it unlocks the file key.
const unlockKey = (cred) => {
  const r = cred.getClientExtensionResults().prf?.results?.first;
  return r && crypto.subtle.importKey("raw", r, "HKDF", false, ["deriveKey"]).then((k) => crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: enc.encode("parcel"), info: enc.encode("wrap") }, k, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]));
};
const getPasskey = (allowCredentials = []) => ask("get", { rpId: location.hostname, userVerification: "required", allowCredentials });
const OLD = "This browser can't unlock files with a passkey. Update it (iOS 18 or macOS 15 and later work)";

async function finishSetup(cred, wrap, name) {
  const raw = crypto.getRandomValues(new Uint8Array(32)), r = cred.response;
  const d = await (await call("POST", "register", {
    id: cred.id, spki: b64url(r.getPublicKey()), clientData: b64url(r.clientDataJSON), authData: b64url(r.getAuthenticatorData()),
    wrapped: b64(await seal(wrap, raw, "passkey")), name,
  })).json();
  pending = null;
  await join({ id: d.deviceId, token: d.token, key: raw });
}
$("passkey").onclick = guard(async () => {
  const name = deviceName();
  $("passkey").disabled = true;
  try {
    if (claimed) {
      const c = await getPasskey(), wrap = await unlockKey(c), r = c.response;
      if (!wrap) throw new Error(`${OLD}, or use a one-time code.`);
      const d = await (await call("POST", "login", { id: c.id, clientData: b64url(r.clientDataJSON), authData: b64url(r.authenticatorData), signature: b64url(r.signature), name })).json();
      return await join({ id: d.deviceId, token: d.token, key: new Uint8Array(await open_(wrap, unb64(d.wrapped), "passkey")) });
    }
    if (!pending) {
      const c = await ask("create", {
        rp: { id: location.hostname, name: "Parcel" },
        user: { id: crypto.getRandomValues(new Uint8Array(16)), name: "My devices", displayName: "My devices" },
        pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        authenticatorSelection: { residentKey: "required", userVerification: "required" },
      });
      if (c.getClientExtensionResults().prf?.enabled === false) throw new Error(`${OLD}.`);
      const wrap = await unlockKey(c);
      if (wrap) return await finishSetup(c, wrap, name);
      // Some browsers only release the secret on a sign-in, which needs its own tap.
      pending = c;
      $("passkey").textContent = "Confirm to finish";
      return say("Passkey saved. Tap once more to finish.");
    }
    const wrap = await unlockKey(await getPasskey([{ type: "public-key", id: pending.rawId }]));
    if (!wrap) throw new Error(`${OLD}.`);
    await finishSetup(pending, wrap, name);
  } catch (e) {
    if (e.status) { pending = null; claimed = (await (await call("GET", "status")).json()).claimed; labelWelcome(); }
    throw e;
  } finally { $("passkey").disabled = false; }
});
function labelWelcome() {
  $("welcomeTitle").textContent = claimed ? "Connect this device" : "Set up Parcel";
  $("welcomeText").textContent = claimed
    ? "Use the passkey you made for Parcel. If it's on your phone, choose the phone option and scan the code your browser shows."
    : "Create one passkey and use it to connect all your devices. iCloud Keychain shares it with devices on the same Apple Account.";
  $("passkey").textContent = claimed ? `Continue with ${bio}` : `Set up with ${bio}`;
  show("other", claimed);
}
const drawQr = (id, text) => { const q = qrcode(0, "M"); q.addData(text); q.make(); $(id).innerHTML = q.createSvgTag({ cellSize: 4, margin: 16, scalable: true }); };
$("openDevices").onclick = () => { drawQr("siteQr", location.origin); $("siteUrl").textContent = location.host; show("pairing", false); $("devicesDialog").showModal(); };
$("closeDevices").onclick = () => $("devicesDialog").close();
$("devicesDialog").onclick = (e) => { if (e.target === $("devicesDialog")) $("devicesDialog").close(); };
$("useCode").onclick = guard(async () => {
  const code = newCode(), k = await codeKeys(code);
  await call("POST", "pair", { lookup: k.lookup, wrapped: b64(await seal(k.wrap, me.key, "pair")) });
  drawQr("qr", `${location.origin}/#pair=${code}`);
  $("pairCode").textContent = code.match(/.{4}/g).join("-");
  show("pairing");
});
function stopScan() { stream?.getTracks().forEach((t) => t.stop()); stream = null; show("scanner", false); }
$("stopScan").onclick = stopScan;
$("scan").onclick = guard(async () => {
  deviceName();
  try { stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" } }); }
  catch { throw new Error("Camera not available. Type the code instead."); }
  show("scanner");
  const v = $("video"), c = document.createElement("canvas"), x = c.getContext("2d", { willReadFrequently: true });
  v.srcObject = stream; await v.play();
  const tick = () => {
    if (!stream) return;
    if (v.videoWidth) {
      const s = Math.min(1, 640 / v.videoWidth);
      c.width = v.videoWidth * s; c.height = v.videoHeight * s;
      x.drawImage(v, 0, 0, c.width, c.height);
      const m = jsQR(x.getImageData(0, 0, c.width, c.height).data, c.width, c.height)?.data.match(/#pair=([A-Z0-9]{16})$/);
      if (m) { stopScan(); return guard(pair)(m[1]); }
    }
    setTimeout(tick, 150);
  };
  tick();
});

// ---- Notifications ----
async function syncPush() {
  if (!reg?.pushManager || !("Notification" in window)) return show("notify", false);
  show("notify", Notification.permission === "default");
  if (Notification.permission !== "granted") return;
  const want = state.vapid, opts = { userVisibleOnly: true, applicationServerKey: unb64(want.replace(/-/g, "+").replace(/_/g, "/")) };
  let sub = await reg.pushManager.getSubscription();
  if (sub && b64(sub.options.applicationServerKey) !== b64(opts.applicationServerKey)) { await sub.unsubscribe(); sub = null; }
  sub ??= await reg.pushManager.subscribe(opts);
  await call("POST", "push", { sub: sub.toJSON() });
}
$("enable").onclick = guard(async () => {
  if (await Notification.requestPermission() !== "granted") throw new Error("Notifications are off. You can allow them in this device's settings.");
  await syncPush(); await refresh(); say("Notifications are on.");
});

// ---- The sky: devices sit on an arc above the parcel, joined by flight paths ----
const still = matchMedia("(prefers-reduced-motion: reduce)");
let places = new Map();
function arrange() {
  const s = $("stage"), W = s.clientWidth, H = s.clientHeight, list = [...document.querySelectorAll(".device")];
  if (!W) return;
  const z = W >= 900 ? 1.5 : 1, hub = { x: W / 2, y: H - (z > 1 ? 195 : 165) }, n = list.length, rx = Math.min(W / 2 - 66, 460), ry = hub.y - (z > 1 ? 150 : 142);
  const spread = n < 2 ? 0 : Math.min(138, 43 * n);
  places = new Map();
  $("routes").replaceChildren(...list.map((d, i) => {
    const a = (-90 + (n < 2 ? 0 : spread * (i / (n - 1) - 0.5))) * Math.PI / 180, k = n > 4 && i % 2 ? 0.58 : 1;
    const x = hub.x + rx * k * Math.cos(a), y = hub.y + ry * k * Math.sin(a);
    d.style.left = `${x}px`; d.style.top = `${y}px`;
    const drop = 38 * (z > 1 ? 1.2 : 1), dx = x - hub.x, dy = y + drop - hub.y, len = Math.hypot(dx, dy) || 1;
    const from = [hub.x + dx / len * 78 * z, hub.y + dy / len * 62 * z], to = [x - dx / len * 62 * z, y + drop - dy / len * 62 * z];
    const bend = (dx < -8 ? 1 : -1) * len * 0.16;
    const p = document.createElementNS("http://www.w3.org/2000/svg", "path");
    p.setAttribute("d", `M${from} Q${(from[0] + to[0]) / 2 - dy / len * bend * -1} ${(from[1] + to[1]) / 2 - Math.abs(bend)} ${to}`);
    const input = d.querySelector("input");
    p.classList.toggle("off", !input.checked);
    places.set(input.value, { path: p, el: d });
    return p;
  }));
}
new ResizeObserver(arrange).observe($("stage"));

// A parcel's place on the path is the real progress; it only eases between updates.
function fly(ids, { back = false } = {}) {
  let goal = 0, shown = 0, over = false, done;
  const landed = new Promise((r) => { done = r; });
  const minis = ids.map((id) => [id, el("span", { className: "mini" })]);
  $("flights").append(...minis.map((m) => m[1]));
  let last = performance.now();
  const step = (t) => {
    const dt = Math.min(0.05, (t - last) / 1000); last = t;
    shown = still.matches ? goal : Math.min(goal, shown + Math.max(0.12, (goal - shown) * 5) * dt * (goal > shown ? 1 : 0));
    for (const [id, m] of minis) {
      const p = places.get(id)?.path;
      if (!p) { m.hidden = true; continue; }
      const at = p.getPointAtLength(p.getTotalLength() * (back ? 1 - shown : shown));
      m.style.transform = `translate(${at.x}px, ${at.y}px) rotate(${Math.sin(shown * 9) * 7}deg)`;
    }
    if (over || (goal === 1 && shown > 0.995)) {
      minis.forEach(([id, m]) => { m.remove(); if (!over && !back) { const d = places.get(id)?.el; d?.classList.add("landed"); setTimeout(() => d?.classList.remove("landed"), 600); } });
      return done();
    }
    requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
  return { to: (v) => { goal = Math.max(goal, Math.min(1, v)); }, cancel: () => { over = true; }, landed };
}

// ---- Sending ----
function putChunk(id, n, data, onProgress) { // XHR, because fetch can't report upload progress
  return new Promise((res, rej) => {
    const x = new XMLHttpRequest();
    x.open("PUT", `/api/transfers/${id}/${n}`);
    x.setRequestHeader("Authorization", `Bearer ${me.token}`);
    x.upload.onprogress = (e) => { if (e.lengthComputable) onProgress(e.loaded / e.total); };
    x.onerror = () => rej(new Error("The connection dropped. Check it and send again."));
    x.onload = () => {
      if (x.status < 300) return res();
      let m; try { m = JSON.parse(x.responseText).error; } catch {}
      rej(Object.assign(new Error(m || `Error ${x.status}`), { status: x.status }));
    };
    x.send(data);
  });
}
async function sendOne(blob, info, targets) {
  if (blob.size > 100 * 1024 * 1024) throw new Error(`${info.name} is over 100 MB.`);
  const id = toHex(crypto.getRandomValues(new Uint8Array(16)));
  const meta = await sealMeta(key, id, info);
  const { chunks } = await (await call("POST", "transfers", { id, targets, meta, size: blob.size })).json();
  const flight = fly(targets);
  try {
    for (let n = 0; n < chunks; n++) {
      const part = await seal(key, await blob.slice(n * CHUNK, (n + 1) * CHUNK).arrayBuffer(), `${id}:${n}/${chunks}`);
      for (let tries = 0; ; tries++) {
        try { await putChunk(id, n, part, (f) => flight.to((n + f) / chunks * 0.96)); break; }
        catch (e) { if (tries >= 2 || (e.status && e.status < 500)) throw e; await new Promise((r) => setTimeout(r, 1000 * (tries + 1))); }
      }
    }
    const r = await (await call("POST", `transfers/${id}/complete`)).json();
    flight.to(1);
    if (document.visibilityState === "visible") await flight.landed;
    else flight.cancel();
    return r;
  } catch (e) { flight.cancel(); call("DELETE", `transfers/${id}`).catch(() => {}); throw e; }
}
const chosen = () => [...document.querySelectorAll("#targets input:checked")].map((i) => i.value);
const nameList = (ids) => new Intl.ListFormat("en").format(ids.map((id) => state.devices.find((d) => d.id === id)?.name || "removed device"));
async function sendAll(items, targets = chosen()) {
  if (!items.length) return false;
  if (busy) throw new Error("Still sending the last one. Try again in a moment.");
  if (!targets.length) throw new Error(state.devices.length < 2 ? "Add another device first." : "Choose a device to send to.");
  busy = true; say(""); $("stage").classList.add("sending");
  try {
    let quiet = false;
    for (const [i, [blob, info]] of items.entries()) {
      $("hubTitle").textContent = items.length > 1 ? `Sending ${i + 1} of ${items.length}` : "Sending";
      $("dropTo").textContent = info.name;
      const r = await sendOne(blob, info, targets);
      quiet ||= r.notified < r.targets;
    }
    say(`Sent to ${nameList(targets)}.${quiet ? " Not every device could be notified, but it's there when you open Parcel." : ""}`);
    return true;
  } finally { busy = false; $("stage").classList.remove("sending"); $("file").value = ""; describeTargets(); await refresh().catch(() => {}); }
}
const sendFiles = guard((list, targets) => sendAll([...list].map((f) => [f, { name: f.name.slice(0, 200), type: f.type.slice(0, 100) }]), targets));
const sendText = (text) => sendAll([[new Blob([text]), { name: text.replace(/\s+/g, " ").slice(0, 60), kind: "text" }]]);
$("file").onchange = (e) => sendFiles(e.target.files);
$("noteForm").onsubmit = (e) => { e.preventDefault(); guard(async () => { const t = $("note").value.trim(); if (t && await sendText(t)) $("note").value = ""; })(); };
$("note").onkeydown = (e) => { if (e.key === "Enter" && !e.shiftKey && !e.isComposing && !ios) { e.preventDefault(); $("noteForm").requestSubmit(); } };
addEventListener("paste", (e) => { if (me && e.clipboardData?.files.length) { e.preventDefault(); sendFiles(e.clipboardData.files); } });

// Drop anywhere for the chosen devices, or straight onto one device for just that one.
const overDevice = (e) => e.target.closest?.(".device");
const endDrag = () => { $("stage").classList.remove("open"); document.querySelectorAll(".over").forEach((d) => d.classList.remove("over")); if (state && !busy) describeTargets(); };
addEventListener("dragover", (e) => {
  e.preventDefault();
  if (!me || busy) return;
  const d = overDevice(e);
  $("stage").classList.add("open");
  document.querySelectorAll(".device").forEach((x) => x.classList.toggle("over", x === d));
  $("hubTitle").textContent = "Drop to send";
  $("dropTo").textContent = d ? `Only to ${nameList([d.querySelector("input").value])}` : chosen().length ? `To ${nameList(chosen())}` : "Drop onto a device";
});
addEventListener("dragleave", (e) => { if (!e.relatedTarget) endDrag(); });
addEventListener("drop", (e) => {
  e.preventDefault();
  const d = overDevice(e), files = e.dataTransfer.files;
  endDrag();
  if (me && files.length) sendFiles(files, d ? [d.querySelector("input").value] : undefined);
});

// ---- Receiving ----
function saveToDisk(file) {
  const url = URL.createObjectURL(file);
  const a = el("a", { href: url, download: file.name });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 6e4);
}
async function save(file) {
  if (ios && navigator.canShare?.({ files: [file] })) {
    try { await navigator.share({ files: [file] }); } catch (e) { if (e.name !== "AbortError") throw e; }
  } else saveToDisk(file);
}
async function fetchBlobParts(t, onChunk) {
  const parts = [];
  for (let n = 0; n < t.chunks; n++) {
    onChunk?.(n);
    parts.push(await open_(key, await (await call("GET", `transfers/${t.id}/${n}`)).arrayBuffer(), `${t.id}:${n}/${t.chunks}`));
  }
  if (!t.got.includes(me.id) && t.targets.includes(me.id)) { t.got.push(me.id); call("POST", `transfers/${t.id}/got`).catch(() => {}); }
  return parts;
}
async function download(t, meta, btn) {
  btn.disabled = true;
  try {
    const parts = await fetchBlobParts(t, (n) => { btn.textContent = `${Math.round(100 * n / t.chunks)}%`; });
    const file = new File(parts, meta.name, { type: meta.type || "application/octet-stream" });
    // iOS only opens the share sheet straight after a tap, so it needs a second one.
    if (ios) { saved.clear(); saved.set(t.id, file); } else saveToDisk(file);
  } finally { btn.disabled = false; await renderFiles(); }
}
const texts = new Map();
async function noteText(t) {
  if (!texts.has(t.id)) texts.set(t.id, await new Blob(await fetchBlobParts(t)).text());
  return texts.get(t.id);
}

// ---- Rendering ----
const postmark = (t, live) => {
  const left = live ? Math.max(0, (t.expires - Date.now()) / 864e5) : 0, h = Math.ceil(left * 24);
  return `<svg class="mark" viewBox="0 0 58 58" role="img" aria-label="${live ? `${h} hours left` : "Expired"}"><circle cx="29" cy="29" r="25"/>${live ? `<circle class="left" cx="29" cy="29" r="25" pathLength="100" stroke-dasharray="${Math.max(1, left * 100)} 100" transform="rotate(-90 29 29)"/><text x="29" y="34.500">${h}h</text>` : '<text x="29" y="34.500">–</text>'}</svg>`;
};
let renderNo = 0;
async function renderFiles() {
  const turn = ++renderNo;
  const rows = await Promise.all(state.transfers.map(async (t) => {
    const meta = await openMeta(key, t.id, t.meta).catch(() => ({ name: "Can't be opened on this device" }));
    const live = t.expires > Date.now() && t.status === "ready", mine = t.sender === me.id, forMe = t.targets.includes(me.id);
    const got = t.targets.filter((x) => t.got.includes(x));
    const who = mine ? `To ${nameList(t.targets)}` : `From ${nameList([t.sender])}`;
    const isNote = meta.kind === "text", text = isNote && live ? await noteText(t).catch(() => null) : null;
    const status = !live ? "Expired" : mine ? got.length ? `Opened on ${nameList(got)}` : "Not opened yet" : isNote ? "Note" : size(t.size);
    const actions = el("div", { className: "actions" });
    const add = (label, cls, fn) => { const b = el("button", { textContent: label, className: cls, ariaLabel: `${label} ${meta.name}` }); b.onclick = guard(() => fn(b)); actions.append(b); };
    if (text !== null) {
      if (/^https?:\/\/\S+$/i.test(text)) add("Open link", "primary", () => { window.open(text, "_blank", "noopener"); });
      add("Copy", text && /^https?:/i.test(text) ? "" : "primary", async () => { await navigator.clipboard.writeText(text); say("Copied."); });
    } else if (live && forMe && !isNote) {
      const f = saved.get(t.id);
      add(f ? "Save" : "Download", "primary", (b) => f ? save(f) : download(t, meta, b));
    }
    add("Delete", "quiet", async () => { if (confirm(`Delete "${meta.name}" for every device?`)) { await call("DELETE", `transfers/${t.id}`); await refresh(); } });
    const li = el("li", { className: `${t.id === highlight ? "hit" : ""} ${live ? "" : "past"}`, innerHTML: postmark(t, live) });
    li.append(el("div", { className: "info" }, text !== null ? el("div", { className: "text" }, text) : el("b", {}, meta.name), el("small", {}, who), el("small", {}, status)), actions);
    return li;
  }));
  if (turn !== renderNo) return; // a newer render already started
  $("files").replaceChildren(...(rows.length ? rows : [el("li", { className: "dim" }, "Nothing here yet. Send a file, a note or a link and it stays here for 24 hours.")]));
  if (highlight) { document.querySelector(".hit")?.scrollIntoView({ block: "center" }); setTimeout(() => { highlight = ""; }, 5000); }
}
function describeTargets() {
  if (busy) return;
  const on = chosen();
  $("hubTitle").textContent = "Choose files";
  $("dropTo").textContent = on.length ? `Going to ${nameList(on)}` : state.devices.length > 1 ? "Tap a device first" : "Open Devices to add another one";
}
let known = null;
async function refresh() {
  state = await (await call("GET", "me")).json();
  const others = state.devices.filter((d) => d.id !== me.id);
  const focused = document.activeElement?.closest("#targets") && document.activeElement.value;
  $("targets").replaceChildren(...others.map((d) => {
    const i = el("input", { type: "checkbox", value: d.id, checked: !unchecked.has(d.id), className: "sr" });
    i.onchange = () => { i.checked ? unchecked.delete(d.id) : unchecked.add(d.id); arrange(); describeTargets(); };
    const l = el("label", { className: "device", innerHTML: art(kind(d.name)) });
    l.append(i, el("b", {}, d.name), el("small", { className: isOpen(d) ? "on" : "" }, isOpen(d) ? "Open now" : `Seen ${ago(d.seen)}`));
    return l;
  }));
  if (focused) document.querySelector(`#targets input[value="${focused}"]`)?.focus();
  arrange(); describeTargets();
  $("devices").replaceChildren(...state.devices.map((d) => {
    const mine = d.id === me.id, r = el("button", { className: "quiet", textContent: "Rename", ariaLabel: `Rename ${d.name}` }), b = el("button", { className: "quiet", textContent: "Remove", ariaLabel: `Remove ${d.name}` });
    r.onclick = guard(async () => { const name = prompt("New name", d.name)?.trim(); if (name && name !== d.name) { await call("PATCH", `devices/${d.id}`, { name: name.slice(0, 40) }); await refresh(); } });
    b.onclick = guard(async () => {
      if (!confirm(mine ? "Remove this device? You can add it again with your passkey." : `Remove ${d.name}?`)) return;
      await call("DELETE", `devices/${d.id}`);
      if (mine) { $("devicesDialog").close(); await clearIdentity(); me = null; await start(); } else await refresh();
    });
    return el("li", {}, el("div", { className: "info" }, el("b", {}, d.name), el("small", {}, `${mine ? "This device" : isOpen(d) ? "Open now" : `Seen ${ago(d.seen)}`}, notifications ${d.push ? "on" : "off"}`)), r, b);
  }));
  $("meter").value = state.used / state.limit;
  $("spaceText").textContent = `${size(state.used)} waiting. Parcel stops at 5 GB, half of Cloudflare's free storage, so it stays free.`;
  // Something new for this device: fly it in from whoever sent it.
  const ready = state.transfers.filter((t) => t.status === "ready" && t.targets.includes(me.id));
  if (known) for (const t of ready) if (!known.has(t.id) && places.has(t.sender)) fly([t.sender], { back: true }).to(1);
  known = new Set(ready.map((t) => t.id));
  await renderFiles();
}

async function start() {
  me = await loadIdentity();
  const hash = new URLSearchParams(location.hash.slice(1));
  const needInstall = ios && !standalone && !me;
  show("home", !!me); show("front", !me); show("install", needInstall); show("welcome", !me && !needInstall);
  if (!me) {
    $("name").value ||= /iPhone/.test(navigator.userAgent) ? "iPhone" : ios ? "iPad" : /Mac/.test(navigator.platform) ? "Mac" : "My device";
    claimed = (await (await call("GET", "status")).json()).claimed;
    labelWelcome();
    if (hash.get("pair")) { $("code").value = hash.get("pair").match(/.{1,4}/g).join("-"); $("other").open = true; }
    return;
  }
  key = await aes(me.key);
  highlight = hash.get("show") || highlight;
  if (location.hash) history.replaceState(null, "", "/");
  await refresh();
  syncPush().then(refresh).catch((e) => console.error("push", e));
}
const quietRefresh = () => { if (me && !busy && document.visibilityState === "visible") refresh().catch(() => {}); };
document.addEventListener("visibilitychange", quietRefresh);
setInterval(quietRefresh, 20000);
navigator.serviceWorker?.addEventListener("message", (e) => { if (e.data.show) highlight = e.data.show; quietRefresh(); });
guard(async () => {
  if (navigator.serviceWorker) { await navigator.serviceWorker.register("/sw.js"); reg = await navigator.serviceWorker.ready; }
  await start();
})();
