const $ = (id) => document.getElementById(id);
const ios = /iPhone|iPad|iPod/.test(navigator.userAgent) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
const standalone = matchMedia("(display-mode: standalone)").matches || navigator.standalone === true;
let me, key, state, reg, busy = false, highlight = "";
const unchecked = new Set(), saved = new Map();

const show = (id, on = true) => { $(id).hidden = !on; };
function say(text, bad = false) { $("msg").textContent = text; $("msg").className = bad ? "bad" : ""; const m = $("msg"); clearTimeout(say.t);
  if (m.matches(":popover-open")) m.hidePopover();
  if (text) { m.showPopover(); say.t = setTimeout(() => say(""), bad ? 12000 : 6000); } }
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
  try { r = await fetch(`/api/${path}`, { method, headers, body: data, signal: AbortSignal.timeout(/^transfers\/\w+\/\d+$/.test(path) ? 180000 : 20000) }); }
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
  const mine = state?.devices.find((d) => d.id === me?.id), twins = mine ? state.devices.filter((d) => d.id !== me.id && d.name === mine.name) : [];
  if (twins.length && confirm(`"${mine.name}" is already in your devices.\n\nIs this the same ${mine.name}, connected again? OK removes the old entry. Cancel keeps both.`)) {
    for (const d of twins) await call("DELETE", `devices/${d.id}`);
    await refresh();
  }
}
// Without the passkey: ask, show a number, and wait for a connected device to allow it.
let request = null;
const showWaiting = (on) => { show("waiting", on); show("joinBox", !on && claimed); $("passkey").disabled = on; };
$("askJoin").onclick = guard(async () => {
  const name = deviceName(), pair = await crypto.subtle.generateKey(EC, false, ["deriveBits"]);
  const pub = b64url(await crypto.subtle.exportKey("raw", pair.publicKey));
  const mine = request = { ...(await (await call("POST", "ask", { name, pub })).json()) };
  $("waitNumber").textContent = await checkNumber(pub);
  say(""); showWaiting(true);
  try {
    while (request === mine) {
      await new Promise((r) => setTimeout(r, 2500));
      if (request !== mine) return;
      let r;
      try { r = await (await call("POST", `ask/${mine.id}/check`, { secret: mine.secret })).json(); }
      catch (e) { if (e.status) throw e; continue; } // offline for a moment: keep waiting
      if (r.status === "denied") throw new Error("The request was denied.");
      if (r.status === "gone") throw new Error("The request ended. Ask again.");
      if (r.status === "allowed") {
        const [from, sealed] = r.wrapped.split(".");
        const k = await sharedKey(pair.privateKey, unb64url(from));
        request = null;
        return await join({ id: r.deviceId, token: r.token, key: new Uint8Array(await open_(k, unb64(sealed), "join")) });
      }
    }
  } finally { if (request === mine) request = null; showWaiting(false); }
});
$("cancelJoin").onclick = () => { const r = request; request = null; showWaiting(false); if (r) call("POST", `ask/${r.id}/cancel`, { secret: r.secret }).catch(() => {}); };

// On a connected device: allow or deny.
let current = null;
const later = new Set();
async function showAsk() {
  const next = state.asks.find((a) => !later.has(a.id)), box = $("askDialog");
  if (current && !state.asks.some((a) => a.id === current.id)) { current = null; box.close(); }
  if (current || !next) return;
  current = next;
  $("askTitle").textContent = `"${next.name}" wants to join`;
  $("askPlace").textContent = next.place ? `Asking from near ${next.place}. The location is approximate.` : "";
  $("askNumber").textContent = await checkNumber(next.pub);
  if (!box.open) box.showModal();
}
$("askDialog").addEventListener("cancel", () => { if (current) later.add(current.id); current = null; });
const answer = (allow) => guard(async () => {
  const a = current;
  if (!a) return;
  let wrapped;
  if (allow) {
    const pair = await crypto.subtle.generateKey(EC, false, ["deriveBits"]);
    const k = await sharedKey(pair.privateKey, unb64url(a.pub));
    wrapped = `${b64url(await crypto.subtle.exportKey("raw", pair.publicKey))}.${b64(await seal(k, me.key, "join"))}`;
  }
  later.add(a.id); current = null; $("askDialog").close();
  await call("POST", "answer", { id: a.id, allow, wrapped });
  say(allow ? `${a.name} can join now.` : `${a.name} was denied.`);
  await refresh();
});
$("allow").onclick = answer(true);
$("deny").onclick = answer(false);
$("asking").onchange = guard(async (e) => { await call("POST", "asking", { on: e.target.checked }); say(e.target.checked ? "New devices can ask to join." : "New devices can't ask to join. Your passkey still works."); });

const PRF = { prf: { eval: { first: enc.encode("parcel-unlock-v1") } } };
const bio = /iPhone/.test(navigator.userAgent) ? "Face ID" : ios ? "Face ID or Touch ID" : "Touch ID or passkey";
let claimed = false, pending = null;
async function ask(kind, options) {
  if (!window.PublicKeyCredential) throw new Error("This browser doesn't support passkeys. Update it, or ask to join instead.");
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
      if (!wrap) throw new Error(`${OLD}, or ask to join instead.`);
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
  showWaiting(!!request);
}
const drawQr = (id, text) => { const q = qrcode(0, "M"); q.addData(text); q.make(); $(id).innerHTML = q.createSvgTag({ cellSize: 4, margin: 16, scalable: true }); };
$("openDevices").onclick = () => { drawQr("siteQr", location.origin); $("siteUrl").textContent = location.host; $("asking").checked = state.asking; $("devicesDialog").showModal(); };
$("closeDevices").onclick = () => $("devicesDialog").close();
$("devicesDialog").onclick = (e) => { if (e.target === $("devicesDialog")) $("devicesDialog").close(); };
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
  const z = W >= 900 ? 1.5 : 1, hub = { x: W / 2, y: $("deck").offsetTop + $("box").parentElement.offsetTop + (z > 1 ? 104 : 76) }, n = list.length, rx = Math.min(W / 2 - 66, 460), ry = hub.y - (z > 1 ? 150 : 142);
  const spread = n < 2 ? 0 : Math.min(138, 43 * n);
  places = new Map();
  $("routes").replaceChildren(...list.map((d, i) => {
    const a = (-90 + (n < 2 ? 0 : spread * (i / (n - 1) - 0.5))) * Math.PI / 180, k = n > 4 && i % 2 ? 0.58 : 1;
    const x = hub.x + rx * k * Math.cos(a), y = hub.y + ry * k * Math.sin(a);
    d.style.left = `${x}px`; d.style.top = `${y}px`;
    const drop = 38 * (z > 1 ? 1.2 : 1), dx = x - hub.x, dy = y + drop - hub.y, len = Math.hypot(dx, dy) || 1;
    const from = [hub.x + dx / len * 78 * z, hub.y + dy / len * 62 * z], to = [x - dx / len * 62 * z, y + drop - dy / len * 62 * z];
    const bend = Math.abs(dx) < 30 ? 0 : (dx < 0 ? 1 : -1) * len * 0.16;
    const p = document.createElementNS("http://www.w3.org/2000/svg", "path");
    p.setAttribute("d", `M${from} Q${(from[0] + to[0]) / 2 - dy / len * bend * -1} ${(from[1] + to[1]) / 2 - Math.abs(bend)} ${to}`);
    const input = d.querySelector("input");
    p.classList.toggle("off", !input.checked);
    places.set(input.value, { path: p, el: d });
    return p;
  }));
}
const sized = new ResizeObserver(arrange);
sized.observe($("stage")); sized.observe($("deck"));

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
  if (blob.size > 500 * 1024 * 1024) throw new Error(`${info.name} is over 500 MB.`);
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
$("write").onclick = () => { $("noteForm").scrollIntoView({ behavior: still.matches ? "auto" : "smooth", block: "center" }); $("note").focus({ preventScroll: true }); };
$("file").onchange = (e) => sendFiles(e.target.files);

// ---- Rich text: only plain formatting survives, both when sending and when showing ----
const TAGS = new Set("A B STRONG I EM U S BR P DIV SPAN UL OL LI H1 H2 H3 H4 BLOCKQUOTE PRE CODE HR TABLE THEAD TBODY TFOOT TR TD TH FONT CENTER SUP SUB".split(" "));
const DROP = new Set("SCRIPT STYLE TITLE HEAD META LINK IFRAME OBJECT EMBED SVG MATH TEMPLATE NOSCRIPT FORM INPUT BUTTON TEXTAREA SELECT IMG VIDEO AUDIO".split(" "));
const STYLES = "color background-color font-weight font-style font-size font-family line-height text-align text-decoration text-transform letter-spacing width max-width border border-top border-bottom border-left border-right border-radius border-collapse padding padding-top padding-bottom padding-left padding-right margin margin-top margin-bottom margin-left margin-right vertical-align".split(" ");
const safeLink = (u) => { try { return ["http:", "https:", "mailto:", "tel:"].includes(new URL(u).protocol) ? new URL(u).href : null; } catch { return null; } };
function clean(html) {
  const walk = (from, to) => {
    for (const n of from.childNodes) {
      if (n.nodeType === 3) { to.append(n.data); continue; }
      const tag = n.nodeType === 1 && n.nodeName.toUpperCase();
      if (!tag || DROP.has(tag)) continue;
      if (!TAGS.has(tag)) { walk(n, to); continue; }
      const c = document.createElement(tag);
      const link = tag === "A" && safeLink(n.getAttribute("href"));
      if (link) { c.href = link; c.target = "_blank"; c.rel = "noopener noreferrer"; }
      for (const a of ["colspan", "rowspan", "align", "bgcolor", "cellpadding", "cellspacing", "width", "color"]) if (/^[#\w%.]{1,20}$/.test(n.getAttribute(a) || "")) c.setAttribute(a, n.getAttribute(a));
      for (const rule of (n.getAttribute("style") || "").split(";")) {
        const at = rule.indexOf(":"), k = rule.slice(0, at).trim().toLowerCase(), v = rule.slice(at + 1).trim();
        if (STYLES.includes(k) && !/url|expression|image|[\\<>@]/i.test(v)) c.style.setProperty(k, v);
      }
      walk(n, c);
      to.append(c);
    }
    return to;
  };
  return walk(new DOMParser().parseFromString(html, "text/html").body, document.createElement("div"));
}
const escapeHtml = (t) => t.replace(/[&<>"]/g, (x) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[x]);
const textToHtml = (t) => escapeHtml(t).replace(/https?:\/\/[^\s<]+[^\s<.,;:!?)\]]/g, (u) => `<a href="${u}">${u}</a>`).replace(/\r?\n/g, "<br>");
$("note").addEventListener("paste", (e) => {
  const html = e.clipboardData.getData("text/html"), text = e.clipboardData.getData("text/plain");
  if (e.clipboardData.files.length && !text) return; // a screenshot: sent as a file below
  e.preventDefault(); e.stopPropagation();
  const sel = getSelection(), range = sel.getRangeAt(0), box = clean(html || textToHtml(text)), last = box.lastChild;
  range.deleteContents();
  const frag = document.createDocumentFragment(); frag.append(...box.childNodes); range.insertNode(frag);
  if (last) { range.setStartAfter(last); range.collapse(true); sel.removeAllRanges(); sel.addRange(range); }
});
async function sendText() {
  const box = $("note"), subject = $("subject").value.trim(), text = box.innerText.replace(/\u00a0/g, " ").trim();
  if (!text) { box.focus(); throw new Error("Write or paste something first."); }
  // Text that was only typed still gets clickable links.
  const html = box.querySelector("a,[style],b,strong,table,ul,ol,h1,h2,h3") ? clean(box.innerHTML).innerHTML : textToHtml(text);
  const blob = new Blob([JSON.stringify({ subject, text, html })]);
  if (blob.size > 1e6) throw new Error("That text is too long. Send it as a file instead.");
  if (await sendAll([[blob, { name: (subject || text).replace(/\s+/g, " ").slice(0, 60), kind: "rich" }]])) { box.replaceChildren(); $("subject").value = ""; }
}
$("noteForm").onsubmit = (e) => { e.preventDefault(); guard(sendText)(); };
$("noteForm").onkeydown = (e) => { if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) { e.preventDefault(); $("noteForm").requestSubmit(); } else if (e.key === "Enter" && e.target === $("subject")) { e.preventDefault(); $("note").focus(); } };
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
    // As a Blob, each piece can leave the page's own memory, which matters for big files on phones.
    parts.push(new Blob([await open_(key, await (await call("GET", `transfers/${t.id}/${n}`)).arrayBuffer(), `${t.id}:${n}/${t.chunks}`)]));
  }
  if (!t.got.includes(me.id) && t.targets.includes(me.id)) { t.got.push(me.id); call("POST", `transfers/${t.id}/got`).catch(() => {}); }
  return parts;
}
// One tap: fetch, decrypt and show the file here. Saving is a separate choice.
async function openFile(t, meta, btn) {
  const row = btn.closest("li");
  if (row.dataset.busy) return;
  row.dataset.busy = "1"; btn.classList.add("loading"); btn.textContent = "Opening";
  try {
    if (!saved.has(t.id)) {
      const parts = await fetchBlobParts(t, (n) => btn.style.setProperty("--p", (n + 0.4) / t.chunks));
      saved.clear(); // keep only the latest file in memory
      saved.set(t.id, new File(parts, meta.name, { type: meta.type || "application/octet-stream" }));
    }
    btn.style.setProperty("--p", 1);
    await view(saved.get(t.id));
  } finally {
    btn.classList.remove("loading"); btn.style.removeProperty("--p"); btn.textContent = "Open";
    delete row.dataset.busy;
    renderFiles();
  }
}
let closeView = () => {};
const TEXTY = /\.(txt|md|csv|tsv|json|log|xml|ya?ml|html?|css|js|ts|py|sh|sql|ini|srt|ics|vcf)$/i;
async function view(file) {
  const box = $("viewBody"), dialog = $("viewer"), stops = [];
  closeView();
  let shut = false;
  closeView = () => { shut = true; stops.forEach((f) => f()); box.replaceChildren(); closeView = () => {}; };
  const url = () => { const u = URL.createObjectURL(file); stops.push(() => URL.revokeObjectURL(u)); return u; };
  $("viewName").textContent = file.name; $("viewSize").textContent = size(file.size);
  $("viewSave").onclick = guard(() => save(file));
  if (!dialog.open) dialog.showModal();
  box.scrollTop = 0;
  const nothing = (why) => box.replaceChildren(el("div", { className: "plain" }, el("b", {}, why), el("p", {}, "Save it to open it in another app.")));
  try {
    if (/\.pdf$/i.test(file.name) && file.size > 100e6) nothing("This PDF is too big to preview.");
    else if (file.type === "application/pdf" || /\.pdf$/i.test(file.name)) await viewPdf(file, box, stops, () => shut);
    else if (file.type.startsWith("image/")) { const i = el("img", { alt: file.name, src: url() }); i.onerror = () => nothing("This image type can't be shown here."); box.replaceChildren(i); }
    else if (file.type.startsWith("video/")) { const v = el("video", { controls: true, playsInline: true, src: url() }); v.onerror = () => nothing("This video type can't be played here."); box.replaceChildren(v); }
    else if (file.type.startsWith("audio/")) box.replaceChildren(el("audio", { controls: true, src: url() }));
    else if (file.type.startsWith("text/") || TEXTY.test(file.name)) box.replaceChildren(el("pre", {}, await file.slice(0, 5e5).text()));
    else nothing("This file type has no preview.");
  } catch (e) { console.error(e); if (!shut) nothing(e.name === "PasswordException" ? "This PDF has a password." : "This file can't be shown here."); }
}
// Pages are drawn as they scroll into view and dropped again after, to stay light on phones.
async function viewPdf(file, box, stops, shut) {
  box.replaceChildren(el("p", { className: "plain" }, "Opening"));
  const lib = await import("/vendor/pdf.js");
  lib.GlobalWorkerOptions.workerSrc = "/vendor/pdf.worker.js";
  const task = lib.getDocument({ data: await file.arrayBuffer(), isEvalSupported: false, useSystemFonts: true });
  stops.push(() => task.destroy());
  const doc = await task.promise, first = (await doc.getPage(1)).getViewport({ scale: 1 });
  if (shut()) return;
  const seen = new IntersectionObserver((list) => list.forEach((x) => draw(x.target, x.isIntersecting)), { root: box, rootMargin: "120% 0px" });
  stops.push(() => seen.disconnect());
  async function draw(c, on) {
    if (!on) { c.width = c.height = 0; delete c.dataset.drawn; return; }
    if (c.dataset.drawn) return;
    c.dataset.drawn = "1";
    const page = await doc.getPage(+c.dataset.page), one = page.getViewport({ scale: 1 });
    if (shut() || !c.dataset.drawn) return;
    c.style.aspectRatio = `${one.width} / ${one.height}`;
    const v = page.getViewport({ scale: Math.min(2400, c.clientWidth * Math.min(3, devicePixelRatio * 1.3)) / one.width });
    c.width = v.width; c.height = v.height;
    await page.render({ canvas: c, canvasContext: c.getContext("2d"), viewport: v }).promise.catch(() => {});
  }
  box.replaceChildren(...Array.from({ length: doc.numPages }, (_, n) => {
    const c = el("canvas", { role: "img", ariaLabel: `Page ${n + 1} of ${doc.numPages}` });
    c.dataset.page = n + 1; c.width = c.height = 0; c.style.aspectRatio = `${first.width} / ${first.height}`;
    return c;
  }));
  $("viewSize").textContent = `${size(file.size)}, ${doc.numPages} ${doc.numPages === 1 ? "page" : "pages"}`;
  box.querySelectorAll("canvas").forEach((c) => seen.observe(c));
}
$("viewClose").onclick = () => $("viewer").close();
$("viewer").addEventListener("close", () => closeView());

const texts = new Map();
async function noteText(t, kind) {
  if (!texts.has(t.id)) {
    const raw = await new Blob(await fetchBlobParts(t)).text();
    texts.set(t.id, kind === "rich" ? JSON.parse(raw) : { subject: "", text: raw, html: textToHtml(raw) });
  }
  return texts.get(t.id);
}
async function copyRich(n) { // keeps formatting when pasted into Gmail, Mail or Word
  const html = clean(n.html).innerHTML;
  if (window.ClipboardItem) await navigator.clipboard.write([new ClipboardItem({ "text/html": new Blob([html], { type: "text/html" }), "text/plain": new Blob([n.text], { type: "text/plain" }) })]);
  else await navigator.clipboard.writeText(n.text);
}

// ---- Rendering ----
const postmark = (t, live) => {
  const left = live ? Math.max(0, (t.expires - Date.now()) / 864e5) : 0, h = Math.ceil(left * 24);
  return `<svg class="mark" viewBox="0 0 58 58" role="img" aria-label="${live ? `${h} hours left` : "Expired"}"><circle cx="29" cy="29" r="25"/>${live ? `<circle class="left" cx="29" cy="29" r="25" pathLength="100" stroke-dasharray="${Math.max(1, left * 100)} 100" transform="rotate(-90 29 29)"/><text x="29" y="34.500">${h}h</text>` : '<text x="29" y="34.500">–</text>'}</svg>`;
};
const rowsById = new Map();
let renderNo = 0, firstRender = true;
const move = (node, frames, options) => still.matches || !node.animate ? Promise.resolve() : node.animate(frames, options).finished.catch(() => {});
const SPRING = "cubic-bezier(.3,1.5,.5,1)";

// New row: it opens up, the postmark stamps down, and a strip of light passes over it.
function arrive(li, delay) {
  const h = li.offsetHeight;
  move(li, [{ height: 0, paddingBlock: 0, opacity: 0, overflow: "hidden" }, { height: `${h}px`, opacity: 1, overflow: "hidden" }], { duration: 320, delay, fill: "backwards", easing: "ease-out" });
  const mark = li.querySelector(".mark");
  if (mark) move(mark, [{ transform: "rotate(18deg) scale(2.6)", opacity: 0 }, { transform: "rotate(-9deg) scale(.86)", opacity: 1, offset: 0.7 }, { transform: "rotate(-9deg) scale(1)" }], { duration: 420, delay: delay + 260, fill: "backwards", easing: "ease-in" });
  li.classList.add("fresh");
  setTimeout(() => li.classList.remove("fresh"), 2600 + delay);
}
// Deleted row: red tape seals it, it folds flat, and the rest close up.
async function leave(li) {
  li.dataset.busy = "1"; li.inert = true;
  const h = li.offsetHeight;
  li.classList.add("sealed");
  await move(li, [{ transform: "none" }, { transform: "scale(.98)" }], { duration: 260, easing: "ease-out" });
  await move(li, [{ transform: "perspective(700px) rotateX(0)", opacity: 1 }, { transform: "perspective(700px) rotateX(-82deg)", opacity: 0 }], { duration: 240, easing: "ease-in", fill: "forwards" });
  await move(li, [{ height: `${h}px`, opacity: 0 }, { height: 0, paddingBlock: 0, opacity: 0 }], { duration: 200, easing: "ease-out", fill: "forwards" });
  li.remove();
}
// Delete asks in place: the first tap turns the button red, the second one deletes.
function deleteButton(t, meta) {
  const b = el("button", { className: "bin", ariaLabel: `Delete ${meta.name}`, innerHTML: '<svg viewBox="0 0 24 24" aria-hidden="true"><path class="lidpart" d="M4 7h16M9.500 7V4.500h5V7"/><path d="M6 7l1 13h10l1-13M10 11v5.500M14 11v5.500"/></svg><span></span>' });
  let timer;
  const calm = () => { clearTimeout(timer); b.classList.remove("sure"); b.lastChild.textContent = ""; b.ariaLabel = `Delete ${meta.name}`; };
  b.onclick = guard(async () => {
    if (!b.classList.contains("sure")) {
      b.classList.add("sure"); b.lastChild.textContent = "Delete for everyone?"; b.ariaLabel = `Delete ${meta.name} for everyone? Tap again to confirm`;
      timer = setTimeout(calm, 4000);
      return;
    }
    clearTimeout(timer);
    const li = b.closest("li");
    b.disabled = true;
    try { await call("DELETE", `transfers/${t.id}`); } catch (e) { b.disabled = false; calm(); throw e; }
    state.transfers = state.transfers.filter((x) => x.id !== t.id);
    rowsById.delete(t.id); saved.delete(t.id); texts.delete(t.id);
    await leave(li);
    await refresh();
  });
  b.onblur = calm;
  return b;
}
async function buildRow(t, meta, note, info) {
  const { live, forMe, isNote, who, status } = info, actions = el("div", { className: "actions" });
  const add = (label, cls, fn) => { const b = el("button", { textContent: label, className: cls, ariaLabel: `${label} ${meta.name}` }); b.onclick = guard(() => fn(b)); actions.append(b); return b; };
  if (note) {
    const url = /^https?:\/\/\S+$/i.test(note.text) && safeLink(note.text);
    const done = (b, label) => { b.textContent = "Copied"; b.classList.add("done"); setTimeout(() => { b.textContent = label; b.classList.remove("done"); }, 1600); };
    if (url) add("Open link", "primary", () => { window.open(url, "_blank", "noopener"); });
    add("Copy", url ? "" : "primary", async (b) => { await copyRich(note); done(b, "Copy"); });
    if (note.subject) add("Copy subject", "", async (b) => { await navigator.clipboard.writeText(note.subject); done(b, "Copy subject"); });
    if (note.subject && note.text.length < 1500) add("Open in email", "", () => { location.href = `mailto:?subject=${encodeURIComponent(note.subject)}&body=${encodeURIComponent(note.text.replace(/\r?\n/g, "\r\n"))}`; });
  } else if (live && !isNote && (forMe || t.sender === me.id)) add("Open", `open-file ${forMe ? "primary" : ""} ${forMe && !t.got.includes(me.id) ? "unopened" : ""}`, (b) => openFile(t, meta, b));
  actions.append(deleteButton(t, meta));
  const li = el("li", { className: `${live ? "" : "past"} ${note ? "note" : ""}`, innerHTML: postmark(t, live) });
  li.append(el("div", { className: "info" }, ...(note ? [note.subject ? el("b", {}, note.subject) : "", Object.assign(clean(note.html), { className: "text" })] : [el("b", {}, meta.name)]), el("small", {}, who), el("small", {}, status)), actions);
  return li;
}
async function renderFiles() {
  const turn = ++renderNo;
  const rows = await Promise.all(state.transfers.map(async (t) => {
    const meta = await openMeta(key, t.id, t.meta).catch(() => ({ name: "Can't be opened on this device" }));
    const live = t.expires > Date.now() && t.status === "ready", mine = t.sender === me.id, forMe = t.targets.includes(me.id);
    const got = t.targets.filter((x) => t.got.includes(x));
    const isNote = meta.kind === "text" || meta.kind === "rich", note = isNote && live ? await noteText(t, meta.kind).catch(() => null) : null;
    const info = { live, forMe, isNote, who: mine ? `To ${nameList(t.targets)}` : `From ${nameList([t.sender])}`,
      status: !live ? "Expired" : mine ? got.length ? `Opened on ${nameList(got)}` : "Not opened yet" : isNote ? "Text" : size(t.size) };
    const sign = JSON.stringify([info, !!note, t.got.includes(me.id), live && Math.ceil((t.expires - Date.now()) / 36e5)]);
    const old = rowsById.get(t.id);
    if (old && (old.sign === sign || old.li.dataset.busy || old.li.querySelector(".sure"))) return { t, li: old.li, meta, info };
    return { t, li: await buildRow(t, meta, note, info), sign, isNew: !old, meta, info };
  }));
  if (turn !== renderNo) return; // a newer render already started
  const list = $("files"), ids = new Set(rows.map((r) => r.t.id));
  for (const [id, r] of rowsById) if (!ids.has(id)) { rowsById.delete(id); if (!r.li.inert) leave(r.li); }
  list.querySelector(".empty")?.remove();
  rows.forEach((r, n) => {
    if (r.sign) { const old = rowsById.get(r.t.id)?.li; if (old?.isConnected) old.replaceWith(r.li); rowsById.set(r.t.id, { li: r.li, sign: r.sign }); }
    const before = n ? rows[n - 1].li.nextSibling : list.firstChild;
    if (r.li !== before && !(r.li.isConnected && !r.isNew)) list.insertBefore(r.li, before);
    r.li.classList.toggle("hit", r.t.id === highlight);
  });
  if (!firstRender) rows.filter((r) => r.isNew).forEach((r, n) => arrive(r.li, n * 90));
  firstRender = false;
  if (!rows.length && !list.children.length) list.append(el("li", { className: "dim empty" }, "Nothing here yet. Send a file, some text or a link and it stays here for 24 hours."));
  if (highlight) { // came from a notification: go straight to it
    const r = rows.find((x) => x.t.id === highlight);
    highlight = "";
    if (r) { r.li.scrollIntoView({ block: "center" }); r.li.querySelector(".open-file")?.click(); }
  }
}
// Tapping a device picks just that one; tapping it again goes back to everyone.
function tapDevice(id) {
  const all = state.devices.filter((d) => d.id !== me.id).map((d) => d.id), on = all.filter((x) => !unchecked.has(x));
  const next = on.length === 1 && on[0] === id ? all : [id];
  unchecked.clear(); all.forEach((x) => { if (!next.includes(x)) unchecked.add(x); });
  document.querySelectorAll("#targets input").forEach((i) => { i.checked = next.includes(i.value); });
  arrange(); describeTargets();
}
function describeTargets() {
  if (busy) return;
  const on = chosen();
  const total = state.devices.length - 1;
  $("pickHint").textContent = total < 2 ? "" : on.length === total ? "Tap a device to send only to it" : on.length === 1 ? "Tap it again for everyone" : "";
  $("hubTitle").textContent = "Choose files";
  $("noteTo").textContent = on.length ? `To ${nameList(on)}` : "";
  $("dropTo").textContent = on.length ? `Going to ${nameList(on)}` : state.devices.length > 1 ? "Tap a device first" : "Open Devices to add another one";
}
let known = null;
async function refresh() {
  state = await (await call("GET", "me")).json();
  const others = state.devices.filter((d) => d.id !== me.id);
  const focused = document.activeElement?.closest("#targets") && document.activeElement.value;
  $("targets").replaceChildren(...others.map((d) => {
    const i = el("input", { type: "checkbox", value: d.id, checked: !unchecked.has(d.id), className: "sr" });
    i.onchange = () => tapDevice(d.id);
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
  showAsk();
  await renderFiles();
}

async function start() {
  me = await loadIdentity();
  const hash = new URLSearchParams(location.hash.slice(1));
  const needInstall = ios && !standalone && !me;
  show("boot", false); show("home", !!me); show("front", !me); show("install", needInstall); show("welcome", !me && !needInstall);
  if (!me) {
    $("name").value ||= /iPhone/.test(navigator.userAgent) ? "iPhone" : ios ? "iPad" : /Mac/.test(navigator.platform) ? "Mac" : "My device";
    claimed = (await (await call("GET", "status")).json()).claimed;
    labelWelcome();
    return;
  }
  key = await aes(me.key);
  highlight = hash.get("show") || highlight;
  const wants = hash.get("open");
  if (location.hash) history.replaceState(null, "", "/");
  await refresh();
  if (wants === "devices") $("openDevices").click();
  syncPush().then(refresh).catch((e) => console.error("push", e));
}
const quietRefresh = () => { if (me && !busy && document.visibilityState === "visible") refresh().catch(() => {}); };
document.addEventListener("visibilitychange", quietRefresh);
setInterval(quietRefresh, 20000);
navigator.serviceWorker?.addEventListener("message", (e) => { if (e.data.show) highlight = e.data.show; if (e.data.open === "ask") later.clear(); if (e.data.open === "devices" && me && !$("devicesDialog").open) $("openDevices").click(); quietRefresh(); });
// The screen never waits for the notification service; that connects by itself in the background.
guard(async () => {
  try { await start(); }
  catch (e) { if (!me) { show("home", false); show("front", false); show("boot"); $("bootText").textContent = e.message; $("boot").classList.add("stuck"); } throw e; }
})();
navigator.serviceWorker?.register("/sw.js").then(() => navigator.serviceWorker.ready).then((r) => { reg = r; if (me && state) return syncPush(); }).catch((e) => console.error("notifications", e));
