const $ = (id) => document.getElementById(id);
const ios = /iPhone|iPad|iPod/.test(navigator.userAgent) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
const standalone = matchMedia("(display-mode: standalone)").matches || navigator.standalone === true;
let me, key, state, reg, busy = false, highlight = "", stream;
const unchecked = new Set(), saved = new Map();

const show = (id, on = true) => { $(id).hidden = !on; };
function say(text, bad = false) { $("msg").textContent = text; $("msg").className = bad ? "bad" : ""; show("msg", !!text); }
const guard = (fn) => async (...a) => { try { await fn(...a); } catch (e) { console.error(e); say(e.message || "Something went wrong.", true); } };
function el(tag, props = {}, ...kids) { const n = Object.assign(document.createElement(tag), props); n.append(...kids); return n; }
const size = (n) => n < 1e3 ? `${n} B` : n < 1e6 ? `${Math.round(n / 1e3)} KB` : `${(n / 1e6).toFixed(1)} MB`;
const SVG = {
  phone: '<rect x="7" y="2.5" width="10" height="19" rx="2.2"/><path d="M11 18.5h2"/>',
  tablet: '<rect x="4.5" y="2.5" width="15" height="19" rx="2.2"/><path d="M11 18.5h2"/>',
  computer: '<rect x="4" y="4.5" width="16" height="11" rx="1.6"/><path d="M2 19.5h20"/>',
  upload: '<path d="M12 15.5V4M7.5 8.5 12 4l4.5 4.5M4 14.5V18a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-3.5"/>',
};
const icon = (k) => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${SVG[k]}</svg>`;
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
$("setupForm").onsubmit = (e) => {
  e.preventDefault();
  guard(async () => {
    const d = { code: $("setup").value, name: deviceName() };
    let r;
    try { r = await call("POST", "setup", d); }
    catch (err) {
      if (err.status !== 409) throw err;
      if (!confirm("Devices are already paired. To add this one, use a pairing code instead.\n\nStart over? This removes every device and all waiting files.")) return;
      r = await call("POST", "setup", { ...d, reset: true });
    }
    r = await r.json();
    await join({ id: r.deviceId, token: r.token, key: crypto.getRandomValues(new Uint8Array(32)) });
  })();
};
$("add").onclick = guard(async () => {
  const code = newCode(), k = await codeKeys(code);
  await call("POST", "pair", { lookup: k.lookup, wrapped: b64(await seal(k.wrap, me.key, "pair")) });
  const q = qrcode(0, "M");
  q.addData(`${location.origin}/#pair=${code}`); q.make();
  $("qr").innerHTML = q.createSvgTag({ cellSize: 4, margin: 16, scalable: true });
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

// ---- Sending ----
async function sendFile(file, targets, label) {
  if (file.size > 100 * 1024 * 1024) throw new Error(`${file.name} is over 100 MB.`);
  const id = toHex(crypto.getRandomValues(new Uint8Array(16)));
  const meta = await sealMeta(key, id, { name: file.name.slice(0, 200), type: file.type.slice(0, 100) });
  const { chunks } = await (await call("POST", "transfers", { id, targets, meta, size: file.size })).json();
  try {
    for (let n = 0; n < chunks; n++) {
      $("progressText").textContent = `Sending ${label}`; $("bar").value = n / chunks;
      const part = await seal(key, await file.slice(n * CHUNK, (n + 1) * CHUNK).arrayBuffer(), `${id}:${n}/${chunks}`);
      for (let tries = 0; ; tries++) {
        try { await call("PUT", `transfers/${id}/${n}`, part, true); break; }
        catch (e) { if (tries >= 2 || (e.status && e.status < 500)) throw e; await new Promise((r) => setTimeout(r, 1000 * (tries + 1))); }
      }
    }
    return await (await call("POST", `transfers/${id}/complete`)).json();
  } catch (e) { call("DELETE", `transfers/${id}`).catch(() => {}); throw e; }
}
const send = guard(async (list) => {
  const files = [...list];
  if (!files.length || busy) return;
  const targets = [...document.querySelectorAll("#targets input:checked")].map((i) => i.value);
  if (!targets.length) throw new Error(state.devices.length < 2 ? "Add another device first." : "Choose a device to send to.");
  busy = true; say(""); show("progress");
  try {
    let quiet = false;
    for (const [i, f] of files.entries()) {
      const r = await sendFile(f, targets, files.length > 1 ? `${f.name} (${i + 1} of ${files.length})` : f.name);
      quiet ||= r.notified < r.targets;
    }
    say(`Sent.${quiet ? " Not every device could be notified, but the file is there when you open Parcel." : ""}`);
  } finally { busy = false; show("progress", false); $("file").value = ""; await refresh().catch(() => {}); }
});
$("file").onchange = (e) => send(e.target.files);
addEventListener("dragover", (e) => { e.preventDefault(); $("drop").classList.add("over"); });
addEventListener("dragleave", (e) => { if (!e.relatedTarget) $("drop").classList.remove("over"); });
addEventListener("drop", (e) => { e.preventDefault(); $("drop").classList.remove("over"); if (me) send(e.dataTransfer.files); });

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
async function download(t, meta, btn) {
  btn.disabled = true;
  try {
    const parts = [];
    for (let n = 0; n < t.chunks; n++) {
      btn.textContent = `${Math.round(100 * n / t.chunks)}%`;
      const data = await (await call("GET", `transfers/${t.id}/${n}`)).arrayBuffer();
      parts.push(await open_(key, data, `${t.id}:${n}/${t.chunks}`));
    }
    const file = new File(parts, meta.name, { type: meta.type || "application/octet-stream" });
    // iOS only opens the share sheet straight after a tap, so it needs a second one.
    if (ios) { saved.clear(); saved.set(t.id, file); } else saveToDisk(file);
  } finally { btn.disabled = false; await renderFiles(); }
}

// ---- Rendering ----
async function renderFiles() {
  const names = Object.fromEntries(state.devices.map((d) => [d.id, d.name]));
  const rows = await Promise.all(state.transfers.map(async (t) => {
    const meta = await openMeta(key, t.id, t.meta).catch(() => ({ name: "Can't be decrypted on this device" }));
    const live = t.expires > Date.now() && t.status === "ready", mine = t.sender === me.id;
    const who = mine ? `To ${t.targets.map((x) => names[x] || "removed device").join(", ")}` : `From ${names[t.sender] || "removed device"}`;
    const hours = Math.ceil((t.expires - Date.now()) / 36e5);
    const li = el("li", { className: t.id === highlight ? "hit" : "" },
      el("div", { className: "info" }, meta.name, el("small", {}, `${who} · ${size(t.size)} · ${live ? `expires in ${hours} h` : "expired"}`)));
    if (live && t.targets.includes(me.id)) {
      const f = saved.get(t.id), b = el("button", { className: "primary", textContent: f ? "Save" : "Download" });
      b.onclick = guard(() => f ? save(f) : download(t, meta, b));
      li.append(b);
    }
    const del = el("button", { textContent: "Delete", ariaLabel: `Delete ${meta.name}` });
    del.onclick = guard(async () => { if (confirm(`Delete ${meta.name} for every device?`)) { await call("DELETE", `transfers/${t.id}`); await refresh(); } });
    li.append(del);
    return li;
  }));
  $("files").replaceChildren(...(rows.length ? rows : [el("li", { className: "dim" }, "Nothing here yet.")]));
  document.querySelector(".hit")?.scrollIntoView({ block: "center" });
}
function describeTargets() {
  const all = state.devices.filter((d) => d.id !== me.id), on = all.filter((d) => !unchecked.has(d.id));
  $("hint").textContent = all.length ? "Tap to choose who gets the file." : "Just this one so far. Add another to start sending.";
  $("dropTo").textContent = on.length ? `or click to choose · sends to ${on.map((d) => d.name).join(", ")}` : all.length ? "Choose a device first" : "Add another device first";
}
async function refresh() {
  state = await (await call("GET", "me")).json();
  const others = state.devices.filter((d) => d.id !== me.id);
  const self = state.devices.find((d) => d.id === me.id)?.name || "";
  $("selfName").textContent = self; $("selfIcon").innerHTML = icon(kind(self));
  const focused = document.activeElement?.closest("#targets") && document.activeElement.value;
  $("targets").replaceChildren(...others.map((d) => {
    const i = el("input", { type: "checkbox", value: d.id, checked: !unchecked.has(d.id), className: "sr" });
    i.onchange = () => { i.checked ? unchecked.delete(d.id) : unchecked.add(d.id); describeTargets(); };
    return el("label", { className: "device" }, i,
      el("span", { className: `avatar${isOpen(d) ? " open" : ""}`, innerHTML: icon(kind(d.name)) }),
      el("b", {}, d.name), el("small", {}, isOpen(d) ? "Open now" : `Seen ${ago(d.seen)}`));
  }));
  if (focused) document.querySelector(`#targets input[value="${focused}"]`)?.focus();
  describeTargets();
  $("devices").replaceChildren(...state.devices.map((d) => {
    const mine = d.id === me.id, b = el("button", { textContent: "Remove", ariaLabel: `Remove ${d.name}` });
    b.onclick = guard(async () => {
      if (!confirm(mine ? "Remove this device? You'll need a pairing code to add it again." : `Remove ${d.name}?`)) return;
      await call("DELETE", `devices/${d.id}`);
      if (mine) { await clearIdentity(); me = null; await start(); } else await refresh();
    });
    return el("li", {}, el("div", { className: "info" }, d.name, el("small", {}, `${mine ? "This device" : `Last seen ${ago(d.seen)}`} · notifications ${d.push ? "on" : "off"}`)), b);
  }));
  await renderFiles();
}

async function start() {
  me = await loadIdentity();
  const hash = new URLSearchParams(location.hash.slice(1));
  const needInstall = ios && !standalone && !me;
  show("home", !!me); show("install", needInstall); show("welcome", !me && !needInstall); show("pairing", false);
  if (!me) {
    $("name").value ||= /iPhone/.test(navigator.userAgent) ? "iPhone" : ios ? "iPad" : /Mac/.test(navigator.platform) ? "Mac" : "My device";
    if (hash.get("pair")) $("code").value = hash.get("pair").match(/.{1,4}/g).join("-");
    if (!(await (await call("GET", "status")).json()).ready) say("Almost there: add a SETUP_CODE secret of at least 12 characters in Cloudflare, then reload.", true);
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
setInterval(quietRefresh, 30000);
navigator.serviceWorker?.addEventListener("message", (e) => { if (e.data.show) highlight = e.data.show; quietRefresh(); });
$("dropIcon").innerHTML = icon("upload");
guard(async () => {
  if (navigator.serviceWorker) { await navigator.serviceWorker.register("/sw.js"); reg = await navigator.serviceWorker.ready; }
  await start();
})();
