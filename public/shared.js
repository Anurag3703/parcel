// Used by both the page and the service worker: local storage and encryption.
const CHUNK = 8 * 1024 * 1024;
const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = (b) => btoa(String.fromCharCode(...new Uint8Array(b)));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const toHex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");

function idb(mode, fn) {
  const slow = new Promise((_, rej) => setTimeout(() => rej(new Error("The browser's storage isn't responding. Quit the browser fully and open Parcel again.")), 6000));
  return Promise.race([slow, new Promise((res, rej) => {
    const o = indexedDB.open("parcel", 1);
    o.onupgradeneeded = () => o.result.createObjectStore("kv");
    o.onerror = () => rej(o.error);
    o.onsuccess = () => {
      const tx = o.result.transaction("kv", mode);
      const r = fn(tx.objectStore("kv"));
      tx.oncomplete = () => { o.result.close(); res(r.result); };
      tx.onerror = tx.onabort = () => { o.result.close(); rej(tx.error); };
    };
  })]);
}
const loadIdentity = () => idb("readonly", (s) => s.get("identity"));
const saveIdentity = (v) => idb("readwrite", (s) => s.put(v, "identity"));
const clearIdentity = () => idb("readwrite", (s) => s.delete("identity"));

const aes = (raw) => crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
async function seal(key, data, label) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode(label) }, key, data);
  const out = new Uint8Array(12 + ct.byteLength);
  out.set(iv); out.set(new Uint8Array(ct), 12);
  return out;
}
function open_(key, data, label) {
  const d = new Uint8Array(data);
  return crypto.subtle.decrypt({ name: "AES-GCM", iv: d.subarray(0, 12), additionalData: enc.encode(label) }, key, d.subarray(12));
}
const sealMeta = async (key, id, meta) => b64(await seal(key, enc.encode(JSON.stringify(meta)), `meta:${id}`));
const openMeta = async (key, id, s) => JSON.parse(dec.decode(await open_(key, unb64(s), `meta:${id}`)));

// Approving a new device: the file key is wrapped to a one-time key made on that device,
// so the server passes it along without being able to read it.
const b64url = (b) => b64(b).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64url = (s) => unb64(s.replace(/-/g, "+").replace(/_/g, "/"));
const EC = { name: "ECDH", namedCurve: "P-256" };
async function sharedKey(priv, pubRaw) {
  const pub = await crypto.subtle.importKey("raw", pubRaw, EC, false, []);
  const base = await crypto.subtle.importKey("raw", await crypto.subtle.deriveBits({ name: "ECDH", public: pub }, priv, 256), "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: enc.encode("parcel"), info: enc.encode("join") }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
async function checkNumber(pub) { // shown on both screens so you approve the device in your hand
  const d = new DataView(await crypto.subtle.digest("SHA-256", enc.encode(pub)));
  return String(d.getUint32(0) % 1e6).padStart(6, "0").replace(/(...)/, "$1 ");
}
