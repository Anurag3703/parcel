// Used by both the page and the service worker: local storage and encryption.
const CHUNK = 8 * 1024 * 1024;
const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = (b) => btoa(String.fromCharCode(...new Uint8Array(b)));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const toHex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");

function idb(mode, fn) {
  return new Promise((res, rej) => {
    const o = indexedDB.open("parcel", 1);
    o.onupgradeneeded = () => o.result.createObjectStore("kv");
    o.onerror = () => rej(o.error);
    o.onsuccess = () => {
      const tx = o.result.transaction("kv", mode);
      const r = fn(tx.objectStore("kv"));
      tx.oncomplete = () => { o.result.close(); res(r.result); };
      tx.onerror = tx.onabort = () => { o.result.close(); rej(tx.error); };
    };
  });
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

// Pairing: a 16-character one-time code (80 bits). The server sees only a derived
// lookup ID and the encryption key wrapped with a second derived key.
const ALPHA = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const newCode = () => [...crypto.getRandomValues(new Uint8Array(16))].map((x) => ALPHA[x % 32]).join("");
const cleanCode = (s) => s.toUpperCase().replace(/[^A-Z0-9]/g, "");
async function codeKeys(code) {
  const base = await crypto.subtle.importKey("raw", enc.encode(code), "HKDF", false, ["deriveBits"]);
  const d = (info, bits) => crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: enc.encode("parcel-pair"), info: enc.encode(info) }, base, bits);
  return { lookup: toHex(await d("lookup", 128)), wrap: await aes(await d("wrap", 256)) };
}
