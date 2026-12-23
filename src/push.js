// Web Push: VAPID (RFC 8292) and aes128gcm payload encryption (RFC 8291).
const te = new TextEncoder();
export const b64u = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
export const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
const cat = (...a) => {
  const out = new Uint8Array(a.reduce((n, x) => n + x.length, 0));
  let o = 0;
  for (const x of a) { out.set(x, o); o += x.length; }
  return out;
};
const EC = { name: "ECDSA", namedCurve: "P-256" };

export async function newVapid() {
  const k = await crypto.subtle.generateKey(EC, true, ["sign", "verify"]);
  return {
    publicKey: b64u(await crypto.subtle.exportKey("raw", k.publicKey)),
    privateJwk: await crypto.subtle.exportKey("jwk", k.privateKey),
  };
}

async function hkdf(salt, ikm, info, len) {
  const k = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info }, k, len * 8));
}

export async function encryptPayload(text, p256dh, auth) {
  const uaPub = unb64u(p256dh);
  const curve = { name: "ECDH", namedCurve: "P-256" };
  const as = await crypto.subtle.generateKey(curve, true, ["deriveBits"]);
  const asPub = new Uint8Array(await crypto.subtle.exportKey("raw", as.publicKey));
  const ua = await crypto.subtle.importKey("raw", uaPub, curve, false, []);
  const secret = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: ua }, as.privateKey, 256));
  const ikm = await hkdf(unb64u(auth), secret, cat(te.encode("WebPush: info\0"), uaPub, asPub), 32);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const cek = await hkdf(salt, ikm, te.encode("Content-Encoding: aes128gcm\0"), 16);
  const iv = await hkdf(salt, ikm, te.encode("Content-Encoding: nonce\0"), 12);
  const key = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["encrypt"]);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, cat(te.encode(text), new Uint8Array([2]))));
  return cat(salt, new Uint8Array([0, 0, 16, 0, asPub.length]), asPub, ct); // record size 4096
}

export async function vapidHeader(endpoint, vapid, subject) {
  const head = b64u(te.encode(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const body = b64u(te.encode(JSON.stringify({ aud: new URL(endpoint).origin, exp: Math.floor(Date.now() / 1000) + 43200, sub: subject })));
  const key = await crypto.subtle.importKey("jwk", vapid.privateJwk, EC, false, ["sign"]);
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, te.encode(`${head}.${body}`));
  return `vapid t=${head}.${body}.${b64u(sig)}, k=${vapid.publicKey}`;
}

// Only real browser push services, so a paired device can't make the server call arbitrary URLs.
export function validEndpoint(u) {
  try {
    const { protocol, hostname: h } = new URL(u);
    return protocol === "https:" && (h === "fcm.googleapis.com" ||
      [".push.apple.com", ".push.services.mozilla.com", ".notify.windows.com"].some((s) => h.endsWith(s)));
  } catch { return false; }
}

export async function sendPush(sub, text, vapid, subject) {
  return fetch(sub.endpoint, {
    method: "POST",
    headers: {
      Authorization: await vapidHeader(sub.endpoint, vapid, subject),
      "Content-Encoding": "aes128gcm", "Content-Type": "application/octet-stream",
      TTL: "86400", Urgency: "high",
    },
    body: await encryptPayload(text, sub.keys.p256dh, sub.keys.auth),
  });
}
