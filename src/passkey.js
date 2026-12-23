// Passkey (WebAuthn) checks. ES256 only; user verification (Face ID, Touch ID, passcode) is required.
import { unb64u } from "./push.js";
const te = new TextEncoder();
const sha = async (b) => new Uint8Array(await crypto.subtle.digest("SHA-256", b));

// Returns the hex challenge if the browser-signed context is right, otherwise null.
export function checkClient(clientData, type, origin) {
  try {
    const c = JSON.parse(new TextDecoder().decode(unb64u(clientData)));
    if (c.type !== type || c.origin !== origin || c.crossOrigin === true) return null;
    return [...unb64u(c.challenge)].map((x) => x.toString(16).padStart(2, "0")).join("");
  } catch { return null; }
}

export async function checkAuthData(authData, host) {
  try {
    const d = unb64u(authData), rp = await sha(te.encode(host));
    return d.length >= 37 && rp.every((x, i) => x === d[i]) && (d[32] & 5) === 5; // present + verified
  } catch { return false; }
}

// WebAuthn signatures are DER; WebCrypto wants r||s.
export function derToRaw(der) {
  const out = new Uint8Array(64);
  let o = der[1] & 0x80 ? 3 : 2;
  for (const end of [32, 64]) {
    if (der[o] !== 2) throw new Error("bad signature");
    const len = der[o + 1];
    let v = der.subarray(o + 2, o + 2 + len);
    while (v.length > 32 && v[0] === 0) v = v.subarray(1);
    if (v.length > 32) throw new Error("bad signature");
    out.set(v, end - v.length);
    o += 2 + len;
  }
  return out;
}

export async function verifyAssertion(spki, authData, clientData, signature) {
  try {
    const alg = { name: "ECDSA", namedCurve: "P-256" };
    const key = await crypto.subtle.importKey("spki", unb64u(spki), alg, false, ["verify"]);
    const a = unb64u(authData), h = await sha(unb64u(clientData)), msg = new Uint8Array(a.length + 32);
    msg.set(a); msg.set(h, a.length);
    return await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, derToRaw(unb64u(signature)), msg);
  } catch { return false; }
}
