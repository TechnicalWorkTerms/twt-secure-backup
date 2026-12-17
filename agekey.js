// age v1 X25519 key pairs, computed locally in the browser. No network access, no storage.
// Port of the reviewed scripts/cloud-backup/age_keygen_portable.py (RFC 7748 X25519, BIP-173 bech32).
const P = (1n << 255n) - 19n;
const A24 = 121665n;
const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BASE_POINT = Uint8Array.from({ length: 32 }, (_, i) => (i === 0 ? 9 : 0));

const toBig = (bytes) => bytes.reduceRight((acc, byte) => (acc << 8n) | BigInt(byte), 0n);
const mod = (value) => ((value % P) + P) % P;

function toBytes(value) {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i += 1) {
    out[i] = Number(value & 255n);
    value >>= 8n;
  }
  return out;
}

function power(base, exponent) {
  let result = 1n;
  base = mod(base);
  while (exponent > 0n) {
    if (exponent & 1n) result = (result * base) % P;
    base = (base * base) % P;
    exponent >>= 1n;
  }
  return result;
}

export function x25519(scalar, uBytes) {
  if (scalar.length !== 32 || uBytes.length !== 32) throw new Error("X25519 needs 32-byte inputs");
  const k = Uint8Array.from(scalar);
  k[0] &= 248;
  k[31] &= 127;
  k[31] |= 64;
  const kn = toBig(k);
  k.fill(0);
  const x1 = toBig(uBytes) & ((1n << 255n) - 1n);
  let x2 = 1n, z2 = 0n, x3 = x1, z3 = 1n, swap = 0n;
  for (let t = 254n; t >= 0n; t -= 1n) {
    const bit = (kn >> t) & 1n;
    swap ^= bit;
    if (swap) { [x2, x3] = [x3, x2]; [z2, z3] = [z3, z2]; }
    swap = bit;
    const a = mod(x2 + z2), b = mod(x2 - z2);
    const aa = (a * a) % P, bb = (b * b) % P, e = mod(aa - bb);
    const c = mod(x3 + z3), d = mod(x3 - z3);
    const da = (d * a) % P, cb = (c * b) % P;
    x3 = (mod(da + cb) ** 2n) % P;
    z3 = (x1 * (mod(da - cb) ** 2n)) % P;
    x2 = (aa * bb) % P;
    z2 = (e * mod(aa + A24 * e)) % P;
  }
  if (swap) { [x2, x3] = [x3, x2]; [z2, z3] = [z3, z2]; }
  return toBytes((x2 * power(z2, P - 2n)) % P);
}

function polymod(values) {
  const generators = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let checksum = 1;
  for (const value of values) {
    const top = checksum >>> 25;
    checksum = (((checksum & 0x1ffffff) << 5) ^ value) >>> 0;
    for (let i = 0; i < 5; i += 1) if ((top >>> i) & 1) checksum = (checksum ^ generators[i]) >>> 0;
  }
  return checksum;
}

const hrpExpand = (hrp) => [...hrp].map((c) => c.charCodeAt(0) >> 5).concat([0], [...hrp].map((c) => c.charCodeAt(0) & 31));

function to5bit(data) {
  let acc = 0, bits = 0;
  const out = [];
  for (const byte of data) {
    acc = ((acc << 8) | byte) & 0xfff;
    bits += 8;
    while (bits >= 5) { bits -= 5; out.push((acc >> bits) & 31); }
  }
  if (bits) out.push((acc << (5 - bits)) & 31);
  return out;
}

function from5bit(values) {
  let acc = 0, bits = 0;
  const out = [];
  for (const value of values) {
    acc = ((acc << 5) | value) & 0xfff;
    bits += 5;
    if (bits >= 8) { bits -= 8; out.push((acc >> bits) & 255); }
  }
  if (bits >= 5 || (acc & ((1 << bits) - 1))) throw new Error("invalid padding");
  return Uint8Array.from(out);
}

export function bech32Encode(hrp, data) {
  const values = to5bit(data);
  const mod = polymod(hrpExpand(hrp).concat(values, [0, 0, 0, 0, 0, 0])) ^ 1;
  const checksum = Array.from({ length: 6 }, (_, i) => (mod >>> (5 * (5 - i))) & 31);
  return hrp + "1" + values.concat(checksum).map((v) => CHARSET[v]).join("");
}

export function bech32Decode(text) {
  if (text !== text.toLowerCase() && text !== text.toUpperCase()) throw new Error("mixed case");
  const lower = text.toLowerCase();
  const split = lower.lastIndexOf("1");
  const hrp = lower.slice(0, split), payload = lower.slice(split + 1);
  if (split < 1 || payload.length < 6 || [...payload].some((c) => !CHARSET.includes(c))) throw new Error("invalid bech32");
  const values = [...payload].map((c) => CHARSET.indexOf(c));
  if (polymod(hrpExpand(hrp).concat(values)) !== 1) throw new Error("bad checksum");
  return { hrp, data: from5bit(values.slice(0, -6)) };
}

// Strict, like age: one line, upper case, no inner spaces (surrounding whitespace is ignored,
// as restore strips it). A lower-case or spaced identity would be rejected by age-keygen and restore.
export function recipientFor(identity) {
  const text = String(identity).trim();
  if (!/^AGE-SECRET-KEY-1[0-9A-Z]+$/.test(text)) throw new Error("not one upper-case AGE-SECRET-KEY-1 line");
  const { hrp, data } = bech32Decode(text);
  if (hrp !== "age-secret-key-" || data.length !== 32) throw new Error("not an age X25519 identity");
  const recipient = bech32Encode("age", x25519(data, BASE_POINT));
  data.fill(0);
  return recipient;
}

// For typed-in paper copies: the canonical form age accepts (spaces removed, upper case).
export const canonicalIdentity = (identity) => String(identity).replace(/\s+/g, "").toUpperCase();

export function newKeyPair(random = (bytes) => globalThis.crypto.getRandomValues(bytes)) {
  const secret = random(new Uint8Array(32));
  if (!(secret instanceof Uint8Array) || secret.length !== 32 || secret.every((b) => b === 0)) {
    throw new Error("secure random source unavailable");
  }
  const identity = bech32Encode("age-secret-key-", secret).toUpperCase();
  secret.fill(0);
  return { identity, recipient: recipientFor(identity) };
}

const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
const unhex = (text) => Uint8Array.from(text.match(/../g), (h) => parseInt(h, 16));

// RFC 7748 section 6.1 vectors. Throws if this engine computes anything else.
export function selfTest() {
  const alice = unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
  const bob = unhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
  const bobPublic = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
  const ok = hex(x25519(alice, BASE_POINT)) === "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    && hex(x25519(bob, BASE_POINT)) === bobPublic
    && hex(x25519(alice, unhex(bobPublic))) === "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";
  if (!ok) throw new Error("RFC 7748 self-test failed");
  return true;
}

// Optional cross-check against the browser's own X25519 (Web Crypto), when available.
// Uses only a throwaway key pair; the recovery identity is never passed to Web Crypto.
export async function nativeCrossCheck(subtle = globalThis.crypto && globalThis.crypto.subtle) {
  try {
    const peer = await subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
    const peerPublic = new Uint8Array(await subtle.exportKey("raw", peer.publicKey));
    const probe = globalThis.crypto.getRandomValues(new Uint8Array(32));
    const probePublic = x25519(probe, BASE_POINT);
    const imported = await subtle.importKey("raw", probePublic, { name: "X25519" }, true, []);
    const native = new Uint8Array(await subtle.deriveBits({ name: "X25519", public: imported }, peer.privateKey, 256));
    const ours = x25519(probe, peerPublic);
    probe.fill(0);
    return hex(native) === hex(ours) ? "match" : "mismatch";
  } catch {
    return "unavailable";
  }
}
