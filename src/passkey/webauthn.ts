/**
 * WebAuthn for the passkey account: create a P-256 (ES256) passkey with user
 * verification required, read its public key, run assertions over an
 * account's auth digest, and read the PRF extension's actual output.
 *
 * Capability flags are not trusted: PRF counts only when the authenticator
 * returned 32 bytes (docs/passkey-prf-support.md).
 */
import { PrivateError } from "../private/errors.js";
import { bytesEqual, concat, sha256 } from "./xdr.js";

/** `navigator.credentials`, or a stand-in (tests, native wrappers). */
export interface CredentialsApi {
  create(options: CredentialCreationOptions): Promise<Credential | null>;
  get(options: CredentialRequestOptions): Promise<Credential | null>;
}

/** Fixed PRF input: the same passkey always yields the same shielded-key seed. */
export const PRF_SALT_LABEL = "stealthbridge/passkey-prf/v1/spp-shielded-keys";

export function credentialsApi(given?: CredentialsApi): CredentialsApi {
  const api = given ?? (globalThis.navigator?.credentials as CredentialsApi | undefined);
  if (!api || typeof api.create !== "function" || typeof api.get !== "function" || typeof globalThis.crypto?.subtle === "undefined") {
    throw new PrivateError("PASSKEY_UNAVAILABLE", "Passkeys aren't available in this browser.");
  }
  return api;
}

export function b64url(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromB64url(s: string): Uint8Array {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4);
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

const u8 = (b: ArrayBuffer | ArrayBufferView): Uint8Array =>
  b instanceof ArrayBuffer ? new Uint8Array(b) : new Uint8Array(b.buffer, b.byteOffset, b.byteLength).slice();

export async function prfSalt(): Promise<Uint8Array> {
  return sha256(new TextEncoder().encode(PRF_SALT_LABEL));
}

function webauthnError(e: unknown, what: string): PrivateError {
  if (e instanceof PrivateError) return e;
  const name = (e as { name?: string })?.name;
  if (name === "NotAllowedError" || name === "AbortError") {
    return new PrivateError("PASSKEY_REJECTED", `The passkey prompt was cancelled or timed out (${what}). Nothing was sent.`, { cause: e });
  }
  return new PrivateError("PASSKEY_UNAVAILABLE", `The passkey couldn't ${what}: ${(e as Error)?.message ?? String(e)}`, { cause: e });
}

// ------------------------------------------------------------ public key

const P256_SPKI_PREFIX = Uint8Array.from([
  0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
  0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
]);

/** The uncompressed P-256 point of an SPKI DER public key. */
export function p256FromSpki(spki: Uint8Array): Uint8Array {
  if (spki.length !== 91 || !bytesEqual(spki.subarray(0, 26), P256_SPKI_PREFIX) || spki[26] !== 0x04) {
    throw new PrivateError("PASSKEY_UNAVAILABLE", "The passkey isn't a P-256 key.");
  }
  return spki.slice(26);
}

/** Minimal CBOR (RFC 8949) decoder: enough for attestation objects and COSE keys. */
export function cborDecode(b: Uint8Array): { value: unknown; end: number } {
  let o = 0;
  const need = (n: number) => { if (o + n > b.length) throw new RangeError("CBOR ends early"); };
  const len = (info: number): number => {
    if (info < 24) return info;
    const n = info === 24 ? 1 : info === 25 ? 2 : info === 26 ? 4 : 0;
    if (!n) throw new RangeError("Unsupported CBOR length");
    need(n);
    let v = 0;
    for (let i = 0; i < n; i++) v = v * 256 + b[o++]!;
    return v;
  };
  const item = (depth: number): unknown => {
    if (depth > 16) throw new RangeError("CBOR nested too deeply");
    need(1);
    const head = b[o++]!;
    const major = head >> 5, info = head & 31;
    switch (major) {
      case 0: return len(info);
      case 1: return -1 - len(info);
      case 2: { const n = len(info); need(n); const v = b.slice(o, o + n); o += n; return v; }
      case 3: { const n = len(info); need(n); const v = new TextDecoder().decode(b.subarray(o, o + n)); o += n; return v; }
      case 4: { const n = len(info); const a: unknown[] = []; for (let i = 0; i < n; i++) a.push(item(depth + 1)); return a; }
      case 5: { const n = len(info); const m = new Map<unknown, unknown>(); for (let i = 0; i < n; i++) { const k = item(depth + 1); m.set(k, item(depth + 1)); } return m; }
      case 7: if (info === 20) return false; if (info === 21) return true; if (info === 22) return null; break;
    }
    throw new RangeError("Unsupported CBOR item");
  };
  const value = item(0);
  return { value, end: o };
}

const cbor = cborDecode;

/** The P-256 point in an attestation object's COSE key (EC2, ES256). */
export function p256FromAttestation(attestationObject: Uint8Array): Uint8Array {
  const att = cbor(attestationObject).value as Map<string, unknown>;
  const authData = att?.get?.("authData");
  if (!(authData instanceof Uint8Array) || authData.length < 55 || !(authData[32]! & 0x40)) {
    throw new PrivateError("PASSKEY_UNAVAILABLE", "The passkey returned no public key.");
  }
  const idLen = (authData[53]! << 8) | authData[54]!;
  const cose = cbor(authData.subarray(55 + idLen)).value as Map<number, unknown>;
  const x = cose?.get?.(-2), y = cose?.get?.(-3);
  if (cose?.get?.(1) !== 2 || cose.get(3) !== -7 || cose.get(-1) !== 1 || !(x instanceof Uint8Array) || !(y instanceof Uint8Array) || x.length !== 32 || y.length !== 32) {
    throw new PrivateError("PASSKEY_UNAVAILABLE", "The passkey isn't a P-256 (ES256) key.");
  }
  return concat(Uint8Array.of(0x04), x, y);
}

// ------------------------------------------------------------- signature

const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

function bigOf(b: Uint8Array): bigint { let v = 0n; for (const x of b) v = (v << 8n) | BigInt(x); return v; }
function be32(v: bigint): Uint8Array { const out = new Uint8Array(32); for (let i = 31; i >= 0; i--) { out[i] = Number(v & 255n); v >>= 8n; } return out; }

/**
 * DER ECDSA signature → raw r‖s (64 bytes) with low S: the host's
 * secp256r1 verification refuses a high-S signature.
 */
export function derToLowS(der: Uint8Array): Uint8Array {
  let o = 0;
  const take = (tag: number): Uint8Array => {
    if (der[o++] !== tag) throw new PrivateError("PASSKEY_UNAVAILABLE", "Malformed passkey signature.");
    let n = der[o++]!;
    if (n & 0x80) { const k = n & 0x7f; n = 0; for (let i = 0; i < k; i++) n = n * 256 + der[o++]!; }
    const v = der.subarray(o, o + n);
    o += n;
    return v;
  };
  const seq = take(0x30);
  if (o !== der.length) throw new PrivateError("PASSKEY_UNAVAILABLE", "Malformed passkey signature.");
  o = der.length - seq.length;
  const r = bigOf(take(0x02)), s0 = bigOf(take(0x02));
  if (o !== der.length) throw new PrivateError("PASSKEY_UNAVAILABLE", "Malformed passkey signature.");
  if (r <= 0n || r >= P256_N || s0 <= 0n || s0 >= P256_N) throw new PrivateError("PASSKEY_UNAVAILABLE", "Malformed passkey signature.");
  const s = s0 > P256_N / 2n ? P256_N - s0 : s0;
  return concat(be32(r), be32(s));
}

/** Raw r‖s → DER (for tests and for wallets that want DER). */
export function rawToDer(raw: Uint8Array): Uint8Array {
  const int = (b: Uint8Array) => {
    let i = 0;
    while (i < b.length - 1 && b[i] === 0) i++;
    const v = b.subarray(i);
    return v[0]! & 0x80 ? concat(Uint8Array.of(0x02, v.length + 1, 0), v) : concat(Uint8Array.of(0x02, v.length), v);
  };
  const body = concat(int(raw.subarray(0, 32)), int(raw.subarray(32)));
  return concat(Uint8Array.of(0x30, body.length), body);
}

// ---------------------------------------------------------- operations

export interface CreatedPasskey {
  credentialId: Uint8Array;
  /** Uncompressed P-256 point (65 bytes). */
  publicKey: Uint8Array;
  userHandle: Uint8Array;
  /** PRF output at creation, when the authenticator returned one. */
  prf: Uint8Array | null;
}

export interface CreateOptions {
  rpId: string;
  rpName?: string;
  userName: string;
  displayName?: string;
  userHandle: Uint8Array;
  credentials?: CredentialsApi;
  signal?: AbortSignal;
}

function prfFirst(cred: PublicKeyCredential): Uint8Array | null {
  const results = (cred.getClientExtensionResults?.() as { prf?: { results?: { first?: ArrayBuffer | ArrayBufferView } } } | undefined)?.prf?.results;
  const first = results?.first;
  if (!first) return null;
  const out = u8(first);
  return out.length === 32 ? out : null;
}

export async function createPasskey(o: CreateOptions): Promise<CreatedPasskey> {
  const api = credentialsApi(o.credentials);
  const salt = await prfSalt();
  let cred: PublicKeyCredential;
  try {
    cred = await api.create({
      publicKey: {
        rp: { id: o.rpId, name: o.rpName ?? "StealthBridge" },
        user: { id: o.userHandle as BufferSource, name: o.userName, displayName: o.displayName ?? o.userName },
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        authenticatorSelection: { residentKey: "required", requireResidentKey: true, userVerification: "required" },
        attestation: "none",
        timeout: 120_000,
        extensions: { prf: { eval: { first: salt } } } as AuthenticationExtensionsClientInputs,
      },
      ...(o.signal ? { signal: o.signal } : {}),
    }) as PublicKeyCredential;
  } catch (e) {
    throw webauthnError(e, "be created");
  }
  if (!cred || cred.type !== "public-key") throw new PrivateError("PASSKEY_UNAVAILABLE", "No passkey was created.");
  const response = cred.response as AuthenticatorAttestationResponse;
  let publicKey: Uint8Array;
  const alg = typeof response.getPublicKeyAlgorithm === "function" ? response.getPublicKeyAlgorithm() : -7;
  if (alg !== -7) throw new PrivateError("PASSKEY_UNAVAILABLE", "The passkey isn't a P-256 (ES256) key.");
  const spki = typeof response.getPublicKey === "function" ? response.getPublicKey() : null;
  publicKey = spki ? p256FromSpki(u8(spki)) : p256FromAttestation(u8(response.attestationObject));
  return { credentialId: u8(cred.rawId), publicKey, userHandle: o.userHandle, prf: prfFirst(cred) };
}

export interface Assertion {
  credentialId: Uint8Array;
  authenticatorData: Uint8Array;
  clientDataJSON: Uint8Array;
  /** Raw r‖s, low S. */
  signature: Uint8Array;
  userHandle: Uint8Array | null;
  prf: Uint8Array | null;
}

export interface AssertOptions {
  rpId: string;
  challenge: Uint8Array;
  /** Omit to let the user pick any passkey for this RP (a new device). */
  credentialId?: Uint8Array;
  withPrf?: boolean;
  credentials?: CredentialsApi;
  signal?: AbortSignal;
}

export async function assertPasskey(o: AssertOptions): Promise<Assertion> {
  const api = credentialsApi(o.credentials);
  let cred: PublicKeyCredential;
  try {
    cred = await api.get({
      publicKey: {
        rpId: o.rpId,
        challenge: o.challenge as BufferSource,
        userVerification: "required",
        timeout: 120_000,
        ...(o.credentialId ? { allowCredentials: [{ type: "public-key" as const, id: o.credentialId as BufferSource }] } : {}),
        ...(o.withPrf ? { extensions: { prf: { eval: { first: await prfSalt() } } } as AuthenticationExtensionsClientInputs } : {}),
      },
      ...(o.signal ? { signal: o.signal } : {}),
    }) as PublicKeyCredential;
  } catch (e) {
    throw webauthnError(e, "sign");
  }
  if (!cred || cred.type !== "public-key") throw new PrivateError("PASSKEY_REJECTED", "No passkey answered. Nothing was sent.");
  const r = cred.response as AuthenticatorAssertionResponse;
  const authenticatorData = u8(r.authenticatorData);
  // The on-chain verifier requires user presence and verification (UP, UV).
  if (authenticatorData.length < 37 || (authenticatorData[32]! & 0x05) !== 0x05) {
    throw new PrivateError("PASSKEY_UNAVAILABLE", "The passkey didn't verify you (PIN, fingerprint or face). Nothing was sent.");
  }
  const rpHash = await sha256(new TextEncoder().encode(o.rpId));
  if (!bytesEqual(authenticatorData.subarray(0, 32), rpHash)) {
    throw new PrivateError("PASSKEY_UNAVAILABLE", "The passkey answered for another site. Nothing was sent.");
  }
  const credentialId = u8(cred.rawId);
  if (o.credentialId && !bytesEqual(credentialId, o.credentialId)) {
    throw new PrivateError("ACCOUNT_MISMATCH", "Another passkey answered than the one this account uses. Nothing was sent.");
  }
  return {
    credentialId,
    authenticatorData,
    clientDataJSON: u8(r.clientDataJSON),
    signature: derToLowS(u8(r.signature)),
    userHandle: r.userHandle ? u8(r.userHandle) : null,
    prf: prfFirst(cred),
  };
}
