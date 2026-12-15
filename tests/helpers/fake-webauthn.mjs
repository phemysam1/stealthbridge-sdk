// A software WebAuthn authenticator for tests: real P-256 keys (Web Crypto),
// real ES256 assertions over authenticatorData ‖ sha256(clientDataJSON), and a
// PRF that is HMAC-SHA256(per-credential secret, salt), as CTAP hmac-secret is.
// `prf`: "create" (answers at create and get), "get" (get only), "none".
import { rawToDer } from "../../dist/passkey/webauthn.js";

const enc = new TextEncoder();
const b64url = (b) => Buffer.from(b).toString("base64url");
const sha = async (b) => new Uint8Array(await crypto.subtle.digest("SHA-256", b));

export class FakeAuthenticator {
  constructor({ prf = "create", origin = "https://stealthbridge.vercel.app", uv = true } = {}) {
    this.prf = prf; this.origin = origin; this.uv = uv;
    this.creds = new Map(); // b64url(id) -> { key, secret, userHandle, rpId, pub }
    this.calls = { create: 0, get: 0 };
  }
  async #prfOut(c, ext) {
    const first = ext?.prf?.eval?.first;
    if (!first) return undefined;
    const k = await crypto.subtle.importKey("raw", c.secret, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    return { results: { first: await crypto.subtle.sign("HMAC", k, first) } };
  }
  async create({ publicKey: o }) {
    this.calls.create++;
    if (o.pubKeyCredParams[0].alg !== -7 || o.authenticatorSelection.userVerification !== "required") throw new Error("unexpected options");
    const key = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    const id = crypto.getRandomValues(new Uint8Array(20));
    const spki = new Uint8Array(await crypto.subtle.exportKey("spki", key.publicKey));
    const c = { key, secret: crypto.getRandomValues(new Uint8Array(32)), userHandle: new Uint8Array(o.user.id), rpId: o.rp.id, pub: spki.slice(26) };
    this.creds.set(b64url(id), c);
    const prf = this.prf === "create" ? await this.#prfOut(c, o.extensions) : undefined;
    return {
      type: "public-key", rawId: id.buffer,
      response: { getPublicKey: () => spki.buffer, getPublicKeyAlgorithm: () => -7, attestationObject: new ArrayBuffer(0) },
      getClientExtensionResults: () => (prf ? { prf: { enabled: true, ...prf } } : { prf: { enabled: this.prf !== "none" } }),
    };
  }
  async get({ publicKey: o }) {
    this.calls.get++;
    const allowed = o.allowCredentials?.map((a) => b64url(new Uint8Array(a.id)));
    const id = allowed ? allowed.find((x) => this.creds.has(x)) : [...this.creds.keys()][0];
    const c = id && this.creds.get(id);
    if (!c) throw Object.assign(new Error("no credential"), { name: "NotAllowedError" });
    if (c.rpId !== o.rpId) throw Object.assign(new Error("wrong rp"), { name: "SecurityError" });
    const clientData = enc.encode(JSON.stringify({ type: "webauthn.get", challenge: b64url(new Uint8Array(o.challenge)), origin: this.origin, crossOrigin: false }));
    const authData = new Uint8Array([...(await sha(enc.encode(o.rpId))), this.uv ? 0x05 : 0x01, 0, 0, 0, 1]);
    const raw = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, c.key.privateKey,
      new Uint8Array([...authData, ...(await sha(clientData))])));
    const prf = this.prf !== "none" ? await this.#prfOut(c, o.extensions) : undefined;
    return {
      type: "public-key", rawId: new Uint8Array(Buffer.from(id, "base64url")).buffer,
      response: { authenticatorData: authData.buffer, clientDataJSON: clientData.buffer, signature: rawToDer(raw).buffer, userHandle: c.userHandle.buffer },
      getClientExtensionResults: () => (prf ? { prf } : {}),
    };
  }
  /** Copy the passkeys to another "device" (a synced password manager). */
  syncedCopy(opts = {}) {
    const other = new FakeAuthenticator({ prf: this.prf, origin: this.origin, ...opts });
    for (const [k, v] of this.creds) other.creds.set(k, v);
    return other;
  }
}

/** A G-account wallet for the guardian, with SEP-43 signAuthEntry (preimage in, signature out). */
export async function fakeGuardian() {
  const { encodeAccountAddress } = await import("../../dist/wallet.js");
  const key = await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
  const pub = new Uint8Array(await crypto.subtle.exportKey("raw", key.publicKey));
  const calls = [];
  return {
    address: encodeAccountAddress(pub), calls,
    async signAuthEntry(preimageB64) {
      calls.push(preimageB64);
      const sig = await crypto.subtle.sign({ name: "Ed25519" }, key.privateKey, await sha(Buffer.from(preimageB64, "base64")));
      return Buffer.from(sig).toString("base64");
    },
    async signTransaction() { throw new Error("not used"); },
  };
}
