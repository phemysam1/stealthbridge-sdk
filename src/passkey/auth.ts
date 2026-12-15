/**
 * Authorisation for a `personal-passkey-v1` account (OpenZeppelin
 * stellar-accounts v0.8.0).
 *
 * The passkey signs the account's auth digest:
 *   payload = sha256(HashIdPreimage::SorobanAuthorization{network, nonce, expiration, invocation})
 *   digest  = sha256(XDR(AuthDigestPreimage{account, context_rule_ids, signature_payload}))
 * with one context rule id per authorised context, in the order the host
 * hands contexts to `__check_auth` (the invocation tree, pre-order). The
 * credential's signature is `AuthPayload{context_rule_ids, signers}` with the
 * passkey signer `External(verifier, P-256 point ‖ credential id)` mapped to
 * the XDR of `WebAuthnSigData{authenticator_data, client_data, signature}`.
 * Same layout as stealthbridge-contracts accounts/personal-passkey-tests
 * (`passkey-auth`, `webauthn_sig`, `digest_of`); tests/passkey-vectors.test.mjs
 * checks it byte for byte against a passkey-signed Testnet transaction.
 *
 * The guardian (a G account) signs a plain Stellar address credential; for
 * recovery it also authorises the account's `__check_auth(AuthDigestPreimage)`
 * as the `Delegated` signer of the recovery rule.
 */
import { PrivateError } from "../private/errors.js";
import { decodeWalletSignature } from "../private/sep53.js";
import type { StellarSigner } from "../private/types.js";
import { strkeyPayload } from "../wallet.js";
import type { PasskeyProfile } from "./profile.js";
import { b64url, type Assertion } from "./webauthn.js";
import {
  addr, authPreimage, bytes, bytesEqual, decodeAuthEntry, encodeAuthEntry, encodeScVal, flatten, fromB64, sha256, struct, sym,
  toB64, u32, vec, type AuthEntry, type Invocation, type ScVal,
} from "./xdr.js";

const deny = (why: string) => new PrivateError("INVALID_INPUT", `A passkey account can't authorise this: ${why}. Nothing was signed.`);

/**
 * The context rule id for each context of `root`, mirroring the account's
 * own shape check so a disallowed call is refused before any prompt:
 * `transact` on a locked pool → its pool rule; `transfer(account, pool, n)`
 * on that pool's token, next to that pool's `transact` → its token rule.
 */
export function passkeyRuleIds(account: string, root: Invocation, profile: PasskeyProfile): number[] {
  const contexts = flatten(root);
  const transacts = new Set(contexts.flatMap((c) => (c.kind === "contract" && c.call.fn === "transact" ? [c.call.contract] : [])));
  return contexts.map((c) => {
    if (c.kind !== "contract") throw deny("it creates a contract");
    const { contract, fn, args } = c.call;
    const pool = profile.pools.find((p) => p.pool === contract);
    if (pool) {
      if (fn !== "transact") throw deny(`only pool deposits are allowed, not ${fn}`);
      return pool.poolRule;
    }
    const token = profile.pools.find((p) => p.token === contract);
    if (token) {
      const [from, to] = args;
      const target = to?.type === "address" ? profile.pools.find((p) => p.pool === to.value && p.token === contract) : undefined;
      if (fn !== "transfer" || args.length !== 3 || from?.type !== "address" || from.value !== account || !target) {
        throw deny("tokens can only move into a locked pool");
      }
      if (!transacts.has(target.pool)) throw deny("a token transfer must be the pool deposit's own");
      return token.tokenRule;
    }
    throw deny(`${contract} is not a locked pool or token`);
  });
}

export async function authDigest(account: string, ruleIds: number[], payload: Uint8Array): Promise<Uint8Array> {
  return sha256(encodeScVal(authDigestPreimage(account, ruleIds, payload)));
}

/** OpenZeppelin v0.8.0 `AuthDigestPreimage`. */
export function authDigestPreimage(account: string, ruleIds: number[], payload: Uint8Array): ScVal {
  return struct({ account: addr(account), context_rule_ids: vec(ruleIds.map(u32)), signature_payload: bytes(payload) });
}

/** The passkey's `AuthPayload` for one assertion. */
export function passkeyAuthPayload(o: {
  ruleIds: number[]; verifier: string; keyData: Uint8Array;
  authenticatorData: Uint8Array; clientDataJSON: Uint8Array; signature: Uint8Array;
}): ScVal {
  if (o.signature.length !== 64) throw new TypeError("Signature must be raw r‖s");
  const sigData = struct({ authenticator_data: bytes(o.authenticatorData), client_data: bytes(o.clientDataJSON), signature: bytes(o.signature) });
  const signer = vec([sym("External"), addr(o.verifier), bytes(o.keyData)]);
  return struct({ context_rule_ids: vec(o.ruleIds.map(u32)), signers: { type: "map", value: [[signer, bytes(encodeScVal(sigData))]] } });
}

export interface PasskeySigningKey {
  account: string;
  /** P-256 point ‖ credential id, as stored on-chain. */
  keyData: Uint8Array;
  credentialId: Uint8Array;
  profile: PasskeyProfile;
  /** Runs one WebAuthn assertion with this challenge. */
  assert(challenge: Uint8Array): Promise<Assertion>;
}

export interface EntrySignOptions {
  networkPassphrase: string;
  /** Last ledger the signature is valid for. */
  expirationLedger: number;
}

/**
 * Sign the account's own authorisation entry (base64 SorobanAuthorizationEntry
 * from a simulation) with the passkey. Returns the signed entry, base64.
 */
export async function signPasskeyAuthEntry(entryXdr: string, key: PasskeySigningKey, o: EntrySignOptions): Promise<string> {
  if (o.networkPassphrase !== key.profile.networkPassphrase) throw new PrivateError("MAINNET_BLOCKED", "Passkey accounts run on Stellar Testnet only.");
  const entry = decodeAuthEntry(fromB64(entryXdr));
  if (entry.credentials.type !== "address" || entry.credentials.address !== key.account) {
    throw deny("the entry is not this account's");
  }
  const ruleIds = passkeyRuleIds(key.account, entry.root, key.profile);
  const payload = await sha256(await authPreimage(o.networkPassphrase, entry.credentials.nonce, o.expirationLedger, entry.root));
  const digest = await authDigest(key.account, ruleIds, payload);
  const a = await key.assert(digest);
  checkClientData(a.clientDataJSON, digest);
  const signed: AuthEntry = {
    credentials: {
      ...entry.credentials, expiration: o.expirationLedger,
      signature: passkeyAuthPayload({
        ruleIds, verifier: key.profile.webauthnVerifier, keyData: key.keyData,
        authenticatorData: a.authenticatorData, clientDataJSON: a.clientDataJSON, signature: a.signature,
      }),
    },
    root: entry.root,
  };
  return toB64(encodeAuthEntry(signed));
}

/** The verifier checks the type and the challenge; check them first for a clear error. */
function checkClientData(clientDataJSON: Uint8Array, digest: Uint8Array): void {
  let c: { type?: string; challenge?: string };
  try { c = JSON.parse(new TextDecoder().decode(clientDataJSON)); } catch { c = {}; }
  if (c.type !== "webauthn.get" || c.challenge !== b64url(digest)) {
    throw new PrivateError("PASSKEY_UNAVAILABLE", "The passkey signed something other than this payment. Nothing was sent.");
  }
}

/**
 * Sign a G account's address credential through its wallet (SEP-43
 * `signAuthEntry`: the wallet receives the HashIdPreimage and returns the
 * Ed25519 signature). The signature is verified here before it is used.
 */
export async function signAccountAuthEntry(entry: AuthEntry, signer: Pick<StellarSigner, "address" | "signAuthEntry">, o: EntrySignOptions): Promise<AuthEntry> {
  if (entry.credentials.type !== "address" || entry.credentials.address !== signer.address) {
    throw new PrivateError("INVALID_INPUT", "This authorisation is not the connected wallet's.");
  }
  const owner = strkeyPayload(signer.address);
  if (owner?.kind !== "G") throw new PrivateError("INVALID_INPUT", "The guardian must be a Stellar account (G…).");
  const preimage = await authPreimage(o.networkPassphrase, entry.credentials.nonce, o.expirationLedger, entry.root);
  const answer: unknown = await signer.signAuthEntry(toB64(preimage), { networkPassphrase: o.networkPassphrase });
  const text = typeof answer === "string" ? answer : (answer as { signedAuthEntry?: string })?.signedAuthEntry ?? "";
  const sig = decodeWalletSignature(text);
  const key = await crypto.subtle.importKey("raw", owner.bytes as BufferSource, { name: "Ed25519" }, false, ["verify"]);
  if (!sig || sig.length !== 64 || !(await crypto.subtle.verify({ name: "Ed25519" }, key, sig as BufferSource, (await sha256(preimage)) as BufferSource))) {
    throw new PrivateError("UNSUPPORTED_WALLET", "The wallet's authorisation signature doesn't verify. Nothing was sent.");
  }
  return {
    credentials: {
      ...entry.credentials, expiration: o.expirationLedger,
      signature: vec([struct({ public_key: bytes(owner.bytes), signature: bytes(sig) })]),
    },
    root: entry.root,
  };
}

/** A fresh credential nonce (positive i64). */
export function newNonce(): bigint {
  const b = crypto.getRandomValues(new Uint8Array(8));
  b[0]! &= 0x7f;
  let n = 0n;
  for (const x of b) n = (n << 8n) | BigInt(x);
  return n === 0n ? 1n : n;
}

/** `true` when `keyData` is a passkey key for `credentialId` (point ‖ id). */
export function keyDataMatches(keyData: Uint8Array, credentialId: Uint8Array): boolean {
  return keyData.length === 65 + credentialId.length && keyData[0] === 0x04 && bytesEqual(keyData.subarray(65), credentialId);
}
