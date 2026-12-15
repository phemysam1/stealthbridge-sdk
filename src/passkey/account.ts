/**
 * The personal passkey account (`personal-passkey-v1`): create the passkey,
 * derive the shielded-key seed, deploy the account through the fee relay,
 * sign deposits, and rotate the passkey through the guardian.
 *
 * Address: the account is created by the guardian (the user's own Stellar
 * wallet, recovery only) with salt = sha256(credential id), so
 *   address = contractId(network, guardian, sha256(credential id)).
 * Only the guardian can authorise that deployment, so nobody can take the
 * address first, and the guardian approves the exact constructor arguments.
 *
 * Shielded keys never come from the passkey's signing key. The PRF output
 * (or, without PRF, a random device seed with a required backup) becomes an
 * Ed25519 key that only answers the SEP-53 key-derivation message, the same
 * device-key path wallets without signMessage use. It is never funded and
 * never signs a transaction.
 */
import { walletAddressFromSalt, validRelayResponse, type RelaySubmission } from "../oz-smart-accounts.js";
import { encryptBackup, type BackupPayload } from "../private/backup.js";
import { deviceIdentity, newDeviceSeed, type DeviceIdentity } from "../private/device-key.js";
import { PrivateError } from "../private/errors.js";
import { IndexedDbKeyStore, openSecret, sealSecret, type KeyStore } from "../private/keystore.js";
import type { StellarSigner } from "../private/types.js";
import { encodeAccountAddress, strkeyPayload } from "../wallet.js";
import {
  authDigestPreimage, keyDataMatches, newNonce, signAccountAuthEntry, signPasskeyAuthEntry, type EntrySignOptions,
} from "./auth.js";
import { PERSONAL_PASSKEY_TESTNET, type PasskeyProfile } from "./profile.js";
import { assertPasskey, b64url, createPasskey, fromB64url, type CredentialsApi } from "./webauthn.js";
import {
  addr, authPreimage, bytes, concat, decodeAuthEntry, decodeScVal, encodeAuthEntry, encodeHostFunction, encodeTransaction, field, fromB64, fromHex,
  i128, sha256, sortedMap, struct, toB64, toHex, u32, vec, XdrReader, XdrWriter, writeScAddress,
  type AuthEntry, type HostFunction, type ScVal,
} from "./xdr.js";

const PUBLIC_PASSPHRASE = "Public Global Stellar Network ; September 2015";

export type PasskeyKeySource = "passkey-prf" | "passkey-device-seed";

/** What a device keeps about a passkey account. Public data only; the seed is sealed separately. */
export interface PasskeyAccountRecord {
  version: 1;
  profile: "personal-passkey-v1";
  networkPassphrase: string;
  /** The account (C…). Public. */
  address: string;
  /** The user's own Stellar wallet (G…), recovery only. Public on-chain. */
  guardian: string;
  /** base64url */
  credentialId: string;
  /** Uncompressed P-256 point, hex. */
  publicKey: string;
  rpId: string;
  keySource: PasskeyKeySource;
  /** G… address of the shielded-key identity (owns the notes; never funded). */
  shieldedOwner: string;
  createdAt: string;
}

export type Rpc = <T>(method: string, params: unknown) => Promise<T>;

/** A JSON-RPC client for Stellar RPC at `url`. */
export function stellarRpc(url: string, fetchImpl: typeof fetch = globalThis.fetch): Rpc {
  let id = 0;
  return async <T,>(method: string, params: unknown): Promise<T> => {
    let res: Response;
    try {
      res = await fetchImpl(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method, params }) });
    } catch (cause) {
      throw new PrivateError("NETWORK", "Stellar RPC is unreachable.", { cause });
    }
    const body = await res.json().catch(() => null) as { result?: T; error?: { message?: string } } | null;
    if (!res.ok || !body || body.error || body.result === undefined) {
      throw new PrivateError("NETWORK", `Stellar RPC ${method} failed: ${body?.error?.message ?? res.status}`);
    }
    return body.result;
  };
}

const keyData = (r: Pick<PasskeyAccountRecord, "publicKey" | "credentialId">) => concat(fromHex(r.publicKey), fromB64url(r.credentialId));
const recordKey = (address: string) => `passkey-account:${address}`;
const seedKey = (address: string) => `device-seed:${address}`;
const backupFlag = (address: string) => `passkey-backup:${address}`;

function assertTestnet(profile: PasskeyProfile, networkPassphrase = profile.networkPassphrase): void {
  if (networkPassphrase === PUBLIC_PASSPHRASE || profile.network !== "testnet" || networkPassphrase !== profile.networkPassphrase) {
    throw new PrivateError("MAINNET_BLOCKED", "Passkey accounts run on Stellar Testnet only.");
  }
}

/** PRF output → 32-byte Ed25519 seed (HKDF-SHA256, fixed salt and info). */
export async function shieldedSeedFromPrf(prf: Uint8Array): Promise<Uint8Array> {
  if (prf.length !== 32) throw new PrivateError("PASSKEY_UNAVAILABLE", "The passkey's PRF output must be 32 bytes.");
  const base = await crypto.subtle.importKey("raw", prf as BufferSource, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({
    name: "HKDF", hash: "SHA-256",
    salt: new TextEncoder().encode("stealthbridge/passkey-account/v1") as BufferSource,
    info: new TextEncoder().encode("spp-sep53-ed25519-seed") as BufferSource,
  }, base, 256);
  return new Uint8Array(bits);
}

/** The account address for a guardian and credential, before deployment. */
export async function passkeyAccountAddress(guardian: string, credentialId: Uint8Array, networkPassphrase = PERSONAL_PASSKEY_TESTNET.networkPassphrase): Promise<string> {
  if (strkeyPayload(guardian)?.kind !== "G") throw new PrivateError("INVALID_INPUT", "The guardian must be a Stellar account (G…).");
  return walletAddressFromSalt(await sha256(credentialId), networkPassphrase, guardian);
}

/**
 * The passkey's user handle: version byte, the guardian's key, 16 random
 * bytes. A new device recovers the guardian (hence the address) from it; the
 * random part keeps two accounts of one guardian from replacing each other's
 * passkey in a password manager.
 */
function userHandle(guardian: string): Uint8Array {
  return concat(Uint8Array.of(1), strkeyPayload(guardian)!.bytes, crypto.getRandomValues(new Uint8Array(16)));
}

async function ensureDatabaseKey(store: KeyStore): Promise<Uint8Array> {
  const existing = await openSecret(store, "db-key");
  if (existing) return existing;
  const key = crypto.getRandomValues(new Uint8Array(32));
  await sealSecret(store, "db-key", key);
  return key;
}

export interface CreatePasskeyAccountOptions {
  /** The user's own Stellar wallet (G…), which can only replace the passkey. It must exist on the network. */
  guardian: string;
  /** Shown by the password manager. Don't use anything private: it may sync. */
  userName: string;
  displayName?: string;
  profile?: PasskeyProfile;
  /** Default: the profile's `webauthn.rpId` (the one configured value, D1). */
  rpId?: string;
  keyStore?: KeyStore;
  credentials?: CredentialsApi;
  signal?: AbortSignal;
}

export interface CreatedPasskeyAccount {
  record: PasskeyAccountRecord;
  /** `passkey-device-seed`: a backup file is required before deployment (see `backupPasskeyKeys`). */
  backupRequired: boolean;
}

/**
 * Creates the passkey (P-256, user verification required, PRF requested) and
 * the shielded-key seed, and stores the record on this device. Nothing goes
 * on-chain yet: deploy with `deployPasskeyAccount`.
 *
 * PRF is read from creation, else from one assertion straight after; only a
 * real 32-byte output counts. Without it the seed is random and device-held,
 * and `backupRequired` is true.
 */
export async function createPasskeyAccount(o: CreatePasskeyAccountOptions): Promise<CreatedPasskeyAccount> {
  const profile = o.profile ?? PERSONAL_PASSKEY_TESTNET;
  assertTestnet(profile);
  if (strkeyPayload(o.guardian)?.kind !== "G") throw new PrivateError("INVALID_INPUT", "The guardian must be a Stellar account (G…).");
  const rpId = o.rpId ?? profile.webauthn.rpId;
  const store = o.keyStore ?? new IndexedDbKeyStore();
  const created = await createPasskey({
    rpId, userName: o.userName, userHandle: userHandle(o.guardian),
    ...(o.displayName ? { displayName: o.displayName } : {}),
    ...(o.credentials ? { credentials: o.credentials } : {}), ...(o.signal ? { signal: o.signal } : {}),
  });
  let prf = created.prf;
  if (!prf) {
    const a = await assertPasskey({
      rpId, challenge: crypto.getRandomValues(new Uint8Array(32)), credentialId: created.credentialId, withPrf: true,
      ...(o.credentials ? { credentials: o.credentials } : {}), ...(o.signal ? { signal: o.signal } : {}),
    });
    prf = a.prf;
  }
  const keySource: PasskeyKeySource = prf ? "passkey-prf" : "passkey-device-seed";
  const seed = prf ? await shieldedSeedFromPrf(prf) : newDeviceSeed();
  prf?.fill(0);
  const address = await passkeyAccountAddress(o.guardian, created.credentialId, profile.networkPassphrase);
  const identity = await deviceIdentity(seed);
  await sealSecret(store, seedKey(address), seed);
  seed.fill(0);
  await ensureDatabaseKey(store);
  const record: PasskeyAccountRecord = {
    version: 1, profile: profile.profile, networkPassphrase: profile.networkPassphrase, address, guardian: o.guardian,
    credentialId: b64url(created.credentialId), publicKey: toHex(created.publicKey), rpId, keySource,
    shieldedOwner: identity.address, createdAt: new Date().toISOString(),
  };
  await store.put(recordKey(address), record);
  return { record, backupRequired: keySource === "passkey-device-seed" };
}

/** Passkey accounts stored on this device. */
export async function listPasskeyAccounts(store: KeyStore = new IndexedDbKeyStore()): Promise<PasskeyAccountRecord[]> {
  const index = (await store.get<string[]>("passkey-accounts")) ?? [];
  const out: PasskeyAccountRecord[] = [];
  for (const a of index) { const r = await store.get<PasskeyAccountRecord>(recordKey(a)); if (r) out.push(r); }
  return out;
}

async function remember(store: KeyStore, record: PasskeyAccountRecord): Promise<void> {
  await store.put(recordKey(record.address), record);
  const index = (await store.get<string[]>("passkey-accounts")) ?? [];
  if (!index.includes(record.address)) await store.put("passkey-accounts", [...index, record.address]);
}

/** An open passkey account: what the private client and the relay flows use. */
export interface PasskeyAccount {
  readonly record: PasskeyAccountRecord;
  readonly address: string;
  readonly guardian: string;
  readonly keySource: PasskeyKeySource;
  readonly profile: PasskeyProfile;
  /** The shielded-key identity (SEP-53 only). */
  identity(): Promise<DeviceIdentity>;
  /** Passkey-sign this account's authorisation entry (base64); returns the signed entry. */
  signAuthEntry(entryXdr: string, o: EntrySignOptions): Promise<string>;
}

export interface OpenPasskeyAccountOptions {
  keyStore?: KeyStore;
  credentials?: CredentialsApi;
  profile?: PasskeyProfile;
}

/**
 * Open a stored account. The seed is read from this device; on a device that
 * lacks it, a PRF account asks the passkey once (same PRF, same seed) and a
 * device-seed account needs its backup file restored first (`KEYS_MISSING`).
 */
export async function openPasskeyAccount(record: PasskeyAccountRecord, o: OpenPasskeyAccountOptions = {}): Promise<PasskeyAccount> {
  const profile = o.profile ?? PERSONAL_PASSKEY_TESTNET;
  assertTestnet(profile, record.networkPassphrase);
  const store = o.keyStore ?? new IndexedDbKeyStore();
  const credentialId = fromB64url(record.credentialId);
  const kd = keyData(record);
  if (!keyDataMatches(kd, credentialId)) throw new PrivateError("INVALID_INPUT", "This passkey account record is damaged.");
  if (await passkeyAccountAddress(record.guardian, credentialId, record.networkPassphrase) !== record.address) {
    throw new PrivateError("ACCOUNT_MISMATCH", "This passkey account record doesn't match its address.");
  }
  await remember(store, record);
  let id: DeviceIdentity | null = null;
  const assert = (challenge: Uint8Array, withPrf = false) => assertPasskey({
    rpId: record.rpId, challenge, credentialId, withPrf, ...(o.credentials ? { credentials: o.credentials } : {}),
  });
  return {
    record, address: record.address, guardian: record.guardian, keySource: record.keySource, profile,
    async identity() {
      if (id) return id;
      let seed = await openSecret(store, seedKey(record.address));
      if (!seed) {
        if (record.keySource !== "passkey-prf") {
          throw new PrivateError("KEYS_MISSING", "This device doesn't have this account's private keys. Restore your backup file.");
        }
        const a = await assert(crypto.getRandomValues(new Uint8Array(32)), true);
        if (!a.prf) throw new PrivateError("PASSKEY_UNAVAILABLE", "This passkey didn't return its key here. Restore your backup file, or use the device you created it on.");
        seed = await shieldedSeedFromPrf(a.prf);
        a.prf.fill(0);
        await sealSecret(store, seedKey(record.address), seed);
      }
      const made = await deviceIdentity(seed);
      seed.fill(0);
      if (made.address !== record.shieldedOwner) {
        throw new PrivateError("ACCOUNT_MISMATCH", "These private keys aren't this account's. Nothing was changed.");
      }
      id = made;
      return id;
    },
    signAuthEntry(entryXdr, so) {
      return signPasskeyAuthEntry(entryXdr, {
        account: record.address, keyData: kd, credentialId, profile, assert: (c) => assert(c),
      }, so);
    },
  };
}

/**
 * Encrypted backup of the account's shielded-key seed (and this device's note
 * database key). Required before deployment for `passkey-device-seed`;
 * optional insurance for `passkey-prf` (losing the passkey loses the PRF seed).
 */
export async function backupPasskeyKeys(record: PasskeyAccountRecord, passphrase: string, store: KeyStore = new IndexedDbKeyStore()): Promise<Blob> {
  const seed = await openSecret(store, seedKey(record.address));
  if (!seed) throw new PrivateError("KEYS_MISSING", "This device doesn't have this account's private keys.");
  const db = await ensureDatabaseKey(store);
  const payload: BackupPayload = {
    owner: record.shieldedOwner, wallet: record.address, keySource: record.keySource,
    deviceSeed: toB64(seed), databaseKey: toB64(db), createdAt: new Date().toISOString(),
  };
  seed.fill(0);
  const text = await encryptBackup(payload, passphrase);
  await store.put(backupFlag(record.address), payload.createdAt);
  await store.put("last-backup-at", payload.createdAt);
  return new Blob([text], { type: "application/json" });
}

// --------------------------------------------------------------- on-chain

/** The constructor arguments of the profile, in order. */
export function constructorArgs(record: Pick<PasskeyAccountRecord, "publicKey" | "credentialId" | "guardian">, profile: PasskeyProfile = PERSONAL_PASSKEY_TESTNET,
  dailyLimits: Partial<Record<string, bigint>> = {}): ScVal[] {
  const limits = profile.pools.map((p) => {
    const v = dailyLimits[p.asset] ?? BigInt(p.dailyLimit);
    if (v <= 0n || v > BigInt(p.dailyLimit)) throw new PrivateError("INVALID_INPUT", `The ${p.asset} daily limit must be above 0 and at most the profile's ${p.dailyLimit} base units.`);
    return [addr(p.token), i128(v)] as [ScVal, ScVal];
  });
  return [
    bytes(keyData(record)),
    addr(profile.webauthnVerifier),
    addr(record.guardian),
    vec(profile.pools.map((p) => struct({ pool: addr(p.pool), token: addr(p.token) }))),
    bytes(fromHex(profile.poolWasmHash)),
    addr(profile.spendingLimitPolicy),
    sortedMap(limits),
    u32(profile.periodLedgers),
  ];
}

export async function deploymentFunction(record: PasskeyAccountRecord, profile: PasskeyProfile = PERSONAL_PASSKEY_TESTNET,
  dailyLimits?: Partial<Record<string, bigint>>): Promise<HostFunction> {
  return {
    kind: "create-v2",
    create: {
      deployer: record.guardian, salt: await sha256(fromB64url(record.credentialId)),
      wasmHash: fromHex(profile.accountWasmHash), args: constructorArgs(record, profile, dailyLimits),
    },
  };
}

export interface PasskeyDeployment {
  /** HostFunction, base64: the relay's `func`. */
  func: string;
  /** The guardian's unsigned authorisation entry. */
  entry: AuthEntry;
  address: string;
}

/** The deployment the guardian authorises and the relay pays for. */
export async function buildPasskeyDeployment(record: PasskeyAccountRecord, o: { dailyLimits?: Partial<Record<string, bigint>>; profile?: PasskeyProfile; nonce?: bigint; expirationLedger: number }): Promise<PasskeyDeployment> {
  const profile = o.profile ?? PERSONAL_PASSKEY_TESTNET;
  const func = await deploymentFunction(record, profile, o.dailyLimits);
  if (func.kind !== "create-v2") throw new Error("unreachable");
  return {
    func: toB64(encodeHostFunction(func)),
    entry: {
      credentials: { type: "address", address: record.guardian, nonce: o.nonce ?? newNonce(), expiration: o.expirationLedger, signature: { type: "void" } },
      root: { fn: { kind: "create-v2", create: func.create }, subs: [] },
    },
    address: record.address,
  };
}

/** Submits `{func, auth}` to the fee relay and returns the transaction hash. */
export type AccountRelay = (submission: RelaySubmission) => Promise<{ hash: string; status: "submitted" | "pending" }>;

/**
 * The StealthBridge account relay through the app's session-authenticated
 * BFF route (backend `/v1/account/smart-accounts/oz/relay`). It pays the fee
 * for exactly a profile deployment or a deposit from a profile account.
 */
export function accountRelay(url: string, fetchImpl: typeof fetch = globalThis.fetch): AccountRelay {
  return async (submission) => {
    let res: Response;
    try {
      res = await fetchImpl(url, { method: "POST", headers: { "content-type": "application/json" }, credentials: "same-origin", body: JSON.stringify(submission) });
    } catch (cause) {
      throw new PrivateError("RELAY_UNAVAILABLE", "The relay didn't answer. Nothing was sent.", { cause });
    }
    const body: unknown = await res.json().catch(() => null);
    if (res.ok && validRelayResponse(body) && body.success) return { hash: body.hash, status: body.status };
    const code = (body as { error?: string } | null)?.error ?? String(res.status);
    if (res.status === 429) throw new PrivateError("RELAY_RATE_LIMITED", `The relay is at its limit (${code}). Nothing was sent. Try again later.`);
    if ([400, 403, 409, 413, 422].includes(res.status)) throw new PrivateError("RELAY_REFUSED", `The relay refused this transaction (${code}). Nothing was sent.`);
    throw new PrivateError("RELAY_UNAVAILABLE", `The relay isn't available (${code}). Nothing was sent.`);
  };
}

function instanceKey(contract: string): string {
  const w = new XdrWriter().u32(6); // CONTRACT_DATA
  writeScAddress(w, contract);
  w.u32(20).u32(1); // LEDGER_KEY_CONTRACT_INSTANCE, PERSISTENT
  return toB64(w.bytes());
}

/** The WASM hash a contract instance runs, or null when there is none. */
export async function contractWasm(rpc: Rpc, contract: string): Promise<string | null> {
  const r = await rpc<{ entries?: Array<{ xdr: string }> }>("getLedgerEntries", { keys: [instanceKey(contract)] });
  const xdr = r.entries?.[0]?.xdr;
  if (!xdr) return null;
  const rd = new XdrReader(fromB64(xdr));
  if (rd.u32() !== 6) return null;
  rd.u32(); // ext
  if (rd.u32() !== 1) return null;
  rd.fixed(32);
  if (rd.u32() !== 20) return null;
  rd.u32(); // durability
  if (rd.u32() !== 19 || rd.u32() !== 0) return null; // ScVal CONTRACT_INSTANCE, WASM executable
  return toHex(rd.fixed(32));
}

/** A G account's current sequence number, or null when it doesn't exist. */
export async function accountSequence(rpc: Rpc, account: string): Promise<bigint | null> {
  const p = strkeyPayload(account);
  if (p?.kind !== "G") throw new PrivateError("INVALID_INPUT", "Not a Stellar account (G…).");
  const key = toB64(new XdrWriter().u32(0).u32(0).fixed(p.bytes, 32).bytes());
  const r = await rpc<{ entries?: Array<{ xdr: string }> }>("getLedgerEntries", { keys: [key] });
  const xdr = r.entries?.[0]?.xdr;
  if (!xdr) return null;
  const rd = new XdrReader(fromB64(xdr));
  if (rd.u32() !== 0 || rd.u32() !== 0) return null;
  rd.fixed(32); rd.i64();
  return rd.i64();
}

interface Simulation {
  error?: string;
  latestLedger: number;
  minResourceFee?: string;
  transactionData?: string;
  results?: Array<{ auth?: string[]; xdr?: string }>;
  restorePreamble?: unknown;
}

/** Simulate one host function from `source` (any existing G account; nothing is signed or sent). */
export async function simulate(rpc: Rpc, source: string, func: HostFunction, auth: Uint8Array[] = [], sequence = 1n): Promise<Simulation> {
  const tx = encodeTransaction({ source, fee: 100, sequence, func, auth });
  return rpc<Simulation>("simulateTransaction", { transaction: toB64(tx) });
}

/** On-chain `profile()` of a passkey account: the bound guardian and passkey key data. */
export async function readAccountProfile(rpc: Rpc, account: string, source: string): Promise<{ guardian: string; keyData: Uint8Array; profile: ScVal }> {
  const sim = await simulate(rpc, source, { kind: "invoke", call: { contract: account, fn: "profile", args: [] } });
  const xdr = sim.results?.[0]?.xdr;
  if (sim.error || !xdr) throw new PrivateError("ACCOUNT_MISMATCH", `${account} is not a passkey account on this network.`);
  const profile = decodeScVal(fromB64(xdr));
  const guardian = field(profile, "guardian");
  const passkey = field(profile, "passkey");
  const kd = passkey?.type === "vec" && passkey.value[0]?.type === "symbol" && passkey.value[0].value === "External" ? passkey.value[2] : undefined;
  if (guardian?.type !== "address" || kd?.type !== "bytes") throw new PrivateError("ACCOUNT_MISMATCH", `${account} is not a passkey account.`);
  return { guardian: guardian.value, keyData: kd.value, profile };
}

/** Is `account` this record's account, deployed with this profile? */
export async function verifyPasskeyAccount(rpc: Rpc, record: PasskeyAccountRecord, profile: PasskeyProfile = PERSONAL_PASSKEY_TESTNET): Promise<boolean> {
  if (await contractWasm(rpc, record.address) !== profile.accountWasmHash) return false;
  const on = await readAccountProfile(rpc, record.address, record.guardian);
  return on.guardian === record.guardian && toHex(on.keyData) === toHex(keyData(record));
}

export async function waitForTransaction(rpc: Rpc, hash: string, attempts = 60): Promise<{ ledger: number }> {
  for (let i = 0; i < attempts; i++) {
    const tx = await rpc<{ status: string; ledger?: number }>("getTransaction", { hash });
    if (tx.status === "SUCCESS" && tx.ledger) return { ledger: tx.ledger };
    if (tx.status === "FAILED") throw new PrivateError("POOL_REFUSED", `Transaction ${hash} failed on the ledger.`);
    await new Promise((r) => setTimeout(r, 1000));
  }
  throw new PrivateError("NETWORK", `Transaction ${hash} was not confirmed in time.`);
}

export interface DeployPasskeyAccountOptions {
  /** The guardian's wallet: signs the deployment's authorisation (signAuthEntry). Pays nothing. */
  guardian: Pick<StellarSigner, "address" | "signAuthEntry">;
  rpc: Rpc;
  relay: AccountRelay;
  keyStore?: KeyStore;
  profile?: PasskeyProfile;
  dailyLimits?: Partial<Record<string, bigint>>;
}

/**
 * Deploy the account: the guardian authorises the exact deployment, the relay
 * pays and submits it. Returns once Stellar confirms it and the deployed
 * account reads back as this record's (WASM, guardian, passkey).
 */
export async function deployPasskeyAccount(record: PasskeyAccountRecord, o: DeployPasskeyAccountOptions): Promise<{ address: string; txHash: string | null; ledger: number | null }> {
  const profile = o.profile ?? PERSONAL_PASSKEY_TESTNET;
  assertTestnet(profile, record.networkPassphrase);
  const store = o.keyStore ?? new IndexedDbKeyStore();
  if (record.keySource === "passkey-device-seed" && !(await store.get<string>(backupFlag(record.address)))) {
    throw new PrivateError("BACKUP_REQUIRED", "Save the backup file of your private keys first: without it, losing this device loses your private balance.");
  }
  if (o.guardian.address !== record.guardian) throw new PrivateError("INVALID_INPUT", "Connect the guardian wallet named for this account.");
  const existing = await contractWasm(o.rpc, record.address);
  if (existing) {
    if (!(await verifyPasskeyAccount(o.rpc, record, profile))) {
      throw new PrivateError("ACCOUNT_MISMATCH", "Another contract already uses this account's address. Create a new passkey.");
    }
    return { address: record.address, txHash: null, ledger: null };
  }
  const { sequence } = await o.rpc<{ sequence: number }>("getLatestLedger", {});
  const expirationLedger = sequence + 120;
  const d = await buildPasskeyDeployment(record, { profile, expirationLedger, ...(o.dailyLimits ? { dailyLimits: o.dailyLimits } : {}) });
  const signed = await signAccountAuthEntry(d.entry, o.guardian, { networkPassphrase: record.networkPassphrase, expirationLedger });
  const { hash } = await o.relay({ func: d.func, auth: [toB64(encodeAuthEntry(signed))] });
  const { ledger } = await waitForTransaction(o.rpc, hash);
  if (!(await verifyPasskeyAccount(o.rpc, record, profile))) {
    throw new PrivateError("ACCOUNT_MISMATCH", "The deployed account doesn't read back as yours.");
  }
  return { address: record.address, txHash: hash, ledger };
}

/**
 * On a new device: sign in with the passkey alone. The user picks the
 * passkey; its user handle names the guardian, so the address follows; the
 * account's on-chain passkey must match this credential. PRF re-derives the
 * same shielded keys; without PRF, restore the backup file instead.
 */
export async function restorePasskeyAccount(o: { rpc: Rpc; keyStore?: KeyStore; credentials?: CredentialsApi; profile?: PasskeyProfile; rpId?: string }): Promise<PasskeyAccount> {
  const profile = o.profile ?? PERSONAL_PASSKEY_TESTNET;
  assertTestnet(profile);
  const store = o.keyStore ?? new IndexedDbKeyStore();
  const rpId = o.rpId ?? profile.webauthn.rpId;
  const a = await assertPasskey({ rpId, challenge: crypto.getRandomValues(new Uint8Array(32)), withPrf: true, ...(o.credentials ? { credentials: o.credentials } : {}) });
  const handle = a.userHandle;
  const g = handle && handle.length === 49 && handle[0] === 1 ? handle.subarray(1, 33) : null;
  const guardian = g ? encodeAccountAddress(g) : null;
  if (!guardian) throw new PrivateError("ACCOUNT_MISMATCH", "This passkey isn't a StealthBridge account passkey.");
  const address = await passkeyAccountAddress(guardian, a.credentialId, profile.networkPassphrase);
  const on = await readAccountProfile(o.rpc, address, guardian);
  if (!keyDataMatches(on.keyData, a.credentialId) || on.guardian !== guardian) {
    throw new PrivateError("ACCOUNT_MISMATCH", "This passkey no longer controls its account (it was replaced by the guardian).");
  }
  let keySource: PasskeyKeySource = "passkey-prf";
  let shieldedOwner: string;
  if (a.prf) {
    const seed = await shieldedSeedFromPrf(a.prf);
    a.prf.fill(0);
    shieldedOwner = (await deviceIdentity(seed)).address;
    await sealSecret(store, seedKey(address), seed);
    seed.fill(0);
  } else {
    keySource = "passkey-device-seed";
    const seed = await openSecret(store, seedKey(address));
    if (!seed) throw new PrivateError("KEYS_MISSING", "This passkey gives no private keys on this device. Restore your backup file.");
    shieldedOwner = (await deviceIdentity(seed)).address;
    seed.fill(0);
  }
  await ensureDatabaseKey(store);
  const record: PasskeyAccountRecord = {
    version: 1, profile: profile.profile, networkPassphrase: profile.networkPassphrase, address, guardian,
    credentialId: b64url(a.credentialId), publicKey: toHex(on.keyData.subarray(0, 65)), rpId, keySource, shieldedOwner,
    createdAt: new Date().toISOString(),
  };
  return openPasskeyAccount(record, { keyStore: store, profile, ...(o.credentials ? { credentials: o.credentials } : {}) });
}

// ---------------------------------------------------------------- deposit

export interface PasskeyDepositPlan {
  /** HostFunction, base64 (pool `transact` with `sender` = the account). */
  func: string;
  /** The account's unsigned authorisation entry, base64. */
  entry: string;
  latestLedger: number;
}

/**
 * Turn the pool `transact` that upstream built and simulated for a stand-in
 * sender into the same call from the passkey account. The Groth16 proof binds
 * the ext data, not the sender (contracts evidence a0c89ac), so only
 * `sender` changes. Simulated again from the guardian (nothing is signed or
 * sent) to get the account's authorisation tree, which must be exactly the
 * deposit: `transact` with one nested `transfer(account → pool)` on its token.
 */
export async function preparePasskeyDeposit(rpc: Rpc, account: PasskeyAccount, call: { contract: string; fn: string; args: ScVal[] }, standIn: string): Promise<PasskeyDepositPlan> {
  const pool = account.profile.pools.find((p) => p.pool === call.contract);
  const sender = call.args[2];
  if (!pool || call.fn !== "transact" || call.args.length !== 3 || sender?.type !== "address" || sender.value !== standIn) {
    throw new PrivateError("INVALID_INPUT", "This isn't a deposit into one of the account's pools. Nothing was sent.");
  }
  const func: HostFunction = { kind: "invoke", call: { contract: pool.pool, fn: "transact", args: [call.args[0]!, call.args[1]!, addr(account.address)] } };
  const sim = await simulate(rpc, account.guardian, func);
  if (sim.error) {
    const text = String(sim.error);
    if (/balance|insufficient|#10\b|Error\(Contract, #10\)/i.test(text)) {
      throw new PrivateError("INSUFFICIENT_BALANCE", "The passkey account doesn't hold enough for this deposit (amount plus the pool fee). Nothing was sent.");
    }
    if (/#3\d\d\d\b/.test(text)) throw new PrivateError("POOL_REFUSED", "This deposit is over the account's daily limit. Nothing was sent.");
    throw new PrivateError("POOL_REFUSED", `The deposit would fail: ${text.slice(0, 300)}. Nothing was sent.`);
  }
  const entries = (sim.results?.[0]?.auth ?? []).map((e) => ({ b64: e, e: decodeAuthEntry(fromB64(e)) }));
  const mine = entries.filter((x) => x.e.credentials.type === "address" && x.e.credentials.address === account.address);
  if (entries.length !== 1 || mine.length !== 1) throw new PrivateError("POOL_REFUSED", "The deposit asks for unexpected authorisations. Nothing was sent.");
  const root = mine[0]!.e.root;
  const sub = root.subs[0];
  const ok = root.fn.kind === "contract" && root.fn.call.contract === pool.pool && root.fn.call.fn === "transact"
    && root.subs.length === 1 && sub?.subs.length === 0 && sub.fn.kind === "contract" && sub.fn.call.contract === pool.token
    && sub.fn.call.fn === "transfer" && sub.fn.call.args[0]?.type === "address" && sub.fn.call.args[0].value === account.address
    && sub.fn.call.args[1]?.type === "address" && sub.fn.call.args[1].value === pool.pool
    && sub.fn.call.args[2]?.type === "i128" && sub.fn.call.args[2].value > 0n;
  if (!ok) throw new PrivateError("POOL_REFUSED", "The deposit's authorisation isn't a plain deposit. Nothing was sent.");
  return { func: toB64(encodeHostFunction(func)), entry: mine[0]!.b64, latestLedger: sim.latestLedger };
}

// --------------------------------------------------------------- rotation

export interface PasskeyRotation {
  func: HostFunction;
  /** The account's entry: recovery rule, `Delegated(guardian)` signer. Complete. */
  accountEntry: AuthEntry;
  /** The guardian's entry for `__check_auth(AuthDigestPreimage)`: sign with `signAccountAuthEntry`. */
  guardianEntry: AuthEntry;
}

/**
 * `rotate_passkey(new key data)` on the account, authorised by the guardian
 * only: the account's entry names the recovery rule with the guardian as a
 * `Delegated` signer, and the guardian's own entry authorises the account's
 * `__check_auth` over the same digest preimage. The guardian signs its entry
 * with signAuthEntry (`signAccountAuthEntry`) and submits the transaction.
 */
export async function buildPasskeyRotation(o: {
  account: string; guardian: string; newKeyData: Uint8Array; networkPassphrase: string; expirationLedger: number;
  profile?: PasskeyProfile; nonces?: [bigint, bigint];
}): Promise<PasskeyRotation> {
  const profile = o.profile ?? PERSONAL_PASSKEY_TESTNET;
  assertTestnet(profile, o.networkPassphrase);
  if (o.newKeyData.length <= 65 || o.newKeyData.length > 256 || o.newKeyData[0] !== 0x04) throw new PrivateError("INVALID_INPUT", "The new passkey key data must be a P-256 point followed by its credential id.");
  const call = { contract: o.account, fn: "rotate_passkey", args: [bytes(o.newKeyData)] };
  const [n1, n2] = o.nonces ?? [newNonce(), newNonce()];
  const root = { fn: { kind: "contract" as const, call }, subs: [] };
  const payload = await sha256(await authPreimage(o.networkPassphrase, n1, o.expirationLedger, root));
  const ids = [profile.recoveryRule];
  const signer = vec([{ type: "symbol", value: "Delegated" }, addr(o.guardian)]);
  return {
    func: { kind: "invoke", call },
    accountEntry: {
      credentials: {
        type: "address", address: o.account, nonce: n1, expiration: o.expirationLedger,
        signature: struct({ context_rule_ids: vec(ids.map(u32)), signers: { type: "map", value: [[signer, bytes(new Uint8Array())]] } }),
      },
      root,
    },
    guardianEntry: {
      credentials: { type: "address", address: o.guardian, nonce: n2, expiration: o.expirationLedger, signature: { type: "void" } },
      root: { fn: { kind: "contract", call: { contract: o.account, fn: "__check_auth", args: [authDigestPreimage(o.account, ids, payload)] } }, subs: [] },
    },
  };
}

/**
 * Rotate the passkey from the guardian wallet: build, have the guardian sign
 * its entry (signAuthEntry) and the transaction (signTransaction, it pays the
 * fee), submit, wait for Stellar. Returns the transaction hash.
 */
export async function rotatePasskey(o: {
  account: string; newKeyData: Uint8Array; guardian: Pick<StellarSigner, "address" | "signAuthEntry" | "signTransaction">;
  rpc: Rpc; networkPassphrase: string; profile?: PasskeyProfile;
}): Promise<string> {
  const { sequence } = await o.rpc<{ sequence: number }>("getLatestLedger", {});
  const expirationLedger = sequence + 120;
  const r = await buildPasskeyRotation({ account: o.account, guardian: o.guardian.address, newKeyData: o.newKeyData, networkPassphrase: o.networkPassphrase, expirationLedger, ...(o.profile ? { profile: o.profile } : {}) });
  const g = await signAccountAuthEntry(r.guardianEntry, o.guardian, { networkPassphrase: o.networkPassphrase, expirationLedger });
  const auth = [encodeAuthEntry(r.accountEntry), encodeAuthEntry(g)];
  const seq = await accountSequence(o.rpc, o.guardian.address);
  if (seq === null) throw new PrivateError("INVALID_INPUT", "The guardian account doesn't exist on this network.");
  const tx = await assembleTransaction(o.rpc, { source: o.guardian.address, sequence: seq + 1n, func: r.func, auth });
  const signed = await o.guardian.signTransaction(tx, { networkPassphrase: o.networkPassphrase });
  const sent = await o.rpc<{ status: string; hash: string }>("sendTransaction", { transaction: signed });
  if (sent.status !== "PENDING" && sent.status !== "DUPLICATE") throw new PrivateError("POOL_REFUSED", `The network refused the rotation (${sent.status}).`);
  await waitForTransaction(o.rpc, sent.hash);
  return sent.hash;
}

/** Simulate with the given (signed) auth entries and return the unsigned, resource-assembled envelope (base64). */
export async function assembleTransaction(rpc: Rpc, t: { source: string; sequence: bigint; func: HostFunction; auth: Uint8Array[] }): Promise<string> {
  const sim = await simulate(rpc, t.source, t.func, t.auth, t.sequence);
  if (sim.error || !sim.transactionData || sim.minResourceFee === undefined) {
    throw new PrivateError("POOL_REFUSED", `Simulation failed: ${String(sim.error ?? "no resources").slice(0, 300)}`);
  }
  if (sim.restorePreamble) throw new PrivateError("POOL_REFUSED", "A contract needs restoring first.");
  const fee = 100_000 + Number(sim.minResourceFee);
  return toB64(encodeTransaction({ source: t.source, fee, sequence: t.sequence, maxTime: Math.floor(Date.now() / 1000) + 300, func: t.func, auth: t.auth, sorobanData: fromB64(sim.transactionData) }));
}
