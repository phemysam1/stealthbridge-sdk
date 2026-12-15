// The passkey account against a software authenticator (real P-256 keys and
// a CTAP-like PRF): creation, PRF vs device-seed paths, the same keys on a
// synced device, deployment building and guardian signing, rotation, relay.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  PERSONAL_PASSKEY_TESTNET as P, createPasskeyAccount, openPasskeyAccount, backupPasskeyKeys, deployPasskeyAccount, buildPasskeyDeployment,
  passkeyAccountAddress, signAccountAuthEntry, buildPasskeyRotation, accountRelay, decodeAuthEntry, decodeHostFunction, authPreimage,
  derToLowS, rawToDer, p256FromAttestation, isPrivateError, passkeyRuleIds,
} from "../dist/passkey/index.js";
import { MemoryKeyStore } from "../dist/private/index.js";
import { decryptBackup } from "../dist/private/backup.js";
import { encodeAuthEntry, sha256, field, encodeScVal, toB64 } from "../dist/passkey/xdr.js";
import { authDigest } from "../dist/passkey/auth.js";
import { FakeAuthenticator, fakeGuardian } from "./helpers/fake-webauthn.mjs";
import { FakeChain } from "./helpers/fake-chain.mjs";

/** The record's account deployed on a fake chain, with its current passkey. */
function chainFor(record) {
  const chain = new FakeChain();
  chain.add(record.address, record.guardian, Buffer.concat([Buffer.from(record.publicKey, "hex"), Buffer.from(record.credentialId, "base64url")]));
  return chain;
}

const TESTNET = P.networkPassphrase;
const GUARDIAN = "GDFLUSBRWIWHOSDHCK7CQKPTSOO5FB4UBJJEQMJQLVJKIPLCKSMVDHIT";

async function created(prf = "create", store = new MemoryKeyStore(), guardian = GUARDIAN) {
  const auth = new FakeAuthenticator({ prf });
  const r = await createPasskeyAccount({ guardian, userName: "test", keyStore: store, credentials: auth });
  return { auth, store, ...r };
}

test("PRF at creation: prf key source, address from guardian and credential, no backup required", async () => {
  const { auth, record, backupRequired } = await created("create");
  assert.equal(record.keySource, "passkey-prf");
  assert.equal(backupRequired, false);
  assert.equal(auth.calls.get, 0);
  assert.equal(record.rpId, P.webauthn.rpId);
  assert.equal(record.address, await passkeyAccountAddress(GUARDIAN, Buffer.from(record.credentialId, "base64url")));
  assert.match(record.shieldedOwner, /^G[A-Z2-7]{55}$/);
  assert.match(record.publicKey, /^04[0-9a-f]{128}$/);
});

test("PRF only at get: one assertion right after creation, still the prf source", async () => {
  const { auth, record } = await created("get");
  assert.equal(record.keySource, "passkey-prf");
  assert.equal(auth.calls.get, 1);
});

test("same passkey on a synced device: same shielded keys, no backup file", async () => {
  const { auth, record } = await created("create");
  const other = new MemoryKeyStore(); // another device: nothing sealed there
  const synced = auth.syncedCopy();
  const acct = await openPasskeyAccount(record, { keyStore: other, credentials: synced });
  assert.equal((await acct.identity()).address, record.shieldedOwner);
  assert.equal(synced.calls.get, 1);
});

test("no PRF: device seed, backup required before deployment, and the backup holds the seed", async () => {
  const { record, store, backupRequired } = await created("none");
  assert.equal(record.keySource, "passkey-device-seed");
  assert.equal(backupRequired, true);
  const guardian = { address: GUARDIAN, signAuthEntry: async () => "" };
  const rpc = async () => { throw new Error("no network expected"); };
  await assert.rejects(deployPasskeyAccount(record, { guardian, rpc, relay: async () => ({}), keyStore: store }), (e) => isPrivateError(e, "BACKUP_REQUIRED"));
  const blob = await backupPasskeyKeys(record, "correct horse battery staple", store);
  const payload = await decryptBackup(await blob.text(), "correct horse battery staple");
  assert.equal(payload.keySource, "passkey-device-seed");
  assert.equal(payload.wallet, record.address);
  assert.equal(payload.owner, record.shieldedOwner);
  assert.ok(payload.deviceSeed && payload.databaseKey);
  // Past the backup check: now the guardian must be the named one.
  await assert.rejects(deployPasskeyAccount(record, { guardian: { ...guardian, address: "GAAH4OT36RRCCAGKARGPN2HLHT2NOBVFHO4GUHA6CF7UKQ4MMV24WQ4N" }, rpc, relay: async () => ({}), keyStore: store }),
    (e) => isPrivateError(e, "INVALID_INPUT"));
  // A device-seed account on a device without the seed needs the backup.
  const acct = await openPasskeyAccount(record, { keyStore: new MemoryKeyStore(), credentials: new FakeAuthenticator() });
  await assert.rejects(acct.identity(), (e) => isPrivateError(e, "KEYS_MISSING"));
});

test("passkey signs a deposit entry: right rules, digest challenge, valid low-S P-256 signature", async () => {
  const { auth, record, store } = await created("create");
  const acct = await openPasskeyAccount(record, { keyStore: store, credentials: auth, rpc: chainFor(record).rpc });
  const pool = P.pools[1];
  const root = {
    fn: { kind: "contract", call: { contract: pool.pool, fn: "transact", args: [{ type: "void" }, { type: "void" }, { type: "address", value: record.address }] } },
    subs: [{ fn: { kind: "contract", call: { contract: pool.token, fn: "transfer", args: [{ type: "address", value: record.address }, { type: "address", value: pool.pool }, { type: "i128", value: 5n }] } }, subs: [] }],
  };
  const entry = { credentials: { type: "address", address: record.address, nonce: 77n, expiration: 0, signature: { type: "void" } }, root };
  const signed = decodeAuthEntry(Buffer.from(await acct.signAuthEntry(toB64(encodeAuthEntry(entry)), { networkPassphrase: TESTNET, expirationLedger: 1234 }), "base64"));
  assert.equal(signed.credentials.expiration, 1234);
  const ids = passkeyRuleIds(record.address, root, P);
  assert.deepEqual(ids, [2, 3]);
  const payload = await sha256(await authPreimage(TESTNET, 77n, 1234, root));
  const digest = await authDigest(record.address, ids, payload);
  const sd = (await import("../dist/passkey/xdr.js")).decodeScVal(field(signed.credentials.signature, "signers").value[0][1].value);
  const cd = field(sd, "client_data").value, ad = field(sd, "authenticator_data").value, sig = field(sd, "signature").value;
  assert.equal(JSON.parse(Buffer.from(cd).toString()).challenge, Buffer.from(digest).toString("base64url"));
  const pub = await crypto.subtle.importKey("raw", Buffer.from(record.publicKey, "hex"), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  assert.equal(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, sig, new Uint8Array([...ad, ...(await sha256(cd))])), true);
  const n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
  assert.ok(BigInt("0x" + Buffer.from(sig.subarray(32)).toString("hex")) <= n / 2n, "low S");
});

test("an authenticator without user verification is refused", async () => {
  const { auth, record, store } = await created("create");
  const noUv = auth.syncedCopy({ uv: false });
  const acct = await openPasskeyAccount(record, { keyStore: store, credentials: noUv, rpc: chainFor(record).rpc });
  const pool = P.pools[0];
  const entry = { credentials: { type: "address", address: record.address, nonce: 1n, expiration: 0, signature: { type: "void" } },
    root: { fn: { kind: "contract", call: { contract: pool.pool, fn: "transact", args: [] } }, subs: [] } };
  await assert.rejects(acct.signAuthEntry(toB64(encodeAuthEntry(entry)), { networkPassphrase: TESTNET, expirationLedger: 9 }), (e) => isPrivateError(e, "PASSKEY_UNAVAILABLE"));
});

test("DER signatures normalise to low S; attestation-object keys parse", async () => {
  const n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
  const r = new Uint8Array(32).fill(1), sHigh = Buffer.from((n - 5n).toString(16).padStart(64, "0"), "hex");
  const low = derToLowS(rawToDer(new Uint8Array([...r, ...sHigh])));
  assert.equal(BigInt("0x" + Buffer.from(low.subarray(32)).toString("hex")), 5n);
  assert.throws(() => derToLowS(Uint8Array.of(0x30, 0x02, 0x02, 0x00)), (e) => isPrivateError(e, "PASSKEY_UNAVAILABLE"));
  // {fmt:"none", attStmt:{}, authData: rpIdHash ‖ flags(AT) ‖ count ‖ aaguid ‖ idLen ‖ id ‖ COSE EC2 key}
  const x = new Uint8Array(32).fill(2), y = new Uint8Array(32).fill(3), id = Uint8Array.of(9, 9);
  const cose = Uint8Array.from([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20, ...x, 0x22, 0x58, 0x20, ...y]);
  const authData = Uint8Array.from([...new Uint8Array(32), 0x45, 0, 0, 0, 0, ...new Uint8Array(16), 0, 2, ...id, ...cose]);
  const att = Uint8Array.from([0xa3, 0x63, ...Buffer.from("fmt"), 0x64, ...Buffer.from("none"), 0x67, ...Buffer.from("attStmt"), 0xa0,
    0x68, ...Buffer.from("authData"), 0x58, authData.length, ...authData]);
  assert.deepEqual([...p256FromAttestation(att)], [4, ...x, ...y]);
});

test("deployment: guardian is the deployer, salt is sha256(credential id), guardian signs exactly it", async () => {
  const guardian = await fakeGuardian();
  const { record } = await created("create", new MemoryKeyStore(), guardian.address);
  const d = await buildPasskeyDeployment(record, { expirationLedger: 500, nonce: 9n });
  const f = decodeHostFunction(Buffer.from(d.func, "base64"));
  assert.equal(f.kind, "create-v2");
  assert.equal(f.create.deployer, guardian.address);
  assert.deepEqual(Buffer.from(f.create.salt), Buffer.from(await sha256(Buffer.from(record.credentialId, "base64url"))));
  assert.equal(Buffer.from(f.create.wasmHash).toString("hex"), P.accountWasmHash);
  assert.deepEqual(f.create.args[2], { type: "address", value: guardian.address });
  const signed = await signAccountAuthEntry(d.entry, guardian, { networkPassphrase: TESTNET, expirationLedger: 500 });
  assert.equal(guardian.calls.length, 1);
  assert.deepEqual(Buffer.from(guardian.calls[0], "base64"), Buffer.from(await authPreimage(TESTNET, 9n, 500, d.entry.root)));
  const sv = signed.credentials.signature;
  assert.equal(sv.type, "vec");
  assert.deepEqual(Object.fromEntries(sv.value[0].value.map(([k, v]) => [k.value, v.value.length])), { public_key: 32, signature: 64 });
  // Limits: only within the profile's.
  await assert.rejects(buildPasskeyDeployment(record, { expirationLedger: 1, dailyLimits: { EURC: 10_000_000_000n } }), (e) => isPrivateError(e, "INVALID_INPUT"));
  // A wallet whose signature doesn't verify is refused.
  await assert.rejects(signAccountAuthEntry(d.entry, { ...guardian, signAuthEntry: async () => Buffer.alloc(64, 1).toString("base64") }, { networkPassphrase: TESTNET, expirationLedger: 500 }),
    (e) => isPrivateError(e, "UNSUPPORTED_WALLET"));
});

test("rotation: recovery rule with a Delegated guardian, guardian authorises __check_auth over the same preimage", async () => {
  const account = P.testAccount;
  const newKey = new Uint8Array([4, ...new Uint8Array(64).fill(7), 1, 2, 3]);
  const r = await buildPasskeyRotation({ account, guardian: GUARDIAN, newKeyData: newKey, networkPassphrase: TESTNET, expirationLedger: 100, nonces: [5n, 6n] });
  assert.equal(r.func.call.fn, "rotate_passkey");
  assert.deepEqual(field(r.accountEntry.credentials.signature, "context_rule_ids"), { type: "vec", value: [{ type: "u32", value: P.recoveryRule }] });
  const [signer, empty] = field(r.accountEntry.credentials.signature, "signers").value[0];
  assert.deepEqual(signer, { type: "vec", value: [{ type: "symbol", value: "Delegated" }, { type: "address", value: GUARDIAN }] });
  assert.equal(empty.value.length, 0);
  const g = r.guardianEntry.root.fn.call;
  assert.equal(g.contract, account);
  assert.equal(g.fn, "__check_auth");
  const payload = await sha256(await authPreimage(TESTNET, 5n, 100, r.accountEntry.root));
  assert.deepEqual(field(g.args[0], "signature_payload").value, payload);
  assert.equal(r.guardianEntry.credentials.address, GUARDIAN);
  await assert.rejects(buildPasskeyRotation({ account, guardian: GUARDIAN, newKeyData: new Uint8Array(65).fill(4), networkPassphrase: TESTNET, expirationLedger: 1 }),
    (e) => isPrivateError(e, "INVALID_INPUT"));
  await assert.rejects(buildPasskeyRotation({ account, guardian: GUARDIAN, newKeyData: newKey, networkPassphrase: "Public Global Stellar Network ; September 2015", expirationLedger: 1 }),
    (e) => isPrivateError(e, "MAINNET_BLOCKED"));
});

test("account relay: hash on success, typed refusals otherwise", async () => {
  const hash = "a".repeat(64);
  const call = (status, body) => accountRelay("/api/account/relay", async () => new Response(JSON.stringify(body), { status }))({ func: "AAAA", auth: ["AAAA"] });
  assert.deepEqual(await call(202, { success: true, hash, status: "submitted", kind: "pool" }), { hash, status: "submitted" });
  await assert.rejects(call(403, { success: false, error: "POOL_NOT_ALLOWED", errorCode: "POOL_NOT_ALLOWED" }), (e) => isPrivateError(e, "RELAY_REFUSED") && /POOL_NOT_ALLOWED/.test(e.message));
  await assert.rejects(call(429, { success: false, error: "RATE_LIMITED_SESSION", errorCode: "RATE_LIMITED_SESSION" }), (e) => isPrivateError(e, "RELAY_RATE_LIMITED"));
  await assert.rejects(call(503, {}), (e) => isPrivateError(e, "RELAY_UNAVAILABLE"));
  await assert.rejects(accountRelay("/x", async () => { throw new TypeError("offline"); })({ func: "AAAA", auth: [] }), (e) => isPrivateError(e, "RELAY_UNAVAILABLE"));
});

test("mainnet profiles are refused", async () => {
  await assert.rejects(createPasskeyAccount({ guardian: GUARDIAN, userName: "x", keyStore: new MemoryKeyStore(), credentials: new FakeAuthenticator(),
    profile: { ...P, networkPassphrase: "Public Global Stellar Network ; September 2015" } }), (e) => isPrivateError(e, "MAINNET_BLOCKED"));
});
