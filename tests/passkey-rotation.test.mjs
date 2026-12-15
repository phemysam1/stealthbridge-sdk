// Guardian rotation and recovery for the passkey account, against a software
// authenticator (real P-256, CTAP-like PRF) and a fake chain that stores the
// account's profile as the contract does: the record keeps the account
// (address, guardian) apart from its current passkey; after a rotation the
// new passkey signs with the on-chain rule ids and the old one is refused;
// a new device restores the account from the current passkey (plus the
// backup file, since a replacement passkey can't recreate the keys).
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  PERSONAL_PASSKEY_TESTNET as P, createPasskeyAccount, openPasskeyAccount, backupPasskeyKeys, restorePasskeyAccount, restorePasskeyBackup,
  replacePasskey, rotatePasskey, acceptRotatedPasskey, listPasskeyAccounts, parsePasskeyUserHandle, decodeAuthEntry, authPreimage, isPrivateError,
} from "../dist/passkey/index.js";
import { MemoryKeyStore } from "../dist/private/index.js";
import { encodeAuthEntry, sha256, field, decodeScVal, toB64 } from "../dist/passkey/xdr.js";
import { authDigest } from "../dist/passkey/auth.js";
import { strkeyPayload } from "../dist/wallet.js";
import { FakeAuthenticator, fakeGuardian } from "./helpers/fake-webauthn.mjs";
import { FakeChain } from "./helpers/fake-chain.mjs";

const TESTNET = P.networkPassphrase;
const PASS = "correct horse battery staple";
const keyDataOf = (r) => Buffer.concat([Buffer.from(r.publicKey, "hex"), Buffer.from(r.credentialId, "base64url")]);

/** An authenticator on another device that holds only the given passkeys (synced or carried over). */
function deviceWith(auth, credentialIds, opts = {}) {
  const other = new FakeAuthenticator({ prf: auth.prf, ...opts });
  for (const id of credentialIds) other.creds.set(id, auth.creds.get(id));
  return other;
}

async function deployed(prf = "create") {
  const g = await fakeGuardian();
  const guardian = { ...g, signTransaction: async (xdr) => xdr };
  const auth = new FakeAuthenticator({ prf });
  const store = new MemoryKeyStore();
  const { record } = await createPasskeyAccount({ guardian: guardian.address, userName: "t", keyStore: store, credentials: auth });
  const chain = new FakeChain();
  chain.add(record.address, guardian.address, keyDataOf(record));
  return { guardian, auth, store, record, chain };
}

/** A deposit authorisation tree for `account` into `pool`. */
function depositEntry(account, pool, nonce = 77n) {
  const root = {
    fn: { kind: "contract", call: { contract: pool.pool, fn: "transact", args: [{ type: "void" }, { type: "void" }, { type: "address", value: account }] } },
    subs: [{ fn: { kind: "contract", call: { contract: pool.token, fn: "transfer", args: [{ type: "address", value: account }, { type: "address", value: pool.pool }, { type: "i128", value: 5n }] } }, subs: [] }],
  };
  return { credentials: { type: "address", address: account, nonce, expiration: 0, signature: { type: "void" } }, root };
}

test("createPasskeyAccount lists the account on this device straight away", async () => {
  const { store, record } = await deployed();
  assert.deepEqual((await listPasskeyAccounts(store)).map((r) => r.address), [record.address]);
});

test("replacePasskey: guardian rotation on-chain, record keeps the account and takes the new passkey; same shielded keys", async () => {
  const { guardian, auth, store, record, chain } = await deployed("create");
  const before = await (await openPasskeyAccount(record, { keyStore: store, credentials: auth, rpc: chain.rpc })).identity();
  const out = await replacePasskey(record, { guardian, rpc: chain.rpc, keyStore: store, credentials: auth });
  assert.equal(chain.sent.length, 1);
  assert.equal(out.txHash, chain.sent[0].hash);
  const r = out.record;
  assert.equal(r.address, record.address);
  assert.equal(r.guardian, record.guardian);
  assert.notEqual(r.credentialId, record.credentialId);
  assert.equal(r.rotated, true);
  assert.equal(r.keySource, "passkey-device-seed", "a replacement passkey's PRF isn't the account's keys");
  assert.equal(r.shieldedOwner, record.shieldedOwner);
  assert.deepEqual(Buffer.from(chain.accounts.get(record.address).keyData), keyDataOf(r));
  assert.equal(out.backupRequired, true, "no backup saved yet");
  // The stored record is the new one, and it opens (the address no longer derives from its credential).
  assert.deepEqual(await listPasskeyAccounts(store), [r]);
  const acct = await openPasskeyAccount(r, { keyStore: store, credentials: auth, rpc: chain.rpc });
  assert.equal((await acct.identity()).address, before.address);
  // The new passkey's user handle names the account.
  const created = auth.creds.get(r.credentialId);
  assert.deepEqual(parsePasskeyUserHandle(created.userHandle), { account: record.address });
  assert.deepEqual(parsePasskeyUserHandle(auth.creds.get(record.credentialId).userHandle), { guardian: guardian.address });
});

test("after rotation the new passkey signs: on-chain rule ids, digest challenge, its own key, a valid P-256 signature", async () => {
  const { guardian, auth, store, record, chain } = await deployed("create");
  const { record: r } = await replacePasskey(record, { guardian, rpc: chain.rpc, keyStore: store, credentials: auth });
  const pool = P.pools[1];
  // Rule ids are read from the account, not assumed from the profile.
  chain.accounts.get(r.address).rules = { [pool.pool]: 12, [pool.token]: 13 };
  const acct = await openPasskeyAccount(r, { keyStore: store, credentials: auth, rpc: chain.rpc });
  const entry = depositEntry(r.address, pool);
  const signed = decodeAuthEntry(Buffer.from(await acct.signAuthEntry(toB64(encodeAuthEntry(entry)), { networkPassphrase: TESTNET, expirationLedger: 1234 }), "base64"));
  const ids = field(signed.credentials.signature, "context_rule_ids").value.map((v) => v.value);
  assert.deepEqual(ids, [12, 13]);
  const [signer, data] = field(signed.credentials.signature, "signers").value[0];
  assert.deepEqual(signer.value.slice(0, 2), [{ type: "symbol", value: "External" }, { type: "address", value: P.webauthnVerifier }]);
  assert.equal(Buffer.from(signer.value[2].value).toString("hex"), keyDataOf(r).toString("hex"), "signed as the new passkey");
  const payload = await sha256(await authPreimage(TESTNET, 77n, 1234, entry.root));
  const digest = await authDigest(r.address, ids, payload);
  const sd = decodeScVal(data.value);
  const cd = field(sd, "client_data").value, ad = field(sd, "authenticator_data").value, sig = field(sd, "signature").value;
  assert.equal(JSON.parse(Buffer.from(cd).toString()).challenge, Buffer.from(digest).toString("base64url"));
  const pub = await crypto.subtle.importKey("raw", Buffer.from(r.publicKey, "hex"), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  assert.equal(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, sig, new Uint8Array([...ad, ...(await sha256(cd))])), true);
});

test("after rotation the old passkey is refused before any prompt (ACCOUNT_MISMATCH)", async () => {
  const { guardian, auth, store, record, chain } = await deployed("create");
  const oldDevice = deviceWith(auth, [record.credentialId]);
  await replacePasskey(record, { guardian, rpc: chain.rpc, keyStore: store, credentials: auth });
  const stale = await openPasskeyAccount(record, { keyStore: new MemoryKeyStore(), credentials: oldDevice, rpc: chain.rpc });
  await assert.rejects(stale.signAuthEntry(toB64(encodeAuthEntry(depositEntry(record.address, P.pools[0]))), { networkPassphrase: TESTNET, expirationLedger: 9 }),
    (e) => isPrivateError(e, "ACCOUNT_MISMATCH") && /replaced/.test(e.message));
  assert.equal(oldDevice.calls.get, 0);
  // And on mainnet nothing is read or prompted.
  await assert.rejects(stale.signAuthEntry("AAAA", { networkPassphrase: "Public Global Stellar Network ; September 2015", expirationLedger: 9 }), (e) => isPrivateError(e, "MAINNET_BLOCKED"));
});

test("rotatePasskey with a record updates it; acceptRotatedPasskey refuses a key the account doesn't hold", async () => {
  const { guardian, store, record, chain } = await deployed("create");
  const other = new FakeAuthenticator();
  const { createPasskey } = await import("../dist/passkey/webauthn.js");
  const made = await createPasskey({ rpId: P.webauthn.rpId, userName: "n", userHandle: new Uint8Array(49), credentials: other });
  const newKeyData = new Uint8Array([...made.publicKey, ...made.credentialId]);
  await assert.rejects(acceptRotatedPasskey(record, { newKeyData, rpc: chain.rpc, keyStore: store }), (e) => isPrivateError(e, "ACCOUNT_MISMATCH"));
  const hash = await rotatePasskey({ account: record.address, newKeyData, guardian, rpc: chain.rpc, networkPassphrase: TESTNET, record, keyStore: store });
  assert.equal(hash, chain.sent[0].hash);
  const [r] = await listPasskeyAccounts(store);
  assert.equal(r.credentialId, Buffer.from(made.credentialId).toString("base64url"));
  assert.equal(r.rotated, true);
});

test("replacePasskey checks before any prompt: the guardian, the account, and that the keys are here or in the backup", async () => {
  const { guardian, auth, store, record, chain } = await deployed("create");
  const stranger = { ...(await fakeGuardian()), signTransaction: async (x) => x };
  await assert.rejects(replacePasskey(record, { guardian: stranger, rpc: chain.rpc, keyStore: store, credentials: auth }), (e) => isPrivateError(e, "INVALID_INPUT"));
  await assert.rejects(replacePasskey({ account: record.address }, { guardian: stranger, rpc: chain.rpc, keyStore: store, credentials: auth }), (e) => isPrivateError(e, "ACCOUNT_MISMATCH"));
  await assert.rejects(replacePasskey({ account: P.testAccount }, { guardian, rpc: chain.rpc, keyStore: store, credentials: auth }), (e) => isPrivateError(e, "ACCOUNT_MISMATCH"));
  // Lost device: no keys here and no backup.
  await assert.rejects(replacePasskey({ account: record.address }, { guardian, rpc: chain.rpc, keyStore: new MemoryKeyStore(), credentials: auth }), (e) => isPrivateError(e, "KEYS_MISSING"));
  assert.equal(auth.calls.create, 1, "only the account's creation prompted");
  assert.equal(chain.sent.length, 0);
});

test("lost passkey and device: the recovery wallet and the backup file put a new passkey in on a new device; same keys", async () => {
  const { guardian, store, record, chain } = await deployed("none");
  const file = await backupPasskeyKeys(record, PASS, store);
  const newDevice = new FakeAuthenticator({ prf: "create" });
  const fresh = new MemoryKeyStore();
  const { record: r, backupRequired } = await replacePasskey({ account: record.address }, { guardian, rpc: chain.rpc, keyStore: fresh, credentials: newDevice, backup: { file, passphrase: PASS } });
  assert.equal(backupRequired, false);
  assert.equal(r.shieldedOwner, record.shieldedOwner);
  assert.equal(r.guardian, guardian.address);
  const acct = await openPasskeyAccount(r, { keyStore: fresh, credentials: newDevice, rpc: chain.rpc });
  assert.equal((await acct.identity()).address, record.shieldedOwner);
  // A backup of another account is refused.
  const { record: other, store: otherStore } = await deployed("none");
  const wrong = await backupPasskeyKeys(other, PASS, otherStore);
  await assert.rejects(replacePasskey({ account: record.address }, { guardian, rpc: chain.rpc, keyStore: new MemoryKeyStore(), credentials: newDevice, backup: { file: wrong, passphrase: PASS } }),
    (e) => isPrivateError(e, "ACCOUNT_MISMATCH"));
});

test("restore after rotation on a new device: the current passkey finds the account; keys come from the backup", async () => {
  const { guardian, auth, store, record, chain } = await deployed("create");
  const file = await backupPasskeyKeys(record, PASS, store); // made before the rotation: the keys don't change
  const { record: r } = await replacePasskey(record, { guardian, rpc: chain.rpc, keyStore: store, credentials: auth });
  const phone = deviceWith(auth, [r.credentialId]);
  // The replacement's PRF isn't the keys: without the backup, KEYS_MISSING.
  await assert.rejects(restorePasskeyAccount({ rpc: chain.rpc, keyStore: new MemoryKeyStore(), credentials: phone }), (e) => isPrivateError(e, "KEYS_MISSING") && /backup/.test(e.message));
  const fresh = new MemoryKeyStore();
  const acct = await restorePasskeyAccount({ rpc: chain.rpc, keyStore: fresh, credentials: phone, guardian: guardian.address, backup: { file, passphrase: PASS } });
  assert.equal(acct.address, record.address);
  assert.equal(acct.guardian, guardian.address);
  assert.equal(acct.record.rotated, true);
  assert.equal(acct.record.credentialId, r.credentialId);
  assert.equal(acct.keySource, "passkey-device-seed");
  assert.equal((await acct.identity()).address, record.shieldedOwner);
  assert.deepEqual((await listPasskeyAccounts(fresh)).map((x) => x.address), [record.address]);
  // It signs (the new passkey is the account's).
  await acct.signAuthEntry(toB64(encodeAuthEntry(depositEntry(r.address, P.pools[2]))), { networkPassphrase: TESTNET, expirationLedger: 5 });
  // The wrong recovery wallet, or the replaced passkey, are refused.
  await assert.rejects(restorePasskeyAccount({ rpc: chain.rpc, keyStore: new MemoryKeyStore(), credentials: phone, guardian: (await fakeGuardian()).address, backup: { file, passphrase: PASS } }),
    (e) => isPrivateError(e, "ACCOUNT_MISMATCH"));
  await assert.rejects(restorePasskeyAccount({ rpc: chain.rpc, keyStore: new MemoryKeyStore(), credentials: deviceWith(auth, [record.credentialId]) }),
    (e) => isPrivateError(e, "ACCOUNT_MISMATCH") && /replaced/.test(e.message));
});

test("an older replacement passkey (user handle names the guardian): ACCOUNT_NOT_FOUND until the address is given", async () => {
  const { guardian, store, record, chain } = await deployed("create");
  const file = await backupPasskeyKeys(record, PASS, store);
  const other = new FakeAuthenticator();
  const { createPasskey } = await import("../dist/passkey/webauthn.js");
  const v1 = new Uint8Array([1, ...strkeyPayload(guardian.address).bytes, ...new Uint8Array(16)]);
  const made = await createPasskey({ rpId: P.webauthn.rpId, userName: "n", userHandle: v1, credentials: other });
  await rotatePasskey({ account: record.address, newKeyData: new Uint8Array([...made.publicKey, ...made.credentialId]), guardian, rpc: chain.rpc, networkPassphrase: TESTNET });
  await assert.rejects(restorePasskeyAccount({ rpc: chain.rpc, keyStore: new MemoryKeyStore(), credentials: other }), (e) => isPrivateError(e, "ACCOUNT_NOT_FOUND"));
  await assert.rejects(restorePasskeyAccount({ rpc: chain.rpc, keyStore: new MemoryKeyStore(), credentials: other, account: guardian.address }), (e) => isPrivateError(e, "INVALID_INPUT"));
  const acct = await restorePasskeyAccount({ rpc: chain.rpc, keyStore: new MemoryKeyStore(), credentials: other, account: record.address, backup: { file, passphrase: PASS } });
  assert.equal(acct.address, record.address);
  assert.equal((await acct.identity()).address, record.shieldedOwner);
});

test("first passkey without PRF on a new device: KEYS_MISSING, then the backup restores the same keys", async () => {
  const { auth, store, record, chain } = await deployed("none");
  const file = await backupPasskeyKeys(record, PASS, store);
  const laptop = deviceWith(auth, [record.credentialId]);
  await assert.rejects(restorePasskeyAccount({ rpc: chain.rpc, keyStore: new MemoryKeyStore(), credentials: laptop }), (e) => isPrivateError(e, "KEYS_MISSING"));
  await assert.rejects(restorePasskeyAccount({ rpc: chain.rpc, keyStore: new MemoryKeyStore(), credentials: laptop, backup: { file, passphrase: "wrong passphrase!!" } }), (e) => isPrivateError(e, "INVALID_INPUT"));
  const fresh = new MemoryKeyStore();
  const acct = await restorePasskeyAccount({ rpc: chain.rpc, keyStore: fresh, credentials: laptop, backup: { file, passphrase: PASS } });
  assert.equal(acct.record.rotated, undefined);
  assert.equal(acct.keySource, "passkey-device-seed");
  assert.equal((await acct.identity()).address, record.shieldedOwner);
});

test("PRF account on a device where PRF doesn't answer: restorePasskeyBackup into the stored record", async () => {
  const { auth, store, record } = await deployed("create");
  const file = await backupPasskeyKeys(record, PASS, store);
  const noPrf = deviceWith(auth, [record.credentialId], { prf: "none" });
  const there = new MemoryKeyStore();
  const before = await openPasskeyAccount(record, { keyStore: there, credentials: noPrf });
  await assert.rejects(before.identity(), (e) => isPrivateError(e, "PASSKEY_UNAVAILABLE"));
  // Another account's backup, or a record with other keys, is refused and stores nothing.
  const { record: other, store: otherStore } = await deployed("create");
  await assert.rejects(restorePasskeyBackup(record, { file: await backupPasskeyKeys(other, PASS, otherStore), passphrase: PASS }, { keyStore: there }), (e) => isPrivateError(e, "ACCOUNT_MISMATCH"));
  await assert.rejects(restorePasskeyBackup({ ...record, shieldedOwner: other.shieldedOwner }, { file, passphrase: PASS }, { keyStore: there }), (e) => isPrivateError(e, "ACCOUNT_MISMATCH"));
  await restorePasskeyBackup(record, { file: await file.text(), passphrase: PASS }, { keyStore: there });
  const after = await openPasskeyAccount(record, { keyStore: there, credentials: noPrf });
  assert.equal((await after.identity()).address, record.shieldedOwner);
  assert.equal(noPrf.calls.get, 1, "only the failed PRF attempt prompted");
});
