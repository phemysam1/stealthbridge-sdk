// A passkey account in the private client: shielded keys from the PRF seed,
// a deposit that upstream proves for a stand-in sender and the SDK re-issues
// from the passkey account (passkey-signed, relay-paid), and spends that
// always use the hidden-sender relay. The fake upstream behaves like
// stellar-private-payments 0.5.0 (95f1e45): it builds the pool transaction
// with `signerAddress` as source and sender and hands it to signTransaction.
import { test, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createPrivateClient, MemoryKeyStore, isPrivateError } from "../dist/private/index.js";
import { PERSONAL_PASSKEY_TESTNET as P, createPasskeyAccount, openPasskeyAccount, restorePasskeyAccount, backupPasskeyKeys, decodeAuthEntry, decodeHostFunction, passkeyRuleIds } from "../dist/passkey/index.js";
import { encodeTransaction, encodeAuthEntry, encodeScVal, readInvokeEnvelope, field, toB64, fromB64 } from "../dist/passkey/xdr.js";
import { FakeAuthenticator } from "./helpers/fake-webauthn.mjs";
import { profileScVal, FakeChain } from "./helpers/fake-chain.mjs";

const TESTNET = P.networkPassphrase;
const EURC = P.pools[1];
const ISSUER = "GB3Q6QDZYTHWT7E5PVS3W7FUT5GVAFC5KSZFFLPU25GO7VTC3NM2ZTVO";
const GUARDIAN = "GDFLUSBRWIWHOSDHCK7CQKPTSOO5FB4UBJJEQMJQLVJKIPLCKSMVDHIT";
const HASH = "c".repeat(64);
const CHANNEL = "GCHANNELXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX";

let realFetch, net;
beforeEach(() => {
  globalThis.window = new EventTarget();
  realFetch = globalThis.fetch;
  net = { simulated: [], relayed: [], hidden: [], account: null, relayReply: null };
  globalThis.fetch = async (url, init) => {
    const u = String(url);
    if (u.endsWith("/api/account/relay")) {
      net.relayed.push(JSON.parse(init.body));
      return net.relayReply?.() ?? Response.json({ success: true, hash: HASH, status: "submitted", kind: "pool" }, { status: 202 });
    }
    const m = /\/api\/relay\/(lease|sign|release)$/.exec(u);
    if (m) {
      net.hidden.push(m[1]);
      return m[1] === "lease" ? Response.json({ channel: CHANNEL, leaseToken: "l" }) : m[1] === "sign" ? Response.json({ signedTxXdr: "SIGNED", hash: HASH }) : new Response(null, { status: 204 });
    }
    const { method, params } = JSON.parse(init.body);
    let result;
    if (method === "simulateTransaction") {
      const { func } = readInvokeEnvelope(fromB64(params.transaction));
      net.simulated.push(func);
      if (func.call.fn === "balance") result = { latestLedger: 100, results: [{ xdr: toB64(encodeScVal({ type: "i128", value: 25_000_000n })) }] };
      else if (func.call.fn === "profile") {
        // The account as deployed: the passkey signs only while it is the account's current one.
        const r = net.account;
        result = { latestLedger: 100, results: [{ xdr: toB64(encodeScVal(profileScVal({ guardian: r.guardian, keyData: net.keyData ?? Buffer.concat([Buffer.from(r.publicKey, "hex"), Buffer.from(r.credentialId, "base64url")]) }))) }] };
      }
      else {
        const account = func.call.args[2].value;
        const entry = { credentials: { type: "address", address: account, nonce: 42n, expiration: 0, signature: { type: "void" } }, root: {
          fn: { kind: "contract", call: func.call },
          subs: [{ fn: { kind: "contract", call: { contract: EURC.token, fn: "transfer", args: [{ type: "address", value: account }, { type: "address", value: EURC.pool }, { type: "i128", value: 20_100_000n }] } }, subs: [] }],
        } };
        result = { latestLedger: 100, results: [{ auth: [toB64(encodeAuthEntry(entry))], xdr: "AAAAAQ==" }], minResourceFee: "1000", transactionData: "" };
      }
    } else if (method === "getTransaction") result = { status: "SUCCESS", ledger: 101, createdAt: "1700000000" };
    else result = { sequence: 100 };
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }));
  };
});
afterEach(() => { delete globalThis.window; globalThis.fetch = realFetch; });

function fakeUpstream() {
  const log = { accounts: [] };
  const makeAccount = (opts, signer) => ({
    async derivePrivacyKeys() { return {}; },
    async privacyKeys() { return { notePublicKey: "aa".repeat(32), encryptionPublicKey: "bb".repeat(32) }; },
    async pool() {
      return {
        async deposit(units) {
          // Upstream: transact(proof, ext_data, sender = signerAddress), sourced by signerAddress.
          const tx = encodeTransaction({ source: opts.signerAddress, fee: 100, sequence: 7n, func: { kind: "invoke", call: { contract: EURC.pool, fn: "transact", args: [{ type: "symbol", value: "proof" }, { type: "i128", value: units }, { type: "address", value: opts.signerAddress }] } }, auth: [] });
          try { await signer.signTransaction(toB64(tx)); } catch (e) { return { status: "failed", hashes: [], message: e.message }; }
          throw new Error("upstream would have submitted the stand-in's transaction");
        },
        async transfer() { await signer.signTransaction("UNSIGNED-POOL-TX"); return { status: "ok", hashes: [HASH] }; },
        // Notes belong to the shielded key that derived them: only that owner sees them.
        async balance() { return opts.userAddress === net.notesOwner ? 7_000_000n : 0n; },
        free() {},
      };
    },
    async isRegistered() { return false; },
    free() {},
  });
  const client = {
    async prepareProvers() {}, proverInfo: () => ({ mode: "serial", threads: 1 }),
    async account(opts, signer) { log.accounts.push(opts); return makeAccount(opts, signer); },
    async sync() {}, async backgroundSync() {}, stopBackgroundSync() {}, dispose() {},
  };
  return { log, m: { default: async () => undefined, TX_PROGRESS_EVENT: "spp:tx", Storage: { open: async () => ({ close: async () => {} }) }, Client: { new: async () => client } } };
}

async function setup({ accountRelayUrl = "/api/account/relay" } = {}) {
  const store = new MemoryKeyStore();
  const auth = new FakeAuthenticator({ prf: "create" });
  const { record } = await createPasskeyAccount({ guardian: GUARDIAN, userName: "t", keyStore: store, credentials: auth });
  net.account = record;
  const pk = await openPasskeyAccount(record, { keyStore: store, credentials: auth });
  const { m, log } = fakeUpstream();
  const client = createPrivateClient({
    network: "testnet", rpcUrl: "http://rpc.test", networkPassphrase: TESTNET,
    deployment: { network: "testnet", kdf_domain: "tests", pools: [{ poolContractId: EURC.pool, tokenContractId: EURC.token, enabled: true, asset: { kind: "classic", code: "EURC", issuer: ISSUER } }] },
    pools: { EURC: EURC.pool }, circuitsBaseUrl: "/c/", circuitLock: {}, keyStore: store, loadUpstream: async () => m,
    relayUrl: "/api/relay", ...(accountRelayUrl ? { accountRelayUrl } : {}),
  });
  const caps = await client.connectPasskey(pk);
  return { client, caps, record, log, auth };
}

test("connect: the passkey account is the wallet, notes belong to the PRF-derived key", async () => {
  const { caps, record, log } = await setup();
  assert.equal(caps.walletId, "passkey");
  assert.equal(caps.address, record.address);
  assert.equal(caps.keySource, "passkey-prf");
  assert.equal(caps.signMessage, false);
  assert.equal(log.accounts[0].userAddress, record.shieldedOwner); // key derivation
  assert.equal(log.accounts[1].userAddress, record.shieldedOwner);
  assert.equal(log.accounts[1].signerAddress, record.shieldedOwner, "the session account never signs as anyone else");
});

test("shield: upstream proves for the issuer stand-in; the relay gets the same call from the passkey account, passkey-signed", async () => {
  const { client, record, log } = await setup();
  const events = [];
  const receipt = await client.shield("EURC", "2", { onProgress: (e) => events.push(e.stage) });
  const dep = log.accounts.at(-1);
  assert.equal(dep.signerAddress, ISSUER);
  assert.equal(dep.userAddress, record.shieldedOwner);
  assert.equal(net.relayed.length, 1);
  const func = decodeHostFunction(Buffer.from(net.relayed[0].func, "base64"));
  assert.equal(func.call.contract, EURC.pool);
  assert.deepEqual(func.call.args[2], { type: "address", value: record.address });
  assert.deepEqual(func.call.args[1], { type: "i128", value: 20_000_000n }, "proof and ext data unchanged");
  // Re-simulated from the guardian with the account as sender; nothing was ever sent as the issuer.
  assert.equal(net.simulated.findLast((f) => f.call.fn === "transact").call.args[2].value, record.address);
  // Before the prompt, the account's current passkey was read from Stellar through the client's RPC.
  assert.equal(net.simulated.at(-1).call.fn, "profile");
  assert.equal(net.simulated.at(-1).call.contract, record.address);
  const entry = decodeAuthEntry(Buffer.from(net.relayed[0].auth[0], "base64"));
  assert.equal(entry.credentials.address, record.address);
  assert.equal(entry.credentials.expiration, 160);
  assert.deepEqual(field(entry.credentials.signature, "context_rule_ids").value.map((v) => v.value), passkeyRuleIds(record.address, entry.root, P));
  assert.equal(receipt.txHash, HASH);
  assert.equal(receipt.ledger, 101);
  assert.deepEqual(receipt.rows.find((r) => r.label === "Your passkey account"), { label: "Your passkey account", value: record.address, visibility: "public" });
  assert.ok(receipt.rows.some((r) => /relay/.test(r.label) && r.visibility === "public"));
  assert.ok(events.includes("awaiting-confirmation") && events.at(-1) === "confirmed");
});

test("shield without the account relay, or a relay refusal, sends nothing and leaves no receipt", async () => {
  let { client } = await setup({ accountRelayUrl: "" });
  await assert.rejects(client.shield("EURC", "2"), (e) => isPrivateError(e, "RELAY_UNAVAILABLE"));
  ({ client } = await setup());
  net.relayReply = () => Response.json({ success: false, error: "POOL_NOT_ALLOWED", errorCode: "POOL_NOT_ALLOWED" }, { status: 403 });
  await assert.rejects(client.shield("EURC", "2"), (e) => isPrivateError(e, "RELAY_REFUSED"));
  assert.equal((await client.receipts()).length, 0);
});

test("spends from a passkey account always use the hidden-sender relay", async () => {
  const { client } = await setup();
  const receipt = await client.sendPrivately(GUARDIAN, "EURC", "1"); // no hideSender asked
  assert.deepEqual(receipt.senderHidden, { submittedBy: CHANNEL });
  assert.ok(net.hidden.includes("lease"));
});

test("public balance of a passkey account is read from the token contract", async () => {
  const { client } = await setup();
  const b = await client.balances();
  assert.deepEqual(b.public, [{ asset: "EURC", amount: "2.5" }]);
  assert.equal(net.simulated.at(-1).call.fn, "balance");
});

test("registry and pool moves are refused for passkey accounts", async () => {
  const { client } = await setup();
  await assert.rejects(client.register(), (e) => isPrivateError(e, "UNSUPPORTED_WALLET"));
});

test("a no-PRF device restores the backup into the passkey account: same shielded keys, the same notes are found", async () => {
  const storeA = new MemoryKeyStore();
  const auth = new FakeAuthenticator({ prf: "none" });
  const { record } = await createPasskeyAccount({ guardian: GUARDIAN, userName: "t", keyStore: storeA, credentials: auth });
  const file = await backupPasskeyKeys(record, "correct horse battery staple", storeA);
  net.notesOwner = record.shieldedOwner;
  const chain = new FakeChain();
  chain.add(record.address, GUARDIAN, Buffer.concat([Buffer.from(record.publicKey, "hex"), Buffer.from(record.credentialId, "base64url")]));
  const storeB = new MemoryKeyStore();
  const laptop = auth.syncedCopy();
  const pk = await restorePasskeyAccount({ rpc: chain.rpc, keyStore: storeB, credentials: laptop, backup: { file, passphrase: "correct horse battery staple" } });
  net.account = pk.record;
  const { m, log } = fakeUpstream();
  const client = createPrivateClient({
    network: "testnet", rpcUrl: "http://rpc.test", networkPassphrase: TESTNET,
    deployment: { network: "testnet", kdf_domain: "tests", pools: [{ poolContractId: EURC.pool, tokenContractId: EURC.token, enabled: true, asset: { kind: "classic", code: "EURC", issuer: ISSUER } }] },
    pools: { EURC: EURC.pool }, circuitsBaseUrl: "/c/", circuitLock: {}, keyStore: storeB, loadUpstream: async () => m, relayUrl: "/api/relay",
  });
  await client.connectPasskey(pk);
  assert.equal(log.accounts[0].userAddress, record.shieldedOwner, "keys derived from the restored seed");
  assert.deepEqual((await client.balances()).private, [{ asset: "EURC", amount: "0.7" }]);
});
