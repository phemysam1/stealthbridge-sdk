// hideSender: a private send or withdrawal submitted through the StealthBridge
// relay's channel account. The fake upstream behaves like
// stellar-private-payments 0.5.0 (95f1e45): client.account({ userAddress,
// signerAddress }, signer) opens an account whose transactions the given
// signer signs, and pool calls resolve { status, hashes }.
import { test, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createPrivateClient, MemoryKeyStore, isPrivateError } from "../dist/private/index.js";

const TESTNET = "Test SDF Network ; September 2015";
const POOL = "CPOOL";
const HASH = "b".repeat(64);
const USER = "GCFIRY65OQE7DFP5KLNS2PF2LVZMUZYJX4OZIEQ36N2IQANUB5XVYOJR";
const CHANNEL = "GCHANNELXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX";
const RECIPIENT = "GBRURB5LGEXTBWC2YA72KP2UOHLJKLFRVSBT4CIFLBVDGCVH3JE3MS3W";

let realFetch;
let relay; // { calls: [{ path, body }], reply: (path, body) => Response }
beforeEach(() => {
  globalThis.window = new EventTarget();
  realFetch = globalThis.fetch;
  relay = {
    calls: [],
    reply: (path) => path === "lease" ? Response.json({ channel: CHANNEL, leaseToken: "lease-1", expiresInSeconds: 300 })
      : path === "sign" ? Response.json({ signedTxXdr: "SIGNED", hash: HASH })
      : new Response(null, { status: 204 }),
  };
  globalThis.fetch = async (url, init) => {
    const m = /\/relay\/(lease|sign|release)$/.exec(String(url));
    if (m) {
      const body = JSON.parse(init.body);
      relay.calls.push({ path: m[1], body, raw: init.body });
      return relay.reply(m[1], body);
    }
    const { method } = JSON.parse(init.body);
    const result = method === "getTransaction" ? { status: "SUCCESS", ledger: 42, createdAt: "1700000000" } : { sequence: 42 };
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }));
  };
});
afterEach(() => { delete globalThis.window; globalThis.fetch = realFetch; });

function fakeUpstream({ spend } = {}) {
  const log = { accounts: [], signed: [] };
  const makeAccount = (opts, signer) => ({
    async derivePrivacyKeys() { return {}; },
    async pool() {
      const run = async () => {
        if (spend) return spend(signer);
        log.signed.push(await signer.signTransaction("UNSIGNED-POOL-TX"));
        return { status: "ok", hashes: [HASH] };
      };
      return { transfer: run, transferToKeys: run, withdraw: run, free() {} };
    },
    free() { log.freed = (log.freed ?? 0) + 1; },
  });
  const client = {
    async prepareProvers() {}, proverInfo: () => ({ mode: "serial", threads: 1 }),
    async account(opts, signer) { log.accounts.push(opts); return makeAccount(opts, signer); },
    async sync() {}, async backgroundSync() {}, stopBackgroundSync() {}, dispose() {},
  };
  const m = {
    default: async () => undefined, TX_PROGRESS_EVENT: "stellar-private-payments:tx-progress",
    Storage: { open: async () => ({ close: async () => {} }) },
    Client: { new: async () => client },
  };
  return { m, log };
}

async function connected({ relayUrl = "/api/relay", spend } = {}) {
  const { m, log } = fakeUpstream({ spend });
  const client = createPrivateClient({
    network: "testnet", rpcUrl: "http://rpc.test", networkPassphrase: TESTNET,
    deployment: { network: "testnet", kdf_domain: "tests", pools: [{ poolContractId: POOL, tokenContractId: "CTOKEN", enabled: true, asset: { kind: "native" } }] },
    pools: { XLM: POOL }, circuitsBaseUrl: "/c/", circuitLock: {}, keyStore: new MemoryKeyStore(), loadUpstream: async () => m,
    ...(relayUrl ? { relayUrl } : {}),
  });
  // The user's wallet must never sign a hidden send: any call fails the test.
  const wallet = async () => { throw new Error("the user's wallet was asked to sign"); };
  await client.connectSigner("albedo", { address: USER, signTransaction: wallet, signAuthEntry: wallet });
  return { client, log };
}

test("a hidden send runs as the leased channel while the notes stay the user's", async () => {
  const { client, log } = await connected();
  const receipt = await client.sendPrivately(RECIPIENT, "XLM", "1", { hideSender: true });
  const hidden = log.accounts.at(-1);
  assert.equal(hidden.signerAddress, CHANNEL);
  assert.notEqual(hidden.userAddress, undefined);
  assert.notEqual(hidden.userAddress, CHANNEL);
  assert.deepEqual(log.signed, ["SIGNED"]);
  assert.deepEqual(receipt.senderHidden, { submittedBy: CHANNEL });
  const submitter = receipt.rows.find((r) => /submitted/.test(r.label));
  assert.equal(submitter.value, CHANNEL);
  assert.match(submitter.label, /relay/);
  assert.deepEqual(relay.calls.map((c) => c.path), ["lease", "sign", "release"]);
  assert.ok(log.freed >= 1, "the channel account is freed");
});

test("relay requests carry only the channel, lease, idempotency key and pool tx: never the user's address or keys", async () => {
  const { client, log } = await connected();
  await client.withdraw(RECIPIENT, "XLM", "1", { hideSender: true });
  const owner = log.accounts.at(-1).userAddress;
  for (const c of relay.calls) {
    assert.ok(!c.raw.includes(USER), `${c.path} carries the wallet address`);
    assert.ok(!c.raw.includes(owner), `${c.path} carries the note owner`);
  }
  assert.deepEqual(Object.keys(relay.calls[1].body).sort(), ["channel", "idempotencyKey", "leaseToken", "transaction"]);
  assert.equal(relay.calls[1].body.transaction, "UNSIGNED-POOL-TX");
});

test("a retried signature uses the same idempotency key for the same transaction", async () => {
  const { client } = await connected({
    spend: async (signer) => { await signer.signTransaction("TX-A"); await signer.signTransaction("TX-A"); await signer.signTransaction("TX-B"); return { status: "ok", hashes: [HASH] }; },
  });
  await client.sendPrivately(RECIPIENT, "XLM", "1", { hideSender: true });
  const keys = relay.calls.filter((c) => c.path === "sign").map((c) => c.body.idempotencyKey);
  assert.equal(keys[0], keys[1]);
  assert.notEqual(keys[0], keys[2]);
  assert.match(keys[0], /^[0-9a-f]{64}$/);
});

test("a relay refusal is RELAY_REFUSED and nothing falls back to the user's address", async () => {
  relay.reply = (path) => path === "sign" ? Response.json({ error: "DEPOSIT_NOT_ALLOWED" }, { status: 403 })
    : path === "lease" ? Response.json({ channel: CHANNEL, leaseToken: "l" }) : new Response(null, { status: 204 });
  const { client, log } = await connected();
  await assert.rejects(client.sendPrivately(RECIPIENT, "XLM", "1", { hideSender: true }),
    (e) => isPrivateError(e, "RELAY_REFUSED") && /DEPOSIT_NOT_ALLOWED/.test(e.message) && /Nothing was sent/.test(e.message));
  assert.equal(log.accounts.filter((a) => a.signerAddress === CHANNEL).length, 1);
  assert.equal((await client.receipts()).length, 0);
  assert.ok(relay.calls.some((c) => c.path === "release"), "the lease is released");
});

test("a refusal carried back through upstream keeps its relay code", async () => {
  const { client } = await connected({ spend: async () => { throw Object.assign(new Error("relay said no"), { code: "RELAY_REFUSED" }); } });
  await assert.rejects(client.withdraw(RECIPIENT, "XLM", "1", { hideSender: true }), (e) => isPrivateError(e, "RELAY_REFUSED"));
});

test("rate limits, a missing relay and an unreachable relay are typed", async () => {
  relay.reply = () => Response.json({ error: "RATE_LIMITED_SESSION" }, { status: 429 });
  let { client } = await connected();
  await assert.rejects(client.sendPrivately(RECIPIENT, "XLM", "1", { hideSender: true }), (e) => isPrivateError(e, "RELAY_RATE_LIMITED"));

  relay.reply = () => Response.json({ error: "RELAYER_NOT_CONFIGURED" }, { status: 503 });
  await assert.rejects(client.sendPrivately(RECIPIENT, "XLM", "1", { hideSender: true }), (e) => isPrivateError(e, "RELAY_UNAVAILABLE"));

  relay.reply = () => { throw new TypeError("fetch failed"); };
  await assert.rejects(client.sendPrivately(RECIPIENT, "XLM", "1", { hideSender: true }), (e) => isPrivateError(e, "RELAY_UNAVAILABLE"));

  ({ client } = await connected({ relayUrl: null }));
  assert.equal(client.hideSenderAvailable(), false);
  await assert.rejects(client.sendPrivately(RECIPIENT, "XLM", "1", { hideSender: true }), (e) => isPrivateError(e, "RELAY_UNAVAILABLE"));
});

test("without hideSender nothing goes to the relay", async () => {
  const { client } = await connected();
  assert.equal(client.hideSenderAvailable(), true);
  const wallet = await client.sendPrivately(RECIPIENT, "XLM", "1").catch((e) => e);
  // The fake pool signs through the session's signer, which is the user's wallet here.
  assert.match(String(wallet.message ?? wallet), /wallet/);
  assert.equal(relay.calls.length, 0);
});
