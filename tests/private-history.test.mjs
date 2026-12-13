// The RPC keeps ~7 days of events. A device that needs older pool history
// gets a typed HISTORY_UNAVAILABLE instead of a mid-payment timeout, unless a
// bootnode (history service) is configured, which is passed to upstream.
import { test, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createPrivateClient, MemoryKeyStore, isPrivateError } from "../dist/private/index.js";

const TESTNET = "Test SDF Network ; September 2015";
let realFetch;
beforeEach(() => { globalThis.window = new EventTarget(); realFetch = globalThis.fetch; });
afterEach(() => { delete globalThis.window; globalThis.fetch = realFetch; });

function fakeUpstream({ gap, probeThrows = false }) {
  const log = { newOptions: null, probes: 0, closed: 0 };
  const account = { async derivePrivacyKeys() { return {}; }, free() {} };
  const client = { async prepareProvers() {}, proverInfo: () => ({ mode: "serial", threads: 1 }), async account() { return account; }, async backgroundSync() {}, stopBackgroundSync() {}, dispose() {} };
  const m = {
    default: async () => undefined, TX_PROGRESS_EVENT: "x",
    Storage: { open: async () => ({ close: async () => { log.closed++; } }) },
    Client: { new: async (o) => { log.newOptions = o; return client; } },
    bootnodeRequired: async (rpcUrl, _storage, { contractConfig }) => {
      log.probes++;
      assert.equal(rpcUrl, "http://rpc.test");
      assert.equal(contractConfig.networkPassphrase, TESTNET);
      if (probeThrows) throw new Error("rpc down");
      return gap;
    },
  };
  return { m, log };
}
const config = (m, extra = {}) => ({
  network: "testnet", rpcUrl: "http://rpc.test", networkPassphrase: TESTNET,
  deployment: { network: "testnet", kdf_domain: "tests", pools: [{ poolContractId: "CPOOL", tokenContractId: "CTOKEN", enabled: true, asset: { kind: "native" } }] },
  pools: { XLM: "CPOOL" }, circuitsBaseUrl: "/c/", circuitLock: {}, keyStore: new MemoryKeyStore(), loadUpstream: async () => m, ...extra,
});
const refuse = async () => { throw new Error("not used"); };
const signer = { address: "GCFIRY65OQE7DFP5KLNS2PF2LVZMUZYJX4OZIEQ36N2IQANUB5XVYOJR", signTransaction: refuse, signAuthEntry: refuse };

test("a history gap without a bootnode is HISTORY_UNAVAILABLE, before any sync or prompt", async () => {
  const { m, log } = fakeUpstream({ gap: true });
  const client = createPrivateClient(config(m));
  await assert.rejects(client.connectSigner("albedo", signer), (e) => isPrivateError(e, "HISTORY_UNAVAILABLE"));
  assert.equal(log.newOptions, null);
  assert.equal(log.closed, 1);
});

test("with a bootnode configured, the URL goes to upstream and the RPC stays primary", async () => {
  const { m, log } = fakeUpstream({ gap: true });
  const client = createPrivateClient(config(m, { bootnodeUrl: "https://history.example" }));
  await client.connectSigner("albedo", signer);
  assert.equal(log.newOptions.bootnodeUrl, "https://history.example");
  assert.equal(log.newOptions.rpcUrl, "http://rpc.test");
  assert.equal(log.probes, 0);
});

test("no gap, or a probe that fails, connects normally without a bootnode", async () => {
  for (const opts of [{ gap: false }, { gap: true, probeThrows: true }]) {
    const { m, log } = fakeUpstream(opts);
    const client = createPrivateClient(config(m));
    await client.connectSigner("albedo", signer);
    assert.equal(log.newOptions.bootnodeUrl, undefined);
    assert.equal(log.probes, 1);
  }
});

// Upstream checks every synced contract against its on-chain event_chain()
// (stellar-private-payments #797 at the pinned 95f1e45) and throws these
// messages, with no code, when a bootnode or RPC served altered or withheld
// history. They must reach the app as a typed refusal, never as NETWORK.
const MISMATCH = "the 12 events synced for contract CPOOL differ from the 12 it published; reset its history and sync again";
const INCOMPLETE = "only 10 of the 12 events contract CPOOL published are synced; reset its history and sync again";

function poisonedUpstream({ syncError, readError }) {
  const { m } = fakeUpstream({ gap: false });
  const pool = {
    async balance() { if (readError) throw new Error(readError); return 0n; },
    async notes() { if (readError) throw new Error(readError); return []; },
    free() {},
  };
  const account = { async derivePrivacyKeys() { return {}; }, async pool() { return pool; }, free() {} };
  const client = {
    async prepareProvers() {}, proverInfo: () => ({ mode: "serial", threads: 1 }), async account() { return account; },
    async backgroundSync() {}, stopBackgroundSync() {}, dispose() {},
    async sync() { if (syncError) throw new Error(syncError); },
  };
  m.Client = { new: async () => client };
  return m;
}

test("history that doesn't match the pool's on-chain event chain is HISTORY_MISMATCH on sync", async () => {
  for (const syncError of [MISMATCH, INCOMPLETE]) {
    const client = createPrivateClient(config(poisonedUpstream({ syncError }), { bootnodeUrl: "https://history.example" }));
    await client.connectSigner("albedo", signer);
    await assert.rejects(client.sync(), (e) => isPrivateError(e, "HISTORY_MISMATCH") && /Nothing was sent/.test(e.message));
  }
});

test("balances and note scans refuse with HISTORY_MISMATCH instead of showing unverified amounts", async () => {
  globalThis.fetch = async () => new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { sequence: 6100000 } }));
  for (const readError of [MISMATCH, INCOMPLETE]) {
    const client = createPrivateClient(config(poisonedUpstream({ readError })));
    await client.connectSigner("albedo", signer);
    await assert.rejects(client.balances(), (e) => isPrivateError(e, "HISTORY_MISMATCH"));
    await assert.rejects(client.sync(), (e) => isPrivateError(e, "HISTORY_MISMATCH"));
  }
});

test("an unrelated upstream failure is not mistaken for a history mismatch", async () => {
  const client = createPrivateClient(config(poisonedUpstream({ syncError: "events request failed: 503" })));
  await client.connectSigner("albedo", signer);
  await assert.rejects(client.sync(), (e) => isPrivateError(e, "NETWORK"));
});
