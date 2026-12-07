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
