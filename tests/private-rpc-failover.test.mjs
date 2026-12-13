// RPC failover: the primary endpoint can fail (down, 5xx, rate-limited); the
// SDK must move to the next endpoint, and must never use an endpoint that
// serves another network.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createRpcPool, rpcUrlList } from "../dist/private/rpc-pool.js";
import { isPrivateError } from "../dist/private/index.js";

const TESTNET = "Test SDF Network ; September 2015";
const MAINNET = "Public Global Stellar Network ; September 2015";

function endpoints(spec) {
  const calls = [];
  const fetchImpl = async (url, init) => {
    const { method } = JSON.parse(init.body);
    calls.push(`${url} ${method}`);
    const s = spec[url];
    if (s === "down") throw new TypeError("fetch failed");
    if (typeof s === "number") return new Response("{}", { status: s });
    if (method === "getNetwork") return Response.json({ jsonrpc: "2.0", id: 1, result: { passphrase: s.passphrase ?? TESTNET } });
    if (method === "getHealth") return Response.json({ jsonrpc: "2.0", id: 1, result: { status: s.health ?? "healthy" } });
    return Response.json({ jsonrpc: "2.0", id: 1, result: { sequence: s.sequence } });
  };
  return { fetchImpl, calls };
}

test("the URL list keeps the primary first and drops blanks and duplicates", () => {
  assert.deepEqual(rpcUrlList("https://a", [" https://b ", "https://a", ""]), ["https://a", "https://b"]);
  assert.throws(() => rpcUrlList("", []), (e) => isPrivateError(e, "INVALID_INPUT"));
});

test("a down, 5xx or rate-limited primary fails over to the next endpoint", async () => {
  for (const bad of ["down", 503, 429]) {
    const { fetchImpl } = endpoints({ "https://a": bad, "https://b": { sequence: 7 } });
    const pool = createRpcPool(["https://a", "https://b"], TESTNET, fetchImpl);
    assert.deepEqual(await pool.call("getLatestLedger"), { sequence: 7 });
  }
});

test("the endpoint that answered is tried first next time", async () => {
  const { fetchImpl, calls } = endpoints({ "https://a": "down", "https://b": { sequence: 7 } });
  const pool = createRpcPool(["https://a", "https://b"], TESTNET, fetchImpl);
  await pool.call("getLatestLedger");
  calls.length = 0;
  await pool.call("getLatestLedger");
  assert.deepEqual(calls, ["https://b getLatestLedger"]);
});

test("an endpoint on another network is never used, even when it is the only one answering", async () => {
  const { fetchImpl, calls } = endpoints({ "https://a": "down", "https://main": { passphrase: MAINNET, sequence: 1 } });
  const pool = createRpcPool(["https://a", "https://main"], TESTNET, fetchImpl);
  await assert.rejects(pool.call("getLatestLedger"), (e) => isPrivateError(e, "NETWORK") && /wrong network/.test(e.message));
  assert.ok(!calls.includes("https://main getLatestLedger"));
  assert.equal(await pool.pickHealthy(), "https://a"); // nothing healthy on our network: primary, so the operation reports it
});

test("a JSON-RPC error is not retried elsewhere (it is the answer, not an outage)", async () => {
  const fetchImpl = async (url, init) => {
    const { method } = JSON.parse(init.body);
    if (method === "getNetwork") return Response.json({ result: { passphrase: TESTNET } });
    return Response.json({ error: { code: -32602, message: "bad params" } });
  };
  const pool = createRpcPool(["https://a", "https://b"], TESTNET, fetchImpl);
  await assert.rejects(pool.call("getTransaction", { hash: "x" }), (e) => isPrivateError(e, "NETWORK") && /bad params/.test(e.message));
});

test("pickHealthy skips unhealthy endpoints for the upstream client", async () => {
  const { fetchImpl } = endpoints({ "https://a": { health: "unhealthy" }, "https://b": {} });
  const pool = createRpcPool(["https://a", "https://b"], TESTNET, fetchImpl);
  assert.equal(await pool.pickHealthy(), "https://b");
});

test("connect gives the upstream client the first healthy RPC on our network", async () => {
  const { createPrivateClient, MemoryKeyStore } = await import("../dist/private/index.js");
  const { fetchImpl } = endpoints({ "http://primary": "down", "http://wrong": { passphrase: MAINNET }, "http://fallback": {} });
  const realFetch = globalThis.fetch;
  globalThis.fetch = fetchImpl;
  globalThis.window = new EventTarget();
  try {
    let opened = null;
    const account = { async derivePrivacyKeys() { return {}; }, free() {} };
    const upstream = {
      default: async () => undefined, TX_PROGRESS_EVENT: "x",
      Storage: { open: async () => ({ close: async () => {} }) },
      Client: { new: async (o) => { opened = o; return { async prepareProvers() {}, async account() { return account; }, async backgroundSync() {}, stopBackgroundSync() {}, dispose() {} }; } },
      bootnodeRequired: async (rpcUrl) => { assert.equal(rpcUrl, "http://fallback"); return false; },
    };
    const client = createPrivateClient({
      network: "testnet", rpcUrl: "http://primary", rpcUrls: ["http://wrong", "http://fallback"], networkPassphrase: TESTNET,
      deployment: { network: "testnet", kdf_domain: "t", pools: [{ poolContractId: "CPOOL", tokenContractId: "CT", enabled: true, asset: { kind: "native" } }] },
      pools: { XLM: "CPOOL" }, circuitsBaseUrl: "/c/", circuitLock: {}, keyStore: new MemoryKeyStore(), loadUpstream: async () => upstream,
    });
    const refuse = async () => { throw new Error("unused"); };
    await client.connectSigner("albedo", { address: "GCFIRY65OQE7DFP5KLNS2PF2LVZMUZYJX4OZIEQ36N2IQANUB5XVYOJR", signTransaction: refuse, signAuthEntry: refuse });
    assert.equal(opened.rpcUrl, "http://fallback");
    assert.equal(opened.contractConfig.rpcUrl, "http://fallback");
  } finally { globalThis.fetch = realFetch; delete globalThis.window; }
});
