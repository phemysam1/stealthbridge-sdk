// Verified loading of the upstream client (src/private/verified-upstream.ts):
// every file is hashed and compared with the manifest before it runs, a
// tampered file is refused with ARTIFACT_MISMATCH, and nothing is proved,
// signed or sent. Runs a fake package with the same file layout and the same
// specifiers as stellar-private-payments 0.5.0's js/index.js, loaded through
// data: URLs (Node can't import Blob URLs). The real package is checked in a
// browser by tests/browser (see ARCHITECTURE.md).
import { test, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createPrivateClient, loadVerifiedUpstream, MemoryKeyStore, UPSTREAM_ARTIFACTS } from "../dist/private/index.js";
import { fetchVerifiedArtifact, guardCircuitFetches, isPinnedCircuitLock, pinnedCircuitLock } from "../dist/private/verified-upstream.js";

const TESTNET = "Test SDF Network ; September 2015";
const BASE = "https://app.test/spp/";
const sha256 = (b) => createHash("sha256").update(b).digest("hex");
const enc = (s) => new TextEncoder().encode(s);

// Same specifiers, counts and shape as the pinned js/index.js.
const INDEX = `import init, { S, C } from '../dist/stellar_private_payments_web.js';
import { threadedProverWorkerUrl } from '../dist/prover-threads.js';
const storageWorkerUrl = new URL('../dist/workers/storage-worker.js', import.meta.url).href;
const proverWorkerUrl = new URL('../dist/workers/prover-worker.js', import.meta.url).href;
/** @param {import('../dist/stellar_private_payments_web.js').Storage} storage */
export const Storage = { open: (o) => S(o, o.workerUrl ?? storageWorkerUrl) };
export const Client = { new: (o) => C(o, proverWorkerUrl, threadedProverWorkerUrl) };
export const TX_PROGRESS_EVENT = "stellar-private-payments:tx-progress";
export { default } from '../dist/stellar_private_payments_web.js';
`;
const GLUE = `export default async function init(input) { globalThis.__sbFake.inits.push(input); }
export function S(o, w) { return globalThis.__sbFake.storageOpen(o, w); }
export function C(o, p, t) { return globalThis.__sbFake.clientNew(o, p, t); }
`;

function fakePackage() {
  const files = new Map([
    ["js/index.js", enc(INDEX)],
    ["dist/stellar_private_payments_web.js", enc(GLUE)],
    ["dist/stellar_private_payments_web_bg.wasm", new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0, 7, 7])],
    ["dist/workers/storage-worker-module.js", enc("export default async function init() {}\n// storage worker")],
    ["dist/workers/storage-worker-module_bg.wasm", new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0, 1])],
    ["dist/workers/prover-worker-module.js", enc("export default async function init() {}\n// prover worker")],
    ["dist/workers/prover-worker-module_bg.wasm", new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0, 2])],
    ["dist/workers/prover-worker-threads-module.js", enc("import { startWorkers } from './snippets/wasm-bindgen-rayon-38edf6e439f6d70d/src/workerHelpers.no-bundler.js';\nexport default async function init() {}")],
    ["dist/workers/prover-worker-threads-module_bg.wasm", new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0, 3])],
    ["dist/workers/snippets/wasm-bindgen-rayon-38edf6e439f6d70d/src/workerHelpers.no-bundler.js", enc("export function startWorkers() {}")],
    ["dist/circuits/circuits.json", enc("{}")],
    ["dist/circuits/policy_tx_2_2_B_proving_key.bin", enc("a proving key".repeat(50))],
    ["dist/circuits/policy_tx_2_2_B.graph.bin", enc("a witness graph")],
  ]);
  const manifest = Object.fromEntries([...files].map(([n, b]) => [n, { sha256: sha256(b), size: b.length }]));
  return { files, manifest };
}

const dataUrl = (bytes, type) => `data:${type};base64,${Buffer.from(typeof bytes === "string" ? enc(bytes) : bytes).toString("base64")}`;
const decode = (url) => Buffer.from(url.slice(url.indexOf(",") + 1), "base64").toString("utf8");
/** The worker module a bootstrap imports (verified bytes). */
const bootModule = (bootUrl) => decode(decode(bootUrl).match(/import\("(data:[^"]+)"\)/)[1]);

/** Serves the fake package under BASE; `tamper` flips one byte of that file. */
function server(files, tamper) {
  const log = [];
  const fetch = async (url) => {
    log.push(url);
    const name = String(url).slice(BASE.length);
    const b = files.get(name);
    if (!b) return new Response("", { status: 404 });
    const out = new Uint8Array(b);
    if (name === tamper) out[out.length >> 1] ^= 1;
    return new Response(out);
  };
  return { fetch, log };
}

let fake;
beforeEach(() => {
  fake = { inits: [], storage: [], clients: [], account: 0, signed: 0, deposits: 0 };
  const pool = { async deposit() { fake.deposits++; return { status: "ok", hashes: ["a".repeat(64)] }; }, free() {} };
  const account = { async derivePrivacyKeys() { fake.account++; return {}; }, async pool() { return pool; }, free() {} };
  globalThis.__sbFake = {
    inits: fake.inits,
    storageOpen: async (o, workerUrl) => { fake.storage.push(workerUrl); return { close: async () => {} }; },
    clientNew: async (o, proverWorkerUrl, threadedUrl) => {
      fake.clients.push({ o, proverWorkerUrl, threadedUrl });
      return {
        async prepareProvers() { if (fake.prepareError) throw new Error(fake.prepareError); },
        proverInfo: () => ({ mode: "serial", threads: 1 }), async account() { return account; }, async sync() {},
        async backgroundSync() {}, stopBackgroundSync() {}, dispose() {},
      };
    },
  };
});
afterEach(() => { delete globalThis.__sbFake; });

const hooks = (files, tamper) => {
  const s = server(files, tamper);
  return { s, opts: { fetch: s.fetch, objectUrl: dataUrl, importModule: (u) => import(u), cacheName: null, threads: false } };
};

test("an untampered release loads: verified WebAssembly bytes, workers started from verified code", async () => {
  const { files, manifest } = fakePackage();
  const { s, opts } = hooks(files);
  const { module: m, circuitsBaseUrl, circuitLock } = await loadVerifiedUpstream({ baseUrl: BASE, manifest, ...opts });
  assert.equal(circuitsBaseUrl, `${BASE}dist/circuits/`);
  assert.deepEqual(circuitLock, pinnedCircuitLock());
  await m.default();
  // init gets the verified bytes, never a URL to fetch them from.
  assert.deepEqual([...fake.inits[0].module_or_path], [...files.get("dist/stellar_private_payments_web_bg.wasm")]);
  await m.Storage.open({ keyProvider: () => new Uint8Array(32) });
  await m.Client.new({});
  // The storage worker is a bootstrap that imports the verified module and its verified WebAssembly.
  const boot = decode(fake.storage[0]);
  assert.match(boot, /guardCircuitFetches\(\["https:\/\/app\.test\/spp\/dist\/circuits\/"\]/);
  assert.equal(bootModule(fake.storage[0]), new TextDecoder().decode(files.get("dist/workers/storage-worker-module.js")));
  const wasmUrl = boot.match(/module_or_path: "(data:[^"]+)"/)[1];
  assert.equal(Buffer.from(wasmUrl.split(",")[1], "base64").toString("hex"), Buffer.from(files.get("dist/workers/storage-worker-module_bg.wasm")).toString("hex"));
  assert.match(bootModule(fake.clients[0].proverWorkerUrl), /prover worker/);
  assert.equal(fake.clients[0].threadedUrl, null, "no threaded worker without shared memory");
  // Only the package's own files were fetched; no worker or circuit file was left to upstream unverified.
  assert.ok(s.log.every((u) => u.startsWith(BASE)));
  assert.ok(!s.log.some((u) => /circuits|prover-worker\.js|storage-worker\.js|prover-threads\.js/.test(u)));
});

test("the threaded prover's rayon helper is verified and linked by Blob URL", async () => {
  const { files, manifest } = fakePackage();
  const { opts } = hooks(files);
  const { module: m } = await loadVerifiedUpstream({ baseUrl: BASE, manifest, ...opts, threads: true });
  await m.Client.new({});
  const moduleSrc = bootModule(fake.clients[0].threadedUrl);
  assert.doesNotMatch(moduleSrc, /\.\/snippets\//);
  assert.equal(decode(moduleSrc.match(/from "(data:[^"]+)"/)[1]), "export function startWorkers() {}");
});

for (const [what, file] of [
  ["the entry module", "js/index.js"],
  ["the WebAssembly", "dist/stellar_private_payments_web_bg.wasm"],
  ["a worker script", "dist/workers/prover-worker-module.js"],
  ["a worker's WebAssembly", "dist/workers/storage-worker-module_bg.wasm"],
]) {
  test(`one flipped byte in ${what} is refused with ARTIFACT_MISMATCH and nothing runs`, async () => {
    const { files, manifest } = fakePackage();
    const { opts } = hooks(files, file);
    let imported = 0;
    await assert.rejects(
      loadVerifiedUpstream({ baseUrl: BASE, manifest, ...opts, importModule: (u) => { imported++; return import(u); } }),
      (e) => e.name === "PrivateError" && e.code === "ARTIFACT_MISMATCH" && e.message.includes(file) && /Nothing was signed or sent/.test(e.message),
    );
    assert.equal(imported, 0, "no upstream code was imported");
    assert.equal(fake.inits.length, 0);
  });
}

test("a file missing from the manifest, or a changed entry shape, is refused", async () => {
  const { files, manifest } = fakePackage();
  const { opts } = hooks(files);
  const { ["dist/workers/prover-worker-module.js"]: _dropped, ...partial } = manifest;
  await assert.rejects(loadVerifiedUpstream({ baseUrl: BASE, manifest: partial, ...opts }), (e) => e.code === "ARTIFACT_MISMATCH");
  // A release whose index.js no longer has the expected specifiers (pin bumped without updating the SDK).
  files.set("js/index.js", enc(INDEX.replace("'../dist/prover-threads.js'", "'../dist/other.js'")));
  const changed = { ...manifest, "js/index.js": { sha256: sha256(files.get("js/index.js")), size: files.get("js/index.js").length } };
  await assert.rejects(loadVerifiedUpstream({ baseUrl: BASE, manifest: changed, ...opts }), (e) => e.code === "ARTIFACT_MISMATCH" && /prover-threads/.test(e.message));
});

test("an unreachable file is NETWORK, not a mismatch", async () => {
  const { files, manifest } = fakePackage();
  const { opts } = hooks(files);
  files.delete("dist/stellar_private_payments_web.js");
  await assert.rejects(loadVerifiedUpstream({ baseUrl: BASE, manifest, ...opts }), (e) => e.code === "NETWORK" && /HTTP 404/.test(e.message));
});

test("a stale HTTP-cached copy is re-fetched bypassing the cache before refusing", async () => {
  const good = enc("current release");
  const modes = [];
  const doFetch = async (_u, init) => { modes.push(init.cache); return new Response(init.cache === "reload" ? good : enc("older release")); };
  const bytes = await fetchVerifiedArtifact("https://x/a.js", "a.js", { sha256: sha256(good), size: good.length }, null, doFetch);
  assert.deepEqual(modes, ["default", "reload"]);
  assert.deepEqual([...bytes], [...good]);
});

test("verified files are cached by sha256 and re-checked on every read", async () => {
  const store = new Map();
  const cache = { match: async (k) => store.has(k) ? new Response(store.get(k)) : undefined, put: async (k, r) => { store.set(k, new Uint8Array(await r.arrayBuffer())); }, delete: async (k) => store.delete(k) };
  globalThis.caches = { open: async () => cache };
  try {
    const body = enc("verified code");
    const entry = { sha256: sha256(body), size: body.length };
    let fetches = 0;
    const doFetch = async () => { fetches++; return new Response(body); };
    await fetchVerifiedArtifact("https://x/a.js", "a.js", entry, "c", doFetch);
    await fetchVerifiedArtifact("https://x/a.js", "a.js", entry, "c", doFetch);
    assert.equal(fetches, 1, "the second load is served from the cache");
    assert.ok(store.has(`https://sha256.stealthbridge.invalid/${entry.sha256}`));
    // A poisoned entry (e.g. written by an earlier compromised page) is dropped and fetched again.
    store.set(`https://sha256.stealthbridge.invalid/${entry.sha256}`, enc("poisoned code"));
    const again = await fetchVerifiedArtifact("https://x/a.js", "a.js", entry, "c", doFetch);
    assert.equal(fetches, 2);
    assert.deepEqual([...again], [...body]);
  } finally { delete globalThis.caches; }
});

test("in the prover worker, a proving key with one flipped byte is refused before upstream reads it", async () => {
  const key = enc("proving key bytes".repeat(100));
  const circuits = { "policy_tx_2_2_B_proving_key.bin": { sha256: sha256(key), size: key.length } };
  const saved = globalThis.fetch;
  let tamper = false;
  globalThis.fetch = async (input) => {
    const url = typeof input === "string" ? input : input.url;
    if (url.startsWith("https://rpc.test")) return new Response("rpc");
    const out = new Uint8Array(key);
    if (tamper) out[7] ^= 1;
    return new Response(out);
  };
  try {
    guardCircuitFetches([`${BASE}dist/circuits/`], circuits, fetchVerifiedArtifact);
    // Upstream fetches circuits with a Request object (web_sys fetch_with_request).
    const ok = await fetch(new Request(`${BASE}dist/circuits/policy_tx_2_2_B_proving_key.bin`));
    assert.deepEqual(new Uint8Array(await ok.arrayBuffer()), key);
    tamper = true;
    await assert.rejects(fetch(new Request(`${BASE}dist/circuits/policy_tx_2_2_B_proving_key.bin`)), (e) => e.code === "ARTIFACT_MISMATCH" && /^ARTIFACT_MISMATCH: dist\/circuits\/policy_tx_2_2_B_proving_key\.bin/.test(e.message));
    await assert.rejects(fetch(`${BASE}dist/circuits/policy_tx_2_2_X_proving_key.bin`), (e) => e.code === "ARTIFACT_MISMATCH");
    // Everything else passes through untouched.
    assert.equal(await (await fetch("https://rpc.test/")).text(), "rpc");
  } finally { globalThis.fetch = saved; }
});

test("only the pinned circuits.json is accepted as the circuit lock", () => {
  const pinned = pinnedCircuitLock();
  assert.ok(isPinnedCircuitLock(structuredClone(pinned)));
  // Key order doesn't matter; one changed hex digit does.
  assert.ok(isPinnedCircuitLock(Object.fromEntries(Object.entries(pinned).reverse())));
  const tampered = structuredClone(pinned);
  const h = tampered.policy_tx_2_2_B["proving_key.bin"];
  tampered.policy_tx_2_2_B["proving_key.bin"] = (h[0] === "0" ? "1" : "0") + h.slice(1);
  assert.ok(!isPinnedCircuitLock(tampered));
  assert.equal(pinned.policy_tx_2_2_B["proving_key.bin"], UPSTREAM_ARTIFACTS.files["dist/circuits/policy_tx_2_2_B_proving_key.bin"].sha256);
});

// --- Through createPrivateClient ---------------------------------------------

const deployment = { network: "testnet", kdf_domain: "tests", pools: [{ poolContractId: "CPOOL", tokenContractId: "CTOKEN", enabled: true, asset: { kind: "native" } }] };
const config = (extra) => ({ network: "testnet", rpcUrl: "https://rpc.test", networkPassphrase: TESTNET, deployment, pools: { XLM: "CPOOL" }, keyStore: new MemoryKeyStore(), ...extra });

/** A signer that records every request; with signMessage so a SEP-53 prompt would be visible. */
function recordingSigner() {
  const calls = [];
  const rec = (k) => async (x) => { calls.push(k); throw new Error(`${k} must not be called`); };
  return { calls, signer: { address: "GCFIRY65OQE7DFP5KLNS2PF2LVZMUZYJX4OZIEQ36N2IQANUB5XVYOJR", signMessage: rec("signMessage"), signTransaction: rec("signTransaction"), signAuthEntry: rec("signAuthEntry") } };
}

test("createPrivateClient refuses a circuit lock that isn't the pinned one (one byte of circuits.json changed)", () => {
  const text = JSON.stringify(pinnedCircuitLock()).replace(/"ceremony"/, '"ceremonx"');
  assert.throws(() => createPrivateClient(config({ upstreamBaseUrl: BASE, circuitLock: JSON.parse(text) })), (e) => e.code === "ARTIFACT_MISMATCH");
  assert.ok(createPrivateClient(config({ upstreamBaseUrl: BASE, circuitLock: pinnedCircuitLock() })));
});

test("upstreamBaseUrl can't be combined with unverified worker URLs or loadUpstream", () => {
  assert.throws(() => createPrivateClient(config({ upstreamBaseUrl: BASE, proverWorkerUrl: "https://x/p.js" })), (e) => e.code === "INVALID_INPUT");
  assert.throws(() => createPrivateClient(config({ upstreamBaseUrl: BASE, loadUpstream: async () => ({}) })), (e) => e.code === "INVALID_INPUT");
  assert.throws(() => createPrivateClient(config({})), (e) => e.code === "INVALID_INPUT" && /upstreamBaseUrl/.test(e.message));
});

for (const file of ["dist/workers/prover-worker-module.js", "dist/stellar_private_payments_web_bg.wasm"]) {
  test(`connect with a tampered ${file.split("/").pop()}: ARTIFACT_MISMATCH before any wallet prompt, nothing derived or sent`, async () => {
    const { files, manifest } = fakePackage();
    const { opts } = hooks(files, file);
    const client = createPrivateClient(config({ upstreamBaseUrl: BASE, verifiedLoader: { manifest, ...opts } }));
    const { calls, signer } = recordingSigner();
    await assert.rejects(client.connectSigner("varial", signer), (e) => e.code === "ARTIFACT_MISMATCH");
    assert.deepEqual(calls, [], "the wallet was never asked for anything");
    assert.equal(fake.clients.length, 0);
    assert.equal(fake.account, 0);
    await assert.rejects(client.shield("XLM", "1"), (e) => e.code === "KEYS_MISSING");
    assert.equal(fake.deposits, 0);
  });
}

test("connect with a tampered proving key (refused in the prover worker): ARTIFACT_MISMATCH, no keys derived, nothing sent", async () => {
  const { files, manifest } = fakePackage();
  const { opts } = hooks(files);
  // The text upstream 0.5.0 returns from prepareProvers when the SDK's worker guard refuses a key (Chromium, tests/browser).
  fake.prepareError = "failed to prepare circuits: policy_tx_2_2_B: JsError { value: JsValue(Error: network error: JsValue(Error: ARTIFACT_MISMATCH: dist/circuits/policy_tx_2_2_B_proving_key.bin from https://app.test/spp/dist/circuits/policy_tx_2_2_B_proving_key.bin is 5674032 bytes";
  const client = createPrivateClient(config({ upstreamBaseUrl: BASE, verifiedLoader: { manifest, ...opts } }));
  const refuse = async () => { throw new Error("must not be called"); };
  let signs = 0;
  const signer = { address: "GCFIRY65OQE7DFP5KLNS2PF2LVZMUZYJX4OZIEQ36N2IQANUB5XVYOJR", signTransaction: async () => { signs++; return refuse(); }, signAuthEntry: async () => { signs++; return refuse(); } };
  await assert.rejects(client.connectSigner("albedo", signer), (e) => e.code === "ARTIFACT_MISMATCH" && /policy_tx_2_2_B_proving_key/.test(e.message));
  assert.equal(fake.account, 0, "no shielded keys were derived");
  assert.equal(signs, 0);
  assert.equal(fake.deposits, 0);
  assert.equal(client.capabilities(), null);
});

test("an untampered release connects through createPrivateClient with the pinned lock and verified circuits base", async () => {
  const { files, manifest } = fakePackage();
  const { opts } = hooks(files);
  const client = createPrivateClient(config({ upstreamBaseUrl: BASE, verifiedLoader: { manifest, ...opts } }));
  const refuse = async () => { throw new Error("not used"); };
  await client.connectSigner("albedo", { address: "GCFIRY65OQE7DFP5KLNS2PF2LVZMUZYJX4OZIEQ36N2IQANUB5XVYOJR", signTransaction: refuse, signAuthEntry: refuse });
  const { o } = fake.clients[0];
  assert.equal(o.circuitsBaseUrl, `${BASE}dist/circuits/`);
  assert.deepEqual(o.circuitLock, pinnedCircuitLock());
  assert.equal(o.proverWorkerUrl, undefined, "upstream picks between the verified serial and threaded workers itself");
  assert.equal(fake.inits.length, 1);
  assert.equal(fake.account, 1);
});
