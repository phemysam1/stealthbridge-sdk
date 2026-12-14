// After upstream redeploys the pools: balances per deployment and moving
// funds from the previous pool to the current one. The fake upstream behaves
// like stellar-private-payments 0.5.0 (95f1e45): one Client per deployment
// (contractConfig), its own Storage ({ directory }), derivePrivacyKeys signs
// the deployment's key-derivation message, and pool calls resolve
// { status, hashes }.
import { test, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createPrivateClient, MemoryKeyStore, MoveIncompleteError, isPrivateError, keyDerivationMessage } from "../dist/private/index.js";
import { deviceIdentity } from "../dist/private/device-key.js";

const TESTNET = "Test SDF Network ; September 2015";
const OLD_EURC = "COLDEURC";
const NEW_EURC = "CNEWEURC";
const OLD_USDC = "COLDUSDC";
const NEW_USDC = "CNEWUSDC";
const W_HASH = "a".repeat(64);
const D_HASH = "d".repeat(64);
const CHANNEL = "GCHANNELXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX";
// Fixed, publicly known TEST-ONLY seed (32 bytes of 0x01); its account below.
const ADDRESS = "GCFIRY65OQE7DFP5KLNS2PF2LVZMUZYJX4OZIEQ36N2IQANUB5XVYOJR";

const pool = (id, code) => ({ poolContractId: id, tokenContractId: `T${code}`, enabled: true, asset: { kind: "classic", code, issuer: "GISSUER" } });
const deployment = (kdf, ...pools) => ({ network: "testnet", kdf_domain: kdf, pools });

let realFetch;
let rpc; // { tx: (hash) => getTransaction result }
let relayCalls;
beforeEach(() => {
  globalThis.window = new EventTarget();
  realFetch = globalThis.fetch;
  relayCalls = [];
  rpc = { tx: () => ({ status: "SUCCESS", ledger: 42, createdAt: "1700000000" }) };
  globalThis.fetch = async (url, init) => {
    const m = /\/relay\/(lease|sign|release)$/.exec(String(url));
    if (m) {
      relayCalls.push(m[1]);
      return m[1] === "lease" ? Response.json({ channel: CHANNEL, leaseToken: "l" })
        : m[1] === "sign" ? Response.json({ signedTxXdr: "SIGNED" }) : new Response(null, { status: 204 });
    }
    const { method, params } = JSON.parse(init.body);
    const result = method === "getTransaction" ? rpc.tx(params.hash) : { sequence: 42 };
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }));
  };
});
afterEach(() => { delete globalThis.window; globalThis.fetch = realFetch; });

/**
 * held: base units per pool id. log.ops records every pool call with the
 * account that ran it (`signerAddress`, or the user).
 */
function fakeUpstream({ held = {}, deposit, withdraw, checkDeposit, fee = 0n } = {}) {
  const log = { storages: [], clients: [], ops: [], signed: [], synced: [] };
  const m = {
    default: async () => undefined, TX_PROGRESS_EVENT: "stellar-private-payments:tx-progress",
    Storage: { open: async (o) => { log.storages.push(o.directory ?? "(default)"); return { close: async () => {} }; } },
    Client: {
      new: async (o) => {
        const ids = o.contractConfig.pools.map((p) => p.poolContractId);
        log.clients.push({ pools: ids, bootnodeUrl: o.bootnodeUrl, circuitsBaseUrl: o.circuitsBaseUrl });
        const account = (opts, signer) => ({
          async derivePrivacyKeys() { log.signed.push(await signer.signMessage(keyDerivationMessage(o.contractConfig.kdf_domain, TESTNET))); return {}; },
          async pool({ poolContract }) {
            assert.ok(ids.includes(poolContract), `${poolContract} is not in this client's deployment`);
            const by = opts.signerAddress ?? "user";
            return {
              async balance() { return held[poolContract] ?? 0n; },
              async notes() { return []; },
              async maxSpend() { return (held[poolContract] ?? 0n) > fee ? held[poolContract] - fee : 0n; },
              async checkDeposit(units) { if (checkDeposit) await checkDeposit(units); },
              async withdraw(units, to) {
                log.ops.push({ op: "withdraw", pool: poolContract, units, to, by });
                if (withdraw) return withdraw();
                if (opts.signerAddress) await signer.signTransaction("UNSIGNED-POOL-TX");
                held[poolContract] = 0n;
                return { status: "ok", hashes: [W_HASH] };
              },
              async deposit(units) {
                log.ops.push({ op: "deposit", pool: poolContract, units, by });
                if (deposit) return deposit(units);
                held[poolContract] = (held[poolContract] ?? 0n) + units;
                return { status: "ok", hashes: [D_HASH] };
              },
              free() {},
            };
          },
          free() {},
        });
        return {
          async prepareProvers() {}, proverInfo: () => ({ mode: "serial", threads: 1 }),
          async account(opts, signer) { return account(opts, signer); },
          async sync() { log.synced.push(ids[0]); }, async backgroundSync() {}, stopBackgroundSync() {}, dispose() {},
        };
      },
    },
  };
  return { m, log };
}

function make({ upstream, previous = true, prevKdf = "tests", relayUrl, extra = {} } = {}) {
  return createPrivateClient({
    network: "testnet", rpcUrl: "http://rpc.test", networkPassphrase: TESTNET,
    deployment: deployment("tests", pool(NEW_EURC, "EURC"), pool(NEW_USDC, "USDC")),
    pools: { EURC: NEW_EURC, USDC: NEW_USDC }, circuitsBaseUrl: "/c/", circuitLock: {}, keyStore: new MemoryKeyStore(),
    loadUpstream: async () => upstream.m, bootnodeUrl: "https://history.test/v1/history",
    ...(previous ? { storageDirectory: "deployment-2", previousDeployment: { deployment: deployment(prevKdf, pool(OLD_EURC, "EURC"), pool(OLD_USDC, "USDC")), pools: { EURC: OLD_EURC, USDC: OLD_USDC } } } : {}),
    ...(relayUrl ? { relayUrl } : {}),
    ...extra,
  });
}

/** A SEP-53 wallet (the test seed): keys come from its signature, so every key-derivation prompt is counted. */
async function sep53Wallet() {
  const id = await deviceIdentity(new Uint8Array(32).fill(1));
  const prompts = [];
  return {
    prompts,
    signer: {
      address: id.address,
      async signMessage(msg) { prompts.push(msg); return id.signMessage(msg); },
      signTransaction: async (xdr) => xdr, signAuthEntry: async (x) => x,
    },
  };
}

test("balances report the current private balance and, separately, the previous pool's", async () => {
  const upstream = fakeUpstream({ held: { [NEW_EURC]: 30_000_000n, [OLD_EURC]: 125_000_000n } });
  const client = make({ upstream });
  const { signer } = await sep53Wallet();
  await client.connectSigner("varial", signer);
  const b = await client.balances();
  assert.deepEqual(b.private, [{ asset: "EURC", amount: "3" }, { asset: "USDC", amount: "0" }]);
  assert.deepEqual(b.previous, { private: [{ asset: "EURC", amount: "12.5" }, { asset: "USDC", amount: "0" }] });
  // Two upstream clients, each with its own storage directory and its own pools.
  // Upstream accepts only `.opfs-sahpool-encrypted-<36 hex/->` (storage.rs at 95f1e45): the label maps to one.
  assert.equal(upstream.log.storages.length, 2);
  assert.match(upstream.log.storages[0], /^\.opfs-sahpool-encrypted-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
  assert.equal(upstream.log.storages[1], "(default)");
  const again = fakeUpstream();
  await make({ upstream: again }).connectSigner("varial", (await sep53Wallet()).signer);
  assert.equal(again.log.storages[0], upstream.log.storages[0], "the same label opens the same directory");
  assert.deepEqual(upstream.log.clients.map((c) => c.pools), [[NEW_EURC, NEW_USDC], [OLD_EURC, OLD_USDC]]);
  assert.equal(upstream.log.clients[1].bootnodeUrl, "https://history.test/v1/history");
  await client.sync();
  assert.ok(upstream.log.synced.includes(OLD_EURC), "sync() catches the previous deployment up too");
});

test("without a previous deployment balances() keeps today's shape", async () => {
  const upstream = fakeUpstream({ held: { [NEW_EURC]: 10_000_000n } });
  const client = make({ upstream, previous: false });
  await client.connectSigner("varial", (await sep53Wallet()).signer);
  const b = await client.balances();
  assert.equal("previous" in b, false);
  assert.deepEqual(b.private[0], { asset: "EURC", amount: "1" });
  assert.equal(upstream.log.clients.length, 1);
});

test("same kdf domain: one wallet prompt derives keys in both deployments; another domain asks once more", async () => {
  let upstream = fakeUpstream();
  let wallet = await sep53Wallet();
  await make({ upstream }).connectSigner("varial", wallet.signer);
  assert.equal(wallet.prompts.length, 1);
  assert.equal(upstream.log.signed.length, 2);
  assert.equal(upstream.log.signed[0], upstream.log.signed[1]);

  upstream = fakeUpstream();
  wallet = await sep53Wallet();
  await make({ upstream, prevKdf: "Nethermind" }).connectSigner("varial", wallet.signer);
  assert.equal(wallet.prompts.length, 2);
  assert.match(wallet.prompts[0], /\(tests\)/);
  assert.match(wallet.prompts[1], /\(Nethermind\)/);
});

test("a previous deployment that can't open is reported in balances, and the current one still works", async () => {
  const upstream = fakeUpstream({ held: { [NEW_EURC]: 10_000_000n } });
  const client = make({ upstream, prevKdf: "Nethermind" });
  const id = await deviceIdentity(new Uint8Array(32).fill(1));
  let n = 0;
  await client.connectSigner("varial", { address: id.address, signTransaction: async (x) => x, signAuthEntry: async (x) => x,
    async signMessage(msg) { if (++n === 2) throw Object.assign(new Error("User declined"), { code: -4 }); return id.signMessage(msg); } });
  const b = await client.balances();
  assert.deepEqual(b.private[0], { asset: "EURC", amount: "1" });
  assert.deepEqual(b.previous.private, []);
  assert.equal(b.previous.unavailable.code, "WALLET_REJECTED");
  await assert.rejects(client.moveToCurrentPool("EURC"), (e) => isPrivateError(e, "WALLET_REJECTED"));
});

test("the move withdraws everything to the user's account, waits for confirmation, then deposits it into the current pool", async () => {
  const upstream = fakeUpstream({ held: { [OLD_EURC]: 125_000_100n }, fee: 100n });
  const client = make({ upstream });
  await client.connectSigner("varial", (await sep53Wallet()).signer);
  const events = [];
  const confirmedBeforeDeposit = [];
  rpc.tx = (hash) => { confirmedBeforeDeposit.push(hash); return { status: "SUCCESS", ledger: hash === W_HASH ? 41 : 42, createdAt: "1700000000" }; };
  const r = await client.moveToCurrentPool("EURC", { onProgress: (e) => events.push(`${e.step}:${e.stage}`) });

  assert.deepEqual(upstream.log.ops.map(({ op, pool, units, to }) => ({ op, pool, units, to })), [
    { op: "withdraw", pool: OLD_EURC, units: 125_000_000n, to: ADDRESS },
    { op: "deposit", pool: NEW_EURC, units: 125_000_000n, to: undefined },
  ]);
  // The withdrawal was read back from the ledger before the deposit started.
  assert.equal(confirmedBeforeDeposit[0], W_HASH);
  assert.ok(events.indexOf("withdraw:awaiting-confirmation") < events.indexOf("deposit:preparing"));
  assert.ok(events.includes("withdraw:confirmed") && events.at(-1) === "deposit:confirmed");

  assert.equal(r.amount, "12.5");
  assert.equal(r.withdrawal.kind, "withdraw");
  assert.equal(r.withdrawal.txHash, W_HASH);
  assert.equal(r.deposit.kind, "shield");
  assert.equal(r.deposit.txHash, D_HASH);
  // Plain about what was public: both edges, the amount, the account, the link.
  const pub = r.rows.filter((x) => x.visibility === "public").map((x) => `${x.label}: ${x.value}`).join("\n");
  assert.match(pub, /previous pool to your Stellar account: 12\.5 EURC/);
  assert.match(pub, /updated pool .*: 12\.5 EURC/);
  assert.match(pub, new RegExp(ADDRESS));
  assert.match(pub, /Link between your old and new private balances: Visible/);
  assert.match(pub, new RegExp(W_HASH));
  assert.match(pub, new RegExp(D_HASH));
  // Both steps are in Activity as ordinary receipts.
  assert.deepEqual((await client.receipts()).map((x) => x.kind), ["shield", "withdraw"]);
  const b = await client.balances();
  assert.deepEqual(b.previous.private[0], { asset: "EURC", amount: "0" });
  assert.deepEqual(b.private[0], { asset: "EURC", amount: "12.5" });
});

test("a deposit that fails after the withdrawal is MOVE_INCOMPLETE: funds in the public balance, never success", async () => {
  const upstream = fakeUpstream({ held: { [OLD_EURC]: 50_000_000n },
    deposit: async () => { throw Object.assign(new Error("User declined"), { code: -4 }); } });
  const client = make({ upstream });
  await client.connectSigner("varial", (await sep53Wallet()).signer);
  const err = await client.moveToCurrentPool("EURC").catch((e) => e);
  assert.ok(err instanceof MoveIncompleteError);
  assert.ok(isPrivateError(err, "MOVE_INCOMPLETE"));
  assert.equal(err.deposit, "not-sent");
  assert.equal(err.depositError, "WALLET_REJECTED");
  assert.equal(err.withdrawal.txHash, W_HASH);
  assert.match(err.message, /5 EURC left the previous pool and is in the public balance of G/);
  assert.match(err.message, /Nothing was lost/);
  assert.deepEqual((await client.receipts()).map((x) => x.kind), ["withdraw"], "only the confirmed withdrawal has a receipt");
});

test("a deposit submitted but not confirmed says the funds may be in either place", async () => {
  const upstream = fakeUpstream({ held: { [OLD_EURC]: 50_000_000n } });
  const client = make({ upstream });
  await client.connectSigner("varial", (await sep53Wallet()).signer);
  rpc.tx = (hash) => hash === D_HASH ? { status: "FAILED" } : { status: "SUCCESS", ledger: 41, createdAt: "1700000000" };
  let err = await client.moveToCurrentPool("EURC").catch((e) => e);
  assert.equal(err.code, "MOVE_INCOMPLETE");
  assert.equal(err.deposit, "not-sent", "a deposit that failed on the ledger can't have landed");

  const fresh = fakeUpstream({ held: { [OLD_EURC]: 50_000_000n } });
  const c2 = make({ upstream: fresh });
  await c2.connectSigner("varial", (await sep53Wallet()).signer);
  rpc.tx = (hash) => hash === D_HASH ? { status: "NOT_FOUND" } : { status: "SUCCESS", ledger: 41, createdAt: "1700000000" };
  const ctl = new AbortController();
  err = await c2.moveToCurrentPool("EURC", { signal: ctl.signal, onProgress: (e) => { if (e.step === "deposit" && e.stage === "awaiting-confirmation") ctl.abort(); } }).catch((e) => e);
  assert.equal(err.code, "MOVE_INCOMPLETE");
  assert.equal(err.deposit, "unconfirmed");
  assert.match(err.message, /check your balances before trying again/);
});

test("nothing moves when the current pool would refuse the deposit, or there is nothing to move", async () => {
  const upstream = fakeUpstream({ held: { [OLD_EURC]: 500_000_000n },
    checkDeposit: async () => { throw Object.assign(new Error("deposit above maximum"), { code: "DEPOSIT_ABOVE_MAXIMUM" }); } });
  const client = make({ upstream });
  await client.connectSigner("varial", (await sep53Wallet()).signer);
  await assert.rejects(client.moveToCurrentPool("EURC"), (e) => isPrivateError(e, "POOL_REFUSED") && /Nothing was moved/.test(e.message));
  await assert.rejects(client.moveToCurrentPool("USDC"), (e) => isPrivateError(e, "INSUFFICIENT_BALANCE") && /Nothing was moved/.test(e.message));
  assert.deepEqual(upstream.log.ops, []);
});

test("without a previous deployment the move is refused and nothing runs", async () => {
  const upstream = fakeUpstream({ held: { [NEW_EURC]: 10_000_000n } });
  const client = make({ upstream, previous: false });
  await client.connectSigner("varial", (await sep53Wallet()).signer);
  await assert.rejects(client.moveToCurrentPool("EURC"), (e) => isPrivateError(e, "NO_PREVIOUS_DEPLOYMENT") && /Nothing was moved/.test(e.message));
  // A previous deployment without a pool for the asset is refused the same way.
  const partial = make({ upstream: fakeUpstream(), extra: { previousDeployment: { deployment: deployment("tests", pool(OLD_EURC, "EURC")), pools: { EURC: OLD_EURC } } } });
  await partial.connectSigner("varial", (await sep53Wallet()).signer);
  await assert.rejects(partial.moveToCurrentPool("USDC"), (e) => isPrivateError(e, "NO_PREVIOUS_DEPLOYMENT"));
  assert.deepEqual(upstream.log.ops, []);
});

test("hideSender submits the withdrawal through the relay; the deposit still comes from the user's account", async () => {
  const upstream = fakeUpstream({ held: { [OLD_EURC]: 20_000_000n } });
  const client = make({ upstream, relayUrl: "/api/relay" });
  await client.connectSigner("varial", (await sep53Wallet()).signer);
  const r = await client.moveToCurrentPool("EURC", { hideSender: true });
  assert.deepEqual(upstream.log.ops.map((o) => `${o.op}:${o.by}`), [`withdraw:${CHANNEL}`, "deposit:user"]);
  assert.equal(upstream.log.ops[0].to, ADDRESS, "the funds still go to the user's own account");
  assert.deepEqual(relayCalls, ["lease", "sign", "release"]);
  assert.deepEqual(r.withdrawal.senderHidden, { submittedBy: CHANNEL });
  assert.match(r.rows.find((x) => /Your Stellar account/.test(x.label)).label, /relay submitted the withdrawal/);
});

test("hideSender without a relay fails before anything moves", async () => {
  const upstream = fakeUpstream({ held: { [OLD_EURC]: 20_000_000n } });
  const client = make({ upstream });
  await client.connectSigner("varial", (await sep53Wallet()).signer);
  await assert.rejects(client.moveToCurrentPool("EURC", { hideSender: true }), (e) => isPrivateError(e, "RELAY_UNAVAILABLE"));
  assert.deepEqual(upstream.log.ops, []);
});

test("configuration: mainnet, shared storage, shared pools and foreign pools are refused", () => {
  const upstream = fakeUpstream();
  const prev = { deployment: deployment("tests", pool(OLD_EURC, "EURC")), pools: { EURC: OLD_EURC } };
  assert.throws(() => make({ upstream, extra: { previousDeployment: { ...prev, deployment: { ...prev.deployment, network: "mainnet" } } } }), (e) => isPrivateError(e, "MAINNET_BLOCKED"));
  assert.throws(() => make({ upstream, extra: { storageDirectory: undefined, previousDeployment: prev } }), (e) => isPrivateError(e, "INVALID_INPUT") && /storage directories/.test(e.message));
  assert.throws(() => make({ upstream, extra: { previousDeployment: { ...prev, pools: { EURC: "CMISSING" } } } }), (e) => isPrivateError(e, "INVALID_INPUT"));
  assert.throws(() => make({ upstream, extra: { previousDeployment: { deployment: deployment("tests", pool(NEW_EURC, "EURC")), pools: { EURC: NEW_EURC } } } }), (e) => isPrivateError(e, "INVALID_INPUT") && /both current and previous/.test(e.message));
  assert.throws(() => make({ upstream, extra: { storageDirectory: "../x" } }), (e) => isPrivateError(e, "INVALID_INPUT"));
  assert.throws(() => createPrivateClient({ network: "testnet", networkPassphrase: "Public Global Stellar Network ; September 2015", rpcUrl: "x",
    deployment: deployment("tests"), pools: {}, circuitsBaseUrl: "/c/", circuitLock: {}, previousDeployment: prev }), (e) => isPrivateError(e, "MAINNET_BLOCKED"));
});

test("previous circuits, history service and upstream module can differ from the current ones", async () => {
  const current = fakeUpstream();
  const older = fakeUpstream({ held: { [OLD_EURC]: 10_000_000n } });
  const client = make({ upstream: current, extra: { previousDeployment: {
    deployment: deployment("tests", pool(OLD_EURC, "EURC")), pools: { EURC: OLD_EURC },
    circuitsBaseUrl: "/spp-previous/circuits/", bootnodeUrl: "https://archive.test/v1/history", loadUpstream: async () => older.m } } });
  await client.connectSigner("varial", (await sep53Wallet()).signer);
  assert.equal(current.log.clients.length, 1);
  assert.deepEqual(older.log.clients, [{ pools: [OLD_EURC], bootnodeUrl: "https://archive.test/v1/history", circuitsBaseUrl: "/spp-previous/circuits/" }]);
  assert.deepEqual((await client.balances()).previous.private, [{ asset: "EURC", amount: "1" }]);
});
