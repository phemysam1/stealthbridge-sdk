// `@stealthbridge/sdk/private` is a browser entry: its whole module graph may
// import only its own files and the two optional peer dependencies, and must
// not touch Node builtins, process.env or the server-side API client.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const pkg = JSON.parse(await readFile(path.join(root, "package.json"), "utf8"));
const PEERS = Object.keys(pkg.peerDependencies);
const SPECIFIER = /(?:from\s*|import\s*\(\s*)"([^"]+)"/g;

async function graph(entry) {
  const seen = new Map();
  const visit = async (file) => {
    if (seen.has(file)) return;
    const source = await readFile(file, "utf8");
    seen.set(file, source);
    for (const [, spec] of source.matchAll(SPECIFIER)) {
      if (spec.startsWith(".")) await visit(path.resolve(path.dirname(file), spec));
    }
  };
  await visit(entry);
  return seen;
}

test("the private entry is exported with types, and its graph is browser-only", async () => {
  assert.deepEqual(pkg.exports["./private"], { types: "./dist/private/index.d.ts", import: "./dist/private/index.js", default: "./dist/private/index.js" });
  for (const peer of PEERS) assert.equal(pkg.peerDependenciesMeta[peer]?.optional, true, `${peer} must stay optional`);

  const files = await graph(path.join(root, "dist/private/index.js"));
  for (const [file, source] of files) {
    const rel = path.relative(root, file);
    for (const [, spec] of source.matchAll(SPECIFIER)) {
      if (spec.startsWith(".")) continue;
      assert.ok(PEERS.some((p) => spec === p || spec.startsWith(`${p}/`)), `${rel} imports ${spec}, which is not an optional peer`);
    }
    assert.doesNotMatch(source, /\bnode:|\bprocess\.env\b|\brequire\(/, `${rel} uses Node-only APIs`);
    // The backend API client (HMAC/BFF, fetch to the StealthBridge API) is not part of the browser entry.
    assert.ok(!["dist/client.js", "dist/index.js"].includes(rel), `${rel} is server/API code reached from the private entry`);
  }
});

test("the public names of the private entry resolve at runtime and in the declarations", async () => {
  const mod = await import("../dist/private/index.js");
  for (const name of ["createPrivateClient", "PrivateError", "isPrivateError", "MemoryKeyStore", "IndexedDbKeyStore", "WALLETS",
    "keyDerivationMessage", "verifySep53", "formatShieldedAddress", "parseRecipient", "UPSTREAM_PIN", "UPSTREAM_VERSION",
    "PROVER_ISOLATION_HEADERS", "proverEnvironment"]) {
    assert.ok(name in mod, `missing runtime export ${name}`);
  }
  const dts = await readFile(path.join(root, "dist/private/index.d.ts"), "utf8");
  assert.match(dts, /export type \* from "\.\/types\.js"/);
  const types = await readFile(path.join(root, "dist/private/types.d.ts"), "utf8");
  for (const name of ["PrivateClient", "Receipt", "ProgressEvent", "WalletCapabilities", "PrivateErrorCode"]) {
    assert.match(types, new RegExp(`export (interface|type) ${name}\\b`), `types.d.ts lacks ${name}`);
  }
});

test("the passkey entry is exported with types, and its graph is browser-only", async () => {
  assert.deepEqual(pkg.exports["./passkey"], { types: "./dist/passkey/index.d.ts", import: "./dist/passkey/index.js", default: "./dist/passkey/index.js" });
  const files = await graph(path.join(root, "dist/passkey/index.js"));
  for (const [file, source] of files) {
    const rel = path.relative(root, file);
    for (const [, spec] of source.matchAll(SPECIFIER)) {
      if (spec.startsWith(".")) continue;
      assert.ok(PEERS.some((p) => spec === p || spec.startsWith(`${p}/`)), `${rel} imports ${spec}, which is not an optional peer`);
    }
    assert.doesNotMatch(source, /\bnode:|\bprocess\.env\b|\brequire\(/, `${rel} uses Node-only APIs`);
    assert.ok(!["dist/client.js", "dist/index.js"].includes(rel), `${rel} is server/API code reached from the passkey entry`);
  }
  const mod = await import("../dist/passkey/index.js");
  for (const name of ["PERSONAL_PASSKEY_TESTNET", "createPasskeyAccount", "openPasskeyAccount", "restorePasskeyAccount", "deployPasskeyAccount",
    "backupPasskeyKeys", "signPasskeyAuthEntry", "signAccountAuthEntry", "buildPasskeyRotation", "rotatePasskey", "accountRelay", "PrivateError"]) {
    assert.ok(name in mod, `missing runtime export ${name}`);
  }
});
