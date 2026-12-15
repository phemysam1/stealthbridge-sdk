import { after, before, describe, test } from "node:test";
import assert from "node:assert/strict";
import { createHash, webcrypto } from "node:crypto";
import { cp, mkdir, mkdtemp, readFile, readdir, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { build as bundle } from "esbuild";
import { prepareNextConsumer } from "../scripts/prepare-next-consumer.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const fixtures = path.join(root, "tests", "fixtures");
const artifacts = path.join(root, "artifacts");
const expectedPackageFiles = [
  "LICENSE",
  "README.md",
  "dist/account-beneficiaries.d.ts",
  "dist/account-beneficiaries.js",
  "dist/account-directory.d.ts",
  "dist/account-directory.js",
  "dist/account-profile.d.ts",
  "dist/account-profile.js",
  "dist/amount.d.ts",
  "dist/amount.js",
  "dist/business-onboarding.d.ts",
  "dist/business-onboarding.js",
  "dist/classic-recipient-presence.d.ts",
  "dist/classic-recipient-presence.js",
  "dist/client.d.ts",
  "dist/client.js",
  "dist/dependency-diagnostics.d.ts",
  "dist/dependency-diagnostics.js",
  "dist/feature-readiness.d.ts",
  "dist/feature-readiness.js",
  "dist/generated/api-wire.d.ts",
  "dist/generated/api-wire.js",
  "dist/index.d.ts",
  "dist/index.js",
  "dist/organization-team.d.ts",
  "dist/organization-team.js",
  "dist/oz-smart-accounts.d.ts",
  "dist/oz-smart-accounts.js",
  "dist/passkey/account.d.ts",
  "dist/passkey/account.js",
  "dist/passkey/auth.d.ts",
  "dist/passkey/auth.js",
  "dist/passkey/index.d.ts",
  "dist/passkey/index.js",
  "dist/passkey/profile.d.ts",
  "dist/passkey/profile.js",
  "dist/passkey/webauthn.d.ts",
  "dist/passkey/webauthn.js",
  "dist/passkey/xdr.d.ts",
  "dist/passkey/xdr.js",
  "dist/privacy-rails-v2.d.ts",
  "dist/privacy-rails-v2.js",
  "dist/private/address.d.ts",
  "dist/private/address.js",
  "dist/private/amounts.d.ts",
  "dist/private/amounts.js",
  "dist/private/backup.d.ts",
  "dist/private/backup.js",
  "dist/private/client.d.ts",
  "dist/private/client.js",
  "dist/private/deployment.d.ts",
  "dist/private/deployment.js",
  "dist/private/device-key.d.ts",
  "dist/private/device-key.js",
  "dist/private/errors.d.ts",
  "dist/private/errors.js",
  "dist/private/index.d.ts",
  "dist/private/index.js",
  "dist/private/isolation.d.ts",
  "dist/private/isolation.js",
  "dist/private/keystore.d.ts",
  "dist/private/keystore.js",
  "dist/private/rpc-pool.d.ts",
  "dist/private/rpc-pool.js",
  "dist/private/sep53.d.ts",
  "dist/private/sep53.js",
  "dist/private/types.d.ts",
  "dist/private/types.js",
  "dist/private/upstream-artifacts.d.ts",
  "dist/private/upstream-artifacts.js",
  "dist/private/upstream.d.ts",
  "dist/private/upstream.js",
  "dist/private/verified-upstream.d.ts",
  "dist/private/verified-upstream.js",
  "dist/private/wallets.d.ts",
  "dist/private/wallets.js",
  "dist/recipient-presence.d.ts",
  "dist/recipient-presence.js",
  "dist/team-invites.d.ts",
  "dist/team-invites.js",
  "dist/types.d.ts",
  "dist/types.js",
  "dist/wallet.d.ts",
  "dist/wallet.js",
  "package.json",
];
const budgets = {
  // Account for one bounded, dependency-free snapshot module. Still fail
  // changes adding large packages, Node-only builtins or hidden code.
  // 57,298 B measured with isolated local batch parser and typed backend reader.
  // Measured 58,913 bytes following minimal recipient projection.
  // Reviewed Web Crypto vault adds under 3 KB of packed code.
  // Measured 66,804 B after adding payment-instructions and smart-account-kit validators.
  // Measured 70,463 B after adding Milestone 4 isolated privacy-rail evaluators and declarations.
  // Measured 74,665 B after adding typed PostgreSQL-backed account-beneficiaries client and declarations.
  // Measured 78,491 B after adding passkey smart-account contracts and verified Testnet contract ids (v0.3.0).
  // Measured 82,108 B after adding the dependency-free passkey payment verifier (v0.3.0).
  // Measured 86,084 B after re-pinning privacy rails to the canonical v2 lock (longer, accurate blockers).
  // Measured 89,685 B after adding the typed two-rail privacy module (privacy-rails-v2).
  // Measured 93,412 B after adding feature-readiness and payment-requests (idempotency, replay, error codes).
  // Measured 107,190 B after adding the passkey account entry (@stealthbridge/sdk/passkey, E1).
  // Measured 114,227 B after passkey rotation, restore after rotation and backup restore (E1, #43).
  // Measured 129,899 B after the pinned upstream artifact manifest and verified loader (C2, #48).
  packedBytes: 133_000,
  // Reviewed observation-health .js and .d.ts add 2,841 bytes over v0.2.
  // Additional typed platform capability validators remain dependency-free.
  // Preserve a bounded size budget with reviewed headroom.
  // CI measured 172,355 B after adding the strictly scoped customer
  // membership .d.ts and .js. Keep under 176 KB (3.6 KB headroom).
  // Reviewed lifecycle amendment/withdrawal module grows the typed JS and declaration
  // package grew to a measured 200,089 B after adding the strict invitation client.
  // Preserve 2,911 bytes headroom, not an unbounded budget.
  // Verified after adding the 2,025 B dependency diagnostics module: 203,733 B.
  // Actual tested unpacked package: 208,234 B after new validated route reader.
  // 218,593 B measured across reviewed SDK declarations/JS after batch validator.
  // Measured with dependency-free live batch preflight module: 223,097 B.
  // Measured 226,388 bytes with recipient presence validators and declarations.
  // Measured 229,442 B with read-only G-address presence; bounded headroom.
  // Reviewed browser-only vault adds under 10 KB unpacked.
  // Bounded instruction HTTP parsing adds to the reviewed 247,029-byte package.
  // Measured 259,934 B after adding smart-account-kit validator and declarations.
  // Measured 274,505 B after adding Milestone 4 isolated privacy-rail evaluators and declarations.
  // Measured 287,594 B after adding Milestone 5 typed settlement lifecycle client and declarations.
  // Measured 296,035 B after adding typed PostgreSQL-backed account-beneficiaries client and declarations.
  // Measured 305,970 B unpacked after adding smart-account contracts and Testnet ids (v0.3.0).
  // Measured 319,3xx B unpacked after adding the passkey payment verifier (v0.3.0).
  // Measured 328,703 B after adding the dependency-free OpenZeppelin smart-account
  // module (verified Testnet artifacts, wallet-address derivation, relay validators).
  // Measured 339,303 B after adding the typed two-rail privacy module (privacy-rails-v2).
  // Measured 350,394 B after adding feature-readiness and payment-requests modules.
  // Measured 376,130 B after adding the passkey account entry (@stealthbridge/sdk/passkey, E1).
  // Measured 404,503 B after passkey rotation, restore after rotation and backup restore (E1, #43).
  // Measured 451,160 B after the pinned upstream artifact manifest (69 sha256 entries + circuits.json) and verified loader (C2, #48).
  unpackedBytes: 460_000,
  // Reviewed 22,718-byte full bundle after restoring read-only governance and platform clients.
  // Allow bounded headroom, not a blanket removal of browser-size limits.
  // 25,755 measured after adding strictly validated, dependency-free governance snapshot.
  // Measured 28,891 B after adding the bounded diagnostic reader.
  // Measured 31,006 B with bounded route preflight verification; ~3% headroom.
  // 33,134 B measured; keep a narrow reviewed limit after batch planning.
  // Isolated consumer measured 34,422 B after live readiness validation.
  // Isolated consumer 35,577 bytes; retain small bounded headroom.
  // Reviewed consumer with locally generated privacy integrity receipts: ~39KB.
  fullBrowserBytes: 48_000,
  treeShakenBrowserBytes: 1_600,
  // 26,458 measured for the pinned Next.js consumer; retain a narrow regression cap.
  // 28,001-byte measured consumer chunk with consent-based contract inspection.
  // Measured 29,556 B after adding the diagnostic reader.
  // Measured 31,641 B Next.js consumer after route validation; <3% headroom.
  // 33,718 B measured by isolated Next.js consumer; <3% headroom.
  // Isolated Next.js consumer measured 34,987 B; bounded 3% headroom.
  // Isolated Next.js consumer 36,115 bytes; retain bounded headroom.
  // Reviewed Next.js consumer measured 39,533 B with new local review helper.
  nextClientSdkChunksBytes: 49_000
};
const forbiddenModulePattern = /^(?:node:|fs(?:\/|$)|crypto(?:\/|$)|path(?:\/|$)|child_process(?:\/|$)|worker_threads(?:\/|$)|net(?:\/|$)|tls(?:\/|$))/;
const secretMaterialPattern = /\b(?:privateKey|secretKey|mnemonic|seedPhrase|recoveryPhrase|walletSecret)\b/i;

let workspace;
let packed;
let tarball;
let nextConsumer;
let nextBuildOutput;
let nextInstallMilliseconds;
let nextBuildMilliseconds;

function run(command, args, cwd = root) {
  const result = spawnSync(command, args, {
    cwd,
    encoding: "utf8",
    env: {
      ...process.env,
      CI: "1",
      NEXT_TELEMETRY_DISABLED: "1",
      NO_COLOR: "1"
    }
  });
  if (result.status !== 0) {
    throw new Error(
      `${command} ${args.join(" ")} failed (${result.status})\n${result.stdout}\n${result.stderr}`
    );
  }
  return result.stdout.trim();
}

async function installFixture(name) {
  const destination = path.join(workspace, name);
  await cp(path.join(fixtures, name), destination, { recursive: true });
  run("npm", [
    "install",
    "--offline",
    "--ignore-scripts",
    "--no-audit",
    "--no-fund",
    "--no-package-lock",
    "--no-save",
    tarball
  ], destination);
  return destination;
}

async function installNextFixture() {
  const destination = path.join(workspace, "next-app");
  await prepareNextConsumer({
    source: path.join(fixtures, "next-app"),
    destination, tarball, integrity: packed.integrity
  });
  const startedAt = performance.now();
  run("npm", ["ci", "--no-audit", "--no-fund"], destination);
  nextInstallMilliseconds = Math.round(performance.now() - startedAt);
  return destination;
}

async function listFiles(directory) {
  const entries = await readdir(directory, { withFileTypes: true });
  const nested = await Promise.all(entries.map(async (entry) => {
    const entryPath = path.join(directory, entry.name);
    return entry.isDirectory() ? listFiles(entryPath) : [entryPath];
  }));
  return nested.flat();
}

async function browserBuild(entryPoint) {
  const result = await bundle({
    entryPoints: [entryPoint],
    bundle: true,
    format: "esm",
    platform: "browser",
    target: ["es2022"],
    treeShaking: true,
    minify: true,
    metafile: true,
    write: false,
    logLevel: "silent"
  });
  assert.equal(result.outputFiles.length, 1);
  const output = result.outputFiles[0];
  return { bytes: output.contents.byteLength, text: output.text, metafile: result.metafile };
}

function assertBrowserSafe(result) {
  const imports = Object.values(result.metafile.inputs).flatMap((input) => input.imports);
  assert.equal(
    imports.some(({ path: importPath }) => forbiddenModulePattern.test(importPath)),
    false,
    "browser bundle must not reference Node.js built-ins"
  );
  assert.doesNotMatch(result.text, secretMaterialPattern);
  assert.doesNotMatch(result.text, /\b(?:process|Buffer|require)\b/);
}

before(async () => {
  assert.ok(Number.parseInt(process.versions.node, 10) >= 22, "package checks require Node.js 22+");
  workspace = await mkdtemp(path.join(tmpdir(), "stealthbridge-package-consumers-"));
  await mkdir(artifacts, { recursive: true });
  const packOutput = run("npm", ["pack", "--json", "--ignore-scripts", "--pack-destination", artifacts]);
  [packed] = JSON.parse(packOutput);
  tarball = path.join(artifacts, packed.filename);
});

after(async () => {
  if (workspace) await rm(workspace, { recursive: true, force: true });
});

describe("published package contract", { concurrency: false }, () => {
  test("emits the public ESM entry point and declarations", async () => {
    const packageJson = JSON.parse(await readFile(path.join(root, "package.json"), "utf8"));
    assert.deepEqual(packageJson.exports, {
      ".": {
        types: "./dist/index.d.ts",
        import: "./dist/index.js",
        default: "./dist/index.js"
      },
      "./private": {
        types: "./dist/private/index.d.ts",
        import: "./dist/private/index.js",
        default: "./dist/private/index.js"
      },
      "./passkey": {
        types: "./dist/passkey/index.d.ts",
        import: "./dist/passkey/index.js",
        default: "./dist/passkey/index.js"
      }
    });
    assert.equal(packageJson.type, "module");
    assert.equal(packageJson.sideEffects, false);
    assert.equal(packageJson.engines.node, ">=22");

    for (const emittedFile of expectedPackageFiles.filter((name) => name.startsWith("dist/"))) {
      const contents = await readFile(path.join(root, emittedFile), "utf8");
      assert.ok(contents.length > 0, `${emittedFile} must be non-empty`);
    }
    assert.match(await readFile(path.join(root, "dist/index.js"), "utf8"), /\.\/client\.js/);
    assert.match(await readFile(path.join(root, "dist/index.d.ts"), "utf8"), /\.\/types\.js/);
  });

  test("packs only intended files with verifiable integrity and size budgets", async (context) => {
    assert.deepEqual(packed.files.map(({ path: filePath }) => filePath).sort(), expectedPackageFiles);
    const archive = await readFile(tarball);
    const sha256 = createHash("sha256").update(archive).digest("hex");
    const independentSha256 = Buffer.from(
      await webcrypto.subtle.digest("SHA-256", archive)
    ).toString("hex");
    const integrity = `sha512-${createHash("sha512").update(archive).digest("base64")}`;
    const shasum = createHash("sha1").update(archive).digest("hex");
    assert.equal(packed.integrity, integrity);
    assert.equal(packed.shasum, shasum);
    assert.equal(sha256, independentSha256);
    assert.ok(packed.size <= budgets.packedBytes, `${packed.size} exceeds ${budgets.packedBytes}`);
    assert.ok(
      packed.unpackedSize <= budgets.unpackedBytes,
      `${packed.unpackedSize} exceeds ${budgets.unpackedBytes}`
    );
    context.diagnostic(`tarball ${packed.filename}: ${packed.size} B packed, ${packed.unpackedSize} B unpacked`);
    context.diagnostic(`tarball SHA-256: ${sha256}`);
  });

  test("installs the tarball and resolves the public API in Node.js ESM", async (context) => {
    const consumer = await installFixture("node-esm");
    const output = run(process.execPath, ["index.mjs"], consumer);
    assert.match(output, /all read-only methods/);
    context.diagnostic(`runtime ${process.version}: ${output}`);
  });

  test("resolves every public declaration in an isolated TypeScript consumer", async () => {
    const consumer = await installFixture("typescript");
    run(process.execPath, [path.join(root, "node_modules", "typescript", "bin", "tsc"), "-p", "tsconfig.json"], consumer);
  });

  test("creates a browser-safe bundle from the installed tarball", async (context) => {
    const consumer = await installFixture("browser");
    const result = await browserBuild(path.join(consumer, "full.mjs"));
    assertBrowserSafe(result);
    assert.ok(
      result.bytes <= budgets.fullBrowserBytes,
      `${result.bytes} exceeds ${budgets.fullBrowserBytes}`
    );
    context.diagnostic(`full minified browser ESM bundle: ${result.bytes} B`);
  });

  test("tree-shakes unused client code with a reproducible size ceiling", async (context) => {
    const consumer = path.join(workspace, "browser");
    const full = await browserBuild(path.join(consumer, "full.mjs"));
    const shaken = await browserBuild(path.join(consumer, "tree-shaken.mjs"));
    assertBrowserSafe(shaken);
    assert.ok(
      shaken.bytes <= budgets.treeShakenBrowserBytes,
      `${shaken.bytes} exceeds ${budgets.treeShakenBrowserBytes}`
    );
    assert.ok(shaken.bytes < full.bytes / 2, `${shaken.bytes} is not less than half of ${full.bytes}`);
    assert.doesNotMatch(shaken.text, /StealthBridgeClient|\/v1\/|\/health/);
    context.diagnostic(`ApiError-only bundle: ${shaken.bytes} B (${full.bytes} B full)`);
  });

  test("builds an isolated Next.js App Router consumer from the tarball", async (context) => {
    nextConsumer = await installNextFixture();
    const resolution = run(process.execPath, ["verify-install.mjs"], nextConsumer);
    assert.match(resolution, /node_modules.*@stealthbridge.*sdk.*dist.*index\.js/);

    const startedAt = performance.now();
    nextBuildOutput = run("npm", ["run", "build"], nextConsumer);
    nextBuildMilliseconds = Math.round(performance.now() - startedAt);
    assert.match(nextBuildOutput, /Creating an optimized production build|Compiled successfully/);
    assert.match(nextBuildOutput, /\s\/\s/);
    assert.ok((await readFile(path.join(nextConsumer, ".next", "BUILD_ID"), "utf8")).trim());
    context.diagnostic(resolution);
    context.diagnostic(
      `Next.js fixture: npm ci ${nextInstallMilliseconds} ms, production build ${nextBuildMilliseconds} ms`
    );
  });

  test("compiles SDK imports in a Next.js Server Component", async () => {
    const serverFiles = await listFiles(path.join(nextConsumer, ".next", "server"));
    const serverOutput = await Promise.all(
      serverFiles.map(async (filePath) => [filePath, await readFile(filePath, "utf8")])
    );
    assert.ok(
      serverOutput.some(([, contents]) => contents.includes("server-import-ok")),
      "built server output must contain the Server Component SDK marker"
    );
  });

  test("keeps the SDK import browser-safe in a Next.js Client Component", async (context) => {
    const staticFiles = (await listFiles(path.join(nextConsumer, ".next", "static", "chunks")))
      .filter((filePath) => filePath.endsWith(".js"));
    const chunks = await Promise.all(staticFiles.map(async (filePath) => ({
      filePath,
      contents: await readFile(filePath, "utf8"),
      size: (await stat(filePath)).size
    })));
    const sdkChunks = chunks.filter(({ contents }) =>
      contents.includes("client-import-ok") || contents.includes("StealthBridge API returned HTTP")
    );
    assert.ok(
      sdkChunks.some(({ contents }) => contents.includes("client-import-ok")),
      "built client chunks must contain the Client Component SDK marker"
    );
    assert.ok(
      sdkChunks.some(({ contents }) => contents.includes("StealthBridge API returned HTTP")),
      "built client chunks must include the SDK runtime imported through the package entry"
    );

    const combined = sdkChunks.map(({ contents }) => contents).join("\n");
    const combinedBytes = sdkChunks.reduce((total, { size }) => total + size, 0);
    assert.doesNotMatch(
      combined,
      /(?:node:(?:fs|crypto|path|child_process|worker_threads|net|tls)|(?:require|import)\(["'](?:fs|crypto|path|child_process|worker_threads|net|tls)["']\))/
    );
    assert.doesNotMatch(combined, secretMaterialPattern);
    assert.ok(
      combinedBytes <= budgets.nextClientSdkChunksBytes,
      `${combinedBytes} exceeds ${budgets.nextClientSdkChunksBytes}`
    );
    context.diagnostic(
      `Next.js SDK client chunks: ${sdkChunks.length} file(s), ${combinedBytes} B combined`
    );
  });

  test("SDK package metadata enforces valid SemVer and matches exported SDK_VERSION", async () => {
    const packageJson = JSON.parse(await readFile(path.join(root, "package.json"), "utf8"));
    const sdk = await import(path.join(root, "dist", "index.js"));
    assert.equal(sdk.SDK_VERSION, packageJson.version);
    assert.equal(packed.version, packageJson.version);
    const semverPattern = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$/;
    assert.match(packageJson.version, semverPattern, "package.json version must be valid SemVer");
  });

  test("packages and verifies a release candidate tagged revision for Node and Next.js fixtures", async (context) => {
    const rcWorkspace = await mkdtemp(path.join(tmpdir(), "stealthbridge-rc-check-"));
    try {
      const rcVersion = `${packed.version}-rc.1`;
      const rcPkgDir = path.join(rcWorkspace, "pkg");
      await cp(root, rcPkgDir, {
        recursive: true,
        filter: (src) => !src.includes("node_modules") && !src.includes(".git") && !src.includes("artifacts")
      });
      const rcPkgJsonPath = path.join(rcPkgDir, "package.json");
      const rcPkgJson = JSON.parse(await readFile(rcPkgJsonPath, "utf8"));
      rcPkgJson.version = rcVersion;
      await writeFile(rcPkgJsonPath, JSON.stringify(rcPkgJson, null, 2));

      const rcPackOutput = run("npm", ["pack", "--json", "--ignore-scripts", "--pack-destination", rcWorkspace], rcPkgDir);
      const [rcPacked] = JSON.parse(rcPackOutput);
      assert.equal(rcPacked.version, rcVersion);
      const rcTarball = path.join(rcWorkspace, rcPacked.filename);

      // Verify release candidate installs in Node.js ESM fixture
      const rcNodeConsumer = path.join(rcWorkspace, "node-esm");
      await cp(path.join(fixtures, "node-esm"), rcNodeConsumer, { recursive: true });
      run("npm", [
        "install",
        "--offline",
        "--ignore-scripts",
        "--no-audit",
        "--no-fund",
        "--no-package-lock",
        "--no-save",
        rcTarball
      ], rcNodeConsumer);
      const nodeOutput = run(process.execPath, ["index.mjs"], rcNodeConsumer);
      assert.match(nodeOutput, /all read-only methods/);

      // Verify release candidate installs in Next.js fixture
      const rcNextConsumer = path.join(rcWorkspace, "next-app");
      await cp(path.join(fixtures, "next-app"), rcNextConsumer, { recursive: true });
      const vendor = path.join(rcNextConsumer, "vendor");
      await mkdir(vendor, { recursive: true });
      await cp(rcTarball, path.join(vendor, "stealthbridge-sdk.tgz"));
      const lockPath = path.join(rcNextConsumer, "package-lock.json");
      const lock = JSON.parse(await readFile(lockPath, "utf8"));
      if (lock.packages && lock.packages["node_modules/@stealthbridge/sdk"]) {
        lock.packages["node_modules/@stealthbridge/sdk"].integrity = rcPacked.integrity;
        lock.packages["node_modules/@stealthbridge/sdk"].version = rcVersion;
      }
      if (lock.dependencies && lock.dependencies["@stealthbridge/sdk"]) {
        lock.dependencies["@stealthbridge/sdk"].integrity = rcPacked.integrity;
        lock.dependencies["@stealthbridge/sdk"].version = rcVersion;
      }
      await writeFile(lockPath, JSON.stringify(lock, null, 2));
      run("npm", ["ci", "--no-audit", "--no-fund"], rcNextConsumer);
      const resolution = run(process.execPath, ["verify-install.mjs"], rcNextConsumer);
      assert.match(resolution, /Next\.js fixture resolved packed SDK entry/);

      context.diagnostic(`Release candidate ${rcVersion} verified in Node.js and Next.js consumers`);
    } finally {
      await rm(rcWorkspace, { recursive: true, force: true });
    }
  });
});
