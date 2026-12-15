/**
 * Loads the pinned upstream browser client (stellar-private-payments 0.5.0)
 * so that every file it runs is checked against the SDK's pinned manifest
 * (upstream-artifacts.ts, generated from the integrity-checked npm tarball)
 * before upstream sees it.
 *
 * What upstream 0.5.0 loads, and where the SDK takes over (js/index.js and the
 * wasm-bindgen glue at 95f1e45):
 *
 * - `js/index.js` imports `../dist/stellar_private_payments_web.js` and
 *   `../dist/prover-threads.js`, and builds the storage and serial prover
 *   worker URLs from `import.meta.url`. The SDK fetches and verifies
 *   index.js and the glue, rewrites those four specifiers to Blob URLs of
 *   verified bytes (exact string replacements, each found exactly once or the
 *   load is refused), and imports the result from a Blob URL.
 * - The glue's `init()` fetches its WebAssembly next to itself; the SDK passes
 *   the verified bytes instead (`init({ module_or_path: bytes })`).
 * - Workers: the storage worker, the serial prover worker and the threaded
 *   prover worker (plus wasm-bindgen-rayon's helper) are each started from a
 *   small bootstrap the SDK writes: it imports the verified worker module from
 *   a Blob URL and initialises it with the verified WebAssembly, so the worker
 *   never loads code from the server.
 * - Circuits: upstream's prover worker fetches graph, r1cs and proving-key
 *   files from `circuitsBaseUrl` itself (sdk/web/src/circuits.rs). The
 *   bootstrap wraps the worker's `fetch` so every response under that base is
 *   hashed and compared with the manifest before upstream reads it; upstream
 *   then checks the same bytes against the circuit lock, which the SDK pins
 *   to the manifest's circuits.json. Upstream caches verified circuit files in
 *   Cache Storage (`stellar-circuits-v1`) and re-checks them against the lock
 *   on every load.
 *
 * A mismatch refuses with `ARTIFACT_MISMATCH` before the file is used.
 * Verified code and WebAssembly are kept in Cache Storage under their sha256
 * and re-hashed on every read (WebCrypto hashes ~13 MB in well under a
 * second), so a later visit downloads nothing and trusts nothing it stored.
 */
import { PrivateError } from "./errors.js";
import { UPSTREAM_ARTIFACTS, UPSTREAM_CIRCUITS_JSON, type ArtifactEntry } from "./upstream-artifacts.js";
import type { UpstreamModule } from "./upstream.js";

export type ArtifactManifest = Readonly<Record<string, ArtifactEntry>>;

/** Cache Storage name for verified upstream code, keyed by sha256 (content-addressed). */
export const ARTIFACT_CACHE = "stealthbridge-verified-artifacts-v1";

const INDEX = "js/index.js";
const GLUE = "dist/stellar_private_payments_web.js";
const GLUE_WASM = "dist/stellar_private_payments_web_bg.wasm";
const CIRCUITS_DIR = "dist/circuits/";
const RAYON_HELPER_SPECIFIER = "./snippets/wasm-bindgen-rayon-38edf6e439f6d70d/src/workerHelpers.no-bundler.js";

interface WorkerSpec { module: string; wasm: string; helper?: string }
const WORKERS = {
  storage: { module: "dist/workers/storage-worker-module.js", wasm: "dist/workers/storage-worker-module_bg.wasm" },
  prover: { module: "dist/workers/prover-worker-module.js", wasm: "dist/workers/prover-worker-module_bg.wasm" },
  threaded: {
    module: "dist/workers/prover-worker-threads-module.js", wasm: "dist/workers/prover-worker-threads-module_bg.wasm",
    helper: "dist/workers/snippets/wasm-bindgen-rayon-38edf6e439f6d70d/src/workerHelpers.no-bundler.js",
  },
} as const satisfies Record<string, WorkerSpec>;

/**
 * Fetch `url`, check its sha256 and size against `expected`, and return the
 * bytes. Self-contained (it is also copied into worker bootstraps as source):
 * no imports, no outer variables. Throws an Error with `code`
 * "ARTIFACT_MISMATCH" (bytes differ) or "NETWORK" (not fetched).
 */
export async function fetchVerifiedArtifact(
  url: string, name: string, expected: { sha256: string; size: number }, cacheName: string | null, doFetch: typeof fetch,
): Promise<Uint8Array> {
  const fail = (code: string, message: string) => Object.assign(new Error(`${code}: ${message}`), { code, artifact: name });
  const hex = async (b: Uint8Array) => Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", b as Uint8Array<ArrayBuffer>)))
    .map((x) => x.toString(16).padStart(2, "0")).join("");
  const ok = async (b: Uint8Array) => b.byteLength === expected.size && await hex(b) === expected.sha256;
  const key = `https://sha256.stealthbridge.invalid/${expected.sha256}`;
  const g = globalThis as { caches?: CacheStorage };
  let cache: Cache | null = null;
  if (cacheName && g.caches) { try { cache = await g.caches.open(cacheName); } catch { cache = null; } }
  if (cache) {
    try {
      const hit = await cache.match(key);
      if (hit) {
        const b = new Uint8Array(await hit.arrayBuffer());
        if (await ok(b)) return b;
        await cache.delete(key);
      }
    } catch { /* an unreadable cache entry is fetched again */ }
  }
  let last: Uint8Array | null = null;
  // A second try bypasses the HTTP cache: a stale copy of an older release
  // under the same path must not be mistaken for tampering.
  for (const mode of ["default", "reload"] as const) {
    let res: Response;
    try { res = await doFetch(url, { cache: mode, credentials: "same-origin" }); } catch (e) {
      throw fail("NETWORK", `${name} could not be fetched: ${String((e as Error)?.message ?? e)}`);
    }
    if (!res.ok) throw fail("NETWORK", `${name} could not be fetched (HTTP ${res.status})`);
    last = new Uint8Array(await res.arrayBuffer());
    if (await ok(last)) {
      if (cache) { try { await cache.put(key, new Response(last as Uint8Array<ArrayBuffer>)); } catch { /* caching is best effort */ } }
      return last;
    }
  }
  throw fail("ARTIFACT_MISMATCH", `${name} from ${url} is ${last ? `${last.byteLength} bytes, sha256 ${await hex(last)}` : "missing"}; the pinned release has ${expected.size} bytes, sha256 ${expected.sha256}`);
}

/**
 * Inside a worker: verify every fetch under one of `circuitsBases` against
 * `circuits` (file name → entry) before upstream reads the response.
 * Self-contained, copied into worker bootstraps as source.
 */
export function guardCircuitFetches(circuitsBases: string[], circuits: Record<string, { sha256: string; size: number }>,
  verify: typeof fetchVerifiedArtifact): void {
  const g = globalThis as unknown as { fetch: typeof fetch };
  const original = g.fetch.bind(globalThis);
  g.fetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    const base = circuitsBases.find((b) => url.startsWith(b));
    if (base === undefined) return original(input, init);
    const name = decodeURIComponent(url.slice(base.length).split(/[?#]/)[0] ?? "");
    const expected = circuits[name];
    if (!expected) throw Object.assign(new Error(`ARTIFACT_MISMATCH: ${name} is not a file of the pinned release`), { code: "ARTIFACT_MISMATCH", artifact: name });
    const bytes = await verify(url, `dist/circuits/${name}`, expected, null, original);
    return new Response(bytes as Uint8Array<ArrayBuffer>, { status: 200, headers: { "content-type": "application/octet-stream" } });
  };
}

export interface VerifiedUpstreamOptions {
  /** Absolute or page-relative URL where the package's `js/` and `dist/` folders are served (e.g. "/spp/"). */
  baseUrl: string;
  /** Test hook: the manifest to check against. Default: the pinned release's. */
  manifest?: ArtifactManifest;
  /** Test hook. Default: `globalThis.fetch`. */
  fetch?: typeof fetch;
  /** Test hook: import an ES module from a URL. Default: dynamic `import()`. */
  importModule?: (url: string) => Promise<unknown>;
  /** Test hook: make a URL for in-memory bytes. Default: `URL.createObjectURL(new Blob(...))`. */
  objectUrl?: (bytes: Uint8Array | string, type: string) => string;
  /**
   * Where upstream will fetch circuits (`circuitsBaseUrl` of each deployment);
   * every fetch under them is verified in the prover workers. Default: the
   * package's `dist/circuits/` under `baseUrl`.
   */
  circuitsBaseUrls?: string[];
  /** Load the threaded prover. Default: when the page can share memory (cross-origin isolated). */
  threads?: boolean;
  /** Cache Storage name for verified code; null disables. Default: ARTIFACT_CACHE. */
  cacheName?: string | null;
}

export interface VerifiedUpstream {
  /** The upstream module; `default()` initialises it with the verified WebAssembly. */
  module: UpstreamModule;
  /** Where upstream fetches circuits (every response verified in the worker). */
  circuitsBaseUrl: string;
  /** The pinned circuits.json. */
  circuitLock: Record<string, unknown>;
}

/** The pinned circuits.json as an object. */
export function pinnedCircuitLock(): Record<string, unknown> {
  return JSON.parse(UPSTREAM_CIRCUITS_JSON) as Record<string, unknown>;
}

/** Whether a caller-supplied circuit lock is the pinned one (same JSON value). */
export function isPinnedCircuitLock(lock: unknown): boolean {
  const canon = (v: unknown): unknown => Array.isArray(v) ? v.map(canon)
    : v && typeof v === "object" ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, canon((v as Record<string, unknown>)[k])])) : v;
  return JSON.stringify(canon(lock)) === JSON.stringify(canon(pinnedCircuitLock()));
}

function replaceOnce(src: string, find: string, by: string, times: number, file: string): string {
  const parts = src.split(find);
  if (parts.length - 1 !== times) {
    throw new PrivateError("ARTIFACT_MISMATCH", `${file} doesn't have the shape this SDK was built for (${JSON.stringify(find)} found ${parts.length - 1} times, expected ${times}).`);
  }
  return parts.join(by);
}

function asPrivate(e: unknown): PrivateError {
  if (e instanceof PrivateError) return e;
  const err = e as { code?: string; message?: string };
  if (err?.code === "ARTIFACT_MISMATCH") return new PrivateError("ARTIFACT_MISMATCH", `The private payments code this page received doesn't match the pinned release, so it wasn't run. Nothing was signed or sent. ${err.message ?? ""}`.trim(), { cause: e });
  return new PrivateError("NETWORK", `The private payments code couldn't be loaded: ${err?.message ?? String(e)}`, { cause: e });
}

/** A worker bootstrap module: verified module + WebAssembly from Blob URLs, circuit fetches guarded. */
function workerBootstrap(moduleUrl: string, wasmUrl: string, circuitsBases: string[], circuits: Record<string, ArtifactEntry>): string {
  return [
    `const fetchVerifiedArtifact = ${fetchVerifiedArtifact.toString()};`,
    `const guardCircuitFetches = ${guardCircuitFetches.toString()};`,
    `guardCircuitFetches(${JSON.stringify(circuitsBases)}, ${JSON.stringify(circuits)}, fetchVerifiedArtifact);`,
    `globalThis.__STELLAR_PRIVATE_PAYMENTS_CIRCUITS_BASE__ = ${JSON.stringify(circuitsBases[0])};`,
    `const { default: init } = await import(${JSON.stringify(moduleUrl)});`,
    `await init({ module_or_path: ${JSON.stringify(wasmUrl)} });`,
    // gloo-worker's module loader may import the worker's default export and call it.
    `export default async function () {}`,
  ].join("\n");
}

/**
 * Fetch, verify and load the pinned upstream client. Refuses with
 * `ARTIFACT_MISMATCH` (any file differs from the pinned release) or
 * `NETWORK` (a file couldn't be fetched); nothing of upstream runs before
 * every file it needs at this point is verified.
 */
export async function loadVerifiedUpstream(o: VerifiedUpstreamOptions): Promise<VerifiedUpstream> {
  const manifest = o.manifest ?? UPSTREAM_ARTIFACTS.files;
  const doFetch = o.fetch ?? globalThis.fetch.bind(globalThis);
  const cacheName = o.cacheName === undefined ? ARTIFACT_CACHE : o.cacheName;
  const here = (globalThis as { location?: { href: string } }).location?.href;
  let base: string;
  try { base = new URL(o.baseUrl.endsWith("/") ? o.baseUrl : `${o.baseUrl}/`, here).href; } catch {
    throw new PrivateError("INVALID_INPUT", `"${o.baseUrl}" is not a URL for the private payments client.`);
  }
  const objectUrl = o.objectUrl ?? ((bytes: Uint8Array | string, type: string) => URL.createObjectURL(new Blob([bytes as BlobPart], { type })));
  const importModule = o.importModule ?? ((url: string) => import(/* webpackIgnore: true */ /* @vite-ignore */ url));
  const g = globalThis as { crossOriginIsolated?: boolean; SharedArrayBuffer?: unknown };
  const threads = o.threads ?? (g.crossOriginIsolated === true && typeof g.SharedArrayBuffer === "function");

  const get = async (name: string): Promise<Uint8Array> => {
    const expected = manifest[name];
    if (!expected) throw new PrivateError("ARTIFACT_MISMATCH", `${name} is not a file of the pinned release.`);
    try { return await fetchVerifiedArtifact(base + name, name, expected, cacheName, doFetch); } catch (e) { throw asPrivate(e); }
  };
  const text = (b: Uint8Array) => new TextDecoder().decode(b);
  const JS = "text/javascript";
  const WASM = "application/wasm";

  const circuitsBases = (o.circuitsBaseUrls ?? [base + CIRCUITS_DIR]).map((u) => {
    try { return new URL(u, here).href; } catch { throw new PrivateError("INVALID_INPUT", `"${u}" is not a URL for the circuits.`); }
  });
  const circuits: Record<string, ArtifactEntry> = {};
  for (const [name, entry] of Object.entries(manifest)) {
    if (name.startsWith(CIRCUITS_DIR) && name !== `${CIRCUITS_DIR}circuits.json`) circuits[name.slice(CIRCUITS_DIR.length)] = entry;
  }

  const worker = async (spec: WorkerSpec): Promise<string> => {
    const [mod, wasm, helper] = await Promise.all([get(spec.module), get(spec.wasm), spec.helper ? get(spec.helper) : Promise.resolve(null)]);
    let src = text(mod);
    if (helper) src = replaceOnce(src, `'${RAYON_HELPER_SPECIFIER}'`, JSON.stringify(objectUrl(helper, JS)), 1, spec.module);
    return objectUrl(workerBootstrap(objectUrl(src, JS), objectUrl(wasm, WASM), circuitsBases, circuits), JS);
  };

  // Every file is fetched and verified before any of it runs.
  const [index, glue, glueWasm, storageWorker, proverWorker, threadedWorker] = await Promise.all([
    get(INDEX), get(GLUE), get(GLUE_WASM), worker(WORKERS.storage), worker(WORKERS.prover),
    threads ? worker(WORKERS.threaded) : Promise.resolve(null),
  ]);
  let src = text(index);
  // Two imports and one JSDoc type reference at 0.5.0.
  src = replaceOnce(src, "'../dist/stellar_private_payments_web.js'", JSON.stringify(objectUrl(glue, JS)), 3, INDEX);
  src = replaceOnce(src, "'../dist/prover-threads.js'",
    JSON.stringify(objectUrl(`export const threadedProverWorkerUrl = ${JSON.stringify(threadedWorker)};`, JS)), 1, INDEX);
  src = replaceOnce(src, "new URL('../dist/workers/storage-worker.js', import.meta.url).href", JSON.stringify(storageWorker), 1, INDEX);
  src = replaceOnce(src, "new URL('../dist/workers/prover-worker.js', import.meta.url).href", JSON.stringify(proverWorker), 1, INDEX);

  let loaded: UpstreamModule;
  try { loaded = await importModule(objectUrl(src, JS)) as UpstreamModule; } catch (e) {
    throw new PrivateError("NETWORK", `The private payments client couldn't start: ${String((e as Error)?.message ?? e)}`, { cause: e });
  }
  const init = loaded.default;
  const module: UpstreamModule = Object.assign(Object.create(null) as object, loaded, {
    default: () => init({ module_or_path: glueWasm }),
  });
  return { module, circuitsBaseUrl: circuitsBases[0]!, circuitLock: pinnedCircuitLock() };
}
