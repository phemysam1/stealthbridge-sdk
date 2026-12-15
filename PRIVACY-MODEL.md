# Privacy model (SDK)

The canonical model is in the contracts repository: [PRIVACY-MODEL.md](https://github.com/stealthbridge-labs/stealthbridge-contracts/blob/main/PRIVACY-MODEL.md). The SDK carries the same facts as data, `disclosureFor(rail, operation)`, so apps render receipts and copy from one source.

SDK rules:

- Shielded keys, notes, witnesses and proofs are created and kept on the device. No SDK call sends them to a server.
- `assertRailEnabled` takes the network. Mainnet is refused until the canonical lock records GO; there is no override.
- A private send never falls back to a public payment.
- Status ("sent", "confirmed") comes from observed chain state (`client.transaction`), never from a client assertion.

## Integrity of the proving code

The upstream client (stellar-private-payments 0.5.0: about 13 MB of JavaScript, WebAssembly and workers, plus circuits) sees every witness: amounts, notes and spending keys. If a served file were swapped (a compromised host or CDN, a bad deploy, a dependency swap), a malicious prover could leak them. Upstream checks circuit files against `circuits.json`, but `circuits.json`, the client and its workers came from the same origin.

**What the SDK verifies** (with `upstreamBaseUrl`, `src/private/verified-upstream.ts`):

- The manifest `UPSTREAM_ARTIFACTS` (`src/private/upstream-artifacts.ts`) holds the sha256 and size of every loadable file of the pinned package: `js/index.js`, the wasm-bindgen glue and its WebAssembly, the storage, serial prover and threaded prover workers with their WebAssembly, the wasm-bindgen-rayon helper, `circuits.json` and every circuit graph, r1cs and proving key. `scripts/upstream-artifacts.mjs` generates it from the npm tarball after checking the tarball against the sha512 integrity in the privacy lock; `tests/upstream-artifacts.test.mjs` fails if it drifts from the lock (npm integrity, the `circuits.json` git blob and commit, the circuit artifact hashes).
- The entry module, glue, WebAssembly and worker code are fetched by the SDK, hashed with WebCrypto and compared with the manifest before anything runs. The SDK links them through Blob URLs of the verified bytes (it rewrites the four relative specifiers in `js/index.js`, each must appear exactly as at 0.5.0), passes the verified WebAssembly bytes to `init`, and starts every worker from a bootstrap that imports verified code. No upstream code is loaded from the server by URL.
- Circuits: upstream's prover worker fetches them itself. The worker bootstrap wraps the worker's `fetch`, so every response under the circuits URL is hashed and compared with the manifest before upstream reads it. The circuit lock handed to upstream is the pinned `circuits.json`; a different `circuitLock` is refused.
- Any mismatch is `ARTIFACT_MISMATCH`. Code and WebAssembly are checked before the wallet is asked for anything. A circuit file is refused when the prover loads it at connect, before any shielded key is derived, any proof is built or any transaction is signed or sent.
- Verified code is cached in Cache Storage (`stealthbridge-verified-artifacts-v1`) under its sha256 and re-hashed on every read; a cached entry that doesn't match is dropped. Upstream caches circuit files itself (`stellar-circuits-v1`) and re-checks them against the pinned lock on every load.

**What is not verified:**

- `circuitsBaseUrl`, `circuitLock` and `loadUpstream` without `upstreamBaseUrl`: the caller loads upstream and the SDK checks nothing.
- Upstream's decompressed proving keys in Cache Storage are checked by upstream when loaded, not by the SDK.
- Stellar Wallets Kit and wallet code, which never see witnesses.

**Residual trust:** the app's origin still serves the SDK itself (inside the app's bundle) and the Content-Security-Policy header. A compromised origin or deploy could serve an SDK without these checks, so this protects against swapped static files, a CDN or cache serving other bytes for the upstream client, and a dependency swap after the pin, but not against a compromised app build. Closing that needs the code to be checked by something the origin doesn't serve: a signed, reproducible release the browser checks before running it (for example a browser extension or an installed app that pins the release hash), or Web Package / isolated web app signing as browsers support it. Not built.

## History request metadata

The SDK gives the upstream client the public deployment, RPC and optional history service configuration, not the user's wallet or note IDs as history filters. `backgroundSync()` and `sync()` are called without user-specific filter arguments. The SDK's follow-up `getLatestLedger` request has empty parameters. Note matching and receipt generation use local storage and the account's local note scan.

`tests/private-history.test.mjs` compares the SDK boundary and its direct RPC request for two fresh wallets with different local notes. This does **not** prove that every request emitted inside the pinned upstream WASM is identical: an upstream network trace, devices with different sync cursors, IP/timing metadata, and provider retention still require independent review. Do not interpret this test as a guarantee that history requests cannot be correlated.
