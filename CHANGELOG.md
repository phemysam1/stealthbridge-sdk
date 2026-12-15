# Changelog

Notable user-visible SDK changes are recorded here. Versions follow [Semantic Versioning](https://semver.org/) once release publication is authorized.

## 0.4.0-next.8 (prerelease, npm `next`)

### Added

- `@stealthbridge/sdk/passkey`: the personal passkey account (`personal-passkey-v1`, OpenZeppelin stellar-accounts v0.8.0) on Testnet. `createPasskeyAccount` (WebAuthn P-256, user verification required, PRF at create or the first assertion; returns `keySource` `passkey-prf` or `passkey-device-seed` and `backupRequired`), `backupPasskeyKeys`, `deployPasskeyAccount` (guardian-authorised, relay-paid, read back on-chain), `openPasskeyAccount`, `restorePasskeyAccount`, `signPasskeyAuthEntry`, `signAccountAuthEntry`, `buildPasskeyRotation` / `rotatePasskey`, `accountRelay`, `PERSONAL_PASSKEY_TESTNET` (the contracts manifest, including the RP ID).
- `connectPasskey(account)` and `accountRelayUrl` in `createPrivateClient`: a passkey account as the pool sender for `shield` (passkey-signed, relay-paid) with shielded keys from the PRF (or device) seed. Sends and withdrawals from it always use the hidden-sender relay. `balances().public` reads the account's token balances.
- `ShieldedKeySource` values `passkey-prf` and `passkey-device-seed`; error codes `PASSKEY_UNAVAILABLE`, `PASSKEY_REJECTED`, `BACKUP_REQUIRED`, `ACCOUNT_MISMATCH` (appended; existing codes unchanged).

### Fixed

- `validRelayResponse` accepts the relay's `kind: "pool"` (a sponsored pool deposit), which the backend already returned.

## 0.4.0-next.7 (prerelease, npm `next`)

### Added

- `previousDeployment` in `createPrivateClient`, for when upstream redeploys the Testnet pools (e.g. for its next trusted-setup ceremony): the retired deployment's `deployment` and `pools` (same shapes as today's), optionally its own `circuitsBaseUrl`/`circuitLock`, `bootnodeUrl`, `loadUpstream` and `storageDirectory`. It runs its own upstream client with its own storage directory. With the same kdf domain the one key-derivation signature covers both deployments; with another domain a SEP-53 wallet signs a second message at connect. A previous deployment that can't open never fails `connect`.
- `storageDirectory` (upstream `Storage.open({ directory })`): the current and previous deployments must use different ones.
- `Balances.previous` (only with `previousDeployment`): the private balance per asset in the previous pools, or `unavailable` with a code. `private` still means the current deployment, so existing callers are unchanged.
- `moveToCurrentPool(asset, { onProgress, signal, hideSender })`: withdraws everything spendable in the previous pool (`maxSpend`) to the user's own account, waits for Stellar to confirm it, then deposits that amount into the current pool. Checks the current pool would accept the deposit before anything moves. Progress events carry `step: "withdraw" | "deposit"`. Returns a `MoveReceipt` whose rows say plainly what was public: both transactions, the amount and the account at both edges, and that this links the old and new pool positions. `hideSender` applies to the withdrawal only.
- `NO_PREVIOUS_DEPLOYMENT` and `MOVE_INCOMPLETE` (appended codes). `MoveIncompleteError` (a `PrivateError`) carries the confirmed withdrawal receipt and whether the deposit was `not-sent` (funds are in the public balance) or `unconfirmed` (check balances before retrying).

## 0.4.0-next.6 (prerelease, npm `next`)

### Added

- `rpcUrls` in `createPrivateClient`: fallback Stellar RPC endpoints behind `rpcUrl`. The SDK's reads fail over per request on network errors, HTTP 5xx and 429 and stick to the endpoint that answered; at connect the upstream client gets the first healthy endpoint. With fallbacks set, an endpoint whose `getNetwork` passphrase differs from `networkPassphrase` is never used. One URL behaves as before.

## 0.4.0-next.5 (prerelease, npm `next`)

### Added

- `HISTORY_MISMATCH` (appended `PrivateErrorCode`, existing codes unchanged). Upstream's client (stellar-private-payments #797, in the pinned 95f1e45) compares the history it synced from the RPC or a bootnode with each pool's and the key registry's on-chain `event_chain()`, and fails reads and spends when events were altered, added, reordered or withheld. Those failures carry no code upstream, so they used to surface as `NETWORK`. `sync()`, `balances()` and note scans now refuse with `HISTORY_MISMATCH` and show no unverified amount.

## 0.4.0-next.4 (prerelease, npm `next`)

### Added

- `hideSender` on `sendPrivately` and `withdraw`, with `relayUrl` in `createPrivateClient`: the operation runs as a leased StealthBridge relay channel account (upstream `signerAddress`), so the ledger shows the channel instead of the user. Notes stay the user's (`userAddress`). The relay signs only the pool transaction; idempotency keys are the transaction's SHA-256.
- `Receipt.senderHidden` and a receipt row naming the relay account; `hideSenderAvailable()`.
- `RELAY_UNAVAILABLE`, `RELAY_REFUSED`, `RELAY_RATE_LIMITED` (appended codes). A relay failure never falls back to sending from the user's address.

## 0.4.0-next.3 (prerelease, npm `next`)

### Added

- `bootnodeUrl` in `createPrivateClient`: an upstream SPP bootnode for catching up past Stellar RPC's ~7-day event window. Upstream reads it only for ledgers the RPC no longer holds.
- `HISTORY_UNAVAILABLE` (new `PrivateErrorCode`, existing codes unchanged): at connect, when upstream's probe says the device needs older history and no bootnode is configured; and when upstream reports `RPC_SYNC_GAP` during an operation. Before, such a device failed mid-payment with a `NETWORK` timeout.

## 0.4.0-next.2 (prerelease, npm `next`)

### Changed

- The npm page is kept accurate: README links and the logo are absolute so they render on npmjs.com, the version table names each dist-tag, and package description and keywords describe private USDC and EURC payments. `tests/npm-metadata.test.mjs` fails the build when the README, CHANGELOG, licence or keywords drift from `package.json`.

## 0.4.0-next.1 (prerelease, npm `next`)

### Added

- `@stealthbridge/sdk/private`: private payments in the browser over the pinned Stellar Private Payments client (`stellar-private-payments@0.5.0`, optional peer dependency). `createPrivateClient` implements the agreed `PrivateClient`: `listWallets`, `connect`, `getShieldedAddress`, `register`, `shield`, `sendPrivately`, `sync`, `balances`, `withdraw`, `receipts`, `backupKeys`, `restoreKeys`, `forgetKeys`, `lastBackupAt`, plus `connectSigner` and `proverInfo`.
- Wallets through Stellar Wallets Kit 2.8.0 (optional peer dependency from JSR) behind one signer. Shielded keys come from the wallet's SEP-53 signature when it verifies against the account, otherwise from a device-held Ed25519 key sealed with a non-extractable WebCrypto key.
- Passphrase-encrypted key backup (PBKDF2-SHA256 600k, AES-256-GCM), restore on a new device, and wipe.
- `PrivateError` with stable `PrivateErrorCode`s, and progress events (`preparing`, `proving`, `awaiting-signature`, `submitting`, `awaiting-confirmation`, `confirmed`). A receipt exists only after the transaction reads back as SUCCESS.
- `UPSTREAM_PIN` and a test that fails the build when it, the peer dependency or the browser harness drift from the canonical privacy lock.
- `encodeAccountAddress` (G… StrKey from a 32-byte Ed25519 key).
- `PROVER_ISOLATION_HEADERS` (`Document-Isolation-Policy: isolate-and-credentialless`) and `proverEnvironment()`: threaded proving without COOP/COEP, which break popup wallets.
- Upstream worker timeouts: background sync pauses during an operation; one retry while nothing has been signed; a proving timeout is `PROOF_FAILED` instead of `POOL_REFUSED`, and a wallet rejection reported as a failed result is `WALLET_REJECTED`.
- Each Stellar Wallets Kit module loads on its own; a wallet that fails to load is dropped instead of failing `listWallets()`.
- Same-account key vectors from upstream's CLI (Testnet), checked in the browser harness.
- USDC: `TESTNET_POOLS` and `withStealthBridgePools(deployments)` add StealthBridge's Testnet USDC pool (`CAUNYGM7…`) to upstream's manifest; `PERSONAL_SHIELDED_POOL.stealthbridgePools` pins it, and the lock check covers `stealthbridgePools`.

### Changed

- The Personal rail pins the redeployed Testnet pools of upstream `95f1e45` (cli-v0.5.0, ceremony keys).
- `validFeatureReadiness` ignores feature keys it does not know; known keys stay required and strictly checked.

## 0.4.0-next.0 (unreleased)

Not published; the owner publishes prereleases under the `next` dist-tag. Breaking: the SDK now serves the confidential payment flow only (workspace CLAUDE.md, 2026-11-30 reset).

### Changed

- `assertRailEnabled(rail, network)` takes the network. The Personal shielded-pool rail is allowed on Testnet and refused on mainnet; the Business rail is refused on both (not built). `railEnabled` reports the same without throwing. `PERSONAL_SHIELDED_POOL.release` / `BUSINESS_CONFIDENTIAL_TOKEN.release` replace `verdict`.
- The shielded-transfer disclosure model marks the sender public: in Phase 1 the connected wallet submits the pool transaction.
- `validFeatureReadiness` reads schema 2: `account_beneficiaries`, `relay`, `private_payments` (`"testnet"` or `"unavailable"`).
- Readiness accepts `database: "schema-behind"` (always degraded).
- `strkeyPayload` and `isContractAddress` moved to the StrKey helpers.

### Removed

Custom smart accounts and public payments (`smart-accounts`, `smart-account-payments`, `smart-account-kit`, `payment-requests`, `TESTNET_CONTRACTS`), corridors and batch planning, settlement and settlement lifecycle, platform fees and catalogues, governance, observer, contract-observation and upgrade readers, encrypted drafts, payment instructions, private review commitments, the v1 privacy-rail evaluator, `preparePrivateTransfer`, and the client methods `capabilities`, `corridors*`, `corridor*`, `contracts`, `governance*`, `observer*`, `smartAccountKit`, `contractObservation`, `platformModules`.

## 0.3.0 (2026-11-24)

First release intended for public npm publication.

### Added

- `validDeployRequest`, `validDeploymentDirectory`, `validSmartAccountLabel`: canonical contracts for
  `/v1/account/smart-accounts/deployments` (relayed passkey smart-account creation on Stellar Testnet). A deployment
  is only valid as `deployed` when it carries the ledger in which the backend observed it.
- `p256PointFromSpki`, `base64url`: extract the uncompressed P-256 public key from a WebAuthn `getPublicKey()` SPKI
  with a strict prefix check (non-P-256 keys are rejected).
- `TESTNET_CONTRACTS`, `TESTNET_NETWORK_PASSPHRASE`: verified 2026-11-24 Testnet contract ids (smart-account factory,
  governance gate, settlement adapter, registries, fee vault, paused privacy verifier).
- `SettlementLifecycleError` explains HTTP 422 (chain evidence did not match the settlement intent).
- npm metadata (`repository`, `homepage`, `bugs`, `keywords`), `publishConfig` with provenance, and a tag-driven
  release workflow.

- **Passkey payments:** `validPreparedPayment`, `validPaymentDirectory` and `verifyPreparedPayment`. The last one
  rebuilds the exact Soroban authorization invocation (`asset.transfer(account, destination, amount)`) from the
  customer's own inputs, checks the network id and expiry against the server-provided preimage, and recomputes the
  WebAuthn challenge, so a wallet never signs a payment the customer did not review. Byte parity with the Rust backend
  is enforced by a shared fixture.
- `sacContractId`, `strkeyPayload`, `base64urlBytes`: dependency-free helpers (WebCrypto only).

### Changed

- The package is no longer `private`.

## Unreleased (pre-0.3.0 history)

### Added

- Tarball integrity, Node.js 22 ESM, TypeScript declaration, browser bundle safety, and tree-shaking checks using isolated consumers.
- A pinned Next.js 16.4 App Router production-build fixture covering SDK imports from Server and Client Components.
- Documented root exports, runtime compatibility, consumer errors, size budgets, and the release workflow.

### Changed

- Declared the ESM `import` export condition and side-effect-free package modules for bundlers.

No npm publication or production-readiness claim is associated with these changes.
