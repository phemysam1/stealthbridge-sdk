# Contributing to StealthBridge SDK

Thank you for helping build the TypeScript integration layer for StealthBridge, an open-source Stellar platform for private cross-border payments used by individuals, businesses and fintechs.

Read these documents before changing public exports or protocol behavior:

- [README](README.md) — install, capabilities, public methods and security rules;
- [Architecture](ARCHITECTURE.md) — package modules and browser/server boundaries;
- [Privacy model](PRIVACY-MODEL.md) — what the pool hides and what remains public;
- [Roadmap](ROADMAP.md) — SDK delivery sequence;
- [Backend OpenAPI specification](specs/backend-openapi.v0.3.yaml) — source for generated API wire types;
- [Contracts privacy lock](https://github.com/stealthbridge-labs/stealthbridge-contracts/blob/main/integrations/privacy-dependency-lock.v2.json) — source for pinned contract and privacy capabilities.

## Requirements and local setup

Use Node.js 22 or newer and npm.

```bash
git clone https://github.com/stealthbridge-labs/stealthbridge-sdk
cd stealthbridge-sdk
npm ci --ignore-scripts
npm run verify
```

When working on privacy-lock compatibility, check the local contracts repository where available:

```bash
PRIVACY_LOCK_FILE=../stealthbridge-contracts/integrations/privacy-dependency-lock.v2.json \
  node scripts/check-privacy-lock.mjs
```

## Required checks

Run the package's full verification suite:

```bash
npm run check:version
npm run check:api-types
npm run typecheck
npm test
npm run test:package
```

`npm run verify` is the aggregate check. Add or update tests for exported behavior, browser-safe package consumers, TypeScript declarations and the packed npm tarball. Do not rely only on tests running against the repository's source tree.

## SDK architecture rules

- Keep wallet support behind the shared signer interface. Detect capabilities such as SEP-53 `signMessage`; never assume every wallet supports them.
- Keep shielded spending/viewing keys, notes, witnesses and proof material on the user's device. Do not log them or send them to backend APIs.
- Use the pinned upstream SPP client for shielded-pool cryptography and payment operations. Do not reimplement circuits, proof verification, wallet cryptography or note formats in this SDK.
- Treat smart-account/passkey authorization as account access and transaction authorization, not as on-chain payment confidentiality.
- Keep browser entry points free of server-only credentials, HMAC secrets, privileged mutation helpers and Node-only dependencies unless deliberately isolated behind a server export.
- Validate API responses at runtime; TypeScript types do not validate untrusted JSON.
- Keep the privacy lock as the source of network-specific capability. Never add an override that bypasses Mainnet refusal.
- Never silently fall back from a private payment to a public Stellar payment.
- `sent`, `confirmed` and `settled` must be grounded in the appropriate chain or verified partner evidence, not a local method return alone.

## API and cross-repository compatibility

- Backend OpenAPI defines the wire contract; use the generator/check script rather than hand-editing generated files.
- Contract identifiers, WASM hashes, upstream commits and rail gates come from the contracts repository's privacy lock.
- Coordinate public model or error changes with backend routes and frontend consumers. Add cross-repository compatibility tests where the wire boundary changes.
- Keep error codes stable and append new variants rather than repurposing existing ones.
- Document cancellation, timeouts, pagination, retryability and unsupported operations. Never retry a non-idempotent operation without an idempotency guarantee.
- Keep fiat payout status distinct from Stellar transaction status.

## Dependencies, versioning and releases

- Pin or integrity-check runtime dependencies used for cryptographic or privacy-sensitive operations. Explain and review every dependency change.
- Preserve all upstream license and NOTICE files, including nested circuit/tooling notices.
- Use semantic versioning and document breaking API changes. Versions and the changelog come from Changesets (below).

## Versions and releases

- **Every user-facing change adds a changeset** (`npx changeset`): it states the bump and what changed for users. `CHANGELOG.md` is generated from changesets; never edit the version or the changelog's release headings by hand.
- **Before 1.0, semver as npm does it:** `0.MINOR` for new features or breaking changes, `0.x.PATCH` for fixes. `1.0.0` only when the API is stable and mainnet is enabled.
- **`latest` = stable releases only.** Each stable release is approved by the owner.
- **Prereleases** (`0.N.0-beta.M` on the `beta` dist-tag) only when an unreleased build must be tested outside this repo. Not one per change. The old `next` channel (`0.4.0-next.N`) is retired.
- **The app depends on a stable range** (e.g. `^0.4.0`) and never on a prerelease in its `main`; during development it links a local SDK build.
- **To release:** `npm run version-packages` (applies the changesets to `package.json`, `CHANGELOG.md` and `SDK_VERSION`), run `npm run verify`, commit, then push the tag `sdk-v<version>`. The release workflow publishes with provenance to the channel the version implies and refuses anything else. Never publish from a local machine.
- `0.0.0-stage` and `0.3.0` are pre-reset and deprecated on npm.
- Do not publish credentials, private data, wallet seeds, test keys or customer payment information in the package or release artifacts.

## Security and release discipline

Report vulnerabilities privately through [SECURITY.md](SECURITY.md), not a public issue with exploit details. Use disposable test identities and test assets for local/Testnet integration work.

External contributors should work in a fork or topic branch and submit a focused pull request for maintainer review; do not push directly to the organization's `main`. Maintainers review exported API compatibility, privacy/security impact, tests, release notes and package contents before merging or publishing. Never force-push or rewrite shared history.

Use Conventional Commits where practical (`feat(sdk):`, `fix(sdk):`, `security(sdk):`, `docs(sdk):`).

## Licensing

StealthBridge is licensed under the **Apache License, Version 2.0**. The repository root `LICENSE` contains the complete Apache-2.0 text. New contributions to this repository are submitted under Apache-2.0. Preserve copyright notices and all third-party `LICENSE` and `NOTICE` files; this project license change does not alter the licenses of upstream dependencies.
