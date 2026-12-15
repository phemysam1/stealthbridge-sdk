# Passkey PRF support (for the personal passkey account)

Status: research note for Roadmap E1 (sdk#43), written 2026-12-14. Built in `@stealthbridge/sdk/passkey` from 0.4.0-next.8 (PRF salt label `stealthbridge/passkey-prf/v1/spp-shielded-keys`, HKDF-SHA256 to the seed); the real-device pass below is still to do.

## Why PRF matters here

A passkey account (`personal-passkey-v1`, contracts repo `accounts/`) is a contract address (C…). Stellar Private Payments derives shielded keys from a SEP-53 `signMessage` signature by a G key, which a C account cannot produce. The plan:

1. At account creation, ask the passkey for a WebAuthn **PRF** output (the `prf` extension, CTAP `hmac-secret` underneath) with a fixed StealthBridge salt.
2. Use the 32-byte output as a local seed and derive an Ed25519 key from it. This key is **never funded and never signs a transaction**. It only answers the SEP-53 `signMessage` that the upstream client uses to derive shielded keys, exactly as the SDK's device key does today (`src/private/device-key.ts`, `deviceSigner` in `src/private/client.ts`).
3. The passkey account (not this key) authorises pool deposits on-chain.

The same passkey and salt give the same PRF output on every device the passkey syncs to. So the same shielded keys appear on a new phone without a backup file. That only holds while the passkey exists: lose the passkey and you lose the PRF seed.

## Support by browser and authenticator

PRF only works when the browser, the OS and the authenticator (or password manager) all support it. Never assume support. Request PRF at `create()`. Then read `getClientExtensionResults().prf.enabled` (or `prf.results`). Some combinations only answer at `get()`, so be ready to run one `get()` immediately after creation.

| Platform / browser | Platform passkey | Security key (hmac-secret) | Phone via QR (hybrid) |
| --- | --- | --- | --- |
| Chrome / Edge, Windows 11 | Windows Hello: yes from **Chrome/Edge 147** on Windows 11 24H2/25H2 with the **February 2026 update** (Windows Hello gained hmac-secret); no on older builds; field reports still mixed [1][6] | yes (Chrome 116+) [1][2] | yes [1] |
| Firefox, Windows 11 | Windows Hello: yes from **Firefox 148** (creation backported to 147), same Windows update [1] | yes [1] | yes [1] |
| Chrome, macOS 15+ | iCloud Keychain: yes (Chrome 132+) [1][2] | yes [1] | yes [1] |
| Firefox, macOS 15+ | iCloud Keychain: yes (139+) [1]; an open Firefox bug reports PRF not working on macOS in 142 [4] | yes [1] | yes [1] |
| Safari, macOS 15+ | iCloud Keychain: yes (Safari 18+) [1][3] | only from Safari/iOS **26.4**, with open WebKit bugs (raw hmac-secret returned on USB/NFC keys; null for YubiKey Bio-type keys) [1] | yes [1] |
| Safari (and every iOS browser, all WebKit), iOS/iPadOS 18+ | iCloud Keychain: yes [1][3] | from 26.4 [1] | yes from 18.4; 18.0–18.3 had data-loss bugs as the QR source [1][5] |
| Chrome / Edge / Samsung Internet, Android | Google Password Manager: yes, every GPM passkey supports PRF [1] | yes [1] | yes [1] |
| Firefox, Android | yes from 149 (March 2026); security keys and hybrid not measured [1] | partial [1] | partial [1] |

Third-party passkey managers (they replace the platform one when the user picks them) [1]:
- **1Password, Proton Pass, KeePassDX, Enpass, Keeper:** PRF at create and get.
- **Bitwarden:** partial (none on macOS Chrome, often none on iOS Safari).
- **Split support:** Samsung Pass (get only), Microsoft Password Manager (create only), KeePassXC (get always, create partly).
- **Dashlane, NordPass:** no PRF.

**Synced vs device-bound.**
- **Synced passkeys** (iCloud Keychain, Google Password Manager, 1Password and other managers) carry the PRF secret with the passkey. The same output appears on every device in that ecosystem. This is the case we design for.
- **Device-bound credentials** (a security key, or Windows Hello on a PC without a synced manager) give a stable output only on that authenticator. A second device needs a second passkey (a guardian rotation) and the backup below.
- **Across ecosystems** (iPhone passkey, Windows PC): the hybrid QR flow returns the phone passkey's PRF where hybrid PRF works (see table).

**Caveats** [1]:
- Capability flags are unreliable. Chrome has reported PRF as supported for managers that then returned no output. Check the actual output.
- Older CTAP 2.0/2.1 security keys may only give PRF if it was requested at creation.
- Our on-chain WebAuthn verifier requires user verification (UV flag). Always call with `userVerification: "required"`.

## Fallback where PRF is missing

The fallback is what the SDK already does for wallets without SEP-53 `signMessage`:
- generate a random device Ed25519 seed (`newDeviceSeed`);
- seal it with AES-256-GCM under a non-extractable WebCrypto key in IndexedDB (`src/private/keystore.ts`);
- **require a passphrase-protected backup file** before the first deposit (`src/private/backup.ts`, PBKDF2-SHA256 600k + AES-256-GCM).

The passkey still controls the account. Only the shielded-key seed is device-held.

Tell the user plainly and never fail silently:
- *With PRF:* "Your private balance follows your passkey."
- *Without PRF:* "This device keeps your private keys. Save the backup file, or you can't see your private balance on another device."

Recommended order at creation:
1. Request PRF at `create()`.
2. If there is no result, try one `get()` with PRF.
3. If there is still none, use the device seed with a backup.

Record which source was used (`prf` or `device-seed`) with the account (client-side only), so recovery knows which path applies.

## Recovery paths

| Lost | With PRF | Without PRF |
| --- | --- | --- |
| A device, passkey still synced | Sign in with the passkey on the new device: same PRF, same shielded keys, nothing else needed | Restore the backup file |
| The passkey itself | The guardian (the user's G wallet) calls `rotate_passkey` to a new passkey; the **old PRF seed is gone**, so shielded notes are only recoverable if the user also exported a backup of the seed | Guardian rotation plus the backup file |

Conclusion: offer the backup file in both cases. With PRF it is optional insurance against losing the passkey; without PRF it is required.

## RP ID and Related Origin Requests (owner decision D1)

- The relying-party ID is **`stealthbridge.vercel.app`**, kept in one value: `webauthn.rpId` in `stealthbridge-contracts/deployments/testnet/personal-passkey-account.v1.json`. The contracts tests and the `passkey-auth` tool read it from there. The SDK and app should read the same value; they should not hard-code their own.
- On-chain, the OpenZeppelin v0.8.0 WebAuthn verifier checks the challenge, the type and the UP/UV flags. It does **not** check the RP ID hash or the origin. The binding comes from the authenticator: a passkey only signs for its own RP ID. So a domain change does not break the account on-chain. It breaks **the browser's willingness to use the passkey** on the new domain, and **the PRF output**, which depends on the credential.

### Test plan: WebAuthn Related Origin Requests (`/.well-known/webauthn`)

ROR (WebAuthn Level 3) lets a page on another origin use passkeys whose RP ID is `stealthbridge.vercel.app`. The RP ID's origin serves a list of allowed origins. Run this plan before any custom domain goes live.

1. **Serve the file.** `https://stealthbridge.vercel.app/.well-known/webauthn` returns `{"origins": ["https://<new-domain>"]}` with `Content-Type: application/json` and HTTP 200, with no redirect. Check it with `curl -i`.
2. **Browser matrix.** Chrome/Edge 128+ supports ROR; Safari 18+ supports it; Firefox support is not confirmed and must be tested. Use one existing test passkey per ecosystem (iCloud Keychain, Google Password Manager, Windows Hello, a YubiKey).
3. **Assertion from the new origin.** On `https://<new-domain>`, call `navigator.credentials.get({ publicKey: { rpId: "stealthbridge.vercel.app", userVerification: "required", extensions: { prf: { eval: { first: SALT } } } } })`. Expect the same credential id as on the old domain.
4. **PRF is unchanged.** The PRF output from step 3 must equal the one from `stealthbridge.vercel.app` with the same salt. Then the derived Ed25519 key, and the shielded keys, are identical.
5. **On-chain.** Sign a pool deposit from the new origin and submit it on Testnet. `clientDataJSON.origin` is now the new domain; the verifier must accept it (it does not read origin). Record the tx hash.
6. **Negative checks.**
   - An origin missing from the list must be refused by the browser.
   - A malformed file must not break sign-in on `stealthbridge.vercel.app` itself.
7. **Fallback if any browser fails:** keep sign-in on `stealthbridge.vercel.app` for that browser, or have the user register a new passkey on the new domain. The guardian wallet then calls `rotate_passkey` (recovery path). Shielded keys move only through the backup file, because the new passkey's PRF differs.

## Sources (accessed 2026-12-14)

1. Corbado, "Passkeys & WebAuthn PRF for End-to-End Encryption (2026)", modified 2026-09-29, status as of 2026-08: https://www.corbado.com/blog/passkeys-prf-webauthn. This is a secondary source, and the main one for the per-version matrix.
2. Chromium, "Intent to Ship: WebAuthn PRF extension", blink-dev: https://groups.google.com/a/chromium.org/g/blink-dev/c/iTNOgLwD2bI
3. Apple, Safari 18.0 release notes (2024-09-16): "Added support for the WebAuthn PRF extension": https://developer.apple.com/documentation/safari-release-notes/safari-18-release-notes ; WebKit bug 259934 (hmac-secret for security keys): https://bugs.webkit.org/show_bug.cgi?id=259934
4. Mozilla Bugzilla 1935277 (PRF, fixed in 135), 1935278 (PRF on Windows, 135), 1985777 (PRF not functional on macOS, filed against 142): https://bugzilla.mozilla.org/show_bug.cgi?id=1935277 , https://bugzilla.mozilla.org/show_bug.cgi?id=1985777
5. Apple Developer Forums, "PRF Extension Not Supported in Safari's Cross-Device WebAuthn Flow": https://developer.apple.com/forums/thread/774112
6. Bitwarden community, "Encryption (PRF) via Windows Hello passkey?" (field reports after Chrome 147): https://community.bitwarden.com/t/encryption-prf-via-windows-hello-passkey/94236
7. Yubico, "A Developer's Guide to Deriving Keys with WebAuthn PRF": https://developers.yubico.com/WebAuthn/Concepts/PRF_Extension/Developers_Guide_to_PRF.html

**Not verified by us:** none of these combinations were tested on real devices in this session. Before the app makes passkeys the default, run the real-device pass (CLAUDE.md "test end to end with at least…").
