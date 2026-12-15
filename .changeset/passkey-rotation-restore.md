---
"@stealthbridge/sdk": patch
---

Passkey accounts: accept a rotated passkey, restore after a rotation, restore a key backup.

**Added**

- Passkey accounts after a guardian rotation (`@stealthbridge/sdk/passkey`). The record names the account (address, guardian) apart from its current passkey: `PasskeyAccountRecord.rotated` (optional) marks a passkey the guardian put in place of the first one, whose credential no longer derives the address. `replacePasskey(record | { account }, { guardian, rpc, backup? })` creates the new passkey, has the guardian rotate it on-chain, reads it back and stores the updated record; it works from the account address alone on a new device after a lost passkey (with the backup file). `rotatePasskey` takes an optional `record` to update; `acceptRotatedPasskey` does that step alone.
- `restorePasskeyAccount` takes `account`, `guardian` and `backup`: a replacement passkey's user handle names the account, so it restores on a new device; `account` covers older replacement passkeys; `guardian` makes sure the account is the signed-in recovery wallet's. `restorePasskeyBackup(record, { file, passphrase })` restores a `backupPasskeyKeys` file into a passkey account on a device whose passkey can't recreate the shielded keys (no PRF there, or a replaced passkey). Same keys, so the same notes are found.
- `ACCOUNT_NOT_FOUND` (appended code): no account found for this passkey; give the address. `parsePasskeyUserHandle`, `PASSKEY_TESTNET_RPC_URL`.

**Changed**

- `PasskeyAccount.signAuthEntry` reads the account from Stellar before the passkey prompt: it refuses with `ACCOUNT_MISMATCH` unless this passkey is the account's current signer, and takes the context rule ids from the account's `profile()`. It uses the `rpc` given to `openPasskeyAccount` or to the call (the private client passes its own), else `PASSKEY_TESTNET_RPC_URL`. `readAccountProfile` also returns the rule ids; its `source` is optional.
- After a rotation the shielded keys stay the ones the notes belong to and become device-held (`keySource: "passkey-device-seed"`): a replacement passkey's PRF never recreates them, so keep the backup file. Shielded keys still come only from the first passkey's PRF output, the device seed or the backup file, never from on-chain data.
- `createPasskeyAccount` adds the account to `listPasskeyAccounts` straight away.
