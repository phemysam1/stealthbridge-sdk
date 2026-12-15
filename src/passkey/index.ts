/**
 * `@stealthbridge/sdk/passkey`: the personal passkey account
 * (`personal-passkey-v1`, OpenZeppelin stellar-accounts v0.8.0) on Stellar
 * Testnet. Browser-safe: WebAuthn and Web Crypto only, no runtime dependency.
 *
 * The account's address is public and hides nothing by itself: deposits from
 * it are public. Privacy comes only from the shielded pool.
 */
export { PERSONAL_PASSKEY_TESTNET } from "./profile.js";
export type { PasskeyProfile, PasskeyPool } from "./profile.js";
export {
  createPasskeyAccount, openPasskeyAccount, restorePasskeyAccount, listPasskeyAccounts, backupPasskeyKeys,
  restorePasskeyBackup, replacePasskey, acceptRotatedPasskey, parsePasskeyUserHandle, PASSKEY_TESTNET_RPC_URL,
  passkeyAccountAddress, shieldedSeedFromPrf, constructorArgs, deploymentFunction, buildPasskeyDeployment, deployPasskeyAccount,
  accountRelay, stellarRpc, contractWasm, accountSequence, readAccountProfile, verifyPasskeyAccount, waitForTransaction,
  preparePasskeyDeposit, buildPasskeyRotation, rotatePasskey, assembleTransaction, simulate,
} from "./account.js";
export type {
  PasskeyAccount, PasskeyAccountRecord, PasskeyKeySource, CreatePasskeyAccountOptions, CreatedPasskeyAccount, OpenPasskeyAccountOptions,
  DeployPasskeyAccountOptions, PasskeyDeployment, PasskeyDepositPlan, PasskeyRotation, AccountRelay, Rpc,
  PasskeySignOptions, PasskeyBackupInput, RestorePasskeyAccountOptions, ReplacePasskeyOptions, OnChainRules,
} from "./account.js";
export {
  passkeyRuleIds, authDigest, authDigestPreimage, passkeyAuthPayload, signPasskeyAuthEntry, signAccountAuthEntry, newNonce, keyDataMatches,
} from "./auth.js";
export type { PasskeySigningKey, EntrySignOptions } from "./auth.js";
export { createPasskey, assertPasskey, credentialsApi, prfSalt, PRF_SALT_LABEL, derToLowS, rawToDer, p256FromSpki, p256FromAttestation, b64url, fromB64url } from "./webauthn.js";
export type { CredentialsApi, CreatedPasskey, Assertion } from "./webauthn.js";
export { encodeAuthEntry, decodeAuthEntry, encodeHostFunction, decodeHostFunction, encodeScVal, decodeScVal, authPreimage, readInvokeEnvelope } from "./xdr.js";
export type { ScVal, AuthEntry, Invocation, HostFunction, InvokeContract, CreateContractV2 } from "./xdr.js";
export { PrivateError, isPrivateError } from "../private/errors.js";
