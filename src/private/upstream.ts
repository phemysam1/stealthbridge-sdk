/**
 * The part of the upstream browser client (`stellar-private-payments`, pinned
 * 0.5.0, an optional peer dependency) the private module calls. Declared here
 * so the SDK builds without the 130 MB package; the shapes mirror its
 * `js/types/api-types.d.ts` and wasm-bindgen declarations at that version.
 */

export interface UpstreamSigner {
  signMessage(message: string, opts?: unknown): Promise<string | { signedMessage: string }>;
  signTransaction(xdr: string, opts?: unknown): Promise<string | { signedTxXdr: string }>;
  signAuthEntry(xdr: string, opts?: unknown): Promise<string | { signedAuthEntry: string }>;
  getPublicKey?(): Promise<string>;
}

export interface UpstreamExecuteResult { readonly status: string; readonly hashes: string[]; readonly message?: string | undefined; readonly code?: number | undefined }
export interface UpstreamNote { readonly id: string; readonly amount: bigint; readonly spent: boolean; readonly createdAtLedger: number; readonly poolContractId: string }
export interface UpstreamPublicKeys { readonly notePublicKey: string; readonly encryptionPublicKey: string }

export interface UpstreamPool {
  balance(): Promise<bigint>;
  deposit(amount: bigint): Promise<UpstreamExecuteResult>;
  transfer(recipient: string, amount: bigint): Promise<UpstreamExecuteResult>;
  transferToKeys(noteKeyHex: string, encryptionKeyHex: string, amount: bigint): Promise<UpstreamExecuteResult>;
  withdraw(amount: bigint, recipient?: string | null): Promise<UpstreamExecuteResult>;
  notes(): Promise<UpstreamNote[]>;
  /** Most one spend can send after the pool fee on every step (0.5.0). */
  maxSpend?(): Promise<bigint>;
  /** Refuses a deposit the pool would refuse, without building it (0.5.0). */
  checkDeposit?(amount: bigint): Promise<void>;
  tokenDecimals(): Promise<number>;
  free(): void;
}

export interface UpstreamAccount {
  derivePrivacyKeys(): Promise<UpstreamPublicKeys>;
  privacyKeys(): Promise<UpstreamPublicKeys>;
  isRegistered(): Promise<boolean>;
  registerPublicKeys(): Promise<string>;
  pool(options: { poolContract: string }): Promise<UpstreamPool>;
  pendingBalance?(): Promise<bigint>;
  userNotes(limit: number): Promise<UpstreamNote[]>;
  free(): void;
}

export interface UpstreamClient {
  sync(): Promise<void>;
  backgroundSync(): Promise<void>;
  stopBackgroundSync(): void;
  prepareProvers(): Promise<void>;
  proverInfo(): { mode: "serial" | "threaded" | "custom"; threads: number | null };
  account(options: { networkPassphrase: string; userAddress?: string; signerAddress?: string }, signer: UpstreamSigner): Promise<UpstreamAccount>;
  recipientLookup(address: string): Promise<{ readonly entry?: unknown; readonly registryFullySynced: boolean; readonly networkTipLedger: number }>;
  dispose(): void;
}

export interface UpstreamStorage { close(): Promise<void> }

export interface UpstreamModule {
  default: (input?: unknown) => Promise<unknown>;
  Storage: { open(o: { keyProvider: (id: string, purpose: "create" | "open") => Uint8Array | Promise<Uint8Array>; createNew?: boolean; workerUrl?: string; directory?: string }): Promise<UpstreamStorage> };
  Client: { new: (o: Record<string, unknown>) => Promise<UpstreamClient> };
  /** Whether the RPC's event window misses history this storage still needs (upstream probe). */
  bootnodeRequired?: (rpcUrl: string, storage: UpstreamStorage, options: { contractConfig: unknown }) => Promise<boolean>;
  TX_PROGRESS_EVENT: string;
}

/**
 * The upstream browser client this SDK is built and tested against. Must
 * equal `rails.personal-shielded-pool.upstream.npmClient` in
 * stealthbridge-contracts/integrations/privacy-dependency-lock.v2.json;
 * tests/upstream-pin.test.mjs fails the build on drift.
 */
export const UPSTREAM_PIN = Object.freeze({
  package: "stellar-private-payments",
  version: "0.5.0",
  integrity: "sha512-IZIm51UCqW4VexwCXhdjziMuOKLGg4s4oiO3TiUpg4+q0emZil6p9BorfdcO2/c4UQzE8qzbe0tPcimE5e6n3Q==",
  /** Source commit named by the package's npm SLSA provenance (also cli-v0.5.0 / circuits-v0.8). */
  commit: "95f1e4590b3ef0bec5d836d2f51d2b47b42e290e",
  cliTag: "cli-v0.5.0",
});

export const UPSTREAM_VERSION = UPSTREAM_PIN.version;

export async function loadUpstream(): Promise<UpstreamModule> {
  return (await import("stellar-private-payments")) as unknown as UpstreamModule;
}
