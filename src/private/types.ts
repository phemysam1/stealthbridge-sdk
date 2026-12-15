/**
 * Public contract of `@stealthbridge/sdk/private`: private stablecoin payments
 * on Stellar through the Stellar Private Payments (SPP) shielded pool.
 *
 * Agreed first so the app can be built against it while the engine lands.
 * Testnet only. Shielded keys, notes, witnesses and proofs stay on the device.
 */

/**
 * Assets with a shielded pool. One SPP pool per asset. EURC and USDC are the
 * product; XLM exists for Testnet development (upstream's XLM pool and the
 * local quickstart deployment).
 */
export type PrivateAsset = "EURC" | "USDC" | "XLM";

/** Decimal string with up to 7 places, e.g. "12.5". Never a float. */
export type DecimalAmount = string;

export type StellarNetwork = "testnet";

/** Stellar Wallets Kit module ids (2.8.0). `varial` is the former Freighter. */
export type WalletId =
  | "varial" | "xbull" | "lobstr" | "albedo" | "rabet" | "hana" | "hot-wallet"
  | "klever" | "onekey" | "bitget" | "ledger" | "trezor" | "wallet_connect"
  | (string & {});

/** One signer interface for every wallet; the app never calls a wallet API directly. */
export interface StellarSigner {
  readonly address: string; // G…
  signTransaction(xdr: string, opts: { networkPassphrase: string }): Promise<string>;
  signAuthEntry(entryXdr: string, opts: { networkPassphrase: string }): Promise<string>;
  /** SEP-53. Absent when the wallet cannot sign arbitrary messages. */
  signMessage?(message: string): Promise<string>;
}

/**
 * How shielded keys are created for this wallet:
 * - `wallet-message`: derived from a SEP-53 signMessage (same account → same keys in any SEP-53 wallet);
 * - `device-key`: a key generated and held on this device, encrypted at rest; needs a backup file.
 */
export type ShieldedKeySource = "wallet-message" | "device-key"
  /** Passkey account: a seed from the passkey's PRF output (same passkey, same keys on every synced device). */
  | "passkey-prf"
  /** Passkey account without PRF: a device-held seed; the backup file is required. */
  | "passkey-device-seed";

export interface WalletCapabilities {
  walletId: WalletId;
  walletName: string; // e.g. "Varial (formerly Freighter)"
  address: string;
  signMessage: boolean;
  signAuthEntry: boolean;
  keySource: ShieldedKeySource;
  hardware: boolean;
}

export interface WalletOption {
  id: WalletId;
  name: string;
  icon?: string;
  installed: boolean;
  kind: "extension" | "web" | "mobile" | "hardware";
}

/** Address others pay privately. Share as text, QR or payment link. */
export interface ShieldedAddress {
  /** Encoded shielded receiving key (upstream format). */
  value: string;
  owner: string; // the G… account
  /** True when listed in the public key registry so payers can use the G… address. */
  registered: boolean;
}

export interface Balances {
  public: Array<{ asset: PrivateAsset; amount: DecimalAmount }>;
  /** From notes this device has synced in the current deployment's pools; `syncedThroughLedger` says how fresh. */
  private: Array<{ asset: PrivateAsset; amount: DecimalAmount }>;
  syncedThroughLedger: number | null;
  /**
   * Only when the client is configured with `previousDeployment`: what this
   * device holds in the previous deployment's pools, which the user can move
   * with `moveToCurrentPool`. `unavailable` says why it could not be read
   * (e.g. `HISTORY_UNAVAILABLE`, `HISTORY_MISMATCH`, `WALLET_REJECTED`); then
   * `private` is empty, never a guess. The current balance is unaffected.
   */
  previous?: {
    private: Array<{ asset: PrivateAsset; amount: DecimalAmount }>;
    unavailable?: { code: PrivateErrorCode; message: string };
  };
}

export type PaymentKind = "shield" | "private-send" | "private-receive" | "withdraw" | "register";

/** What a receipt row reveals and to whom. */
export type Visibility = "private" | "public";

export interface Receipt {
  id: string; // tx hash, or `note:<id>` for a payment found by scanning
  kind: PaymentKind;
  /** XLM only for `register`, whose fee is paid in XLM. */
  asset: PrivateAsset;
  amount: DecimalAmount;
  /** Only ever set from a confirmed ledger. */
  confirmedAt: string; // ISO time
  ledger: number;
  /** Empty for `private-receive`: scanning finds the note, not the transaction that made it. */
  txHash: string;
  counterparty?: string; // shielded address or G…, known to this device only
  /**
   * Set for a private send or withdrawal submitted through the StealthBridge
   * relay: the ledger shows the relay's channel account, not this user's.
   */
  senderHidden?: { submittedBy: string };
  rows: Array<{ label: string; value: string; visibility: Visibility }>;
}

/** Progress for long operations. Proving reports honest stages, never a fake percentage. */
export type ProgressEvent =
  | { stage: "preparing" }
  | { stage: "loading-circuits"; loadedBytes: number; totalBytes: number | null }
  | { stage: "proving"; elapsedMs: number }
  | { stage: "awaiting-signature" }
  | { stage: "submitting" }
  | { stage: "awaiting-confirmation"; txHash: string }
  | { stage: "confirmed"; txHash: string; ledger: number };

export interface OperationOptions {
  onProgress?: (event: ProgressEvent) => void;
  signal?: AbortSignal;
}

/** Options for a private send or a withdrawal. */
export interface SpendOptions extends OperationOptions {
  /**
   * Submit through the StealthBridge relay (`relayUrl`) so the ledger shows a
   * shared relay account instead of yours. If the relay fails, the operation
   * fails with a `RELAY_*` code; it never falls back to your own address.
   */
  hideSender?: boolean;
}

/** Progress of `moveToCurrentPool`: each stage is tagged with the step it belongs to. */
export type MoveProgressEvent = ProgressEvent & { step: "withdraw" | "deposit" };

export interface MoveOptions {
  onProgress?: (event: MoveProgressEvent) => void;
  signal?: AbortSignal;
  /**
   * Submit the withdrawal from the previous pool through the relay (as
   * `withdraw`'s `hideSender`). The deposit into the current pool always
   * comes from your own account, so the two still link up on the ledger.
   */
  hideSender?: boolean;
}

/**
 * Result of `moveToCurrentPool`: two public transactions. The same amount
 * leaves the previous pool to the user's account and goes from that account
 * into the current pool, so anyone can link the two.
 */
export interface MoveReceipt {
  asset: PrivateAsset;
  /** Amount withdrawn from the previous pool and deposited into the current one (before the current pool's fee). */
  amount: DecimalAmount;
  withdrawal: Receipt;
  deposit: Receipt;
  rows: Receipt["rows"];
}

export type PrivateErrorCode =
  | "WALLET_REJECTED"
  | "UNSUPPORTED_WALLET"
  | "INSUFFICIENT_BALANCE"
  | "POOL_REFUSED"
  | "PROOF_FAILED"
  | "NETWORK"
  | "KEYS_MISSING"
  | "INVALID_INPUT"
  | "MAINNET_BLOCKED"
  /**
   * The RPC no longer holds the pool history this device needs to catch up
   * (about 7 days), and no history service (`bootnodeUrl`) is configured or
   * reachable. Nothing was sent.
   */
  | "HISTORY_UNAVAILABLE"
  /** `hideSender`: the relay is not configured or did not answer. Nothing was sent from your address. */
  | "RELAY_UNAVAILABLE"
  /** `hideSender`: the relay refused this transaction. Nothing was sent from your address. */
  | "RELAY_REFUSED"
  /** `hideSender`: the relay's rate limit or daily budget is reached, or every channel is busy. */
  | "RELAY_RATE_LIMITED"
  /**
   * The pool history this device synced (from the RPC or the history
   * service) doesn't match what the pool and key registry published on
   * chain: events were altered, added, reordered or withheld. Upstream's
   * client checks every synced contract against its on-chain `event_chain()`
   * after each catch-up (NethermindEth/stellar-private-payments #777, #797,
   * included in the pinned 95f1e45) and refuses reads and spends. Balances
   * are not shown and nothing is sent. Treat the history source as untrusted.
   */
  | "HISTORY_MISMATCH"
  /** `moveToCurrentPool` without a `previousDeployment`, or no previous pool for that asset. Nothing was moved. */
  | "NO_PREVIOUS_DEPLOYMENT"
  /**
   * `moveToCurrentPool`: the withdrawal from the previous pool confirmed but
   * the deposit into the current pool did not. The funds are in the user's
   * public balance (see `MoveIncompleteError`); nothing was lost.
   */
  | "MOVE_INCOMPLETE"
  /** Passkeys aren't available here, the authenticator lacks P-256 or user verification, or it answered for something else. Nothing was sent. */
  | "PASSKEY_UNAVAILABLE"
  /** The passkey prompt was cancelled or timed out. Nothing was sent. */
  | "PASSKEY_REJECTED"
  /** A passkey account whose shielded keys are device-held needs its backup file saved before it can be deployed. */
  | "BACKUP_REQUIRED"
  /** The account on the network (or the passkey that answered) is not this passkey account's. Nothing was sent. */
  | "ACCOUNT_MISMATCH"
  /** No passkey account was found for this passkey (an older replacement passkey): give the account address. Nothing was changed. */
  | "ACCOUNT_NOT_FOUND"
  /**
   * A file of the upstream private payments client (JavaScript, WebAssembly,
   * worker, circuits.json or a circuit file) doesn't match the sha256 pinned
   * in this SDK, so it was not run or used. Nothing was proved, signed or sent.
   * Treat the server that served it as untrusted.
   */
  | "ARTIFACT_MISMATCH";

export interface PrivateClient {
  readonly network: StellarNetwork;
  listWallets(): Promise<WalletOption[]>;
  connect(walletId: WalletId): Promise<WalletCapabilities>;
  capabilities(): WalletCapabilities | null;
  disconnect(): Promise<void>;

  getShieldedAddress(): Promise<ShieldedAddress>;
  /** Opt in to the public key registry (a public transaction). */
  register(opts?: OperationOptions): Promise<Receipt>;

  shield(asset: PrivateAsset, amount: DecimalAmount, opts?: OperationOptions): Promise<Receipt>;
  /** `to` is a shielded address, or a G… account listed in the registry. */
  sendPrivately(to: string, asset: PrivateAsset, amount: DecimalAmount, opts?: SpendOptions): Promise<Receipt>;
  withdraw(to: string, asset: PrivateAsset, amount: DecimalAmount, opts?: SpendOptions): Promise<Receipt>;
  /** Whether `hideSender` can be offered (a relay is configured; it may still be unavailable). */
  hideSenderAvailable(): boolean;

  sync(opts?: OperationOptions): Promise<{ syncedThroughLedger: number; newReceipts: number }>;
  balances(): Promise<Balances>;
  /**
   * After a pool redeploy (`previousDeployment`): withdraw everything this
   * device holds in the previous `asset` pool to the user's own account, wait
   * for Stellar to confirm it, then deposit that amount into the current pool.
   * Both steps are public. If the deposit fails the funds stay in the public
   * balance and this throws `MOVE_INCOMPLETE`; it never reports success early.
   */
  moveToCurrentPool(asset: PrivateAsset, opts?: MoveOptions): Promise<MoveReceipt>;
  receipts(): Promise<Receipt[]>;

  /** Encrypted backup file (passphrase-protected). */
  backupKeys(passphrase: string): Promise<Blob>;
  restoreKeys(file: Blob, passphrase: string): Promise<void>;
  /** Removes shielded keys and notes from this device. */
  forgetKeys(): Promise<void>;
  lastBackupAt(): Promise<string | null>;
}
