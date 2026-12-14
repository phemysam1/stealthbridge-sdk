import type { PrivateErrorCode, Receipt } from "./types.js";

/** Every failure from `@stealthbridge/sdk/private` is a PrivateError with a stable code. */
export class PrivateError extends Error {
  override readonly name: string = "PrivateError";
  readonly code: PrivateErrorCode;

  constructor(code: PrivateErrorCode, message: string, options?: { cause?: unknown }) {
    super(message, options?.cause === undefined ? undefined : { cause: options.cause });
    this.code = code;
  }
}

/**
 * `MOVE_INCOMPLETE` from `moveToCurrentPool`: the withdrawal from the previous
 * pool is confirmed on Stellar, the deposit into the current pool is not.
 *
 * - `deposit: "not-sent"`: the deposit never reached the network (declined,
 *   refused before submission, or failed on the ledger). The funds are in the
 *   user's public balance; shield them again when ready.
 * - `deposit: "unconfirmed"`: the deposit was submitted but its confirmation
 *   wasn't seen. The funds are either in the public balance or in the current
 *   pool: check balances before trying again.
 */
export class MoveIncompleteError extends PrivateError {
  override readonly name = "MoveIncompleteError";
  /** The confirmed withdrawal from the previous pool. */
  readonly withdrawal: Receipt;
  readonly deposit: "not-sent" | "unconfirmed";
  /** Why the deposit failed, as the SDK's own code. */
  readonly depositError: PrivateErrorCode;

  constructor(withdrawal: Receipt, deposit: "not-sent" | "unconfirmed", depositError: PrivateError) {
    const where = withdrawal.counterparty ?? "your Stellar account";
    super("MOVE_INCOMPLETE", deposit === "not-sent"
      ? `${withdrawal.amount} ${withdrawal.asset} left the previous pool and is in the public balance of ${where}, but adding it to the updated pool failed (${depositError.code}). Nothing was lost: add it privately again when you're ready.`
      : `${withdrawal.amount} ${withdrawal.asset} left the previous pool for ${where}. Adding it to the updated pool was submitted, but Stellar hasn't confirmed it yet. The funds are either in that public balance or in the updated pool: check your balances before trying again.`,
    { cause: depositError });
    this.withdrawal = withdrawal;
    this.deposit = deposit;
    this.depositError = depositError.code;
  }
}

export function isPrivateError(value: unknown, code?: PrivateErrorCode): value is PrivateError {
  return value instanceof PrivateError && (code === undefined || value.code === code);
}
