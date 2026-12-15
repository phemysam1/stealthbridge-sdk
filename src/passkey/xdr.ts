/**
 * The slice of Stellar XDR a passkey account needs, without a Stellar SDK
 * dependency: ScVal, authorization entries and their signature preimage,
 * host functions, and the transaction envelope around one InvokeHostFunction.
 *
 * Decoding keeps every value it does not model as its exact bytes (`raw`), so
 * decode → encode is the identity on anything a wallet or the RPC hands us.
 * Field layouts follow stellar-xdr 30 (protocol 25): Stellar-contract.x,
 * Stellar-transaction.x.
 */
import { encodeAccountAddress, encodeContractAddress, strkeyPayload } from "../wallet.js";

export type ScVal =
  | { type: "void" }
  | { type: "bool"; value: boolean }
  | { type: "u32"; value: number }
  | { type: "i128"; value: bigint }
  | { type: "bytes"; value: Uint8Array }
  | { type: "string"; value: Uint8Array }
  | { type: "symbol"; value: string }
  | { type: "vec"; value: ScVal[] }
  | { type: "map"; value: Array<[ScVal, ScVal]> }
  /** G… or C… only; other address kinds decode as `raw`. */
  | { type: "address"; value: string }
  /** Any other ScVal, kept as its exact XDR. */
  | { type: "raw"; value: Uint8Array };

export interface InvokeContract { contract: string; fn: string; args: ScVal[] }

export interface CreateContractV2 {
  /** Deployer of the contract-id preimage (G… or C…). */
  deployer: string;
  salt: Uint8Array;
  wasmHash: Uint8Array;
  args: ScVal[];
}

export type AuthorizedFunction =
  | { kind: "contract"; call: InvokeContract }
  | { kind: "create-v2"; create: CreateContractV2 }
  /** Any other authorized function, as its exact XDR (discriminant included). */
  | { kind: "raw"; value: Uint8Array };

export interface Invocation { fn: AuthorizedFunction; subs: Invocation[] }

export type Credentials =
  | { type: "source" }
  | { type: "address"; address: string; nonce: bigint; expiration: number; signature: ScVal };

export interface AuthEntry { credentials: Credentials; root: Invocation }

export type HostFunction =
  | { kind: "invoke"; call: InvokeContract }
  | { kind: "create-v2"; create: CreateContractV2 };

// ------------------------------------------------------------------ bytes

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

export function toB64(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

export function fromB64(s: string): Uint8Array {
  return Uint8Array.from(atob(s.trim()), (c) => c.charCodeAt(0));
}

export function toHex(bytes: Uint8Array): string {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function fromHex(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) throw new TypeError("Invalid hex");
  return Uint8Array.from(hex.match(/../g) ?? [], (h) => parseInt(h, 16));
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

export async function sha256(b: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", b as BufferSource));
}

// ----------------------------------------------------------------- writer

export class XdrWriter {
  readonly #parts: Uint8Array[] = [];
  u32(n: number): this {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, n >>> 0);
    this.#parts.push(b);
    return this;
  }
  i64(n: bigint): this {
    const b = new Uint8Array(8);
    new DataView(b.buffer).setBigInt64(0, BigInt.asIntN(64, n));
    this.#parts.push(b);
    return this;
  }
  u64(n: bigint): this {
    const b = new Uint8Array(8);
    new DataView(b.buffer).setBigUint64(0, BigInt.asUintN(64, n));
    this.#parts.push(b);
    return this;
  }
  fixed(b: Uint8Array, len: number): this {
    if (b.length !== len) throw new TypeError(`Expected ${len} bytes`);
    this.#parts.push(b);
    return this;
  }
  /** Variable-length opaque (or string): length, bytes, zero padding to 4. */
  opaque(b: Uint8Array): this {
    this.u32(b.length);
    this.#parts.push(b);
    const pad = (4 - (b.length % 4)) % 4;
    if (pad) this.#parts.push(new Uint8Array(pad));
    return this;
  }
  raw(b: Uint8Array): this { this.#parts.push(b); return this; }
  bytes(): Uint8Array { return concat(...this.#parts); }
}

// ----------------------------------------------------------------- reader

export class XdrReader {
  o = 0;
  constructor(readonly b: Uint8Array) {}
  #need(n: number): void { if (this.o + n > this.b.length) throw new RangeError("XDR ends early"); }
  u32(): number {
    this.#need(4);
    const v = new DataView(this.b.buffer, this.b.byteOffset + this.o, 4).getUint32(0);
    this.o += 4;
    return v;
  }
  i64(): bigint {
    this.#need(8);
    const v = new DataView(this.b.buffer, this.b.byteOffset + this.o, 8).getBigInt64(0);
    this.o += 8;
    return v;
  }
  u64(): bigint {
    this.#need(8);
    const v = new DataView(this.b.buffer, this.b.byteOffset + this.o, 8).getBigUint64(0);
    this.o += 8;
    return v;
  }
  fixed(n: number): Uint8Array {
    this.#need(n);
    const v = this.b.slice(this.o, this.o + n);
    this.o += n;
    return v;
  }
  opaque(max = 1 << 20): Uint8Array {
    const n = this.u32();
    if (n > max) throw new RangeError("XDR opaque too long");
    const v = this.fixed(n);
    const pad = (4 - (n % 4)) % 4;
    const p = this.fixed(pad);
    if (p.some((x) => x !== 0)) throw new RangeError("XDR padding not zero");
    return v;
  }
  bool(): boolean {
    const v = this.u32();
    if (v > 1) throw new RangeError("XDR bool out of range");
    return v === 1;
  }
  /** Bytes from `start` to the current position. */
  since(start: number): Uint8Array { return this.b.slice(start, this.o); }
  end(): void { if (this.o !== this.b.length) throw new RangeError("Trailing bytes after XDR value"); }
}

// ---------------------------------------------------------------- address

const SC_ADDRESS_ACCOUNT = 0;
const SC_ADDRESS_CONTRACT = 1;

export function writeScAddress(w: XdrWriter, address: string): void {
  const p = strkeyPayload(address);
  if (!p) throw new TypeError(`Not a G… or C… address: ${address}`);
  if (p.kind === "G") w.u32(SC_ADDRESS_ACCOUNT).u32(0).fixed(p.bytes, 32);
  else w.u32(SC_ADDRESS_CONTRACT).fixed(p.bytes, 32);
}

/** A G… or C… address, or null for the other address kinds (after skipping them). */
function readScAddress(r: XdrReader): string | null {
  const t = r.u32();
  switch (t) {
    case SC_ADDRESS_ACCOUNT: {
      if (r.u32() !== 0) throw new RangeError("Unknown public key type");
      return encodeAccountAddress(r.fixed(32));
    }
    case SC_ADDRESS_CONTRACT: return encodeContractAddress(r.fixed(32));
    case 2: r.u64(); r.fixed(32); return null; // muxed account
    case 3: r.u32(); r.fixed(32); return null; // claimable balance
    case 4: r.fixed(32); return null; // liquidity pool
    default: throw new RangeError(`Unknown ScAddress type ${t}`);
  }
}

// ------------------------------------------------------------------ ScVal

const SCV = {
  BOOL: 0, VOID: 1, ERROR: 2, U32: 3, I32: 4, U64: 5, I64: 6, TIMEPOINT: 7, DURATION: 8,
  U128: 9, I128: 10, U256: 11, I256: 12, BYTES: 13, STRING: 14, SYMBOL: 15, VEC: 16, MAP: 17,
  ADDRESS: 18, CONTRACT_INSTANCE: 19, LEDGER_KEY_CONTRACT_INSTANCE: 20, LEDGER_KEY_NONCE: 21,
} as const;

const utf8 = new TextEncoder();
const fromUtf8 = new TextDecoder("utf-8", { fatal: true });

export function writeScVal(w: XdrWriter, v: ScVal): void {
  switch (v.type) {
    case "void": w.u32(SCV.VOID); return;
    case "bool": w.u32(SCV.BOOL).u32(v.value ? 1 : 0); return;
    case "u32": w.u32(SCV.U32).u32(v.value); return;
    case "i128": {
      const n = BigInt.asIntN(128, v.value);
      if (n !== v.value) throw new RangeError("i128 out of range");
      w.u32(SCV.I128).i64(n >> 64n).u64(n & ((1n << 64n) - 1n));
      return;
    }
    case "bytes": w.u32(SCV.BYTES).opaque(v.value); return;
    case "string": w.u32(SCV.STRING).opaque(v.value); return;
    case "symbol": {
      if (!/^[A-Za-z0-9_]{0,32}$/.test(v.value)) throw new TypeError(`Invalid symbol ${v.value}`);
      w.u32(SCV.SYMBOL).opaque(utf8.encode(v.value));
      return;
    }
    case "vec": w.u32(SCV.VEC).u32(1).u32(v.value.length); for (const x of v.value) writeScVal(w, x); return;
    case "map":
      w.u32(SCV.MAP).u32(1).u32(v.value.length);
      for (const [k, x] of v.value) { writeScVal(w, k); writeScVal(w, x); }
      return;
    case "address": w.u32(SCV.ADDRESS); writeScAddress(w, v.value); return;
    case "raw": w.raw(v.value); return;
  }
}

export function readScVal(r: XdrReader, depth = 0): ScVal {
  if (depth > 64) throw new RangeError("ScVal nested too deeply");
  const start = r.o;
  const t = r.u32();
  const raw = (): ScVal => ({ type: "raw", value: r.since(start) });
  switch (t) {
    case SCV.BOOL: return { type: "bool", value: r.bool() };
    case SCV.VOID: return { type: "void" };
    case SCV.ERROR: r.u32(); r.u32(); return raw();
    case SCV.U32: return { type: "u32", value: r.u32() };
    case SCV.I32: r.u32(); return raw();
    case SCV.U64: case SCV.I64: case SCV.TIMEPOINT: case SCV.DURATION: r.u64(); return raw();
    case SCV.U128: r.fixed(16); return raw();
    case SCV.I128: { const hi = r.i64(); const lo = r.u64(); return { type: "i128", value: (hi << 64n) | lo }; }
    case SCV.U256: case SCV.I256: r.fixed(32); return raw();
    case SCV.BYTES: return { type: "bytes", value: r.opaque() };
    case SCV.STRING: return { type: "string", value: r.opaque() };
    case SCV.SYMBOL: return { type: "symbol", value: fromUtf8.decode(r.opaque(32)) };
    case SCV.VEC: {
      if (!r.bool()) return raw();
      const n = r.u32();
      const value: ScVal[] = [];
      for (let i = 0; i < n; i++) value.push(readScVal(r, depth + 1));
      return { type: "vec", value };
    }
    case SCV.MAP: {
      if (!r.bool()) return raw();
      const n = r.u32();
      const value: Array<[ScVal, ScVal]> = [];
      for (let i = 0; i < n; i++) value.push([readScVal(r, depth + 1), readScVal(r, depth + 1)]);
      return { type: "map", value };
    }
    case SCV.ADDRESS: {
      const a = readScAddress(r);
      return a ? { type: "address", value: a } : raw();
    }
    case SCV.CONTRACT_INSTANCE: {
      const exe = r.u32();
      if (exe === 0) r.fixed(32); else if (exe !== 1) throw new RangeError("Unknown executable");
      if (r.bool()) { const n = r.u32(); for (let i = 0; i < n; i++) { readScVal(r, depth + 1); readScVal(r, depth + 1); } }
      return raw();
    }
    case SCV.LEDGER_KEY_CONTRACT_INSTANCE: return raw();
    case SCV.LEDGER_KEY_NONCE: r.i64(); return raw();
    default: throw new RangeError(`Unknown ScVal type ${t}`);
  }
}

export function encodeScVal(v: ScVal): Uint8Array {
  const w = new XdrWriter();
  writeScVal(w, v);
  return w.bytes();
}

export function decodeScVal(b: Uint8Array): ScVal {
  const r = new XdrReader(b);
  const v = readScVal(r);
  r.end();
  return v;
}

export const sym = (value: string): ScVal => ({ type: "symbol", value });
export const addr = (value: string): ScVal => ({ type: "address", value });
export const bytes = (value: Uint8Array): ScVal => ({ type: "bytes", value });
export const u32 = (value: number): ScVal => ({ type: "u32", value });
export const i128 = (value: bigint): ScVal => ({ type: "i128", value });
export const vec = (value: ScVal[]): ScVal => ({ type: "vec", value });

/** A `#[contracttype]` struct: a map with symbol keys in sorted order. */
export function struct(fields: Record<string, ScVal>): ScVal {
  return { type: "map", value: Object.keys(fields).sort().map((k) => [sym(k), fields[k]!] as [ScVal, ScVal]) };
}

/** A map whose keys are sorted as the host sorts them (here: by their XDR). */
export function sortedMap(entries: Array<[ScVal, ScVal]>): ScVal {
  const keyed = entries.map(([k, v]) => ({ k, v, enc: encodeScVal(k) }));
  keyed.sort((a, b) => {
    for (let i = 0; i < Math.min(a.enc.length, b.enc.length); i++) {
      if (a.enc[i] !== b.enc[i]) return a.enc[i]! - b.enc[i]!;
    }
    return a.enc.length - b.enc.length;
  });
  return { type: "map", value: keyed.map((x) => [x.k, x.v]) };
}

/** Field `name` of a decoded struct map, or undefined. */
export function field(v: ScVal | undefined, name: string): ScVal | undefined {
  if (v?.type !== "map") return undefined;
  return v.value.find(([k]) => k.type === "symbol" && k.value === name)?.[1];
}

export function scValEqual(a: ScVal, b: ScVal): boolean {
  return bytesEqual(encodeScVal(a), encodeScVal(b));
}

// ----------------------------------------------------- functions and auth

function writeInvokeContract(w: XdrWriter, c: InvokeContract): void {
  writeScAddress(w, c.contract);
  if (!/^[A-Za-z0-9_]{1,32}$/.test(c.fn)) throw new TypeError(`Invalid function name ${c.fn}`);
  w.opaque(utf8.encode(c.fn));
  w.u32(c.args.length);
  for (const a of c.args) writeScVal(w, a);
}

function readInvokeContract(r: XdrReader): InvokeContract {
  const contract = readScAddress(r);
  if (!contract?.startsWith("C")) throw new RangeError("Invoked address is not a contract");
  const fn = fromUtf8.decode(r.opaque(32));
  const n = r.u32();
  const args: ScVal[] = [];
  for (let i = 0; i < n; i++) args.push(readScVal(r));
  return { contract, fn, args };
}

function writeCreateV2(w: XdrWriter, c: CreateContractV2): void {
  w.u32(0); // CONTRACT_ID_PREIMAGE_FROM_ADDRESS
  writeScAddress(w, c.deployer);
  w.fixed(c.salt, 32);
  w.u32(0).fixed(c.wasmHash, 32); // CONTRACT_EXECUTABLE_WASM
  w.u32(c.args.length);
  for (const a of c.args) writeScVal(w, a);
}

/** CreateContractArgsV2, or null (bytes consumed) for an asset preimage or a non-WASM executable. */
function readCreateV2(r: XdrReader): CreateContractV2 | null {
  let deployer: string | null = null;
  let salt: Uint8Array = new Uint8Array(32);
  const pre = r.u32();
  if (pre === 0) { deployer = readScAddress(r); salt = r.fixed(32); } else if (pre === 1) skipAsset(r); else throw new RangeError("Unknown contract id preimage");
  const exe = r.u32();
  let wasmHash: Uint8Array | null = null;
  if (exe === 0) wasmHash = r.fixed(32); else if (exe !== 1) throw new RangeError("Unknown executable");
  const n = r.u32();
  const args: ScVal[] = [];
  for (let i = 0; i < n; i++) args.push(readScVal(r));
  return deployer && wasmHash ? { deployer, salt, wasmHash, args } : null;
}

function skipAsset(r: XdrReader): void {
  const t = r.u32();
  if (t === 0) return;
  if (t !== 1 && t !== 2) throw new RangeError("Unknown asset type");
  r.fixed(t === 1 ? 4 : 12);
  if (r.u32() !== 0) throw new RangeError("Unknown public key type");
  r.fixed(32);
}

function readInvocation(r: XdrReader, depth = 0): Invocation {
  if (depth > 32) throw new RangeError("Invocation tree too deep");
  const start = r.o;
  const t = r.u32();
  let fn: AuthorizedFunction;
  if (t === 0) fn = { kind: "contract", call: readInvokeContract(r) };
  else if (t === 2) {
    const create = readCreateV2(r);
    fn = create ? { kind: "create-v2", create } : { kind: "raw", value: r.since(start) };
  } else if (t === 1) {
    // CreateContractArgs (v1): preimage + executable, no constructor args.
    const pre = r.u32();
    if (pre === 0) { readScAddress(r); r.fixed(32); } else if (pre === 1) skipAsset(r); else throw new RangeError("Unknown contract id preimage");
    const exe = r.u32();
    if (exe === 0) r.fixed(32); else if (exe !== 1) throw new RangeError("Unknown executable");
    fn = { kind: "raw", value: r.since(start) };
  } else throw new RangeError(`Unknown authorized function ${t}`);
  const n = r.u32();
  const subs: Invocation[] = [];
  for (let i = 0; i < n; i++) subs.push(readInvocation(r, depth + 1));
  return { fn, subs };
}

export function writeInvocation(w: XdrWriter, inv: Invocation): void {
  switch (inv.fn.kind) {
    case "contract": w.u32(0); writeInvokeContract(w, inv.fn.call); break;
    case "create-v2": w.u32(2); writeCreateV2(w, inv.fn.create); break;
    case "raw": w.raw(inv.fn.value); break;
  }
  w.u32(inv.subs.length);
  for (const s of inv.subs) writeInvocation(w, s);
}

export function encodeInvocation(inv: Invocation): Uint8Array {
  const w = new XdrWriter();
  writeInvocation(w, inv);
  return w.bytes();
}

export function writeAuthEntry(w: XdrWriter, e: AuthEntry): void {
  if (e.credentials.type === "source") w.u32(0);
  else {
    w.u32(1);
    writeScAddress(w, e.credentials.address);
    w.i64(e.credentials.nonce).u32(e.credentials.expiration);
    writeScVal(w, e.credentials.signature);
  }
  writeInvocation(w, e.root);
}

export function encodeAuthEntry(e: AuthEntry): Uint8Array {
  const w = new XdrWriter();
  writeAuthEntry(w, e);
  return w.bytes();
}

function readAuthEntry(r: XdrReader): AuthEntry {
  const t = r.u32();
  let credentials: Credentials;
  if (t === 0) credentials = { type: "source" };
  else if (t === 1) {
    const address = readScAddress(r);
    if (!address) throw new RangeError("Unsupported credential address");
    const nonce = r.i64();
    const expiration = r.u32();
    credentials = { type: "address", address, nonce, expiration, signature: readScVal(r) };
  } else throw new RangeError(`Unsupported credentials type ${t}`);
  return { credentials, root: readInvocation(r) };
}

export function decodeAuthEntry(b: Uint8Array): AuthEntry {
  const r = new XdrReader(b);
  const e = readAuthEntry(r);
  r.end();
  return e;
}

/** ENVELOPE_TYPE_SOROBAN_AUTHORIZATION preimage of an address credential. */
export async function authPreimage(networkPassphrase: string, nonce: bigint, expiration: number, root: Invocation): Promise<Uint8Array> {
  const networkId = await sha256(utf8.encode(networkPassphrase));
  const w = new XdrWriter().u32(9).fixed(networkId, 32).i64(nonce).u32(expiration);
  writeInvocation(w, root);
  return w.bytes();
}

export function writeHostFunction(w: XdrWriter, f: HostFunction): void {
  if (f.kind === "invoke") { w.u32(0); writeInvokeContract(w, f.call); } else { w.u32(3); writeCreateV2(w, f.create); }
}

export function encodeHostFunction(f: HostFunction): Uint8Array {
  const w = new XdrWriter();
  writeHostFunction(w, f);
  return w.bytes();
}

export function decodeHostFunction(b: Uint8Array): HostFunction {
  const r = new XdrReader(b);
  const t = r.u32();
  let f: HostFunction;
  if (t === 0) f = { kind: "invoke", call: readInvokeContract(r) };
  else if (t === 3) {
    const create = readCreateV2(r);
    if (!create) throw new RangeError("Unsupported contract creation");
    f = { kind: "create-v2", create };
  } else throw new RangeError(`Unsupported host function ${t}`);
  r.end();
  return f;
}

/** Pre-order list of every authorized function in a tree: the contexts `__check_auth` receives, in order. */
export function flatten(inv: Invocation): AuthorizedFunction[] {
  return [inv.fn, ...inv.subs.flatMap(flatten)];
}

// ------------------------------------------------------------ transaction

export interface TransactionParts {
  /** G… fee source. */
  source: string;
  fee: number;
  sequence: bigint;
  /** Unix seconds; omitted means no time bounds. */
  maxTime?: number;
  func: HostFunction;
  auth: Uint8Array[];
  /** SorobanTransactionData XDR from a simulation. */
  sorobanData?: Uint8Array;
}

/** An unsigned v1 envelope with one InvokeHostFunction operation. */
export function encodeTransaction(t: TransactionParts): Uint8Array {
  const src = strkeyPayload(t.source);
  if (src?.kind !== "G") throw new TypeError("Transaction source must be a G… account");
  const w = new XdrWriter().u32(2); // ENVELOPE_TYPE_TX
  w.u32(0).fixed(src.bytes, 32); // MuxedAccount KEY_TYPE_ED25519
  w.u32(t.fee).i64(t.sequence);
  if (t.maxTime === undefined) w.u32(0); else w.u32(1).u64(0n).u64(BigInt(t.maxTime));
  w.u32(0); // MEMO_NONE
  w.u32(1).u32(0).u32(24); // one operation, no source, INVOKE_HOST_FUNCTION
  writeHostFunction(w, t.func);
  w.u32(t.auth.length);
  for (const a of t.auth) w.raw(a);
  if (t.sorobanData) w.u32(1).raw(t.sorobanData); else w.u32(0);
  w.u32(0); // no signatures
  return w.bytes();
}

/** The fee source, the single InvokeHostFunction and its auth entries (exact XDR) of a v1 envelope. */
export function readInvokeEnvelope(b: Uint8Array): { source: string | null; func: HostFunction; auth: Uint8Array[] } {
  const r = new XdrReader(b);
  if (r.u32() !== 2) throw new RangeError("Not a v1 transaction envelope");
  const mux = r.u32();
  let source: string | null = null;
  if (mux === 0) source = encodeAccountAddress(r.fixed(32));
  else if (mux === 0x100) { r.u64(); r.fixed(32); } else throw new RangeError("Unknown source account type");
  r.u32(); r.i64(); // fee, sequence
  const cond = r.u32();
  if (cond === 1) { r.u64(); r.u64(); } else if (cond === 2) {
    if (r.bool()) { r.u64(); r.u64(); }
    if (r.bool()) { r.u32(); r.u32(); }
    if (r.bool()) r.i64();
    r.u64(); r.u32();
    const n = r.u32();
    for (let i = 0; i < n; i++) {
      const k = r.u32();
      r.fixed(32);
      if (k === 3) r.opaque(64); else if (k > 3) throw new RangeError("Unknown signer key");
    }
  } else if (cond !== 0) throw new RangeError("Unknown preconditions");
  const memo = r.u32();
  if (memo === 1) r.opaque(28); else if (memo === 2) r.u64(); else if (memo === 3 || memo === 4) r.fixed(32); else if (memo !== 0) throw new RangeError("Unknown memo");
  if (r.u32() !== 1) throw new RangeError("Expected exactly one operation");
  if (r.bool()) { const m = r.u32(); if (m === 0x100) r.u64(); r.fixed(32); }
  if (r.u32() !== 24) throw new RangeError("Not an InvokeHostFunction operation");
  const start = r.o;
  const t = r.u32();
  let func: HostFunction;
  if (t === 0) func = { kind: "invoke", call: readInvokeContract(r) };
  else if (t === 3) {
    const create = readCreateV2(r);
    if (!create) throw new RangeError("Unsupported contract creation");
    func = { kind: "create-v2", create };
  } else throw new RangeError(`Unsupported host function ${t} at ${start}`);
  const n = r.u32();
  if (n > 64) throw new RangeError("Too many auth entries");
  const auth: Uint8Array[] = [];
  for (let i = 0; i < n; i++) { const at = r.o; readAuthEntry(r); auth.push(r.since(at)); }
  return { source, func, auth };
}
