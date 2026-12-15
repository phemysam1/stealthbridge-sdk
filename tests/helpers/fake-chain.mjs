// A fake Stellar RPC holding passkey accounts as the personal-passkey-v1
// contract stores them: `profile()` (guardian, current passkey, rule ids),
// the instance's WASM hash, and `rotate_passkey` from the guardian, which
// replaces the passkey only when the account entry names the guardian as the
// recovery rule's Delegated signer and the guardian's entry is signed.
import { PERSONAL_PASSKEY_TESTNET as P } from "../../dist/passkey/index.js";
import {
  XdrWriter, XdrReader, addr, bytes, decodeAuthEntry, encodeScVal, field, fromB64, readInvokeEnvelope, sortedMap, struct, sym, toB64, u32, vec,
} from "../../dist/passkey/xdr.js";
import { strkeyPayload } from "../../dist/wallet.js";

export function profileScVal(a) {
  return struct({
    guardian: addr(a.guardian),
    passkey: vec([sym("External"), addr(P.webauthnVerifier), bytes(a.keyData)]),
    pool_rules: sortedMap(P.pools.map((p) => [addr(p.pool), u32(a.rules?.[p.pool] ?? p.poolRule)])),
    token_rules: sortedMap(P.pools.map((p) => [addr(p.token), u32(a.rules?.[p.token] ?? p.tokenRule)])),
    recovery_rule: u32(P.recoveryRule),
  });
}

export class FakeChain {
  constructor() {
    /** address -> { guardian, keyData, wasm, rules? } */
    this.accounts = new Map();
    this.calls = [];
    this.sent = [];
    this.ledger = 1000;
  }
  add(address, guardian, keyData, extra = {}) {
    this.accounts.set(address, { guardian, keyData: new Uint8Array(keyData), wasm: P.accountWasmHash, ...extra });
  }
  #instance(id) {
    const a = [...this.accounts.entries()].find(([k]) => Buffer.from(strkeyPayload(k).bytes).equals(Buffer.from(id)));
    if (!a) return [];
    return [{ xdr: toB64(new XdrWriter().u32(6).u32(0).u32(1).fixed(id, 32).u32(20).u32(1).u32(19).u32(0).fixed(Buffer.from(a[1].wasm, "hex"), 32).bytes()) }];
  }
  get rpc() {
    return async (method, params) => {
      this.calls.push(method);
      if (method === "getLatestLedger") return { sequence: this.ledger };
      if (method === "getLedgerEntries") {
        const r = new XdrReader(fromB64(params.keys[0]));
        const t = r.u32();
        if (t === 6) { r.u32(); return { entries: this.#instance(r.fixed(32)) }; }
        if (t === 0) { r.u32(); const pub = r.fixed(32); return { entries: [{ xdr: toB64(new XdrWriter().u32(0).u32(0).fixed(pub, 32).i64(100n).i64(55n).bytes()) }] }; }
        return { entries: [] };
      }
      if (method === "simulateTransaction") {
        const env = readInvokeEnvelope(fromB64(params.transaction));
        const { contract, fn, args } = env.func.call;
        const a = this.accounts.get(contract);
        if (fn === "profile") {
          if (!a) return { latestLedger: this.ledger, error: "HostError: Error(Storage, MissingValue)" };
          return { latestLedger: this.ledger, results: [{ xdr: toB64(encodeScVal(profileScVal(a))) }] };
        }
        if (fn === "rotate_passkey") return { latestLedger: this.ledger, minResourceFee: "100", transactionData: "AAAAAA==", results: [{ xdr: "AAAAAQ==" }] };
        throw new Error(`unexpected simulation ${fn}`);
      }
      if (method === "sendTransaction") {
        const env = readInvokeEnvelope(fromB64(params.transaction));
        const { contract, fn, args } = env.func.call;
        const a = this.accounts.get(contract);
        if (fn !== "rotate_passkey" || !a) return { status: "ERROR", hash: "e".repeat(64) };
        const [acct, guard] = env.auth.map((b) => decodeAuthEntry(b));
        const signer = field(acct.credentials.signature, "signers").value[0][0];
        const delegatedToGuardian = signer.value[0].value === "Delegated" && signer.value[1].value === a.guardian;
        const guardianSigned = guard.credentials.address === a.guardian && guard.credentials.signature.type === "vec";
        if (!delegatedToGuardian || !guardianSigned || env.source !== a.guardian) return { status: "ERROR", hash: "e".repeat(64) };
        a.keyData = new Uint8Array(args[0].value);
        const hash = "ab".repeat(32);
        this.sent.push({ fn, hash, keyData: a.keyData });
        return { status: "PENDING", hash };
      }
      if (method === "getTransaction") return { status: "SUCCESS", ledger: this.ledger + 1 };
      throw new Error(`unexpected RPC ${method}`);
    };
  }
}
