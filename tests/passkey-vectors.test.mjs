// Fixed vectors from Stellar Testnet: the passkey-authorised shield of E1
// part 1 (tx 72bc2dc8…, signed by contracts' Rust `passkey-auth` with the
// test passkey) and the test account's deployment (tx de1e2947…). The SDK
// must decode them, reproduce the auth digest the passkey signed, and
// produce byte-identical XDR from the same inputs.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  PERSONAL_PASSKEY_TESTNET as P, readInvokeEnvelope, decodeAuthEntry, encodeAuthEntry, authPreimage, passkeyRuleIds, authDigest,
  passkeyAuthPayload, signPasskeyAuthEntry, decodeScVal, encodeScVal, rawToDer, constructorArgs, passkeyAccountAddress, isPrivateError,
} from "../dist/passkey/index.js";
import { field, sha256, fromHex, toHex } from "../dist/passkey/xdr.js";

const shield = JSON.parse(readFileSync(new URL("./fixtures/passkey-shield.testnet.json", import.meta.url), "utf8"));
const deploy = JSON.parse(readFileSync(new URL("./fixtures/passkey-deploy.testnet.json", import.meta.url), "utf8"));
const manifest = JSON.parse(readFileSync(new URL("./fixtures/personal-passkey-account.v1.json", import.meta.url), "utf8"));
const env = readInvokeEnvelope(new Uint8Array(Buffer.from(shield.envelopeXdr, "base64")));
const entryBytes = env.auth[0];
const entry = decodeAuthEntry(entryBytes);
const ACCOUNT = manifest.testnetDeployment.testAccount.id;
const KEY_DATA = fromHex(manifest.testnetDeployment.testAccount.passkey);
const CRED_ID = KEY_DATA.subarray(65);

function sigParts() {
  const signers = field(entry.credentials.signature, "signers");
  const [signer, data] = signers.value[0];
  const sd = decodeScVal(data.value);
  return { signer, authenticatorData: field(sd, "authenticator_data").value, clientDataJSON: field(sd, "client_data").value, signature: field(sd, "signature").value };
}

test("the Testnet shield decodes and re-encodes byte for byte", () => {
  assert.equal(shield.status, "SUCCESS");
  assert.equal(env.func.kind, "invoke");
  assert.equal(env.func.call.contract, P.pools[0].pool);
  assert.equal(env.func.call.fn, "transact");
  assert.deepEqual(env.func.call.args[2], { type: "address", value: ACCOUNT });
  assert.equal(env.auth.length, 1);
  assert.equal(entry.credentials.address, ACCOUNT);
  assert.deepEqual(Buffer.from(encodeAuthEntry(entry)), Buffer.from(entryBytes));
});

test("rule ids per context are [pool rule, token rule], as on-chain", () => {
  assert.deepEqual(passkeyRuleIds(ACCOUNT, entry.root, P), [0, 1]);
  assert.deepEqual(field(entry.credentials.signature, "context_rule_ids"), { type: "vec", value: [{ type: "u32", value: 0 }, { type: "u32", value: 1 }] });
});

test("the SDK's auth digest is the challenge the passkey signed, and the signature verifies", async () => {
  const payload = await sha256(await authPreimage(shield.networkPassphrase, entry.credentials.nonce, entry.credentials.expiration, entry.root));
  const digest = await authDigest(ACCOUNT, [0, 1], payload);
  const { signer, authenticatorData, clientDataJSON, signature } = sigParts();
  const cd = JSON.parse(Buffer.from(clientDataJSON).toString());
  assert.equal(cd.challenge, Buffer.from(digest).toString("base64url"));
  assert.equal(cd.origin, manifest.webauthn.origin);
  assert.deepEqual(Buffer.from(authenticatorData.subarray(0, 32)), Buffer.from(await sha256(new TextEncoder().encode(manifest.webauthn.rpId))));
  assert.deepEqual(signer, { type: "vec", value: [{ type: "symbol", value: "External" }, { type: "address", value: P.webauthnVerifier }, { type: "bytes", value: KEY_DATA }] });
  const pub = await crypto.subtle.importKey("raw", KEY_DATA.subarray(0, 65), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  const signed = new Uint8Array([...authenticatorData, ...(await sha256(clientDataJSON))]);
  assert.equal(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, signature, signed), true);
});

test("signPasskeyAuthEntry reproduces the on-chain signed entry exactly from the unsigned one", async () => {
  const { authenticatorData, clientDataJSON, signature } = sigParts();
  const unsigned = { ...entry, credentials: { ...entry.credentials, signature: { type: "void" } } };
  const seen = [];
  const out = await signPasskeyAuthEntry(Buffer.from(encodeAuthEntry(unsigned)).toString("base64"), {
    account: ACCOUNT, keyData: KEY_DATA, credentialId: CRED_ID, profile: P,
    assert: async (challenge) => { seen.push(challenge); return { credentialId: CRED_ID, authenticatorData, clientDataJSON, signature, userHandle: null, prf: null }; },
  }, { networkPassphrase: shield.networkPassphrase, expirationLedger: entry.credentials.expiration });
  assert.equal(seen.length, 1);
  assert.deepEqual(Buffer.from(out, "base64"), Buffer.from(entryBytes));
  // And the payload builder alone gives the same signature value.
  const rebuilt = passkeyAuthPayload({ ruleIds: [0, 1], verifier: P.webauthnVerifier, keyData: KEY_DATA, authenticatorData, clientDataJSON, signature });
  assert.deepEqual(Buffer.from(encodeScVal(rebuilt)), Buffer.from(encodeScVal(entry.credentials.signature)));
  assert.ok(rawToDer(signature).length >= 70);
});

test("a disallowed tree is refused before any passkey prompt", async () => {
  const transfer = entry.root.subs[0];
  const toGuardian = { fn: { kind: "contract", call: { ...transfer.fn.call, args: [transfer.fn.call.args[0], { type: "address", value: manifest.testnetDeployment.testAccount.guardian.split(" ")[0] }, transfer.fn.call.args[2]] } }, subs: [] };
  const bare = { ...entry, root: { ...entry.root, subs: [] } };
  const cases = [
    { root: toGuardian }, // transfer elsewhere, and bare
    { root: { fn: { kind: "contract", call: { ...entry.root.fn.call, fn: "set_admin" } }, subs: [] } },
    { root: { fn: { kind: "contract", call: { contract: "CBPEVGBQFW2FDHACDFJVIAHEYFVZII67DA6M7UUI2QDGG5A3DDB5MBR4", fn: "transact", args: [] } }, subs: [] } },
    { root: { ...entry.root, subs: [{ fn: { kind: "contract", call: { ...transfer.fn.call, contract: P.pools[1].token } }, subs: [] }] } },
    { root: transfer }, // a bare transfer into the pool without its transact
  ];
  for (const c of cases) {
    assert.throws(() => passkeyRuleIds(ACCOUNT, c.root, P), (e) => isPrivateError(e, "INVALID_INPUT"));
  }
  assert.deepEqual(passkeyRuleIds(ACCOUNT, bare.root, P), [0]); // transact alone (a non-deposit) is allowed by the account; the relay refuses it
  let prompted = false;
  const other = { ...entry, credentials: { ...entry.credentials, address: "CCNIIIKIXH7N535W2NHCVGOY34LBROUTAW2H3CPSRRSJ7JDN6JSEM7Y6", signature: { type: "void" } } };
  await assert.rejects(signPasskeyAuthEntry(Buffer.from(encodeAuthEntry(other)).toString("base64"), {
    account: ACCOUNT, keyData: KEY_DATA, credentialId: CRED_ID, profile: P, assert: async () => { prompted = true; },
  }, { networkPassphrase: shield.networkPassphrase, expirationLedger: 1 }), (e) => isPrivateError(e, "INVALID_INPUT"));
  await assert.rejects(signPasskeyAuthEntry(Buffer.from(encodeAuthEntry(entry)).toString("base64"), {
    account: ACCOUNT, keyData: KEY_DATA, credentialId: CRED_ID, profile: P, assert: async () => { prompted = true; },
  }, { networkPassphrase: "Public Global Stellar Network ; September 2015", expirationLedger: 1 }), (e) => isPrivateError(e, "MAINNET_BLOCKED"));
  assert.equal(prompted, false);
});

test("the SDK's constructor arguments equal the deployed test account's", async () => {
  const d = readInvokeEnvelope(Buffer.from(deploy.envelopeXdr, "base64"));
  assert.equal(d.func.kind, "create-v2");
  assert.equal(toHex(d.func.create.wasmHash), P.accountWasmHash);
  const record = { publicKey: toHex(KEY_DATA.subarray(0, 65)), credentialId: Buffer.from(CRED_ID).toString("base64url"), guardian: deploy.guardian };
  const ours = constructorArgs(record, P);
  assert.equal(ours.length, d.func.create.args.length);
  ours.forEach((v, i) => assert.deepEqual(Buffer.from(encodeScVal(v)), Buffer.from(encodeScVal(d.func.create.args[i])), `arg ${i}`));
  // Our deployments are made by the guardian (part 1's was made by a deployer key): the address differs, salt rule is the same.
  const ourAddress = await passkeyAccountAddress(deploy.guardian, CRED_ID);
  assert.match(ourAddress, /^C[A-Z2-7]{55}$/);
  assert.notEqual(ourAddress, ACCOUNT);
});
