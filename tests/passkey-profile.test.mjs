// The SDK's copy of the personal-passkey-v1 manifest must not drift from the
// contracts repo's (tests/fixtures/personal-passkey-account.v1.json is that
// file verbatim). webauthn.rpId is the one RP ID value (D1).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { PERSONAL_PASSKEY_TESTNET as P } from "../dist/passkey/index.js";

const m = JSON.parse(readFileSync(new URL("./fixtures/personal-passkey-account.v1.json", import.meta.url), "utf8"));

test("profile constants equal the contracts manifest", () => {
  assert.equal(P.profile, m.profile);
  assert.equal(P.networkPassphrase, m.networkPassphrase);
  assert.equal(P.webauthn.rpId, m.webauthn.rpId);
  assert.equal(P.webauthn.origin, m.webauthn.origin);
  assert.equal(P.webauthn.userVerification, m.webauthn.userVerification);
  assert.equal(P.accountWasmHash, m.contracts.account.wasmSha256);
  assert.equal(P.webauthnVerifier, m.testnetDeployment.webauthnVerifier.id);
  assert.equal(P.spendingLimitPolicy, m.testnetDeployment.spendingLimitPolicy.id);
  assert.equal(P.poolWasmHash, m.testnetDeployment.testAccount.poolWasmSha256);
  assert.equal(P.periodLedgers, m.dailyLimitPeriodLedgers);
  assert.equal(P.testAccount, m.testnetDeployment.testAccount.id);
});

test("rule ids and contracts match the manifest's rules, in constructor order", () => {
  const rules = m.testnetDeployment.testAccount.rules;
  const target = (r) => /\(([^)]*\s)?([A-Z0-9]{56})\)/.exec(r.context)?.[2];
  for (const p of P.pools) {
    assert.equal(target(rules[p.poolRule]), p.pool);
    assert.match(rules[p.poolRule].context, new RegExp(`${p.asset} pool`));
    assert.equal(target(rules[p.tokenRule]), p.token);
    assert.equal(rules[p.tokenRule].policy, "spending limit");
    assert.equal(p.dailyLimit, "1000000000");
  }
  assert.equal(rules[P.recoveryRule].signer, "Delegated(guardian)");
  assert.equal(rules[P.recoveryRule].allows, "rotate_passkey");
  assert.equal(rules.length, P.pools.length * 2 + 1);
  assert.ok(Object.isFrozen(P) && Object.isFrozen(P.pools) && P.pools.every(Object.isFrozen));
});
