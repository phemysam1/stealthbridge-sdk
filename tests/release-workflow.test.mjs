import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { execFileSync } from "node:child_process";

const wf = await readFile(new URL("../.github/workflows/release.yml", import.meta.url), "utf8");
const pkg = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8"));

test("publishing is tag-triggered, provenance, OIDC only (no long-lived token)", () => {
  assert.match(wf, /tags: \["sdk-v\*"\]/);
  assert.match(wf, /id-token: write/);
  assert.match(wf, /npm publish --tag "\$\{CHANNEL\}" --provenance --access public/);
  assert.doesNotMatch(wf, /NODE_AUTH_TOKEN|NPM_TOKEN/);
  assert.equal(pkg.publishConfig.provenance, true);
  assert.equal(pkg.publishConfig.tag, undefined);
});

test("channel by version: stable → latest, -beta.N → beta, anything else refused", () => {
  const block = wf.slice(wf.indexOf("          if echo"), wf.indexOf('          echo "CHANNEL=${CHANNEL}"')).replace(/^ {10}/gm, "");
  const channel = (VERSION) => {
    try {
      return execFileSync("bash", ["-c", `${block}\necho "$CHANNEL"`], { env: { ...process.env, VERSION }, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
    } catch { return "refused"; }
  };
  assert.equal(channel("0.4.0"), "latest");
  assert.equal(channel("0.5.3"), "latest");
  assert.equal(channel("0.5.0-beta.2"), "beta");
  for (const v of ["0.4.0-next.9", "0.5.0-rc.1", "0.5.0-beta", "1.0", "0.0.0-stage"]) assert.equal(channel(v), "refused", v);
});
