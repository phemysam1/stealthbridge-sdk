// What npmjs.com shows for this package: README, licence, description and
// keywords. These checks keep the npm page true as the SDK changes; a release
// runs `npm run verify`, so a stale page cannot be published.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";

const read = (path) => readFile(new URL(`../${path}`, import.meta.url), "utf8");
const pkg = JSON.parse(await read("package.json"));
const readme = await read("README.md");
const changelog = await read("CHANGELOG.md");
const license = await read("LICENSE");

test("README links and images are absolute so they render on npmjs.com", () => {
  const relativeLinks = [...readme.matchAll(/\]\((?!https?:\/\/|#)([^)]+)\)/g)].map((m) => m[1]);
  const relativeImages = [...readme.matchAll(/<img[^>]+src="(?!https?:\/\/)([^"]+)"/g)].map((m) => m[1]);
  assert.deepEqual(relativeLinks, [], "relative markdown links break on npm");
  assert.deepEqual(relativeImages, [], "relative images break on npm");
});

test("README version table and install line match the package version", () => {
  assert.match(readme, new RegExp("\\| `" + pkg.version.replaceAll(".", "\\.") + "` \\|"), `README version table lacks ${pkg.version}`);
  // The channel is chosen by the release workflow from the version (stable → latest, -beta.N → beta), never pinned here.
  assert.equal(pkg.publishConfig?.tag, undefined);
  assert.doesNotMatch(readme, /after the .* prerelease is published|once npm trusted publishing/i, "stale publication wording");
});

test("CHANGELOG's newest entry is the package version", () => {
  const newest = changelog.match(/^## (\S+)/m)?.[1];
  assert.equal(newest, pkg.version);
});

test("licence field, LICENSE file and README badge agree", () => {
  assert.equal(pkg.license, "Apache-2.0");
  assert.match(license, /Apache License\s+Version 2\.0/);
  assert.match(readme, /license-Apache--2\.0/);
});

test("description and keywords describe the product, not removed features", () => {
  assert.match(pkg.description, /USDC/);
  assert.match(pkg.description, /EURC/);
  for (const k of ["stellar", "usdc", "eurc", "private-payments", "privacy", "zero-knowledge", "stablecoin", "payments", "passkey", "soroban"]) assert.ok(pkg.keywords.includes(k), `missing keyword ${k}`);
  for (const gone of ["smart-account", "corridor", "settlement"]) assert.ok(!pkg.keywords.includes(gone), `stale keyword ${gone}`);
  for (const field of ["homepage", "bugs", "repository"]) assert.ok(pkg[field], `missing ${field}`);
});

test("versions come from changesets: config present and the version script syncs SDK_VERSION", async () => {
  const config = JSON.parse(await read(".changeset/config.json"));
  assert.equal(config.access, "public");
  assert.equal(config.baseBranch, "main");
  assert.match(pkg.scripts["version-packages"], /changeset version && node scripts\/sync-sdk-version\.mjs/);
  assert.match(pkg.scripts.verify, /check:package/);
});
