// After `changeset version`: keep src/index.ts SDK_VERSION equal to package.json.
import { readFileSync, writeFileSync } from "node:fs";
const { version } = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
const path = new URL("../src/index.ts", import.meta.url);
const src = readFileSync(path, "utf8");
const next = src.replace(/export const SDK_VERSION = "[^"]+";/, `export const SDK_VERSION = "${version}";`);
if (next === src && !src.includes(`SDK_VERSION = "${version}"`)) throw new Error("SDK_VERSION not found in src/index.ts");
writeFileSync(path, next);
console.log(`SDK_VERSION = ${version}`);
