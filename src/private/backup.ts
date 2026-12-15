/**
 * Passphrase-protected backup file for shielded keys.
 *
 * PBKDF2-HMAC-SHA256 (600,000 iterations, OWASP 2023) stretches the
 * passphrase into an AES-256-GCM key; the header is bound as associated data
 * so it cannot be edited without failing decryption.
 */
import { PrivateError } from "./errors.js";
import type { ShieldedKeySource } from "./types.js";
import { toBase64 } from "./sep53.js";

export const BACKUP_KIND = "stealthbridge-shielded-keys" as const;
const ITERATIONS = 600_000;

export interface BackupPayload {
  /** G… account the notes belong to (the device address for device keys). */
  owner: string;
  /** The wallet account that connected, which may differ from `owner`. */
  wallet: string;
  keySource: ShieldedKeySource;
  /** Device Ed25519 seed, base64; for every source but `wallet-message`. */
  deviceSeed?: string;
  /** Key of the upstream encrypted note database, base64. */
  databaseKey: string;
  createdAt: string;
}

interface BackupFile {
  kind: typeof BACKUP_KIND;
  version: 1;
  kdf: { name: "PBKDF2"; hash: "SHA-256"; iterations: number; salt: string };
  cipher: { name: "AES-GCM"; iv: string };
  ciphertext: string;
}

const fromB64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

async function passphraseKey(passphrase: string, salt: Uint8Array, iterations: number): Promise<CryptoKey> {
  if (passphrase.length < 12) throw new PrivateError("INVALID_INPUT", "Use a passphrase of at least 12 characters.");
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(passphrase), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt: salt as BufferSource, iterations },
    base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

function header(file: Omit<BackupFile, "ciphertext">): Uint8Array {
  return new TextEncoder().encode(JSON.stringify([file.kind, file.version, file.kdf, file.cipher]));
}

export async function encryptBackup(payload: BackupPayload, passphrase: string): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const head = {
    kind: BACKUP_KIND as typeof BACKUP_KIND, version: 1 as const,
    kdf: { name: "PBKDF2" as const, hash: "SHA-256" as const, iterations: ITERATIONS, salt: toBase64(salt) },
    cipher: { name: "AES-GCM" as const, iv: toBase64(iv) },
  };
  const key = await passphraseKey(passphrase, salt, ITERATIONS);
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: header(head) as BufferSource }, key,
    new TextEncoder().encode(JSON.stringify(payload)));
  return JSON.stringify({ ...head, ciphertext: toBase64(new Uint8Array(ct)) } satisfies BackupFile);
}

export async function decryptBackup(text: string, passphrase: string): Promise<BackupPayload> {
  let file: BackupFile;
  try { file = JSON.parse(text) as BackupFile; } catch { throw new PrivateError("INVALID_INPUT", "This is not a StealthBridge key backup."); }
  if (file?.kind !== BACKUP_KIND || file.version !== 1 || file.kdf?.name !== "PBKDF2" || file.cipher?.name !== "AES-GCM"
    || !Number.isInteger(file.kdf.iterations) || file.kdf.iterations < 100_000 || file.kdf.iterations > 10_000_000) {
    throw new PrivateError("INVALID_INPUT", "This is not a StealthBridge key backup.");
  }
  const { ciphertext, ...head } = file;
  const key = await passphraseKey(passphrase, fromB64(file.kdf.salt), file.kdf.iterations);
  let plain: ArrayBuffer;
  try {
    plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromB64(file.cipher.iv) as BufferSource,
      additionalData: header(head) as BufferSource }, key, fromB64(ciphertext) as BufferSource);
  } catch (cause) {
    throw new PrivateError("INVALID_INPUT", "Wrong passphrase, or the backup file is damaged.", { cause });
  }
  const payload = JSON.parse(new TextDecoder().decode(plain)) as BackupPayload;
  if (!payload.owner || !payload.databaseKey || (payload.keySource !== "wallet-message" && !payload.deviceSeed)) {
    throw new PrivateError("INVALID_INPUT", "The backup file is incomplete.");
  }
  return payload;
}
