/**
 * The `personal-passkey-v1` account profile on Stellar Testnet.
 *
 * Copied from stealthbridge-contracts deployments/testnet/personal-passkey-account.v1.json
 * (contracts 7cba6a8, a0c89ac); tests/fixtures/personal-passkey-account.v1.json is
 * that manifest verbatim and tests/passkey-profile.test.mjs fails on any drift.
 * `webauthn.rpId` is the single RP ID value (owner decision D1): read it from
 * here, never hard-code another.
 */
import type { PrivateAsset } from "../private/types.js";

export interface PasskeyPool {
  readonly asset: PrivateAsset;
  readonly pool: string;
  /** The pool token's Stellar Asset Contract. */
  readonly token: string;
  /** Context rule id for `transact` on `pool` (passkey signer). */
  readonly poolRule: number;
  /** Context rule id for the deposit transfer on `token` (passkey signer, spending limit). */
  readonly tokenRule: number;
  /** Default daily limit in token base units (7 decimals). */
  readonly dailyLimit: string;
}

export interface PasskeyProfile {
  readonly profile: "personal-passkey-v1";
  readonly network: "testnet";
  readonly networkPassphrase: string;
  readonly webauthn: { readonly rpId: string; readonly origin: string; readonly userVerification: "required" };
  readonly accountWasmHash: string;
  readonly webauthnVerifier: string;
  readonly spendingLimitPolicy: string;
  /** Every locked pool must run this pool WASM (checked by the constructor). */
  readonly poolWasmHash: string;
  readonly periodLedgers: number;
  /** In constructor order: this order fixes the rule ids. */
  readonly pools: readonly PasskeyPool[];
  /** Context rule id for `rotate_passkey` on the account (guardian signer). */
  readonly recoveryRule: number;
  /** The test instance deployed in E1 part 1 (disposable test passkey). */
  readonly testAccount: string;
}

export const PERSONAL_PASSKEY_TESTNET: PasskeyProfile = Object.freeze({
  profile: "personal-passkey-v1",
  network: "testnet",
  networkPassphrase: "Test SDF Network ; September 2015",
  webauthn: Object.freeze({ rpId: "stealthbridge.vercel.app", origin: "https://stealthbridge.vercel.app", userVerification: "required" as const }),
  accountWasmHash: "a1ee8e73f66539f0f4925f779d302872f4421e95f2836895b1373a97084aa40c",
  webauthnVerifier: "CCNIIIKIXH7N535W2NHCVGOY34LBROUTAW2H3CPSRRSJ7JDN6JSEM7Y6",
  spendingLimitPolicy: "CBPEVGBQFW2FDHACDFJVIAHEYFVZII67DA6M7UUI2QDGG5A3DDB5MBR4",
  poolWasmHash: "12f113fd0c65d9270b2b0d1f140228ceaa2534fa2f8da595336aa4db96848fa1",
  periodLedgers: 17280,
  pools: Object.freeze([
    Object.freeze({ asset: "XLM" as const, pool: "CCVQ542UHTVJ7IMRH4A4X5IPPY5FTOHONQLFXBKRAOTSQBIIBW7RR3ZI", token: "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC", poolRule: 0, tokenRule: 1, dailyLimit: "1000000000" }),
    Object.freeze({ asset: "EURC" as const, pool: "CC3ON5MXB3BC6GIOUG55XKGZWOI6J7D62FROSO7ELUNPP6R2AQMJHLXZ", token: "CCUUDM434BMZMYWYDITHFXHDMIVTGGD6T2I5UKNX5BSLXLW7HVR4MCGZ", poolRule: 2, tokenRule: 3, dailyLimit: "1000000000" }),
    Object.freeze({ asset: "USDC" as const, pool: "CAUNYGM7IKHPSSORJ2Z5WJMN27PWDTCXVLOWJIS4PVS7UXX3CF27O2QC", token: "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA", poolRule: 4, tokenRule: 5, dailyLimit: "1000000000" }),
  ]),
  recoveryRule: 6,
  testAccount: "CC2SGIEGM2ZXJQSS5KSDPAK5XFZU6FIYU7X2HYMRH37BJCKWVUUYFXWS",
});
