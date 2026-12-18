// SPDX-License-Identifier: MIT
/**
 * Validation test: v3 SDK hashes vs the Rust fastcrypto reference.
 *
 * Reference values were produced by (verified run):
 *   cargo run --release -- input-hash data/sample.json   (in crypto/)
 *   -> simpleHashV3 / staticHashV3 / hash (h1)
 * Those values were previously cross-checked against the v3 circuit
 * (out/v3modf proof verification passed with public signals
 *  [h1, h2, h2Static] = [2056…, 8800…, 4618…]).
 *
 * Run: npx tsx test/test_v3_hashes.ts   (from sdk/ts)
 */
import { computeV3Hashes } from "../v3.js";

// --- Input data (synthetic, from crypto/data/sample.json as processed by main.rs) ---
const BN254_PRIME = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const EPK_UPPER = 88037818797348864633775962929395378352780n;
const EPK_LOWER = 212024586504414024731562678936546540699n;
// main.rs reduces the address seed modulo the BN254 field (Bn254Fr::from)
const ADDRESS_SEED = 123456789012345678901234567890123456789012345678901234567890123456789012345678n % BN254_PRIME;
const MAX_EPOCH = 90000000;
const INDEX_MOD_4 = 0;
const ISSUER_B64 = 'ImlzcyI6Imh0dHBzOi8vYWNjb3VudHMuZ29vZ2xlLmNvbSIs';
const HEADER_B64 = 'eyJhbGciOiJSUzI1NiIsImtpZCI6InN5bnRoZXRpYy10ZXN0LWtpZCJ9';
// modulus from sample.json: base64url-decode = 0xFF * 255 + 0xED (256 bytes)
const MODULUS_BYTES = new Uint8Array([...Array(255).fill(0xff), 0xed]);

// --- Reference values from main.rs (fastcrypto, validated on-chain) ---
const REF_H1 = 20560443802224915134204345820725584833092497502893780859818092520985695846574n;
const REF_H2 = 8800387307794687889167281022026811007896226648198453132911749602884504999105n;
const REF_H2_STATIC = 4618139700044784167302127261857417976714752710886737296466621894694309347740n;

let failures = 0;
const check = (name: string, got: bigint, expected: bigint) => {
    const ok = got === expected;
    if (!ok) failures++;
    console.log(`${ok ? "PASS" : "FAIL"}  ${name}`);
    if (!ok) console.log(`      got       ${got}\n      expected ${expected}`);
};

const hashes = computeV3Hashes({
    pubkeyBeUpper: EPK_UPPER,
    pubkeyBeLower: EPK_LOWER,
    addressSeed: ADDRESS_SEED,
    expTimestamp: MAX_EPOCH,
    modulusBytes: MODULUS_BYTES,
    issBase64DetailsValue: ISSUER_B64,
    issBase64DetailsIndexMod4: INDEX_MOD_4,
    headerBase64: HEADER_B64,
});

check("h1 (zkLoginHash)", hashes.h1, REF_H1);
check("h2 (folded-modulus v3)", hashes.h2, REF_H2);
check("h2Static (static digest)", hashes.h2Static, REF_H2_STATIC);

if (failures === 0) {
    console.log("\nAll v3 hash checks passed — SDK v3 matches the Rust fastcrypto reference.");
} else {
    console.log(`\n${failures} check(s) FAILED`);
    process.exit(1);
}