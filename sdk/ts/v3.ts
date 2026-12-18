// SPDX-License-Identifier: MIT
/**
 * v3 (extension paper) client-side SDK module.
 *
 * Generates a ZKLogin Compatibility proof for the static/dynamic split
 * circuit (`zk_login_compatibility_v3_modf.circom`, 31,761 constraints,
 * 3 public inputs) using the folded-modulus pattern (zkLogin V2:
 * modulus_F = hash_to_field(modulus, 2048, 248) replaces the 16-limb chain).
 *
 * Flow (mirrors `generateZkLoginProofParams` from index.ts):
 *   1. Call the Sui ZKLogin prover with the (real) JWT -> jwtProof inputs.
 *   2. Compute h1 (zkLoginHash), h2 (folded-modulus cumulative hash) and
 *      h2Static (digest of issuer, indexMod4, header, modulus_F).
 *   3. Groth16 fullProve with the v3 wasm/zkey artifacts (3 public signals).
 *
 * The public-ceremony ptau for the final v3 zkey and a real OAuth JWT are
 * required for the production end-to-end flow (see ROADMAP_6_MESES.md).
 */
import * as snarkjs from "snarkjs";

import { genAddressSeed, poseidonHash } from "@mysten/sui/zklogin";
import { Secp256k1Keypair } from "@mysten/sui/keypairs/secp256k1";

import { toHex } from "viem";
import { jwtDecode } from "jwt-decode";

import {
    MAX_HEADER_LEN,
    MAX_ISS_LEN_B64,
    PACK_WIDTH,
    RSA_MODULUS_BIT_LEN,
} from "./utils/constants";
import {
    asciiToBigIntArray,
    convertBase,
    cumulativePoseidonHash,
    hashAsciiStringToField,
    hashToField,
} from "./index";
import type { PoseidonProof } from "./index";

/**
 * Parameters for calling the Sui ZKLogin Prover service (v3 re-declaration;
 * kept local on purpose, matching the v1 SDK surface).
 */
interface CallSuiProverParams {
    jwt: string;
    extendedEphemeralPublicKey: bigint;
    expTimestamp: number;
    jwtRandomness: bigint;
    salt: bigint;
    keyClaimName: string;
}

/** Response structure from the Sui ZKLogin Prover service. */
interface CallSuiProverResponse {
    proofPoints: {
        a: [string, string, string];
        b: [[string, string], [string, string], [string, string]];
        c: [string, string, string];
    };
    issBase64Details: { value: string; indexMod4: number };
    headerBase64: string;
}

/**
 * Calls the Sui ZKLogin Prover service to generate the JWT proof part.
 * @param proverUrl - The URL of the prover service.
 * @param params - Parameters required by the prover.
 * @returns The response from the prover service.
 */
export async function callSuiProver(proverUrl: string, params: CallSuiProverParams): Promise<CallSuiProverResponse> {
    const payload = {
        jwt: params.jwt,
        extendedEphemeralPublicKey: params.extendedEphemeralPublicKey.toString(),
        maxEpoch: params.expTimestamp,
        jwtRandomness: params.jwtRandomness.toString(),
        salt: params.salt.toString(),
        keyClaimName: params.keyClaimName,
    };

    let response: Response;
    try {
        response = await fetch(proverUrl, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload),
        });
    } catch (error) {
        throw new Error(`Network error calling prover: ${error instanceof Error ? error.message : String(error)}`);
    }

    if (!response.ok) {
        let errorDetails = `Status: ${response.status}`;
        try {
            errorDetails += `, Body: ${await response.text()}`;
        } catch (e) {
            // Ignore error reading response body
        }
        throw new Error(`Prover request failed. ${errorDetails}`);
    }

    try {
        return (await response.json()) as CallSuiProverResponse;
    } catch (error) {
        throw new Error(`Failed to parse prover response as JSON: ${error instanceof Error ? error.message : String(error)}`);
    }
}

/** v3 hashes (pure computation, testable against crypto/src/main.rs). */
export interface V3Hashes {
    /** h1 = zkLoginHash(epk, addressSeed, maxEpoch, iss, indexMod4, hdr, modulus_F). */
    h1: bigint;
    /** h2 = folded-modulus cumulative hash (dynamic + static parts). */
    h2: bigint;
    /** h2Static = cumulative hash of (issuer, indexMod4, header, modulus_F). */
    h2Static: bigint;
    /** modulus_F = hash_to_field(modulus, 2048, 248). */
    modulusF: bigint;
}

/**
 * Computes the v3 hashes from the prover response and JWT data.
 * Independent of key material except epk limbs / addressSeed.
 */
export function computeV3Hashes(params: {
    pubkeyBeUpper: bigint;
    pubkeyBeLower: bigint;
    addressSeed: bigint;
    expTimestamp: number;
    modulusBytes: Uint8Array;
    issBase64DetailsValue: string;
    issBase64DetailsIndexMod4: number;
    headerBase64: string;
}): V3Hashes {
    const { pubkeyBeUpper, pubkeyBeLower, addressSeed, expTimestamp, modulusBytes, issBase64DetailsValue, issBase64DetailsIndexMod4, headerBase64 } = params;

    const modulusF = hashToField(Array.from(modulusBytes, (b) => BigInt(b)), 8, RSA_MODULUS_BIT_LEN, PACK_WIDTH);

    const h1 = poseidonHash([
        pubkeyBeUpper, pubkeyBeLower, addressSeed, BigInt(expTimestamp),
        hashAsciiStringToField(issBase64DetailsValue, MAX_ISS_LEN_B64 * 8, PACK_WIDTH),
        BigInt(issBase64DetailsIndexMod4),
        hashAsciiStringToField(headerBase64, MAX_HEADER_LEN * 8, PACK_WIDTH),
        modulusF,
    ]);

    const packedIss = convertBase(asciiToBigIntArray(issBase64DetailsValue, MAX_ISS_LEN_B64), 8, MAX_ISS_LEN_B64 * 8, PACK_WIDTH);
    const packedHdr = convertBase(asciiToBigIntArray(headerBase64, MAX_HEADER_LEN), 8, MAX_HEADER_LEN * 8, PACK_WIDTH);
    const indexMod4 = BigInt(issBase64DetailsIndexMod4);

    const h2Static = cumulativePoseidonHash([...packedIss, indexMod4, ...packedHdr, modulusF]);
    const h2 = cumulativePoseidonHash([pubkeyBeUpper, pubkeyBeLower, addressSeed, BigInt(expTimestamp), ...packedIss, indexMod4, ...packedHdr, modulusF]);

    return { h1, h2, h2Static, modulusF };
}

/** Parameters for v3 proof generation. */
export interface GenerateV3ProofParams {
    /** Endpoint of the Sui prover service. */
    proverUrl?: string;
    /** The ephemeral keypair used for the ZKLogin session. */
    keyPair: Secp256k1Keypair;
    /** The user salt associated with the account identifier. */
    userSalt: bigint;
    /** Unix timestamp by which the ephemeral key expires. */
    expTimestamp: number;
    /** The 16-byte randomness (base64) used to derive the nonce. */
    randomness: string;
    /** The real JWT (obtained via OAuth with the nonce). */
    jwt: string;
    /** RSA modulus (base64url n) of the JWT signing key. */
    modulus: string;
    /** Path to the v3 circuit WASM. */
    v3CircuitWasmPath: string;
    /** Path to the v3 circuit zkey. */
    v3CircuitZkeyPath: string;
}

/** Result of v3 proof generation. */
export interface GenerateV3ProofResponse {
    /** Groth16 proof with the 3 v3 public signals (h1, h2, h2Static). */
    poseidonProof: PoseidonProof;
    /** v3 hashes. */
    hashes: V3Hashes;
    /** Account identifier (addressSeed). */
    accountIdentifier: bigint;
    /** Public signals as plain strings (for contracts / calldata). */
    publicSignals: [string, string, string];
}

/**
 * Generates the v3 Compatibility proof for a given (real) JWT.
 * Requires the v3 artifacts (wasm + zkey) and a modulus from the JWK.
 */
export async function generateV3Proof(params: GenerateV3ProofParams): Promise<GenerateV3ProofResponse> {
    const {
        proverUrl = "https://prover.mystenlabs.com/v1",
        keyPair,
        userSalt,
        expTimestamp,
        randomness,
        jwt,
        modulus,
        v3CircuitWasmPath,
        v3CircuitZkeyPath,
    } = params;

    const pubkeyBeBytes = keyPair.getPublicKey().toSuiBytes();
    const pubkeyBe = BigInt(toHex(pubkeyBeBytes));
    const pubkeyBeUpper = pubkeyBe / (2n ** 128n);
    const pubkeyBeLower = pubkeyBe % (2n ** 128n);

    const proverResponse = await callSuiProver(proverUrl, {
        jwt,
        extendedEphemeralPublicKey: pubkeyBe,
        expTimestamp,
        jwtRandomness: BigInt(randomness),
        salt: userSalt,
        keyClaimName: "sub",
    });

    const decodedJwt = jwtDecode<{ sub: string; aud: string }>(jwt);
    const addressSeed = BigInt(genAddressSeed(userSalt, "sub", decodedJwt.sub, decodedJwt.aud).toString());

    const modulusBytes = new Uint8Array(Buffer.from(modulus, "base64"));
    const hashes = computeV3Hashes({
        pubkeyBeUpper,
        pubkeyBeLower,
        addressSeed,
        expTimestamp,
        modulusBytes,
        issBase64DetailsValue: proverResponse.issBase64Details.value,
        issBase64DetailsIndexMod4: proverResponse.issBase64Details.indexMod4,
        headerBase64: proverResponse.headerBase64,
    });

    const inputs = {
        expectedAllInputsHash: hashes.h1.toString(),
        expectedSimplePoseidonHash: hashes.h2.toString(),
        expectedStaticHash: hashes.h2Static.toString(),
        ephemeralPublicKey1: pubkeyBeUpper.toString(),
        ephemeralPublicKey2: pubkeyBeLower.toString(),
        addressSeed: addressSeed.toString(),
        maxEpoch: expTimestamp.toString(),
        issuerBase64: asciiToBigIntArray(proverResponse.issBase64Details.value, MAX_ISS_LEN_B64),
        indexMod4: BigInt(proverResponse.issBase64Details.indexMod4).toString(),
        headerBase64: asciiToBigIntArray(proverResponse.headerBase64, MAX_HEADER_LEN),
        modulus: convertBase(Array.from(modulusBytes), 8, RSA_MODULUS_BIT_LEN, 128).map(String),
    };

    const { proof, publicSignals } = await snarkjs.groth16.fullProve(inputs, v3CircuitWasmPath, v3CircuitZkeyPath);

    const publicSignalsBig: [bigint, bigint, bigint] = [BigInt(publicSignals[0]), BigInt(publicSignals[1]), BigInt(publicSignals[2])];
    if (publicSignalsBig[0] !== hashes.h1) throw new Error("v3 public signal #1 (h1) mismatch");
    if (publicSignalsBig[1] !== hashes.h2) throw new Error("v3 public signal #2 (h2) mismatch");
    if (publicSignalsBig[2] !== hashes.h2Static) throw new Error("v3 public signal #3 (h2Static) mismatch");

    const poseidonProof: PoseidonProof = {
        a: [BigInt(proof.pi_a[0]), BigInt(proof.pi_a[1])],
        b: [[BigInt(proof.pi_b[0][1]), BigInt(proof.pi_b[0][0])], [BigInt(proof.pi_b[1][1]), BigInt(proof.pi_b[1][0])]],
        c: [BigInt(proof.pi_c[0]), BigInt(proof.pi_c[1])],
        pubSignals: [publicSignalsBig[0], publicSignalsBig[1]],
    };

    return {
        poseidonProof,
        hashes,
        accountIdentifier: addressSeed,
        publicSignals: [publicSignalsBig[0].toString(), publicSignalsBig[1].toString(), publicSignalsBig[2].toString()],
    };
}

/**
 * Encodes the v3 routine calldata (dynamic path): ephemeral key, addressSeed,
 * maxEpoch and kid. The static part (issuer/header/modulus) is NOT re-sent:
 * the v3 design caches it at registration and re-verifies only h2Static.
 * @returns Tuple [ephemeralPublicKey, addressSeed, maxEpoch, kid] (design ref).
 */
export function encodeV3RoutineParams(params: {
    pubkeyBeUpper: bigint;
    pubkeyBeLower: bigint;
    addressSeed: bigint;
    expTimestamp: number;
    kid: string;
}): { ephemeralPublicKey: [bigint, bigint]; addressSeed: bigint; maxEpoch: bigint; kid: string } {
    return {
        ephemeralPublicKey: [params.pubkeyBeUpper, params.pubkeyBeLower],
        addressSeed: params.addressSeed,
        maxEpoch: BigInt(params.expTimestamp),
        kid: params.kid,
    };
}