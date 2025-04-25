import * as snarkjs from "snarkjs";

import { getBlockNumber, readContract, Config as WagmiConfig } from "@wagmi/core";
import { generateNonce, generateRandomness, getExtendedEphemeralPublicKey, poseidonHash } from "@mysten/sui/zklogin";
import { Secp256k1Keypair } from "@mysten/sui/keypairs/secp256k1";
import { fromBase64 } from "@mysten/sui/utils";

import { BN254_MODULUS, DEV_PROVER_URL, MAX_HEADER_LEN, MAX_ISS_LEN_B64, PACK_WIDTH, RSA_MODULUS_BIT_LEN, ZK_LOGIN_REGISTRY_ABI } from "./utils/constants";
import { bytesToHex, encodeAbiParameters, Hex, hexToBytes, keccak256, pad, stringToBytes, toBytes, toHex } from "viem";
import { publicKeyToAddress } from "viem/utils";
import { jwtDecode } from "jwt-decode";
import { chunkArray } from "@mysten/sui/dist/cjs/zklogin/utils";

interface GenerateSignatureParams {
    rpcConfig: WagmiConfig;
    registryAddress: Hex;
    payload: Hex;

    accountIdentifier: Hex;
    expBlockStep?: number;
    keyPair?: Secp256k1Keypair;
    userSalt?: bigint;

    zkLoginCompatibilityCircuitWasmPath: string;
    zkLoginCompatibilityCircuitZkeyPath: string;

    handleGetJwt: (nonce: string) => Promise<string>;
    handleGenerateUserSalt: () => Promise<bigint>;
}

interface GenerateSignatureResponse {
    signature: string;
    keyPair: Secp256k1Keypair;
}

function generateRandomKeyPair() : Secp256k1Keypair {
    return new Secp256k1Keypair();
}

function validateUserSalt(userSalt: bigint) : boolean {
    return userSalt > BigInt(0) && userSalt < BN254_MODULUS;
}

function generateAccountIdentifier(userSalt: bigint, issB64: string) : string {
    if (!issB64) {
        throw new Error("Missing issB64 from JWT");
    }

    return keccak256(
        encodeAbiParameters([
            { name: "addressSeed", type: "uint256" },
            { name: "issB64", type: "bytes" },
        ], [
            BigInt(userSalt),
            toHex(stringToBytes(issB64)),
        ])
    );
}

interface Signature {
    ephemeralSignature: Hex;
    proof?: Proof;
}

interface PoseidonProof {
    a: [bigint, bigint];
    b: [[bigint, bigint], [bigint, bigint]];
    c: [bigint, bigint];
    pubSignals: [bigint, bigint];
}

interface JwtProof {
    a: [bigint, bigint];
    b: [[bigint, bigint], [bigint, bigint]];
    c: [bigint, bigint];
    pubSignals: [bigint];
}

interface ProofParams {
    ephemeralPubkey: [bigint, bigint];
    addressSeed: bigint;
    issB64: string;
    issIndexInPayloadMod4: number;
    headerB64: string;
    expBlock: bigint;
    modulus: bigint[];
    headerKidHint: {
        beforeKid: string;
        kid: string;
        afterKid: string;
    };
}

interface Proof {
    poseidonProof: PoseidonProof;
    jwtProof: JwtProof;
    params: ProofParams;
}

function encodeSignature(signature: Signature): Hex {
    let encodedProof: Hex = "0x";
    if (signature.proof) {
        encodedProof = encodeAbiParameters([
            { name: "proof", type: "tuple", components: [
                { name: "poseidonProof", type: "tuple", components: [
                    { name: "a", type: "uint256[2]" },
                    { name: "b", type: "uint256[2][2]" },
                    { name: "c", type: "uint256[2]" },
                    { name: "pubSignals", type: "uint256[2]" },
                ]},
                { name: "jwtProof", type: "tuple", components: [
                    { name: "a", type: "uint256[2]" },
                    { name: "b", type: "uint256[2][2]" },
                    { name: "c", type: "uint256[2]" },
                    { name: "pubSignals", type: "uint256[1]" },
                ]},
                { name: "params", type: "tuple", components: [
                    { name: "ephemeralPubkey", type: "uint256[2]" },
                    { name: "addressSeed", type: "uint256" },
                    { name: "issB64", type: "string" },
                    { name: "issIndexInPayloadMod4", type: "uint8" },
                    { name: "headerB64", type: "string" },
                    { name: "expBlock", type: "uint64" },
                    { name: "modulus", type: "uint256[]" },
                    { name: "headerKidHint", type: "tuple", components: [
                        { name: "beforeKid", type: "string" },
                        { name: "kid", type: "string" },
                        { name: "afterKid", type: "string" },
                    ]},
                ]},
            ]},
        ], [signature.proof]);
    }

    return (
        encodeAbiParameters([
            { name: "ephemeralSignature", type: "bytes" },
            { name: "proof", type: "tuple", components: [
                { name: "optionalEncodedProof", type: "bytes" },
            ]},
        ], [
            signature.ephemeralSignature,
            { optionalEncodedProof: encodedProof },
        ])
    );
}

interface CallSuiProverParams {
    jwt: string;
    extendedEphemeralPublicKey: bigint;
    expBlock: number;
    jwtRandomness: bigint;
    salt: bigint;
    keyClaimName: string;
}

interface CallSuiProverResponse {
    proofPoints: {
        a: [string, string, string];
        b: [[string, string], [string, string], [string, string]];
        c: [string, string, string];
    };
    issBase64Details: {
        value: string;
        indexMod4: number;
    };
    headerBase64: string;
    addressSeed: string;
    modulus: string;
    maxEpoch: number;
};

async function callSuiProver(proverUrl: string, params: CallSuiProverParams): Promise<CallSuiProverResponse> {
    const payload = {
        jwt: params.jwt,
        extendedEphemeralPublicKey: params.extendedEphemeralPublicKey.toString(),
        expBlock: params.expBlock,
        jwtRandomness: params.jwtRandomness.toString(),
        salt: params.salt.toString(),
        keyClaimName: params.keyClaimName,
    };

    let response: Response;
    try {
        response = await fetch(proverUrl, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
            },
            body: JSON.stringify(payload),
        });
    } catch (error) {
        throw new Error(`Network error calling prover: ${error instanceof Error ? error.message : String(error)}`);
    }

    if (!response.ok) {
        let errorDetails = `Status: ${response.status}`;
        try {
            const errorBody = await response.text();
            errorDetails += `, Body: ${errorBody}`;
        } catch (e) {
            // Ignore error reading response body
        }
        throw new Error(`Prover request failed. ${errorDetails}`);
    }

    try {
        const responseData: CallSuiProverResponse = await response.json();
        return responseData;
    } catch (error) {
        throw new Error(`Failed to parse prover response as JSON: ${error instanceof Error ? error.message : String(error)}`);
    }
}

async function generateSignature(params: GenerateSignatureParams): Promise<GenerateSignatureResponse> {
    const currentAccount = await readContract(params.rpcConfig, {
        address: params.registryAddress,
        abi: ZK_LOGIN_REGISTRY_ABI,
        functionName: "getAccount",
        args: [params.accountIdentifier],
    });

    if (currentAccount.accountIdentifier === pad('0x')) {
        throw new Error("Account not found");
    }

    const currentBlock = await getBlockNumber(params.rpcConfig);

    const shouldCreateNewAccount = (() => {
        if (!params.keyPair) {
            return true;
        }

        if (currentAccount.expBlock < currentBlock) {
            return true;
        }

        const pubkey = toHex(params.keyPair.getPublicKey().toRawBytes());
        const address = publicKeyToAddress(pubkey);

        if (address !== currentAccount.ephAddress) {
            return true;
        }

        return false;
    })();

    const keyPair = params.keyPair ?? generateRandomKeyPair();
    const ephemeralSignature = bytesToHex(await keyPair.sign(hexToBytes(params.payload)));

    if (shouldCreateNewAccount) {
        const userSalt = params.userSalt ?? await params.handleGenerateUserSalt();

        if (!validateUserSalt(userSalt)) {
            throw new Error("Invalid user salt");
        }

        const expBlock = Number(currentBlock + (BigInt(params.expBlockStep ?? 100)));
        const randomness = generateRandomness();
        const nonce = generateNonce(keyPair.getPublicKey(), expBlock, randomness);

        const jwt = await params.handleGetJwt(nonce);
        const decodedJwt = jwtDecode(jwt, { header: true });
        const decodedJwtString = JSON.stringify(decodedJwt);
        const match = decodedJwtString.match(/^(.*)"kid":"([^"]*)"(.*)$/);
        if (!match) {
            throw new Error("Could not extract kid from JWT header");
        }
        const [, beforeKid, kid, afterKid] = match;
        const headerKidHint = { beforeKid, kid, afterKid };

        const pubkeyBe = BigInt(toHex(keyPair.getPublicKey().toSuiBytes()));
        const pubkeyBeUpper = pubkeyBe / 2n ** 128n;
        const pubkeyBeLower = pubkeyBe % 2n ** 128n;

        const proverResponse = await callSuiProver(DEV_PROVER_URL, {
            jwt,
            extendedEphemeralPublicKey: BigInt(getExtendedEphemeralPublicKey(keyPair.getPublicKey())),
            expBlock,
            jwtRandomness: BigInt(randomness),
            salt: userSalt,
            keyClaimName: "sub",
        });

        const modulus = fromBase64(proverResponse.modulus);
        const packedModulus = convertBase(modulus, 8, RSA_MODULUS_BIT_LEN, 128);

        const accountIdentifier = generateAccountIdentifier(userSalt, proverResponse.issBase64Details.value);
        if (accountIdentifier !== params.accountIdentifier) {
            throw new Error("Invalid account identifier");
        }

        const zkLoginHash = poseidonHash([
            pubkeyBeUpper,
            pubkeyBeLower,
            BigInt(proverResponse.addressSeed),
            BigInt(expBlock),
            hashAsciiStringToField(proverResponse.issBase64Details.value, MAX_ISS_LEN_B64, PACK_WIDTH),
            BigInt(proverResponse.issBase64Details.indexMod4),
            hashAsciiStringToField(proverResponse.headerBase64, MAX_HEADER_LEN, PACK_WIDTH),
            hashToField(Array.from(modulus).map((el) => BigInt(el)), 8, RSA_MODULUS_BIT_LEN, 128),
        ]);

        const simplePoseidonHash = cumulativePoseidonHash([
            pubkeyBeUpper,
            pubkeyBeLower,
            BigInt(proverResponse.addressSeed),
            BigInt(expBlock),
            ...convertBase(asciiToBigIntArray(proverResponse.issBase64Details.value), 8, MAX_ISS_LEN_B64, PACK_WIDTH),
            BigInt(proverResponse.issBase64Details.indexMod4),
            ...convertBase(asciiToBigIntArray(proverResponse.headerBase64), 8, MAX_HEADER_LEN, PACK_WIDTH),
            ...convertBase(Array.from(modulus).map((el) => BigInt(el)), 8, RSA_MODULUS_BIT_LEN, 128),
        ]);

        const ephemeralSignature = bytesToHex(await keyPair.sign(hexToBytes(params.payload)));
        const proof = await generateSimplePoseidonProof({
            public: {
                zkLoginHash,
                simplePoseidonHash,
            },
            private: {
                ephemeralPublicKey1: pubkeyBeUpper,
                ephemeralPublicKey2: pubkeyBeLower,
                addressSeed: BigInt(proverResponse.addressSeed),
                maxEpoch: proverResponse.maxEpoch,
                issuerBase64: proverResponse.issBase64Details.value,
                indexMod4: proverResponse.issBase64Details.indexMod4,
                headerBase64: proverResponse.headerBase64,
                modulus: packedModulus,
            },
            zkLoginCompatibilityCircuitWasmPath: params.zkLoginCompatibilityCircuitWasmPath,
            zkLoginCompatibilityCircuitZkeyPath: params.zkLoginCompatibilityCircuitZkeyPath,
        });

        const signature = encodeSignature({
            ephemeralSignature,
            proof: {
                poseidonProof: proof,
                jwtProof: extractJwtProof(zkLoginHash, proverResponse),
                params: {
                    ephemeralPubkey: [pubkeyBeUpper, pubkeyBeLower],
                    addressSeed: BigInt(proverResponse.addressSeed),
                    issB64: proverResponse.issBase64Details.value,
                    issIndexInPayloadMod4: proverResponse.issBase64Details.indexMod4,
                    headerB64: proverResponse.headerBase64,
                    expBlock: BigInt(expBlock),
                    modulus: packedModulus,
                    headerKidHint,
                },
            },
        });

        return {
            signature,
            keyPair,
        };
    }

    return { signature: encodeSignature({ ephemeralSignature }), keyPair };
}

// Based on https://github.com/iden3/snarkjs/blob/1de7c8a7470c4b10a04fca2cc1037c97767a8211/src/groth16_exportsoliditycalldata.js#L29
export function extractJwtProof(zkLoginHash: bigint, callSuiProverResponse: CallSuiProverResponse): JwtProof {
    return {
        a: [
            BigInt(callSuiProverResponse.proofPoints.a[0]),
            BigInt(callSuiProverResponse.proofPoints.a[1]),
        ],
        b: [
            [
                BigInt(callSuiProverResponse.proofPoints.b[0][1]),
                BigInt(callSuiProverResponse.proofPoints.b[0][0]),
            ],
            [
                BigInt(callSuiProverResponse.proofPoints.b[1][1]),
                BigInt(callSuiProverResponse.proofPoints.b[1][0]),
            ],
        ],
        c: [
            BigInt(callSuiProverResponse.proofPoints.c[0]),
            BigInt(callSuiProverResponse.proofPoints.c[1]),
        ],
        pubSignals: [zkLoginHash],
    };
}

interface GenerateSimplePoseidonProofParams {
    public: {
        zkLoginHash: bigint;
        simplePoseidonHash: bigint;
    };
    private: {
        ephemeralPublicKey1: bigint;
        ephemeralPublicKey2: bigint;
        addressSeed: bigint;
        maxEpoch: number;
        issuerBase64: string;
        indexMod4: number;
        headerBase64: string;
        modulus: bigint[];
    };
    zkLoginCompatibilityCircuitWasmPath: string;
    zkLoginCompatibilityCircuitZkeyPath: string;
}

// TODO: Implement
export async function generateSimplePoseidonProof(params: GenerateSimplePoseidonProofParams): Promise<PoseidonProof> {
    const { proof } = await snarkjs.groth16.fullProve(
        {
            ...params.public,
            ...params.private,
        },
        params.zkLoginCompatibilityCircuitZkeyPath,
        params.zkLoginCompatibilityCircuitWasmPath,
    );

    return {
        a: [
            BigInt(proof.pi_a[0]),
            BigInt(proof.pi_a[1]),
        ],
        b: [
            [
                BigInt(proof.pi_b[0][1]),
                BigInt(proof.pi_b[0][0]),
            ],
            [
                BigInt(proof.pi_b[1][1]),
                BigInt(proof.pi_b[1][0]),
            ],
        ],
        c: [
            BigInt(proof.pi_c[0]),
            BigInt(proof.pi_c[1]),
        ],
        pubSignals: [params.public.zkLoginHash, params.public.simplePoseidonHash],
    };
}

export function hashAsciiStringToField(input: string, maxSize: number, packWidth: number) {
    return hashToField(asciiToBigIntArray(input), 8, maxSize, packWidth);
}

export function hashToField(input: bigint[], inputWidth: number, maxSize: number, packWidth: number) {
	const packed = convertBase(input, inputWidth, maxSize, packWidth);
	return poseidonHash(packed);
}

export function asciiToBigIntArray(input: string) {
    return input.split("").map((char) => BigInt(char.charCodeAt(0)));
}

export function convertBase(input: bigint[]|number[]|Uint8Array, inputWidth: number, maxSize: number, outputWidth: number) {
    if (input.length * inputWidth > maxSize) {
        throw new Error(`Bytes are longer than ${maxSize} bytes`);
    }

    const paddedBytes = new Uint8Array(maxSize / 8);
    paddedBytes.fill(0);
    paddedBytes.set(Array.from<bigint|number>(input).flatMap((value) => Array.from(toBytes(value, { size: inputWidth / 8 }))), 0);

	const chunkSize = outputWidth / 8;
	return chunkArray(Array.from(paddedBytes), chunkSize).map((chunk) => BigInt(toHex(new Uint8Array(chunk))));
}

export function cumulativePoseidonHash(input: bigint[]) {
    let val = 0n;

    for (const el of input) {
        val = poseidonHash([val, el]);
    }

    return val;
}

