import type { Hex } from "viem";

export const ZERODEV_PROJECT_ID: string = process.env.NEXT_PUBLIC_ZERODEV_PROJECT_ID || "";

export const ZKLOGIN_REGISTRY_ADDRESS = process.env.NEXT_PUBLIC_ZKLOGIN_REGISTRY_ADDRESS as Hex;
export const ZKLOGIN_SIGNER_ADDRESS = process.env.NEXT_PUBLIC_ZKLOGIN_SIGNER_ADDRESS as Hex;

export const PROVER_URL: string = process.env.NEXT_PUBLIC_PROVER_URL || "";
export const ZKLOGIN_WASM_PATH: string = process.env.NEXT_PUBLIC_ZKLOGIN_WASM_PATH || "";
export const ZKLOGIN_ZKEY_PATH: string = process.env.NEXT_PUBLIC_ZKLOGIN_ZKEY_PATH || "";

export const GOOGLE_CLIENT_ID: string = process.env.NEXT_PUBLIC_GOOGLE_CLIENT_ID || "";
export const NGROK_URL: string = process.env.NEXT_PUBLIC_NGROK_URL || "";

// Simple validation helper (throws if missing non-empty required env)
function assertEnv(name: string, value: string | undefined): asserts value {
    if (!value) {
        throw new Error(`Missing env variable: ${name}`);
    }
}

assertEnv("NEXT_PUBLIC_ZERODEV_PROJECT_ID", ZERODEV_PROJECT_ID);
assertEnv("NEXT_PUBLIC_ZKLOGIN_REGISTRY_ADDRESS", ZKLOGIN_REGISTRY_ADDRESS);
assertEnv("NEXT_PUBLIC_ZKLOGIN_SIGNER_ADDRESS", ZKLOGIN_SIGNER_ADDRESS);
assertEnv("NEXT_PUBLIC_PROVER_URL", PROVER_URL);
assertEnv("NEXT_PUBLIC_ZKLOGIN_WASM_PATH", ZKLOGIN_WASM_PATH);
assertEnv("NEXT_PUBLIC_ZKLOGIN_ZKEY_PATH", ZKLOGIN_ZKEY_PATH);
assertEnv("NEXT_PUBLIC_GOOGLE_CLIENT_ID", GOOGLE_CLIENT_ID); 
assertEnv("NEXT_PUBLIC_NGROK_URL", NGROK_URL);
