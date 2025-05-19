// lib/zklogin.ts
import { Hex } from "viem";
import {
    GOOGLE_CLIENT_ID,
    ZKLOGIN_ZKEY_PATH,
    PROVER_URL,
    ZKLOGIN_SIGNER_ADDRESS,
    ZKLOGIN_WASM_PATH,
    ZKLOGIN_REGISTRY_ADDRESS
} from "./env";

export const zkLoginRegistryAddress = ZKLOGIN_REGISTRY_ADDRESS as Hex;
export const zkLoginSignerAddress = ZKLOGIN_SIGNER_ADDRESS as Hex; // Address of KernelZkLoginSigner
export const proverUrl = PROVER_URL;
export const wasmPath = ZKLOGIN_WASM_PATH;
export const zkeyPath = ZKLOGIN_ZKEY_PATH;
export const googleClientId = GOOGLE_CLIENT_ID;

if (!zkLoginRegistryAddress || !zkLoginSignerAddress || !proverUrl || !wasmPath || !zkeyPath || !googleClientId) {
    console.error("Missing zkLogin environment variables");
    throw new Error("Missing zkLogin environment variables");
}

// Helper to generate user salt (replace with your preferred method)
export function generateUserSalt(): bigint {
    // IMPORTANT: This should be unique per user and persistent.
    // For testing, we generate randomly, but in production, derive it
    // deterministically from user info (e.g., hash of user ID) or
    // let the user provide/manage it securely.
    const randomBytes = crypto.getRandomValues(new Uint8Array(16));
    console.log("randomBytes", randomBytes)
    console.log("Buffer.from(randomBytes)", Buffer.from(randomBytes))
    console.log("Buffer.from(randomBytes).toString('hex')", Buffer.from(randomBytes).toString('hex'))
    return BigInt(`0x${Buffer.from(randomBytes).toString('hex')}`);
}

export const handleGetJwt = async (nonce: string): Promise<string> => {
    return new Promise((resolve, reject) => {
        const popup = window.open(
            `https://accounts.google.com/o/oauth2/v2/auth?` +
            `client_id=${googleClientId}&` +
            `response_type=id_token&` +
            `scope=openid email&` +
            `nonce=${nonce}&` +
            `redirect_uri=${window.location.origin}`,
            "Sign in with Google",
            "width=500,height=600"
        );

        const checkPopup = setInterval(() => {
            if (!popup || popup.closed) {
                clearInterval(checkPopup);
                reject(new Error("Popup was closed"));
                return;
            }

            try {
                if (popup.location.href.includes("id_token=")) {
                    const params = new URLSearchParams(popup.location.hash.substring(1));
                    const jwt = params.get("id_token");
                    if (!jwt) {
                        reject(new Error("No JWT found in response"));
                        return;
                    }
                    popup.close();
                    clearInterval(checkPopup);
                    resolve(jwt);
                }
            } catch (e) {
                // Cross-origin errors will be thrown until the redirect happens
            }
        }, 500);
    });
};
