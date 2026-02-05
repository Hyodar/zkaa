// lib/zklogin.ts
import { Hex } from "viem";
import { ZKLOGIN_CONFIG, GOOGLE_CONFIG, APP_CONFIG } from "./env";

// Constants
const ZKLOGIN_REGISTRY_ADDRESS = ZKLOGIN_CONFIG.REGISTRY_ADDRESS as Hex;
const ZKLOGIN_SIGNER_ADDRESS = ZKLOGIN_CONFIG.SIGNER_ADDRESS as Hex;
const PROVER_URL = ZKLOGIN_CONFIG.PROVER_URL;
const WASM_PATH = ZKLOGIN_CONFIG.WASM_PATH;
const ZKEY_PATH = ZKLOGIN_CONFIG.ZKEY_PATH;
const GOOGLE_CLIENT_ID = GOOGLE_CONFIG.CLIENT_ID;
const BASE_URL = APP_CONFIG.BASE_URL;

// Validate all required configurations at module load
const REQUIRED_CONFIGS = {
    ZKLOGIN_REGISTRY_ADDRESS,
    ZKLOGIN_SIGNER_ADDRESS,
    PROVER_URL,
    WASM_PATH,
    ZKEY_PATH,
    GOOGLE_CLIENT_ID
};

const missingConfigs = Object.entries(REQUIRED_CONFIGS)
    .filter(([_, value]) => !value)
    .map(([key]) => key);

if (missingConfigs.length > 0) {
    throw new Error(
        `❌ Missing zkLogin configuration values: ${missingConfigs.join(', ')}\n` +
        `🔧 Please check your environment variables and ensure all required values are set.`
    );
}

/**
 * Generate a cryptographically secure user salt
 * 
 * IMPORTANT: In production, this should be:
 * 1. Deterministic based on user identity (e.g., hash of email)
 * 2. Or securely stored and retrieved per user
 * 3. Never regenerated for the same user
 */
export function generateUserSalt(): bigint {
    if (typeof window === 'undefined') {
        throw new Error('generateUserSalt can only be called in browser environment');
    }

    // Use crypto.getRandomValues for cryptographically secure randomness
    const randomBytes = new Uint8Array(16); // 128 bits for strong entropy
    crypto.getRandomValues(randomBytes);
    
    // Convert to hex string
    const hexString = Array.from(randomBytes)
        .map(b => b.toString(16).padStart(2, '0'))
        .join('');
    
    const salt = BigInt(`0x${hexString}`);
    
    if (process.env.NODE_ENV === 'development') {
        console.log('🧂 Generated user salt:', salt.toString());
    }
    
    return salt;
}

/**
 * Enhanced JWT handling with Google OAuth
 * Includes better error handling and timeout management
 */
export const handleGetJwt = async (nonce: string): Promise<string> => {
    return new Promise((resolve, reject) => {
        // Validate nonce
        if (!nonce || typeof nonce !== 'string') {
            reject(new Error('Invalid nonce provided'));
            return;
        }

        const redirectUri = BASE_URL;
        
        // Construct OAuth URL with proper parameters
        const oauthUrl = new URL('https://accounts.google.com/o/oauth2/v2/auth');
        oauthUrl.searchParams.set('client_id', GOOGLE_CLIENT_ID);
        oauthUrl.searchParams.set('response_type', 'id_token');
        oauthUrl.searchParams.set('scope', 'openid email');
        oauthUrl.searchParams.set('nonce', nonce);
        oauthUrl.searchParams.set('redirect_uri', redirectUri);
        
        if (process.env.NODE_ENV === 'development') {
            console.log('🔗 Opening OAuth URL:', oauthUrl.toString());
        }

        // Open popup with improved settings
        const popup = window.open(
            oauthUrl.toString(),
            'zklogin-google-signin',
            'width=500,height=650,scrollbars=yes,resizable=yes,status=yes,location=yes'
        );

        if (!popup) {
            reject(new Error(
                'Failed to open authentication popup. ' +
                'Please ensure popups are allowed for this site.'
            ));
            return;
        }

        // Timeout handling
        const TIMEOUT_DURATION = 5 * 60 * 1000; // 5 minutes
        const timeoutId = setTimeout(() => {
            cleanup();
            reject(new Error('Authentication timed out. Please try again.'));
        }, TIMEOUT_DURATION);

        let isResolved = false;

        const cleanup = () => {
            clearTimeout(timeoutId);
            clearInterval(checkPopup);
            if (popup && !popup.closed) {
                popup.close();
            }
        };

        const checkPopup = setInterval(() => {
            // Check if popup was closed by user
            if (!popup || popup.closed) {
                if (!isResolved) {
                    cleanup();
                    reject(new Error('Authentication was cancelled by user.'));
                }
                return;
            }

            try {
                // Check if we can access popup location (same origin after redirect)
                const url = popup.location.href;
                
                if (url.includes('id_token=')) {
                    const urlObj = new URL(url);
                    
                    // Parse fragment for id_token
                    const fragment = urlObj.hash.substring(1);
                    const params = new URLSearchParams(fragment);
                    const idToken = params.get('id_token');
                    
                    if (!idToken) {
                        cleanup();
                        reject(new Error('Authentication failed: No ID token received'));
                        return;
                    }

                    // Validate JWT format (basic check)
                    const jwtParts = idToken.split('.');
                    if (jwtParts.length !== 3) {
                        cleanup();
                        reject(new Error('Authentication failed: Invalid JWT format'));
                        return;
                    }

                    isResolved = true;
                    cleanup();
                    
                    if (process.env.NODE_ENV === 'development') {
                        console.log('✅ Successfully received JWT token');
                    }
                    
                    resolve(idToken);
                } else if (url.includes('error=')) {
                    const urlObj = new URL(url);
                    const error = urlObj.searchParams.get('error');
                    const errorDescription = urlObj.searchParams.get('error_description');
                    
                    cleanup();
                    reject(new Error(
                        `Authentication failed: ${error || 'Unknown error'}` +
                        (errorDescription ? ` - ${errorDescription}` : '')
                    ));
                }
            } catch (e) {
                // Cross-origin errors are expected until redirect happens
                // Continue checking...
            }
        }, 500);
    });
};

// Main configuration object
export const ZKLOGIN_CONFIGURATION = {
    REGISTRY_ADDRESS: ZKLOGIN_REGISTRY_ADDRESS,
    SIGNER_ADDRESS: ZKLOGIN_SIGNER_ADDRESS,
    PROVER_URL,
    WASM_PATH,
    ZKEY_PATH,
    GOOGLE_CLIENT_ID,
    BASE_URL,
} as const;

// Export configuration for debugging
export const ZKLOGIN_METADATA = {
    registryAddress: ZKLOGIN_REGISTRY_ADDRESS,
    signerAddress: ZKLOGIN_SIGNER_ADDRESS,
    proverUrl: PROVER_URL,
    wasmPath: WASM_PATH,
    zkeyPath: ZKEY_PATH,
    googleClientId: GOOGLE_CLIENT_ID,
    baseUrl: BASE_URL,
    configuredAt: new Date().toISOString(),
} as const;

if (process.env.NODE_ENV === 'development') {
    console.log('🔐 zkLogin configuration loaded:', ZKLOGIN_METADATA);
}
