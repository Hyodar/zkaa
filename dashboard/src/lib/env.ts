import type { Hex } from "viem";

// Environment variable configuration with defaults
const ENV_CONFIG = {
  ZERODEV_PROJECT_ID: {
    key: "NEXT_PUBLIC_ZERODEV_PROJECT_ID",
    required: true,
    description: "ZeroDev project ID for account abstraction",
  },
  ZKLOGIN_REGISTRY_ADDRESS: {
    key: "NEXT_PUBLIC_ZKLOGIN_REGISTRY_ADDRESS",
    required: true,
    description: "zkLogin registry contract address",
  },
  ZKLOGIN_SIGNER_ADDRESS: {
    key: "NEXT_PUBLIC_ZKLOGIN_SIGNER_ADDRESS",
    required: true,
    description: "zkLogin signer contract address",
  },
  PROVER_URL: {
    key: "NEXT_PUBLIC_PROVER_URL",
    required: true,
    description: "Zero-knowledge proof generation service URL",
  },
  ZKLOGIN_WASM_PATH: {
    key: "NEXT_PUBLIC_ZKLOGIN_WASM_PATH",
    required: true,
    description: "Path to zkLogin WebAssembly circuit file",
  },
  ZKLOGIN_ZKEY_PATH: {
    key: "NEXT_PUBLIC_ZKLOGIN_ZKEY_PATH",
    required: true,
    description: "Path to zkLogin zkey file",
  },
  GOOGLE_CLIENT_ID: {
    key: "NEXT_PUBLIC_GOOGLE_CLIENT_ID",
    required: true,
    description: "Google OAuth client ID",
  },
  NGROK_URL: {
    key: "NEXT_PUBLIC_NGROK_URL",
    required: true,
    description: "Base URL for the application (ngrok or production)",
  },
} as const;

// Enhanced validation helper with detailed error messages
function assertEnv(
  configKey: keyof typeof ENV_CONFIG,
  value: string | undefined
): asserts value is string {
  const config = ENV_CONFIG[configKey];
  
  if (!value || value.trim() === "") {
    const errorMessage = [
      `❌ Missing required environment variable: ${config.key}`,
      `📝 Description: ${config.description}`,
      `🔧 Add this variable to your .env.local file`,
      `💡 Example: ${config.key}=your_value_here`,
      "",
      "For setup instructions, please check the README.md file.",
    ].join("\n");
    
    throw new Error(errorMessage);
  }
}

// Validate Ethereum address format
function assertHexAddress(address: string, name: string): asserts address is Hex {
  if (!address.startsWith("0x") || address.length !== 42) {
    throw new Error(
      `❌ Invalid Ethereum address format for ${name}: ${address}\n` +
      `✅ Expected format: 0x followed by 40 hexadecimal characters\n` +
      `📝 Example: 0x742d35Cc6634C0532925a3b8D07c8b61A8C4F6A6`
    );
  }
}

// Validate URL format
function assertValidUrl(url: string, name: string): void {
  try {
    new URL(url);
  } catch {
    throw new Error(
      `❌ Invalid URL format for ${name}: ${url}\n` +
      `✅ Expected format: https://example.com or http://localhost:3000\n` +
      `📝 Make sure to include the protocol (http:// or https://)`
    );
  }
}

// Load and validate environment variables
function loadEnvironmentVariables(): Record<keyof typeof ENV_CONFIG, string> {
  const env = {
    ZERODEV_PROJECT_ID: process.env.NEXT_PUBLIC_ZERODEV_PROJECT_ID,
    ZKLOGIN_REGISTRY_ADDRESS: process.env.NEXT_PUBLIC_ZKLOGIN_REGISTRY_ADDRESS,
    ZKLOGIN_SIGNER_ADDRESS: process.env.NEXT_PUBLIC_ZKLOGIN_SIGNER_ADDRESS,
    PROVER_URL: process.env.NEXT_PUBLIC_PROVER_URL,
    ZKLOGIN_WASM_PATH: process.env.NEXT_PUBLIC_ZKLOGIN_WASM_PATH,
    ZKLOGIN_ZKEY_PATH: process.env.NEXT_PUBLIC_ZKLOGIN_ZKEY_PATH,
    GOOGLE_CLIENT_ID: process.env.NEXT_PUBLIC_GOOGLE_CLIENT_ID,
    NGROK_URL: process.env.NEXT_PUBLIC_NGROK_URL,
  };

  // Validate all required environment variables
  const errors: string[] = [];
  
  try {
    // Basic existence checks
    Object.entries(ENV_CONFIG).forEach(([key, config]) => {
      try {
        assertEnv(key as keyof typeof ENV_CONFIG, env[key as keyof typeof env]);
      } catch (error) {
        errors.push((error as Error).message);
      }
    });

    if (errors.length > 0) {
      throw new Error(
        "Environment configuration errors:\n\n" + 
        errors.join("\n" + "=".repeat(50) + "\n") +
        "\n" + "=".repeat(50)
      );
    }

    // Additional format validations
    assertHexAddress(env.ZKLOGIN_REGISTRY_ADDRESS!, "ZKLOGIN_REGISTRY_ADDRESS");
    assertHexAddress(env.ZKLOGIN_SIGNER_ADDRESS!, "ZKLOGIN_SIGNER_ADDRESS");
    assertValidUrl(env.PROVER_URL!, "PROVER_URL");
    assertValidUrl(env.NGROK_URL!, "NGROK_URL");

    // At this point, all values are guaranteed to be strings due to assertions
    return env as Record<keyof typeof ENV_CONFIG, string>;
  } catch (error) {
    // Log to console for development debugging
    if (process.env.NODE_ENV === 'development') {
      console.error(error);
    }
    throw error;
  }
}

// Load and validate environment variables
const validatedEnv = loadEnvironmentVariables();

// Environment configuration objects (grouped by domain)
export const ZERODEV_CONFIG = {
  PROJECT_ID: validatedEnv.ZERODEV_PROJECT_ID,
} as const;

export const ZKLOGIN_CONFIG = {
  REGISTRY_ADDRESS: validatedEnv.ZKLOGIN_REGISTRY_ADDRESS as Hex,
  SIGNER_ADDRESS: validatedEnv.ZKLOGIN_SIGNER_ADDRESS as Hex,
  PROVER_URL: validatedEnv.PROVER_URL,
  WASM_PATH: validatedEnv.ZKLOGIN_WASM_PATH,
  ZKEY_PATH: validatedEnv.ZKLOGIN_ZKEY_PATH,
} as const;

export const GOOGLE_CONFIG = {
  CLIENT_ID: validatedEnv.GOOGLE_CLIENT_ID,
} as const;

export const APP_CONFIG = {
  BASE_URL: validatedEnv.NGROK_URL,
} as const;

// Legacy exports for backward compatibility (mark as deprecated)
/** @deprecated Use ZERODEV_CONFIG.PROJECT_ID instead */
export const ZERODEV_PROJECT_ID = ZERODEV_CONFIG.PROJECT_ID;

/** @deprecated Use ZKLOGIN_CONFIG.REGISTRY_ADDRESS instead */
export const ZKLOGIN_REGISTRY_ADDRESS = ZKLOGIN_CONFIG.REGISTRY_ADDRESS;

/** @deprecated Use ZKLOGIN_CONFIG.SIGNER_ADDRESS instead */
export const ZKLOGIN_SIGNER_ADDRESS = ZKLOGIN_CONFIG.SIGNER_ADDRESS;

/** @deprecated Use ZKLOGIN_CONFIG.PROVER_URL instead */
export const PROVER_URL = ZKLOGIN_CONFIG.PROVER_URL;

/** @deprecated Use ZKLOGIN_CONFIG.WASM_PATH instead */
export const ZKLOGIN_WASM_PATH = ZKLOGIN_CONFIG.WASM_PATH;

/** @deprecated Use ZKLOGIN_CONFIG.ZKEY_PATH instead */
export const ZKLOGIN_ZKEY_PATH = ZKLOGIN_CONFIG.ZKEY_PATH;

/** @deprecated Use GOOGLE_CONFIG.CLIENT_ID instead */
export const GOOGLE_CLIENT_ID = GOOGLE_CONFIG.CLIENT_ID;

/** @deprecated Use APP_CONFIG.BASE_URL instead */
export const NGROK_URL = APP_CONFIG.BASE_URL;

// Export configuration metadata for debugging
export const ENV_METADATA = {
  loadedAt: new Date().toISOString(),
  nodeEnv: process.env.NODE_ENV,
  requiredVariables: Object.keys(ENV_CONFIG),
  configuration: ENV_CONFIG,
} as const;

// Development helper to log configuration status
if (process.env.NODE_ENV === 'development') {
  console.log('✅ All environment variables loaded successfully');
  console.log('📋 Configuration metadata:', ENV_METADATA);
}
