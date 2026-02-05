// lib/zerodev.ts
import { sepolia } from "viem/chains";
import { getEntryPoint, KERNEL_V3_1 } from "@zerodev/sdk/constants";
import { ZERODEV_CONFIG } from "./env";

// Constants
const PROJECT_ID = ZERODEV_CONFIG.PROJECT_ID;
const CHAIN = sepolia;
const KERNEL_VERSION = KERNEL_V3_1;
const ENTRY_POINT = getEntryPoint("0.7");

// Validate project ID format
if (!PROJECT_ID || PROJECT_ID.length < 10) {
    throw new Error(
        `❌ Invalid ZeroDev project ID: ${PROJECT_ID}\n` +
        `📝 Expected format: A valid project ID from your ZeroDev dashboard\n` +
        `🔧 Check your NEXT_PUBLIC_ZERODEV_PROJECT_ID environment variable`
    );
}

// Validate entry point configuration
if (!ENTRY_POINT || !ENTRY_POINT.address) {
    throw new Error(
        `❌ Failed to get entry point for version 0.7\n` +
        `📝 This might indicate an issue with the @zerodev/sdk package`
    );
}

// Generate RPC URLs
const generateRpcUrls = (projectId: string, chainId: number) => {
    const baseUrl = `https://rpc.zerodev.app/api/v3/${projectId}/chain/${chainId}`;
    return {
        ZERODEV: baseUrl,
        BUNDLER: baseUrl,
        PAYMASTER: baseUrl,
    };
};

const RPC_URLS = generateRpcUrls(PROJECT_ID, CHAIN.id);

// Validate RPC URL accessibility (basic check)
const validateRpcUrl = (url: string) => {
    try {
        new URL(url);
        return true;
    } catch {
        return false;
    }
};

if (!validateRpcUrl(RPC_URLS.ZERODEV)) {
    throw new Error(
        `❌ Invalid RPC URL generated: ${RPC_URLS.ZERODEV}\n` +
        `🔧 Check your project ID and chain configuration`
    );
}

// Main configuration object
export const ZERODEV_CHAIN_CONFIG = {
    CHAIN,
    PROJECT_ID,
    KERNEL_VERSION,
    ENTRY_POINT,
    RPC_URLS,
} as const;

// Configuration metadata
export const ZERODEV_METADATA = {
    chain: {
        id: CHAIN.id,
        name: CHAIN.name,
        rpcUrls: CHAIN.rpcUrls,
    },
    projectId: PROJECT_ID,
    kernelVersion: KERNEL_VERSION,
    entryPoint: {
        address: ENTRY_POINT.address,
        version: ENTRY_POINT.version,
    },
    rpcEndpoints: RPC_URLS,
    configuredAt: new Date().toISOString(),
} as const;

// Legacy exports for backward compatibility (mark as deprecated)
/** @deprecated Use ZERODEV_CHAIN_CONFIG.CHAIN instead */
export const chain = ZERODEV_CHAIN_CONFIG.CHAIN;

/** @deprecated Use ZERODEV_CHAIN_CONFIG.PROJECT_ID instead */
export const projectId = ZERODEV_CHAIN_CONFIG.PROJECT_ID;

/** @deprecated Use ZERODEV_CHAIN_CONFIG.KERNEL_VERSION instead */
export const kernelVersion = ZERODEV_CHAIN_CONFIG.KERNEL_VERSION;

/** @deprecated Use ZERODEV_CHAIN_CONFIG.ENTRY_POINT instead */
export const entryPoint = ZERODEV_CHAIN_CONFIG.ENTRY_POINT;

/** @deprecated Use ZERODEV_CHAIN_CONFIG.RPC_URLS.ZERODEV instead */
export const zerodevRpc = ZERODEV_CHAIN_CONFIG.RPC_URLS.ZERODEV;

/** @deprecated Use ZERODEV_CHAIN_CONFIG.RPC_URLS.BUNDLER instead */
export const bundlerRpc = ZERODEV_CHAIN_CONFIG.RPC_URLS.BUNDLER;

/** @deprecated Use ZERODEV_CHAIN_CONFIG.RPC_URLS.PAYMASTER instead */
export const paymasterRpc = ZERODEV_CHAIN_CONFIG.RPC_URLS.PAYMASTER;

// Helper functions
export const getRpcUrl = (type: 'ZERODEV' | 'BUNDLER' | 'PAYMASTER' = 'ZERODEV') => {
    return ZERODEV_CHAIN_CONFIG.RPC_URLS[type];
};

export const isValidProjectId = (id: string): boolean => {
    return typeof id === 'string' && id.length >= 10 && /^[a-zA-Z0-9_-]+$/.test(id);
};

// Development logging
if (process.env.NODE_ENV === 'development') {
    console.log('⚙️  ZeroDev configuration loaded:', ZERODEV_METADATA);
}
