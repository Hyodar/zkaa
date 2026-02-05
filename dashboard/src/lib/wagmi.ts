// lib/wagmi.ts
import { createConfig, http } from "@wagmi/core";
import { sepolia } from "viem/chains";

// Multiple RPC endpoints for redundancy and better performance
const RPC_ENDPOINTS = [
  // Primary RPC (you can add your preferred RPC here)
  "https://ethereum-sepolia-rpc.publicnode.com",
  "https://sepolia.gateway.tenderly.co",
  "https://rpc.sepolia.org",
  // Fallback to public endpoints
  "https://eth-sepolia.public.blastapi.io",
  "https://sepolia.drpc.org",
] as const;

// Constants
const DEFAULT_CHAIN = sepolia;
const SUPPORTED_CHAINS = [sepolia] as const;
const POLLING_INTERVAL = 4_000;
const RPC_TIMEOUT = 30_000;
const RPC_RETRY_COUNT = 3;
const RPC_RETRY_DELAY = 1000;

// Create HTTP transport with fallback configuration
const createHttpTransport = () => {
  return http(RPC_ENDPOINTS[0], {
    // Retry configuration
    retryCount: RPC_RETRY_COUNT,
    retryDelay: RPC_RETRY_DELAY,
    // Timeout configuration
    timeout: RPC_TIMEOUT,
  });
};

// Main Wagmi configuration
export const WAGMI_CONFIG = createConfig({
  chains: SUPPORTED_CHAINS,
  transports: {
    [DEFAULT_CHAIN.id]: createHttpTransport(),
  },
  // Polling interval for watching changes
  pollingInterval: POLLING_INTERVAL,
});

// Configuration metadata
export const WAGMI_METADATA = {
  supportedChains: SUPPORTED_CHAINS.map(c => ({
    id: c.id,
    name: c.name,
  })),
  defaultChain: {
    id: DEFAULT_CHAIN.id,
    name: DEFAULT_CHAIN.name,
  },
  rpcEndpoints: RPC_ENDPOINTS,
  configuration: {
    pollingInterval: POLLING_INTERVAL,
    rpcTimeout: RPC_TIMEOUT,
    retryCount: RPC_RETRY_COUNT,
    retryDelay: RPC_RETRY_DELAY,
  },
  configuredAt: new Date().toISOString(),
} as const;

// Helper functions
export const getChainById = (chainId: number) => {
  return SUPPORTED_CHAINS.find(chain => chain.id === chainId);
};

export const isChainSupported = (chainId: number): boolean => {
  return SUPPORTED_CHAINS.some(chain => chain.id === chainId);
};

// Legacy exports for backward compatibility (mark as deprecated)
/** @deprecated Use WAGMI_CONFIG instead */
export const config = WAGMI_CONFIG;

/** @deprecated Use WAGMI_METADATA.supportedChains instead */
export const supportedChains = SUPPORTED_CHAINS;

/** @deprecated Use WAGMI_METADATA.defaultChain instead */
export const defaultChain = DEFAULT_CHAIN;

/** @deprecated Use WAGMI_METADATA.rpcEndpoints instead */
export const rpcEndpoints = RPC_ENDPOINTS;

// Log configuration in development
if (process.env.NODE_ENV === 'development') {
  console.log('🔧 Wagmi configuration initialized');
  console.log('📡 Supported chains:', WAGMI_METADATA.supportedChains.map(c => `${c.name} (${c.id})`));
  console.log('🌐 Primary RPC endpoint:', RPC_ENDPOINTS[0]);
}
