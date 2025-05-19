// lib/wagmi.ts
import { createConfig, http } from "@wagmi/core";
import { sepolia } from "viem/chains";

export const config = createConfig({
    chains: [sepolia],
    transports: {
        [sepolia.id]: http(), // Use a public RPC or your own provider
    },
});
