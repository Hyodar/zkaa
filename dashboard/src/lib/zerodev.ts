// lib/zerodev.ts
import { sepolia } from "viem/chains";
import { getEntryPoint, KERNEL_V3_1 } from "@zerodev/sdk/constants";
import { ZERODEV_PROJECT_ID } from "./env";

export const chain = sepolia;
export const projectId = ZERODEV_PROJECT_ID;
export const kernelVersion = KERNEL_V3_1;
export const entryPoint = getEntryPoint("0.7");
export const zerodevRpc = `https://rpc.zerodev.app/api/v3/${projectId}/chain/${chain.id}`;
