#!/usr/bin/env node
/**
 * End-to-end ERC-4337 UserOperation against the deployed KernelZkLoginSigner.
 *
 * Prerequisites:
 *   - /tmp/e2e_signer.json from e2e_update_account.mjs
 *   - ZkLoginAccount deployed and install() called
 *   - GAS_PAYER_PK funded
 *
 * Usage:
 *   ACCOUNT=0x... GAS_PAYER_PK=0x... node scripts/e2e_userop.mjs
 */
import { readFileSync, writeFileSync } from "node:fs";
import {
  createPublicClient,
  createWalletClient,
  encodeAbiParameters,
  encodeFunctionData,
  http,
  toHex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { recoverAddress } from "viem";
import { arbitrumSepolia } from "viem/chains";
import { decodeSuiPrivateKey } from "@mysten/sui/cryptography";

const CHAIN = arbitrumSepolia;
const RPC_URL = "https://sepolia-rollup.arbitrum.io/rpc";
const ENTRYPOINT = "0x0000000071727De22E5E9d8BAf0edAc6f37da032";
const SIGNER = process.env.SIGNER ?? "0x99653195DbA528786AEb801F76A40f400AAD601a";
const REGISTRY = "0xb3fed83cccc7DcBa769CDdb5009155E83E25d0b4";
const ACCOUNT = process.env.ACCOUNT;
const PK = process.env.GAS_PAYER_PK;
if (!ACCOUNT || !PK) {
  console.error("ACCOUNT and GAS_PAYER_PK are required");
  process.exit(1);
}

const signerData = JSON.parse(readFileSync("/tmp/e2e_signer.json", "utf8"));
const publicClient = createPublicClient({ chain: CHAIN, transport: http(RPC_URL) });
const payer = privateKeyToAccount(PK);
const walletClient = createWalletClient({ chain: CHAIN, transport: http(RPC_URL), account: payer });

const PING_ABI = [{
  type: "function", name: "ping", stateMutability: "nonpayable", inputs: [], outputs: [],
}];
const OP_COMPONENTS = [
  { name: "sender", type: "address" },
  { name: "nonce", type: "uint256" },
  { name: "initCode", type: "bytes" },
  { name: "callData", type: "bytes" },
  { name: "accountGasLimits", type: "bytes32" },
  { name: "preVerificationGas", type: "uint256" },
  { name: "gasFees", type: "bytes32" },
  { name: "paymasterAndData", type: "bytes" },
  { name: "signature", type: "bytes" },
];
const ENTRYPOINT_ABI = [
  {
    type: "function", name: "getUserOpHash", stateMutability: "view",
    inputs: [{ name: "userOp", type: "tuple", components: OP_COMPONENTS }],
    outputs: [{ name: "", type: "bytes32" }],
  },
  {
    type: "function", name: "handleOps", stateMutability: "nonpayable",
    inputs: [
      { name: "ops", type: "tuple[]", components: OP_COMPONENTS },
      { name: "beneficiary", type: "address" },
    ],
    outputs: [],
  },
];

const verificationGasLimit = 800_000n;
const callGasLimit = 200_000n;
const preVerificationGas = 100_000n;
const maxPriorityFeePerGas = 0n;
const maxFeePerGas = 1_000_000_000n; // 1 gwei

const accountGasLimits = toHex((verificationGasLimit << 128n) | callGasLimit, { size: 32 });
const gasFees = toHex((maxPriorityFeePerGas << 128n) | maxFeePerGas, { size: 32 });
const callData = encodeFunctionData({ abi: PING_ABI, functionName: "ping" });

function buildUserOp(signature) {
  return {
    sender: ACCOUNT,
    nonce: 0n,
    initCode: "0x",
    callData,
    accountGasLimits,
    preVerificationGas,
    gasFees,
    paymasterAndData: "0x",
    signature,
  };
}

const { secretKey } = decodeSuiPrivateKey(signerData.secret_key);
const ephemeral = privateKeyToAccount(toHex(secretKey));
console.log("ephemeral address:", ephemeral.address);
console.log("registry ephAddress:", signerData.eph_address);
if (ephemeral.address.toLowerCase() !== signerData.eph_address.toLowerCase()) {
  throw new Error("ephemeral address does not match the registry ephAddress");
}

const userOp = buildUserOp("0x");
const userOpHash = await publicClient.readContract({
  address: ENTRYPOINT, abi: ENTRYPOINT_ABI, functionName: "getUserOpHash", args: [userOp],
});
console.log("userOpHash:", userOpHash);

const rawSig = await ephemeral.sign({ hash: userOpHash });
const recovered = await recoverAddress({ hash: userOpHash, signature: rawSig });
console.log("recovered address:", recovered);
const encodedSignature = encodeAbiParameters(
  [{
    type: "tuple",
    components: [
      { name: "ephemeralSignature", type: "bytes" },
      { name: "proof", type: "tuple", components: [{ name: "optionalEncodedProof", type: "bytes" }] },
    ],
  }],
  [{ ephemeralSignature: rawSig, proof: { optionalEncodedProof: "0x" } }],
);
// encodeAbiParameters wraps the single tuple argument in an offset word.
// The signer expects the bare Signature tuple, so drop that first word.
const signature = "0x" + encodedSignature.slice(66);
console.log("signature bytes:", (signature.length - 2) / 2);

const finalOp = buildUserOp(signature);
const hashWithSig = await publicClient.readContract({
  address: ENTRYPOINT, abi: ENTRYPOINT_ABI, functionName: "getUserOpHash", args: [finalOp],
});
console.log("hash with signature:", hashWithSig);
writeFileSync("/tmp/e2e_userop_debug.json", JSON.stringify({
  userOp: finalOp,
  userOpHash,
  signature,
}, (_, v) => typeof v === "bigint" ? v.toString() : v, 2));
const handleOpsData = encodeFunctionData({
  abi: ENTRYPOINT_ABI, functionName: "handleOps", args: [[finalOp], payer.address],
});
writeFileSync("/tmp/handleops_data.txt", handleOpsData);
try {
  await publicClient.call({ to: ENTRYPOINT, data: handleOpsData, account: payer });
} catch (e) {
  console.log("handleOps simulation failed");
  console.log("message:", e.shortMessage ?? e.message);
  console.log("data:", e.data ?? e.cause?.data ?? e.cause?.cause?.data);
  throw e;
}
const hash = await walletClient.writeContract({
  address: ENTRYPOINT, abi: ENTRYPOINT_ABI, functionName: "handleOps",
  args: [[finalOp], payer.address],
});
console.log("handleOps tx:", hash);
const receipt = await publicClient.waitForTransactionReceipt({ hash });
console.log("status:", receipt.status, "gas:", receipt.gasUsed?.toString());

writeFileSync("/tmp/e2e_userop.json", JSON.stringify({
  account: ACCOUNT,
  signer: SIGNER,
  registry: REGISTRY,
  entrypoint: ENTRYPOINT,
  user_op_hash: userOpHash,
  signature,
  tx_hash: hash,
  block: receipt.blockNumber?.toString(),
  gas_used: receipt.gasUsed?.toString(),
  status: receipt.status,
}, null, 2));
console.log("result: /tmp/e2e_userop.json");
