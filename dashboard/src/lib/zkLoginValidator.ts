import { Secp256k1Keypair } from "@mysten/sui/keypairs/secp256k1"
import { toSigner, validateKernelVersionWithEntryPoint } from "@zerodev/sdk"
import { satisfiesRange } from "@zerodev/sdk"
import type {
    EntryPointType,
    GetKernelVersion,
    KernelValidator,
    Signer
} from "@zerodev/sdk/types"
import type { TypedData } from "abitype"
import {
    type Address,
    type Client,
    concat,
    concatBytes,
    concatHex,
    encodeAbiParameters,
    type Hex,
    hexToBytes,
    SignableMessage,
    sliceHex,
    toHex,
    type TypedDataDefinition,
    zeroAddress
} from "viem"
import {
    type EntryPointVersion,
    type UserOperation,
    getUserOperationHash
} from "viem/account-abstraction"
import { privateKeyToAccount, toAccount } from "viem/accounts"
import { getChainId, signMessage } from "viem/actions"
import { encodeProof, generateSignature, type GenerateSignatureParams } from "zkaa-sdk"
import { generateUserSalt } from "./zklogin"
import { decodeSuiPrivateKey } from "@mysten/sui/cryptography"
import { ZKLOGIN_REGISTRY_ADDRESS, ZKLOGIN_SIGNER_ADDRESS } from "./env"
import { generateRandomness } from "@mysten/sui/zklogin"

export const kernelVersionRangeToValidator: {
    [key: string]: Address
} = {
    "0.0.2 - 0.2.4": ZKLOGIN_SIGNER_ADDRESS,
    "0.3.0": ZKLOGIN_SIGNER_ADDRESS,
    ">=0.3.1": ZKLOGIN_SIGNER_ADDRESS
};

export const registryAddress: Address = ZKLOGIN_REGISTRY_ADDRESS;

export const getValidatorAddress = <
    entryPointVersion extends EntryPointVersion
>(
    entryPoint: EntryPointType<entryPointVersion>,
    kernelVersion: GetKernelVersion<entryPointVersion>,
    validatorAddress?: Address
): Address => {
    validateKernelVersionWithEntryPoint(entryPoint.version, kernelVersion)
    const ecdsaValidatorAddress = Object.entries(
        kernelVersionRangeToValidator
    ).find(([range]) => satisfiesRange(kernelVersion, range))?.[1]

    if (!ecdsaValidatorAddress && !validatorAddress) {
        throw new Error(
            `Validator not found for Kernel version: ${kernelVersion}`
        )
    }

    return validatorAddress ?? ecdsaValidatorAddress ?? zeroAddress
}

interface ZkLoginAccount {
    ephemeralKeyPair: Secp256k1Keypair;
    userSalt: bigint;
    accountIdentifier: Hex;
}

interface ZkLoginValidatorSetup extends Pick<
    GenerateSignatureParams,
    "rpcConfig"
    | "proverUrl"
    | "registryAddress"
    | "zkLoginCompatibilityCircuitWasmPath"
    | "zkLoginCompatibilityCircuitZkeyPath"
    | "handleGetJwt"
> {
    existingAccount?: Readonly<ZkLoginAccount>;
    
    handleGetJwt: (nonce: string) => Promise<string>;
    notifyNewAccount: (account: Readonly<ZkLoginAccount>) => Promise<void>;
}

export async function signerToZkLoginValidator<
    entryPointVersion extends EntryPointVersion
>(
    client: Client,
    {
        entryPoint,
        kernelVersion,
        setup,
        validatorAddress: _validatorAddress
    }: {
        entryPoint: EntryPointType<entryPointVersion>
        kernelVersion: GetKernelVersion<entryPointVersion>
        setup: ZkLoginValidatorSetup,
        validatorAddress?: Address
    }
): Promise<KernelValidator<"ZkLoginValidator">> {
    let account: KernelValidator<"ZkLoginValidator">;

    const validatorAddress = getValidatorAddress(
        entryPoint,
        kernelVersion,
        _validatorAddress
    )

    // Fetch chain id
    const chainId = await getChainId(client)

    const keyPairToAccount = (keyPair: Secp256k1Keypair) => {
        return privateKeyToAccount(toHex(decodeSuiPrivateKey(keyPair.getSecretKey()).secretKey))
    }

    const state = {
        ...setup,
        signer: setup.existingAccount
            ? await toSigner({ signer: keyPairToAccount(setup.existingAccount.ephemeralKeyPair) })
            : null,
        jwtCache: new Map<string, string>(),
        randomness: generateRandomness(),
        enableDataCache: null as Hex | null,
    };

    console.log("state", state)

    async function requestSignature<
        const TTypedData extends TypedData | Record<string, unknown>,
        TPrimaryType extends
            | keyof TTypedData
            | "EIP712Domain" = keyof TTypedData
    >(message: SignableMessage|TypedDataDefinition<TTypedData, TPrimaryType>, isTyped?: boolean) {
        const innerSign = () => {
            if (isTyped) {
                return state.signer!.signTypedData(message as TypedDataDefinition)
            }
            
            return signMessage(client, { account: state.signer!, message: message as SignableMessage })
        }

        let newUserSalt = undefined;
        
        const resp = await generateSignature({
            rpcConfig: state.rpcConfig,
            proverUrl: state.proverUrl,
            registryAddress: state.registryAddress ?? registryAddress,
            payload: "0x", // we ignore this as we just use our sign implementation
            accountIdentifier: state.existingAccount?.accountIdentifier || undefined,
            keyPair: state.existingAccount?.ephemeralKeyPair || undefined,
            userSalt: state.existingAccount?.userSalt || undefined,
            zkLoginCompatibilityCircuitWasmPath: state.zkLoginCompatibilityCircuitWasmPath,
            zkLoginCompatibilityCircuitZkeyPath: state.zkLoginCompatibilityCircuitZkeyPath,
            handleGetJwt: async (nonce: string) => {
                console.log("handleGetJwt", nonce)
                if (state.jwtCache.has(nonce)) {
                    return state.jwtCache.get(nonce)!;
                }
                const jwt = await state.handleGetJwt(nonce);
                state.jwtCache.set(nonce, jwt);
                return jwt;
            },
            handleGenerateRandomnessB64: async () => {
                console.log("generateRandomnessB64", state.randomness)
                return state.randomness;
            },
            handleGenerateUserSalt: async () => {
                newUserSalt = generateUserSalt();
                return newUserSalt;
            },
            handleSignMessage: async (keyPair: Secp256k1Keypair, _: Uint8Array<ArrayBufferLike>) => {
                state.signer = keyPairToAccount(keyPair);

                // const pubkey = signer.publicKey
                // const keyPairPubkey = toHex(keyPair.getPublicKey().toRawBytes())

                // if (pubkey !== keyPairPubkey) {
                //     throw new Error("Key pair mismatch. Should never happen.")
                // }

                return hexToBytes(await innerSign());
            }
        });

        const hasUserSaltChanged = newUserSalt !== undefined;
        const hasAccountIdentifierChanged = resp.accountIdentifier !== state.existingAccount?.accountIdentifier;
        const hasEphemeralKeyPairChanged = resp.keyPair !== state.existingAccount?.ephemeralKeyPair;

        if (hasUserSaltChanged || hasAccountIdentifierChanged || hasEphemeralKeyPairChanged) {
            const newAccount = {
                ephemeralKeyPair: resp.keyPair,
                userSalt: newUserSalt!,
                accountIdentifier: resp.accountIdentifier
            }

            state.signer = keyPairToAccount(newAccount.ephemeralKeyPair);
            state.existingAccount = newAccount;

            await state.notifyNewAccount(newAccount);
        }

        return resp;
    }

    async function sign<
        const TTypedData extends TypedData | Record<string, unknown>,
        TPrimaryType extends
            | keyof TTypedData
            | "EIP712Domain" = keyof TTypedData
    >(message: SignableMessage|TypedDataDefinition<TTypedData, TPrimaryType>, isTyped?: boolean) {
        console.log("sign", message, isTyped)

        const resp = await requestSignature(message, isTyped);

        return resp.signature;
    }

    account = {
        ...toAccount({
            get address() {
                return validatorAddress;
            },
            async signMessage({ message }) {
                console.log("signMessage", message)
                return sign(message)
            },
            async signTransaction(_, __) {
                console.log("signTransaction")
                throw new Error(
                    "Smart account signer doesn't need to sign transactions"
                )
            },
            async signTypedData<
                const TTypedData extends TypedData | Record<string, unknown>,
                TPrimaryType extends
                    | keyof TTypedData
                    | "EIP712Domain" = keyof TTypedData
            >(typedData: TypedDataDefinition<TTypedData, TPrimaryType>) {
                console.log("signTypedData", typedData)
                return sign(typedData, true)
            },
        }),

        address: validatorAddress,
        supportedKernelVersions: kernelVersion,
        validatorType: "SECONDARY",
        source: "ZkLoginValidator",
        getIdentifier() {
            return validatorAddress
        },

        async getEnableData() {
            console.log("getEnableData", validatorAddress)

            if (state.enableDataCache) {
                return state.enableDataCache;
            }

            const enableData = await requestSignature({ raw: "0x" });
            const encodedProof = encodeProof(enableData.proof!);

            state.enableDataCache = encodedProof;

            return state.enableDataCache;
        },
        async getNonceKey(_accountAddress?: Address, customNonceKey?: bigint) {
            if (customNonceKey) {
                return customNonceKey
            }
            return BigInt(0)
        },
        // Sign a user operation
        async signUserOperation(userOperation) {
            console.log("signUserOperation", userOperation)
            const hash = getUserOperationHash({
                userOperation: {
                    ...userOperation,
                    signature: "0x"
                } as UserOperation<entryPointVersion>,
                entryPointAddress: entryPoint.address,
                entryPointVersion: entryPoint.version,
                chainId: chainId
            })
            const signature = await sign({ raw: hash });
            return signature
        },

        // Get simple dummy signature
        async getStubSignature() {
            console.log("getStubSignature")
            const dummyEphSignature: Hex = "0x0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001"; // 65 bytes
            const dummyProofOption = { optionalEncodedProof: "0x" as Hex };
            return encodeAbiParameters(
                [
                    { name: "ephemeralSignature", type: "bytes" },
                    { name: "proof", type: "tuple", components: [
                        { name: "optionalEncodedProof", type: "bytes" },
                    ]},
                ],
                [dummyEphSignature, dummyProofOption]
            );
        },

        async isEnabled(
            _kernelAccountAddress: Address,
            _selector: Hex
        ): Promise<boolean> {
            console.log("isEnabled")
            return state.enableDataCache !== null;
        }
    };

    return account;
}
