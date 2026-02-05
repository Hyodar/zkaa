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

// Debug logging helper
const debugLog = (...args: any[]) => {
    if (process.env.NODE_ENV === 'development') {
        console.log('[zkLoginValidator]', ...args);
    }
};

// Kernel version to validator address mapping
export const kernelVersionRangeToValidator: {
    [key: string]: Address
} = {
    "0.0.2 - 0.2.4": ZKLOGIN_SIGNER_ADDRESS,
    "0.3.0": ZKLOGIN_SIGNER_ADDRESS,
    ">=0.3.1": ZKLOGIN_SIGNER_ADDRESS
};

export const registryAddress: Address = ZKLOGIN_REGISTRY_ADDRESS;

/**
 * Get the appropriate validator address for the given kernel version
 */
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
            `Validator not found for Kernel version: ${kernelVersion}\n` +
            `Supported versions: ${Object.keys(kernelVersionRangeToValidator).join(', ')}`
        )
    }

    return validatorAddress ?? ecdsaValidatorAddress ?? zeroAddress
}

/**
 * zkLogin account interface
 */
interface ZkLoginAccount {
    ephemeralKeyPair: Secp256k1Keypair;
    userSalt: bigint;
    accountIdentifier: Hex;
}

/**
 * zkLogin validator setup configuration
 */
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

/**
 * Create a zkLogin validator for kernel account abstraction
 */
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
    debugLog('Initializing zkLogin validator...');

    const validatorAddress = getValidatorAddress(
        entryPoint,
        kernelVersion,
        _validatorAddress
    );

    debugLog('Using validator address:', validatorAddress);

    // Fetch chain id
    const chainId = await getChainId(client);
    debugLog('Chain ID:', chainId);

    /**
     * Convert Sui keypair to viem account
     */
    const keyPairToAccount = (keyPair: Secp256k1Keypair) => {
        const secretKey = decodeSuiPrivateKey(keyPair.getSecretKey()).secretKey;
        return privateKeyToAccount(toHex(secretKey));
    };

    // Initialize validator state
    const state = {
        ...setup,
        signer: setup.existingAccount
            ? await toSigner({ signer: keyPairToAccount(setup.existingAccount.ephemeralKeyPair) })
            : null,
        jwtCache: new Map<string, string>(),
        randomness: generateRandomness(),
        enableDataCache: null as Hex | null,
        existingAccount: setup.existingAccount,
    };

    debugLog('Validator state initialized', {
        hasExistingAccount: !!state.existingAccount,
        hasSigner: !!state.signer,
    });

    /**
     * Request signature with zkLogin proof generation
     */
    async function requestSignature<
        const TTypedData extends TypedData | Record<string, unknown>,
        TPrimaryType extends
            | keyof TTypedData
            | "EIP712Domain" = keyof TTypedData
    >(message: SignableMessage | TypedDataDefinition<TTypedData, TPrimaryType>, isTyped?: boolean) {
        debugLog('Requesting signature...', { isTyped });

        const innerSign = () => {
            if (!state.signer) {
                throw new Error('Signer not initialized');
            }
            
            if (isTyped) {
                return state.signer.signTypedData(message as TypedDataDefinition);
            }
            
            return signMessage(client, { 
                account: state.signer, 
                message: message as SignableMessage 
            });
        };

        let newUserSalt: bigint | undefined;
        
        try {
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
                    debugLog('Requesting JWT for nonce:', nonce);
                    if (state.jwtCache.has(nonce)) {
                        debugLog('Using cached JWT');
                        return state.jwtCache.get(nonce)!;
                    }
                    const jwt = await state.handleGetJwt(nonce);
                    state.jwtCache.set(nonce, jwt);
                    debugLog('JWT obtained and cached');
                    return jwt;
                },
                handleGenerateRandomnessB64: async () => {
                    debugLog('Using randomness:', state.randomness);
                    return state.randomness;
                },
                handleGenerateUserSalt: async () => {
                    newUserSalt = generateUserSalt();
                    debugLog('Generated new user salt');
                    return newUserSalt;
                },
                handleSignMessage: async (keyPair: Secp256k1Keypair, _: Uint8Array<ArrayBufferLike>) => {
                    debugLog('Signing message with ephemeral keypair');
                    state.signer = keyPairToAccount(keyPair);
                    return hexToBytes(await innerSign());
                }
            });

            // Check if account details have changed
            const hasUserSaltChanged = newUserSalt !== undefined;
            const hasAccountIdentifierChanged = resp.accountIdentifier !== state.existingAccount?.accountIdentifier;
            const hasEphemeralKeyPairChanged = resp.keyPair !== state.existingAccount?.ephemeralKeyPair;

            if (hasUserSaltChanged || hasAccountIdentifierChanged || hasEphemeralKeyPairChanged) {
                const newAccount: ZkLoginAccount = {
                    ephemeralKeyPair: resp.keyPair,
                    userSalt: newUserSalt!,
                    accountIdentifier: resp.accountIdentifier
                };

                debugLog('Account details changed, updating state and notifying');
                state.signer = keyPairToAccount(newAccount.ephemeralKeyPair);
                state.existingAccount = newAccount;

                await state.notifyNewAccount(newAccount);
            }

            return resp;
        } catch (error) {
            console.error('❌ Signature generation failed:', error);
            throw error;
        }
    }

    /**
     * Sign message or typed data
     */
    async function sign<
        const TTypedData extends TypedData | Record<string, unknown>,
        TPrimaryType extends
            | keyof TTypedData
            | "EIP712Domain" = keyof TTypedData
    >(message: SignableMessage | TypedDataDefinition<TTypedData, TPrimaryType>, isTyped?: boolean) {
        debugLog('Signing request received', { isTyped });
        const resp = await requestSignature(message, isTyped);
        return resp.signature;
    }

    // Create and return the validator
    const validator: KernelValidator<"ZkLoginValidator"> = {
        ...toAccount({
            get address() {
                return validatorAddress;
            },
            async signMessage({ message }) {
                debugLog('signMessage called');
                return sign(message);
            },
            async signTransaction(_, __) {
                throw new Error(
                    "Smart account signer doesn't need to sign transactions"
                );
            },
            async signTypedData<
                const TTypedData extends TypedData | Record<string, unknown>,
                TPrimaryType extends
                    | keyof TTypedData
                    | "EIP712Domain" = keyof TTypedData
            >(typedData: TypedDataDefinition<TTypedData, TPrimaryType>) {
                debugLog('signTypedData called');
                return sign(typedData, true);
            },
        }),

        address: validatorAddress,
        supportedKernelVersions: kernelVersion,
        validatorType: "SECONDARY",
        source: "ZkLoginValidator",
        
        getIdentifier() {
            return validatorAddress;
        },

        async getEnableData() {
            debugLog('getEnableData called');

            if (state.enableDataCache) {
                debugLog('Using cached enable data');
                return state.enableDataCache;
            }

            const enableData = await requestSignature({ raw: "0x" });
            const encodedProof = encodeProof(enableData.proof!);

            state.enableDataCache = encodedProof;
            debugLog('Enable data generated and cached');

            return state.enableDataCache;
        },

        async getNonceKey(_accountAddress?: Address, customNonceKey?: bigint) {
            return customNonceKey ?? BigInt(0);
        },

        async signUserOperation(userOperation) {
            debugLog('signUserOperation called');
            
            const hash = getUserOperationHash({
                userOperation: {
                    ...userOperation,
                    signature: "0x"
                } as UserOperation<entryPointVersion>,
                entryPointAddress: entryPoint.address,
                entryPointVersion: entryPoint.version,
                chainId: chainId
            });
            
            return await sign({ raw: hash });
        },

        async getStubSignature() {
            debugLog('getStubSignature called');
            
            // Dummy signature for gas estimation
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
            const isEnabled = state.enableDataCache !== null;
            debugLog('isEnabled called, result:', isEnabled);
            return isEnabled;
        }
    };

    debugLog('zkLogin validator created successfully');
    return validator;
}
