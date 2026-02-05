"use client";

import { useState, useEffect } from "react";
import {
    createKernelAccount,
    createKernelAccountClient,
    createZeroDevPaymasterClient,
    type KernelAccountClient,
    type KernelValidator,
} from "@zerodev/sdk";
import { createPublicClient, http, type Address, type Hex, parseEther, type Client } from "viem";
import { sepolia } from "viem/chains";

import { signerToZkLoginValidator } from "@/lib/zkLoginValidator";
import { chain, entryPoint, kernelVersion, zerodevRpc, bundlerRpc, paymasterRpc } from "@/lib/zerodev";
import {
    ZKLOGIN_CONFIGURATION,
    handleGetJwt,
} from "@/lib/zklogin";
import { config as wagmiConfig } from "@/lib/wagmi";
import { Secp256k1Keypair } from "@mysten/sui/keypairs/secp256k1";
import { useZkLoginSession, type ZkLoginSessionData } from "@/hooks";

// Debug mode - set to false in production
const DEBUG_MODE = process.env.NODE_ENV === 'development';

// Helper function for conditional logging
const debugLog = (...args: any[]) => {
    if (DEBUG_MODE) {
        console.log(...args);
    }
};

export default function Dashboard() {
    debugLog('Dashboard component initialized');
    
    const [loading, setLoading] = useState(false);
    const [loggedIn, setLoggedIn] = useState(false);
    const [error, setError] = useState<string | null>(null);
    const [loginStep, setLoginStep] = useState<string | null>(null);

    const [accountAddress, setAccountAddress] = useState<Address | null>(null);
    const [identifier, setIdentifier] = useState<Hex | null>(null);
    const [client, setClient] = useState<KernelAccountClient | null>(null);
    const [txHash, setTxHash] = useState<string | null>(null);
    const [txStatus, setTxStatus] = useState<"idle" | "pending" | "success" | "error">("idle");

    // Use the custom zkLogin session hook
    const {
        hasValidSession,
        saveSession,
        loadSession,
        clearSession,
    } = useZkLoginSession();

    // Public client for viem / ZeroDev
    const publicClient = createPublicClient({ chain: sepolia, transport: http(zerodevRpc) });
    debugLog('Public client created with RPC:', zerodevRpc);

    // Utility to create Kernel account + client from a validator
    const createKernel = async (validator: KernelValidator) => {
        debugLog('Creating kernel account from validator...');
        setLoginStep("Creating smart contract account...");
        const kernelAccount = await createKernelAccount(publicClient, {
            plugins: { sudo: validator },
            entryPoint,
            kernelVersion,
        });
        debugLog('Kernel account created with address:', kernelAccount.address);

        const paymasterClient = createZeroDevPaymasterClient({ chain, transport: http(paymasterRpc) });

        setLoginStep("Initializing account client...");
        debugLog('Initializing kernel client with bundler transport:', bundlerRpc);
        const kernelClient = createKernelAccountClient({
            account: kernelAccount,
            chain,
            bundlerTransport: http(bundlerRpc),
            client: publicClient,
            paymaster: {
                getPaymasterData: (uo) => {
                    debugLog('Getting paymaster data for user operation');
                    return paymasterClient.sponsorUserOperation({ userOperation: uo });
                },
            },
        });
        debugLog('Kernel client initialized successfully');

        return { kernelClient, kernelAccount } as const;
    };

    // Attempt auto-restore on mount
    useEffect(() => {
        debugLog('Dashboard component mounted, attempting session restore');
        
        if (!hasValidSession) {
            debugLog('No valid session data found, skipping auto-restore');
            return;
        }

        (async () => {
            try {
                setLoading(true);
                setLoginStep("Restoring previous session...");
                debugLog('Attempting to restore session with saved credentials');

                const storedSession = loadSession();
                if (!storedSession) {
                    debugLog('Failed to load session data');
                    return;
                }

                await initializeSession({
                    existingAccount: storedSession || undefined,
                    jwt: "", // dummy; not used when proof not needed
                });
                debugLog('Session restored successfully');
                
                setLoginStep("Session restored successfully!");
                setTimeout(() => setLoginStep(null), 2000);
            } catch (e) {
                console.error("Auto-restore failed", e);
                setLoginStep(null);
                setLoading(false);
                // Clear invalid session data
                handleLogout();
            }
        })();
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [hasValidSession, loadSession]);

    interface InitParams {
        existingAccount?: ZkLoginSessionData;
        jwt: string;
    }

    const initializeSession = async ({ existingAccount, jwt }: InitParams) => {
        debugLog('Initializing session with params:', {
            hasExistingAccount: !!existingAccount,
            hasJwt: !!jwt
        });
        
        // Create validator (with or without existing account)
        setLoginStep("Creating validator...");
        debugLog('Creating ECDSA validator with existing account:', !!existingAccount);
        const validator = await signerToZkLoginValidator(publicClient as unknown as Client, {
            entryPoint,
            kernelVersion,
            setup: {
                rpcConfig: wagmiConfig,
                proverUrl: ZKLOGIN_CONFIGURATION.PROVER_URL,
                registryAddress: ZKLOGIN_CONFIGURATION.REGISTRY_ADDRESS,
                zkLoginCompatibilityCircuitWasmPath: ZKLOGIN_CONFIGURATION.WASM_PATH,
                zkLoginCompatibilityCircuitZkeyPath: ZKLOGIN_CONFIGURATION.ZKEY_PATH,
                handleGetJwt: async () => {
                    debugLog('JWT requested for validator');
                    return jwt;
                },
                existingAccount,
                notifyNewAccount: async (acc: { userSalt: bigint; accountIdentifier: Hex; ephemeralKeyPair: Secp256k1Keypair }) => {
                    debugLog('New account created, storing credentials', {
                        userSalt: acc.userSalt.toString(),
                        accountIdentifier: acc.accountIdentifier
                    });
                    
                    // Use the hook to save session data
                    const sessionData: ZkLoginSessionData = {
                        ephemeralKeyPair: acc.ephemeralKeyPair,
                        userSalt: acc.userSalt,
                        accountIdentifier: acc.accountIdentifier,
                    };
                    saveSession(sessionData);
                },
            },
        });
        debugLog('Validator created with identifier:', validator.getIdentifier());

        setLoginStep("Initializing smart account...");
        const { kernelClient, kernelAccount } = await createKernel(validator as unknown as KernelValidator);
        debugLog('Kernel account initialized with address:', kernelAccount.address);

        setClient(kernelClient);
        setAccountAddress(kernelAccount.address);
        setIdentifier(validator.getIdentifier());
        setLoggedIn(true);
        setLoading(false);
        setLoginStep("Login successful!");
        debugLog('Session initialization complete, user logged in');
        setTimeout(() => setLoginStep(null), 2000);
    };

    const handleStart = async () => {
        debugLog('Starting authentication flow');
        setLoading(true);
        setError(null);
        setLoginStep("Starting Google authentication...");
        
        try {
            // Try to load existing session data
            const storedSession = loadSession();
            debugLog('Found stored session:', !!storedSession);

            setLoginStep("Generating zero-knowledge proof...");
            debugLog('Creating validator for new authentication');

            const validator = await signerToZkLoginValidator(publicClient as unknown as Client, {
                entryPoint,
                kernelVersion,
                setup: {
                    rpcConfig: wagmiConfig,
                    proverUrl: ZKLOGIN_CONFIGURATION.PROVER_URL,
                    registryAddress: ZKLOGIN_CONFIGURATION.REGISTRY_ADDRESS,
                    zkLoginCompatibilityCircuitWasmPath: ZKLOGIN_CONFIGURATION.WASM_PATH,
                    zkLoginCompatibilityCircuitZkeyPath: ZKLOGIN_CONFIGURATION.ZKEY_PATH,
                    handleGetJwt: async (nonce: string) => {
                        setLoginStep("Requesting Google authorization...");
                        debugLog('Requesting JWT with nonce:', nonce);
                        const jwt = await handleGetJwt(nonce);
                        debugLog('JWT received successfully, length:', jwt.length);
                        return jwt;
                    },
                    existingAccount: storedSession ? {
                        ephemeralKeyPair: storedSession.ephemeralKeyPair,
                        userSalt: storedSession.userSalt,
                        accountIdentifier: storedSession.accountIdentifier,
                    } : undefined,
                    notifyNewAccount: async (acc) => {
                        debugLog('New account created, saving session data');
                        const sessionData: ZkLoginSessionData = {
                            ephemeralKeyPair: acc.ephemeralKeyPair,
                            userSalt: acc.userSalt,
                            accountIdentifier: acc.accountIdentifier,
                        };
                        saveSession(sessionData);
                    },
                },
            });
            debugLog('Validator created successfully with identifier:', validator.getIdentifier());

            setLoginStep("Creating smart account...");
            debugLog('Creating kernel account and client');
            const { kernelClient, kernelAccount } = await createKernel(validator);
            debugLog('Kernel account created with address:', kernelAccount.address);

            setClient(kernelClient);
            setAccountAddress(kernelAccount.address);
            setIdentifier(validator.getIdentifier());
            setLoggedIn(true);
            setLoginStep("Login successful!");
            debugLog('Authentication completed successfully');
            setTimeout(() => setLoginStep(null), 2000);
        } catch (e: unknown) {
            const errorMessage = e instanceof Error ? e.message : "Login failed";
            console.error("Authentication failed:", e);
            setError(errorMessage);
            setLoginStep(null);
        } finally {
            setLoading(false);
        }
    };

    const handleSendEth = async (to: Address, amountEth: string) => {
        if (!client) {
            console.error('Cannot send ETH: client is not initialized');
            setError('Wallet not connected');
            return;
        }
        
        debugLog('Sending ETH transaction:', {
            to,
            amount: amountEth,
            client: !!client
        });
        
        setLoading(true);
        setError(null);
        setTxStatus("pending");
        
        try {
            const amount = parseEther(amountEth);
            debugLog('Parsed amount in wei:', amount.toString());
            
            debugLog('Encoding call data');
            const op = await client.signUserOperation({
                account: client.account!,
                callData: await client.account!.encodeCalls([
                    {
                        to,
                        value: amount,
                        data: "0x",
                    },
                ]),
                preVerificationGas: BigInt(200000),
                verificationGasLimit: BigInt(3000000),
            });
            debugLog('Call data encoded:', op);
            
            debugLog('Sending user operation');
            const userOpHash = await client.sendUserOperation(op);
            debugLog('User operation sent with hash:', userOpHash);
            
            setTxHash(userOpHash);
            debugLog('Waiting for user operation receipt');
            const receipt = await client.waitForUserOperationReceipt({ hash: userOpHash });
            debugLog('User operation receipt received:', receipt);
            
            setTxStatus("success");
            debugLog('Transaction completed successfully');
        } catch (e: unknown) {
            const errorMessage = e instanceof Error ? e.message : "Transaction failed";
            console.error('Transaction failed:', e);
            setError(errorMessage);
            setTxStatus("error");
        } finally {
            setLoading(false);
        }
    };

    const handleLogout = () => {
        debugLog('Logging out user');
        
        // Use the hook to clear session data
        clearSession();
        
        setLoggedIn(false);
        setClient(null);
        setAccountAddress(null);
        setIdentifier(null);
        setTxHash(null);
        setTxStatus("idle");
        setError(null);
        debugLog('Reset all application state');
    };

    // Helper function to truncate address for display
    const truncateAddress = (address: string) => {
        return `${address.substring(0, 6)}...${address.substring(address.length - 4)}`;
    };

    // Helper to copy text to clipboard
    const copyToClipboard = async (text: string) => {
        try {
            await navigator.clipboard.writeText(text);
            debugLog('Copied to clipboard:', text);
        } catch (err) {
            console.error('Failed to copy to clipboard:', err);
        }
    };

    debugLog('Rendering dashboard component, logged in:', loggedIn);
    return (
        <main className="min-h-screen bg-gradient-to-br from-gray-900 to-black text-white">
            <div className="max-w-4xl mx-auto p-6">
                <header className="py-6">
                    <h1 className="text-4xl font-bold mb-2 bg-clip-text text-transparent bg-gradient-to-r from-blue-400 to-purple-600">
                        zkAA Smart Wallet
                    </h1>
                    <p className="text-gray-400">
                        Secure OAuth-based account abstraction powered by zero-knowledge proofs on Sepolia
                    </p>
                </header>

                <div className="mt-8">
                    {!loggedIn ? (
                        <div className="bg-gray-800 rounded-xl p-8 shadow-lg border border-gray-700">
                            <h2 className="text-2xl font-semibold mb-6">Welcome to zkAA Smart Wallet</h2>
                            <p className="text-gray-400 mb-8">
                                Sign in with your Google account to access your secure smart contract wallet.
                                No seed phrases, no passwords - just simple and secure authentication.
                            </p>
                            
                            <div className="space-y-6">
                                <button
                                    onClick={handleStart}
                                    disabled={loading}
                                    className="w-full px-6 py-3 bg-gradient-to-r from-blue-600 to-purple-600 text-white rounded-lg 
                                    hover:from-blue-700 hover:to-purple-700 disabled:opacity-50 transition-all duration-200
                                    flex items-center justify-center gap-3 font-medium text-lg"
                                >
                                    {loading && (
                                        <svg className="animate-spin h-5 w-5 text-white" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24">
                                            <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4"></circle>
                                            <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
                                        </svg>
                                    )}
                                    {loading ? "Authenticating..." : "Start"}
                                </button>
                                
                                {loginStep && (
                                    <div className="mt-4 p-4 bg-gray-900 rounded-lg border border-gray-700">
                                        <div className="flex items-center gap-3">
                                            <div className="h-5 w-5 rounded-full bg-blue-500 animate-pulse"></div>
                                            <span className="text-gray-300">{loginStep}</span>
                                        </div>
                                    </div>
                                )}
                                
                                {error && (
                                    <div className="p-4 bg-red-900/30 border border-red-800 rounded-lg text-red-300">
                                        <div className="flex items-start gap-3">
                                            <svg className="h-6 w-6 text-red-500 mt-0.5 flex-shrink-0" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                                                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M12 8v4m0 4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />
                                            </svg>
                                            <div>
                                                <h3 className="font-medium text-red-400">Authentication Error</h3>
                                                <p className="mt-1 text-sm">{error}</p>
                                            </div>
                                        </div>
                                    </div>
                                )}
                            </div>
                        </div>
                    ) : (
                        <div className="grid md:grid-cols-12 gap-6">
                            <div className="md:col-span-5 space-y-6">
                                <div className="bg-gray-800 rounded-xl p-6 shadow-lg border border-gray-700">
                                    <h2 className="text-xl font-semibold mb-4 flex items-center gap-2">
                                        <div className="h-3 w-3 bg-green-500 rounded-full"></div>
                                        Account Info
                                    </h2>
                                    
                                    <div className="space-y-4 text-gray-300">
                                        <div>
                                            <div className="text-sm text-gray-500 mb-1">Smart Account Address</div>
                                            <div className="flex items-center justify-between">
                                                <code className="bg-gray-900 px-3 py-1 rounded text-blue-400 text-sm break-all">
                                                    {accountAddress}
                                                </code>
                                                <button 
                                                    onClick={() => {
                                                        copyToClipboard(accountAddress || "");
                                                    }}
                                                    className="text-gray-400 hover:text-white p-1"
                                                >
                                                    <svg xmlns="http://www.w3.org/2000/svg" className="h-5 w-5" viewBox="0 0 20 20" fill="currentColor">
                                                        <path d="M8 3a1 1 0 011-1h2a1 1 0 110 2H9a1 1 0 01-1-1z" />
                                                        <path d="M6 3a2 2 0 00-2 2v11a2 2 0 002 2h8a2 2 0 002-2V5a2 2 0 00-2-2 3 3 0 01-3 3H9a3 3 0 01-3-3z" />
                                                    </svg>
                                                </button>
                                            </div>
                                        </div>
                                        
                                        <div>
                                            <div className="text-sm text-gray-500 mb-1">Account Identifier</div>
                                            <code className="bg-gray-900 px-3 py-1 rounded text-purple-400 text-sm break-all block">
                                                {identifier}
                                            </code>
                                        </div>
                                        
                                        {txHash && (
                                            <div className="pt-2 border-t border-gray-700">
                                                <div className="text-sm text-gray-500 mb-1">Last Transaction</div>
                                                <div className="flex items-center gap-2">
                                                    <div className={`h-2 w-2 rounded-full ${
                                                        txStatus === "pending" ? "bg-yellow-500" : 
                                                        txStatus === "success" ? "bg-green-500" : 
                                                        txStatus === "error" ? "bg-red-500" : "bg-gray-500"
                                                    }`}></div>
                                                    <div className="text-sm">
                                                        Status: <span className="capitalize">{txStatus}</span>
                                                    </div>
                                                </div>
                                                <a 
                                                    href={`https://sepolia.etherscan.io/tx/${txHash}`}
                                                    target="_blank"
                                                    rel="noopener noreferrer" 
                                                    className="text-xs text-blue-400 hover:text-blue-300 mt-1 inline-block"
                                                    onClick={() => console.log('Opening Etherscan for tx:', txHash)}
                                                >
                                                    View on Etherscan ↗
                                                </a>
                                            </div>
                                        )}
                                        
                                        <button 
                                            onClick={handleLogout} 
                                            className="text-sm text-red-400 hover:text-red-300 mt-2 flex items-center gap-1"
                                        >
                                            <svg xmlns="http://www.w3.org/2000/svg" className="h-4 w-4" viewBox="0 0 20 20" fill="currentColor">
                                                <path fillRule="evenodd" d="M3 3a1 1 0 00-1 1v12a1 1 0 001 1h12a1 1 0 001-1V7.414a1 1 0 00-.293-.707L11.414 2.414A1 1 0 0011 2H3zm9 2.5a.5.5 0 01.5-.5h2a.5.5 0 01.5.5v7a.5.5 0 01-.5.5h-2a.5.5 0 01-.5-.5v-7zm-3 8a.5.5 0 01.5-.5h2a.5.5 0 01.5.5v2a.5.5 0 01-.5.5h-2a.5.5 0 01-.5-.5v-2zm-3-6a.5.5 0 01.5-.5h2a.5.5 0 01.5.5v6a.5.5 0 01-.5.5h-2a.5.5 0 01-.5-.5v-6z" clipRule="evenodd" />
                                            </svg>
                                            Logout & Clear Session
                                        </button>
                                    </div>
                                </div>
                                
                                <div className="bg-gray-800/50 rounded-xl p-6 border border-gray-700/50">
                                    <h3 className="text-lg font-medium text-gray-300 mb-2">About zkAA</h3>
                                    <p className="text-sm text-gray-400">
                                        zkAA uses zero-knowledge proofs to create a secure smart account from your Google identity,
                                        without revealing your personal information on-chain.
                                    </p>
                                    <div className="mt-3 flex gap-2">
                                        <a 
                                            href="https://docs.zerodev.app/sdk/concepts/zklogin" 
                                            target="_blank" 
                                            className="text-xs text-blue-400 hover:text-blue-300"
                                            onClick={() => console.log('Opening zkLogin documentation')}
                                        >
                                            Learn more ↗
                                        </a>
                                    </div>
                                </div>
                            </div>
                            
                            <div className="md:col-span-7">
                                <div className="bg-gray-800 rounded-xl p-6 shadow-lg border border-gray-700">
                                    <h2 className="text-xl font-semibold mb-4">Send Transactions</h2>
                                    
                                    <form
                                        onSubmit={(e) => {
                                            e.preventDefault();
                                            console.log('Transaction form submitted');
                                            const form = e.currentTarget;
                                            const to = (form.recipient as unknown as HTMLInputElement).value as Address;
                                            const amount = (form.amount as unknown as HTMLInputElement).value;
                                            console.log('Form values:', { to, amount });
                                            handleSendEth(to, amount);
                                        }}
                                        className="space-y-4"
                                    >
                                        <div>
                                            <label htmlFor="recipient" className="block text-sm font-medium text-gray-300 mb-1">Recipient Address</label>
                                            <input 
                                                name="recipient" 
                                                id="recipient" 
                                                required 
                                                placeholder="0x..." 
                                                defaultValue="0x0000000000000000000000000000000000000001"
                                                className="w-full px-4 py-2 bg-gray-900 border border-gray-700 rounded-lg text-white focus:ring-2 focus:ring-blue-500 focus:border-transparent outline-none" 
                                                onChange={(e) => console.log('Recipient changed:', e.target.value)}
                                            />
                                        </div>
                                        
                                        <div>
                                            <label htmlFor="amount" className="block text-sm font-medium text-gray-300 mb-1">Amount (ETH)</label>
                                            <div className="relative">
                                                <input 
                                                    name="amount" 
                                                    id="amount" 
                                                    type="number" 
                                                    step="any" 
                                                    required 
                                                    placeholder="0.01" 
                                                    defaultValue="0"
                                                    className="w-full px-4 py-2 bg-gray-900 border border-gray-700 rounded-lg text-white focus:ring-2 focus:ring-blue-500 focus:border-transparent outline-none"
                                                    onChange={(e) => console.log('Amount changed:', e.target.value)}
                                                />
                                                <div className="absolute inset-y-0 right-0 flex items-center pr-3 pointer-events-none">
                                                    <span className="text-gray-500">ETH</span>
                                                </div>
                                            </div>
                                        </div>
                                        
                                        <button
                                            type="submit"
                                            disabled={loading}
                                            className="w-full mt-2 px-4 py-3 bg-gradient-to-r from-green-600 to-teal-600 text-white rounded-lg
                                            hover:from-green-700 hover:to-teal-700 disabled:opacity-50 transition-all duration-200
                                            flex items-center justify-center gap-2"
                                        >
                                            {loading && (
                                                <svg className="animate-spin h-5 w-5 text-white" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24">
                                                    <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4"></circle>
                                                    <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
                                                </svg>
                                            )}
                                            {loading ? "Processing Transaction..." : "Send Transaction"}
                                        </button>
                                    </form>
                                    
                                    {error && (
                                        <div className="mt-4 p-4 bg-red-900/30 border border-red-800 rounded-lg text-red-300">
                                            <div className="flex items-start gap-3">
                                                <svg className="h-6 w-6 text-red-500 mt-0.5 flex-shrink-0" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                                                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M12 8v4m0 4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />
                                                </svg>
                                                <div>
                                                    <h3 className="font-medium text-red-400">Transaction Error</h3>
                                                    <p className="mt-1 text-sm">{error}</p>
                                                </div>
                                            </div>
                                        </div>
                                    )}
                                    
                                    {txStatus === "success" && (
                                        <div className="mt-4 p-4 bg-green-900/30 border border-green-800 rounded-lg text-green-300">
                                            <div className="flex items-start gap-3">
                                                <svg className="h-6 w-6 text-green-500 mt-0.5 flex-shrink-0" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                                                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M5 13l4 4L19 7" />
                                                </svg>
                                                <div>
                                                    <h3 className="font-medium text-green-400">Transaction Successful</h3>
                                                    <p className="mt-1 text-sm">Your transaction has been processed successfully.</p>
                                                    {txHash && (
                                                        <a 
                                                            href={`https://sepolia.etherscan.io/tx/${txHash}`}
                                                            target="_blank"
                                                            rel="noopener noreferrer" 
                                                            className="text-xs text-blue-400 hover:text-blue-300 mt-2 inline-block"
                                                        >
                                                            View on Etherscan ↗
                                                        </a>
                                                    )}
                                                </div>
                                            </div>
                                        </div>
                                    )}
                                </div>
                            </div>
                        </div>
                    )}
                </div>
            </div>
        </main>
    );
}
