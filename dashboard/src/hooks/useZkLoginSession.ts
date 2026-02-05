import { useState, useCallback } from 'react';
import { type Hex, toHex, hexToBytes } from 'viem';
import { Secp256k1Keypair } from "@mysten/sui/keypairs/secp256k1";

// Storage keys
const STORAGE_KEYS = {
  SALT: "zklogin_user_salt",
  SECRET_KEY: "zklogin_ephemeral_sk", 
  IDENTIFIER: "zklogin_account_identifier",
} as const;

// Debug logging helper
const debugLog = (...args: any[]) => {
  if (process.env.NODE_ENV === 'development') {
    console.log('[useZkLoginSession]', ...args);
  }
};

// Session data interface - matches the ZkLoginAccount interface from validator
export interface ZkLoginSessionData {
  ephemeralKeyPair: Secp256k1Keypair;
  userSalt: bigint;
  accountIdentifier: Hex;
}

// Hook return type
interface UseZkLoginSessionReturn {
  // Session state
  hasValidSession: boolean;
  sessionData: ZkLoginSessionData | null;
  
  // Session management functions
  saveSession: (data: ZkLoginSessionData) => void;
  loadSession: () => ZkLoginSessionData | null;
  clearSession: () => void;
  validateSession: () => boolean;
  
  // Utility functions
  restoreKeypairFromStorage: () => Secp256k1Keypair | null;
}

/**
 * Custom hook for managing zkLogin session data in localStorage
 * 
 * Handles:
 * - Loading/saving session data to localStorage
 * - Validating session data integrity
 * - Reconstructing keypairs from stored data
 * - Providing type-safe session management
 */
export function useZkLoginSession(): UseZkLoginSessionReturn {
  const [sessionData, setSessionData] = useState<ZkLoginSessionData | null>(null);
  const [hasValidSession, setHasValidSession] = useState(false);

  /**
   * Validate if all required session data exists in localStorage
   */
  const validateSession = useCallback((): boolean => {
    try {
      const skHex = window.localStorage.getItem(STORAGE_KEYS.SECRET_KEY);
      const saltStr = window.localStorage.getItem(STORAGE_KEYS.SALT);
      const identifier = window.localStorage.getItem(STORAGE_KEYS.IDENTIFIER);
      
      const isValid = !!(skHex && saltStr && identifier);
      
      debugLog('Session validation result:', {
        hasSecretKey: !!skHex,
        hasSalt: !!saltStr,
        hasIdentifier: !!identifier,
        isValid
      });
      
      setHasValidSession(isValid);
      return isValid;
    } catch (error) {
      console.error('Session validation failed:', error);
      setHasValidSession(false);
      return false;
    }
  }, []);

  /**
   * Save session data to localStorage
   */
  const saveSession = useCallback((data: ZkLoginSessionData): void => {
    try {
      debugLog('Saving session data:', {
        userSalt: data.userSalt.toString(),
        accountIdentifier: data.accountIdentifier
      });

      window.localStorage.setItem(STORAGE_KEYS.SALT, data.userSalt.toString());
      window.localStorage.setItem(STORAGE_KEYS.SECRET_KEY, toHex(data.ephemeralKeyPair.getSecretKey()));
      window.localStorage.setItem(STORAGE_KEYS.IDENTIFIER, data.accountIdentifier);
      
      setSessionData(data);
      setHasValidSession(true);
      
      debugLog('Session data saved successfully');
    } catch (error) {
      console.error('Failed to save session data:', error);
      throw new Error('Failed to save session data to localStorage');
    }
  }, []);

  /**
   * Load session data from localStorage
   */
  const loadSession = useCallback((): ZkLoginSessionData | null => {
    try {
      if (!validateSession()) {
        debugLog('No valid session data found');
        return null;
      }

      const skHex = window.localStorage.getItem(STORAGE_KEYS.SECRET_KEY) as Hex;
      const saltStr = window.localStorage.getItem(STORAGE_KEYS.SALT) as string;
      const identifier = window.localStorage.getItem(STORAGE_KEYS.IDENTIFIER) as Hex;

      debugLog('Loading session data from localStorage');

      // Reconstruct keypair from stored secret key
      const skBytes = hexToBytes(skHex);
      // eslint-disable-next-line @typescript-eslint/ban-ts-comment
      // @ts-ignore - Mysten SDK provides static fromSecretKey method
      const ephemeralKeyPair = Secp256k1Keypair.fromSecretKey(skBytes);

      const data: ZkLoginSessionData = {
        ephemeralKeyPair,
        userSalt: BigInt(saltStr),
        accountIdentifier: identifier,
      };

      setSessionData(data);
      debugLog('Session data loaded successfully');
      
      return data;
    } catch (error) {
      console.error('Failed to load session data:', error);
      clearSession(); // Clear corrupted data
      return null;
    }
  }, [validateSession]);

  /**
   * Clear all session data from localStorage
   */
  const clearSession = useCallback((): void => {
    try {
      debugLog('Clearing session data');
      
      window.localStorage.removeItem(STORAGE_KEYS.SALT);
      window.localStorage.removeItem(STORAGE_KEYS.SECRET_KEY);
      window.localStorage.removeItem(STORAGE_KEYS.IDENTIFIER);
      
      setSessionData(null);
      setHasValidSession(false);
      
      debugLog('Session data cleared successfully');
    } catch (error) {
      console.error('Failed to clear session data:', error);
    }
  }, []);

  /**
   * Utility function to restore keypair from storage without full session load
   */
  const restoreKeypairFromStorage = useCallback((): Secp256k1Keypair | null => {
    try {
      const skHex = window.localStorage.getItem(STORAGE_KEYS.SECRET_KEY);
      if (!skHex) {
        return null;
      }

      const skBytes = hexToBytes(skHex as Hex);
      // eslint-disable-next-line @typescript-eslint/ban-ts-comment
      // @ts-ignore
      return Secp256k1Keypair.fromSecretKey(skBytes);
    } catch (error) {
      console.error('Failed to restore keypair from storage:', error);
      return null;
    }
  }, []);

  return {
    // State
    hasValidSession,
    sessionData,
    
    // Functions
    saveSession,
    loadSession,
    clearSession,
    validateSession,
    restoreKeypairFromStorage,
  };
} 