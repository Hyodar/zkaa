// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {
    ZkLogin,
    IZkLoginRegistry,
    IZkLoginJwkOracle,
    IZkLoginJwtProofVerifier,
    IZkLoginPoseidonProofVerifier
} from "./ZkLogin.sol";

/**
 * @title ZkLoginRegistry
 * @notice Registry for ZkLogin accounts and verification
 * @dev Implements the IZkLoginRegistry interface and manages ZkLogin state
 */
contract ZkLoginRegistry is IZkLoginRegistry {
    using ZkLogin for ZkLogin.State;

    /// @notice Internal ZkLogin state
    ZkLogin.State internal _zkLogin;

    /**
     * @notice Initializes the ZkLoginRegistry with required verifiers and oracle
     * @param jwkOracle The JWK oracle for retrieving public key information
     * @param jwtVerifier The JWT proof verifier for validating JWT proofs
     * @param poseidonVerifier The Poseidon proof verifier for validating Poseidon proofs
     */
    constructor(
        IZkLoginJwkOracle jwkOracle,
        IZkLoginJwtProofVerifier jwtVerifier,
        IZkLoginPoseidonProofVerifier poseidonVerifier
    ) {
        _zkLogin.initialize(jwtVerifier, poseidonVerifier, jwkOracle);
    }

    /**
     * @notice Updates an account with a new proof
     * @param proof The proof to update the account with
     * @return account The updated account information
     */
    function updateAccount(ZkLogin.Proof calldata proof) external returns (ZkLogin.Account memory account) {
        account = _zkLogin.updateAccount(proof);
    }

    /**
     * @notice Processes a signature with optional proof
     * @param accountIdentifier The identifier of the account
     * @param signature The signature to process
     * @param messageHash The hash of the message that was signed
     * @return Whether the signature was successfully processed
     */
    function processSignatureCalldata(
        ZkLogin.AccountIdentifier accountIdentifier,
        ZkLogin.Signature calldata signature,
        bytes32 messageHash
    ) external returns (bool) {
        return _zkLogin.processSignatureCalldata(accountIdentifier, signature, messageHash);
    }

    /**
     * @notice Processes a signature with optional proof using raw bytes
     * @param accountIdentifier The identifier of the account
     * @param signature The signature as raw bytes to process
     * @param messageHash The hash of the message that was signed
     * @return Whether the signature was successfully processed
     */
    function processSignatureCalldataBytes(
        ZkLogin.AccountIdentifier accountIdentifier,
        bytes calldata signature,
        bytes32 messageHash
    ) external returns (bool) {
        return _zkLogin.processSignatureCalldataBytes(accountIdentifier, signature, messageHash);
    }

    /**
     * @notice Gets an account from the registry
     * @param accountIdentifier The identifier of the account
     * @return The account information
     */
    function getAccount(ZkLogin.AccountIdentifier accountIdentifier) external view returns (ZkLogin.Account memory) {
        return _zkLogin.getAccount(accountIdentifier);
    }

    /**
     * @notice Gets the current ephemeral address for an account
     * @param accountIdentifier The identifier of the account
     * @return addr The ephemeral address
     * @return ok Whether the address is valid
     */
    function getEphAddress(ZkLogin.AccountIdentifier accountIdentifier) external view returns (address addr, bool ok) {
        return _zkLogin.getEphAddress(accountIdentifier);
    }

    /**
     * @notice Gets the JWT verifier
     * @return The JWT verifier
     */
    function getJwtVerifier() external view returns (IZkLoginJwtProofVerifier) {
        return _zkLogin.getJwtVerifier();
    }

    /**
     * @notice Gets the Poseidon verifier
     * @return The Poseidon verifier
     */
    function getPoseidonVerifier() external view returns (IZkLoginPoseidonProofVerifier) {
        return _zkLogin.getPoseidonVerifier();
    }

    /**
     * @notice Gets the JWK oracle
     * @return The JWK oracle
     */
    function getJwkOracle() external view returns (IZkLoginJwkOracle) {
        return _zkLogin.getJwkOracle();
    }
}
