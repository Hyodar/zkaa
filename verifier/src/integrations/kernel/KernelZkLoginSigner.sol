// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "kernel/sdk/moduleBase/SignerBase.sol";
import {
    SIG_VALIDATION_SUCCESS_UINT,
    SIG_VALIDATION_FAILED_UINT,
    ERC1271_MAGICVALUE,
    ERC1271_INVALID
} from "kernel/types/Constants.sol";

import {ZkLogin, ZkLoginProof, ZkLoginAccountIdentifier, IZkLoginRegistry} from "../../ZkLogin.sol";

/**
 * @title KernelZkLoginSigner
 * @notice A Kernel module that enables ZkLogin authentication for Kernel smart accounts
 * @dev Implements SignerBase to provide ZkLogin signature verification for Kernel accounts
 */
contract KernelZkLoginSigner is SignerBase {
    using ZkLoginAccountIdentifier for ZkLogin.AccountIdentifier;

    /// @notice Tracks the number of ZkLogin identifiers used by each wallet
    mapping(address => uint256) public usedIds;
    
    /// @notice Maps wallet IDs and addresses to their ZkLogin account identifiers
    /// @dev id → wallet → accountIdentifier
    mapping(bytes32 id => mapping(address wallet => ZkLogin.AccountIdentifier accountIdentifier)) public
        accountIdentifiers;

    /// @notice The ZkLogin registry contract used for verification
    IZkLoginRegistry public zkLogin;

    /**
     * @notice Constructs a new KernelZkLoginSigner
     * @param _zkLogin The ZkLogin registry contract address
     */
    constructor(IZkLoginRegistry _zkLogin) {
        zkLogin = _zkLogin;
    }

    /**
     * @notice Checks if a wallet has initialized this signer
     * @param wallet The wallet address to check
     * @return True if the wallet has at least one ZkLogin identifier, false otherwise
     */
    function isInitialized(address wallet) external view override returns (bool) {
        return usedIds[wallet] > 0;
    }

    /**
     * @notice Validates a UserOperation signature using ZkLogin
     * @param id The wallet identifier
     * @param userOp The user operation to validate
     * @param userOpHash The hash of the user operation
     * @return SIG_VALIDATION_SUCCESS_UINT if signature is valid, SIG_VALIDATION_FAILED_UINT otherwise
     */
    function checkUserOpSignature(bytes32 id, PackedUserOperation calldata userOp, bytes32 userOpHash)
        external
        payable
        override
        returns (uint256)
    {
        ZkLogin.AccountIdentifier accountIdentifier = accountIdentifiers[id][msg.sender];
        if (accountIdentifier.isZero()) {
            return SIG_VALIDATION_FAILED_UINT;
        }

        try zkLogin.processSignatureCalldataBytes(accountIdentifier, userOp.signature, userOpHash) returns (bool) {
            return SIG_VALIDATION_SUCCESS_UINT;
        } catch {
            return SIG_VALIDATION_FAILED_UINT;
        }
    }

    /**
     * @notice Validates a signature according to ERC-1271
     * @param id The wallet identifier
     * @param hash The hash of the message that was signed
     * @param sig The signature bytes
     * @return ERC1271_MAGICVALUE if signature is valid, ERC1271_INVALID otherwise
     */
    function checkSignature(bytes32 id, address, bytes32 hash, bytes calldata sig)
        external
        view
        override
        returns (bytes4)
    {
        ZkLogin.AccountIdentifier accountIdentifier = accountIdentifiers[id][msg.sender];
        if (accountIdentifier.isZero()) {
            return ERC1271_INVALID;
        }

        bytes memory call = abi.encodeWithSelector(
            IZkLoginRegistry.processSignatureCalldataBytes.selector, accountIdentifier, sig, hash
        );
        (bool success,) = address(zkLogin).staticcall(call);

        if (!success) {
            return ERC1271_INVALID;
        }

        return ERC1271_MAGICVALUE;
    }

    /**
     * @notice Installs the ZkLogin signer for a wallet
     * @dev Called when the signer is installed in a Kernel wallet
     * @param id The wallet identifier
     * @param _data The ZkLogin proof data
     */
    function _signerOninstall(bytes32 id, bytes calldata _data) internal override {
        require(accountIdentifiers[id][msg.sender].isZero());
        usedIds[msg.sender]++;

        ZkLogin.Proof memory proof = ZkLoginProof.parseCalldata(_data);
        ZkLogin.Account memory account = zkLogin.updateAccount(proof);

        accountIdentifiers[id][msg.sender] = account.accountIdentifier;
    }

    /**
     * @notice Uninstalls the ZkLogin signer from a wallet
     * @dev Called when the signer is uninstalled from a Kernel wallet
     * @param id The wallet identifier
     */
    function _signerOnUninstall(bytes32 id, bytes calldata) internal override {
        require(!accountIdentifiers[id][msg.sender].isZero());
        accountIdentifiers[id][msg.sender] = ZkLoginAccountIdentifier.ZERO;
        usedIds[msg.sender]--;
    }
}
