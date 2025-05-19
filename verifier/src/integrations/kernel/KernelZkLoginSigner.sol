// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {
    SIG_VALIDATION_SUCCESS_UINT,
    SIG_VALIDATION_FAILED_UINT,
    ERC1271_MAGICVALUE,
    ERC1271_INVALID,
    MODULE_TYPE_VALIDATOR,
    MODULE_TYPE_HOOK
} from "kernel/types/Constants.sol";
import {IValidator, IHook} from "kernel/interfaces/IERC7579Modules.sol";
import {PackedUserOperation} from "kernel/interfaces/PackedUserOperation.sol";
import {ZkLogin, ZkLoginProof, ZkLoginAccountIdentifier, IZkLoginRegistry} from "../../ZkLogin.sol";

/**
 * @title KernelZkLoginSigner
 * @notice A Kernel module that enables ZkLogin authentication for Kernel smart accounts
 * @dev Implements SignerBase to provide ZkLogin signature verification for Kernel accounts
 */
contract KernelZkLoginSigner is IValidator, IHook {
    using ZkLoginAccountIdentifier for ZkLogin.AccountIdentifier;

    /// @notice Maps wallet addresses to their ZkLogin account identifiers
    mapping(address wallet => ZkLogin.AccountIdentifier accountIdentifier) public accountIdentifiers;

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
     * @return True if the wallet has a ZkLogin identifier, false otherwise
     */
    function isInitialized(address wallet) external view override returns (bool) {
        return !accountIdentifiers[wallet].isZero();
    }

    /**
     * @notice Validates a UserOperation signature using ZkLogin
     * @param userOp The user operation to validate
     * @param userOpHash The hash of the user operation
     * @return SIG_VALIDATION_SUCCESS_UINT if signature is valid, SIG_VALIDATION_FAILED_UINT otherwise
     */
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash)
        external
        payable
        override
        returns (uint256)
    {
        ZkLogin.AccountIdentifier accountIdentifier = accountIdentifiers[msg.sender];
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
     * @param hash The hash of the message that was signed
     * @param sig The signature bytes
     * @return ERC1271_MAGICVALUE if signature is valid, ERC1271_INVALID otherwise
     */
    function isValidSignatureWithSender(address, bytes32 hash, bytes calldata sig)
        external
        view
        override
        returns (bytes4)
    {
        ZkLogin.AccountIdentifier accountIdentifier = accountIdentifiers[msg.sender];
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
     * @param _data The install data containing the ZkLogin proof
     */
    function onInstall(bytes calldata _data) external payable override {
        require(accountIdentifiers[msg.sender].isZero(), "KernelZkLoginSigner: already initialized");

        ZkLogin.Proof memory proof = ZkLoginProof.parseCalldata(_data);
        ZkLogin.Account memory account = zkLogin.updateAccount(proof);

        accountIdentifiers[msg.sender] = account.accountIdentifier;
    }

    /**
     * @notice Uninstalls the ZkLogin signer from a wallet
     * @dev Called when the signer is uninstalled from a Kernel wallet
     */
    function onUninstall(bytes calldata) external payable override {
        require(!accountIdentifiers[msg.sender].isZero(), "KernelZkLoginSigner: not initialized");
        accountIdentifiers[msg.sender] = ZkLoginAccountIdentifier.ZERO;
    }

    function isModuleType(uint256 typeID) external pure override returns (bool) {
        return typeID == MODULE_TYPE_VALIDATOR || typeID == MODULE_TYPE_HOOK;
    }

    function preCheck(address, uint256, bytes calldata) external payable override returns (bytes memory) {
        return "";
    }

    function postCheck(bytes calldata) external payable override {}
}
