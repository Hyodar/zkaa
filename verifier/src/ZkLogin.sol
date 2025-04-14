// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

import {ECDSA} from "solady/utils/ECDSA.sol";

library ZkLoginErrors {
    error ExpiredEphAddress(uint64 expBlock, uint64 currentBlock);
    error InvalidProof();
    error InvalidAccountIdentifier(ZkLogin.AccountIdentifier newAccountIdentifier, ZkLogin.AccountIdentifier oldAccountIdentifier);
    error InvalidEphemeralSignature();
    error InvalidEphemeralSignatureSigner(address expected, address actual);
    error InvalidProofParamsEphemeralPubkey(bytes ephemeralPubkey);
    error InvalidProofParamsAddressSeed(uint256 addressSeed);
    error InvalidProofParamsIssB64(string issB64);
    error InvalidProofParamsIssIndexInPayloadMod4(uint8 issIndexInPayloadMod4);
    error InvalidProofParamsHeaderB64(string headerB64);
    error InvalidProofParamsExpBlock(uint64 expBlock);
    error InvalidProofParamsModulus(uint256 modulus);
    error ProofOptionUnwrapFailed();
}

library ZkLoginEvents {
    event AccountUpdated(ZkLogin.AccountIdentifier indexed accountIdentifier, address indexed ephAddress, uint64 expBlock);
}

library ZkLogin {
    type AccountIdentifier is bytes32;

    struct Account {
        AccountIdentifier accountIdentifier;
        address ephAddress;
        uint64 expBlock;
    }

    struct Storage {
        mapping(AccountIdentifier accountIdentifier => Account account) accounts;
    }

    struct ImmutableStorage {
        IJwtVerifier jwtVerifier;
        IPoseidonVerifier poseidonVerifier;
    }

    struct Signature {
        bytes ephemeralSignature;
        ProofOption proof;
    }
    
    struct PoseidonProof {
        uint[2] a;
        uint[2][2] b;
        uint[2] c;
        // TODO: Set this to required number of pubSignals
        uint[1] pubSignals;
    }

    struct JwtProof {
        uint[2] a;
        uint[2][2] b;
        uint[2] c;
        uint[1] pubSignals;
    }

    struct Proof {
        PoseidonProof poseidonProof;
        JwtProof jwtProof;

        ProofParams params;
    }

    struct ProofParams {
        bytes ephemeralPubkey;
        uint256 addressSeed;
        string issB64;
        uint8 issIndexInPayloadMod4;
        string headerB64;
        uint64 expBlock;
        uint256 modulus;
    }

    struct ProofOption {
        bytes optionalEncodedProof;
    }

    function processSignatureCalldata(
        Storage storage self,
        ImmutableStorage memory imm,
        AccountIdentifier accountIdentifier,
        Signature calldata signature,
        bytes32 messageHash
    ) internal returns (bool) {
        return ZkLoginInternal.processSignatureCalldata(
            self,
            imm,
            accountIdentifier,
            signature,
            messageHash
        );
    }
}

library ZkLoginProofOption {
    function isSome(ZkLogin.ProofOption calldata option) internal pure returns (bool) {
        return option.optionalEncodedProof.length > 0;
    }

    function isNone(ZkLogin.ProofOption calldata option) internal pure returns (bool) {
        return option.optionalEncodedProof.length == 0;
    }

    function unwrapCalldata(ZkLogin.ProofOption calldata option) internal pure returns (ZkLogin.Proof calldata proof) {
        if (isNone(option)) {
            revert ZkLoginErrors.ProofOptionUnwrapFailed();
        }

        return ZkLoginInternal.decodeProofCalldata(option.optionalEncodedProof);
    }

    function unwrap(ZkLogin.ProofOption calldata option) internal pure returns (ZkLogin.Proof memory proof) {
        if (isNone(option)) {
            revert ZkLoginErrors.ProofOptionUnwrapFailed();
        }

        return ZkLoginInternal.decodeProof(option.optionalEncodedProof);
    }
}

library ZkLoginInternal {
    using ZkLoginProofOption for ZkLogin.ProofOption;

    // Storage
    // -----------------
    function updateAccount(
        ZkLogin.Storage storage self,
        ZkLogin.ImmutableStorage memory imm,
        ZkLogin.Proof calldata proof
    ) internal returns (ZkLogin.Account memory account) {
        account = validateProofCalldata(imm, proof);

        self.accounts[account.accountIdentifier] = account;
        
        emit ZkLoginEvents.AccountUpdated(
            account.accountIdentifier,
            account.ephAddress,
            account.expBlock
        );
    }

    function processSignatureCalldata(
        ZkLogin.Storage storage self,
        ZkLogin.ImmutableStorage memory imm,
        ZkLogin.AccountIdentifier accountIdentifier,
        ZkLogin.Signature calldata signature,
        bytes32 messageHash
    ) internal returns (bool updated) {
        ZkLogin.Account memory account = self.accounts[accountIdentifier];

        (ZkLogin.Account memory newAccount, bool exists) = tryProcessProofCalldata(self, imm, signature.proof);
        if (exists) {
            if (ZkLogin.AccountIdentifier.unwrap(newAccount.accountIdentifier) != ZkLogin.AccountIdentifier.unwrap(accountIdentifier)) {
                revert ZkLoginErrors.InvalidAccountIdentifier(newAccount.accountIdentifier, accountIdentifier);
            }

            account = newAccount;
            updated = true;
        }

        processEphemeralSignatureCalldata(account, signature, messageHash);
    }

    function tryProcessProofCalldata(
        ZkLogin.Storage storage self,
        ZkLogin.ImmutableStorage memory imm,
        ZkLogin.ProofOption calldata proof
    ) internal returns (ZkLogin.Account memory newAccount, bool exists) {
        exists = proof.isSome();

        if (exists) {
            newAccount = updateAccount(self, imm, proof.unwrapCalldata());
        }
    }

    function processEphemeralSignatureCalldata(
        ZkLogin.Account memory account,
        ZkLogin.Signature calldata signature,
        bytes32 messageHash
    ) internal view {
        if (account.expBlock < block.number) {
            revert ZkLoginErrors.ExpiredEphAddress(account.expBlock, uint64(block.number));
        }

        address signer = ECDSA.tryRecover(messageHash, signature.ephemeralSignature);
        if (signer == address(0)) {
            revert ZkLoginErrors.InvalidEphemeralSignature();
        }
        if (signer != account.ephAddress) {
            revert ZkLoginErrors.InvalidEphemeralSignatureSigner(account.ephAddress, signer);
        }
    }

    // TODO: Implement
    function validateProofCalldata(
        ZkLogin.ImmutableStorage memory imm,
        ZkLogin.Proof calldata proof
    ) internal view returns (ZkLogin.Account memory account) {
        ZkLogin.ProofParams calldata params = proof.params;

        (ECDSAPubkey calldata ecdsaPubkey, bool ok) = ecdsaPubkeyFromBytesCalldata(params.ephemeralPubkey);
        if (!ok) {
            revert ZkLoginErrors.InvalidProofParamsEphemeralPubkey(params.ephemeralPubkey);
        }
        if (isZeroCalldata(ecdsaPubkey)) {
            revert ZkLoginErrors.InvalidProofParamsEphemeralPubkey(params.ephemeralPubkey);
        }

        if (proof.params.addressSeed == 0) {
            revert ZkLoginErrors.InvalidProofParamsAddressSeed(proof.params.addressSeed);
        }

        if (bytes(proof.params.issB64).length == 0) {
            revert ZkLoginErrors.InvalidProofParamsIssB64(proof.params.issB64);
        }

        if (proof.params.issIndexInPayloadMod4 >= 4) {
            revert ZkLoginErrors.InvalidProofParamsIssIndexInPayloadMod4(proof.params.issIndexInPayloadMod4);
        }

        if (bytes(proof.params.headerB64).length == 0) {
            revert ZkLoginErrors.InvalidProofParamsHeaderB64(proof.params.headerB64);
        }

        if (proof.params.expBlock < uint64(block.number)) {
            revert ZkLoginErrors.InvalidProofParamsExpBlock(proof.params.expBlock);
        }

        if (proof.params.modulus == 0) {
            revert ZkLoginErrors.InvalidProofParamsModulus(proof.params.modulus);
        }

        if (!verifyProof(imm, proof)) {
            revert ZkLoginErrors.InvalidProof();
        }

        return accountDataFromProofCalldata(proof);
    }

    // TODO: Implement
    function verifyProof(ZkLogin.ImmutableStorage memory imm, ZkLogin.Proof calldata proof) internal view returns (bool) {
        // TODO: Set this to specific pubSignal
        if (proof.jwtProof.pubSignals[0] != proof.poseidonProof.pubSignals[0]) {
            revert ZkLoginErrors.InvalidProof();
        }

        if (!verifyPoseidonProof(imm, proof.poseidonProof)) {
            return false;
        }
        if (!verifyJwtProof(imm, proof.jwtProof)) {
            return false;
        }

        return true;
    }

    // TODO: Implement
    function verifyPoseidonProof(ZkLogin.ImmutableStorage memory imm, ZkLogin.PoseidonProof calldata proof) internal view returns (bool) {
        return imm.poseidonVerifier.verifyProof(proof.a, proof.b, proof.c, proof.pubSignals);
    }

    // TODO: Implement
    function verifyJwtProof(ZkLogin.ImmutableStorage memory imm, ZkLogin.JwtProof calldata proof) internal view returns (bool) {
        return imm.jwtVerifier.verifyProof(proof.a, proof.b, proof.c, proof.pubSignals);
    }

    // TODO: Implement
    function accountDataFromProofCalldata(ZkLogin.Proof calldata proof) internal pure returns (ZkLogin.Account memory account) {
        account.ephAddress = address(0);
        account.expBlock = proof.params.expBlock;
        account.accountIdentifier = accountIdentifierFromProofParams(proof.params);
    }

    function accountIdentifierFromProofParams(ZkLogin.ProofParams calldata params) internal pure returns (ZkLogin.AccountIdentifier) {
        return ZkLogin.AccountIdentifier.wrap(keccak256(abi.encode(params.addressSeed, params.issB64)));
    }

    // Proof types
    // -----------------
    struct ZkLoginProofTuple {
        ZkLogin.Proof proof;
    }

    function decodeProofCalldata(bytes calldata data) internal pure returns (ZkLogin.Proof calldata proof) {
        ZkLoginInternal.ZkLoginProofTuple calldata proofTuple;
        assembly {
            proofTuple := data.offset
        }
        return proofTuple.proof;
    }

    function decodeProof(bytes memory data) internal pure returns (ZkLogin.Proof memory proof) {
        ZkLoginInternal.ZkLoginProofTuple memory proofTuple;
        assembly {
            proofTuple := add(data, 0x20)
        }
        return proofTuple.proof;
    }

    // Utils
    // -----------------

    struct ECDSAPubkey {
        uint256 x;
        uint256 y;
    }

    function ecdsaPubkeyFromBytesCalldata(bytes calldata data) internal pure returns (ECDSAPubkey calldata pubkey, bool ok) {
        if (data.length != 64) {
            assembly {
                pubkey := 0
                ok := 0
            }
        }

        assembly {
            pubkey := data.offset
        }
    }

    function ecdsaPubkeyFromBytes(bytes memory data) internal pure returns (ECDSAPubkey memory pubkey, bool ok) {
        if (data.length != 64) {
            return (ECDSAPubkey(0, 0), false);
        }

        assembly {
            pubkey := add(data, 0x20)
        }
    }

    function isZeroCalldata(ECDSAPubkey calldata pubkey) internal pure returns (bool) {
        return pubkey.x == 0 && pubkey.y == 0;
    }

    function isZero(ECDSAPubkey memory pubkey) internal pure returns (bool) {
        return pubkey.x == 0 && pubkey.y == 0;
    }
}

interface IJwtVerifier {
    function verifyProof(
        uint[2] memory a,
        uint[2][2] memory b,
        uint[2] memory c,
        uint[1] memory input
    ) external view returns (bool r);
}

interface IPoseidonVerifier {
    function verifyProof(
        uint[2] memory a,
        uint[2][2] memory b,
        uint[2] memory c,
        uint[1] memory input
    ) external view returns (bool r);
}
