// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

import {ECDSA} from "solady/utils/ECDSA.sol";

library ZkLoginErrors {
    error ExpiredEphAddress(uint64 expBlock, uint64 currentBlock);
    error InvalidProof();
    error InvalidPoseidonProof();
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

    struct State {
        mapping(AccountIdentifier accountIdentifier => Account account) accounts;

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
        State storage self,
        AccountIdentifier accountIdentifier,
        Signature calldata signature,
        bytes32 messageHash
    ) internal returns (bool) {
        return ZkLoginState.processSignatureCalldata(
            self,
            accountIdentifier,
            signature,
            messageHash
        );
    }
}

library ZkLoginProofOption {
    function isSomeCalldata(ZkLogin.ProofOption calldata option) internal pure returns (bool) {
        return option.optionalEncodedProof.length > 0;
    }

    function isNoneCalldata(ZkLogin.ProofOption calldata option) internal pure returns (bool) {
        return option.optionalEncodedProof.length == 0;
    }

    function unwrapCalldata(ZkLogin.ProofOption calldata option) internal pure returns (ZkLogin.Proof calldata proof) {
        if (isNoneCalldata(option)) {
            revert ZkLoginErrors.ProofOptionUnwrapFailed();
        }

        return _decodeProofCalldata(option.optionalEncodedProof);
    }

    struct ZkLoginProofTuple {
        ZkLogin.Proof proof;
    }

    function _decodeProofCalldata(bytes calldata data) private pure returns (ZkLogin.Proof calldata proof) {
        ZkLoginProofTuple calldata proofTuple;
        assembly {
            proofTuple := data.offset
        }
        return proofTuple.proof;
    }
}

library ZkLoginState {
    using ZkLoginProof for ZkLogin.Proof;
    using ZkLoginProofOption for ZkLogin.ProofOption;
    using ZkLoginAccount for ZkLogin.Account;

    function updateAccount(
        ZkLogin.State storage self,
        ZkLogin.Proof calldata proof
    ) internal returns (ZkLogin.Account memory account) {
        proof.validateCalldata();
        proof.verifyCalldata(self.jwtVerifier, self.poseidonVerifier);

        account = ZkLoginAccount.fromProofCalldata(proof);

        self.accounts[account.accountIdentifier] = account;
        
        emit ZkLoginEvents.AccountUpdated(
            account.accountIdentifier,
            account.ephAddress,
            account.expBlock
        );
    }

    function processSignatureCalldata(
        ZkLogin.State storage self,
        ZkLogin.AccountIdentifier accountIdentifier,
        ZkLogin.Signature calldata signature,
        bytes32 messageHash
    ) internal returns (bool updated) {
        ZkLogin.Account memory account = self.accounts[accountIdentifier];

        (ZkLogin.Account memory newAccount, bool exists) = tryProcessProofCalldata(self, signature.proof);
        if (exists) {
            if (ZkLogin.AccountIdentifier.unwrap(newAccount.accountIdentifier) != ZkLogin.AccountIdentifier.unwrap(accountIdentifier)) {
                revert ZkLoginErrors.InvalidAccountIdentifier(newAccount.accountIdentifier, accountIdentifier);
            }

            account = newAccount;
            updated = true;
        }

        account.verifySignatureCalldata(signature, messageHash);
    }

    function tryProcessProofCalldata(
        ZkLogin.State storage self,
        ZkLogin.ProofOption calldata proof
    ) internal returns (ZkLogin.Account memory newAccount, bool exists) {
        exists = proof.isSomeCalldata();

        if (exists) {
            newAccount = updateAccount(self, proof.unwrapCalldata());
        }
    }
}

library ZkLoginProof {
    using ZkLoginProofParams for ZkLogin.ProofParams;

    function validateCalldata(
        ZkLogin.Proof calldata proof
    ) internal view {
        proof.params.validateCalldata();

        // TODO: Set this to specific pubSignal
        if (proof.jwtProof.pubSignals[0] != proof.poseidonProof.pubSignals[0]) {
            revert ZkLoginErrors.InvalidPoseidonProof();
        }
    }
    
    function verifyCalldata(
        ZkLogin.Proof calldata proof,
        IJwtVerifier jwtVerifier,
        IPoseidonVerifier poseidonVerifier
    ) internal view returns (bool) {
        if (!poseidonVerifier.verifyProof(proof.poseidonProof.a, proof.poseidonProof.b, proof.poseidonProof.c, proof.poseidonProof.pubSignals)) {
            return false;
        }
        if (!jwtVerifier.verifyProof(proof.jwtProof.a, proof.jwtProof.b, proof.jwtProof.c, proof.jwtProof.pubSignals)) {
            return false;
        }

        return true;
    }
}

library ZkLoginProofParams {
    function validateCalldata(
        ZkLogin.ProofParams calldata _params
    ) internal view {
        ZkLogin.ProofParams memory params = _params;

        if (params.addressSeed == 0) {
            revert ZkLoginErrors.InvalidProofParamsAddressSeed(params.addressSeed);
        }

        if (bytes(params.issB64).length == 0) {
            revert ZkLoginErrors.InvalidProofParamsIssB64(params.issB64);
        }

        if (params.issIndexInPayloadMod4 >= 4) {
            revert ZkLoginErrors.InvalidProofParamsIssIndexInPayloadMod4(params.issIndexInPayloadMod4);
        }

        if (bytes(params.headerB64).length == 0) {
            revert ZkLoginErrors.InvalidProofParamsHeaderB64(params.headerB64);
        }

        if (params.expBlock < uint64(block.number)) {
            revert ZkLoginErrors.InvalidProofParamsExpBlock(params.expBlock);
        }

        if (params.modulus == 0) {
            revert ZkLoginErrors.InvalidProofParamsModulus(params.modulus);
        }
    }
}

library ZkLoginAccount {
    using ZkLoginECDSA for ZkLoginECDSA.Pubkey;

    function fromProofCalldata(
        ZkLogin.Proof calldata proof
    ) internal pure returns (ZkLogin.Account memory account) {
        account.ephAddress = _addressFromProofParams(proof.params);
        account.expBlock = proof.params.expBlock;
        account.accountIdentifier = _accountIdentifierFromProofParams(proof.params);
    }

    function _accountIdentifierFromProofParams(ZkLogin.ProofParams calldata params) private pure returns (ZkLogin.AccountIdentifier) {
        return ZkLogin.AccountIdentifier.wrap(keccak256(abi.encode(params.addressSeed, params.issB64)));
    }

    // TODO: Implement
    function _addressFromProofParams(ZkLogin.ProofParams calldata params) private pure returns (address) {
        (ZkLoginECDSA.Pubkey calldata pubkey, bool ok) = ZkLoginECDSA.pubkeyFromBytesCalldata(params.ephemeralPubkey);
        if (!ok) {
            revert ZkLoginErrors.InvalidProofParamsEphemeralPubkey(params.ephemeralPubkey);
        }
        if (pubkey.isZeroCalldata()) {
            revert ZkLoginErrors.InvalidProofParamsEphemeralPubkey(params.ephemeralPubkey);
        }

        return address(0);
    }

    function verifySignatureCalldata(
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
}

library ZkLoginECDSA {
    struct Pubkey {
        uint256 x;
        uint256 y;
    }

    function pubkeyFromBytesCalldata(bytes calldata data) internal pure returns (Pubkey calldata pubkey, bool ok) {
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

    function isZeroCalldata(Pubkey calldata pubkey) internal pure returns (bool) {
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
