// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {PoseidonT3} from "../src/external/PoseidonT3.sol";

/// @notice Prototype of the v3 statically-cached commitment state (extension paper).
///         NOT part of the TDSC manuscript implementation: it demonstrates the
///         registration -> cache -> key-rotation flow and its gas profile.
contract StaticCacheMock {
    struct StaticState {
        uint256 h2static;   // H2^cum(0, issuer, indexMod4, header, modulus_F)
        bytes32 kidHash;
    }
    mapping(bytes32 accountId => StaticState) public states;

    event Registered(bytes32 indexed accountId, bytes32 kidHash);
    event StaticUpdated(bytes32 indexed accountId, bytes32 oldKid, bytes32 newKid);

    /// @dev Registration: the h2static value is certified by the v3 proof (circuit
    ///      public input). Here we store it and bind it to the current JWK kid.
    function register(bytes32 accountId, uint256 h2static, string calldata kid) external {
        bytes32 kh = keccak256(bytes(kid));
        states[accountId] = StaticState(h2static, kh);
        emit Registered(accountId, kh);
    }

    /// @dev Routine: verify h2 = H2^cum(h2static_cached, dynamics) — only the
    ///      dynamic part (pk_eph[2], addressSeed, expTimestamp) is recomputed on-chain.
    function verifyRoutine(bytes32 accountId, uint256[] calldata dyn, uint256 h2)
        external view returns (bool)
    {
        StaticState memory s = states[accountId];
        if (s.h2static == 0) return false;
        uint256 h = s.h2static;
        for (uint256 i = 0; i < dyn.length; i++) {
            h = PoseidonT3.hash([h, dyn[i]]);
        }
        return h == h2;
    }

    /// @dev Key rotation: a JWT signed with a different kid changes the static
    ///      vector, so the cached digest is stale until re-verified.
    function isStale(bytes32 accountId, string calldata kid) external view returns (bool) {
        return states[accountId].kidHash != keccak256(bytes(kid));
    }

    /// @dev Re-verification triggered automatically by the SDK on kid rotation;
    ///      in production the new h2static is certified by the v3 proof.
    function updateStatic(bytes32 accountId, uint256 h2static, string calldata kid) external {
        bytes32 oldKid = states[accountId].kidHash;
        bytes32 newKid = keccak256(bytes(kid));
        require(oldKid != newKid, "no rotation");
        states[accountId] = StaticState(h2static, newKid);
        emit StaticUpdated(accountId, oldKid, newKid);
    }
}