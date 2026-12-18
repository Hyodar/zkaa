// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test, console} from "forge-std/Test.sol";
import {StaticCacheMock} from "./StaticCacheMock.sol";
import {PoseidonT3} from "../src/external/PoseidonT3.sol";

/// @notice Demonstrates the v3 statically-cached commitment flow (extension paper):
///         registration -> cached routine -> automatic kid-rotation re-verification,
///         with the gas profile of each step.
contract KidRotationTest is Test {
    StaticCacheMock internal cache;
    bytes32 constant ACC = bytes32(uint256(0xABCD));

    function h2cum(uint256 start, uint256[] memory xs) internal view returns (uint256) {
        uint256 h = start;
        for (uint256 i = 0; i < xs.length; i++) h = PoseidonT3.hash([h, xs[i]]);
        return h;
    }
    uint256[] internal dyn;

    function setUp() public {
        cache = new StaticCacheMock();
        dyn = new uint256[](4); // pk_eph0, pk_eph1, addressSeed, expTimestamp
        for (uint256 i = 0; i < 4; i++) dyn[i] = i + 1;
    }

    function testRegistrationStoresStaticDigest() public {
        uint256 h2s = 1000;
        uint256 start = gasleft();
        cache.register(ACC, h2s, "kid-1");
        console.log("registration (SSTORE + event) gas:", start - gasleft());
        (uint256 stored,) = cache.states(ACC);
        assertEq(stored, h2s);
    }

    function testCachedRoutineVerifiesOnlyDynamicPart() public {
        cache.register(ACC, 1000, "kid-1");
        uint256 h2 = h2cum(1000, dyn);
        uint256 start = gasleft();
        bool ok = cache.verifyRoutine(ACC, dyn, h2);
        console.log("routine verify (SLOAD + 4 perms) gas:", start - gasleft());
        assertTrue(ok, "routine with cached static must pass");
        assertFalse(cache.verifyRoutine(ACC, dyn, h2 + 1), "tampered h2 must fail");
    }

    function testKidRotationMakesCacheStaleThenAutoUpdates() public {
        cache.register(ACC, 1000, "kid-1");
        // JWT now signed with kid-2 -> static vector changed -> cache is stale
        assertTrue(cache.isStale(ACC, "kid-2"), "new kid must mark the cache stale");
        // SDK detects staleness and triggers re-verification (update)
        uint256 h2sNew = 2000;
        uint256 start = gasleft();
        cache.updateStatic(ACC, h2sNew, "kid-2");
        console.log("kid-rotation re-verification gas:", start - gasleft());
        assertFalse(cache.isStale(ACC, "kid-2"), "cache fresh after update");
        // routine works again with the new static digest
        uint256 h2 = h2cum(h2sNew, dyn);
        assertTrue(cache.verifyRoutine(ACC, dyn, h2), "routine passes after rotation");
        // stale-transaction guard: with kid-1 the old digest would have failed
        assertFalse(cache.verifyRoutine(ACC, dyn, h2cum(1000, dyn)), "old digest must not verify under new kid");
    }
}