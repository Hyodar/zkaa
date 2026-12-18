// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import {Test, console} from "forge-std/Test.sol";
import {StaticCacheMock} from "../test/StaticCacheMock.sol";
import {PoseidonT3} from "../src/external/PoseidonT3.sol";
import {Groth16Verifier as V3Verifier} from "./ZkLoginCompatibilityV3Verifier.sol";

/// @notice End-to-end v3 experiment (extension paper): valid proof -> registration
///         (static digest cached) -> cached routine -> key rotation.
contract V3EndToEndTest is Test {
    V3Verifier internal verifier;
    StaticCacheMock internal cache;
    bytes32 constant ACC = bytes32(uint256(0xABCD));

uint256[2] internal a = [3612625493514391610839310243100614701233416650281794644577679819606556307416, 17546293296428122290018280667822260342407492062876389412410497345639079056859];
    uint256[2][2] internal b = [[949428235625388138442113637617819317493789521345276612956794573810510773211, 4678815384020183369851775238122059807845859214919429479751884029332794453592], [2723400256991638307894652158653921349590385059285703921180357533033796231736, 15165673695791304925571489636030442032981291989736969645093324820354598503722]];
    uint256[2] internal c = [9450129209031299253239524401937500210328790070000454311281758027148888046009, 8651281607794977825327816615617903660704409421955461309670368383751741097644];
        uint256[3] internal pub = [20560443802224915134204345820725584833092497502893780859818092520985695846574, 8800387307794687889167281022026811007896226648198453132911749602884504999105, 4618139700044784167302127261857417976714752710886737296466621894694309347740];

    function setUp() public {
        verifier = new V3Verifier();
        cache = new StaticCacheMock();
    }

    function testProofVerifies() public {
        assertTrue(verifier.verifyProof(a, b, c, pub), "v3 proof must verify");
    }

    function testRegisterRoutineRotation() public {
        assertTrue(verifier.verifyProof(a, b, c, pub));
        uint256 h2static = pub[2];
        cache.register(ACC, h2static, "kid-1");
        uint256[] memory dyn = new uint256[](4);
        dyn[0] = 88037818797348864633775962929395378352780;
        dyn[1] = 212024586504414024731562678936546540699;
        dyn[2] = 123456789012345678901234567890123456789012345678901234567890123456789012345678 % 21888242871839275222246405745257275088548364400416034343698204186575808495617;
        dyn[3] = 90000000;
        uint256 h2cached = h2static;
        for (uint256 i = 0; i < 4; i++) h2cached = PoseidonT3.hash([h2cached, dyn[i]]);
        assertTrue(cache.verifyRoutine(ACC, dyn, h2cached), "routine with cached static must pass");
        assertTrue(cache.isStale(ACC, "kid-2"), "new kid marks cache stale");
        cache.updateStatic(ACC, h2static, "kid-2");
        assertFalse(cache.isStale(ACC, "kid-2"), "fresh after rotation");
        console.log("V3 e2e: register + routine + rotation OK");
    }
}
