// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import {Test, console} from "forge-std/Test.sol";
import {PoseidonT3} from "../src/external/PoseidonT3.sol";

/// @notice Trade-off table for the extension paper (v1 / v2 split / v3 split+modulus_F).
contract StaticSplitBenchmarkTest is Test {
    uint256 constant VERIF = 384899;
    function permCount(uint256 n) internal view returns (uint256) {
        uint256 h = 0;
        for (uint256 i = 0; i < n; i++) { h = PoseidonT3.hash([h, i]); }
        return h;
    }
    function testTradeoffGas() public view {
        uint256 g5; { uint256 s=gasleft(); permCount(5); g5 = s-gasleft(); }
        uint256 g4; { uint256 s=gasleft(); permCount(4); g4 = s-gasleft(); }
        console.log("v1 routine  (37 perms):", VERIF + 700965);
        console.log("v2 routine  (5  perms):", VERIF + g5);
        console.log("v3 routine  (4  perms):", VERIF + g4);
        console.log("v3 reg static (18 perms):", VERIF + g5 + 18*18945);
    }
}
