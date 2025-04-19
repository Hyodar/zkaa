// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

import {Ownable} from "solady/auth/Ownable.sol";

import {IJwkOracle} from "../ZkLogin.sol";

contract PermissionedJwtOracle is IJwkOracle, Ownable {
    mapping(string => mapping(string => uint256[])) private _modulus;

    constructor(address owner) {
        _initializeOwner(owner);
    }

    /**
     * @inheritdoc IJwkOracle
     */
    function getModulus(string memory issB64, string memory kid)
        external
        view
        returns (uint256[] memory modulus, bool found)
    {
        modulus = _modulus[issB64][kid];
        found = modulus.length > 0;
    }

    /**
     * @notice Sets the modulus for a given issuer and key ID
     * @param issB64 The issuer base64 string
     * @param kid The key ID
     * @param modulus The modulus
     */
    function setModulus(string calldata issB64, string calldata kid, uint256[] calldata modulus) external onlyOwner {
        _modulus[issB64][kid] = modulus;
    }
}
