// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

import "forge-std/Script.sol";
import {ZkLoginRegistry} from "../src/ZkLoginRegistry.sol";
import {PermissionedJwkOracle} from "../src/oracle/PermissionedJwkOracle.sol";
import {KernelZkLoginSigner} from "../src/integrations/kernel/KernelZkLoginSigner.sol";
import {Groth16Verifier as ZkLoginVerifier} from "../src/external/ZkLoginVerifier.sol";
import {Groth16Verifier as ZkLoginCompatibilityVerifier} from "../src/external/ZkLoginCompatibilityVerifier.sol";
import {IZkLoginJwtProofVerifier, IZkLoginPoseidonProofVerifier} from "../src/ZkLogin.sol";

contract DeployScript is Script {
    // get all modulus in https://www.googleapis.com/oauth2/v3/certs
    function run() public {
        uint256 deployerPrivateKey = vm.envUint("PRIVATE_KEY");
        address deployerAddress = vm.addr(deployerPrivateKey);

        vm.startBroadcast(deployerPrivateKey);

        // Deploy verifiers
        ZkLoginVerifier jwtVerifier = new ZkLoginVerifier();
        ZkLoginCompatibilityVerifier poseidonVerifier = new ZkLoginCompatibilityVerifier();

        // Deploy JWK Oracle with deployer as owner
        PermissionedJwkOracle jwkOracle = new PermissionedJwkOracle(deployerAddress);

        // Deploy ZkLogin Registry with the verifiers and oracle
        ZkLoginRegistry registry = new ZkLoginRegistry(
            jwkOracle,
            IZkLoginJwtProofVerifier(address(jwtVerifier)),
            IZkLoginPoseidonProofVerifier(address(poseidonVerifier))
        );

        // Deploy Kernel ZkLogin Signer
        KernelZkLoginSigner kernelSigner = new KernelZkLoginSigner(registry);

        // Set JWK entry in the oracle
        uint256[] memory modulus = new uint256[](16);
        modulus[0] = 231120207629707874475377402505092657937;
        modulus[1] = 100310493550383121028414569070163435787;
        modulus[2] = 317824964247058820137210383983603370951;
        modulus[3] = 330264369934993995572636644672582196113;
        modulus[4] = 290396663720023074758914001269161734626;
        modulus[5] = 197563078011449500992648168536291234214;
        modulus[6] = 284848728477459959561347538744084562076;
        modulus[7] = 26420580969171758494661528340806355671;
        modulus[8] = 230220518658441726524890723303281741980;
        modulus[9] = 299038945491804469618014590757787500016;
        modulus[10] = 167084744439809890905684101929242335730;
        modulus[11] = 36362194389179745704825495385691358115;
        modulus[12] = 124697629064012284882631714635503706399;
        modulus[13] = 156544418013384390013379382274506794301;
        modulus[14] = 330522366746233196583384902605393692882;
        modulus[15] = 325710775421245814443311120163160500221;
        jwkOracle.setModulus("yJpc3MiOiJodHRwczovL2FjY291bnRzLmdvb2dsZS5jb20iLC", "660ef3b9784bdf56ebe859f577f7fb2e8c1ceffb", modulus);

        // Log deployed contract addresses
        console.log("Deployed contracts:");
        console.log("ZkLoginVerifier (JWT):", address(jwtVerifier));
        console.log("ZkLoginCompatibilityVerifier (Poseidon):", address(poseidonVerifier));
        console.log("PermissionedJwkOracle:", address(jwkOracle));
        console.log("ZkLoginRegistry:", address(registry));
        console.log("KernelZkLoginSigner:", address(kernelSigner));

        vm.stopBroadcast();
    }
}
