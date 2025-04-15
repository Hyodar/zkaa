pragma circom 2.1.6;

include "circomlib/poseidon.circom";

// Reference for double-checking hashing based on input-hash command
// Copy-pasteable in https://zkrepl.dev/

template FinalAllInputsHash() {
    // Inputs from the ZkLogin data
    signal input ephemeralPublicKey1; // First part of EPK
    signal input ephemeralPublicKey2; // Second part of EPK
    signal input addressSeed;
    signal input maxEpoch;
    signal input issuerBase64;
    signal input indexMod4;
    signal input headerBase64;
    signal input modulus;
    
    // Output will be the Poseidon hash
    signal output hash;
    
    // Create Poseidon component with 8 inputs
    component poseidon = Poseidon(8);
    
    // Connect all inputs to the Poseidon hash component
    poseidon.inputs[0] <== ephemeralPublicKey1;
    poseidon.inputs[1] <== ephemeralPublicKey2;
    poseidon.inputs[2] <== addressSeed;
    poseidon.inputs[3] <== maxEpoch;
    poseidon.inputs[4] <== issuerBase64;
    poseidon.inputs[5] <== indexMod4;
    poseidon.inputs[6] <== headerBase64;
    poseidon.inputs[7] <== modulus;
    
    // Output the hash
    hash <== poseidon.out;
    
    // Log the hash output for verification
    log("ZkLogin Poseidon Hash:", hash);
}

component main = FinalAllInputsHash();

/* INPUT = {
    "ephemeralPublicKey1": "",
    "ephemeralPublicKey2": "",
    "addressSeed": "",
    "maxEpoch": "",
    "issuerBase64": "",
    "indexMod4": "",
    "headerBase64": "",
    "modulus": ""
} */
