#!/bin/bash

SCRIPT_PATH=$(dirname "$0")

# Create the output directory if it doesn't exist
mkdir -p $SCRIPT_PATH/../crypto/circuits/out/zk_login_compatibility

# Compile the circuit
circom $SCRIPT_PATH/../crypto/circuits/zk_login_compatibility.circom --r1cs --wasm --sym -o $SCRIPT_PATH/../crypto/circuits/out/zk_login_compatibility -l $SCRIPT_PATH/../node_modules/circomlib
