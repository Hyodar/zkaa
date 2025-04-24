#!/bin/bash

SCRIPT_PATH=$(dirname "$0")

# Create the output directory if it doesn't exist
mkdir -p $SCRIPT_PATH/../crypto/circuits/out/zk_login

# Find the latest zkey file (with the highest number)
LATEST_ZKEY=$(ls -v $SCRIPT_PATH/../crypto/circuits/out/zk_login_compatibility/zk_login_compatibility_*.zkey | tail -n 1)

# Generate the verifier using the latest zkey
npx snarkjs zkey export solidityverifier $LATEST_ZKEY $SCRIPT_PATH/../crypto/circuits/out/zk_login_compatibility/Verifier.sol
