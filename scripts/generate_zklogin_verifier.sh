#!/bin/bash

SCRIPT_PATH=$(dirname "$0")

# Create the output directory if it doesn't exist
mkdir -p $SCRIPT_PATH/../crypto/circuits/out/zk_login

# Download the verification key
wget https://raw.githubusercontent.com/sui-foundation/zklogin-ceremony-contributions/refs/heads/main/zkLogin-test.zkey -O $SCRIPT_PATH/../crypto/circuits/out/zk_login/zkLogin-test.zkey

# Generate the verifier
npx snarkjs zkey export solidityverifier $SCRIPT_PATH/../crypto/circuits/out/zk_login/zkLogin-test.zkey $SCRIPT_PATH/../crypto/circuits/out/zk_login/Verifier.sol
