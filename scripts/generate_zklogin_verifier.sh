#!/bin/bash

SCRIPT_PATH=$(dirname "$0")

# Create the output directory if it doesn't exist
mkdir -p $SCRIPT_PATH/../crypto/circuits/out/zk_login

# Download the verification key
wget https://raw.githubusercontent.com/sui-foundation/zklogin-ceremony-contributions/refs/heads/main/zkLogin-test.vkey -O $SCRIPT_PATH/../crypto/circuits/out/zk_login/vk.json

# Generate the verifier
cargo run --package crypto generate-verifier --verifier-path $SCRIPT_PATH/../crypto/circuits/out/zk_login/Verifier.sol --vk-path $SCRIPT_PATH/../crypto/circuits/out/zk_login/vk.json
