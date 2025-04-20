#!/bin/bash

SCRIPT_PATH=$(dirname "$0")

# Create the output directory if it doesn't exist
mkdir -p $SCRIPT_PATH/../crypto/circuits/out/zk_login_compatibility

# Generate the verifier
cargo run --package crypto generate-verifier --verifier-path $SCRIPT_PATH/../crypto/circuits/out/zk_login_compatibility/Verifier.sol --vk-path $SCRIPT_PATH/../crypto/circuits/out/zk_login_compatibility/vk.json
