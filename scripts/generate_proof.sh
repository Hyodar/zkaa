#!/bin/bash

SCRIPT_PATH=$(dirname "$0")

# Create the output directory if it doesn't exist
mkdir -p $SCRIPT_PATH/../crypto/circuits/out/zk_login_compatibility

# Generate the input
cargo run --package crypto prove \
    $SCRIPT_PATH/../crypto/circuits/out/zk_login_compatibility/input.json
    --wasm-path $SCRIPT_PATH/../crypto/circuits/out/zk_login_compatibility/zk_login_compatibility_js/zk_login_compatibility.wasm \
    --r1cs-path $SCRIPT_PATH/../crypto/circuits/out/zk_login_compatibility/zk_login_compatibility.r1cs \
    --save-pk-path $SCRIPT_PATH/../crypto/circuits/out/zk_login_compatibility/pk.bin \
    --save-vk-path $SCRIPT_PATH/../crypto/circuits/out/zk_login_compatibility/vk.json
