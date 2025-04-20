#!/bin/bash

SCRIPT_PATH=$(dirname "$0")

# Create the output directory if it doesn't exist
mkdir -p $SCRIPT_PATH/../crypto/circuits/out/zk_login_compatibility

# Generate the input
cargo run --package crypto input-hash $SCRIPT_PATH/../crypto/data/sample.json > $SCRIPT_PATH/../crypto/circuits/out/zk_login_compatibility/input.json
