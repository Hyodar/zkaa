#!/bin/bash

SCRIPT_PATH=$(dirname "$0")

# Create the output directory if it doesn't exist
mkdir -p $SCRIPT_PATH/../crypto/circuits/out/zk_login_compatibility

npx snarkjs powersoftau new bn128 16 $SCRIPT_PATH/../crypto/circuits/out/zk_login_compatibility/pot16_0000.ptau -v
npx snarkjs powersoftau contribute $SCRIPT_PATH/../crypto/circuits/out/zk_login_compatibility/pot16_0000.ptau $SCRIPT_PATH/../crypto/circuits/out/zk_login_compatibility/pot16_0001.ptau --name="First contribution" -v
npx snarkjs powersoftau prepare phase2 $SCRIPT_PATH/../crypto/circuits/out/zk_login_compatibility/pot16_0001.ptau $SCRIPT_PATH/../crypto/circuits/out/zk_login_compatibility/pot16_final.ptau -v

npx snarkjs groth16 setup $SCRIPT_PATH/../crypto/circuits/out/zk_login_compatibility/zk_login_compatibility.r1cs pot16_final.ptau $SCRIPT_PATH/../crypto/circuits/out/zk_login_compatibility/zk_login_compatibility_0000.zkey
npx snarkjs zkey contribute $SCRIPT_PATH/../crypto/circuits/out/zk_login_compatibility/zk_login_compatibility_0000.zkey $SCRIPT_PATH/../crypto/circuits/out/zk_login_compatibility/zk_login_compatibility_0001.zkey --name="1st Contributor Name" -v
npx snarkjs zkey export verificationkey $SCRIPT_PATH/../crypto/circuits/out/zk_login_compatibility/zk_login_compatibility_0001.zkey $SCRIPT_PATH/../crypto/circuits/out/zk_login_compatibility/verification_key.json

