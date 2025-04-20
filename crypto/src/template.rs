use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use serde_json;
use std::fs;
use std::path::Path;

#[derive(Debug, Deserialize, Serialize)]
struct G1Point {
    #[serde(rename = "0")]
    x: String,
    #[serde(rename = "1")]
    y: String,
    #[serde(rename = "2", default)]
    z: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
struct G2Point {
    #[serde(rename = "0")]
    x: [String; 2],
    #[serde(rename = "1")]
    y: [String; 2],
    #[serde(rename = "2", default)]
    z: Option<[String; 2]>,
}

#[derive(Debug, Deserialize, Serialize)]
struct VerificationKey {
    #[serde(rename = "vk_alpha_1")]
    alpha: G1Point,
    #[serde(rename = "vk_beta_2")]
    beta: G2Point,
    #[serde(rename = "vk_gamma_2")]
    gamma: G2Point,
    #[serde(rename = "vk_delta_2")]
    delta: G2Point,
    #[serde(rename = "IC")]
    ic: Vec<G1Point>,
    #[serde(rename = "nPublic")]
    n_public: u64,
}

/// Generates a Solidity verifier contract from a verification key JSON file
pub fn generate_solidity_verifier(vk_path: &Path) -> Result<String> {
    // Read the verification key JSON file
    let vk_content = fs::read_to_string(vk_path)
        .map_err(|e| anyhow!("Failed to read verification key file: {}", e))?;
    
    let vk: VerificationKey = serde_json::from_str(&vk_content)
        .map_err(|e| anyhow!("Failed to parse verification key JSON: {}", e))?;
    
    // Create the Solidity template with the verification key values
    let mut template = String::from(
r#"// SPDX-License-Identifier: GPL-3.0
/*
    Copyright 2021 0KIMS association.

    This file is generated with [snarkJS](https://github.com/iden3/snarkjs).

    snarkJS is a free software: you can redistribute it and/or modify it
    under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    snarkJS is distributed in the hope that it will be useful, but WITHOUT
    ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
    or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public
    License for more details.

    You should have received a copy of the GNU General Public License
    along with snarkJS. If not, see <https://www.gnu.org/licenses/>.
*/

pragma solidity >=0.7.0 <0.9.0;

contract Groth16Verifier {
    // Scalar field size
    uint256 constant r    = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    // Base field size
    uint256 constant q   = 21888242871839275222246405745257275088696311157297823662689037894645226208583;

    // Verification Key data
"#);

    // Add verification key constants
    template.push_str(&format!("    uint256 constant alphax  = {};\n", vk.alpha.x));
    template.push_str(&format!("    uint256 constant alphay  = {};\n", vk.alpha.y));
    template.push_str(&format!("    uint256 constant betax1  = {};\n", vk.beta.x[1]));
    template.push_str(&format!("    uint256 constant betax2  = {};\n", vk.beta.x[0]));
    template.push_str(&format!("    uint256 constant betay1  = {};\n", vk.beta.y[1]));
    template.push_str(&format!("    uint256 constant betay2  = {};\n", vk.beta.y[0]));
    template.push_str(&format!("    uint256 constant gammax1 = {};\n", vk.gamma.x[1]));
    template.push_str(&format!("    uint256 constant gammax2 = {};\n", vk.gamma.x[0]));
    template.push_str(&format!("    uint256 constant gammay1 = {};\n", vk.gamma.y[1]));
    template.push_str(&format!("    uint256 constant gammay2 = {};\n", vk.gamma.y[0]));
    template.push_str(&format!("    uint256 constant deltax1 = {};\n", vk.delta.x[1]));
    template.push_str(&format!("    uint256 constant deltax2 = {};\n", vk.delta.x[0]));
    template.push_str(&format!("    uint256 constant deltay1 = {};\n", vk.delta.y[1]));
    template.push_str(&format!("    uint256 constant deltay2 = {};\n", vk.delta.y[0]));
    template.push_str("\n");

    // Add IC constants
    for (i, ic_point) in vk.ic.iter().enumerate() {
        template.push_str(&format!("    uint256 constant IC{}x = {};\n", i, ic_point.x));
        template.push_str(&format!("    uint256 constant IC{}y = {};\n", i, ic_point.y));
    }
    template.push_str("\n");

    // Add memory data
    template.push_str(r#"    // Memory data
    uint16 constant pVk = 0;
    uint16 constant pPairing = 128;

    uint16 constant pLastMem = 896;

"#);

    // Add verifyProof function
    template.push_str(&format!(r#"    function verifyProof(uint[2] calldata _pA, uint[2][2] calldata _pB, uint[2] calldata _pC, uint[{}] calldata _pubSignals) public view returns (bool) {{
        assembly {{
            function checkField(v) {{
                if iszero(lt(v, r)) {{
                    mstore(0, 0)
                    return(0, 0x20)
                }}
            }}
            
            // G1 function to multiply a G1 value(x,y) to value in an address
            function g1_mulAccC(pR, x, y, s) {{
                let success
                let mIn := mload(0x40)
                mstore(mIn, x)
                mstore(add(mIn, 32), y)
                mstore(add(mIn, 64), s)

                success := staticcall(sub(gas(), 2000), 7, mIn, 96, mIn, 64)

                if iszero(success) {{
                    mstore(0, 0)
                    return(0, 0x20)
                }}

                mstore(add(mIn, 64), mload(pR))
                mstore(add(mIn, 96), mload(add(pR, 32)))

                success := staticcall(sub(gas(), 2000), 6, mIn, 128, pR, 64)

                if iszero(success) {{
                    mstore(0, 0)
                    return(0, 0x20)
                }}
            }}

            function checkPairing(pA, pB, pC, pubSignals, pMem) -> isOk {{
                let _pPairing := add(pMem, pPairing)
                let _pVk := add(pMem, pVk)

                mstore(_pVk, IC0x)
                mstore(add(_pVk, 32), IC0y)

                // Compute the linear combination vk_x
"#, vk.n_public));

    // Add the linear combination computation
    for i in 1..=vk.n_public as usize {
        template.push_str(&format!("                g1_mulAccC(_pVk, IC{}x, IC{}y, calldataload(add(pubSignals, {})))\n", 
            i, i, (i-1)*32));
    }

    // Add the rest of the function
    template.push_str(r#"
                // -A
                mstore(_pPairing, calldataload(pA))
                mstore(add(_pPairing, 32), mod(sub(q, calldataload(add(pA, 32))), q))

                // B
                mstore(add(_pPairing, 64), calldataload(pB))
                mstore(add(_pPairing, 96), calldataload(add(pB, 32)))
                mstore(add(_pPairing, 128), calldataload(add(pB, 64)))
                mstore(add(_pPairing, 160), calldataload(add(pB, 96)))

                // alpha1
                mstore(add(_pPairing, 192), alphax)
                mstore(add(_pPairing, 224), alphay)

                // beta2
                mstore(add(_pPairing, 256), betax1)
                mstore(add(_pPairing, 288), betax2)
                mstore(add(_pPairing, 320), betay1)
                mstore(add(_pPairing, 352), betay2)

                // vk_x
                mstore(add(_pPairing, 384), mload(add(pMem, pVk)))
                mstore(add(_pPairing, 416), mload(add(pMem, add(pVk, 32))))


                // gamma2
                mstore(add(_pPairing, 448), gammax1)
                mstore(add(_pPairing, 480), gammax2)
                mstore(add(_pPairing, 512), gammay1)
                mstore(add(_pPairing, 544), gammay2)

                // C
                mstore(add(_pPairing, 576), calldataload(pC))
                mstore(add(_pPairing, 608), calldataload(add(pC, 32)))

                // delta2
                mstore(add(_pPairing, 640), deltax1)
                mstore(add(_pPairing, 672), deltax2)
                mstore(add(_pPairing, 704), deltay1)
                mstore(add(_pPairing, 736), deltay2)


                let success := staticcall(sub(gas(), 2000), 8, _pPairing, 768, _pPairing, 0x20)

                isOk := and(success, mload(_pPairing))
            }

            let pMem := mload(0x40)
            mstore(0x40, add(pMem, pLastMem))

            // Validate that all evaluations ∈ F
"#);

    // Add field validation for each public input
    for i in 0..vk.n_public as usize {
        template.push_str(&format!("            checkField(calldataload(add(_pubSignals, {})))\n", i*32));
    }

    // Complete the function
    template.push_str(r#"
            // Validate all evaluations
            let isValid := checkPairing(_pA, _pB, _pC, _pubSignals, pMem)

            mstore(0, isValid)
             return(0, 0x20)
         }
     }
 }
"#);

    Ok(template)
}

/// Generates a Solidity verifier contract and writes it to a file
pub async fn generate_verifier(vk_path: std::path::PathBuf, verifier_path: std::path::PathBuf) -> Result<()> {
    use tokio::fs as tokio_fs;
    use tokio::io::AsyncWriteExt;

    // Generate the Solidity verifier code
    let verifier_code = generate_solidity_verifier(&vk_path)?;
    
    // Write the verifier code to the output file
    let mut file = tokio_fs::File::create(&verifier_path).await
        .map_err(|e| anyhow!("Failed to create verifier file: {}", e))?;
    
    file.write_all(verifier_code.as_bytes()).await
        .map_err(|e| anyhow!("Failed to write verifier code to file: {}", e))?;
    
    println!("Solidity verifier generated successfully at: {}", verifier_path.display());
    
    Ok(())
}
