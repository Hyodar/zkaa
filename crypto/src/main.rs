use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};
use fastcrypto::error::{FastCryptoError, FastCryptoResult};
use fastcrypto::rsa::{Base64UrlUnpadded, Encoding};
use fastcrypto_zkp::bn254::poseidon::poseidon_merkle_tree;
use fastcrypto_zkp::bn254::utils::split_to_two_frs;
use fastcrypto_zkp::bn254::zk_login::Bn254Fr;
use fastcrypto_zkp::bn254::zk_login::{hash_ascii_str_to_field, ZkLoginInputs};
use fastcrypto_zkp::bn254::FieldElement;
use fastcrypto_zkp::zk_login_utils::Bn254FrElement;
use itertools::Itertools;
use num_bigint::BigUint;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering::{Equal, Greater, Less};
use std::fs;
use std::path::PathBuf;
use std::str::FromStr;

// Constants from the fastcrypto library
const MAX_HEADER_LEN: u8 = 248;
const PACK_WIDTH: u8 = 248;
const MAX_EXT_ISS_LEN: u8 = 165;
const MAX_ISS_LEN_B64: u8 = 4 * (1 + MAX_EXT_ISS_LEN / 3);

/// Represents the structure expected in the input zklogin.json file.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ZkLoginData {
    proof_points: serde_json::Value, // Keep as Value for direct serialization
    iss_base64_details: IssBase64Details,
    header_base64: String,
    address_seed: String,
    extended_public_key: String,
    modulus: String, // Base64UrlUnpadded encoded
    max_epoch: u64,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct IssBase64Details {
    value: String,
    index_mod_4: u8,
}

/// Represents the structure needed for ZkLoginInputs::from_json (first argument).
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ZkLoginJsonInput<'a> {
    proof_points: &'a serde_json::Value,
    iss_base64_details: &'a serde_json::Value,
    header_base64: &'a str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct InputHashOutputParams {
    ephemeral_public_key_1: String,
    ephemeral_public_key_2: String,
    address_seed: String,
    max_epoch: String,
    issuer_base64: String,
    issuer_base64_f: String,
    issuer_base64_bytes: Vec<u8>,
    index_mod_4: String,
    header_base64: String,
    header_base64_f: String,
    header_base64_bytes: Vec<u8>,
    modulus: String,
    modulus_be: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct InputHashOutput {
    params: InputHashOutputParams,
    hash: String,
    simple_hash: String,
}

/// CLI arguments
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Calculate the input hash for ZkLogin
    InputHash {
        /// Path to the zklogin.json file
        zklogin_json_path: PathBuf,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::InputHash { zklogin_json_path } => calculate_input_hash(zklogin_json_path),
    }
}

fn calculate_input_hash(zklogin_json_path: PathBuf) -> Result<()> {
    // Read the JSON file
    let json_content = fs::read_to_string(&zklogin_json_path)
        .with_context(|| format!("Failed to read file: {:?}", zklogin_json_path))?;

    // Deserialize the full JSON data
    let zk_login_data: ZkLoginData = serde_json::from_str(&json_content)
        .context("Failed to deserialize zklogin.json content")?;

    // Prepare the JSON input string for ZkLoginInputs::from_json
    let iss_base64_details_json = serde_json::to_value(&zk_login_data.iss_base64_details)
        .context("Failed to serialize iss_base64_details")?;

    let zk_login_json_input = ZkLoginJsonInput {
        proof_points: &zk_login_data.proof_points,
        iss_base64_details: &iss_base64_details_json,
        header_base64: &zk_login_data.header_base64,
    };
    let inputs_json_string = serde_json::to_string(&zk_login_json_input)
        .context("Failed to serialize partial JSON for ZkLoginInputs")?;

    // Create ZkLoginInputs instance
    let inputs = ZkLoginInputs::from_json(&inputs_json_string, &zk_login_data.address_seed)
        .map_err(|e| anyhow!("Failed to create ZkLoginInputs from JSON: {}", e))?;

    // Decode extendedPublicKey
    let extended_public_key_bytes = BigUint::from_str(&zk_login_data.extended_public_key)
        .map_err(|e| anyhow!("Failed to parse extendedPublicKey: {}", e))?
        .to_bytes_be();

    // Decode modulus
    let modulus_bytes = Base64UrlUnpadded::decode_vec(&zk_login_data.modulus)
        .map_err(|e| anyhow!("Failed to decode Base64URL modulus: {}", e))?;

    let (first, second) = split_to_two_frs(&extended_public_key_bytes)
        .map_err(|e| anyhow!("Failed to split ephemeral public key: {}", e))?;

    let max_epoch_f = Bn254FrElement::from_str(&zk_login_data.max_epoch.to_string())
        .map_err(|e| anyhow!("Failed to convert max_epoch to field element: {}", e))?;

    // Decode issuer base64 and pad to MAX_ISS_LEN_B64
    // Use the ASCII bytes directly without decoding
    let mut iss_base64_bytes = zk_login_data.iss_base64_details.value.as_bytes().to_vec();
    iss_base64_bytes.resize(MAX_ISS_LEN_B64 as usize, 0);

    let iss_base64_f =
        hash_ascii_str_to_field(&zk_login_data.iss_base64_details.value, MAX_ISS_LEN_B64)
            .map_err(|e| anyhow!("Failed to hash issuer base64: {}", e))?;

    let index_mod_4_f =
        Bn254FrElement::from_str(&zk_login_data.iss_base64_details.index_mod_4.to_string())
            .map_err(|e| anyhow!("Failed to convert index_mod_4 to field element: {}", e))?;

    // Decode header base64 and pad to MAX_HEADER_LEN
    let mut header_base64_bytes = zk_login_data.header_base64.as_bytes().to_vec();
    header_base64_bytes.resize(MAX_HEADER_LEN as usize, 0);

    let header_f = hash_ascii_str_to_field(&zk_login_data.header_base64, MAX_HEADER_LEN)
        .map_err(|e| anyhow!("Failed to hash header base64: {}", e))?;

    // Convert modulus_bytes to array of BigUints with 128 bits each
    let modulus_bigints = modulus_bytes
        .chunks(16)
        .map(|chunk| BigUint::from_bytes_be(chunk).to_string())
        .collect_vec();

    let modulus_f = hash_to_field(&[BigUint::from_bytes_be(&modulus_bytes)], 2048, PACK_WIDTH)
        .map_err(|e| anyhow!("Failed to hash modulus: {}", e))?;

    let inputs_hash = inputs
        .calculate_all_inputs_hash(
            &extended_public_key_bytes,
            &modulus_bytes,
            zk_login_data.max_epoch,
        )
        .map_err(|e| anyhow!("Failed to calculate all inputs hash: {}", e))?;

    let inputs_hash_simple = calculate_simple_poseidon_hash(
        &[BigUint::from(first), BigUint::from(second)],
        &BigUint::from_str(&zk_login_data.address_seed).unwrap(),
        zk_login_data.max_epoch,
        &iss_base64_bytes,
        zk_login_data.iss_base64_details.index_mod_4,
        &header_base64_bytes,
        modulus_bytes
            .chunks(16)
            .map(|chunk| BigUint::from_bytes_be(chunk))
            .collect_vec()
            .as_slice(),
    )
    .map_err(|e| anyhow!("Failed to calculate simple poseidon hash: {}", e))?;

    // Create a structured output
    let components = InputHashOutput {
        params: InputHashOutputParams {
            ephemeral_public_key_1: first.to_string(),
            ephemeral_public_key_2: second.to_string(),
            address_seed: zk_login_data.address_seed.clone(),
            max_epoch: max_epoch_f.to_string(),
            issuer_base64: zk_login_data.iss_base64_details.value.clone(),
            issuer_base64_bytes: iss_base64_bytes,
            issuer_base64_f: iss_base64_f.to_string(),
            index_mod_4: index_mod_4_f.to_string(),
            header_base64: zk_login_data.header_base64.clone(),
            header_base64_bytes: header_base64_bytes,
            header_base64_f: header_f.to_string(),
            modulus: modulus_f.to_string(),
            modulus_be: modulus_bigints,
        },
        simple_hash: inputs_hash_simple.to_string(),
        hash: inputs_hash.to_string(),
    };

    // Print the result as beautified JSON
    let json_output =
        serde_json::to_string_pretty(&components).context("Failed to serialize output to JSON")?;
    println!("{}", json_output);

    Ok(())
}

/// Implements the simple Poseidon hash as defined in the ZkLogin system
/// This matches the Solidity implementation in ZkLoginHashing.update and _poseidonT3
pub struct SimpleHasher {
    digest: Bn254Fr,
}

impl SimpleHasher {
    /// Creates a new SimpleHasher with an initial digest of 0
    pub fn new() -> Self {
        Self {
            digest: Bn254Fr::from(0u64),
        }
    }

    /// Updates the cumulative hash with a new value
    /// Equivalent to the `update` function in ZkLoginHashing
    pub fn update(&mut self, value: &BigUint) -> FastCryptoResult<()> {
        // Ensure value is within BN254 field bounds
        let bn254_modulus = BigUint::parse_bytes(
            b"21888242871839275222246405745257275088548364400416034343698204186575808495617",
            10,
        )
        .unwrap();
        if value >= &bn254_modulus {
            return Err(FastCryptoError::InvalidInput);
        }

        // Convert BigUint to Bn254Fr
        let value_fr = Bn254Fr::from(value.clone());

        // Update digest using Poseidon hash (equivalent to _poseidonT3)
        self.digest = poseidon_zk_login(&[self.digest, value_fr])?;

        Ok(())
    }

    /// Updates the cumulative hash with multiple values
    pub fn update_multiple(&mut self, values: &[BigUint]) -> FastCryptoResult<()> {
        for value in values {
            self.update(value)?;
        }
        Ok(())
    }

    /// Finalizes the hash and returns the result
    pub fn finalize(&self) -> Bn254Fr {
        self.digest
    }

    pub fn current_hash(&self) -> Bn254Fr {
        self.digest
    }
}

/// Calculates the simple Poseidon hash as implemented in ZkLogin.sol
/// This matches the _simplePoseidonHash function in ZkLoginProof
pub fn calculate_simple_poseidon_hash(
    ephemeral_pubkey: &[BigUint; 2],
    address_seed: &BigUint,
    exp_block: u64,
    iss_b64: &[u8],
    iss_index_in_payload_mod4: u8,
    header_b64: &[u8],
    modulus: &[BigUint],
) -> FastCryptoResult<Bn254Fr> {
    let mut hasher = SimpleHasher::new();

    // Update with ephemeral public key components
    hasher.update(&ephemeral_pubkey[0])?;
    hasher.update(&ephemeral_pubkey[1])?;

    // Update with address seed
    hasher.update(address_seed)?;

    // Update with expiration block
    hasher.update(&BigUint::from(exp_block))?;

    // Update with packed issuer base64
    let packed_iss = convert_base(
        iss_b64
            .into_iter()
            .map(|b| BigUint::from(*b))
            .collect_vec()
            .as_slice(),
        8,
        PACK_WIDTH,
    )?;
    for value in packed_iss {
        hasher.update(&BigUint::from(value))?;
    }

    // Update with issuer index mod 4
    hasher.update(&BigUint::from(iss_index_in_payload_mod4))?;

    // Update with packed header base64
    let packed_header = convert_base(
        header_b64
            .into_iter()
            .map(|b| BigUint::from(*b))
            .collect_vec()
            .as_slice(),
        8,
        PACK_WIDTH,
    )?;
    for value in packed_header {
        hasher.update(&BigUint::from(value))?;
    }

    // Update with modulus values
    hasher.update_multiple(modulus)?;

    // Return the final hash
    Ok(hasher.finalize())
}

// From https://github.com/MystenLabs/fastcrypto/blob/0acf0ff1a163c60e0dec1e16e4fbad4a4cf853bd/fastcrypto-zkp/src/bn254/zk_login.rs
fn poseidon_zk_login(inputs: &[Bn254Fr]) -> FastCryptoResult<Bn254Fr> {
    if inputs.is_empty() || inputs.len() > 32 {
        return Err(FastCryptoError::InputLengthWrong(inputs.len()));
    }
    poseidon_merkle_tree(&inputs.iter().map(|x| FieldElement::from(*x)).collect_vec())
        .map(|x| x.into())
}

// From https://github.com/MystenLabs/fastcrypto/blob/0acf0ff1a163c60e0dec1e16e4fbad4a4cf853bd/fastcrypto-zkp/src/bn254/zk_login.rs
fn hash_to_field(
    input: &[BigUint],
    in_width: u16,
    pack_width: u8,
) -> Result<Bn254Fr, FastCryptoError> {
    let packed = convert_base(input, in_width, pack_width)?;
    poseidon_zk_login(&packed)
}

// From https://github.com/MystenLabs/fastcrypto/blob/0acf0ff1a163c60e0dec1e16e4fbad4a4cf853bd/fastcrypto-zkp/src/bn254/zk_login.rs
fn convert_base(
    in_arr: &[BigUint],
    in_width: u16,
    out_width: u8,
) -> Result<Vec<Bn254Fr>, FastCryptoError> {
    if out_width == 0 {
        return Err(FastCryptoError::InvalidInput);
    }
    let bits = big_int_array_to_bits(in_arr, in_width as usize)?;
    let mut packed: Vec<Bn254Fr> = bits
        .rchunks(out_width as usize)
        .map(|chunk| Bn254Fr::from(BigUint::from_radix_be(chunk, 2).unwrap()))
        .collect();
    packed.reverse();
    match packed.len() != (in_arr.len() * in_width as usize).div_ceil(out_width as usize) {
        true => Err(FastCryptoError::InvalidInput),
        false => Ok(packed),
    }
}

// From https://github.com/MystenLabs/fastcrypto/blob/0acf0ff1a163c60e0dec1e16e4fbad4a4cf853bd/fastcrypto-zkp/src/bn254/zk_login.rs
fn big_int_array_to_bits(integers: &[BigUint], intended_size: usize) -> FastCryptoResult<Vec<u8>> {
    integers
        .iter()
        .map(|integer| {
            let bits = integer.to_radix_be(2);
            match bits.len().cmp(&intended_size) {
                Less => {
                    let extra_bits = intended_size - bits.len();
                    let mut padded = vec![0; extra_bits];
                    padded.extend(bits);
                    Ok(padded)
                }
                Equal => Ok(bits),
                Greater => Err(FastCryptoError::InvalidInput),
            }
        })
        .flatten_ok()
        .collect()
}
