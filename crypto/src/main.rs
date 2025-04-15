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
    index_mod_4: String,
    header_base64: String,
    modulus: String,
    modulus_be: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct InputHashOutput {
    params: InputHashOutputParams,
    hash: String,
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

    let iss_base64_f =
        hash_ascii_str_to_field(&zk_login_data.iss_base64_details.value, MAX_ISS_LEN_B64)
            .map_err(|e| anyhow!("Failed to hash issuer base64: {}", e))?;

    let index_mod_4_f =
        Bn254FrElement::from_str(&zk_login_data.iss_base64_details.index_mod_4.to_string())
            .map_err(|e| anyhow!("Failed to convert index_mod_4 to field element: {}", e))?;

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

    // Create a structured output
    let components = InputHashOutput {
        params: InputHashOutputParams {
            ephemeral_public_key_1: first.to_string(),
            ephemeral_public_key_2: second.to_string(),
            address_seed: zk_login_data.address_seed.clone(),
            max_epoch: max_epoch_f.to_string(),
            issuer_base64: iss_base64_f.to_string(),
            index_mod_4: index_mod_4_f.to_string(),
            header_base64: header_f.to_string(),
            modulus: modulus_f.to_string(),
            modulus_be: modulus_bigints,
        },
        hash: inputs_hash.to_string(),
    };

    // Print the result as beautified JSON
    let json_output =
        serde_json::to_string_pretty(&components).context("Failed to serialize output to JSON")?;
    println!("{}", json_output);

    Ok(())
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
