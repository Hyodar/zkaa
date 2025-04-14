use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};
use fastcrypto::rsa::{Base64UrlUnpadded, Encoding};
use fastcrypto_zkp::bn254::zk_login::ZkLoginInputs;
use num_bigint::BigUint;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::str::FromStr;

/// Represents the structure expected in the input zklogin.json file.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ZkLoginData {
    proof_points: serde_json::Value, // Keep as Value for direct serialization
    iss_base64_details: serde_json::Value, // Keep as Value for direct serialization
    header_base64: String,
    address_seed: String,
    extended_public_key: String,
    modulus: String, // Base64UrlUnpadded encoded
    max_epoch: u64,
}

/// Represents the structure needed for ZkLoginInputs::from_json (first argument).
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ZkLoginJsonInput<'a> {
    proof_points: &'a serde_json::Value,
    iss_base64_details: &'a serde_json::Value,
    header_base64: &'a str,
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
    let zk_login_json_input = ZkLoginJsonInput {
        proof_points: &zk_login_data.proof_points,
        iss_base64_details: &zk_login_data.iss_base64_details,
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

    // Calculate the input hash
    let inputs_hash = inputs
        .calculate_all_inputs_hash(
            &extended_public_key_bytes,
            &modulus_bytes,
            zk_login_data.max_epoch,
        )
        .map_err(|e| anyhow!("Failed to calculate all inputs hash: {}", e))?;

    // Print the result
    println!("{:?}", inputs_hash.to_string());

    Ok(())
}
