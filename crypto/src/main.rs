use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};
use fastcrypto::error::{FastCryptoError, FastCryptoResult};
use fastcrypto::rsa::{Base64UrlUnpadded, Encoding};
use fastcrypto_zkp::bn254::poseidon::poseidon_merkle_tree;
use fastcrypto_zkp::bn254::utils::split_to_two_frs;
use fastcrypto_zkp::bn254::zk_login::Bn254Fr;
use fastcrypto_zkp::bn254::zk_login::ZkLoginInputs;
use fastcrypto_zkp::bn254::FieldElement;
use itertools::Itertools;
use num_bigint::BigUint;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering::{Equal, Greater, Less};
use std::fs;
use std::path::PathBuf;
use std::str::FromStr;

const MAX_HEADER_LEN: usize = 248;
const PACK_WIDTH: u8 = 248;
const MAX_EXT_ISS_LEN: usize = 165;
const MAX_ISS_LEN_B64: usize = 4 * (1 + MAX_EXT_ISS_LEN / 3);
const RSA_MODULUS_BIT_LEN: u16 = 2048;
const BYTE_BIT_LEN: u16 = 8;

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
    modulus_fs: Vec<String>,
    // Fields added for simple hash calculation inputs
    packed_iss_b64: Vec<String>,
    packed_header_b64: Vec<String>,
    packed_modulus: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct InputHashOutput {
    params: InputHashOutputParams,
    hash: String,
    simple_hash: String,
}

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    InputHash {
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
    let json_content = fs::read_to_string(&zklogin_json_path)
        .with_context(|| format!("Failed to read file: {:?}", zklogin_json_path))?;
    let zk_login_data: ZkLoginData = serde_json::from_str(&json_content)
        .context("Failed to deserialize zklogin.json content")?;

    // Extended Public Key
    let extended_public_key_biguint = BigUint::from_str(&zk_login_data.extended_public_key)
        .map_err(|e| anyhow!("Failed to parse extendedPublicKey: {}", e))?;
    let extended_public_key_bytes = extended_public_key_biguint.to_bytes_be();
    let (eph_pub_key_0, eph_pub_key_1) = split_to_two_frs(&extended_public_key_bytes)
        .map_err(|e| anyhow!("Failed to split ephemeral public key: {}", e))?;

    // Address Seed
    let address_seed_biguint = BigUint::from_str(&zk_login_data.address_seed)
        .map_err(|e| anyhow!("Failed to parse address seed: {}", e))?;
    let address_seed_f = Bn254Fr::from(address_seed_biguint.clone());

    // Max Epoch
    let max_epoch_f: Bn254Fr = zk_login_data.max_epoch.into();

    // Issuer Base64
    let iss_base64_bytes =
        pad_string_bytes(&zk_login_data.iss_base64_details.value, MAX_ISS_LEN_B64);
    let iss_base64_biguints = iss_base64_bytes
        .iter()
        .map(|b| BigUint::from(*b))
        .collect_vec();
    let iss_base64_f = hash_to_field(
        &iss_base64_biguints.as_slice(),
        BYTE_BIT_LEN,
        MAX_ISS_LEN_B64 as u8,
    )
    .map_err(|e| anyhow!("Failed to hash issuer base64: {}", e))?;
    let packed_iss_b64 = convert_base_bytes(&iss_base64_bytes, PACK_WIDTH)?;

    // Index Mod 4
    let index_mod_4 = zk_login_data.iss_base64_details.index_mod_4;
    let index_mod_4_f: Bn254Fr = index_mod_4.into();

    // Header Base64
    let header_base64_bytes = pad_string_bytes(&zk_login_data.header_base64, MAX_HEADER_LEN);
    let header_base64_biguints = header_base64_bytes
        .iter()
        .map(|b| BigUint::from(*b))
        .collect_vec();
    let header_f = hash_to_field(
        &header_base64_biguints.as_slice(),
        BYTE_BIT_LEN,
        MAX_HEADER_LEN as u8,
    )
    .map_err(|e| anyhow!("Failed to hash header base64: {}", e))?;
    let packed_header_b64 = convert_base_bytes(&header_base64_bytes, PACK_WIDTH)?;

    // Modulus
    let modulus_bytes = decode_base64url(&zk_login_data.modulus)?;
    let modulus_biguint = BigUint::from_bytes_be(&modulus_bytes);
    let modulus_f = hash_to_field(&[modulus_biguint.clone()], RSA_MODULUS_BIT_LEN, PACK_WIDTH)
        .map_err(|e| anyhow!("Failed to hash modulus: {}", e))?;
    let modulus_fs = convert_base(&[modulus_biguint.clone()], RSA_MODULUS_BIT_LEN, 128)?;
    let packed_modulus = convert_base(&[modulus_biguint.clone()], RSA_MODULUS_BIT_LEN, PACK_WIDTH)?; // Assuming 128-bit chunks for packing

    // Fastcrypto ZkLoginInputs Hash
    let inputs = {
        let iss_base64_details_json = serde_json::to_value(&zk_login_data.iss_base64_details)
            .context("Failed to serialize iss_base64_details")?;
        let zk_login_json_input = ZkLoginJsonInput {
            proof_points: &zk_login_data.proof_points,
            iss_base64_details: &iss_base64_details_json,
            header_base64: &zk_login_data.header_base64,
        };
        let inputs_json_string = serde_json::to_string(&zk_login_json_input)
            .context("Failed to serialize partial JSON for ZkLoginInputs")?;
        ZkLoginInputs::from_json(&inputs_json_string, &zk_login_data.address_seed)
            .map_err(|e| anyhow!("Failed to create ZkLoginInputs from JSON: {}", e))?
    };

    let inputs_hash = inputs
        .calculate_all_inputs_hash(
            &extended_public_key_bytes,
            &modulus_bytes,
            zk_login_data.max_epoch,
        )
        .map_err(|e| anyhow!("Failed to calculate all inputs hash: {}", e))?;

    // Simple Poseidon Hash (using pre-computed values)
    let inputs_hash_simple = calculate_simple_poseidon_hash(
        eph_pub_key_0,
        eph_pub_key_1,
        address_seed_f,
        max_epoch_f,
        &packed_iss_b64,
        index_mod_4_f,
        &packed_header_b64,
        &modulus_fs,
    )
    .map_err(|e| anyhow!("Failed to calculate simple poseidon hash: {}", e))?;

    let components = InputHashOutput {
        params: InputHashOutputParams {
            ephemeral_public_key_1: fr_to_string(&eph_pub_key_0),
            ephemeral_public_key_2: fr_to_string(&eph_pub_key_1),
            address_seed: zk_login_data.address_seed.clone(),
            max_epoch: fr_to_string(&max_epoch_f),
            issuer_base64: format!("{}{}", zk_login_data.iss_base64_details.value.clone(), "\x00".repeat(MAX_ISS_LEN_B64 - zk_login_data.iss_base64_details.value.len())),
            issuer_base64_bytes: iss_base64_bytes, // Keep original bytes for output if needed
            issuer_base64_f: fr_to_string(&iss_base64_f),
            index_mod_4: fr_to_string(&index_mod_4_f),
            header_base64: format!("{}{}", zk_login_data.header_base64.clone(), "\x00".repeat(MAX_HEADER_LEN - zk_login_data.header_base64.len())),
            header_base64_bytes: header_base64_bytes, // Keep original bytes for output if needed
            header_base64_f: fr_to_string(&header_f),
            modulus: fr_to_string(&modulus_f),
            modulus_fs: modulus_fs.iter().map(|b| fr_to_string(b)).collect(),
            packed_iss_b64: packed_iss_b64.iter().map(|f| fr_to_string(f)).collect(),
            packed_header_b64: packed_header_b64.iter().map(|f| fr_to_string(f)).collect(),
            packed_modulus: packed_modulus.iter().map(|f| fr_to_string(f)).collect(),
        },
        simple_hash: inputs_hash_simple.to_string(),
        hash: inputs_hash.to_string(),
    };

    let json_output =
        serde_json::to_string(&components).context("Failed to serialize output to JSON")?;
    println!("{}", json_output);

    Ok(())
}

/// Stringifies a Bn254Fr field element.
fn fr_to_string(fr: &Bn254Fr) -> String {
    let mut string = fr.to_string();
    if string == "" {
        string = "0".to_string();
    }
    string
}

/// Decodes a Base64UrlUnpadded string into bytes.
fn decode_base64url(encoded: &str) -> Result<Vec<u8>> {
    Base64UrlUnpadded::decode_vec(encoded)
        .map_err(|e| anyhow!("Failed to decode Base64URL string '{}': {}", encoded, e))
}

/// Pads a string with null bytes to the right to reach a specific length.
fn pad_string_bytes(s: &str, len: usize) -> Vec<u8> {
    let mut bytes = s.as_bytes().to_vec();
    bytes.resize(len, 0);
    bytes
}

/// Converts a byte slice into packed field elements.
fn convert_base_bytes(bytes: &[u8], pack_width: u8) -> FastCryptoResult<Vec<Bn254Fr>> {
    let biguints = bytes.iter().map(|b| BigUint::from(*b)).collect_vec();
    convert_base(&biguints, BYTE_BIT_LEN, pack_width)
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

    /// Updates the cumulative hash with a new field element value
    /// Equivalent to the `update` function in ZkLoginHashing
    pub fn update(&mut self, value_fr: Bn254Fr) -> FastCryptoResult<()> {
        // Update digest using Poseidon hash (equivalent to _poseidonT3)
        self.digest = poseidon_zk_login(&[self.digest, value_fr])?;
        Ok(())
    }

    /// Updates the cumulative hash with multiple field element values
    pub fn update_multiple(&mut self, values: &[Bn254Fr]) -> FastCryptoResult<()> {
        for value in values {
            self.update(*value)?; // Pass Bn254Fr directly
        }
        Ok(())
    }

    /// Finalizes the hash and returns the result
    pub fn finalize(&self) -> Bn254Fr {
        self.digest
    }
}

/// Calculates the simple Poseidon hash using pre-computed field elements and packed values.
/// This matches the _simplePoseidonHash function in ZkLoginProof
pub fn calculate_simple_poseidon_hash(
    ephemeral_pubkey_0: Bn254Fr,
    ephemeral_pubkey_1: Bn254Fr,
    address_seed: Bn254Fr,
    exp_block: Bn254Fr,
    packed_iss_b64: &[Bn254Fr],
    iss_index_in_payload_mod4: Bn254Fr,
    packed_header_b64: &[Bn254Fr],
    packed_modulus: &[Bn254Fr],
) -> FastCryptoResult<Bn254Fr> {
    let mut hasher = SimpleHasher::new();

    hasher.update(ephemeral_pubkey_0)?;
    hasher.update(ephemeral_pubkey_1)?;
    hasher.update(address_seed)?;
    hasher.update(exp_block)?;
    hasher.update_multiple(packed_iss_b64)?;
    hasher.update(iss_index_in_payload_mod4)?;
    hasher.update_multiple(packed_header_b64)?;
    hasher.update_multiple(packed_modulus)?;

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
