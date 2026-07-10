//! # zircon-sdk-wasm (WASM SDK wrapper)
//!
//! Exposes WebAssembly bindings for the Zircon SDK, allowing browser wallets
//! and web applications to construct shielded notes and format ZK circuit inputs locally.

use wasm_bindgen::prelude::*;
use serde::{Serialize, Deserialize};
use zircon_crypto::{Note, NoteAsset};

#[derive(Serialize, Deserialize, Debug)]
pub struct NotePayload {
    pub secret: String,       // "0x..." hex, 32 bytes
    pub amount: u64,
    pub owner: String,        // "0x..." hex, 32 bytes
    pub randomness: String,   // "0x..." hex, 32 bytes
    pub asset_type: String,   // "native" | "issued"
    /// Only required when asset_type == "issued": issuer pubkey as "0x..." hex (32 bytes)
    pub issuer: Option<String>,
    /// Only required when asset_type == "issued": 4-byte asset code as "0x..." hex (8 chars)
    pub asset_code: Option<String>,
    pub leaf_index: u64,
}

fn hex_to_32(hex: &str) -> Result<[u8; 32], JsValue> {
    let s = hex.strip_prefix("0x").unwrap_or(hex);
    if s.len() != 64 {
        return Err(JsValue::from_str("Hex string must be exactly 64 characters long"));
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let byte_str = &s[i*2..i*2+2];
        out[i] = u8::from_str_radix(byte_str, 16)
            .map_err(|_| JsValue::from_str("Invalid hex character"))?;
    }
    Ok(out)
}

fn to_hex(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn payload_to_note(p: &NotePayload) -> Result<Note, JsValue> {
    let secret = hex_to_32(&p.secret)?;
    let owner = hex_to_32(&p.owner)?;
    let randomness = hex_to_32(&p.randomness)?;
    let asset = match p.asset_type.as_str() {
        "native" => NoteAsset::Native,
        "issued" => {
            let issuer_hex = p.issuer.as_deref()
                .ok_or_else(|| JsValue::from_str("issued asset requires 'issuer' field"))?;
            let issuer = hex_to_32(issuer_hex)?;

            let code_hex = p.asset_code.as_deref()
                .ok_or_else(|| JsValue::from_str("issued asset requires 'asset_code' field"))?;
            let code_str = code_hex.strip_prefix("0x").unwrap_or(code_hex);
            if code_str.len() != 8 {
                return Err(JsValue::from_str("asset_code must be exactly 8 hex chars (4 bytes)"));
            }
            let mut code = [0u8; 4];
            for i in 0..4 {
                code[i] = u8::from_str_radix(&code_str[i*2..i*2+2], 16)
                    .map_err(|_| JsValue::from_str("Invalid hex in asset_code"))?;
            }
            NoteAsset::Issued(issuer, code)
        }
        other => return Err(JsValue::from_str(&format!("Unsupported asset type: {}", other))),
    };

    Ok(Note {
        secret,
        amount: p.amount,
        owner,
        randomness,
        asset,
        leaf_index: p.leaf_index,
    })
}

fn note_to_payload(note: &Note) -> NotePayload {
    let (asset_type, issuer, asset_code) = match note.asset {
        NoteAsset::Native => (String::from("native"), None, None),
        NoteAsset::Issued(issuer, code) => (
            String::from("issued"),
            Some(format!("0x{}", to_hex(&issuer))),
            Some(format!("0x{}", code.iter().map(|b| format!("{:02x}", b)).collect::<String>())),
        ),
    };
    NotePayload {
        secret:     format!("0x{}", to_hex(&note.secret)),
        amount:     note.amount,
        owner:      format!("0x{}", to_hex(&note.owner)),
        randomness: format!("0x{}", to_hex(&note.randomness)),
        asset_type,
        issuer,
        asset_code,
        leaf_index: note.leaf_index,
    }
}

/// Create a new shielded note. Returns a serialized NotePayload JS object.
#[wasm_bindgen]
pub fn create_note(amount: u64, owner_hex: &str) -> Result<JsValue, JsValue> {
    let owner = hex_to_32(owner_hex)?;
    let note = zircon_sdk::create_note(amount, owner, NoteAsset::Native);
    let payload = note_to_payload(&note);
    serde_wasm_bindgen::to_value(&payload).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Build Prover.toml string for the Deposit circuit.
#[wasm_bindgen]
pub fn build_deposit_inputs(note_js: JsValue) -> Result<String, JsValue> {
    let p: NotePayload = serde_wasm_bindgen::from_value(note_js)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let note = payload_to_note(&p)?;
    Ok(zircon_sdk::build_deposit_inputs(&note))
}

/// Build Prover.toml string for the Withdraw circuit.
#[wasm_bindgen]
pub fn build_withdraw_inputs(
    note_js: JsValue,
    siblings_js: JsValue,
    recipient_hash_hex: &str,
    merkle_root_hex: &str,
) -> Result<String, JsValue> {
    let p: NotePayload = serde_wasm_bindgen::from_value(note_js)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let note = payload_to_note(&p)?;

    let sib_hexs: Vec<String> = serde_wasm_bindgen::from_value(siblings_js)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    if sib_hexs.len() != 32 {
        return Err(JsValue::from_str("Siblings must contain exactly 32 elements"));
    }

    let mut siblings = [[0u8; 32]; 32];
    for i in 0..32 {
        siblings[i] = hex_to_32(&sib_hexs[i])?;
    }

    let recipient_hash = hex_to_32(recipient_hash_hex)?;
    let merkle_root = hex_to_32(merkle_root_hex)?;
    Ok(zircon_sdk::build_withdraw_inputs(&note, &siblings, recipient_hash, merkle_root))
}

/// Build Prover.toml string for the Transfer circuit.
#[wasm_bindgen]
pub fn build_transfer_inputs(
    input_note_js: JsValue,
    input_siblings_js: JsValue,
    output_note_js: JsValue,
    fee: u64,
    merkle_root_hex: &str,
) -> Result<String, JsValue> {
    let in_p: NotePayload = serde_wasm_bindgen::from_value(input_note_js)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let input_note = payload_to_note(&in_p)?;

    let out_p: NotePayload = serde_wasm_bindgen::from_value(output_note_js)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let output_note = payload_to_note(&out_p)?;

    let sib_hexs: Vec<String> = serde_wasm_bindgen::from_value(input_siblings_js)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    if sib_hexs.len() != 32 {
        return Err(JsValue::from_str("Input siblings must contain exactly 32 elements"));
    }

    let mut input_siblings = [[0u8; 32]; 32];
    for i in 0..32 {
        input_siblings[i] = hex_to_32(&sib_hexs[i])?;
    }

    let merkle_root = hex_to_32(merkle_root_hex)?;
    Ok(zircon_sdk::build_transfer_inputs(&input_note, &input_siblings, &output_note, fee, merkle_root))
}

/// Build Prover.toml string for the Split Note circuit.
#[wasm_bindgen]
pub fn build_split_note_inputs(
    input_note_js: JsValue,
    input_siblings_js: JsValue,
    output_note1_js: JsValue,
    output_note2_js: JsValue,
    fee: u64,
    merkle_root_hex: &str,
) -> Result<String, JsValue> {
    let in_p: NotePayload = serde_wasm_bindgen::from_value(input_note_js)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let input_note = payload_to_note(&in_p)?;

    let out1_p: NotePayload = serde_wasm_bindgen::from_value(output_note1_js)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let output_note1 = payload_to_note(&out1_p)?;

    let out2_p: NotePayload = serde_wasm_bindgen::from_value(output_note2_js)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let output_note2 = payload_to_note(&out2_p)?;

    let sib_hexs: Vec<String> = serde_wasm_bindgen::from_value(input_siblings_js)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    if sib_hexs.len() != 32 {
        return Err(JsValue::from_str("Input siblings must contain exactly 32 elements"));
    }

    let mut input_siblings = [[0u8; 32]; 32];
    for i in 0..32 {
        input_siblings[i] = hex_to_32(&sib_hexs[i])?;
    }

    let merkle_root = hex_to_32(merkle_root_hex)?;
    Ok(zircon_sdk::build_split_note_inputs(
        &input_note,
        &input_siblings,
        &output_note1,
        &output_note2,
        fee,
        merkle_root,
    ))
}

/// Build Prover.toml string for the Merge Notes circuit.
#[wasm_bindgen]
pub fn build_merge_notes_inputs(
    input_note1_js: JsValue,
    input_siblings1_js: JsValue,
    input_note2_js: JsValue,
    input_siblings2_js: JsValue,
    output_note_js: JsValue,
    fee: u64,
    merkle_root_hex: &str,
) -> Result<String, JsValue> {
    let in1_p: NotePayload = serde_wasm_bindgen::from_value(input_note1_js)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let input_note1 = payload_to_note(&in1_p)?;

    let in2_p: NotePayload = serde_wasm_bindgen::from_value(input_note2_js)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let input_note2 = payload_to_note(&in2_p)?;

    let out_p: NotePayload = serde_wasm_bindgen::from_value(output_note_js)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let output_note = payload_to_note(&out_p)?;

    let sib1_hexs: Vec<String> = serde_wasm_bindgen::from_value(input_siblings1_js)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    if sib1_hexs.len() != 32 {
        return Err(JsValue::from_str("Input siblings 1 must contain exactly 32 elements"));
    }

    let mut input_siblings1 = [[0u8; 32]; 32];
    for i in 0..32 {
        input_siblings1[i] = hex_to_32(&sib1_hexs[i])?;
    }

    let sib2_hexs: Vec<String> = serde_wasm_bindgen::from_value(input_siblings2_js)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    if sib2_hexs.len() != 32 {
        return Err(JsValue::from_str("Input siblings 2 must contain exactly 32 elements"));
    }

    let mut input_siblings2 = [[0u8; 32]; 32];
    for i in 0..32 {
        input_siblings2[i] = hex_to_32(&sib2_hexs[i])?;
    }

    let merkle_root = hex_to_32(merkle_root_hex)?;
    Ok(zircon_sdk::build_merge_notes_inputs(
        &input_note1,
        &input_siblings1,
        &input_note2,
        &input_siblings2,
        &output_note,
        fee,
        merkle_root,
    ))
}

/// Build Prover.toml string for the Balance circuit.
#[wasm_bindgen]
pub fn build_balance_inputs(note_js: JsValue, limit: u64) -> Result<String, JsValue> {
    let p: NotePayload = serde_wasm_bindgen::from_value(note_js)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let note = payload_to_note(&p)?;
    Ok(zircon_sdk::build_balance_inputs(&note, limit))
}

/// Build Prover.toml string for the Ownership circuit.
#[wasm_bindgen]
pub fn build_ownership_inputs(
    note_js: JsValue,
    siblings_js: JsValue,
    root_hex: &str,
) -> Result<String, JsValue> {
    let p: NotePayload = serde_wasm_bindgen::from_value(note_js)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let note = payload_to_note(&p)?;

    let sib_hexs: Vec<String> = serde_wasm_bindgen::from_value(siblings_js)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    if sib_hexs.len() != 32 {
        return Err(JsValue::from_str("Siblings must contain exactly 32 elements"));
    }

    let mut siblings = [[0u8; 32]; 32];
    for i in 0..32 {
        siblings[i] = hex_to_32(&sib_hexs[i])?;
    }

    let root = hex_to_32(root_hex)?;
    Ok(zircon_sdk::build_ownership_inputs(&note, &siblings, root))
}

/// Build Prover.toml string for the Fee circuit.
#[wasm_bindgen]
pub fn build_fee_inputs(note_js: JsValue, fee: u64, fee_rate_bps: u64) -> Result<String, JsValue> {
    let p: NotePayload = serde_wasm_bindgen::from_value(note_js)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let note = payload_to_note(&p)?;
    Ok(zircon_sdk::build_fee_inputs(&note, fee, fee_rate_bps))
}
