//! # zircon-sdk (Rust SDK)
//!
//! Client-side SDK for builders integrating with the Zircon confidential payments protocol.
//! Handles note generation, cryptographic derivation, and input formatting for Noir ZK provers.
//!
//! ## Prover.toml encoding rules
//!
//! Noir circuits use two distinct types for numeric inputs — the encoding in Prover.toml differs:
//!
//! | Circuit type | Noir declaration | Prover.toml format | Example |
//! |---|---|---|---|
//! | `Field` | `amount: Field` | Quoted 64-char hex string | `"0x000...0064"` |
//! | `u64`   | `amount: u64`   | Bare decimal integer      | `100` |
//!
//! **Circuits that use `Field` for amount** (deposit, withdraw, transfer, split, merge, ownership):
//! amount is encoded as a big-endian `u64` zero-padded to 32 bytes, then hex-formatted.
//!
//! **Circuits that use `u64` for amount** (balance, fee):
//! amount, fee, fee_rate_bps, and amount_limit are emitted as bare decimal integers.
//!
//! Every `build_*` function below documents which encoding it applies.

use zircon_crypto::{Note, NoteAsset};
use rand::RngCore;

/// Generate a new shielded note with secure off-chain randomness.
pub fn create_note(amount: u64, owner: [u8; 32], asset: NoteAsset) -> Note {
    let mut rng = rand::thread_rng();
    let mut secret = [0u8; 32];
    let mut randomness = [0u8; 32];
    rng.fill_bytes(&mut secret);
    rng.fill_bytes(&mut randomness);

    // Ensure the generated fields fit in the BN254 field by clearing the top 3 bits
    secret[0] &= 0x1f;
    randomness[0] &= 0x1f;

    Note {
        secret,
        amount,
        owner,
        randomness,
        asset,
        leaf_index: 0,
    }
}

/// Convert a 32-byte array to a Noir-compatible Field string (hex).
pub fn to_field_str(bytes: &[u8; 32]) -> String {
    format!("0x{}", bytes.iter().map(|b| format!("{:02x}", b)).collect::<String>())
}

/// Compute the canonical `asset_id` field element for a note's asset.
///
/// - `NoteAsset::Native`          → all-zero field element (XLM)
/// - `NoteAsset::Issued(issuer, code)` → `Poseidon(issuer_bytes, code_bytes)`
///   where `code_bytes` is the 4-byte code zero-padded to 32 bytes on the right.
///
/// This matches the on-chain `DepositPublicInputs::asset_id` field expected by the
/// Soroban verifier contract.
pub fn compute_asset_id(asset: &NoteAsset) -> [u8; 32] {
    use zircon_poseidon::Poseidon;
    match asset {
        NoteAsset::Native => [0u8; 32],
        NoteAsset::Issued(issuer, code) => {
            // Pad the 4-byte asset code to a full 32-byte field element
            let mut code_bytes = [0u8; 32];
            code_bytes[..4].copy_from_slice(code);
            Poseidon::hash_2(issuer, &code_bytes)
        }
    }
}

/// Format inputs for the **Deposit** circuit Prover.toml.
///
/// Includes `asset_id` as a public input — zero for native XLM,
/// `Poseidon(issuer, code)` for issued assets.
///
/// **Encoding**: `amount` is a `Field` in the circuit, so it is emitted as a
/// quoted 64-char hex string (big-endian `u64` zero-padded to 32 bytes).
/// `asset_id` and `commitment` are also `Field` values, hex-encoded the same way.
pub fn build_deposit_inputs(note: &Note) -> String {
    let mut amount_bytes = [0u8; 32];
    amount_bytes[24..].copy_from_slice(&note.amount.to_be_bytes());

    let asset_id = compute_asset_id(&note.asset);

    format!(
        "secret = \"{}\"\n\
         amount = \"{}\"\n\
         owner = \"{}\"\n\
         randomness = \"{}\"\n\
         asset_id = \"{}\"\n\
         commitment = \"{}\"\n",
        to_field_str(&note.secret),
        to_field_str(&amount_bytes),
        to_field_str(&note.owner),
        to_field_str(&note.randomness),
        to_field_str(&asset_id),
        to_field_str(note.commitment().as_bytes())
    )
}

/// Format inputs for the **Withdraw** circuit Prover.toml.
///
/// **Encoding**: all numeric inputs (`amount`) are `Field` in the circuit and
/// are emitted as quoted 64-char hex strings. Non-numeric public inputs
/// (`nullifier`, `merkle_root`, `recipient_hash`) are also `Field` hex strings.
pub fn build_withdraw_inputs(
    note: &Note,
    siblings: &[[u8; 32]; 32],
    recipient_hash: [u8; 32],
    merkle_root: [u8; 32],
) -> String {
    let mut amount_bytes = [0u8; 32];
    amount_bytes[24..].copy_from_slice(&note.amount.to_be_bytes());

    let mut sib_str = String::from("siblings = [\n");
    for sib in siblings.iter() {
        sib_str.push_str(&format!("    \"{}\",\n", to_field_str(sib)));
    }
    sib_str.push_str("]\n");

    format!(
        "secret = \"{}\"\n\
         owner = \"{}\"\n\
         randomness = \"{}\"\n\
         leaf_index = \"{}\"\n\
         {}\
         nullifier = \"{}\"\n\
         merkle_root = \"{}\"\n\
         recipient_hash = \"{}\"\n\
         amount = \"{}\"\n",
        to_field_str(&note.secret),
        to_field_str(&note.owner),
        to_field_str(&note.randomness),
        format!("0x{:064x}", note.leaf_index),
        sib_str,
        to_field_str(note.nullifier().as_bytes()),
        to_field_str(&merkle_root),
        to_field_str(&recipient_hash),
        to_field_str(&amount_bytes)
    )
}

/// Format inputs for the **Transfer** circuit Prover.toml.
///
/// **Encoding**: `input_amount`, `output_amount`, and `fee` are `Field` in the
/// circuit, emitted as quoted 64-char hex strings.
pub fn build_transfer_inputs(
    input_note: &Note,
    input_siblings: &[[u8; 32]; 32],
    output_note: &Note,
    fee: u64,
    merkle_root: [u8; 32],
) -> String {
    let mut in_amount_bytes = [0u8; 32];
    in_amount_bytes[24..].copy_from_slice(&input_note.amount.to_be_bytes());

    let mut out_amount_bytes = [0u8; 32];
    out_amount_bytes[24..].copy_from_slice(&output_note.amount.to_be_bytes());

    let mut fee_bytes = [0u8; 32];
    fee_bytes[24..].copy_from_slice(&fee.to_be_bytes());

    let mut sib_str = String::from("input_siblings = [\n");
    for sib in input_siblings.iter() {
        sib_str.push_str(&format!("    \"{}\",\n", to_field_str(sib)));
    }
    sib_str.push_str("]\n");

    format!(
        "input_secret = \"{}\"\n\
         input_amount = \"{}\"\n\
         input_owner = \"{}\"\n\
         input_randomness = \"{}\"\n\
         input_leaf_index = \"{}\"\n\
         {}\
         output_secret = \"{}\"\n\
         output_amount = \"{}\"\n\
         output_owner = \"{}\"\n\
         output_randomness = \"{}\"\n\
         input_nullifier = \"{}\"\n\
         output_commitment = \"{}\"\n\
         merkle_root = \"{}\"\n\
         fee = \"{}\"\n",
        to_field_str(&input_note.secret),
        to_field_str(&in_amount_bytes),
        to_field_str(&input_note.owner),
        to_field_str(&input_note.randomness),
        format!("0x{:064x}", input_note.leaf_index),
        sib_str,
        to_field_str(&output_note.secret),
        to_field_str(&out_amount_bytes),
        to_field_str(&output_note.owner),
        to_field_str(&output_note.randomness),
        to_field_str(input_note.nullifier().as_bytes()),
        to_field_str(output_note.commitment().as_bytes()),
        to_field_str(&merkle_root),
        to_field_str(&fee_bytes)
    )
}

/// Format inputs for the **Split Note** circuit Prover.toml.
///
/// **Encoding**: all amounts and `fee` are `Field` in the circuit, emitted as
/// quoted 64-char hex strings.
pub fn build_split_note_inputs(
    input_note: &Note,
    input_siblings: &[[u8; 32]; 32],
    output_note1: &Note,
    output_note2: &Note,
    fee: u64,
    merkle_root: [u8; 32],
) -> String {
    let mut in_amount_bytes = [0u8; 32];
    in_amount_bytes[24..].copy_from_slice(&input_note.amount.to_be_bytes());

    let mut out1_amount_bytes = [0u8; 32];
    out1_amount_bytes[24..].copy_from_slice(&output_note1.amount.to_be_bytes());

    let mut out2_amount_bytes = [0u8; 32];
    out2_amount_bytes[24..].copy_from_slice(&output_note2.amount.to_be_bytes());

    let mut fee_bytes = [0u8; 32];
    fee_bytes[24..].copy_from_slice(&fee.to_be_bytes());

    let mut sib_str = String::from("input_siblings = [\n");
    for sib in input_siblings.iter() {
        sib_str.push_str(&format!("    \"{}\",\n", to_field_str(sib)));
    }
    sib_str.push_str("]\n");

    format!(
        "input_secret = \"{}\"\n\
         input_amount = \"{}\"\n\
         input_owner = \"{}\"\n\
         input_randomness = \"{}\"\n\
         input_leaf_index = \"{}\"\n\
         {}\
         out1_secret = \"{}\"\n\
         out1_amount = \"{}\"\n\
         out1_owner = \"{}\"\n\
         out1_randomness = \"{}\"\n\
         out2_secret = \"{}\"\n\
         out2_amount = \"{}\"\n\
         out2_owner = \"{}\"\n\
         out2_randomness = \"{}\"\n\
         input_nullifier = \"{}\"\n\
         output_commitment1 = \"{}\"\n\
         output_commitment2 = \"{}\"\n\
         merkle_root = \"{}\"\n\
         fee = \"{}\"\n",
        to_field_str(&input_note.secret),
        to_field_str(&in_amount_bytes),
        to_field_str(&input_note.owner),
        to_field_str(&input_note.randomness),
        format!("0x{:064x}", input_note.leaf_index),
        sib_str,
        to_field_str(&output_note1.secret),
        to_field_str(&out1_amount_bytes),
        to_field_str(&output_note1.owner),
        to_field_str(&output_note1.randomness),
        to_field_str(&output_note2.secret),
        to_field_str(&out2_amount_bytes),
        to_field_str(&output_note2.owner),
        to_field_str(&output_note2.randomness),
        to_field_str(input_note.nullifier().as_bytes()),
        to_field_str(output_note1.commitment().as_bytes()),
        to_field_str(output_note2.commitment().as_bytes()),
        to_field_str(&merkle_root),
        to_field_str(&fee_bytes)
    )
}

/// Format inputs for the **Merge Notes** circuit Prover.toml.
///
/// **Encoding**: all amounts and `fee` are `Field` in the circuit, emitted as
/// quoted 64-char hex strings.
pub fn build_merge_notes_inputs(
    input_note1: &Note,
    input_siblings1: &[[u8; 32]; 32],
    input_note2: &Note,
    input_siblings2: &[[u8; 32]; 32],
    output_note: &Note,
    fee: u64,
    merkle_root: [u8; 32],
) -> String {
    let mut in1_amount_bytes = [0u8; 32];
    in1_amount_bytes[24..].copy_from_slice(&input_note1.amount.to_be_bytes());

    let mut in2_amount_bytes = [0u8; 32];
    in2_amount_bytes[24..].copy_from_slice(&input_note2.amount.to_be_bytes());

    let mut out_amount_bytes = [0u8; 32];
    out_amount_bytes[24..].copy_from_slice(&output_note.amount.to_be_bytes());

    let mut fee_bytes = [0u8; 32];
    fee_bytes[24..].copy_from_slice(&fee.to_be_bytes());

    let mut sib1_str = String::from("in1_siblings = [\n");
    for sib in input_siblings1.iter() {
        sib1_str.push_str(&format!("    \"{}\",\n", to_field_str(sib)));
    }
    sib1_str.push_str("]\n");

    let mut sib2_str = String::from("in2_siblings = [\n");
    for sib in input_siblings2.iter() {
        sib2_str.push_str(&format!("    \"{}\",\n", to_field_str(sib)));
    }
    sib2_str.push_str("]\n");

    format!(
        "in1_secret = \"{}\"\n\
         in1_amount = \"{}\"\n\
         in1_owner = \"{}\"\n\
         in1_randomness = \"{}\"\n\
         in1_leaf_index = \"{}\"\n\
         {}\
         in2_secret = \"{}\"\n\
         in2_amount = \"{}\"\n\
         in2_owner = \"{}\"\n\
         in2_randomness = \"{}\"\n\
         in2_leaf_index = \"{}\"\n\
         {}\
         out_secret = \"{}\"\n\
         out_amount = \"{}\"\n\
         out_owner = \"{}\"\n\
         out_randomness = \"{}\"\n\
         in1_nullifier = \"{}\"\n\
         in2_nullifier = \"{}\"\n\
         output_commitment = \"{}\"\n\
         merkle_root = \"{}\"\n\
         fee = \"{}\"\n",
        to_field_str(&input_note1.secret),
        to_field_str(&in1_amount_bytes),
        to_field_str(&input_note1.owner),
        to_field_str(&input_note1.randomness),
        format!("0x{:064x}", input_note1.leaf_index),
        sib1_str,
        to_field_str(&input_note2.secret),
        to_field_str(&in2_amount_bytes),
        to_field_str(&input_note2.owner),
        to_field_str(&input_note2.randomness),
        format!("0x{:064x}", input_note2.leaf_index),
        sib2_str,
        to_field_str(&output_note.secret),
        to_field_str(&out_amount_bytes),
        to_field_str(&output_note.owner),
        to_field_str(&output_note.randomness),
        to_field_str(input_note1.nullifier().as_bytes()),
        to_field_str(input_note2.nullifier().as_bytes()),
        to_field_str(output_note.commitment().as_bytes()),
        to_field_str(&merkle_root),
        to_field_str(&fee_bytes)
    )
}

/// Format inputs for the **Balance** circuit Prover.toml.
///
/// **Encoding**: the balance circuit declares `amount: u64` and
/// `amount_limit: pub u64` — NOT `Field`. Noir requires bare decimal integers
/// (not hex strings) for `u64` inputs in Prover.toml. Both values are therefore
/// emitted without quotes, e.g. `amount = 10000000`.
///
/// This differs from deposit/withdraw/transfer which use `amount: Field` and
/// require the `"0x..."` hex encoding.
pub fn build_balance_inputs(note: &Note, limit: u64) -> String {
    format!(
        "secret = \"{}\"\n\
         amount = {}\n\
         owner = \"{}\"\n\
         randomness = \"{}\"\n\
         commitment = \"{}\"\n\
         amount_limit = {}\n",
        to_field_str(&note.secret),
        note.amount,          // u64 — bare integer
        to_field_str(&note.owner),
        to_field_str(&note.randomness),
        to_field_str(note.commitment().as_bytes()),
        limit                 // u64 — bare integer
    )
}

/// Format inputs for the **Ownership** circuit Prover.toml.
///
/// **Encoding**: `amount` is `Field` in the ownership circuit, emitted as a
/// quoted 64-char hex string (same as deposit/withdraw).
pub fn build_ownership_inputs(note: &Note, siblings: &[[u8; 32]; 32], root: [u8; 32]) -> String {
    let mut amount_bytes = [0u8; 32];
    amount_bytes[24..].copy_from_slice(&note.amount.to_be_bytes());

    let mut sib_str = String::from("siblings = [\n");
    for sib in siblings.iter() {
        sib_str.push_str(&format!("    \"{}\",\n", to_field_str(sib)));
    }
    sib_str.push_str("]\n");

    format!(
        "secret = \"{}\"\n\
         amount = \"{}\"\n\
         owner = \"{}\"\n\
         randomness = \"{}\"\n\
         leaf_index = \"{}\"\n\
         {}\
         commitment = \"{}\"\n\
         merkle_root = \"{}\"\n",
        to_field_str(&note.secret),
        to_field_str(&amount_bytes),
        to_field_str(&note.owner),
        to_field_str(&note.randomness),
        format!("0x{:064x}", note.leaf_index),
        sib_str,
        to_field_str(note.commitment().as_bytes()),
        to_field_str(&root)
    )
}

/// Format inputs for the **Fee** circuit Prover.toml.
///
/// **Encoding**: the fee circuit declares `amount: u64`, `fee: pub u64`, and
/// `fee_rate_bps: pub u64` — NOT `Field`. All three are emitted as bare decimal
/// integers without quotes, e.g. `fee = 100`.
///
/// This differs from transfer/split/merge which use `fee: Field` and require
/// the `"0x..."` hex encoding.
pub fn build_fee_inputs(note: &Note, fee: u64, fee_rate_bps: u64) -> String {
    format!(
        "secret = \"{}\"\n\
         amount = {}\n\
         owner = \"{}\"\n\
         randomness = \"{}\"\n\
         commitment = \"{}\"\n\
         fee = {}\n\
         fee_rate_bps = {}\n",
        to_field_str(&note.secret),
        note.amount,       // u64 — bare integer
        to_field_str(&note.owner),
        to_field_str(&note.randomness),
        to_field_str(note.commitment().as_bytes()),
        fee,               // u64 — bare integer
        fee_rate_bps       // u64 — bare integer
    )
}

/// Verify that a 32-byte commitment matches the given note's preimage.
/// Useful for client-side sanity checks before submitting a proof.
pub fn verify_note_commitment(note: &Note, commitment: &[u8; 32]) -> bool {
    note.commitment().as_bytes() == commitment
}

/// Verify that a 32-byte nullifier matches `Poseidon(secret, leaf_index)`.
/// Useful for detecting double-spend conditions off-chain.
pub fn verify_nullifier(note: &Note, nullifier: &[u8; 32]) -> bool {
    note.nullifier().as_bytes() == nullifier
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── helpers ──────────────────────────────────────────────────────────────

    fn make_note(amount: u64, owner_seed: u8, leaf_index: u64) -> Note {
        Note {
            secret:     [owner_seed; 32],
            amount,
            owner:      [owner_seed + 1; 32],
            randomness: [owner_seed + 2; 32],
            asset:      NoteAsset::Native,
            leaf_index,
        }
    }

    fn zero_siblings() -> [[u8; 32]; 32] {
        [[0u8; 32]; 32]
    }

    fn zero_root() -> [u8; 32] {
        [0u8; 32]
    }

    // ── create_note ──────────────────────────────────────────────────────────

    #[test]
    fn test_create_note_fields() {
        let owner = [1u8; 32];
        let note = create_note(10_000_000, owner, NoteAsset::Native);
        assert_eq!(note.amount, 10_000_000);
        assert_eq!(note.owner, owner);
        assert_eq!(note.leaf_index, 0);
        // BN254 field fit: top 3 bits of secret and randomness must be clear
        assert!(note.secret[0] <= 0x1f, "secret doesn't fit in BN254 field");
        assert!(note.randomness[0] <= 0x1f, "randomness doesn't fit in BN254 field");
    }

    #[test]
    fn test_create_note_unique() {
        let owner = [0u8; 32];
        let a = create_note(100, owner, NoteAsset::Native);
        let b = create_note(100, owner, NoteAsset::Native);
        // Two independently generated notes must have different secrets
        assert_ne!(a.secret, b.secret);
    }

    // ── to_field_str ─────────────────────────────────────────────────────────

    #[test]
    fn test_to_field_str_format() {
        let bytes = [0xabu8; 32];
        let s = to_field_str(&bytes);
        assert!(s.starts_with("0x"), "must start with 0x");
        assert_eq!(s.len(), 66, "0x + 64 hex chars");
    }

    #[test]
    fn test_to_field_str_zero() {
        let s = to_field_str(&[0u8; 32]);
        assert_eq!(s, "0x0000000000000000000000000000000000000000000000000000000000000000");
    }

    // ── verify helpers ───────────────────────────────────────────────────────

    #[test]
    fn test_verify_note_commitment_correct() {
        let note = make_note(500, 5, 0);
        let commitment = *note.commitment().as_bytes();
        assert!(verify_note_commitment(&note, &commitment));
    }

    #[test]
    fn test_verify_note_commitment_wrong() {
        let note = make_note(500, 5, 0);
        let wrong = [0xffu8; 32];
        assert!(!verify_note_commitment(&note, &wrong));
    }

    #[test]
    fn test_verify_nullifier_correct() {
        let note = make_note(500, 7, 3);
        let nullifier = *note.nullifier().as_bytes();
        assert!(verify_nullifier(&note, &nullifier));
    }

    #[test]
    fn test_verify_nullifier_wrong_index() {
        let mut note_a = make_note(500, 7, 3);
        let mut note_b = make_note(500, 7, 3);
        note_b.leaf_index = 4; // different index → different nullifier
        let nul_a = *note_a.nullifier().as_bytes();
        assert!(!verify_nullifier(&note_b, &nul_a));
    }

    // ── build_deposit_inputs ─────────────────────────────────────────────────

    #[test]
    fn test_build_deposit_inputs_keys() {
        let note = make_note(1_000, 1, 0);
        let toml = build_deposit_inputs(&note);
        assert!(toml.contains("secret = \""), "missing secret");
        assert!(toml.contains("amount = \""), "missing amount");
        assert!(toml.contains("owner = \""), "missing owner");
        assert!(toml.contains("randomness = \""), "missing randomness");
        assert!(toml.contains("asset_id = \""), "missing asset_id");
        assert!(toml.contains("commitment = \""), "missing commitment");
    }

    #[test]
    fn test_build_deposit_inputs_amount_is_field() {
        // deposit circuit: amount is Field → must be hex string
        let note = make_note(42, 1, 0);
        let toml = build_deposit_inputs(&note);
        // amount line must be quoted hex, not bare integer
        for line in toml.lines() {
            if line.trim_start().starts_with("amount") {
                assert!(line.contains("\"0x"), "deposit amount must be a quoted Field hex string");
            }
        }
    }

    #[test]
    fn test_build_deposit_inputs_native_asset_id_is_zero() {
        let note = make_note(100, 1, 0); // make_note uses NoteAsset::Native
        let toml = build_deposit_inputs(&note);
        let zero_field = to_field_str(&[0u8; 32]);
        assert!(
            toml.contains(&format!("asset_id = \"{}\"", zero_field)),
            "Native asset_id must be all-zero field element"
        );
    }

    #[test]
    fn test_build_deposit_inputs_issued_asset_id_nonzero() {
        let issuer = [0xaau8; 32];
        let code   = [b'U', b'S', b'D', b'C'];
        let note = Note {
            secret:     [1u8; 32],
            amount:     500,
            owner:      [2u8; 32],
            randomness: [3u8; 32],
            asset:      NoteAsset::Issued(issuer, code),
            leaf_index: 0,
        };
        let toml = build_deposit_inputs(&note);
        // asset_id must be present and non-zero for an issued asset
        assert!(toml.contains("asset_id = \""), "missing asset_id for issued asset");
        let zero_field = to_field_str(&[0u8; 32]);
        assert!(
            !toml.contains(&format!("asset_id = \"{}\"", zero_field)),
            "Issued asset_id must not be all-zero"
        );
    }

    #[test]
    fn test_compute_asset_id_native_zero() {
        let id = compute_asset_id(&NoteAsset::Native);
        assert_eq!(id, [0u8; 32]);
    }

    #[test]
    fn test_compute_asset_id_issued_deterministic() {
        let issuer = [0x11u8; 32];
        let code   = [b'U', b'S', b'D', b'C'];
        let a = compute_asset_id(&NoteAsset::Issued(issuer, code));
        let b = compute_asset_id(&NoteAsset::Issued(issuer, code));
        assert_eq!(a, b, "asset_id must be deterministic");
    }

    #[test]
    fn test_compute_asset_id_issued_differs_by_code() {
        let issuer = [0x11u8; 32];
        let id_usdc = compute_asset_id(&NoteAsset::Issued(issuer, [b'U', b'S', b'D', b'C']));
        let id_xlm  = compute_asset_id(&NoteAsset::Issued(issuer, [b'X', b'L', b'M', 0]));
        assert_ne!(id_usdc, id_xlm, "different asset codes must produce different asset_ids");
    }

    // ── build_withdraw_inputs ────────────────────────────────────────────────

    #[test]
    fn test_build_withdraw_inputs_keys() {
        let note = make_note(2_000, 2, 1);
        let toml = build_withdraw_inputs(&note, &zero_siblings(), [0xabu8; 32], zero_root());
        assert!(toml.contains("secret = \""));
        assert!(toml.contains("leaf_index = \""));
        assert!(toml.contains("siblings = ["));
        assert!(toml.contains("nullifier = \""));
        assert!(toml.contains("merkle_root = \""));
        assert!(toml.contains("recipient_hash = \""));
        assert!(toml.contains("amount = \""));
    }

    #[test]
    fn test_build_withdraw_inputs_root_is_param() {
        let note = make_note(100, 3, 0);
        let root = [0x42u8; 32];
        let toml = build_withdraw_inputs(&note, &zero_siblings(), [0u8; 32], root);
        let root_hex = to_field_str(&root);
        assert!(toml.contains(&format!("merkle_root = \"{}\"", root_hex)),
            "merkle_root must match the supplied root, not note commitment");
    }

    #[test]
    fn test_build_withdraw_siblings_count() {
        let note = make_note(100, 3, 0);
        let toml = build_withdraw_inputs(&note, &zero_siblings(), [0u8; 32], zero_root());
        // 32 sibling lines inside the array
        let sibling_lines = toml.lines().filter(|l| l.trim().starts_with("\"0x") && l.trim().ends_with(",")).count();
        assert_eq!(sibling_lines, 32, "must have exactly 32 sibling entries");
    }

    // ── build_transfer_inputs ────────────────────────────────────────────────

    #[test]
    fn test_build_transfer_inputs_keys() {
        let input = make_note(1_000, 10, 5);
        let output = make_note(900, 11, 0);
        let toml = build_transfer_inputs(&input, &zero_siblings(), &output, 100, zero_root());
        assert!(toml.contains("input_secret = \""));
        assert!(toml.contains("output_secret = \""));
        assert!(toml.contains("input_nullifier = \""));
        assert!(toml.contains("output_commitment = \""));
        assert!(toml.contains("merkle_root = \""));
        assert!(toml.contains("fee = \""));
    }

    #[test]
    fn test_build_transfer_inputs_root_is_param() {
        let input = make_note(1_000, 10, 5);
        let output = make_note(900, 11, 0);
        let root = [0x99u8; 32];
        let toml = build_transfer_inputs(&input, &zero_siblings(), &output, 100, root);
        assert!(toml.contains(&format!("merkle_root = \"{}\"", to_field_str(&root))));
    }

    // ── build_split_note_inputs ───────────────────────────────────────────────

    #[test]
    fn test_build_split_note_inputs_keys() {
        let input = make_note(1_000, 20, 2);
        let out1  = make_note(600, 21, 0);
        let out2  = make_note(300, 22, 0);
        let toml  = build_split_note_inputs(&input, &zero_siblings(), &out1, &out2, 100, zero_root());
        assert!(toml.contains("out1_secret = \""));
        assert!(toml.contains("out2_secret = \""));
        assert!(toml.contains("output_commitment1 = \""));
        assert!(toml.contains("output_commitment2 = \""));
        assert!(toml.contains("merkle_root = \""));
    }

    #[test]
    fn test_build_split_note_inputs_root_is_param() {
        let input = make_note(1_000, 20, 2);
        let out1  = make_note(600, 21, 0);
        let out2  = make_note(300, 22, 0);
        let root  = [0x11u8; 32];
        let toml  = build_split_note_inputs(&input, &zero_siblings(), &out1, &out2, 100, root);
        assert!(toml.contains(&format!("merkle_root = \"{}\"", to_field_str(&root))));
    }

    // ── build_merge_notes_inputs ──────────────────────────────────────────────

    #[test]
    fn test_build_merge_notes_inputs_keys() {
        let in1 = make_note(400, 30, 1);
        let in2 = make_note(500, 31, 2);
        let out = make_note(800, 32, 0);
        let toml = build_merge_notes_inputs(&in1, &zero_siblings(), &in2, &zero_siblings(), &out, 100, zero_root());
        assert!(toml.contains("in1_secret = \""));
        assert!(toml.contains("in2_secret = \""));
        assert!(toml.contains("in1_nullifier = \""));
        assert!(toml.contains("in2_nullifier = \""));
        assert!(toml.contains("output_commitment = \""));
        assert!(toml.contains("merkle_root = \""));
    }

    #[test]
    fn test_build_merge_notes_inputs_root_is_param() {
        let in1  = make_note(400, 30, 1);
        let in2  = make_note(500, 31, 2);
        let out  = make_note(800, 32, 0);
        let root = [0x55u8; 32];
        let toml = build_merge_notes_inputs(&in1, &zero_siblings(), &in2, &zero_siblings(), &out, 100, root);
        assert!(toml.contains(&format!("merkle_root = \"{}\"", to_field_str(&root))));
    }

    // ── build_balance_inputs ──────────────────────────────────────────────────

    #[test]
    fn test_build_balance_inputs_keys() {
        let note = make_note(5_000, 40, 0);
        let toml = build_balance_inputs(&note, 1_000);
        assert!(toml.contains("secret = \""));
        assert!(toml.contains("commitment = \""));
        assert!(toml.contains("amount_limit ="));
    }

    #[test]
    fn test_build_balance_inputs_amount_is_u64() {
        // balance circuit: amount is u64 → must be bare integer, NOT a hex Field string
        let note = make_note(9_999, 40, 0);
        let toml = build_balance_inputs(&note, 100);
        for line in toml.lines() {
            if line.trim_start().starts_with("amount =") {
                assert!(!line.contains("\"0x"),
                    "balance amount must be a bare u64 integer, got: {}", line);
            }
            if line.trim_start().starts_with("amount_limit =") {
                assert!(!line.contains("\"0x"),
                    "amount_limit must be a bare u64 integer, got: {}", line);
            }
        }
    }

    // ── build_ownership_inputs ────────────────────────────────────────────────

    #[test]
    fn test_build_ownership_inputs_keys() {
        let note = make_note(3_000, 50, 7);
        let root = [0xbbu8; 32];
        let toml = build_ownership_inputs(&note, &zero_siblings(), root);
        assert!(toml.contains("secret = \""));
        assert!(toml.contains("leaf_index = \""));
        assert!(toml.contains("siblings = ["));
        assert!(toml.contains("commitment = \""));
        assert!(toml.contains("merkle_root = \""));
    }

    #[test]
    fn test_build_ownership_inputs_root_matches() {
        let note = make_note(100, 50, 0);
        let root = [0xeeu8; 32];
        let toml = build_ownership_inputs(&note, &zero_siblings(), root);
        assert!(toml.contains(&format!("merkle_root = \"{}\"", to_field_str(&root))));
    }

    // ── build_fee_inputs ──────────────────────────────────────────────────────

    #[test]
    fn test_build_fee_inputs_keys() {
        let note = make_note(10_000, 60, 0);
        let toml = build_fee_inputs(&note, 100, 100); // 1% fee
        assert!(toml.contains("secret = \""));
        assert!(toml.contains("commitment = \""));
        assert!(toml.contains("fee ="));
        assert!(toml.contains("fee_rate_bps ="));
    }

    #[test]
    fn test_build_fee_inputs_u64_bare_integers() {
        // fee circuit: amount/fee/fee_rate_bps are u64 → bare integers
        let note = make_note(10_000, 60, 0);
        let toml = build_fee_inputs(&note, 100, 100);
        for line in toml.lines() {
            let key = line.split('=').next().unwrap_or("").trim();
            if matches!(key, "amount" | "fee" | "fee_rate_bps") {
                assert!(!line.contains("\"0x"),
                    "{} must be a bare u64 integer, got: {}", key, line);
            }
        }
    }
}
