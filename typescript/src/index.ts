/**
 * @file index.ts
 * Public entry point for @zircon-payment/sdk.
 *
 * Consumers import everything they need from this single module:
 * ```ts
 * import {
 *   createNote,
 *   buildDepositInputs,
 *   buildWithdrawInputs,
 *   ZirconNote,
 *   zeroSiblings,
 * } from "@zircon-payment/sdk";
 * ```
 */

// ── Re-exports ───────────────────────────────────────────────────────────────

export type {
  NativeAsset,
  IssuedAsset,
  ZirconAsset,
  ZirconNote,
  ProverToml,
  WasmNotePayload,
} from "./types.js";

export {
  assertHex32,
  normaliseHex,
  assetCodeToHex,
  hexToAssetCode,
  assetToWasm,
  assetFromWasm,
  noteToWasm,
  noteFromWasm,
  ZERO_FIELD,
  zeroSiblings,
  validateSiblings,
} from "./utils.js";

// getWasm is intentionally not re-exported — it is an internal loader.
// Advanced consumers who need raw WASM access can import wasm.ts directly.

// ── Internal imports ─────────────────────────────────────────────────────────

import type { ZirconNote, ProverToml } from "./types.js";
import {
  assertHex32,
  noteToWasm,
  noteFromWasm,
  validateSiblings,
} from "./utils.js";
import { getWasm } from "./wasm.js";

// ── 1. createNote ─────────────────────────────────────────────────────────────

/**
 * Generate a new shielded note with cryptographically secure randomness.
 *
 * The secret and randomness fields are sampled inside the WASM module using
 * the platform CSPRNG, so they never leave the secure boundary until the
 * caller explicitly serialises the returned note.
 *
 * @param amount   Amount in the asset's atomic unit (stroops for XLM).
 * @param ownerHex Owner Stellar Ed25519 public key as "0x…" hex (32 bytes).
 * @returns        A freshly generated {@link ZirconNote} with `leafIndex = 0n`.
 *
 * @example
 * ```ts
 * const note = await createNote(10_000_000n, "0x" + ownerPubkeyHex);
 * ```
 */
export async function createNote(
  amount: bigint,
  ownerHex: string,
): Promise<ZirconNote> {
  assertHex32(ownerHex, "ownerHex");
  const wasm = await getWasm();
  const payload = wasm.create_note(amount, ownerHex);
  return noteFromWasm(payload as Parameters<typeof noteFromWasm>[0]);
}

// ── 2. buildDepositInputs ─────────────────────────────────────────────────────

/**
 * Format inputs for the **Deposit** circuit as a Prover.toml string.
 *
 * The deposit circuit proves:
 * `commitment == Poseidon(secret, amount, owner, randomness)`
 *
 * The returned string can be written directly to `Prover.toml` and passed to
 * `nargo prove` or any compatible Groth16 proving library.
 *
 * @param note The shielded note to deposit.
 * @returns    A `Prover.toml`-formatted string.
 *
 * @example
 * ```ts
 * const toml = await buildDepositInputs(note);
 * await fs.writeFile("Prover.toml", toml);
 * ```
 */
export async function buildDepositInputs(note: ZirconNote): Promise<ProverToml> {
  const wasm = await getWasm();
  return wasm.build_deposit_inputs(noteToWasm(note));
}

// ── 3. buildWithdrawInputs ───────────────────────────────────────────────────

/**
 * Format inputs for the **Withdraw** circuit as a Prover.toml string.
 *
 * The withdraw circuit proves:
 * - The caller owns the note (knows secret).
 * - The note is included in the Merkle tree at `merkleRoot`.
 * - The nullifier has not been spent.
 * - The amount and `recipientHash` match the note.
 *
 * @param note           The note being withdrawn.
 * @param siblings       32-element Merkle sibling path (each "0x…" hex, 32 bytes).
 * @param recipientHash  Stellar address hash of the withdrawal recipient ("0x…" hex).
 * @param merkleRoot     Current Merkle root from the on-chain tree ("0x…" hex).
 * @returns              A `Prover.toml`-formatted string.
 */
export async function buildWithdrawInputs(
  note: ZirconNote,
  siblings: string[],
  recipientHash: string,
  merkleRoot: string,
): Promise<ProverToml> {
  validateSiblings(siblings);
  assertHex32(recipientHash, "recipientHash");
  assertHex32(merkleRoot, "merkleRoot");

  const wasm = await getWasm();
  return wasm.build_withdraw_inputs(noteToWasm(note), siblings, recipientHash, merkleRoot);
}

// ── 4. buildTransferInputs ───────────────────────────────────────────────────

/**
 * Format inputs for the **Transfer** circuit as a Prover.toml string.
 *
 * The transfer circuit proves (without revealing sender, receiver, or amount):
 * - The sender owns the input note.
 * - `input_amount == output_amount + fee`.
 * - The input note is in the Merkle tree at `merkleRoot`.
 * - The nullifier and output commitment are correctly derived.
 *
 * @param inputNote      The note being consumed (spent).
 * @param inputSiblings  32-element Merkle proof for `inputNote`.
 * @param outputNote     The new note being created for the recipient.
 * @param fee            Protocol fee in the asset's atomic unit.
 * @param merkleRoot     Current Merkle root ("0x…" hex).
 * @returns              A `Prover.toml`-formatted string.
 */
export async function buildTransferInputs(
  inputNote: ZirconNote,
  inputSiblings: string[],
  outputNote: ZirconNote,
  fee: bigint,
  merkleRoot: string,
): Promise<ProverToml> {
  validateSiblings(inputSiblings);
  assertHex32(merkleRoot, "merkleRoot");

  const wasm = await getWasm();
  return wasm.build_transfer_inputs(
    noteToWasm(inputNote),
    inputSiblings,
    noteToWasm(outputNote),
    fee,
    merkleRoot,
  );
}

// ── 5. buildSplitNoteInputs ──────────────────────────────────────────────────

/**
 * Format inputs for the **Split Note** circuit as a Prover.toml string.
 *
 * The split circuit proves:
 * - The caller owns `inputNote`.
 * - `input_amount == out1_amount + out2_amount + fee`.
 * - All commitments and nullifier are correctly derived.
 *
 * @param inputNote      The note being split.
 * @param inputSiblings  32-element Merkle proof for `inputNote`.
 * @param outputNote1    First output note.
 * @param outputNote2    Second output note.
 * @param fee            Protocol fee.
 * @param merkleRoot     Current Merkle root ("0x…" hex).
 * @returns              A `Prover.toml`-formatted string.
 */
export async function buildSplitNoteInputs(
  inputNote: ZirconNote,
  inputSiblings: string[],
  outputNote1: ZirconNote,
  outputNote2: ZirconNote,
  fee: bigint,
  merkleRoot: string,
): Promise<ProverToml> {
  validateSiblings(inputSiblings);
  assertHex32(merkleRoot, "merkleRoot");

  const wasm = await getWasm();
  return wasm.build_split_note_inputs(
    noteToWasm(inputNote),
    inputSiblings,
    noteToWasm(outputNote1),
    noteToWasm(outputNote2),
    fee,
    merkleRoot,
  );
}

// ── 6. buildMergeNotesInputs ─────────────────────────────────────────────────

/**
 * Format inputs for the **Merge Notes** circuit as a Prover.toml string.
 *
 * The merge circuit proves:
 * - The caller owns both input notes.
 * - `in1_amount + in2_amount == out_amount + fee`.
 * - Both nullifiers and the output commitment are correctly derived.
 *
 * @param inputNote1     First note being consumed.
 * @param inputSiblings1 32-element Merkle proof for `inputNote1`.
 * @param inputNote2     Second note being consumed.
 * @param inputSiblings2 32-element Merkle proof for `inputNote2`.
 * @param outputNote     The merged output note.
 * @param fee            Protocol fee.
 * @param merkleRoot     Current Merkle root ("0x…" hex).
 * @returns              A `Prover.toml`-formatted string.
 */
export async function buildMergeNotesInputs(
  inputNote1: ZirconNote,
  inputSiblings1: string[],
  inputNote2: ZirconNote,
  inputSiblings2: string[],
  outputNote: ZirconNote,
  fee: bigint,
  merkleRoot: string,
): Promise<ProverToml> {
  validateSiblings(inputSiblings1);
  validateSiblings(inputSiblings2);
  assertHex32(merkleRoot, "merkleRoot");

  const wasm = await getWasm();
  return wasm.build_merge_notes_inputs(
    noteToWasm(inputNote1),
    inputSiblings1,
    noteToWasm(inputNote2),
    inputSiblings2,
    noteToWasm(outputNote),
    fee,
    merkleRoot,
  );
}

// ── 7. buildBalanceInputs ────────────────────────────────────────────────────

/**
 * Format inputs for the **Balance** circuit as a Prover.toml string.
 *
 * The balance circuit proves `note.amount >= limit` without revealing the
 * actual amount — a privacy-preserving solvency proof.
 *
 * Both `amount` and `amount_limit` are emitted as bare `u64` integers in the
 * Prover.toml (not Field hex strings), matching the circuit's type signature.
 *
 * @param note   The note whose balance is being proven.
 * @param limit  The minimum amount threshold to prove.
 * @returns      A `Prover.toml`-formatted string.
 */
export async function buildBalanceInputs(
  note: ZirconNote,
  limit: bigint,
): Promise<ProverToml> {
  const wasm = await getWasm();
  return wasm.build_balance_inputs(noteToWasm(note), limit);
}

// ── 8. buildOwnershipInputs ──────────────────────────────────────────────────

/**
 * Format inputs for the **Ownership** circuit as a Prover.toml string.
 *
 * The ownership circuit proves the caller knows the secret behind a commitment
 * that is included in the Merkle tree — without spending it (no nullifier).
 *
 * @param note     The note whose ownership is being proven.
 * @param siblings 32-element Merkle sibling path ("0x…" hex elements).
 * @param root     Merkle root the proof is being made against ("0x…" hex).
 * @returns        A `Prover.toml`-formatted string.
 */
export async function buildOwnershipInputs(
  note: ZirconNote,
  siblings: string[],
  root: string,
): Promise<ProverToml> {
  validateSiblings(siblings);
  assertHex32(root, "root");

  const wasm = await getWasm();
  return wasm.build_ownership_inputs(noteToWasm(note), siblings, root);
}

// ── 9. buildFeeInputs ────────────────────────────────────────────────────────

/**
 * Format inputs for the **Fee** circuit as a Prover.toml string.
 *
 * The fee circuit proves:
 * `fee == (note.amount * feeRateBps) / 10_000`
 *
 * `amount`, `fee`, and `feeRateBps` are emitted as bare `u64` integers
 * (not Field hex strings), matching the circuit's type signature.
 *
 * @param note        The note the fee is being deducted from.
 * @param fee         The concrete fee amount in atomic units.
 * @param feeRateBps  Fee rate in basis points (e.g. `100n` = 1%).
 * @returns           A `Prover.toml`-formatted string.
 */
export async function buildFeeInputs(
  note: ZirconNote,
  fee: bigint,
  feeRateBps: bigint,
): Promise<ProverToml> {
  const wasm = await getWasm();
  return wasm.build_fee_inputs(noteToWasm(note), fee, feeRateBps);
}
