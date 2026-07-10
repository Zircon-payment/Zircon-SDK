/**
 * @file types.ts
 * Core type definitions for the Zircon SDK.
 */

// ── Asset types ─────────────────────────────────────────────────────────────

/** Native XLM asset. */
export interface NativeAsset {
  type: "native";
}

/**
 * A Stellar issued asset (e.g. USDC).
 * `issuer` is a 64-char hex string (0x-prefixed) for the 32-byte issuer pubkey.
 * `assetCode` is a 1-4 character ASCII asset code (e.g. "USDC", "BTC").
 */
export interface IssuedAsset {
  type: "issued";
  /** Issuer 32-byte public key as "0x..." hex (64 hex chars). */
  issuer: string;
  /** 1-4 character ASCII asset code, right-padded with null bytes. */
  assetCode: string;
}

export type ZirconAsset = NativeAsset | IssuedAsset;

// ── Note ─────────────────────────────────────────────────────────────────────

/**
 * A shielded note representing a private holding of a Stellar asset.
 *
 * Notes are NEVER stored on-chain directly — only their commitments are.
 * The holder keeps the note data private (e.g. in an encrypted local store).
 */
export interface ZirconNote {
  /** Note secret as "0x..." hex (32 bytes, BN254-safe). */
  secret: string;
  /** Amount in the asset's atomic unit (stroops for XLM). */
  amount: bigint;
  /** Owner Stellar Ed25519 public key as "0x..." hex (32 bytes). */
  owner: string;
  /** Blinding randomness as "0x..." hex (32 bytes, BN254-safe). */
  randomness: string;
  /** Asset this note represents. */
  asset: ZirconAsset;
  /** Merkle leaf index (0 until inserted into the on-chain tree). */
  leafIndex: bigint;
}

// ── Prover inputs ─────────────────────────────────────────────────────────────

/**
 * A raw Prover.toml-formatted string ready to be passed to a Noir prover
 * (e.g. `nargo prove`) or a Groth16 proving library.
 */
export type ProverToml = string;

// ── Internal WASM payload shape (mirrors Rust NotePayload) ───────────────────

/** @internal */
export interface WasmNotePayload {
  secret: string;
  amount: number;
  owner: string;
  randomness: string;
  asset_type: "native" | "issued";
  issuer?: string;
  asset_code?: string;
  leaf_index: number;
}
