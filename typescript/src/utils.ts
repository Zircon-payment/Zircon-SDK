/**
 * @file utils.ts
 * Hex encoding helpers and ZirconNote ↔ WasmNotePayload conversion.
 */

import type { ZirconAsset, ZirconNote, WasmNotePayload } from "./types.js";

// ── Hex helpers ──────────────────────────────────────────────────────────────

/**
 * Validate that `hex` is a "0x"-prefixed 64-char hex string (32 bytes).
 * @throws {Error} if the format is wrong.
 */
export function assertHex32(hex: string, label: string): void {
  if (typeof hex !== "string") {
    throw new TypeError(`${label}: expected string, got ${typeof hex}`);
  }
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (clean.length !== 64) {
    throw new RangeError(
      `${label}: must be a 64-char hex string (32 bytes), got ${clean.length} chars`
    );
  }
  if (!/^[0-9a-fA-F]{64}$/.test(clean)) {
    throw new TypeError(`${label}: contains non-hex characters`);
  }
}

/** Normalise a hex string to "0x" prefix + lowercase. */
export function normaliseHex(hex: string): string {
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
  return "0x" + clean.toLowerCase();
}

/** Zero-pad an ASCII asset code (1–4 chars) to 4 bytes, return as "0x" hex. */
export function assetCodeToHex(code: string): string {
  if (code.length < 1 || code.length > 4) {
    throw new RangeError(`assetCode must be 1-4 characters, got: "${code}"`);
  }
  const bytes = new Uint8Array(4);
  for (let i = 0; i < code.length; i++) {
    bytes[i] = code.charCodeAt(i);
  }
  return "0x" + Array.from(bytes).map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Parse a "0x"-prefixed hex code (8 chars) back to an ASCII string. */
export function hexToAssetCode(hex: string): string {
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
  let result = "";
  for (let i = 0; i < 4; i++) {
    const byte = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    if (byte !== 0) result += String.fromCharCode(byte);
  }
  return result;
}

// ── NoteAsset encoding ───────────────────────────────────────────────────────

/** Convert a {@link ZirconAsset} to the fields expected by the WASM payload. */
export function assetToWasm(asset: ZirconAsset): {
  asset_type: "native" | "issued";
  issuer?: string;
  asset_code?: string;
} {
  if (asset.type === "native") {
    return { asset_type: "native" };
  }
  assertHex32(asset.issuer, "IssuedAsset.issuer");
  return {
    asset_type: "issued",
    issuer: normaliseHex(asset.issuer),
    asset_code: assetCodeToHex(asset.assetCode),
  };
}

/** Convert WASM asset fields back to a {@link ZirconAsset}. */
export function assetFromWasm(
  assetType: "native" | "issued",
  issuer?: string,
  assetCode?: string
): ZirconAsset {
  if (assetType === "native") return { type: "native" };
  if (!issuer || !assetCode) {
    throw new Error("issued asset requires issuer and asset_code");
  }
  return {
    type: "issued",
    issuer: normaliseHex(issuer),
    assetCode: hexToAssetCode(assetCode),
  };
}

// ── ZirconNote ↔ WasmNotePayload ─────────────────────────────────────────────

/**
 * Convert a {@link ZirconNote} to the plain-object payload the WASM module
 * expects. Uses `number` for amount/leaf_index because the WASM boundary
 * accepts them as `u64` (wasm-bindgen maps JS `bigint` to Rust `u64`).
 *
 * Note: amounts up to `Number.MAX_SAFE_INTEGER` (≈9×10¹⁵) are safe.
 * For very large values, the underlying WASM uses BigInt serialisation.
 */
export function noteToWasm(note: ZirconNote): WasmNotePayload {
  assertHex32(note.secret, "note.secret");
  assertHex32(note.owner, "note.owner");
  assertHex32(note.randomness, "note.randomness");

  const assetFields = assetToWasm(note.asset);
  return {
    secret:     normaliseHex(note.secret),
    amount:     Number(note.amount),
    owner:      normaliseHex(note.owner),
    randomness: normaliseHex(note.randomness),
    leaf_index: Number(note.leafIndex),
    ...assetFields,
  };
}

/** Convert a WASM {@link WasmNotePayload} back to a {@link ZirconNote}. */
export function noteFromWasm(p: WasmNotePayload): ZirconNote {
  return {
    secret:     normaliseHex(p.secret),
    amount:     BigInt(p.amount),
    owner:      normaliseHex(p.owner),
    randomness: normaliseHex(p.randomness),
    asset:      assetFromWasm(p.asset_type, p.issuer, p.asset_code),
    leafIndex:  BigInt(p.leaf_index),
  };
}

// ── Sibling helpers ──────────────────────────────────────────────────────────

/** The canonical zero sibling for an empty Merkle tree node. */
export const ZERO_FIELD =
  "0x0000000000000000000000000000000000000000000000000000000000000000";

/**
 * Build a 32-element sibling array for testing / empty-tree proofs.
 * All siblings are the all-zero field element.
 */
export function zeroSiblings(): string[] {
  return Array<string>(32).fill(ZERO_FIELD);
}

/**
 * Validate that `siblings` is exactly 32 "0x..."-prefixed hex strings.
 * @throws {RangeError} if the length is wrong.
 * @throws {TypeError} if any element is malformed.
 */
export function validateSiblings(siblings: string[]): void {
  if (siblings.length !== 32) {
    throw new RangeError(`siblings must have exactly 32 elements, got ${siblings.length}`);
  }
  siblings.forEach((sib, i) => assertHex32(sib, `siblings[${i}]`));
}
