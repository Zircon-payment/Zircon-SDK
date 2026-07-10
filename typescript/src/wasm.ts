/**
 * @file wasm.ts
 * Lazy loader for the zircon-sdk-wasm WebAssembly module.
 *
 * The WASM binary is compiled from `../wasm/` using wasm-pack and placed in
 * `./wasm-pkg/` by the `build:wasm` npm script.
 *
 * Usage:
 * ```ts
 * import { getWasm } from "./wasm.js";
 * const wasm = await getWasm();
 * const toml = wasm.build_deposit_inputs(notePayload);
 * ```
 */

// The WASM package is generated into wasm-pkg/ at build time.
// We import it with a dynamic import so that non-WASM environments
// (e.g. pure Node.js running the TS source without building WASM) can still
// load the pure-TS fallback paths.
let _wasmModule: WasmModule | null = null;

/**
 * WASM module interface — mirrors the exports of `zircon-sdk-wasm`.
 * @internal
 */
export interface WasmModule {
  create_note(amount: bigint, owner_hex: string): unknown;
  build_deposit_inputs(note: unknown): string;
  build_withdraw_inputs(
    note: unknown,
    siblings: string[],
    recipient_hash_hex: string,
    merkle_root_hex: string
  ): string;
  build_transfer_inputs(
    input_note: unknown,
    input_siblings: string[],
    output_note: unknown,
    fee: bigint,
    merkle_root_hex: string
  ): string;
  build_split_note_inputs(
    input_note: unknown,
    input_siblings: string[],
    output_note1: unknown,
    output_note2: unknown,
    fee: bigint,
    merkle_root_hex: string
  ): string;
  build_merge_notes_inputs(
    input_note1: unknown,
    input_siblings1: string[],
    input_note2: unknown,
    input_siblings2: string[],
    output_note: unknown,
    fee: bigint,
    merkle_root_hex: string
  ): string;
  build_balance_inputs(note: unknown, limit: bigint): string;
  build_ownership_inputs(
    note: unknown,
    siblings: string[],
    root_hex: string
  ): string;
  build_fee_inputs(note: unknown, fee: bigint, fee_rate_bps: bigint): string;
}

/**
 * Lazily initialise and return the WASM module singleton.
 *
 * The first call performs the async WASM initialisation; subsequent calls
 * return the cached module immediately.
 *
 * @throws {Error} if the WASM package has not been built yet
 *   (`npm run build:wasm` in the typescript/ directory).
 */
export async function getWasm(): Promise<WasmModule> {
  if (_wasmModule) return _wasmModule;

  try {
    // Dynamic import so bundlers can tree-shake or swap the WASM package.
    const pkg = await import("../wasm-pkg/zircon_sdk_wasm.js") as {
      default: () => Promise<void>;
    } & WasmModule;

    // The default export is the WASM init function.
    await pkg.default();
    _wasmModule = pkg as unknown as WasmModule;
    return _wasmModule;
  } catch (err) {
    throw new Error(
      "Failed to load zircon-sdk WASM module. " +
      "Run `npm run build:wasm` in the typescript/ directory first.\n" +
      String(err)
    );
  }
}
