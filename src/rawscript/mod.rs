//! The KOC covenants as hand-emitted raw txscripts.
//!
//! The Argent/Silverscript pipeline in `contracts/` compiles the same logic
//! through a generic actor ABI. This module compiles it the way `kaspa-xmss`
//! does: straight-line [`ScriptBuilder`] emitters, one per contract fragment,
//! with the stack choreography documented at every step. No `OpPick`, no
//! `OpRoll`, no `OpRot` — every emitter keeps its operands in a fixed stack
//! order so deep stack indexing is never needed.
//!
//! Two invariants hold across every emitter here:
//!
//! - **State template.** A covenant script's per-UTXO state is one contiguous
//!   push at offset 0 of the redeem script, immediately parked on the altstack.
//!   The successor check splices a new state push out of the spend's own bytes:
//!   the script reads itself back out of the input's signature script with
//!   [`OpTxInputScriptSigSubstr`] (the redeem script is the final push of a
//!   P2SH signature script), replaces the state span, and requires the auth
//!   output's SPK to be the BLAKE2b-256 P2SH of the result.
//! - **Fixed-length build.** The self-extraction bakes the redeem script's own
//!   length as a constant, so builders run a two-pass fixed point: pass one
//!   measures, pass two emits with the real length. The length constant's own
//!   encoding width is stable across both passes because the delta between
//!   passes is a few bytes against a multi-kilobyte total.
//!
//! Opcode operand orders were read from the `kaspa-txscript` 2.2.0 handlers:
//! `OpCat` concatenates lower‖top; `OpSubstr`/`OpTxInputScriptSigSubstr` pop
//! `[data, start, end]` with `end` on top; `OpBlake3` hashes the top element;
//! `OpBlake2b` likewise; introspection opcodes pop their index first. Covenant
//! opcodes are unconditionally live post-Toccata in this version.

pub mod vault;

use kaspa_txscript::opcodes::codes::{
    OpAdd, OpDup, OpNum2Bin, OpSub, OpSubstr, OpTxInputIndex, OpTxInputScriptSigLen,
    OpTxInputScriptSigSubstr,
};
use kaspa_txscript::script_builder::{ScriptBuilder, ScriptBuilderResult};

/// Run a standalone script through `TxScriptEngine`. Accepts iff the script
/// ends with exactly one truthy element.
pub fn run_script(script: &[u8]) -> Result<(), kaspa_txscript_errors::TxScriptError> {
    let cache = kaspa_txscript::caches::Cache::new(0);
    let reused = kaspa_consensus_core::hashing::sighash::SigHashReusedValuesUnsync::new();
    let mut engine = kaspa_txscript::TxScriptEngine::<
        kaspa_consensus_core::tx::PopulatedTransaction,
        kaspa_consensus_core::hashing::sighash::SigHashReusedValuesUnsync,
    >::from_script(script, &reused, &cache, Default::default());
    engine.execute()
}

/// Replace the number on top with exactly `width` little-endian bytes.
///
/// For every nonnegative field value this contract family signs
/// (u64 amounts below `2^63`, u32 indices) the result is byte-identical to
/// Rust's `to_le_bytes`, which is what the transcript encoders in `lib.rs`
/// and `advanced.rs` produce.
pub fn emit_num2bin_le(b: &mut ScriptBuilder, width: u8) -> ScriptBuilderResult<()> {
    b.add_i64(width as i64)?; // [.., num, width]
    b.add_op(OpNum2Bin)?; // [.., num_le_bytes]
    Ok(())
}

/// BLAKE2b-256 P2SH script prefix: two big-endian zero version bytes followed
/// by `OP_BLAKE2B OP_DATA_32`, exactly `ScriptPublicKey::to_bytes` wire form.
pub const P2SH_SPK_PREFIX: &[u8] = &[0x00, 0x00, 0xaa, 0x20];

/// Emit the successor-state check: the output at `auth_out` must carry the
/// P2SH address of this very script with its state span replaced.
///
/// Stack on entry: `[.., new_state_push]` where `new_state_push` is the fully
/// encoded replacement for the script's `[0, state_len)` bytes (push opcode,
/// state bytes, and the trailing park opcode if the template has one).
///
/// Choreography, with `L` the baked constant redeem-script length and `S` the
/// state span length:
///
/// ```text
///   own = sig_script[siglen - L .. siglen]        ; the executing script
///   suffix = own[S ..]                            ; template minus state
///   expected_spk = 0x0000aa20 ‖ blake2b(new_state_push ‖ suffix)
///   require OpTxOutputSpk(auth_out) == expected_spk
/// ```
pub fn emit_successor_check(
    b: &mut ScriptBuilder,
    script_len: i64,
    state_len: i64,
    auth_out: i64,
) -> ScriptBuilderResult<()> {
    // [.., new_state] -> carve the suffix out of our own revealed bytes.
    b.add_op(OpTxInputIndex)?; // [.., new_state, idx]
    b.add_op(OpDup)?; // [.., new_state, idx, idx]
    b.add_op(OpTxInputScriptSigLen)?; // [.., new_state, idx, idx, siglen]
    b.add_i64(script_len)?; // [.., new_state, idx, idx, siglen, L]
    b.add_op(OpSub)?; // [.., new_state, idx, start]
    b.add_op(OpDup)?; // [.., new_state, idx, start, start]
    b.add_i64(script_len)?; // [.., new_state, idx, start, start, L]
    b.add_op(OpAdd)?; // [.., new_state, idx, start, end]
    b.add_op(OpTxInputScriptSigSubstr)?; // [.., new_state, own]
    // suffix = own[S..]; own itself is spent, so slice directly.
    b.add_i64(state_len)?; // [.., new_state, own, S]
    b.add_i64(script_len)?; // [.., new_state, own, S, L]
    b.add_op(OpSubstr)?; // [.., new_state, suffix]
    b.add_op(kaspa_txscript::opcodes::codes::OpCat)?; // [.., new_state ‖ suffix]
    b.add_op(kaspa_txscript::opcodes::codes::OpBlake2b)?; // [.., hash]
    b.add_data(&[0x87])?; // [.., hash, OP_EQUAL] — tail of the P2SH script
    b.add_op(kaspa_txscript::opcodes::codes::OpCat)?; // [.., hash ‖ 0x87]
    b.add_data(P2SH_SPK_PREFIX)?; // [.., hash‖87, prefix]
    b.add_op(kaspa_txscript::opcodes::codes::OpSwap)?; // [.., prefix, hash‖87]
    b.add_op(kaspa_txscript::opcodes::codes::OpCat)?; // [.., spk]
    b.add_i64(auth_out)?; // [.., spk, auth_out]
    b.add_op(kaspa_txscript::opcodes::codes::OpTxOutputSpk)?; // [.., spk, actual]
    b.add_op(kaspa_txscript::opcodes::codes::OpEqualVerify)?; // [..]
    Ok(())
}
