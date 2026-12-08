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

pub mod inbox;
pub mod receive;
pub mod vault;

use kaspa_txscript::opcodes::codes::*;
use kaspa_txscript::script_builder::{ScriptBuilder, ScriptBuilderResult};

/// Domain tag of the public-key commitment, `KOC1/pk` (shared by both
/// profiles' recovery).
pub const PK_TAG: &[u8] = b"KOC1/pk";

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
/// Minimal data-push encoding (`OpDataN` / `OpPushData1` / `OpPushData2`).
pub fn push_bytes(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 3);
    match data.len() {
        0..=75 => out.push(data.len() as u8),
        76..=255 => {
            out.push(0x4c);
            out.push(data.len() as u8);
        }
        _ => {
            out.push(0x4d);
            out.extend_from_slice(&(data.len() as u16).to_le_bytes());
        }
    }
    out.extend_from_slice(data);
    out
}

pub const P2SH_SPK_PREFIX: &[u8] = &[0x00, 0x00, 0xaa, 0x20];

/// Require the digest's 64 base-16 digits to sum to exactly 480.
///
/// Same arithmetic as `ots.ag`'s `nibble_sum`: for a little-endian group `G`
/// of seven digest bytes with low-nibble mask `L`, `(G + 15·L)/16` equals
/// `Σ (h+l)·256^i`, whose residue mod 255 is the exact group sum (each
/// coefficient ≤ 30, seven bytes ≤ 210, and 256 ≡ 1 mod 255). Groups are
/// sign-padded to eight bytes so the script numbers stay nonnegative; the
/// four-byte tail is zero-padded to seven first. The running total rides the
/// altstack.
pub fn emit_digit_sum(b: &mut ScriptBuilder) -> ScriptBuilderResult<()> {
    const MASK7: &[u8] = &[0x0f; 7];
    b.add_op(Op0)?;
    b.add_op(OpToAltStack)?; // total = 0

    for (start, end) in [(0i64, 7i64), (7, 14), (14, 21), (21, 28), (28, 32)] {
        b.add_op(OpDup)?;
        b.add_i64(start)?;
        b.add_i64(end)?;
        b.add_op(OpSubstr)?; // [.., digest, group]
        if end - start < 7 {
            b.add_data(&[0u8; 3])?;
            b.add_op(OpCat)?; // pad the tail group to seven bytes
        }
        b.add_data(&[0u8])?;
        b.add_op(OpCat)?; // sign byte: nonnegative eight-byte number
        b.add_op(OpDup)?;
        b.add_data(MASK7)?;
        b.add_data(&[0u8])?;
        b.add_op(OpCat)?;
        b.add_op(OpAnd)?; // [.., g8, low8]
        b.add_i64(15)?;
        b.add_op(OpMul)?;
        b.add_op(OpAdd)?;
        b.add_op(Op16)?;
        b.add_op(OpDiv)?;
        b.add_i64(255)?;
        b.add_op(OpMod)?; // residue
        b.add_op(OpFromAltStack)?;
        b.add_op(OpAdd)?;
        b.add_op(OpToAltStack)?;
    }
    b.add_op(OpFromAltStack)?;
    b.add_i64(480)?;
    b.add_op(OpNumEqualVerify)?;
    Ok(())
}

/// Hash one lane: `[.., word, digit] -> [.., endpoint]` with `digit ∈ [0,16)`.
///
/// The endpoint is `H^(15-digit)(word)`: four halving branches that hash
/// `8/4/2/1` times while the digit stays below `8/4/2/1`, subtracting
/// otherwise. Between hashes the digit parks on the altstack so every
/// `OpBlake3` sees the word on top. This is `ots.ag`'s `endpoint` with the
/// branch sense flipped to the verifier's forward direction (the signer's
/// version hashes when the digit's bit is *set*; recovery hashes when clear).
pub fn emit_lane(b: &mut ScriptBuilder) -> ScriptBuilderResult<()> {
    for (bit, hashes) in [(8, 8u32), (4, 4), (2, 2)] {
        b.add_op(OpDup)?;
        b.add_i64(bit)?;
        b.add_op(OpLessThan)?;
        b.add_op(OpIf)?;
        b.add_op(OpToAltStack)?; // park the digit
        for _ in 0..hashes {
            b.add_op(OpBlake3)?;
        }
        b.add_op(OpFromAltStack)?;
        b.add_op(OpElse)?;
        b.add_i64(bit)?;
        b.add_op(OpSub)?;
        b.add_op(OpEndIf)?;
    }
    // The digit is now 0 or 1: hash once iff zero (15 - digit is odd iff the
    // digit is even).
    b.add_op(OpNot)?;
    b.add_op(OpIf)?;
    b.add_op(OpBlake3)?;
    b.add_op(OpEndIf)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Recovery
// ---------------------------------------------------------------------------

/// Fold the parked witness words and the digest into the recovered public key.
///
/// Stack on entry: `[digest]` with the altstack holding `[previous×3,
/// w63, .., w0]` (`w0` on top — [`vault_sig_script`] parks the words after
/// the witness). Leaves `[pk]`, consuming every word.
///
/// Two phases, each LIFO-clean (no element is ever fetched from under
/// another — a lesson the first draft learned the hard way):
///
/// 1. **Lanes.** The digest stays on top of the main stack the whole time,
///    with the finished endpoints accumulating *below* it. Each lane slices
///    its nibble digit off the digest copy (sign-padded so bytes ≥ 0x80 stay
///    unsigned), pops its word from the altstack, and hashes `[word, digit]`
///    per [`emit_lane`]. A trailing swap restores the digest on top.
/// 2. **Fold.** The endpoints park back (e0 last, so it pops first) and
///    concatenate in lane order under the `KOC1/pk` tag:
///    `blake3("KOC1/pk" ‖ e0 ‖ .. ‖ e63)`, byte-identical to `ots.rs`'s
///    `verify_in_domain`.
pub fn emit_recovery(b: &mut ScriptBuilder) -> ScriptBuilderResult<()> {
    for lane in 0..64u64 {
        let byte = (lane / 2) as i64;
        // Digit: slice digest byte `lane/2`, sign-pad, halve by 16.
        b.add_op(OpDup)?; // [.., digest, digest]
        b.add_i64(byte)?;
        b.add_i64(byte + 1)?;
        b.add_op(OpSubstr)?; // [.., digest, byte]
        // A lone byte >= 0x80 parses as a negative script number
        // (sign-magnitude); the zero sign byte keeps it unsigned.
        b.add_data(&[0u8])?;
        b.add_op(OpCat)?;
        // Lane 2k takes the high nibble of byte k, lane 2k+1 the low nibble.
        b.add_op(Op16)?;
        if lane % 2 == 0 {
            b.add_op(OpDiv)?;
        } else {
            b.add_op(OpMod)?;
        }
        b.add_op(OpFromAltStack)?; // [.., digest, d, w]
        b.add_op(OpSwap)?; // [.., digest, w, d]
        emit_lane(b)?; // [.., digest, e]
        b.add_op(OpSwap)?; // [.., e, digest]
    }
    b.add_op(OpDrop)?; // digest spent; main: [e0, .., e63]

    // Fold: park all endpoints (e0 pops first), concatenate in lane order,
    // then prepend the tag.
    for _ in 0..64 {
        b.add_op(OpToAltStack)?;
    }
    b.add_op(OpFromAltStack)?; // acc = e0
    for _ in 0..63 {
        b.add_op(OpFromAltStack)?; // [acc, e]
        b.add_op(OpCat)?; // [acc ‖ e]
    }
    b.add_data(PK_TAG)?; // [acc, tag]
    b.add_op(OpSwap)?;
    b.add_op(OpCat)?; // [tag ‖ e0 ‖ .. ‖ e63]
    b.add_op(OpBlake3)?; // [pk]
    Ok(())
}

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

#[cfg(test)]
pub(crate) mod test_util {
    use kaspa_consensus_core::{
        hashing::sighash::SigHashReusedValuesUnsync,
        tx::{
            CovenantBinding, PopulatedTransaction, ScriptPublicKey, Transaction,
            TransactionInput, TransactionOutpoint, TransactionOutput, UtxoEntry,
        },
    };
    use kaspa_txscript::{
        EngineCtx, EngineFlags, TxScriptEngine, caches::Cache, covenants::CovenantsContext,
        pay_to_script_hash_script,
    };

    /// Node SPK serialization: big-endian version then script. Matches the
    /// engine's `SpkEncoding` and `OpTxOutputSpk` output byte for byte.
    pub fn spk_bytes(spk: &ScriptPublicKey) -> Vec<u8> {
        spk.version().to_be_bytes().into_iter().chain(spk.script().iter().copied()).collect()
    }

    /// A trivial always-true P2SH destination for fixtures.
    pub fn always_true_spk() -> ScriptPublicKey {
        pay_to_script_hash_script(&[kaspa_txscript::opcodes::codes::OpTrue])
    }

    pub fn true_input(outpoint: TransactionOutpoint) -> TransactionInput {
        let redeem = [kaspa_txscript::opcodes::codes::OpTrue];
        let sig = crate::rawscript::push_bytes(&redeem.to_vec());
        TransactionInput::new_with_compute_budget(outpoint, sig, 0, 0)
    }

    /// The covenant input carrying a pre-built signature script.
    pub fn covenant_input(
        outpoint: TransactionOutpoint,
        sig_script: Vec<u8>,
        budget: u16,
    ) -> TransactionInput {
        TransactionInput::new_with_compute_budget(outpoint, sig_script, 0, budget)
    }

    /// Standard one-input-one-covenant-output genesis.
    pub fn genesis_tx(
        outpoint: TransactionOutpoint,
        value: u64,
        spk: ScriptPublicKey,
    ) -> (Transaction, UtxoEntry, TransactionOutpoint) {
        let out = TransactionOutput { value, script_public_key: spk, covenant: None };
        let id = kaspa_consensus_core::hashing::covenant_id::covenant_id(
            outpoint,
            [(0u32, &out)].into_iter(),
        );
        let out = TransactionOutput { covenant: Some(CovenantBinding::new(0, id)), ..out };
        let mut tx = Transaction::new(
            1,
            vec![true_input(outpoint)],
            vec![out],
            0,
            Default::default(),
            0,
            vec![],
        );
        tx.finalize();
        let utxo = UtxoEntry::new(
            value,
            tx.outputs[0].script_public_key.clone(),
            1,
            false,
            Some(id),
        );
        let point = TransactionOutpoint::new(tx.id(), 0);
        (tx, utxo, point)
    }

    pub fn verify_tx(tx: &Transaction, entries: &[UtxoEntry]) -> Result<(), String> {
        verify_tx_units(tx, entries).map(|_| ())
    }

    /// Verify every input through the real engine, returning the script
    /// units used by the final input.
    pub fn verify_tx_units(tx: &Transaction, entries: &[UtxoEntry]) -> Result<u64, String> {
        let populated = PopulatedTransaction::new(tx, entries.to_vec());
        let covenants = CovenantsContext::from_tx(&populated).map_err(|e| e.to_string())?;
        let cache = Cache::new(0);
        let reused = SigHashReusedValuesUnsync::new();
        for (index, input) in tx.inputs.iter().enumerate() {
            let ctx =
                EngineCtx::new(&cache).with_reused(&reused).with_covenants_ctx(&covenants);
            let mut vm = TxScriptEngine::from_transaction_input_with_script_units_limit(
                &populated,
                input,
                index,
                &entries[index],
                ctx,
                EngineFlags::default(),
                input.compute_commit.allowed_script_units(),
            );
            vm.execute().map_err(|e| format!("input {index}: {e}"))?;
            if index == tx.inputs.len() - 1 {
                return Ok(vm.used_script_units().0);
            }
        }
        Ok(0)
    }
}
