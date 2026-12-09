//! The KOC covenants as hand-emitted raw txscripts.
//!
//! The Argent/Silverscript pipeline in `contracts/` compiles the same logic
//! through a generic actor ABI. This module compiles it directly: straight-line
//! [`ScriptBuilder`] emitters, one per contract fragment, with the stack
//! choreography documented at every step. Every emitter keeps its operands in
//! a fixed stack order, so values are reached by `OpDup`/`OpSwap`/`OpOver`
//! and the altstack rather than by position.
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
/// four-byte tail is zero-padded to seven first.
///
/// Two shared constants ride the altstack the whole way, each borrowed by
/// `FromAltStack Dup ToAltStack` at its use site: the running `total` (kept
/// *under* the digest so the digest stays slicable) and the eight-byte
/// low-nibble mask (pushed once instead of once per group; the final group
/// consumes it without re-parking, leaving the altstack exactly as it
/// found it). Each group quotient is reduced `mod 255` before folding, and
/// the final total compares against 480 exactly: the per-group reduction
/// is what makes the residue the exact nibble sum (≤ 210), so the constant-
/// sum argument holds and no other total (225, 735) can satisfy the check.
pub fn emit_digit_sum(b: &mut ScriptBuilder) -> ScriptBuilderResult<()> {
    const MASK8: &[u8] = &[0x0f; 8];
    // total = 0 under the digest: park the digest, seed, fetch it back.
    b.add_op(OpToAltStack)?; // alt: [digest]
    b.add_op(Op0)?; // [total = 0]
    b.add_op(OpFromAltStack)?; // [total, digest]
    b.add_data(MASK8)?;
    b.add_op(OpToAltStack)?; // alt: [digest, mask8]; [total, digest]

    const GROUPS: [(i64, i64); 5] = [(0, 7), (7, 14), (14, 21), (21, 28), (28, 32)];
    for (i, (start, end)) in GROUPS.into_iter().enumerate() {
        let last = i + 1 == GROUPS.len();
        b.add_op(OpDup)?;
        b.add_i64(start)?;
        b.add_i64(end)?;
        b.add_op(OpSubstr)?; // [total, digest, group]
        if end - start < 7 {
            b.add_data(&[0u8; 3])?;
            b.add_op(OpCat)?; // pad the tail group to seven bytes
        }
        b.add_data(&[0u8])?;
        b.add_op(OpCat)?; // sign byte: nonnegative eight-byte number
        b.add_op(OpDup)?; // [total, digest, g8, g8]
        b.add_op(OpFromAltStack)?; // borrow mask8
        if !last {
            b.add_op(OpDup)?;
            b.add_op(OpToAltStack)?; // re-park for the next group
        }
        b.add_op(OpAnd)?; // [total, digest, g8, low8]
        b.add_i64(15)?;
        b.add_op(OpMul)?;
        b.add_op(OpAdd)?;
        b.add_op(Op16)?;
        b.add_op(OpDiv)?; // [total, digest, q]
        b.add_i64(255)?;
        b.add_op(OpMod)?; // exact group sum, <= 210
        // Fold q into the total under the digest: park, add, restore.
        b.add_op(OpSwap)?; // [total, q, digest]
        b.add_op(OpToAltStack)?; // alt: [mask8, digest]
        b.add_op(OpAdd)?; // [total + q]
        b.add_op(OpFromAltStack)?; // [total', digest]
    }
    b.add_op(OpSwap)?; // [digest, total]
    b.add_i64(480)?;
    b.add_op(OpNumEqualVerify)?;
    Ok(())
}

/// Hash one lane: `[.., digit, word] -> [.., endpoint]` with `digit ∈ [0,16)`.
///
/// The endpoint is `H^(15-digit)(word)`. Four one-sided halving levels hash
/// `8/4/2/1` times while the digit's residue stays below `8/4/2/1`, with an
/// unconditional `mod` doing the reduction work the two-sided form once did
/// in an `OpElse`. The digit rides *below* the word the whole way — `OpOver`
/// reaches it at depth two, so it never parks on the altstack and every
/// `OpBlake3` hashes the word in place. The last level consumes the digit:
/// `OpSwap` lifts it above the word, `2 mod` keeps only its low bit, and the
/// hash runs when that bit is clear (15 - digit is odd iff the digit is
/// even). This is `ots.ag`'s `endpoint` with the branch sense flipped to the
/// verifier's forward direction (the signer's version hashes when the
/// digit's bit is *set*; recovery hashes when clear).
pub fn emit_lane(b: &mut ScriptBuilder) -> ScriptBuilderResult<()> {
    // Level 8: hash while bit 3 is clear.
    b.add_op(OpOver)?; // [.., d, w, d]
    b.add_op(Op8)?;
    b.add_op(OpLessThan)?; // [.., d, w, d < 8]
    b.add_op(OpIf)?;
    for _ in 0..8 {
        b.add_op(OpBlake3)?;
    }
    b.add_op(OpEndIf)?;
    // Level 4: hash while bit 2 of d % 8 is clear.
    b.add_op(OpOver)?;
    b.add_op(Op8)?;
    b.add_op(OpMod)?;
    b.add_op(Op4)?;
    b.add_op(OpLessThan)?; // [.., d, w, d % 8 < 4]
    b.add_op(OpIf)?;
    for _ in 0..4 {
        b.add_op(OpBlake3)?;
    }
    b.add_op(OpEndIf)?;
    // Level 2: hash while bit 1 of d % 4 is clear.
    b.add_op(OpOver)?;
    b.add_op(Op4)?;
    b.add_op(OpMod)?;
    b.add_op(Op2)?;
    b.add_op(OpLessThan)?; // [.., d, w, d % 4 < 2]
    b.add_op(OpIf)?;
    b.add_op(OpBlake3)?;
    b.add_op(OpBlake3)?;
    b.add_op(OpEndIf)?;
    // Level 1: the digit itself. Swap it above the word (consuming it),
    // keep the low bit, hash when it is clear.
    b.add_op(OpSwap)?; // [.., w, d]
    b.add_op(Op2)?;
    b.add_op(OpMod)?; // [.., w, d % 2]
    b.add_op(OpNot)?; // true iff the low bit is clear
    b.add_op(OpIf)?;
    b.add_op(OpBlake3)?;
    b.add_op(OpEndIf)?; // [.., endpoint]
    Ok(())
}

// ---------------------------------------------------------------------------
// Recovery
// ---------------------------------------------------------------------------

/// Fold the parked witness words and the digest into the recovered public key.
///
/// Stack on entry: `[.., digest]` (the digest on top of whatever rides
/// below it) with the altstack holding `[.., w63, .., w0]` (`w0` on top —
/// [`vault_sig_script`] parks the words after the witness). Leaves
/// `[.., pk]`, consuming the digest and every word.
///
/// The digest rides the main stack the whole time with the finished
/// endpoints accumulating *below* it. Each lane slices its nibble digit off
/// the digest copy on top, pops its word from the altstack onto the digit,
/// and hashes `[digit, word]` per [`emit_lane`]. The accumulate step parks
/// the digest, concatenates the endpoint onto the running sum, and restores
/// it — four opcodes instead of the old 64 trailing swaps plus a 64-deep
/// park-and-refold at the end. The accumulator is seeded with the empty
/// element (`Op0`), the identity of `OpCat`, parked under the digest once.
/// The result is `blake3("KOC1/pk" ‖ e0 ‖ .. ‖ e63)`, byte-identical to
/// `ots.rs`'s `verify_in_domain`.
pub fn emit_recovery(b: &mut ScriptBuilder) -> ScriptBuilderResult<()> {
    // Seed the accumulator under the digest: "" (the OpCat identity).
    b.add_op(Op0)?; // [.., digest, acc = ""]
    b.add_op(OpSwap)?; // [.., acc, digest]

    for lane in 0..64u64 {
        let byte = (lane / 2) as i64;
        // Digit: slice digest byte `lane/2` off the digest copy on top.
        b.add_op(OpDup)?; // [acc, digest, digest]
        b.add_i64(byte)?;
        b.add_i64(byte + 1)?;
        b.add_op(OpSubstr)?; // [acc, digest, byte]
        if lane % 2 == 0 {
            // High nibble: sign-pad, then halve by 16. A lone byte >= 0x80
            // parses as a negative script number (sign-magnitude); the zero
            // sign byte keeps it unsigned. (The AND-mask shortcut is unsafe
            // here: it would leave the 0x80 bit set for high nibbles.)
            b.add_data(&[0u8])?;
            b.add_op(OpCat)?;
            b.add_op(Op16)?;
            b.add_op(OpDiv)?;
        } else {
            // Low nibble: AND with a one-byte 0x0f mask. Safe exactly
            // because the result is always <= 0x0f and can never carry the
            // sign bit.
            b.add_op(Op15)?; // pushes the one-byte element 0x0f
            b.add_op(OpAnd)?;
        }
        b.add_op(OpFromAltStack)?; // [acc, digest, d, w]
        // The word must be exactly 32 bytes, Argent's
        // `require(proof.length == 2048)`, checked per element instead of
        // per packed proof: an unhashed (digit-15) lane appends its word
        // raw, so unchecked widths would make the recovered key depend on
        // attacker-chosen element boundaries. One size check per lane
        // covers every push encoding (minimal or not).
        b.add_op(OpSize)?; // [acc, digest, d, w, len]
        b.add_i64(32)?;
        b.add_op(OpNumEqualVerify)?; // [acc, digest, d, w]
        emit_lane(b)?; // [acc, digest, e]
        // Accumulate under the digest: park it, cat, restore.
        b.add_op(OpSwap)?; // [acc, e, digest]
        b.add_op(OpToAltStack)?; // alt: [digest]
        b.add_op(OpCat)?; // [acc ‖ e]
        b.add_op(OpFromAltStack)?; // [acc ‖ e, digest]
    }
    b.add_op(OpDrop)?; // digest spent; [e0 ‖ .. ‖ e63]

    b.add_data(PK_TAG)?; // [acc, tag]
    b.add_op(OpSwap)?;
    b.add_op(OpCat)?; // [tag ‖ e0 ‖ .. ‖ e63]
    b.add_op(OpBlake3)?; // [.., pk]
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
    // The duplicated siglen doubles as the end bound, so the length
    // constant is pushed once: start = siglen - L, end = siglen.
    b.add_op(OpTxInputIndex)?; // [.., new_state, idx]
    b.add_op(OpDup)?; // [.., new_state, idx, idx]
    b.add_op(OpTxInputScriptSigLen)?; // [.., new_state, idx, siglen]
    b.add_op(OpDup)?; // [.., new_state, idx, siglen, siglen]
    b.add_i64(script_len)?; // [.., new_state, idx, siglen, siglen, L]
    b.add_op(OpSub)?; // [.., new_state, idx, siglen, start]
    b.add_op(OpSwap)?; // [.., new_state, idx, start, siglen]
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
            CovenantBinding, PopulatedTransaction, ScriptPublicKey, Transaction, TransactionInput,
            TransactionOutpoint, TransactionOutput, UtxoEntry,
        },
    };
    use kaspa_txscript::{
        EngineCtx, EngineFlags, TxScriptEngine, caches::Cache, covenants::CovenantsContext,
        pay_to_script_hash_script,
    };

    /// Node SPK serialization: big-endian version then script. Matches the
    /// engine's `SpkEncoding` and `OpTxOutputSpk` output byte for byte.
    pub fn spk_bytes(spk: &ScriptPublicKey) -> Vec<u8> {
        spk.version()
            .to_be_bytes()
            .into_iter()
            .chain(spk.script().iter().copied())
            .collect()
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
        let out = TransactionOutput {
            value,
            script_public_key: spk,
            covenant: None,
        };
        let id = kaspa_consensus_core::hashing::covenant_id::covenant_id(
            outpoint,
            [(0u32, &out)].into_iter(),
        );
        let out = TransactionOutput {
            covenant: Some(CovenantBinding::new(0, id)),
            ..out
        };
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
            let ctx = EngineCtx::new(&cache)
                .with_reused(&reused)
                .with_covenants_ctx(&covenants);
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
