//! The KOC2 receive-vault covenants as raw txscripts (`receive_vault.ag`).
//!
//! Two scripts:
//!
//! - **Vault** — a state machine over `(guard, min_receive)`. One redeem
//!   script serves both entries, dispatched on witness presence: an empty
//!   witness is `receive` (a state-preserving top-up), anything else is `pay`
//!   (the KOC2 payment with Direct / Receipt / Credit modes). `pay` reuses
//!   the KOC1 machinery from [`crate::rawscript`]: digit sum, 64 recovery
//!   lanes, and the link check with the terminal zero-predecessor fallback.
//! - **Receipt** — the one-shot exit created by a Receipt-mode payment. Its
//!   state is the BLAKE3 hash of the committed ordinary destination script,
//!   and `claim` delivers the full amount to exactly that script.
//!
//! # Vault layout
//!
//! ```text
//!   state template: <guard ‖ min_receive_le: push40>   ; offset 0, 41 bytes
//!   dispatch:       OP_DEPTH == 1 ? receive : pay
//!   receive:        native requires, min_receive > 0, value delta check,
//!                   successor SPK == own input SPK (state is preserved, so
//!                   the P2SH address is unchanged — no self-extraction)
//!   pay witness (bottom→top):
//!     previous, allow, mode, dest, salt, w0..w63
//!   pay:            native requires, sig-script length pin, output shape
//!                   (extra outputs only at zero allowance), mode branch ->
//!                   amount, allowance equation, KOC2
//!                   intent, digest, digit sum, recovery (per-lane word
//!                   width checks), link, successor splice
//! ```
//!
//! The single `previous` copy rides the main-stack bottom the whole pay
//! entry (transcript, link, successor all consume it), with `allow` riding
//! above it through the equation; the altstack parks the rest in exact
//! reverse-fetch order (the only layout one LIFO stack can serve):
//! `state, zero32, words, salt, dest2, mode2, amt`, with the equation
//! re-parking its `amt` copy as widened `amtLE` for the transcript. The
//! vault script bakes the receipt template suffix so a Receipt-mode
//! payment can compute the new receipt's P2SH address on chain.

use crate::ots::{PROOF_BYTES, Word};
use crate::rawscript::{emit_digit_sum, emit_num2bin_le, emit_recovery, push_bytes};
use kaspa_txscript::opcodes::codes::*;
use kaspa_txscript::script_builder::{ScriptBuilder, ScriptBuilderResult};

/// Domain tag of the payment intent, `KOC2/pay`.
const PAY_TAG: &[u8] = b"KOC2/pay";
/// Domain tag of the KOC2 message digest, `KOC2/msg`.
const MSG_TAG: &[u8] = b"KOC2/msg";
/// Domain tag of the key-linking hash, `KOC1/link` (shared across profiles).
const LINK_TAG: &[u8] = b"KOC1/link";

/// Bytes of the vault state template at offset 0: `OpData40 ‖ guard ‖
/// min_receive_le`. Contiguous, so the successor splice is one slice.
const STATE_LEN: i64 = 41;

/// Payment modes, mirroring `advanced::Mode`.
pub const MODE_DIRECT: i64 = 0;
pub const MODE_RECEIPT: i64 = 1;
pub const MODE_CREDIT: i64 = 2;

// ---------------------------------------------------------------------------
// Receipt
// ---------------------------------------------------------------------------

/// Build the receipt redeem script committing to one destination script hash.
///
/// `claim` delivers the receipt's full value to the ordinary script whose
/// BLAKE3 hash is `destination_hash`. No witness, no successor: the receipt
/// dies when claimed.
pub fn build_receipt_redeem(destination_hash: &Word) -> Vec<u8> {
    let mut b = ScriptBuilder::new();
    emit_receipt(&mut b, destination_hash).expect("receipt emits");
    b.drain()
}

/// The receipt template after its state push; baked into the vault script so
/// Receipt-mode payments can compute the receipt's P2SH address on chain.
pub fn receipt_template_suffix() -> Vec<u8> {
    build_receipt_redeem(&[0; 32])[33..].to_vec()
}

fn emit_receipt(b: &mut ScriptBuilder, destination_hash: &Word) -> ScriptBuilderResult<()> {
    b.add_data(destination_hash)?; // state at main-bottom for the whole script

    // `emits none`: no output of this spend may continue the receipt's
    // covenant id, or a receipt could hand its lineage to an arbitrary
    // script. Delivery and termination are independent properties.
    b.add_op(OpTxInputIndex)?;
    b.add_op(OpAuthOutputCount)?;
    b.add_op(Op0)?;
    b.add_op(OpNumEqualVerify)?;

    // zero32 = hash ⊕ hash, parked once and borrowed per use (no 33-byte
    // literals; the receipt must stay tiny).
    b.add_op(OpDup)?;
    b.add_op(OpDup)?;
    b.add_op(OpXor)?; // [hash, zero32]
    b.add_op(OpToAltStack)?; // [hash]

    // The native-spend requires; the destination_hash stays at the
    // main-stack bottom for the final check.
    emit_native_requires(b)?;

    // this.activeInputIndex == 0
    b.add_op(OpTxInputIndex)?;
    b.add_op(Op0)?;
    b.add_op(OpNumEqualVerify)?;

    // At most two inputs; a second input must be an ordinary sponsor. The
    // zero was consumed above, so re-derive it from the hash.
    b.add_op(OpTxInputCount)?;
    b.add_op(Op2)?;
    b.add_op(OpLessThanOrEqual)?;
    b.add_op(OpVerify)?;
    b.add_op(OpTxInputCount)?;
    b.add_op(Op2)?;
    b.add_op(OpNumEqual)?;
    b.add_op(OpIf)?;
    b.add_op(OpTrue)?;
    b.add_op(OpInputCovenantId)?;
    b.add_op(OpFromAltStack)?;
    b.add_op(OpDup)?;
    b.add_op(OpToAltStack)?;
    b.add_op(OpEqualVerify)?;
    b.add_op(OpEndIf)?;

    // Output 0 is unbound, carries the receipt's full value, and pays the
    // committed script.
    b.add_op(Op0)?;
    b.add_op(OpOutputCovenantId)?;
    b.add_op(OpFromAltStack)?; // the last zero borrow consumes it
    b.add_op(OpEqualVerify)?;
    b.add_op(Op0)?;
    b.add_op(OpTxOutputAmount)?;
    b.add_op(OpTxInputIndex)?;
    b.add_op(OpTxInputAmount)?;
    b.add_op(OpNumEqualVerify)?;
    b.add_op(Op0)?;
    b.add_op(OpTxOutputSpk)?;
    b.add_op(OpBlake3)?; // [hash, blake3(spk)]
    b.add_op(OpEqualVerify)?; // both consumed, stack empty

    b.add_op(OpTrue)?;
    Ok(())
}

/// The `native_spend` requires of receive_vault.ag, stack-neutral, using the
/// executing input's index everywhere. The zero literal is baked once.
fn emit_native_requires(b: &mut ScriptBuilder) -> ScriptBuilderResult<()> {
    b.add_op(OpTxVersion)?;
    b.add_op(OpTrue)?;
    b.add_op(OpNumEqualVerify)?;

    b.add_op(OpTxLockTime)?;
    b.add_op(Op0)?;
    b.add_op(OpNumEqualVerify)?;

    b.add_op(OpTxInputIndex)?;
    b.add_op(OpTxInputSeq)?;
    b.add_op(Op0)?;
    b.add_op(Op8)?;
    b.add_op(OpNum2Bin)?;
    b.add_op(OpEqualVerify)?;

    b.add_op(OpTxSubnetId)?;
    b.add_data(&[0u8; 20])?;
    b.add_op(OpEqualVerify)?;

    b.add_op(OpTxGas)?;
    b.add_op(Op0)?;
    b.add_op(OpNumEqualVerify)?;

    b.add_op(OpTxPayloadLen)?;
    b.add_op(Op0)?;
    b.add_op(OpNumEqualVerify)?;

    // OpInputCovenantId(i) != zero: borrow the parked zero32 (leave a copy).
    b.add_op(OpTxInputIndex)?;
    b.add_op(OpInputCovenantId)?;
    b.add_op(OpFromAltStack)?;
    b.add_op(OpDup)?;
    b.add_op(OpToAltStack)?;
    b.add_op(OpEqual)?;
    b.add_op(OpNot)?;
    b.add_op(OpVerify)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Vault
// ---------------------------------------------------------------------------

/// Build the KOC2 vault redeem script. Two-pass fixed point (the successor
/// check bakes the script's own length as a constant).
pub fn build_receive_vault_redeem(guard: &Word, min_receive: u64) -> Vec<u8> {
    build_receive_vault_with_sites(guard, min_receive).0
}

/// Bound shared by the builders: values at or above 2^63 parse as negative
/// script numbers little-endian, which would brick the on-chain checks
/// (`min_receive > 0` reads false). Same bound as `advanced::Pay`.
const MAX_STATE_VALUE: u64 = kaspa_consensus_core::constants::MAX_SOMPI;

/// The redeem plus the byte offsets of every baked guard literal (test
/// oracle for the successor splice).
pub fn build_receive_vault_with_sites(guard: &Word, min_receive: u64) -> (Vec<u8>, Vec<usize>) {
    assert!(
        (1..=MAX_STATE_VALUE).contains(&min_receive),
        "min_receive must be a positive script number"
    );
    let mut len = 0xFFFFi64;
    loop {
        let mut b = ScriptBuilder::new();
        let mut sites = Vec::new();
        emit_vault(&mut b, guard, min_receive, len, &mut sites).expect("receive vault emits");
        let script = b.drain();
        if script.len() as i64 == len {
            return (script, sites);
        }
        len = script.len() as i64;
    }
}

/// The witness pushes for `pay` (bottom→top), matching the parking plan.
/// Every signed field appears exactly once; the script duplicates each
/// internally, so the bytes the signature covers and the bytes every check
/// consumes are the same by construction. `destination` is the versioned
/// SPK bytes for Direct / Receipt, or the 32-byte receiver covenant ID for
/// Credit. `allowance` travels as 8 raw little-endian bytes (a positive
/// script number below 2^63), `mode` as one raw byte: both fixed-width, so
/// the word pushes start at a script-computable offset.
pub fn receive_vault_witness_pushes(
    previous: &Word,
    salt: &Word,
    proof: &[u8],
    allowance: u64,
    mode: i64,
    destination: &[u8],
) -> Vec<Vec<u8>> {
    assert_eq!(
        proof.len(),
        PROOF_BYTES,
        "KOC1/KOC2 proofs are exactly 2048 bytes"
    );
    assert!(
        allowance <= MAX_STATE_VALUE,
        "allowance must stay a positive script number"
    );
    assert!((0..=2).contains(&mode), "mode is 0, 1 or 2");
    let mut pushes = Vec::with_capacity(69);
    pushes.push(previous.to_vec()); // the rider: transcript, link, successor
    pushes.push(allowance.to_le_bytes().to_vec());
    pushes.push(vec![mode as u8]);
    pushes.push(destination.to_vec());
    pushes.push(salt.to_vec());
    for i in 0..64 {
        let word: Word = proof[32 * i..32 * i + 32].try_into().expect("32-byte word");
        pushes.push(word.to_vec());
    }
    pushes
}

/// Assemble the full P2SH signature script for a `pay` witness.
pub fn receive_vault_sig_script(
    redeem: &[u8],
    previous: &Word,
    salt: &Word,
    proof: &[u8],
    allowance: u64,
    mode: i64,
    destination: &[u8],
) -> Vec<u8> {
    let mut script = Vec::new();
    for push in receive_vault_witness_pushes(previous, salt, proof, allowance, mode, destination) {
        script.extend_from_slice(&push_bytes(&push));
    }
    script.extend_from_slice(&push_bytes(redeem));
    script
}

/// The state's fixed pieces are build-time constants (they are the state
/// template itself), so each use site simply bakes them: a 33-byte guard
/// literal or a 9-byte `min_receive` literal. The altstack keeps only the
/// witness, parked in reverse-fetch order, plus the never-touched state.
fn emit_guard(
    b: &mut ScriptBuilder,
    guard: &Word,
    sites: &mut Vec<usize>,
) -> ScriptBuilderResult<()> {
    sites.push(b.script().len() + 1); // the 32 literal bytes, past the OpData32 opcode
    b.add_data(guard)?;
    Ok(())
}

fn emit_min_receive(b: &mut ScriptBuilder, min_receive: u64) -> ScriptBuilderResult<()> {
    b.add_data(&min_receive.to_le_bytes())?;
    Ok(())
}

/// Push `idx+1` (a receiver's input index) for the executing input's index.
fn emit_receiver_index(b: &mut ScriptBuilder) -> ScriptBuilderResult<()> {
    b.add_op(OpTxInputIndex)?;
    b.add_op(OpTrue)?;
    b.add_op(OpAdd)?;
    Ok(())
}

/// The `receive` entry. Stack on entry: `[state]`, and the whole altstack is
/// empty. The state stays at the main-stack bottom; every check above it.
fn emit_receive_entry(b: &mut ScriptBuilder) -> ScriptBuilderResult<()> {
    // Park zero32 = (state ⊕ state)[0..32] for the native requires; the
    // state element stays at the main-stack bottom.
    b.add_op(OpDup)?;
    b.add_op(OpDup)?;
    b.add_op(OpXor)?; // [state, zero40]
    b.add_op(OpDup)?;
    b.add_op(Op0)?;
    b.add_i64(32)?;
    b.add_op(OpSubstr)?; // [state, zero40, zero32]
    b.add_op(OpNip)?; // [state, zero32]
    b.add_op(OpToAltStack)?; // [state]

    emit_native_requires(b)?; // [state]

    // min_receive > 0: slice a state copy (OpSubstr consumes its source, so
    // duplicate twice), park the number.
    b.add_op(OpDup)?;
    b.add_op(OpDup)?;
    b.add_i64(32)?;
    b.add_i64(40)?;
    b.add_op(OpSubstr)?; // [state, state, min_recv] — the LE8 slice is a valid positive script number
    b.add_op(OpDup)?;
    b.add_op(Op0)?;
    b.add_op(OpGreaterThan)?;
    b.add_op(OpVerify)?;
    b.add_op(OpToAltStack)?; // park min_recv
    b.add_op(OpDrop)?; // the remaining state copy

    // Exactly one authorized output: the vault continuation.
    b.add_op(OpTxInputIndex)?;
    b.add_op(OpAuthOutputCount)?;
    b.add_op(OpTrue)?;
    b.add_op(OpNumEqualVerify)?;

    // next.value - self.value >= min_receive
    b.add_op(OpTxInputIndex)?;
    b.add_op(Op0)?;
    b.add_op(OpAuthOutputIdx)?; // [auth]
    b.add_op(OpDup)?;
    b.add_op(OpTxOutputAmount)?; // [auth, next_value]
    b.add_op(OpTxInputIndex)?;
    b.add_op(OpTxInputAmount)?; // [auth, next_value, self_value]
    b.add_op(OpSub)?; // [auth, delta]
    b.add_op(OpFromAltStack)?; // min_recv
    b.add_op(OpSwap)?; // [auth, min_recv, delta]
    b.add_op(OpLessThanOrEqual)?; // min_recv <= delta
    b.add_op(OpVerify)?; // [auth]

    // State is preserved, so the successor P2SH equals this input's own SPK.
    b.add_op(OpTxOutputSpk)?; // [spk_out]
    b.add_op(OpTxInputIndex)?;
    b.add_op(OpTxInputSpk)?; // [spk_out, spk_in]
    b.add_op(OpEqualVerify)?;

    b.add_op(OpDrop)?; // state
    b.add_op(OpTrue)?;
    Ok(())
}

/// The `pay` entry prologue: derive the zero, run the native requires,
/// park the words/salt/dest1/mode2, and pin the signature-script length:
/// leaving `[prev, allow, mode1]` on main for the dispatch.
///
/// Stack on entry (witness plus the state push):
/// `[prev, allow, mode, dest, salt, w0..w63, state]`.
fn emit_pay_prologue(b: &mut ScriptBuilder, script_len: i64) -> ScriptBuilderResult<()> {
    // Park the state; derive zero32 from a dup (guard ⊕ guard, sliced).
    b.add_op(OpDup)?; // [.., state, state]
    b.add_op(OpToAltStack)?; // alt: [state]; [.., state]
    b.add_op(OpDup)?;
    b.add_op(OpDup)?;
    b.add_op(OpXor)?; // [.., state, zero40]
    b.add_op(Op0)?;
    b.add_i64(32)?;
    b.add_op(OpSubstr)?; // [.., state, zero32]
    b.add_op(OpNip)?; // [.., zero32]
    // Stays parked for the whole pay entry: the link fallback fetches it
    // as its zero (prev ⊕ prev would cost the same but more bytes).
    b.add_op(OpToAltStack)?; // alt: [state, zero32]

    // native_spend on the pay path too.
    emit_native_requires(b)?;

    // Park the words (w63 first so lane 0 pops w0), then the salt.
    for _ in 0..64 {
        b.add_op(OpToAltStack)?;
    }
    b.add_op(OpToAltStack)?; // salt; alt: [state, zero32, w.., salt]

    // Signature-script length pin: five field pushes (previous 33, allowance
    // 9, mode 2, destination 1 + len, salt 33), 64 word pushes, and the
    // redeem push (3 + script_len); expected = 78 + len + 2112 + 3 +
    // script_len. Together with the per-lane word-width checks in
    // [`emit_recovery`] this closes non-minimal re-encodings of any push.
    // [prev, allow, mode, dest]
    b.add_op(OpSize)?; // [.., dest, dl]
    b.add_i64(78 + 64 * 33 + 3)?;
    b.add_op(OpAdd)?; // [.., dest, dl + 2193]
    b.add_i64(script_len)?;
    b.add_op(OpAdd)?; // [.., dest, expected]
    b.add_op(OpTxInputIndex)?;
    b.add_op(OpTxInputScriptSigLen)?; // [.., dest, expected, actual]
    b.add_op(OpNumEqualVerify)?; // [.., dest]

    // Park dest1 (fetched first, by the mode branch). mode1 survives the
    // dispatch on main and parks below the branch amount at the convergent
    // point, so the transcript reads amt, allow, mode2, dest2 in exact
    // LIFO order.
    b.add_op(OpToAltStack)?; // dest1; alt: [.., salt, dest1]
    // main: [prev, allow, mode1]

    // Output shape: the canonical pay emits exactly two outputs (vault
    // continuation + payment or receipt). Sponsored or batched pays carry
    // extra outputs, which may only ride along at zero allowance: the
    // value equation then pins every sompi of this input to its own
    // outputs, so anything beyond them must be funded by another input.
    // At a positive allowance an appended output would drain the signed
    // allowance as fee.
    b.add_op(OpTxOutputCount)?;
    b.add_op(Op2)?;
    b.add_op(OpNumEqual)?; // [prev, allow, mode1, eq]
    b.add_op(OpIf)?;
    // Canonical shape: allowance may fund the fee.
    b.add_op(OpElse)?;
    // Extra outputs: only sound with no fee margin to drain.
    b.add_op(OpOver)?; // [prev, allow, mode1, allow]
    b.add_op(Op0)?;
    b.add_op(OpNumEqualVerify)?; // [prev, allow, mode1]
    b.add_op(OpEndIf)?;
    Ok(())
}

/// One payment mode branch. Each consumes `dest1` and leaves `amount` on
/// main for the allowance equation and the intent.
fn emit_mode_branches(b: &mut ScriptBuilder) -> ScriptBuilderResult<()> {
    // Dispatch on mode1.
    b.add_op(OpDup)?;
    b.add_op(OpTrue)?;
    b.add_op(OpNumEqual)?;
    b.add_op(OpIf)?;
    emit_receipt_mode(b)?;
    b.add_op(OpElse)?;
    b.add_op(OpDup)?;
    b.add_op(Op2)?;
    b.add_op(OpNumEqual)?;
    b.add_op(OpIf)?;
    emit_credit_mode(b)?;
    b.add_op(OpElse)?;
    b.add_op(OpDup)?; // test a copy; mode1 survives for the convergent park
    b.add_op(Op0)?;
    b.add_op(OpNumEqualVerify)?;
    emit_direct_mode(b)?;
    b.add_op(OpEndIf)?;
    b.add_op(OpEndIf)?;
    // All three branches converge with [prev, allow, mode1, amount] and
    // dest2 parked. Park the mode byte below the amount; the transcript
    // reads amt, allow, mode2, dest2 in exact LIFO order.
    b.add_op(OpSwap)?; // [prev, allow, amount, mode1]
    b.add_op(OpToAltStack)?; // mode2 (below the amount); [prev, allow, amount]
    b.add_op(OpToAltStack)?; // amt: [prev, allow]
    Ok(())
}

/// Direct (mode 0): the payment output follows the vault's continuation
/// output, is unbound, and pays exactly the witnessed destination script.
/// Enters `[prev, allow]`, leaves `[prev, allow, amount]` with `amt` parked
/// for the intent.
fn emit_direct_mode(b: &mut ScriptBuilder) -> ScriptBuilderResult<()> {
    b.add_op(OpTxInputIndex)?;
    b.add_op(OpAuthOutputCount)?;
    b.add_op(OpTrue)?;
    b.add_op(OpNumEqualVerify)?;

    // payee = OpAuthOutputIdx(i, 0) + 1
    b.add_op(OpTxInputIndex)?;
    b.add_op(Op0)?;
    b.add_op(OpAuthOutputIdx)?;
    b.add_op(OpTrue)?;
    b.add_op(OpAdd)?; // [payee]

    // OpOutputCovenantId(payee) == zero
    b.add_op(OpDup)?;
    b.add_data(&[0u8; 32])?; // [payee, payee, zero32]
    b.add_op(OpSwap)?; // [payee, zero32, payee]
    b.add_op(OpOutputCovenantId)?; // [payee, zero32, cov]
    b.add_op(OpEqualVerify)?; // [payee]

    // outputs[payee].scriptPubKey == destination. Fetch dest1, re-park a
    // dest2 copy for the intent tail, consume dest1 in the compare.
    b.add_op(OpDup)?; // [payee, payee]
    b.add_op(OpFromAltStack)?; // dest1: [payee, payee, dest]
    b.add_op(OpDup)?;
    b.add_op(OpToAltStack)?; // park dest2 for the intent tail
    b.add_op(OpSwap)?; // [payee, dest, payee]
    b.add_op(OpTxOutputSpk)?; // [payee, dest, spk]
    b.add_op(OpEqualVerify)?; // [payee]

    // amount = outputs[payee].value, parked for the intent.
    b.add_op(OpTxOutputAmount)?; // [amount]
    Ok(())
}

/// Receipt (mode 1): the vault authorizes one receipt output (after its own
/// continuation) whose SPK is the receipt template keyed to
/// `blake3(destination)`; `amount` is that output's value.
fn emit_receipt_mode(b: &mut ScriptBuilder) -> ScriptBuilderResult<()> {
    b.add_op(OpTxInputIndex)?;
    b.add_op(OpAuthOutputCount)?;
    b.add_op(Op2)?;
    b.add_op(OpNumEqualVerify)?;

    // destination.length >= 2. Fetch dest1, re-park a dest2 copy for the
    // intent tail, check the length, keep dest1 for the hash.
    b.add_op(OpFromAltStack)?; // dest1
    b.add_op(OpDup)?;
    b.add_op(OpToAltStack)?; // park dest2 for the intent tail
    b.add_op(OpDup)?;
    b.add_op(OpSize)?; // [dest, dest, len]
    b.add_op(Op2)?;
    b.add_op(OpGreaterThanOrEqual)?; // len >= 2
    b.add_op(OpVerify)?;
    b.add_op(OpNip)?; // [dest]

    // receipt output index = OpAuthOutputIdx(i, 1)
    b.add_op(OpTxInputIndex)?;
    b.add_op(OpTrue)?;
    b.add_op(OpAuthOutputIdx)?; // [dest, r]
    b.add_op(OpToAltStack)?; // [dest]

    // expected receipt SPK = P2SH(0x20 ‖ blake3(dest) ‖ RECEIPT_SUFFIX)
    b.add_op(OpBlake3)?; // [blake3(dest)]
    b.add_data(&[0x20])?;
    b.add_op(OpSwap)?;
    b.add_op(OpCat)?; // [0x20 ‖ blake3(dest)]
    b.add_data(&receipt_template_suffix())?;
    b.add_op(OpCat)?; // receipt script
    b.add_op(OpBlake2b)?;
    b.add_data(&[0x87])?;
    b.add_op(OpCat)?;
    b.add_data(crate::rawscript::P2SH_SPK_PREFIX)?;
    b.add_op(OpSwap)?;
    b.add_op(OpCat)?; // [expected_spk]

    b.add_op(OpFromAltStack)?; // [expected_spk, r]
    b.add_op(OpTxOutputSpk)?;
    b.add_op(OpEqualVerify)?;

    // amount = outputs[r].value, parked for the intent.
    b.add_op(OpTxInputIndex)?;
    b.add_op(OpTrue)?;
    b.add_op(OpAuthOutputIdx)?;
    b.add_op(OpTxOutputAmount)?; // [amount]
    Ok(())
}

/// Credit (mode 2): the very next input is another covenant vault whose
/// single authorized output pays its own script; `destination` names that
/// receiver's covenant ID, and `amount` is the credited value delta.
fn emit_credit_mode(b: &mut ScriptBuilder) -> ScriptBuilderResult<()> {
    b.add_op(OpTxInputIndex)?;
    b.add_op(OpAuthOutputCount)?;
    b.add_op(OpTrue)?;
    b.add_op(OpNumEqualVerify)?;

    // cov(receiver) != zero, != own id
    emit_receiver_index(b)?;
    b.add_op(OpInputCovenantId)?; // [covr]
    // zero = covr ⊕ covr (no baked literal); four copies — Xor eats two,
    // Equal pairs one, one survives for the destination compare below
    b.add_op(OpDup)?;
    b.add_op(OpDup)?;
    b.add_op(OpDup)?;
    b.add_op(OpXor)?;
    b.add_op(OpEqual)?;
    b.add_op(OpNot)?;
    b.add_op(OpVerify)?; // [covr]
    b.add_op(OpTxInputIndex)?;
    b.add_op(OpInputCovenantId)?; // [covr, own]
    b.add_op(OpEqual)?;
    b.add_op(OpNot)?;
    b.add_op(OpVerify)?;

    // destination == the receiver's covenant id. Fetch dest1, re-park a
    // dest2 copy for the intent tail, consume dest1 in the compare.
    b.add_op(OpFromAltStack)?; // dest1
    b.add_op(OpDup)?;
    b.add_op(OpToAltStack)?; // park dest2 for the intent tail
    emit_receiver_index(b)?;
    b.add_op(OpInputCovenantId)?; // [dest, covr]
    b.add_op(OpEqualVerify)?;

    // One authorized output paying the receiver's own script.
    emit_receiver_index(b)?;
    b.add_op(OpAuthOutputCount)?;
    b.add_op(OpTrue)?;
    b.add_op(OpNumEqualVerify)?;

    emit_receiver_index(b)?;
    b.add_op(Op0)?;
    b.add_op(OpAuthOutputIdx)?; // [credited]
    b.add_op(OpDup)?;
    b.add_op(OpTxOutputSpk)?; // [credited, spk_out]
    emit_receiver_index(b)?;
    b.add_op(OpTxInputSpk)?; // [credited, spk_out, spk_in]
    b.add_op(OpEqualVerify)?; // [credited]

    // amount = outputs[credited].value - inputs[receiver].value, parked
    // for the intent.
    b.add_op(OpTxOutputAmount)?;
    emit_receiver_index(b)?;
    b.add_op(OpTxInputAmount)?;
    b.add_op(OpSub)?; // [amount]
    Ok(())
}

/// After the mode branch: `amount > 0`, the allowance equation, and the
/// KOC2 intent transcript. Enters with `[prev, allow]` on main and the
/// branch-parked `amt` on the altstack top; leaves `[prev, intent]`.
///
/// The equation parks the `allow` rider (below the branch's `amt` copy) so
/// the transcript fetches read `amt, allow, mode2, dest2` in LIFO order;
/// `previous` stays a main-bottom rider throughout: spliced into the
/// transcript with a dup, not consumed.
fn emit_intent(
    b: &mut ScriptBuilder,
    guard: &Word,
    min_receive: u64,
    sites: &mut Vec<usize>,
) -> ScriptBuilderResult<()> {
    // amount > 0 (a credit-mode difference can be zero or negative).
    b.add_op(OpFromAltStack)?; // amt: [prev, allow, amt]
    b.add_op(OpDup)?;
    b.add_op(Op0)?;
    b.add_op(OpGreaterThan)?;
    b.add_op(OpVerify)?; // [prev, allow, amt]
    // self.value - next.value - amount == allowance. Widen and park the
    // transcript pair up front — allowLE below amtLE, matching the
    // transcript's byte order — then run the math on the remaining single
    // amt; the compare reaches the allow rider with OpOver (no park).
    b.add_op(OpOver)?; // [prev, allow, amt, allowC]
    b.add_op(OpDup)?; // allowance >= 0, checked once here
    b.add_op(Op0)?;
    b.add_op(OpGreaterThanOrEqual)?;
    b.add_op(OpVerify)?;
    emit_num2bin_le(b, 8)?; // [prev, allow, amt, allowLE]
    b.add_op(OpToAltStack)?; // park allowLE; [prev, allow, amt]
    b.add_op(OpDup)?;
    emit_num2bin_le(b, 8)?; // [prev, allow, amt, amtLE]
    b.add_op(OpToAltStack)?; // park amtLE; [prev, allow, amt]
    b.add_op(OpTxInputIndex)?;
    b.add_op(OpTxInputAmount)?; // [prev, allow, amt, self]
    b.add_op(OpTxInputIndex)?;
    b.add_op(Op0)?;
    b.add_op(OpAuthOutputIdx)?;
    b.add_op(OpTxOutputAmount)?; // [prev, allow, amt, self, next]
    b.add_op(OpSub)?;
    b.add_op(OpSwap)?;
    b.add_op(OpSub)?; // [prev, allow, diff]
    b.add_op(OpOver)?; // [prev, allow, diff, allow]
    b.add_op(OpNumEqualVerify)?; // [prev, allow]

    // intent = "KOC2/pay" ‖ id ‖ guard ‖ previous ‖ LE64(min_recv)
    //          ‖ LE64(amount) ‖ LE64(allowance) ‖ u8(mode) ‖ destination
    b.add_data(PAY_TAG)?;
    b.add_op(OpTxInputIndex)?;
    b.add_op(OpInputCovenantId)?;
    b.add_op(OpCat)?;
    emit_guard(b, guard, sites)?;
    b.add_op(OpCat)?; // [prev, allow, acc]
    // previous != zero (five rider copies: Xor eats two, Equal pairs one
    // with zero, one splices, one keeps riding), then splice it in, ending
    // with the accumulator back above the allow rider.
    b.add_op(OpToAltStack)?; // park acc; [prev, allow]
    b.add_op(OpSwap)?; // [allow, prev]
    b.add_op(OpDup)?;
    b.add_op(OpDup)?;
    b.add_op(OpDup)?;
    b.add_op(OpDup)?;
    b.add_op(OpXor)?;
    b.add_op(OpEqual)?;
    b.add_op(OpNot)?;
    b.add_op(OpVerify)?; // [allow, prev, prev]
    b.add_op(OpToAltStack)?; // park the prevT splice copy; [allow, prev]
    b.add_op(OpFromAltStack)?; // prevT: [allow, prev, prevT]
    b.add_op(OpFromAltStack)?; // acc: [allow, prev, prevT, acc]
    b.add_op(OpSwap)?;
    b.add_op(OpCat)?; // [allow, prev, acc‖prevT]
    // min_receive > 0 on the pay path, then its LE64 into the transcript.
    emit_min_receive(b, min_receive)?;
    b.add_op(OpDup)?; // the LE8 literal is a valid positive script number
    b.add_op(Op0)?;
    b.add_op(OpGreaterThan)?;
    b.add_op(OpVerify)?;
    b.add_op(OpCat)?; // [prev, allow, acc‖min_recv]
    // LE64(amount) and LE64(allowance): both widened and parked at the
    // equation in byte order — plain cats.
    b.add_op(OpFromAltStack)?; // amtLE
    b.add_op(OpCat)?; // [.., acc‖amtLE]
    b.add_op(OpFromAltStack)?; // allowLE
    b.add_op(OpCat)?; // [.., acc‖allowLE]
    // u8(mode)
    b.add_op(OpFromAltStack)?; // mode2
    emit_num2bin_le(b, 1)?;
    b.add_op(OpCat)?;
    // destination tail
    b.add_op(OpFromAltStack)?; // dest2
    b.add_op(OpCat)?; // [allow, prev, intent]
    // Drop the spent allow rider from the bottom and restore the pair.
    b.add_op(OpToAltStack)?; // park intent; [allow, prev]
    b.add_op(OpSwap)?; // [prev, allow]
    b.add_op(OpDrop)?; // [prev]
    b.add_op(OpFromAltStack)?; // [prev, intent]
    Ok(())
}

/// The KOC2 link check with the terminal fallback, plus `previous != guard`.
/// Enters with the `[prev, pk]` rider pair and ends with `[prev]`; the
/// successor consumes the rider. The guard literal is baked at each
/// comparison site (three per script, all patched by the successor splice).
fn emit_koc2_link(
    b: &mut ScriptBuilder,
    guard: &Word,
    sites: &mut Vec<usize>,
) -> ScriptBuilderResult<()> {
    // One guard literal total: the comparison retains a copy on main across
    // the branch (Swap Over Equal), and `previous != guard` is enforced on
    // both accepting paths. The fallback's zero comes from the prologue's
    // parked zero32 — prev ⊕ prev and the oracle's [0; 32] are the same 32
    // bytes. `zero32` must therefore stay parked until here.
    b.add_op(OpDup)?; // pk spare: [prev, pk, pkS]
    b.add_op(OpToAltStack)?; // alt: [.., zero32, pkS]; [prev, pk]
    b.add_op(OpToAltStack)?; // park pk; alt: [.., pkS, pk]; [prev]
    b.add_op(OpDup)?;
    b.add_op(OpDup)?; // [prev, prev, prev]
    b.add_op(OpFromAltStack)?; // pk: [prev, prev, prev, pk]
    b.add_op(OpSwap)?; // [prev, prev, pk, prev]
    b.add_data(LINK_TAG)?;
    b.add_op(OpSwap)?;
    b.add_op(OpCat)?; // [prev, prev, pk, tag‖prev]
    b.add_op(OpSwap)?;
    b.add_op(OpCat)?;
    b.add_op(OpBlake3)?; // [prev, prev, cand1]
    emit_guard(b, guard, sites)?; // [prev, prev, cand1, guard]
    b.add_op(OpSwap)?; // [prev, prev, guard, cand1]
    b.add_op(OpOver)?; // retain a guard copy: [prev, prev, guard, cand1, guard]
    b.add_op(OpEqual)?; // [prev, prev, guard, bool]
    b.add_op(OpIf)?;
    // cand1 matched: previous != guard.
    b.add_op(OpEqual)?;
    b.add_op(OpNot)?;
    b.add_op(OpVerify)?; // [prev]
    b.add_op(OpElse)?;
    // Terminal fallback: link(zero32, pk) == guard, then previous != guard.
    b.add_op(OpDup)?; // guard spare: [prev, prev, guard, guard]
    b.add_op(OpFromAltStack)?; // pkS: [prev, prev, guard, guard, pkS]
    b.add_op(OpFromAltStack)?; // zero32: [.., pkS, zero32]
    b.add_data(LINK_TAG)?;
    b.add_op(OpSwap)?;
    b.add_op(OpCat)?; // [.., pkS, tag‖zero32]
    b.add_op(OpSwap)?;
    b.add_op(OpCat)?;
    b.add_op(OpBlake3)?; // [prev, prev, guard, guard, cand2]
    b.add_op(OpEqualVerify)?; // cand2 == guard: [prev, prev, guard]
    b.add_op(OpEqual)?;
    b.add_op(OpNot)?;
    b.add_op(OpVerify)?; // previous != guard: [prev]
    b.add_op(OpEndIf)?;
    Ok(())
}

/// The successor check: the first authorized output must carry the P2SH of
/// this script with the guard re-keyed to `previous` everywhere — the state
/// template *and* every baked guard literal (offsets recorded in
/// `guard_sites` during emission). `min_receive` literals keep their value,
/// so they need no patch. Enters with the `[prev]` rider; the rider is
/// duplicated onto the altstack (one copy per splice site) and consumed.
fn emit_koc2_successor(
    b: &mut ScriptBuilder,
    script_len: i64,
    guard_sites: &[usize],
) -> ScriptBuilderResult<()> {
    let mut sites: Vec<i64> = guard_sites.iter().map(|s| *s as i64).collect();
    sites.sort_unstable();
    debug_assert!(sites.first().is_none_or(|s| *s >= STATE_LEN));

    // Park prevS once per use (the state template plus every guard patch),
    // then drop the spent rider.
    for _ in 0..sites.len() + 1 {
        b.add_op(OpDup)?;
        b.add_op(OpToAltStack)?;
    }
    b.add_op(OpDrop)?; // []

    // own script from the signature script tail.
    b.add_op(OpTxInputIndex)?;
    b.add_op(OpDup)?;
    b.add_op(OpTxInputScriptSigLen)?;
    b.add_i64(script_len)?;
    b.add_op(OpSub)?;
    b.add_op(OpDup)?;
    b.add_i64(script_len)?;
    b.add_op(OpAdd)?;
    b.add_op(OpTxInputScriptSigSubstr)?; // [own]
    // min_receive = own[33..41], kept on main below the work.
    b.add_op(OpDup)?;
    b.add_i64(33)?;
    b.add_i64(41)?;
    b.add_op(OpSubstr)?; // [own, min_recv]

    // state' = 0x28 ‖ prevS ‖ min_receive (park the partial, append mr).
    b.add_op(OpFromAltStack)?; // prevS
    b.add_data(&[STATE_LEN as u8 - 1])?; // the OpData40 opcode byte
    b.add_op(OpSwap)?;
    b.add_op(OpCat)?; // [own, mr, 0x28 ‖ prevS]
    b.add_op(OpSwap)?;
    b.add_op(OpCat)?; // [own, acc = state']

    // Walk own from offset STATE_LEN, splicing prevS in at every guard site.
    let mut cursor = STATE_LEN;
    for site in sites.into_iter().chain(std::iter::once(script_len)) {
        b.add_op(OpToAltStack)?; // park acc
        b.add_op(OpDup)?; // keep own for the next segment
        b.add_i64(cursor)?;
        b.add_i64(site)?;
        b.add_op(OpSubstr)?; // [own, segment]
        b.add_op(OpFromAltStack)?; // [own, segment, acc]
        b.add_op(OpSwap)?;
        b.add_op(OpCat)?; // [own, acc ‖ segment]
        if site < script_len {
            b.add_op(OpFromAltStack)?; // prevS for this patch
            b.add_op(OpCat)?; // [own, acc ‖ prevS]
        }
        cursor = site + 32;
    }
    b.add_op(OpNip)?; // own spent by the last slice, below the acc
    b.add_op(OpBlake2b)?;
    b.add_data(&[0x87])?;
    b.add_op(OpCat)?;
    b.add_data(crate::rawscript::P2SH_SPK_PREFIX)?;
    b.add_op(OpSwap)?;
    b.add_op(OpCat)?;
    b.add_op(OpTxInputIndex)?;
    b.add_op(Op0)?;
    b.add_op(OpAuthOutputIdx)?;
    b.add_op(OpTxOutputSpk)?;
    b.add_op(OpEqualVerify)?;
    Ok(())
}

/// Emit the complete KOC2 vault script; `script_len` is the baked self-length.
fn emit_vault(
    b: &mut ScriptBuilder,
    guard: &Word,
    min_receive: u64,
    script_len: i64,
    sites_out: &mut Vec<usize>,
) -> ScriptBuilderResult<()> {
    // State template: push40(guard ‖ min_receive_le). add_data picks
    // OpData40 (0x28) for the 40-byte payload.
    let mut state = guard.to_vec();
    state.extend_from_slice(&min_receive.to_le_bytes());
    b.add_data(&state)?;

    // Dispatch on witness presence: an empty witness is `receive`.
    b.add_op(OpDepth)?;
    b.add_op(OpTrue)?;
    b.add_op(OpNumEqual)?;
    b.add_op(OpIf)?;
    emit_receive_entry(b)?;
    b.add_op(OpElse)?;
    emit_pay_prologue(b, script_len)?;
    let mut guard_sites = Vec::new();
    emit_mode_branches(b)?;
    emit_intent(b, guard, min_receive, &mut guard_sites)?;
    // digest = blake3("KOC2/msg" ‖ salt ‖ intent)
    b.add_data(MSG_TAG)?;
    b.add_op(OpSwap)?;
    b.add_op(OpFromAltStack)?; // salt
    b.add_op(OpSwap)?;
    b.add_op(OpCat)?;
    b.add_op(OpCat)?;
    b.add_op(OpBlake3)?; // [digest]
    emit_digit_sum(b)?;
    emit_recovery(b)?; // [pk]
    emit_koc2_link(b, guard, &mut guard_sites)?;
    sites_out.extend(guard_sites.iter().copied());
    emit_koc2_successor(b, script_len, &guard_sites)?;
    b.add_op(OpTrue)?;
    b.add_op(OpEndIf)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ots::link;
    use crate::rawscript::test_util::{
        always_true_spk, covenant_input, genesis_tx, spk_bytes, true_input, verify_tx,
        verify_tx_units,
    };
    use crate::{advanced::Mode, ots::SigningKey};
    use kaspa_consensus_core::tx::TransactionId;
    use kaspa_consensus_core::tx::{
        CovenantBinding, ScriptPublicKey, Transaction, TransactionOutpoint, TransactionOutput,
        UtxoEntry,
    };
    use kaspa_txscript::pay_to_script_hash_script;

    const INITIAL: u64 = 1_000_000_000;
    const DEPOSIT: u64 = 400_000_000;
    const PAYMENT: u64 = 300_000_000;
    const FEE: u64 = 50_000;
    const MIN_RECEIVE: u64 = 100_000_000;

    fn funding_point(id: u8, index: u32) -> TransactionOutpoint {
        TransactionOutpoint::new(TransactionId::from_bytes([id; 32]), index)
    }

    fn vault_p2sh(guard: &Word, min_receive: u64) -> ScriptPublicKey {
        pay_to_script_hash_script(&build_receive_vault_redeem(guard, min_receive))
    }

    /// A fixture chain: `head = link(middle, first_pk)` with
    /// `middle = link(zero, terminal_pk)`, so the first key spends `head`
    /// with `previous = middle`.
    fn fixture_chain() -> (Word, SigningKey, Word) {
        let terminal = SigningKey::from_seed([0x22; 32]);
        let middle = link([0; 32], terminal.public_key());
        let first = SigningKey::from_seed([0x61; 32]);
        let head = link(middle, first.public_key());
        (head, first, middle)
    }

    /// Genesis vault plus a signed Direct payment spending it.
    fn direct_payment() -> (Transaction, Vec<UtxoEntry>) {
        let (head, first, previous) = fixture_chain();
        let (genesis, utxo, point) = genesis_tx(
            funding_point(0x71, 7),
            INITIAL,
            vault_p2sh(&head, MIN_RECEIVE),
        );
        let _ = genesis;
        let key = first;

        // The spend: vault in, successor + direct payment out.
        let change = INITIAL - PAYMENT - FEE;
        let successor = TransactionOutput {
            value: change,
            script_public_key: vault_p2sh(&previous, MIN_RECEIVE),
            covenant: Some(CovenantBinding::new(0, utxo.covenant_id.unwrap())),
        };
        let payee_spk = always_true_spk();
        let payee = TransactionOutput {
            value: PAYMENT,
            script_public_key: payee_spk.clone(),
            covenant: None,
        };

        let allowance = INITIAL - PAYMENT - change; // == FEE
        let sig = key.sign_v2(
            &crate::advanced::Pay {
                covenant_id: utxo.covenant_id.unwrap().as_bytes(),
                guard: head,
                previous,
                min_receive: MIN_RECEIVE,
                payment: PAYMENT,
                allowance,
                mode: Mode::Direct,
                destination: spk_bytes(&payee_spk),
            }
            .transcript()
            .unwrap(),
        );
        let redeem = build_receive_vault_redeem(&head, MIN_RECEIVE);
        let sig_script = receive_vault_sig_script(
            &redeem,
            &previous,
            &sig.salt,
            &sig.proof,
            allowance,
            MODE_DIRECT,
            &spk_bytes(&payee_spk),
        );
        let mut tx = Transaction::new(
            1,
            vec![covenant_input(point, sig_script, 25)],
            vec![successor, payee],
            0,
            Default::default(),
            0,
            vec![],
        );
        tx.finalize();
        (tx, vec![utxo])
    }

    #[test]
    fn direct_payment_accepts_in_the_engine() {
        let (tx, entries) = direct_payment();
        verify_tx(&tx, &entries).expect("direct payment verifies");
    }

    #[test]
    fn direct_payment_rejects_tampering() {
        let (tx, entries) = direct_payment();
        type Mutation = (&'static str, fn(&mut Transaction));
        let edits: &[Mutation] = &[
            ("alter payment", |t| t.outputs[1].value -= 1),
            ("alter successor", |t| t.outputs[0].value -= 1),
            ("swap outputs", |t| t.outputs.swap(0, 1)),
            ("replace destination", |t| {
                t.outputs[1].script_public_key =
                    kaspa_txscript::pay_to_script_hash_script(&[0x51, 0x51]);
            }),
            ("bind the payment", |t| {
                t.outputs[1].covenant = t.outputs[0].covenant
            }),
            ("wrong mode in witness (unchanged script)", |t| {
                // clearing the witness breaks dispatch entirely
                t.inputs[0].signature_script.clear()
            }),
        ];
        for (label, edit) in edits {
            let mut t = tx.clone();
            edit(&mut t);
            t.finalize();
            assert!(verify_tx(&t, &entries).is_err(), "accepted {label}");
        }
    }

    /// Word widths are checked per lane (OpSize == 32) and the whole
    /// signature-script length is pinned: a 33-byte word push, and a
    /// non-minimal re-encoding of an otherwise-identical witness, must
    /// both fail.
    #[test]
    fn pay_rejects_wrong_width_and_reencoded_witnesses() {
        let (tx, entries) = direct_payment();
        // Witness layout: previous (33), allowance (9), mode (2),
        // destination (1 + 37 for the Direct SPK), salt (33), 64 words.
        const WORDS_START: usize = 33 + 9 + 2 + 38 + 33;
        let words_start = WORDS_START;
        let redeem_len = tx.inputs[0].signature_script.len() - WORDS_START - 64 * 33;
        let mk = |words: &[u8]| {
            let mut sig = tx.inputs[0].signature_script.clone();
            sig.truncate(words_start);
            sig.extend_from_slice(words);
            // re-append the redeem push verbatim
            let redeem =
                &tx.inputs[0].signature_script[tx.inputs[0].signature_script.len() - redeem_len..];
            sig.extend_from_slice(redeem);
            let mut t = tx.clone();
            t.inputs[0].signature_script = sig;
            t.finalize();
            t
        };
        // Sanity: the honest reassembly verifies.
        let honest: Vec<u8> =
            tx.inputs[0].signature_script[words_start..words_start + 64 * 33].to_vec();
        verify_tx(&mk(&honest), &entries).expect("honest reassembly verifies");

        // A 33-byte first word push (OpData33, word ‖ zero byte).
        let mut long = vec![0x21u8];
        long.extend_from_slice(&honest[1..33]);
        long.push(0x00);
        long.extend_from_slice(&honest[33..]);
        assert!(
            verify_tx(&mk(&long), &entries).is_err(),
            "accepted a 33-byte word push"
        );

        // A non-minimal encoding of the same 32-byte word (OpPushData1).
        let mut nonmin = vec![0x4cu8, 0x20];
        nonmin.extend_from_slice(&honest[1..33]);
        nonmin.extend_from_slice(&honest[33..]);
        assert!(
            verify_tx(&mk(&nonmin), &entries).is_err(),
            "accepted a non-minimal word push"
        );
    }

    /// At a positive allowance the pay path pins tx.outputs.length == 2: an
    /// appended unbound output (draining the signed allowance as fee) must
    /// fail. This fixture signs allowance == FEE > 0.
    #[test]
    fn pay_rejects_an_appended_output() {
        let (tx, entries) = direct_payment();
        let mut t = tx.clone();
        t.outputs.push(TransactionOutput {
            value: 1,
            script_public_key: always_true_spk(),
            covenant: None,
        });
        t.finalize();
        assert!(
            verify_tx(&t, &entries).is_err(),
            "accepted an appended output"
        );
    }

    /// A sponsored pay: extra inputs and outputs ride along only when the
    /// vault commits no fee margin. With allowance 0 the value equation
    /// pins every sompi of the vault to its own outputs, so the sponsor
    /// change output must be funded by the sponsor's input.
    #[test]
    fn pay_allows_sponsored_outputs_at_zero_allowance() {
        let (head, first, previous) = fixture_chain();
        let (genesis, utxo, point) = genesis_tx(
            funding_point(0x78, 8),
            INITIAL,
            vault_p2sh(&head, MIN_RECEIVE),
        );
        let _ = genesis;
        let change = INITIAL - PAYMENT; // allowance == 0
        let successor = TransactionOutput {
            value: change,
            script_public_key: vault_p2sh(&previous, MIN_RECEIVE),
            covenant: Some(CovenantBinding::new(0, utxo.covenant_id.unwrap())),
        };
        let payee_spk = always_true_spk();
        let payee = TransactionOutput {
            value: PAYMENT,
            script_public_key: payee_spk.clone(),
            covenant: None,
        };
        let sponsor_point = funding_point(0x79, 9);
        let sponsor = UtxoEntry::new(DEPOSIT + FEE, always_true_spk(), 1, false, None);
        let sponsor_change = TransactionOutput {
            value: DEPOSIT,
            script_public_key: always_true_spk(),
            covenant: None,
        };
        let sig = first.sign_v2(
            &crate::advanced::Pay {
                covenant_id: utxo.covenant_id.unwrap().as_bytes(),
                guard: head,
                previous,
                min_receive: MIN_RECEIVE,
                payment: PAYMENT,
                allowance: 0,
                mode: Mode::Direct,
                destination: spk_bytes(&payee_spk),
            }
            .transcript()
            .unwrap(),
        );
        let redeem = build_receive_vault_redeem(&head, MIN_RECEIVE);
        let sig_script = receive_vault_sig_script(
            &redeem,
            &previous,
            &sig.salt,
            &sig.proof,
            0,
            MODE_DIRECT,
            &spk_bytes(&payee_spk),
        );
        let mut tx = Transaction::new(
            1,
            vec![
                covenant_input(point, sig_script, 25),
                true_input(sponsor_point),
            ],
            vec![successor, payee, sponsor_change],
            0,
            Default::default(),
            0,
            vec![],
        );
        tx.finalize();
        verify_tx(&tx, &[utxo, sponsor]).expect("sponsored pay verifies");
    }

    /// The receive entry: an ordinary deposit tops the vault up in place.
    #[test]
    fn receive_entry_accepts_a_top_up() {
        let (head, _, _) = fixture_chain();
        let (genesis, vault_utxo, vault_point) = genesis_tx(
            funding_point(0x72, 3),
            INITIAL,
            vault_p2sh(&head, MIN_RECEIVE),
        );
        let _ = genesis;
        let sponsor_point = funding_point(0x73, 9);
        let sponsor = UtxoEntry::new(DEPOSIT + FEE, always_true_spk(), 1, false, None);

        let topped_up = INITIAL + DEPOSIT;
        let change = FEE;
        let mut tx = Transaction::new(
            1,
            vec![
                covenant_input(
                    vault_point,
                    {
                        let redeem = build_receive_vault_redeem(&head, MIN_RECEIVE);
                        push_bytes(&redeem)
                    },
                    25,
                ),
                true_input(sponsor_point),
            ],
            vec![
                TransactionOutput {
                    value: topped_up,
                    script_public_key: vault_p2sh(&head, MIN_RECEIVE),
                    covenant: Some(CovenantBinding::new(0, vault_utxo.covenant_id.unwrap())),
                },
                TransactionOutput {
                    value: change,
                    script_public_key: always_true_spk(),
                    covenant: None,
                },
            ],
            0,
            Default::default(),
            0,
            vec![],
        );
        tx.finalize();
        let entries = vec![vault_utxo, sponsor];
        verify_tx(&tx, &entries).expect("receive verifies");

        // A top-up below min_receive (delta < min_receive) must fail: spend
        // the same shape with the vault output below the minimum.
        let mut low = tx.clone();
        low.outputs[0].value = INITIAL; // delta 0 < MIN_RECEIVE
        low.finalize();
        assert!(
            verify_tx(&low, &entries).is_err(),
            "accepted a below-minimum top-up"
        );
    }

    /// The receipt mode: pay mints a receipt covenant, then anyone claims it.
    #[test]
    fn receipt_mode_mints_and_claims() {
        let (head, first, previous) = fixture_chain();
        let (genesis, vault_utxo, vault_point) = genesis_tx(
            funding_point(0x74, 1),
            INITIAL,
            vault_p2sh(&head, MIN_RECEIVE),
        );
        let _ = genesis;
        let change = INITIAL - PAYMENT - FEE;
        let payee_spk = always_true_spk();

        let receipt_redeem = build_receipt_redeem(&{
            let mut hasher = blake3::Hasher::new();
            hasher.update(&spk_bytes(&payee_spk));
            *hasher.finalize().as_bytes()
        });
        let receipt_spk = pay_to_script_hash_script(&receipt_redeem);
        let _ = &receipt_spk;

        // outputs: [vault successor, receipt]
        let successor = TransactionOutput {
            value: change,
            script_public_key: vault_p2sh(&previous, MIN_RECEIVE),
            covenant: None, // filled below once the receipt id is known
        };
        let receipt_out = TransactionOutput {
            value: PAYMENT,
            script_public_key: receipt_spk.clone(),
            covenant: None,
        };
        // The receipt output is a continuation binding carrying the vault's
        // own covenant id (the receipt dies on claim, so it never continues).
        let vault_id = vault_utxo.covenant_id.unwrap();
        let successor = TransactionOutput {
            covenant: Some(CovenantBinding::new(0, vault_id)),
            ..successor
        };
        let receipt_out = TransactionOutput {
            covenant: Some(CovenantBinding::new(0, vault_id)),
            ..receipt_out
        };

        let allowance = INITIAL - PAYMENT - change; // == FEE
        let sig = first.sign_v2(
            &crate::advanced::Pay {
                covenant_id: vault_utxo.covenant_id.unwrap().as_bytes(),
                guard: head,
                previous,
                min_receive: MIN_RECEIVE,
                payment: PAYMENT,
                allowance,
                mode: Mode::Receipt,
                destination: spk_bytes(&payee_spk),
            }
            .transcript()
            .unwrap(),
        );
        let redeem = build_receive_vault_redeem(&head, MIN_RECEIVE);
        let sig_script = receive_vault_sig_script(
            &redeem,
            &previous,
            &sig.salt,
            &sig.proof,
            allowance,
            MODE_RECEIPT,
            &spk_bytes(&payee_spk),
        );
        let mut pay = Transaction::new(
            1,
            vec![covenant_input(vault_point, sig_script, 25)],
            vec![successor, receipt_out],
            0,
            Default::default(),
            0,
            vec![],
        );
        pay.finalize();
        let vault_entry = vault_utxo.clone();
        verify_tx(&pay, &[vault_entry]).expect("receipt-mode payment verifies");

        // Claim: the receipt pays its committed destination in full.
        let receipt_point = TransactionOutpoint::new(pay.id(), 1);
        let receipt_utxo = UtxoEntry::new(PAYMENT, receipt_spk.clone(), 1, false, Some(vault_id));
        let claim = Transaction::new(
            1,
            vec![covenant_input(
                receipt_point,
                push_bytes(&receipt_redeem),
                25,
            )],
            vec![TransactionOutput {
                value: PAYMENT,
                script_public_key: payee_spk.clone(),
                covenant: None,
            }],
            0,
            Default::default(),
            0,
            vec![],
        );
        let mut claim = claim;
        claim.finalize();
        verify_tx(&claim, &[receipt_utxo]).expect("receipt claim verifies");

        // A claim to any other script must fail.
        let mut bad = claim.clone();
        bad.outputs[0].script_public_key = kaspa_txscript::pay_to_script_hash_script(&[0x51, 0x51]);
        bad.finalize();
        let receipt_utxo2 = UtxoEntry::new(PAYMENT, receipt_spk, 1, false, Some(vault_id));
        assert!(
            verify_tx(&bad, &[receipt_utxo2]).is_err(),
            "accepted a diverted claim"
        );
    }

    /// The credit mode: the next input is a peer vault credited in place.
    #[test]
    fn credit_mode_pays_a_peer_vault() {
        let (head, first, previous) = fixture_chain();
        let (_, vault_utxo, vault_point) = genesis_tx(
            funding_point(0x75, 5),
            INITIAL,
            vault_p2sh(&head, MIN_RECEIVE),
        );

        // The peer receiver vault.
        let (receiver_head, _, _) = fixture_chain();
        let receiver_id_seed = [0x99u8; 32];
        let receiver_spk = vault_p2sh(&receiver_head, MIN_RECEIVE);
        let receiver_point = funding_point(0x76, 2);
        let receiver_out = TransactionOutput {
            value: 0, // placeholder; credited value set below
            script_public_key: receiver_spk.clone(),
            covenant: None,
        };
        // Peer's own covenant id comes from its genesis (synthesized here).
        let receiver_id = kaspa_consensus_core::hashing::covenant_id::covenant_id(
            receiver_point,
            [(0u32, &receiver_out)].into_iter(),
        );
        let _ = receiver_id_seed;

        let credited_in = 700_000_000u64;
        let credited_out = credited_in + PAYMENT;
        let receiver_entry = UtxoEntry::new(
            credited_in,
            receiver_spk.clone(),
            1,
            false,
            Some(receiver_id),
        );

        let change = INITIAL - PAYMENT - FEE;
        let allowance = INITIAL - PAYMENT - change; // == FEE

        // outputs: [vault successor (auth input 0), receiver credit (auth input 1)]
        let successor = TransactionOutput {
            value: change,
            script_public_key: vault_p2sh(&previous, MIN_RECEIVE),
            covenant: Some(CovenantBinding::new(0, vault_utxo.covenant_id.unwrap())),
        };
        let credit_out = TransactionOutput {
            value: credited_out,
            script_public_key: receiver_spk,
            covenant: Some(CovenantBinding::new(1, receiver_id)),
        };

        let sig = first.sign_v2(
            &crate::advanced::Pay {
                covenant_id: vault_utxo.covenant_id.unwrap().as_bytes(),
                guard: head,
                previous,
                min_receive: MIN_RECEIVE,
                payment: PAYMENT,
                allowance,
                mode: Mode::Credit,
                destination: receiver_id.as_bytes().to_vec(),
            }
            .transcript()
            .unwrap(),
        );
        let redeem = build_receive_vault_redeem(&head, MIN_RECEIVE);
        let sig_script = receive_vault_sig_script(
            &redeem,
            &previous,
            &sig.salt,
            &sig.proof,
            allowance,
            MODE_CREDIT,
            &receiver_id.as_bytes(),
        );
        let mut tx = Transaction::new(
            1,
            vec![
                covenant_input(vault_point, sig_script, 25),
                covenant_input(
                    receiver_point,
                    {
                        // the receiver merely continues its own covenant
                        let r = build_receive_vault_redeem(&receiver_head, MIN_RECEIVE);
                        // receive entry: empty witness
                        push_bytes(&r)
                    },
                    25,
                ),
            ],
            vec![successor, credit_out],
            0,
            Default::default(),
            0,
            vec![],
        );
        tx.finalize();
        verify_tx(&tx, &[vault_utxo, receiver_entry]).expect("credit payment verifies");
    }

    /// Size and cost of the raw KOC2 scripts against the Argent-compiled
    /// references (Vault 7073 bytes, Receipt 135 bytes).
    #[test]
    fn raw_koc2_scripts_are_smaller_than_silverscript() {
        let (head, _, _) = fixture_chain();
        let vault = build_receive_vault_redeem(&head, MIN_RECEIVE);
        let receipt = build_receipt_redeem(&[0x11; 32]);
        let inbox = crate::rawscript::inbox::build_inbox_redeem(&[0x22; 32]);

        let (tx, entries) = direct_payment();
        let units = verify_tx_units(&tx, &entries).expect("payment verifies");
        let witness_len = tx.inputs[0].signature_script.len();

        // Reference numbers: the argent receive artifact compiled Vault at
        // 7073 and Receipt at 135 bytes; the argent demo input script for a
        // KOC2 payment is ~9.5 KB (witness + redeem + ABI framing).
        const SIL_VAULT: usize = 7073;
        const SIL_RECEIPT: usize = 135;
        println!("KOC2                  raw      silverscript");
        println!("vault redeem bytes    {}      {}", vault.len(), SIL_VAULT);
        println!(
            "receipt redeem bytes  {}       {}",
            receipt.len(),
            SIL_RECEIPT
        );
        println!("inbox redeem bytes    {}", inbox.len());
        println!("pay input bytes       {}", witness_len);
        println!("pay script units      {}", units);
        assert!(vault.len() < SIL_VAULT, "raw vault must be smaller");
        assert!(receipt.len() < SIL_RECEIPT, "raw receipt must be smaller");
    }

    #[test]
    fn receipt_is_deterministic() {
        let a = build_receipt_redeem(&[5; 32]);
        assert_eq!(a, build_receipt_redeem(&[5; 32]));
        assert_eq!(a[0], 0x20);
        assert_eq!(&a[1..33], &[5u8; 32][..]);
    }

    #[test]
    fn vault_is_deterministic_with_state_template() {
        let a = build_receive_vault_redeem(&[7; 32], 100_000_000);
        assert_eq!(a, build_receive_vault_redeem(&[7; 32], 100_000_000));
        assert_eq!(a[0], 0x28, "state template starts with OpData40");
        assert_eq!(&a[1..33], &[7u8; 32][..]);
        assert_eq!(&a[33..41], &100_000_000u64.to_le_bytes()[..]);
    }
}
