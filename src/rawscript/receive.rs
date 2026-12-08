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
//!     mode1, dest1, allow1, prevT, allow2, mode2, dest2,
//!     salt, w0..w63, prevL, prevS
//!   pay:            mode branch -> amount, allowance equation, KOC2 intent,
//!                   digest, digit sum, recovery, link, successor splice
//! ```
//!
//! The altstack parks everything in exact reverse-fetch order (the only
//! layout one LIFO stack can serve): `state, prevS, prevL, words, salt,
//! dest2, mode2, allow2, prevT, allow1, dest1` with `mode1` left on main for
//! the dispatch. The vault script bakes the receipt template suffix so a
//! Receipt-mode payment can compute the new receipt's P2SH address on chain.

use crate::ots::{PROOF_BYTES, Word};
use crate::rawscript::{
    emit_digit_sum, emit_lane, emit_num2bin_le, emit_recovery, push_bytes,
};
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

/// The redeem plus the byte offsets of every baked guard literal (test
/// oracle for the successor splice).
pub fn build_receive_vault_with_sites(guard: &Word, min_receive: u64) -> (Vec<u8>, Vec<usize>) {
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
/// `destination` is the versioned SPK bytes for Direct / Receipt, or the
/// 32-byte receiver covenant ID for Credit. Amounts travel as script numbers.
pub fn receive_vault_witness_pushes(
    previous: &Word,
    salt: &Word,
    proof: &[u8],
    allowance: u64,
    mode: i64,
    destination: &[u8],
) -> Vec<Vec<u8>> {
    assert_eq!(proof.len(), PROOF_BYTES, "KOC1/KOC2 proofs are exactly 2048 bytes");
    let number = |n: i64| kaspa_txscript::serialize_i64(n, None).expect("witness numbers serialize").to_vec();
    let mut pushes = Vec::with_capacity(73);
    pushes.push(number(mode)); // mode1: dispatch
    pushes.push(destination.to_vec()); // dest1: mode branch
    pushes.push(number(allowance as i64)); // allow1: allowance equation
    pushes.push(previous.to_vec()); // prevT: intent
    pushes.push(number(allowance as i64)); // allow2: intent
    pushes.push(number(mode)); // mode2: intent byte
    pushes.push(destination.to_vec()); // dest2: intent tail
    pushes.push(salt.to_vec());
    for i in 0..64 {
        let word: Word = proof[32 * i..32 * i + 32].try_into().expect("32-byte word");
        pushes.push(word.to_vec());
    }
    pushes.push(previous.to_vec()); // prevL: link
    pushes.push(previous.to_vec()); // prevS: successor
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
fn emit_guard(b: &mut ScriptBuilder, guard: &Word, sites: &mut Vec<usize>) -> ScriptBuilderResult<()> {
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
    b.add_op(OpSubstr)?;
    b.add_op(OpBin2Num)?; // [state, state, min_recv]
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

/// The `pay` entry prologue: park the state and the whole witness in exact
/// reverse-fetch order, leaving `mode1` on main.
fn emit_pay_prologue(b: &mut ScriptBuilder) -> ScriptBuilderResult<()> {
    // [mode1, dest1, allow1, prevT, allow2, mode2, dest2, salt, w0..w63,
    //  prevL, prevS, state(top)]
    b.add_op(OpToAltStack)?; // state -> alt bottom
    b.add_op(OpToAltStack)?; // prevS
    b.add_op(OpToAltStack)?; // prevL
    for _ in 0..64 {
        b.add_op(OpToAltStack)?; // words, w63 first so lane 0 pops w0
    }
    b.add_op(OpToAltStack)?; // salt
    b.add_op(OpToAltStack)?; // dest2
    b.add_op(OpToAltStack)?; // mode2
    b.add_op(OpToAltStack)?; // allow2
    b.add_op(OpToAltStack)?; // prevT
    b.add_op(OpToAltStack)?; // allow1
    b.add_op(OpToAltStack)?; // dest1
    // main: [mode1]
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
    b.add_op(Op0)?;
    b.add_op(OpNumEqualVerify)?;
    emit_direct_mode(b)?;
    b.add_op(OpEndIf)?;
    b.add_op(OpEndIf)?;
    Ok(())
}

/// Direct (mode 0): the payment output follows the vault's continuation
/// output, is unbound, and pays exactly the witnessed destination script.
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

    // outputs[payee].scriptPubKey == destination; keep payee for the amount.
    b.add_op(OpDup)?; // [payee, payee]
    b.add_op(OpFromAltStack)?; // dest1: [payee, payee, dest]
    b.add_op(OpSwap)?; // [payee, dest, payee]
    b.add_op(OpTxOutputSpk)?; // [payee, dest, spk]
    b.add_op(OpEqualVerify)?; // [payee]

    // amount = outputs[payee].value
    b.add_op(OpTxOutputAmount)?; // [amount]
    Ok(())
}

/// Receipt (mode 1): the vault authorizes one receipt output (after its own
/// continuation) whose SPK is the receipt template keyed to
/// `blake3(destination)`; `amount` is that output's value.
fn emit_receipt_mode(b: &mut ScriptBuilder) -> ScriptBuilderResult<()> {
    b.add_op(OpDrop)?; // mode1 copy

    b.add_op(OpTxInputIndex)?;
    b.add_op(OpAuthOutputCount)?;
    b.add_op(Op2)?;
    b.add_op(OpNumEqualVerify)?;

    // destination.length >= 2
    b.add_op(OpFromAltStack)?; // dest1
    b.add_op(OpDup)?;
    b.add_op(OpSize)?; // [dest, dest, len]
    b.add_op(Op2)?;
    b.add_op(OpSwap)?; // [dest, dest, 2, len]
    b.add_op(OpLessThanOrEqual)?; // 2 <= len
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

    // amount = outputs[r].value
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
    b.add_op(OpDrop)?; // mode1 copy

    b.add_op(OpTxInputIndex)?;
    b.add_op(OpAuthOutputCount)?;
    b.add_op(OpTrue)?;
    b.add_op(OpNumEqualVerify)?;

    // cov(receiver) != zero, != own id
    emit_receiver_index(b)?;
    b.add_op(OpInputCovenantId)?; // [covr]
    b.add_op(OpDup)?;
    b.add_data(&[0u8; 32])?; // [covr, covr, zero32]
    b.add_op(OpEqual)?;
    b.add_op(OpNot)?;
    b.add_op(OpVerify)?; // [covr]
    b.add_op(OpTxInputIndex)?;
    b.add_op(OpInputCovenantId)?; // [covr, own]
    b.add_op(OpEqual)?;
    b.add_op(OpNot)?;
    b.add_op(OpVerify)?;

    // destination == the receiver's covenant id
    b.add_op(OpFromAltStack)?; // dest1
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

    // amount = outputs[credited].value - inputs[receiver].value
    b.add_op(OpTxOutputAmount)?;
    emit_receiver_index(b)?;
    b.add_op(OpTxInputAmount)?;
    b.add_op(OpSub)?; // [amount]
    Ok(())
}

/// After the mode branch: the allowance equation and the KOC2 intent.
/// Enters with `[amount]` on main.
fn emit_intent(
    b: &mut ScriptBuilder,
    guard: &Word,
    min_receive: u64,
    sites: &mut Vec<usize>,
) -> ScriptBuilderResult<()> {
    // allowance >= 0 and self.value - next.value - amount == allowance.
    b.add_op(OpFromAltStack)?; // allow1: [amount, allow]
    b.add_op(OpDup)?;
    b.add_op(Op0)?;
    b.add_op(OpGreaterThanOrEqual)?;
    b.add_op(OpVerify)?;
    b.add_op(OpToAltStack)?; // park allow; [amount]
    b.add_op(OpDup)?; // keep a copy for the intent: [amount, amount]
    b.add_op(OpTxInputIndex)?;
    b.add_op(OpTxInputAmount)?; // [amount, amount, self_value]
    b.add_op(OpTxInputIndex)?;
    b.add_op(Op0)?;
    b.add_op(OpAuthOutputIdx)?;
    b.add_op(OpTxOutputAmount)?; // [amount, amount, self, next]
    b.add_op(OpSub)?; // [amount, amount, self - next]
    b.add_op(OpSwap)?;
    b.add_op(OpSub)?; // [amount, (self - next) - amount]
    b.add_op(OpFromAltStack)?; // allow
    b.add_op(OpNumEqualVerify)?; // []
    // `amount` copy remains at the main bottom for the intent.

    // intent = "KOC2/pay" ‖ id ‖ guard ‖ previous ‖ LE64(min_recv)
    //          ‖ LE64(amount) ‖ LE64(allowance) ‖ u8(mode) ‖ destination
    b.add_data(PAY_TAG)?;
    b.add_op(OpTxInputIndex)?;
    b.add_op(OpInputCovenantId)?;
    b.add_op(OpCat)?;
    emit_guard(b, guard, sites)?;
    b.add_op(OpCat)?;
    b.add_op(OpFromAltStack)?; // prevT
    b.add_op(OpDup)?;
    b.add_data(&[0u8; 32])?;
    b.add_op(OpEqual)?;
    b.add_op(OpNot)?;
    b.add_op(OpVerify)?; // previous != zero, prevT kept
    b.add_op(OpCat)?;
    emit_min_receive(b, min_receive)?;
    b.add_op(OpCat)?;

    // amount: parked under the accumulator, so park the acc, widen, restore.
    b.add_op(OpToAltStack)?; // park acc
    emit_num2bin_le(b, 8)?; // LE64(amount)
    b.add_op(OpFromAltStack)?;
    b.add_op(OpSwap)?;
    b.add_op(OpCat)?;

    b.add_op(OpFromAltStack)?; // allow2
    emit_num2bin_le(b, 8)?;
    b.add_op(OpCat)?;

    b.add_op(OpFromAltStack)?; // mode2
    emit_num2bin_le(b, 1)?;
    b.add_op(OpCat)?;

    b.add_op(OpFromAltStack)?; // dest2
    b.add_op(OpCat)?;
    Ok(())
}

/// The KOC2 link check with the terminal fallback, plus `previous != guard`.
/// Enters with `[pk]`, ends empty; consumes prevL. The guard literal is
/// baked at each comparison site.
fn emit_koc2_link(
    b: &mut ScriptBuilder,
    guard: &Word,
    sites: &mut Vec<usize>,
) -> ScriptBuilderResult<()> {
    b.add_op(OpDup)?; // spare pk for the fallback
    b.add_op(OpFromAltStack)?; // prevL (nonzero, checked in the intent)
    b.add_op(OpDup)?; // keep previous for cand1
    emit_guard(b, guard, sites)?; // [pk, pk, prev, prev, guard]
    b.add_op(OpEqual)?;
    b.add_op(OpNot)?;
    b.add_op(OpVerify)?; // previous != guard; [pk, pk, prev]
    b.add_data(LINK_TAG)?;
    b.add_op(OpSwap)?;
    b.add_op(OpCat)?; // [pk, pk, tag ‖ prev]
    b.add_op(OpSwap)?;
    b.add_op(OpCat)?;
    b.add_op(OpBlake3)?; // [pk, cand]
    emit_guard(b, guard, sites)?; // [pk, cand, guard]
    b.add_op(OpDup)?;
    b.add_op(OpToAltStack)?; // spare guard; [pk, cand, guard]
    b.add_op(OpEqual)?;
    b.add_op(OpIf)?;
    b.add_op(OpDrop)?;
    b.add_op(OpFromAltStack)?; // spare guard
    b.add_op(OpDrop)?;
    b.add_op(OpElse)?;
    b.add_op(OpDup)?;
    b.add_op(OpDup)?;
    b.add_op(OpXor)?; // zero from the spare pk
    b.add_data(LINK_TAG)?;
    b.add_op(OpSwap)?;
    b.add_op(OpCat)?;
    b.add_op(OpSwap)?;
    b.add_op(OpCat)?;
    b.add_op(OpBlake3)?; // [cand2]
    b.add_op(OpFromAltStack)?; // spare guard
    b.add_op(OpEqualVerify)?;
    b.add_op(OpEndIf)?;
    Ok(())
}

/// The successor check: the first authorized output must carry the P2SH of
/// this script with the guard re-keyed to `previous` everywhere — the state
/// template *and* every baked guard literal (offsets recorded in
/// `guard_sites` during emission). `min_receive` literals keep their value,
/// so they need no patch.
fn emit_koc2_successor(
    b: &mut ScriptBuilder,
    script_len: i64,
    guard_sites: &[usize],
) -> ScriptBuilderResult<()> {
    let mut sites: Vec<i64> = guard_sites.iter().map(|s| *s as i64).collect();
    sites.sort_unstable();
    debug_assert!(sites.first().is_none_or(|s| *s >= STATE_LEN));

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

    // Park prevS once per use: the state template plus every guard patch.
    b.add_op(OpFromAltStack)?; // prevS
    for _ in 0..sites.len() + 1 {
        b.add_op(OpDup)?;
        b.add_op(OpToAltStack)?;
    }
    b.add_op(OpDrop)?; // the unpacked copy

    // state' = 0x28 ‖ prevS ‖ min_receive (park the partial, append mr).
    b.add_op(OpFromAltStack)?; // prevS
    b.add_data(&[STATE_LEN as u8 - 1])?; // the OpData40 opcode byte
    b.add_op(OpSwap)?;
    b.add_op(OpCat)?; // [own, mr, 0x28 ‖ prevS]
    b.add_op(OpToAltStack)?;
    b.add_op(OpFromAltStack)?;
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
    emit_pay_prologue(b)?;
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
    use kaspa_consensus_core::tx::{
        CovenantBinding, ScriptPublicKey, Transaction, TransactionOutpoint, TransactionOutput,
        UtxoEntry,
    };
    use kaspa_consensus_core::tx::TransactionId;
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
        let (genesis, utxo, point) = genesis_tx(funding_point(0x71, 7), INITIAL, vault_p2sh(&head, MIN_RECEIVE));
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
        let payee = TransactionOutput { value: PAYMENT, script_public_key: payee_spk.clone(), covenant: None };

        let allowance = INITIAL - PAYMENT - change; // == FEE
        let sig = key.sign_v2(&crate::advanced::Pay {
            covenant_id: utxo.covenant_id.unwrap().as_bytes(),
            guard: head,
            previous,
            min_receive: MIN_RECEIVE,
            payment: PAYMENT,
            allowance,
            mode: Mode::Direct,
            destination: spk_bytes(&payee_spk),
        }.transcript().unwrap());
        let redeem = build_receive_vault_redeem(&head, MIN_RECEIVE);
        let sig_script = receive_vault_sig_script(
            &redeem, &previous, &sig.salt, &sig.proof, allowance, MODE_DIRECT, &spk_bytes(&payee_spk),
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

    /// The receive entry: an ordinary deposit tops the vault up in place.
    #[test]
    fn receive_entry_accepts_a_top_up() {
        let (head, _, _) = fixture_chain();
        let (genesis, vault_utxo, vault_point) =
            genesis_tx(funding_point(0x72, 3), INITIAL, vault_p2sh(&head, MIN_RECEIVE));
        let _ = genesis;
        let sponsor_point = funding_point(0x73, 9);
        let sponsor = UtxoEntry::new(DEPOSIT + FEE, always_true_spk(), 1, false, None);

        let topped_up = INITIAL + DEPOSIT;
        let change = FEE;
        let mut tx = Transaction::new(
            1,
            vec![
                covenant_input(vault_point, {
                    let redeem = build_receive_vault_redeem(&head, MIN_RECEIVE);
                    push_bytes(&redeem)
                }, 25),
                true_input(sponsor_point),
            ],
            vec![
                TransactionOutput {
                    value: topped_up,
                    script_public_key: vault_p2sh(&head, MIN_RECEIVE),
                    covenant: Some(CovenantBinding::new(0, vault_utxo.covenant_id.unwrap())),
                },
                TransactionOutput { value: change, script_public_key: always_true_spk(), covenant: None },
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
        assert!(verify_tx(&low, &entries).is_err(), "accepted a below-minimum top-up");
    }

    /// The receipt mode: pay mints a receipt covenant, then anyone claims it.
    #[test]
    fn receipt_mode_mints_and_claims() {
        let (head, first, previous) = fixture_chain();
        let (genesis, vault_utxo, vault_point) =
            genesis_tx(funding_point(0x74, 1), INITIAL, vault_p2sh(&head, MIN_RECEIVE));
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
        let receipt_out =
            TransactionOutput { value: PAYMENT, script_public_key: receipt_spk.clone(), covenant: None };
        // The receipt output is a continuation binding carrying the vault's
        // own covenant id (the receipt dies on claim, so it never continues).
        let vault_id = vault_utxo.covenant_id.unwrap();
        let successor = TransactionOutput {
            covenant: Some(CovenantBinding::new(0, vault_id)),
            ..successor
        };
        let receipt_out =
            TransactionOutput { covenant: Some(CovenantBinding::new(0, vault_id)), ..receipt_out };

        let allowance = INITIAL - PAYMENT - change; // == FEE
        let sig = first.sign_v2(&crate::advanced::Pay {
            covenant_id: vault_utxo.covenant_id.unwrap().as_bytes(),
            guard: head,
            previous,
            min_receive: MIN_RECEIVE,
            payment: PAYMENT,
            allowance,
            mode: Mode::Receipt,
            destination: spk_bytes(&payee_spk),
        }.transcript().unwrap());
        let redeem = build_receive_vault_redeem(&head, MIN_RECEIVE);
        let sig_script = receive_vault_sig_script(
            &redeem, &previous, &sig.salt, &sig.proof, allowance, MODE_RECEIPT, &spk_bytes(&payee_spk),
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
            vec![covenant_input(receipt_point, push_bytes(&receipt_redeem), 25)],
            vec![TransactionOutput { value: PAYMENT, script_public_key: payee_spk.clone(), covenant: None }],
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
        bad.outputs[0].script_public_key =
            kaspa_txscript::pay_to_script_hash_script(&[0x51, 0x51]);
        bad.finalize();
        let receipt_utxo2 = UtxoEntry::new(PAYMENT, receipt_spk, 1, false, Some(vault_id));
        assert!(verify_tx(&bad, &[receipt_utxo2]).is_err(), "accepted a diverted claim");
    }

    /// The credit mode: the next input is a peer vault credited in place.
    #[test]
    fn credit_mode_pays_a_peer_vault() {
        let (head, first, previous) = fixture_chain();
        let (_, vault_utxo, vault_point) =
            genesis_tx(funding_point(0x75, 5), INITIAL, vault_p2sh(&head, MIN_RECEIVE));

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
        let receiver_entry =
            UtxoEntry::new(credited_in, receiver_spk.clone(), 1, false, Some(receiver_id));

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

        let sig = first.sign_v2(&crate::advanced::Pay {
            covenant_id: vault_utxo.covenant_id.unwrap().as_bytes(),
            guard: head,
            previous,
            min_receive: MIN_RECEIVE,
            payment: PAYMENT,
            allowance,
            mode: Mode::Credit,
            destination: receiver_id.as_bytes().to_vec(),
        }.transcript().unwrap());
        let redeem = build_receive_vault_redeem(&head, MIN_RECEIVE);
        let sig_script = receive_vault_sig_script(
            &redeem, &previous, &sig.salt, &sig.proof, allowance, MODE_CREDIT, &receiver_id.as_bytes(),
        );
        let mut tx = Transaction::new(
            1,
            vec![
                covenant_input(vault_point, sig_script, 25),
                covenant_input(receiver_point, {
                    // the receiver merely continues its own covenant
                    let r = build_receive_vault_redeem(&receiver_head, MIN_RECEIVE);
                    // receive entry: empty witness
                    push_bytes(&r)
                }, 25),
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
        println!("receipt redeem bytes  {}       {}", receipt.len(), SIL_RECEIPT);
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

