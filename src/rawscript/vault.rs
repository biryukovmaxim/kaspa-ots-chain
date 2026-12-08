//! The KOC1 chain-vault `pay` covenant as a raw txscript.
//!
//! This is `contracts/chain_vault.ag` + `contracts/ots.ag` compiled by hand
//! into straight-line opcodes: same logic, no actor ABI. The state (the guard)
//! is a data push at offset 0 of the redeem script, the witness is
//! `proof-words ‖ salt ‖ previous`, and the whole verifier is a fixed stack
//! choreography with zero `OpPick`/`OpRoll`.
//!
//! # Layout
//!
//! ```text
//!   witness (pushes, bottom→top): salt, w0, .., w63, previous
//!   script:  <guard: push32>            ; state template, offset 0
//!            park 3× previous           ; alt: [prev, prev, prev]
//!            park 64 words              ; alt: [.., w63, .., w0], lane 0 pops first
//!            digest                     ; blake3("KOC1/msg" ‖ salt ‖ transcript)
//!            structural requires        ; the §pay guards of chain_vault.ag
//!            digit sum 480              ; the mod-255 nibble sum, five groups
//!            recovery                   ; per-lane digits, 64 lanes, fold -> [guard, pk]
//!            link check                 ; KOC1/link with previous, zero fallback
//!            successor check            ; output 0 = P2SH(self with guard := previous)
//!            OP_TRUE
//! ```
//!
//! The guard lives at the bottom of the data stack for the whole script (the
//! link check reads it with `OpOver`); every fragment above touches only the
//! stack top, so nothing is ever in the way and nothing needs indexing.

use kaspa_txscript::opcodes::codes::*;
use kaspa_txscript::script_builder::{ScriptBuilder, ScriptBuilderResult};

use crate::ots::{PROOF_BYTES, Word};
use crate::rawscript::{emit_num2bin_le, emit_successor_check};

/// Bytes of the state template at offset 0: the `OpData32 ‖ guard` push plus
/// the prologue's first opcode (`OpSwap`, which lowers the guard under the
/// top `previous` copy). Contiguous, so the successor splice is one slice.
pub const STATE_LEN: i64 = 34;

/// Domain tag of the message digest, `KOC1/msg`.
const MSG_TAG: &[u8] = b"KOC1/msg";
/// Domain tag of the key-linking hash, `KOC1/link`.
const LINK_TAG: &[u8] = b"KOC1/link";
/// Domain tag of the public-key commitment, `KOC1/pk`.
const PK_TAG: &[u8] = b"KOC1/pk";

/// Build the KOC1 vault redeem script locked to `guard`.
///
/// Two-pass fixed point: the successor check bakes the script's own length as
/// a constant, so the first pass measures and the second emits the real value.
/// `0xFFFF` keeps the constant's push encoding at the same two-byte width as
/// any real multi-kilobyte length, so the second pass cannot grow past it.
pub fn build_vault_redeem(guard: &Word) -> Vec<u8> {
    let mut len = 0xFFFFi64;
    loop {
        let mut b = ScriptBuilder::new();
        emit_vault(&mut b, guard, len).expect("vault emits");
        let script = b.drain();
        if script.len() as i64 == len {
            return script;
        }
        len = script.len() as i64;
    }
}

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

/// Assemble the full P2SH signature script: witness pushes with the redeem
/// script as the final push (the engine executes the sig script push-only,
/// checks the P2SH hash, then runs the redeem script on the witness stack).
///
/// Push order, bottom→top: `salt, previous, w0, .., w63, previous, previous`.
/// The three `previous` copies let the script park everything in exact
/// reverse-fetch order — successor, guard, link, then the 64 words (w63
/// first, so lane 0 pops `w0` first), then the transcript copy — which is the
/// only ordering a single LIFO altstack can serve.
pub fn vault_sig_script(redeem: &[u8], previous: &Word, salt: &Word, proof: &[u8]) -> Vec<u8> {
    assert_eq!(proof.len(), PROOF_BYTES, "KOC1 proofs are exactly 2048 bytes");
    let mut script = Vec::new();
    script.extend_from_slice(&push_bytes(salt));
    script.extend_from_slice(&push_bytes(previous)); // transcript copy
    for i in 0..64 {
        let word: Word = proof[32 * i..32 * i + 32].try_into().expect("32-byte word");
        script.extend_from_slice(&push_bytes(&word));
    }
    script.extend_from_slice(&push_bytes(previous)); // link copy
    script.extend_from_slice(&push_bytes(previous)); // successor copy
    script.extend_from_slice(&push_bytes(redeem));
    script
}

// ---------------------------------------------------------------------------
// Structural requires
// ---------------------------------------------------------------------------

/// The `require` block of `pay`, stack-neutral: each fragment pushes its own
/// introspection operands and consumes them. Mirrors chain_vault.ag exactly:
/// v1, one input, two outputs, zero lock time / sequence / gas / payload,
/// native subnetwork, a bound input, one authorized output at index 0, and an
/// unbound payment output. Zero literals are derived from the digest below
/// via `digest ⊕ digest`, never embedded.
fn emit_structural(b: &mut ScriptBuilder) -> ScriptBuilderResult<()> {
    b.add_op(OpTxVersion)?;
    b.add_op(OpTrue)?;
    b.add_op(OpNumEqualVerify)?; // tx.version == 1

    b.add_op(OpTxInputCount)?;
    b.add_op(OpTrue)?;
    b.add_op(OpNumEqualVerify)?; // one input

    b.add_op(OpTxOutputCount)?;
    b.add_op(Op2)?;
    b.add_op(OpNumEqualVerify)?; // two outputs

    b.add_op(OpTxLockTime)?;
    b.add_op(Op0)?;
    b.add_op(OpNumEqualVerify)?; // lock time 0

    b.add_op(Op0)?; // OpTxInputSeq yields the raw LE bytes, compare bytewise
    b.add_op(OpTxInputSeq)?;
    b.add_data(&[0u8; 8])?;
    b.add_op(OpEqualVerify)?;

    b.add_op(OpTxSubnetId)?;
    b.add_data(&[0u8; 20])?;
    b.add_op(OpEqualVerify)?; // native subnetwork

    b.add_op(OpTxGas)?;
    b.add_op(Op0)?;
    b.add_op(OpNumEqualVerify)?;

    b.add_op(OpTxPayloadLen)?;
    b.add_op(Op0)?;
    b.add_op(OpNumEqualVerify)?;

    // The spent UTXO must carry a covenant id (absent reads as all-zero).
    b.add_op(Op0)?;
    b.add_op(OpInputCovenantId)?; // [.., cov_id]
    b.add_op(OpOver)?; // the digest is directly below
    b.add_op(OpDup)?;
    b.add_op(OpXor)?; // zero
    b.add_op(OpEqual)?;
    b.add_op(OpNot)?;
    b.add_op(OpVerify)?;

    // Exactly one authorized continuation output, and it is output 0.
    b.add_op(OpTxInputIndex)?;
    b.add_op(OpAuthOutputCount)?;
    b.add_op(OpTrue)?;
    b.add_op(OpNumEqualVerify)?;

    b.add_op(OpTxInputIndex)?;
    b.add_op(Op0)?;
    b.add_op(OpAuthOutputIdx)?;
    b.add_op(Op0)?;
    b.add_op(OpNumEqualVerify)?;

    // The payment output must be unbound.
    b.add_op(OpTrue)?;
    b.add_op(OpOutputCovenantId)?; // [.., cov_id1]
    b.add_op(OpOver)?; // the digest is still directly below
    b.add_op(OpDup)?;
    b.add_op(OpXor)?;
    b.add_op(OpEqualVerify)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Digest
// ---------------------------------------------------------------------------

/// Replace the salt on top with `blake3("KOC1/msg" ‖ salt ‖ transcript)`.
///
/// The transcript is `Spend::transcript` byte for byte: outpoint txid, LE64
/// index, LE64 input value, previous, LE64 change, LE64 payment, then the
/// payment SPK in node serialization (big-endian version + script — exactly
/// what `OpTxOutputSpk` returns).
fn emit_digest(b: &mut ScriptBuilder) -> ScriptBuilderResult<()> {
    b.add_data(MSG_TAG)?; // [.., salt, tag]
    b.add_op(OpSwap)?; // [.., tag, salt]
    b.add_op(OpCat)?;

    b.add_op(Op0)?;
    b.add_op(OpOutpointTxId)?;
    b.add_op(OpCat)?;

    b.add_op(Op0)?;
    b.add_op(OpOutpointIndex)?;
    emit_num2bin_le(b, 8)?;
    b.add_op(OpCat)?;

    b.add_op(Op0)?;
    b.add_op(OpTxInputAmount)?;
    emit_num2bin_le(b, 8)?;
    b.add_op(OpCat)?;

    b.add_op(OpFromAltStack)?; // previous, copy 1 of 3
    b.add_op(OpCat)?;

    b.add_op(Op0)?;
    b.add_op(OpTxOutputAmount)?;
    emit_num2bin_le(b, 8)?;
    b.add_op(OpCat)?;

    b.add_op(OpTrue)?;
    b.add_op(OpTxOutputAmount)?;
    emit_num2bin_le(b, 8)?;
    b.add_op(OpCat)?;

    b.add_op(OpTrue)?;
    b.add_op(OpTxOutputSpk)?;
    b.add_op(OpCat)?;

    b.add_op(OpBlake3)?; // [.., digest]
    Ok(())
}

// ---------------------------------------------------------------------------
// Digit-sum check (docs/cryptography.md, "Why the checksum can disappear")
// ---------------------------------------------------------------------------

/// Require the digest's 64 base-16 digits to sum to exactly 480.
///
/// Same arithmetic as `ots.ag`'s `nibble_sum`: for a little-endian group `G`
/// of seven digest bytes with low-nibble mask `L`, `(G + 15·L)/16` equals
/// `Σ (h+l)·256^i`, whose residue mod 255 is the exact group sum (each
/// coefficient ≤ 30, seven bytes ≤ 210, and 256 ≡ 1 mod 255). Groups are
/// sign-padded to eight bytes so the script numbers stay nonnegative; the
/// four-byte tail is zero-padded to seven first. The running total rides the
/// altstack.
fn emit_digit_sum(b: &mut ScriptBuilder) -> ScriptBuilderResult<()> {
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

// ---------------------------------------------------------------------------
// Chain lane
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Full vault script
// ---------------------------------------------------------------------------

/// Emit the complete `pay` script; `script_len` is the baked self-length.
fn emit_vault(b: &mut ScriptBuilder, guard: &Word, script_len: i64) -> ScriptBuilderResult<()> {
    // State template at offset 0: the guard push, immediately parked.
    b.add_data(guard)?;

    // The state push lands on top of the witness. Everything parks in exact
    // reverse-fetch order, the only layout one LIFO altstack can serve:
    // alt: [prevS, guard, prevL, w63..w0, prevT] with prevT fetched first
    // (digest), then the words (recovery), prevL and guard (link), prevS
    // (successor). Main afterwards: [salt].
    //
    // [salt, prevT, w0..w63, prevL, prevS, guard]
    b.add_op(OpSwap)?; // [.., prevL, guard, prevS]
    b.add_op(OpDup)?; // [.., prevL, guard, prevS, prevS]
    b.add_op(OpToAltStack)?; // park prevS; alt: [prevS]
    b.add_op(OpSwap)?; // [.., prevL, prevS, guard]
    b.add_op(OpToAltStack)?; // park guard; alt: [prevS, guard]
    // previous != zero, checked on the remaining prevS copy in place.
    b.add_op(OpDup)?;
    b.add_op(OpDup)?;
    b.add_op(OpXor)?; // zero
    b.add_op(OpEqual)?;
    b.add_op(OpNot)?;
    b.add_op(OpVerify)?; // [.., prevL, prevS]
    b.add_op(OpToAltStack)?; // park prevL; alt: [prevS, guard, prevL]
    for _ in 0..64 {
        b.add_op(OpToAltStack)?; // park words, w63 first
    }
    b.add_op(OpToAltStack)?; // park prevT; alt: [prevS, guard, prevL, w.., prevT]

    emit_digest(b)?; // consumes the salt and prevT; [digest]
    emit_structural(b)?; // stack-neutral; zero literals derive from the digest
    emit_digit_sum(b)?; // [digest]
    emit_recovery(b)?; // [pk], alt: [prevS, guard, prevL]

    // Link check. Ordinary transition: link(previous, pk) == guard; terminal
    // fallback: link(zero, pk) == guard with zero derived from the spare pk.
    b.add_op(OpDup)?; // [pk, pk]
    b.add_op(OpFromAltStack)?; // prevL; [pk, pk, prev]
    b.add_data(LINK_TAG)?;
    b.add_op(OpSwap)?; // [pk, pk, tag, prev]
    b.add_op(OpCat)?; // [pk, pk, tag‖prev]
    b.add_op(OpSwap)?; // [pk, tag‖prev, pk]
    b.add_op(OpCat)?;
    b.add_op(OpBlake3)?; // [pk, cand]
    b.add_op(OpFromAltStack)?; // guard; [pk, cand, guard]; alt: [prevS]
    b.add_op(OpDup)?;
    b.add_op(OpToAltStack)?; // spare guard for the fallback; [pk, cand, guard]
    b.add_op(OpEqual)?; // [pk, bool]
    b.add_op(OpIf)?;
    b.add_op(OpDrop)?; // ordinary chain link accepted
    b.add_op(OpFromAltStack)?; // discard the spare guard; alt: [prevS]
    b.add_op(OpDrop)?;
    b.add_op(OpElse)?;
    // Terminal fallback: link(zero, pk) == guard.
    b.add_op(OpDup)?;
    b.add_op(OpDup)?;
    b.add_op(OpXor)?; // zero from the spare pk
    b.add_data(LINK_TAG)?;
    b.add_op(OpSwap)?; // [pk, tag, zero]
    b.add_op(OpCat)?; // [pk, tag‖zero]
    b.add_op(OpSwap)?; // [tag‖zero, pk]
    b.add_op(OpCat)?;
    b.add_op(OpBlake3)?; // [cand2]
    b.add_op(OpFromAltStack)?; // spare guard
    b.add_op(OpEqualVerify)?;
    b.add_op(OpEndIf)?; // []

    // Successor: output 0 must be the P2SH of this script with the state
    // template (`OpData32 ‖ guard ‖ OpSwap`, the prologue's first opcode)
    // re-keyed to previous.
    b.add_op(OpFromAltStack)?; // previous
    b.add_data(&[0x20])?; // the OpData32 opcode byte
    b.add_op(OpSwap)?;
    b.add_op(OpCat)?; // 0x20 ‖ previous
    b.add_data(&[OpSwap])?; // the prologue's first opcode byte
    b.add_op(OpCat)?; // state' = 0x20 ‖ previous ‖ 0x7c
    emit_successor_check(b, script_len, STATE_LEN, 0)?;

    b.add_op(OpTrue)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ots::{Signature, SigningKey, Word};
    use crate::rawscript::run_script;
    use kaspa_consensus_core::{
        hashing::sighash::SigHashReusedValuesUnsync,
        tx::{
            CovenantBinding, PopulatedTransaction, ScriptPublicKey, Transaction,
            TransactionInput, TransactionOutpoint, TransactionOutput, UtxoEntry,
        },
    };
    use kaspa_consensus_core::tx::TransactionId;
    use kaspa_txscript::{
        EngineCtx, EngineFlags, TxScriptEngine, caches::Cache, covenants::CovenantsContext,
        pay_to_script_hash_script,
    };

    /// Node SPK serialization: big-endian version then script. Matches the
    /// engine's `SpkEncoding` and `OpTxOutputSpk` output byte for byte.
    fn spk_bytes(spk: &ScriptPublicKey) -> Vec<u8> {
        spk.version().to_be_bytes().into_iter().chain(spk.script().iter().copied()).collect()
    }
    use kaspa_txscript::opcodes::codes::OpEqual;

    // -- fixture: the portable KOC1 vector from tests/vectors/signatures.json --

    fn fixture() -> (Word, Vec<u8>, Signature) {
        let key = SigningKey::from_seed(std::array::from_fn(|i| i as u8));
        let transcript = b"Kaspa KOC1 vector 1".to_vec();
        let pk = key.public_key();
        (pk, transcript.clone(), key.sign(&transcript))
    }

    fn fixture_digest(sig: &Signature, transcript: &[u8]) -> Word {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"KOC1/msg").update(&sig.salt).update(transcript);
        *hasher.finalize().as_bytes()
    }

    fn fixture_digits(digest: &Word) -> Vec<u8> {
        digest.iter().flat_map(|b| [b >> 4, b & 15]).collect()
    }

    fn blake3_chain(mut state: Word, steps: u8) -> Word {
        for _ in 0..steps {
            state = *blake3::hash(&state).as_bytes();
        }
        state
    }

    // -- oracle: one lane of the chain, engine vs Rust ------------------------

    /// For every lane of the portable vector, the emitted lane fragment must
    /// turn `(word, digit)` into `H^(15-digit)(word)` exactly as the Rust
    /// verifier computes it.
    #[test]
    fn lane_fragment_matches_rust_chain_for_every_lane() {
        let (_pk, transcript, sig) = fixture();
        let digest = fixture_digest(&sig, &transcript);
        let digits = fixture_digits(&digest);
        for lane in 0..64usize {
            let word: Word = sig.proof[32 * lane..32 * lane + 32].try_into().unwrap();
            let expected = blake3_chain(word, 15 - digits[lane]);
            let mut b = ScriptBuilder::new();
            b.add_data(&word).expect("push word");
            b.add_i64(digits[lane] as i64).expect("push digit");
            emit_lane(&mut b).expect("lane emits");
            b.add_data(&expected).expect("push expected");
            b.add_op(OpEqual).expect("equal");
            run_script(&b.drain()).unwrap_or_else(|e| panic!("lane {lane}: {e}"));
        }
    }

    /// A wrong digit must produce a different endpoint (the lane is the
    /// security-critical hashing, so probe both neighbors).
    #[test]
    fn lane_fragment_rejects_neighbor_digits() {
        let (_pk, transcript, sig) = fixture();
        let digest = fixture_digest(&sig, &transcript);
        let digits = fixture_digits(&digest);
        let lane = 0;
        let word: Word = sig.proof[0..32].try_into().unwrap();
        let expected = blake3_chain(word, 15 - digits[lane]);
        for wrong in [digits[lane] + 1, digits[lane] + 15] {
            let mut b = ScriptBuilder::new();
            b.add_data(&word).unwrap();
            b.add_i64(wrong as i64).unwrap();
            emit_lane(&mut b).unwrap();
            b.add_data(&expected).unwrap();
            b.add_op(OpEqual).unwrap();
            assert!(run_script(&b.drain()).is_err(), "accepted digit {wrong}");
        }
    }

    // -- oracle: digit sum -----------------------------------------------------

    fn sum_script(digest: &Word) -> Vec<u8> {
        let mut b = ScriptBuilder::new();
        b.add_data(digest).unwrap();
        emit_digit_sum(&mut b).unwrap();
        b.add_op(kaspa_txscript::opcodes::codes::OpDrop).unwrap();
        b.add_op(kaspa_txscript::opcodes::codes::OpTrue).unwrap();
        b.drain()
    }

    #[test]
    fn digit_sum_accepts_the_ground_digest() {
        let (_pk, transcript, sig) = fixture();
        run_script(&sum_script(&fixture_digest(&sig, &transcript))).expect("ground sum is 480");
    }

    #[test]
    fn digit_sum_rejects_off_sum_digests() {
        let (_pk, transcript, sig) = fixture();
        let mut digest = fixture_digest(&sig, &transcript);
        // Find a single-byte mutation that moves the nibble sum off 480.
        for byte in 0..32 {
            for tweak in 1..=255u8 {
                digest[byte] ^= tweak;
                let sum: u16 = digest.iter().flat_map(|b| [b >> 4, b & 15]).map(u16::from).sum();
                if sum != 480 {
                    assert!(run_script(&sum_script(&digest)).is_err(), "byte {byte} tweak {tweak}");
                    return;
                }
                digest[byte] ^= tweak;
            }
        }
        panic!("no off-sum mutation found");
    }

    // -- oracle: full recovery --------------------------------------------------

    #[test]
    fn recovery_fragment_recovers_the_public_key() {
        let (pk, transcript, sig) = fixture();
        let digest = fixture_digest(&sig, &transcript);
        let mut b = ScriptBuilder::new();
        for _ in 0..3 {
            // stand-in for the three parked `previous` copies
            b.add_data(&[0xaa; 32]).unwrap();
            b.add_op(OpToAltStack).unwrap();
        }
        for i in (0..64).rev() {
            // park words w63-first so w0 pops first, as the witness does
            b.add_data(&sig.proof[32 * i..32 * i + 32]).unwrap();
            b.add_op(OpToAltStack).unwrap();
        }
        b.add_data(&digest).unwrap();
        emit_recovery(&mut b).unwrap();
        b.add_data(&pk).unwrap();
        b.add_op(OpEqual).unwrap();
        run_script(&b.drain()).expect("recovery matches the Rust public key");
    }

    #[test]
    fn recovery_fragment_rejects_a_modified_word() {
        let (pk, transcript, sig) = fixture();
        let digest = fixture_digest(&sig, &transcript);
        let mut proof = sig.proof.clone();
        proof[100] ^= 1;
        let mut b = ScriptBuilder::new();
        for _ in 0..3 {
            b.add_data(&[0xaa; 32]).unwrap();
            b.add_op(OpToAltStack).unwrap();
        }
        for i in (0..64).rev() {
            b.add_data(&proof[32 * i..32 * i + 32]).unwrap();
            b.add_op(OpToAltStack).unwrap();
        }
        b.add_data(&digest).unwrap();
        emit_recovery(&mut b).unwrap();
        b.add_data(&pk).unwrap();
        b.add_op(OpEqual).unwrap();
        assert!(run_script(&b.drain()).is_err());
    }

    // -- full-transaction harness ----------------------------------------------

    const INITIAL: u64 = 20_000_000_000;
    const PAYMENT: u64 = 1_000_000_000;
    const FEE: u64 = 50_000_000;

    fn always_true_spk() -> ScriptPublicKey {
        pay_to_script_hash_script(&[kaspa_txscript::opcodes::codes::OpTrue])
    }

    /// An ordinary P2SH(OP_TRUE) funding coin. Only its outpoint matters: the
    /// genesis covenant id is derived from it and the outputs it authorizes.
    fn funding_coin() -> (TransactionOutpoint, UtxoEntry) {
        let point = TransactionOutpoint::new(TransactionId::from_bytes([0x71; 32]), 7);
        (point, UtxoEntry::new(INITIAL + FEE, always_true_spk(), 1, false, None))
    }

    fn true_input(outpoint: TransactionOutpoint) -> TransactionInput {
        let redeem = [kaspa_txscript::opcodes::codes::OpTrue];
        let mut sig = push_bytes(&redeem.to_vec());
        sig.extend_from_slice(&push_bytes(&redeem.to_vec()));
        TransactionInput::new_with_compute_budget(outpoint, sig, 0, 0)
    }

    fn vault_input(
        outpoint: TransactionOutpoint,
        _utxo: UtxoEntry,
        previous: &Word,
        salt: &Word,
        proof: &[u8],
        redeem: &[u8],
    ) -> TransactionInput {
        let sig = vault_sig_script(redeem, previous, salt, proof);
        TransactionInput::new_with_compute_budget(outpoint, sig, 0, 17)
    }

    /// The funding transaction that creates the covenant: one ordinary input,
    /// one vault output. The genesis covenant id commits to the funding
    /// outpoint and the vault output itself.
    fn genesis_tx(guard: &Word) -> (Transaction, UtxoEntry, TransactionOutpoint) {
        let (point, _funding) = funding_coin();
        let vault_out = TransactionOutput {
            value: INITIAL,
            script_public_key: pay_to_script_hash_script(&build_vault_redeem(guard)),
            covenant: None,
        };
        let id = kaspa_consensus_core::hashing::covenant_id::covenant_id(
            point,
            [(0u32, &vault_out)].into_iter(),
        );
        let vault_out = TransactionOutput { covenant: Some(CovenantBinding::new(0, id)), ..vault_out };
        let mut tx = Transaction::new(
            1,
            vec![true_input(point)],
            vec![vault_out],
            0,
            Default::default(),
            0,
            vec![],
        );
        tx.finalize();
        let utxo =
            UtxoEntry::new(INITIAL, tx.outputs[0].script_public_key.clone(), 1, false, Some(id));
        let point = TransactionOutpoint::new(tx.id(), 0);
        (tx, utxo, point)
    }

    fn verify_tx(tx: &Transaction, entries: &[UtxoEntry]) -> Result<(), String> {
        verify_tx_units(tx, entries).map(|_| ())
    }

    /// Same as [`verify_tx`], returning the script units the vault input used.
    fn verify_tx_units(tx: &Transaction, entries: &[UtxoEntry]) -> Result<u64, String> {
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

    /// The standard two-output payment: successor covenant output then payment.
    fn pay_tx(
        vault_point: TransactionOutpoint,
        vault_utxo: UtxoEntry,
        guard: &Word,
        previous: &Word,
        salt: &Word,
        proof: &[u8],
        payment_spk: ScriptPublicKey,
        change: u64,
    ) -> Transaction {
        let redeem = build_vault_redeem(guard);
        let id = vault_utxo.covenant_id.unwrap();
        let mut tx = Transaction::new(
            1,
            vec![vault_input(vault_point, vault_utxo.clone(), previous, salt, proof, &redeem)],
            vec![
                TransactionOutput {
                    value: change,
                    script_public_key: pay_to_script_hash_script(&build_vault_redeem(previous)),
                    covenant: Some(CovenantBinding::new(0, id)),
                },
                TransactionOutput { value: PAYMENT, script_public_key: payment_spk, covenant: None },
            ],
            0,
            Default::default(),
            0,
            vec![],
        );
        tx.finalize();
        tx
    }

    /// Sign a fixture payment against a fresh chain: key signs `previous` in.
    fn signed_payment(guard: &Word, seed: Word, previous: Word) -> (crate::Spend, Signature, TransactionOutpoint, UtxoEntry) {
        let (_genesis, utxo, point) = genesis_tx(guard);
        let _ = &utxo;
        let key = SigningKey::from_seed(seed);
        let payment_spk = always_true_spk();
        let change = utxo.amount - PAYMENT - FEE;
        let spend = crate::Spend {
            txid: point.transaction_id.as_bytes(),
            index: point.index,
            input_value: utxo.amount,
            previous,
            change,
            payment: PAYMENT,
            payment_spk: spk_bytes(&payment_spk),
        };
        let sig = key.sign(&spend.transcript().unwrap());
        (spend, sig, point, utxo)
    }

    #[test]
    fn full_payment_accepts_in_the_engine() {
        let previous = [0x31; 32];
        let (key_seed, guard_key) = ([0x61u8; 32], SigningKey::from_seed([0x61; 32]));
        let _ = key_seed;
        let guard = crate::ots::link(previous, guard_key.public_key());
        let (spend, sig, point, utxo) = signed_payment(&guard, [0x61; 32], previous);
        let tx = pay_tx(
            point,
            utxo.clone(),
            &guard,
            &previous,
            &sig.salt,
            &sig.proof,
            always_true_spk(),
            spend.change,
        );
        verify_tx(&tx, &[utxo]).expect("the honest payment verifies");
    }

    #[test]
    fn engine_rejects_tampered_payments() {
        let previous = [0x31; 32];
        let guard = crate::ots::link(previous, SigningKey::from_seed([0x61; 32]).public_key());
        let (spend, sig, point, utxo) = signed_payment(&guard, [0x61; 32], previous);
        let tx = pay_tx(
            point.clone(),
            utxo.clone(),
            &guard,
            &previous,
            &sig.salt,
            &sig.proof,
            always_true_spk(),
            spend.change,
        );
        type Mutation = (&'static str, fn(&mut Transaction));
        let edits: &[Mutation] = &[
            ("alter payment", |t| t.outputs[1].value -= 1),
            ("alter retained amount", |t| t.outputs[0].value -= 1),
            ("replace recipient", |t| {
                t.outputs[1].script_public_key = t.outputs[0].script_public_key.clone()
            }),
            ("replace successor script", |t| {
                t.outputs[0].script_public_key = t.outputs[1].script_public_key.clone()
            }),
            ("additional output", |t| t.outputs.push(t.outputs[1].clone())),
            ("reorder outputs", |t| t.outputs.swap(0, 1)),
            ("unbind the successor", |t| t.outputs[0].covenant = None),
            ("malformed witness", |t| t.inputs[0].signature_script.clear()),
            ("change lock time", |t| t.lock_time = 1),
            ("change sequence", |t| t.inputs[0].sequence = 1),
            ("add payload", |t| t.payload = vec![1]),
            ("change version", |t| t.version = 2),
        ];
        for (label, edit) in edits {
            let mut tx = tx.clone();
            edit(&mut tx);
            tx.finalize();
            assert!(verify_tx(&tx, &[utxo.clone()]).is_err(), "accepted {label}");
        }
        let mut wrong = utxo.clone();
        wrong.amount += 1;
        assert!(verify_tx(&tx, &[wrong]).is_err(), "accepted wrong input value");
    }

    #[test]
    fn engine_rejects_modified_witnesses() {
        let previous = [0x31; 32];
        let guard = crate::ots::link(previous, SigningKey::from_seed([0x61; 32]).public_key());
        let (spend, sig, point, utxo) = signed_payment(&guard, [0x61; 32], previous);
        let build = |proof: &[u8], salt: &Word| {
            pay_tx(
                point.clone(),
                utxo.clone(),
                &guard,
                &previous,
                salt,
                proof,
                always_true_spk(),
                spend.change,
            )
        };
        let mut modified = sig.proof.clone();
        modified[32] ^= 1;
        let mut reordered = sig.proof.clone();
        reordered[..64].rotate_left(32);
        let mut bad_salt = sig.salt;
        bad_salt[0] ^= 1;
        let cases = [
            ("modified word", modified.as_slice(), sig.salt),
            ("reordered words", reordered.as_slice(), sig.salt),
            ("modified salt", sig.proof.as_slice(), bad_salt),
        ];
        for (label, proof, salt) in cases {
            let tx = build(proof, &salt);
            assert!(verify_tx(&tx, &[utxo.clone()]).is_err(), "accepted {label}");
        }
    }

    /// A nonterminal key cannot install a different successor guard: the
    /// signature covers `previous`, and the link check pins the guard.
    #[test]
    fn nonterminal_key_cannot_choose_a_different_guard() {
        let previous = [0x31; 32];
        let guard = crate::ots::link(previous, SigningKey::from_seed([0x61; 32]).public_key());
        let (spend, sig, point, utxo) = signed_payment(&guard, [0x61; 32], previous);
        let tx = pay_tx(
            point,
            utxo.clone(),
            &guard,
            &[0x99; 32], // a successor guard the signature never covered
            &sig.salt,
            &sig.proof,
            always_true_spk(),
            spend.change,
        );
        assert!(verify_tx(&tx, &[utxo]).is_err());
    }

    /// Two chained payments mirroring `main.rs`'s `two_payments`: the first
    /// key spends the genesis vault, then the terminal key (committed with a
    /// zero predecessor) rolls the whole chain over to a fresh head — which
    /// is exactly the link-check fallback path.
    #[test]
    fn rollover_spends_the_successor_output() {
        let terminal = SigningKey::from_seed([0x22; 32]);
        let middle = crate::ots::link([0; 32], terminal.public_key());
        let first = SigningKey::from_seed([0x61; 32]);
        let head = crate::ots::link(middle, first.public_key());

        // Step 1: first key spends the genesis vault; the successor output is
        // keyed to `middle`.
        let (spend1, sig1, point1, utxo1) = signed_payment(&head, [0x61; 32], middle);
        let tx1 = pay_tx(
            point1,
            utxo1.clone(),
            &head,
            &middle,
            &sig1.salt,
            &sig1.proof,
            always_true_spk(),
            spend1.change,
        );
        verify_tx(&tx1, &[utxo1.clone()]).expect("step 1 verifies");

        // Step 2: the terminal key rolls over to a fresh head; the ordinary
        // link check fails, so the zero-predecessor fallback must accept.
        let replacement = SigningKey::from_seed([0x33; 32]);
        let new_head = crate::ots::link([0; 32], replacement.public_key());
        let point2 = TransactionOutpoint::new(tx1.id(), 0);
        let spend2 = crate::Spend {
            txid: point2.transaction_id.as_bytes(),
            index: 0,
            input_value: spend1.change,
            previous: new_head,
            change: spend1.change - PAYMENT - FEE,
            payment: PAYMENT,
            payment_spk: spk_bytes(&always_true_spk()),
        };
        let sig2 = terminal.sign(&spend2.transcript().unwrap());
        let tx2 = pay_tx(
            point2,
            utxo1_from(&tx1),
            &middle, // the current guard of the spent output
            &new_head,
            &sig2.salt,
            &sig2.proof,
            always_true_spk(),
            spend2.change,
        );
        verify_tx(&tx2, &[utxo1_from(&tx1)]).expect("rollover verifies");
    }

    fn utxo1_from(tx: &Transaction) -> UtxoEntry {
        UtxoEntry::new(
            tx.outputs[0].value,
            tx.outputs[0].script_public_key.clone(),
            1,
            false,
            tx.outputs[0].covenant.as_ref().map(|c| c.covenant_id),
        )
    }

    // -- size comparison ---------------------------------------------------------

    /// Size and execution cost of the raw script against the Argent-compiled
    /// reference. The Argent figures come from the checked-in demo run:
    /// `kaspa-ots-chain` prints `Vault redeem script: 6586 bytes`,
    /// `input_script_bytes=8711` and `script_units=178511`.
    #[test]
    fn raw_script_is_smaller_than_silverscript() {
        let previous = [0x31; 32];
        let guard = crate::ots::link(previous, SigningKey::from_seed([0x61; 32]).public_key());
        let raw_len = build_vault_redeem(&guard).len();
        let (spend, sig, point, utxo) = signed_payment(&guard, [0x61; 32], previous);
        let tx = pay_tx(
            point,
            utxo.clone(),
            &guard,
            &previous,
            &sig.salt,
            &sig.proof,
            always_true_spk(),
            spend.change,
        );
        let units = verify_tx_units(&tx, &[utxo]).expect("the payment verifies");
        let witness_len = tx.inputs[0].signature_script.len();

        const SIL_REDEEM: usize = 6586;
        const SIL_INPUT: usize = 8711;
        const SIL_UNITS: u64 = 178511;
        println!("KOC1 vault        raw      silverscript   ratio");
        println!("redeem bytes      {raw_len:<8} {SIL_REDEEM:<14} {:.1}%", 100.0 * raw_len as f64 / SIL_REDEEM as f64);
        println!("input bytes       {witness_len:<8} {SIL_INPUT:<14} {:.1}%", 100.0 * witness_len as f64 / SIL_INPUT as f64);
        println!("script units      {units:<8} {SIL_UNITS:<14} {:.1}%", 100.0 * units as f64 / SIL_UNITS as f64);
        assert!(raw_len < SIL_REDEEM, "raw redeem must be smaller");
        assert!(witness_len < SIL_INPUT, "raw witness must be smaller");
        assert!(units < SIL_UNITS, "raw execution must be cheaper");
    }
}
