//! The deposit-inbox `sweep` covenant as a raw txscript (`deposit_inbox.ag`).
//!
//! An ordinary P2SH address committing to one authenticated vault covenant
//! ID. The sweep pairs the inbox input (index 0, unbound) with the vault
//! input it credits (index 1): the vault's single authorized output must pay
//! the vault's own script, receiving at least the inbox's value on top of
//! the vault input's balance. No witness, no successor — the inbox dies in
//! the sweep.
//!
//! State template: `<vault_id: push32>` at offset 0, living at the bottom of
//! the data stack for the whole (short) script.

use crate::ots::Word;
use kaspa_txscript::opcodes::codes::*;
use kaspa_txscript::script_builder::{ScriptBuilder, ScriptBuilderResult};

/// Build the inbox redeem script for one vault covenant ID.
pub fn build_inbox_redeem(vault_id: &Word) -> Vec<u8> {
    let mut b = ScriptBuilder::new();
    emit_inbox(&mut b, vault_id).expect("inbox emits");
    b.drain()
}

/// The sweep entry. Stack: `[vault_id]` throughout; every check consumes
/// only what it pushes above it.
fn emit_inbox(b: &mut ScriptBuilder, vault_id: &Word) -> ScriptBuilderResult<()> {
    b.add_data(vault_id)?; // state template at offset 0

    // zero32 = vault_id ⊕ vault_id (the state is exactly 32 bytes).
    b.add_op(OpDup)?;
    b.add_op(OpDup)?;
    b.add_op(OpXor)?; // [vid, zero32]

    // The inbox input itself must be unbound: OpInputCovenantId(0) == zero.
    b.add_op(Op0)?;
    b.add_op(OpInputCovenantId)?; // [vid, zero32, cov0]
    b.add_op(OpEqualVerify)?; // [vid]

    // The sweeping input is index 0.
    b.add_op(OpTxInputIndex)?;
    b.add_op(Op0)?;
    b.add_op(OpNumEqualVerify)?;

    // vault_id != zero, keeping the vault_id for the covenant check below.
    b.add_op(OpDup)?;
    b.add_op(OpDup)?;
    b.add_op(OpDup)?;
    b.add_op(OpXor)?;
    b.add_op(OpEqual)?;
    b.add_op(OpNot)?;
    b.add_op(OpVerify)?;

    // The credited input is index 1 and carries the vault's covenant.
    b.add_op(OpTrue)?;
    b.add_op(OpInputCovenantId)?; // [vid, cov1]
    b.add_op(OpEqualVerify)?;

    // It authorizes exactly one output.
    b.add_op(OpTrue)?;
    b.add_op(OpAuthOutputCount)?;
    b.add_op(OpTrue)?;
    b.add_op(OpNumEqualVerify)?;

    // That output pays the vault's own script: spk(credited) == spk(input 1).
    b.add_op(OpTrue)?;
    b.add_op(Op0)?;
    b.add_op(OpAuthOutputIdx)?; // [credited]
    b.add_op(OpDup)?; // keep for the value check
    b.add_op(OpTxOutputSpk)?; // [credited, spk_out]
    b.add_op(OpTrue)?;
    b.add_op(OpTxInputSpk)?; // [credited, spk_out, spk_in]
    b.add_op(OpEqualVerify)?; // [credited]

    // outputs[credited].value - inputs[1].value >= self.value (this inbox's
    // own amount).
    b.add_op(OpTxOutputAmount)?; // [credited_value]
    b.add_op(OpTrue)?;
    b.add_op(OpTxInputAmount)?; // [credited_value, in1]
    b.add_op(OpSub)?; // [delta]
    b.add_op(Op0)?;
    b.add_op(OpTxInputAmount)?; // [delta, own]
    b.add_op(OpSwap)?; // [own, delta]
    b.add_op(OpLessThanOrEqual)?; // own <= delta
    b.add_op(OpVerify)?;

    b.add_op(OpTrue)?; // the vault_id was consumed by the covenant check
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ots::SigningKey;
    use crate::ots::link;
    use crate::rawscript::push_bytes;
    use crate::rawscript::receive::build_receive_vault_redeem;
    use crate::rawscript::test_util::{covenant_input, genesis_tx, verify_tx};
    use kaspa_consensus_core::tx::TransactionId;
    use kaspa_consensus_core::tx::{
        CovenantBinding, Transaction, TransactionOutpoint, TransactionOutput, UtxoEntry,
    };
    use kaspa_txscript::pay_to_script_hash_script;

    /// A sweep pairs the inbox (input 0, unbound) with the vault it credits
    /// (input 1), whose single authorized output pays the vault's own script
    /// with at least the inbox's value on top.
    #[test]
    fn sweep_credits_the_vault() {
        let terminal = SigningKey::from_seed([0x22; 32]);
        let middle = link([0; 32], terminal.public_key());
        let first = SigningKey::from_seed([0x61; 32]);
        let head = link(middle, first.public_key());
        let min_receive = 100_000_000u64;

        let vault_spk = pay_to_script_hash_script(&build_receive_vault_redeem(&head, min_receive));
        let (_, vault_utxo, vault_point) = genesis_tx(
            TransactionOutpoint::new(TransactionId::from_bytes([0x71; 32]), 3),
            700_000_000,
            vault_spk.clone(),
        );
        let vault_id = vault_utxo.covenant_id.unwrap();

        // The inbox: an ordinary P2SH output of its own.
        let inbox_spk = pay_to_script_hash_script(&build_inbox_redeem(
            &vault_id.as_bytes().try_into().unwrap(),
        ));
        let inbox_point = TransactionOutpoint::new(TransactionId::from_bytes([0x72; 32]), 9);
        let deposit = 400_000_000u64;

        let credited = 1_100_000_000u64;
        let mut tx = Transaction::new(
            1,
            vec![
                covenant_input(
                    inbox_point,
                    push_bytes(&build_inbox_redeem(
                        &vault_id.as_bytes().try_into().unwrap(),
                    )),
                    1,
                ),
                covenant_input(
                    vault_point,
                    {
                        // the vault continues itself via the receive entry
                        push_bytes(&build_receive_vault_redeem(&head, min_receive))
                    },
                    25,
                ),
            ],
            vec![TransactionOutput {
                value: credited,
                script_public_key: vault_spk.clone(),
                covenant: Some(CovenantBinding::new(1, vault_id)),
            }],
            0,
            Default::default(),
            0,
            vec![],
        );
        tx.finalize();
        let entries = vec![
            UtxoEntry::new(deposit, inbox_spk, 1, false, None),
            vault_utxo.clone(),
        ];
        verify_tx(&tx, &entries).expect("sweep verifies");

        // Below the deposit: the credit delta no longer covers the inbox.
        let mut low = tx.clone();
        low.outputs[0].value = 700_000_000 + deposit - 1;
        low.finalize();
        assert!(
            verify_tx(&low, &entries).is_err(),
            "accepted an under-credit"
        );
    }
}
