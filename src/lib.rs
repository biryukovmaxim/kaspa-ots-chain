pub mod advanced;
pub mod advanced_genesis;
pub mod deposit_inbox;
pub mod ots;
pub mod rawscript;
pub mod receive_target;

use ots::Word;

/// Authorized economic fields in the KOC1 two-output payment. Amounts
/// are sompi. The final field carries the node's versioned SPK serialization.
pub struct Spend {
    pub txid: Word,
    pub index: u32,
    pub input_value: u64,
    pub previous: Word,
    pub change: u64,
    pub payment: u64,
    pub payment_spk: Vec<u8>,
}

impl Spend {
    pub fn transcript(&self) -> Result<Vec<u8>, &'static str> {
        if self.previous == [0; 32] {
            return Err("successor guard must be nonzero");
        }
        if self.change == 0 || self.payment == 0 {
            return Err("Kaspa requires both output amounts to be positive");
        }
        if self.input_value > kaspa_consensus_core::constants::MAX_SOMPI
            || self
                .change
                .checked_add(self.payment)
                .is_none_or(|v| v > self.input_value)
        {
            return Err("amounts exceed the available input or Kaspa supply limit");
        }
        if self.payment_spk.len() < 2 {
            return Err("payment SPK must include the two-byte version");
        }
        let mut bytes = Vec::with_capacity(96 + self.payment_spk.len());
        bytes.extend_from_slice(&self.txid);
        bytes.extend_from_slice(&u64::from(self.index).to_le_bytes());
        bytes.extend_from_slice(&self.input_value.to_le_bytes());
        bytes.extend_from_slice(&self.previous);
        bytes.extend_from_slice(&self.change.to_le_bytes());
        bytes.extend_from_slice(&self.payment.to_le_bytes());
        bytes.extend_from_slice(&self.payment_spk);
        Ok(bytes)
    }
}
