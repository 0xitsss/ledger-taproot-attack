//! Record model and deterministic sharding.
//!
//! The on-disk run format is a fixed 180-byte little-endian encoding. Keeping
//! it fixed-size makes the external merge trivial and avoids a serialization
//! dependency in the hot path.

use sha2::{Digest, Sha256};
use std::cmp::Ordering;

pub const RECORD_BYTES: usize = 180;

/// One verified BIP340 key-path signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    pub pubkey: [u8; 32],
    pub sig: [u8; 64],
    pub sighash_e: [u8; 32],
    pub sighash_type: u8,
    pub txid: [u8; 32],
    pub input_index: u32,
    pub height: u32,
    pub block_time: i64,
    pub is_keypath: bool,
    pub shard: u16,
}

impl Record {
    /// Sort key required by the output specification:
    /// `(pubkey, height, txid, input_index)`.
    pub fn sort_key(&self) -> ([u8; 32], u32, [u8; 32], u32) {
        (self.pubkey, self.height, self.txid, self.input_index)
    }

    pub fn cmp_by_spec(&self, other: &Self) -> Ordering {
        self.pubkey
            .cmp(&other.pubkey)
            .then_with(|| self.height.cmp(&other.height))
            .then_with(|| self.txid.cmp(&other.txid))
            .then_with(|| self.input_index.cmp(&other.input_index))
    }

    pub fn to_bytes(&self) -> [u8; RECORD_BYTES] {
        let mut out = [0u8; RECORD_BYTES];
        let mut o = 0;
        out[o..o + 32].copy_from_slice(&self.pubkey);
        o += 32;
        out[o..o + 64].copy_from_slice(&self.sig);
        o += 64;
        out[o..o + 32].copy_from_slice(&self.sighash_e);
        o += 32;
        out[o] = self.sighash_type;
        o += 1;
        out[o..o + 32].copy_from_slice(&self.txid);
        o += 32;
        out[o..o + 4].copy_from_slice(&self.input_index.to_le_bytes());
        o += 4;
        out[o..o + 4].copy_from_slice(&self.height.to_le_bytes());
        o += 4;
        out[o..o + 8].copy_from_slice(&self.block_time.to_le_bytes());
        o += 8;
        out[o] = u8::from(self.is_keypath);
        o += 1;
        out[o..o + 2].copy_from_slice(&self.shard.to_le_bytes());
        debug_assert_eq!(o + 2, RECORD_BYTES);
        out
    }

    pub fn from_bytes(bytes: &[u8; RECORD_BYTES]) -> Self {
        let mut r = [0u8; 32];
        r.copy_from_slice(&bytes[0..32]);
        let pubkey = r;
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&bytes[32..96]);
        let mut sighash_e = [0u8; 32];
        sighash_e.copy_from_slice(&bytes[96..128]);
        let sighash_type = bytes[128];
        let mut txid = [0u8; 32];
        txid.copy_from_slice(&bytes[129..161]);
        let input_index = u32::from_le_bytes(bytes[161..165].try_into().unwrap());
        let height = u32::from_le_bytes(bytes[165..169].try_into().unwrap());
        let block_time = i64::from_le_bytes(bytes[169..177].try_into().unwrap());
        let is_keypath = bytes[177] != 0;
        let shard = u16::from_le_bytes(bytes[178..180].try_into().unwrap());
        Self {
            pubkey,
            sig,
            sighash_e,
            sighash_type,
            txid,
            input_index,
            height,
            block_time,
            is_keypath,
            shard,
        }
    }
}

/// Stable shard assignment. We hash the x-only public key with SHA-256 and use
/// the first eight bytes as an unsigned integer. `DefaultHasher` is not used
/// because its output is not stable across processes.
pub fn shard_for_pubkey(pubkey: &[u8; 32], shards: u16) -> u16 {
    assert!(shards > 0, "shard count must be positive");
    let digest = Sha256::digest(pubkey);
    let mut prefix = [0u8; 8];
    prefix.copy_from_slice(&digest[..8]);
    (u64::from_be_bytes(prefix) % u64::from(shards)) as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Record {
        Record {
            pubkey: [1u8; 32],
            sig: [2u8; 64],
            sighash_e: [3u8; 32],
            sighash_type: 0x01,
            txid: [4u8; 32],
            input_index: 7,
            height: 840_000,
            block_time: 1_700_000_000,
            is_keypath: true,
            shard: 3,
        }
    }

    #[test]
    fn record_round_trips_through_fixed_bytes() {
        let record = sample();
        assert_eq!(Record::from_bytes(&record.to_bytes()), record);
    }

    #[test]
    fn shard_is_stable_and_in_range() {
        let pubkey = [9u8; 32];
        let first = shard_for_pubkey(&pubkey, 20);
        assert_eq!(first, shard_for_pubkey(&pubkey, 20));
        assert!(first < 20);
    }

    #[test]
    fn sort_key_is_pubkey_height_txid_input_index() {
        let mut a = sample();
        let mut b = sample();
        b.height = a.height + 1;
        assert_eq!(a.cmp_by_spec(&b), Ordering::Less);
        a.pubkey[0] = 0;
        b.pubkey[0] = 1;
        assert_eq!(a.cmp_by_spec(&b), Ordering::Less);
    }
}
