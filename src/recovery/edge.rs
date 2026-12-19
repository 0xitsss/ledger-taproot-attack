//! Compact fixed-size signature edge used by the external sort and the
//! nonce-reuse graph.
//!
//! The full signature is `R_x || s`, so storing `R_x` and `s` separately saves
//! 32 bytes per edge compared with the 180-byte run format used by the scanner.

use crate::model::Record;
use std::cmp::Ordering;

pub const EDGE_BYTES: usize = 171;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Edge {
    pub r_x: [u8; 32],
    pub q: [u8; 32],
    pub s: [u8; 32],
    pub m: [u8; 32],
    pub txid: [u8; 32],
    pub height: u32,
    pub input_index: u32,
    pub sighash_type: u8,
    pub shard: u16,
}

impl Edge {
    pub fn from_record(record: &Record) -> Self {
        let mut r_x = [0u8; 32];
        r_x.copy_from_slice(&record.sig[..32]);
        let mut s = [0u8; 32];
        s.copy_from_slice(&record.sig[32..]);
        Self {
            r_x,
            q: record.pubkey,
            s,
            m: record.sighash_e,
            txid: record.txid,
            height: record.height,
            input_index: record.input_index,
            sighash_type: record.sighash_type,
            shard: record.shard,
        }
    }

    pub fn sig(&self) -> [u8; 64] {
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&self.r_x);
        sig[32..].copy_from_slice(&self.s);
        sig
    }

    /// Sort key for the external sort: group by `R_x`, then deterministic
    /// tie-breakers that do not affect graph semantics.
    pub fn sort_key(&self) -> ([u8; 32], [u8; 32], [u8; 32], u32) {
        (self.r_x, self.q, self.txid, self.input_index)
    }

    pub fn cmp_by_sort_key(&self, other: &Self) -> Ordering {
        self.sort_key().cmp(&other.sort_key())
    }

    pub fn to_bytes(self) -> [u8; EDGE_BYTES] {
        let mut out = [0u8; EDGE_BYTES];
        let mut o = 0;
        out[o..o + 32].copy_from_slice(&self.r_x);
        o += 32;
        out[o..o + 32].copy_from_slice(&self.q);
        o += 32;
        out[o..o + 32].copy_from_slice(&self.s);
        o += 32;
        out[o..o + 32].copy_from_slice(&self.m);
        o += 32;
        out[o..o + 32].copy_from_slice(&self.txid);
        o += 32;
        out[o..o + 4].copy_from_slice(&self.height.to_le_bytes());
        o += 4;
        out[o..o + 4].copy_from_slice(&self.input_index.to_le_bytes());
        o += 4;
        out[o] = self.sighash_type;
        o += 1;
        out[o..o + 2].copy_from_slice(&self.shard.to_le_bytes());
        debug_assert_eq!(o + 2, EDGE_BYTES);
        out
    }

    pub fn from_bytes(bytes: &[u8; EDGE_BYTES]) -> Self {
        let mut r_x = [0u8; 32];
        r_x.copy_from_slice(&bytes[0..32]);
        let mut q = [0u8; 32];
        q.copy_from_slice(&bytes[32..64]);
        let mut s = [0u8; 32];
        s.copy_from_slice(&bytes[64..96]);
        let mut m = [0u8; 32];
        m.copy_from_slice(&bytes[96..128]);
        let mut txid = [0u8; 32];
        txid.copy_from_slice(&bytes[128..160]);
        let height = u32::from_le_bytes(bytes[160..164].try_into().unwrap());
        let input_index = u32::from_le_bytes(bytes[164..168].try_into().unwrap());
        let sighash_type = bytes[168];
        let shard = u16::from_le_bytes(bytes[169..171].try_into().unwrap());
        Self {
            r_x,
            q,
            s,
            m,
            txid,
            height,
            input_index,
            sighash_type,
            shard,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Edge {
        Edge {
            r_x: [1; 32],
            q: [2; 32],
            s: [3; 32],
            m: [4; 32],
            txid: [5; 32],
            height: 840_000,
            input_index: 7,
            sighash_type: 1,
            shard: 3,
        }
    }

    #[test]
    fn edge_round_trips_through_fixed_bytes() {
        let edge = sample();
        assert_eq!(Edge::from_bytes(&edge.to_bytes()), edge);
        assert_eq!(edge.to_bytes().len(), EDGE_BYTES);
        assert_eq!(edge.sig()[..32], edge.r_x);
        assert_eq!(edge.sig()[32..], edge.s);
    }
}
