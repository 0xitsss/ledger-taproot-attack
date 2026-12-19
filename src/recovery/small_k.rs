//! Bounded discrete-log search for raw nonces `k < 2^bits`.
//!
//! The paper enumerates the set `{kG | 0 <= k < 2^32}` and filters the
//! published `R_x` values against it. BIP340 normalizes an odd-Y `kG` to
//! `(n-k)G`, so a hit on the x-coordinate must be normalized back to the
//! even-Y representative before recovering `d`. This also detects the raw
//! low-entropy nonce when the signer stored `n-k`.
//!
//! Two strategies are implemented:
//!
//! * `Bsgs` — a shared baby-step table plus a per-signature giant-step walk.
//!   This is the right choice for small/debug inputs and is used by `Auto`
//!   below 1024 signatures.
//! * `Bloom` — build a Bloom filter over the signatures' `R_x` values, then
//!   enumerate `kG` in 2^24-wide ranges. A hit gives the exact `k` directly,
//!   so no second baby-step/giant-step confirmation is needed. This inverts
//!   the paper's Bloom construction: it uses `O(N)` bits instead of `~5 GiB`
//!   for all 2^32 points, while being mathematically equivalent.

use super::edge::Edge;
use super::jsonl::{Finding, JsonlWriter};
use super::reuse::SortedEdges;
use super::scalar::{
    challenge, check_and_normalize_d, normalize_scalar, point_from_scalar, point_from_x_even,
    point_x, recover_d, scalar_from_bytes_canonical, scalar_to_bytes,
};
use super::SmallKMode;
use anyhow::{bail, Context, Result};
use k256::Scalar;
use rayon::prelude::*;
use secp256k1::{All, PublicKey, Secp256k1};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

const BSGS_HARD_MAX: u64 = 2_000_000;
const BLOOM_BITS_PER_ITEM: u32 = 16;
// A tiny signature set would otherwise produce a tiny Bloom filter that says
// "maybe" for almost every one of the 2^32 nonce points, blowing up the hit
// map. A minimum of 65,536 filter bits (8 KiB) makes that case effectively
// impossible.
const BLOOM_MIN_BITS: usize = 1 << 16;

#[derive(Debug, Clone, Default)]
pub struct SmallKStats {
    pub mode_used: &'static str,
    pub bits: u32,
    pub candidates: u64,
    pub hits: u64,
    pub false_positives: u64,
    pub recovered: u64,
}

pub fn analyze(
    secp: &Secp256k1<All>,
    run_paths: &[PathBuf],
    edge_count: u64,
    bits: u32,
    mode: SmallKMode,
    writer: &mut JsonlWriter,
    stats: &mut SmallKStats,
) -> Result<()> {
    if !(1..=32).contains(&bits) {
        bail!("--small-k-bits must be in 1..=32");
    }
    let mode = match mode {
        SmallKMode::Auto => {
            // BSGS does about 2^(ceil(bits/2)+1) point operations per
            // signature; Bloom does 2^bits once for the whole run. Pick the
            // cheaper strategy instead of using a fixed signature count.
            let bsgs_steps = edge_count.saturating_mul(1u64 << (bits.div_ceil(2) + 1));
            let bloom_steps = 1u64 << bits;
            if edge_count <= BSGS_HARD_MAX && bsgs_steps < bloom_steps {
                SmallKMode::Bsgs
            } else {
                SmallKMode::Bloom
            }
        }
        other => other,
    };
    stats.bits = bits;
    match mode {
        SmallKMode::Off => {
            stats.mode_used = "off";
            Ok(())
        }
        SmallKMode::Bsgs => {
            stats.mode_used = "bsgs";
            analyze_bsgs(secp, run_paths, edge_count, bits, writer, stats)
        }
        SmallKMode::Bloom => {
            stats.mode_used = "bloom";
            analyze_bloom(secp, run_paths, edge_count, bits, writer, stats)
        }
        SmallKMode::Auto => unreachable!("auto resolved above"),
    }
}

fn read_all_edges(run_paths: &[PathBuf]) -> Result<Vec<Edge>> {
    let mut edges = Vec::new();
    let mut iter = SortedEdges::open(run_paths)?;
    while let Some(edge) = iter.next_edge()? {
        edges.push(edge);
    }
    Ok(edges)
}

struct BabyTable {
    m: u64,
    giants: u64,
    points: HashMap<[u8; 32], u64>,
    neg_m_g: PublicKey,
}

fn build_baby_table(secp: &Secp256k1<All>, bits: u32) -> Result<BabyTable> {
    let m_bits = bits.div_ceil(2);
    let m = 1u64 << m_bits;
    let total = 1u64 << bits;
    let giants = total.div_ceil(m);
    let g = point_from_scalar(secp, &Scalar::ONE)?;
    let mut points = HashMap::with_capacity(m as usize);
    let mut p = g;
    for j in 1..m {
        // Store all baby steps, not only even-Y points: the giant-step
        // decomposition may involve an odd baby point even when the final
        // nonce point R is even. The final kG parity is checked on a hit.
        points.insert(point_x(&p), j);
        p = p.combine(&g).context("baby-step point addition failed")?;
    }
    // After the loop p == m*G.
    let neg_m_g = p.negate(secp);
    Ok(BabyTable {
        m,
        giants,
        points,
        neg_m_g,
    })
}

fn search_bsgs(
    secp: &Secp256k1<All>,
    table: &BabyTable,
    r_x: &[u8; 32],
    bits: u32,
) -> Result<Option<u64>> {
    // Signatures publish only x(R). A bounded raw nonce k can therefore
    // appear as either R = kG (even) or -R = kG (odd, normalized to n-k by
    // BIP340). Search both preimages; finding_for_edge normalizes the result.
    let r_even = point_from_x_even(r_x)?;
    if let Some(k) = search_bsgs_point(table, &r_even, bits)? {
        return Ok(Some(k));
    }
    let r_odd = r_even.negate(secp);
    search_bsgs_point(table, &r_odd, bits)
}

fn search_bsgs_point(table: &BabyTable, start: &PublicKey, bits: u32) -> Result<Option<u64>> {
    let total = 1u64 << bits;
    let mut cur = *start;
    for i in 0..table.giants {
        if let Some(&j) = table.points.get(&point_x(&cur)) {
            let k = i * table.m + j;
            if k > 0 && k < total {
                return Ok(Some(k));
            }
        }
        if i + 1 < table.giants {
            match cur.combine(&table.neg_m_g) {
                Ok(next) => cur = next,
                Err(_) => {
                    // cur == m*G, i.e. the baby step is j = 0.
                    let k = (i + 1) * table.m;
                    return Ok((k > 0 && k < total).then_some(k));
                }
            }
        }
    }
    Ok(None)
}

fn analyze_bsgs(
    secp: &Secp256k1<All>,
    run_paths: &[PathBuf],
    edge_count: u64,
    bits: u32,
    writer: &mut JsonlWriter,
    stats: &mut SmallKStats,
) -> Result<()> {
    if edge_count > BSGS_HARD_MAX {
        bail!(
            "BSGS mode is limited to {BSGS_HARD_MAX} signatures; use --small-k-mode bloom for large inputs"
        );
    }
    let edges = read_all_edges(run_paths)?;
    stats.candidates = edges.len() as u64;
    let table = Arc::new(build_baby_table(secp, bits)?);
    let found: Vec<(Edge, Option<u64>)> = edges
        .par_iter()
        .map(|edge| {
            let k = search_bsgs(secp, &table, &edge.r_x, bits)?;
            Ok((*edge, k))
        })
        .collect::<Result<Vec<_>>>()?;

    for (edge, k) in found {
        let Some(k) = k else { continue };
        stats.hits += 1;
        if let Some(finding) = finding_for_edge(secp, &edge, k) {
            if writer.emit(finding)? {
                stats.recovered += 1;
            }
        } else {
            stats.false_positives += 1;
        }
    }
    Ok(())
}

fn finding_for_edge(secp: &Secp256k1<All>, edge: &Edge, k: u64) -> Option<Finding> {
    let e = challenge(&edge.r_x, &edge.q, &edge.m);
    let s = scalar_from_bytes_canonical(edge.s).ok()?;
    let k_scalar = Scalar::from(k);
    // BIP340 can negate an odd-Y candidate; normalize to the even-Y
    // representative used by the signature. This detects a low-entropy raw
    // nonce even when the signer's normalization mapped it to n-k.
    let (k_effective, point) = normalize_scalar(secp, k_scalar).ok()?;
    if point_x(&point) != edge.r_x {
        return None;
    }
    let d = recover_d(s, k_effective, e).ok()?;
    let d = check_and_normalize_d(secp, d, &edge.q).ok()?;
    Some(Finding {
        pubkey: edge.q,
        privkey: Some(scalar_to_bytes(&d)),
        source: "single_check",
        check_type: "small_k",
        height: edge.height,
        txid: edge.txid,
        input_index: edge.input_index,
        sig: edge.sig(),
        sighash_e: edge.m,
        sighash_type: edge.sighash_type,
        cycle_length: None,
        shard: edge.shard,
    })
}

struct Bloom {
    bits: Vec<u64>,
    nbits: u64,
    k: u32,
}

impl Bloom {
    fn new(expected_items: usize, bits_per_item: u32) -> Self {
        let raw_bits = expected_items
            .max(1)
            .saturating_mul(bits_per_item as usize)
            .max(BLOOM_MIN_BITS);
        let nbits = ((raw_bits as u64) + 63) & !63;
        let k = ((bits_per_item as f64) * std::f64::consts::LN_2)
            .round()
            .clamp(1.0, 16.0) as u32;
        Self {
            bits: vec![0u64; (nbits / 64) as usize],
            nbits,
            k,
        }
    }

    fn insert(&mut self, item: &[u8; 32]) {
        let (h1, h2) = hash_pair(item);
        for i in 0..self.k {
            let idx = h1.wrapping_add(u64::from(i).wrapping_mul(h2)) % self.nbits;
            self.bits[(idx / 64) as usize] |= 1u64 << (idx % 64);
        }
    }

    fn contains(&self, item: &[u8; 32]) -> bool {
        let (h1, h2) = hash_pair(item);
        for i in 0..self.k {
            let idx = h1.wrapping_add(u64::from(i).wrapping_mul(h2)) % self.nbits;
            if self.bits[(idx / 64) as usize] & (1u64 << (idx % 64)) == 0 {
                return false;
            }
        }
        true
    }
}

fn hash_pair(bytes: &[u8; 32]) -> (u64, u64) {
    let mut h1 = 0x9e37_79b9_7f4a_7c15u64;
    let mut h2 = 0xc2b2_ae3d_27d4_eb4fu64;
    for chunk in bytes.as_chunks::<8>().0 {
        let v = u64::from_le_bytes(*chunk);
        h1 ^= v;
        h1 = h1.wrapping_mul(0x0000_0100_0000_01b3);
        h1 ^= h1 >> 32;
        h2 ^= v.rotate_left(17);
        h2 = h2.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        h2 ^= h2 >> 29;
    }
    (h1, h2 | 1)
}

fn build_signature_bloom(run_paths: &[PathBuf], edge_count: u64) -> Result<(Bloom, u64)> {
    let mut bloom = Bloom::new(edge_count as usize, BLOOM_BITS_PER_ITEM);
    let mut iter = SortedEdges::open(run_paths)?;
    let mut n = 0u64;
    while let Some(edge) = iter.next_edge()? {
        bloom.insert(&edge.r_x);
        n += 1;
    }
    Ok((bloom, n))
}

fn analyze_bloom(
    secp: &Secp256k1<All>,
    run_paths: &[PathBuf],
    edge_count: u64,
    bits: u32,
    writer: &mut JsonlWriter,
    stats: &mut SmallKStats,
) -> Result<()> {
    let (bloom, n) = build_signature_bloom(run_paths, edge_count)?;
    if n == 0 {
        return Ok(());
    }
    let total = 1u64 << bits;
    let range_bits = bits.min(24);
    let range_size = 1u64 << range_bits;
    let ranges = total.div_ceil(range_size);
    let g = point_from_scalar(secp, &Scalar::ONE)?;
    stats.candidates = total.saturating_sub(1);

    let per_range: Vec<Vec<([u8; 32], u64)>> = (0..ranges)
        .into_par_iter()
        .map(|range| enumerate_range(secp, &bloom, &g, range, range_size, total))
        .collect::<Result<Vec<_>>>()?;

    let mut hit_map: HashMap<[u8; 32], Vec<u64>> = HashMap::new();
    for hits in per_range {
        for (x, k) in hits {
            hit_map.entry(x).or_default().push(k);
        }
    }
    stats.hits = hit_map.len() as u64;
    if hit_map.is_empty() {
        return Ok(());
    }

    let mut matched_x: HashSet<[u8; 32]> = HashSet::new();
    let mut iter = SortedEdges::open(run_paths)?;
    while let Some(edge) = iter.next_edge()? {
        let Some(ks) = hit_map.get(&edge.r_x) else {
            continue;
        };
        matched_x.insert(edge.r_x);
        for &k in ks {
            if let Some(finding) = finding_for_edge(secp, &edge, k) {
                if writer.emit(finding)? {
                    stats.recovered += 1;
                }
            } else {
                stats.false_positives += 1;
            }
        }
    }
    stats.false_positives += (hit_map.len() - matched_x.len()) as u64;
    Ok(())
}

fn enumerate_range(
    secp: &Secp256k1<All>,
    bloom: &Bloom,
    g: &PublicKey,
    range: u64,
    range_size: u64,
    total: u64,
) -> Result<Vec<([u8; 32], u64)>> {
    let start = (range * range_size).max(1);
    let end = ((range + 1) * range_size).min(total);
    if start >= end {
        return Ok(Vec::new());
    }
    let mut point = point_from_scalar(secp, &Scalar::from(start))?;
    let mut hits = Vec::new();
    for k in start..end {
        let x = point_x(&point);
        if bloom.contains(&x) {
            hits.push((x, k));
        }
        if k + 1 < end {
            point = point
                .combine(g)
                .context("small-k range point addition failed")?;
        }
    }
    Ok(hits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bloom_has_no_false_negatives() {
        let mut bloom = Bloom::new(16, 12);
        let mut items = Vec::new();
        for i in 0u8..16 {
            let item = [i; 32];
            bloom.insert(&item);
            items.push(item);
        }
        for item in items {
            assert!(bloom.contains(&item));
        }
    }

    #[test]
    fn tiny_bloom_has_a_minimum_size() {
        let bloom = Bloom::new(1, 16);
        assert!(bloom.nbits >= BLOOM_MIN_BITS as u64);
    }
}
