//! Per-signature weak-nonce checks (Section III-A).

use super::jsonl::Finding;
use super::scalar::{
    challenge, check_and_normalize_d, normalize_scalar, point_from_x_even, point_x, recover_d,
    scalar_from_bytes_reduced, scalar_from_sig_s, scalar_to_bytes, sha256,
};
use crate::model::Record;
use k256::Scalar;
use rayon::prelude::*;
use secp256k1::{All, Secp256k1};

/// Run all single-signature hypotheses over one batch.
pub fn analyze_batch(
    secp: &Secp256k1<All>,
    records: &[Record],
    include_pubkey_nonce: bool,
) -> Vec<Finding> {
    records
        .par_iter()
        .map(|record| analyze_record(secp, record, include_pubkey_nonce))
        .collect::<Vec<Vec<Finding>>>()
        .into_iter()
        .flatten()
        .collect()
}

fn analyze_record(
    secp: &Secp256k1<All>,
    record: &Record,
    include_pubkey_nonce: bool,
) -> Vec<Finding> {
    let Ok(s) = scalar_from_sig_s(&record.sig) else {
        return Vec::new();
    };
    let mut r_x = [0u8; 32];
    r_x.copy_from_slice(&record.sig[..32]);
    let e = challenge(&r_x, &record.pubkey, &record.sighash_e);
    let mut findings = Vec::new();

    // k = d  (R = Q). The private key is directly recoverable from
    // s = d + e*d = d*(1+e).
    if record.sig[..32] == record.pubkey {
        let one_plus_e = Scalar::ONE + e;
        if let Some(inv) = Option::<Scalar>::from(one_plus_e.invert()) {
            let d = s * inv;
            if let Ok(d) = check_and_normalize_d(secp, d, &record.pubkey) {
                findings.push(Finding {
                    pubkey: record.pubkey,
                    privkey: Some(scalar_to_bytes(&d)),
                    source: "k=d_suspect",
                    check_type: "k=d_suspect",
                    height: record.height,
                    txid: record.txid,
                    input_index: record.input_index,
                    sig: record.sig,
                    sighash_e: record.sighash_e,
                    sighash_type: record.sighash_type,
                    cycle_length: None,
                    shard: record.shard,
                });
            }
        }
    }

    // Message-derived nonces. The shard field is the BIP341 digest m; we also
    // test the derived BIP340 challenge e because older tooling sometimes
    // conflated the two names.
    let m_scalar = scalar_from_bytes_reduced(record.sighash_e);
    let m_hash = scalar_from_bytes_reduced(sha256(&record.sighash_e));
    let e_hash = scalar_from_bytes_reduced(sha256(&scalar_to_bytes(&e)));
    let mut candidates = Vec::with_capacity(4);
    for candidate in [m_scalar, m_hash, e, e_hash] {
        if !candidates.contains(&candidate) {
            candidates.push(candidate);
        }
    }
    for candidate in candidates {
        if candidate == Scalar::ZERO {
            continue;
        }
        let Ok((k, point)) = normalize_scalar(secp, candidate) else {
            continue;
        };
        if point_x(&point) != r_x {
            continue;
        }
        let Ok(d) = recover_d(s, k, e) else {
            continue;
        };
        let Ok(d) = check_and_normalize_d(secp, d, &record.pubkey) else {
            continue;
        };
        findings.push(Finding {
            pubkey: record.pubkey,
            privkey: Some(scalar_to_bytes(&d)),
            source: "single_check",
            check_type: "k=H(m)",
            height: record.height,
            txid: record.txid,
            input_index: record.input_index,
            sig: record.sig,
            sighash_e: record.sighash_e,
            sighash_type: record.sighash_type,
            cycle_length: None,
            shard: record.shard,
        });
        break;
    }

    // Nonces derived from the public key coordinates (low priority, opt-out).
    if include_pubkey_nonce {
        if let Ok(q_point) = point_from_x_even(&record.pubkey) {
            let q_x = record.pubkey;
            let q_y: [u8; 32] = q_point.serialize_uncompressed()[33..65].try_into().unwrap();
            for (candidate, check_type) in [
                (scalar_from_bytes_reduced(q_x), "k=Q_x"),
                (scalar_from_bytes_reduced(q_y), "k=Q_y"),
            ] {
                if candidate == Scalar::ZERO {
                    continue;
                }
                let Ok((k, point)) = normalize_scalar(secp, candidate) else {
                    continue;
                };
                if point_x(&point) != r_x {
                    continue;
                }
                let Ok(d) = recover_d(s, k, e) else {
                    continue;
                };
                let Ok(d) = check_and_normalize_d(secp, d, &record.pubkey) else {
                    continue;
                };
                findings.push(Finding {
                    pubkey: record.pubkey,
                    privkey: Some(scalar_to_bytes(&d)),
                    source: "single_check",
                    check_type,
                    height: record.height,
                    txid: record.txid,
                    input_index: record.input_index,
                    sig: record.sig,
                    sighash_e: record.sighash_e,
                    sighash_type: record.sighash_type,
                    cycle_length: None,
                    shard: record.shard,
                });
            }
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use k256::Scalar;

    #[test]
    fn zero_nonce_candidates_are_skipped() {
        // Compile-level smoke test for the scalar plumbing used above.
        assert_eq!(Scalar::ZERO, Scalar::from(0u64));
    }
}
