//! Scalar and point helpers shared by the nonce checks.
//!
//! The shards store the BIP341 TapSighash message digest (`sighash_e` in the
//! Parquet schema), *not* the BIP340 challenge scalar. The signing equation is
//!
//! ```text
//! s = k + e*d mod n
//! e = int(tagged_hash("BIP0340/challenge", R_x || Q_x || m)) mod n
//! ```
//!
//! This module computes `e` and provides strict scalar/point checks. All
//! recovered scalars are required to produce the expected x-only point with an
//! even Y coordinate, matching BIP340's sign convention.

use anyhow::{anyhow, bail, Context, Result};
use k256::elliptic_curve::PrimeField;
use k256::Scalar;
use secp256k1::{All, Parity, PublicKey, Secp256k1, SecretKey, XOnlyPublicKey};
use sha2::{Digest, Sha256};

pub const CURVE_ORDER: [u8; 32] = secp256k1::constants::CURVE_ORDER;

/// Reduce a big-endian 256-bit integer modulo the secp256k1 group order.
///
/// A SHA-256 output is below 2^256 and `n > 2^255`, so at most one subtraction
/// is needed. This is the reduction used by BIP340 for the challenge hash.
pub fn scalar_from_bytes_reduced(mut bytes: [u8; 32]) -> Scalar {
    if bytes >= CURVE_ORDER {
        sub_n(&mut bytes);
    }
    Option::<Scalar>::from(Scalar::from_repr(bytes.into()))
        .expect("one subtraction always produces a canonical scalar")
}

/// Parse a canonical scalar (`0 <= x < n`).
pub fn scalar_from_bytes_canonical(bytes: [u8; 32]) -> Result<Scalar> {
    Option::<Scalar>::from(Scalar::from_repr(bytes.into()))
        .context("scalar is not canonical (>= secp256k1 group order)")
}

/// Parse the `s` component of a Schnorr signature as a canonical scalar.
pub fn scalar_from_sig_s(sig: &[u8; 64]) -> Result<Scalar> {
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&sig[32..]);
    scalar_from_bytes_canonical(bytes)
}

pub fn scalar_to_bytes(scalar: &Scalar) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&scalar.to_bytes());
    out
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// BIP340 tagged hash: `SHA256(SHA256(tag) || SHA256(tag) || data)`.
pub fn tagged_hash(tag: &[u8], data: &[&[u8]]) -> [u8; 32] {
    let tag_hash: [u8; 32] = Sha256::digest(tag).into();
    let mut h = Sha256::new();
    h.update(tag_hash);
    h.update(tag_hash);
    for part in data {
        h.update(part);
    }
    h.finalize().into()
}

/// BIP340 challenge for a Taproot key-path signature.
pub fn challenge(r_x: &[u8; 32], q_x: &[u8; 32], message: &[u8; 32]) -> Scalar {
    let digest = tagged_hash(b"BIP0340/challenge", &[r_x, q_x, message]);
    scalar_from_bytes_reduced(digest)
}

/// Compute `k*G`, rejecting zero.
pub fn point_from_scalar(secp: &Secp256k1<All>, scalar: &Scalar) -> Result<PublicKey> {
    if *scalar == Scalar::ZERO {
        bail!("zero is not a valid nonce/private scalar");
    }
    let bytes = scalar_to_bytes(scalar);
    let secret = SecretKey::from_slice(&bytes).map_err(|e| anyhow!("invalid scalar: {e}"))?;
    Ok(PublicKey::from_secret_key(secp, &secret))
}

/// Lift a 32-byte x-only public key to the even-Y curve point required by BIP340.
pub fn point_from_x_even(x: &[u8; 32]) -> Result<PublicKey> {
    let xonly = XOnlyPublicKey::from_slice(x).map_err(|e| anyhow!("invalid x-only key: {e}"))?;
    Ok(PublicKey::from_x_only_public_key(xonly, Parity::Even))
}

pub fn point_x(point: &PublicKey) -> [u8; 32] {
    point.x_only_public_key().0.serialize()
}

pub fn point_is_even(point: &PublicKey) -> bool {
    point.serialize()[0] == 0x02
}

/// Normalize `scalar*G` to the even-Y BIP340 representative.
///
/// Returns the effective scalar and point. If the raw point has odd Y, the
/// effective scalar is `n - scalar`.
pub fn normalize_scalar(secp: &Secp256k1<All>, scalar: Scalar) -> Result<(Scalar, PublicKey)> {
    let point = point_from_scalar(secp, &scalar)?;
    if point_is_even(&point) {
        Ok((scalar, point))
    } else {
        Ok((-scalar, point.negate(secp)))
    }
}

/// Check that `d*G` has x-coordinate `q_x`, and return the even-Y
/// representative of `d` (BIP340 treats `d` and `n-d` as the same x-only key).
pub fn check_and_normalize_d(secp: &Secp256k1<All>, d: Scalar, q_x: &[u8; 32]) -> Result<Scalar> {
    let point = point_from_scalar(secp, &d)?;
    if point_x(&point) != *q_x {
        bail!("recovered private scalar does not match pubkey");
    }
    if point_is_even(&point) {
        Ok(d)
    } else {
        Ok(-d)
    }
}

/// Recover `d = (s-k)/e mod n`.
pub fn recover_d(s: Scalar, k: Scalar, e: Scalar) -> Result<Scalar> {
    let inv = Option::<Scalar>::from(e.invert()).context("challenge scalar is not invertible")?;
    Ok((s - k) * inv)
}

fn sub_n(bytes: &mut [u8; 32]) {
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let diff = i16::from(bytes[i]) - i16::from(CURVE_ORDER[i]) - borrow;
        if diff < 0 {
            bytes[i] = (diff + 256) as u8;
            borrow = 1;
        } else {
            bytes[i] = diff as u8;
            borrow = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reduction_handles_values_above_and_below_order() {
        let one = {
            let mut b = [0u8; 32];
            b[31] = 1;
            scalar_from_bytes_reduced(b)
        };
        assert_eq!(one, Scalar::ONE);
        let n_minus_one = {
            let mut b = CURVE_ORDER;
            b[31] -= 1;
            scalar_from_bytes_reduced(b)
        };
        let n = scalar_from_bytes_reduced(CURVE_ORDER);
        assert_eq!(n, Scalar::ZERO);
        assert_eq!(n_minus_one, -Scalar::ONE);
    }

    #[test]
    fn point_round_trip_and_parity_normalization() {
        let secp = Secp256k1::new();
        for i in 1u64..16 {
            let scalar = Scalar::from(i);
            let (normalized, point) = normalize_scalar(&secp, scalar).unwrap();
            assert!(point_is_even(&point));
            assert_eq!(
                point_x(&point),
                point_x(&point_from_scalar(&secp, &normalized).unwrap())
            );
        }
    }
}
