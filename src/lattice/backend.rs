//! Portable exact-enough lattice reduction for the fixed-suffix nonce HNP.
//!
//! The HNP basis is extremely ill-conditioned: its Gram-Schmidt lengths span
//! roughly 522 bits. Plain `f64` updates lose the small component during
//! adjacent swaps and eventually describe a different lattice. This module
//! keeps the GSO in fixed-point `BigInt` arithmetic (768 fractional bits, about
//! 246 bits more than the observed 522-bit span) and only converts to `f64` for
//! the enumeration heuristic. Every inserted vector
//! is rebuilt from the integer basis and checked against the high-precision
//! GSO, so the reduction itself never relies on a floating-point shortcut.
//!
//! The backend is deliberately dependency-light: `num-bigint` only. It does
//! not use GMP, MPFR, fplll, or an external process, so it builds on Windows
//! MSVC and on the target Linux machine.

use anyhow::{bail, Result};
use num_bigint::BigInt;
use num_integer::Integer;
use num_traits::{One, Signed, ToPrimitive, Zero};
use std::cmp::{max, min, Ordering};
use std::ops::{Add, Mul, Neg, Sub};
use std::time::Instant;

type Big = BigInt;

const FRAC_BITS: u32 = 768;

/// Fixed-point real with `FRAC_BITS` fractional bits, backed by a signed
/// `BigInt`. The value is `raw / 2^FRAC_BITS`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Fix(Big);

impl Fix {
    fn zero() -> Self {
        Fix(Big::zero())
    }

    fn one() -> Self {
        Fix(Big::one() << FRAC_BITS)
    }

    fn from_big(v: &Big) -> Self {
        Fix(v << FRAC_BITS)
    }

    fn from_ratio(num: &Big, den: &Big) -> Result<Self> {
        if den.is_zero() {
            bail!("fixed-point division by zero");
        }
        Ok(Fix((num << FRAC_BITS) / den))
    }

    fn mul(&self, other: &Self) -> Self {
        Fix((&self.0 * &other.0) >> FRAC_BITS)
    }

    fn div(&self, other: &Self) -> Result<Self> {
        if other.0.is_zero() {
            bail!("fixed-point division by zero");
        }
        Ok(Fix((&self.0 << FRAC_BITS) / &other.0))
    }

    fn mul_big(&self, q: &Big) -> Self {
        Fix(&self.0 * q)
    }

    fn square(&self) -> Self {
        self.mul(self)
    }

    fn abs(&self) -> Self {
        Fix(self.0.abs())
    }

    fn is_positive(&self) -> bool {
        self.0.is_positive()
    }

    /// Round to the nearest integer, half away from zero.
    fn round_to_big(&self) -> Big {
        let half = Big::one() << (FRAC_BITS - 1);
        let abs = self.0.abs();
        let q = (abs + half) >> FRAC_BITS;
        if self.0.is_negative() {
            -q
        } else {
            q
        }
    }

    fn to_f64(&self) -> f64 {
        let bits = self.0.bits() as i64;
        if bits == 0 {
            return 0.0;
        }
        let shift = bits - 64;
        let mant_big = if shift > 0 {
            &self.0 >> (shift as u32)
        } else {
            &self.0 << ((-shift) as u32)
        };
        let mant = mant_big.to_f64().unwrap_or_else(|| {
            if self.0.is_negative() {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            }
        });
        let exp = (shift - FRAC_BITS as i64) as i32;
        mant * 2f64.powi(exp)
    }
}

impl Add for Fix {
    type Output = Fix;

    fn add(self, rhs: Fix) -> Fix {
        Fix(&self.0 + &rhs.0)
    }
}

impl<'b> Add<&'b Fix> for &Fix {
    type Output = Fix;

    fn add(self, rhs: &'b Fix) -> Fix {
        Fix(&self.0 + &rhs.0)
    }
}

impl Sub for Fix {
    type Output = Fix;

    fn sub(self, rhs: Fix) -> Fix {
        Fix(&self.0 - &rhs.0)
    }
}

impl<'b> Sub<&'b Fix> for &Fix {
    type Output = Fix;

    fn sub(self, rhs: &'b Fix) -> Fix {
        Fix(&self.0 - &rhs.0)
    }
}

impl Mul for Fix {
    type Output = Fix;

    fn mul(self, rhs: Fix) -> Fix {
        Fix((&self.0 * &rhs.0) >> FRAC_BITS)
    }
}

impl<'b> Mul<&'b Fix> for &Fix {
    type Output = Fix;

    fn mul(self, rhs: &'b Fix) -> Fix {
        Fix((&self.0 * &rhs.0) >> FRAC_BITS)
    }
}

impl Neg for &Fix {
    type Output = Fix;

    fn neg(self) -> Fix {
        Fix(-&self.0)
    }
}

impl PartialOrd for Fix {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Fix {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.cmp(&other.0)
    }
}

fn mod_n(x: &Big, n: &Big) -> Big {
    let r = x % n;
    if r.is_negative() {
        r + n
    } else {
        r
    }
}

fn inv_mod(a: &Big, n: &Big) -> Result<Big> {
    let eg = a.extended_gcd(n);
    if !eg.gcd.is_one() {
        bail!("inverse does not exist");
    }
    Ok(mod_n(&eg.x, n))
}

fn gcd_many(vals: &[Big]) -> Big {
    let mut g = Big::zero();
    for v in vals {
        g = g.gcd(v);
    }
    g
}

#[derive(Clone)]
struct Basis {
    d: usize,
    rows: Vec<Vec<Big>>,
}

impl Basis {
    fn new(d: usize) -> Self {
        Self {
            d,
            rows: vec![vec![Big::zero(); d]; d],
        }
    }
}

/// Gram-Schmidt data in fixed-point arithmetic. `rr` is globally scaled by
/// a positive power of two; LLL and enumeration are scale-invariant. The scale
/// is shifted only to keep the smallest `rr` away from fixed-point underflow.
struct Gso {
    mu: Vec<Vec<Fix>>,
    rr: Vec<Fix>,
}

impl Gso {
    /// GSO of the alpha-eliminated, centered basis.
    ///
    /// The first `r = m - 1` rows are `(n*scale) e_i`, row `r` is
    /// `[scale*t'_i, 1, 0]`, and row `r + 1` is
    /// `[scale*a''_i, 0, scale*tau]`. Orthogonalizing the two dense rows
    /// leaves `[0, 1, 0]` and `[0, 0, scale*tau]`, so the GSO can be written
    /// down directly.
    fn initial_hnp(n: &Big, scale: &Big, t: &[Big], a: &[Big], tau: &Big) -> Result<Self> {
        let r = t.len();
        if a.len() != r {
            bail!("t/a length mismatch");
        }
        if r < 1 {
            bail!("at least two HNP samples are required");
        }
        let d = r + 2;
        let mut mu = vec![vec![Fix::zero(); d]; d];
        let mut rr = vec![Fix::zero(); d];
        let diagonal = n * scale;
        let diagonal_sq = &diagonal * &diagonal;
        let scaled_tau = scale * tau;
        for (i, (ti, ai)) in t.iter().zip(a.iter()).enumerate() {
            rr[i] = Fix::from_big(&diagonal_sq);
            mu[r][i] = Fix::from_ratio(ti, n)?;
            mu[r + 1][i] = Fix::from_ratio(ai, n)?;
        }
        rr[r] = Fix::one();
        rr[r + 1] = Fix::from_big(&scaled_tau).square();
        for (i, value) in rr.iter().enumerate() {
            if !value.is_positive() {
                bail!("initial rr[{i}] is not positive");
            }
        }
        Ok(Self { mu, rr })
    }

    fn rescale_if_needed(&mut self) -> Result<()> {
        let mut min_bits = u64::MAX;
        for r in &self.rr {
            if !r.is_positive() {
                bail!("non-positive rr during rescale");
            }
            min_bits = min_bits.min(r.0.bits());
        }
        if min_bits == 0 {
            bail!("rr underflowed to zero");
        }
        if min_bits < 64 {
            let s = 128 - min_bits;
            for r in &mut self.rr {
                r.0 <<= s;
            }
        }
        Ok(())
    }

    fn size_reduce_one(&mut self, i: usize, j: usize, q: &Big) {
        for l in 0..j {
            self.mu[i][l] = &self.mu[i][l] - &self.mu[j][l].mul_big(q);
        }
        self.mu[i][j] = &self.mu[i][j] - &Fix::from_big(q);
    }

    /// Update GSO after swapping adjacent rows `i` and `i + 1`.
    fn swap_adjacent(&mut self, i: usize) -> Result<()> {
        let d = self.rr.len();
        let mu = self.mu[i + 1][i].clone();
        let ri = self.rr[i].clone();
        let rj = self.rr[i + 1].clone();
        let new_rr = &rj + &(&(&mu * &mu) * &ri);
        if !new_rr.is_positive() {
            bail!("swap produced non-positive rr");
        }
        let mu_prime = (&mu * &ri).div(&new_rr)?;
        // Compute ri * (rj / new_rr) to avoid underflow from ri*rj.
        let rr_next = (&rj.div(&new_rr)?) * &ri;
        if !rr_next.is_positive() {
            bail!("swap produced non-positive next rr");
        }
        self.rr[i + 1] = rr_next;
        self.rr[i] = new_rr;
        self.mu[i + 1][i] = mu_prime.clone();
        for row in self.mu.iter_mut().take(d).skip(i + 2) {
            let old_mu_j_i = row[i].clone();
            let old_mu_j_i1 = row[i + 1].clone();
            row[i + 1] = &old_mu_j_i - &(&mu * &old_mu_j_i1);
            row[i] = &old_mu_j_i1 + &(&mu_prime * &row[i + 1]);
        }
        for k in 0..i {
            let tmp = self.mu[i][k].clone();
            self.mu[i][k] = self.mu[i + 1][k].clone();
            self.mu[i + 1][k] = tmp;
        }
        self.rescale_if_needed()
    }

    /// Update GSO after applying a determinant-1 integer transform to adjacent
    /// rows `i`, `i + 1`:
    ///   b_i'     = a*b_i + b*b_{i+1}
    ///   b_{i+1}' = c*b_i + d*b_{i+1}
    fn transform_adjacent(&mut self, i: usize, a: &Big, b: &Big, c: &Big, d: &Big) -> Result<()> {
        let det = a * d - b * c;
        if !det.is_one() {
            bail!("transform determinant is not 1: {det}");
        }
        let dlen = self.rr.len();
        let af = Fix::from_big(a);
        let bf = Fix::from_big(b);
        let cf = Fix::from_big(c);
        let df = Fix::from_big(d);
        let mu = self.mu[i + 1][i].clone();
        let ri = self.rr[i].clone();
        let rj = self.rr[i + 1].clone();

        let alpha = &af + &(&bf * &mu);
        let beta = bf.clone();
        let gamma = &cf + &(&df * &mu);
        let delta = df.clone();

        let aa = &(&(&alpha * &alpha) * &ri) + &(&(&beta * &beta) * &rj);
        let bb = &(&(&alpha * &gamma) * &ri) + &(&(&beta * &delta) * &rj);
        let cc = &(&(&gamma * &gamma) * &ri) + &(&(&delta * &delta) * &rj);
        if !aa.is_positive() {
            bail!("transform produced non-positive aa");
        }
        let mu_prime = bb.div(&aa)?;
        // cc - (bb/aa)*bb avoids underflow from bb*bb when bb is tiny.
        let rr_next = &cc - &(&bb.div(&aa)? * &bb);
        if !rr_next.is_positive() {
            bail!("transform produced non-positive rr");
        }

        for l in 0..i {
            let m0 = self.mu[i][l].clone();
            let m1 = self.mu[i + 1][l].clone();
            self.mu[i][l] = &(&af * &m0) + &(&bf * &m1);
            self.mu[i + 1][l] = &(&cf * &m0) + &(&df * &m1);
        }
        self.mu[i + 1][i] = mu_prime.clone();
        self.rr[i] = aa;
        self.rr[i + 1] = rr_next;
        for row in self.mu.iter_mut().take(dlen).skip(i + 2) {
            let p = row[i].clone();
            let q = row[i + 1].clone();
            let q2 = &(&q * &alpha) - &(&p * &beta);
            let p2 = &(&(&p * &delta) - &(&q * &gamma)) + &(&mu_prime * &q2);
            row[i] = p2;
            row[i + 1] = q2;
        }
        self.rescale_if_needed()
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct LllStats {
    iterations: usize,
    swaps: usize,
    size_reductions: usize,
}

fn lll_reduce(b: &mut Basis, g: &mut Gso, start: usize) -> Result<LllStats> {
    let d = b.d;
    let delta = Fix::from_ratio(&Big::from(3), &Big::from(4))?;
    let half = Fix::from_ratio(&Big::one(), &Big::from(2))?;
    let mut k = if start == 0 { 1 } else { start + 1 };
    let mut stats = LllStats::default();
    while k < d {
        for j in (0..k).rev() {
            let mu = g.mu[k][j].clone();
            if mu.abs() > half {
                let q = mu.round_to_big();
                if q.bits() > 64 {
                    bail!("size-reduction coefficient too large: {q}");
                }
                if !q.is_zero() {
                    let row_j = b.rows[j].clone();
                    for l in 0..d {
                        b.rows[k][l] -= &q * &row_j[l];
                    }
                    g.size_reduce_one(k, j, &q);
                    stats.size_reductions += 1;
                }
            }
        }
        let mu = g.mu[k][k - 1].clone();
        let lhs = g.rr[k].clone();
        let rhs = &(&delta - &mu.square()) * &g.rr[k - 1];
        if lhs >= rhs {
            k += 1;
        } else {
            b.rows.swap(k, k - 1);
            g.swap_adjacent(k - 1)?;
            stats.swaps += 1;
            k = max(k.saturating_sub(1), if start == 0 { 1 } else { start + 1 });
        }
        stats.iterations += 1;
        if stats.iterations > 2_000_000 {
            bail!("LLL iteration limit at k={k}");
        }
    }
    Ok(stats)
}

struct EnumCtx<'a> {
    mu: &'a [Vec<f64>],
    rr: &'a [f64],
    k: usize,
    e: usize,
    xs: Vec<i64>,
    best: f64,
    best_x: Option<Vec<i64>>,
    nodes: u64,
    max_nodes: u64,
}

impl EnumCtx<'_> {
    fn visit(&mut self, i: usize, partial: f64, x: i64, center: f64) {
        let diff = x as f64 - center;
        let new_partial = partial + self.rr[i] * diff * diff;
        if new_partial < self.best {
            self.xs[i - self.k] = x;
            if i == 0 {
                if !self.xs.iter().all(|&v| v == 0) && new_partial < self.best {
                    self.best = new_partial;
                    self.best_x = Some(self.xs.clone());
                }
            } else {
                self.rec(i - 1, new_partial);
            }
            self.xs[i - self.k] = 0;
        }
    }

    fn rec(&mut self, i: usize, partial: f64) {
        if self.nodes >= self.max_nodes {
            return;
        }
        self.nodes += 1;
        if i < self.k {
            if self.xs.iter().all(|&x| x == 0) {
                return;
            }
            if partial < self.best {
                self.best = partial;
                self.best_x = Some(self.xs.clone());
            }
            return;
        }
        let mut c = 0.0;
        for j in (i + 1)..self.e {
            c -= self.mu[j][i] * self.xs[j - self.k] as f64;
        }
        let rem = self.best - partial;
        if rem <= 0.0 {
            return;
        }
        let rr = self.rr[i];
        if !rr.is_finite() || rr <= 0.0 {
            return;
        }
        let radius = (rem / rr).sqrt();
        if !radius.is_finite() {
            return;
        }
        let radius = radius.min(1.0e7);
        let lo = (c - radius).ceil();
        let hi = (c + radius).floor();
        if !lo.is_finite() || !hi.is_finite() || hi < lo {
            return;
        }
        if lo < i64::MIN as f64 || hi > i64::MAX as f64 {
            return;
        }
        let lo = lo as i64;
        let hi = hi as i64;
        let center_f = c.round();
        if center_f < i64::MIN as f64 || center_f > i64::MAX as f64 {
            return;
        }
        let center = center_f as i64;
        let max_off = max(
            (hi as i128 - center as i128).unsigned_abs(),
            (center as i128 - lo as i128).unsigned_abs(),
        )
        .min(20_000_000);
        for off in 0..=max_off {
            let off = off as i128;
            let plus = center as i128 + off;
            if plus >= lo as i128 && plus <= hi as i128 {
                self.visit(i, partial, plus as i64, c);
            }
            if off != 0 {
                let minus = center as i128 - off;
                if minus >= lo as i128 && minus <= hi as i128 {
                    self.visit(i, partial, minus as i64, c);
                }
            }
            if self.nodes >= self.max_nodes {
                break;
            }
        }
    }
}

fn enumerate_block(
    g: &Gso,
    k: usize,
    e: usize,
    bound: &Fix,
    max_nodes: u64,
) -> (Option<Vec<i64>>, u64) {
    if e <= k + 1 {
        return (None, 0);
    }
    let bound_f = bound.to_f64();
    if !bound_f.is_finite() || bound_f <= 0.0 {
        return (None, 0);
    }
    let mut mu = vec![vec![0.0f64; e]; e];
    let mut rr = vec![0.0f64; e];
    for i in k..e {
        rr[i] = g.rr[i].to_f64();
        if !rr[i].is_finite() || rr[i] <= 0.0 {
            return (None, 0);
        }
        for j in k..i {
            mu[i][j] = g.mu[i][j].to_f64();
            if !mu[i][j].is_finite() {
                return (None, 0);
            }
        }
    }
    let len = e - k;
    let mut ctx = EnumCtx {
        mu: &mu,
        rr: &rr,
        k,
        e,
        xs: vec![0i64; len],
        best: bound_f,
        best_x: None,
        nodes: 0,
        max_nodes,
    };
    ctx.rec(e - 1, 0.0);
    let nodes = ctx.nodes;
    (ctx.best_x, nodes)
}

fn find_two_nonzero(cs: &[Big]) -> Option<(usize, usize)> {
    let mut first = None;
    for (i, c) in cs.iter().enumerate() {
        if !c.is_zero() {
            if let Some(f) = first {
                return Some((f, i));
            }
            first = Some(i);
        }
    }
    None
}

fn insert_vector(
    b: &mut Basis,
    g: &mut Gso,
    start: usize,
    end: usize,
    coeffs: &[i64],
) -> Result<bool> {
    let len = end - start;
    if coeffs.len() != len {
        bail!("coefficient length mismatch");
    }
    let mut cs: Vec<Big> = coeffs.iter().map(|&x| Big::from(x)).collect();
    if cs.iter().all(|c| c.is_zero()) {
        return Ok(false);
    }
    let gcd = gcd_many(&cs);
    if !gcd.is_one() {
        return Ok(false);
    }
    let expected: Vec<Big> = (0..b.d)
        .map(|l| {
            let mut sum = Big::zero();
            for (i, &c) in coeffs.iter().enumerate() {
                if c != 0 {
                    sum += Big::from(c) * &b.rows[start + i][l];
                }
            }
            sum
        })
        .collect();
    while let Some((i, j)) = find_two_nonzero(&cs) {
        let mut jj = j;
        while jj > i + 1 {
            b.rows.swap(start + jj, start + jj - 1);
            g.swap_adjacent(start + jj - 1)?;
            cs.swap(jj, jj - 1);
            jj -= 1;
        }
        let ai = cs[i].clone();
        let aj = cs[i + 1].clone();
        let eg = ai.extended_gcd(&aj);
        let pair_gcd = eg.gcd;
        if pair_gcd.is_zero() {
            bail!("zero gcd");
        }
        let ai_div = &ai / &pair_gcd;
        let aj_div = &aj / &pair_gcd;
        if ai_div.bits() > 4096 || aj_div.bits() > 4096 || eg.x.bits() > 4096 || eg.y.bits() > 4096
        {
            bail!("insertion transform coefficients too large");
        }
        let row_i = b.rows[start + i].clone();
        let row_j = b.rows[start + i + 1].clone();
        for l in 0..b.d {
            b.rows[start + i][l] = &ai_div * &row_i[l] + &aj_div * &row_j[l];
            b.rows[start + i + 1][l] = -&eg.y * &row_i[l] + &eg.x * &row_j[l];
        }
        g.transform_adjacent(start + i, &ai_div, &aj_div, &(-&eg.y), &eg.x)?;
        cs[i] = pair_gcd;
        cs[i + 1] = Big::zero();
    }
    let pivot = cs
        .iter()
        .position(|c| !c.is_zero())
        .ok_or_else(|| anyhow::anyhow!("no pivot after gcd transformations"))?;
    if cs[pivot] != Big::one() && cs[pivot] != -Big::one() {
        bail!("non-unit pivot: {}", cs[pivot]);
    }
    let mut pos = pivot;
    while pos > 0 {
        b.rows.swap(start + pos, start + pos - 1);
        g.swap_adjacent(start + pos - 1)?;
        pos -= 1;
    }
    let got = &b.rows[start];
    let neg_expected: Vec<Big> = expected.iter().map(|v| -v.clone()).collect();
    if got != &expected && got != &neg_expected {
        bail!("inserted row does not equal requested combination");
    }
    Ok(true)
}

/// Extract every candidate private scalar from rows whose last coordinate is
/// `±tau`. A true target has the centered reference hidden value in the marker
/// column; invert the centered reference sample with
/// `d = (a_0_centered + k_0_centered) / t_0`. Other rows can share the last
/// coordinate, so the caller must verify each candidate on the curve.
fn extract_candidates(b: &Basis, n: &Big, a0: &Big, inv_t0: &Big, tau: &Big) -> Vec<Big> {
    let marker = b.d - 2;
    let neg_tau = -tau.clone();
    let mut out = Vec::new();
    for row in &b.rows {
        let v = &row[b.d - 1];
        if v != tau && v != &neg_tau {
            continue;
        }
        let mut k0 = row[marker].clone();
        if v == tau {
            k0 = -k0;
        }
        let candidate = mod_n(&(&(a0 + &k0) * inv_t0), n);
        out.push(candidate);
    }
    out.sort();
    out.dedup();
    out
}

/// Tunable reduction parameters.
#[derive(Debug, Clone, Copy)]
pub struct BackendConfig {
    pub bkz_block_size: usize,
    pub max_tours: usize,
    pub max_nodes: u64,
}

impl Default for BackendConfig {
    fn default() -> Self {
        Self {
            bkz_block_size: 20,
            max_tours: 8,
            max_nodes: 2_000_000,
        }
    }
}

/// Prepared alpha-eliminated HNP basis and the metadata needed to extract
/// candidates. `scale` and `shift` are also logged; `t_prime` and
/// `a_centered` are retained for the basis-construction unit tests.
#[allow(dead_code)]
struct HnpBasis {
    basis: Basis,
    gso: Gso,
    a0: Big,
    inv_t0: Big,
    scaled_tau: Big,
    scale: Big,
    shift: Big,
    t_prime: Vec<Big>,
    a_centered: Vec<Big>,
}

/// Build the paper's alpha-eliminated basis.
///
/// The public equation is `a_i + k_i = t_i * d (mod n)`, where `a_i` and
/// `t_i` are the scaled signature values and `k_i` is the small unknown
/// (the negative of the scaled nonce as a signed integer).  For the
/// canonical interval `k_i in (-X, 0]`, we center **every** sample, including
/// the reference `k_0`, by adding `X/2` to `k_i` and subtracting `X/2` from
/// every `a_i` before eliminating `a_0`.  The reference marker is therefore
/// the centered `k_0 + X/2`, exactly as in the appendix's "adding w = B/2 to
/// each a_i" step.  The signed fallback uses `k_i in (-X, X)`, which is
/// already centered, so it applies no shift.
fn build_hnp_basis(n: &Big, x: &Big, t: &[Big], a: &[Big], signed: bool) -> Result<HnpBasis> {
    if n <= &Big::one() || x <= &Big::one() {
        bail!("invalid modulus or bias bound");
    }
    if t.len() != a.len() || t.len() < 2 {
        bail!("sample count mismatch");
    }
    let m = t.len();
    let inv_t0 = inv_mod(&t[0], n)?;
    let t_prime: Vec<Big> = t[1..].iter().map(|ti| mod_n(&(ti * &inv_t0), n)).collect();
    let shift = if signed { Big::zero() } else { x / 2 };
    let a_centered: Vec<Big> = a.iter().map(|ai| mod_n(&(ai - &shift), n)).collect();
    let a_prime: Vec<Big> = (1..m)
        .map(|i| mod_n(&(&a_centered[i] - &(&t_prime[i - 1] * &a_centered[0])), n))
        .collect();

    let tau = embedding_tau(x, signed);
    let d = m + 1;
    // The paper's eliminated basis has B/n in the marker column. Multiply all
    // columns by scale = floor(n/B) so that the marker is the integer 1 while
    // the solution components (and the Gaussian-heuristic gap) stay at the
    // paper's scale. Using n instead would make every entry ~n times larger
    // without improving the reduction quality.
    let scale = max(n / x, Big::one());
    let mut basis = Basis::new(d);
    for i in 0..m - 1 {
        basis.rows[i][i] = n * &scale;
        basis.rows[m - 1][i] = &scale * &t_prime[i];
        basis.rows[m][i] = &scale * &a_prime[i];
    }
    basis.rows[m - 1][m - 1] = Big::one();
    basis.rows[m][m] = &scale * &tau;
    let scaled_tau = &scale * &tau;
    let gso = Gso::initial_hnp(n, &scale, &t_prime, &a_prime, &tau)?;
    Ok(HnpBasis {
        basis,
        gso,
        a0: a_centered[0].clone(),
        inv_t0,
        scaled_tau,
        scale,
        shift,
        t_prime,
        a_centered,
    })
}

/// Reduce the HNP lattice and return all candidate private scalars.
///
/// `t_i = e_i / 2^b mod n` and, for a fixed low-bit suffix `c`,
/// `a_i = (s_i - c) / 2^b mod n`; the canonical hypothesis has a small signed
/// hidden value in `(-X, 0]` (the negative of the scaled nonce). With
/// `signed == false`, all samples including the reference are centered at
/// `-X/2`, matching the paper's centering step. With `signed == true` (used
/// for zero suffix `c = 0`), BIP340 normalization may have negated the nonce,
/// so the hidden value lies in `(-X, X)` and no centering shift is applied.
/// `X = 2^(256-b)`.
pub fn recover_candidates(
    n: &Big,
    x: &Big,
    t: &[Big],
    a: &[Big],
    cfg: &BackendConfig,
    signed: bool,
) -> Result<Vec<Big>> {
    if cfg.bkz_block_size < 2 {
        bail!("BKZ block size must be at least 2");
    }
    let m = t.len();
    let mut prepared = build_hnp_basis(n, x, t, a, signed)?;
    let d = prepared.basis.d;
    let started = Instant::now();
    log::debug!(
        "lattice init: dim={} m={} beta={} max_tours={} max_nodes={} signed={} n_bits={} x_bits={} tau_bits={} scale_bits={} shift_bits={}",
        d,
        m,
        cfg.bkz_block_size,
        cfg.max_tours,
        cfg.max_nodes,
        signed,
        n.bits(),
        x.bits(),
        embedding_tau(x, signed).bits(),
        prepared.scale.bits(),
        prepared.shift.bits()
    );
    bkz_reduce(
        &mut prepared.basis,
        &mut prepared.gso,
        cfg.bkz_block_size,
        cfg.max_tours,
        cfg.max_nodes,
    )?;
    let candidates = extract_candidates(
        &prepared.basis,
        n,
        &prepared.a0,
        &prepared.inv_t0,
        &prepared.scaled_tau,
    );
    log::debug!(
        "lattice candidates: dim={} count={} elapsed_ms={}",
        d,
        candidates.len(),
        started.elapsed().as_millis()
    );
    Ok(candidates)
}

/// `tau = ceil(X/(2*sqrt(3)))` for a centered positive interval and
/// `ceil(X/sqrt(3))` for the signed interval. The integer square root keeps
/// this exact without floating point.
fn embedding_tau(x: &Big, signed: bool) -> Big {
    let root = (Big::from(3u8) * x * x).sqrt();
    if signed {
        (root + 2) / 3
    } else {
        (root + 5) / 6
    }
}

fn gso_bit_span(g: &Gso) -> (u64, u64) {
    let mut lo = u64::MAX;
    let mut hi = 0u64;
    for value in &g.rr {
        let bits = value.0.bits();
        lo = lo.min(bits);
        hi = hi.max(bits);
    }
    (lo, hi)
}

fn bkz_reduce(
    b: &mut Basis,
    g: &mut Gso,
    beta: usize,
    max_tours: usize,
    max_nodes: u64,
) -> Result<()> {
    let started = Instant::now();
    let lll_started = Instant::now();
    let lll_stats = lll_reduce(b, g, 0)?;
    let (rr_lo, rr_hi) = gso_bit_span(g);
    log::debug!(
        "lattice LLL: dim={} iterations={} swaps={} size_reductions={} rr_bits={}..{} elapsed_ms={}",
        b.d,
        lll_stats.iterations,
        lll_stats.swaps,
        lll_stats.size_reductions,
        rr_lo,
        rr_hi,
        lll_started.elapsed().as_millis()
    );
    let one_minus_eps =
        Fix::from_ratio(&Big::from(9_999_999_999u64), &Big::from(10_000_000_000u64))?;
    let d = b.d;
    let mut tours_run = 0usize;
    let mut total_insertions = 0usize;
    let mut total_enumerations = 0usize;
    let mut total_nodes = 0u64;
    for tour in 0..max_tours {
        let tour_started = Instant::now();
        let mut changed = false;
        let mut tour_insertions = 0usize;
        let mut tour_enumerations = 0usize;
        let mut tour_nodes = 0u64;
        for k in 0..d.saturating_sub(1) {
            let e = min(k.saturating_add(beta), d);
            if e <= k + 1 {
                continue;
            }
            let bound = &g.rr[k] * &one_minus_eps;
            if !bound.is_positive() {
                continue;
            }
            let (coeffs, nodes) = enumerate_block(g, k, e, &bound, max_nodes);
            tour_enumerations += 1;
            total_enumerations += 1;
            tour_nodes += nodes;
            total_nodes += nodes;
            log::trace!(
                "lattice block: tour={} k={} e={} width={} nodes={} hit={}",
                tour + 1,
                k,
                e,
                e - k,
                nodes,
                coeffs.is_some()
            );
            if let Some(coeffs) = coeffs {
                let insert_started = Instant::now();
                let inserted = insert_vector(b, g, k, e, &coeffs)?;
                let insert_elapsed = insert_started.elapsed();
                if inserted {
                    let lll_started = Instant::now();
                    let lll_stats = lll_reduce(b, g, k)?;
                    changed = true;
                    tour_insertions += 1;
                    total_insertions += 1;
                    log::debug!(
                        "lattice inserted vector: tour={} k={} e={} coeffs={} insert_us={} lll_iterations={} lll_swaps={} lll_us={}",
                        tour + 1,
                        k,
                        e,
                        coeffs.len(),
                        insert_elapsed.as_micros(),
                        lll_stats.iterations,
                        lll_stats.swaps,
                        lll_started.elapsed().as_micros()
                    );
                }
            }
        }
        tours_run = tour + 1;
        let (rr_lo, rr_hi) = gso_bit_span(g);
        log::debug!(
            "BKZ tour {}/{}: changed={} insertions={} enumerations={} nodes={} rr_bits={}..{} elapsed_ms={}",
            tour + 1,
            max_tours,
            changed,
            tour_insertions,
            tour_enumerations,
            tour_nodes,
            rr_lo,
            rr_hi,
            tour_started.elapsed().as_millis()
        );
        if !changed {
            break;
        }
    }
    log::debug!(
        "lattice BKZ done: dim={} beta={} tours={}/{} insertions={} enumerations={} nodes={} elapsed_ms={}",
        d,
        beta,
        tours_run,
        max_tours,
        total_insertions,
        total_enumerations,
        total_nodes,
        started.elapsed().as_millis()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use num_bigint::Sign;

    struct Rng(u64);

    impl Rng {
        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545F4914F6CDD1D)
        }

        fn fill(&mut self, buf: &mut [u8]) {
            for chunk in buf.chunks_mut(8) {
                let v = self.next_u64().to_be_bytes();
                let start = 8 - chunk.len();
                chunk.copy_from_slice(&v[start..]);
            }
        }
    }

    fn random_below(rng: &mut Rng, limit: &Big) -> Big {
        if limit <= &Big::one() {
            return Big::zero();
        }
        let bits = limit.bits() as usize;
        let bytes = bits.div_ceil(8);
        loop {
            let mut buf = vec![0u8; bytes];
            rng.fill(&mut buf);
            let excess = bytes * 8 - bits;
            if excess > 0 {
                buf[0] &= 0xFFu8 >> excess;
            }
            let x = Big::from_bytes_be(Sign::Plus, &buf);
            if &x < limit {
                return x;
            }
        }
    }

    fn small_case(nbits: u32, m: usize, bbits: u32, seed: u64) -> (Big, Vec<Big>, Vec<Big>, Big) {
        let n = (Big::one() << nbits) - 159;
        let two_b = Big::one() << bbits;
        let inv2b = inv_mod(&two_b, &n).unwrap();
        let max_kp = (&n - Big::one()) / &two_b;
        let d = random_below(&mut Rng(seed), &(&n - Big::one())) + Big::one();
        let mut rng = Rng(seed ^ 0x9e3779b97f4a7c15);
        let mut t = Vec::new();
        let mut a = Vec::new();
        for _ in 0..m {
            let kp = random_below(&mut rng, &(&max_kp + Big::one()));
            let k = &two_b * &kp;
            let e = random_below(&mut rng, &(&n - Big::one())) + Big::one();
            let s = mod_n(&(&k + &e * &d), &n);
            t.push(mod_n(&(&e * &inv2b), &n));
            a.push(mod_n(&(&s * &inv2b), &n));
        }
        (n, t, a, d)
    }

    fn small_case_signed(
        nbits: u32,
        m: usize,
        bbits: u32,
        seed: u64,
    ) -> (Big, Vec<Big>, Vec<Big>, Big) {
        let n = (Big::one() << nbits) - 159;
        let two_b = Big::one() << bbits;
        let inv2b = inv_mod(&two_b, &n).unwrap();
        let max_kp = (&n - Big::one()) / &two_b;
        let d = random_below(&mut Rng(seed), &(&n - Big::one())) + Big::one();
        let mut rng = Rng(seed ^ 0x9e3779b97f4a7c15);
        let mut t = Vec::new();
        let mut a = Vec::new();
        for _ in 0..m {
            let magnitude = random_below(&mut rng, &(&max_kp + Big::one()));
            let kp = if rng.next_u64() & 1 == 0 {
                magnitude
            } else {
                -magnitude
            };
            let k = mod_n(&(&two_b * &kp), &n);
            let e = random_below(&mut rng, &(&n - Big::one())) + Big::one();
            let s = mod_n(&(&k + &e * &d), &n);
            t.push(mod_n(&(&e * &inv2b), &n));
            a.push(mod_n(&(&s * &inv2b), &n));
        }
        (n, t, a, d)
    }

    fn small_config() -> BackendConfig {
        BackendConfig {
            bkz_block_size: 5,
            max_tours: 3,
            max_nodes: 2_000_000,
        }
    }

    #[test]
    fn small_hnp_recovers_the_secret() {
        let (n, t, a, d) = small_case(64, 13, 6, 7);
        let candidates =
            recover_candidates(&n, &(Big::one() << 58), &t, &a, &small_config(), false).unwrap();
        assert!(candidates.contains(&d));
    }

    fn signed_rep(value: &Big, n: &Big) -> Big {
        let residue = mod_n(value, n);
        if residue > n / 2 {
            residue - n
        } else {
            residue
        }
    }

    /// Reconstruct the true short lattice vector for the public samples and
    /// check that it is present in the generated basis with the paper's
    /// centered components (including the reference marker).
    fn assert_target_vector_in_basis(
        n: &Big,
        x: &Big,
        t: &[Big],
        a: &[Big],
        d: &Big,
        signed: bool,
    ) {
        let prepared = build_hnp_basis(n, x, t, a, signed).unwrap();
        let m = t.len();
        let w = if signed { Big::zero() } else { x / 2 };
        let mut hidden = Vec::with_capacity(m);
        for i in 0..m {
            let y = signed_rep(&(&t[i] * d - &a[i]), n);
            hidden.push(&y + &w);
        }
        let b_prime: Vec<Big> = (1..m)
            .map(|i| {
                let eliminated = mod_n(
                    &(&prepared.a_centered[i]
                        - &(&prepared.t_prime[i - 1] * &prepared.a_centered[0])),
                    n,
                );
                let numerator = &hidden[i] - &(&prepared.t_prime[i - 1] * &hidden[0]) + eliminated;
                assert!(
                    (&numerator % n).is_zero(),
                    "elimination quotient must be an integer"
                );
                numerator / n
            })
            .collect();
        let mut vector = vec![Big::zero(); prepared.basis.d];
        for (row, coefficient) in b_prime.iter().enumerate() {
            for (j, entry) in prepared.basis.rows[row].iter().enumerate() {
                vector[j] += coefficient * entry;
            }
        }
        for j in 0..prepared.basis.d {
            vector[j] += &hidden[0] * &prepared.basis.rows[m - 1][j];
            vector[j] -= &prepared.basis.rows[m][j];
        }
        for i in 1..m {
            assert_eq!(
                vector[i - 1],
                &prepared.scale * &hidden[i],
                "error component {i} is not the centered hidden value"
            );
        }
        assert_eq!(
            vector[m - 1],
            hidden[0],
            "the reference marker must be the centered reference hidden value"
        );
        assert_eq!(vector[m], -&prepared.scaled_tau);
        if !signed {
            let half = x / 2;
            assert!(
                hidden[0] >= -&half && hidden[0] <= half,
                "the reference hidden value is outside the centered interval"
            );
        }
    }

    #[test]
    fn canonical_basis_contains_the_paper_centered_target_vector() {
        let (n, t, a, d) = small_case(64, 13, 6, 7);
        let x = Big::one() << 58;
        assert_target_vector_in_basis(&n, &x, &t, &a, &d, false);
    }

    #[test]
    fn signed_basis_contains_the_signed_target_vector() {
        let (n, t, a, d) = small_case_signed(64, 18, 6, 11);
        let x = Big::one() << 58;
        assert_target_vector_in_basis(&n, &x, &t, &a, &d, true);
    }

    #[test]
    fn embedding_tau_matches_the_centered_and_signed_intervals() {
        let x = Big::from(12u8);
        assert_eq!(embedding_tau(&x, false), Big::from(4u8));
        assert_eq!(embedding_tau(&x, true), Big::from(7u8));
    }

    #[test]
    fn signed_nonce_range_recovers_the_secret() {
        let (n, t, a, d) = small_case_signed(64, 18, 6, 11);
        let cfg = BackendConfig {
            bkz_block_size: 10,
            max_tours: 5,
            max_nodes: 2_000_000,
        };
        let candidates = recover_candidates(&n, &(Big::one() << 58), &t, &a, &cfg, true).unwrap();
        assert!(candidates.contains(&d));
    }

    #[test]
    fn fixed_point_round_trip() {
        let one = Fix::one();
        let third = Fix::from_ratio(&Big::one(), &Big::from(3)).unwrap();
        let product = &third * &Fix::from_big(&Big::from(3));
        assert!((product.to_f64() - 1.0).abs() < 1e-12);
        assert_eq!(one.to_f64(), 1.0);
    }
}
