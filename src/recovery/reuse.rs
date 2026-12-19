//! Nonce-reuse graph and cycle solver (Section III-B).
//!
//! Edges are externally sorted by `R_x` so a 300M-edge input never has to fit
//! in memory. Two streaming passes collect the small subgraph that can contain
//! a cycle:
//!
//! 1. all `Q` vertices that occur in an `R_x` group of size >= 2;
//! 2. every signature incident to those `Q` vertices (this includes tree
//!    branches attached to a cycle, which the paper also recovers).
//!
//! A connected component with `E >= V` has a cycle. The cycle's square linear
//! system over `Z_n` is solved by Gauss-Jordan elimination. Known `d`/`k`
//! values are then propagated along the component; every recovered scalar is
//! checked against its point (`dG == Q`, `kG == R`) with even-Y BIP340
//! normalization.

use super::edge::{Edge, EDGE_BYTES};
use super::jsonl::{Finding, JsonlWriter};
use super::scalar::{
    challenge, point_from_scalar, point_is_even, point_x, recover_d, scalar_from_bytes_canonical,
    scalar_to_bytes,
};
use anyhow::{bail, Context, Result};
use k256::Scalar;
use rayon::prelude::*;
use secp256k1::{All, Secp256k1};
use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

const MAX_COMPONENT_EDGES: usize = 10_000_000;
// Gauss-Jordan is O(cycle_length^3); real nonce-reuse cycles are tiny (2 or
// 4 edges). Cap long cycles rather than spending minutes/hours on one component.
const MAX_CYCLE_EDGES: usize = 512;

#[derive(Debug, Clone, Default)]
pub struct ReuseStats {
    pub distinct_r: u64,
    pub reused_r_groups: u64,
    pub keys_in_reused_groups: u64,
    pub component_edges: u64,
    pub components: u64,
    pub cycles_found: u64,
    pub cycles_solved: u64,
    pub cycles_failed: u64,
    pub underdetermined_components: u64,
    pub recovered_keys: u64,
}

/// Fixed-size external sorter for edges, ordered by `(R_x, Q, txid, input)`.
pub struct EdgeSorter {
    dir: PathBuf,
    chunk_limit: usize,
    buffer: Vec<Edge>,
    paths: Vec<PathBuf>,
}

impl EdgeSorter {
    pub fn new(dir: &Path, chunk_limit: usize) -> Result<Self> {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("creating external-sort directory {}", dir.display()))?;
        Ok(Self {
            dir: dir.to_path_buf(),
            chunk_limit: chunk_limit.max(1),
            buffer: Vec::new(),
            paths: Vec::new(),
        })
    }

    pub fn push(&mut self, edge: Edge) -> Result<()> {
        self.buffer.push(edge);
        if self.buffer.len() >= self.chunk_limit {
            self.spill()?;
        }
        Ok(())
    }

    fn spill(&mut self) -> Result<()> {
        if self.buffer.is_empty() {
            return Ok(());
        }
        self.buffer
            .par_sort_unstable_by(|a, b| a.cmp_by_sort_key(b));
        let path = self.dir.join(format!("run_{:06}.bin", self.paths.len()));
        let file =
            File::create(&path).with_context(|| format!("creating edge run {}", path.display()))?;
        let mut writer = BufWriter::with_capacity(1 << 20, file);
        for edge in &self.buffer {
            writer
                .write_all(&edge.to_bytes())
                .with_context(|| format!("writing edge run {}", path.display()))?;
        }
        writer
            .flush()
            .with_context(|| format!("flushing edge run {}", path.display()))?;
        self.paths.push(path);
        self.buffer.clear();
        Ok(())
    }

    pub fn finish(mut self) -> Result<Vec<PathBuf>> {
        self.spill()?;
        Ok(self.paths)
    }
}

pub struct SortedEdges {
    readers: Vec<EdgeReader>,
    heap: BinaryHeap<HeapItem>,
}

impl SortedEdges {
    pub fn open(paths: &[PathBuf]) -> Result<Self> {
        let mut readers = Vec::with_capacity(paths.len());
        for path in paths {
            readers.push(EdgeReader::open(path)?);
        }
        let mut sorted = Self {
            readers,
            heap: BinaryHeap::new(),
        };
        for run_idx in 0..sorted.readers.len() {
            if let Some(edge) = sorted.readers[run_idx].next_edge()? {
                sorted.heap.push(HeapItem { edge, run_idx });
            }
        }
        Ok(sorted)
    }

    pub fn next_edge(&mut self) -> Result<Option<Edge>> {
        let Some(item) = self.heap.pop() else {
            return Ok(None);
        };
        if let Some(edge) = self.readers[item.run_idx].next_edge()? {
            self.heap.push(HeapItem {
                edge,
                run_idx: item.run_idx,
            });
        }
        Ok(Some(item.edge))
    }
}

struct EdgeReader {
    reader: BufReader<File>,
    path: PathBuf,
}

impl EdgeReader {
    fn open(path: &Path) -> Result<Self> {
        let file =
            File::open(path).with_context(|| format!("opening edge run {}", path.display()))?;
        Ok(Self {
            reader: BufReader::with_capacity(1 << 20, file),
            path: path.to_path_buf(),
        })
    }

    fn next_edge(&mut self) -> Result<Option<Edge>> {
        let mut buf = [0u8; EDGE_BYTES];
        let mut filled = 0usize;
        while filled < EDGE_BYTES {
            let n = self
                .reader
                .read(&mut buf[filled..])
                .with_context(|| format!("reading edge run {}", self.path.display()))?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        if filled == 0 {
            return Ok(None);
        }
        if filled != EDGE_BYTES {
            bail!(
                "edge run {} is truncated ({} trailing bytes, expected a multiple of {})",
                self.path.display(),
                filled,
                EDGE_BYTES
            );
        }
        Ok(Some(Edge::from_bytes(&buf)))
    }
}

struct HeapItem {
    edge: Edge,
    run_idx: usize,
}

impl PartialEq for HeapItem {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for HeapItem {}

impl Ord for HeapItem {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .edge
            .cmp_by_sort_key(&self.edge)
            .then_with(|| other.run_idx.cmp(&self.run_idx))
    }
}

impl PartialOrd for HeapItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Copy)]
enum Node {
    Q(usize),
    R(usize),
}

pub fn analyze(
    secp: &Secp256k1<All>,
    run_paths: &[PathBuf],
    writer: &mut JsonlWriter,
    stats: &mut ReuseStats,
) -> Result<()> {
    if run_paths.is_empty() {
        return Ok(());
    }

    // Pass 1: find R_x groups with at least two signatures and remember their
    // Q vertices. No edges are retained here, so a single huge group cannot
    // blow up memory beyond one group's Q list.
    let mut q_set: HashSet<[u8; 32]> = HashSet::new();
    let mut iter = SortedEdges::open(run_paths)?;
    let mut current_r: Option<[u8; 32]> = None;
    let mut current_qs: Vec<[u8; 32]> = Vec::new();
    while let Some(edge) = iter.next_edge()? {
        match current_r {
            Some(r) if r == edge.r_x => current_qs.push(edge.q),
            Some(_) => {
                finish_group(&mut q_set, &mut current_qs, stats);
                stats.distinct_r += 1;
                current_r = Some(edge.r_x);
                current_qs.push(edge.q);
            }
            None => {
                stats.distinct_r += 1;
                current_r = Some(edge.r_x);
                current_qs.push(edge.q);
            }
        }
    }
    finish_group(&mut q_set, &mut current_qs, stats);
    stats.keys_in_reused_groups = q_set.len() as u64;
    if q_set.is_empty() {
        return Ok(());
    }

    // Pass 2: all edges of the keys that touch a repeated nonce. This is the
    // subgraph that can contain a cycle or a path attached to one.
    let mut component_edges = Vec::new();
    let mut iter = SortedEdges::open(run_paths)?;
    while let Some(edge) = iter.next_edge()? {
        if q_set.contains(&edge.q) {
            component_edges.push(edge);
        }
    }
    stats.component_edges = component_edges.len() as u64;
    if component_edges.is_empty() {
        return Ok(());
    }
    if component_edges.len() > MAX_COMPONENT_EDGES {
        bail!(
            "nonce-reuse subgraph has {} edges, above the in-memory cap of {}; split the input with --limit or raise the cap",
            component_edges.len(),
            MAX_COMPONENT_EDGES
        );
    }

    let mut q_vertices = Vec::new();
    let mut q_index: HashMap<[u8; 32], usize> = HashMap::new();
    let mut r_vertices = Vec::new();
    let mut r_index: HashMap<[u8; 32], usize> = HashMap::new();
    for edge in &component_edges {
        if let std::collections::hash_map::Entry::Vacant(entry) = q_index.entry(edge.q) {
            entry.insert(q_vertices.len());
            q_vertices.push(edge.q);
        }
        if let std::collections::hash_map::Entry::Vacant(entry) = r_index.entry(edge.r_x) {
            entry.insert(r_vertices.len());
            r_vertices.push(edge.r_x);
        }
    }
    let mut q_adj: Vec<Vec<usize>> = vec![Vec::new(); q_vertices.len()];
    let mut r_adj: Vec<Vec<usize>> = vec![Vec::new(); r_vertices.len()];
    for (edge_idx, edge) in component_edges.iter().enumerate() {
        let qi = q_index[&edge.q];
        let ri = r_index[&edge.r_x];
        q_adj[qi].push(edge_idx);
        r_adj[ri].push(edge_idx);
    }

    let mut visited_q = vec![false; q_vertices.len()];
    let mut visited_r = vec![false; r_vertices.len()];
    let mut edge_seen = vec![false; component_edges.len()];
    let mut local_q_ids = vec![usize::MAX; q_vertices.len()];
    let mut local_r_ids = vec![usize::MAX; r_vertices.len()];

    for start_q in 0..q_vertices.len() {
        if visited_q[start_q] {
            continue;
        }
        let (q_list, r_list, component_edge_ids) = collect_component(
            start_q,
            &q_adj,
            &r_adj,
            &component_edges,
            &q_index,
            &r_index,
            &mut visited_q,
            &mut visited_r,
            &mut edge_seen,
        );
        stats.components += 1;
        let v_count = q_list.len() + r_list.len();
        let e_count = component_edge_ids.len();
        if e_count < v_count {
            stats.underdetermined_components += 1;
            continue;
        }

        // Local index maps for this component's vertices.
        for (local, &global) in q_list.iter().enumerate() {
            local_q_ids[global] = local;
        }
        for (local, &global) in r_list.iter().enumerate() {
            local_r_ids[global] = local;
        }

        let cycle = find_cycle(
            &q_list,
            &r_list,
            &q_adj,
            &r_adj,
            &component_edges,
            &q_index,
            &r_index,
            &local_q_ids,
            &local_r_ids,
        );
        let Some(cycle) = cycle else {
            stats.cycles_failed += 1;
            clear_local_ids(&q_list, &r_list, &mut local_q_ids, &mut local_r_ids);
            continue;
        };
        stats.cycles_found += 1;
        if cycle.len() > MAX_CYCLE_EDGES {
            stats.cycles_failed += 1;
            clear_local_ids(&q_list, &r_list, &mut local_q_ids, &mut local_r_ids);
            continue;
        }

        match solve_and_propagate(
            secp,
            &cycle,
            &component_edges,
            &q_list,
            &r_list,
            &q_adj,
            &r_adj,
            &q_index,
            &r_index,
            &local_q_ids,
            &local_r_ids,
        ) {
            Ok(solved) => {
                stats.cycles_solved += 1;
                for (global_q, d) in solved {
                    let Some(&first_edge) = q_adj[global_q].first() else {
                        continue;
                    };
                    let edge = &component_edges[first_edge];
                    let finding = Finding {
                        pubkey: edge.q,
                        privkey: Some(scalar_to_bytes(&d)),
                        source: "cycle_reuse",
                        check_type: "cycle_reuse",
                        height: edge.height,
                        txid: edge.txid,
                        input_index: edge.input_index,
                        sig: edge.sig(),
                        sighash_e: edge.m,
                        sighash_type: edge.sighash_type,
                        cycle_length: Some(cycle.len()),
                        shard: edge.shard,
                    };
                    if writer.emit(finding)? {
                        stats.recovered_keys += 1;
                    }
                }
            }
            Err(err) => {
                stats.cycles_failed += 1;
                log::debug!(
                    "cycle solve failed ({} edges, {} q, {} r): {err:#}",
                    cycle.len(),
                    q_list.len(),
                    r_list.len()
                );
            }
        }
        clear_local_ids(&q_list, &r_list, &mut local_q_ids, &mut local_r_ids);
    }

    Ok(())
}

fn finish_group(
    q_set: &mut HashSet<[u8; 32]>,
    current_qs: &mut Vec<[u8; 32]>,
    stats: &mut ReuseStats,
) {
    if current_qs.len() >= 2 {
        stats.reused_r_groups += 1;
        for q in current_qs.iter() {
            q_set.insert(*q);
        }
    }
    current_qs.clear();
}

fn clear_local_ids(
    q_list: &[usize],
    r_list: &[usize],
    local_q_ids: &mut [usize],
    local_r_ids: &mut [usize],
) {
    for &q in q_list {
        local_q_ids[q] = usize::MAX;
    }
    for &r in r_list {
        local_r_ids[r] = usize::MAX;
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_component(
    start_q: usize,
    q_adj: &[Vec<usize>],
    r_adj: &[Vec<usize>],
    component_edges: &[Edge],
    q_index: &HashMap<[u8; 32], usize>,
    r_index: &HashMap<[u8; 32], usize>,
    visited_q: &mut [bool],
    visited_r: &mut [bool],
    edge_seen: &mut [bool],
) -> (Vec<usize>, Vec<usize>, Vec<usize>) {
    let mut q_list = Vec::new();
    let mut r_list = Vec::new();
    let mut edge_ids = Vec::new();
    let mut queue = VecDeque::new();
    visited_q[start_q] = true;
    queue.push_back(Node::Q(start_q));

    while let Some(node) = queue.pop_front() {
        match node {
            Node::Q(q) => {
                q_list.push(q);
                for &edge_idx in &q_adj[q] {
                    if !edge_seen[edge_idx] {
                        edge_seen[edge_idx] = true;
                        edge_ids.push(edge_idx);
                    }
                    let edge = &component_edges[edge_idx];
                    let ri = r_index[&edge.r_x];
                    if !visited_r[ri] {
                        visited_r[ri] = true;
                        queue.push_back(Node::R(ri));
                    }
                }
            }
            Node::R(r) => {
                r_list.push(r);
                for &edge_idx in &r_adj[r] {
                    if !edge_seen[edge_idx] {
                        edge_seen[edge_idx] = true;
                        edge_ids.push(edge_idx);
                    }
                    let edge = &component_edges[edge_idx];
                    let qi = q_index[&edge.q];
                    if !visited_q[qi] {
                        visited_q[qi] = true;
                        queue.push_back(Node::Q(qi));
                    }
                }
            }
        }
    }

    (q_list, r_list, edge_ids)
}

#[allow(clippy::too_many_arguments)]
fn find_cycle(
    q_list: &[usize],
    r_list: &[usize],
    q_adj: &[Vec<usize>],
    r_adj: &[Vec<usize>],
    component_edges: &[Edge],
    q_index: &HashMap<[u8; 32], usize>,
    r_index: &HashMap<[u8; 32], usize>,
    local_q_ids: &[usize],
    local_r_ids: &[usize],
) -> Option<Vec<usize>> {
    let nq = q_list.len();
    let nr = r_list.len();
    let node_count = nq + nr;
    if nq == 0 {
        return None;
    }
    let mut visited = vec![false; node_count];
    let mut depth = vec![0usize; node_count];
    let mut parent: Vec<Option<(usize, usize)>> = vec![None; node_count];
    let mut stack: Vec<(usize, usize)> = Vec::new();
    visited[0] = true;
    stack.push((0, 0));

    while let Some(&(node, pos)) = stack.last() {
        let neighbors: &[usize] = if node < nq {
            &q_adj[q_list[node]]
        } else {
            &r_adj[r_list[node - nq]]
        };
        if pos >= neighbors.len() {
            stack.pop();
            continue;
        }
        stack.last_mut().unwrap().1 += 1;
        let edge_idx = neighbors[pos];
        if parent[node].is_some_and(|(_, parent_edge)| parent_edge == edge_idx) {
            continue;
        }
        let edge = &component_edges[edge_idx];
        let q_local = local_q_ids[q_index[&edge.q]];
        let r_local = local_r_ids[r_index[&edge.r_x]];
        let a = q_local;
        let b = nq + r_local;
        let next = if node == a { b } else { a };
        if !visited[next] {
            visited[next] = true;
            depth[next] = depth[node] + 1;
            parent[next] = Some((node, edge_idx));
            stack.push((next, 0));
        } else if depth[next] < depth[node] {
            let mut cycle = vec![edge_idx];
            let mut cur = node;
            while cur != next {
                let (p, parent_edge) = parent[cur].expect("visited node has a parent");
                cycle.push(parent_edge);
                cur = p;
            }
            return Some(cycle);
        }
    }
    None
}

#[allow(clippy::too_many_arguments, clippy::needless_range_loop)]
fn solve_and_propagate(
    secp: &Secp256k1<All>,
    cycle: &[usize],
    component_edges: &[Edge],
    q_list: &[usize],
    r_list: &[usize],
    q_adj: &[Vec<usize>],
    r_adj: &[Vec<usize>],
    q_index: &HashMap<[u8; 32], usize>,
    r_index: &HashMap<[u8; 32], usize>,
    local_q_ids: &[usize],
    local_r_ids: &[usize],
) -> Result<Vec<(usize, Scalar)>> {
    let mut cycle_qs: Vec<[u8; 32]> = Vec::new();
    let mut cycle_rs: Vec<[u8; 32]> = Vec::new();
    let mut q_local: HashMap<[u8; 32], usize> = HashMap::new();
    let mut r_local: HashMap<[u8; 32], usize> = HashMap::new();
    for &edge_idx in cycle {
        let edge = &component_edges[edge_idx];
        if let std::collections::hash_map::Entry::Vacant(entry) = q_local.entry(edge.q) {
            entry.insert(cycle_qs.len());
            cycle_qs.push(edge.q);
        }
        if let std::collections::hash_map::Entry::Vacant(entry) = r_local.entry(edge.r_x) {
            entry.insert(cycle_rs.len());
            cycle_rs.push(edge.r_x);
        }
    }
    let n = cycle.len();
    let u = cycle_qs.len() + cycle_rs.len();
    if u != n {
        bail!("cycle extraction produced a non-square system ({n} edges, {u} vertices)");
    }
    let mut matrix = vec![vec![Scalar::ZERO; n + 1]; n];
    for (row, &edge_idx) in cycle.iter().enumerate() {
        let edge = &component_edges[edge_idx];
        let e = challenge(&edge.r_x, &edge.q, &edge.m);
        let s = scalar_from_bytes_canonical(edge.s)?;
        let qi = q_local[&edge.q];
        let ri = cycle_qs.len() + r_local[&edge.r_x];
        matrix[row][qi] += e;
        matrix[row][ri] += Scalar::ONE;
        matrix[row][n] = s;
    }

    let mut pivot_row = 0usize;
    for col in 0..n {
        let Some(found) = (pivot_row..n).find(|&row| matrix[row][col] != Scalar::ZERO) else {
            bail!("cycle linear system is rank deficient");
        };
        matrix.swap(pivot_row, found);
        let inv = Option::<Scalar>::from(matrix[pivot_row][col].invert())
            .context("cycle pivot is not invertible")?;
        for j in col..=n {
            matrix[pivot_row][j] *= inv;
        }
        for row in 0..n {
            if row == pivot_row {
                continue;
            }
            let factor = matrix[row][col];
            if factor == Scalar::ZERO {
                continue;
            }
            for j in col..=n {
                matrix[row][j] = matrix[row][j] - factor * matrix[pivot_row][j];
            }
        }
        pivot_row += 1;
    }
    if pivot_row != n {
        bail!("cycle linear system did not have full rank");
    }

    let mut d_values: Vec<Option<Scalar>> = vec![None; q_list.len()];
    let mut k_values: Vec<Option<Scalar>> = vec![None; r_list.len()];
    for (i, q) in cycle_qs.iter().enumerate() {
        let global_q = q_index[q];
        let local = local_q_ids[global_q];
        d_values[local] = Some(matrix[i][n]);
    }
    for (i, r) in cycle_rs.iter().enumerate() {
        let global_r = r_index[r];
        let local = local_r_ids[global_r];
        k_values[local] = Some(matrix[cycle_qs.len() + i][n]);
    }

    // Verify the cycle solution before propagating.
    for &edge_idx in cycle {
        let edge = &component_edges[edge_idx];
        let d = d_values[local_q_ids[q_index[&edge.q]]].context("missing cycle d solution")?;
        let k = k_values[local_r_ids[r_index[&edge.r_x]]].context("missing cycle k solution")?;
        verify_d(secp, d, &edge.q)?;
        verify_k(secp, k, &edge.r_x)?;
        let e = challenge(&edge.r_x, &edge.q, &edge.m);
        let s = scalar_from_bytes_canonical(edge.s)?;
        if s != k + e * d {
            bail!("cycle equation does not verify");
        }
    }

    let mut queue: VecDeque<usize> = VecDeque::new();
    for (local, value) in d_values.iter().enumerate() {
        if value.is_some() {
            queue.push_back(local);
        }
    }
    for (local, value) in k_values.iter().enumerate() {
        if value.is_some() {
            queue.push_back(q_list.len() + local);
        }
    }
    let nq = q_list.len();

    while let Some(node) = queue.pop_front() {
        if node < nq {
            let global_q = q_list[node];
            let d = d_values[node].context("Q work item without d")?;
            for &edge_idx in &q_adj[global_q] {
                let edge = &component_edges[edge_idx];
                let local_r = local_r_ids[r_index[&edge.r_x]];
                let e = challenge(&edge.r_x, &edge.q, &edge.m);
                let s = scalar_from_bytes_canonical(edge.s)?;
                match k_values[local_r] {
                    Some(k) => {
                        if s != k + e * d {
                            bail!("inconsistent equation while propagating from Q");
                        }
                    }
                    None => {
                        let k = s - e * d;
                        verify_k(secp, k, &edge.r_x)?;
                        k_values[local_r] = Some(k);
                        queue.push_back(nq + local_r);
                    }
                }
            }
        } else {
            let local_r = node - nq;
            let global_r = r_list[local_r];
            let k = k_values[local_r].context("R work item without k")?;
            for &edge_idx in &r_adj[global_r] {
                let edge = &component_edges[edge_idx];
                let local_q = local_q_ids[q_index[&edge.q]];
                let e = challenge(&edge.r_x, &edge.q, &edge.m);
                let s = scalar_from_bytes_canonical(edge.s)?;
                match d_values[local_q] {
                    Some(d) => {
                        if s != k + e * d {
                            bail!("inconsistent equation while propagating from R");
                        }
                    }
                    None => {
                        let d = recover_d(s, k, e)?;
                        verify_d(secp, d, &edge.q)?;
                        d_values[local_q] = Some(d);
                        queue.push_back(local_q);
                    }
                }
            }
        }
    }

    let mut solved = Vec::new();
    for (local, value) in d_values.iter().enumerate() {
        let Some(d) = value else {
            bail!("component remains underdetermined after propagation");
        };
        solved.push((q_list[local], *d));
    }
    Ok(solved)
}

fn verify_d(secp: &Secp256k1<All>, d: Scalar, q: &[u8; 32]) -> Result<()> {
    let point = point_from_scalar(secp, &d).context("invalid private scalar")?;
    if point_x(&point) != *q || !point_is_even(&point) {
        bail!("recovered d does not match Q with even Y");
    }
    Ok(())
}

fn verify_k(secp: &Secp256k1<All>, k: Scalar, r_x: &[u8; 32]) -> Result<()> {
    let point = point_from_scalar(secp, &k).context("invalid nonce scalar")?;
    if point_x(&point) != *r_x || !point_is_even(&point) {
        bail!("recovered k does not match R_x with even Y");
    }
    Ok(())
}
