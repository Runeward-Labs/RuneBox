//! The `match` glob automaton that partitions byte-string arguments into
//! cells for the policy proof.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use super::MAX_GLOB_STATES;

/// A `match` glob as an NFA: states `0..=len`, `*` loops and may be
/// skipped, `?` and literals consume one byte. Mirrors
/// [`crate::match_glob`] (byte-wise, `*` and `?` cross `/`).
struct GlobNfa {
    p: Vec<u8>,
}

impl GlobNfa {
    fn words(&self) -> usize {
        (self.p.len() + 1).div_ceil(64)
    }

    fn set(bits: &mut [u64], i: usize) {
        bits[i / 64] |= 1 << (i % 64);
    }

    fn has(bits: &[u64], i: usize) -> bool {
        bits[i / 64] & (1 << (i % 64)) != 0
    }

    // `close` must see bits set earlier in the same pass, so it walks
    // indices rather than an iterator.
    #[allow(clippy::needless_range_loop)]
    fn close(&self, bits: &mut [u64]) {
        for i in 0..self.p.len() {
            if Self::has(bits, i) && self.p[i] == b'*' {
                Self::set(bits, i + 1);
            }
        }
    }

    fn start(&self) -> Vec<u64> {
        let mut b = vec![0; self.words()];
        Self::set(&mut b, 0);
        self.close(&mut b);
        b
    }

    /// One step on a byte class: `Some(b)` a literal byte, `None` any byte
    /// no glob mentions literally.
    #[allow(clippy::needless_range_loop)]
    fn step(&self, from: &[u64], byte: Option<u8>) -> Vec<u64> {
        let mut b = vec![0; self.words()];
        for i in 0..self.p.len() {
            if !Self::has(from, i) {
                continue;
            }
            match self.p[i] {
                b'*' => Self::set(&mut b, i),
                b'?' => Self::set(&mut b, i + 1),
                c if Some(c) == byte => Self::set(&mut b, i + 1),
                _ => {}
            }
        }
        self.close(&mut b);
        b
    }

    fn accepts(&self, bits: &[u64]) -> bool {
        Self::has(bits, self.p.len())
    }
}

/// Every reachable combination of glob outcomes over all byte strings,
/// each with a shortest witness string. `Err` when the product automaton
/// exceeds [`MAX_GLOB_STATES`].
pub(super) fn glob_cells(globs: &[String]) -> Result<Vec<(Vec<bool>, String)>, ()> {
    let nfas: Vec<GlobNfa> = globs
        .iter()
        .map(|g| GlobNfa {
            p: g.as_bytes().to_vec(),
        })
        .collect();
    let literals: BTreeSet<u8> = globs
        .iter()
        .flat_map(|g| g.bytes())
        .filter(|b| *b != b'*' && *b != b'?')
        .collect();
    let other = b"xyzqjkvwXYZ0123456789_-."
        .iter()
        .copied()
        .chain(1u8..=255)
        .find(|b| !literals.contains(b));
    let mut alphabet: Vec<Option<u8>> = literals.iter().map(|b| Some(*b)).collect();
    if other.is_some() {
        alphabet.push(None);
    }
    let start: Vec<Vec<u64>> = nfas.iter().map(GlobNfa::start).collect();
    let mut seen: HashSet<Vec<Vec<u64>>> = HashSet::new();
    let mut out: HashMap<Vec<bool>, Vec<u8>> = HashMap::new();
    let mut queue = VecDeque::new();
    seen.insert(start.clone());
    queue.push_back((start, Vec::new()));
    while let Some((state, witness)) = queue.pop_front() {
        let vec: Vec<bool> = nfas.iter().zip(&state).map(|(n, s)| n.accepts(s)).collect();
        out.entry(vec).or_insert_with(|| witness.clone());
        for sym in &alphabet {
            let next: Vec<Vec<u64>> = nfas
                .iter()
                .zip(&state)
                .map(|(n, s)| n.step(s, *sym))
                .collect();
            if seen.contains(&next) {
                continue;
            }
            if seen.len() >= MAX_GLOB_STATES {
                return Err(());
            }
            seen.insert(next.clone());
            let mut w = witness.clone();
            w.push(sym.or(other).unwrap_or(b'x'));
            queue.push_back((next, w));
        }
    }
    let mut cells: Vec<(Vec<bool>, String)> = out
        .into_iter()
        .map(|(v, w)| (v, String::from_utf8_lossy(&w).into_owned()))
        .collect();
    cells.sort();
    Ok(cells)
}
