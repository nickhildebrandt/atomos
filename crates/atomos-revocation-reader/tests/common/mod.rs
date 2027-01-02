// SPDX-License-Identifier: Apache-2.0

//! Filters as a test lays them out and builds them: a model of a clubcard,
//! written in Mozilla's encoding 3 for the reader and in clubcard-crlite's
//! encoding 4 for the reference, and a builder that solves a block's
//! equations for a set of revoked keys, as the clubcard paper defines it.

#![allow(dead_code, reason = "each test target uses a part of the support")]
#![allow(
    clippy::cast_possible_truncation,
    reason = "a test's filters are small: every width, offset and count fits the widths it is written in"
)]

use atomos_syscall_process::random::Seeded;

/// A SHA-256 digest.
pub(crate) type Digest = [u8; 32];

/// A block of the model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Block {
    /// The issuer's key hash.
    pub(crate) issuer: Digest,
    /// The approximate filter's width.
    pub(crate) approximate_width: u64,
    /// The exact filter's width.
    pub(crate) exact_width: u64,
    /// The approximate rank.
    pub(crate) rank: u64,
    /// The approximate offset.
    pub(crate) approximate_offset: u64,
    /// The exact offset.
    pub(crate) exact_offset: u64,
    /// Whether the block is inverted.
    pub(crate) inverted: bool,
    /// The exceptions' serials.
    pub(crate) exceptions: Vec<Vec<u8>>,
}

/// A clubcard as a test lays it out.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Model {
    /// Each log, its first and its last moment.
    pub(crate) coverage: Vec<(Digest, u64, u64)>,
    /// The blocks, in the order of their issuers.
    pub(crate) blocks: Vec<Block>,
    /// The approximate columns' words.
    pub(crate) approximate: Vec<Vec<u64>>,
    /// The exact column's words.
    pub(crate) exact: Vec<u64>,
}

impl Model {
    /// The model in Mozilla's encoding 3: bincode 1's fixed-width
    /// little-endian form of clubcard's `Clubcard`, after the version and
    /// the reserved byte.
    pub(crate) fn encoding_3(&self) -> Vec<u8> {
        let mut bytes = vec![3, 0];
        let long = |bytes: &mut Vec<u8>, value: u64| bytes.extend_from_slice(&value.to_le_bytes());
        long(&mut bytes, self.coverage.len() as u64);
        for (log, low, high) in &self.coverage {
            bytes.extend_from_slice(log);
            long(&mut bytes, *low);
            long(&mut bytes, *high);
        }
        long(&mut bytes, self.blocks.len() as u64);
        for block in &self.blocks {
            long(&mut bytes, 32);
            bytes.extend_from_slice(&block.issuer);
            for value in [
                block.approximate_width,
                block.exact_width,
                block.rank,
                block.approximate_offset,
                block.exact_offset,
            ] {
                long(&mut bytes, value);
            }
            bytes.push(u8::from(block.inverted));
            long(&mut bytes, block.exceptions.len() as u64);
            for serial in &block.exceptions {
                long(&mut bytes, serial.len() as u64);
                bytes.extend_from_slice(serial);
            }
        }
        long(&mut bytes, self.approximate.len() as u64);
        for column in self.approximate.iter().chain([&self.exact]) {
            long(&mut bytes, column.len() as u64);
            for word in column {
                long(&mut bytes, *word);
            }
        }
        bytes
    }

    /// The model in clubcard-crlite 0.6.2's encoding 4, its big-endian form
    /// of the same structure (its `codec.rs`).
    pub(crate) fn encoding_4(&self) -> Vec<u8> {
        let mut bytes = vec![4, 0];
        bytes.extend_from_slice(&u16::try_from(self.coverage.len()).unwrap().to_be_bytes());
        for (log, low, high) in &self.coverage {
            bytes.extend_from_slice(log);
            bytes.extend_from_slice(&low.to_be_bytes());
            bytes.extend_from_slice(&high.to_be_bytes());
        }
        bytes.extend_from_slice(&u32::try_from(self.blocks.len()).unwrap().to_be_bytes());
        for block in &self.blocks {
            bytes.extend_from_slice(&block.issuer);
            bytes.extend_from_slice(
                &u32::try_from(block.approximate_width)
                    .unwrap()
                    .to_be_bytes(),
            );
            bytes.push(u8::try_from(block.rank).unwrap());
            bytes.extend_from_slice(
                &u32::try_from(block.approximate_offset)
                    .unwrap()
                    .to_be_bytes(),
            );
            bytes.extend_from_slice(&u32::try_from(block.exact_width).unwrap().to_be_bytes());
            bytes.extend_from_slice(&u32::try_from(block.exact_offset).unwrap().to_be_bytes());
            bytes.push(u8::from(block.inverted));
            bytes.extend_from_slice(&u16::try_from(block.exceptions.len()).unwrap().to_be_bytes());
            for serial in &block.exceptions {
                bytes.push(u8::try_from(serial.len()).unwrap());
                bytes.extend_from_slice(serial);
            }
        }
        bytes.push(u8::try_from(self.approximate.len()).unwrap());
        for column in self.approximate.iter().chain([&self.exact]) {
            bytes.extend_from_slice(&u32::try_from(column.len()).unwrap().to_be_bytes());
            for word in column {
                bytes.extend_from_slice(&word.to_be_bytes());
            }
        }
        bytes
    }
}

/// A key as the builder and the tests hold it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Item {
    /// Its issuer's key hash.
    pub(crate) issuer: Digest,
    /// Its hash.
    pub(crate) hash: Digest,
    /// Its serial.
    pub(crate) serial: Vec<u8>,
}

impl Item {
    /// The leaf the crate asks, logged at each of `timestamps`.
    pub(crate) fn leaf<'a>(
        &'a self,
        timestamps: &'a [(Digest, u64)],
    ) -> atomos_revocation_reader::Leaf<'a> {
        atomos_revocation_reader::Leaf::new(self.issuer, self.hash, &self.serial, timestamps)
    }
}

/// A sequence of draws from a seed: the workspace's one seeded stream,
/// `Seeded` (CONTRIBUTING.md §5d rule 28).
#[derive(Debug, Clone)]
pub(crate) struct Draws(Seeded);

impl Draws {
    /// The draws that begin at `seed`.
    pub(crate) fn new(seed: u64) -> Self {
        Self(Seeded::new(seed))
    }

    /// The next word.
    pub(crate) fn word(&mut self) -> u64 {
        self.0.draw()
    }

    /// A digest of words drawn.
    pub(crate) fn digest(&mut self) -> Digest {
        let mut digest = [0; 32];
        for chunk in digest.as_chunks_mut::<8>().0 {
            *chunk = self.word().to_le_bytes();
        }
        digest
    }
}

/// An equation of the ribbon: its start, its window and its constant.
#[derive(Debug, Clone, Copy)]
struct Row {
    /// The bit it starts at.
    start: usize,
    /// The window's coefficients.
    window: [u64; 4],
    /// The constant.
    constant: bool,
}

impl Row {
    /// The equation of `hash` in a block of `width` bits, as clubcard-crlite
    /// 0.6.2's `as_query` defines it, with `constant`.
    fn of(hash: &Digest, width: u64, constant: bool) -> Self {
        let mut window = [0_u64; 4];
        for (word, bytes) in window.iter_mut().zip(hash.as_chunks::<8>().0) {
            *word = u64::from_le_bytes(*bytes);
        }
        window[0] |= 1;
        Self {
            start: (window[3] % width.max(1)) as usize,
            window,
            constant,
        }
    }

    /// Shifts the window down to its lowest coefficient; false where it is
    /// nought.
    fn align(&mut self) -> bool {
        if self.window == [0; 4] {
            return false;
        }
        while self.window[0] == 0 {
            self.window = [self.window[1], self.window[2], self.window[3], 0];
            self.start += 64;
        }
        let shift = self.window[0].trailing_zeros();
        if shift != 0 {
            for index in 0..3 {
                self.window[index] =
                    (self.window[index] >> shift) | (self.window[index + 1] << (64 - shift));
            }
            self.window[3] >>= shift;
            self.start += shift as usize;
        }
        true
    }
}

/// A ribbon of `width` bits and its tail: the rows placed, each at its
/// start.
struct Ribbon {
    /// The row placed at each start.
    rows: Vec<Option<Row>>,
}

impl Ribbon {
    /// An empty ribbon of `width` starts and the window's tail.
    fn new(width: u64) -> Self {
        Self {
            rows: vec![None; width as usize + 256],
        }
    }

    /// Places `row`, eliminating it against the rows placed; false where
    /// it contradicts them.
    fn insert(&mut self, mut row: Row) -> bool {
        loop {
            if !row.align() {
                return !row.constant;
            }
            match self.rows[row.start] {
                None => {
                    self.rows[row.start] = Some(row);
                    return true;
                }
                Some(placed) => {
                    for index in 0..4 {
                        row.window[index] ^= placed.window[index];
                    }
                    row.constant ^= placed.constant;
                }
            }
        }
    }

    /// A solution: each free bit drawn, each placed row's bit settled from
    /// the bits above it.
    fn solve(&self, draws: &mut Draws) -> Vec<bool> {
        let mut bits = vec![false; self.rows.len()];
        for start in (0..self.rows.len()).rev() {
            bits[start] = match self.rows[start] {
                None => draws.word() & 1 == 1,
                Some(row) => {
                    let mut sum = row.constant;
                    for bit in 1..256 {
                        if row.window[bit / 64] >> (bit % 64) & 1 == 1 && start + bit < bits.len() {
                            sum ^= bits[start + bit];
                        }
                    }
                    sum
                }
            };
        }
        bits
    }
}

/// Whether `hash`'s equation in a block of `width` bits laid at `offset` is
/// one against `column`, as clubcard evaluates it.
fn evaluate(hash: &Digest, width: u64, offset: u64, column: &[u64]) -> bool {
    let row = Row::of(hash, width, false);
    let start = row.start + offset as usize;
    let mut sum = 0_u64;
    for (index, coefficient) in row.window.iter().enumerate() {
        let word = start / 64 + index;
        let shift = start % 64;
        let Some(low) = column.get(word) else { break };
        let mut window = low >> shift;
        if shift != 0
            && let Some(high) = column.get(word + 1)
        {
            window |= high << (64 - shift);
        }
        sum ^= window & coefficient;
    }
    sum.count_ones() % 2 == 1
}

/// Lays `bits` into `column` from bit `offset`.
fn lay(column: &mut Vec<u64>, offset: usize, bits: &[bool]) {
    let end = (offset + bits.len()).div_ceil(64);
    if column.len() < end {
        column.resize(end, 0);
    }
    for (place, bit) in bits.iter().enumerate() {
        if *bit {
            let at = offset + place;
            column[at / 64] |= 1 << (at % 64);
        }
    }
}

/// An issuer's set: its revoked keys and its good ones.
#[derive(Debug, Clone)]
pub(crate) struct Set {
    /// The issuer's key hash.
    pub(crate) issuer: Digest,
    /// The keys revoked.
    pub(crate) revoked: Vec<Item>,
    /// The keys of the universe not revoked.
    pub(crate) good: Vec<Item>,
    /// How many approximate columns the block is asked in.
    pub(crate) rank: u64,
    /// Whether the block encodes the complement.
    pub(crate) inverted: bool,
}

/// Builds a filter of `sets`, covering `coverage`, drawing free bits from
/// `draws`: each block solved so that every revoked key is a member and
/// every good key is not, a good key the exact stage cannot settle listed
/// as an exception.
pub(crate) fn build(coverage: Vec<(Digest, u64, u64)>, sets: &[Set], draws: &mut Draws) -> Model {
    let mut sets = sets.to_vec();
    sets.sort_by_key(|set| set.issuer);
    let mut model = Model {
        coverage,
        ..Model::default()
    };
    let most_rank = sets.iter().map(|set| set.rank).max().unwrap_or(0);
    model.approximate = vec![Vec::new(); most_rank as usize];
    let mut approximate_offset = 0_u64;
    let mut exact_offset = 0_u64;
    for set in &sets {
        let (members, others) = if set.inverted {
            (&set.good, &set.revoked)
        } else {
            (&set.revoked, &set.good)
        };
        let approximate_width = (members.len() as u64) + 64;
        let mut passed: Vec<&Item> = others.iter().collect();
        for column in model.approximate.iter_mut().take(set.rank as usize) {
            let mut ribbon = Ribbon::new(approximate_width);
            for member in members {
                assert!(ribbon.insert(Row::of(&member.hash, approximate_width, false)));
            }
            let bits = ribbon.solve(draws);
            lay(column, approximate_offset as usize, &bits);
            let laid: &[u64] = column;
            passed.retain(|other| {
                !evaluate(&other.hash, approximate_width, approximate_offset, laid)
            });
        }
        let mut exact_width = ((members.len() + passed.len()) as u64) * 9 / 8 + 64;
        let (bits, exceptions) = loop {
            let mut ribbon = Ribbon::new(exact_width);
            if !members
                .iter()
                .all(|member| ribbon.insert(Row::of(&member.hash, exact_width, false)))
            {
                exact_width *= 2;
                continue;
            }
            let exceptions: Vec<Vec<u8>> = passed
                .iter()
                .filter(|other| !ribbon.insert(Row::of(&other.hash, exact_width, true)))
                .map(|other| other.serial.clone())
                .collect();
            break (ribbon.solve(draws), exceptions);
        };
        lay(&mut model.exact, exact_offset as usize, &bits);
        model.blocks.push(Block {
            issuer: set.issuer,
            approximate_width: if members.is_empty() && !set.inverted {
                0
            } else {
                approximate_width
            },
            exact_width,
            rank: set.rank,
            approximate_offset,
            exact_offset,
            inverted: set.inverted,
            exceptions,
        });
        approximate_offset += approximate_width + 256;
        exact_offset += exact_width + 256;
    }
    for column in &mut model.approximate {
        column.resize(approximate_offset.div_ceil(64) as usize, 0);
    }
    model.exact.resize(exact_offset.div_ceil(64) as usize, 0);
    model
}

/// `count` keys of `issuer`, their hashes and serials drawn.
pub(crate) fn items(issuer: Digest, count: usize, draws: &mut Draws) -> Vec<Item> {
    (0..count)
        .map(|_| Item {
            issuer,
            hash: draws.digest(),
            serial: draws.digest()[..16].to_vec(),
        })
        .collect()
}
