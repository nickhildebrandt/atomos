// SPDX-License-Identifier: Apache-2.0

//! What a disk may hold after a power cut, at any point of what was asked
//! of it: the states a recorded sequence of writes and flushes leaves,
//! enumerated, so that a writer is judged by every one of them rather than
//! by the one a test happened to stop at.
//!
//! The model is the device assumption the bootheal study states (roadmap
//! M7.60, REQ-BOOT-195) and its prototype (`model/espmodel.py`)
//! enumerates: a flush ([`Medium::settled`]) puts everything stored before
//! it on the disk before anything stored after it; of what was stored since the last
//! flush -- the window -- any part may have reached the disk when the power
//! goes, each physical block whole or not at all. So a state is the disk
//! as the last flush left it, with any subset of the window's blocks laid
//! over it, each block of a write that reached it holding what that write
//! put there. Where a device tears a block -- a 512e disk rewrites a whole
//! 4096-byte block for a write of 512 bytes, and a power cut in that write
//! leaves neither -- the block holds neither, which [`Sampling::torn`]
//! adds: each block of the window in turn torn, with the rest of the
//! window reached and with none of it.
//!
//! Every subset is enumerated while the window has [`Sampling::exhaustive`]
//! blocks or fewer; past that, the subsets that order alone gives -- none,
//! all, each in-order prefix, each block alone and each block missing --
//! and [`Sampling::samples`] more drawn from a seed, so that a long file's
//! window costs no more than its length.
//!
//! A test records what a writer does through a [`Recording`] and walks the
//! states with [`crashes`]; what it holds each state to is its own oracle.

use std::cell::RefCell;
use std::collections::BTreeMap;

use atomos_syscall_process::random::Seeded;

use crate::medium::{Medium, Memory, Source};

/// One thing asked of a disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Bytes stored at a position.
    Stored {
        /// Where, in bytes from the disk's start.
        at: u64,
        /// What.
        bytes: Vec<u8>,
    },
    /// Everything stored before settled on the disk.
    Settled,
}

/// A disk in memory that records every write and flush asked of it, in
/// order, and holds what they leave: what a writer is run on to have its
/// crash states enumerated.
#[derive(Debug)]
pub struct Recording {
    disk: Memory,
    steps: RefCell<Vec<Step>>,
}

impl Recording {
    /// A recording over `disk`, as it is now.
    #[must_use]
    pub fn new(disk: Memory) -> Self {
        Self {
            disk,
            steps: RefCell::new(Vec::new()),
        }
    }

    /// What was asked, in order.
    #[must_use]
    pub fn steps(&self) -> Vec<Step> {
        self.steps.borrow().clone()
    }

    /// The disk as every write asked has left it: the state no cut reaches
    /// before the end.
    #[must_use]
    pub fn disk(&self) -> &Memory {
        &self.disk
    }
}

impl Source for Recording {
    fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error> {
        self.disk.load(bytes, at)
    }
}

impl Medium for Recording {
    fn store(&self, bytes: &[u8], at: u64) -> Result<(), std::io::Error> {
        self.disk.store(bytes, at)?;
        self.steps.borrow_mut().push(Step::Stored {
            at,
            bytes: bytes.to_vec(),
        });
        Ok(())
    }

    fn settled(&self) -> Result<(), std::io::Error> {
        self.steps.borrow_mut().push(Step::Settled);
        Ok(())
    }
}

/// How the states of a window are chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sampling {
    /// The most blocks a window has for every subset of it to be
    /// enumerated.
    pub exhaustive: usize,
    /// How many subsets are drawn beside the ordered ones, of a window
    /// larger than that.
    pub samples: usize,
    /// What the draw starts from, so that a run is repeated exactly.
    pub seed: u64,
    /// Whether each block of a window is torn in turn too.
    pub torn: bool,
}

/// A block of a write, the unit a device writes whole or not at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unit {
    /// The write's place among the steps.
    pub step: usize,
    /// Where the block starts, in bytes from the disk's start.
    pub block: u64,
}

/// One state a cut leaves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Crash {
    /// How many steps were asked before the power went.
    pub cut: usize,
    /// The blocks of the window, the writes since the last flush.
    pub window: Vec<Unit>,
    /// Which of them reached the disk.
    pub reached: Vec<bool>,
    /// The one torn, where one is: it holds neither what it held nor what
    /// was written.
    pub torn: Option<usize>,
}

/// What an enumeration went through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Counts {
    /// The cuts: one after each step, and one before the first.
    pub cuts: usize,
    /// The states visited.
    pub states: usize,
    /// The windows larger than [`Sampling::exhaustive`], whose subsets were
    /// sampled.
    pub sampled: usize,
    /// The most blocks a window had.
    pub largest: usize,
}

/// A state as a disk reads it: the disk before the steps, what the flushes
/// settled, and what of the window reached it, block by block.
#[derive(Debug)]
pub struct Laid<'b> {
    base: &'b Memory,
    physical: u64,
    settled: &'b BTreeMap<u64, Vec<u8>>,
    window: BTreeMap<u64, Vec<u8>>,
}

impl Laid<'_> {
    /// The state as a disk of its own, to go on writing: a transaction from
    /// the state a cut left.
    ///
    /// # Errors
    ///
    /// None for a state [`crashes`] laid, each of whose blocks lies within
    /// the disk it was read from; a disk's own refusal otherwise.
    pub fn memory(&self) -> Result<Memory, std::io::Error> {
        let memory = self.base.clone();
        for (at, block) in self.settled.iter().chain(&self.window) {
            memory.store(block, *at)?;
        }
        Ok(memory)
    }

    /// The blocks the state differs from the disk before the steps in, by
    /// where they start: what a test lays over a file of that disk, and
    /// what tells two states apart.
    #[must_use]
    pub fn blocks(&self) -> BTreeMap<u64, Vec<u8>> {
        let mut blocks = self.settled.clone();
        blocks.extend(self.window.iter().map(|(at, block)| (*at, block.clone())));
        blocks
    }
}

impl Source for Laid<'_> {
    fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error> {
        self.base.load(bytes, at)?;
        let end = at + bytes.len() as u64;
        let first = at - at % self.physical;
        for layer in [self.settled, &self.window] {
            for (start, block) in layer.range(first..end) {
                let (from, to) = (at.max(*start), end.min(start + block.len() as u64));
                let into = usize::try_from(from - at).unwrap_or(usize::MAX);
                let within = usize::try_from(from - start).unwrap_or(usize::MAX);
                let count = usize::try_from(to - from).unwrap_or(0);
                bytes[into..into + count].copy_from_slice(&block[within..within + count]);
            }
        }
        Ok(())
    }
}

/// Every state `steps`, asked of `base` with blocks of `physical` bytes,
/// leaves at a cut, as `sampling` chooses them, each handed to `visit`:
/// what the enumeration went through.
///
/// # Errors
///
/// What `base` said, where a block a write touched could not be read from
/// it: a write past its end.
pub fn crashes(
    base: &Memory,
    steps: &[Step],
    physical: u32,
    sampling: Sampling,
    mut visit: impl FnMut(&Crash, &Laid<'_>),
) -> Result<Counts, std::io::Error> {
    let physical = u64::from(physical.max(1));
    let mut counts = Counts::default();
    let mut settled: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let mut window: Vec<Unit> = Vec::new();
    for cut in 0..=steps.len() {
        counts.cuts += 1;
        counts.largest = counts.largest.max(window.len());
        let masks = chosen(window.len(), cut, sampling);
        counts.sampled += usize::from(window.len() > sampling.exhaustive);
        for (reached, torn) in masks {
            let laid = Laid {
                base,
                physical,
                settled: &settled,
                window: laid(base, &settled, steps, &window, &reached, torn, physical)?,
            };
            let crash = Crash {
                cut,
                window: window.clone(),
                reached,
                torn,
            };
            counts.states += 1;
            visit(&crash, &laid);
        }
        match steps.get(cut) {
            Some(Step::Stored { at, bytes }) => {
                let end = at + bytes.len() as u64;
                let mut block = at - at % physical;
                while block < end {
                    window.push(Unit { step: cut, block });
                    block += physical;
                }
            }
            Some(Step::Settled) => {
                let all = vec![true; window.len()];
                let reached = laid(base, &settled, steps, &window, &all, None, physical)?;
                settled.extend(reached);
                window.clear();
            }
            None => {}
        }
    }
    Ok(counts)
}

/// The window's blocks as a state holds them: each block some unit of
/// `window` reached, as the disk held it -- what `settled` laid over
/// `base` -- with each reached write's bytes in it laid over that in the
/// order asked, and the `torn` one garbage.
fn laid(
    base: &Memory,
    settled: &BTreeMap<u64, Vec<u8>>,
    steps: &[Step],
    window: &[Unit],
    reached: &[bool],
    torn: Option<usize>,
    physical: u64,
) -> Result<BTreeMap<u64, Vec<u8>>, std::io::Error> {
    let mut blocks: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    for (index, unit) in window.iter().enumerate() {
        if !reached[index] && torn != Some(index) {
            continue;
        }
        let mut block = match blocks.remove(&unit.block) {
            Some(block) => block,
            None => before(base, settled, unit.block, physical)?,
        };
        if torn == Some(index) {
            garbage(&mut block, unit.block);
        } else {
            let (at, bytes) = stored(steps.get(unit.step), unit.block);
            // Within the block as the disk has it: its last may be short.
            let end = at + bytes.len() as u64;
            let (from, to) = (at.max(unit.block), end.min(unit.block + block.len() as u64));
            let into = usize::try_from(from - unit.block).unwrap_or(usize::MAX);
            let taken = usize::try_from(from - at).unwrap_or(usize::MAX);
            let count = usize::try_from(to.saturating_sub(from)).unwrap_or(0);
            block[into..into + count].copy_from_slice(&bytes[taken..taken + count]);
        }
        blocks.insert(unit.block, block);
    }
    Ok(blocks)
}

/// Where the write of `step` starts and what it stores: nothing, at
/// `block`, where it is no write -- which no unit of a window names.
fn stored(step: Option<&Step>, block: u64) -> (u64, &[u8]) {
    match step {
        Some(Step::Stored { at, bytes }) => (*at, bytes),
        _ => (block, &[]),
    }
}

/// The block at `block` as the last flush left it: `settled`'s, or
/// `base`'s where no flush reached it. The disk's last block may end
/// before a whole one: what is past the disk reads as noughts, and is cut
/// away again where it is laid.
fn before(
    base: &Memory,
    settled: &BTreeMap<u64, Vec<u8>>,
    block: u64,
    physical: u64,
) -> Result<Vec<u8>, std::io::Error> {
    if let Some(held) = settled.get(&block) {
        return Ok(held.clone());
    }
    let length = physical.min(base.bytes().saturating_sub(block));
    let mut held = vec![0u8; usize::try_from(length).unwrap_or(0)];
    base.load(&mut held, block)?;
    Ok(held)
}

/// `block` filled with what a torn write leaves: bytes neither the old
/// nor the new, drawn from where it is so that a run is repeated exactly,
/// by the workspace's one seeded stream: nothing of it is secret.
fn garbage(block: &mut [u8], at: u64) {
    let mut draw = Seeded::new(at ^ 0x7A6E_5A5A_A5A5_6E7A);
    for chunk in block.chunks_mut(8) {
        let word = draw.draw().to_le_bytes();
        chunk.copy_from_slice(&word[..chunk.len()]);
    }
}

/// The subsets of a window of `count` blocks a cut at `cut` is walked
/// with, each with its torn block where it has one.
fn chosen(count: usize, cut: usize, sampling: Sampling) -> Vec<(Vec<bool>, Option<usize>)> {
    let mut masks: Vec<Vec<bool>> = Vec::new();
    if count <= sampling.exhaustive && count < 64 {
        for bits in 0u64..(1u64 << count) {
            masks.push((0..count).map(|index| (bits >> index) & 1 == 1).collect());
        }
    } else {
        // Each in-order prefix, none and all among them.
        for length in 0..=count {
            masks.push((0..count).map(|index| index < length).collect());
        }
        for one in 0..count {
            masks.push((0..count).map(|index| index == one).collect());
            masks.push((0..count).map(|index| index != one).collect());
        }
        let mut draw = Seeded::new(sampling.seed ^ (cut as u64).rotate_left(32));
        for _ in 0..sampling.samples {
            masks.push((0..count).map(|_| draw.draw() & 1 == 1).collect());
        }
    }
    let mut chosen: Vec<(Vec<bool>, Option<usize>)> =
        masks.into_iter().map(|mask| (mask, None)).collect();
    if sampling.torn {
        for torn in 0..count {
            chosen.push(((0..count).map(|index| index != torn).collect(), Some(torn)));
            chosen.push((vec![false; count], Some(torn)));
        }
    }
    chosen
}

#[cfg(test)]
mod tests {
    use super::{Crash, Recording, Sampling, Step, crashes};
    use crate::medium::{Medium as _, Memory, Source as _};

    /// A sampling of every subset of up to `exhaustive` blocks.
    fn every(exhaustive: usize, torn: bool) -> Sampling {
        Sampling {
            exhaustive,
            samples: 3,
            seed: 1,
            torn,
        }
    }

    /// What the state reads at the start of each of the disk's first
    /// `blocks` blocks of `physical` bytes.
    fn firsts(laid: &impl crate::medium::Source, blocks: u64, physical: u64) -> Vec<u8> {
        (0..blocks)
            .map(|block| {
                let mut byte = [0u8; 1];
                laid.load(&mut byte, block * physical).expect("within");
                byte[0]
            })
            .collect()
    }

    /// Verifies: REQ-BOOT-195. Technique: exhaustive. Oracle: specification.
    #[test]
    fn a_cut_leaves_the_settled_writes_and_any_subset_of_the_window() {
        let disk = Recording::new(Memory::new(4 * 512));
        disk.store(&[1u8; 512], 0).expect("within");
        disk.settled().expect("settled");
        // Two blocks in one write, and a third in another: a window of three.
        disk.store(&[2u8; 1024], 512).expect("within");
        disk.store(&[3u8; 512], 1_536).expect("within");
        disk.settled().expect("settled");
        let steps = disk.steps();
        assert_eq!(steps.len(), 5);
        assert_eq!(disk.disk().blocks().len(), 1);
        let mut seen: Vec<(usize, Vec<u8>)> = Vec::new();
        let counts = crashes(
            &Memory::new(4 * 512),
            &steps,
            512,
            every(12, false),
            |crash: &Crash, laid| {
                assert!(crash.torn.is_none());
                assert_eq!(crash.reached.len(), crash.window.len());
                seen.push((crash.cut, firsts(laid, 4, 512)));
            },
        )
        .expect("enumerated");
        // Cuts: before the first step and after each of the five; windows of
        // 0, 1, 0, 2, 3, 0 blocks: 1 + 2 + 1 + 4 + 8 + 1 states.
        assert_eq!(counts.cuts, 6);
        assert_eq!(counts.states, 17);
        assert_eq!(counts.largest, 3);
        assert_eq!(counts.sampled, 0);
        // Before the first flush, the first block is old or new; after it,
        // always new.
        let first: Vec<u8> = seen
            .iter()
            .filter(|(cut, _)| *cut == 1)
            .map(|(_, state)| state[0])
            .collect();
        assert_eq!(first, [0, 1]);
        assert!(
            seen.iter()
                .filter(|(cut, _)| *cut >= 2)
                .all(|(_, state)| state[0] == 1)
        );
        // At the cut after the third write every combination of its three
        // blocks, each whole.
        let mut window: Vec<Vec<u8>> = seen
            .iter()
            .filter(|(cut, _)| *cut == 4)
            .map(|(_, state)| state[1..].to_vec())
            .collect();
        window.sort();
        let mut every_subset: Vec<Vec<u8>> = (0..8u8)
            .map(|bits| {
                vec![
                    if bits & 1 == 1 { 2 } else { 0 },
                    if bits & 2 == 2 { 2 } else { 0 },
                    if bits & 4 == 4 { 3 } else { 0 },
                ]
            })
            .collect();
        every_subset.sort();
        assert_eq!(window, every_subset);
        // After the last flush, the end.
        assert_eq!(
            seen.last().map(|(_, state)| state.clone()),
            Some(vec![1, 2, 2, 3])
        );
    }

    /// Verifies: REQ-BOOT-195. Technique: boundary, combinatorial. Oracle: specification.
    #[test]
    fn a_long_window_is_sampled_and_a_torn_block_holds_neither() {
        let disk = Recording::new(Memory::new(16 * 512));
        disk.store(&[7u8; 16 * 512], 0).expect("within");
        let steps = disk.steps();
        let mut torn_seen = 0;
        let counts = crashes(
            &Memory::new(16 * 512),
            &steps,
            512,
            every(4, true),
            |crash, laid| {
                let state = firsts(laid, 16, 512);
                if let Some(torn) = crash.torn {
                    torn_seen += 1;
                    let block = usize::try_from(crash.window[torn].block / 512).expect("small");
                    let held = laid_block(laid, block);
                    assert_ne!(held, [7u8; 512]);
                    assert_ne!(held, [0u8; 512]);
                } else {
                    for (index, reached) in crash.reached.iter().enumerate() {
                        assert_eq!(state[index], if *reached { 7 } else { 0 });
                    }
                }
            },
        )
        .expect("enumerated");
        assert_eq!(counts.sampled, 1);
        assert_eq!(counts.largest, 16);
        // Prefixes 17, each alone and each missing 32, three drawn, and each
        // of 16 torn twice.
        assert_eq!(counts.states, 1 + 17 + 32 + 3 + 32);
        assert_eq!(torn_seen, 32);
    }

    /// The `block`th block of 512 bytes as `laid` reads it.
    fn laid_block(laid: &super::Laid<'_>, block: usize) -> [u8; 512] {
        let mut read = [0u8; 512];
        laid.load(&mut read, block as u64 * 512).expect("within");
        read
    }

    /// Verifies: REQ-BOOT-195. Technique: state-transition. Oracle: relation.
    #[test]
    fn a_state_is_a_disk_of_its_own_and_says_which_blocks_it_changed() {
        let base = Memory::new(8_192);
        base.store(b"old", 100).expect("within");
        let disk = Recording::new(base.clone());
        disk.store(b"new", 100).expect("within");
        disk.settled().expect("settled");
        disk.store(b"later", 5_000).expect("within");
        // The settled block written again: laid over what the flush left.
        disk.store(b"again", 200).expect("within");
        let steps = disk.steps();
        let mut last = None;
        let mut first_block = Vec::new();
        crashes(&base, &steps, 4_096, every(12, false), |crash, laid| {
            if crash.cut == 4 {
                let mut held = [0u8; 8];
                laid.load(&mut held[..3], 100).expect("within");
                laid.load(&mut held[3..], 200).expect("within");
                first_block.push((crash.reached.clone(), held));
            }
            if crash.cut == 4 && crash.reached == [true, true] {
                last = Some((laid.memory().expect("within"), laid.blocks()));
            }
        })
        .expect("enumerated");
        let (memory, blocks) = last.expect("the state with everything");
        assert_eq!(memory, *disk.disk());
        assert_eq!(blocks.keys().copied().collect::<Vec<_>>(), [0, 4_096]);
        // Block 0 holds the settled write in every state, and the later
        // one only where it is reached.
        first_block.sort();
        assert_eq!(
            first_block,
            [
                (vec![false, false], *b"new\0\0\0\0\0"),
                (vec![false, true], *b"newagain"),
                (vec![true, false], *b"new\0\0\0\0\0"),
                (vec![true, true], *b"newagain"),
            ]
        );
        // A write past the disk is refused, and so recorded nowhere.
        assert!(disk.store(b"x", 8_192).is_err());
        assert_eq!(disk.steps().len(), 4);
        // A step that names a block past the base cannot be laid.
        let past = [Step::Stored {
            at: 9_000,
            bytes: vec![1],
        }];
        assert!(crashes(&base, &past, 512, every(12, false), |_, _| {}).is_err());
        assert!(matches!(steps[1], Step::Settled));
        assert_eq!(super::stored(Some(&steps[1]), 512), (512, &[][..]));
        assert_eq!(super::stored(None, 0), (0, &[][..]));
    }
}
