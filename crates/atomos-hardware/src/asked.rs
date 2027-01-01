// SPDX-License-Identifier: Apache-2.0

//! What a configuration asks of a machine's hardware before the UKI its
//! image is installed with is known, and the one rule that closes it over
//! that UKI (decision 0099, measurement 0240, roadmap M8.29).
//!
//! The build derives the requirements its record carries from the
//! configuration and the UKI it made; atomos Setup, on the machine itself,
//! knows no configuration and holds the machine to the image it started,
//! whose UKI it reads. Both close the same record by the same rule
//! ([`Asked::needs`]), so neither repeats the arithmetic:
//!
//! - the boot image's copies at the boot's peak ([`BOOT_COPIES`]), at both
//!   levels;
//! - what the parts hold while the machine runs, the UKI's copies among it
//!   -- the boot image's and each part's that holds the UKI whole;
//! - of the phases a part peaks in alone, the one that needs the most, its
//!   copies of the UKI among it, beside what runs -- never two phases
//!   added;
//! - the whole memory that leaves all that once every share a part keeps
//!   of the whole is kept ([`whole`]), and where that whole reaches above
//!   where the firmware's devices begin, what the rest of the machine holds
//!   besides ([`Above`]);
//! - raised to the floor the machine is held to, which is raised to and
//!   never added to (Q-513), and each level's memory asked for in quarters
//!   of a gibibyte.
//!
//! The figures it carries are measured by the configuration's contributors
//! (`atomos_config::requirements`) and reach it only as figures. Carried
//! as lines, in the one way each is written, which [`read`] reads and
//! nothing else:
//!
//! ```text
//! hardware-minimum boot 0 memory 832569344 cores 1 disks 20000000000 nvme 0 ports 1 capabilities x86-64-v3,aes,tpm-2.0,uefi,secure-boot
//! hardware-recommended boot 0 memory 832569344 cores 1 disks 20000000000 nvme 0 ports 1 capabilities x86-64-v3,aes,tpm-2.0,uefi,secure-boot
//! hardware-copies 3
//! hardware-phase 17825792 1
//! hardware-kept 39 0
//! hardware-above 2147483648 148897792
//! ```
//!
//! the two levels as a manifest writes them, the boot image's share aside;
//! `hardware-copies`, the UKI's copies held while the machine runs; a
//! `hardware-phase` line for each phase, what it holds and its copies of the
//! UKI; a `hardware-kept` line for each share a part keeps of the whole, its
//! parts and its least; and `hardware-above`, the memory above which the
//! rest of the machine holds more, and how much more.

use std::fmt::Write as _;
use std::num::NonZeroU64;

use crate::requirements::{Bound, Level, Requirements, level, number};

/// The boot image's copies at the boot's peak: the firmware's, the stub's
/// copy of its initrd, and the archive the kernel unpacks.
pub const BOOT_COPIES: u32 = 3;

/// The step memory is asked for in: a quarter of a gibibyte, which a
/// virtual machine's memory is given in.
pub const MEMORY_STEP: u64 = 256 << 20;

/// The longest a record is read to: a few hundred bytes, and a machine
/// with a hundred disks and every phase and share well inside it.
pub const LARGEST: usize = 16 << 10;

/// A share of a machine's whole memory a part keeps whatever else runs: the
/// floor below which OpenZFS's ARC gives nothing back, `arc_c_min`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kept {
    /// The whole is divided in so many parts, and the part keeps one.
    pub parts: NonZeroU64,
    /// What it keeps at the least, in bytes, however small the whole.
    pub least: u64,
}

impl Kept {
    /// What it keeps of a machine whose whole memory is `whole` bytes.
    #[must_use]
    pub fn of(self, whole: u64) -> u64 {
        self.least.max(whole.div_ceil(self.parts.get()))
    }
}

/// The whole memory, in bytes, that leaves `rest` bytes once every share
/// of `kept` is kept of it -- each share taken of the whole, the others'
/// among it: the least such whole where one share is kept, one that leaves
/// enough where more are, and the most there is where none does.
#[must_use]
pub fn whole(kept: &[Kept], rest: u64) -> u64 {
    let leaves = |whole: u64| {
        kept.iter()
            .try_fold(rest, |needed, share| needed.checked_add(share.of(whole)))
            .is_some_and(|needed| needed <= whole)
    };
    // A share grows by a byte at most for each byte of the whole, so what
    // one leaves never shrinks: the least whole is searched for in halves.
    let (mut low, mut high) = (rest, u64::MAX);
    if !leaves(high) {
        return high;
    }
    while low < high {
        let middle = low + (high - low) / 2;
        if leaves(middle) {
            high = middle;
        } else {
            low = middle + 1;
        }
    }
    low
}

/// What the rest of a machine holds besides where its memory reaches
/// above where the firmware's devices begin: the memory it has all of
/// below them, and what it holds more above it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Above {
    /// The most memory a machine has all of below 4 GiB.
    pub from: u64,
    /// What the rest of a machine with memory above that holds besides.
    pub adds: u64,
}

impl Above {
    /// The whole memory that leaves `rest` bytes once every share of
    /// `kept` is kept of it ([`whole`]), and where that whole has more than
    /// [`Above::from`], what [`Above::adds`] holds besides: the least whole
    /// of the two cases that holds itself.
    #[must_use]
    pub fn held_whole(self, kept: &[Kept], rest: u64) -> u64 {
        let below = whole(kept, rest);
        if below <= self.from {
            below
        } else {
            whole(kept, rest.saturating_add(self.adds))
        }
    }
}

/// What a phase of a machine's life a part peaks in alone needs: what it
/// holds, and the copies of the UKI it holds whole beside that.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InPhase {
    /// What it holds beside the UKI's copies, in bytes.
    pub memory: u64,
    /// The UKI's copies it holds whole.
    pub copies: u32,
}

/// What a configuration asks of a machine's hardware, the UKI it is
/// installed with aside: what [`Asked::needs`] closes over that UKI.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Asked {
    /// The minimum: what the parts hold while the machine runs, the UKI's
    /// copies aside, and the rest of each dimension.
    pub minimum: Level,
    /// The recommended level, each part's at least its minimum, the UKI's
    /// copies aside.
    pub recommended: Level,
    /// The UKI's copies held while the machine runs, the boot image's
    /// among them.
    pub copies: u32,
    /// Each phase a part peaks in alone.
    pub phases: Vec<InPhase>,
    /// Each share a part keeps of the whole.
    pub kept: Vec<Kept>,
    /// What the rest of the machine holds above where the firmware's
    /// devices begin.
    pub above: Above,
}

impl Asked {
    /// What an image of this needs once its UKI is `uki` bytes, held to
    /// `floor`: the one rule the build records the requirements by and
    /// atomos Setup holds the machine to (see the module).
    #[must_use]
    pub fn needs(&self, floor: &Level, uki: u64) -> Requirements {
        let mut minimum = Level {
            boot: self.minimum.boot.saturating_add(copies(uki, BOOT_COPIES)),
            memory: self.memory(uki),
            ..self.minimum.clone()
        };
        let mut recommended = self.recommended.joined(&Level {
            boot: copies(uki, BOOT_COPIES),
            memory: copies(uki, self.copies),
            ..Level::default()
        });
        minimum = minimum.at_least(floor);
        for level in [&mut minimum, &mut recommended] {
            level.memory = level
                .memory
                .div_ceil(MEMORY_STEP)
                .saturating_mul(MEMORY_STEP);
        }
        Requirements::new(&minimum, &recommended)
    }

    /// The memory its minimum needs once its UKI is `uki` bytes, before
    /// the floor and the quarters of a gibibyte: what runs, the UKI's
    /// copies among it, and the largest phase beside it, held whole -- what
    /// every part keeps of the whole, and what the rest holds above 4 GiB
    /// ([`Above::held_whole`]).
    #[must_use]
    pub fn memory(&self, uki: u64) -> u64 {
        let phase = self
            .phases
            .iter()
            .map(|phase| phase.memory.saturating_add(copies(uki, phase.copies)))
            .max()
            .unwrap_or_default();
        let running = self.minimum.memory.saturating_add(copies(uki, self.copies));
        self.above
            .held_whole(&self.kept, running.saturating_add(phase))
    }

    /// Its lines, as an image carries them (see the module).
    #[must_use]
    pub fn lines(&self) -> String {
        // Writing into a string does not fail.
        let mut text = String::new();
        for (bound, level) in [
            (Bound::Minimum, &self.minimum),
            (Bound::Recommended, &self.recommended),
        ] {
            let _ = writeln!(text, "{} {}", bound.key(), level.words());
        }
        let _ = writeln!(text, "{COPIES} {}", self.copies);
        for phase in &self.phases {
            let _ = writeln!(text, "{PHASE} {} {}", phase.memory, phase.copies);
        }
        for kept in &self.kept {
            let _ = writeln!(text, "{KEPT} {} {}", kept.parts, kept.least);
        }
        let _ = writeln!(text, "{ABOVE} {} {}", self.above.from, self.above.adds);
        text
    }
}

/// `count` copies of a UKI of `uki` bytes.
fn copies(uki: u64, count: u32) -> u64 {
    uki.saturating_mul(u64::from(count))
}

/// The key of the line of the UKI's copies held while the machine runs.
const COPIES: &str = "hardware-copies";
/// The key of a phase's line.
const PHASE: &str = "hardware-phase";
/// The key of a kept share's line.
const KEPT: &str = "hardware-kept";
/// The key of the line of what the rest holds above 4 GiB.
const ABOVE: &str = "hardware-above";

atomos_error::error! {
    /// Why a record was refused.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// It is longer than any a configuration asks.
        #[error("the record is longer than {LARGEST} bytes, which no configuration asks")]
        Longer,
        /// A line is not as it is written.
        #[error("line {line} is not {expected}, each in its one way of being written")]
        Line {
            /// The line, from one.
            line: usize,
            /// What it should be.
            expected: &'static str,
        },
        /// The recommended level asks less than the minimum somewhere.
        #[error("the recommended level asks less than the minimum")]
        BelowMinimum,
    }
}

/// The record `text`, its lines each ended by a line feed (see the module).
///
/// # Errors
///
/// [`Error`] for anything that is not each line in its one way of being
/// written, in order -- or a recommended level below the minimum.
pub fn read(text: &str) -> Result<Asked, Error> {
    if text.len() > LARGEST {
        return Err(Error::Longer);
    }
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let mut at = 0;
    let mut line = |key: &str, expected: &'static str| -> Result<&str, Error> {
        let refused = Error::Line {
            line: at + 1,
            expected,
        };
        let words = lines
            .get(at)
            .and_then(|whole| whole.strip_suffix('\n'))
            .and_then(|whole| whole.strip_prefix(key))
            .and_then(|rest| rest.strip_prefix(' '))
            .ok_or(refused)?;
        at += 1;
        Ok(words)
    };
    let minimum = level(line(
        Bound::Minimum.key().as_str(),
        "`hardware-minimum` and a level's words",
    )?)
    .ok_or(Error::Line {
        line: 1,
        expected: "`hardware-minimum` and a level's words",
    })?;
    let recommended = level(line(
        Bound::Recommended.key().as_str(),
        "`hardware-recommended` and a level's words",
    )?)
    .ok_or(Error::Line {
        line: 2,
        expected: "`hardware-recommended` and a level's words",
    })?;
    let copies = count(line(COPIES, "`hardware-copies <count>`")?).ok_or(Error::Line {
        line: 3,
        expected: "`hardware-copies <count>`",
    })?;
    let (phases, kept, above) = shares(&lines)?;
    if recommended.at_least(&minimum) != recommended {
        return Err(Error::BelowMinimum);
    }
    Ok(Asked {
        minimum,
        recommended,
        copies,
        phases,
        kept,
        above,
    })
}

/// The record's lines after its first three (`lines`, each with its line
/// feed): each phase, then each kept share, then what is asked above them,
/// the last line.
///
/// # Errors
///
/// [`Error::Line`] for a line that is none of them in its place.
fn shares(lines: &[&str]) -> Result<(Vec<InPhase>, Vec<Kept>, Above), Error> {
    let mut phases = Vec::new();
    let mut kept = Vec::new();
    let mut above = None;
    for (index, whole) in lines.iter().enumerate().skip(3) {
        let refused = |expected: &'static str| Error::Line {
            line: index + 1,
            expected,
        };
        let whole = whole
            .strip_suffix('\n')
            .ok_or(refused("a line ended by a line feed"))?;
        if above.is_some() {
            return Err(refused("nothing after `hardware-above`"));
        }
        if let Some(words) = whole
            .strip_prefix(PHASE)
            .and_then(|rest| rest.strip_prefix(' '))
        {
            if !kept.is_empty() {
                return Err(refused("each phase before the kept shares"));
            }
            let (memory, copies) = pair(words)
                .and_then(|(memory, copies)| Some((memory, u32::try_from(copies).ok()?)))
                .ok_or(refused("`hardware-phase <bytes> <count>`"))?;
            phases.push(InPhase { memory, copies });
        } else if let Some(words) = whole
            .strip_prefix(KEPT)
            .and_then(|rest| rest.strip_prefix(' '))
        {
            let (parts, least) = pair(words)
                .and_then(|(parts, least)| Some((NonZeroU64::new(parts)?, least)))
                .ok_or(refused("`hardware-kept <parts, from one> <bytes>`"))?;
            kept.push(Kept { parts, least });
        } else if let Some(words) = whole
            .strip_prefix(ABOVE)
            .and_then(|rest| rest.strip_prefix(' '))
        {
            let (from, adds) = pair(words).ok_or(refused("`hardware-above <bytes> <bytes>`"))?;
            above = Some(Above { from, adds });
        } else {
            return Err(refused(
                "`hardware-phase`, `hardware-kept` or `hardware-above` and their figures",
            ));
        }
    }
    let above = above.ok_or(Error::Line {
        line: lines.len() + 1,
        expected: "`hardware-above <bytes> <bytes>`, the record's last line",
    })?;
    Ok((phases, kept, above))
}

/// Two numbers, a space between them.
fn pair(words: &str) -> Option<(u64, u64)> {
    let (one, other) = words.split_once(' ')?;
    Some((number(one)?, number(other)?))
}

/// A count, a decimal number without a leading nought that fits 32 bits.
fn count(text: &str) -> Option<u32> {
    number(text).and_then(|count| u32::try_from(count).ok())
}

/// Every key a record's line begins with, in order: what a reader of a
/// file that carries a record beside other lines takes as its own.
#[must_use]
pub fn is_its_line(line: &str) -> bool {
    [
        Bound::Minimum.key().as_str(),
        Bound::Recommended.key().as_str(),
        COPIES,
        PHASE,
        KEPT,
        ABOVE,
    ]
    .iter()
    .any(|key| {
        line.strip_prefix(key)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
    })
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use super::{Above, Asked, Error, InPhase, Kept, LARGEST, read, whole};
    use crate::requirements::Level;

    const MIB: u64 = 1 << 20;
    const GIB: u64 = 1 << 30;

    /// A record of every kind of line.
    fn asked() -> Asked {
        Asked {
            minimum: Level {
                memory: 600 * MIB,
                cores: 1,
                disks: vec![20_000_000_000],
                ports: 1,
                ..Level::default()
            },
            recommended: Level {
                memory: 600 * MIB,
                cores: 2,
                disks: vec![20_000_000_000],
                ports: 1,
                ..Level::default()
            },
            copies: 3,
            phases: vec![
                InPhase {
                    memory: 12 * MIB,
                    copies: 1,
                },
                InPhase {
                    memory: 40 * MIB,
                    copies: 0,
                },
            ],
            kept: vec![Kept {
                parts: NonZeroU64::MIN.saturating_add(38),
                least: 0,
            }],
            above: Above {
                from: 2 * GIB,
                adds: 142 * MIB,
            },
        }
    }

    #[test]
    fn a_record_is_written_one_way_and_read_back() {
        // Technique: round trip, over a record of every line. Oracle: the
        // record itself, and the lines as the module's text writes them.
        let record = asked();
        let lines = record.lines();
        assert_eq!(
            lines,
            "hardware-minimum boot 0 memory 629145600 cores 1 disks 20000000000 nvme 0 ports 1 \
             capabilities none\nhardware-recommended boot 0 memory 629145600 cores 2 disks \
             20000000000 nvme 0 ports 1 capabilities none\nhardware-copies 3\nhardware-phase \
             12582912 1\nhardware-phase 41943040 0\nhardware-kept 39 0\nhardware-above \
             2147483648 148897792\n"
        );
        assert_eq!(read(&lines), Ok(record));
        assert!(lines.lines().all(super::is_its_line));
    }

    #[test]
    fn a_line_out_of_its_one_way_is_refused_naming_it() {
        // Technique: syntax, one fault a line. Oracle: the line named.
        let lines = asked().lines();
        let faults = [
            ("hardware-copies 3\n", "hardware-copies 03\n", 3),
            (
                "hardware-phase 12582912 1\n",
                "hardware-phase 12582912\n",
                4,
            ),
            ("hardware-kept 39 0\n", "hardware-kept 0 0\n", 6),
            ("hardware-kept 39 0\n", "hardware-shared 39 0\n", 6),
            (
                "hardware-above 2147483648 148897792\n",
                "hardware-above 2147483648 148897792 1\n",
                7,
            ),
        ];
        for (good, bad, line) in faults {
            let refused = read(&lines.replace(good, bad)).expect_err("refused");
            assert!(
                matches!(refused, Error::Line { line: at, .. } if at == line),
                "{bad:?}: {}",
                atomos_error::said(&refused)
            );
        }
        // The last line missing, and a line after it.
        let cut = lines.replace("hardware-above 2147483648 148897792\n", "");
        assert!(matches!(read(&cut), Err(Error::Line { line: 7, .. })));
        assert!(matches!(
            read(&format!("{lines}hardware-copies 3\n")),
            Err(Error::Line { line: 8, .. })
        ));
        // A kept share before a phase.
        let swapped = lines.replace(
            "hardware-phase 41943040 0\nhardware-kept 39 0\n",
            "hardware-kept 39 0\nhardware-phase 41943040 0\n",
        );
        assert!(matches!(read(&swapped), Err(Error::Line { line: 6, .. })));
        // The recommended below the minimum.
        let below = lines.replace(
            "hardware-recommended boot 0 memory 629145600 cores 2",
            "hardware-recommended boot 0 memory 629145600 cores 0",
        );
        assert_eq!(read(&below), Err(Error::BelowMinimum));
        // Longer than any configuration asks: refused before a line is read.
        assert_eq!(read(&"\n".repeat(LARGEST + 1)), Err(Error::Longer));
    }

    #[test]
    fn the_uki_s_copies_the_largest_phase_and_the_kept_shares_close_the_minimum() {
        // Technique: boundary-value, the UKI's size around the change of
        // the largest phase and around the 4 GiB the rest holds more
        // above. Oracle: the rule worked by hand.
        let record = asked();
        let closed = |uki: u64| record.needs(&Level::default(), uki);
        let by_hand = |uki: u64| {
            let running = 600 * MIB + 3 * uki;
            let phase = (12 * MIB + uki).max(40 * MIB);
            let rest = running + phase;
            let share = |whole: u64| whole.div_ceil(39);
            let mut whole = rest;
            while whole < rest + share(whole) {
                whole += 1;
            }
            if whole > 2 * GIB {
                let rest = rest + 142 * MIB;
                whole = rest;
                while whole < rest + share(whole) {
                    whole += 1;
                }
            }
            whole.div_ceil(256 * MIB) * (256 * MIB)
        };
        // The phase changes where the UKI reaches 28 MiB; the whole passes
        // 2 GiB with a UKI of about 300 MiB.
        for uki in [
            0,
            28 * MIB - 1,
            28 * MIB,
            28 * MIB + 1,
            290 * MIB,
            300 * MIB,
            310 * MIB,
        ] {
            let needs = closed(uki);
            assert_eq!(needs.minimum.memory, by_hand(uki), "{uki}");
            assert_eq!(needs.minimum.boot, 3 * uki);
            assert_eq!(needs.recommended.boot, 3 * uki);
            assert_eq!(
                needs.recommended.memory,
                (600 * MIB + 3 * uki)
                    .div_ceil(256 * MIB)
                    .max(needs.minimum.memory.div_ceil(256 * MIB))
                    * (256 * MIB)
            );
        }
        // A floor above is raised to, never added to.
        let floor = Level {
            memory: 16 * GIB,
            ..Level::default()
        };
        assert_eq!(record.needs(&floor, 40 * MIB).minimum.memory, 16 * GIB);
    }

    #[test]
    fn the_whole_that_leaves_the_rest_is_the_least_that_does() {
        let arc = [Kept {
            parts: NonZeroU64::MIN.saturating_add(31),
            least: 32 * MIB,
        }];
        assert_eq!(whole(&arc, 992 * MIB), GIB);
        assert_eq!(whole(&arc, 0), 32 * MIB);
        assert_eq!(whole(&[], 5 * MIB), 5 * MIB);
        let all = Kept {
            parts: NonZeroU64::MIN,
            least: 0,
        };
        assert_eq!(whole(&[all], 1), u64::MAX);
    }
}
