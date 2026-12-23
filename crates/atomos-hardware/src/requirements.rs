// SPDX-License-Identifier: Apache-2.0

//! What an image needs of the machine it runs on, at two levels (the
//! owner's decision of 2026-12-16, extending Q-289, Q-318 and Q-343): the
//! **minimum**, below which the image is refused -- by the installer
//! before it writes, by the machine before it stages an update, by
//! `atomos doctor` -- and the **recommended**, below which it is a warning
//! the configuration must acknowledge.
//!
//! Derived, never written by hand: each part of a machine's configuration
//! contributes a [`Level`] at each level (`atomos_config::requirements`),
//! and [`Level::joined`] adds them up -- memory added, processors the most
//! any part needs, capabilities together, disks listed, the `NVMe` disk the
//! largest any part needs, ports added. What the configuration asks so is
//! known before the image is: the boot image's share, which follows from
//! the UKI's size, is added last, and the floor the machine is held to
//! raised to after it, by [`with_the_boot_image`] -- the one rule the
//! build records and signs the requirements by, and the installer, on the
//! machine itself, holds the image it started to (roadmap M8.29).
//!
//! Signed in the image's manifest (decisions 0067 and 0078) as two lines,
//! the one way each is written, which [`read`] reads and nothing else:
//!
//! ```text
//! hardware-minimum boot 402653184 memory 17179869184 cores 1 disks 20000000000 nvme 256000000000 ports 1 capabilities x86-64-v3,aes,tpm-2.0,uefi,secure-boot
//! hardware-recommended boot 402653184 memory 17179869184 cores 2 disks 20000000000 nvme 256000000000 ports 1 capabilities x86-64-v3,aes,tpm-2.0,uefi,secure-boot
//! ```

use std::collections::BTreeSet;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::capability::Capability;

/// A mebibyte, which memory is said in.
pub const MEBIBYTE: u64 = 1 << 20;

/// What a machine runs in beyond the boot image's copies (Q-289): a
/// gibibyte. Measured for the configurations `atomos test` boots: each
/// machine of its acceptance runs boots in exactly this and its boot image,
/// and holds every claim of every built module there. A configuration with
/// more of a module -- twenty networks, each served -- is measured by that
/// module's contributor (`atomos_config::requirements::CONTRIBUTORS`).
pub const TO_RUN_IN: u64 = 1 << 30;

/// The step memory is asked for in: a quarter of a gibibyte, which a
/// virtual machine's memory is given in.
const MEMORY_STEP: u64 = 256 << 20;

/// The memory a machine whose UKI is `uki` bytes boots and runs in: the
/// boot image three times at the boot's peak -- the firmware's copy, the
/// stub's copy of its initrd, the archive the kernel unpacks -- and
/// [`TO_RUN_IN`], in quarters of a gibibyte. What a test of an image boots
/// it in, in bytes.
#[must_use]
pub fn memory(uki: u64) -> u64 {
    uki.saturating_mul(3)
        .saturating_add(TO_RUN_IN)
        .div_ceil(MEMORY_STEP)
        .saturating_mul(MEMORY_STEP)
}

/// What an image needs whose configuration asks `asked` -- every part's
/// need but the boot image's -- once its UKI is `uki` bytes: the boot
/// image's three copies at the boot's peak and the memory it boots and
/// runs in ([`memory`]) added at both levels, as every other part's need
/// is, its recommended level its minimum; the minimum raised to the
/// `floor` the machine is held to, which is raised to and never added to,
/// the boot image's share among it (Q-513); and each level's memory asked
/// for in quarters of a gibibyte.
#[must_use]
pub fn with_the_boot_image(asked: &Requirements, floor: &Level, uki: u64) -> Requirements {
    let boot = Level {
        boot: uki.saturating_mul(3),
        memory: memory(uki),
        ..Level::default()
    };
    let (mut minimum, mut recommended) = (
        asked.minimum.joined(&boot).at_least(floor),
        asked.recommended.joined(&boot),
    );
    for level in [&mut minimum, &mut recommended] {
        level.memory = level
            .memory
            .div_ceil(MEMORY_STEP)
            .saturating_mul(MEMORY_STEP);
    }
    Requirements::new(&minimum, &recommended)
}

/// The longest the two lines are read to: a few hundred bytes, and a
/// machine with a hundred disks well inside it.
pub const LARGEST: usize = 8 << 10;

/// What an image needs at one level, or what one part of a machine
/// contributes to it.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Level {
    /// The memory the boot holds at its peak, in bytes: the boot image's
    /// copies before the system runs.
    pub boot: u64,
    /// The memory it boots and runs in, in bytes, the boot's among it: what
    /// the firmware hands the operating system, as a virtual machine's
    /// memory is given and a machine's installed memory is.
    pub memory: u64,
    /// The logical processors the scheduler runs on.
    pub cores: u32,
    /// What the processor and the platform must be able to do.
    pub capabilities: BTreeSet<Capability>,
    /// The disks, each by the least it holds in bytes, the largest first:
    /// how many and how large.
    pub disks: Vec<u64>,
    /// The least the largest `NVMe` disk of the machine's own holds, in
    /// bytes; 0 where it asks for none. A property of one disk, which may
    /// be one of [`Level::disks`], never a disk more.
    pub nvme: u64,
    /// The network ports: wired sockets of the machine's own.
    pub ports: u32,
}

impl Level {
    /// This and `other` together: memory added, the more processors,
    /// capabilities and disks together, the larger `NVMe` disk, ports added.
    #[must_use]
    pub fn joined(&self, other: &Self) -> Self {
        let mut disks = [self.disks.as_slice(), other.disks.as_slice()].concat();
        disks.sort_unstable_by(|one, another| another.cmp(one));
        Self {
            boot: self.boot.saturating_add(other.boot),
            memory: self.memory.saturating_add(other.memory),
            cores: self.cores.max(other.cores),
            capabilities: self
                .capabilities
                .union(&other.capabilities)
                .copied()
                .collect(),
            disks,
            nvme: self.nvme.max(other.nvme),
            ports: self.ports.saturating_add(other.ports),
        }
    }

    /// This raised, in each dimension, to `floor` where it falls below it:
    /// the disks position by position, the largest first.
    #[must_use]
    pub fn at_least(&self, floor: &Self) -> Self {
        let count = self.disks.len().max(floor.disks.len());
        let disk = |disks: &[u64], at: usize| disks.get(at).copied().unwrap_or(0);
        Self {
            boot: self.boot.max(floor.boot),
            memory: self.memory.max(floor.memory).max(self.boot.max(floor.boot)),
            cores: self.cores.max(floor.cores),
            capabilities: self
                .capabilities
                .union(&floor.capabilities)
                .copied()
                .collect(),
            disks: (0..count)
                .map(|at| disk(&self.disks, at).max(disk(&floor.disks, at)))
                .collect(),
            nvme: self.nvme.max(floor.nvme),
            ports: self.ports.max(floor.ports),
        }
    }

    /// Its line as the floor a machine is held to, the one way it is
    /// written: [`FLOOR`] and its words, as a level's line has them.
    #[must_use]
    pub fn floor_line(&self) -> String {
        format!("{FLOOR} {}\n", self.words())
    }

    /// Its line's words after the level's name, the one way they are
    /// written.
    fn words(&self) -> String {
        let listed = |words: Vec<String>| {
            if words.is_empty() {
                NONE.to_owned()
            } else {
                words.join(",")
            }
        };
        format!(
            "boot {} memory {} cores {} disks {} nvme {} ports {} capabilities {}",
            self.boot,
            self.memory,
            self.cores,
            listed(self.disks.iter().map(u64::to_string).collect()),
            self.nvme,
            self.ports,
            listed(
                self.capabilities
                    .iter()
                    .map(|capability| capability.word().to_owned())
                    .collect()
            ),
        )
    }
}

/// What an empty list is written as.
const NONE: &str = "none";

/// The key the line of the floor a machine is held to begins with
/// ([`with_the_boot_image`]): `hardware-` before its name, as each level's.
pub const FLOOR: &str = "hardware-floor";

/// What an image needs: the minimum, which refuses, and the recommended,
/// which warns.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Requirements {
    /// Below it the image is refused.
    pub minimum: Level,
    /// Below it the image warns, until the configuration acknowledges it;
    /// never below the minimum.
    pub recommended: Level,
}

impl Requirements {
    /// The requirements of `minimum` and `recommended`, the recommended
    /// raised to the minimum wherever it falls below it, and each level's
    /// memory to its boot's.
    #[must_use]
    pub fn new(minimum: &Level, recommended: &Level) -> Self {
        let minimum = minimum.at_least(&Level::default());
        Self {
            recommended: recommended.at_least(&minimum),
            minimum,
        }
    }

    /// Its two lines, as a manifest carries them.
    #[must_use]
    pub fn lines(&self) -> String {
        let mut text = String::new();
        for (bound, level) in self.levels() {
            let _ = writeln!(text, "{} {}", bound.key(), level.words());
        }
        text
    }

    /// Each level, the minimum first.
    #[must_use]
    pub fn levels(&self) -> [(Bound, &Level); 2] {
        [
            (Bound::Minimum, &self.minimum),
            (Bound::Recommended, &self.recommended),
        ]
    }

    /// Its rows as a summary shows them, a dimension a row: the minimum,
    /// and the recommended where it asks more.
    #[must_use]
    pub fn rows(&self) -> Vec<[String; 2]> {
        let (minimum, recommended) = (&self.minimum, &self.recommended);
        let more = |said: String, asks_more: bool| {
            if asks_more {
                format!("; {said} recommended")
            } else {
                String::new()
            }
        };
        let gained: Vec<Capability> = recommended
            .capabilities
            .difference(&minimum.capabilities)
            .copied()
            .collect();
        vec![
            [
                "Memory".to_owned(),
                format!(
                    "{} to boot and run, {} of it the boot's at its peak{}",
                    mebibytes(minimum.memory),
                    mebibytes(minimum.boot),
                    more(
                        mebibytes(recommended.memory),
                        recommended.memory > minimum.memory
                    )
                ),
            ],
            [
                "Processors".to_owned(),
                format!(
                    "{}{}",
                    minimum.cores,
                    more(
                        recommended.cores.to_string(),
                        recommended.cores > minimum.cores
                    )
                ),
            ],
            [
                "Capabilities".to_owned(),
                format!(
                    "{}{}",
                    listed(&minimum.capabilities.iter().copied().collect::<Vec<_>>()),
                    more(listed(&gained), !gained.is_empty())
                ),
            ],
            [
                "Disks".to_owned(),
                format!(
                    "{}{}",
                    disks(minimum),
                    more(
                        disks(recommended),
                        recommended.disks != minimum.disks || recommended.nvme > minimum.nvme
                    )
                ),
            ],
            [
                "Network ports".to_owned(),
                format!(
                    "{}{}",
                    minimum.ports,
                    more(
                        recommended.ports.to_string(),
                        recommended.ports > minimum.ports
                    )
                ),
            ],
        ]
    }
}

/// `bytes` in mebibytes, rounded up: `1280 MiB`.
#[must_use]
pub fn mebibytes(bytes: u64) -> String {
    format!("{} MiB", bytes.div_ceil(MEBIBYTE))
}

/// `bytes` in gigabytes, as disks are sold, to a tenth, rounded up:
/// `20.0 GB`.
#[must_use]
pub fn gigabytes(bytes: u64) -> String {
    let tenths = bytes.div_ceil(100_000_000);
    format!("{}.{} GB", tenths / 10, tenths % 10)
}

/// `bytes` in mebibytes, rounded down: what a machine has, never said
/// past it.
#[must_use]
pub fn mebibytes_down(bytes: u64) -> String {
    format!("{} MiB", bytes / MEBIBYTE)
}

/// `bytes` in gigabytes to a tenth, rounded down: what a machine has,
/// never said past it.
#[must_use]
pub fn gigabytes_down(bytes: u64) -> String {
    let tenths = bytes / 100_000_000;
    format!("{}.{} GB", tenths / 10, tenths % 10)
}

/// Capabilities as a person reads a list of them.
fn listed(capabilities: &[Capability]) -> String {
    match capabilities {
        [] => "none".to_owned(),
        [one] => one.to_string(),
        [first @ .., last] => format!(
            "{} and {last}",
            first
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// A level's disks as a person reads them: how many, the least each
/// holds, and the least the one on `NVMe` holds where it asks for one.
fn disks(level: &Level) -> String {
    let sizes: Vec<String> = level.disks.iter().map(|bytes| gigabytes(*bytes)).collect();
    let listed = match sizes.as_slice() {
        [] => None,
        [one] => Some(format!("1 of at least {one}")),
        [first, rest @ ..] if rest.iter().all(|size| size == first) => {
            Some(format!("{} of at least {first} each", sizes.len()))
        }
        [first @ .., last] => Some(format!(
            "{} of at least {} and {last}",
            sizes.len(),
            first.join(", ")
        )),
    };
    let nvme = gigabytes(level.nvme);
    match (listed, level.nvme > 0) {
        (None, false) => "none".to_owned(),
        (None, true) => format!("1 on NVMe of at least {nvme}"),
        (Some(listed), false) => listed,
        (Some(listed), true) => format!("{listed}, one of them on NVMe of at least {nvme}"),
    }
}

/// One of the two levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Bound {
    /// Below it, refused.
    Minimum,
    /// Below it, a warning to acknowledge.
    Recommended,
}

/// As its word, in JSON as in a manifest's line.
impl Serialize for Bound {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.word())
    }
}

impl Bound {
    /// Both, the minimum first: the order of their lines.
    pub const ALL: [Self; 2] = [Self::Minimum, Self::Recommended];

    /// Its name, as a person and the JSON of `atomos doctor` read it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Minimum => "minimum",
            Self::Recommended => "recommended",
        }
    }

    /// The key its line begins with: `hardware-` before its name, so that
    /// no line of a manifest is taken for another of its -- `requires`, the
    /// version a machine must run first (decision 0098), among them.
    #[must_use]
    pub fn key(self) -> String {
        format!("hardware-{}", self.word())
    }
}

/// Why two lines are no requirements.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A line that is not the one expected there.
    #[error("line {line} of the requirements is not {expected}")]
    Line {
        /// Its number among the two, from one.
        line: usize,
        /// What was expected there.
        expected: String,
    },
    /// More than the two lines, or a line past its end.
    #[error("the requirements are two lines, and these go on past them")]
    Longer,
    /// The recommended below the minimum somewhere.
    #[error("the recommended requirements ask less than the minimum somewhere")]
    BelowMinimum,
}

/// The requirements `text` holds: its two lines and nothing else.
///
/// # Errors
///
/// [`Error`] for anything that is not each line in its one way of being
/// written, in order -- or a recommended level below the minimum.
pub fn read(text: &str) -> Result<Requirements, Error> {
    if text.len() > LARGEST {
        return Err(Error::Longer);
    }
    let mut lines = text.split_inclusive('\n');
    let mut level = |line: usize, bound: Bound| {
        let refused = || Error::Line {
            line,
            expected: format!(
                "the {} requirements, `{} boot <bytes> memory <bytes> cores <count> disks \
                 <bytes,...> nvme <bytes> ports <count> capabilities <word,...>`",
                bound.word(),
                bound.key()
            ),
        };
        lines
            .next()
            .and_then(|whole| whole.strip_suffix('\n'))
            .and_then(|whole| whole.strip_prefix(bound.key().as_str()))
            .and_then(|rest| rest.strip_prefix(' '))
            .and_then(level)
            .ok_or_else(refused)
    };
    let minimum = level(1, Bound::Minimum)?;
    let recommended = level(2, Bound::Recommended)?;
    if lines.next().is_some() {
        return Err(Error::Longer);
    }
    if recommended.at_least(&minimum) != recommended {
        return Err(Error::BelowMinimum);
    }
    Ok(Requirements {
        minimum,
        recommended,
    })
}

/// The floor a machine is held to that `line` holds, its line feed aside:
/// [`FLOOR`] and a level's words, each in its one way of being written, as
/// [`Level::floor_line`] writes them; none for anything else.
#[must_use]
pub fn floor(line: &str) -> Option<Level> {
    line.strip_prefix(FLOOR)
        .and_then(|rest| rest.strip_prefix(' '))
        .and_then(level)
}

/// A level's words, each key in its place with its value in its one way of
/// being written; none for anything else.
fn level(words: &str) -> Option<Level> {
    let mut words = words.split(' ');
    let mut value = |key: &str| {
        (words.next()? == key).then_some(())?;
        words.next()
    };
    let boot = number(value("boot")?)?;
    let memory = number(value("memory")?)?;
    let cores = u32::try_from(number(value("cores")?)?).ok()?;
    let disks = list(value("disks")?, |disk| {
        number(disk).filter(|bytes| *bytes > 0)
    })?;
    let nvme = number(value("nvme")?)?;
    let ports = u32::try_from(number(value("ports")?)?).ok()?;
    let capabilities = list(value("capabilities")?, |word| word.parse().ok())?;
    let in_order = disks.windows(2).all(|pair| pair[0] >= pair[1])
        && capabilities.windows(2).all(|pair| pair[0] < pair[1])
        && boot <= memory;
    (words.next().is_none() && in_order).then(|| Level {
        boot,
        memory,
        cores,
        capabilities: capabilities.into_iter().collect(),
        disks,
        nvme,
        ports,
    })
}

/// The items of a list, a comma between, each as `item` reads it: none
/// for an empty list, which is written [`NONE`].
fn list<T>(text: &str, item: impl Fn(&str) -> Option<T>) -> Option<Vec<T>> {
    if text == NONE {
        return Some(Vec::new());
    }
    text.split(',').map(item).collect()
}

/// A decimal number written without a leading nought.
fn number(text: &str) -> Option<u64> {
    let canonical = !text.is_empty()
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    canonical.then(|| text.parse().ok()).flatten()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::*;

    use super::{Bound, Error, LARGEST, Level, Requirements, gigabytes, mebibytes, read};
    use crate::capability::Capability;

    const GIB: u64 = 1 << 30;

    fn router() -> Requirements {
        let minimum = Level {
            boot: 384 << 20,
            memory: 1280 << 20,
            cores: 1,
            capabilities: [
                Capability::MicroarchitectureLevel,
                Capability::Aes,
                Capability::Tpm2,
                Capability::Uefi,
                Capability::SecureBoot,
            ]
            .into(),
            disks: vec![20_000_000_000],
            nvme: 0,
            ports: 2,
        };
        let recommended = Level {
            memory: 2 * GIB,
            cores: 2,
            capabilities: [Capability::Virtualisation].into(),
            ..Level::default()
        };
        Requirements::new(&minimum, &recommended)
    }

    #[test]
    fn requirements_are_written_as_two_lines_and_read_back() {
        let requirements = router();
        let lines = requirements.lines();
        assert_eq!(
            lines,
            "hardware-minimum boot 402653184 memory 1342177280 cores 1 disks 20000000000 nvme 0 \
             ports 2 capabilities x86-64-v3,aes,tpm-2.0,uefi,secure-boot\nhardware-recommended \
             boot 402653184 memory 2147483648 cores 2 disks 20000000000 nvme 0 ports 2 \
             capabilities x86-64-v3,aes,virtualisation,tpm-2.0,uefi,secure-boot\n"
        );
        assert_eq!(read(&lines), Ok(requirements));
        let none = Requirements::default();
        assert_eq!(
            none.lines(),
            "hardware-minimum boot 0 memory 0 cores 0 disks none nvme 0 ports 0 capabilities \
             none\nhardware-recommended boot 0 memory 0 cores 0 disks none nvme 0 ports 0 \
             capabilities none\n"
        );
        assert_eq!(read(&none.lines()), Ok(none));
    }

    #[test]
    fn the_recommended_is_never_below_the_minimum() {
        let minimum = Level {
            boot: 100,
            memory: 50,
            cores: 4,
            disks: vec![30, 20],
            ..Level::default()
        };
        let recommended = Level {
            memory: 400,
            disks: vec![25],
            ..Level::default()
        };
        let made = Requirements::new(&minimum, &recommended);
        // The memory is the boot's at least.
        assert_eq!(made.minimum.memory, 100);
        assert_eq!(made.recommended.memory, 400);
        assert_eq!(made.recommended.cores, 4);
        assert_eq!(made.recommended.disks, [30, 20]);
        assert_eq!(made.recommended.boot, 100);
    }

    #[test]
    fn parts_join_by_adding_memory_and_ports_and_keeping_the_most_processors() {
        let one = Level {
            boot: 1,
            memory: 10,
            cores: 2,
            capabilities: [Capability::Aes].into(),
            disks: vec![5],
            nvme: 0,
            ports: 1,
        };
        let other = Level {
            boot: 2,
            memory: 20,
            cores: 1,
            capabilities: [Capability::Tpm2].into(),
            disks: vec![9, 3],
            nvme: 0,
            ports: 2,
        };
        assert_eq!(
            one.joined(&other),
            Level {
                boot: 3,
                memory: 30,
                cores: 2,
                capabilities: [Capability::Aes, Capability::Tpm2].into(),
                disks: vec![9, 5, 3],
                nvme: 0,
                ports: 3,
            }
        );
    }

    #[test]
    fn a_line_out_of_its_one_way_is_refused_naming_it() {
        let lines = router().lines();
        let (first, second) = lines.split_once('\n').expect("two lines");
        let second = second.strip_suffix('\n').expect("ended");
        let refused = |text: &str| read(text).expect_err(text);
        let line = |number: usize| move |error: &Error| matches!(error, Error::Line { line, .. } if *line == number);
        for wrong in [
            String::new(),
            first.replace("boot 4", "boot 04"),
            first.replace("cores 1", "cores 4294967296"),
            first.replace("ports 2", "ports x"),
            first.replace("disks 20000000000", "disks 0"),
            first.replace("disks 20000000000", "disks 1,2"),
            first.replace("disks 20000000000", "disks "),
            first.replace("aes,tpm", "tpm-2.0,aes,tpm"),
            first.replace("aes", "avx512"),
            first.replace("memory 1342177280", "memory 1"),
            format!("{first} more"),
            first.replace("hardware-minimum", "hardware-recommended"),
            first.replace("hardware-minimum", "minimum"),
            first.replace("cores", "processors"),
        ] {
            assert!(
                line(1)(&refused(&format!("{wrong}\n{second}\n"))),
                "{wrong}"
            );
        }
        assert!(line(2)(&refused(&format!("{first}\n"))));
        assert!(line(2)(&refused(&format!("{first}\n{second}"))));
        assert_eq!(refused(&format!("{first}\n{second}\n\n")), Error::Longer);
        assert_eq!(refused(&"x".repeat(LARGEST + 1)), Error::Longer);
        let below = format!("{first}\n{}\n", second.replace("cores 2", "cores 0"));
        assert_eq!(refused(&below), Error::BelowMinimum);
        assert!(refused("").to_string().starts_with(
            "line 1 of the requirements is not the minimum requirements, `hardware-minimum boot"
        ));
        assert_eq!(
            Error::Longer.to_string(),
            "the requirements are two lines, and these go on past them"
        );
        assert_eq!(
            Error::BelowMinimum.to_string(),
            "the recommended requirements ask less than the minimum somewhere"
        );
    }

    #[test]
    fn a_summary_shows_each_dimension_and_what_is_recommended_beyond_it() {
        let rows = router().rows();
        let said: Vec<String> = rows
            .iter()
            .map(|[key, value]| format!("{key}: {value}"))
            .collect();
        assert_eq!(
            said,
            [
                "Memory: 1280 MiB to boot and run, 384 MiB of it the boot's at its peak; 2048 \
                 MiB recommended",
                "Processors: 1; 2 recommended",
                "Capabilities: x86-64-v3, AES-NI, TPM 2.0, UEFI and Secure Boot; VT-x or AMD-V \
                 enabled recommended",
                "Disks: 1 of at least 20.0 GB",
                "Network ports: 2",
            ]
        );
        let none = Requirements::default().rows();
        assert_eq!(none[2][1], "none");
        assert_eq!(none[3][1], "none");
        let more = Requirements::new(
            &Level {
                capabilities: [Capability::Aes].into(),
                disks: vec![21_000_000_001, 20_000_000_000],
                ports: 1,
                ..Level::default()
            },
            &Level {
                disks: vec![40_000_000_000, 40_000_000_000],
                ports: 3,
                ..Level::default()
            },
        );
        let rows = more.rows();
        assert_eq!(rows[2][1], "AES-NI");
        assert_eq!(
            rows[3][1],
            "2 of at least 21.1 GB and 20.0 GB; 2 of at least 40.0 GB each recommended"
        );
        assert_eq!(rows[4][1], "1; 3 recommended");
        assert_eq!(Bound::Recommended.word(), "recommended");
        assert_eq!(Bound::Recommended.key(), "hardware-recommended");
        assert_eq!(
            Bound::ALL.map(Bound::key),
            ["hardware-minimum", "hardware-recommended"]
        );
    }

    /// What a machine hosting the atomos Management Plane needs of its
    /// disks: one on `NVMe` of 256 GB, beside the image's own 20 GB.
    fn plane() -> Level {
        Level {
            disks: vec![20_000_000_000],
            nvme: 256_000_000_000,
            ..Level::default()
        }
    }

    // Q-513, amended by Q-622: a machine hosting the plane has
    // an NVMe disk of at least 256 GB -- one disk, however many parts ask
    // for one. Technique: partition (the larger on either side, both equal,
    // none asked). Oracle: specification.
    /// Verifies: REQ-PLANE-15. Technique: partition. Oracle: specification.
    #[test]
    fn the_nvme_disk_asked_for_is_the_larger_of_two_levels() {
        let smaller = Level {
            nvme: 128_000_000_000,
            ..Level::default()
        };
        for (one, other) in [(&plane(), &smaller), (&smaller, &plane())] {
            assert_eq!(one.joined(other).nvme, 256_000_000_000);
            assert_eq!(one.at_least(other).nvme, 256_000_000_000);
        }
        assert_eq!(plane().joined(&plane()).nvme, 256_000_000_000);
        assert_eq!(Level::default().joined(&Level::default()).nvme, 0);
        assert_eq!(Level::default().at_least(&Level::default()).nvme, 0);
        // The recommended level is raised to the minimum's NVMe disk.
        let made = Requirements::new(&plane(), &smaller);
        assert_eq!(made.recommended.nvme, 256_000_000_000);
    }

    /// Verifies: REQ-PLANE-14, REQ-PLANE-15. Technique: boundary-value, over
    /// what the parts ask below, at and above the floor. Oracle:
    /// specification (Q-513: a floor is raised to, never added to, the
    /// boot image's share among it; decision 0099: one line, one way).
    #[test]
    fn the_boot_image_is_added_and_the_floor_raised_to_after_it() {
        let uki = 40 << 20;
        let asked = Requirements::new(
            &Level {
                memory: 512 << 20,
                cores: 1,
                disks: vec![20_000_000_000],
                ..Level::default()
            },
            &Level::default(),
        );
        // No floor: the boot image's three copies and what it runs in
        // added, in quarters of a gibibyte.
        let unheld = super::with_the_boot_image(&asked, &Level::default(), uki);
        assert_eq!(unheld.minimum.boot, 3 * uki);
        assert_eq!(unheld.minimum.memory, super::memory(uki) + (512 << 20));
        assert_eq!(unheld.minimum.memory % (256 << 20), 0);
        // A floor above: raised to it, the boot image's share among it.
        let floor = Level {
            memory: 16 * GIB,
            ..plane()
        };
        let held = super::with_the_boot_image(&asked, &floor, uki);
        assert_eq!(
            (
                held.minimum.memory,
                held.minimum.nvme,
                held.minimum.disks.clone()
            ),
            (16 * GIB, 256_000_000_000, vec![20_000_000_000])
        );
        assert_eq!(held.minimum.boot, 3 * uki);
        assert_eq!(held.recommended.at_least(&held.minimum), held.recommended);
        // A floor below what the parts ask changes nothing.
        let low = Level {
            memory: GIB,
            ..Level::default()
        };
        assert_eq!(super::with_the_boot_image(&asked, &low, uki), unheld);
        // Its line, written one way and read back; anything else refused.
        let line = floor.floor_line();
        assert_eq!(
            line,
            "hardware-floor boot 0 memory 17179869184 cores 0 disks 20000000000 nvme \
             256000000000 ports 0 capabilities none\n"
        );
        assert_eq!(super::floor(line.trim_end_matches('\n')), Some(floor));
        for refused in [
            "",
            "hardware-floor",
            "hardware-floor ",
            "hardware-minimum boot 0 memory 0 cores 0 disks none nvme 0 ports 0 capabilities none",
            "hardware-floor boot 0 memory 0 cores 0 disks none nvme 0 ports 0 capabilities none \
             more",
            "hardware-floor  boot 0 memory 0 cores 0 disks none nvme 0 ports 0 capabilities none",
            "hardware-floor boot 1 memory 0 cores 0 disks none nvme 0 ports 0 capabilities none",
        ] {
            assert_eq!(super::floor(refused), None, "{refused}");
        }
    }

    // decision 0099 and Q-513: each requirements line has one
    // way of being written, the NVMe disk's bytes after the disks' and
    // before the ports'; anything else is refused. Technique: syntax (the
    // word in its place, missing, misplaced, doubled, renamed, its value
    // mutated). Oracle: specification.
    /// Verifies: REQ-PLANE-15. Technique: syntax. Oracle: specification.
    #[test]
    fn the_nvme_word_stands_after_the_disks_and_nowhere_else() {
        let requirements = Requirements::new(&plane(), &Level::default());
        let lines = requirements.lines();
        assert_eq!(
            lines,
            "hardware-minimum boot 0 memory 0 cores 0 disks 20000000000 nvme 256000000000 ports \
             0 capabilities none\nhardware-recommended boot 0 memory 0 cores 0 disks \
             20000000000 nvme 256000000000 ports 0 capabilities none\n"
        );
        assert_eq!(read(&lines), Ok(requirements));
        let (first, second) = lines.split_once('\n').expect("two lines");
        let second = second.strip_suffix('\n').expect("ended");
        for wrong in [
            first.replace(" nvme 256000000000", ""),
            first.replace(
                "disks 20000000000 nvme 256000000000",
                "nvme 256000000000 disks 20000000000",
            ),
            first.replace("nvme 256000000000 ports 0", "ports 0 nvme 256000000000"),
            first.replace(" nvme 256000000000", "") + " nvme 256000000000",
            first.replace("nvme 256000000000", "nvme 256000000000 nvme 256000000000"),
            first.replace("nvme 256000000000", "NVMe 256000000000"),
            first.replace("nvme 256000000000", "nvme 0256000000000"),
            first.replace("nvme 256000000000", "nvme 256,000,000,000"),
            first.replace("nvme 256000000000", "nvme none"),
            first.replace("nvme 256000000000", "nvme"),
            first.replace("nvme 256000000000", "nvme 18446744073709551616"),
        ] {
            assert!(
                matches!(
                    read(&format!("{wrong}\n{second}\n")),
                    Err(Error::Line { line: 1, .. })
                ),
                "{wrong}"
            );
        }
        // The recommended level asking a smaller NVMe disk than the
        // minimum is below it.
        let below = format!(
            "{first}\n{}\n",
            second.replace("nvme 256000000000", "nvme 255999999999")
        );
        assert_eq!(read(&below), Err(Error::BelowMinimum));
        assert!(
            read("")
                .expect_err("refused")
                .to_string()
                .contains("disks <bytes,...> nvme <bytes> ports <count>")
        );
    }

    // Q-513: a build's summary says the NVMe disk an image
    // needs, at the minimum and where the recommended level asks more.
    // Technique: partition (asked beside other disks, asked alone, asked
    // more at the recommended level, not asked). Oracle: specification.
    /// Verifies: REQ-PLANE-15. Technique: partition. Oracle: specification.
    #[test]
    fn a_summary_says_the_nvme_disk_asked_for() {
        let disks = |minimum: &Level, recommended: &Level| {
            Requirements::new(minimum, recommended).rows()[3][1].clone()
        };
        assert_eq!(
            disks(&plane(), &Level::default()),
            "1 of at least 20.0 GB, one of them on NVMe of at least 256.0 GB"
        );
        assert_eq!(
            disks(
                &Level {
                    nvme: 256_000_000_000,
                    ..Level::default()
                },
                &Level::default()
            ),
            "1 on NVMe of at least 256.0 GB"
        );
        assert_eq!(
            disks(
                &plane(),
                &Level {
                    nvme: 512_000_000_000,
                    ..Level::default()
                }
            ),
            "1 of at least 20.0 GB, one of them on NVMe of at least 256.0 GB; 1 of at least 20.0 \
             GB, one of them on NVMe of at least 512.0 GB recommended"
        );
        assert_eq!(
            disks(
                &Level {
                    disks: vec![20_000_000_000],
                    ..Level::default()
                },
                &Level::default()
            ),
            "1 of at least 20.0 GB"
        );
    }

    #[test]
    fn sizes_are_said_rounded_up() {
        assert_eq!(mebibytes(1), "1 MiB");
        assert_eq!(mebibytes(1 << 20), "1 MiB");
        assert_eq!(gigabytes(19_999_999_999), "20.0 GB");
        assert_eq!(gigabytes(20_000_000_001), "20.1 GB");
    }

    #[test]
    fn a_record_carries_the_requirements_as_json() {
        let requirements = router();
        let json = serde_json::to_string(&requirements).expect("json");
        assert!(
            json.contains("\"capabilities\":[\"x86-64-v3\",\"aes\""),
            "{json}"
        );
        assert_eq!(
            serde_json::from_str::<Requirements>(&json).expect("read back"),
            requirements
        );
    }

    fn levels() -> impl Strategy<Value = Level> {
        (
            0_u64..1 << 40,
            0_u64..1 << 40,
            0_u32..512,
            proptest::sample::subsequence(Capability::ALL.to_vec(), 0..=7),
            proptest::collection::vec(1_u64..1 << 50, 0..6),
            prop_oneof![Just(0_u64), 1_u64..1 << 50],
            0_u32..64,
        )
            .prop_map(|(boot, memory, cores, capabilities, disks, nvme, ports)| {
                Level {
                    boot,
                    memory,
                    cores,
                    capabilities: capabilities.into_iter().collect::<BTreeSet<_>>(),
                    disks,
                    nvme,
                    ports,
                }
                .joined(&Level::default())
            })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_requirements_read_back_as_written(minimum in levels(), recommended in levels()) {
            let made = Requirements::new(&minimum, &recommended);
            prop_assert_eq!(read(&made.lines()), Ok(made.clone()));
            prop_assert_eq!(made.recommended.at_least(&made.minimum), made.recommended.clone());
            prop_assert!(made.minimum.boot <= made.minimum.memory);
        }

        #[test]
        fn joining_never_asks_less_than_either_part(one in levels(), other in levels()) {
            let joined = one.joined(&other);
            prop_assert_eq!(joined.memory, one.memory.saturating_add(other.memory));
            prop_assert!(joined.cores >= one.cores.max(other.cores));
            prop_assert!(joined.capabilities.is_superset(&one.capabilities));
            prop_assert_eq!(joined.disks.len(), one.disks.len() + other.disks.len());
            prop_assert_eq!(joined.nvme, one.nvme.max(other.nvme));
            prop_assert_eq!(joined.clone(), other.joined(&one));
        }
    }

    /// The fuzz target's seeds are read, so that its runs start from
    /// requirements a machine takes, not from a refusal: a gateway's, which
    /// asks no `NVMe` disk, and a plane machine's, which does.
    #[test]
    fn the_fuzzers_seeds_are_read() {
        for name in ["gateway.txt", "plane.txt"] {
            let seed = std::fs::read_to_string(format!(
                "{}/../../fuzz/corpus/read_requirements/{name}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .expect("the seed");
            let read = read(&seed).expect(name);
            assert_eq!(read.lines(), seed);
        }
    }
}
