// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! A group's pressure stall information -- `cpu.pressure`, `io.pressure`,
//! `memory.pressure` and `irq.pressure`, which the kernel keeps for every
//! group whatever its controllers, and `/proc/pressure/<resource>` for the
//! machine: the time its tasks were held up waiting for the resource. The
//! kernel's `Documentation/accounting/psi.rst`: a line `some` -- the time
//! at least one task waited -- and a line `full` -- the time every task
//! that was not idle waited at once, so that the group made no progress at
//! all -- each `<kind> avg10=<share> avg60=<share> avg300=<share>
//! total=<microseconds>`. The processor's file of the whole machine has
//! its `full` line since Linux 5.13, always nought there; a group's means
//! what it says. The interrupts' file (`irq`, kept where the kernel
//! accounts the time of interrupts) has its `full` line alone.
//!
//! `total` is the account itself, counted up from the group's making and
//! current as the file is read (the kernel gathers each processor's time
//! into it as it writes the file, `psi_show`); the shares are averages of
//! it over ten seconds, a minute and five minutes ([`Stalls`]), each the
//! part of that time waited, written with two decimals and never above
//! 100.00 (`update_averages` holds a sample to its period). Both are read:
//! a reader of time spent takes the totals (a build's step clock), a
//! reader of how hard a machine is pressed now the shares
//! (atomos-hardware's `pressure`). This is the one reader of a pressure
//! file's text in atomos (the coordinator's ruling of 2026-12-29).

use std::fmt;
use std::time::Duration;

atomos_error::error! {
    /// Why a text is no pressure file this reader can take: the kernel never
    /// writes it so, and a test or a fuzzer may.
    #[error("{0}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Error(String);
}

/// The resources pressure is kept for, each a file of its own, in the
/// kernel's order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Resource {
    /// The processor: a task runnable, and none of the group's on a
    /// processor (`cpu`).
    Processor,
    /// The memory: a task waiting while the kernel reclaims, or for a page
    /// it took back (`memory`).
    Memory,
    /// The disk: a task waiting for its input or output to be done
    /// (`io`).
    Disk,
    /// Interrupts: the processors' time taken by hard and soft interrupts
    /// (`irq`), kept where the kernel accounts that time, `full` alone.
    Interrupts,
}

impl Resource {
    /// Every resource, in the kernel's order.
    pub const ALL: [Self; 4] = [Self::Processor, Self::Memory, Self::Disk, Self::Interrupts];

    /// Its name in the kernel's files: `cpu`, `memory`, `io`, `irq` --
    /// the machine's file of it under `/proc/pressure`.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Processor => "cpu",
            Self::Memory => "memory",
            Self::Disk => "io",
            Self::Interrupts => "irq",
        }
    }

    /// Its file in a group's directory.
    #[must_use]
    pub const fn file(self) -> &'static str {
        match self {
            Self::Processor => "cpu.pressure",
            Self::Memory => "memory.pressure",
            Self::Disk => "io.pressure",
            Self::Interrupts => "irq.pressure",
        }
    }
}

/// A share of the time, in hundredths of a percent -- two decimals, as the
/// kernel writes it -- from nought to 10,000, all of the time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Share(u16);

impl Share {
    /// All of the time.
    pub const ALL: Self = Self(10_000);

    /// `hundredths` of a percent, where it is at most all of the time.
    #[must_use]
    pub const fn of_hundredths(hundredths: u16) -> Option<Self> {
        if hundredths <= Self::ALL.0 {
            Some(Self(hundredths))
        } else {
            None
        }
    }

    /// In hundredths of a percent.
    #[must_use]
    pub const fn hundredths(self) -> u16 {
        self.0
    }
}

impl fmt::Display for Share {
    /// As the kernel writes it: `12.34`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}.{:02}", self.0 / 100, self.0 % 100)
    }
}

/// One line of a pressure file: how much of the time was waited, over the
/// last 10, 60 and 300 seconds, and how long in all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stalls {
    /// Over the last 10 seconds, taken every two (`avg10`).
    pub avg10: Share,
    /// Over the last 60 seconds (`avg60`).
    pub avg60: Share,
    /// Over the last 300 seconds (`avg300`).
    pub avg300: Share,
    /// How long was waited since the group was made or the machine
    /// started (`total`, in microseconds).
    pub total: Duration,
}

/// What a pressure file says of the time its tasks waited: its `some` and
/// its `full` line, each where it says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Pressure {
    /// At least one of its tasks waited (`some`): every file has it but
    /// the interrupts' (`irq`).
    pub some: Option<Stalls>,
    /// Every task of it that was not idle waited at once, the group making
    /// no progress (`full`): none where the file has no such line, the
    /// processor's file before Linux 5.13.
    pub full: Option<Stalls>,
}

/// The pressure `text` says: its `some` and its `full` line, each where it
/// has one, each by its three shares and its total. A field the reader
/// does not ask for is passed over, whatever it holds, and so is a line of
/// another kind, as a kernel may add one; the fields asked for may stand
/// in any order.
///
/// # Errors
///
/// An [`Error`] where the text has neither line, and one naming the line
/// that is given twice, lacks a field, has a share that is no percent with
/// two decimals of at most 100.00, or a total that is no count of
/// microseconds.
pub fn read(text: &str) -> Result<Pressure, Error> {
    let mut pressure = Pressure::default();
    for line in text.lines() {
        let (kind, fields) = line.split_once(' ').unwrap_or((line, ""));
        let slot = match kind {
            "some" => &mut pressure.some,
            "full" => &mut pressure.full,
            _ => continue,
        };
        if slot.is_some() {
            return Err(Error(format!("`{kind}` is given twice")));
        }
        *slot = Some(stalls(kind, fields)?);
    }
    if pressure.some.is_none() && pressure.full.is_none() {
        return Err(Error("neither `some` nor `full` is given".to_owned()));
    }
    Ok(pressure)
}

/// The figures of the line of `kind`, from its `fields` after the kind.
fn stalls(kind: &str, fields: &str) -> Result<Stalls, Error> {
    let field = |key: &str| {
        fields
            .split(' ')
            .find_map(|field| field.strip_prefix(key)?.strip_prefix('='))
            .ok_or_else(|| Error(format!("`{kind}` has no `{key}=`")))
    };
    let total = field("total")?;
    let microseconds: u64 = Some(total)
        .filter(|total| total.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|total| total.parse().ok())
        .ok_or_else(|| {
            Error(format!(
                "`{kind}`'s total is `{}`, which is no count of microseconds",
                total.escape_debug()
            ))
        })?;
    let average = |key: &str| -> Result<Share, Error> {
        let written = field(key)?;
        share(written).ok_or_else(|| {
            Error(format!(
                "`{kind}`'s {key} is `{}`, which is no share of the time as the kernel \
                 writes it",
                written.escape_debug()
            ))
        })
    };
    Ok(Stalls {
        avg10: average("avg10")?,
        avg60: average("avg60")?,
        avg300: average("avg300")?,
        total: Duration::from_micros(microseconds),
    })
}

/// A share as the kernel writes it, `<percent>.<two decimals>`.
fn share(text: &str) -> Option<Share> {
    let (whole, hundredths) = text.split_once('.')?;
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    if !digits(whole) || hundredths.len() != 2 || !digits(hundredths) || whole.len() > 3 {
        return None;
    }
    let whole: u16 = whole.parse().ok()?;
    let hundredths: u16 = hundredths.parse().ok()?;
    Share::of_hundredths(whole.checked_mul(100)?.checked_add(hundredths)?)
}

#[cfg(test)]
mod tests {
    //! The reader held to the kernel's documented format (psi.rst; `psi_show`
    //! of kernel/sched/psi.c as its output reads), by partition of its texts
    //! and by property.

    use std::time::Duration;

    use proptest::prelude::*;

    use super::{Error, Pressure, Resource, Share, Stalls, read};

    /// A group's `cpu.pressure` as Linux 6.12 wrote it on a build machine,
    /// for a group whose program waited 12.4 s for a processor held by four
    /// others (measurement 0530).
    const WRITTEN: &str = "some avg10=78.12 avg60=31.04 avg300=7.66 total=12377402\n\
        full avg10=78.12 avg60=31.04 avg300=7.66 total=12376988\n";

    /// The shares of a line at rest.
    const CALM: &str = "avg10=0.00 avg60=0.00 avg300=0.00";

    /// A share of `hundredths`.
    fn share(hundredths: u16) -> Share {
        Share::of_hundredths(hundredths).expect("a share")
    }

    /// A line at rest that waited `total`.
    fn calm(total: Duration) -> Stalls {
        Stalls {
            total,
            ..Stalls::default()
        }
    }

    /// Verifies: REQ-SYSCALL-115. Technique: partition. Oracle: specification
    /// (psi.rst, "Pressure interface").
    #[test]
    fn a_pressure_file_says_its_some_and_its_full_line() {
        let held = |total| Stalls {
            avg10: share(7812),
            avg60: share(3104),
            avg300: share(766),
            total,
        };
        assert_eq!(
            read(WRITTEN),
            Ok(Pressure {
                some: Some(held(Duration::from_micros(12_377_402))),
                full: Some(held(Duration::from_micros(12_376_988))),
            })
        );
        // The processor's file before Linux 5.13: no full line.
        assert_eq!(
            read(&format!("some {CALM} total=17\n")),
            Ok(Pressure {
                some: Some(calm(Duration::from_micros(17))),
                full: None,
            })
        );
        // The interrupts' file: its full line alone.
        assert_eq!(
            read(&format!("full {CALM} total=0\n")),
            Ok(Pressure {
                some: None,
                full: Some(calm(Duration::ZERO)),
            })
        );
        // A line of a kind it does not know, and a field it does not ask
        // for, passed over; the fields wherever they stand.
        assert_eq!(
            read(&format!(
                "total=9 some\nsome total=3 avg300=0.00 later=x avg60=0.00 avg10=100.00\n\
                 full {CALM} total=2 later=1\n"
            )),
            Ok(Pressure {
                some: Some(Stalls {
                    avg10: Share::ALL,
                    ..calm(Duration::from_micros(3))
                }),
                full: Some(calm(Duration::from_micros(2))),
            })
        );
    }

    /// Verifies: REQ-SYSCALL-115. Technique: partition, boundary. Oracle:
    /// specification (a share is a percent with two decimals, at most
    /// 100.00, written as the kernel writes it).
    #[test]
    fn a_share_is_at_most_all_of_the_time_and_written_as_the_kernel_writes_it() {
        assert_eq!(Share::of_hundredths(10_001), None);
        assert_eq!(Share::ALL.hundredths(), 10_000);
        assert_eq!(share(3712).to_string(), "37.12");
        assert_eq!(share(5).to_string(), "0.05");
        assert_eq!(Share::default().to_string(), "0.00");
    }

    /// Verifies: REQ-SYSCALL-115. Technique: partition, boundary, syntax.
    /// Oracle: specification (each refusal names its line and why).
    #[test]
    fn a_text_without_its_lines_or_with_a_figure_unreadable_is_refused() {
        let refused = |text: &str| read(text).err().map(|Error(why)| why);
        let neither = Some("neither `some` nor `full` is given".to_owned());
        assert_eq!(refused(""), neither);
        assert_eq!(refused(&format!("half {CALM} total=1\n")), neither);
        assert_eq!(
            refused(&format!("some {CALM} total=1\nsome {CALM} total=2\n")),
            Some("`some` is given twice".to_owned())
        );
        assert_eq!(
            refused(&format!("full {CALM} total=2\nfull {CALM} total=3\n")),
            Some("`full` is given twice".to_owned())
        );
        assert_eq!(
            refused(&format!("some {CALM}\n")),
            Some("`some` has no `total=`".to_owned())
        );
        assert_eq!(
            refused(&format!("some {CALM} total=1\nfull\n")),
            Some("`full` has no `total=`".to_owned())
        );
        assert_eq!(
            refused("some avg10=0.00 avg300=0.00 total=1\n"),
            Some("`some` has no `avg60=`".to_owned())
        );
        for total in ["-1", "+1", "", "1.5", "18446744073709551616"] {
            assert_eq!(
                refused(&format!("some {CALM} total={total}\n")),
                Some(format!(
                    "`some`'s total is `{total}`, which is no count of microseconds"
                )),
                "{total:?}"
            );
        }
        for average in [
            "100.01", "1000.00", ".50", "-1.00", "1.0a", "1", "0.0", "1.000", "",
        ] {
            assert_eq!(
                refused(&format!(
                    "full avg10={average} avg60=0.00 avg300=0.00 total=1\n"
                )),
                Some(format!(
                    "`full`'s avg10 is `{average}`, which is no share of the time as the kernel \
                     writes it"
                )),
                "{average:?}"
            );
        }
    }

    /// Verifies: REQ-SYSCALL-115. Technique: partition. Oracle: specification
    /// (psi.rst and cgroup-v2.rst name the machine's and a group's files).
    #[test]
    fn each_resource_is_kept_in_its_own_file() {
        assert_eq!(
            Resource::ALL.map(Resource::word),
            ["cpu", "memory", "io", "irq"]
        );
        assert_eq!(
            Resource::ALL.map(Resource::file),
            [
                "cpu.pressure",
                "memory.pressure",
                "io.pressure",
                "irq.pressure"
            ]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-SYSCALL-115. Technique: property. Oracle:
        /// specification (any figures the kernel can write, of either
        /// line or both, are read back as written).
        #[test]
        fn any_pressure_the_kernel_could_write_is_read_as_written(
            shares in proptest::collection::vec(0..=10_000_u16, 6),
            totals in any::<[u64; 2]>(),
            lines in 1..=3_u8,
        ) {
            let stalls = |at: usize, total: u64| Stalls {
                avg10: share(shares[at]),
                avg60: share(shares[at + 1]),
                avg300: share(shares[at + 2]),
                total: Duration::from_micros(total),
            };
            let line = |kind: &str, stalls: Stalls| {
                format!(
                    "{kind} avg10={} avg60={} avg300={} total={}\n",
                    stalls.avg10,
                    stalls.avg60,
                    stalls.avg300,
                    stalls.total.as_micros()
                )
            };
            let some = ((lines & 1) != 0).then(|| stalls(0, totals[0]));
            let full = ((lines & 2) != 0).then(|| stalls(3, totals[1]));
            let text: String = some
                .map(|some| line("some", some))
                .into_iter()
                .chain(full.map(|full| line("full", full)))
                .collect();
            prop_assert_eq!(read(&text), Ok(Pressure { some, full }));
        }

        /// Verifies: REQ-SYSCALL-115. Technique: property (robustness).
        /// Oracle: specification (any text is read or refused, never a
        /// panic).
        #[test]
        fn any_text_is_read_or_refused(text in ".{0,200}") {
            let _ = read(&text);
        }
    }
}
