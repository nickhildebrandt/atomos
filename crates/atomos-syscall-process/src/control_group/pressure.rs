// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A group's pressure stall information -- `cpu.pressure`, `io.pressure`
//! and `memory.pressure`, which the kernel keeps for every group whatever
//! its controllers, and `/proc/pressure/<resource>` for the machine: the
//! time its tasks were held up waiting for the resource. The kernel's
//! `Documentation/accounting/psi.rst`: a line `some` -- the time at least
//! one task waited -- and a line `full` -- the time every task that was
//! not idle waited at once, so that the group made no progress at all --
//! each `<kind> avg10=<share> avg60=<share> avg300=<share>
//! total=<microseconds>`. The processor's file of the whole machine has
//! its `full` line since Linux 5.13, always nought there; a group's means
//! what it says.
//!
//! `total` is the account itself, counted up from the group's making and
//! current as the file is read (the kernel gathers each processor's time
//! into it as it writes the file, `psi_show`); the shares are averages of
//! it over ten seconds, a minute and five minutes, which a reader of time
//! spent has no need of and are passed over whatever they hold.

use std::time::Duration;

/// Why a text is no pressure file this reader can take: the kernel never
/// writes it so, and a test or a fuzzer may.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Error(String);

/// The resources a group's pressure is kept for, each a file of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resource {
    /// The processor: a task runnable, and none of the group's on a
    /// processor (`cpu.pressure`).
    Processor,
    /// The disk: a task waiting for its input or output to be done
    /// (`io.pressure`).
    Disk,
    /// The memory: a task waiting while the kernel reclaims, or for a page
    /// it took back (`memory.pressure`).
    Memory,
}

impl Resource {
    /// Its file in a group's directory.
    #[must_use]
    pub const fn file(self) -> &'static str {
        match self {
            Self::Processor => "cpu.pressure",
            Self::Disk => "io.pressure",
            Self::Memory => "memory.pressure",
        }
    }
}

/// What a pressure file says of the time its tasks waited, since the
/// group was made or the machine started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Pressure {
    /// The time at least one of its tasks waited (`some`'s `total`).
    pub some: Duration,
    /// The time every task of it that was not idle waited at once, the
    /// group making no progress (`full`'s `total`): none where the file
    /// has no such line, the processor's file before Linux 5.13.
    pub full: Option<Duration>,
}

/// The pressure `text` says: its `some` line, which every pressure file
/// has, and its `full` line where it has one, each by its `total`. A field
/// the reader does not ask for is passed over, whatever it holds; a line
/// of another kind is passed over as well, as a kernel may add one.
///
/// # Errors
///
/// An [`Error`] naming the line that is missing, given twice, without its
/// total, or whose total is no count of microseconds.
pub fn read(text: &str) -> Result<Pressure, Error> {
    let (mut some, mut full) = (None, None);
    for line in text.lines() {
        let (kind, fields) = line.split_once(' ').unwrap_or((line, ""));
        let slot = match kind {
            "some" => &mut some,
            "full" => &mut full,
            _ => continue,
        };
        if slot.is_some() {
            return Err(Error(format!("`{kind}` is given twice")));
        }
        let total = fields
            .split(' ')
            .find_map(|field| field.strip_prefix("total="))
            .ok_or_else(|| Error(format!("`{kind}` has no `total=`")))?;
        let microseconds: u64 = total.parse().map_err(|_| {
            Error(format!(
                "`{kind}`'s total is `{}`, which is no count of microseconds",
                total.escape_debug()
            ))
        })?;
        *slot = Some(Duration::from_micros(microseconds));
    }
    Ok(Pressure {
        some: some.ok_or_else(|| Error("`some` is not given".to_owned()))?,
        full,
    })
}

#[cfg(test)]
mod tests {
    //! The reader held to the kernel's documented format, by partition of
    //! its texts and by property.

    use std::time::Duration;

    use proptest::prelude::*;

    use super::{Error, Pressure, Resource, read};

    /// A group's `cpu.pressure` as Linux 6.12 wrote it on a build machine,
    /// for a group whose program waited 12.4 s for a processor held by four
    /// others (measurement 0530).
    const WRITTEN: &str = "some avg10=78.12 avg60=31.04 avg300=7.66 total=12377402\n\
        full avg10=78.12 avg60=31.04 avg300=7.66 total=12376988\n";

    /// Verifies: REQ-SYSCALL-115. Technique: partition. Oracle: specification
    /// (psi.rst, "Pressure interface").
    #[test]
    fn a_pressure_file_says_its_some_and_its_full_total() {
        assert_eq!(
            read(WRITTEN),
            Ok(Pressure {
                some: Duration::from_micros(12_377_402),
                full: Some(Duration::from_micros(12_376_988)),
            })
        );
        // The processor's file before Linux 5.13: no full line.
        assert_eq!(
            read("some avg10=0.00 avg60=0.00 avg300=0.00 total=17\n"),
            Ok(Pressure {
                some: Duration::from_micros(17),
                full: None,
            })
        );
        // A line of a kind it does not know, and a field it does not ask
        // for, passed over; the total wherever it stands among the fields.
        assert_eq!(
            read("total=9 some\nsome total=3 avg10=x\nfull avg10=1.00 total=2 later=1\n"),
            Ok(Pressure {
                some: Duration::from_micros(3),
                full: Some(Duration::from_micros(2)),
            })
        );
    }

    /// Verifies: REQ-SYSCALL-115. Technique: partition. Oracle: specification
    /// (each refusal names its line and why).
    #[test]
    fn a_text_without_its_some_line_or_with_a_total_unreadable_is_refused() {
        let refused = |text: &str| read(text).err().map(|Error(why)| why);
        assert_eq!(
            refused("full avg10=0.00 total=4\n"),
            Some("`some` is not given".to_owned())
        );
        assert_eq!(refused(""), Some("`some` is not given".to_owned()));
        assert_eq!(
            refused("some total=1\nsome total=2\n"),
            Some("`some` is given twice".to_owned())
        );
        assert_eq!(
            refused("some total=1\nfull total=2\nfull total=3\n"),
            Some("`full` is given twice".to_owned())
        );
        assert_eq!(
            refused("some avg10=0.00\n"),
            Some("`some` has no `total=`".to_owned())
        );
        assert_eq!(
            refused("some total=1\nfull\n"),
            Some("`full` has no `total=`".to_owned())
        );
        assert_eq!(
            refused("some total=-1\n"),
            Some("`some`'s total is `-1`, which is no count of microseconds".to_owned())
        );
        assert_eq!(
            refused("some total=18446744073709551616\n"),
            Some(
                "`some`'s total is `18446744073709551616`, which is no count of microseconds"
                    .to_owned()
            )
        );
    }

    /// Verifies: REQ-SYSCALL-115. Technique: partition. Oracle: specification
    /// (cgroup-v2.rst names the three files).
    #[test]
    fn each_resource_is_kept_in_its_own_file() {
        assert_eq!(
            [Resource::Processor, Resource::Disk, Resource::Memory].map(Resource::file),
            ["cpu.pressure", "io.pressure", "memory.pressure"]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-SYSCALL-115. Technique: property. Oracle:
        /// specification (any two totals the kernel can write are read
        /// back as written, whatever the averages say).
        #[test]
        fn any_totals_written_are_read_back(
            some in any::<u64>(),
            full in proptest::option::of(any::<u64>()),
            share in "[0-9]{1,3}\\.[0-9]{2}",
        ) {
            let averages = format!("avg10={share} avg60={share} avg300={share}");
            let text = full.map_or_else(
                || format!("some {averages} total={some}\n"),
                |full| format!("some {averages} total={some}\nfull {averages} total={full}\n"),
            );
            prop_assert_eq!(
                read(&text),
                Ok(Pressure {
                    some: Duration::from_micros(some),
                    full: full.map(Duration::from_micros),
                })
            );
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
