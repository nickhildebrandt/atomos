// SPDX-License-Identifier: Apache-2.0

//! `/proc/interrupts` read: how many interrupts each source has raised on
//! every processor together since boot -- what an idle machine's wakeups
//! are counted by (SP-11; decision 0263).
//!
//! The file's first line names the processors, `CPU0 CPU1 ...`; every
//! other line is a source's name and a colon, then a count a processor --
//! or one count for the machine-wide `ERR` and `MIS` -- and then the
//! source's description, which is not read.

atomos_error::error! {
    /// Why `/proc/interrupts` does not read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// The first line names no processor.
        #[error("the first line names no processor")]
        NoProcessors,
        /// A line has no colon after its source's name.
        #[error("line {0} names no source")]
        NoSource(usize),
        /// A line has no count.
        #[error("line {0} has no count")]
        NoCount(usize),
        /// The counts of a line, or of all, are more than 64 bits hold.
        #[error("line {0} counts more than 64 bits hold")]
        Overflow(usize),
    }
}

/// What `/proc/interrupts` says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interrupts {
    /// How many processors it counts on.
    pub processors: usize,
    /// Each source by its name, and its count on every processor
    /// together.
    pub sources: Vec<(String, u64)>,
}

impl Interrupts {
    /// Every source's count together.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.sources
            .iter()
            .fold(0, |total, (_, count)| total.saturating_add(*count))
    }
}

/// `text`, the whole of `/proc/interrupts`, read.
///
/// # Errors
///
/// [`Error`] where a line does not read as the kernel writes one.
pub fn read(text: &str) -> Result<Interrupts, Error> {
    let mut lines = text.lines();
    let processors = lines.next().map_or(0, |header| {
        header
            .split_whitespace()
            .filter(|word| word.starts_with("CPU"))
            .count()
    });
    if processors == 0 {
        return Err(Error::NoProcessors);
    }
    let mut sources = Vec::new();
    for (index, line) in lines.enumerate() {
        let number = index + 2;
        if line.trim().is_empty() {
            continue;
        }
        let (name, rest) = line.split_once(':').ok_or(Error::NoSource(number))?;
        let name = name.trim();
        if name.is_empty() {
            return Err(Error::NoSource(number));
        }
        let mut total: u64 = 0;
        let mut counted = 0;
        for word in rest.split_whitespace().take(processors) {
            let Ok(count) = word.parse::<u64>() else {
                break;
            };
            total = total.checked_add(count).ok_or(Error::Overflow(number))?;
            counted += 1;
        }
        if counted == 0 {
            return Err(Error::NoCount(number));
        }
        sources.push((name.to_owned(), total));
    }
    Ok(Interrupts {
        processors,
        sources,
    })
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use proptest::prelude::*;

    use super::{Error, Interrupts, read};

    const LAPTOP: &str = "            CPU0       CPU1       \n\
   1:          0       1520  IR-IO-APIC    1-edge      i8042\n\
 LOC:     951234     801112   Local timer interrupts\n\
 ERR:          0\n\
 MIS:          0\n";

    #[test]
    fn each_source_is_counted_on_every_processor_together() {
        let read = read(LAPTOP).expect("reads");
        assert_eq!(read.processors, 2);
        assert_eq!(
            read.sources,
            [
                ("1".to_owned(), 1520),
                ("LOC".to_owned(), 1_752_346),
                ("ERR".to_owned(), 0),
                ("MIS".to_owned(), 0)
            ]
        );
        assert_eq!(read.total(), 1_753_866);
    }

    #[test]
    fn what_the_kernel_does_not_write_is_refused_by_its_line() {
        assert_eq!(read(""), Err(Error::NoProcessors));
        assert_eq!(read("nothing\n"), Err(Error::NoProcessors));
        assert_eq!(read("CPU0\n 1 0\n"), Err(Error::NoSource(2)));
        assert_eq!(read("CPU0\n : 0\n"), Err(Error::NoSource(2)));
        assert_eq!(read("CPU0\n\n 1: x\n"), Err(Error::NoCount(3)));
        assert_eq!(
            read("CPU0 CPU1\n 1: 18446744073709551615 1\n"),
            Err(Error::Overflow(2))
        );
        assert_eq!(Error::NoCount(3).to_string(), "line 3 has no count");
    }

    #[test]
    fn a_total_past_64_bits_stays_at_its_most() {
        let interrupts = Interrupts {
            processors: 1,
            sources: vec![("a".to_owned(), u64::MAX), ("b".to_owned(), 1)],
        };
        assert_eq!(interrupts.total(), u64::MAX);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn counts_written_as_the_kernel_writes_them_read_back(
            rows in proptest::collection::vec(proptest::collection::vec(0_u32..1_000_000, 3), 1..8)
        ) {
            let mut text = String::from("  CPU0 CPU1 CPU2\n");
            for (index, row) in rows.iter().enumerate() {
                writeln!(
                    text,
                    "{index:>4}: {} {} {}  IR-PCI-MSI  device",
                    row[0], row[1], row[2]
                )
                .expect("a string takes it");
            }
            let read = read(&text).expect("reads");
            prop_assert_eq!(read.sources.len(), rows.len());
            for ((_, total), row) in read.sources.iter().zip(&rows) {
                prop_assert_eq!(*total, row.iter().map(|count| u64::from(*count)).sum::<u64>());
            }
        }
    }
}
