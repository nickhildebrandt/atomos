// SPDX-License-Identifier: Apache-2.0

//! A list of processors as the kernel writes one -- `0-3,8,10-11` -- in
//! `/sys/devices/system/cpu/online` (`Documentation/admin-guide/cputopology.rst`):
//! decimal numbers and ranges of them, a comma between, a line's end after.
//! Read for how many processors it names, which is how many the scheduler
//! runs on.

atomos_error::error! {
    /// Why the text is no list of processors.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// Not numbers and ranges, a comma between, each named once and in
        /// order -- what the kernel writes.
        #[error("{0:?} is no list of processors as the kernel writes one, `0-3,8`")]
        Malformed(String),
    }
}

/// How many processors `text` names.
///
/// # Errors
///
/// [`Error::Malformed`] for an empty list, a part that is not a number or
/// a range of two, a range that ends before it starts, and a part not
/// after the one before it.
pub fn read(text: &str) -> Result<u32, Error> {
    let malformed = || Error::Malformed(text.to_owned());
    let list = text.strip_suffix('\n').unwrap_or(text);
    let mut counted: u32 = 0;
    let mut next: u32 = 0;
    for part in list.split(',') {
        let (start, end) = part.split_once('-').unwrap_or((part, part));
        let start = number(start).ok_or_else(malformed)?;
        let end = number(end).ok_or_else(malformed)?;
        if start < next || end < start {
            return Err(malformed());
        }
        counted = (end - start)
            .checked_add(1)
            .and_then(|named| counted.checked_add(named))
            .ok_or_else(malformed)?;
        next = end.checked_add(1).ok_or_else(malformed)?;
    }
    Ok(counted)
}

/// A decimal number as the kernel writes one: digits, no leading nought.
fn number(text: &str) -> Option<u32> {
    let canonical = !text.is_empty()
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    canonical.then(|| text.parse().ok()).flatten()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Error, read};

    #[test]
    fn a_list_counts_each_processor_it_names() {
        assert_eq!(read("0\n"), Ok(1));
        assert_eq!(read("0-15\n"), Ok(16));
        assert_eq!(read("0-3,8,10-11"), Ok(7));
    }

    #[test]
    fn what_the_kernel_never_writes_is_refused() {
        for text in [
            "",
            "\n",
            "0,",
            ",0",
            "3-1",
            "0-1,1",
            "2,1",
            "a",
            "01",
            "0-",
            "-1",
            "0-1-2",
            "4294967295,",
            "0-4294967295",
        ] {
            assert_eq!(
                read(text),
                Err(Error::Malformed(text.to_owned())),
                "{text:?}"
            );
        }
        assert_eq!(
            Error::Malformed("x".to_owned()).to_string(),
            "\"x\" is no list of processors as the kernel writes one, `0-3,8`"
        );
    }

    #[test]
    fn this_machine_s_own_list_reads() {
        let Ok(text) = std::fs::read_to_string("/sys/devices/system/cpu/online") else {
            return;
        };
        let counted = read(&text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(counted >= 1, "{text:?}");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_list_written_as_the_kernel_writes_counts_its_ranges(
            lengths in proptest::collection::vec((0_u32..4, 1_u32..64), 1..8)
        ) {
            let mut text = Vec::new();
            let (mut at, mut counted) = (0_u32, 0_u32);
            for (gap, length) in lengths {
                let first = at + gap;
                let last = first + length - 1;
                text.push(if first == last { first.to_string() } else { format!("{first}-{last}") });
                counted += length;
                at = last + 1;
            }
            prop_assert_eq!(read(&format!("{}\n", text.join(","))), Ok(counted));
        }
    }
}
