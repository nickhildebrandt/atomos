// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! A group's `memory.peak`: the most memory charged to the group and those
//! beneath it at once since it was made, in bytes -- what its processes
//! allocated and the page cache their files were read and written
//! through, as the kernel charges both. A single-value file: one number on
//! a line of its own. The kernel's
//! `Documentation/admin-guide/cgroup-v2.rst`, "memory.peak".

atomos_error::error! {
    /// Why a text is no `memory.peak` this reader can take: the kernel never
    /// writes it so, and a test or a fuzzer may.
    #[error("`{}` is no count of bytes on a line of its own", .0.escape_debug())]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Error(String);
}

/// The bytes `text` says.
///
/// # Errors
///
/// An [`Error`] where it is anything but one count on a line of its own.
pub fn read(text: &str) -> Result<u64, Error> {
    text.strip_suffix('\n')
        .and_then(|number| number.parse().ok())
        .ok_or_else(|| Error(text.to_owned()))
}

#[cfg(test)]
mod tests {
    //! The reader held to the kernel's documented format, by partition, at
    //! its boundaries and by property.

    use proptest::prelude::*;

    use super::read;

    /// Verifies: REQ-SYSCALL-6. Technique: partition, boundary. Oracle:
    /// specification (cgroup-v2.rst, "memory.peak", a single-value file of
    /// an unsigned 64-bit count).
    #[test]
    fn memory_peak_is_one_count_of_bytes_on_its_own_line() {
        assert_eq!(read("1272958976\n"), Ok(1_272_958_976));
        assert_eq!(read("0\n"), Ok(0));
        assert_eq!(read(&format!("{}\n", u64::MAX)), Ok(u64::MAX));
        for unread in [
            "",
            "\n",
            "12",
            "12\n\n",
            " 12\n",
            "max\n",
            "18446744073709551616\n",
        ] {
            assert!(read(unread).is_err(), "{unread:?}");
        }
        assert_eq!(
            read("max\t\n").map_err(|error| error.to_string()),
            Err("`max\\t\\n` is no count of bytes on a line of its own".to_owned())
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-SYSCALL-6. Technique: property. Oracle:
        /// specification (any count the kernel writes is read as written).
        #[test]
        fn any_peak_the_kernel_could_write_is_read_as_written(bytes in any::<u64>()) {
            prop_assert_eq!(read(&format!("{bytes}\n")), Ok(bytes));
        }
    }
}
