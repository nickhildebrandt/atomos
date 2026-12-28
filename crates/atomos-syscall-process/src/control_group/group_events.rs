// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! A group's `cgroup.events`: whether the group or one beneath it holds a
//! process (`populated`) and whether it is frozen (`frozen`), each `0` or
//! `1` on a line `<key> <value>` of its own. The kernel's
//! `Documentation/admin-guide/cgroup-v2.rst`, "cgroup.events" -- a file
//! the kernel marks changed as either value changes, which a reader waits
//! on (atomos-event-loop's group watch) and reads again through the
//! descriptor it waited on.

/// What a group's `cgroup.events` says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupEvents {
    /// It or a group beneath it holds a process (`populated`).
    pub populated: bool,
    /// It is frozen (`frozen`).
    pub frozen: bool,
}

/// Why a text is no `cgroup.events` this reader can take: one of the two
/// keys the kernel always writes is missing, said twice or neither `0` nor
/// `1`. The kernel never writes it so, and a test or a fuzzer may.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("it says no `{0}` as 0 or 1, once")]
pub struct Error(&'static str);

/// What `text` says. A key the reader does not know -- one a later kernel
/// adds -- is passed over.
///
/// # Errors
///
/// An [`Error`] naming the first of the two keys it does not say once as
/// `0` or `1`.
pub fn read(text: &str) -> Result<GroupEvents, Error> {
    let switch = |key: &'static str| {
        let mut said = text
            .lines()
            .filter_map(|line| line.strip_prefix(key)?.strip_prefix(' '));
        match (said.next(), said.next()) {
            (Some("0"), None) => Ok(false),
            (Some("1"), None) => Ok(true),
            _ => Err(Error(key)),
        }
    };
    Ok(GroupEvents {
        populated: switch("populated")?,
        frozen: switch("frozen")?,
    })
}

#[cfg(test)]
mod tests {
    //! The reader held to the kernel's documented format, by partition and
    //! by property.

    use proptest::prelude::*;

    use super::{Error, GroupEvents, read};

    /// Verifies: REQ-SYSCALL-7. Technique: partition, boundary. Oracle:
    /// specification (cgroup-v2.rst, "cgroup.events": two switches, each on
    /// a line of its own, in any order beside keys a later kernel adds).
    #[test]
    fn each_switch_is_read_by_its_key_and_a_key_unknown_is_passed_over() {
        assert_eq!(
            read("populated 1\nfrozen 0\n"),
            Ok(GroupEvents {
                populated: true,
                frozen: false,
            })
        );
        assert_eq!(
            read("frozen 1\nthawing 0\npopulated 0\n"),
            Ok(GroupEvents {
                populated: false,
                frozen: true,
            })
        );
        for (unread, key) in [
            ("", "populated"),
            ("populated 1\n", "frozen"),
            ("populated 1\npopulated 1\nfrozen 0\n", "populated"),
            ("populated 2\nfrozen 0\n", "populated"),
            ("populated  1\nfrozen 0\n", "populated"),
            ("populated 1\nfrozen yes\n", "frozen"),
            ("populated 1\nfrozen 0\nfrozen 0\n", "frozen"),
        ] {
            assert_eq!(read(unread), Err(Error(key)), "{unread:?}");
        }
        assert_eq!(
            Error("frozen").to_string(),
            "it says no `frozen` as 0 or 1, once"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-SYSCALL-7. Technique: property. Oracle:
        /// specification (any switches the kernel writes, in the kernel's
        /// order, are read as written).
        #[test]
        fn any_switches_the_kernel_could_write_are_read_as_written(
            populated in any::<bool>(),
            frozen in any::<bool>(),
        ) {
            let text = format!(
                "populated {}\nfrozen {}\n",
                u8::from(populated),
                u8::from(frozen)
            );
            prop_assert_eq!(read(&text), Ok(GroupEvents { populated, frozen }));
        }
    }
}
