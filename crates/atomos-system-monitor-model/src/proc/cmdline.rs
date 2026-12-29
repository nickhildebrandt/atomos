// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! `/proc/<pid>/cmdline` (`proc_pid_cmdline(5)`): a process's arguments, each
//! ended by a NUL. Every byte string has a meaning here -- a process may
//! rewrite the area, and a kernel thread's is empty -- so this is no parser
//! that can fail (§5d rule 17): it answers the arguments.

/// The arguments, each made text lossily: split at each NUL, the last one's
/// NUL optional, so that a process that wrote over its area without one
/// keeps its last word.
#[must_use]
pub fn arguments(written: &[u8]) -> Vec<String> {
    let written = written.strip_suffix(b"\0").unwrap_or(written);
    if written.is_empty() {
        return Vec::new();
    }
    written
        .split(|byte| *byte == 0)
        .map(|argument| String::from_utf8_lossy(argument).into_owned())
        .collect()
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::prelude::{prop_assert_eq, proptest};

    use super::arguments;

    #[test]
    fn arguments_are_split_at_each_nul() {
        assert_eq!(
            arguments(b"/usr/bin/python3\0-m\0http.server\0"),
            ["/usr/bin/python3", "-m", "http.server"]
        );
        assert_eq!(arguments(b"sshd: ada [priv]"), ["sshd: ada [priv]"]);
        assert_eq!(arguments(b"a\0\0b\0"), ["a", "", "b"]);
        assert_eq!(arguments(b""), Vec::<String>::new());
        assert_eq!(arguments(b"\0"), Vec::<String>::new());
        assert_eq!(arguments(b"\xff\0"), ["\u{fffd}"]);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn arguments_written_with_their_nuls_are_read_back(
            written in vec("[a-z ]{1,8}", 1..6),
        ) {
            let mut bytes = Vec::new();
            for argument in &written {
                bytes.extend_from_slice(argument.as_bytes());
                bytes.push(0);
            }
            prop_assert_eq!(arguments(&bytes), written);
        }
    }
}
