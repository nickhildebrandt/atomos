// SPDX-License-Identifier: Apache-2.0

//! Services crashing as a line (roadmap M0.78): `atomos test` tells the
//! daemon of a machine `crash` ([`VERB`]), and the daemon kills every
//! service in the layers' slices as a crash kills it and says which it
//! killed ([`Crashed::written`]), or why it could not ([`Crashed::failed`]),
//! which `atomos test` reads ([`Crashed::read`]). Two sides hold one line, so
//! it is said here once.
//!
//! `TESTD crashed` and each unit killed after a space, in order -- a unit's
//! name holds no whitespace -- or `TESTD crashed failed` and after a tab why.
//!
//! ```
//! use atomos_test_world::crash::Crashed;
//!
//! let crashed = Crashed {
//!     units: vec!["atomos-keyring.service".to_owned(), "k3s.service".to_owned()],
//! };
//! assert_eq!(
//!     crashed.written(),
//!     "TESTD crashed atomos-keyring.service k3s.service"
//! );
//! assert_eq!(Crashed::read(&crashed.written()), Some(Ok(crashed)));
//! ```

/// The word the line asks a crash by.
pub const VERB: &str = "crash";

/// What the daemon says begins with.
const SAID: &str = "TESTD crashed";

/// What follows it where nothing could be killed.
const FAILED: &str = " failed\t";

/// The services a crash killed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Crashed {
    /// Each unit killed, by its name, in order.
    pub units: Vec<String>,
}

/// Why no service was crashed, as the daemon's line said it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Uncrashed {
    /// The daemon could not kill them, and said why after a tab.
    #[error("{0}")]
    Refused(String),
}

/// Whether `line` is the daemon's answer to a crash, as it begins: one to
/// read ([`Crashed::read`]), which may not read as one -- what `atomos
/// test` waits for, so that an answer it cannot read is said, never waited
/// past.
#[must_use]
pub fn answers(line: &str) -> bool {
    line.contains(SAID)
}

impl Crashed {
    /// The line the daemon says it in.
    #[must_use]
    pub fn written(&self) -> String {
        std::iter::once(SAID)
            .chain(self.units.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// The line the daemon says where it could not kill them, and why: a
    /// line break in why made a space, so that it stays one line.
    #[must_use]
    pub fn failed(why: &str) -> String {
        format!("{SAID}{FAILED}{}", why.replace(['\n', '\r'], " "))
    }

    /// The services `line` says were killed, or why they could not be --
    /// none where it is no such line. A line is read from where it says
    /// `TESTD crashed`, as a serial console may have written something
    /// before it on the same line.
    ///
    /// # Errors
    ///
    /// [`Uncrashed::Refused`], inside the answer, where the daemon said it
    /// could not kill them.
    #[must_use]
    pub fn read(line: &str) -> Option<Result<Self, Uncrashed>> {
        let line = line.trim_end_matches(['\r', '\n']);
        let rest = &line[line.find(SAID)? + SAID.len()..];
        if let Some(why) = rest.strip_prefix(FAILED) {
            return Some(Err(Uncrashed::Refused(why.to_owned())));
        }
        if !(rest.is_empty() || rest.starts_with(' ')) {
            return None;
        }
        let units: Vec<String> = rest.split(' ').skip(1).map(str::to_owned).collect();
        if units
            .iter()
            .any(|unit| unit.is_empty() || unit.contains(char::is_whitespace))
        {
            return None;
        }
        Some(Ok(Self { units }))
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Crashed, Uncrashed, answers};

    /// Verifies: REQ-TEST-889. Technique: partition -- units killed, none,
    /// a refusal, and lines
    /// that are none of them. Oracle: specification (docs/boot/testd.md,
    /// `crash`).
    #[test]
    fn a_crash_is_read_as_it_was_said_and_nothing_else_is_one() {
        assert_eq!(
            Crashed::read("[ 9.1] TESTD crashed a.service b.service\r\n"),
            Some(Ok(Crashed {
                units: vec!["a.service".to_owned(), "b.service".to_owned()]
            }))
        );
        assert_eq!(
            Crashed::read("TESTD crashed"),
            Some(Ok(Crashed { units: Vec::new() }))
        );
        assert_eq!(
            Crashed::read(&Crashed::failed("/sys/fs/cgroup: read-only\nfile system")),
            Some(Err(Uncrashed::Refused(
                "/sys/fs/cgroup: read-only file system".to_owned()
            )))
        );
        assert!(answers("[ 9.1] TESTD crashedx"));
        assert!(!answers("TESTD lived 1 100"));
        for other in [
            "TESTD crashedx a.service",
            "TESTD crashed  a.service",
            "TESTD crashed a.service ",
            "TESTD crashed a.service\tb",
            "TESTD lived 1 100",
        ] {
            assert_eq!(Crashed::read(other), None, "{other:?}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-TEST-889. Technique: property (round trip). Oracle:
        /// the written line read back is the crash it was written from, and a refusal's why
        /// without a line break is read back as itself.
        #[test]
        fn every_crash_is_read_back_as_it_was_written(
            units in proptest::collection::vec("[a-z@.-]{1,24}", 0..8),
            why in "[ -~]{0,40}",
        ) {
            let crashed = Crashed { units };
            prop_assert_eq!(Crashed::read(&crashed.written()), Some(Ok(crashed)));
            prop_assert_eq!(
                Crashed::read(&Crashed::failed(&why)),
                Some(Err(Uncrashed::Refused(why)))
            );
        }
    }
}
