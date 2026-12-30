// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! The GNU make jobserver a process is handed, as its environment names
//! it: read once for the CI's driver, whose runner draws its programs'
//! cores from the run's (decision 0200), and for the engine, whose recipes'
//! builds share one (roadmap M15.122).
//!
//! GNU make's manual, "Sharing Job Slots with GNU make": the jobserver is
//! named in `MAKEFLAGS` by `--jobserver-auth=`, a pipe's two ends by their
//! numbers (`R,W`) or, since make 4.4, a named pipe by its path
//! (`fifo:PATH`); make before 4.2 named a pipe by `--jobserver-fds=`. A
//! token is a byte read from it, given back by writing the byte again; every
//! client runs one job without a token, its own.

use std::path::PathBuf;

/// The variables a jobserver is named in, in the order a client reads
/// them: cargo's, then make's.
pub const VARIABLES: [&str; 3] = ["CARGO_MAKEFLAGS", "MAKEFLAGS", "MFLAGS"];

/// Where a jobserver is, as its variable names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Named {
    /// A pipe whose two ends the process holds, by their numbers.
    Pipe {
        /// The end its tokens are read from.
        read: i32,
        /// The end they are given back to.
        write: i32,
    },
    /// A named pipe, by its path.
    Fifo(PathBuf),
}

/// The jobserver `flags` name -- the value of a variable of [`VARIABLES`]
/// -- by its last `--jobserver-auth=`, or else its last
/// `--jobserver-fds=`, as GNU make reads them; none where neither names
/// one.
#[must_use]
pub fn named(flags: &str) -> Option<Named> {
    let last = |prefix: &str| {
        flags
            .split_ascii_whitespace()
            .filter_map(|word| word.strip_prefix(prefix))
            .next_back()
    };
    let value = last("--jobserver-auth=").or_else(|| last("--jobserver-fds="))?;
    if let Some(path) = value.strip_prefix("fifo:") {
        return (!path.is_empty()).then(|| Named::Fifo(PathBuf::from(path)));
    }
    let (read, write) = value.split_once(',')?;
    Some(Named::Pipe {
        read: read.parse().ok().filter(|end| *end >= 0)?,
        write: write.parse().ok().filter(|end| *end >= 0)?,
    })
}

/// The jobserver `value_of` says the first of [`VARIABLES`] that is set
/// names ([`named`]); none where none is set, or the first set names none.
#[must_use]
pub fn handed(value_of: impl Fn(&str) -> Option<String>) -> Option<Named> {
    VARIABLES
        .iter()
        .find_map(|variable| value_of(variable))
        .as_deref()
        .and_then(named)
}

/// The jobserver this process's environment names ([`handed`]).
#[must_use]
pub fn inherited() -> Option<Named> {
    handed(|variable| std::env::var(variable).ok())
}

#[cfg(test)]
mod tests {
    use super::{Named, VARIABLES, handed, inherited, named};

    /// Verifies: REQ-CI-665. Technique: equivalence partitioning of the
    /// flags' forms -- a pipe by `--jobserver-auth=`, by the older
    /// `--jobserver-fds=`, a named pipe, both forms with the last winning,
    /// none, a malformed one. Oracle: GNU make's manual, "Sharing Job
    /// Slots with GNU make" -- the last `--jobserver-auth=` names it.
    #[test]
    fn the_jobserver_is_the_last_the_flags_name() {
        assert_eq!(
            named(" -j --jobserver-fds=3,4 --jobserver-auth=3,4"),
            Some(Named::Pipe { read: 3, write: 4 })
        );
        assert_eq!(
            named("-j --jobserver-fds=5,6"),
            Some(Named::Pipe { read: 5, write: 6 })
        );
        assert_eq!(
            named("--jobserver-auth=3,4 --jobserver-auth=fifo:/run/jobs"),
            Some(Named::Fifo("/run/jobs".into()))
        );
        assert_eq!(
            named("--jobserver-auth=fifo:/run/jobs --jobserver-fds=3,4"),
            Some(Named::Fifo("/run/jobs".into())),
            "the auth form before the older one"
        );
        for none in [
            "",
            "-j8",
            "--jobserver-auth=",
            "--jobserver-auth=fifo:",
            "--jobserver-auth=3",
            "--jobserver-auth=a,4",
            "--jobserver-auth=-1,4",
        ] {
            assert_eq!(named(none), None, "{none:?}");
        }
    }

    /// Verifies: REQ-CI-665. Technique: decision table over which of the
    /// variables are set. Oracle: specification -- the first set of
    /// cargo's, then make's two, names it, and one that names none is no
    /// jobserver even where a later one would name one.
    #[test]
    fn the_jobserver_is_named_by_the_first_variable_set() {
        let of = |set: &'static [(&'static str, &'static str)]| {
            move |variable: &str| {
                set.iter()
                    .find(|(name, _)| *name == variable)
                    .map(|(_, value)| (*value).to_owned())
            }
        };
        assert_eq!(handed(of(&[])), None);
        assert_eq!(
            handed(of(&[
                ("MFLAGS", "--jobserver-auth=5,6"),
                ("MAKEFLAGS", "--jobserver-auth=fifo:/run/jobs"),
            ])),
            Some(Named::Fifo("/run/jobs".into())),
            "make's before its older one"
        );
        assert_eq!(
            handed(of(&[
                ("MAKEFLAGS", "--jobserver-auth=fifo:/run/jobs"),
                ("CARGO_MAKEFLAGS", "--jobserver-auth=3,4"),
            ])),
            Some(Named::Pipe { read: 3, write: 4 }),
            "cargo's first"
        );
        assert_eq!(
            handed(of(&[
                ("CARGO_MAKEFLAGS", "-j8"),
                ("MAKEFLAGS", "--jobserver-auth=fifo:/run/jobs"),
            ])),
            None,
            "the first set names none"
        );
    }

    /// Verifies: REQ-CI-665. Technique: example -- the environment this
    /// test process was started with, whatever it holds. Oracle: the
    /// kernel's record of that environment, `/proc/self/environ` (proc(5)),
    /// read apart from the standard library's: the first of the variables
    /// it holds names the jobserver, or none is.
    #[test]
    fn the_jobserver_inherited_is_the_one_the_process_was_started_with() {
        let environ = std::fs::read("/proc/self/environ").expect("the process's environment");
        let value_of = |variable: &str| {
            environ.split(|byte| *byte == 0).find_map(|entry| {
                let entry = std::str::from_utf8(entry).ok()?;
                let (name, value) = entry.split_once('=')?;
                (name == variable).then(|| value.to_owned())
            })
        };
        let first = VARIABLES.iter().find_map(|variable| value_of(variable));
        assert_eq!(inherited(), first.as_deref().and_then(named));
    }
}
