// SPDX-License-Identifier: Apache-2.0

//! The project's lock file, `atomos.project.lock` (Q-168, §13): what its
//! builds are pinned to, written by atomos and kept in git as any lock file
//! is.
//!
//! A line per pin, tab-separated, after a comment that says what the file
//! is:
//!
//! ```text
//! runtime\tbun\t1.4.4\tsha256:bf8ccbfb2b0b80159e0f9a6d15c55317add8077534dbc6130a3edb52fccb395c
//! ```
//!
//! A build that needs a pin the file does not hold asks for the newest and
//! writes it; one it holds is used as it is, so two builds of the same
//! inputs build on the same release. Written in one order, so that the same
//! pins are the same bytes.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::runtimes::Pinned;

/// The file's name, beside `atomos.project.yaml`.
pub const FILE: &str = "atomos.project.lock";

/// What the file says first.
const HEADING: &str = "# Written by atomos: what this project's builds are pinned to (Q-168). Kept\n\
                       # in git, as any lock file is; a line taken out is asked again.\n";

/// The runtimes a lock file may pin.
pub const RUNTIMES: [&str; 3] = crate::runtimes::FETCHED;

/// The pins of one project.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Lock {
    runtimes: BTreeMap<String, Pinned>,
}

/// A line of a lock file that is not one.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("{FILE}, line {line}: {why}")]
pub struct Malformed {
    /// Its number, from one.
    pub line: usize,
    /// What is wrong with it.
    pub why: String,
}

impl Lock {
    /// The pins `text` holds.
    ///
    /// # Errors
    ///
    /// [`Malformed`] for a line that is no pin, or a runtime pinned twice.
    pub fn read(text: &str) -> Result<Self, Malformed> {
        let mut lock = Self::default();
        for (index, line) in text.lines().enumerate() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let malformed = |why: String| Malformed {
                line: index + 1,
                why,
            };
            let fields: Vec<&str> = line.split('\t').collect();
            let ["runtime", runtime, version, digest] = fields.as_slice() else {
                return Err(malformed(
                    "a line is `runtime`, its name, its version and the digest of what was \
                     fetched, apart by tabs"
                        .to_owned(),
                ));
            };
            if !RUNTIMES.contains(runtime) {
                return Err(malformed(format!(
                    "{runtime:?} is no runtime atomos fetches: {}",
                    RUNTIMES.join(", ")
                )));
            }
            let digest = digest
                .strip_prefix("sha256:")
                .filter(|hex| hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
                .ok_or_else(|| malformed(format!("{digest:?} is no sha256:<64 hex digits>")))?;
            if version.is_empty() || version.contains(char::is_whitespace) {
                return Err(malformed(format!("{version:?} is no version")));
            }
            let pin = Pinned {
                version: (*version).to_owned(),
                digest: digest.to_ascii_lowercase(),
            };
            if lock.runtimes.insert((*runtime).to_owned(), pin).is_some() {
                return Err(malformed(format!("{runtime} is pinned twice")));
            }
        }
        Ok(lock)
    }

    /// What `runtime` is pinned to, if anything.
    #[must_use]
    pub fn runtime(&self, runtime: &str) -> Option<&Pinned> {
        self.runtimes.get(runtime)
    }

    /// `runtime` pinned to `pin`, from now on.
    pub fn pin(&mut self, runtime: &str, pin: Pinned) {
        self.runtimes.insert(runtime.to_owned(), pin);
    }

    /// The file, as atomos writes it.
    #[must_use]
    pub fn written(&self) -> String {
        let mut out = String::from(HEADING);
        for (runtime, pin) in &self.runtimes {
            let _ = writeln!(
                out,
                "runtime\t{runtime}\t{}\tsha256:{}",
                pin.version, pin.digest
            );
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::{Lock, Malformed};
    use crate::runtimes::Pinned;

    #[test]
    fn a_lock_file_is_read_back_as_it_was_written() {
        let mut lock = Lock::default();
        assert_eq!(lock.runtime("bun"), None);
        lock.pin(
            "bun",
            Pinned {
                version: "1.4.4".to_owned(),
                digest: "b".repeat(64),
            },
        );
        let written = lock.written();
        assert!(written.starts_with("# Written by atomos"), "{written}");
        assert!(
            written.ends_with(&format!("runtime\tbun\t1.4.4\tsha256:{}\n", "b".repeat(64))),
            "{written}"
        );
        assert_eq!(Lock::read(&written), Ok(lock.clone()));
        assert_eq!(
            lock.runtime("bun").map(|pin| pin.version.as_str()),
            Some("1.4.4")
        );
        // Upper-case hex is read as the same digest.
        let upper = written.replace(&"b".repeat(64), &"B".repeat(64));
        assert_eq!(Lock::read(&upper), Ok(lock));
    }

    #[test]
    fn a_line_that_is_no_pin_is_refused_where_it_is() {
        let pin = format!("sha256:{}", "a".repeat(64));
        for (text, line, why) in [
            ("runtime\tbun\t1.4.4\n".to_owned(), 1, "a line is"),
            (
                format!("# heading\nruntime\tdeno\t2.0\t{pin}\n"),
                2,
                "no runtime",
            ),
            (
                "runtime\tbun\t1.4.4\tsha256:abc\n".to_owned(),
                1,
                "sha256:<64",
            ),
            (format!("runtime\tbun\t\t{pin}\n"), 1, "no version"),
            (
                format!("runtime\tbun\t1.4.4\t{pin}\nruntime\tbun\t1.4.3\t{pin}\n"),
                2,
                "pinned twice",
            ),
        ] {
            let Malformed {
                line: at,
                why: said,
            } = Lock::read(&text).expect_err("refused");
            assert_eq!(at, line, "{text}");
            assert!(said.contains(why), "{text}: {said}");
        }
    }
}
