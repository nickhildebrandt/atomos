// SPDX-License-Identifier: Apache-2.0

//! The words the one command that builds every program takes after it
//! ([`crate::BUILT_BY`], decision 0318): what a build of the release's
//! programs is asked besides the set, read by the one reader of them -- the
//! CI's driver's, which runs the command, and the README's test, which holds
//! every such command a new machine runs to it, so that a word the command
//! refuses is refused where the README shows it.

use std::path::PathBuf;

/// What the command takes after `release`.
pub const USAGE: &str = "programs [--measured] [--unchanged] [--tested] [--target-dir <directory>] \
                         [--messages <file>]";

/// What a build is asked besides the set: `--measured`, `--unchanged`,
/// `--tested`, `--target-dir` and `--messages`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Request {
    /// The source paths kept, for measuring.
    pub measured: bool,
    /// Nothing compiled anew.
    pub unchanged: bool,
    /// The programs a machine's test alone runs, in place of the set.
    pub tested: bool,
    /// Where cargo builds, where not cargo's own choice.
    pub target: Option<PathBuf>,
    /// Where cargo's JSON messages are added.
    pub messages: Option<PathBuf>,
}

/// The words after `programs` read: each option at most once, in any
/// order; none where they are not those words ([`USAGE`]).
#[must_use]
pub fn read(words: &[String]) -> Option<Request> {
    let mut request = Request::default();
    let mut rest = words;
    while let Some((word, more)) = rest.split_first() {
        rest = match (word.as_str(), more) {
            ("--measured", _) if !request.measured => {
                request.measured = true;
                more
            }
            ("--unchanged", _) if !request.unchanged => {
                request.unchanged = true;
                more
            }
            ("--tested", _) if !request.tested => {
                request.tested = true;
                more
            }
            ("--target-dir", [value, after @ ..]) if request.target.is_none() => {
                request.target = Some(PathBuf::from(value));
                after
            }
            ("--messages", [value, after @ ..]) if request.messages.is_none() => {
                request.messages = Some(PathBuf::from(value));
                after
            }
            _ => return None,
        };
    }
    Some(request)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{Request, read};

    /// Verifies: REQ-CI-6191. Technique: partition, boundary. Oracle: specification.
    ///
    /// The command takes each option of a build at most once, in any
    /// order, and no `--list` (the shell's steps read the set's file, the
    /// coordinator's ruling of 2026-12-25), no `-p` (it builds the whole
    /// set, decision 0318) and nothing else.
    #[test]
    fn its_words_are_each_option_of_a_build_once() {
        let words =
            |text: &[&str]| -> Vec<String> { text.iter().map(|word| (*word).to_owned()).collect() };
        assert_eq!(read(&[]), Some(Request::default()));
        assert_eq!(
            read(&words(&[
                "--messages",
                "/m",
                "--tested",
                "--unchanged",
                "--target-dir",
                "/t",
                "--measured"
            ])),
            Some(Request {
                measured: true,
                unchanged: true,
                tested: true,
                target: Some(PathBuf::from("/t")),
                messages: Some(PathBuf::from("/m")),
            })
        );
        for refused in [
            &["--list"][..],
            &["-p", "atomos-node"],
            &["--measured", "--measured"],
            &["--tested", "--tested"],
            &["--unchanged", "--unchanged"],
            &["--target-dir"],
            &["--target-dir", "/a", "--target-dir", "/b"],
            &["--messages"],
            &["--messages", "/a", "--messages", "/b"],
            &["--release"],
            &["programs"],
        ] {
            assert_eq!(read(&words(refused)), None, "{refused:?}");
        }
    }
}
