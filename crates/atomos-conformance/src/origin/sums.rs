// SPDX-License-Identifier: Apache-2.0

//! The upstream files adopted code follows, as `ci/adopted/<upstream>.sha256`
//! keeps them: one line a file, its SHA-256 at the version followed, two
//! spaces and its path from the upstream's root, as `sha256sum` writes it.
//! A path names a file beneath the root, never one outside it: no `/` before
//! it, and no segment `..`, `.` or empty.
//!
//! A release of the upstream is held to the record by the same form: its
//! files' SHA-256s, as `sha256sum` writes them over its tree, read by
//! [`read`] too, and each kept file it changes or lacks named by
//! [`unlike`] -- what is read before the release is followed.

use std::collections::BTreeMap;

use super::declaration::is_sha256;
use super::units::{Place, place};

/// An upstream file a `.sha256` keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    /// Its SHA-256, at the version followed.
    pub digest: String,
    /// The line of the `.sha256` it is on, from one.
    pub line: usize,
}

/// Why a `.sha256` could not be read: the first line out of its form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A line that is no SHA-256, two spaces and a path.
    #[error("line {line} is no SHA-256, two spaces and a path")]
    Form {
        /// The line, from one.
        line: usize,
    },
    /// A line whose path leaves the upstream's root, or names no file in
    /// it: beneath the root, or a Rust file of the repository beside a
    /// crate's release (`../`, a directory, its `src/...rs`).
    #[error(
        "line {line} keeps {file}, which is no file beneath the upstream's root: no / before it, \
         no segment .., . or empty, and ../ only before a directory's src/...rs"
    )]
    Outside {
        /// The line, from one.
        line: usize,
        /// The path.
        file: String,
    },
    /// A line that names a path a line before it named.
    #[error("line {line} names {file} a second time")]
    Twice {
        /// The line, from one.
        line: usize,
        /// The path.
        file: String,
    },
}

impl Error {
    /// The line it is on, from one.
    #[must_use]
    pub fn line(&self) -> usize {
        match self {
            Self::Form { line } | Self::Outside { line, .. } | Self::Twice { line, .. } => *line,
        }
    }
}

/// How a release holds a kept file otherwise than kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unlike {
    /// The release has the file, changed.
    Changed,
    /// The release has no file of the path.
    Gone,
}

/// The upstream files the `.sha256` `text` keeps: each path, and its SHA-256
/// and line.
///
/// # Errors
///
/// [`Error`]: the first line out of its form.
pub fn read(text: &str) -> Result<BTreeMap<String, Kept>, Error> {
    let mut kept = BTreeMap::new();
    for (index, line) in text.lines().enumerate() {
        let line_number = index + 1;
        match line.split_once("  ") {
            Some((digest, file)) if is_sha256(digest) && !file.is_empty() => {
                let beside_rust = place(file) == Place::Beside
                    && file.split_once("/src/").is_some_and(|(_, source)| {
                        source
                            .strip_suffix(".rs")
                            .is_some_and(|name| !name.is_empty())
                    });
                if !(place(file) == Place::Beneath || beside_rust) || file.ends_with('/') {
                    return Err(Error::Outside {
                        line: line_number,
                        file: file.to_owned(),
                    });
                }
                let file_kept = Kept {
                    digest: digest.to_owned(),
                    line: line_number,
                };
                if kept.insert(file.to_owned(), file_kept).is_some() {
                    return Err(Error::Twice {
                        line: line_number,
                        file: file.to_owned(),
                    });
                }
            }
            _ => return Err(Error::Form { line: line_number }),
        }
    }
    Ok(kept)
}

/// The files of `kept` that a release, `release` its files as [`read`]
/// reads them, does not hold as kept: each path, with its line, and how.
/// Empty where the release changes no kept file.
#[must_use]
pub fn unlike<'a>(
    kept: &'a BTreeMap<String, Kept>,
    release: &BTreeMap<String, Kept>,
) -> Vec<(&'a str, &'a Kept, Unlike)> {
    kept.iter()
        .filter_map(|(file, kept_file)| match release.get(file) {
            None => Some((file.as_str(), kept_file, Unlike::Gone)),
            Some(released) if released.digest != kept_file.digest => {
                Some((file.as_str(), kept_file, Unlike::Changed))
            }
            Some(_) => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{Error, Unlike, read, unlike};

    /// Verifies: REQ-CI-635. Technique: partition and boundary, the forms
    /// of a kept file's line. Oracle: specification (`sha256sum`'s output:
    /// a digest, two spaces, a path; a path once).
    #[test]
    fn a_kept_file_is_read_as_sha256sum_writes_it_each_path_once() {
        let digest = "0".repeat(64);
        assert_eq!(
            read(&format!(
                "{digest}  src/a.rs\n{digest}  src/b c.rs\n{digest}  protocol/wayland.dtd\n"
            ))
            .map(|kept| kept.into_keys().collect::<Vec<_>>()),
            Ok(vec![
                "protocol/wayland.dtd".to_owned(),
                "src/a.rs".to_owned(),
                "src/b c.rs".to_owned()
            ])
        );
        assert_eq!(read(""), Ok(BTreeMap::new()));
        for (text, line) in [
            (format!("{digest} src/a.rs\n"), 1),
            (format!("{digest}  \n"), 1),
            (format!("{}  src/a.rs\n", "A".repeat(64)), 1),
            (
                format!("{digest}  src/a.rs\n{}  src/b.rs\n", "0".repeat(63)),
                2,
            ),
        ] {
            assert_eq!(read(&text), Err(Error::Form { line }), "{text:?}");
        }
        let twice = read(&format!("{digest}  src/a.rs\n{digest}  src/a.rs\n")).expect_err("twice");
        assert_eq!(
            (twice.line(), twice.to_string()),
            (2, "line 2 names src/a.rs a second time".to_owned())
        );
    }

    /// Verifies: REQ-CI-635.
    ///
    /// REQ-CI-635 (a kept file is a path from the upstream's
    /// root). Technique: partition, each way a path leaves the root or
    /// names no file in it. Oracle: specification (no `/` before it, no
    /// segment `..`, `.` or empty).
    #[test]
    fn a_file_outside_the_upstream_s_root_is_refused() {
        let digest = "0".repeat(64);
        for file in [
            "/etc/passwd",
            "../wayland/src/scanner.c",
            "src/../../a.c",
            "src/..",
            "./src/a.c",
            "src//a.c",
            "lib/",
            "../src/a.rs",
            "../../codegen/v1/ops.rs",
            "../../codegen/src/ops.txt",
            "../../codegen/src/.rs",
            "../../a/../src/b.rs",
        ] {
            let refused =
                read(&format!("{digest}  lib/decode.c\n{digest}  {file}\n")).expect_err("outside");
            assert_eq!(
                refused,
                Error::Outside {
                    line: 2,
                    file: file.to_owned()
                },
                "{file:?}"
            );
            assert_eq!(refused.line(), 2);
        }
        assert_eq!(
            Error::Outside {
                line: 1,
                file: "../a".to_owned()
            }
            .to_string(),
            "line 1 keeps ../a, which is no file beneath the upstream's root: no / before it, no \
             segment .., . or empty, and ../ only before a directory's src/...rs"
        );
    }

    /// Verifies: REQ-CI-634.
    ///
    /// REQ-CI-634 (the files adopted code follows are recorded
    /// beneath their upstream's root, or in the repository beside a crate's
    /// release, decision 0348). Technique: partition -- one `../` and two,
    /// a directory of one segment and of two. Oracle: specification (`../`
    /// once or more, a directory, its `src/...rs`).
    #[test]
    fn a_rust_file_of_the_repository_beside_the_release_is_kept() {
        let digest = "0".repeat(64);
        for file in [
            "../../codegen/src/v1/ops.rs",
            "../tool/src/a.rs",
            "../../a/b/src/c.rs",
        ] {
            let read = read(&format!("{digest}  src/lib.rs\n{digest}  {file}\n")).expect(file);
            assert!(read.contains_key(file), "{file}");
        }
    }

    /// Verifies: REQ-CI-635.
    ///
    /// REQ-CI-635 (a release that changes a file the code follows
    /// is read before it is followed). Technique: partition, a kept file
    /// as kept, changed and gone, beside a file the record does not keep.
    /// Oracle: specification (each kept file compared by its SHA-256).
    #[test]
    fn a_changed_or_gone_kept_file_is_named_and_one_as_kept_is_not() {
        let (zero, one) = ("0".repeat(64), "1".repeat(64));
        let kept = read(&format!(
            "{zero}  protocol/wayland.dtd\n{zero}  src/scanner.c\n{zero}  src/gone.c\n"
        ))
        .expect("kept");
        let release = read(&format!(
            "{zero}  protocol/wayland.dtd\n{one}  src/scanner.c\n{one}  src/new.c\n"
        ))
        .expect("release");
        assert_eq!(
            unlike(&kept, &release)
                .into_iter()
                .map(|(file, kept_file, how)| (file, kept_file.line, how))
                .collect::<Vec<_>>(),
            [
                ("src/gone.c", 3, Unlike::Gone),
                ("src/scanner.c", 2, Unlike::Changed)
            ]
        );
        assert!(unlike(&kept, &kept).is_empty(), "a release as kept");
    }
}
