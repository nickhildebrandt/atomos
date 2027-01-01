// SPDX-License-Identifier: Apache-2.0

//! The list of the crates a program is built from, which the release that
//! builds the program writes beside it, and which the bill of materials
//! names beneath the program (roadmap M4.102).
//!
//! **Written by the release**, never by atomos: the crates a program links
//! depend on the features its build turns on, for the platform it is
//! built for, among every program built with it -- cargo unifies the
//! features of one build's packages -- which neither the lock, which pins
//! every crate any build of the workspace could link, nor a reading of the
//! manifests can say (`Cargo.lock` names twice the crates the Text Editor
//! links). So the release step asks `cargo tree`, with the release's own
//! packages, for the release's platform, along normal dependencies alone --
//! the method of cargo-auditable, which records what a binary was built
//! from -- and writes its answer into the directory [`DIRECTORY`] beside
//! the programs it built (`ci/release-flags.sh`'s `release_crates`), which
//! the Debian package installs with them. What a build reads is so what was
//! built with the very bytes the bill hashes, a program handed in place of
//! the release's with the list of its own build beside it.
//!
//! **What is listed**: the crates of a registry, one a line, as
//! `<name> <version> <sha256> <scope>` -- the SHA-256 of its archive the
//! lock pins, and `required` where the program carries its code or
//! `excluded` where only a procedural macro brings the crate in (CycloneDX's
//! words for a component part of what runs, and one that is not). The
//! crates of the workspace are atomos itself, named by the program's
//! version and commit. A line that begins with `#` says what the file is.

use std::path::{Path, PathBuf};

use crate::manifest::{Crate, Scope};

/// The directory, beside the programs a release ships, each program's list
/// is in, named as the program's file is.
pub const DIRECTORY: &str = "crates";

/// The crates each program handed to a build is built from, by the name
/// the image gives the program: a program handed with no list is in none.
pub type Lists = std::collections::BTreeMap<String, Vec<Crate>>;

/// Where the list of the program `name` in `directory` is.
#[must_use]
pub fn list(directory: &Path, name: &str) -> PathBuf {
    directory.join(DIRECTORY).join(name)
}

atomos_error::error! {
    /// Why a list is no list of crates.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A line that is not four words.
        #[error("line {line} is no crate's name, version, SHA-256 and scope")]
        Fields {
            /// Its number, from 1.
            line: usize,
        },
        /// A SHA-256 that is not 64 lower-case hexadecimal digits.
        #[error("line {line} names no SHA-256 of 64 lower-case hexadecimal digits")]
        Digest {
            /// Its number, from 1.
            line: usize,
        },
        /// A scope that is neither of CycloneDX's two.
        #[error("line {line} names a scope of neither `required` nor `excluded`")]
        Scope {
            /// Its number, from 1.
            line: usize,
        },
        /// A crate at a version named twice.
        #[error("line {line} names a crate at a version an earlier line names")]
        Twice {
            /// Its number, from 1.
            line: usize,
        },
    }
}

/// The crates the list `text` names, in name and version order.
///
/// # Errors
///
/// [`Error`], for a line that is no crate's four words, or a crate named
/// twice.
pub fn read(text: &str) -> Result<Vec<Crate>, Error> {
    let mut crates = Vec::new();
    for (index, written) in text.lines().enumerate() {
        let line = index + 1;
        if written.starts_with('#') {
            continue;
        }
        let words: Vec<&str> = written.split(' ').collect();
        let [name, version, sha256, scope] = words[..] else {
            return Err(Error::Fields { line });
        };
        if [name, version].iter().any(|word| word.is_empty()) {
            return Err(Error::Fields { line });
        }
        if sha256.len() != 64
            || !sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(Error::Digest { line });
        }
        let Some(scope) = Scope::ALL.into_iter().find(|known| known.word() == scope) else {
            return Err(Error::Scope { line });
        };
        if crates
            .iter()
            .any(|known: &Crate| known.name == name && known.version == version)
        {
            return Err(Error::Twice { line });
        }
        crates.push(Crate {
            name: name.to_owned(),
            version: version.to_owned(),
            sha256: sha256.to_owned(),
            scope,
        });
    }
    crates.sort();
    Ok(crates)
}

#[cfg(test)]
mod tests {
    //! A list read as the release writes it, and refused where it is none.

    use std::path::Path;

    use super::{Error, list, read};
    use crate::manifest::{Crate, Scope};

    /// A SHA-256, of nothing.
    const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    #[test]
    fn a_list_is_read_into_each_crate_with_its_scope_in_name_order() {
        // Requirement: the bill names the crates the release says a
        // program is built from, each part of what runs or not (roadmap
        // M4.102). Technique: equivalence classes, one line of each scope,
        // out of order, with the release's comment. Oracle: the crates
        // written by hand.
        let text = format!(
            "# The crates atomos-init is built from\nzerocopy 0.8.27 {EMPTY} required\n\
             thiserror-impl 2.0.17 {EMPTY} excluded\n"
        );
        let crate_of = |name: &str, version: &str, scope| Crate {
            name: name.to_owned(),
            version: version.to_owned(),
            sha256: EMPTY.to_owned(),
            scope,
        };
        assert_eq!(
            read(&text),
            Ok(vec![
                crate_of("thiserror-impl", "2.0.17", Scope::Excluded),
                crate_of("zerocopy", "0.8.27", Scope::Required),
            ])
        );
        // A program of the workspace's crates alone lists none.
        assert_eq!(read("# nothing of a registry\n"), Ok(Vec::new()));
        assert_eq!(read(""), Ok(Vec::new()));
    }

    #[test]
    fn a_line_that_is_no_crate_is_refused_by_its_number() {
        // Requirement: a list that is not one the release wrote is said,
        // never read in part. Technique: one breaker for each rule, on
        // the second line. Oracle: the refusal's kind and line, written
        // by hand.
        let good = format!("anyhow 1.0.100 {EMPTY} required\n");
        let upper = EMPTY.to_uppercase();
        let short = &EMPTY[1..];
        for (line, refused) in [
            (
                "anyhow 1.0.100 required".to_owned(),
                Error::Fields { line: 2 },
            ),
            (
                format!("anyhow 1.0.100 {EMPTY} required more"),
                Error::Fields { line: 2 },
            ),
            (
                format!(" 1.0.100 {EMPTY} required"),
                Error::Fields { line: 2 },
            ),
            (
                format!("anyhow  {EMPTY} required"),
                Error::Fields { line: 2 },
            ),
            (
                format!("anyhow 1.0.100 {upper} required"),
                Error::Digest { line: 2 },
            ),
            (
                format!("anyhow 1.0.100 {short} required"),
                Error::Digest { line: 2 },
            ),
            (
                format!("anyhow 1.0.100 {}g required", &EMPTY[1..]),
                Error::Digest { line: 2 },
            ),
            (
                format!("anyhow 1.0.100 {EMPTY} optional"),
                Error::Scope { line: 2 },
            ),
            (
                format!("anyhow 1.0.100 {EMPTY} excluded"),
                Error::Twice { line: 2 },
            ),
        ] {
            assert_eq!(
                read(&format!("{good}{line}\n")),
                Err(refused.clone()),
                "{line}"
            );
            assert!(refused.to_string().starts_with("line 2 "), "{refused}");
        }
        // The same crate at another version is another crate.
        assert!(read(&format!("{good}anyhow 1.0.99 {EMPTY} required\n")).is_ok());
    }

    #[test]
    fn a_program_s_list_is_in_the_crates_directory_beside_it_by_its_name() {
        // Requirement: the list is found beside the program it is of, as
        // the release puts it there. Technique: one example. Oracle: the
        // path, written by hand as `ci/release-flags.sh` writes it.
        assert_eq!(
            list(Path::new("/usr/lib/atomos"), "atomos-init"),
            Path::new("/usr/lib/atomos/crates/atomos-init")
        );
    }
}
