// SPDX-License-Identifier: Apache-2.0

//! The exchange between the lane, which asks for a release's signature,
//! and the signer, which gives it (decision 0115, §2, as amended on
//! 2026-12-24): directories whose names say whose a request or an answer
//! is at each moment, each made whole under a name of its own
//! ([`part`]) and moved into place, so that no reader ever sees half of
//! one.
//!
//! A request is [`KIND`], what it asks ([`Request`]), a line; [`COMMIT`],
//! the commit to be released, a line; and [`BUILD`], the one build's
//! [`SUMS`] and [`STATEMENT_FILE`]. An answer is
//! the files the signature covers and their signatures ([`answered`]),
//! with the commit it answers -- or [`REFUSED`], saying why, with the
//! commit.
//!
//! On the publishing builder, in the outbox the transport's account reaches
//! by SFTP alone: the lane moves its request in as [`REQUEST`]; the
//! signer's host takes it by renaming it [`TAKEN`]; and brings the answer
//! as [`ANSWER`], removing what it took. On the signer's host, in its
//! exchange directory: the transport moves the request in as [`REQUEST`],
//! which starts the signer; the signer takes it as [`SIGNING`] and moves
//! its answer in as [`ANSWER`], which starts the transport's return; the
//! return takes the answer as [`RETURNING`], and removes it once the
//! builder has it. Every file of either is read only up to
//! [`LONGEST_FILE`], and only where it is a file of its own: a link, or
//! another kind of file, is refused unread and never followed, so that no
//! account that writes the exchange points a reader at a file it may read
//! and the writer may not ([`read`], [`directory`]).

use std::fs;
use std::io::Read as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use crate::checks::CHECKS;
use crate::provenance::{self, Release, STATEMENT_FILE, Statement, Unattested};
use crate::sums::{Malformed, SUMS, Sums};

/// A request, where the lane or the transport moved it in whole.
pub const REQUEST: &str = "request";
/// A request on the publishing builder, taken by the signer's host.
pub const TAKEN: &str = "taken";
/// A request on the signer's host, taken by the signer.
pub const SIGNING: &str = "signing";
/// An answer, where the signer or the transport moved it in whole.
pub const ANSWER: &str = "answer";
/// An answer on the signer's host, taken by the transport's return.
pub const RETURNING: &str = "returning";
/// What a request asks, a line: a [`Request`]'s word.
pub const KIND: &str = "kind";
/// The commit, in a request and in its answer.
pub const COMMIT: &str = "commit";
/// The build's part of a request: its list and its statement.
pub const BUILD: &str = "build";
/// An answer's refusal, in place of the files and their signatures.
pub const REFUSED: &str = "refused";

/// The files a request holds, by their paths in it.
pub const REQUESTED: [&str; 4] = [KIND, COMMIT, "build/SHA256SUMS", "build/provenance.json"];

/// The files the release key signs, in this order: the list and
/// `CHECKS.txt`.
pub const SIGNED: [&str; 2] = [SUMS, CHECKS];

/// The longest file of a request or an answer that is read: a list of a
/// few lines, a statement of a few KiB, a signature of under 5 KiB. A file
/// beyond it is refused unread, so that what a request holds bounds what
/// its reader holds.
pub const LONGEST_FILE: u64 = 1 << 20;

/// The name a directory `name` is made whole under before it is moved
/// into place.
#[must_use]
pub fn part(name: &str) -> String {
    format!("{name}.part")
}

/// The name of the signature of the file `name`: `<name>.sig`, beside it,
/// as every signature of atomos is kept.
#[must_use]
pub fn signature(name: &str) -> String {
    format!("{name}.sig")
}

/// Whether `name` is a commit as Git names one: 40 or 64 lower-case
/// hexadecimal digits, SHA-1's or SHA-256's.
#[must_use]
pub fn is_commit(name: &str) -> bool {
    matches!(name.len(), 40 | 64)
        && name
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Why a request's build is no release to be signed.
#[derive(Debug, thiserror::Error)]
pub enum Unreleased {
    /// A file could not be read.
    #[error("{} could not be read", path.display())]
    Unread {
        /// It.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A file or directory is a link, or another kind of file, where a
    /// request or an answer holds a file or a directory of its own.
    #[error("{} is no file or directory of its own: a link, or another kind of file, which no request or answer holds", path.display())]
    Irregular {
        /// It.
        path: PathBuf,
    },
    /// A file is longer than any of a request or an answer.
    #[error("{} is longer than {LONGEST_FILE} bytes, which no file of a request or an answer is", path.display())]
    Oversized {
        /// It.
        path: PathBuf,
    },
    /// The request names no commit as Git does.
    #[error("the request names no commit")]
    NoCommit,
    /// The request asks for nothing the signer gives.
    #[error(
        "the request asks for {kind:?}, which is nothing the signer gives (it gives {:?})",
        Request::SIGN_RELEASE
    )]
    Unasked {
        /// What it asks, as its [`KIND`] says it.
        kind: String,
    },
    /// The build's list is not one.
    #[error("the release build's SHA256SUMS is not a list of sums")]
    List {
        /// Why.
        #[source]
        why: Malformed,
    },
    /// The build's statement is not one; where, without what it held.
    #[error(
        "the release build's statement is not an in-toto statement of this form, at line {line}, column {column}"
    )]
    Statement {
        /// The line, from one.
        line: usize,
        /// The column, from one.
        column: usize,
    },
    /// The statement does not attest the list and the commit.
    #[error(transparent)]
    Unattested(#[from] Unattested),
}

/// The directory at `path` held to be one of its own: no link, which a
/// reader would follow.
///
/// # Errors
///
/// [`Unreleased::Unread`] or [`Unreleased::Irregular`].
pub fn directory(path: &Path) -> Result<(), Unreleased> {
    let named = fs::symlink_metadata(path).map_err(|source| Unreleased::Unread {
        path: path.to_owned(),
        source,
    })?;
    if named.file_type().is_dir() {
        Ok(())
    } else {
        Err(Unreleased::Irregular {
            path: path.to_owned(),
        })
    }
}

/// The file at `path`, where it is a regular file of its own -- no link,
/// which is never followed, and nothing else, which is never opened -- of
/// at most [`LONGEST_FILE`] bytes. What is opened is held to be what the
/// path named before: a file put in its place meanwhile is refused.
///
/// # Errors
///
/// [`Unreleased::Unread`], [`Unreleased::Irregular`] or
/// [`Unreleased::Oversized`].
pub fn read(path: &Path) -> Result<Vec<u8>, Unreleased> {
    let unread = |source| Unreleased::Unread {
        path: path.to_owned(),
        source,
    };
    let irregular = || Unreleased::Irregular {
        path: path.to_owned(),
    };
    let named = fs::symlink_metadata(path).map_err(unread)?;
    // Opened only where it is a regular file, and taken only where what
    // was opened is the file the path named.
    let file = named
        .file_type()
        .is_file()
        .then(|| fs::File::open(path))
        .transpose()
        .map_err(unread)?
        .filter(|file| {
            file.metadata()
                .is_ok_and(|open| (open.dev(), open.ino()) == (named.dev(), named.ino()))
        })
        .ok_or_else(irregular)?;
    let mut bytes = Vec::new();
    file.take(LONGEST_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(unread)?;
    if u64::try_from(bytes.len()).map_or(true, |length| length > LONGEST_FILE) {
        return Err(Unreleased::Oversized {
            path: path.to_owned(),
        });
    }
    Ok(bytes)
}

/// The commit in the file at `path`: one line, a commit as Git names one.
///
/// # Errors
///
/// The file not read, or [`Unreleased::NoCommit`].
pub fn commit(path: &Path) -> Result<String, Unreleased> {
    let bytes = read(path)?;
    let text = String::from_utf8_lossy(&bytes);
    let commit = text.strip_suffix('\n').unwrap_or(&text);
    if is_commit(commit) {
        Ok(commit.to_owned())
    } else {
        Err(Unreleased::NoCommit)
    }
}

/// A build's directory, `build`, read: its list's bytes and its statement.
///
/// # Errors
///
/// A file not read, or a statement that is not one.
pub fn built(build: &Path) -> Result<(Vec<u8>, Statement), Unreleased> {
    directory(build)?;
    let sums = read(&build.join(SUMS))?;
    let text = read(&build.join(STATEMENT_FILE))?;
    let statement = Statement::read(&String::from_utf8_lossy(&text)).map_err(|error| {
        Unreleased::Statement {
            line: error.line(),
            column: error.column(),
        }
    })?;
    Ok((sums, statement))
}

/// The build in the directory `build` checked against `commit`: the one
/// thing the key signs ([`provenance::released`]).
///
/// # Errors
///
/// A file not read, a list or statement that is not one, or a statement
/// that does not attest the list and the commit.
pub fn released(build: &Path, commit: &str) -> Result<Release, Unreleased> {
    let (sums, statement) = built(build)?;
    let sums = Sums::read(&sums).map_err(|why| Unreleased::List { why })?;
    Ok(provenance::released(sums, statement, commit)?)
}

/// What a request asks of the signer, read and checked: the one gate
/// every request passes on the signer's host, each kind a typed request
/// checked its own way before the key signs anything of it. A kind is
/// added here and nowhere else: the release index's typed requests
/// (`atomos_release_index::sign::SignIndex` and `SignTimestamp`, roadmap
/// M24.7) join it as the signer's deployment comes to serve them.
#[derive(Debug)]
pub enum Request {
    /// A release's one build, to be signed as the release of its commit.
    SignRelease(SignRelease),
}

/// A request to sign a release's one build as the release of its commit:
/// the commit, and its build checked against it ([`released`]).
#[derive(Debug)]
pub struct SignRelease {
    /// The commit.
    pub commit: String,
    /// Its build, checked against it.
    pub release: Release,
}

impl Request {
    /// [`Request::SignRelease`]'s word, as [`KIND`] says it.
    pub const SIGN_RELEASE: &str = "sign-release";
}

/// The request in the directory `request` read and checked: what it asks,
/// its commit, and its build against it.
///
/// # Errors
///
/// As [`commit`] and [`released`], or [`Unreleased::Unasked`].
pub fn requested(request: &Path) -> Result<Request, Unreleased> {
    directory(request)?;
    let kind = read(&request.join(KIND))?;
    let kind = String::from_utf8_lossy(&kind);
    let kind = kind.strip_suffix('\n').unwrap_or(&kind);
    if kind != Request::SIGN_RELEASE {
        return Err(Unreleased::Unasked {
            kind: kind.to_owned(),
        });
    }
    let commit = commit(&request.join(COMMIT))?;
    let release = released(&request.join(BUILD), &commit)?;
    Ok(Request::SignRelease(SignRelease { commit, release }))
}

/// The files of an answer that signs `published` -- the files
/// [`crate::checks::published`] gives, the first two of them signed --
/// each its name and bytes: those files, the signature of each of the
/// first two under [`signature`]'s name, and the commit answered.
#[must_use]
pub fn answered(
    commit: &str,
    published: &[(String, Vec<u8>)],
    signatures: &[Vec<u8>],
) -> Vec<(String, Vec<u8>)> {
    let mut files: Vec<(String, Vec<u8>)> = published.to_vec();
    files.extend(
        published
            .iter()
            .zip(signatures)
            .map(|((name, _), signed)| (signature(name), signed.clone())),
    );
    files.push((COMMIT.to_owned(), format!("{commit}\n").into_bytes()));
    files
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::{KIND, Request, Unreleased, answered, is_commit, part, requested, signature};

    /// Verifies: REQ-SIGN-209. Technique: partition -- what a request asks:
    /// nothing said, a kind the signer does not give, the one it gives (its
    /// build checked next). Oracle: the exchange's protocol (docs/ci.md,
    /// "The release's exchange").
    #[test]
    fn a_request_is_taken_only_for_a_kind_the_signer_gives() {
        let directory = tempfile::tempdir().expect("a directory");
        let request = directory.path().join("request");
        fs::create_dir(&request).expect("made");
        assert!(matches!(
            requested(&request),
            Err(Unreleased::Unread { path, .. }) if path == request.join(KIND)
        ));
        fs::write(request.join(KIND), "sign-index\n").expect("written");
        let unasked = requested(&request).expect_err("refused");
        assert!(
            matches!(&unasked, Unreleased::Unasked { kind } if kind == "sign-index"),
            "{unasked:?}"
        );
        assert_eq!(
            atomos_error::said(&unasked),
            "the request asks for \"sign-index\", which is nothing the signer gives (it gives \"sign-release\")"
        );
        fs::write(request.join(KIND), format!("{}\n", Request::SIGN_RELEASE)).expect("written");
        assert!(matches!(
            requested(&request),
            Err(Unreleased::Unread { path, .. }) if path == request.join("commit")
        ));
    }

    #[test]
    fn a_commit_is_forty_or_sixty_four_lower_case_hexadecimal_digits() {
        // Boundary: Git's two hash lengths, one digit less and more, and
        // a digit out of the alphabet (oracle: gitglossary, "object name").
        assert!(is_commit(&"a".repeat(40)));
        assert!(is_commit(&"0".repeat(64)));
        assert!(!is_commit(&"a".repeat(39)));
        assert!(!is_commit(&"a".repeat(41)));
        assert!(!is_commit(&"A".repeat(40)));
        assert!(!is_commit(&"g".repeat(40)));
    }

    #[test]
    fn an_answer_holds_the_files_the_signature_of_each_signed_one_and_its_commit() {
        // Specification (docs/releases.md, "What a release holds"): the
        // list and CHECKS.txt each beside its `.sig`, the statement
        // unsigned, and the commit answered.
        let published = vec![
            ("SHA256SUMS".to_owned(), b"s".to_vec()),
            ("CHECKS.txt".to_owned(), b"c".to_vec()),
            ("provenance.h.json".to_owned(), b"p".to_vec()),
        ];
        let files = answered("c0", &published, &[b"1".to_vec(), b"2".to_vec()]);
        let names: Vec<&str> = files.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            names,
            [
                "SHA256SUMS",
                "CHECKS.txt",
                "provenance.h.json",
                "SHA256SUMS.sig",
                "CHECKS.txt.sig",
                "commit"
            ]
        );
        assert_eq!(files[3].1, b"1");
        assert_eq!(files[4].1, b"2");
        assert_eq!(files[5].1, b"c0\n");
        assert_eq!(part("request"), "request.part");
        assert_eq!(signature("CHECKS.txt"), "CHECKS.txt.sig");
    }
}
