// SPDX-License-Identifier: Apache-2.0

//! The exchange between the lane, which asks for a release's signature,
//! and the owner's signing command, which gives it (decision 0115 as
//! amended on 2026-12-28 and 2026-12-30; D-20261227-1526-9,
//! D-20261229-1147-8): directories whose names say what a request or an
//! answer is at each moment, each made whole under a name of its own
//! ([`part`]) and moved into place, so that no reader ever sees half of
//! one.
//!
//! A request is [`KIND`], what it asks ([`Request`]), a line; [`COMMIT`],
//! the commit to be released, a line; and [`BUILD`], the one build's
//! [`SUMS`], [`STATEMENT_FILE`] and [`CLAIMS`] -- the claims the run that
//! tested the build answered ([`crate::claims`]), which the release VM's
//! build wrote from that run's records and its statement records by their
//! SHA-256 ([`claimed`]). An answer is the files the signature covers and
//! their signatures ([`answered`]), with the commit it answers.
//!
//! No machine carries them: the owner does. On the publishing builder the
//! lane moves its request into its outbox as [`REQUEST`]; the owner copies
//! it to his own computer, where he runs the signing command on it, which
//! writes its answer beside it as [`ANSWER`]; he copies that back into the
//! outbox as [`ANSWER`]. Whoever writes, the lane, the command or the
//! owner, makes a request or an answer whole as its [`part`] and then moves
//! it to its name. Every file of either is read only up to
//! [`LONGEST_FILE`], and only where it is a file of its own: a link, or
//! another kind of file, is refused unread and never followed, so that
//! nothing a request or an answer carries points a reader at a file it may
//! read and the writer may not ([`read`], [`directory`]).

use std::fs;
use std::io::Read as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use crate::checks::CHECKS;
use crate::claims::{CLAIMS, Claims, Malformed as MalformedClaims};
use crate::provenance::{self, Release, STATEMENT_FILE, Statement, Unattested};
use crate::sums::{Digest, Malformed, SUMS, Sums};

/// A request, where the lane or the owner moved it in whole.
pub const REQUEST: &str = "request";
/// An answer, where the signing command or the owner moved it in whole.
pub const ANSWER: &str = "answer";
/// What a request asks, a line: a [`Request`]'s word.
pub const KIND: &str = "kind";
/// The commit, in a request and in its answer.
pub const COMMIT: &str = "commit";
/// The build's part of a request: its list, its statement and its tested
/// run's claims.
pub const BUILD: &str = "build";

/// The files a request holds, by their paths in it.
pub const REQUESTED: [&str; 5] = [
    KIND,
    COMMIT,
    "build/SHA256SUMS",
    "build/provenance.json",
    "build/claims",
];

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

atomos_error::error! {
    /// Why a request's build is no release to be signed.
    #[derive(Debug)]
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
        /// The build's claims are not a list of them.
        #[error(transparent)]
        Claims(#[from] MalformedClaims),
        /// The build's statement records no claims of the run that tested it.
        #[error(
            "the release build's statement records no claims of the run that tested it, which the release VM's build writes beside its list from that run's records"
        )]
        Unrecorded,
        /// The build's claims are not the file its statement records.
        #[error(
            "the release build's claims are not the ones its statement records: their SHA-256 is {found}, the statement's {recorded}; claims are taken only as the release VM's build wrote them from its tested run's records"
        )]
        Unmatched {
            /// The SHA-256 the statement records.
            recorded: String,
            /// The claims' own.
            found: String,
        },
        /// The build's claims are another run's than the one its statement
        /// names.
        #[error(
            "the release build's claims are the run {claimed}'s, where its statement names the run {tested}"
        )]
        AnotherRun {
            /// The run the claims say answered them.
            claimed: String,
            /// The run the statement names.
            tested: String,
        },
    }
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

/// What a request asks of the signing command, read and checked: the one
/// gate every request passes on the owner's computer, each kind a typed
/// request checked its own way before the key signs anything of it. A
/// kind is added here and nowhere else: the release index's typed requests
/// (`atomos_release_index::sign::SignIndex`, roadmap M24.7) join it as the
/// command comes to serve them.
#[derive(Debug)]
pub enum Request {
    /// A release's one build, to be signed as the release of its commit.
    SignRelease(SignRelease),
}

/// A request to sign a release's one build as the release of its commit:
/// the commit, its build checked against it ([`released`]), and the claims
/// the run that tested it answered, as its statement records them
/// ([`claimed`]).
#[derive(Debug)]
pub struct SignRelease {
    /// The commit.
    pub commit: String,
    /// Its build, checked against it.
    pub release: Release,
    /// The claims the run that tested the build answered.
    pub claims: Claims,
}

impl Request {
    /// [`Request::SignRelease`]'s word, as [`KIND`] says it.
    pub const SIGN_RELEASE: &str = "sign-release";
}

/// The request in the directory `request` read and checked: what it asks,
/// its commit, its build against it, and the claims its build carries,
/// held to its statement by `sum`, a file's SHA-256 ([`claimed`]).
///
/// # Errors
///
/// As [`commit`], [`released`] and [`claimed`], or
/// [`Unreleased::Unasked`].
pub fn requested(request: &Path, sum: impl Fn(&[u8]) -> Digest) -> Result<Request, Unreleased> {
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
    let claims = claimed(&request.join(BUILD), release.statement(), sum)?;
    Ok(Request::SignRelease(SignRelease {
        commit,
        release,
        claims,
    }))
}

/// The claims of the build in the directory `build`, read as [`read`]
/// reads a file and taken only where they are the file `statement` records
/// -- its SHA-256, by `sum`, the one the statement names -- of the run it
/// names, in their one form: claims are the release VM's build's, written
/// from its tested run's records, never a file put beside a build.
///
/// # Errors
///
/// As [`read`]; [`Unreleased::Unrecorded`], [`Unreleased::Unmatched`],
/// [`Unreleased::Claims`] or [`Unreleased::AnotherRun`].
pub fn claimed(
    build: &Path,
    statement: &Statement,
    sum: impl Fn(&[u8]) -> Digest,
) -> Result<Claims, Unreleased> {
    let bytes = read(&build.join(CLAIMS))?;
    let recorded = statement.claims().ok_or(Unreleased::Unrecorded)?;
    let found = sum(&bytes);
    if found.as_str() != recorded {
        return Err(Unreleased::Unmatched {
            recorded: recorded.to_owned(),
            found: found.as_str().to_owned(),
        });
    }
    let claims = Claims::read(&bytes)?;
    let tested = statement.tested_by().unwrap_or_default();
    if claims.run() != tested {
        return Err(Unreleased::AnotherRun {
            claimed: claims.run().to_owned(),
            tested: tested.to_owned(),
        });
    }
    Ok(claims)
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

    use super::{
        COMMIT, KIND, LONGEST_FILE, Request, Unreleased, answered, claimed, commit, directory,
        is_commit, part, read, released, requested, signature,
    };
    use crate::claims::{CLAIMS, Malformed};
    use crate::provenance::{Made, STATEMENT_FILE, Statement};
    use crate::sums::{Digest, Entry, SUMS};

    /// A sum that is a fixed function of the bytes -- their length, in the
    /// digits of a SHA-256 -- as the tests' stand-in for one.
    fn sum(bytes: &[u8]) -> Digest {
        Digest::of_text(&format!("{:064x}", bytes.len())).expect("a digest")
    }

    /// The claims of the run the statement names, the lock's one held.
    const CLAIMED: &str = "run\tstage3-run-1\ndesktop:lock/idle\tok\n";

    const NAMED: &str = "0123456789abcdef0123456789abcdef01234567";
    const PACKAGE: &str = "atomos_0.1.0~nightly.20261222-1_amd64.deb";
    const A: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    /// The release VM's statement of a build of [`NAMED`] holding
    /// [`PACKAGE`], recording [`CLAIMED`], as `build release` writes one.
    fn statement() -> String {
        recording(Some(CLAIMED.as_bytes()))
    }

    /// [`statement`], recording `claims` by [`sum`], or none.
    fn recording(claims: Option<&[u8]>) -> String {
        let made = Made {
            commit: NAMED.to_owned(),
            version: "0.1.0-nightly.20261222".to_owned(),
            epoch: 1_766_400_000,
            lock: Digest::of_text(&"3".repeat(64)).expect("a digest"),
            toolchain: vec!["rustc 1.99.0".to_owned()],
            environment: "reference".to_owned(),
            surroundings: vec!["CARGO_BUILD_JOBS=4".to_owned()],
            tested_by: Some("stage3-run-1".to_owned()),
            claims: claims.map(sum),
            host: "atomos-build4".to_owned(),
            invocation: "build".to_owned(),
            times: (
                jiff::Timestamp::UNIX_EPOCH,
                jiff::Timestamp::from_second(86_399).expect("a second"),
            ),
        };
        let entries = [Entry {
            name: PACKAGE.to_owned(),
            digest: Digest::of_text(A).expect("a digest"),
        }];
        Statement::of(&made, &entries).written()
    }

    /// Verifies: REQ-SIGN-229. Technique: partition -- what stands at a
    /// name of the exchange: nothing, a link, a file of the other kind, one
    /// past the longest and one at it. Oracle: the exchange's protocol
    /// (docs/ci.md, "The release's exchange"): each read whole and bounded,
    /// a link refused unread.
    #[test]
    fn each_file_and_directory_is_read_only_where_it_is_one_of_its_own_and_bounded() {
        let place = tempfile::tempdir().expect("a directory");
        let at = |name: &str| place.path().join(name);
        assert!(matches!(
            directory(&at("none")),
            Err(Unreleased::Unread { .. })
        ));
        assert!(matches!(read(&at("none")), Err(Unreleased::Unread { .. })));
        fs::write(at("file"), "a file\n").expect("written");
        assert!(matches!(
            directory(&at("file")),
            Err(Unreleased::Irregular { .. })
        ));
        assert!(directory(place.path()).is_ok());
        assert!(matches!(
            read(place.path()),
            Err(Unreleased::Irregular { .. })
        ));
        std::os::unix::fs::symlink(at("file"), at("link")).expect("linked");
        assert!(matches!(
            read(&at("link")),
            Err(Unreleased::Irregular { .. })
        ));
        std::os::unix::fs::symlink(place.path(), at("linked-directory")).expect("linked");
        assert!(matches!(
            directory(&at("linked-directory")),
            Err(Unreleased::Irregular { .. })
        ));
        let longest = usize::try_from(LONGEST_FILE).expect("a length");
        fs::write(at("longest"), vec![b'a'; longest]).expect("written");
        assert_eq!(read(&at("longest")).expect("read").len(), longest);
        fs::write(at("longer"), vec![b'a'; longest + 1]).expect("written");
        assert!(matches!(
            read(&at("longer")),
            Err(Unreleased::Oversized { .. })
        ));
    }

    /// Verifies: REQ-SIGN-229. Technique: partition -- a commit's file:
    /// one line of a commit, the same without its line's end, and words
    /// that are none. Oracle: gitglossary, "object name".
    #[test]
    fn a_commit_s_file_names_one_commit_or_none() {
        let place = tempfile::tempdir().expect("a directory");
        let file = place.path().join(COMMIT);
        for (text, named) in [
            (format!("{NAMED}\n"), Some(NAMED)),
            (NAMED.to_owned(), Some(NAMED)),
            ("stale\n".to_owned(), None),
            (format!("{NAMED}\n\n"), None),
        ] {
            fs::write(&file, &text).expect("written");
            match named {
                Some(named) => assert_eq!(commit(&file).expect("a commit"), named, "{text:?}"),
                None => assert!(
                    matches!(commit(&file), Err(Unreleased::NoCommit)),
                    "{text:?}"
                ),
            }
        }
    }

    /// Verifies: REQ-SIGN-229, REQ-SIGN-216. Technique: partition -- a
    /// request's build: a statement that is no statement, a list that is
    /// no list, and a build that attests its commit. Oracle: the exchange's
    /// protocol; the statement as `build release` writes it.
    #[test]
    fn a_request_s_build_is_read_whole_and_checked_against_its_commit() {
        let place = tempfile::tempdir().expect("a directory");
        let request = place.path().join("request");
        let build = request.join("build");
        fs::create_dir_all(&build).expect("made");
        fs::write(request.join(KIND), format!("{}\n", Request::SIGN_RELEASE)).expect("written");
        fs::write(request.join(COMMIT), format!("{NAMED}\n")).expect("written");
        fs::write(build.join(SUMS), format!("{A}  {PACKAGE}\n")).expect("written");
        fs::write(build.join(STATEMENT_FILE), "no statement\n").expect("written");
        assert!(matches!(
            released(&build, NAMED),
            Err(Unreleased::Statement { line: 1, .. })
        ));
        fs::write(build.join(STATEMENT_FILE), statement()).expect("written");
        fs::write(build.join(SUMS), "no list\n").expect("written");
        assert!(matches!(
            released(&build, NAMED),
            Err(Unreleased::List { .. })
        ));
        fs::write(build.join(SUMS), format!("{A}  {PACKAGE}\n")).expect("written");
        fs::write(build.join(CLAIMS), CLAIMED).expect("written");
        let Request::SignRelease(asked) = requested(&request, sum).expect("a request");
        assert_eq!(asked.commit, NAMED);
        assert!(asked.claims.held("desktop:lock/idle"));
        assert_eq!(
            asked.release.bytes(),
            format!("{A}  {PACKAGE}\n").into_bytes()
        );
    }

    /// Verifies: REQ-SIGN-216. Technique: partition -- what a request asks:
    /// nothing said, a kind the signer does not give, the one it gives (its
    /// build checked next). Oracle: the exchange's protocol (docs/ci.md,
    /// "The release's exchange").
    #[test]
    fn a_request_is_taken_only_for_a_kind_the_signer_gives() {
        let directory = tempfile::tempdir().expect("a directory");
        let request = directory.path().join("request");
        fs::create_dir(&request).expect("made");
        assert!(matches!(
            requested(&request, sum),
            Err(Unreleased::Unread { path, .. }) if path == request.join(KIND)
        ));
        fs::write(request.join(KIND), "sign-index\n").expect("written");
        let unasked = requested(&request, sum).expect_err("refused");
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
            requested(&request, sum),
            Err(Unreleased::Unread { path, .. }) if path == request.join("commit")
        ));
    }

    /// Verifies: REQ-SIGN-231. Technique: partition -- a build's claims:
    /// none there, a link, a statement that records none, claims written by
    /// hand beside the build (not the file the statement records), the
    /// recorded file out of its form, the recorded file of another run, and
    /// the recorded file of the statement's run. Oracle: the exchange's
    /// protocol (a link refused unread) and the release build's statement,
    /// which records the claims it wrote by their SHA-256.
    #[test]
    fn a_build_s_claims_are_taken_only_as_its_statement_records_them() {
        let place = tempfile::tempdir().expect("a directory");
        let build = place.path();
        let path = build.join(CLAIMS);
        let taken = |recorded: Option<&[u8]>| {
            let statement = Statement::read(&recording(recorded)).expect("a statement");
            claimed(build, &statement, sum)
        };
        assert!(matches!(
            taken(Some(CLAIMED.as_bytes())),
            Err(Unreleased::Unread { .. })
        ));
        let elsewhere = place.path().join("elsewhere");
        fs::write(&elsewhere, CLAIMED).expect("written");
        std::os::unix::fs::symlink(&elsewhere, &path).expect("linked");
        assert!(matches!(
            taken(Some(CLAIMED.as_bytes())),
            Err(Unreleased::Irregular { .. })
        ));
        fs::remove_file(&path).expect("removed");
        fs::write(&path, CLAIMED).expect("written");
        assert!(matches!(taken(None), Err(Unreleased::Unrecorded)));
        // Written by hand: every lock claim held, the run's name copied
        // from the statement -- and not the file the build recorded.
        let by_hand = "run\tstage3-run-1\ndesktop:lock/held-until-unlock\tok\ndesktop:lock/idle\tok\ndesktop:lock/lid\tok\ndesktop:lock/super-l\tok\n";
        fs::write(&path, by_hand).expect("written");
        let refused = taken(Some(CLAIMED.as_bytes())).expect_err("refused");
        assert!(
            matches!(&refused, Unreleased::Unmatched { recorded, found }
                if *recorded == sum(CLAIMED.as_bytes()).as_str() && *found == sum(by_hand.as_bytes()).as_str()),
            "{refused:?}"
        );
        let unordered = "run\tstage3-run-1\nb\tok\na\tok\n";
        fs::write(&path, unordered).expect("written");
        assert!(matches!(
            taken(Some(unordered.as_bytes())),
            Err(Unreleased::Claims(Malformed::Order { line: 3 }))
        ));
        let another = "run\tstage3-run-2\ndesktop:lock/idle\tok\n";
        fs::write(&path, another).expect("written");
        assert!(matches!(
            taken(Some(another.as_bytes())),
            Err(Unreleased::AnotherRun { claimed, tested })
                if claimed == "stage3-run-2" && tested == "stage3-run-1"
        ));
        fs::write(&path, CLAIMED).expect("written");
        let claims = taken(Some(CLAIMED.as_bytes())).expect("the recorded claims");
        assert_eq!(claims.run(), "stage3-run-1");
        assert!(claims.held("desktop:lock/idle"));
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
