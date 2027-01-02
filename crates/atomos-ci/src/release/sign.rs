// SPDX-License-Identifier: Apache-2.0

//! The signer's half of decision 0115, and the lane's way to it. A release
//! is built once (decision 0115 as amended on 2026-12-24,
//! D-20261224-0010): what is signed is the one build's list of sums, checked
//! against its statement and the commit.
//!
//! **The seam** ([`sign`], `cargo xtask __release sign EXCHANGE`) is the one
//! program the release key is opened for: its unit
//! (`ci/jobs/atomos-release-sign.service`) has systemd open both private
//! halves -- a file the owner keeps (D-20261223-0652-2), held as encrypted
//! credentials -- into its credentials directory, for it alone. It
//! reads the request -- the commit, the build's `SHA256SUMS` and statement
//! -- checks the statement against the commit and the list itself
//! ([`provenance::released`]), writes `CHECKS.txt` from them
//! ([`crate::release::checks`]), and signs the list and `CHECKS.txt` with
//! each half, or writes why it did not. It asks no other program than
//! `openssl`, reaches no network, and reads no repository: what it signs is
//! what it checked ([`Release`]) and what it wrote of it, and nothing it was
//! told.
//!
//! **The lane** ([`request`], `cargo xtask __release request`) runs beside it
//! as the lane's account: the same checks first, so that a build that does
//! not attest the commit is said without asking the key; then, as the lane
//! reads the repository, the statement's version and lock list held to the
//! ones the commit makes ([`Release::sourced`]); then the
//! publication's precondition ([`crate::release::held`]); then the source
//! of every program the release carries under the GPL, version 2, in its
//! list ([`crate::release::source::listed`]), which its build proved to
//! build the program; then the request
//! handed to the seam through the exchange directory, and its answer
//! checked: every file the one the lane writes itself from the same inputs,
//! and each signature verified against the project's public half in the
//! repository.
//!
//! **Two builds compared** ([`compared`], `cargo xtask release verify`):
//! the tool that shows whether two builds of one commit made the same bytes
//! -- a test of repeatability, never a condition of the signature -- with
//! `diffoscope`'s report on the first artefact that differs kept where it
//! is asked for ([`crate::release::evidence`]). No job runs it: no CI build
//! writes the list and statement it compares yet (decision 0115, §6).
//!
//! The exchange directory, shared by the lane's group and the seam alone:
//!
//! - `request/`: `commit`, and `build/`, the build's `SHA256SUMS` and
//!   `provenance.json`; made whole as `request.part/` and moved into place,
//!   which starts the seam (its path unit), in place of a request the seam
//!   never took; its directories `2770` and its files `0660`, set after
//!   each is made, so that the seam, another account of the group, can
//!   remove what it took whatever the lane's mask; no file of it read
//!   beyond [`LONGEST_FILE`];
//! - `signing/`: the request, taken by the seam as it starts and removed by
//!   it once it answered: the lane owns a request until it moves it into
//!   place, the seam from then on;
//! - `answer/`: `SHA256SUMS`, `CHECKS.txt`, the statement as
//!   `provenance.<host>.json`, and a signature of each half of the first
//!   two, `<file>.<half>.sig` -- or `refused`, saying why -- made whole as
//!   `answer.part/` and moved into place, and removed by the next lane.

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_syscall_process::bounded;
use atomos_syscall_process::replacement::{self, Existing, Name};

use crate::json::Unparsed;
use crate::process::Program;
use crate::release::checks;
use crate::release::compare::{self, Agreed, Disagreement};
use crate::release::evidence;
use crate::release::held::{self, Held};
use crate::release::provenance::{self, Release, Side, Statement, Unattested};
use crate::release::sums::{Malformed, Sums};
use crate::repository;

/// One half of the hybrid release key (F34): its name in a signature's
/// file name, the credential the seam's unit opens it as, and its public
/// half in the repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Half {
    /// In `SHA256SUMS.<name>.sig`.
    pub name: &'static str,
    /// The credential's name, under `$CREDENTIALS_DIRECTORY`.
    pub credential: &'static str,
    /// The public half's file, in the repository's `docs/`.
    pub public: &'static str,
}

/// The release key's two halves: both sign, and both must verify
/// ([the releases](../../../../docs/releases.md#the-release-key)).
pub const HALVES: [Half; 2] = [
    Half {
        name: "ed25519",
        credential: "atomos-release-ed25519",
        public: "release-key-ed25519.pem",
    },
    Half {
        name: "mldsa87",
        credential: "atomos-release-mldsa87",
        public: "release-key-mldsa87.pem",
    },
];

/// The list of sums a build leaves, and the one signed.
pub const SUMS: &str = "SHA256SUMS";

/// A build's statement.
pub const STATEMENT: &str = "provenance.json";

/// The request, its parts and the answer, in the exchange directory.
pub const REQUEST: &str = "request";
/// The request, taken by the seam.
pub const SIGNING: &str = "signing";
/// The answer.
pub const ANSWER: &str = "answer";
/// The answer's refusal.
pub const REFUSED: &str = "refused";
/// The commit, in the request.
pub const COMMIT: &str = "commit";
/// The release build's part of the request.
pub const BUILD: &str = "build";

/// The longest `openssl` is given to sign or verify: under a second each
/// on the test laptop, an ML-DSA-87 signature included.
pub const OPENSSL_WITHIN: Duration = Duration::from_mins(1);

/// The longest the lane waits for the seam's answer: the release key's
/// unit opened both halves from its encrypted credentials and signed within
/// seconds; two minutes, as its first seam waited.
pub const ANSWER_WITHIN: Duration = Duration::from_mins(2);

/// The longest file of a request or an answer that is read: a list of a
/// few lines, a statement of a few KiB. A file beyond it is refused
/// unread, so that what the seam is handed bounds what it holds.
pub const LONGEST_FILE: u64 = 1 << 20;

/// How often the lane looks for the answer.
const LOOK: Duration = Duration::from_millis(100);

/// Why a release is not signed: a refusal, never a failure of the program.
#[derive(Debug, thiserror::Error)]
pub enum Refusal {
    /// A build's file could not be read.
    #[error("{} could not be read", path.display())]
    Unread {
        /// It.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A build's file is longer than any list or statement.
    #[error("{} is longer than {LONGEST_FILE} bytes, which no list or statement is", path.display())]
    Oversized {
        /// It.
        path: PathBuf,
    },
    /// Two lists compared differ, or one is not a list.
    #[error(transparent)]
    Disagreement(#[from] Disagreement),
    /// The release build's list is not one.
    #[error("{}'s SHA256SUMS is not a list of sums", Side::Release)]
    List {
        /// Why.
        #[source]
        why: Malformed,
    },
    /// A build's statement is not one.
    #[error("{side}'s statement is not an in-toto statement of this form")]
    Statement {
        /// Whose.
        side: Side,
        /// Why, and where, without what it held.
        #[source]
        source: Unparsed,
    },
    /// A statement does not attest its list.
    #[error(transparent)]
    Unattested(#[from] Unattested),
    /// The commit is not signed yet.
    #[error(transparent)]
    Held(#[from] Held),
    /// A program under the GPL, version 2, has not its source beside it.
    #[error(transparent)]
    Unsourced(Box<crate::release::source::Unsourced>),
    /// The request names no commit as Git does.
    #[error("the request names no commit")]
    NoCommit,
    /// A half of the key was not opened for the seam.
    #[error(
        "no {credential} in the credentials directory: the release key is opened from its encrypted credential for the signer's unit alone"
    )]
    Unopened {
        /// The credential.
        credential: &'static str,
    },
    /// `openssl` did not sign or verify.
    #[error("openssl did not {what}: {said}")]
    Openssl {
        /// Sign, or verify which half.
        what: String,
        /// What it said.
        said: String,
    },
    /// The seam refused, and why.
    #[error("the signer refused: {0}")]
    Seam(String),
    /// The seam did not answer in time.
    #[error("the signer did not answer within {} s: is its path unit running?", ANSWER_WITHIN.as_secs())]
    Unanswered,
    /// The seam answered with another file than the lane wrote itself.
    #[error(
        "the signer's answer holds another {0} than the one the lane writes from the same inputs"
    )]
    Another(String),
}

/// What a step of the release could not do itself: a file of the exchange
/// not written, a program not started.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file or directory could not be made, moved or removed.
    #[error("{} could not be written", path.display())]
    Unwritten {
        /// It.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// Git could not answer.
    #[error(transparent)]
    Git(#[from] repository::Error),
    /// A program could not be started or waited for.
    #[error(transparent)]
    Program(#[from] atomos_syscall_process::supervision::Error),
    /// What the commit makes the release's version and lock list could not
    /// be read from the repository.
    #[error("the commit's version and lock list could not be read")]
    Source(#[source] crate::release::build::Error),
}

/// What became of a release.
#[derive(Debug)]
pub enum Outcome {
    /// Signed: the answer's directory.
    Signed(PathBuf),
    /// Checked, and not signed: held, and why.
    Held(Held),
    /// Not signed, and why.
    Refused(Refusal),
}

/// What the seam found to do.
#[derive(Debug)]
pub enum Answer {
    /// No request was there.
    Nothing,
    /// Signed.
    Signed,
    /// Refused, and why.
    Refused(Refusal),
}

/// A build's directory read: its list and its statement.
#[derive(Debug)]
pub struct Built {
    /// `SHA256SUMS`, as bytes.
    pub sums: Vec<u8>,
    /// `provenance.json`, read.
    pub statement: Statement,
}

/// The build `side`'s directory read.
///
/// # Errors
///
/// A file that cannot be read, or a statement that is not one.
pub fn built(side: Side, directory: &Path) -> Result<Built, Refusal> {
    let sums = read(&directory.join(SUMS))?;
    let statement = Statement::read(&String::from_utf8_lossy(&read(&directory.join(STATEMENT))?))
        .map_err(|source| Refusal::Statement {
        side,
        source: Unparsed::of(&source),
    })?;
    Ok(Built { sums, statement })
}

/// The file at `path`, where it is at most [`LONGEST_FILE`] bytes: read
/// through the one bounded read (`atomos_syscall_process::bounded`), and
/// refused as a build's file where it is longer or cannot be read.
fn read(path: &Path) -> Result<Vec<u8>, Refusal> {
    bounded::read_file(path, LONGEST_FILE).map_err(|error| match error {
        bounded::Error::Longer { .. } => Refusal::Oversized {
            path: path.to_owned(),
        },
        error @ bounded::Error::Unread { .. } => Refusal::Unread {
            path: path.to_owned(),
            source: error.into(),
        },
    })
}

/// Two builds' lists compared and their statements checked against
/// `commit`: the list both wrote.
///
/// # Errors
///
/// Why they do not agree, or do not attest it.
pub fn agreed(first: &Built, second: &Built, commit: &str) -> Result<Agreed, Refusal> {
    let agreed = compare::compare(&first.sums, &second.sums)?;
    provenance::attested(&first.statement, &second.statement, commit, &agreed)?;
    Ok(agreed)
}

/// Two builds' directories compared, as `cargo xtask release verify`
/// does: the list they agree on, the commit both built; or the refusal,
/// kept with `diffoscope`'s report on the first artefact that differs in
/// `evidence` where one is named ([`evidence::kept`]).
///
/// # Errors
///
/// Why they do not agree, and the report's fate where one was asked.
pub fn compared(
    first: &Path,
    second: &Path,
    evidence: Option<&Path>,
) -> Result<(Agreed, String), (Refusal, Option<evidence::Report>)> {
    let (one, other) = match (built(Side::First, first), built(Side::Second, second)) {
        (Ok(one), Ok(other)) => (one, other),
        (Err(refusal), _) | (_, Err(refusal)) => return Err((refusal, None)),
    };
    let commit = one.statement.commit().to_owned();
    agreed(&one, &other, &commit)
        .map(|agreed| (agreed, commit))
        .map_err(|refusal| {
            let report = match (&refusal, evidence) {
                (Refusal::Disagreement(difference), Some(into)) => {
                    difference.artefact().map(|artefact| {
                        let said = atomos_error::said(&refusal);
                        evidence::kept(first, second, (artefact, &said), into)
                    })
                }
                _ => None,
            };
            (refusal, report)
        })
}

/// The release build's directory read and checked against `commit`: the
/// one thing the key signs.
///
/// # Errors
///
/// A file that cannot be read, a list or statement that is not one, or a
/// statement that does not attest the list and the commit.
pub fn release(directory: &Path, commit: &str) -> Result<Release, Refusal> {
    let built = built(Side::Release, directory)?;
    let sums = Sums::read(&built.sums).map_err(|why| Refusal::List { why })?;
    Ok(provenance::released(sums, built.statement, commit)?)
}

/// The seam: the request in `exchange`, if there is one, signed with the
/// halves in `credentials` where its build attests the commit -- or
/// refused, saying why in the answer.
///
/// # Errors
///
/// Where the exchange directory cannot be written: no answer then.
pub fn sign(exchange: &Path, credentials: &Path) -> Result<Answer, Error> {
    let request = exchange.join(REQUEST);
    let signing = exchange.join(SIGNING);
    if !request.is_dir() {
        return Ok(Answer::Nothing);
    }
    removed(&signing)?;
    moved(&request, &signing)?;
    // The answer is made in a directory of the signer's alone, every file
    // new, and opened to the lane's group only as it is moved into place:
    // nothing of the group's is in it while the signer writes.
    let answer = exchange.join(format!("{ANSWER}.part"));
    removed(&answer)?;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&answer)
        .map_err(unwritten(&answer))?;
    let outcome = released_request(&signing).and_then(|release| {
        let files = checks::published(&release);
        let signatures = signed_with(&files[..2], credentials)?;
        Ok((files, signatures))
    });
    match &outcome {
        Ok((files, signatures)) => {
            for (name, bytes) in files.iter().chain(signatures) {
                write(&answer.join(name), bytes)?;
            }
        }
        Err(refusal) => {
            let why = atomos_error::said(refusal);
            write(&answer.join(REFUSED), format!("{why}\n").as_bytes())?;
        }
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the answer's directory, made above, opened to the group as it moves"
    )]
    fs::set_permissions(&answer, fs::Permissions::from_mode(0o770)).map_err(unwritten(&answer))?;
    let done = exchange.join(ANSWER);
    removed(&done)?;
    moved(&answer, &done)?;
    removed(&signing)?;
    Ok(match outcome {
        Ok(_) => Answer::Signed,
        Err(refusal) => Answer::Refused(refusal),
    })
}

/// The request in `signing` read and checked: its build against its
/// commit.
fn released_request(signing: &Path) -> Result<Release, Refusal> {
    let commit = read(&signing.join(COMMIT))?;
    let commit = String::from_utf8_lossy(&commit);
    let commit = commit.trim_end_matches('\n');
    if !crate::release::build::is_commit(commit) {
        return Err(Refusal::NoCommit);
    }
    release(&signing.join(BUILD), commit)
}

/// Each of `documents` -- its name and bytes -- signed with each half in
/// `credentials`: the signatures, `<name>.<half>.sig` and their bytes, none
/// written before all are made. `openssl` is handed the bytes themselves
/// ([`openssl`]) and answers with the signature, so that it neither reads
/// nor writes a file of the exchange, which is the lane's group's too.
fn signed_with(
    documents: &[(String, Vec<u8>)],
    credentials: &Path,
) -> Result<Vec<(String, Vec<u8>)>, Refusal> {
    let mut signatures = Vec::new();
    for half in HALVES {
        let key = credentials.join(half.credential);
        if !key.is_file() {
            return Err(Refusal::Unopened {
                credential: half.credential,
            });
        }
        for (name, bytes) in documents {
            let signature = openssl(
                &format!("sign {name} with the {} half", half.name),
                &["dgst".as_ref(), "-sign".as_ref(), key.as_os_str()],
                bytes.clone(),
            )?;
            signatures.push((format!("{name}.{}.sig", half.name), signature));
        }
    }
    Ok(signatures)
}

/// `openssl` asked to `what`, with `arguments`, and `bytes` on its
/// standard input: what is signed or verified is the bytes held, never a
/// file another account could write. `openssl dgst` reads them whole
/// before it signs or verifies in one pass, as Ed25519 and ML-DSA need;
/// its signatures are those of `openssl pkeyutl -rawin` over a file.
fn openssl(what: &str, arguments: &[&std::ffi::OsStr], bytes: Vec<u8>) -> Result<Vec<u8>, Refusal> {
    let program = Program::new("openssl").args(arguments).input(bytes);
    let said = match program.output(OPENSSL_WITHIN) {
        Ok(said) if said.exit.success() => return Ok(said.output),
        Ok(said) => String::from_utf8_lossy(&said.errors).trim().to_owned(),
        Err(error) => atomos_error::said(&error),
    };
    Err(Refusal::Openssl {
        what: what.to_owned(),
        said,
    })
}

/// What the lane hands the seam, and where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked<'a> {
    /// The repository: the commit, and the precondition read at it.
    pub root: &'a Path,
    /// Where the public halves are: the repository's `docs/`.
    pub keys: &'a Path,
    /// The revision to sign.
    pub revision: &'a str,
    /// The release build's directory.
    pub build: &'a Path,
    /// The exchange directory.
    pub exchange: &'a Path,
    /// How long the seam is waited for.
    pub within: Duration,
}

/// The lane: `asked`'s build checked against the commit, held to the
/// version and lock list the commit makes, to the precondition and to the
/// source of every program it carries under the GPL, version 2, in its list
/// ([`crate::release::source::listed`]), handed to the seam, and its answer
/// checked.
///
/// # Errors
///
/// Where the exchange directory cannot be written, Git not asked, or the
/// commit's version and lock list not read.
pub fn request(asked: &Asked<'_>) -> Result<Outcome, Error> {
    let said = repository::asked(
        asked.root,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("{}^{{commit}}", asked.revision),
        ],
        None,
    )?;
    let commit = String::from_utf8_lossy(&said).trim().to_owned();
    let source = crate::release::build::source_of(asked.root, &commit).map_err(Error::Source)?;
    let release = match release(asked.build, &commit).and_then(|release| {
        release
            .sourced(&source)
            .map(|()| release)
            .map_err(Refusal::from)
    }) {
        Ok(release) => release,
        Err(refusal) => return Ok(Outcome::Refused(refusal)),
    };
    if let Err(held) = held::signable(asked.root, &commit) {
        return Ok(Outcome::Held(held));
    }
    if let Err(unsourced) =
        crate::release::source::listed(asked.root, &commit, &source.version, release.entries())
    {
        return Ok(Outcome::Refused(Refusal::Unsourced(Box::new(unsourced))));
    }
    // What the answer must hold, written here from the same inputs.
    let expected = checks::published(&release);
    let answer = asked.exchange.join(ANSWER);
    removed(&answer)?;
    let part = asked.exchange.join(format!("{REQUEST}.part"));
    removed(&part)?;
    handed(&part, None)?;
    let directory = part.join(BUILD);
    handed(&directory, None)?;
    handed(&directory.join(SUMS), Some(&release.bytes()))?;
    handed(
        &directory.join(STATEMENT),
        Some(release.statement().written().as_bytes()),
    )?;
    handed(&part.join(COMMIT), Some(format!("{commit}\n").as_bytes()))?;
    // A request the seam never took, an earlier lane's, gives way to this.
    let request = asked.exchange.join(REQUEST);
    removed(&request)?;
    moved(&part, &request)?;
    let deadline = Instant::now() + asked.within;
    while !answer.is_dir() {
        if Instant::now() >= deadline {
            return Ok(Outcome::Refused(Refusal::Unanswered));
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/polls.tsv): a poll of the signing seam's answer, every LOOK until the request's time is out; the event would be the answer's directory moved in, told by inotify's IN_MOVED_TO on the exchange"
        )]
        std::thread::sleep(LOOK);
    }
    Ok(match checked_answer(&answer, &expected, asked.keys) {
        Ok(()) => Outcome::Signed(answer),
        Err(refusal) => Outcome::Refused(refusal),
    })
}

/// A directory of the request made at `path`, or a file of `bytes`, and
/// then given the group's modes -- a directory `2770`, a file `0660` --
/// set after it is made, so that no mask of the lane's applies: the seam,
/// another account of the group, removes what it took.
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the request's file or directory just made gets the group's mode"
)]
fn handed(path: &Path, bytes: Option<&[u8]>) -> Result<(), Error> {
    let mode = if let Some(bytes) = bytes {
        write(path, bytes)?;
        0o660
    } else {
        fs::create_dir(path).map_err(unwritten(path))?;
        0o2770
    };
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(unwritten(path))
}

/// The seam's answer in `answer` checked: no refusal, every file the one
/// `expected`, and each half's signature of the list and of `CHECKS.txt`
/// verified by its public half in `keys`.
fn checked_answer(
    answer: &Path,
    expected: &[(String, Vec<u8>)],
    keys: &Path,
) -> Result<(), Refusal> {
    let refused = answer.join(REFUSED);
    if refused.exists() {
        let why = read(&refused)?;
        return Err(Refusal::Seam(
            String::from_utf8_lossy(&why).trim_end().to_owned(),
        ));
    }
    for (name, bytes) in expected {
        if read(&answer.join(name))? != *bytes {
            return Err(Refusal::Another(name.clone()));
        }
    }
    for (half, (name, bytes)) in HALVES
        .iter()
        .flat_map(|half| expected[..2].iter().map(move |document| (half, document)))
    {
        openssl(
            &format!(
                "verify the {} signature of {name} with {}",
                half.name,
                keys.join(half.public).display()
            ),
            &[
                "dgst".as_ref(),
                "-verify".as_ref(),
                keys.join(half.public).as_os_str(),
                "-signature".as_ref(),
                answer.join(format!("{name}.{}.sig", half.name)).as_os_str(),
            ],
            bytes.clone(),
        )?;
    }
    Ok(())
}

/// `bytes` written to `path`, a file made new: never one found there, nor
/// a link (`O_EXCL` refuses both).
fn write(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .and_then(|mut file| file.write_all(bytes))
        .map_err(unwritten(path))
}

/// `from` moved to `to`, over an empty directory there, as `rename(2)`
/// moves (§5d rule 52).
fn moved(from: &Path, to: &Path) -> Result<(), Error> {
    replacement::moved(Name::path(from), Name::path(to), Existing::Replaced).map_err(unwritten(to))
}

/// `path` removed, a directory with all it holds, where it is there.
fn removed(path: &Path) -> Result<(), Error> {
    if path.is_dir() {
        fs::remove_dir_all(path)
    } else if path.exists() {
        fs::remove_file(path)
    } else {
        Ok(())
    }
    .map_err(unwritten(path))
}

/// The error of `path`, which could not be written.
fn unwritten(path: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    move |source| Error::Unwritten {
        path: path.to_owned(),
        source,
    }
}
