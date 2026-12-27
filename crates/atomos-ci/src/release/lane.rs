// SPDX-License-Identifier: Apache-2.0

//! The lane on the publishing builder, `cargo xtask release request`: a
//! release build asked to be signed, and the signer's answer taken
//! ([decision 0115](../../../../docs/decisions/0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md)
//! §2 as amended on 2026-12-26).
//!
//! The lane reads the repository; the signer, on a host of its own, does
//! not. So the lane checks first what only the repository says: the build
//! attests the commit ([`exchange::released`]), its statement's version and
//! lock list are the ones the commit makes ([`Release::sourced`]), and the
//! publication's precondition holds ([`crate::release::held`]). Then it
//! hands the request to the signer's host through its outbox, which that
//! host reaches by SFTP alone (its transport, `atomos-release-transport`): nothing
//! reaches the signer, and the signer's host fetches.
//!
//! Each run of the lane says where the request is, and takes no step it
//! need not; it never waits. The first run writes the request
//! ([`Outcome::Requested`]); a run while the signer's host has not answered
//! says so ([`Outcome::Waiting`]) until [`ANSWER_WITHIN`] has passed since
//! the request was made, and then withdraws it and says the signer did not
//! answer ([`Refusal::Unanswered`]); a run that finds the answer has it
//! checked by the signer's own verifier against the release key's public
//! half in the repository -- every file the one written from the same
//! build, each signature verified -- and says it signed or why not.
//!
//! The outbox, the lane's group's and the transport account's alone:
//!
//! - `request/`, made whole as `request.part/` and moved into place, its
//!   directories `2770` and its files `0660`, set after each is made, so
//!   that the transport, another account of the group, can take and remove
//!   it whatever the lane's mask;
//! - `taken/`: the request, taken by the signer's host;
//! - `answer/`: the signer's answer, brought by the signer's host.
//!
//! A request of another commit, a request taken and an answer of another
//! commit give way to a new request.

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use atomos_release_record::exchange::{
    self, ANSWER, BUILD, COMMIT, KIND, REQUEST, Request, TAKEN, Unreleased,
};
use atomos_release_record::provenance::{Release, STATEMENT_FILE, Unattested};
use atomos_release_record::sums::SUMS;
use atomos_syscall_process::replacement::{self, Existing, Name};

use crate::process::Program;
use crate::release::held::{self, Held};
use crate::repository;

/// The release key's public half, in the repository's `docs/`: the
/// composite's `SubjectPublicKeyInfo`, a PEM block.
pub const PUBLIC_KEY: &str = "release-key.pem";

/// How long a request may wait for its answer before the lane withdraws
/// it: the transport's fetch every five minutes, the signer's and the
/// return's two minutes each, and room for the signer's host to be down
/// for a while, or the daily reconnect of its line.
pub const ANSWER_WITHIN: Duration = Duration::from_hours(1);

/// The release signer's program, as `cargo xtask setup --for
/// release-build` installs it on the publishing builder: its `verify`
/// checks an answer without the key.
pub const VERIFIER: &str = "/usr/local/libexec/atomos/atomos-release-signer";

/// The longest the verifier is given: it reads a few files and verifies
/// two signatures, well under a second.
pub const VERIFY_WITHIN: Duration = Duration::from_mins(1);

/// Why a release is not signed: a refusal, never a failure of the program.
#[derive(Debug, thiserror::Error)]
pub enum Refusal {
    /// The build is no release of the commit.
    #[error(transparent)]
    Unreleased(#[from] Unreleased),
    /// The signer's answer is no signature of the release, and why, as the
    /// verifier said it. It stays the commit's answer, said by every run,
    /// until a person removes it: asked again, the same build is answered
    /// the same way.
    #[error(
        "the answer is not taken: {0}; it stays the commit's answer until the outbox's `answer` is removed"
    )]
    Rejected(String),
    /// The signer's host did not answer in time.
    #[error(
        "the signer's host did not answer within {} min: the request is withdrawn, and the next run asks again",
        ANSWER_WITHIN.as_secs() / 60
    )]
    Unanswered,
}

impl From<Unattested> for Refusal {
    fn from(unattested: Unattested) -> Self {
        Self::Unreleased(Unreleased::Unattested(unattested))
    }
}

/// What a step of the lane could not do itself.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file or directory of the outbox could not be made, moved or
    /// removed.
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
    /// The verifier could not be started or waited for.
    #[error(transparent)]
    Program(#[from] crate::process::Error),
    /// The verifier ended otherwise than verified or rejected.
    #[error("the verifier ended with status {status}: {said}")]
    Verifier {
        /// Its status.
        status: i32,
        /// What it said.
        said: String,
    },
    /// What the commit makes the release's version and lock list could not
    /// be read from the repository.
    #[error("the commit's version and lock list could not be read")]
    Source(#[source] crate::release::build::Error),
}

/// Where a release stands after a run of the lane.
#[derive(Debug)]
pub enum Outcome {
    /// Signed: the answer's directory, checked.
    Signed(PathBuf),
    /// Checked, and not signed: held, and why.
    Held(Held),
    /// Not signed, and why.
    Refused(Refusal),
    /// Asked now: the request is in the outbox.
    Requested,
    /// Asked before, not answered yet: since when.
    Waiting(SystemTime),
}

/// What the lane is asked, and where.
#[derive(Debug, Clone)]
pub struct Asked<'a> {
    /// The repository: the commit, and the precondition read at it.
    pub root: &'a Path,
    /// Where the release key's public half is: the repository's `docs/`.
    pub keys: &'a Path,
    /// The revision to sign.
    pub revision: &'a str,
    /// The release build's directory.
    pub build: &'a Path,
    /// The outbox.
    pub outbox: &'a Path,
    /// The signer's verifier, `atomos-release-signer`, as it is started:
    /// its `verify` and its words follow.
    pub verifier: Program,
    /// The moment it is now.
    pub now: SystemTime,
}

/// A run of the lane: `asked`'s build checked, its request made, waited
/// for, or its answer taken.
///
/// # Errors
///
/// Where the outbox cannot be written, Git not asked, the commit's version
/// and lock list not read, or the verifier not run.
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
    let release = match exchange::released(asked.build, &commit)
        .map_err(Refusal::from)
        .and_then(|release| {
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
    let answer = asked.outbox.join(ANSWER);
    if answered(&answer).as_deref() == Some(commit.as_str()) {
        return checked(asked, &answer, &commit);
    }
    for pending in [REQUEST, TAKEN] {
        let directory = asked.outbox.join(pending);
        if answered(&directory).as_deref() == Some(commit.as_str()) {
            let since = fs::metadata(&directory)
                .and_then(|metadata| metadata.modified())
                .map_err(unwritten(&directory))?;
            if asked.now.duration_since(since).unwrap_or_default() < ANSWER_WITHIN {
                return Ok(Outcome::Waiting(since));
            }
            removed(&directory)?;
            return Ok(Outcome::Refused(Refusal::Unanswered));
        }
    }
    requested(asked.outbox, &commit, &release)?;
    Ok(Outcome::Requested)
}

/// The commit a request or an answer in `directory` names, where there is
/// one and it names one.
fn answered(directory: &Path) -> Option<String> {
    exchange::commit(&directory.join(COMMIT)).ok()
}

/// The answer in `answer` to `commit` checked by the verifier.
fn checked(asked: &Asked<'_>, answer: &Path, commit: &str) -> Result<Outcome, Error> {
    let said = asked
        .verifier
        .clone()
        .arg("verify")
        .arg(answer)
        .arg(asked.build)
        .arg(commit)
        .arg(asked.keys.join(PUBLIC_KEY))
        .current_dir(asked.root)
        .output(VERIFY_WITHIN)?;
    let errors = String::from_utf8_lossy(&said.errors).trim().to_owned();
    match said.exit.status() {
        0 => Ok(Outcome::Signed(answer.to_owned())),
        1 => Ok(Outcome::Refused(Refusal::Rejected(
            errors.lines().last().unwrap_or_default().to_owned(),
        ))),
        status => Err(Error::Verifier {
            status,
            said: errors,
        }),
    }
}

/// The request of `commit` for `release` made in `outbox`, in place of
/// whatever request, taken request or answer was there.
fn requested(outbox: &Path, commit: &str, release: &Release) -> Result<(), Error> {
    for gone in [ANSWER, TAKEN] {
        removed(&outbox.join(gone))?;
    }
    let part = outbox.join(exchange::part(REQUEST));
    removed(&part)?;
    handed(&part, None)?;
    let build = part.join(BUILD);
    handed(&build, None)?;
    handed(&build.join(SUMS), Some(&release.bytes()))?;
    handed(
        &build.join(STATEMENT_FILE),
        Some(release.statement().written().as_bytes()),
    )?;
    handed(&part.join(COMMIT), Some(format!("{commit}\n").as_bytes()))?;
    handed(
        &part.join(KIND),
        Some(format!("{}\n", Request::SIGN_RELEASE).as_bytes()),
    )?;
    let request = outbox.join(REQUEST);
    removed(&request)?;
    replacement::moved(Name::path(&part), Name::path(&request), Existing::Replaced)
        .map_err(unwritten(&request))
}

/// A directory of the request made at `path`, or a file of `bytes`, and
/// then given the group's modes -- a directory `2770`, a file `0660` --
/// set after it is made, so that no mask of the lane's applies.
fn handed(path: &Path, bytes: Option<&[u8]>) -> Result<(), Error> {
    let mode = if let Some(bytes) = bytes {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .and_then(|mut file| file.write_all(bytes))
            .map_err(unwritten(path))?;
        0o660
    } else {
        fs::create_dir(path).map_err(unwritten(path))?;
        0o2770
    };
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(unwritten(path))
}

/// `path` removed, a directory with all it holds, where it is there.
fn removed(path: &Path) -> Result<(), Error> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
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
