// SPDX-License-Identifier: Apache-2.0

//! The lane on the publishing builder, `cargo xtask __release request`: a
//! release build asked to be signed with the owner's one key, the answer he
//! brings back taken, and the signed release laid out whole for the web
//! space ([decision 0115](../../../../docs/decisions/0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md)
//! as amended on 2026-12-28; D-20261227-1526-9).
//!
//! The lane reads the repository; the owner's signing command, at his own
//! computer, does not, and no machine fetches from the builder or reaches
//! his computer. So the lane checks first what only the repository
//! says: the build attests the commit ([`exchange::released`]), its
//! statement's version and lock list are the ones the commit makes
//! ([`Release::sourced`]), and the publication's precondition holds
//! ([`crate::release::held`]). Then it writes the request into its outbox
//! -- the build's list, statement and the claims its tested run answered,
//! as the release VM's build wrote them beside its list ([`CLAIMS`]), which
//! the signing command takes only as the statement records them -- for the
//! owner to copy to his own computer and sign there himself, and he copies
//! the answer back beside it.
//!
//! Each run of the lane says where the request is, and takes no step it
//! need not; it never waits. The first run writes the request
//! ([`Outcome::Requested`]); a run while no answer of the commit is there
//! says so ([`Outcome::Waiting`]) for as long as the request stands -- a
//! person carries it, whenever he comes to; a run that finds the answer has
//! it checked by the signer's own verifier against the release key's public
//! half in the repository -- every file the one written from the same
//! build, each signature verified -- and, where it signs the release, lays
//! the signed release out whole ([`Outcome::Signed`]) or says why not.
//!
//! The outbox, the lane's own directory:
//!
//! - [`REQUEST`]: the request, made whole as `request.part/` and moved into
//!   place, which the owner copies to his own computer;
//! - [`ANSWER`]: the signing command's answer, which the owner copies back as
//!   `answer.part/` and moves into place, as every writer of the exchange
//!   makes what it hands over whole before its name is the one read;
//! - [`RELEASE`]: the signed release, laid out whole as `release.part/` and
//!   moved into place: the build's artefacts, each held to the list's sum
//!   as it is laid, the list, `CHECKS.txt`, the statement and the two
//!   signatures -- the directory copied as it is to the web space.
//!
//! A request of another commit gives way to a new request, and so does an
//! answer of another commit whose release is laid out. Any other answer of
//! another commit does not: it may be a signature the owner carried back
//! while a newer build came, and the lane removes no signature it has not
//! laid out. While it stands the lane asks nothing new and says so
//! ([`Refusal::Stale`]); the lane run for that commit lays it out, or a
//! person removes it.

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_release_record::checks::{CHECKS, statement_name};
use atomos_release_record::claims::CLAIMS;
use atomos_release_record::exchange::{
    self, ANSWER, BUILD, COMMIT, KIND, REQUEST, Request, SIGNED, Unreleased,
};
use atomos_release_record::provenance::{Release, STATEMENT_FILE, Unattested};
use atomos_release_record::sums::{Digest, SUMS};
use atomos_syscall_process::replacement::{self, Attributes, Existing, Name};

use crate::process::Program;
use crate::release::held::{self, Held};
use crate::repository;

/// The release key's public half, in the repository's `docs/`: the
/// composite's `SubjectPublicKeyInfo`, a PEM block.
pub const PUBLIC_KEY: &str = "release-key.pem";

/// The signed release, laid out in the outbox.
pub const RELEASE: &str = "release";

/// The longest the verifier is given: the release signer of the commit
/// compiled by Cargo where the checkout has not built it yet -- a few
/// minutes on the publishing builder, the first time a commit is asked --
/// and then a few files read and two signatures verified, well under a
/// second.
pub const VERIFY_WITHIN: Duration = Duration::from_mins(30);

/// The mode of a directory of the laid-out release: what a web space
/// serves is readable by all, and written by the lane alone.
const LAID_DIRECTORY: u32 = 0o755;

/// The mode of a file of the laid-out release.
const LAID_FILE: u32 = 0o644;

/// The release signer's verifier as the lane runs it: the signer of the
/// repository's own commit, built from it by Cargo in the checkout the
/// lane runs in, its `verify` and its words to follow. No program is
/// installed on the publishing builder for it, and the one that checks an
/// answer is the one the commit holds.
#[must_use]
pub fn verifier() -> Program {
    Program::cargo().args([
        "run",
        "--quiet",
        "--locked",
        "--package",
        "atomos-release-signer",
        "--bin",
        "atomos-release-signer",
        "--",
    ])
}

atomos_error::error! {
    /// Why a release is not signed: a refusal, never a failure of the program.
    #[derive(Debug)]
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
        /// An artefact of the build is not the one its signed list names: the
        /// build changed after it was asked about, and nothing is laid out.
        #[error(
            "the build's artefacts are not the ones its signed list names, so nothing is laid out: {said}"
        )]
        Altered {
            /// The laid-out copies whose sums differ from the list's, each a
            /// line as the list writes one.
            said: String,
        },
        /// The checkout is at another commit than the one asked: the answer is
        /// checked only by the signer and the public half of the commit it
        /// answers, which another commit's tree does not hold.
        #[error(
            "the checkout is at {head}, not at the commit asked: its answer is checked by the release signer and the public half of that commit alone, in a checkout of it; the answer stays"
        )]
        Elsewhere {
            /// The commit the checkout is at.
            head: String,
        },
        /// The checkout differs from its commit: what the verifier is built
        /// from, or the public half it reads, would not be the commit's.
        #[error(
            "the checkout differs from its commit ({said}): its answer is checked by the release signer and the public half of the commit as it is, in a checkout without changes; the answer stays"
        )]
        Changed {
            /// What Git says differs, its first path.
            said: String,
        },
        /// An answer of another commit stands in the outbox: no new request is
        /// made over it, as none removes a signature the owner carried back.
        #[error(
            "the outbox holds the answer of {answered}: the lane run for that commit lays it out, or a person removes the outbox's `answer`; until then no request is made"
        )]
        Stale {
            /// The commit it answers.
            answered: String,
        },
    }
}

impl From<Unattested> for Refusal {
    fn from(unattested: Unattested) -> Self {
        Self::Unreleased(Unreleased::Unattested(unattested))
    }
}

atomos_error::error! {
    /// What a step of the lane could not do itself.
    #[derive(Debug)]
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
        /// A laid-out copy of an artefact could not be read to be summed.
        #[error("{} could not be read", path.display())]
        Unread {
            /// It.
            path: PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// The verifier could not be started or waited for.
        #[error(transparent)]
        Program(#[from] atomos_syscall_process::supervision::Error),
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
}

/// Where a release stands after a run of the lane.
#[derive(Debug)]
pub enum Outcome {
    /// Signed, and laid out: the release's directory.
    Signed(PathBuf),
    /// Checked, and not signed: held, and why.
    Held(Held),
    /// Not signed, and why.
    Refused(Refusal),
    /// Asked now: the request, in the outbox, to be carried.
    Requested(PathBuf),
    /// Asked before, not answered yet: the request, still to be carried
    /// or its answer still to be carried back.
    Waiting(PathBuf),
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
    /// its `verify` and its words follow ([`verifier`]).
    pub verifier: Program,
}

/// A run of the lane: `asked`'s build checked, its request made, said to
/// wait, or its answer taken and the release laid out.
///
/// # Errors
///
/// Where the outbox cannot be written, Git not asked, the commit's version
/// and lock list not read, the verifier not run, or a laid-out copy not
/// read.
pub fn request(asked: &Asked<'_>) -> Result<Outcome, Error> {
    // What the lane lays is read as every release file is, whatever mask
    // it runs under: its directories made `0755` less this mask, as the
    // build leaves its own (`build::build`).
    let _ = atomos_syscall_process::process::umask(0o022);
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
    match answered(&answer) {
        Some(answered) if answered == commit => {
            return checked(asked, &answer, &commit, &release);
        }
        Some(answered) if !laid_out(asked.outbox) => {
            return Ok(Outcome::Refused(Refusal::Stale { answered }));
        }
        Some(_) | None => {}
    }
    // The claims the release VM's build wrote of its tested run, carried
    // as they are: the signing command holds them to the statement.
    let claims = match exchange::read(&asked.build.join(CLAIMS)) {
        Ok(claims) => claims,
        Err(unreleased) => return Ok(Outcome::Refused(Refusal::Unreleased(unreleased))),
    };
    let request = asked.outbox.join(REQUEST);
    let asking = asking(&commit, &release, claims);
    if standing(&request, &asking) {
        return Ok(Outcome::Waiting(request));
    }
    requested(asked.outbox, &asking)?;
    Ok(Outcome::Requested(request))
}

/// The files of the request of `commit` for `release` and its tested run's
/// `claims`, each its path in the request and its bytes, in the order
/// [`exchange::REQUESTED`] names them.
fn asking(commit: &str, release: &Release, claims: Vec<u8>) -> Vec<(String, Vec<u8>)> {
    vec![
        (
            KIND.to_owned(),
            format!("{}\n", Request::SIGN_RELEASE).into_bytes(),
        ),
        (COMMIT.to_owned(), format!("{commit}\n").into_bytes()),
        (format!("{BUILD}/{SUMS}"), release.bytes()),
        (
            format!("{BUILD}/{STATEMENT_FILE}"),
            release.statement().written().into_bytes(),
        ),
        (format!("{BUILD}/{CLAIMS}"), claims),
    ]
}

/// Whether the request in `request` is the one `asking` makes, file for
/// file: a request that stands waits to be carried, and one changed since
/// it was written -- or of another commit, or half there -- gives way to
/// the one the lane writes now.
fn standing(request: &Path, asking: &[(String, Vec<u8>)]) -> bool {
    asking
        .iter()
        .all(|(name, bytes)| exchange::read(&request.join(name)).is_ok_and(|read| read == *bytes))
}

/// `line` without the label atomos-output writes before a command's last
/// word where nothing is drawn ([`atomos_output::ERROR`]): the verifier's
/// words alone.
fn unlabelled(line: &str) -> &str {
    line.strip_prefix(atomos_output::ERROR)
        .and_then(|rest| rest.strip_prefix(' '))
        .unwrap_or(line)
}

/// Whether the answer in `outbox` is laid out: its two signatures the ones
/// of the release there, byte for byte.
fn laid_out(outbox: &Path) -> bool {
    SIGNED.iter().all(|name| {
        let signature = exchange::signature(name);
        match (
            exchange::read(&outbox.join(ANSWER).join(&signature)),
            exchange::read(&outbox.join(RELEASE).join(&signature)),
        ) {
            (Ok(answered), Ok(laid)) => answered == laid,
            _ => false,
        }
    })
}

/// The commit a request or an answer in `directory` names, where there is
/// one and it names one.
fn answered(directory: &Path) -> Option<String> {
    exchange::commit(&directory.join(COMMIT)).ok()
}

/// The answer in `answer` to `commit` taken into the release's part, there
/// checked by the verifier, and the release it signs laid out: what is laid
/// out is the very bytes checked, in the lane's own directory, whatever is
/// moved into the outbox's `answer` meanwhile.
fn checked(
    asked: &Asked<'_>,
    answer: &Path,
    commit: &str,
    release: &Release,
) -> Result<Outcome, Error> {
    if let Some(refusal) = elsewhere(asked.root, commit)? {
        return Ok(Outcome::Refused(refusal));
    }
    let part = asked.outbox.join(exchange::part(RELEASE));
    removed(&part)?;
    made(&part)?;
    if let Some(refusal) = taken(answer, &part, release)? {
        removed(&part)?;
        return Ok(Outcome::Refused(refusal));
    }
    let said = match asked
        .verifier
        .clone()
        .arg("verify")
        .arg(&part)
        .arg(asked.build)
        .arg(commit)
        .arg(asked.keys.join(PUBLIC_KEY))
        .current_dir(asked.root)
        .output(VERIFY_WITHIN)
    {
        Ok(said) => said,
        Err(error) => {
            removed(&part)?;
            return Err(error.into());
        }
    };
    let errors = String::from_utf8_lossy(&said.errors).trim().to_owned();
    match said.exit.status() {
        0 => laid(asked, &part, release),
        1 => {
            removed(&part)?;
            Ok(Outcome::Refused(Refusal::Rejected(
                unlabelled(errors.lines().last().unwrap_or_default()).to_owned(),
            )))
        }
        status => {
            removed(&part)?;
            Err(Error::Verifier {
                status,
                said: errors,
            })
        }
    }
}

/// Why the checkout at `root` is not `commit` as it is, where it is not:
/// its `HEAD` another commit, or a file of it changed, added or removed --
/// the verifier is built from it and the public half read in it, each the
/// commit's only so.
///
/// # Errors
///
/// Git could not answer.
fn elsewhere(root: &Path, commit: &str) -> Result<Option<Refusal>, Error> {
    let head = repository::asked(
        root,
        &["rev-parse", "--verify", "--quiet", "HEAD^{commit}"],
        None,
    )?;
    let head = String::from_utf8_lossy(&head).trim().to_owned();
    if head != commit {
        return Ok(Some(Refusal::Elsewhere { head }));
    }
    let status = repository::asked(
        root,
        &[
            "--no-optional-locks",
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
        ],
        None,
    )?;
    Ok(status
        .split(|byte| *byte == 0)
        .find(|entry| !entry.is_empty())
        .map(|entry| Refusal::Changed {
            said: String::from_utf8_lossy(entry).into_owned(),
        }))
}

/// The files of the answer in `answer` the verifier reads -- the commit, the
/// list, `CHECKS.txt`, the statement and the two signatures -- copied into
/// `part`, each read whole and bounded, a link refused unread
/// ([`exchange::read`]).
///
/// [`Refusal::Rejected`] where a file of the answer is not there or not
/// read.
///
/// # Errors
///
/// Where a copy cannot be written.
fn taken(answer: &Path, part: &Path, release: &Release) -> Result<Option<Refusal>, Error> {
    let mut names: Vec<String> = vec![
        COMMIT.to_owned(),
        SUMS.to_owned(),
        CHECKS.to_owned(),
        statement_name(release.statement()),
    ];
    names.extend(SIGNED.iter().map(|name| exchange::signature(name)));
    for name in &names {
        let bytes = match exchange::read(&answer.join(name)) {
            Ok(bytes) => bytes,
            Err(unreleased) => {
                return Ok(Some(Refusal::Rejected(atomos_error::said(&unreleased))));
            }
        };
        let copy = part.join(name);
        written(&copy, &bytes)?;
    }
    Ok(None)
}

/// The release `release`, whose verified answer is in `part`, laid out
/// whole in the outbox as [`RELEASE`], in place of whatever was there: the
/// answer's commit taken out, the build's artefacts copied in, the copies
/// held to the list's sums, each the SHA-256 of atomos's own code
/// ([`Digest::of_file`]); and the request, answered, removed.
fn laid(asked: &Asked<'_>, part: &Path, release: &Release) -> Result<Outcome, Error> {
    removed(&part.join(COMMIT))?;
    let mut altered = Vec::new();
    for listed in release.entries() {
        let laid = part.join(&listed.name);
        copied(&asked.build.join(&listed.name), &laid)?;
        let digest = Digest::of_file(&laid).map_err(|source| Error::Unread {
            path: laid.clone(),
            source,
        })?;
        if digest != listed.digest {
            altered.push(format!("{digest}  {}", listed.name));
        }
    }
    if !altered.is_empty() {
        removed(part)?;
        return Ok(Outcome::Refused(Refusal::Altered {
            said: altered.join("\n"),
        }));
    }
    let laid_out = asked.outbox.join(RELEASE);
    removed(&laid_out)?;
    replacement::moved(Name::path(part), Name::path(&laid_out), Existing::Replaced)
        .map_err(unwritten(&laid_out))?;
    removed(&asked.outbox.join(REQUEST))?;
    Ok(Outcome::Signed(laid_out))
}

/// The request `asking` made in `outbox`, in place of whatever request or
/// half-made part was there, and of an answer of no commit or one laid
/// out.
fn requested(outbox: &Path, asking: &[(String, Vec<u8>)]) -> Result<(), Error> {
    removed(&outbox.join(ANSWER))?;
    let part = outbox.join(exchange::part(REQUEST));
    removed(&part)?;
    made(&part)?;
    made(&part.join(BUILD))?;
    for (name, bytes) in asking {
        let path = part.join(name);
        written(&path, bytes)?;
    }
    let request = outbox.join(REQUEST);
    removed(&request)?;
    replacement::moved(Name::path(&part), Name::path(&request), Existing::Replaced)
        .map_err(unwritten(&request))
}

/// A directory made at `path`, readable by all: what the owner carries or
/// copies to the web space is read by whoever he copies it as. Its mode is
/// [`LAID_DIRECTORY`] less the mask [`request`] fixes, `022`: that mode.
fn made(path: &Path) -> Result<(), Error> {
    fs::DirBuilder::new()
        .mode(LAID_DIRECTORY)
        .create(path)
        .map_err(unwritten(path))
}

/// The file at `from` copied to a file made at `to`, never in place of
/// another: no artefact stands in for a file of the answer laid beside it.
fn copied(from: &Path, to: &Path) -> Result<(), Error> {
    let mut source = fs::File::open(from).map_err(unwritten(to))?;
    laid_file(to, |mut file| {
        std::io::copy(&mut source, &mut file).map(drop)
    })
}

/// A file of `bytes` made at `path`, never in place of another.
fn written(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    laid_file(path, |mut file| file.write_all(bytes))
}

/// A file made at `path`, never in place of another, of what `contents`
/// writes, and given [`LAID_FILE`] whatever the lane's mask
/// ([`replacement::replace`]).
fn laid_file(
    path: &Path,
    contents: impl FnOnce(&fs::File) -> Result<(), std::io::Error>,
) -> Result<(), Error> {
    replacement::replace(
        path,
        Attributes::mode(LAID_FILE),
        Existing::Refused,
        contents,
    )
    .map_err(unwritten(path))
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

#[cfg(test)]
mod tests {
    use super::{unlabelled, verifier};

    /// Verifies: REQ-SIGN-205. Technique: partition -- a line with the
    /// label, with none, and with words like it that are not it. Oracle:
    /// atomos-output's `error`, which writes the label and a space before a
    /// command's last word.
    #[test]
    fn the_verifier_s_words_are_taken_without_their_label() {
        assert_eq!(unlabelled("error: refused: why"), "refused: why");
        for line in ["refused: why", "error:refused", "errors: refused", "error"] {
            assert_eq!(unlabelled(line), line, "{line}");
        }
    }

    /// Verifies: REQ-SIGN-205. Technique: specification. Oracle: docs/ci.md,
    /// "The release's exchange": the verifier is the release signer of the
    /// checkout's commit, built by Cargo with the lock list as it is, its
    /// `verify` to follow.
    #[test]
    fn the_verifier_is_the_signer_of_the_checkout_built_by_cargo_with_its_lock_list() {
        let said = verifier().said();
        assert!(
            said.ends_with(
                "run --quiet --locked --package atomos-release-signer --bin atomos-release-signer --"
            ),
            "{said}"
        );
    }
}
