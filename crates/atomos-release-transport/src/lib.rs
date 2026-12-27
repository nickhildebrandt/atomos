// SPDX-License-Identifier: Apache-2.0

//! The transport between the publishing builder and the signer's host,
//! run on the signer's host as an account of its own, never with the key
//! (decision 0115, §2, as amended on 2026-12-26): `atomos-release-transport
//! fetch` takes the one build's request from the builder's outbox into the
//! signer's exchange directory, and `atomos-release-transport return`
//! brings the signer's answer back to it.
//!
//! A program of its own, small on purpose: the signer's host builds
//! nothing and runs nothing it does not need, so the transport links the
//! release's records, a lock and a name moved the one way, and nothing of
//! the CI's driver; its whole closure is a golden list its tests hold.
//!
//! The signer's host starts every connection; nothing reaches it. It
//! speaks SFTP to the builder, OpenSSH's `sftp` started with a batch of
//! commands on its standard input ([`Sftp`]), its one program: on the
//! builder, the transport's account is held by sshd to
//! `internal-sftp` in a directory of its own (`ci/jobs/sshd_config.d/`), so
//! that it can do nothing but read and write the outbox -- no shell, no
//! command, no forwarding. Every connection is non-interactive and holds
//! the builder to the host key it is known by.
//!
//! A fetch is a claim and four files: the request renamed to
//! [`TAKEN`] on the builder, so that it is fetched once; what it asks, its
//! commit, list and statement fetched by their names into the exchange's
//! `request.part/`; and that, once whole, moved into place as `request/`,
//! which starts the signer. What arrived is given the exchange's modes
//! (a directory `0770`, a file `0640`), whatever the builder's files
//! allowed, so that the signer, another account of the group, reads it:
//! the group is the exchange's, whose set-group-ID bit gives it to all
//! that is made in it, and the transport never sets that bit itself, as
//! its unit refuses it (`RestrictSUIDSGID=`; a `2770` was refused there
//! with EPERM and no request was ever fetched, the deployed pair,
//! 2026-12-27).
//! Nothing is fetched while a request of the last one is still on the
//! signer's host. A return takes the answer as [`RETURNING`], puts each of
//! its files, named as an answer's files are, into a part of the builder's
//! outbox named for its commit, renames that to [`ANSWER`], removes the
//! request it took, and then the answer it brought. Every fetch returns an
//! answer still here first, so that a return that failed, or whose unit
//! did not start, is done by the next fetch.
//!
//! A fetch and a return run one at a time: each holds the exchange
//! directory's lock (`flock(2)`, taken without waiting), and one that
//! finds it held does nothing ([`Fetched::Busy`], [`Returned::Busy`]).
//!
//! A request that lies on the signer's host unanswered past [`STALLED`] --
//! the signer did not start, or failed each time it was started -- is
//! said, never repaired here: a signer stopped mid-way takes its request
//! up again itself when its path unit starts it again, and one that fails
//! every time says why in its unit's journal, which the error names.
//!
//! The unit that runs it bounds every file it writes (`LimitFSIZE=`), so
//! that a builder that offered more than a request holds fills nothing;
//! what arrived is then read as the signer reads it, bounded again, and
//! none of it a link. Its time is bounded by its unit too
//! (`TimeoutStartSec=`), and each connection by `sftp`'s own bounds
//! ([`CONNECT`], the server's liveness asked every 15 s).

#![forbid(unsafe_code)]

pub mod command;

use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use atomos_release_record::exchange::{
    self, ANSWER, COMMIT, REQUEST, REQUESTED, RETURNING, SIGNING, TAKEN, Unreleased,
};
use atomos_release_record::sums::valid_name;
use atomos_syscall_process::locked::Locked;
use atomos_syscall_process::replacement::{self, Existing, Name};

/// How long a connection may take to be made.
pub const CONNECT: Duration = Duration::from_secs(10);

/// How long a request may lie on the signer's host unanswered before a
/// fetch says the signer stalled: the signer's path unit starts it on the
/// request's arrival and its unit is bounded at two minutes
/// (`atomos-release-sign.{path,service}`), so a request there longer was
/// never answered.
pub const STALLED: Duration = Duration::from_mins(10);

/// What the builder's SFTP server is told, for the transport's account
/// alone (`ForceCommand` of `ci/jobs/sshd_config.d/atomos-release.conf`,
/// and the tests' local server): every file and directory it makes is the
/// outbox's group's (`-u 0007`), so that the lane, of that group, removes
/// an answer it brought; and it answers only the requests a fetch and a
/// return make (`-p`, sftp-server(8)) -- no link made or read, no mode or
/// owner changed, nothing copied on the server.
pub const SERVED: [&str; 4] = [
    "-u",
    "0007",
    "-p",
    "open,close,read,write,lstat,fstat,stat,opendir,readdir,realpath,expand-path,limits,mkdir,rmdir,remove,rename,posix-rename",
];

/// The mode a fetched request's directories are given: the transport's
/// and the exchange's group's, and no set-group-ID bit, which the
/// transport's unit refuses to set (`RestrictSUIDSGID=`).
pub const FETCHED: u32 = 0o770;

/// The publishing builder, as the signer's host reaches it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Builder {
    /// Over SSH: `account@host`, the transport's key, and the known hosts
    /// the builder's key is held to.
    Remote {
        /// `account@host`.
        destination: String,
        /// The transport's private key.
        identity: PathBuf,
        /// The builder's host key.
        known_hosts: PathBuf,
    },
    /// A local SFTP server standing for the builder, started in its outbox
    /// as the builder's sshd starts it ([`SERVED`]; `sftp -D`,
    /// `sftp-server -d`): the tests' fake builder.
    Local {
        /// The `sftp-server` program.
        server: PathBuf,
        /// The outbox it serves.
        outbox: PathBuf,
    },
}

impl Builder {
    /// `sftp`, given `batch`, connected to the builder, in `local`: the
    /// batch names the builder's files relative to its outbox and the
    /// signer's host's relative to `local`.
    #[must_use]
    pub fn sftp(&self, batch: &str, local: &Path) -> Sftp {
        let mut arguments: Vec<OsString> = vec!["-b".into(), "-".into()];
        match self {
            Self::Remote {
                destination,
                identity,
                known_hosts,
            } => {
                for option in [
                    "BatchMode=yes".to_owned(),
                    "StrictHostKeyChecking=yes".to_owned(),
                    format!("UserKnownHostsFile={}", known_hosts.display()),
                    "IdentitiesOnly=yes".to_owned(),
                    format!("IdentityFile={}", identity.display()),
                    format!("ConnectTimeout={}", CONNECT.as_secs()),
                    "ServerAliveInterval=15".to_owned(),
                    "ServerAliveCountMax=4".to_owned(),
                ] {
                    arguments.extend(["-o".into(), option.into()]);
                }
                arguments.extend(["--".into(), destination.into()]);
            }
            Self::Local { server, outbox } => arguments.extend([
                "-D".into(),
                format!(
                    "{} {} -d {}",
                    server.display(),
                    SERVED.join(" "),
                    outbox.display()
                )
                .into(),
            ]),
        }
        Sftp {
            arguments,
            local: local.to_owned(),
            batch: batch.as_bytes().to_vec(),
        }
    }
}

/// OpenSSH's `sftp`, as the transport starts it: its arguments, the
/// directory it runs in and the batch on its standard input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sftp {
    arguments: Vec<OsString>,
    local: PathBuf,
    batch: Vec<u8>,
}

/// What `sftp` ended with: its status and what it said on its standard
/// error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ended {
    /// Its status, or -1 where a signal ended it.
    pub status: i32,
    /// What it said.
    pub errors: Vec<u8>,
}

impl Sftp {
    /// The command line, as a person would type it.
    #[must_use]
    pub fn said(&self) -> String {
        std::iter::once("sftp".into())
            .chain(
                self.arguments
                    .iter()
                    .map(|argument| argument.to_string_lossy()),
            )
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Run to its end, its batch on its standard input, what it says on
    /// its standard output dropped and on its standard error kept, in an
    /// environment of `PATH` alone.
    ///
    /// # Errors
    ///
    /// Where it could not be started or waited for.
    pub fn run(&self) -> Result<Ended, std::io::Error> {
        use std::io::Write as _;
        use std::process::Stdio;

        #[expect(
            clippy::disallowed_methods,
            reason = "the transport's one program, OpenSSH's sftp, started once per connection by the signer's host's small transport, which links no starter of the CI's driver (decision 0115 as amended 2026-12-26: nothing of the driver on the key's host)"
        )]
        let mut command = std::process::Command::new("sftp");
        let mut child = command
            .args(&self.arguments)
            .current_dir(&self.local)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;
        // The batch is a few lines, under the pipe's buffer: written whole
        // before sftp reads it, and the pipe closed so that it ends. An sftp
        // that ended before it read it -- the builder not reached -- says
        // why itself, on its standard error.
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(&self.batch);
        }
        let ended = child.wait_with_output()?;
        Ok(Ended {
            status: ended.status.code().unwrap_or(-1),
            errors: ended.stderr,
        })
    }
}

/// What a fetch did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fetched {
    /// A request, of the commit, is in the exchange.
    Request(String),
    /// The builder offered none.
    Nothing,
    /// The last request is still being signed, or another fetch or a
    /// return holds the exchange.
    Busy,
}

/// What a return did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Returned {
    /// The answer to the commit is on the builder.
    Answer(String),
    /// There was no answer to return.
    Nothing,
    /// A fetch or another return holds the exchange, and returns what is
    /// there.
    Busy,
}

/// Why a fetch or a return did not.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file or directory of the exchange could not be made, moved or
    /// removed.
    #[error("{} could not be written", path.display())]
    Unwritten {
        /// It.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// `sftp` could not be started or waited for.
    #[error("sftp could not be started or waited for")]
    Unstarted(#[source] std::io::Error),
    /// `sftp` did not do the batch.
    #[error("sftp ended with status {status}: {said}")]
    Sftp {
        /// Its status.
        status: i32,
        /// What it said.
        said: String,
    },
    /// The builder offered part of a request.
    #[error("the builder offered no whole request: {missing} is not in it")]
    Partial {
        /// The first file missing.
        missing: &'static str,
    },
    /// What the builder offered is no request.
    #[error("the builder offered no request of a commit: {0}")]
    Unrequested(String),
    /// The answer holds a file no answer holds.
    #[error("the answer holds {0:?}, which is no file of an answer")]
    Unnamed(String),
    /// A request lay unanswered past [`STALLED`]: the signer did not start
    /// or did not end. Detected and said, never repaired here.
    #[error(
        "a request has lain in {} for {since_secs} s and was never answered: the signer's unit's journal says why (atomos-release-sign.service); remove it to go on",
        request.display()
    )]
    Stalled {
        /// The request: as fetched, or as the signer took it.
        request: PathBuf,
        /// How long, in seconds.
        since_secs: u64,
    },
    /// The signer's answer names no commit, so that the builder could not
    /// tell what it answers. Detected and said, never repaired here.
    #[error(
        "the signer's answer in {} names no commit, so the builder could not tell what it answers: the signer's unit's journal says why (atomos-release-sign.service); remove it to go on",
        returning.display()
    )]
    Uncommitted {
        /// The answer, as the return took it.
        returning: PathBuf,
        /// Why its commit was not read.
        #[source]
        why: Unreleased,
    },
}

/// A fetch at `now`: an answer still here returned first; then the
/// builder's request taken into `exchange`. A request that lay here
/// unanswered longer than [`STALLED`] is said, and left as it is.
///
/// # Errors
///
/// [`Error`]: the exchange not written, the builder not reached, what it
/// offered no request, an answer naming no commit, or the signer stalled.
pub fn fetch(builder: &Builder, exchange: &Path, now: SystemTime) -> Result<Fetched, Error> {
    let Some(_held) = held(exchange)? else {
        return Ok(Fetched::Busy);
    };
    given_back(builder, exchange)?;
    for name in [REQUEST, SIGNING] {
        let request = exchange.join(name);
        let Ok(since) = fs::symlink_metadata(&request).and_then(|metadata| metadata.modified())
        else {
            continue;
        };
        let since = now.duration_since(since).unwrap_or_default();
        if since >= STALLED {
            return Err(Error::Stalled {
                request,
                since_secs: since.as_secs(),
            });
        }
        return Ok(Fetched::Busy);
    }
    let part = exchange.join(exchange::part(REQUEST));
    removed(&part)?;
    let build = part.join(exchange::BUILD);
    for directory in [&part, &build] {
        fs::create_dir(directory).map_err(unwritten(directory))?;
    }
    let mut batch = format!("-rename {REQUEST} {TAKEN}\n");
    for name in REQUESTED {
        let _ = writeln!(
            batch,
            "-get {TAKEN}/{name} {}/{name}",
            exchange::part(REQUEST)
        );
    }
    sftp(builder, &batch, exchange)?;
    let arrived: Vec<bool> = REQUESTED
        .iter()
        .map(|name| fs::symlink_metadata(part.join(name)).is_ok_and(|metadata| metadata.is_file()))
        .collect();
    if arrived.iter().all(|arrived| !arrived) {
        removed(&part)?;
        return Ok(Fetched::Nothing);
    }
    if let Some(missing) = REQUESTED
        .iter()
        .zip(&arrived)
        .find_map(|(name, arrived)| (!arrived).then_some(*name))
    {
        removed(&part)?;
        return Err(Error::Partial { missing });
    }
    // The exchange's modes, whatever the builder's files allowed: `get`
    // gives a file the mode the builder's had.
    let mut modes = vec![(part.clone(), FETCHED), (build, FETCHED)];
    modes.extend(REQUESTED.iter().map(|name| (part.join(name), 0o640)));
    for (path, mode) in &modes {
        fs::set_permissions(path, fs::Permissions::from_mode(*mode)).map_err(unwritten(path))?;
    }
    let commit = match exchange::commit(&part.join(COMMIT)) {
        Ok(commit) => commit,
        Err(unreleased) => {
            removed(&part)?;
            return Err(Error::Unrequested(atomos_error::said(&unreleased)));
        }
    };
    moved(&part, &exchange.join(REQUEST))?;
    Ok(Fetched::Request(commit))
}

/// A return: the signer's answer in `exchange` taken and brought to the
/// builder.
///
/// # Errors
///
/// [`Error`]: the exchange not written, the builder not reached, the
/// answer no answer, or one naming no commit.
pub fn give_back(builder: &Builder, exchange: &Path) -> Result<Returned, Error> {
    let Some(_held) = held(exchange)? else {
        return Ok(Returned::Busy);
    };
    given_back(builder, exchange)
}

/// The exchange directory's lock, where nobody holds it: `None` where a
/// fetch or a return does.
fn held(exchange: &Path) -> Result<Option<Locked>, Error> {
    let directory = fs::File::open(exchange).map_err(unwritten(exchange))?;
    // Another's hold is `EWOULDBLOCK`, as `flock(2)` says it.
    match Locked::try_exclusive(directory).map_err(std::io::Error::from) {
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
        taken => taken.map(Some).map_err(unwritten(exchange)),
    }
}

/// The signer's answer in `exchange`, or one a return took before, brought
/// to the builder, under the exchange's lock.
fn given_back(builder: &Builder, exchange: &Path) -> Result<Returned, Error> {
    let answer = exchange.join(ANSWER);
    let returning = exchange.join(RETURNING);
    if fs::symlink_metadata(&returning).is_err() && fs::symlink_metadata(&answer).is_ok() {
        moved(&answer, &returning)?;
    }
    if fs::symlink_metadata(&returning).is_err() {
        return Ok(Returned::Nothing);
    }
    returned(builder, exchange).map(Returned::Answer)
}

/// The answer taken in `exchange` brought to the builder, then removed
/// here: the commit it answers.
fn returned(builder: &Builder, exchange: &Path) -> Result<String, Error> {
    let returning = &exchange.join(RETURNING);
    let commit = exchange::directory(returning)
        .and_then(|()| exchange::commit(&returning.join(COMMIT)))
        .map_err(|why| Error::Uncommitted {
            returning: returning.clone(),
            why,
        })?;
    let mut names: Vec<String> = Vec::new();
    for entry in fs::read_dir(returning).map_err(unwritten(returning))? {
        let name = entry
            .map_err(unwritten(returning))?
            .file_name()
            .to_string_lossy()
            .into_owned();
        if !valid_name(&name) {
            return Err(Error::Unnamed(name));
        }
        names.push(name);
    }
    names.sort();
    let part = format!("{ANSWER}-{commit}.part");
    let mut batch = format!("-mkdir {part}\n");
    for name in &names {
        let _ = writeln!(batch, "put {RETURNING}/{name} {part}/{name}");
    }
    let _ = writeln!(batch, "rename {part} {ANSWER}");
    for name in REQUESTED.iter().rev() {
        let _ = writeln!(batch, "-rm {TAKEN}/{name}");
    }
    let _ = writeln!(batch, "-rmdir {TAKEN}/{}", exchange::BUILD);
    let _ = writeln!(batch, "-rmdir {TAKEN}");
    sftp(builder, &batch, exchange)?;
    removed(returning)?;
    Ok(commit)
}

/// `batch` done by `sftp` on the builder, from `local`.
fn sftp(builder: &Builder, batch: &str, local: &Path) -> Result<(), Error> {
    let ended = builder.sftp(batch, local).run().map_err(Error::Unstarted)?;
    if ended.status == 0 {
        Ok(())
    } else {
        Err(Error::Sftp {
            status: ended.status,
            said: String::from_utf8_lossy(&ended.errors).trim().to_owned(),
        })
    }
}

/// `from` moved to `to`, as `rename(2)` moves (§5d rule 52).
fn moved(from: &Path, to: &Path) -> Result<(), Error> {
    replacement::moved(Name::path(from), Name::path(to), Existing::Replaced).map_err(unwritten(to))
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
