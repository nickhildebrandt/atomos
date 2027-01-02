// SPDX-License-Identifier: Apache-2.0

//! A build of decision 0115: a release's artefacts listed in its
//! `SHA256SUMS`, and what was built said in its statement
//! ([`crate::release::provenance`]) -- `cargo xtask build release`, one
//! command for both kinds of build (roadmap M2.10):
//!
//! - **the release's** ([`Environment::Reference`], decision 0115 §1)
//!   packages the programs stage 3 built and tested, in stage 3's own
//!   checkout and target directory, compiling nothing of the package: the
//!   commit's `ci/release-package.sh` refuses a package of programs nobody
//!   tested. A release is built once (decision 0115 as amended on
//!   2026-12-24, D-20261224-0010), and what is signed is then what stage 3
//!   tested; what it compiles is the proof that a program under the GPL,
//!   version 2, builds from the source it writes beside it, in a directory
//!   of its own, which the package never holds;
//! - **a rebuild** ([`Environment::Changed`]) compiles the release anew
//!   from the commit alone, in a checkout and a target directory of its
//!   own (`--compile`), to show with `release verify` that builds are
//!   repeatable; no job runs it.
//!
//! **The surroundings changed on purpose** (Q-328, roadmap M2.8). Two
//! builds differ already in their time, and may in their machine;
//! [`Environment::Changed`] changes, beside that, what reaches
//! the build and one machine can change without root: the modes of the
//! checkout's files (cloned under the mask `077`), the number of cores
//! cargo is given (half), the home and the user's name, and the paths of
//! the checkout and of the target directory. The zone, the locale and the
//! mask of what the build makes are not changed here: the commit's own
//! `ci/release-package.sh` fixes them for everything it runs (`LC_ALL=C.UTF-8
//! TZ=UTC`, `umask 022`), so that a build is independent of them by that
//! normalisation, and none set before it would reach the build.
//! [`Environment::Reference`] is the driver's own: every core, mask `022`.
//! A build that differs between the two took something in from what
//! differs, and is not repeatable. Neither inherits what a caller's
//! environment would have the compiler do ([`UNINHERITED`], the one list a
//! test's build of a program holds to as well), and both are
//! given the commit's time as `SOURCE_DATE_EPOCH`.
//!
//! **The version is the commit's**: the workspace's version at the commit,
//! a nightly of the day the commit was made (UTC) -- never the day of the
//! build, which two builds on either side of midnight would not share.
//!
//! What it leaves, under `<builds>/`:
//!
//! - `<commit>/`: the artefacts -- the package, and the source of every
//!   program the release set carries under the GPL, version 2
//!   ([`crate::release::source`]) --, `SHA256SUMS` over them, and
//!   `provenance.json`, made whole under `<commit>.part/` and moved there in
//!   one step; a commit built already is not built again;
//! - `<commit>.work/`: the build's log, and a rebuild's checkout, kept as
//!   evidence while the build is kept, a rebuild's target directory removed
//!   as the next build starts;
//! - `<commit>.evidence/`: where `release verify --evidence` keeps a
//!   refusal of the build and `diffoscope`'s report on it
//!   ([`crate::release::evidence`]);
//!   a refused build whose report is not made yet is kept out of the
//!   rotation, and goes with its evidence once the report is there;
//! - the newest [`KEPT`] builds, the older removed as a build starts, with
//!   whatever an unfinished build left.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use atomos_cargo::environment::UNINHERITED;
use atomos_cargo_workspace::manifest;
use atomos_output::Output;
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_syscall_process::supervision::{self, Stop, Waited};

use crate::continuous::tables::Second;
use crate::machine;
use crate::process::Program;
use crate::release::provenance::{Made, Source, Statement};
use crate::release::source;
use crate::release::sums::{Digest, Entry, Sums, valid_name};
use crate::repository;

/// The builds a builder keeps: a week of nightlies, as the release page
/// keeps the newest seven releases.
pub const KEPT: usize = 7;

/// The longest a release build may take: a rebuild compiled the release
/// programs anew in 8 min 15 s on 6 cores (decision 0115, 2026-12-18), and
/// the package and the desktop's programs at most quadruple that; a slower
/// day ten times as long.
pub const WITHIN: Duration = Duration::from_hours(3);

/// The user's name in the changed surroundings.
pub const USER: &str = "atomos-rebuild";

/// The surroundings a build runs in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Environment {
    /// The driver's own: `C.UTF-8`, UTC, mask `022`, every core.
    Reference,
    /// Changed on purpose (Q-328): another mask, number of cores, home and
    /// user's name. Zone and locale are not changed: the release script
    /// fixes them, and the mask of what it makes, itself.
    Changed,
}

// The surroundings named on the command line, by the tree's words, in this
// order ([`Environment::word`]): `build release --environment changed`.
impl atomos_arguments::Choice for Environment {
    const NAMES: &'static [&'static [&'static str]] = &atomos_task_grammar::release::ENVIRONMENTS;
    const VALUES: &'static [Self] = &[Self::Reference, Self::Changed];
}

/// The target directory a rebuild compiles into, under its `work`.
#[must_use]
pub fn rebuilt_target(work: &Path) -> PathBuf {
    work.join("elsewhere").join("target-rebuilt")
}

/// What a build is given beyond its environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Surroundings {
    /// The variables set over the driver's fixed ones.
    pub variables: Vec<(String, String)>,
    /// The mask of permissions it starts under.
    pub mask: u32,
}

impl Environment {
    /// The word it is written with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Reference => "reference",
            Self::Changed => "changed",
        }
    }

    /// Where a build in it packages the commit: the reference in `root`,
    /// stage 3's own checkout, with the target directory stage 3 built
    /// into (none named: the caller's); the rebuild in a checkout and a
    /// target directory of its own under `work`, a level deeper and named
    /// otherwise, so that a path a build takes in differs.
    #[must_use]
    pub fn places(self, root: &Path, work: &Path) -> (PathBuf, Option<PathBuf>) {
        match self {
            Self::Reference => (root.to_owned(), None),
            Self::Changed => (
                work.join("elsewhere").join("atomos-rebuilt"),
                Some(rebuilt_target(work)),
            ),
        }
    }

    /// What a build in it is given, on a machine of `cores` cores, with
    /// cargo's and rustup's homes `homes`, its own home made under `work`.
    #[must_use]
    pub fn surroundings(self, cores: usize, homes: &Homes, work: &Path) -> Surroundings {
        let mut variables = vec![
            ("CARGO_HOME".to_owned(), homes.cargo.display().to_string()),
            ("RUSTUP_HOME".to_owned(), homes.rustup.display().to_string()),
        ];
        match self {
            Self::Reference => {
                variables.push(("CARGO_BUILD_JOBS".to_owned(), cores.to_string()));
                Surroundings {
                    variables,
                    mask: 0o022,
                }
            }
            Self::Changed => {
                variables.extend([
                    (
                        "CARGO_BUILD_JOBS".to_owned(),
                        (cores / 2).max(1).to_string(),
                    ),
                    ("HOME".to_owned(), work.join("home").display().to_string()),
                    ("USER".to_owned(), USER.to_owned()),
                    ("LOGNAME".to_owned(), USER.to_owned()),
                ]);
                Surroundings {
                    variables,
                    mask: 0o077,
                }
            }
        }
    }
}

impl Surroundings {
    /// What they are, a setting a line, for the statement: no path, so that
    /// a path of the builder's says nothing of its account.
    #[must_use]
    pub fn said(&self) -> Vec<String> {
        let mut said: Vec<String> = self
            .variables
            .iter()
            .filter(|(name, _)| !matches!(name.as_str(), "CARGO_HOME" | "RUSTUP_HOME" | "HOME"))
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        said.push(format!("umask={:03o}", self.mask));
        said
    }
}

/// Cargo's and rustup's homes, which a build keeps when its own home
/// changes: the registry and the toolchain are the machine's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Homes {
    /// `CARGO_HOME`.
    pub cargo: PathBuf,
    /// `RUSTUP_HOME`.
    pub rustup: PathBuf,
}

impl Homes {
    /// As the caller's environment names them: `CARGO_HOME` and
    /// `RUSTUP_HOME`, or `.cargo` and `.rustup` in its home.
    #[must_use]
    pub fn from_environment() -> Self {
        let home: PathBuf = std::env::var_os("HOME").unwrap_or_default().into();
        let named = |variable: &str, beneath: &str| {
            std::env::var_os(variable)
                .filter(|value| !value.is_empty())
                .map_or_else(|| home.join(beneath), PathBuf::from)
        };
        Self {
            cargo: named("CARGO_HOME", ".cargo"),
            rustup: named("RUSTUP_HOME", ".rustup"),
        }
    }
}

/// Why a build did not leave a release.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Git could not answer.
    #[error(transparent)]
    Git(#[from] repository::Error),
    /// A program could not be started or waited for.
    #[error(transparent)]
    Program(#[from] supervision::Error),
    /// A file or directory of the build could not be made or moved.
    #[error("{} could not be made", path.display())]
    Unmade {
        /// It.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// Stage 3's checkout holds another commit than the one to package.
    #[error(
        "the checkout holds {head}, not {commit}: the release VM packages what stage 3 tested, the commit checked out"
    )]
    Elsewhere {
        /// The commit asked for.
        commit: String,
        /// The one checked out.
        head: String,
    },
    /// The commit's manifest does not read.
    #[error("the commit's Cargo.toml does not read")]
    Manifest(#[source] atomos_cargo_workspace::Error),
    /// The commit holds no workspace version.
    #[error("the commit's Cargo.toml names no version of [workspace.package]")]
    Unversioned,
    /// Git's answer about the commit's time is not one.
    #[error("Git did not say the commit's time")]
    Undated,
    /// A program of the build -- the release's own, or the laying of its
    /// sysroot -- could not be waited for.
    #[error("a program of the build could not be waited for")]
    Unwaited(#[source] std::io::Error),
    /// A program of the build failed.
    #[error("{program} failed with status {status}; its log is {}", log.display())]
    Failed {
        /// The program.
        program: &'static str,
        /// Its status.
        status: i32,
        /// Its log.
        log: PathBuf,
    },
    /// It ran past its deadline, and was ended.
    #[error("{program} ran past its {} s and was ended; its log is {}", within.as_secs(), log.display())]
    Overran {
        /// The program.
        program: &'static str,
        /// The deadline.
        within: Duration,
        /// Its log.
        log: PathBuf,
    },
    /// The build was asked to end, and ended the program it ran.
    #[error("the build was asked to end by signal {signal}, and ended {program}")]
    Interrupted {
        /// The program.
        program: &'static str,
        /// The signal.
        signal: i32,
    },
    /// The job that builds the release was asked to end, and ended the
    /// program it ran.
    #[error("the job that builds the release was asked to end, and ended {program}; its log is {}", log.display())]
    Stopped {
        /// The program.
        program: &'static str,
        /// Its log.
        log: PathBuf,
    },
    /// It left no file at all.
    #[error("the build left no artefact")]
    Empty,
    /// It left a file no artefact may be named.
    #[error("the build left {0}, which is no artefact's file name")]
    Misnamed(String),
    /// An artefact could not be read to be summed.
    #[error("{} could not be read to be summed", path.display())]
    Unread {
        /// It.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A program said what it should not.
    #[error("{program} failed: {said}")]
    Refused {
        /// It.
        program: String,
        /// What it said.
        said: String,
    },
    /// The programs the release carries under the GPL, version 2, could
    /// not be told, or the source of one not written: each says which.
    #[error(transparent)]
    Source(#[from] source::Error),
    /// A source written does not build its program as the release built it.
    #[error(transparent)]
    Unsourced(Box<source::Unsourced>),
    /// The revision the source states could not be stated.
    #[error("the revision the source of a program states could not be stated")]
    Unstated(#[source] Box<crate::release::programs::Error>),
}

/// What a build left.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Built {
    /// Built now, here.
    Now(PathBuf),
    /// Built before, here.
    Before(PathBuf),
}

/// What a build is asked: the revision of the repository at `root`, in
/// `environment`, under `builds`, its own build given `within` and ended
/// once `stop` is set.
#[derive(Debug, Clone, Copy)]
pub struct Asked<'a> {
    /// The repository.
    pub root: &'a Path,
    /// The surroundings.
    pub environment: Environment,
    /// The revision.
    pub revision: &'a str,
    /// Where the builds are kept.
    pub builds: &'a Path,
    /// The stage-3 run that tested what the release VM packages.
    pub tested_by: Option<&'a str>,
    /// How long `ci/release-package.sh` may take: [`WITHIN`].
    pub within: Duration,
    /// The stop flag of the job that builds it -- stage 3's, whose last
    /// step the release VM's build is -- set once that job is asked to
    /// end. `cargo xtask build release` is no job of the driver's: its end
    /// comes as a signal ([`Error::Interrupted`]), and it has none.
    pub stop: Option<&'a Stop>,
}

/// What [`build`] would do of `asked`, said a line each and not done
/// (`build release --dry-run`, CLI-060): the commit named in full, then
/// either the build kept before, or the surroundings it would build in,
/// its working directory and where the release would be kept. Nothing is
/// cleared, made, built or kept.
///
/// # Errors
///
/// The revision names no commit of the repository.
pub fn rehearsed(asked: &Asked<'_>) -> Result<Vec<String>, Error> {
    let commit = commit_of(asked.root, asked.revision)?;
    let done = asked.builds.join(&commit);
    if done.join("SHA256SUMS").is_file() {
        return Ok(vec![format!(
            "built before: {}; nothing would be built",
            done.display()
        )]);
    }
    let work = asked.builds.join(format!("{commit}.work"));
    let cores = atomos_syscall_process::machine::cores_here().unwrap_or(1);
    let surroundings = asked
        .environment
        .surroundings(cores, &Homes::from_environment(), &work);
    Ok(vec![
        format!(
            "would build {commit} in the {} surroundings: {}",
            asked.environment.word(),
            surroundings.said().join(" ")
        ),
        format!(
            "would clear the unfinished builds and all but the newest kept in {}",
            asked.builds.display()
        ),
        format!("would work in {}", work.display()),
        format!("would keep the release in {}", done.display()),
    ])
}

/// The build `asked`.
///
/// # Errors
///
/// Where it could not be built, or its artefacts not listed.
pub fn build(asked: &Asked<'_>, output: &Output) -> Result<Built, Error> {
    let Asked {
        root,
        environment,
        revision,
        builds,
        tested_by,
        within,
        stop,
    } = *asked;
    let commit = commit_of(root, revision)?;
    let done = builds.join(&commit);
    if done.join("SHA256SUMS").is_file() {
        return Ok(Built::Before(done));
    }
    fs::create_dir_all(builds).map_err(unmade(builds))?;
    cleared(builds, &commit)?;
    let work = builds.join(format!("{commit}.work"));
    let (checkout, target) = environment.places(root, &work);
    fs::create_dir_all(work.join("home")).map_err(unmade(&work))?;
    let homes = Homes::from_environment();
    let cores = atomos_syscall_process::machine::cores_here().unwrap_or(1);
    let surroundings = environment.surroundings(cores, &homes, &work);
    // The build's own processes, the checkout's files included, are made
    // under the mask of its surroundings.
    let _ = atomos_syscall_process::process::umask(surroundings.mask);
    output.note(&format!(
        "building {commit} in the {} surroundings: {}",
        environment.word(),
        surroundings.said().join(" ")
    ));
    let started = now();
    prepared(root, &commit, &checkout, target.is_some())?;
    let Source { version, lock } = source_of(&checkout, &commit)?;
    let epoch = epoch_of(&checkout, &commit)?;
    let toolchain = toolchain(&checkout, &surroundings)?;
    let out = work.join("out");
    packaged(
        &Package {
            checkout: &checkout,
            target: target.as_deref(),
            work: &work,
            within,
            stop,
        },
        &surroundings,
        &out,
        (&version, epoch),
    )?;
    sourced(
        &checkout,
        (&commit, &version, epoch),
        (&surroundings, &homes.rustup),
        (&work, &out),
        crate::release::programs::stated,
    )?;
    // What the build leaves is the release's, readable as every release
    // file is, whatever mask it was built under.
    let _ = atomos_syscall_process::process::umask(0o022);
    let sums = summed(&out)?;
    let part = builds.join(format!("{commit}.part"));
    fs::create_dir_all(&part).map_err(unmade(&part))?;
    for entry in sums.entries() {
        let to = part.join(&entry.name);
        // Into the release's part directory, which this build made new.
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: each file moved into the part directory this build made new"
        )]
        moved(
            Name::path(&out.join(&entry.name)),
            Name::path(&to),
            Existing::Refused,
        )
        .and_then(|()| fs::set_permissions(&to, fs::Permissions::from_mode(0o644)))
        .map_err(unmade(&to))?;
    }
    let statement = Statement::of(
        &Made {
            commit: commit.clone(),
            version,
            epoch,
            lock,
            toolchain,
            environment: environment.word().to_owned(),
            surroundings: surroundings.said(),
            tested_by: tested_by.map(str::to_owned),
            host: host(&machine::Kernel::this().hostname),
            invocation: format!("{commit}-{}", environment.word()),
            times: (started, now()),
        },
        sums.entries(),
    );
    written(&part.join("SHA256SUMS"), &sums.bytes())?;
    written(
        &part.join("provenance.json"),
        statement.written().as_bytes(),
    )?;
    moved(Name::path(&part), Name::path(&done), Existing::Replaced).map_err(unmade(&done))?;
    Ok(Built::Now(done))
}

/// The commit in `checkout`: a rebuild's cloned from `root` and checked
/// out anew; stage 3's own checkout, `root`, held to it -- stage 3 tested
/// what it holds, the commit or nothing.
fn prepared(root: &Path, commit: &str, checkout: &Path, rebuilt: bool) -> Result<(), Error> {
    if !rebuilt {
        let head = commit_of(root, "HEAD")?;
        return if head == commit {
            Ok(())
        } else {
            Err(Error::Elsewhere {
                commit: commit.to_owned(),
                head,
            })
        };
    }
    repository::asked(
        root,
        &[
            "clone",
            "--quiet",
            "--no-checkout",
            "--shared",
            ".",
            &checkout.display().to_string(),
        ],
        None,
    )?;
    repository::asked(checkout, &["checkout", "--quiet", "--detach", commit], None)?;
    Ok(())
}

/// The commit `revision` names, in full.
fn commit_of(root: &Path, revision: &str) -> Result<String, Error> {
    let said = repository::asked(
        root,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("{revision}^{{commit}}"),
        ],
        None,
    )?;
    Ok(String::from_utf8_lossy(&said).trim().to_owned())
}

/// The builds of other commits, and what earlier builds left unfinished,
/// cleared: every finished build but the newest [`KEPT`] less one, so that
/// the build about to be made is the [`KEPT`]th, a refused build whose
/// report is not made yet kept out of that count and kept; every `.part`;
/// the `.work` of a build kept without a rebuild's target directory, every
/// other whole; and the evidence of a build no longer there.
fn cleared(builds: &Path, commit: &str) -> Result<(), Error> {
    let entries = fs::read_dir(builds).map_err(unmade(builds))?;
    let mut finished: Vec<(SystemTime, PathBuf)> = Vec::new();
    let mut works: Vec<(String, PathBuf)> = Vec::new();
    let mut evidence: Vec<PathBuf> = Vec::new();
    let mut pinned: Vec<PathBuf> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let (stem, kind) = name.split_once('.').unwrap_or((name.as_str(), ""));
        if !is_commit(stem) {
            continue;
        }
        let path = entry.path();
        match kind {
            "part" => fs::remove_dir_all(&path).map_err(unmade(&path))?,
            "work" => works.push((stem.to_owned(), path)),
            "evidence" => evidence.push(path),
            "" if crate::release::evidence::awaited(&builds.join(format!("{stem}.evidence"))) => {
                pinned.push(path);
            }
            "" if stem != commit => {
                let when = path
                    .join("SHA256SUMS")
                    .metadata()
                    .and_then(|metadata| metadata.modified())
                    .unwrap_or(SystemTime::UNIX_EPOCH);
                finished.push((when, path));
            }
            _ => {}
        }
    }
    finished.sort();
    let surplus = finished.len().saturating_sub(KEPT - 1);
    let mut finished = finished.into_iter();
    for (_, path) in finished.by_ref().take(surplus) {
        fs::remove_dir_all(&path).map_err(unmade(&path))?;
    }
    let mut kept: Vec<PathBuf> = finished.map(|(_, path)| path).collect();
    kept.extend(pinned);
    let removed = works
        .into_iter()
        .map(|(stem, path)| {
            if kept.contains(&builds.join(&stem)) {
                rebuilt_target(&path)
            } else {
                path
            }
        })
        .chain(evidence.into_iter().filter(|path| {
            let build = path.with_extension("");
            !kept.contains(&build) && build.file_name().is_none_or(|name| name != commit)
        }))
        .filter(|path| path.is_dir());
    for path in removed {
        fs::remove_dir_all(&path).map_err(unmade(&path))?;
    }
    Ok(())
}

/// Whether `name` is a commit as Git names one in full.
#[must_use]
pub fn is_commit(name: &str) -> bool {
    matches!(name.len(), 40 | 64)
        && name
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// What `commit` makes a release's version and lock list, read by Git
/// in `directory` -- a checkout of the commit, or the repository the
/// signing lane reads: the build states them, and the lane holds the
/// release to them ([`crate::release::provenance::Release::sourced`]).
///
/// # Errors
///
/// Where Git cannot show the commit's manifest or lock list, or the
/// manifest names no version.
pub fn source_of(directory: &Path, commit: &str) -> Result<Source, Error> {
    Ok(Source {
        version: version_of(directory, commit)?,
        lock: lock_of(directory, commit)?,
    })
}

/// The release's version: the workspace's at the commit, a nightly of the
/// commit's day (UTC).
fn version_of(directory: &Path, commit: &str) -> Result<String, Error> {
    let manifest = repository::asked(directory, &["show", &format!("{commit}:Cargo.toml")], None)?;
    let base = manifest::read(&String::from_utf8_lossy(&manifest))
        .map_err(Error::Manifest)?
        .version
        .ok_or(Error::Unversioned)?;
    let day = repository::asked(
        directory,
        &[
            "log",
            "-1",
            "--date=format-local:%Y%m%d",
            "--format=%cd",
            commit,
        ],
        None,
    )?;
    Ok(format!(
        "{base}-nightly.{}",
        String::from_utf8_lossy(&day).trim()
    ))
}

/// The commit's time, in seconds since the epoch: `SOURCE_DATE_EPOCH`.
fn epoch_of(checkout: &Path, commit: &str) -> Result<u64, Error> {
    let said = repository::asked(checkout, &["log", "-1", "--format=%ct", commit], None)?;
    String::from_utf8_lossy(&said)
        .trim()
        .parse()
        .map_err(|_| Error::Undated)
}

/// `rustc -vV` and `cargo -V`, as the checkout's toolchain answers them.
fn toolchain(checkout: &Path, surroundings: &Surroundings) -> Result<Vec<String>, Error> {
    let mut lines = Vec::new();
    for (program, argument) in [("rustc", "-vV"), ("cargo", "-V")] {
        let said = answered(
            &surrounded(Program::new(program).arg(argument), surroundings).current_dir(checkout),
        )?;
        lines.extend(String::from_utf8_lossy(&said).lines().map(str::to_owned));
    }
    Ok(lines)
}

/// What `program` says, where it ends well.
fn answered(program: &Program) -> Result<Vec<u8>, Error> {
    let said = program.output(Duration::from_mins(10))?;
    if said.exit.success() {
        Ok(said.output)
    } else {
        Err(Error::Refused {
            program: program.said(),
            said: String::from_utf8_lossy(&said.errors).trim().to_owned(),
        })
    }
}

/// `program`, given `surroundings`' variables and none of
/// [`UNINHERITED`].
fn surrounded(mut program: Program, surroundings: &Surroundings) -> Program {
    for name in UNINHERITED {
        program = program.env_remove(name);
    }
    for (name, value) in &surroundings.variables {
        program = program.env(name, value);
    }
    program
}

/// Where a release is built: the checkout, the target directory of a
/// rebuild (none: stage 3's, compiling nothing), and the build's own
/// directory, which holds its log; and how long it may take.
struct Package<'a> {
    checkout: &'a Path,
    target: Option<&'a Path>,
    work: &'a Path,
    within: Duration,
    stop: Option<&'a Stop>,
}

/// The release of `version` at the commit's time `epoch`, made by the
/// commit's own `ci/release-package.sh` in `package` -- compiled anew into
/// a rebuild's target directory, or of stage 3's programs alone -- into
/// `out`.
fn packaged(
    package: &Package<'_>,
    surroundings: &Surroundings,
    out: &Path,
    (version, epoch): (&str, u64),
) -> Result<(), Error> {
    let Package {
        checkout,
        target,
        work,
        within,
        stop,
    } = *package;
    let log_path = work.join("build.log");
    let log = fs::File::create(&log_path).map_err(unmade(&log_path))?;
    let mut program = Program::new("bash").arg("ci/release-package.sh");
    if let Some(target) = target {
        // A build that compiles lays the checkout's sysroot first, in the
        // same surroundings: a rebuild's from the facility's results of its
        // own, held to the same pins (atomos-sysroot).
        if crate::sysroot::declared(checkout) {
            let laying = crate::sysroot::laying(checkout).env("CARGO_TARGET_DIR", target);
            ran(
                (
                    &surrounded(laying, surroundings),
                    "cargo xtask build sysroot",
                ),
                (&log, &log_path),
                (within, stop),
            )?;
        }
        program = program.arg("--compile").env("CARGO_TARGET_DIR", target);
    }
    let program = surrounded(program.arg(out).arg(version), surroundings)
        .env("SOURCE_DATE_EPOCH", epoch.to_string())
        .current_dir(checkout);
    ran(
        (&program, "ci/release-package.sh"),
        (&log, &log_path),
        (within, stop),
    )
}

/// The source of every program the release set of `commit` carries under
/// GPL-2.0-only ([`source::owing`]) -- of the release's `version`, the
/// commit's time `epoch` -- written into `out` beside the package from the
/// checkout at `checkout`, laid out first under `work`, and proved to build
/// the program before the list is made ([`source::proved`]): listed by
/// `SHA256SUMS` and named by the statement as every artefact is, and so
/// covered by the signature. Cargo is asked in `surroundings`, as the
/// build's own programs are, and the proof builds with the toolchains of
/// `rustup`, rustup's home the build keeps ([`Homes`]); the revision the
/// source states is the checkout's as `stating` states it
/// ([`crate::release::programs::stated`]). Where no program is owed,
/// nothing is written, resolved or stated.
pub(crate) fn sourced(
    checkout: &Path,
    (commit, version, epoch): (&str, &str, u64),
    (surroundings, rustup): (&Surroundings, &Path),
    (work, out): (&Path, &Path),
    stating: impl FnOnce(&Path) -> Result<Vec<(String, String)>, crate::release::programs::Error>,
) -> Result<(), Error> {
    let owing = source::owing(checkout, commit)?;
    if owing.is_empty() {
        return Ok(());
    }
    let cargo = surrounded(Program::cargo(), surroundings);
    let owed = source::owed(checkout, &cargo, &owing)?;
    let stated = stating(checkout).map_err(|error| Error::Unstated(Box::new(error)))?;
    let release = source::Release {
        root: checkout,
        commit,
        version,
        epoch,
        stated: &stated,
    };
    let laid = work.join("source");
    fs::create_dir_all(&laid).map_err(unmade(&laid))?;
    for program in &owed {
        let file = source::written(&release, program, &cargo, (&laid, out))?;
        source::proved(program, &out.join(&file), &file, rustup)
            .map_err(|unsourced| Error::Unsourced(Box::new(unsourced)))?;
    }
    Ok(())
}

/// `program`, said as `named`, run to its end within `within`, its output
/// into `log` at `log_path`, stopped where `stop` is set.
fn ran(
    (program, named): (&Program, &'static str),
    (log, log_path): (&fs::File, &Path),
    (within, stop): (Duration, Option<&Stop>),
) -> Result<(), Error> {
    let mut started = program.start(log, None)?;
    let waited = started
        .wait(
            &mut atomos_syscall_process::supervision::Deadline::within(within),
            stop,
        )
        .map_err(Error::Unwaited)?;
    let log = log_path.to_owned();
    match waited {
        Waited::Exited(exit) if exit.success() => Ok(()),
        Waited::Exited(exit) => Err(Error::Failed {
            program: named,
            status: exit.status(),
            log,
        }),
        Waited::Overran | Waited::Excess => Err(Error::Overran {
            program: named,
            within,
            log,
        }),
        Waited::Interrupted(signal) => Err(Error::Interrupted {
            program: named,
            signal,
        }),
        Waited::Stopped => Err(Error::Stopped {
            program: named,
            log,
        }),
    }
}

/// Every file in `out`, its artefacts, listed with its SHA-256: the
/// driver's one ([`crate::digest`]), each file read through it once every
/// name is known to be an artefact's.
fn summed(out: &Path) -> Result<Sums, Error> {
    let mut names: Vec<String> = Vec::new();
    for entry in fs::read_dir(out).map_err(unmade(out))?.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !valid_name(&name) || !entry.path().is_file() {
            return Err(Error::Misnamed(name));
        }
        names.push(name);
    }
    let mut entries = Vec::with_capacity(names.len());
    for name in names {
        let path = out.join(&name);
        let digest = Digest::of_file(&path).map_err(|source| Error::Unread { path, source })?;
        entries.push(Entry { name, digest });
    }
    // The names are a directory's, each an artefact's: a list is refused
    // only where there is none.
    Sums::of(entries).ok_or(Error::Empty)
}

/// The SHA-256 of the commit's lock list, as committed: what `cargo
/// --locked` builds with.
fn lock_of(directory: &Path, commit: &str) -> Result<Digest, Error> {
    let lock = repository::asked(directory, &["show", &format!("{commit}:Cargo.lock")], None)?;
    Ok(Digest::of_content(&lock))
}

/// `bytes` written to `path`.
fn written(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    fs::write(path, bytes).map_err(unmade(path))
}

/// This machine's host name, as the kernel says it in `hostname`, where it
/// is one; `unnamed` where it cannot be read or is no host name.
fn host(hostname: &Path) -> String {
    fs::read_to_string(hostname)
        .ok()
        .and_then(|name| machine::key(&name))
        .unwrap_or_else(|| "unnamed".to_owned())
}

/// Now, the second it is in, held within what RFC 3339 writes
/// ([`Second::now`]).
fn now() -> Second {
    Second::now()
}

/// The error of `path`, which could not be made.
fn unmade(path: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    move |source| Error::Unmade {
        path: path.to_owned(),
        source,
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_testkit::run::Run;
    use atomos_testkit::timeout::Timeout;

    use super::{
        Asked, Environment, Error, Homes, KEPT, WITHIN, answered, cleared, host, is_commit,
        rehearsed, source_of, summed,
    };
    use crate::process::Program;
    use crate::release::evidence::{REFUSAL, REPORT};
    use crate::release::provenance::Source;
    use crate::release::sums::Digest;

    /// Git run in `directory` as the tests' committer, every commit of
    /// 2026-12-22, 10:00 UTC: what it said.
    fn git(directory: &Path, arguments: &[&str]) -> String {
        let said = Run::new("git")
            .args(arguments)
            .current_dir(directory)
            .env("GIT_AUTHOR_NAME", "atomos")
            .env("GIT_AUTHOR_EMAIL", "tests@atomos.invalid")
            .env("GIT_COMMITTER_NAME", "atomos")
            .env("GIT_COMMITTER_EMAIL", "tests@atomos.invalid")
            .env("GIT_AUTHOR_DATE", "2026-12-22T10:00:00Z")
            .env("GIT_COMMITTER_DATE", "2026-12-22T10:00:00Z")
            .timeout(Timeout::Answer)
            .output()
            .expect("git ran");
        assert!(said.status.success(), "git {arguments:?}");
        String::from_utf8_lossy(&said.stdout).trim().to_owned()
    }

    #[test]
    fn a_program_that_ends_badly_is_refused_with_the_command_and_what_it_said() {
        // Partition: a program that ends well gives its output; one that
        // ends with a failing status is refused, naming the command as it
        // was asked and its errors, trimmed -- `cat` of a file that is not
        // there, which says so on its standard error.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::write(directory.path().join("here"), "a\n").expect("written");
        let read = |name: &str| {
            answered(
                &Program::new("cat")
                    .arg("--")
                    .arg(name)
                    .current_dir(directory.path()),
            )
        };
        assert_eq!(read("here").expect("read"), b"a\n");
        let refused = read("gone").expect_err("refused");
        assert!(
            matches!(
                &refused,
                Error::Refused { program, said }
                    if program == "cat -- gone" && said == "cat: gone: No such file or directory"
            ),
            "{refused:?}"
        );
    }

    /// Verifies: REQ-SIGN-160. Technique: known answer, error guessing.
    /// Oracle: specification -- FIPS 180-4's SHA-256.
    ///
    /// Two artefacts written out of their names' order, listed in it, each
    /// beside FIPS 180-2's SHA-256 of its bytes ("abc", example B.1, and the
    /// empty file); an artefact this account may not read, refused by its
    /// path.
    #[test]
    fn a_build_s_artefacts_are_listed_with_their_sha_256_or_the_one_unread_named() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let out = directory.path();
        std::fs::write(out.join("b.deb"), "abc").expect("written");
        std::fs::write(out.join("a.txt"), "").expect("written");
        assert_eq!(
            String::from_utf8(summed(out).expect("listed").bytes()).expect("text"),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  a.txt\n\
             ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  b.deb\n"
        );
        let closed = out.join("c.deb");
        std::fs::write(&closed, "c").expect("written");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test closes the file it just wrote to provoke a refusal"
        )]
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).expect("closed");
        let unread = summed(out).map_err(|error| atomos_error::said(&error));
        assert_eq!(
            unread,
            Err(format!(
                "{} could not be read to be summed: Permission denied (os error 13)",
                closed.display()
            ))
        );
    }

    #[test]
    fn a_commit_s_version_and_lock_list_are_read_from_the_commit_not_the_working_tree() {
        // Oracle: the version is the workspace's at the commit, a nightly
        // of the commit's day; the lock list's SHA-256 is FIPS 180-4's of
        // the committed bytes ("a\n"). The working tree is then changed in
        // both files, uncommitted, and nothing of it may be read: the lane
        // reads the repository, whose tree need not hold the commit.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        atomos_testkit::repository::made(root, &["--initial-branch=main"]);
        let manifest = |version: &str| {
            format!("[workspace]\nmembers = []\n\n[workspace.package]\nversion = \"{version}\"\n")
        };
        std::fs::write(root.join("Cargo.toml"), manifest("0.2.0")).expect("written");
        std::fs::write(root.join("Cargo.lock"), "a\n").expect("written");
        git(root, &["add", "--all"]);
        git(root, &["commit", "--quiet", "--message", "the commit"]);
        let commit = git(root, &["rev-parse", "HEAD"]);
        std::fs::write(root.join("Cargo.toml"), manifest("9.9.9")).expect("written");
        std::fs::write(root.join("Cargo.lock"), "b\n").expect("written");
        assert_eq!(
            source_of(root, &commit).expect("read"),
            Source {
                version: "0.2.0-nightly.20261222".to_owned(),
                lock: Digest::of_text(
                    "87428fc522803d31065e7bce3cf03fe475096631e5e07bbd7a0fde60c4cf25c7"
                )
                .expect("a digest"),
            }
        );
        // A commit with no lock list has no source.
        git(root, &["rm", "--quiet", "--force", "Cargo.lock"]);
        git(root, &["commit", "--quiet", "--message", "lockless"]);
        let lockless = git(root, &["rev-parse", "HEAD"]);
        let said = atomos_error::said(&source_of(root, &lockless).expect_err("no lock list"));
        assert!(
            said.contains(&format!(
                "{lockless}:Cargo.lock failed: fatal: path 'Cargo.lock'"
            )),
            "{said}"
        );
        // A manifest the workspace's one reader refuses, and one that
        // names no version of the workspace, name no release.
        for (text, unread) in [
            ("[workspace]\nmembers = \"a\"\n", true),
            ("[package]\nname = \"a\"\nversion = \"9.9.9\"\n", false),
        ] {
            std::fs::write(root.join("Cargo.toml"), text).expect("written");
            git(root, &["add", "--all"]);
            git(root, &["commit", "--quiet", "--message", "unversioned"]);
            let commit = git(root, &["rev-parse", "HEAD"]);
            let refused = source_of(root, &commit).expect_err("no version");
            if unread {
                assert!(matches!(refused, Error::Manifest(_)), "{refused:?}");
            } else {
                assert!(matches!(refused, Error::Unversioned), "{refused:?}");
            }
        }
    }

    /// Verifies: CLI-060 as amended for `cargo xtask` (2026-12-29).
    /// Technique: partition -- a commit not built, one built before, a
    /// revision that names none. Oracle: specification (the commit named
    /// in full and each step said; nothing made in the builds' directory).
    #[test]
    fn a_rehearsed_build_names_the_commit_and_says_each_step_without_one_taken() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("repository");
        std::fs::create_dir(&root).expect("made");
        git(&root, &["init", "--quiet", "--initial-branch=main"]);
        std::fs::write(root.join("a"), "a\n").expect("written");
        git(&root, &["add", "--all"]);
        git(&root, &["commit", "--quiet", "--message", "the commit"]);
        let commit = git(&root, &["rev-parse", "HEAD"]);
        let builds = directory.path().join("builds");
        let asked = |revision| Asked {
            root: &root,
            environment: Environment::Changed,
            revision,
            builds: &builds,
            tested_by: None,
            within: WITHIN,
            stop: None,
        };
        let said = rehearsed(&asked("main")).expect("rehearsed");
        assert!(
            said[0].starts_with(&format!(
                "would build {commit} in the changed surroundings: "
            )),
            "{said:?}"
        );
        assert_eq!(
            said[1..],
            [
                format!(
                    "would clear the unfinished builds and all but the newest kept in {}",
                    builds.display()
                ),
                format!(
                    "would work in {}",
                    builds.join(format!("{commit}.work")).display()
                ),
                format!(
                    "would keep the release in {}",
                    builds.join(&commit).display()
                ),
            ]
        );
        assert!(!builds.exists(), "nothing is made");
        std::fs::create_dir_all(builds.join(&commit)).expect("made");
        std::fs::write(builds.join(&commit).join("SHA256SUMS"), "").expect("written");
        assert_eq!(
            rehearsed(&asked("main")).expect("rehearsed"),
            [format!(
                "built before: {}; nothing would be built",
                builds.join(&commit).display()
            )]
        );
        assert!(rehearsed(&asked("nonesuch")).is_err());
    }

    #[test]
    fn a_build_starts_with_the_unfinished_cleared_and_the_newest_builds_kept() {
        // State before a build: ten finished builds of other commits; the
        // tree of one to be removed, of one kept -- with a rebuild's target
        // directory where `places` puts it -- and of one never finished; a
        // part; the commit about to be built and its tree; a refused build
        // whose report is not made yet, the oldest; the evidence of one
        // with its report, of one to be removed, and of one no longer
        // there; and a directory that is no build's. Afterwards the newest
        // builds of other commits, one fewer than kept, the refused build
        // kept beside them with its evidence, the tree of a kept one
        // without its target directory, and the rest as they were.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let builds = directory.path();
        let commit = |n: usize| format!("{n:040x}");
        let epoch = std::time::SystemTime::UNIX_EPOCH;
        for n in 0..10 {
            let built = builds.join(commit(n));
            std::fs::create_dir_all(&built).expect("made");
            let sums = std::fs::File::create(built.join("SHA256SUMS")).expect("made");
            sums.set_modified(epoch + std::time::Duration::from_secs(1_000 + n as u64))
                .expect("dated");
        }
        let work = |n: usize| builds.join(format!("{}.work", commit(n)));
        let (checkout, target) = Environment::Changed.places(builds, &work(9));
        let target = target.expect("a rebuild's target directory");
        let evidence = |n: usize| builds.join(format!("{}.evidence", commit(n)));
        for path in [
            work(3).join("target"),
            target.clone(),
            checkout.clone(),
            work(13),
            builds.join(format!("{}.part", commit(11))),
            work(12),
            builds.join(commit(12)),
            builds.join("notes"),
            builds.join(format!("{}.kept", commit(4))),
            evidence(0),
            evidence(2),
            evidence(8),
            evidence(14),
        ] {
            std::fs::create_dir_all(path).expect("made");
        }
        for (n, report) in [(0, false), (2, true), (8, true)] {
            std::fs::write(evidence(n).join(REFUSAL), "refused\n").expect("written");
            if report {
                std::fs::write(evidence(n).join(format!("a.deb{REPORT}")), "").expect("written");
            }
        }
        cleared(builds, &commit(12)).expect("cleared");
        let names = |directory: &Path| -> Vec<String> {
            let mut names: Vec<String> = std::fs::read_dir(directory)
                .expect("read")
                .map(|entry| {
                    entry
                        .expect("an entry")
                        .file_name()
                        .to_string_lossy()
                        .into_owned()
                })
                .collect();
            names.sort();
            names
        };
        let mut expected: Vec<String> = (10 - (KEPT - 1)..10).map(commit).collect();
        expected.extend([
            commit(0),
            format!("{}.evidence", commit(0)),
            format!("{}.evidence", commit(8)),
            commit(12),
            format!("{}.work", commit(9)),
            format!("{}.kept", commit(4)),
            "notes".to_owned(),
        ]);
        expected.sort();
        assert_eq!(names(builds), expected);
        assert!(!target.exists());
        assert!(checkout.is_dir());
    }

    #[test]
    fn a_builder_is_named_by_its_host_name_or_unnamed() {
        // Partition: a host name as the kernel writes it, one that is no
        // host name, and a file that cannot be read.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let file = directory.path().join("hostname");
        std::fs::write(&file, "Atomos-Build4\n").expect("written");
        assert_eq!(host(&file), "atomos-build4");
        std::fs::write(&file, "no host\n").expect("written");
        assert_eq!(host(&file), "unnamed");
        assert_eq!(host(&directory.path().join("absent")), "unnamed");
    }

    #[test]
    fn a_commit_is_named_in_full_by_sha_1_or_sha_256() {
        // Boundary values of the length, and the digits' case.
        assert!(is_commit(&"a".repeat(40)));
        assert!(is_commit(&"0".repeat(64)));
        assert!(!is_commit(&"a".repeat(39)));
        assert!(!is_commit(&"a".repeat(41)));
        assert!(!is_commit(&"A".repeat(40)));
        assert!(!is_commit(&"g".repeat(40)));
    }

    #[test]
    fn the_changed_surroundings_differ_from_the_reference_in_all_a_machine_lets_change() {
        // Specification: what the driver can vary and the release script
        // does not fix -- mask, cores, home, user -- each different, and
        // cargo's and rustup's homes kept.
        let homes = Homes {
            cargo: "/c".into(),
            rustup: "/r".into(),
        };
        let reference = Environment::Reference.surroundings(8, &homes, Path::new("/w"));
        let changed = Environment::Changed.surroundings(8, &homes, Path::new("/w"));
        assert_eq!(reference.said(), ["CARGO_BUILD_JOBS=8", "umask=022"]);
        assert_eq!(
            changed.said(),
            [
                "CARGO_BUILD_JOBS=4",
                "USER=atomos-rebuild",
                "LOGNAME=atomos-rebuild",
                "umask=077"
            ]
        );
        for surroundings in [&reference, &changed] {
            assert!(
                surroundings
                    .variables
                    .contains(&("CARGO_HOME".to_owned(), "/c".to_owned()))
            );
            assert!(
                surroundings
                    .variables
                    .contains(&("RUSTUP_HOME".to_owned(), "/r".to_owned()))
            );
        }
        assert!(
            changed
                .variables
                .contains(&("HOME".to_owned(), "/w/home".to_owned()))
        );
        // One core is not halved to none.
        assert!(
            Environment::Changed
                .surroundings(1, &homes, Path::new("/w"))
                .said()
                .contains(&"CARGO_BUILD_JOBS=1".to_owned())
        );
        // The command line's words are the words it is written with, in
        // the order of its values.
        let named: Vec<&[&str]> = <Environment as atomos_arguments::Choice>::NAMES.to_vec();
        let written: Vec<[&str; 1]> = <Environment as atomos_arguments::Choice>::VALUES
            .iter()
            .map(|environment| [environment.word()])
            .collect();
        assert_eq!(named, written);
        assert_eq!(Environment::Changed.word(), "changed");
        // The paths a build takes in differ too.
        assert_eq!(
            Environment::Reference.places(Path::new("/r"), Path::new("/w")),
            ("/r".into(), None)
        );
        assert_eq!(
            Environment::Changed.places(Path::new("/r"), Path::new("/w")),
            (
                "/w/elsewhere/atomos-rebuilt".into(),
                Some("/w/elsewhere/target-rebuilt".into())
            )
        );
    }
}
