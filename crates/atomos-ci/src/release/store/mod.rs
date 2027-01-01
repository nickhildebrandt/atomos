// SPDX-License-Identifier: Apache-2.0

//! The tests' store of built programs: the release set, and apart the
//! programs a machine's test alone runs (`--tested`), built once a key on a
//! build host and taken from there by every run that tests the same key
//! (roadmap M0.796; the coordinator's rulings of 2026-12-31 08:41 and 10:14,
//! D-R41-1 (c) and D-R42-1 (b)).
//!
//! **Why.** One commit with the same flags gives the same programs: one
//! cargo build a profile over the whole set, the revision stated, the
//! machine's paths written as neutral ones and nothing of the caller's
//! environment taken ([`super::programs`]). So the set's bytes do not name
//! the block that built it, and a landed tree's set was built 27 times, once
//! in every target directory that ran one of its machine tests
//! (buildspeed-r41-2): a third of the build hosts' processor.
//!
//! **The key, whole** ([`Key`]). An entry is keyed by everything its bytes
//! depend on: the part (the set or the tested programs), the tree as Git
//! names the working directory ([`crate::repository::working_tree`]), the
//! revision stated (`ATOMOS_COMMIT`, `ATOMOS_COMMIT_DATE`,
//! `ATOMOS_TOOLCHAIN`), the compiler as `rustc -vV` says it and cargo as
//! `cargo -V` does, where cargo reads crates.io's crates from ([`crates`]:
//! crates.io and the host's crate store alike, as the build writes
//! either's at one neutral path; another directory by its path),
//! each pin of the sysroot by its file's SHA-256, and every Debian package
//! of `ci/tools.tsv` and every package it needs, with the version dpkg says
//! is installed ([`needed`]). Not in it: the checkout's, cargo's and
//! rustup's paths, which the build writes as neutral ones, so that one key
//! built in two blocks is the same bytes. An entry is named by its key's
//! SHA-256 and holds its key's text, which a taker compares whole.
//!
//! **Written by its own account alone.** The store's directory and every
//! entry are the account [`ACCOUNT`]'s, written once and read-only after:
//! files `0444` and `0555`, directories `0555`, the store `0755`; the
//! commit's own code never runs as that account. Its unit, socket-activated
//! and asked by any account ([`serve`]), fetches the commit named from the
//! asker's checkout by Git's own transfer, which holds every object to its
//! name, reads its tree, marks the part of the commit, and has the builder's
//! unit build it ([`BuilderUnit`]): run as another account, [`BUILDER`],
//! which cannot write the store, and asked by the store's account alone,
//! the commit's own driver builds the set (`write`) in a directory, a cargo
//! home and caches of the build's own ([`build_served`], [`Commits`]). The
//! store's unit copies the entry into its own directory, holds it to the
//! part asked and the tree it read itself, its sums to its record and each
//! program to its sums ([`verified`]), and moves it into its name, never
//! over one there; a part of a commit stored before is answered `stored`,
//! never built again. That the entry holds only programs cargo compiled in
//! that build ([`laid`]) is the commit's own driver's word, which reaches
//! entries of its own tree alone: so a commit's code lays an entry of its
//! own tree alone. The store's unit copies the builder's own files alone,
//! reached through no link ([`Laid`]). The builder's socket takes one
//! connection until the unit of the last is stopped, every process of its
//! build ended; the store's unit lets go of the host's one build only once
//! that connection ended ([`BuilderUnit`]). Lanes, QA and gates read the
//! store and write nothing there.
//!
//! **Taken, each file checked** ([`take`]). A run that tests a named commit
//! -- its working tree its `HEAD`'s, nothing staged or changed -- lays the
//! entry of its key into its target directory, a file at a time, and holds
//! every file laid to the entry's `SHA256SUMS` by its own SHA-256, and that
//! list to the digest the entry's record keeps; the store, the entry and
//! each file the store's account's alone ([`owned`]). One difference
//! refuses the whole entry: what was laid goes, and the run builds the set
//! itself. A run says what it did on one line of its log, `release: taken
//! <key> <digest>`, `release: refused <key> <file>` or `release: built
//! <key>: <why>` -- every build of the run's own, a publishing run's and a
//! build for measuring's too --, from which builds per key are counted
//! (measuring-order.md item 2).
//!
//! **A second asker waits.** The unit marks a part of a commit it builds
//! with `<mark>.building` ([`Request::mark`]), the moment it was asked in
//! it, locked by the unit for as long as it builds, and locked before it
//! has its name; once the host's one build is the unit's, it notes the
//! build's start beside it (`<mark>.started`). An asker waits for that lock
//! -- while the build is queued until [`QUEUE_WAITED_WITHIN`] after the
//! ask, about one whole build's wall time, once it started until
//! [`BUILT_WITHIN`] after the start, above a whole build's recorded median
//! (2,605 processor-seconds, buildspeed-r41) --, and builds itself after
//! it, writing nothing to the store; the unit builds on, for the next
//! asker, until [`QUEUED_WITHIN`] after the ask.
//!
//! **For tests alone.** A run that publishes never takes: stage 3's run,
//! which the driver states as the release tier (`ATOMOS_CI_TIER=release`,
//! [`crate::inputs::TIER`]), whose own effect stage builds the set the
//! release step then packages, and a release's build, which states itself
//! so ([`publishing`]); nor does a build for measuring. The release step's
//! `--unchanged` reads a set taken before by the entry's sums
//! ([`unchanged`]).

use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_output::Output;
use atomos_syscall_process::locked::{Locked, Untaken, Unwaited};
use atomos_syscall_process::replacement::{self, Attributes, Existing, Name, Replacement};

use self::builder::ended;
use super::sums::{self, Digest, Sums};
use crate::process::Program;

pub use self::builder::{
    Builder, BuilderUnit, CRATES, Commits, Compiler, Laid, build_served, built_on,
    configured_above, crates_config,
};

mod builder;

/// The store's place on a build host: its work disk, where a target
/// directory's builds are, emptied with it when the host is evicted
/// (`build-vms.md`).
pub const PLACE: &str = "/srv/work/tests-store";

/// The socket the store's unit is asked through ([`ask`]; its unit is
/// written by `ci/host-setup.sh`).
pub const ASKED_AT: &str = "/run/atomos-tests-store.socket";

/// The account that writes the store, and the name of its units.
pub const ACCOUNT: &str = "atomos-tests-store";

/// What a mark of a key being built is named with, after the key's name.
pub const BUILDING: &str = ".building";

/// What the note of the key a part of a commit was stored as is named
/// with, after its mark's name.
pub const STORED: &str = ".stored";

/// What the note of the start of a build marked is named with, after its
/// mark's name: written once the host's one build is its own, and gone
/// before its mark.
pub const STARTED: &str = ".started";

/// An entry's record: its key's text, its sums' digest, where each program
/// goes.
pub const RECORD: &str = "record";

/// An entry's list of sums, as a release's ([`super::sums`]).
pub const SUMS: &str = "SHA256SUMS";

/// The directory of a target's release directory where a run keeps the
/// record and the sums of what it took ([`take`], [`unchanged`]).
pub const TAKEN: &str = ".tests-store-taken";

/// The store's own directory of builds under way, each a directory of its
/// own, never an entry's name.
pub const WORK: &str = ".work";

/// How long an asker waits for the unit's answer: its fetch of the commit
/// and the part of it marked.
pub const ANSWERED_WITHIN: Duration = Duration::from_mins(30);

/// How long an asker waits for a key being built, from its build's start:
/// above a whole build's recorded median, 2,605 processor-seconds
/// (buildspeed-r41). Before it starts, an asker waits
/// [`QUEUE_WAITED_WITHIN`] from its ask.
pub const BUILT_WITHIN: Duration = Duration::from_hours(1);

/// How long a build marked may wait for the host's one build, from the
/// ask, before it starts: the unit's wait for it. The unit builds on past
/// an asker that gave up ([`QUEUE_WAITED_WITHIN`]), for the next.
pub const QUEUED_WITHIN: Duration = Duration::from_hours(2);

/// One whole build's wall time of the release set at its 90th percentile:
/// 520 s of 614 whole builds on the build hosts on 2026-12-31, median
/// 409 s, most 808 s (`dispatch/runs/2026-12-31.jsonl`, the phases
/// `release` and `tested`).
pub const BUILD_WALL_P90: Duration = Duration::from_secs(520);

/// How long an asker waits for a build marked that has not started, from
/// its ask, before it builds the set itself: [`BUILD_WALL_P90`] rounded up
/// to the minute, ten minutes (the coordinator's decision 2 (a) on the
/// second review of releasesetonce). A run behind more than about one
/// build queued ends sooner by building itself than by waiting, as it did
/// before the store.
pub const QUEUE_WAITED_WITHIN: Duration =
    Duration::from_secs(BUILD_WALL_P90.as_secs().div_ceil(60) * 60);

/// The longest request the unit reads: a part's word, a commit and the
/// path of the asker's checkout.
const REQUEST_LONGEST: u64 = 4200;

/// The longest answer an asker reads.
const ANSWER_LONGEST: u64 = 512;

/// How long the unit waits for an asker's request.
const REQUESTED_WITHIN: Duration = Duration::from_secs(10);

/// How long a tool that answers at once may take.
const ASKED_WITHIN: Duration = Duration::from_mins(5);

/// The account the store's builds run as, the commit's own code and all:
/// another than the store's, which cannot write the store.
pub const BUILDER: &str = "atomos-tests-build";

/// The socket the builder's unit is asked through, by the store's account
/// alone ([`BuilderUnit`]).
pub const BUILDER_AT: &str = "/run/atomos-tests-build.socket";

/// Root's directory on the work disk that holds [`BUILDER_PLACE`], which
/// the builder's account cannot write: so that nothing a build leaves
/// there -- cargo's configuration above a checkout -- reaches the next.
pub const BUILDERS: &str = "/srv/work/tests-build";

/// Where the builder's account builds, each build in a directory of its
/// own: made anew by root before each build and removed after it.
pub const BUILDER_PLACE: &str = "/srv/work/tests-build/build";

/// How long the builder's build of the commit may take: ten minutes below
/// [`BUILT_WITHIN`], the store's unit's wait for it, for the builder's fetch
/// of the commit before it, each of its Git calls bounded apart
/// ([`ASKED_WITHIN`]). A build the store gave up on ends by this bound at
/// the latest, and the next waits meanwhile: systemd hands the builder's
/// socket its next connection only once the unit before is dead.
const COMPILED_WITHIN: Duration = Duration::from_mins(50);

/// How long the store's unit waits for the end of the builder's
/// connection once the build answered: systemd holds it until the unit of
/// the build is dead, its directory removed, and takes the next connection
/// only then.
const ENDED_WITHIN: Duration = Duration::from_mins(5);

/// How long the builder keeps an entry it laid for the store's unit to copy.
const COPIED_WITHIN: Duration = Duration::from_mins(5);

/// What an entry holds: the release set, or the programs a machine's test
/// alone runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    /// The release set.
    Set,
    /// The programs a machine's test alone runs (`--tested`).
    Tested,
}

impl Part {
    /// The part a request's `--tested` asks.
    #[must_use]
    pub const fn of(tested: bool) -> Self {
        if tested { Self::Tested } else { Self::Set }
    }

    /// The word it is written with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Set => "set",
            Self::Tested => "tested",
        }
    }

    /// The part `word` writes.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        [Self::Set, Self::Tested]
            .into_iter()
            .find(|part| part.word() == word)
    }
}

/// What the store could not do, or what keeps a key from being stated.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file or directory could not be read.
    #[error("{} could not be read", path.display())]
    Unread {
        /// It.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A file or directory could not be written, moved or removed.
    #[error("{} could not be written", path.display())]
    Unwritten {
        /// It.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A program could not be run.
    #[error(transparent)]
    Program(#[from] crate::process::Error),
    /// A program ran and failed.
    #[error("{program} failed with status {status}: {said}")]
    Failed {
        /// The program and its arguments.
        program: String,
        /// Its status.
        status: i32,
        /// What it said on its standard error.
        said: String,
    },
    /// Git could not name the tree.
    #[error(transparent)]
    Repository(#[from] crate::repository::Error),
    /// The list of tools could not be read.
    #[error(transparent)]
    Tools(#[from] crate::tools::Error),
    /// dpkg's status could not be read.
    #[error("dpkg's status could not be read")]
    Status(#[source] atomos_debian::status::Error),
    /// A part of the key holds a line's end, which its text cannot.
    #[error("the key's {0} holds a line's end")]
    Unkeyable(&'static str),
    /// The set's build failed.
    #[error(transparent)]
    Built(#[from] Box<super::programs::Error>),
    /// A program cargo found built before, in a target directory that was
    /// to be empty: no program of this build.
    #[error(
        "{0} was not compiled by this build: cargo found it built before, in a target directory that was to be empty"
    )]
    Unbuilt(String),
    /// A program cargo built outside a profile's directory of the target,
    /// or of a name no list holds.
    #[error("cargo built {}, which is no program of a profile's directory of the target", .0.display())]
    Misplaced(PathBuf),
    /// Two programs of one name.
    #[error("two programs are named {0}")]
    Twice(String),
    /// The build built no program.
    #[error("the build built no program")]
    Nothing,
    /// A program whose bytes hold the path of the checkout it was built
    /// in: no program of another checkout's.
    #[error(
        "{0} holds the path of the checkout it was built in, so it is no program another checkout may take"
    )]
    Bound(String),
    /// The sysroot could not be laid.
    #[error("the sysroot is not its pins and could not be laid")]
    Sysroot,
    /// The request was none the unit reads.
    #[error("the request is no part's word, a commit and a checkout's path: {0}")]
    Request(String),
    /// The key the commit's driver stated is not of the part asked, or not
    /// of the commit's tree as the unit's own Git names it.
    #[error("the key the commit's driver stated is not of the {part} of the tree {tree}")]
    Misstated {
        /// The part asked.
        part: &'static str,
        /// The commit's tree.
        tree: String,
    },
    /// A place of the store is not its account's alone.
    #[error("{} is not the tests' store's own: another account owns it or may write it", .0.display())]
    Unowned(PathBuf),
    /// A file of an entry the commit's build wrote is none the unit keeps:
    /// a link, a directory, or not what the entry's sums say.
    #[error("{0} of the entry the commit's build wrote is not what its record and sums say")]
    Unkept(String),
    /// Cargo's configuration in a directory above a checkout: none of the
    /// commit's, so maybe what an earlier build left, and named by no key.
    #[error(
        "{} is cargo's configuration above the checkout, which no key names and no build of \
         the store reads",
        .0.display()
    )]
    Configured(PathBuf),
    /// The builder's unit took no request: the connection ended first, as
    /// systemd ends one while the unit of the last build still stops.
    #[error("the builder's unit took no request: the connection ended before it took one")]
    Unaccepted,
    /// Cargo's configuration could not be read as TOML.
    #[error("{} is no configuration of cargo's: {why}", path.display())]
    Unconfigured {
        /// The file.
        path: PathBuf,
        /// Why, as the TOML reader says it.
        why: String,
    },
}

/// A key: everything an entry's bytes depend on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    /// The part.
    pub part: Part,
    /// The tree, as Git names the working directory.
    pub tree: String,
    /// The revision stated: each variable and its value.
    pub stated: Vec<(String, String)>,
    /// The compiler, as `rustc -vV` says it, a line each.
    pub compiler: Vec<String>,
    /// Cargo, as `cargo -V` says it.
    pub cargo: String,
    /// Where cargo reads crates.io's crates from, as the key says it
    /// ([`Crates::keyed`]): the paths of their sources are in the
    /// programs' bytes.
    pub crates: String,
    /// Each pin of the sysroot, its file's name and SHA-256.
    pub sysroot: Vec<(String, String)>,
    /// Each Debian package of `ci/tools.tsv`, its name (and architecture
    /// where dpkg names one) and the version installed, or `absent`.
    pub tools: Vec<(String, String)>,
}

impl Key {
    /// Its text: a line a part, in one order, each value as stated.
    #[must_use]
    pub fn text(&self) -> String {
        let mut text = format!("part {}\ntree {}\n", self.part.word(), self.tree);
        for (name, value) in &self.stated {
            let _ = writeln!(text, "stated {name} {value}");
        }
        for line in &self.compiler {
            let _ = writeln!(text, "rustc {line}");
        }
        let _ = writeln!(text, "cargo {}", self.cargo);
        let _ = writeln!(text, "crates {}", self.crates);
        for (pin, digest) in &self.sysroot {
            let _ = writeln!(text, "sysroot {pin} {digest}");
        }
        for (package, version) in &self.tools {
            let _ = writeln!(text, "package {package} {version}");
        }
        text
    }

    /// Its name: its text's SHA-256.
    #[must_use]
    pub fn name(&self) -> String {
        crate::digest::of_bytes(self.text().as_bytes())
    }
}

/// What a key is stated from of the machine it is stated on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Machine {
    /// The tree, as Git names the working directory.
    pub tree: String,
    /// `HEAD`'s commit and its tree, where the checkout has one.
    pub head: Option<(String, String)>,
    /// What `rustc -vV` answered.
    pub compiler: String,
    /// What `cargo -V` answered.
    pub cargo: String,
    /// Where cargo reads crates.io's crates from, as the key says it
    /// ([`crates`], [`Crates::keyed`]).
    pub crates: String,
    /// Cargo's configuration in a directory above the checkout but its
    /// home, which cargo reads with the commit's own: no key is stated
    /// where there is one ([`configuration_above`]).
    pub configured: Option<PathBuf>,
    /// dpkg's status file.
    pub packages: String,
}

impl Machine {
    /// This machine, for the checkout at `root`.
    ///
    /// # Errors
    ///
    /// Git, rustc or cargo could not be asked, or dpkg's status read.
    pub fn this(root: &Path) -> Result<Self, Error> {
        let directories = atomos_directories::Directories::of(|name| std::env::var_os(name.word()));
        let tree = crate::repository::working_tree(root, &directories)?;
        let head = match (
            answered(
                &Program::new("git")
                    .args(["rev-parse", "HEAD"])
                    .current_dir(root),
            ),
            answered(
                &Program::new("git")
                    .args(["rev-parse", "HEAD^{tree}"])
                    .current_dir(root),
            ),
        ) {
            (Ok(commit), Ok(tree)) => Some((commit.trim().to_owned(), tree.trim().to_owned())),
            _ => None,
        };
        let compiler = answered(&Program::new("rustc").arg("-vV").current_dir(root))?;
        let cargo = answered(&Program::cargo().arg("-V").current_dir(root))?;
        let (cargo_home, _) = super::programs::homes(&|name| std::env::var_os(name));
        let crates = crates(&cargo_home)?.keyed();
        let configured = configuration_above(root, &cargo_home);
        let status = atomos_debian::status::PATH;
        let packages = std::fs::read_to_string(status).map_err(unread_at(Path::new(status)))?;
        Ok(Self {
            tree,
            head,
            compiler,
            cargo,
            crates,
            configured,
            packages,
        })
    }

    /// The commit the working tree is, where it is one: `HEAD`'s, its tree
    /// the working directory's, nothing staged or changed.
    #[must_use]
    pub fn named(&self) -> Option<&str> {
        self.head
            .as_ref()
            .filter(|(_, tree)| *tree == self.tree)
            .map(|(commit, _)| commit.as_str())
    }
}

/// The key of `part` of the checkout at `root`, its revision `stated`, on
/// `machine`.
///
/// # Errors
///
/// `ci/tools.tsv`, dpkg's status or a pin unread; a part holding a line's
/// end; [`Error::Configured`]: cargo's configuration above the checkout,
/// which no key names.
pub fn key(
    root: &Path,
    part: Part,
    stated: &[(String, String)],
    machine: &Machine,
) -> Result<Key, Error> {
    if let Some(found) = &machine.configured {
        return Err(Error::Configured(found.clone()));
    }
    let line = |what, value: &str| {
        if value.contains('\n') {
            Err(Error::Unkeyable(what))
        } else {
            Ok(value.to_owned())
        }
    };
    let mut stated_lines = Vec::new();
    for (name, value) in stated {
        stated_lines.push((line("statement", name)?, line("statement", value)?));
    }
    let compiler: Vec<String> = machine
        .compiler
        .lines()
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect();
    let tools = crate::tools::read_file(&root.join(crate::tools::LIST))?;
    let listed: Vec<String> = tools
        .iter()
        .filter(|tool| tool.kind == crate::tools::Kind::Package)
        .map(|tool| tool.name.clone())
        .collect();
    let packages = needed(&listed, &machine.packages)?;
    Ok(Key {
        part,
        tree: line("tree", &machine.tree)?,
        stated: stated_lines,
        compiler,
        cargo: line("cargo", machine.cargo.trim())?,
        crates: line("crates", &machine.crates)?,
        sysroot: pins(root)?,
        tools: packages,
    })
}

/// The key's line of crates.io's crates read from crates.io, or from the
/// host's crate store ([`CRATES`]): the store's builder's, whichever the
/// host has ([`Commits`]).
pub const CRATES_IO: &str = "crates.io";

/// Where cargo reads crates.io's crates from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Crates {
    /// crates.io itself: each crate unpacked into the cargo home's
    /// [`super::programs::CRATES_IO_SOURCES`].
    CratesIo,
    /// A directory of them (`directory <path>`, as a slot's home names the
    /// host's crate store, [`CRATES`]): each crate in `<name>-<version>`,
    /// its files held by cargo to the checksums beside them and the crate
    /// to the lock's, as crates.io's are.
    Directory(PathBuf),
    /// Any other source: its kind and where, or the source named.
    Other(String),
}

impl Crates {
    /// The key's line: [`CRATES_IO`] for crates.io and the host's crate
    /// store ([`CRATES`]) alike -- root fills the store with crates.io's
    /// files of the locks, each crate in the layout crates.io's have, which
    /// a build writes at the one neutral path crates.io's get
    /// ([`super::programs::Remaps`]; one set built from each was the same
    /// bytes) --, so that a run of either kind of home takes what the
    /// store's builder built; any other directory `directory <path>` and
    /// any other source its kind and where, which no entry of the
    /// builder's is keyed by: a directory of anyone's making may hold
    /// crates changed with their checksums.
    #[must_use]
    pub fn keyed(&self) -> String {
        match self {
            Self::CratesIo => CRATES_IO.to_owned(),
            Self::Directory(directory) if directory == Path::new(CRATES) => CRATES_IO.to_owned(),
            Self::Directory(directory) => format!("directory {}", directory.display()),
            Self::Other(said) => said.clone(),
        }
    }
}

/// Where cargo, its home at `cargo_home`, reads crates.io's crates from,
/// as the home's configuration says -- `config` before `config.toml`, as
/// cargo takes the one without the extension where both are there --:
/// crates.io, or the source that replaces it, a directory's path as cargo
/// reads a relative one, beside the directory of the configuration's
/// directory. A build writes the paths of the crates' sources into its
/// programs.
///
/// # Errors
///
/// A configuration could not be read, or is no TOML.
pub fn crates(cargo_home: &Path) -> Result<Crates, Error> {
    for name in ["config", "config.toml"] {
        let path = cargo_home.join(name);
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(source) => return Err(Error::Unread { path, source }),
        };
        let table: toml::Table =
            text.parse()
                .map_err(|error: toml::de::Error| Error::Unconfigured {
                    path: path.clone(),
                    why: error.message().trim().to_owned(),
                })?;
        let sources = table.get("source").and_then(toml::Value::as_table);
        let Some(replacing) = sources
            .and_then(|sources| sources.get("crates-io"))
            .and_then(|crates_io| crates_io.get("replace-with"))
            .and_then(toml::Value::as_str)
        else {
            return Ok(Crates::CratesIo);
        };
        let replacement = sources
            .and_then(|sources| sources.get(replacing))
            .and_then(toml::Value::as_table);
        if let Some(directory) = replacement
            .and_then(|replacement| replacement.get("directory"))
            .and_then(toml::Value::as_str)
        {
            return Ok(Crates::Directory(
                cargo_home.parent().unwrap_or(cargo_home).join(directory),
            ));
        }
        return Ok(Crates::Other(
            ["local-registry", "registry", "git"]
                .into_iter()
                .find_map(|kind| {
                    let place = replacement?.get(kind)?.as_str()?;
                    Some(format!("{kind} {place}"))
                })
                .unwrap_or_else(|| format!("replaced by {replacing}")),
        ));
    }
    Ok(Crates::CratesIo)
}

/// Each package `listed` names and every package it needs, as `status`,
/// dpkg's, relates them -- `Pre-Depends` and `Depends`, each alternative
/// installed, a virtual package by what provides it --: its name (and
/// architecture where dpkg names one) and the version installed, sorted;
/// a package listed that is not installed `absent`. So that a C compiler
/// or linker `build-essential` pulls in, upgraded, keys anew.
///
/// # Errors
///
/// [`Error::Status`]: the status, or a package's relations, unread.
pub fn needed(listed: &[String], status: &str) -> Result<Vec<(String, String)>, Error> {
    let installed = atomos_debian::status::read(status).map_err(Error::Status)?;
    let mut by_name: std::collections::BTreeMap<String, Vec<usize>> =
        std::collections::BTreeMap::new();
    for (at, package) in installed.iter().enumerate() {
        if package.status.settled() {
            for name in package.names().map_err(Error::Status)? {
                by_name.entry(name).or_default().push(at);
            }
        }
    }
    let mut wanted: Vec<String> = listed.to_vec();
    let mut seen = std::collections::BTreeSet::new();
    let mut taken = std::collections::BTreeSet::new();
    let mut packages = Vec::new();
    while let Some(name) = wanted.pop() {
        if !seen.insert(name.clone()) {
            continue;
        }
        let Some(found) = by_name.get(&name) else {
            if listed.contains(&name) {
                packages.push((name, "absent".to_owned()));
            }
            continue;
        };
        for &at in found {
            if !taken.insert(at) {
                continue;
            }
            let package = &installed[at];
            let named = package.architecture().map_or_else(
                || package.name.to_owned(),
                |architecture| format!("{}:{architecture}", package.name),
            );
            packages.push((named, package.version().unwrap_or("-").to_owned()));
            for relation in package.needs().map_err(Error::Status)? {
                wanted.extend(
                    relation
                        .alternatives
                        .into_iter()
                        .map(|alternative| alternative.name),
                );
            }
        }
    }
    packages.sort();
    packages.dedup();
    Ok(packages)
}

/// The key of `part` of the checkout at `root`, its revision `stated`, on
/// this machine, and the commit its working tree is, where it is one
/// ([`Machine::named`]).
pub fn keyed(
    root: &Path,
    part: Part,
    stated: &[(String, String)],
) -> (Result<Key, Error>, Option<String>) {
    match Machine::this(root) {
        Ok(machine) => (
            key(root, part, stated, &machine),
            machine.named().map(str::to_owned),
        ),
        Err(error) => (Err(error), None),
    }
}

/// Each pin of the sysroot of the checkout at `root`, its file's name and
/// SHA-256, by name: none where it declares no sysroot.
///
/// # Errors
///
/// The pins' directory or a pin could not be read.
fn pins(root: &Path) -> Result<Vec<(String, String)>, Error> {
    let directory = root.join(crate::sysroot::PINS);
    let entries = match std::fs::read_dir(&directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => {
            return Err(Error::Unread {
                path: directory,
                source,
            });
        }
    };
    let mut pins = Vec::new();
    for entry in entries {
        let path = entry.map_err(unread_at(&directory))?.path();
        let name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        if path.extension().is_some_and(|extension| extension == "pin") {
            pins.push((
                name,
                crate::digest::of_file(&path).map_err(unread_at(&path))?,
            ));
        }
    }
    pins.sort();
    Ok(pins)
}

/// What an entry's record says beside its key: its sums' digest, and the
/// profile's directory of the target each program goes into.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// The key's text.
    pub key: String,
    /// The SHA-256 of the entry's `SHA256SUMS`.
    pub sums: Digest,
    /// Each program, its profile's directory and its name, by name.
    pub placed: Vec<(String, String)>,
}

impl Record {
    /// It written: the key's text, `sums <digest>`, then `placed <profile>
    /// <program>` a line each.
    #[must_use]
    pub fn written(&self) -> String {
        let mut text = format!("{}sums {}\n", self.key, self.sums);
        for (profile, program) in &self.placed {
            let _ = writeln!(text, "placed {profile} {program}");
        }
        text
    }

    /// `text` read as the record of the key whose text is `key`: none where
    /// it is another key's or out of its form.
    #[must_use]
    pub fn read(text: &str, key: &str) -> Option<Self> {
        let rest = text.strip_prefix(key)?;
        let mut lines = rest.lines();
        let sums = Digest::of_text(lines.next()?.strip_prefix("sums ")?)?;
        let mut placed = Vec::new();
        for line in lines {
            let (profile, program) = line.strip_prefix("placed ")?.split_once(' ')?;
            if !sums::valid_name(profile) || !sums::valid_name(program) {
                return None;
            }
            placed.push((profile.to_owned(), program.to_owned()));
        }
        (rest.ends_with('\n') && !placed.is_empty()).then(|| Self {
            key: key.to_owned(),
            sums,
            placed,
        })
    }
}

/// An entry taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Taken {
    /// The key's name.
    pub name: String,
    /// The SHA-256 of its `SHA256SUMS`.
    pub digest: Digest,
    /// How many programs were laid.
    pub programs: usize,
}

/// Why an entry was not taken.
#[derive(Debug, thiserror::Error)]
pub enum Untook {
    /// The store holds no entry of the key.
    #[error("the store holds no entry of the key")]
    Absent,
    /// The entry differs from what its record says, at `file`: refused
    /// whole, nothing of it left laid.
    #[error("{file} is not what the entry's record says")]
    Refused {
        /// The file.
        file: String,
    },
    /// A place of the entry is not the store's account's alone: another
    /// account owns it or may write it, or it is a link.
    #[error("{} is not the tests' store's own: another account owns it or may write it", .0.display())]
    Unowned(PathBuf),
    /// Something could not be read or laid.
    #[error(transparent)]
    Failed(#[from] Error),
}

/// Whether the place at `path` is the account `owner`'s alone: not a
/// link, owned by it, and writable by no group or other account -- so that
/// no other account could have laid it, or change what its name holds.
///
/// # Errors
///
/// [`Untook::Unowned`]; [`Untook::Failed`]: it could not be read.
pub fn owned(path: &Path, owner: u32) -> Result<(), Untook> {
    use std::os::unix::fs::MetadataExt as _;
    let metadata = std::fs::symlink_metadata(path).map_err(unread_at(path))?;
    if metadata.file_type().is_symlink() || metadata.uid() != owner || metadata.mode() & 0o022 != 0
    {
        return Err(Untook::Unowned(path.to_path_buf()));
    }
    Ok(())
}

/// The entry of `key` in the store at `store` laid into the target
/// directory `target`, each program into its profile's directory, and
/// every file laid held to the entry's `SHA256SUMS` by its own SHA-256 and
/// that list to the record's digest; the record and the sums kept beside
/// as [`TAKEN`] for [`unchanged`]. The store, the entry and each of its
/// files are the account `owner`'s alone ([`owned`]). One difference
/// refuses the whole entry, and whatever was laid of it goes.
///
/// # Errors
///
/// [`Untook::Absent`]: no entry; [`Untook::Refused`]: one file is not its
/// record's; [`Untook::Unowned`]: a place is not `owner`'s alone;
/// [`Untook::Failed`]: a file could not be read or laid.
pub fn take(store: &Path, owner: u32, key: &Key, target: &Path) -> Result<Taken, Untook> {
    let name = key.name();
    let entry = store.join(&name);
    if !entry.is_dir() {
        return Err(Untook::Absent);
    }
    let refused = |file: &str| Untook::Refused {
        file: file.to_owned(),
    };
    for place in [store, &entry, &entry.join(RECORD), &entry.join(SUMS)] {
        owned(place, owner)?;
    }
    let record_path = entry.join(RECORD);
    let record_text = read_text(&record_path)?;
    let record = Record::read(&record_text, &key.text()).ok_or_else(|| refused(RECORD))?;
    let sums_bytes = read_bytes(&entry.join(SUMS))?;
    if Digest::of_content(&sums_bytes) != record.sums {
        return Err(refused(SUMS));
    }
    let listed = Sums::read(&sums_bytes).map_err(|_| refused(SUMS))?;
    let mut named: Vec<&str> = record
        .placed
        .iter()
        .map(|(_, file)| file.as_str())
        .collect();
    named.sort_unstable();
    if !listed
        .entries()
        .iter()
        .map(|entry| entry.name.as_str())
        .eq(named)
    {
        return Err(refused(SUMS));
    }
    forget(target, key.part)?;
    let mut laid = Vec::new();
    let held = lay_checked((&entry, owner), target, &record, &listed, &mut laid);
    if let Err(error) = held {
        for path in &laid {
            let _ = std::fs::remove_file(path);
        }
        return Err(error);
    }
    keep_taken((target, key.part), &record_text, &sums_bytes)?;
    Ok(Taken {
        name,
        digest: record.sums,
        programs: laid.len(),
    })
}

/// Each program of the entry at `entry` laid into its profile's directory
/// of `target`, each path laid noted in `laid`, and the file laid held to
/// `listed`.
///
/// # Errors
///
/// As [`take`].
fn lay_checked(
    (entry, owner): (&Path, u32),
    target: &Path,
    record: &Record,
    listed: &Sums,
    laid: &mut Vec<PathBuf>,
) -> Result<(), Untook> {
    for (profile, file) in &record.placed {
        let directory = target.join(profile);
        std::fs::create_dir_all(&directory).map_err(unwritten_at(&directory))?;
        let to = directory.join(file);
        let from = entry.join(file);
        owned(&from, owner)?;
        let mut source = std::fs::File::open(&from).map_err(unread_at(&from))?;
        laid.push(to.clone());
        replacement::replace(
            &to,
            Attributes::mode(0o755),
            Existing::Replaced,
            |mut written| std::io::copy(&mut source, &mut written).map(drop),
        )
        .map_err(unwritten_at(&to))?;
        let digest = Digest::of_file(&to).map_err(unread_at(&to))?;
        let expected = listed.entries().iter().find(|entry| entry.name == *file);
        if expected.map(|entry| &entry.digest) != Some(&digest) {
            return Err(Untook::Refused { file: file.clone() });
        }
    }
    Ok(())
}

/// Where `target` keeps what was taken of `part`: [`TAKEN`] in its release
/// directory, a directory a part, so that the set's and the tested
/// programs' are told apart.
fn kept(target: &Path, part: Part) -> PathBuf {
    target
        .join(super::programs::RELEASE)
        .join(TAKEN)
        .join(part.word())
}

/// The record and the sums of what was taken of `part`, kept in `target`
/// ([`kept`]).
///
/// # Errors
///
/// [`Error::Unwritten`].
fn keep_taken((target, part): (&Path, Part), record: &str, sums: &[u8]) -> Result<(), Error> {
    let kept = kept(target, part);
    std::fs::create_dir_all(&kept).map_err(unwritten_at(&kept))?;
    for (name, bytes) in [(RECORD, record.as_bytes()), (SUMS, sums)] {
        let path = kept.join(name);
        replacement::replace(
            &path,
            Attributes::mode(0o644),
            Existing::Replaced,
            |mut file| file.write_all(bytes),
        )
        .map_err(unwritten_at(&path))?;
    }
    Ok(())
}

/// What a run took of `part` kept in `target` forgotten: a build of its own
/// lays other programs, which [`unchanged`] then holds to nothing taken.
///
/// # Errors
///
/// [`Error::Unwritten`]: it could not be removed.
pub fn forget(target: &Path, part: Part) -> Result<(), Error> {
    let kept = kept(target, part);
    match std::fs::remove_dir_all(&kept) {
        Err(source) if source.kind() != std::io::ErrorKind::NotFound => {
            Err(Error::Unwritten { path: kept, source })
        }
        _ => Ok(()),
    }
}

/// Where `key`'s part in `target` was taken from the store, of `key`
/// itself ([`TAKEN`]), whether every program laid is still what the entry's
/// sums say, the release step's `--unchanged` for a set taken: the key's
/// name where each is, none where nothing of the key was taken.
///
/// # Errors
///
/// [`Untook::Refused`] naming the first program that differs;
/// [`Untook::Failed`] where the kept record or a program could not be read.
pub fn unchanged(target: &Path, key: &Key) -> Result<Option<String>, Untook> {
    let kept = kept(target, key.part);
    let record_text = match std::fs::read_to_string(kept.join(RECORD)) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(Error::Unread {
                path: kept.join(RECORD),
                source,
            }
            .into());
        }
    };
    let key_text = key.text();
    if !record_text.starts_with(&key_text) {
        return Ok(None);
    }
    let refused = |file: &str| Untook::Refused {
        file: file.to_owned(),
    };
    let record = Record::read(&record_text, &key_text).ok_or_else(|| refused(RECORD))?;
    let sums_bytes = read_bytes(&kept.join(SUMS))?;
    if Digest::of_content(&sums_bytes) != record.sums {
        return Err(refused(SUMS));
    }
    let listed = Sums::read(&sums_bytes).map_err(|_| refused(SUMS))?;
    for (profile, file) in &record.placed {
        let path = target.join(profile).join(file);
        let digest = Digest::of_file(&path).map_err(unread_at(&path))?;
        if !listed
            .entries()
            .iter()
            .any(|entry| entry.name == *file && entry.digest == digest)
        {
            return Err(refused(file));
        }
    }
    Ok(Some(key.name()))
}

/// The bytes of the file at `path`.
fn read_bytes(path: &Path) -> Result<Vec<u8>, Error> {
    std::fs::read(path).map_err(unread_at(path))
}

/// The text of the file at `path`.
fn read_text(path: &Path) -> Result<String, Error> {
    std::fs::read_to_string(path).map_err(unread_at(path))
}

/// What a failed read of `path` is said as: [`Error::Unread`].
fn unread_at(path: &Path) -> impl Fn(std::io::Error) -> Error + Copy + '_ {
    move |source| Error::Unread {
        path: path.to_path_buf(),
        source,
    }
}

/// What a failed write of `path` is said as: [`Error::Unwritten`].
fn unwritten_at(path: &Path) -> impl Fn(std::io::Error) -> Error + Copy + '_ {
    move |source| Error::Unwritten {
        path: path.to_path_buf(),
        source,
    }
}

/// Whether the run whose tier is `tier` ([`crate::inputs::TIER`]) publishes
/// what it builds: stage 3's, the release tier's, whose effect stage builds
/// the set the release step packages in its checkout
/// (D-20261224-0010: a release is built once, in one build environment).
#[must_use]
pub fn publishing(tier: Option<&str>) -> bool {
    tier == Some(crate::model::Tier::Release.word())
}

/// A cargo message of an artefact with a program: its path, and whether
/// cargo found it built before.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Executable {
    /// Where cargo laid it.
    pub path: PathBuf,
    /// Whether cargo found it built before (`fresh`).
    pub fresh: bool,
}

/// The programs cargo's JSON messages `messages` name, each once: every
/// `compiler-artifact` with an executable.
///
/// # Errors
///
/// A line that is no JSON, as [`super::programs::anew`] says it.
pub fn executables(messages: &str) -> Result<Vec<Executable>, Error> {
    let mut found: Vec<Executable> = Vec::new();
    for line in messages.lines().filter(|line| !line.trim().is_empty()) {
        let message: atomos_json::Value = atomos_json::from_str(line).map_err(|source| {
            Error::Built(Box::new(super::programs::Error::Message {
                line: line.to_owned(),
                why: atomos_error::said(&source),
            }))
        })?;
        let artefact =
            message.get("reason").and_then(atomos_json::Value::as_str) == Some("compiler-artifact");
        let path = message
            .get("executable")
            .and_then(atomos_json::Value::as_str);
        if let (true, Some(path)) = (artefact, path) {
            let fresh = message
                .get("fresh")
                .and_then(atomos_json::Value::as_bool)
                .unwrap_or(true);
            let path = PathBuf::from(path);
            match found.iter_mut().find(|known| known.path == path) {
                Some(known) => known.fresh &= fresh,
                None => found.push(Executable { path, fresh }),
            }
        }
    }
    Ok(found)
}

/// What one build of the store's own built, an entry is written of: the
/// checkout it built, its target directory, and the tools the release is
/// made with that it built too, which no entry holds.
///
/// A tool reads its checkout's sources from where it was compiled --
/// `atomos-manual-build` the Manual's, by `CARGO_MANIFEST_DIR` -- so its
/// bytes hold the path of the store's own checkout, gone once the entry is
/// written: every run that takes the set builds its tools itself
/// ([`super::programs::tools_built`]). Measured on one commit built at two
/// paths: the set's 47 other programs the same bytes, the tool alone not.
#[derive(Debug, Clone, Copy)]
pub struct Build<'a> {
    /// The checkout built.
    pub checkout: &'a Path,
    /// Its target directory.
    pub target: &'a Path,
    /// The names of the tools the release is made with.
    pub tools: &'a [String],
}

/// Whether `bytes` hold `path`'s.
fn holds(bytes: &[u8], path: &Path) -> bool {
    let needle = path.as_os_str().as_encoded_bytes();
    !needle.is_empty() && bytes.windows(needle.len()).any(|window| window == needle)
}

/// Every program of `executables`, built in `build`'s target, laid flat
/// into `into` and listed: its profile's directory and name each, and the
/// entry's sums -- each refused where cargo found it built before, it lies
/// elsewhere than in a profile's directory of the target, or its bytes hold
/// the checkout's path; a tool of `build`'s left out.
///
/// # Errors
///
/// [`Error::Unbuilt`], [`Error::Misplaced`], [`Error::Twice`],
/// [`Error::Bound`], [`Error::Nothing`]; a file not read or written.
pub fn laid(
    executables: &[Executable],
    build: &Build<'_>,
    into: &Path,
) -> Result<(Vec<(String, String)>, Sums), Error> {
    let target = build.target;
    let mut placed = Vec::new();
    let mut entries = Vec::new();
    for executable in executables {
        let named = executable
            .path
            .strip_prefix(target)
            .ok()
            .and_then(|relative| {
                let mut parts = relative.iter().map(|part| part.to_str());
                match (parts.next(), parts.next(), parts.next()) {
                    (Some(Some(profile)), Some(Some(program)), None)
                        if sums::valid_name(profile) && sums::valid_name(program) =>
                    {
                        Some((profile.to_owned(), program.to_owned()))
                    }
                    _ => None,
                }
            })
            .ok_or_else(|| Error::Misplaced(executable.path.clone()))?;
        if executable.fresh {
            return Err(Error::Unbuilt(named.1));
        }
        if build.tools.contains(&named.1) {
            continue;
        }
        if placed.iter().any(|(_, program)| *program == named.1) {
            return Err(Error::Twice(named.1));
        }
        let bytes = std::fs::read(&executable.path).map_err(unread_at(&executable.path))?;
        if holds(&bytes, build.checkout) {
            return Err(Error::Bound(named.1));
        }
        let to = into.join(&named.1);
        replacement::replace(
            &to,
            Attributes::mode(0o555),
            Existing::Refused,
            |mut file| file.write_all(&bytes),
        )
        .map_err(unwritten_at(&to))?;
        let digest = Digest::of_content(&bytes);
        entries.push(sums::Entry {
            name: named.1.clone(),
            digest,
        });
        placed.push(named);
    }
    placed.sort_by(|one, other| one.1.cmp(&other.1));
    let listed = Sums::of(entries).ok_or(Error::Nothing)?;
    Ok((placed, listed))
}

/// The entry of `key` written into the empty directory `into`: the
/// programs `executables` names, built by `build` alone ([`laid`]), its
/// `SHA256SUMS` and its record, each read-only.
///
/// # Errors
///
/// As [`laid`]; a file not written.
pub fn written(
    key: &Key,
    executables: &[Executable],
    build: &Build<'_>,
    into: &Path,
) -> Result<Digest, Error> {
    let (placed, listed) = laid(executables, build, into)?;
    let sums_bytes = listed.bytes();
    let record = Record {
        key: key.text(),
        sums: Digest::of_content(&sums_bytes),
        placed,
    };
    for (name, bytes) in [
        (SUMS, sums_bytes.as_slice()),
        (RECORD, record.written().as_bytes()),
    ] {
        let path = into.join(name);
        replacement::replace(
            &path,
            Attributes::mode(0o444),
            Existing::Refused,
            |mut file| file.write_all(bytes),
        )
        .map_err(unwritten_at(&path))?;
    }
    Ok(record.sums)
}

/// A key being built, marked: `<key>.building` in the store, the moment it
/// was asked in it, locked by its builder from before it had its name until
/// it is dropped, when the note of its start and then the name go first.
#[derive(Debug)]
pub struct Mark {
    /// Where.
    path: PathBuf,
    /// Where its build's start is noted ([`STARTED`]).
    started: PathBuf,
    /// The lock, let go after the name goes.
    locked: Option<Locked>,
}

impl Mark {
    /// The build's start, `at`, noted beside the mark: the host's one build
    /// is its own, and an asker waits [`BUILT_WITHIN`] from it.
    ///
    /// # Errors
    ///
    /// [`Error::Unwritten`].
    pub fn started(&self, at: &str) -> Result<(), Error> {
        replacement::replace(
            &self.started,
            Attributes::mode(0o444),
            Existing::Replaced,
            |mut file| file.write_all(format!("{at}\n").as_bytes()),
        )
        .map_err(unwritten_at(&self.started))
    }
}

impl Drop for Mark {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.started);
        let _ = std::fs::remove_file(&self.path);
        drop(self.locked.take());
    }
}

/// The key named `name` marked as being built in the store at `store`,
/// `began` written in the mark: none where another builds it. A mark whose
/// builder ended without taking it away -- its lock free -- is taken over.
///
/// # Errors
///
/// [`Error::Unwritten`]: the mark could not be made or locked.
pub fn mark(store: &Path, name: &str, began: &str) -> Result<Option<Mark>, Error> {
    let path = store.join(format!("{name}{BUILDING}"));
    let started = store.join(format!("{name}{STARTED}"));
    let unwritten = unwritten_at(&path);
    // The start a builder that ended without its mark's drop noted is no
    // start of this one's.
    let fresh = |locked: Locked| {
        let _ = std::fs::remove_file(&started);
        Some(Mark {
            path: path.clone(),
            started: started.clone(),
            locked: Some(locked),
        })
    };
    let replacement = Replacement::beside(&path, Attributes::mode(0o444), Existing::Refused)
        .map_err(unwritten)?;
    let held = replacement.file().try_clone().map_err(unwritten)?;
    let locked = Locked::exclusive(held).map_err(unwritten)?;
    let mut file = replacement.file();
    file.write_all(format!("{began}\n").as_bytes())
        .map_err(unwritten)?;
    let committed = replacement.commit();
    if !committed
        .as_ref()
        .is_err_and(|error| error.kind() == std::io::ErrorKind::AlreadyExists)
    {
        return committed.map(|()| fresh(locked)).map_err(unwritten);
    }
    // A mark there already: another unit's, or one its builder left.
    drop(locked);
    let there = std::fs::File::open(&path).map_err(unwritten)?;
    let opened = there.metadata().map_err(unwritten)?;
    match unheld(Locked::try_exclusive(there)).map_err(unwritten)? {
        // The lock holds only for the file the name still names: one whose
        // builder took its name away and another's made anew between the
        // open and the lock is the other's.
        Some(locked) if same_file(&opened, &path) => Ok(fresh(locked)),
        _ => Ok(None),
    }
}

/// The lock a try of it gave: none where another holds it.
///
/// # Errors
///
/// The kernel refused it.
fn unheld(tried: Result<Locked, Untaken>) -> Result<Option<Locked>, std::io::Error> {
    match tried {
        Ok(locked) => Ok(Some(locked)),
        Err(Untaken::Held(_)) => Ok(None),
        Err(Untaken::Failed(source)) => Err(source),
    }
}

/// Whether the name `path` still names the file whose metadata is
/// `opened`.
fn same_file(opened: &std::fs::Metadata, path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::symlink_metadata(path)
        .is_ok_and(|now| now.dev() == opened.dev() && now.ino() == opened.ino())
}

/// How a wait for a key being built ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Waited {
    /// Its builder let go of the mark.
    Ended,
    /// No mark of the key.
    Unmarked,
    /// Its builder held it past the deadline.
    Overran,
}

/// The mark of the key named `name` in the store at `store`, opened to
/// wait on: none where there is none.
///
/// # Errors
///
/// The mark could not be opened.
pub fn marked(store: &Path, name: &str) -> Result<Option<std::fs::File>, Error> {
    let path = store.join(format!("{name}{BUILDING}"));
    match std::fs::File::open(&path) {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(Error::Unread { path, source }),
    }
}

/// The key named `name` in the store at `store` waited for while its mark
/// is held: while its build has not started, until `queued` after the
/// moment the mark says it was asked (or this one, where it says none);
/// once its start is noted beside it ([`STARTED`]), until `built` after
/// that start. A wait that ends at the one deadline looks again for the
/// start, which may have been noted meanwhile, and waits on to the later
/// deadline it gives.
///
/// # Errors
///
/// The mark could not be opened or read, or its lock asked.
pub fn waited(
    store: &Path,
    name: &str,
    (queued, built): (Duration, Duration),
) -> Result<Waited, Error> {
    let path = store.join(format!("{name}{BUILDING}"));
    let unread = unread_at(&path);
    let Some(mark) = marked(store, name)? else {
        return Ok(Waited::Unmarked);
    };
    let mut said = String::new();
    (&mark)
        .take(ANSWER_LONGEST)
        .read_to_string(&mut said)
        .map_err(unread)?;
    let asked = moment(&said).unwrap_or_else(|| jiff::Timestamp::now().as_second());
    let mut until = None;
    loop {
        let noted = std::fs::read_to_string(store.join(format!("{name}{STARTED}"))).ok();
        let due = match noted.as_deref().and_then(moment) {
            Some(started) => started.saturating_add(seconds(built)),
            None => asked.saturating_add(seconds(queued)),
        };
        if until == Some(due) {
            return Ok(Waited::Overran);
        }
        until = Some(due);
        let left = u64::try_from(due.saturating_sub(jiff::Timestamp::now().as_second()))
            .unwrap_or_default();
        let opened = mark.try_clone().map_err(unread)?;
        match waited_on(opened, Instant::now() + Duration::from_secs(left)).map_err(unread)? {
            Waited::Overran => {}
            ended => return Ok(ended),
        }
    }
}

/// The moment the first line of `text` says, in seconds of the Unix epoch.
fn moment(text: &str) -> Option<i64> {
    text.lines()
        .next()?
        .parse::<jiff::Timestamp>()
        .ok()
        .map(jiff::Timestamp::as_second)
}

/// `duration` in whole seconds, as a moment is counted.
fn seconds(duration: Duration) -> i64 {
    i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
}

/// The mark `mark` waited for while its builder holds it, until
/// `deadline`.
///
/// # Errors
///
/// Its lock could not be asked.
pub fn waited_on(mark: std::fs::File, deadline: Instant) -> Result<Waited, std::io::Error> {
    match Locked::shared_by(mark, deadline) {
        Ok(_) => Ok(Waited::Ended),
        Err(Unwaited::Held(_)) => Ok(Waited::Overran),
        Err(Unwaited::Unthreaded(source) | Unwaited::Failed(source)) => Err(source),
    }
}

/// What the store's unit answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// The part of the commit asked was built before, its entry the key
    /// named.
    Stored(String),
    /// The part of the commit asked is being built, marked as named
    /// ([`Request::mark`]).
    Building(String),
    /// The repository holds no such commit.
    Unknown,
    /// Anything else, as it was said: no answer of the unit's form.
    Other(String),
}

impl Answer {
    /// `line` read as the unit says its answer.
    #[must_use]
    pub fn read(line: &str) -> Self {
        let named = |rest: &str| Digest::of_text(rest).is_some();
        match line.trim_end().split_once(' ') {
            Some(("stored", rest)) if named(rest) => Self::Stored(rest.to_owned()),
            Some(("building", rest)) if named(rest) => Self::Building(rest.to_owned()),
            None if line.trim_end() == "unknown" => Self::Unknown,
            _ => Self::Other(line.trim_end().to_owned()),
        }
    }

    /// It said as the unit says it.
    #[must_use]
    pub fn said(&self) -> String {
        match self {
            Self::Stored(name) => format!("stored {name}"),
            Self::Building(name) => format!("building {name}"),
            Self::Unknown => "unknown".to_owned(),
            Self::Other(said) => said.clone(),
        }
    }
}

/// What a run asks the store's unit for: a part of a commit, and the
/// checkout the asker runs in, from whose repository the unit fetches the
/// commit -- by Git's own transfer, which holds every object to its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// The part.
    pub part: Part,
    /// The commit, by its full name.
    pub commit: String,
    /// The asker's checkout, absolute.
    pub checkout: PathBuf,
}

impl Request {
    /// It as the asker writes it: `<part> <commit> <checkout>` and a line's
    /// end.
    #[must_use]
    pub fn said(&self) -> String {
        format!(
            "{} {} {}\n",
            self.part.word(),
            self.commit,
            self.checkout.display()
        )
    }

    /// `text` read as a request.
    ///
    /// # Errors
    ///
    /// [`Error::Request`]: it is no part's word, a space, a commit's 40 or
    /// 64 lower-case hexadecimal digits, a space, an absolute path of one
    /// line's text ([`speakable`]) and a line's end.
    pub fn read(text: &str) -> Result<Self, Error> {
        let refused = || Error::Request(text.trim_end().to_owned());
        let line = text.strip_suffix('\n').ok_or_else(refused)?;
        let mut words = line.splitn(3, ' ');
        let part = words.next().and_then(Part::read).ok_or_else(refused)?;
        let commit = words
            .next()
            .filter(|commit| {
                matches!(commit.len(), 40 | 64)
                    && commit
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            })
            .ok_or_else(refused)?;
        let checkout = words
            .next()
            .map(Path::new)
            .filter(|checkout| speakable(checkout))
            .ok_or_else(refused)?;
        Ok(Self {
            part,
            commit: commit.to_owned(),
            checkout: checkout.to_path_buf(),
        })
    }

    /// The name of the mark its build is marked with in the store: the
    /// SHA-256 of its part's word and its commit, which every asker of the
    /// same part of the commit names alike.
    #[must_use]
    pub fn mark(&self) -> String {
        crate::digest::of_bytes(format!("{} {}", self.part.word(), self.commit).as_bytes())
    }
}

/// Whether `path` can be said in a request: absolute, and text of one line
/// with no control character.
#[must_use]
pub fn speakable(path: &Path) -> bool {
    path.is_absolute()
        && path
            .to_str()
            .is_some_and(|text| !text.is_empty() && !text.chars().any(char::is_control))
}

/// What asks the store's unit, at a socket, waiting so long for its
/// answer ([`ask`]).
pub type Asker<'a> = dyn Fn(&Path, &Request, Duration) -> Result<Answer, Error> + 'a;

/// The store's unit asked at the socket `at` for `request`: its answer
/// within `within`. The request is all the asker writes; it writes nothing
/// of the store's.
///
/// # Errors
///
/// [`Error::Unread`] where the socket could not be reached or answered
/// nothing within `within`.
pub fn ask(at: &Path, request: &Request, within: Duration) -> Result<Answer, Error> {
    let stream = UnixStream::connect(at).map_err(unread_at(at))?;
    asked_on(stream, request, within)
}

/// The store's unit asked on `stream`, connected to it, for `request`: its
/// answer's first line within `within`, read to the connection's end.
///
/// # Errors
///
/// [`Error::Unread`] where the request could not be written or no answer
/// came within `within`.
pub fn asked_on(
    mut stream: UnixStream,
    request: &Request,
    within: Duration,
) -> Result<Answer, Error> {
    let unread = unread_at(Path::new(ASKED_AT));
    stream
        .write_all(request.said().as_bytes())
        .map_err(unread)?;
    stream.shutdown(std::net::Shutdown::Write).map_err(unread)?;
    let closing = stream.try_clone().map_err(unread)?;
    let (answered, answer) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("store-answer".to_owned())
        .spawn(move || {
            let mut line = String::new();
            let read = stream
                .take(ANSWER_LONGEST)
                .read_to_string(&mut line)
                .map(|_| line);
            let _ = answered.send(read);
        })
        .map_err(unread)?;
    if let Ok(read) = answer.recv_timeout(within) {
        let text = read.map_err(unread)?;
        Ok(Answer::read(text.lines().next().unwrap_or_default()))
    } else {
        // The reader is woken by the socket's end and ends.
        let _ = closing.shutdown(std::net::Shutdown::Both);
        Err(unread(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!(
                "the store's unit answered nothing within {} s",
                within.as_secs()
            ),
        )))
    }
}

/// What a run that builds the set does: takes it from the store, or
/// builds it itself, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Provision {
    /// Taken.
    Taken(Taken),
    /// Built by the run itself: the key's name where it could be stated,
    /// and why.
    Built {
        /// The key's name.
        name: Option<String>,
        /// Why, said after the line.
        why: String,
    },
}

/// Where a run finds the store and its unit, and the kind of run it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    /// The store.
    pub store: PathBuf,
    /// The unit's socket.
    pub at: PathBuf,
    /// The run's tier ([`crate::inputs::TIER`]).
    pub tier: Option<String>,
    /// The user ID of the store's account, [`ACCOUNT`]: none where the
    /// machine has no such account.
    pub owner: Option<u32>,
    /// How long the unit's answer is waited for, a build queued from its
    /// ask, and a build under way from its start.
    pub within: (Duration, Duration, Duration),
}

impl Places {
    /// This host's: [`PLACE`], [`ASKED_AT`], the tier the driver handed
    /// the run, the store's account as `/etc/passwd` names it, and
    /// [`ANSWERED_WITHIN`], [`QUEUE_WAITED_WITHIN`] and [`BUILT_WITHIN`].
    #[must_use]
    pub fn this() -> Self {
        Self {
            store: PathBuf::from(PLACE),
            at: PathBuf::from(ASKED_AT),
            tier: std::env::var(crate::inputs::TIER).ok(),
            owner: account(ACCOUNT),
            within: (ANSWERED_WITHIN, QUEUE_WAITED_WITHIN, BUILT_WITHIN),
        }
    }
}

/// The user ID of the account `name`, as `/etc/passwd` names it: none
/// where the machine has no such account.
fn account(name: &str) -> Option<u32> {
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    atomos_accounts::passwd::entries(&passwd)
        .find(|entry| entry.name == name)
        .map(|entry| entry.uid)
}

/// What a run that tests asks of the store.
pub struct Asking<'a> {
    /// Where.
    pub places: &'a Places,
    /// The checkout, absolute.
    pub checkout: &'a Path,
    /// The target directory.
    pub target: &'a Path,
    /// How the unit is asked: [`ask`].
    pub ask: &'a Asker<'a>,
}

impl std::fmt::Debug for Asking<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Asking")
            .field("places", &self.places)
            .field("checkout", &self.checkout)
            .field("target", &self.target)
            .finish_non_exhaustive()
    }
}

/// What a run whose key is `key` (or none, said) on a machine whose
/// working tree is `named`'s commit (or none) does, as `asking` asks the
/// store: takes the entry, or asks the unit for it and waits, or builds the
/// set itself, said.
#[must_use]
pub fn provided(
    asking: &Asking<'_>,
    key: Result<&Key, &Error>,
    named: Option<&str>,
    output: &Output,
) -> Provision {
    let key = match key {
        Ok(key) => key,
        Err(error) => {
            return Provision::Built {
                name: None,
                why: format!("no key could be stated: {}", atomos_error::said(error)),
            };
        }
    };
    let name = key.name();
    let built = |why: String| Provision::Built {
        name: Some(name.clone()),
        why,
    };
    if publishing(asking.places.tier.as_deref()) {
        return built(format!(
            "a run that publishes builds its own set ({}={})",
            crate::inputs::TIER,
            crate::model::Tier::Release.word()
        ));
    }
    let Some(owner) = asking.places.owner else {
        return built(format!(
            "no tests' store: this machine has no account {ACCOUNT}"
        ));
    };
    let Some(commit) = named else {
        return built("the tree is no named commit: changed or staged files".to_owned());
    };
    // The builder reads crates.io's crates from crates.io or the host's
    // crate store, which key alike: a run that reads them from elsewhere,
    // another directory among it, has no entry of the builder's, and asks
    // for none.
    if key.crates != CRATES_IO {
        return built(format!(
            "its crates.io's crates are read from {}, not from crates.io or the host's crate store as \
             the store's builder reads them: the store's unit is not asked",
            key.crates
        ));
    }
    match taken_or_refused(asking, owner, key, output) {
        Ok(Some(taken)) => return Provision::Taken(taken),
        Ok(None) => {}
        Err(untook) => return built(atomos_error::said(&untook)),
    }
    if !speakable(asking.checkout) {
        return built(format!(
            "the checkout's path cannot be said to the store's unit: {}",
            asking.checkout.display()
        ));
    }
    let request = Request {
        part: key.part,
        commit: commit.to_owned(),
        checkout: asking.checkout.to_path_buf(),
    };
    let answer = match (asking.ask)(&asking.places.at, &request, asking.places.within.0) {
        Ok(answer) => answer,
        Err(error) => {
            return built(format!(
                "the store's unit could not be asked: {}",
                atomos_error::said(&error)
            ));
        }
    };
    match &answer {
        Answer::Building(marked) if *marked == request.mark() => {}
        Answer::Stored(stored) => {
            return match taken_or_refused(asking, owner, key, output) {
                Ok(Some(taken)) => Provision::Taken(taken),
                Ok(None) => built(format!(
                    "the store's unit built this part of the commit as the key {stored}, not the run's"
                )),
                Err(untook) => built(atomos_error::said(&untook)),
            };
        }
        other => {
            return built(format!("the store's unit answered \"{}\"", other.said()));
        }
    }
    output.note(&format!(
        "release: waiting for {name}, which the store's unit builds"
    ));
    let (_, queued, building) = asking.places.within;
    match waited(&asking.places.store, &request.mark(), (queued, building)) {
        Ok(Waited::Ended | Waited::Unmarked) => {}
        Ok(Waited::Overran) => {
            return built(format!(
                "the store's unit built it past {} s from its start, or did not start it within {} \
                 s",
                building.as_secs(),
                queued.as_secs()
            ));
        }
        Err(error) => return built(atomos_error::said(&error)),
    }
    match taken_or_refused(asking, owner, key, output) {
        Ok(Some(taken)) => Provision::Taken(taken),
        Ok(None) => built("the store's unit ended without its entry".to_owned()),
        Err(untook) => built(atomos_error::said(&untook)),
    }
}

/// The entry of `key` taken from a store of the account `owner`, none
/// where the store holds none; one refused is said as `release: refused
/// <key> <file>`.
///
/// # Errors
///
/// As [`take`], but [`Untook::Absent`].
fn taken_or_refused(
    asking: &Asking<'_>,
    owner: u32,
    key: &Key,
    output: &Output,
) -> Result<Option<Taken>, Untook> {
    match take(&asking.places.store, owner, key, asking.target) {
        Ok(taken) => Ok(Some(taken)),
        Err(Untook::Absent) => Ok(None),
        Err(untook) => {
            match &untook {
                Untook::Refused { file } => {
                    output.note(&format!("release: refused {} {file}", key.name()));
                }
                Untook::Unowned(path) => {
                    output.note(&format!(
                        "release: refused {} {}",
                        key.name(),
                        path.display()
                    ));
                }
                Untook::Absent | Untook::Failed(_) => {}
            }
            Err(untook)
        }
    }
}

/// What a program answered on its standard output, where it succeeded.
fn answered(program: &Program) -> Result<String, Error> {
    let said = program.output(ASKED_WITHIN)?;
    if !said.exit.success() {
        return Err(Error::Failed {
            program: program.said(),
            status: said.exit.status(),
            said: String::from_utf8_lossy(&said.errors).trim().to_owned(),
        });
    }
    Ok(String::from_utf8_lossy(&said.output).into_owned())
}

/// The entry copied into `into` held to what the store's unit knows itself
/// of `request`: its record's key of the part asked and of `tree`, the
/// commit's tree as the unit's own Git read it; its sums the record's;
/// each program its sums' and nothing else beside. Its key's name and its
/// record.
///
/// # Errors
///
/// [`Error::Misstated`]: the key is of another part or tree;
/// [`Error::Unkept`]: a file is not its record's or sums'.
pub fn verified(into: &Path, request: &Request, tree: &str) -> Result<(String, Record), Error> {
    let record_text = read_text(&into.join(RECORD))?;
    let key_end = record_text
        .find("\nsums ")
        .ok_or_else(|| Error::Unkept(RECORD.to_owned()))?;
    let key_text = &record_text[..=key_end];
    let stated = format!("part {}\ntree {tree}\n", request.part.word());
    if !key_text.starts_with(&stated) {
        return Err(Error::Misstated {
            part: request.part.word(),
            tree: tree.to_owned(),
        });
    }
    let record =
        Record::read(&record_text, key_text).ok_or_else(|| Error::Unkept(RECORD.to_owned()))?;
    let sums_bytes = read_bytes(&into.join(SUMS))?;
    let unkept = |file: &str| Error::Unkept(file.to_owned());
    if Digest::of_content(&sums_bytes) != record.sums {
        return Err(unkept(SUMS));
    }
    let listed = Sums::read(&sums_bytes).map_err(|_| unkept(SUMS))?;
    let mut named: Vec<&str> = record
        .placed
        .iter()
        .map(|(_, file)| file.as_str())
        .collect();
    named.sort_unstable();
    if !listed
        .entries()
        .iter()
        .map(|entry| entry.name.as_str())
        .eq(named.iter().copied())
    {
        return Err(unkept(SUMS));
    }
    for entry in listed.entries() {
        let path = into.join(&entry.name);
        let digest = Digest::of_file(&path).map_err(unread_at(&path))?;
        if digest != entry.digest {
            return Err(unkept(&entry.name));
        }
    }
    let held = std::fs::read_dir(into).map_err(unread_at(into))?.count();
    if held != named.len() + 2 {
        return Err(unkept("."));
    }
    Ok((crate::digest::of_bytes(key_text.as_bytes()), record))
}

/// The entry in `into` made read-only as `record` lists it: each program
/// `0555`, its record and sums `0444`.
///
/// # Errors
///
/// [`Error::Unwritten`].
fn sealed(into: &Path, record: &Record) -> Result<(), Error> {
    let files = record
        .placed
        .iter()
        .map(|(_, file)| (file.as_str(), 0o555))
        .chain([(RECORD, 0o444), (SUMS, 0o444)]);
    for (file, mode) in files {
        let path = into.join(file);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
            .map_err(unwritten_at(&path))?;
    }
    Ok(())
}

/// How a request ended at the unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Served {
    /// The answer given, and nothing built.
    Answered(Answer),
    /// The key named built and stored.
    Stored(String),
}

/// One request the store's unit serves on `connection` -- its standard
/// input and output, the socket -- for the store at `store`, by `builder`:
/// the request read; the commit fetched from the asker's checkout by Git's
/// own transfer, each object held to its name, and its tree read, or
/// `unknown` answered; the part of the commit marked and `building
/// <mark>` answered, or, where another marked it, answered alone; then,
/// one build of the host's at a time, the entry built by `builder`, held
/// to the part and tree the unit read itself ([`verified`]), made read-only
/// and moved into its key's name, never over one there; the mark let go,
/// and then the builder's connection's end waited for, five minutes at
/// most, before the host's one build goes to the next.
///
/// # Errors
///
/// The request could not be read or is none; Git, the build or a move
/// failed.
pub fn serve(
    connection: &UnixStream,
    store: &Path,
    builder: &dyn Builder,
) -> Result<Served, Error> {
    let unread = unread_at(Path::new(ASKED_AT));
    let request = Request::read(
        &line_within(connection, REQUEST_LONGEST, REQUESTED_WITHIN).map_err(unread)?,
    )?;
    let answer = |answer: Answer| -> Result<Served, Error> {
        let mut writing = connection;
        writing
            .write_all(format!("{}\n", answer.said()).as_bytes())
            .map_err(unread)?;
        let _ = connection.shutdown(std::net::Shutdown::Both);
        Ok(Served::Answered(answer))
    };
    let work_root = store.join(WORK);
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(&work_root)
        .map_err(unwritten_at(&work_root))?;
    // The store and its work the unit's own alone, or nothing of theirs is
    // trusted: another account that made either before systemd-tmpfiles
    // could swap what the unit holds to its key.
    let own = own_id().map_err(unwritten_at(store))?;
    for place in [store, &work_root] {
        if owned(place, own).is_err() {
            return Err(Error::Unowned(place.to_path_buf()));
        }
    }
    let work = atomos_syscall_process::temporary::TemporaryDirectory::new_in(&work_root, "build-")
        .map_err(unwritten_at(&work_root))?;
    // Read by the builder's account, which fetches the commit from it.
    std::fs::set_permissions(work.path(), std::fs::Permissions::from_mode(0o755))
        .map_err(unwritten_at(work.path()))?;
    let fetched = work.path().join("commit");
    let Ok(tree) = tree_of(&request, &fetched) else {
        return answer(Answer::Unknown);
    };
    let name = request.mark();
    let began = jiff::Timestamp::now().to_string();
    let queued_until = Instant::now() + QUEUED_WITHIN;
    let claim = match stored_as(store, &name) {
        // A part of a commit built before is answered, and never built
        // again: an asker whose key is another's builds itself.
        Some(key) => Claim::Stored(key),
        None => claimed(store, &name, &began)?,
    };
    let held = match claim {
        Claim::Stored(key) => return answer(Answer::Stored(key)),
        Claim::Building => return answer(Answer::Building(name)),
        Claim::Held(held) => held,
    };
    answer(Answer::Building(name.clone()))?;
    // One build at a time on the host, the unit's lock alone: the builder's
    // socket, too, takes one connection until the unit it started is
    // stopped whole, every process of the build ended with it.
    let lock = work_root.join("builder.lock");
    let opened = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(&lock)
        .map_err(unwritten_at(&lock))?;
    let _one = Locked::exclusive_by(opened, queued_until).map_err(unqueued(&lock))?;
    held.started(&jiff::Timestamp::now().to_string())?;
    let into = work.path().join("entry");
    std::fs::create_dir(&into).map_err(unwritten_at(&into))?;
    // The builder reads the commit from the unit's own fetch of it.
    let asked = Request {
        checkout: fetched,
        ..request.clone()
    };
    let connection = builder.connected()?;
    let stored = builder
        .built(connection.as_ref(), &asked, &into)
        .and_then(|()| kept_entry(store, (&request, &tree, &name), &into));
    // The askers take the entry, or build themselves, at once; the host's
    // one build goes to the next unit only once the builder's unit is dead,
    // its connection ended -- so that its socket takes the next one.
    drop(held);
    if let Some(connection) = &connection {
        // Nothing more to say: a builder that waits to hear the copy ends.
        let _ = connection.shutdown(std::net::Shutdown::Write);
        let _ = ended(connection, ENDED_WITHIN);
    }
    stored.map(Served::Stored)
}

/// What a wait for the host's one build at `lock` that did not end in its
/// lock is said as: past the queue's time, where other builds held it.
fn unqueued(lock: &Path) -> impl Fn(Unwaited) -> Error + '_ {
    move |error| {
        unread_at(lock)(match error {
            Unwaited::Held(_) => std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "other builds held the builder past the queue's time",
            ),
            Unwaited::Unthreaded(source) | Unwaited::Failed(source) => source,
        })
    }
}

/// The entry built into `into` for `request` held to the part asked and to
/// `tree`, the commit's tree as the unit read it ([`verified`]), made
/// read-only, moved into its key's name in the store at `store`, never over
/// one there, and its key noted for the mark `name`: the key's name.
///
/// # Errors
///
/// [`verified`]'s; the entry could not be sealed, moved or noted.
fn kept_entry(
    store: &Path,
    (request, tree, name): (&Request, &str, &str),
    into: &Path,
) -> Result<String, Error> {
    let (key, record) = verified(into, request, tree)?;
    sealed(into, &record)?;
    let entry = store.join(&key);
    // Moved while it can still be written, as a directory's move into
    // another needs (its `..`), then made read-only: its files are already.
    match replacement::moved(Name::path(into), Name::path(&entry), Existing::Refused) {
        Ok(()) => {
            std::fs::set_permissions(&entry, std::fs::Permissions::from_mode(0o555))
                .map_err(unwritten_at(&entry))?;
        }
        // Another commit of the same tree stored the key first.
        Err(error) if entry.is_dir() && error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(unwritten_at(&entry)(error)),
    }
    let noted = store.join(format!("{name}{STORED}"));
    replacement::replace(
        &noted,
        Attributes::mode(0o444),
        Existing::Replaced,
        |mut file| file.write_all(format!("{key}\n").as_bytes()),
    )
    .map_err(unwritten_at(&noted))?;
    Ok(key)
}

/// What a unit finds of the part of a commit it marks.
#[derive(Debug)]
pub enum Claim {
    /// Stored before, as the key named.
    Stored(String),
    /// Another unit holds its mark.
    Building,
    /// The mark, this unit's.
    Held(Mark),
}

/// The part of a commit marked `name` in the store at `store` claimed:
/// its mark taken, `began` in it, where no other unit holds it -- and read
/// again as stored where it is: a unit that stored it notes its key before
/// it lets the mark go, so a unit that found no note before the mark, and
/// took the mark after the other let it go, finds the note now.
///
/// # Errors
///
/// [`Error::Unwritten`]: the mark could not be made or locked.
pub fn claimed(store: &Path, name: &str, began: &str) -> Result<Claim, Error> {
    let Some(held) = mark(store, name, began)? else {
        return Ok(Claim::Building);
    };
    if let Some(key) = stored_as(store, name) {
        drop(held);
        return Ok(Claim::Stored(key));
    }
    Ok(Claim::Held(held))
}

/// What a part of a commit marked `mark` was stored as in the store at
/// `store`: the name of its key, where the unit built it before and the
/// entry is there.
fn stored_as(store: &Path, mark: &str) -> Option<String> {
    let noted = std::fs::read_to_string(store.join(format!("{mark}{STORED}"))).ok()?;
    let key = noted.strip_suffix('\n')?;
    (Digest::of_text(key).is_some() && store.join(key).is_dir()).then(|| key.to_owned())
}

/// The user ID this process runs as, as its own entry of `/proc` is owned.
fn own_id() -> Result<u32, std::io::Error> {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::metadata("/proc/self").map(|own| own.uid())
}

/// What `git upload-pack` is run as for a fetch of the unit's: of a
/// repository another account owns, and handing a commit by its name.
const UPLOAD_PACK: &str = "git -c 'safe.directory=*' -c uploadpack.allowAnySHA1InWant=true \
                           upload-pack";

/// The commit `request` names fetched from the repository of its checkout
/// into a bare repository of its own at `directory`, at a depth of one, by
/// Git's own transfer -- which holds every object to its name, so that no
/// account that writes the repository chooses the bytes --, and its tree's
/// name.
///
/// # Errors
///
/// Git failed: the repository holds no such commit, or could not be read.
pub fn tree_of(request: &Request, directory: &Path) -> Result<String, Error> {
    fetched(request, directory, true)?;
    let tree = answered(
        &Program::new("git")
            .arg("--git-dir")
            .arg(directory)
            .args(["rev-parse", "--verify", "--end-of-options"])
            .arg(format!("{}^{{tree}}", request.commit)),
    )?;
    Ok(tree.trim().to_owned())
}

/// The commit `request` names fetched into a repository of its own at
/// `directory`, bare or a checkout of it.
///
/// # Errors
///
/// Git failed.
fn fetched(request: &Request, directory: &Path, bare: bool) -> Result<(), Error> {
    // No account's own configuration of Git: the builder's account
    // has no home, and nothing one build writes reaches another's fetch.
    let unconfigured = || Program::new("git").env("GIT_CONFIG_GLOBAL", "/dev/null");
    let mut made = unconfigured().args(["init", "--quiet"]);
    if bare {
        made = made.arg("--bare");
    }
    answered(&made.arg(directory))?;
    let git = || {
        let git = unconfigured();
        if bare {
            git.arg("--git-dir").arg(directory)
        } else {
            git.arg("-C").arg(directory)
        }
    };
    answered(
        &git()
            .args([
                "fetch",
                "--quiet",
                "--no-tags",
                "--depth",
                "1",
                "--upload-pack",
                UPLOAD_PACK,
            ])
            .arg(&request.checkout)
            .arg(&request.commit),
    )?;
    if !bare {
        answered(&git().args(["checkout", "--quiet", "--detach", &request.commit]))?;
    }
    Ok(())
}

/// The first of cargo's configuration files (`config`, `config.toml`) in
/// a `.cargo` directory above `checkout` but the cargo home `home`, whose
/// own the key names ([`crates`]): cargo reads each with the commit's own
/// (cargo(1), "Hierarchical structure"), so a build beneath one could take
/// crates.io's crates from elsewhere, or anything else, under the same key.
#[must_use]
pub fn configuration_above(checkout: &Path, home: &Path) -> Option<PathBuf> {
    checkout
        .ancestors()
        .skip(1)
        .map(|above| above.join(".cargo"))
        .filter(|configuration| configuration != home)
        .flat_map(|configuration| ["config", "config.toml"].map(|name| configuration.join(name)))
        .find(|file| file.symlink_metadata().is_ok())
}

/// A line read from `connection`, at most `longest` bytes, within `within`:
/// what came before the connection's end where it ended first.
///
/// # Errors
///
/// It could not be read, or nothing ended within `within`.
fn line_within(
    connection: &UnixStream,
    longest: u64,
    within: Duration,
) -> Result<String, std::io::Error> {
    let reading = connection.try_clone()?;
    let closing = connection.try_clone()?;
    let (said, heard) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("store-line".to_owned())
        .spawn(move || {
            let mut line = Vec::new();
            let mut limited = reading.take(longest);
            let mut byte = [0_u8];
            let read = loop {
                match limited.read(&mut byte) {
                    Ok(0) => break Ok(line),
                    Ok(_) => {
                        line.push(byte[0]);
                        if byte[0] == b'\n' {
                            break Ok(line);
                        }
                    }
                    Err(error) => break Err(error),
                }
            };
            let _ = said.send(read);
        })?;
    if let Ok(read) = heard.recv_timeout(within) {
        Ok(String::from_utf8_lossy(&read?).into_owned())
    } else {
        // The reader is woken by the connection's end and ends.
        let _ = closing.shutdown(std::net::Shutdown::Both);
        Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("nothing said within {} s", within.as_secs()),
        ))
    }
}

/// The store at `store` and each of its entries that is not the account
/// `owner`'s alone ([`owned`]).
///
/// # Errors
///
/// The store could not be read.
pub fn unowned(store: &Path, owner: u32) -> Result<Vec<PathBuf>, Error> {
    let mut found = Vec::new();
    let mut places = vec![store.to_path_buf(), store.join(WORK)];
    places.retain(|place| place.exists());
    for entry in std::fs::read_dir(store).map_err(unread_at(store))? {
        let entry = entry.map_err(unread_at(store))?;
        if Digest::of_text(&entry.file_name().to_string_lossy()).is_some() {
            places.push(entry.path());
        }
    }
    for place in places {
        if owned(&place, owner).is_err() {
            found.push(place);
        }
    }
    Ok(found)
}

/// What a check of the store finds of the account that runs it: each place
/// that account could write, which only the store's own may.
///
/// # Errors
///
/// The store or an entry could not be read.
pub fn writable(store: &Path) -> Result<Vec<PathBuf>, Error> {
    let mut places = vec![store.to_path_buf()];
    let entries = std::fs::read_dir(store).map_err(unread_at(store))?;
    for entry in entries {
        let entry = entry.map_err(unread_at(store))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if Digest::of_text(&name).is_some() {
            places.push(entry.path());
        }
    }
    let mut found = Vec::new();
    for place in places {
        let probe = place.join(format!(".written-by-{}", std::process::id()));
        if replacement::replace(&probe, Attributes::mode(0o600), Existing::Refused, |_| {
            Ok(())
        })
        .is_ok()
        {
            let _ = std::fs::remove_file(&probe);
            found.push(place);
        }
    }
    Ok(found)
}

/// A command line of `release store`, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// `key [--tested]`: the key's text of the checkout.
    Key(Part),
    /// `write [--tested] --into <directory>`: the entry of the checkout
    /// built and written into the empty directory.
    Write(Part, PathBuf),
    /// `serve`: one request on the standard input and output, the store's
    /// unit's ([`serve`]).
    Serve,
    /// `build`: one request of the store's unit on the standard input and
    /// output, the builder's unit's ([`build_served`]).
    Build,
    /// `check`: whether the store and its entries are its account's alone,
    /// and the account that runs it can write none of them.
    Check,
}

/// What `release store` takes.
pub const USAGE: &str =
    "store key [--tested] | write [--tested] --into <directory> | serve | build | check";

/// `release store`'s words after `store`, read.
///
/// # Errors
///
/// [`super::Misused::Words`]: they are not those.
pub fn read(words: &[String]) -> Result<Command, super::Misused> {
    let misused = || super::Misused::Words(USAGE);
    let (verb, rest) = words.split_first().ok_or_else(misused)?;
    let tested = rest.first().is_some_and(|word| word == "--tested");
    let rest = if tested { &rest[1..] } else { rest };
    match (verb.as_str(), rest) {
        ("key", []) => Ok(Command::Key(Part::of(tested))),
        ("write", [flag, into]) if flag == "--into" && !into.starts_with("--") => {
            Ok(Command::Write(Part::of(tested), PathBuf::from(into)))
        }
        ("serve", []) if !tested => Ok(Command::Serve),
        ("build", []) if !tested => Ok(Command::Build),
        ("check", []) if !tested => Ok(Command::Check),
        _ => Err(misused()),
    }
}

/// `release store`, run in the checkout at `root`: its status.
pub fn main(output: &Output, root: &Path, command: &Command) -> std::process::ExitCode {
    let done = match command {
        Command::Key(part) => stated_key(root, *part).map(|key| output.answer(&key.text())),
        Command::Write(part, into) => built_into(output, root, *part, into),
        Command::Serve => socket().and_then(|socket| {
            served(
                output,
                &socket,
                Path::new(PLACE),
                &BuilderUnit::of(BUILDER)?,
            )
        }),
        Command::Build => {
            socket().and_then(|socket| build_served(&socket, Path::new(BUILDER_PLACE), &Commits))
        }
        Command::Check => checked(output, Path::new(PLACE), Places::this().owner),
    };
    match done {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            output.error(&atomos_error::said(&error));
            std::process::ExitCode::FAILURE
        }
    }
}

/// The key of `part` of the checkout at `root`, on this machine.
fn stated_key(root: &Path, part: Part) -> Result<Key, Error> {
    let stated = super::programs::stated(root).map_err(|error| Error::Built(Box::new(error)))?;
    key(root, part, &stated, &Machine::this(root)?)
}

/// `write`: the sysroot laid where the checkout declares one, the part
/// built by the release's one entry point into the target directory cargo
/// is handed (made empty for it by the unit), and the entry written into
/// `into`.
fn built_into(output: &Output, root: &Path, part: Part, into: &Path) -> Result<(), Error> {
    let key = stated_key(root, part)?;
    if crate::sysroot::declared(root)
        && !crate::sysroot::laid(
            (
                &crate::sysroot::checking(root),
                &crate::sysroot::laying(root),
            ),
            false,
            output,
        )?
    {
        return Err(Error::Sysroot);
    }
    let boxed = |error| Error::Built(Box::new(error));
    let request = atomos_programs::built_by::Request {
        tested: part == Part::Tested,
        ..atomos_programs::built_by::Request::default()
    };
    let chosen = super::programs::chosen(root, &request).map_err(boxed)?;
    let target = super::programs::target_of(root, None).map_err(boxed)?;
    let messages = into.with_extension("messages");
    super::programs::compiled(root, &chosen, &target, Some(&messages), output).map_err(boxed)?;
    let executables = executables(&read_text(&messages)?)?;
    let tools: Vec<String> = chosen
        .set
        .iter()
        .filter(|program| program.kind == super::set::Kind::ReleaseTool)
        .map(|program| program.program.clone())
        .collect();
    let build = Build {
        checkout: root,
        target: &target,
        tools: &tools,
    };
    let digest = written(&key, &executables, &build, into)?;
    output.note(&format!("release: built {} {digest}", key.name()));
    Ok(())
}

/// This process's standard input, the socket its unit was started for.
fn socket() -> Result<UnixStream, Error> {
    std::os::fd::AsFd::as_fd(&std::io::stdin())
        .try_clone_to_owned()
        .map(UnixStream::from)
        .map_err(unread_at(Path::new("/dev/stdin")))
}

/// `serve`: one request on `socket`, the unit's, for the store at `store`
/// built by `builder`, what came of it said.
fn served(
    output: &Output,
    socket: &UnixStream,
    store: &Path,
    builder: &dyn Builder,
) -> Result<(), Error> {
    match serve(socket, store, builder)? {
        Served::Answered(answer) => output.note(&format!("answered {}", answer.said())),
        Served::Stored(name) => output.note(&format!("stored {name}")),
    }
    Ok(())
}

/// `check`: the store at `store` and its entries written by nobody but
/// its account, as this account finds them; a place it could write, or one
/// not the account's alone ([`owned`]), said and refused.
fn checked(output: &Output, store: &Path, owner: Option<u32>) -> Result<(), Error> {
    let owner = owner.ok_or_else(|| Error::Unread {
        path: PathBuf::from("/etc/passwd"),
        source: std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("no account {ACCOUNT}"),
        ),
    })?;
    if let Some(unowned) = unowned(store, owner)?.first() {
        return Err(Error::Unowned(unowned.clone()));
    }
    let found = writable(store)?;
    if found.is_empty() {
        output.note(&format!(
            "the tests' store at {} and its entries are written by nobody but {ACCOUNT}",
            store.display()
        ));
        Ok(())
    } else {
        Err(Error::Unwritten {
            path: found[0].clone(),
            source: std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "{} place(s) of the store this account can write",
                    found.len()
                ),
            ),
        })
    }
}

#[cfg(test)]
mod tests;
