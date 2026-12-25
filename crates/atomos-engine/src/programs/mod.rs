// SPDX-License-Identifier: Apache-2.0

//! The image programs, built where nothing of the machine that builds them
//! can reach them ([decision 0045]): in a clean Debian trixie tree, locked,
//! in a user namespace -- debootstrap's and mmdebstrap's way, with atomos's
//! own machinery, and no virtual machine.
//!
//! `atomos-init`, `atomos-keyring`, `atomos-dyndns`, `atomos-pools`,
//! atomos Setup's `atomos-setup` and `atomos-testd` run inside every image, linked dynamically against
//! Debian's libraries (§3, [decision 0039]). Built on the host, they link
//! whatever the host has; built here, they link the libraries of the
//! release the images are, at the state a lock list names, and nothing
//! else -- and two builds of the same inputs are the same bytes.
//!
//! ## What a build is made of
//!
//! | Input | Held to |
//! | --- | --- |
//! | **The environment**: a Debian environment ([`crate::environment`]) of the [`VARIANT`] every image's root is, with [`ENVIRONMENT`] installed into it, as every recipe's is laid ([decision 0056]) | The environment's lock list ([`crate::lock`]), [`LOCKED_AS`] its name for the image it pins -- the archive's state, every package by version and SHA-256, from snapshot.debian.org where the archive has moved on |
//! | **The toolchain**: `rustc`, `cargo` and `rust-std`, the release `rust-toolchain.toml` names, where rustup lays one | The Rust project's release key, carried and pinned by the SHA-256 of its key packet (Q-283), over the release's manifest, which names each component's SHA-256 ([`toolchain`]) |
//! | **The crates**: every one `Cargo.lock` pins, as a directory source where cargo unpacks crates.io's | Each `.crate` to the checksum `Cargo.lock` names, the lock file read strictly ([`vendored`]) |
//! | **The source**: the workspace's manifest, lock file and crates, and the revision the tooling states it is (`ATOMOS_COMMIT`, `ATOMOS_COMMIT_DATE`) | A revision stated clean, or uncommitted changes allowed; the digest of what was read, and the revision, recorded and said by every program ([`workspace`]) |
//! | **The compile's settings**: what of `.cargo/config.toml` chooses the processor | Read strictly, and written into cargo's home, the one configuration cargo reads ([`atomos_cargo::configuration`]) |
//!
//! ## How it runs
//!
//! Everything runs in the build sandbox ([`crate::sandbox`]), over the
//! environment rather than the machine's root: no network -- everything is
//! fetched before, by this build, and held to its hash -- and the
//! subordinate ids mapped, so that the compile runs as root of a namespace
//! of its own and never as the machine's. A build run as the machine's root
//! is refused before anything is fetched; the environment's `uid_map` and
//! `gid_map` are asked before cargo runs, and a map that reaches the
//! machine's root is refused. cargo runs once, `--locked --offline`, for
//! every program at once, from `/`, in a fixed environment of variables
//! dated by the archive's state (`SOURCE_DATE_EPOCH`). Its paths are those
//! a release is built at, `data/release-paths`, which the release's build
//! of its programs (`cargo xtask release programs`) remaps a build
//! machine's places to: the same in every build, and the
//! same as a build machine's remapped, so nothing of where a build ran
//! reaches the bytes. The programs are copied out and everything else taken
//! away inside the sandbox, so that what comes back is the programs and not
//! gigabytes of objects.
//!
//! **What each links is checked**, as the loader would find it in the tree
//! it was built in: its interpreter and every library it needs, and theirs,
//! each a file of the environment. The environment is the only root the
//! compile ever saw, so a library from the machine that builds is not
//! possible -- and a program that names one the environment lacks is
//! refused all the same.
//!
//! ## The entry point
//!
//! [`build`], given [`Inputs`] and the [`Means`] to fetch, keep, run and lay
//! the environment with. The environment is a Debian environment
//! ([`crate::environment`]): laid by `apt::lay_environment` of
//! `atomos-modules`, the one place a Debian package is installed (§5a),
//! which the engine cannot name, and kept in the store under the key of its
//! packages, so that a second build takes it from there.
//! What it answers ([`Built`]) is the programs, what each links, and what
//! the build was made of, for a release to record. Nothing calls it yet:
//! the release packs the effect stage's programs (decision 0069).
//!
//! [decision 0039]: ../../../../docs/decisions/0039-linked-against-debian.md
//! [decision 0045]: ../../../../docs/decisions/0045-a-static-cli-and-image-programs-built-on-trixie.md
//! [decision 0056]: ../../../../docs/decisions/0056-the-build-sandbox-a-central-facility.md

pub mod toolchain;
pub mod vendored;
pub mod workspace;

use std::collections::BTreeMap;
use std::path::Path;
use std::time::SystemTime;

// Every string the readers beneath read, read as the Cargo configuration's
// are: one reading of TOML's basic string.
use atomos_cargo::configuration::basic_string;
use atomos_config::warnings::Warning;
use atomos_modulekit::facility::Facility;
use atomos_modulekit::limit::Limit;
use atomos_modulekit::packages::Variant;
use atomos_modulekit::registry::Registry;
use atomos_modulekit::room::Room;
use atomos_modulekit::rootfs::{Content, Entry, Rootfs};
use atomos_modulekit::sandbox::{Refusal, SOURCE_DATE_EPOCH, Sandbox};
use atomos_oci::digest::Digest;

use crate::lock::Locking;
use crate::progress::{Progress, Shifted, stage};
use crate::run::Download;
use crate::store::{Cache, Downloaded, Retention, Undownloaded};
use crate::watchdog::Bound;

/// The programs built here, by the names a release ships them under --
/// each its crate's one program: every one a release puts beside the
/// command line ([`atomos_programs::beside`]), in the table's order, which
/// an image carries beside its system where its modules run it.
#[must_use]
pub fn shipped() -> Vec<&'static str> {
    atomos_programs::beside()
        .into_iter()
        .map(|program| program.name)
        .collect()
}

/// What the environment is given besides Debian's root: the compiler and
/// the linker, `pkg-config`, and the development files of the C libraries
/// the programs link -- OpenSSL, for the keyring, the vault, HTTPS and the
/// pools' checksums (§3, decisions 0040 and 0041), and zlib and Zstandard,
/// which the updater, the feeds' fetcher and the journal's shipper link as
/// Debian's (decision 0039) rather than compiling copies of their own. No
/// Linux-PAM, which the login daemon alone links (decision 0039, amended
/// 2026-12-24), and no libdbus: atomos's programs speak D-Bus through
/// `atomos-dbus` and link none (decision 0150). What a program links is
/// checked against it after the compile.
pub const ENVIRONMENT: [&str; 5] = [
    "build-essential",
    "libssl-dev",
    "libzstd-dev",
    "pkgconf",
    "zlib1g-dev",
];

/// The variant of Debian's root the environment starts from: an image's,
/// so that the programs link the very libraries the images they run in
/// hold.
pub const VARIANT: Variant = Variant::Required;

/// The name the environment's lock list pins its packages under, where a
/// project's names its machines.
pub const LOCKED_AS: &str = "programs";

/// Where the programs a release ships are built, as they carry it in
/// every panic's location: `data/release-paths`, which the release's build
/// of its programs (`cargo xtask release programs`) remaps the build
/// machine's places to. Here everything is laid at those
/// very paths, so that both ways of building the release programs name
/// their sources alike, and nothing needs remapping.
mod release_paths {
    include!(concat!(env!("OUT_DIR"), "/release_paths.rs"));
}

/// Where the workspace is in the environment: the checkout's place.
const SOURCE: &str = release_paths::CHECKOUT;

/// cargo's home: its configuration, and the crates.
const CARGO_HOME: &str = release_paths::CARGO_HOME;

/// rustup's home, below which the toolchain is, as rustup lays it.
const RUSTUP_HOME: &str = release_paths::RUSTUP_HOME;

/// The folder cargo unpacks crates.io's crates into, below its home's
/// `registry/src/`: its name for crates.io's index, the same on every
/// machine since cargo 1.85. The crates are laid there, as cargo's
/// directory source, so that their paths are a build machine's.
const CRATES_IO_INDEX: &str = "index.crates.io-1949cf8c6b5b557f";

/// Where the programs are put for the build to take, and nothing else.
const OUT: &str = "/usr/src/atomos-programs";

/// Where the crates are, as cargo's directory source.
fn crates() -> String {
    format!("{CARGO_HOME}/registry/src/{CRATES_IO_INDEX}")
}

/// Where cargo compiles to: the workspace's `target/`, as on a build
/// machine. Taken away before the sandbox hands back.
fn target() -> String {
    format!("{SOURCE}/target")
}

/// Where the toolchain of the release `version` is: its `bin/` and `lib/`,
/// as rustup lays one.
fn toolchain(version: &str) -> String {
    format!("{RUSTUP_HOME}/toolchains/{version}-{}", toolchain::TARGET)
}

/// How much the programs of a build may write, each run of them (Q-308):
/// the largest is the compile's, cargo's objects of every crate the image
/// programs link, built for release -- the toolchain, the crates and the
/// source are laid below, and the runs that lay the environment, Debian's
/// root and its compilers, hold less. Bounded by a release build of the
/// whole workspace, of which these programs are a part: 1,626 MiB in 7,627
/// files, five times that rounded up to a power of two, as the limits are
/// sized (measurement 0382). No build runs this yet, so none was measured.
const ROOM: Room = Room::large(
    8192,
    65_536,
    "cargo's release objects of every crate atomos's image programs link",
);

/// The stages of a build, in order, each with its limit (decision 0051):
/// what a caller shows as the route, and holds each to.
pub const STAGES: [(&str, Limit); 8] = [
    (
        "Read the workspace: its crates, Cargo.lock and rust-toolchain.toml",
        Limit::minutes(2),
    ),
    crate::environment::STAGES[0],
    crate::environment::STAGES[1],
    crate::environment::STAGES[2],
    (
        "Fetch Rust's toolchain, held to its release key",
        Limit::minutes(20),
    ),
    ("Fetch the crates Cargo.lock pins", Limit::minutes(20)),
    (
        "Compile atomos-dyndns, atomos-init, atomos-keyring, atomos-pools, atomos-setup, \
         atomos-testd",
        Limit::minutes(50),
    ),
    ("Check what each program links", Limit::minutes(2)),
];

/// What a build of the programs takes.
#[derive(Debug, Clone, Copy)]
pub struct Inputs<'a> {
    /// The repository's root: its `Cargo.toml`, `Cargo.lock`,
    /// `rust-toolchain.toml`, `.cargo/config.toml` and `crates/`.
    pub workspace: &'a Path,
    /// The environment's lock list, and how the build takes it: held to it
    /// for what is published, kept -- its state taken from the archive now
    /// where it names none -- where it is made or raised.
    pub locking: &'a Locking,
    /// Where Rust's toolchain comes from: [`toolchain::RUST`].
    pub toolchain: &'a toolchain::Project<'a>,
    /// Where each crate's `.crate` is fetched from: [`vendored::CRATES`].
    pub crates: &'a str,
    /// What the environment is given besides Debian's root: [`ENVIRONMENT`].
    pub environment: &'a [&'a str],
    /// The revision the workspace is, as the tooling states it
    /// (`ci/revision.py`); none where none was stated.
    pub revision: Option<&'a workspace::Revision>,
    /// Whether a work tree not stated to be its commit is built.
    pub uncommitted: workspace::Uncommitted,
}

/// What a build of the programs runs with.
#[derive(Clone, Copy)]
pub struct Means<'a> {
    /// The modules, whose package module says which archive the environment
    /// is laid from and carries its keyring.
    pub registry: &'a Registry,
    /// The store: the indexes read, the downloads kept.
    pub cache: &'a Cache,
    /// The build sandbox: [`crate::sandbox::Sandbox`], with a place to keep
    /// the packages it is handed.
    pub sandbox: &'a dyn Sandbox,
    /// Fetching a file of at most so many bytes: the archive's, a
    /// toolchain's or a crate's.
    pub download: &'a Download<'a>,
    /// Where the build machine reaches Debian's archives
    /// ([`crate::mirror`]).
    pub mirrors: &'a crate::mirror::Mirrors,
    /// What has a package of the environment in the pool: the invocation's
    /// fetch scheduler ([`atomos_oci::fetch::Fetcher`]), as an image's
    /// packages are fetched.
    pub packages: &'a dyn crate::pool::Fetcher,
    /// Laying the environment.
    pub lay: &'a atomos_modulekit::facility::Lay<'a>,
    /// Whoever watches, told each of [`STAGES`] as it begins and ends.
    pub progress: &'a dyn Progress,
}

impl std::fmt::Debug for Means<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Means")
            .field("cache", self.cache)
            .finish_non_exhaustive()
    }
}

/// One program, as the build made it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    /// Its name, one of [`shipped`].
    pub name: &'static str,
    /// The program.
    pub bytes: Vec<u8>,
    /// What it needs to start, each at its path in the environment: its
    /// loader, the libraries it names and theirs, and the links on the way.
    pub links: Vec<String>,
}

/// What a build of the programs made, and what it was made of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Built {
    /// Every program of [`shipped`], in that order.
    pub programs: Vec<Program>,
    /// The toolchain's release, and the SHA-256 of its signed manifest.
    pub toolchain: (String, String),
    /// The source: the revision stated, and the digest of what was read.
    pub source: workspace::Source,
    /// How many crates `Cargo.lock` pins.
    pub crates: usize,
    /// Every package of the environment, as the verified indexes name it.
    pub environment: Vec<crate::manifest::Package>,
    /// The user namespace the compile ran in, as it saw its maps.
    pub mapped: Mapped,
    /// The lock list as the build leaves it, for a build that keeps it; none
    /// for one held to it.
    pub lock: Option<crate::lock::Lock>,
    /// What the build has to say: an archive that could not be asked, a lock
    /// list behind it.
    pub warnings: Vec<Warning>,
}

/// The maps of the user namespace the compile ran in, as it saw them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapped {
    /// `/proc/self/uid_map`.
    pub uid_map: String,
    /// `/proc/self/gid_map`.
    pub gid_map: String,
}

/// Why the programs could not be built.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The workspace could not be read as one.
    #[error("the workspace, at {}: {why}", .path.display())]
    Workspace {
        /// What could not be read.
        path: std::path::PathBuf,
        /// Why.
        why: workspace::Unread,
    },
    /// The workspace's `rust-toolchain.toml` names no release, or says
    /// more than the one reader of the pin reads.
    #[error("rust-toolchain.toml: {0}")]
    Named(atomos_toolchain_file::Malformed),
    /// The workspace's `Cargo.lock` does not read.
    #[error("Cargo.lock: {0}")]
    Locked(vendored::Malformed),
    /// The workspace's `.cargo/config.toml` says what does not reach the
    /// compile.
    #[error(".cargo/config.toml: {0}")]
    Configured(atomos_cargo::configuration::Malformed),
    /// The build runs as the machine's root.
    #[error(
        "atomos runs as root: the programs are compiled as root of a user namespace of their \
         own and never as the machine's. Build as a person with a range of subordinate ids \
         (/etc/subuid, /etc/subgid)"
    )]
    AsRoot,
    /// The environment could not be laid, or taken from the store.
    #[error("the build environment")]
    Environment(#[source] crate::environment::Error),
    /// Rust's toolchain could not be had, or did not hold.
    #[error("Rust's toolchain {version}: {why}")]
    Toolchain {
        /// The release asked for.
        version: String,
        /// Why.
        why: toolchain::Refused,
    },
    /// A crate could not be had, or did not hold.
    #[error("the crate {name} {version}: {why}")]
    Crate {
        /// Its name.
        name: String,
        /// Its version.
        version: String,
        /// Why.
        why: vendored::Unlaid,
    },
    /// What a build lays could not be put into the environment.
    #[error("laying {path} into the environment: {why}")]
    Tree {
        /// Where.
        path: String,
        /// Why.
        why: atomos_modulekit::rootfs::Error,
    },
    /// The sandbox refused.
    #[error("{doing}: {why}")]
    Sandboxed {
        /// What the build was doing.
        doing: &'static str,
        /// What the sandbox said.
        why: Refusal,
    },
    /// The compile would reach the machine's root.
    #[error(
        "the build sandbox maps the machine's root into the environment ({map}: {mapped:?}): \
         the programs are compiled as root of a user namespace of their own and never as the \
         machine's. Build as a person with a range of subordinate ids (/etc/subuid, /etc/subgid) \
         that does not hold 0"
    )]
    Root {
        /// Which map: `uid_map` or `gid_map`.
        map: &'static str,
        /// What it said.
        mapped: String,
    },
    /// The compile made no program of that name.
    #[error("the compile made no {0}")]
    Missing(&'static str),
    /// A program, as built, cannot be started out of the environment it
    /// was built in: it is no program this machine runs, or it needs a
    /// library the environment does not hold -- it would link one from
    /// somewhere else.
    #[error("{program}, as built, cannot be started out of the environment it was built in")]
    Unloadable {
        /// Which program.
        program: &'static str,
        /// Why, as the loader's search says it.
        #[source]
        why: atomos_image::elf::Unmet,
    },
    /// A path a program needs a library at goes round the environment's
    /// symbolic links: a fault of whatever laid them, said rather than
    /// answered for another file.
    #[error("the loader or a library {program} needs, in the environment it was built in")]
    Unresolvable {
        /// Which program.
        program: &'static str,
        /// Why, naming the path and the links.
        #[source]
        why: atomos_modulekit::rootfs::Unresolvable,
    },
    /// A stage went past its limit.
    #[error(transparent)]
    Overran(Box<crate::watchdog::Overran>),
}

/// Build the programs: [`STAGES`], each held to its limit.
///
/// # Errors
///
/// [`Error`], naming the stage's part that failed and what it said.
pub fn build(inputs: &Inputs<'_>, means: &Means<'_>) -> Result<Built, Error> {
    let bounds: Vec<Bound> = STAGES
        .iter()
        .map(|(name, limit)| Bound {
            what: format!("stage {name:?}"),
            limit: *limit,
        })
        .collect();
    let (built, overran) =
        crate::watchdog::within(&bounds, (means.progress, means.sandbox), None, |watching| {
            built(inputs, means, watching)
        });
    overran.map_or(built, |overran| Err(Error::Overran(Box::new(overran))))
}

/// [`build`], told to `progress`.
fn built(inputs: &Inputs<'_>, means: &Means<'_>, progress: &dyn Progress) -> Result<Built, Error> {
    let now = SystemTime::now();
    // Everything of the workspace first: a build that is going to fail on
    // it says so before anything is fetched.
    let root =
        atomos_syscall::process::geteuid().is_root() || atomos_syscall::process::getuid().is_root();
    let (workspace, version, locked, settings) = stage(progress, 0, || read(inputs, means, root))?;
    let names: Vec<String> = inputs
        .environment
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
    let debian = crate::environment::laid(
        &crate::environment::Wanted {
            variant: VARIANT,
            names: &names,
            locking: inputs.locking,
        },
        &crate::environment::Means {
            registry: means.registry,
            cache: means.cache,
            sandbox: means.sandbox,
            download: means.download,
            mirrors: means.mirrors,
            packages: means.packages,
            lay: means.lay,
            room: ROOM,
        },
        &Shifted {
            first: 1,
            to: progress,
        },
    )
    .map_err(Error::Environment)?;
    let mut environment = debian.root;
    let toolchain = stage(progress, 4, || {
        let fetched = toolchain::fetched(
            inputs.toolchain,
            &version,
            (means.cache, means.download),
            now,
        )?;
        laid(&mut environment, &toolchain(&version), fetched.files)?;
        Ok((fetched.version, fetched.manifest))
    })?;
    let source = workspace.source().clone();
    stage(progress, 5, || {
        let crates = vendored::laid(&locked, inputs.crates, (means.cache, means.download))?;
        laid(&mut environment, &self::crates(), crates)?;
        laid(&mut environment, SOURCE, workspace.laid())?;
        put(
            &mut environment,
            &format!("{CARGO_HOME}/config.toml"),
            Entry::file(settings.written(&self::crates()), 0o644),
        )
    })?;
    let mapped = stage(progress, 6, || {
        let variables = variables(&version, inputs.revision, debian.epoch);
        let facility = crate::run::Supplied {
            sandbox: means.sandbox,
            supplies: None,
            room: Some(ROOM),
        };
        compiled(&facility, &mut environment, (&version, &variables))
    })?;
    let programs = stage(progress, 7, || taken(&environment))?;
    Ok(Built {
        programs,
        toolchain,
        source,
        crates: locked.len(),
        environment: debian.installed,
        mapped,
        lock: debian.lock,
        warnings: debian.warnings,
    })
}

/// Stage 0: refused where the build runs as the machine's root, `root`;
/// then everything of the workspace -- its source, its toolchain's release,
/// its crates and its compile's settings -- and a sandbox that can be made,
/// all before anything is fetched.
fn read(
    inputs: &Inputs<'_>,
    means: &Means<'_>,
    root: bool,
) -> Result<
    (
        workspace::Workspace,
        String,
        Vec<vendored::Locked>,
        atomos_cargo::configuration::Settings,
    ),
    Error,
> {
    not_as_root(root)?;
    let at = inputs.workspace;
    let workspace = workspace::of(at, inputs.revision, inputs.uncommitted)?;
    let version = atomos_toolchain_file::read(workspace.text(at, "rust-toolchain.toml")?)
        .map_err(Error::Named)?;
    let locked = vendored::read(workspace.text(at, "Cargo.lock")?).map_err(Error::Locked)?;
    // Held to the baseline, which the compile builds for (decision 0301).
    let settings = atomos_cargo::configuration::read(
        workspace.text(at, ".cargo/config.toml")?,
        atomos_cargo::configuration::Processor::Baseline(atomos_hardware::level::BASELINE.word()),
    )
    .map_err(Error::Configured)?;
    means
        .sandbox
        .ready()
        .map_err(|why| sandboxed("asking the build sandbox", why))?;
    Ok((workspace, version, locked, settings))
}

/// Refused where the build runs as the machine's root, `root`: before
/// anything is fetched, rather than at the compile.
fn not_as_root(root: bool) -> Result<(), Error> {
    if root { Err(Error::AsRoot) } else { Ok(()) }
}

/// Ask the environment which ids it maps, refusing a map that reaches the
/// machine's root; then compile every program of the toolchain `version`,
/// given `variables`, copy each out, and take the compiler's trees away --
/// each through the build facility's door, under its grant (§15.11). What
/// the environment said of its ids.
fn compiled(
    facility: &dyn Facility,
    environment: &mut Rootfs,
    (version, variables): (&str, &BTreeMap<String, String>),
) -> Result<Mapped, Error> {
    let mut asked = |map: &'static str| -> Result<String, Error> {
        let command = ["/usr/bin/cat", &format!("/proc/self/{map}")].map(str::to_owned);
        let said = facility
            .ask(environment, &command, variables)
            .map_err(|why| sandboxed("asking the environment its ids", why))?;
        let said = String::from_utf8_lossy(&said).trim().to_owned();
        if reaches_root(&said) {
            return Err(Error::Root { map, mapped: said });
        }
        Ok(said)
    };
    let mapped = Mapped {
        uid_map: asked("uid_map")?,
        gid_map: asked("gid_map")?,
    };
    facility
        .run(environment, &commands(version), variables)
        .map_err(|why| sandboxed("compiling the programs", why))?;
    Ok(mapped)
}

/// Whether a namespace whose `uid_map` or `gid_map` is `map` reaches the
/// machine's root: a line whose range outside the namespace holds id 0 --
/// begins at it -- or a map that does not read, or none at all, which is no
/// namespace. A namespace inside another that maps the outer one's root is
/// refused too: from inside, the two cannot be told apart.
fn reaches_root(map: &str) -> bool {
    let mut lines = 0;
    for line in map.lines() {
        let fields: Option<Vec<u32>> = line
            .split_whitespace()
            .map(|field| field.parse().ok())
            .collect();
        match fields.as_deref() {
            Some([_, outside, count]) if *outside != 0 && *count > 0 => lines += 1,
            _ => return true,
        }
    }
    lines == 0
}

/// The commands the environment runs, fixed here and nowhere else: cargo
/// of the toolchain `version` once for every program, each program copied
/// out, and everything the compile was given and made but them taken away.
fn commands(version: &str) -> Vec<Vec<String>> {
    let owned = |command: &[&str]| -> Vec<String> {
        command.iter().map(|part| (*part).to_owned()).collect()
    };
    let mut cargo = owned(&[
        &format!("{}/bin/cargo", toolchain(version)),
        "build",
        "--release",
        "--locked",
        "--offline",
        "--manifest-path",
        &format!("{SOURCE}/Cargo.toml"),
    ]);
    let shipped = shipped();
    for program in &shipped {
        cargo.extend(owned(&["--package", program]));
    }
    let mut install = owned(&["/usr/bin/install", "-D", "-m", "0755", "-t", OUT]);
    install.extend(
        shipped
            .iter()
            .map(|program| format!("{}/release/{program}", target())),
    );
    vec![
        cargo,
        install,
        owned(&["/usr/bin/rm", "-rf", SOURCE, CARGO_HOME, RUSTUP_HOME]),
    ]
}

/// The variables cargo and what it runs are given, fixed whatever the
/// builder's own: the toolchain of `version` first on the path, cargo's
/// home and target in the environment, one locale, nothing that colours or
/// animates, and the revision as it was stated, where it was, for
/// `atomos-version`'s build script to hold to its form and every program to
/// say (decision 0068). `SOURCE_DATE_EPOCH` is the archive's state's
/// (Q-277), `epoch`, where the environment was laid at a state that has one.
fn variables(
    version: &str,
    revision: Option<&workspace::Revision>,
    epoch: Option<u64>,
) -> BTreeMap<String, String> {
    let stated = revision.into_iter().flat_map(|revision| {
        [
            ("ATOMOS_COMMIT", revision.commit.clone()),
            ("ATOMOS_COMMIT_DATE", revision.date.clone()),
        ]
    });
    // Dated as a grant the build passes on dates every program it runs
    // (`atomos_modulekit::sandbox::Grant::dated`).
    let dated = epoch.map(|epoch| (SOURCE_DATE_EPOCH, epoch.to_string()));
    [
        ("PATH", format!("{}/bin:/usr/bin", toolchain(version))),
        ("HOME", "/root".to_owned()),
        ("CARGO_HOME", CARGO_HOME.to_owned()),
        ("CARGO_TARGET_DIR", target()),
        ("CARGO_TERM_COLOR", "never".to_owned()),
        ("CARGO_TERM_PROGRESS_WHEN", "never".to_owned()),
        ("LC_ALL", "C.UTF-8".to_owned()),
        ("LANG", "C.UTF-8".to_owned()),
    ]
    .into_iter()
    .chain(stated)
    .chain(dated)
    .map(|(name, value)| (name.to_owned(), value))
    .collect()
}

/// Every program of [`shipped`] out of [`OUT`], each with what it needs to
/// start as the environment holds it.
fn taken(environment: &Rootfs) -> Result<Vec<Program>, Error> {
    shipped()
        .into_iter()
        .map(|name| {
            let bytes = environment
                .read(&format!("{OUT}/{name}"))
                .ok_or(Error::Missing(name))?
                .to_vec();
            let links = crate::deliver::needed(environment, &format!("{OUT}/{name}"), &bytes)
                .map_err(|unmet| match unmet {
                    crate::deliver::Unmet::Loader(why) => Error::Unloadable { program: name, why },
                    crate::deliver::Unmet::Unresolvable(why) => {
                        Error::Unresolvable { program: name, why }
                    }
                })?
                .into_iter()
                .map(|(path, _)| format!("/{path}"))
                .collect();
            Ok(Program { name, bytes, links })
        })
        .collect()
}

/// `files`, by path below `at`, put into `environment`.
fn laid(environment: &mut Rootfs, at: &str, files: BTreeMap<String, Entry>) -> Result<(), Error> {
    for (path, entry) in files {
        put(environment, &format!("{at}/{path}"), entry)?;
    }
    Ok(())
}

/// `entry` at `path` in `environment`.
fn put(environment: &mut Rootfs, path: &str, entry: Entry) -> Result<(), Error> {
    environment.put(path, entry).map_err(|why| Error::Tree {
        path: path.to_owned(),
        why,
    })
}

/// What the sandbox refused, while `doing` what.
fn sandboxed(doing: &'static str, why: Refusal) -> Error {
    Error::Sandboxed { doing, why }
}

/// Why a file a build fetches could not be had as it is named.
#[derive(Debug, thiserror::Error)]
pub enum Unheld {
    /// The hash it is named by is no SHA-256.
    #[error("the SHA-256 of {url}: {why}")]
    Unnamed {
        /// Where it is.
        url: String,
        /// What reading the hash said.
        why: atomos_oci::digest::Error,
    },
    /// It could not be fetched.
    #[error(transparent)]
    Unfetched(crate::upstream::Unfetched),
    /// What was fetched is another file than the one named.
    #[error("{url} has the SHA-256 {found}, and {named} is named")]
    Mismatched {
        /// Where it was fetched from.
        url: String,
        /// The SHA-256 of what was fetched.
        found: String,
        /// The SHA-256 it is named by.
        named: String,
    },
}

/// Why a tarball did not unpack.
#[derive(Debug, thiserror::Error)]
pub enum Unpacked {
    /// The tarball does not read as one.
    #[error("it does not read: {0}")]
    Unreadable(Box<atomos_archive_read::tar::Error>),
    /// A member's name is not UTF-8.
    #[error("a name in it is not UTF-8")]
    NameNotText,
    /// A member is not below the folder every member must be in, or would
    /// leave it.
    #[error("{name} is no path below {outer}")]
    Outside {
        /// The member.
        name: String,
        /// The folder.
        outer: String,
    },
    /// A member's bytes do not read.
    #[error("{name} does not read: {why}")]
    Member {
        /// The member.
        name: String,
        /// What reading it said.
        why: Box<atomos_archive_read::tar::Error>,
    },
    /// A member is past what the tarball may hold unpacked.
    #[error("{name} is past what it may hold unpacked")]
    Oversized {
        /// The member.
        name: String,
    },
    /// A link points at a name that is not UTF-8.
    #[error("the link {name} points at no UTF-8 name")]
    LinkNotText {
        /// The link.
        name: String,
    },
    /// A member is no file, folder or link.
    #[error("{name} is no file, folder or link")]
    Kind {
        /// The member.
        name: String,
    },
}

/// The file at `url`, held to `sha256`: from the blob store, where an
/// earlier build kept it, or fetched with `download` -- at most `most`
/// bytes -- and kept there once it holds. Not kept is no failure: it is
/// fetched again next time.
///
/// # Errors
///
/// [`Unheld`]: a hash that is no SHA-256, a file that could not be fetched,
/// or one that is not the file named.
pub(crate) fn held(
    cache: &Cache,
    download: &Download<'_>,
    url: &str,
    sha256: &str,
    most: u64,
) -> Result<Vec<u8>, Unheld> {
    let digest = Digest::read(&format!("sha256:{sha256}")).map_err(|why| Unheld::Unnamed {
        url: url.to_owned(),
        why,
    })?;
    match cache.download(Retention::Collected, &digest, None, || download(url, most)) {
        Ok(Downloaded { bytes, unkept }) => {
            if let Some(error) = unkept {
                tracing::info!(
                    "{url}: not kept, so fetched again next time: {}",
                    atomos_error::said(&error)
                );
            }
            Ok(bytes)
        }
        Err(Undownloaded::Unfetched(why)) => Err(Unheld::Unfetched(why)),
        Err(Undownloaded::Mismatched { sha256: found, .. }) => Err(Unheld::Mismatched {
            url: url.to_owned(),
            found,
            named: sha256.to_owned(),
        }),
    }
}

/// Whether `word` is a SHA-256 as a manifest or a lock file writes one: 64
/// lower-case hexadecimal digits.
pub(crate) fn sha256_like(word: &str) -> bool {
    word.len() == 64
        && word
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// The members of a tarball, `archive`, whose every name is below the folder
/// `outer`: files, folders and links, by path below it, each file at most
/// what `left` leaves, which it takes from.
///
/// # Errors
///
/// [`Unpacked`]: a member that does not read, one outside `outer` or that
/// would leave it, a kind that is none of the three, or more than `left`.
pub(crate) fn tarball(
    archive: impl std::io::Read,
    outer: &str,
    left: &mut u64,
) -> Result<Vec<(String, Entry)>, Unpacked> {
    use atomos_archive::tar::Kind;
    let mut tar = atomos_archive_read::tar::Reader::new(archive);
    let mut members = Vec::new();
    while let Some(member) = tar
        .next_member()
        .map_err(|why| Unpacked::Unreadable(Box::new(why)))?
    {
        let name = String::from_utf8(member.name.clone()).map_err(|_| Unpacked::NameNotText)?;
        let trimmed = name.trim_end_matches('/');
        if trimmed == outer {
            continue;
        }
        let path = trimmed
            .strip_prefix(outer)
            .and_then(|path| path.strip_prefix('/'))
            .filter(|path| path.split('/').all(|part| !["", ".", ".."].contains(&part)))
            .ok_or_else(|| Unpacked::Outside {
                name: name.clone(),
                outer: outer.to_owned(),
            })?;
        let mode = member.mode & 0o777;
        let entry = match member.kind {
            Kind::Directory => Entry::directory(mode),
            Kind::Regular => {
                let contents = tar.contents(*left).map_err(|why| Unpacked::Member {
                    name: name.clone(),
                    why: Box::new(why),
                })?;
                *left = left
                    .checked_sub(member.size)
                    .filter(|_| contents.len() as u64 == member.size)
                    .ok_or_else(|| Unpacked::Oversized { name: name.clone() })?;
                Entry::file(contents, mode)
            }
            Kind::Symlink => {
                let target = String::from_utf8(member.link.clone())
                    .map_err(|_| Unpacked::LinkNotText { name: name.clone() })?;
                Entry {
                    content: Content::Symlink(target),
                    ..Entry::file("", 0o777)
                }
            }
            _ => return Err(Unpacked::Kind { name }),
        };
        members.push((path.to_owned(), entry));
    }
    Ok(members)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_modulekit::rootfs::{Content, Entry, Rootfs, Unresolvable};
    use atomos_modulekit::sandbox::{Grant, Refusal, Sandbox};

    use super::{
        CARGO_HOME, Error, Inputs, Means, OUT, RUSTUP_HOME, SOURCE, STAGES, Unheld, Unpacked,
        build, commands, compiled, held, laid, not_as_root, reaches_root, sha256_like, taken,
        tarball, target, variables,
    };
    use crate::lock::{Lock, Locking, Mode};
    use crate::store::Cache;

    /// A sandbox that answers what it is asked of its maps with `uid_map`
    /// and `gid_map`, or refuses to ask or to run, and runs nothing.
    struct Answering {
        uid_map: &'static str,
        gid_map: &'static str,
        asks: bool,
        runs: bool,
    }

    impl Sandbox for Answering {
        fn run(&self, _: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
            let commands = grant.commands();
            let variables = grant.variables();
            assert_eq!(commands, super::commands("1.100.1").as_slice());
            assert_eq!(*variables, super::variables("1.100.1", None, None));
            if self.runs {
                Ok(())
            } else {
                Err(Refusal("cargo failed".to_owned()))
            }
        }

        fn ask(&self, _: &mut Rootfs, grant: &Grant) -> Result<Vec<u8>, Refusal> {
            let command = grant.asked();
            assert_eq!(command[0], "/usr/bin/cat");
            let map = match command[1].as_str() {
                "/proc/self/uid_map" => self.uid_map,
                "/proc/self/gid_map" => self.gid_map,
                other => panic!("asked {other}"),
            };
            if self.asks {
                Ok(map.as_bytes().to_vec())
            } else {
                Err(Refusal("no sandbox".to_owned()))
            }
        }
    }

    /// [`compiled`] in the facility a build that supplies nothing gives,
    /// over `sandbox`.
    fn compiled_over(
        sandbox: &Answering,
        environment: &mut Rootfs,
    ) -> Result<super::Mapped, Error> {
        let facility = crate::run::Supplied {
            sandbox,
            supplies: None,
            room: None,
        };
        compiled(
            &facility,
            environment,
            ("1.100.1", &super::variables("1.100.1", None, None)),
        )
    }

    #[test]
    fn the_compile_runs_in_a_namespace_of_its_own_or_not_at_all() {
        let mut environment = Rootfs::new();
        let ours = "         0       1000          1\n         1     100000      65536\n";
        let sandbox = |uid_map, gid_map, asks, runs| Answering {
            uid_map,
            gid_map,
            asks,
            runs,
        };
        let mapped =
            compiled_over(&sandbox(ours, ours, true, true), &mut environment).expect("compiled");
        assert_eq!(mapped.uid_map, ours.trim());
        assert_eq!(mapped.gid_map, ours.trim());
        for (uid_map, gid_map, map) in [
            ("0 0 4294967295\n", ours, "uid_map"),
            (ours, "0 1000 1\n1 0 65536\n", "gid_map"),
        ] {
            let Err(Error::Root { map: named, mapped }) =
                compiled_over(&sandbox(uid_map, gid_map, true, true), &mut environment)
            else {
                panic!("the machine's root is refused");
            };
            assert_eq!(named, map);
            let refused = Error::Root {
                map: named,
                mapped: mapped.clone(),
            };
            let said = atomos_error::said(&refused);
            assert!(said.contains(&format!("{map}: ")), "{said}");
            assert!(said.contains("/etc/subgid"), "{said}");
        }
        let Err(Error::Sandboxed { doing, why }) =
            compiled_over(&sandbox(ours, ours, false, true), &mut environment)
        else {
            panic!("a sandbox that cannot be asked");
        };
        assert_eq!(
            (doing, why.0.as_str()),
            ("asking the environment its ids", "no sandbox")
        );
        let Err(Error::Sandboxed { doing, why }) =
            compiled_over(&sandbox(ours, ours, true, false), &mut environment)
        else {
            panic!("a compile that failed");
        };
        assert_eq!(
            (doing, why.0.as_str()),
            ("compiling the programs", "cargo failed")
        );
    }

    #[test]
    fn a_map_whose_range_outside_holds_the_machine_s_root_or_no_map_is_refused() {
        assert!(!reaches_root("0 1000 1\n1 100000 65536"));
        assert!(!reaches_root("         0       1000          1"));
        for refused in [
            "0 0 4294967295",
            "0 1000 1\n1 0 65536",
            "",
            "0 1000",
            "0 1000 0",
            "0 1000 1 4",
            "0 x 1",
            "0 -1 1",
        ] {
            assert!(reaches_root(refused), "{refused:?}");
        }
    }

    #[test]
    fn the_machine_s_root_is_refused_before_anything_else() {
        let refused = not_as_root(true).expect_err("root");
        assert!(matches!(refused, Error::AsRoot));
        assert!(
            refused.to_string().starts_with("atomos runs as root"),
            "{}",
            atomos_error::said(&refused)
        );
        assert!(not_as_root(false).is_ok());
    }

    #[test]
    fn cargo_builds_every_program_once_locked_and_offline_and_its_tree_is_taken_away() {
        let commands = commands("1.100.1");
        let cargo = &commands[0];
        assert_eq!(
            cargo[0],
            "/rustup/toolchains/1.100.1-x86_64-unknown-linux-gnu/bin/cargo"
        );
        for flag in ["--release", "--locked", "--offline"] {
            assert!(cargo.contains(&flag.to_owned()), "{flag}");
        }
        assert!(
            cargo
                .windows(2)
                .any(|pair| pair == ["--manifest-path", "/atomos/Cargo.toml"]),
            "{cargo:?}"
        );
        assert!(
            !cargo.iter().any(|part| part.starts_with("--config")),
            "nothing but cargo's home configures it"
        );
        for program in super::shipped() {
            assert!(
                cargo.windows(2).any(|pair| pair == ["--package", program]),
                "{program}"
            );
            assert!(
                commands[1].contains(&format!("/atomos/target/release/{program}")),
                "{program} is copied out"
            );
        }
        assert_eq!(
            commands[1][..6],
            ["/usr/bin/install", "-D", "-m", "0755", "-t", OUT]
        );
        assert_eq!(
            commands[2],
            ["/usr/bin/rm", "-rf", SOURCE, CARGO_HOME, RUSTUP_HOME]
        );
        let variables = variables("1.100.1", None, None);
        assert!(
            !variables.keys().any(|name| name.starts_with("ATOMOS_")),
            "no revision stated, none said: {variables:?}"
        );
        let revision = super::workspace::Revision {
            commit: "7d6ca9a5fba5136ca01cf9e01841ccc61f334bbf-dirty".to_owned(),
            date: "2026-12-21".to_owned(),
        };
        let stated = super::variables("1.100.1", Some(&revision), None);
        assert_eq!(stated["ATOMOS_COMMIT"], revision.commit);
        assert_eq!(stated["ATOMOS_COMMIT_DATE"], "2026-12-21");
        assert_eq!(stated.len(), variables.len() + 2);
        assert_eq!(
            variables["PATH"],
            "/rustup/toolchains/1.100.1-x86_64-unknown-linux-gnu/bin:/usr/bin"
        );
        assert_eq!(variables["CARGO_TARGET_DIR"], target());
        assert_eq!(variables["CARGO_HOME"], "/cargo");
        // The archive's state's moment, where the environment has one, as
        // every program in the sandbox is given it (Q-277).
        let dated = super::variables("1.100.1", None, Some(1_790_812_800));
        assert_eq!(dated["SOURCE_DATE_EPOCH"], "1790812800");
        assert_eq!(dated.len(), variables.len() + 1);
        assert!(
            !variables.keys().any(|name| name.starts_with("RUST")),
            "no flags beside cargo's home: {variables:?}"
        );
    }

    #[test]
    fn everything_is_laid_where_the_release_s_build_remaps_a_build_machine_s_places() {
        // The one scheme, data/release-paths, which the release's build of
        // its programs reads too (atomos-ci's release::programs, whose
        // tests read this very file).
        let paths = include_str!("../../data/release-paths");
        for (place, path) in [
            ("checkout", SOURCE),
            ("cargo-home", CARGO_HOME),
            ("rustup-home", RUSTUP_HOME),
        ] {
            assert!(
                paths.lines().any(|line| line == format!("{place} {path}")),
                "{place} {path}"
            );
        }
        assert_eq!(
            super::crates(),
            "/cargo/registry/src/index.crates.io-1949cf8c6b5b557f"
        );
        assert_eq!(target(), "/atomos/target");
    }

    #[test]
    fn every_stage_is_named_and_bounded() {
        assert_eq!(STAGES.len(), 8);
        for (name, limit) in STAGES {
            assert_ne!(name, "");
            assert!(!limit.duration().is_zero(), "{name}");
        }
        assert_eq!(
            STAGES.iter().map(|(_, limit)| limit.duration()).max(),
            Some(STAGES[6].1.duration()),
            "the compile is the longest"
        );
        assert!(
            STAGES[6].0.contains("atomos-testd"),
            "the compile names the programs"
        );
    }

    /// A fixture of the programs' tests, by its path below
    /// `tests/fixtures/programs/`.
    pub(super) fn fixture(path: &str) -> Vec<u8> {
        std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/programs")
                .join(path),
        )
        .expect("a fixture")
    }

    /// `bytes`, compressed as xz.
    pub(super) fn xz(bytes: &[u8]) -> Vec<u8> {
        use std::io::Write as _;
        let mut xz = liblzma::write::XzEncoder::new(Vec::new(), 6);
        xz.write_all(bytes).expect("compressed");
        xz.finish().expect("finished")
    }

    /// A download that serves `files` by their addresses, and refuses every
    /// other address.
    pub(super) fn serving(
        files: BTreeMap<String, Vec<u8>>,
    ) -> impl Fn(&str, u64) -> Result<Vec<u8>, crate::upstream::Unfetched> + Sync {
        move |url: &str, _| {
            files
                .get(url)
                .cloned()
                .ok_or_else(|| crate::upstream::Unfetched::Unrecorded {
                    path: url.to_owned(),
                })
        }
    }

    /// A tar of `members`, each a name, a kind's flag, its contents and
    /// where it links.
    pub(super) fn tar(members: &[(&str, u8, &[u8], &str)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, kind, contents, link) in members {
            let mut header = [0_u8; 512];
            header[..name.len()].copy_from_slice(name.as_bytes());
            header[100..107].copy_from_slice(b"0000755");
            header[124..135].copy_from_slice(format!("{:011o}", contents.len()).as_bytes());
            header[156] = *kind;
            header[157..157 + link.len()].copy_from_slice(link.as_bytes());
            header[257..263].copy_from_slice(b"ustar\0");
            header[148..156].copy_from_slice(b"        ");
            let sum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
            header[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
            out.extend_from_slice(&header);
            out.extend_from_slice(contents);
            out.resize(out.len().div_ceil(512) * 512, 0);
        }
        out.resize(out.len() + 1024, 0);
        out
    }

    #[test]
    fn a_tarball_is_what_is_below_its_folder_and_nothing_outside_it() {
        let archive = tar(&[
            ("a-1/", b'5', b"", ""),
            ("a-1/src/", b'5', b"", ""),
            ("a-1/src/lib.rs", b'0', b"pub fn a() {}", ""),
            ("a-1/link", b'2', b"", "src/lib.rs"),
        ]);
        let mut left = 1 << 20;
        let members = tarball(archive.as_slice(), "a-1", &mut left).expect("it reads");
        assert_eq!(
            members
                .iter()
                .map(|(path, _)| path.as_str())
                .collect::<Vec<_>>(),
            ["src", "src/lib.rs", "link"]
        );
        assert_eq!(members[1].1, Entry::file("pub fn a() {}", 0o755));
        assert_eq!(
            members[2].1.content,
            Content::Symlink("src/lib.rs".to_owned())
        );
        assert_eq!(left, (1 << 20) - 13);
        for (outside, why) in [
            ("b-1/x", "b-1/x is no path below a-1"),
            ("a-1/../x", "a-1/../x is no path below a-1"),
            ("a-10/x", "a-10/x is no path below a-1"),
        ] {
            let archive = tar(&[(outside, b'0', b"", "")]);
            let refused = tarball(archive.as_slice(), "a-1", &mut 1024).expect_err("outside");
            assert_eq!(refused.to_string(), why);
            assert!(
                matches!(&refused, Unpacked::Outside { name, outer } if name == outside && outer == "a-1"),
                "{}",
                atomos_error::said(&refused)
            );
        }
        let device = tar(&[("a-1/dev", b'3', b"", "")]);
        let refused = tarball(device.as_slice(), "a-1", &mut 1024).expect_err("a device");
        assert_eq!(refused.to_string(), "a-1/dev is no file, folder or link");
        assert!(
            matches!(&refused, Unpacked::Kind { name } if name == "a-1/dev"),
            "{}",
            atomos_error::said(&refused)
        );
        let large = tar(&[("a-1/large", b'0', b"0123456789", "")]);
        let refused = tarball(large.as_slice(), "a-1", &mut 4).expect_err("too large");
        assert_eq!(
            refused.to_string(),
            "a-1/large is past what it may hold unpacked"
        );
        assert!(
            matches!(&refused, Unpacked::Oversized { name } if name == "a-1/large"),
            "{}",
            atomos_error::said(&refused)
        );
        let unread = tarball(
            &b"not a tar, and not empty either: five hundred and twelve"[..],
            "a-1",
            &mut 4,
        )
        .expect_err("no tar");
        assert!(
            unread.to_string().starts_with("it does not read"),
            "{}",
            atomos_error::said(&unread)
        );
        assert!(
            matches!(unread, Unpacked::Unreadable(_)),
            "{}",
            atomos_error::said(&unread)
        );
    }

    /// The header of a one-member tarball, `archive`, with the byte at `at`
    /// made `0xff` and its checksum written anew: a name that is not UTF-8.
    fn unnamed(mut archive: Vec<u8>, at: usize) -> Vec<u8> {
        archive[at] = 0xff;
        let sum: u32 = archive[..512]
            .iter()
            .enumerate()
            .map(|(at, byte)| {
                if (148..156).contains(&at) {
                    32
                } else {
                    u32::from(*byte)
                }
            })
            .sum();
        archive[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        archive
    }

    #[test]
    fn a_tarball_whose_names_or_bytes_do_not_read_is_refused() {
        let named = unnamed(tar(&[("a-1/x", b'0', b"", "")]), 4);
        let refused = tarball(named.as_slice(), "a-1", &mut 4).expect_err("not UTF-8");
        assert_eq!(refused.to_string(), "a name in it is not UTF-8");
        assert!(
            matches!(refused, Unpacked::NameNotText),
            "{}",
            atomos_error::said(&refused)
        );
        let linked = unnamed(tar(&[("a-1/l", b'2', b"", "x")]), 157);
        let refused = tarball(linked.as_slice(), "a-1", &mut 4).expect_err("not UTF-8");
        assert_eq!(
            refused.to_string(),
            "the link a-1/l points at no UTF-8 name"
        );
        assert!(
            matches!(&refused, Unpacked::LinkNotText { name } if name == "a-1/l"),
            "{}",
            atomos_error::said(&refused)
        );
        let mut cut = tar(&[("a-1/x", b'0', b"0123456789", "")]);
        cut.truncate(516);
        let cut = tarball(cut.as_slice(), "a-1", &mut 1024).expect_err("cut short");
        assert!(
            cut.to_string().starts_with("a-1/x does not read"),
            "{}",
            atomos_error::said(&cut)
        );
        assert!(
            matches!(&cut, Unpacked::Member { name, .. } if name == "a-1/x"),
            "{}",
            atomos_error::said(&cut)
        );
    }

    #[test]
    fn a_file_held_to_its_hash_is_fetched_once_and_another_is_refused() {
        let directory = tempfile::TempDir::new().expect("a directory");
        let cache = Cache::at(directory.path()).expect("a store");
        let sha256 = hex::encode(atomos_cryptography::digest::sha256(b"crate"));
        let fetched = std::sync::atomic::AtomicUsize::new(0);
        let download = |url: &str, most: u64| -> Result<Vec<u8>, crate::upstream::Unfetched> {
            fetched.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(most, 64);
            match url {
                "https://c/crate" => Ok(b"crate".to_vec()),
                "https://c/other" => Ok(b"other".to_vec()),
                _ => Err(crate::upstream::Unfetched::Unrecorded {
                    path: url.to_owned(),
                }),
            }
        };
        assert_eq!(
            held(&cache, &download, "https://c/crate", &sha256, 64).expect("held"),
            b"crate"
        );
        assert_eq!(
            held(&cache, &download, "https://c/crate", &sha256, 64).expect("held"),
            b"crate"
        );
        assert_eq!(
            fetched.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the second from the store"
        );
        let other = hex::encode(atomos_cryptography::digest::sha256(b"different"));
        let refused = held(&cache, &download, "https://c/other", &other, 64).expect_err("refused");
        assert!(
            matches!(
                &refused,
                Unheld::Mismatched { url, found, named }
                    if url == "https://c/other" && *found == hex::encode(atomos_cryptography::digest::sha256(b"other")) && *named == other
            ),
            "{}",
            atomos_error::said(&refused)
        );
        let unfetched = held(&cache, &download, "https://c/none", &other, 64).expect_err("none");
        assert!(
            matches!(unfetched, Unheld::Unfetched(_)),
            "{}",
            atomos_error::said(&unfetched)
        );
        assert!(
            unfetched.to_string().contains("https://c/none"),
            "{}",
            atomos_error::said(&unfetched)
        );
        let unnamed = held(&cache, &download, "https://c/crate", "abc", 64).expect_err("no hash");
        assert!(
            unnamed
                .to_string()
                .starts_with("the SHA-256 of https://c/crate"),
            "{}",
            atomos_error::said(&unnamed)
        );
        assert!(
            matches!(unnamed, Unheld::Unnamed { .. }),
            "{}",
            atomos_error::said(&unnamed)
        );
        assert!(held(&Cache::none(), &download, "https://c/crate", &sha256, 64).is_ok());
        let unkeeping = tempfile::TempDir::new().expect("a directory");
        let cache = Cache::at(unkeeping.path()).expect("a store");
        let blobs = unkeeping.path().join("blobs");
        std::fs::create_dir_all(&blobs).expect("its place");
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&blobs, std::fs::Permissions::from_mode(0o500))
                .expect("read-only");
            let log = atomos_testkit::heard::listen();
            assert!(
                held(&cache, &download, "https://c/crate", &sha256, 64).is_ok(),
                "not kept is no failure"
            );
            // Said, with why, every cause under it (§5d rule 39).
            let heard = log.heard();
            assert!(
                heard
                    .iter()
                    .any(|(level, line)| *level == tracing::Level::INFO
                        && line.starts_with(
                            "https://c/crate: not kept, so fetched again next time: "
                        )
                        && line.contains("Permission denied")),
                "{heard:?}"
            );
            std::fs::set_permissions(&blobs, std::fs::Permissions::from_mode(0o700))
                .expect("its own again, to be removed");
        }
    }

    /// A sandbox that can be made or cannot, and runs nothing.
    struct Ready(bool);

    impl Sandbox for Ready {
        fn run(&self, _: &mut Rootfs, _: &Grant) -> Result<(), Refusal> {
            panic!("nothing runs before the archive is asked");
        }

        fn ready(&self) -> Result<(), Refusal> {
            if self.0 {
                Ok(())
            } else {
                Err(Refusal("no subordinate ids".to_owned()))
            }
        }
    }

    /// A workspace in `at` -- its top's files, empty where none is written
    /// yet, and its crates' folder -- with every file of `files` written
    /// over it.
    fn workspace(at: &std::path::Path, files: &[(&str, &str)]) {
        std::fs::create_dir_all(at.join(".cargo")).expect("its folder");
        std::fs::create_dir_all(at.join("crates")).expect("its crates");
        for top in [
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain.toml",
            ".cargo/config.toml",
        ] {
            if !at.join(top).exists() {
                std::fs::write(at.join(top), "").expect("written");
            }
        }
        for (path, text) in files {
            std::fs::write(at.join(path), text).expect("written");
        }
    }

    /// What a build of the workspace in `at` says, taking an empty lock list
    /// as `mode` says, in `sandbox`, before it fetches anything.
    fn refused(at: &std::path::Path, mode: Mode, sandbox: &dyn Sandbox) -> Error {
        let registry = atomos_modulekit::registry::Registry::new(Vec::new(), |_| {
            atomos_modulekit::registry::Derived::new(1, false)
        })
        .expect("no modules");
        let cache = Cache::none();
        let packages = atomos_oci::fetch::Fetcher::default();
        let download = |url: &str, _: u64| -> Result<Vec<u8>, crate::upstream::Unfetched> {
            panic!("nothing is fetched: {url}")
        };
        let lay = |_: &mut atomos_modulekit::build::Build<'_>,
                   _: atomos_modulekit::packages::Variant,
                   _: &[String]|
         -> Result<(), atomos_modulekit::module::Error> {
            panic!("nothing is laid")
        };
        let locking = Locking {
            lock: Lock::default(),
            image: super::LOCKED_AS.to_owned(),
            mode,
        };
        let means = Means {
            registry: &registry,
            cache: &cache,
            sandbox,
            download: &download,
            mirrors: &crate::mirror::Mirrors::network(),
            packages: &packages,
            lay: &lay,
            progress: &crate::progress::Silent,
        };
        assert!(
            format!("{means:?}").starts_with("Means"),
            "said without what it holds"
        );
        let inputs = Inputs {
            workspace: at,
            locking: &locking,
            toolchain: &super::toolchain::RUST,
            crates: super::vendored::CRATES,
            environment: &super::ENVIRONMENT,
            revision: None,
            uncommitted: super::workspace::Uncommitted::Allowed,
        };
        // As the machine's root, refused before the workspace is read,
        // whatever it holds.
        let Err(Error::AsRoot) = super::read(&inputs, &means, true) else {
            panic!("as the machine's root, refused first");
        };
        build(&inputs, &means).expect_err("refused")
    }

    #[test]
    fn a_workspace_that_cannot_be_built_or_a_sandbox_that_cannot_be_made_is_said_first() {
        let directory = tempfile::TempDir::new().expect("a directory");
        let at = directory.path();
        let Error::Workspace { path, .. } = refused(at, Mode::Kept, &Ready(true)) else {
            panic!("no workspace");
        };
        assert_eq!(path, at.join("Cargo.toml"));
        workspace(
            at,
            &[("rust-toolchain.toml", "[toolchain]\nchannel = \"stable\"\n")],
        );
        assert!(matches!(
            refused(at, Mode::Kept, &Ready(true)),
            Error::Named(atomos_toolchain_file::Malformed::Unreleased { .. })
        ));
        workspace(
            at,
            &[
                (
                    "rust-toolchain.toml",
                    "[toolchain]\nchannel = \"1.100.1\"\n",
                ),
                ("Cargo.lock", "version = 1\n"),
            ],
        );
        assert!(matches!(
            refused(at, Mode::Kept, &Ready(true)),
            Error::Locked(super::vendored::Malformed::Version(_))
        ));
        workspace(at, &[("Cargo.lock", "version = 4\n")]);
        workspace(
            at,
            &[(".cargo/config.toml", "[build]\nrustc-wrapper = \"/x\"\n")],
        );
        let configured = refused(at, Mode::Kept, &Ready(true));
        assert!(
            matches!(
                configured,
                Error::Configured(atomos_cargo::configuration::Malformed::Unpassed { line: 1, .. })
            ),
            "{}",
            atomos_error::said(&configured)
        );
        assert!(
            configured
                .to_string()
                .starts_with(".cargo/config.toml: line 1")
        );
        let baseline = atomos_hardware::level::BASELINE.word();
        workspace(
            at,
            &[(
                ".cargo/config.toml",
                &format!(
                    "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \
                     \"target-cpu={baseline}\"]\n[env]\nCFLAGS_x86_64_unknown_linux_gnu = \
                     \"-march={baseline}\"\n"
                ),
            )],
        );
        let Error::Sandboxed { doing, why } = refused(at, Mode::Kept, &Ready(false)) else {
            panic!("a sandbox that cannot be made");
        };
        assert_eq!(
            (doing, why.0.as_str()),
            ("asking the build sandbox", "no subordinate ids")
        );
        let Error::Environment(crate::environment::Error::Archive(error)) =
            refused(at, Mode::Held, &Ready(true))
        else {
            panic!("a lock list held that names no state");
        };
        assert!(
            error.to_string().contains("names no state"),
            "{}",
            atomos_error::said(&error)
        );
    }

    /// A program that needs its loader, `interpreter`, and nothing else: an
    /// ELF header and one program header, `PT_INTERP`, naming it.
    fn needing(interpreter: &str) -> Vec<u8> {
        let mut out = vec![0_u8; 120];
        out[..4].copy_from_slice(b"\x7fELF");
        out[4] = 2;
        out[5] = 1;
        out[6] = 1;
        out[0x10..0x12].copy_from_slice(&2_u16.to_le_bytes());
        out[0x12..0x14].copy_from_slice(&62_u16.to_le_bytes());
        out[0x20..0x28].copy_from_slice(&64_u64.to_le_bytes());
        out[0x34..0x36].copy_from_slice(&64_u16.to_le_bytes());
        out[0x36..0x38].copy_from_slice(&56_u16.to_le_bytes());
        out[0x38..0x3a].copy_from_slice(&1_u16.to_le_bytes());
        out[64..68].copy_from_slice(&3_u32.to_le_bytes());
        out[72..80].copy_from_slice(&120_u64.to_le_bytes());
        let length = interpreter.len() as u64 + 1;
        out[96..104].copy_from_slice(&length.to_le_bytes());
        out[104..112].copy_from_slice(&length.to_le_bytes());
        out.extend_from_slice(interpreter.as_bytes());
        out.push(0);
        out
    }

    #[test]
    fn a_program_s_links_are_where_the_environment_holds_them() {
        let mut environment = Rootfs::new();
        environment
            .write(
                "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
                &atomos_testkit::elf::Builder::new().bytes(),
                0o755,
            )
            .expect("the loader");
        let link = Entry {
            content: Content::Symlink(
                "../usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2".to_owned(),
            ),
            ..Entry::file("", 0o777)
        };
        environment
            .put("/lib64/ld-linux-x86-64.so.2", link)
            .expect("its link");
        for program in super::shipped() {
            environment
                .write(
                    &format!("{OUT}/{program}"),
                    &needing("/lib64/ld-linux-x86-64.so.2"),
                    0o755,
                )
                .expect("written");
        }
        let programs = taken(&environment).expect("every program");
        assert_eq!(
            programs[0].links,
            [
                "/lib64/ld-linux-x86-64.so.2",
                "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
            ]
        );
    }

    /// Verifies: REQ-ENGINE-5. Technique: partition. Oracle: specification.
    #[test]
    fn a_program_s_loader_round_the_environment_s_links_is_refused_naming_them() {
        let mut environment = Rootfs::new();
        environment.link("/lib64", "lib64").expect("linked");
        let shipped = super::shipped();
        for program in &shipped {
            environment
                .write(
                    &format!("{OUT}/{program}"),
                    &needing("/lib64/ld-linux-x86-64.so.2"),
                    0o755,
                )
                .expect("written");
        }
        let Err(Error::Unresolvable { program, why }) = taken(&environment).map(|_| ()) else {
            panic!("taken as it stands");
        };
        assert_eq!(program, shipped[0]);
        let Unresolvable::Loop { path, links } = why else {
            panic!("{why:?}");
        };
        assert_eq!(path, "/lib64/ld-linux-x86-64.so.2");
        assert_eq!(links.len(), 41);
        assert!(
            links
                .iter()
                .all(|(key, target)| key == "lib64" && target == "lib64")
        );
    }

    #[test]
    fn a_hash_is_sixty_four_lower_case_hexadecimal_digits() {
        assert!(sha256_like(&"0a".repeat(32)));
        for not in [
            "",
            "0A".repeat(32).as_str(),
            "0".repeat(63).as_str(),
            "g".repeat(64).as_str(),
        ] {
            assert!(!sha256_like(not), "{not}");
        }
    }

    #[test]
    fn what_is_laid_goes_below_its_place_and_a_clash_names_the_path() {
        let mut environment = Rootfs::new();
        laid(
            &mut environment,
            "/usr/local",
            BTreeMap::from([("bin/cargo".to_owned(), Entry::file("cargo", 0o755))]),
        )
        .expect("laid");
        assert_eq!(
            environment.read("/usr/local/bin/cargo"),
            Some(&b"cargo"[..])
        );
        let Err(Error::Tree { path, .. }) = laid(
            &mut environment,
            "/usr/local/bin",
            BTreeMap::from([("cargo/x".to_owned(), Entry::file("x", 0o644))]),
        ) else {
            panic!("a file below a file");
        };
        assert_eq!(path, "/usr/local/bin/cargo/x");
    }

    #[test]
    fn a_program_the_compile_did_not_make_or_the_loader_cannot_start_is_refused() {
        let mut environment = Rootfs::new();
        let first = super::shipped()[0];
        assert!(matches!(
            taken(&environment),
            Err(Error::Missing(missing)) if missing == first
        ));
        for program in super::shipped() {
            environment
                .write(&format!("{OUT}/{program}"), b"not a program", 0o755)
                .expect("written");
        }
        let Err(Error::Unloadable { program, why }) = taken(&environment) else {
            panic!("not a program");
        };
        assert_eq!(program, "atomos-connection-table");
        assert_eq!(
            why,
            atomos_image::elf::Unmet::Unreadable {
                path: format!("{OUT}/atomos-connection-table"),
                why: atomos_image::elf::Error::NotElf,
            }
        );
    }
}
