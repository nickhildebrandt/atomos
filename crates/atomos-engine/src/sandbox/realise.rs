// SPDX-License-Identifier: Apache-2.0

//! A recipe's plan carried out in the recipe sandbox (roadmap M24.4): the
//! one executor of a plan, [`super::Sandbox::realise`].
//!
//! The sandbox is a recipe's (M24.6, [`super::recipe`]): one id, the
//! build environment as the read-only root, nothing set-ID honoured. What a
//! plan builds from and into is laid at the places its plan names them
//! ([`atomos_recipe::plan`], [`atomos_recipe::key::INPUTS`]):
//!
//! ```text
//!   /                 the build environment, read-only
//!   /releases         the recipe's release and those beside it:
//!                     read-only, each by its file's name; a kernel's
//!                     configuration and module certificate by their
//!                     SHA-256 (`atomos_recipe_runner::handed`)
//!   /crates           the crates a cargo build compiles, unpacked as
//!                     cargo's directory source reads them: read-only
//!   /inputs/<recipe>  each input's artefact, read-only; a `link` input
//!                     noexec, a `run` input executable
//!   /opt/llvm, ...    the compilers, read-only, executable
//!   /source /build /tmp                   writable, empty
//!   /destination /debug /effective        writable, empty: read back
//!   /tools /sysroot   a toolchain pass's, as the pass before left them:
//!                     writable, read back
//!   /proc, /dev, /sys, /etc/passwd, /etc/group, and procfs's files that
//!                     name the kernel: the machine's, as a recipe's
//! ```
//!
//! A tree may be laid *over* another rather than at a place of its own
//! ([`Access::Over`]): its paths beside the build environment's at `/`, or
//! beside those of the tree laid at its place -- the last, where more are,
//! as it is mounted over the others -- written out into the same place, as
//! an image lays its recipes under one `/usr` and as a proof's system is
//! the toolchain's root with the recipes it proves laid over it, so that no
//! copy of the tree beneath is ever made. A path both hold is refused, but
//! where both hold a directory ([`clash`]).
//!
//! Its programs see the machine a recipe's do (roadmap M24.72,
//! [`super::hermetic`]): the kernel's answers of the sandbox's listener,
//! its files bound over procfs's, the one account, the fixed environment
//! over the plan's ([`carried_out`]), and every writable place a directory
//! of one file system in memory held to the realisation's room
//! ([`Realisation::room`]) -- the carried places laid into it as they are
//! mounted, in the order of their names. What the build is handed -- its
//! releases, crates, inputs, compilers and carried places -- is no part of
//! the machine's description ([`Ordered::handed`]): the key names each of
//! them.
//!
//! What runs the steps is `atomos-recipe-runner`, inside, once the root is
//! the programs' own: its programs through the sandbox's one door for a
//! program ([`super::started`]), every other step in its own code. What
//! comes back -- the destination, the debug information, the effective
//! switches, a pass's places -- is read inside, where the namespace's root
//! reads what a program closed to its owner, and handed back through the
//! pipe every sandbox hands its result through.

use std::collections::BTreeMap;
use std::path::Path;

use atomos_modulekit::room::Room;
use atomos_modulekit::rootfs::{Content, Entry, Rootfs};
use atomos_recipe::plan::{BUILD, CRATES, DESTINATION, EFFECTIVE, Plan, SOURCE, Step};
use atomos_recipe_runner::{DEBUG, RELEASES};

use super::tree::Laying;
use super::{Description, Error, MERGED, OrUnavailable as _, RESULT, hermetic, recipe, tree};

/// Where in the sandbox's directory a plan's build is laid.
pub(super) const PLACE: &str = "realise";

/// The build environment on disk, in [`PLACE`].
const ROOT: &str = "root";

/// Where the places read back are laid on disk, in [`PLACE`]: each place a
/// directory of its own, named by its one component, a carried one holding
/// what it carries -- laid into the places' file system in memory as it is
/// mounted, and read back from there, by the same name below it.
const KEPT: &str = "kept";

/// Where the trees laid read-only lie on disk, in [`PLACE`], by their
/// order.
const LAID: &str = "laid";

/// The writable places nothing is read back from, each with its mode, and
/// the places read back that every plan has.
const SCRATCH: [(&str, u32); 3] = [(SOURCE, 0o755), (BUILD, 0o755), ("/tmp", 0o1777)];
const READ_BACK: [&str; 3] = [DESTINATION, DEBUG, EFFECTIVE];

/// Whether `path` is one of the writable places nothing is read back from.
fn scratch(path: &str) -> bool {
    SCRATCH.iter().any(|(place, _)| *place == path)
}

/// A release laid under [`RELEASES`] by its file's name.
#[derive(Debug, Clone, Copy)]
pub struct Release<'a> {
    /// Its file's name: one name, no slash.
    pub file: &'a str,
    /// Its bytes, held to their pin before.
    pub bytes: &'a [u8],
}

/// A crate a cargo build compiles, as its release's `Cargo.lock` pins it:
/// unpacked by the sandbox as cargo's directory source reads it, by the one
/// unpacking of a crate ([`atomos_ecosystem::cargo::unpacked`]), and laid
/// read-only at [`CRATES`] before the first step -- so that no step, a
/// build script among them, changes a crate between its laying and its
/// compiling (measurement 0399).
#[derive(Debug, Clone)]
pub struct Crate<'a> {
    /// Its name.
    pub name: &'a str,
    /// Its version.
    pub version: &'a str,
    /// The SHA-256 its release's `Cargo.lock` records of its `.crate`, in
    /// hexadecimal.
    pub sha256: String,
    /// Its `.crate`, held to that SHA-256 before: the very bytes unpacked.
    pub bytes: &'a [u8],
}

/// How a tree laid for a build is laid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Read-only, nothing in it run: a `link` input.
    Linked,
    /// Read-only, its programs run: a `run` input, a compiler.
    Run,
    /// Writable, read back: a toolchain pass's place, as the pass before
    /// it left it.
    Carried,
    /// Laid over what is at its place already -- the build environment at
    /// `/`, or the tree laid read-only at its place, the last where more
    /// are -- and as that is laid: a proof's libraries over the system they
    /// ship in.
    Over,
}

/// A tree laid at a place of a build's root.
#[derive(Debug, Clone, Copy)]
pub struct Laid<'a> {
    /// Where: `/inputs/zlib-rs`, `/opt/llvm`, `/tools`.
    pub path: &'a str,
    /// What.
    pub tree: &'a Rootfs,
    /// How.
    pub access: Access,
}

/// What a plan is carried out with ([`super::Sandbox::realise`]).
#[derive(Debug, Clone, Copy)]
pub struct Realisation<'a> {
    /// The recipe's name, as the build says it.
    pub recipe: &'a str,
    /// The build environment: the root its programs run in.
    pub root: &'a Rootfs,
    /// The plan: its variables and its steps.
    pub plan: &'a Plan,
    /// The recipe's own release's file, unpacked into [`SOURCE`]; none for
    /// a plan that builds no release of its own.
    pub release: Option<&'a str>,
    /// Every release laid under [`RELEASES`]: a kernel's configuration and
    /// module certificate among them, each named by its SHA-256.
    pub releases: &'a [Release<'a>],
    /// The SHA-256 of the certificate a kernel's modules are trusted by, a
    /// file of `releases`; none for a build that is no kernel's.
    pub certificate: Option<atomos_recipe::value::Sha256>,
    /// The crates a cargo build compiles.
    pub crates: &'a [Crate<'a>],
    /// The trees laid: the inputs, the compilers, a pass's carried places.
    pub laid: &'a [Laid<'a>],
    /// How many programs the build may run at once.
    pub jobs: u32,
    /// The room of the step it is built for (Q-308): what the one file
    /// system in memory its writable places share holds besides the
    /// carried places laid into it -- a bound, never a reservation.
    pub room: Room,
    /// The order its handed trees and carried places are laid in: in the
    /// order of their names, but by the variations harness
    /// ([`super::Sandbox::repeated`]).
    pub laying: Laying,
}

/// What a plan built.
#[derive(Debug)]
pub struct Realised {
    /// What [`DESTINATION`] holds.
    pub destination: Rootfs,
    /// What [`DEBUG`] holds: the debug information, never shipped.
    pub debug: Rootfs,
    /// The effective switches, as the plan's hold step kept them; none for a
    /// plan whose build has no record.
    pub effective: Option<Vec<u8>>,
    /// Each carried place, by its path, as the plan left it.
    pub carried: BTreeMap<String, Rootfs>,
}

/// What the programs' process is handed besides its shape: the plan's
/// order, as `atomos-recipe-runner` carries it out.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct Ordered {
    /// The recipe's own release's file.
    pub(super) release: Option<String>,
    /// The SHA-256 of a kernel's module certificate.
    pub(super) certificate: Option<atomos_recipe::value::Sha256>,
    /// The plan's variables, in order.
    pub(super) variables: Vec<(String, String)>,
    /// The plan's build steps.
    pub(super) steps: Vec<Step>,
    /// How many programs at once.
    pub(super) jobs: u32,
    /// The trees laid read-only, as the first process mounts them.
    pub(super) placed: Vec<Placed>,
    /// The carried places but those every plan reads back.
    pub(super) carried: Vec<String>,
    /// The order the carried places are laid in, in the places' file
    /// system in memory.
    pub(super) laying: Laying,
}

impl Ordered {
    /// The order of `realisation`.
    pub(super) fn of(realisation: &Realisation<'_>) -> Self {
        Self {
            release: realisation.release.map(str::to_owned),
            certificate: realisation.certificate,
            variables: realisation.plan.environment.clone(),
            steps: realisation.plan.steps.clone(),
            jobs: realisation.jobs,
            placed: Placed::all(realisation.laid),
            carried: (realisation.laid.iter())
                .filter(|each| each.access == Access::Carried && !READ_BACK.contains(&each.path))
                .map(|each| each.path.to_owned())
                .collect(),
            laying: realisation.laying,
        }
    }

    /// The places of the root that hold what the build is handed -- its
    /// releases, its crates, each tree laid read-only and each carried
    /// place but those every plan reads back --, which its key names one by
    /// one and the description of the machine leaves out
    /// ([`super::description::mounts`]).
    pub(super) fn handed(&self) -> Vec<String> {
        [RELEASES, CRATES]
            .into_iter()
            .map(str::to_owned)
            .chain(self.placed.iter().map(|each| each.path.clone()))
            .chain(self.carried.iter().cloned())
            .collect()
    }

    /// Carry it out in the programs' own root, every program started
    /// through `start`.
    pub(super) fn carry_out(
        &self,
        start: &mut atomos_recipe_runner::Start<'_>,
    ) -> Result<(), atomos_recipe_runner::Failed> {
        atomos_recipe_runner::carry_out(
            Path::new("/"),
            &atomos_recipe_runner::Order {
                release: self.release.as_deref(),
                certificate: self.certificate,
                variables: &self.variables,
                steps: &self.steps,
                jobs: self.jobs,
            },
            start,
        )
    }
}

/// The first path `over` holds that `under` holds too, but where both
/// hold a directory: what laying `over` over `under` refuses.
#[must_use]
pub fn clash<'a>(over: &'a Rootfs, under: &Rootfs) -> Option<&'a str> {
    let directory = |entry: &Entry| matches!(entry.content, Content::Directory);
    (over.entries().iter())
        .find(|(path, entry)| {
            (under.entries().get(*path)).is_some_and(|held| !(directory(held) && directory(entry)))
        })
        .map(|(path, _)| path.as_str())
}

/// Lay `first` at `on_disk`, and each tree of `laid` that is laid over
/// the one at `path` with it, each in `laying`'s order -- each refused where it holds a path that
/// one or a tree laid over it before holds ([`clash`]) -- every mode
/// given once all are written, so that a directory one keeps read-only
/// refuses nothing another lays in it, and the first tree's last: a
/// directory it holds keeps its mode, as one already there does.
fn laid_with_those_over(
    on_disk: &Path,
    path: &str,
    first: &Rootfs,
    laid: &[Laid<'_>],
    laying: Laying,
) -> Result<(), std::io::Error> {
    let mut manifests = vec![tree::made_in_order(first, on_disk, laying)?];
    let mut under = vec![first];
    for each in (laid.iter()).filter(|each| each.access == Access::Over && each.path == path) {
        if let Some(twice) = under.iter().find_map(|tree| clash(each.tree, tree)) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("/{twice} is laid twice at {path}: a tree laid over another holds it too"),
            ));
        }
        manifests.push(tree::made_in_order(each.tree, on_disk, laying)?);
        under.push(each.tree);
    }
    manifests
        .iter()
        .rev()
        .try_for_each(|manifest| tree::give_modes(on_disk, manifest))
}

/// The one component of a carried place's path: `/tools` is `tools`.
fn component(path: &str) -> Option<&str> {
    let name = path.strip_prefix('/')?;
    (!name.is_empty() && !name.contains('/') && name != "." && name != "..").then_some(name)
}

/// Every place read back, by its path, each once: the three every plan
/// has, and each other carried place.
fn read_back<'a>(laid: &'a [Laid<'a>]) -> impl Iterator<Item = &'a str> {
    READ_BACK.into_iter().chain(
        laid.iter()
            .filter(|each| each.access == Access::Carried && !READ_BACK.contains(&each.path))
            .map(|each| each.path),
    )
}

/// Lay `realisation` down in `place`, as the builder: the environment as
/// the root, every mode as it says, and the trees laid over it; the
/// releases; each tree laid, and those laid over it, in the realisation's
/// order; each place to mount on made in the root, and the files the
/// machine's are bound over; each place read back a directory, a carried
/// one holding what it carries; and the room the places' file system is
/// held to: the realisation's, and what the carried places take of it
/// besides.
///
/// # Errors
///
/// What could not be written, naming it; a carried place of more than one
/// component, or one of the places every plan has, which a build cannot
/// be handed; a tree laid over another that holds a path the other holds,
/// or laid over nothing.
pub(super) fn laid(place: &Path, realisation: &Realisation<'_>) -> Result<(), std::io::Error> {
    // Every tree in the realisation's one order, each directory's entries
    // in it: a plan that lists a directory of its root or of an input reads
    // them as every build of it does (`tree::laid_in_order`).
    let root = place.join(ROOT);
    laid_with_those_over(
        &root,
        "/",
        realisation.root,
        realisation.laid,
        realisation.laying,
    )?;
    // The tree a tree laid over a place goes with: the last laid there
    // read-only, the one mounted over any other there, so seen.
    let shown_at = |path: &str| {
        (realisation.laid.iter()).rposition(|each| each.path == path && each.access != Access::Over)
    };
    if let Some(alone) = (realisation.laid.iter()).find(|each| {
        each.access == Access::Over
            && each.path != "/"
            && shown_at(each.path)
                .is_none_or(|shown| realisation.laid[shown].access == Access::Carried)
    }) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "{} is laid over nothing: no tree read-only is laid there first",
                alone.path
            ),
        ));
    }
    let releases = place.join(RELEASES.trim_start_matches('/'));
    std::fs::create_dir(&releases)?;
    let mut named = std::collections::BTreeSet::new();
    for release in realisation.releases {
        let name = recipe::one_name(release.file)?;
        // Two releases of one name -- a release beside the recipe's own
        // named as it is -- are refused rather than one unpacked as the
        // other; and each is made anew, never over another.
        if !named.insert(name) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("two releases of the build are named {name}"),
            ));
        }
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(releases.join(name))?;
        std::io::Write::write_all(&mut file, release.bytes)?;
    }
    recipe::mount_point(&root, RELEASES.trim_start_matches('/'))?;
    let crates = place.join(CRATES.trim_start_matches('/'));
    tree::laid_in_order(&unpacked(realisation.crates)?, &crates, realisation.laying)?;
    recipe::mount_point(&root, CRATES.trim_start_matches('/'))?;
    for (directory, _) in SCRATCH {
        recipe::mount_point(&root, directory.trim_start_matches('/'))?;
    }
    let kept = place.join(KEPT);
    std::fs::create_dir(&kept)?;
    for path in read_back(realisation.laid) {
        let name =
            component(path).filter(|name| !scratch(path) && path != RELEASES && !name.is_empty());
        let Some(name) = name else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{path} cannot be carried: a carried place is one directory of the root"),
            ));
        };
        let on_disk = kept.join(name);
        let carried = (realisation.laid.iter())
            .find(|each| each.access == Access::Carried && each.path == path);
        match carried {
            Some(carried) => tree::laid_in_order(carried.tree, &on_disk, realisation.laying)?,
            None => std::fs::create_dir(&on_disk)?,
        }
        recipe::mount_point(&root, name)?;
    }
    let read_only = place.join(LAID);
    std::fs::create_dir(&read_only)?;
    for (index, each) in realisation.laid.iter().enumerate() {
        if matches!(each.access, Access::Carried | Access::Over) {
            continue;
        }
        // The trees laid over a place go with the tree shown there.
        let over = if shown_at(each.path) == Some(index) {
            realisation.laid
        } else {
            &[]
        };
        laid_with_those_over(
            &read_only.join(index.to_string()),
            each.path,
            each.tree,
            over,
            realisation.laying,
        )?;
        recipe::mount_point(&root, each.path.trim_start_matches('/'))?;
    }
    for inside in recipe::MOUNTED {
        recipe::mount_point(&root, inside)?;
    }
    the_machine_s_places(place, &root, realisation)?;
    std::fs::create_dir(place.join(MERGED))
}

/// What of `place` the machine a build sees takes, as [`laid`] makes it:
/// in `root` the files the machine's are bound over; the machine's own
/// directory; where the places' file system in memory is mounted; and the
/// room it is held to, [`held_to`].
///
/// # Errors
///
/// What could not be written.
fn the_machine_s_places(
    place: &Path,
    root: &Path,
    realisation: &Realisation<'_>,
) -> Result<(), std::io::Error> {
    for inside in hermetic::BOUND_OVER {
        recipe::file_to_mount_on(root, inside)?;
    }
    std::fs::create_dir(place.join(hermetic::MACHINE))?;
    std::fs::create_dir(place.join(recipe::WRITTEN))?;
    std::fs::write(
        place.join(recipe::ROOM),
        super::room::written(held_to(realisation)),
    )
}

/// The crates of a build, `crates`, unpacked as cargo's directory source
/// reads them: one tree of every crate's folder.
///
/// # Errors
///
/// A crate that is not the one pinned or does not unpack, said with its
/// name and why.
fn unpacked(crates: &[Crate<'_>]) -> Result<Rootfs, std::io::Error> {
    let mut entries = BTreeMap::new();
    for each in crates {
        let refused = |why: String| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("the crate {} {}: {why}", each.name, each.version),
            )
        };
        let members =
            atomos_ecosystem::cargo::unpacked(each.name, each.version, &each.sha256, each.bytes)
                .map_err(|why| refused(atomos_error::said(&why)))?;
        entries.extend(crate::ecosystem::entries(members));
    }
    // Each crate below a folder of its own name and version, none of them
    // twice: one tree, which no unpacked crate fails to be.
    crates_tree(entries).map_err(std::io::Error::other)
}

/// Unpacked crates' `entries` -- each below the folder of its name and
/// version -- as one tree, as cargo's directory source reads them: the
/// sandbox's, and the one the engine lays a recipe's crates from.
///
/// # Errors
///
/// An entry that describes no tree, as [`Rootfs::undergo`] refuses it.
#[expect(
    clippy::disallowed_methods,
    reason = "the crates a build reads -- unpacked as cargo's directory source reads them, never an image's tree -- go into their own tree as cargo has them, systemd's directories open to them (ci/owners.tsv)"
)]
pub(crate) fn crates_tree(
    entries: impl IntoIterator<Item = (String, Entry)>,
) -> Result<Rootfs, atomos_modulekit::rootfs::Error> {
    let mut tree = Rootfs::new();
    tree.undergo(&[], entries.into_iter().collect())?;
    Ok(tree)
}

/// The room a realisation's places are held to: its own, grown by what
/// its carried places take of the file system in memory they are laid
/// into, as a recipe's room grows by its sources -- what the machine must
/// have free before anything is laid (REQ-BUILD-723), what the places' file
/// system is mounted with, and what a failed run is said against.
fn held_to(realisation: &Realisation<'_>) -> Room {
    let carried = (realisation.laid.iter())
        .filter(|each| each.access == Access::Carried)
        .flat_map(|each| sizes(each.tree));
    super::room::with_sources(realisation.room, carried)
}

/// What each entry of `tree` takes of a file system in memory, as
/// [`super::room::with_sources`] counts a source: a file its bytes, every
/// other entry none, and each one file.
fn sizes(tree: &Rootfs) -> impl Iterator<Item = u64> + '_ {
    tree.entries().values().map(|entry| match &entry.content {
        Content::File(bytes) => bytes.len() as u64,
        Content::Directory | Content::Symlink(_) | Content::HardLink(_) => 0,
    })
}

/// The first process of a plan's sandbox: the places mounted, the programs'
/// process started, and what the plan made read back and handed back.
pub(super) fn first_process(work: &Path, commands: &[u8], order: &Ordered) -> Result<(), Error> {
    let _previous_mask =
        atomos_syscall::process::umask(atomos_syscall::fs::Mode::from_raw_mode(0o022));
    let place = work.join(PLACE);
    let result = std::fs::File::create(work.join(RESULT)).map_err(io_at(work))?;
    let (merged, own) = mount(&place, order)?;
    let ran = super::run_the_programs(work, commands);
    // What the programs wrote of their room, said back whichever way they
    // ended, as a recipe's is: their PID namespace is gone, so nothing
    // writes to it any more.
    let written = place.join(recipe::WRITTEN);
    let _ = atomos_syscall::fs::statvfs(&written).map(|counted| {
        let held = super::room::Held::of(&counted, own);
        std::fs::write(work.join(super::HELD), held.encode())
    });
    // An instrumented build's record of what the programs' process ran --
    // this plan's steps, the runner's code among them -- copied out whether
    // they succeeded or not, as a recipe's sandbox does.
    #[cfg(coverage)]
    super::coverage::copied_out(
        &merged.join("dev"),
        std::env::var_os(super::PROFILE).as_deref(),
    );
    #[cfg(not(coverage))]
    let _ = merged;
    ran?;
    handed_back(&written.join(KEPT), &result)
}

/// What the plan left in `kept` handed back into `result`: read in this
/// process's own mounts, never through the root the programs had.
fn handed_back(kept: &Path, result: &std::fs::File) -> Result<(), Error> {
    let tree = tree::read_output(kept).map_err(io_at(kept))?;
    super::hand_back(result, &tree, &[]).map_err(io_at(kept))
}

/// What could not be done at `path`, said as the sandbox says it.
pub(super) fn io_at(path: &Path) -> impl Fn(std::io::Error) -> Error + use<> {
    let path = path.display().to_string();
    move |source| Error::Io {
        path: path.clone(),
        source,
    }
}

/// The places read back, by their names in `kept`, as [`laid`] made them.
fn kept_places(kept: &Path) -> Result<Vec<std::ffi::OsString>, Error> {
    std::fs::read_dir(kept)
        .and_then(|entries| {
            entries
                .map(|entry| entry.map(|entry| entry.file_name()))
                .collect::<Result<Vec<_>, _>>()
        })
        .map_err(io_at(kept))
}

/// What came back of a build -- `gone` and `left` as the sandbox's tree
/// reader read them -- as one tree; refused as unreadable, as the
/// sandbox's other read-backs are, where it makes none.
#[expect(
    clippy::disallowed_methods,
    reason = "what a recipe's build left -- a package's tree, which reaches an image only by the package manager -- goes into its tree as that filesystem has it, systemd's directories open to it (ci/owners.tsv)"
)]
fn kept_of(work: &Path, gone: &[String], left: Vec<(String, Entry)>) -> Result<Rootfs, Error> {
    let mut kept = Rootfs::new();
    kept.undergo(gone, left)
        .map_err(|error| super::unreadable_in(work, &error))?;
    Ok(kept)
}

/// A program's end, read from `child`: refused where it cannot be had --
/// a child another wait reaped first.
fn ended(mut child: std::process::Child) -> Result<atomos_recipe_runner::Ended, std::io::Error> {
    let status = child.wait()?;
    Ok(atomos_recipe_runner::Ended {
        success: status.success(),
        status: status.to_string(),
    })
}

/// A tree laid read-only, as the first process mounts it: where in the
/// root, and whether its programs may run.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct Placed {
    /// Where in the root.
    pub(super) path: String,
    /// Where on disk, in [`LAID`], by its order.
    pub(super) index: usize,
    /// Whether its programs may run.
    pub(super) executable: bool,
}

impl Placed {
    /// Every read-only tree of `laid`, as the first process mounts it.
    pub(super) fn all(laid: &[Laid<'_>]) -> Vec<Self> {
        laid.iter()
            .enumerate()
            .filter(|(_, each)| !matches!(each.access, Access::Carried | Access::Over))
            .map(|(index, each)| Self {
                path: each.path.to_owned(),
                index,
                executable: each.access == Access::Run,
            })
            .collect()
    }
}

/// Every place of `place` mounted in its root, as [`laid`] made them: the
/// root, the releases and the crates read-only, the writable places each a directory
/// of one file system in memory held to the room [`laid`] wrote -- the
/// places read back below its [`KEPT`], each carried one laid into it in
/// the order of its names --, the trees laid read-only, and the sandbox's
/// own `/sys` and `/dev`. Answers where the root is, and what the sandbox
/// took of the room in laying it.
fn mount(place: &Path, order: &Ordered) -> Result<(std::path::PathBuf, super::room::Own), Error> {
    use atomos_syscall::mount::MountFlags;
    atomos_syscall::mount::mount_change(
        "/",
        atomos_syscall::mount::MountPropagationFlags::PRIVATE
            | atomos_syscall::mount::MountPropagationFlags::REC,
    )
    .or_unavailable("the sandbox's mounts could not be made its own")?;
    let merged = place.join(MERGED);
    let flags = MountFlags::NOSUID | MountFlags::NODEV;
    recipe::bound(&place.join(ROOT), &merged, flags | MountFlags::RDONLY)?;
    let inside = |path: &str| merged.join(path.trim_start_matches('/'));
    recipe::bound(
        &place.join(RELEASES.trim_start_matches('/')),
        &inside(RELEASES),
        flags | MountFlags::RDONLY | MountFlags::NOEXEC,
    )?;
    // The crates read-only, never scratch: a build script that writes into
    // one is refused by the kernel. Their programs may run, as a crate's
    // own build may run a script it carries.
    recipe::bound(
        &place.join(CRATES.trim_start_matches('/')),
        &inside(CRATES),
        flags | MountFlags::RDONLY,
    )?;
    let written = place.join(recipe::WRITTEN);
    recipe::in_memory(&written, recipe::room(place)?)?;
    for (directory, mode) in SCRATCH {
        let made = written.join(directory.trim_start_matches('/'));
        std::fs::create_dir(&made).map_err(io_at(&made))?;
        std::fs::set_permissions(&made, std::os::unix::fs::PermissionsExt::from_mode(mode))
            .map_err(io_at(&made))?;
        recipe::bound(&made, &inside(directory), flags)?;
    }
    let kept = written.join(KEPT);
    std::fs::create_dir(&kept).map_err(io_at(&kept))?;
    for name in kept_places(&place.join(KEPT))? {
        let on_disk = place.join(KEPT).join(&name);
        let carried = tree::read_output(&on_disk).map_err(io_at(&on_disk))?;
        let made = kept.join(&name);
        tree::laid_in_order(&carried, &made, order.laying).map_err(io_at(&made))?;
        recipe::bound(&made, &merged.join(&name), flags)?;
    }
    for each in &order.placed {
        let mut read_only = flags | MountFlags::RDONLY;
        if !each.executable {
            read_only |= MountFlags::NOEXEC;
        }
        recipe::bound(
            &place.join(LAID).join(each.index.to_string()),
            &inside(&each.path),
            read_only,
        )?;
    }
    // Laid: what the sandbox itself holds of the room, which the programs'
    // own is counted without.
    let own = atomos_syscall::fs::statvfs(&written)
        .map(|counted| super::room::Own::of(&counted))
        .or_unavailable("the places a build writes could not be counted")?;
    super::system::a_sys_of_its_own(&merged.join("sys"))?;
    let dev = merged.join("dev");
    super::dev::a_dev_of_its_own(&dev)?;
    #[cfg(coverage)]
    super::coverage::mounted_in(&dev)?;
    Ok((merged, own))
}

/// What came back, `kept`, as the places it holds: each place's tree by its
/// path, every path below it relative to it.
pub(super) fn places(kept: Rootfs, laid: &[Laid<'_>]) -> Result<Realised, Error> {
    // Every name at the top of `kept` is a place read back: `laid` made no
    // other.
    let mut places = kept.into_places().map_err(|crossing| Error::Unavailable {
        why: format!(
            "/{} is a hard link to /{}, in another place of the build",
            crossing.path, crossing.target
        ),
    })?;
    let mut tree = |path: &str| -> Rootfs {
        component(path)
            .and_then(|name| places.remove(name))
            .unwrap_or_default()
    };
    let destination = tree(DESTINATION);
    let debug = tree(DEBUG);
    let effective = tree(EFFECTIVE);
    let switches = atomos_recipe::plan::SWITCHES
        .strip_prefix(EFFECTIVE)
        .unwrap_or_default()
        .trim_start_matches('/');
    let effective = effective.read(&format!("/{switches}")).map(<[u8]>::to_vec);
    let mut carried = BTreeMap::new();
    // A carried place every plan reads back -- a pass's destination -- is
    // read back as that place, once.
    for each in (laid.iter())
        .filter(|each| each.access == Access::Carried && !READ_BACK.contains(&each.path))
    {
        carried.insert(each.path.to_owned(), tree(each.path));
    }
    Ok(Realised {
        destination,
        debug,
        effective,
        carried,
    })
}

impl super::Sandbox {
    /// Carry a recipe's plan out (roadmap M24.4): `realisation`'s build
    /// environment written out once as the read-only root, its releases,
    /// inputs and compilers laid at the places its plan names, its steps
    /// taken in order by `atomos-recipe-runner` inside -- in a namespace
    /// that maps the builder alone, as [`Self::build`]'s -- and what it made
    /// read back: the destination, the debug information, the effective
    /// switches and the places a toolchain pass carries.
    ///
    /// Its programs see the machine the sandbox describes, never this one
    /// (roadmap M24.72), as a recipe's do ([`Self::build`]), and what they
    /// saw comes back beside what they made: held to what every build of
    /// the sandbox saw ([`Self::described`]) -- a realisation of an empty
    /// plan describes the sandbox before anything is built, the
    /// description a line's keys hold (`crate::line::run`).
    ///
    /// Nothing of it outlasts the build: the sandbox's warden takes it away,
    /// before and after, and when the build is killed.
    ///
    /// # Errors
    ///
    /// [`Error`]: setting the sandbox up, the tree on the way in or out, or
    /// [`Error::Refused`] naming the step of the plan that failed and why;
    /// a run that failed says what its programs held of their room
    /// ([`Error::Held`]); before anything is laid, a build machine below
    /// the floor ([`Error::BelowTheFloor`]) and a room more than it has
    /// free as the build starts ([`Error::Unavailable`]); and a build that
    /// saw another machine than the sandbox's first ([`Error::Unavailable`]).
    pub fn realise(&self, realisation: &Realisation<'_>) -> Result<(Realised, Description), Error> {
        hermetic::kernel_at_the_floor()?;
        let room = held_to(realisation);
        super::room::Free::now()
            .map_err(|unread| super::said(&unread))
            .and_then(|free| free.holds(room).map_err(|crowded| super::said(&crowded)))
            .map_err(|why| Error::Unavailable { why })?;
        self.warded()?;
        let _one = self
            .kept
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let place = self.work.join(PLACE);
        let in_work = io_at(&self.work);
        self.take_away(&place)?;
        let _ = std::fs::remove_file(self.work.join(super::HELD));
        let order = Ordered::of(realisation);
        let read = laid(&place, realisation)
            .map_err(io_at(&place))
            .and_then(|()| {
                self.through_the_pipe(
                    (super::handoff::Shape::Realise, &in_work),
                    Some(&order),
                    &[],
                    (&BTreeMap::new(), Some(room)),
                )
            });
        let removed = self.take_away(&place);
        let (gone, left) = read?;
        removed?;
        let described = self.note_the_description()?;
        Ok((
            places(kept_of(&self.work, &gone, left)?, realisation.laid)?,
            described,
        ))
    }
}

/// A plan's program's `variables` -- the runner's and the plan's own, which
/// its key holds -- with the environment a recipe's build is given over
/// them, and its default where they name none of the same name
/// ([`hermetic::environment`]): one variable of a name, the fixed one's
/// value where both name it, as the start orders them -- by their names'
/// bytes.
fn fixed_over(variables: &[(String, String)]) -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    let named = |name: &str| variables.iter().any(|(own, _)| own == name);
    let mut given: BTreeMap<std::ffi::OsString, std::ffi::OsString> = (variables.iter())
        .map(|(name, value)| (name.into(), value.into()))
        .collect();
    given.extend(hermetic::environment(named));
    given.into_iter().collect()
}

/// Carry a plan's `order` out, its programs started by the sandbox's one
/// door for a program; how it ended written to `status_file`, as
/// [`super::run_in_order`] writes it.
pub(super) fn carried_out(order: &Ordered, status_file: &mut std::fs::File) -> Result<(), Error> {
    let mut start =
        |program: atomos_recipe_runner::Program<'_>| -> Result<atomos_recipe_runner::Ended, std::io::Error> {
            let Some((first, arguments)) = program.command.split_first() else {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "a step names no program",
                ));
            };
            let errors = super::the_programs_log()?;
            let output = match program.output {
                atomos_recipe_runner::Output::Logged => {
                    std::process::Stdio::from(super::the_programs_log()?)
                }
                atomos_recipe_runner::Output::Into(path) => {
                    std::process::Stdio::from(std::fs::File::create(path)?)
                }
            };
            let child = super::started(super::Start {
                program: Path::new(first),
                name: first.into(),
                arguments: arguments.iter().map(Into::into).collect(),
                environment: super::Environment::Only(fixed_over(program.variables)),
                directory: super::Directory::At(Path::new(program.directory)),
                group: super::Group::TheStarters,
                streams: super::Streams {
                    input: std::process::Stdio::null(),
                    output,
                    errors: errors.into(),
                },
            })?;
            ended(child)
        };
    match order.carry_out(&mut start) {
        Ok(()) => {
            let _ = std::io::Write::write_all(status_file, super::RAN.as_bytes());
            Ok(())
        }
        Err(failed) => {
            let why = atomos_error::said(&failed);
            let _ = std::io::Write::write_all(status_file, why.as_bytes());
            Err(Error::Refused {
                program: "the plan".to_owned(),
                status: why,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::rootfs::{Content, Entry, Rootfs};
    use atomos_recipe::outputs::Outputs;
    use atomos_recipe::plan::Plan;

    use super::{
        Access, LAID, Laid, Placed, ROOT, Realisation, Release, clash, ended, handed_back, held_to,
        kept_of, kept_places, laid, places,
    };

    /// A plan of nothing.
    fn plan_of_nothing() -> Plan {
        Plan {
            environment: Vec::new(),
            steps: Vec::new(),
            outputs: Outputs::default(),
            effective: None,
        }
    }

    /// A realisation of `plan` on `root` with `releases` and `laid`.
    fn realisation_of<'a>(
        root: &'a Rootfs,
        plan: &'a Plan,
        releases: &'a [Release<'a>],
        laid: &'a [Laid<'a>],
    ) -> Realisation<'a> {
        Realisation {
            recipe: "zstd",
            root,
            plan,
            release: None,
            releases,
            certificate: None,
            crates: &[],
            laid,
            jobs: 1,
            room: atomos_modulekit::room::Room::mebibytes(1, 64),
            laying: super::Laying::InOrder,
        }
    }

    /// Verifies: REQ-BUILD-723. Technique: boundary -- a carried place
    /// eight times the realisation's own room, and a read-only tree of the
    /// same size beside it. Oracle: `held_to`'s documentation: the machine
    /// is asked for the room the places are mounted with, the carried
    /// places in it, and a read-only tree, which lies on disk, is no part of
    /// it.
    #[test]
    fn the_room_asked_of_the_machine_holds_what_is_carried() {
        let root = Rootfs::new();
        let plan = plan_of_nothing();
        let mut tools = Rootfs::new();
        tools
            .write("/bin/cc", &vec![1u8; 8 * 1024 * 1024], 0o755)
            .unwrap();
        let carried = [Laid {
            path: "/tools",
            tree: &tools,
            access: Access::Carried,
        }];
        let read_only = [Laid {
            path: "/inputs/zlib",
            tree: &tools,
            access: Access::Linked,
        }];
        let own = realisation_of(&root, &plan, &[], &[]);
        let with_tools = realisation_of(&root, &plan, &[], &carried);
        let with_input = realisation_of(&root, &plan, &[], &read_only);
        assert_eq!(
            held_to(&own),
            super::super::room::with_sources(own.room, std::iter::empty())
        );
        assert_eq!(held_to(&with_input), held_to(&own));
        assert!(
            held_to(&with_tools).bytes() >= own.room.bytes() + 8 * 1024 * 1024,
            "{:?} holds the 8 MiB carried beside {:?}",
            held_to(&with_tools),
            own.room
        );
    }

    #[test]
    fn a_hard_link_is_read_back_within_its_place_and_refused_across_places() {
        // What the build left: a program and a second name of it.
        let kept = |also: Option<&str>| {
            let mut kept = Rootfs::new();
            kept.write("/destination/usr/bin/zstd", b"elf", 0o755)
                .unwrap();
            let mut link = Entry::file(Vec::new(), 0o755);
            link.content = Content::HardLink("destination/usr/bin/zstd".to_owned());
            kept.put("/destination/usr/bin/unzstd", link.clone())
                .unwrap();
            if let Some(also) = also {
                kept.put(also, link).unwrap();
            }
            kept
        };
        let realised = places(kept(None), &[]).unwrap();
        let linked: Vec<&Content> = (realised.destination.entries().values())
            .map(|entry| &entry.content)
            .filter(|content| matches!(content, Content::HardLink(_)))
            .collect();
        assert_eq!(
            linked,
            [&Content::HardLink("usr/bin/zstd".to_owned())],
            "the link names its file below the place, as the place's own tree does"
        );

        let refused = places(kept(Some("/debug/usr/bin/zstd.debug")), &[]).unwrap_err();
        assert_eq!(
            atomos_error::said(&refused),
            "the sandbox could not be set up: /debug/usr/bin/zstd.debug is a hard link to \
             /destination/usr/bin/zstd, in another place of the build"
        );
    }

    #[test]
    fn two_releases_of_one_name_and_a_deep_carried_place_are_refused() {
        let root = Rootfs::new();
        let plan = plan_of_nothing();
        let releases = [
            Release {
                file: "zstd-1.5.7.tar.gz",
                bytes: b"one",
            },
            Release {
                file: "zstd-1.5.7.tar.gz",
                bytes: b"another",
            },
        ];
        let work = tempfile::tempdir().unwrap();
        let refused = laid(
            &work.path().join("twice"),
            &realisation_of(&root, &plan, &releases, &[]),
        )
        .unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(
            refused.to_string(),
            "two releases of the build are named zstd-1.5.7.tar.gz"
        );

        let tools = Rootfs::new();
        let deep = [Laid {
            path: "/tools/bin",
            tree: &tools,
            access: Access::Carried,
        }];
        let refused = laid(
            &work.path().join("deep"),
            &realisation_of(&root, &plan, &releases[..1], &deep),
        )
        .unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(
            refused.to_string(),
            "/tools/bin cannot be carried: a carried place is one directory of the root"
        );
    }

    /// A tree of `files`, each a file of mode 0644.
    fn tree_of(files: &[(&str, &[u8])]) -> Rootfs {
        let mut tree = Rootfs::new();
        for (path, bytes) in files {
            tree.write(path, bytes, 0o644).unwrap();
        }
        tree
    }

    /// Verifies: REQ-BUILD-745. Technique: partition. Oracle: specification.
    ///
    /// A tree laid over another is written where that one lies -- over the
    /// build environment at `/`, over the tree laid at its place --
    /// and is never a place of its own: nothing of it is mounted apart, and
    /// a directory the tree beneath keeps read-only still takes what is
    /// laid in it, its mode given once all are written.
    #[test]
    fn a_tree_laid_over_another_is_written_where_that_one_lies() {
        let mut root = tree_of(&[("/usr/lib/libc.so.6", b"the root's")]);
        root.directory("/usr/share", 0o555, atomos_modulekit::rootfs::Owner::ROOT)
            .unwrap();
        let gmp = tree_of(&[
            ("/usr/lib/libgmp.so.10", b"gmp"),
            ("/usr/share/gmp", b"gmp's"),
        ]);
        let mpfr = tree_of(&[("/usr/lib/libmpfr.so.6", b"mpfr")]);
        let programs = tree_of(&[("/check", b"a program")]);
        let plan = plan_of_nothing();
        let laid_trees = [
            Laid {
                path: "/",
                tree: &gmp,
                access: Access::Over,
            },
            Laid {
                path: "/system",
                tree: &root,
                access: Access::Linked,
            },
            Laid {
                path: "/system",
                tree: &gmp,
                access: Access::Over,
            },
            Laid {
                path: "/system",
                tree: &mpfr,
                access: Access::Over,
            },
            Laid {
                path: "/programs",
                tree: &programs,
                access: Access::Run,
            },
        ];
        let work = tempfile::tempdir().unwrap();
        let place = work.path().join("over");
        laid(&place, &realisation_of(&root, &plan, &[], &laid_trees)).unwrap();
        let read = |path: std::path::PathBuf| {
            std::fs::read(&path).unwrap_or_else(|error| {
                panic!("{}: {}", path.display(), atomos_error::said(&error))
            })
        };
        let in_root = place.join(ROOT);
        assert_eq!(read(in_root.join("usr/lib/libc.so.6")), b"the root's");
        assert_eq!(read(in_root.join("usr/lib/libgmp.so.10")), b"gmp");
        assert_eq!(read(in_root.join("usr/share/gmp")), b"gmp's");
        let system = place.join(LAID).join("1");
        for (path, bytes) in [
            ("usr/lib/libc.so.6", &b"the root's"[..]),
            ("usr/lib/libgmp.so.10", b"gmp"),
            ("usr/lib/libmpfr.so.6", b"mpfr"),
        ] {
            assert_eq!(read(system.join(path)), bytes, "{path}");
        }
        assert!(
            !in_root.join("usr/lib/libmpfr.so.6").exists(),
            "what is laid over /system is not laid over /"
        );
        let mut on_disk: Vec<String> = std::fs::read_dir(place.join(LAID))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        on_disk.sort();
        assert_eq!(
            on_disk,
            ["1", "4"],
            "a tree laid over is no place of its own"
        );
        let mounted: Vec<(String, usize)> = (Placed::all(&laid_trees).into_iter())
            .map(|placed| (placed.path, placed.index))
            .collect();
        assert_eq!(
            mounted,
            [("/system".to_owned(), 1), ("/programs".to_owned(), 4)]
        );
        for share in [in_root.join("usr/share"), system.join("usr/share")] {
            let mode = std::os::unix::fs::PermissionsExt::mode(
                &std::fs::metadata(&share).unwrap().permissions(),
            );
            assert_eq!(mode & 0o7777, 0o555, "{}", share.display());
            std::fs::set_permissions(&share, std::os::unix::fs::PermissionsExt::from_mode(0o755))
                .unwrap();
        }
    }

    /// Verifies: REQ-BUILD-745. Technique: partition. Oracle: specification.
    ///
    /// Where two trees are laid read-only at one place, the last is mounted
    /// over the first: a tree laid over the place goes with that one, the
    /// one seen, and the first takes nothing of it.
    #[test]
    fn a_tree_laid_over_a_place_goes_with_the_tree_seen_there() {
        let root = Rootfs::new();
        let beneath = tree_of(&[("/bin/cc", b"beneath")]);
        let seen = tree_of(&[("/bin/cc", b"seen")]);
        let over = tree_of(&[("/lib/libc.a", b"over")]);
        let plan = plan_of_nothing();
        let laid_trees = [
            Laid {
                path: "/opt/cc",
                tree: &beneath,
                access: Access::Linked,
            },
            Laid {
                path: "/opt/cc",
                tree: &seen,
                access: Access::Run,
            },
            Laid {
                path: "/opt/cc",
                tree: &over,
                access: Access::Over,
            },
        ];
        let work = tempfile::tempdir().unwrap();
        let place = work.path().join("seen");
        laid(&place, &realisation_of(&root, &plan, &[], &laid_trees)).unwrap();
        let on_disk = place.join(LAID);
        assert_eq!(
            std::fs::read(on_disk.join("1/lib/libc.a")).unwrap(),
            b"over"
        );
        assert_eq!(std::fs::read(on_disk.join("1/bin/cc")).unwrap(), b"seen");
        assert!(
            !on_disk.join("0/lib").exists(),
            "the tree beneath takes nothing"
        );
    }

    /// Verifies: REQ-BUILD-745. Technique: partition. Oracle: specification.
    ///
    /// A path a tree laid over another holds that the other holds too is
    /// refused, naming it -- over the environment, over another tree laid
    /// over, and as [`clash`] says, where both are directories nothing is
    /// refused; and a tree laid over nothing, or over a carried place, is
    /// refused.
    #[test]
    fn a_tree_laid_twice_or_over_nothing_is_refused() {
        let root = tree_of(&[("/usr/lib/libc.so.6", b"the root's")]);
        let again = tree_of(&[("/usr/lib/libc.so.6", b"another")]);
        let beside = tree_of(&[("/usr/lib/libm.so.6", b"m")]);
        assert_eq!(clash(&beside, &root), None, "/usr and /usr/lib both hold");
        assert_eq!(clash(&again, &root), Some("usr/lib/libc.so.6"));
        let mut directory = Rootfs::new();
        directory
            .directory(
                "/usr/lib/libc.so.6",
                0o755,
                atomos_modulekit::rootfs::Owner::ROOT,
            )
            .unwrap();
        assert_eq!(
            clash(&directory, &root),
            Some("usr/lib/libc.so.6"),
            "a directory where a file is"
        );

        let plan = plan_of_nothing();
        let work = tempfile::tempdir().unwrap();
        let over = |path, tree| Laid {
            path,
            tree,
            access: Access::Over,
        };
        let refused = |name: &str, laid_trees: &[Laid<'_>]| {
            laid(
                &work.path().join(name),
                &realisation_of(&root, &plan, &[], laid_trees),
            )
            .unwrap_err()
        };
        let twice = refused("root", &[over("/", &again)]);
        assert_eq!(twice.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(
            twice.to_string(),
            "/usr/lib/libc.so.6 is laid twice at /: a tree laid over another holds it too"
        );
        let twice = refused(
            "system",
            &[
                Laid {
                    path: "/system",
                    tree: &beside,
                    access: Access::Linked,
                },
                over("/system", &root),
                over("/system", &again),
            ],
        );
        assert_eq!(
            twice.to_string(),
            "/usr/lib/libc.so.6 is laid twice at /system: a tree laid over another holds it too"
        );
        for (name, first) in [("nothing", None), ("carried", Some(Access::Carried))] {
            let mut laid_trees: Vec<Laid<'_>> = first
                .map(|access| Laid {
                    path: "/tools",
                    tree: &beside,
                    access,
                })
                .into_iter()
                .collect();
            laid_trees.push(over("/tools", &again));
            let alone = refused(name, &laid_trees);
            assert_eq!(alone.kind(), std::io::ErrorKind::InvalidInput, "{name}");
            assert_eq!(
                alone.to_string(),
                "/tools is laid over nothing: no tree read-only is laid there first",
                "{name}"
            );
        }
    }

    /// What could not be read back or handed back is refused naming the
    /// place it was read from, with what the system said.
    #[test]
    fn what_cannot_be_read_back_is_refused_by_its_place() {
        let work = tempfile::tempdir().unwrap();
        let gone = work.path().join("gone");
        let result = std::fs::File::create(work.path().join("result")).unwrap();
        match handed_back(&gone, &result) {
            Err(crate::sandbox::Error::Io { path, source }) => {
                assert_eq!(path, gone.display().to_string());
                assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
            }
            other => panic!("{other:?}"),
        }
        match kept_places(&gone) {
            Err(crate::sandbox::Error::Io { path, source }) => {
                assert_eq!(path, gone.display().to_string());
                assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
            }
            other => panic!("{other:?}"),
        }

        // A result that cannot be written: opened for reading alone.
        let kept = work.path().join("kept");
        std::fs::create_dir_all(kept.join("destination")).unwrap();
        std::fs::create_dir(kept.join("debug")).unwrap();
        let unwritable = std::fs::File::open(work.path().join("result")).unwrap();
        match handed_back(&kept, &unwritable) {
            Err(crate::sandbox::Error::Io { path, .. }) => {
                assert_eq!(path, kept.display().to_string());
            }
            other => panic!("{other:?}"),
        }
        let mut names = kept_places(&kept).unwrap();
        names.sort();
        assert_eq!(names, ["debug", "destination"]);
        handed_back(&kept, &result).unwrap();
        assert!(
            std::fs::metadata(work.path().join("result")).unwrap().len() > 0,
            "what was read back is handed back"
        );
    }

    /// What came back that makes no tree -- a file below a file -- is
    /// refused as unreadable, as every read-back of the sandbox is: a
    /// failure of the read-back step, naming what was read.
    #[test]
    fn what_came_back_that_makes_no_tree_is_unreadable() {
        let work = std::path::Path::new("/sandbox");
        let left = vec![
            ("destination".to_owned(), Entry::directory(0o755)),
            (
                "destination/a".to_owned(),
                Entry::file(b"a".to_vec(), 0o644),
            ),
            (
                "destination/a/b".to_owned(),
                Entry::file(b"b".to_vec(), 0o644),
            ),
        ];
        match kept_of(work, &[], left) {
            Err(crate::sandbox::Error::SetUp {
                step: crate::sandbox::Step::ReadBack,
                errno: None,
                why,
            }) => {
                assert!(why.starts_with("/sandbox/result: "), "{why}");
                assert!(why.contains("which is not a directory"), "{why}");
            }
            other => panic!("{other:?}"),
        }
        let kept = kept_of(
            work,
            &[],
            vec![("destination".to_owned(), Entry::directory(0o755))],
        )
        .unwrap();
        assert!(kept.entries().contains_key("destination"));
    }

    /// A program's end is read from its own wait: a success as a success,
    /// and a child another wait reaped first as an error -- never taken
    /// for a success.
    #[test]
    fn a_programs_end_is_read_from_its_own_wait() {
        let child = atomos_testkit::run::command("/usr/bin/true")
            .spawn()
            .unwrap();
        let ended_well = ended(child).unwrap();
        assert!(ended_well.success, "{}", ended_well.status);

        let child = atomos_testkit::run::command("/usr/bin/true")
            .spawn()
            .unwrap();
        let pid =
            atomos_syscall_process::process::Pid::from_raw(i32::try_from(child.id()).unwrap())
                .unwrap();
        atomos_syscall_process::process::waitid(
            atomos_syscall_process::process::WaitId::Pid(pid),
            atomos_syscall_process::process::WaitIdOptions::EXITED,
        )
        .unwrap();
        let refused = ended(child).unwrap_err();
        assert_eq!(
            atomos_syscall_process::Errno::from_io_error(&refused),
            Some(atomos_syscall_process::Errno::CHILD),
            "{}",
            atomos_error::said(&refused)
        );
    }
}
