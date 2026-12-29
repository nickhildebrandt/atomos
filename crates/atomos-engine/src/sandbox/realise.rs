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
//!   /                 the build environment, read-only; for a part of the
//!                     line, laid over it its `link` inputs and theirs, each
//!                     at the paths it was built for, nothing of them run
//!                     (`atomos_recipe::key::closure`)
//!   /releases         the recipe's release and those beside it:
//!                     read-only, each by its file's name; a kernel's
//!                     configuration and module certificate by their
//!                     SHA-256 (`atomos_recipe_runner::handed`)
//!   /crates           the crates a cargo build compiles, unpacked as
//!                     cargo's directory source reads them: read-only
//!   /inputs/<recipe>  each `run` input's artefact, read-only, executable
//!   /opt/llvm, ...    the compilers, read-only, executable
//!   /source /build /tmp                   writable, empty
//!   /destination /debug /effective        writable, empty: read back
//!   /tools /sysroot   a toolchain pass's, as the pass before left them:
//!                     writable, read back; for an image's recipe,
//!                     /sysroot is the toolchain's root it is compiled
//!                     against, a linked input: read-only, noexec, and
//!                     laid over it its `link` inputs and theirs
//! ```
//!
//! A tree may be laid *over* another rather than at a place of its own
//! ([`Access::Over`]): its paths beside the build environment's at `/`, or
//! beside those of the tree laid at its place -- the last, where more are,
//! as it is mounted over the others -- written out into the same place, as
//! an image lays its recipes under one `/usr`, as a recipe's inputs are laid
//! over its root and as a proof's system is the toolchain's root with the
//! recipes it proves laid over it, so that no copy of the tree beneath is
//! ever made. A path both hold is refused, but where both hold a directory
//! or the same entry ([`clash`]). A tree laid over another and nothing of it
//! run ([`Access::OverLinked`]) -- a `link` input -- has each of its files
//! a program or the loader could take, a file with an execute bit and an
//! ELF file, mounted on itself `noexec`, as a place laid [`Access::Linked`]
//! is whole: its programs cannot run, nor its libraries be loaded, while
//! the tree beneath runs as before.
//!
//! **Written once, laid for every plan** (buildpath's hand-over 2 item 5).
//! A tree laid read-only -- the build environment, the compilers, an input
//! -- is written out on disk once, in a directory of the sandbox's own that
//! stands from one plan to the next ([`Standing`]), and laid under every
//! later plan for as long as it is as it was then ([`Mark`]): the
//! environment as the lower layer of an overlay whose upper layer is a
//! tmpfs of the plan's own, in which the places to mount on are made
//! before the root is made read-only, and every other tree bound read-only
//! from where it stands -- with the trees laid over it as an overlay of
//! lower layers alone. A tree laid over another is never written into it,
//! but stands beside it as a layer of its own. So a plan of one step on a
//! root of some hundreds of megabytes writes nothing of it, and the second
//! plan sees none of the first's mount points: they were made in its own
//! upper layer, gone with it.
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

use atomos_modulekit::rootfs::{Content, Entry, Mark, Rootfs};
use atomos_recipe::plan::{BUILD, CRATES, DESTINATION, EFFECTIVE, Plan, SOURCE, Step};
use atomos_recipe_runner::{DEBUG, RELEASES};

use super::{Error, LAYER, MERGED, OVERLAY, OrUnavailable as _, RESULT, UPPER, recipe, tree};

/// Where in the sandbox's directory a plan's build is laid.
pub(super) const PLACE: &str = "realise";

/// Where the trees laid read-only stand on disk, in the sandbox's
/// directory, from one plan to the next: each a directory of its own, by
/// its number ([`Standing`]).
const STANDING: &str = "standing";

/// Where what is read back lies on disk, in [`PLACE`]: each place a
/// directory of its own, named by its one component.
const KEPT: &str = "kept";

/// The tmpfs a plan's upper layer is on: it holds the places mounted on and
/// the directories on the way to them, and nothing a program writes, the
/// root being read-only to the programs.
const MOUNT_POINTS: &std::ffi::CStr = c"size=4m,nr_inodes=4096,mode=0755";

/// The writable places nothing is read back from, and the places read back
/// that every plan has.
const SCRATCH: [&str; 3] = [SOURCE, BUILD, "/tmp"];
const READ_BACK: [&str; 3] = [DESTINATION, DEBUG, EFFECTIVE];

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
    /// Read-only, nothing in it run: the toolchain's root an image's
    /// recipe is compiled against.
    Linked,
    /// Read-only, its programs run: a `run` input, a compiler.
    Run,
    /// Writable, read back: a toolchain pass's place, as the pass before
    /// it left it.
    Carried,
    /// Laid over what is at its place already -- the build environment at
    /// `/`, or the tree laid read-only at its place, the last where more
    /// are -- and as that is laid: a proof's libraries over the system they
    /// ship in, an image's recipe's `link` inputs and theirs over the
    /// toolchain's root, laid [`Access::Linked`], where nothing runs.
    Over,
    /// Laid over what is at its place already, as [`Access::Over`], and
    /// nothing of it run: each of its files a program or the loader could
    /// take mounted `noexec` -- a part's `link` inputs and theirs over its
    /// build environment.
    OverLinked,
}

impl Access {
    /// Whether a tree so laid is laid over another, never at a place of
    /// its own.
    #[must_use]
    pub const fn over(self) -> bool {
        matches!(self, Self::Over | Self::OverLinked)
    }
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
    /// The run's job server, bound at [`atomos_recipe_runner::JOBSERVER`]:
    /// every program of the build takes its jobs from it, on the token the
    /// caller holds for the build from its start to its end.
    pub pool: &'a crate::jobs::Pool,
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
    /// The root's lower layers, the topmost first: the build environment,
    /// then each tree laid over it, by their standing directories.
    pub(super) root: Vec<String>,
    /// The trees laid read-only, as the first process mounts them.
    pub(super) placed: Vec<Placed>,
    /// Each file of a tree laid over another that nothing of runs
    /// ([`Access::OverLinked`]), by its path in the root, as the first
    /// process mounts it `noexec`.
    pub(super) unrun: Vec<String>,
}

impl Ordered {
    /// The order of `realisation`, its trees standing where `laying` says.
    pub(super) fn of(realisation: &Realisation<'_>, laying: Laying) -> Self {
        Self {
            release: realisation.release.map(str::to_owned),
            certificate: realisation.certificate,
            variables: realisation.plan.environment.clone(),
            steps: realisation.plan.steps.clone(),
            root: laying.root,
            placed: laying.placed,
            unrun: unrun(realisation),
        }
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
            },
            start,
        )
    }
}

/// The first path `over` holds that `under` holds too, but where both
/// hold a directory or the same entry -- the same content, mode and owner
/// -- which is one: what laying `over` over `under` refuses.
#[must_use]
pub fn clash<'a>(over: &'a Rootfs, under: &Rootfs) -> Option<&'a str> {
    (over.entries().iter())
        .find(|(path, entry)| (under.entries().get(*path)).is_some_and(|held| !one(held, entry)))
        .map(|(path, _)| path.as_str())
}

/// Whether two entries at one path are one: both directories, or the same
/// entry.
#[must_use]
pub fn one(first: &Entry, second: &Entry) -> bool {
    let directory = |entry: &Entry| matches!(entry.content, Content::Directory);
    (directory(first) && directory(second)) || first == second
}

/// Each file of `realisation`'s trees laid over another that nothing of
/// runs ([`Access::OverLinked`]) that a program or the loader could take --
/// one with an execute bit, an ELF file, and another name of either -- by
/// its path in the root, once: none that a tree laid there that runs, or
/// the tree beneath, holds too, which stays as that one is laid.
fn unrun(realisation: &Realisation<'_>) -> Vec<String> {
    let taken = |tree: &Rootfs, entry: &Entry| match &entry.content {
        Content::File(bytes) => entry.mode & 0o111 != 0 || atomos_elf::is_elf(bytes),
        Content::HardLink(first) => tree.entries().get(first).is_some_and(|named| {
            matches!(&named.content, Content::File(bytes)
                if named.mode & 0o111 != 0 || atomos_elf::is_elf(bytes))
        }),
        Content::Directory | Content::Symlink(_) => false,
    };
    // What runs at a place: the tree beneath -- the environment at `/`, or
    // the one shown at a place -- and each laid over it that runs.
    let runs_at = |at: &str, path: &str| {
        (at == "/" && realisation.root.entries().contains_key(path))
            || (realisation.laid.iter()).any(|each| {
                each.path == at
                    && each.access != Access::OverLinked
                    && each.tree.entries().contains_key(path)
            })
    };
    let mut paths = std::collections::BTreeSet::new();
    for each in (realisation.laid.iter()).filter(|each| each.access == Access::OverLinked) {
        for (path, entry) in each.tree.entries() {
            if taken(each.tree, entry) && !runs_at(each.path, path) {
                paths.insert(format!("{}/{path}", each.path.trim_end_matches('/')));
            }
        }
    }
    paths.into_iter().collect()
}

/// The read-only trees a sandbox keeps written out from one plan to the
/// next: each in a directory of its own below [`STANDING`], by number,
/// written once for as long as the tree is as it was then ([`Mark`], unique
/// to a tree in this process and moved by every change of it) -- the build
/// environment, the compilers, an input -- and gone with the sandbox's
/// directory, as everything of it is.
#[derive(Debug, Default)]
pub(super) struct Standing {
    /// Each tree written, as it was then, and the number of its directory.
    written: Vec<(Mark, u64)>,
    /// The number the next directory takes.
    next: u64,
    /// The directories no tree stands in any more -- one changed since it
    /// was written, or one written only in part -- to be taken away.
    stale: Vec<u64>,
}

impl Standing {
    /// The directory `tree` stands in, by its name below `work`: the one it
    /// was written to while it is as it was, or one written now -- every
    /// mode as it says -- where it is not; the directory of the same tree
    /// as it was before is stale from then on.
    fn of(&mut self, work: &Path, tree: &Rootfs) -> Result<String, std::io::Error> {
        let mark = tree.mark();
        if let Some((_, number)) = (self.written.iter()).find(|(written, _)| *written == mark) {
            return Ok(standing(*number));
        }
        if let Some(at) =
            (self.written.iter()).position(|(written, _)| tree.since(*written).is_some())
        {
            let (_, number) = self.written.swap_remove(at);
            self.stale.push(number);
        }
        let number = self.next;
        self.next += 1;
        let on_disk = work.join(standing(number));
        let written = tree::materialise(tree, &on_disk)
            .and_then(|manifest| tree::give_modes(&on_disk, &manifest));
        if let Err(error) = written {
            self.stale.push(number);
            return Err(error);
        }
        self.written.push((mark, number));
        Ok(standing(number))
    }

    /// The directory `tree` stood in, by its name below `work`, as it or an
    /// earlier state of it was written: no longer standing from now on.
    /// None where no state of it stands -- a tree never laid, or one let
    /// go before.
    fn gone(&mut self, tree: &Rootfs) -> Option<String> {
        let at = (self.written.iter()).position(|(written, _)| tree.since(*written).is_some())?;
        let (_, number) = self.written.swap_remove(at);
        Some(standing(number))
    }

    /// The directories to take away, each by its path below the sandbox's
    /// directory: from now on, none of them is stale.
    pub(super) fn taken(&mut self) -> Vec<String> {
        std::mem::take(&mut self.stale)
            .into_iter()
            .map(standing)
            .collect()
    }
}

/// The name of the standing directory `number`, below the sandbox's
/// directory: digits alone, so that no name is read as overlayfs's own
/// punctuation.
fn standing(number: u64) -> String {
    format!("{STANDING}/{number}")
}

/// Where `first` and each tree of `laid` laid over the place `path` with it
/// stand, the topmost layer first: `first`, then those laid over it in
/// their order -- each refused where it holds a path that one or a tree
/// laid over it before holds ([`clash`]). The first of them shows a
/// directory they share as it has it, and each the files only it holds:
/// the layers of an overlay, of which the topmost gives a directory's mode.
fn layers_with_those_over(
    (work, standing): (&Path, &mut Standing),
    path: &str,
    first: &Rootfs,
    laid: &[Laid<'_>],
) -> Result<Vec<String>, std::io::Error> {
    let mut layers = vec![standing.of(work, first)?];
    let mut under = vec![first];
    for each in (laid.iter()).filter(|each| each.access.over() && each.path == path) {
        if let Some(twice) = under.iter().find_map(|tree| clash(each.tree, tree)) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("/{twice} is laid twice at {path}: a tree laid over another holds it too"),
            ));
        }
        layers.push(standing.of(work, each.tree)?);
        under.push(each.tree);
    }
    Ok(layers)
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

/// Where a plan's trees stand, as [`laid`] wrote them: the root's layers
/// and each tree laid read-only.
#[derive(Debug)]
pub(super) struct Laying {
    /// The root's layers, the topmost first: the build environment, then
    /// each tree laid over it.
    pub(super) root: Vec<String>,
    /// Each tree laid read-only at a place, with those laid over it.
    pub(super) placed: Vec<Placed>,
}

/// Lay `realisation` down in `work`'s [`PLACE`], as the builder: each
/// read-only tree where it stands in `standing` -- written out now where it
/// does not yet, every mode as it says, and never into another -- the
/// releases, and the writable places empty, but a carried one, which holds
/// what it carries. The places to mount on are made in the plan's own
/// upper layer once it is mounted ([`mount`]), never in a tree that stands.
///
/// # Errors
///
/// What could not be written, naming it; a carried place of more than one
/// component, or one of the places every plan has, which a build cannot
/// be handed; a tree laid over another that holds a path the other holds,
/// or laid over nothing.
pub(super) fn laid(
    work: &Path,
    standing: &mut Standing,
    realisation: &Realisation<'_>,
) -> Result<Laying, std::io::Error> {
    let place = work.join(PLACE);
    std::fs::create_dir_all(&place)?;
    // The tree a tree laid over a place goes with: the last laid there
    // read-only, the one mounted over any other there, so seen.
    let shown_at = |path: &str| {
        (realisation.laid.iter()).rposition(|each| each.path == path && !each.access.over())
    };
    if let Some(alone) = (realisation.laid.iter()).find(|each| {
        each.access.over()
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
    let root = layers_with_those_over(
        (work, &mut *standing),
        "/",
        realisation.root,
        realisation.laid,
    )?;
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
    let crates = place.join(CRATES.trim_start_matches('/'));
    let manifest = tree::materialise(&unpacked(realisation.crates)?, &crates)?;
    tree::give_modes(&crates, &manifest)?;
    for directory in SCRATCH {
        std::fs::create_dir(place.join(directory.trim_start_matches('/')))?;
    }
    let kept = place.join(KEPT);
    std::fs::create_dir(&kept)?;
    for path in read_back(realisation.laid) {
        let name = component(path)
            .filter(|name| !SCRATCH.contains(&path) && path != RELEASES && !name.is_empty());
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
            Some(carried) => {
                let manifest = tree::materialise(carried.tree, &on_disk)?;
                tree::give_modes(&on_disk, &manifest)?;
            }
            None => std::fs::create_dir(&on_disk)?,
        }
    }
    let mut placed = Vec::new();
    for (index, each) in realisation.laid.iter().enumerate() {
        if each.access == Access::Carried || each.access.over() {
            continue;
        }
        // The trees laid over a place go with the tree shown there.
        let over = if shown_at(each.path) == Some(index) {
            realisation.laid
        } else {
            &[]
        };
        placed.push(Placed {
            path: each.path.to_owned(),
            layers: layers_with_those_over((work, &mut *standing), each.path, each.tree, over)?,
            executable: each.access == Access::Run,
        });
    }
    std::fs::create_dir(place.join(LAYER))?;
    std::fs::create_dir(place.join(MERGED))?;
    // Where the files of the machine a plan's steps see are laid
    // ([`super::hermetic::the_machine_laid`]).
    std::fs::create_dir(place.join(super::recipe::MACHINE))?;
    Ok(Laying { root, placed })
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

/// The first process of a plan's sandbox: the places mounted, the programs'
/// process started, and what the plan made read back and handed back.
pub(super) fn first_process(work: &Path, commands: &[u8], order: &Ordered) -> Result<(), Error> {
    let _previous_mask =
        atomos_syscall::process::umask(atomos_syscall::fs::Mode::from_raw_mode(0o022));
    let place = work.join(PLACE);
    let result = std::fs::File::create(work.join(RESULT)).map_err(io_at(work))?;
    let merged = mount(work, order)?;
    let ran = super::run_the_programs(work, commands);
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
    handed_back(&place.join(KEPT), &result)
}

/// What the plan left in `kept` handed back into `result`: read where it
/// is on disk, never through the root the programs had.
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
/// root, where it stands with the trees laid over it, and whether its
/// programs may run.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct Placed {
    /// Where in the root.
    pub(super) path: String,
    /// Its layers, the topmost first, each a standing directory by its name
    /// below the sandbox's directory: the tree, then each laid over it.
    pub(super) layers: Vec<String>,
    /// Whether its programs may run.
    pub(super) executable: bool,
}

/// Every place of `work`'s [`PLACE`] mounted in its root, as [`laid`] made
/// them, `order` saying where the trees stand: the root an overlay of the
/// standing trees under an upper layer of the plan's own, in which every
/// place to mount on is made -- a part at a time ([`recipe::mount_point`])
/// -- before the root is made read-only. Answers where it is mounted.
fn mount(work: &Path, order: &Ordered) -> Result<std::path::PathBuf, Error> {
    use atomos_syscall::mount::MountFlags;
    atomos_syscall::mount::mount_change(
        "/",
        atomos_syscall::mount::MountPropagationFlags::PRIVATE
            | atomos_syscall::mount::MountPropagationFlags::REC,
    )
    .or_unavailable("the sandbox's mounts could not be made its own")?;
    let place = work.join(PLACE);
    let merged = place.join(MERGED);
    let flags = MountFlags::NOSUID | MountFlags::NODEV;
    // Every layer is named relative to the sandbox's directory, where the
    // standing trees are: no path of the build machine's -- a home
    // directory with a comma or a colon in it -- is read as overlayfs's
    // own punctuation.
    std::env::set_current_dir(work).map_err(io_at(work))?;
    let layer = place.join(LAYER);
    atomos_syscall::mount::mount("tmpfs", &layer, "tmpfs", flags, MOUNT_POINTS)
        .or_unavailable("the plan's upper layer could not be made")?;
    for each in [UPPER, OVERLAY] {
        let path = layer.join(each);
        std::fs::create_dir(&path).map_err(io_at(&path))?;
    }
    overlaid(
        &merged,
        flags,
        &format!(
            "lowerdir={},upperdir={PLACE}/{LAYER}/{UPPER},workdir={PLACE}/{LAYER}/{OVERLAY},\
             volatile",
            order.root.join(":")
        ),
    )?;
    let inside = |path: &str| merged.join(path.trim_start_matches('/'));
    let point = |path: &str| {
        recipe::mount_point(&merged, path.trim_start_matches('/')).map_err(io_at(&inside(path)))
    };
    let kept = kept_places(&place.join(KEPT))?;
    point(RELEASES)?;
    point(CRATES)?;
    for directory in SCRATCH {
        point(directory)?;
    }
    for name in &kept {
        point(&name.to_string_lossy())?;
    }
    for each in &order.placed {
        point(&each.path)?;
    }
    for each in recipe::MOUNTED {
        point(each)?;
    }
    // The file the run's job server is bound over (roadmap M15.122).
    recipe::file_to_mount_on(&merged, recipe::jobserver())
        .map_err(io_at(&inside(recipe::jobserver())))?;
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
    for directory in SCRATCH {
        let on_disk = place.join(directory.trim_start_matches('/'));
        recipe::bound(&on_disk, &inside(directory), flags)?;
    }
    for name in kept {
        recipe::bound(&place.join(KEPT).join(&name), &merged.join(&name), flags)?;
    }
    for each in &order.placed {
        let mut read_only = flags | MountFlags::RDONLY;
        if !each.executable {
            read_only |= MountFlags::NOEXEC;
        }
        match each.layers.as_slice() {
            [alone] => recipe::bound(&work.join(alone), &inside(&each.path), read_only)?,
            // An overlay of lower layers alone is read-only.
            layers => overlaid(
                &inside(&each.path),
                read_only,
                &format!("lowerdir={}", layers.join(":")),
            )?,
        }
    }
    // Last, so that each is mounted on the file it names wherever it lies:
    // in the root, or in a tree laid at a place of its own.
    for path in &order.unrun {
        let file = inside(path);
        recipe::bound(
            &file,
            &file,
            flags | MountFlags::RDONLY | MountFlags::NOEXEC,
        )?;
    }
    super::system::a_sys_of_its_own(&merged.join("sys"))?;
    let dev = merged.join("dev");
    super::dev::a_dev_of_its_own(&dev)?;
    #[cfg(coverage)]
    super::coverage::mounted_in(&dev)?;
    // Every place to mount on is made: the root, read-only from here on,
    // as a tree that stands is to every plan.
    let carried = atomos_syscall::fs::statvfs(&merged)
        .or_unavailable("the plan's root could not be asked how it is mounted")?
        .f_flag;
    atomos_syscall::mount::mount_remount_bind(&merged, flags | MountFlags::RDONLY | carried)
        .or_unavailable("the plan's root could not be made read-only")?;
    Ok(merged)
}

/// An overlay mounted at `at` with `flags` and `layers`, overlayfs's
/// options: in the `user.` namespace of extended attributes, as a user
/// namespace mounts one, and what its upper layer is read back as said in
/// so many words -- no index, no redirects, no metadata-only copies -- as
/// the image's overlay says it ([`super::mounts::lay_the_overlay`]).
fn overlaid(
    at: &Path,
    flags: atomos_syscall::mount::MountFlags,
    layers: &str,
) -> Result<(), Error> {
    let options = std::ffi::CString::new(format!(
        "{layers},userxattr,index=off,redirect_dir=nofollow,metacopy=off"
    ))
    .map_err(|_| Error::Unavailable {
        why: format!("{layers} holds a NUL: no layers of an overlay"),
    })?;
    atomos_syscall::mount::mount("overlay", at, "overlay", flags, options.as_c_str())
        .or_unavailable(format!(
            "the trees could not be laid at {} as an overlay ({layers})",
            at.display()
        ))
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
    /// environment the read-only root, its releases, inputs and compilers
    /// laid at the places its plan names -- each read-only tree written out
    /// once for every plan of this sandbox while it is as it was
    /// (`Standing`) -- its steps taken in order by `atomos-recipe-runner`
    /// inside, in a namespace that maps the builder alone, as
    /// [`Self::build`]'s, and what it made read back: the destination, the
    /// debug information, the effective switches and the places a
    /// toolchain pass carries.
    ///
    /// Nothing of a plan outlasts its build, and nothing of a tree that
    /// stands outlasts the sandbox: the sandbox's warden takes the plan's
    /// place away before and after, and the sandbox's directory once it is
    /// dropped or the build is killed.
    ///
    /// # Errors
    ///
    /// [`Error`]: setting the sandbox up, the tree on the way in or out, or
    /// [`Error::Refused`] naming the step of the plan that failed and why.
    pub fn realise(&self, realisation: &Realisation<'_>) -> Result<Realised, Error> {
        self.realised_and_described(realisation)
            .map(|(realised, _)| realised)
    }

    /// [`Self::realise`], and the description its steps' sandbox wrote:
    /// what its steps saw, its own places' mounts among it.
    pub(super) fn realised_and_described(
        &self,
        realisation: &Realisation<'_>,
    ) -> Result<(Realised, super::Description), Error> {
        self.warded()?;
        let _one = self
            .kept
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut standing = self
            .standing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let place = self.work.join(PLACE);
        let in_work = io_at(&self.work);
        self.take_away(&place)?;
        let laying = laid(&self.work, &mut standing, realisation).map_err(io_at(&place));
        for stale in standing.taken() {
            self.take_away(&self.work.join(stale))?;
        }
        let read = laying.and_then(|laying| {
            self.through_the_pipe(
                (super::handoff::Shape::Realise, &in_work),
                super::handoff::Beside {
                    order: Some(&Ordered::of(realisation, laying)),
                    jobserver: Some(realisation.pool.path()),
                },
                (&[], &[]),
                // A recipe's sandbox: no room held by the build; the upper
                // layer holds the places mounted on, bound by its tmpfs.
                (&BTreeMap::new(), None),
            )
        });
        let removed = self.take_away(&place);
        let (gone, left) = read?;
        removed?;
        let described =
            super::description::written_at(&self.work.join(super::hermetic::DESCRIPTION))?;
        let realised = places(kept_of(&self.work, &gone, left)?, realisation.laid)?;
        Ok((realised, described))
    }

    /// Let `tree` go: the directory it stands in for the plans that lay it
    /// taken away now, once the last plan that reads it is realised
    /// (buildpath's hand-over 2 item 5, the coordinator's ruling of
    /// 2026-12-30 23:13 on its review, 5 (a)) -- so that what stands is
    /// what the plans still to come read, never the sum of every output a
    /// line made. A plan that lays it after is given it written anew;
    /// nothing is done for a tree that does not stand.
    ///
    /// # Errors
    ///
    /// [`Error`] where the sandbox's warden cannot take the directory away:
    /// it is left to the sandbox's own end.
    pub fn let_go(&self, tree: &Rootfs) -> Result<(), Error> {
        let mut standing = self
            .standing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match standing.gone(tree) {
            Some(directory) => self.take_away(&self.work.join(directory)),
            None => Ok(()),
        }
    }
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
                // The plan's variables, the run's job server over them.
                environment: super::Environment::Only(
                    (program.variables.iter())
                        .map(|(name, value)| (name.into(), value.into()))
                        .chain([super::hermetic::the_job_server()])
                        .collect(),
                ),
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
        Access, Laid, Laying, Placed, Realisation, Release, STANDING, Standing, clash, ended,
        handed_back, kept_of, kept_places, laid, overlaid, places, unrun,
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

    /// A realisation of `plan` on `root` with `releases` and `laid`, its
    /// jobs from `pool`.
    fn realisation_of<'a>(
        root: &'a Rootfs,
        plan: &'a Plan,
        (releases, laid): (&'a [Release<'a>], &'a [Laid<'a>]),
        pool: &'a crate::jobs::Pool,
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
            pool,
        }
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
        let pool = crate::jobs::Pool::own(work.path(), 1).unwrap();
        let refused = laid(
            &work.path().join("twice"),
            &mut Standing::default(),
            &realisation_of(&root, &plan, (&releases, &[]), &pool),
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
            &mut Standing::default(),
            &realisation_of(&root, &plan, (&releases[..1], &deep), &pool),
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

    /// The names of the standing directories in `work`, sorted.
    fn standing_in(work: &std::path::Path) -> Vec<String> {
        // Every test that asks has laid a tree: the directory is there.
        let mut names: Vec<String> = std::fs::read_dir(work.join(STANDING))
            .unwrap()
            .map(|entry| format!("{STANDING}/{}", entry.unwrap().file_name().display()))
            .collect();
        names.sort();
        names
    }

    /// Verifies: REQ-BUILD-745. Technique: partition. Oracle: specification.
    ///
    /// A tree laid over another is never written into it: it stands as a
    /// layer of its own, under the tree it is laid over -- over the build
    /// environment at `/`, over the tree laid at its place -- and a tree laid
    /// at two places stands once. Each stands as it says, a directory it
    /// keeps read-only too.
    #[test]
    fn a_tree_laid_over_another_stands_as_a_layer_under_it() {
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
        let jobs = tempfile::tempdir().unwrap();
        let pool = crate::jobs::Pool::own(jobs.path(), 1).unwrap();
        let laying = laid(
            work.path(),
            &mut Standing::default(),
            &realisation_of(&root, &plan, (&[], &laid_trees), &pool),
        )
        .unwrap();
        let (root_at, gmp_at, mpfr_at, programs_at) =
            ("standing/0", "standing/1", "standing/2", "standing/3");
        assert_eq!(laying.root, [root_at, gmp_at], "the root, then gmp over it");
        let placed: Vec<(&str, Vec<&str>, bool)> = (laying.placed.iter())
            .map(|placed| {
                (
                    placed.path.as_str(),
                    placed.layers.iter().map(String::as_str).collect(),
                    placed.executable,
                )
            })
            .collect();
        assert_eq!(
            placed,
            [
                ("/system", vec![root_at, gmp_at, mpfr_at], false),
                ("/programs", vec![programs_at], true),
            ],
            "the root and gmp stand once, wherever they are laid"
        );
        assert_eq!(
            standing_in(work.path()),
            [root_at, gmp_at, mpfr_at, programs_at]
        );
        let read = |path: std::path::PathBuf| std::fs::read(&path).ok();
        let at = |name: &str| work.path().join(name);
        assert_eq!(
            read(at(root_at).join("usr/lib/libc.so.6")).as_deref(),
            Some(&b"the root's"[..])
        );
        assert_eq!(
            read(at(gmp_at).join("usr/share/gmp")).as_deref(),
            Some(&b"gmp's"[..])
        );
        assert_eq!(
            read(at(root_at).join("usr/lib/libgmp.so.10")),
            None,
            "nothing is written into a tree another is laid over"
        );
        let share = at(root_at).join("usr/share");
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&share).unwrap().permissions(),
        );
        assert_eq!(mode & 0o7777, 0o555, "{}", share.display());
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test opens the tree it laid again for its cleanup"
        )]
        std::fs::set_permissions(&share, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
    }

    /// Verifies: buildpath's hand-over 2 item 5. Technique: state
    /// transition -- a tree laid again as it was, then changed. Oracle: the
    /// standing directories on disk, and the bytes in them.
    ///
    /// A tree laid under a second plan as it was under the first is not
    /// written again; once it has changed it is written anew, and its old
    /// directory is the one to take away.
    #[test]
    fn a_tree_that_stands_is_written_again_only_once_it_changed() {
        let mut root = tree_of(&[("/usr/lib/libc.so.6", b"the first")]);
        let plan = plan_of_nothing();
        let work = tempfile::tempdir().unwrap();
        let jobs = tempfile::tempdir().unwrap();
        let pool = crate::jobs::Pool::own(jobs.path(), 1).unwrap();
        let mut standing = Standing::default();
        let lay = |root: &Rootfs, standing: &mut Standing| -> Laying {
            let place = work.path().join(super::PLACE);
            if place.exists() {
                std::fs::remove_dir_all(&place).unwrap();
            }
            laid(
                work.path(),
                standing,
                &realisation_of(root, &plan, (&[], &[]), &pool),
            )
            .unwrap()
        };
        let first = lay(&root, &mut standing);
        // Marked on disk: a tree written again would be written over it.
        let libc = work.path().join("standing/0/usr/lib/libc.so.6");
        std::fs::write(&libc, b"marked").unwrap();
        let again = lay(&root, &mut standing);
        assert_eq!(first.root, ["standing/0"]);
        assert_eq!(again.root, first.root, "laid again where it stands");
        assert_eq!(standing_in(work.path()), ["standing/0"]);
        assert_eq!(
            std::fs::read(&libc).unwrap(),
            b"marked",
            "not written again"
        );
        assert!(standing.taken().is_empty(), "nothing is stale");

        root.write("/usr/lib/libc.so.6", b"the second", 0o644)
            .unwrap();
        let changed = lay(&root, &mut standing);
        assert_eq!(changed.root, ["standing/1"], "written anew");
        assert_eq!(
            std::fs::read(work.path().join("standing/1/usr/lib/libc.so.6")).unwrap(),
            b"the second"
        );
        assert_eq!(standing.taken(), ["standing/0"], "the old one goes");
        assert!(standing.taken().is_empty(), "and is said once");

        let other = tree_of(&[("/usr/lib/libc.so.6", b"the second")]);
        let beside = lay(&other, &mut standing);
        assert_eq!(
            beside.root,
            ["standing/2"],
            "another tree of the same files is another tree"
        );
        assert!(standing.taken().is_empty(), "and leaves the first standing");
    }

    /// Verifies: buildpath's hand-over 2 item 5. Technique: error guessing
    /// -- layers whose names hold a NUL, which no directory's name can.
    /// Oracle: the refusal, before anything is mounted.
    #[test]
    fn layers_that_hold_a_nul_are_no_overlay() {
        let refused = overlaid(
            std::path::Path::new("/nowhere"),
            atomos_syscall::mount::MountFlags::empty(),
            "lowerdir=standing/0\0",
        )
        .expect_err("layers holding a NUL");
        let said = format!("{refused:?}");
        assert!(
            said.starts_with("Unavailable") && said.contains("holds a NUL"),
            "{said}"
        );
    }

    /// Verifies: buildpath's hand-over 2 item 5, the coordinator's ruling
    /// of 2026-12-30 23:13, 5 (a). Technique: state transition -- a tree let
    /// go as it stands, after it changed, and once more. Oracle: the
    /// directory named, and where the tree stands when laid again.
    ///
    /// A tree let go names the directory it stood in once, whether it is
    /// as it was written or changed since; laid again, it is written anew.
    #[test]
    fn a_tree_let_go_names_its_directory_once() {
        let mut root = tree_of(&[("/usr/lib/libc.so.6", b"the first")]);
        let other = tree_of(&[("/usr/lib/libc.so.6", b"another")]);
        let plan = plan_of_nothing();
        let work = tempfile::tempdir().unwrap();
        let jobs = tempfile::tempdir().unwrap();
        let pool = crate::jobs::Pool::own(jobs.path(), 1).unwrap();
        let mut standing = Standing::default();
        let lay = |root: &Rootfs, standing: &mut Standing| -> Vec<String> {
            let place = work.path().join(super::PLACE);
            if place.exists() {
                std::fs::remove_dir_all(&place).unwrap();
            }
            laid(
                work.path(),
                standing,
                &realisation_of(root, &plan, (&[], &[]), &pool),
            )
            .unwrap()
            .root
        };
        assert_eq!(lay(&root, &mut standing), ["standing/0"]);
        assert_eq!(lay(&other, &mut standing), ["standing/1"]);
        assert_eq!(standing.gone(&root).as_deref(), Some("standing/0"));
        assert_eq!(standing.gone(&root), None, "said once");
        assert_eq!(
            lay(&root, &mut standing),
            ["standing/2"],
            "laid again, written anew"
        );

        root.write("/usr/lib/libc.so.6", b"the second", 0o644)
            .unwrap();
        assert_eq!(
            standing.gone(&root).as_deref(),
            Some("standing/2"),
            "changed since it was written, it still stood there"
        );
        assert_eq!(
            lay(&other, &mut standing),
            ["standing/1"],
            "the other stands on"
        );
        assert!(standing.taken().is_empty(), "nothing let go is stale");
    }

    /// Verifies: buildpath's hand-over 2 item 5. Technique: error guessing
    /// -- a tree that cannot be written. Oracle: the refusal, and the
    /// directory it left to take away.
    ///
    /// A tree written only in part stands nowhere: its directory is the one
    /// to take away, and the tree is written anew the next time.
    #[test]
    fn a_tree_written_in_part_stands_nowhere() {
        let mut root = Rootfs::new();
        root.put("/a", Entry::file(b"a".to_vec(), 0o644)).unwrap();
        let plan = plan_of_nothing();
        let work = tempfile::tempdir().unwrap();
        let jobs = tempfile::tempdir().unwrap();
        let pool = crate::jobs::Pool::own(jobs.path(), 1).unwrap();
        // The standing place is a file: nothing can be written below it.
        std::fs::write(work.path().join(STANDING), b"in the way").unwrap();
        let mut standing = Standing::default();
        let refused = laid(
            work.path(),
            &mut standing,
            &realisation_of(&root, &plan, (&[], &[]), &pool),
        )
        .unwrap_err();
        assert!(
            matches!(
                refused.kind(),
                std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::NotADirectory
            ),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(standing.taken(), ["standing/0"]);
        std::fs::remove_file(work.path().join(STANDING)).unwrap();
        std::fs::remove_dir_all(work.path().join(super::PLACE)).unwrap();
        let laying = laid(
            work.path(),
            &mut standing,
            &realisation_of(&root, &plan, (&[], &[]), &pool),
        )
        .unwrap();
        assert_eq!(laying.root, ["standing/1"], "written anew");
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
        let jobs = tempfile::tempdir().unwrap();
        let pool = crate::jobs::Pool::own(jobs.path(), 1).unwrap();
        let laying = laid(
            work.path(),
            &mut Standing::default(),
            &realisation_of(&root, &plan, (&[], &laid_trees), &pool),
        )
        .unwrap();
        assert_eq!(
            laying.placed,
            [
                Placed {
                    path: "/opt/cc".to_owned(),
                    layers: vec!["standing/1".to_owned()],
                    executable: false,
                },
                Placed {
                    path: "/opt/cc".to_owned(),
                    layers: vec!["standing/2".to_owned(), "standing/3".to_owned()],
                    executable: true,
                },
            ],
            "the tree beneath takes nothing"
        );
        assert_eq!(
            std::fs::read(work.path().join("standing/3/lib/libc.a")).unwrap(),
            b"over"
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
        let pool = crate::jobs::Pool::own(work.path(), 1).unwrap();
        let refused = |name: &str, laid_trees: &[Laid<'_>]| {
            laid(
                &work.path().join(name),
                &mut Standing::default(),
                &realisation_of(&root, &plan, (&[], laid_trees), &pool),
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

    /// Verifies: REQ-BUILD-704. Technique: equivalence partitioning over
    /// the kinds of entry a tree laid over the root that nothing of runs
    /// holds -- a program, an ELF library without an execute bit, a second
    /// name of it, a symbolic link to it, a header -- and over what else
    /// holds its path: the root, a tree laid over it that runs. Oracle: brief
    /// 00-oneinputroot -- nothing of a recipe reached through `link` inputs
    /// alone is run or loaded, and what the root or a run input lays at the
    /// same path stays as that one is laid.
    #[test]
    fn what_a_link_input_lays_to_be_run_or_loaded_is_mounted_unrun() {
        let mut root = Rootfs::new();
        root.write("/usr/bin/same", b"same", 0o755).unwrap();
        let mut linked = Rootfs::new();
        linked
            .write("/usr/lib/libz.so.1", b"\x7fELF\x02\x01\x01", 0o644)
            .unwrap();
        let mut second = Entry::file(Vec::new(), 0o644);
        second.content = Content::HardLink("usr/lib/libz.so.1".to_owned());
        linked.put("/usr/lib/libz.so", second).unwrap();
        let mut symbolic = Entry::file(Vec::new(), 0o777);
        symbolic.content = Content::Symlink("libz.so.1".to_owned());
        linked.put("/usr/lib/libz.so.0", symbolic).unwrap();
        linked
            .write("/usr/bin/zpipe", b"#!/bin/sh\n", 0o755)
            .unwrap();
        linked.write("/usr/bin/same", b"same", 0o755).unwrap();
        linked.write("/usr/bin/runs-too", b"both", 0o755).unwrap();
        linked.write("/usr/include/zlib.h", b"zlib", 0o644).unwrap();
        let mut runs = Rootfs::new();
        runs.write("/usr/bin/runs-too", b"both", 0o755).unwrap();
        let plan = plan_of_nothing();
        let jobs = tempfile::tempdir().unwrap();
        let pool = crate::jobs::Pool::own(jobs.path(), 1).unwrap();
        let laid = [
            Laid {
                path: "/",
                tree: &linked,
                access: Access::OverLinked,
            },
            Laid {
                path: "/",
                tree: &runs,
                access: Access::Over,
            },
        ];
        assert_eq!(
            unrun(&realisation_of(&root, &plan, (&[], &laid), &pool)),
            ["/usr/bin/zpipe", "/usr/lib/libz.so", "/usr/lib/libz.so.1"]
        );
        let ran = [Laid {
            path: "/",
            tree: &linked,
            access: Access::Over,
        }];
        assert_eq!(
            unrun(&realisation_of(&root, &plan, (&[], &ran), &pool)),
            Vec::<String>::new(),
            "a tree laid to run keeps every program"
        );
    }
}
