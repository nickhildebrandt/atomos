// SPDX-License-Identifier: Apache-2.0

//! The image a module writes into.
//!
//! Not a directory on disk. The tree being built is held as data — path,
//! contents, mode, owner, extended attributes — and the packer takes it as an
//! argument.
//!
//! ## Why it is data
//!
//! A build runs **unprivileged**. No process here can give a file to `root`,
//! so a build that kept the image on disk could not express the one thing
//! almost every file in a root filesystem has: an owner that is not the person
//! building it. The two ways out are a sandbox that must exist before anything
//! can be written, or ownership carried as data — and the second is the one
//! this project took, at the layer reader (`atomos-oci`, which decides
//! nothing about ownership) and at the packer (which takes it as an argument).
//! This is the piece in the middle, and it is the same answer.
//!
//! Two further things fall out of it rather than being designed in:
//!
//! - **A build never touches the disk** between the registry and the image.
//! - **A symbolic link a package shipped cannot redirect a write.** The
//!   tree knows what `/lib` is, so a module writing to `/lib/systemd/system`
//!   is refused rather than quietly writing through to `/usr/lib`.
//!
//! ## Every path goes through here
//!
//! A module cannot write outside the image, not because it would not, but
//! because the type it is handed has no way to express it. That is the same
//! argument §11b makes about the configuration, one level down: a check that a
//! path stays inside the root can be forgotten at the next call site, and a
//! handle that cannot leave cannot be forgotten.
//!
//! ## A path read through the links, as the image will run
//!
//! A write never goes through a link. A question about the finished image
//! does: which file `/bin/sh` is, which library the loader finds, which
//! program a unit starts. [`Rootfs::resolve`] is the one answer to it --
//! [`resolve_entries`] its walk over a part of a tree held apart from it --
//! and it is the kernel's on the running machine, under a root that is the
//! tree's (`path_resolution(7)`, as `openat2(2)` walks with
//! `RESOLVE_IN_ROOT`):
//!
//! - a path is walked from the tree's root, with or without its leading
//!   slash; an empty component is no component, and a trailing slash asks
//!   for a directory, as `/.` does;
//! - `.` is the directory reached; `..` is the parent of the directory
//!   reached -- after the links on the way to it, never by the path's text --
//!   and at the root, the root;
//! - every symbolic link on the way is followed: an absolute target from the
//!   root, a relative one from the directory that holds the link. The last
//!   component is followed or kept, as the caller asks ([`LastComponent`]);
//! - forty links are followed in one walk and the forty-first is refused
//!   ([`MAXSYMLINKS`]), as Linux refuses it with `ELOOP`: a loop is a fault
//!   of whatever laid it, said as one ([`Unresolvable::Loop`]), never a path
//!   taken as it stands;
//! - a component on the way that is missing, or is no directory, is refused,
//!   as the kernel's `ENOENT` and `ENOTDIR`; a last component that is
//!   missing is not: its key is where a write would make it, as `open(2)`'s
//!   `O_CREAT` makes it -- through a link that names nothing yet, too.
//!
//! ## systemd's directories are the unit builder's, the kernel's its realisers'
//!
//! A file or a link in a directory systemd reads units, presets or
//! programs to run at shutdown or sleep from, or runs generators from
//! ([`atomos_config::schema::in_systemd_s_directories`]), is something
//! systemd starts, so it is the unit builder's typed record rendered with
//! the baseline (§12), a package's, or not in the image at all. Every
//! writer a module calls refuses such a path, and one above it
//! ([`Rootfs::admits`], [`Error::Reserved`] of [`Reserved::Units`]), and
//! [`Rootfs::remove`] refuses to take one away; the unit builder's doors,
//! [`Rootfs::place_unit`] and its kin, take a [`UnitGrant`] the builder
//! alone holds, and note what it placed in the tree's record of units
//! ([`Rootfs::placed_units`]), which anything else that changes the path
//! takes it out of (archreview-r16 R16-5). What the sandbox brings -- a
//! package's units, and the links its scripts make -- is somebody else's
//! software's, not a module's decision, and comes in as the package
//! manager leaves it ([`Rootfs::undergo`]); a package's own tree, which
//! atomos builds to be installed by the package manager like any other,
//! holds its units as a package does ([`Rootfs::payload`]). Those doors,
//! and the two that put back a tree as it was ([`Rootfs::restore`],
//! [`Rootfs::seeded`]), ask nothing of what they put in, so no module writes
//! through them: Clippy refuses each but in the files `ci/owners.tsv` grants
//! it.
//!
//! The directories the kernel is set by at boot -- `sysctl.d`,
//! `modules-load.d` and `modprobe.d` wherever their readers search them, and
//! the files a package links into them ([`KernelDirectory::decides`]) -- are
//! held alike ([`Reserved::Kernel`]): what is there is a module instance's
//! kernel parameters and modules' settings, each a declared resource made
//! into its file by the kernel's realisers (`atomos_composition`), and laid
//! by one door, [`Rootfs::lay_kernel`], which takes a [`KernelGrant`] the
//! system file module's one way in holds. A file a writer brings past it --
//! text a module wrote, a link that would move a directory -- is refused by
//! the tree, whoever wrote it.

use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet};

use atomos_composition::realise::{Body, Patch};
use atomos_objects::KernelDirectory;

use crate::base::Laid;
use crate::packages::{Built, Implied};

/// Who owns something in the image.
///
/// A pair rather than two arguments, because a call that takes two adjacent
/// integers is a call somebody eventually passes the wrong way round.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Owner {
    /// The owning user.
    pub uid: u32,
    /// The owning group.
    pub gid: u32,
}

impl Owner {
    /// `root:root`, which is what a system file is (§5a).
    pub const ROOT: Self = Self { uid: 0, gid: 0 };

    /// One account's own user and group.
    #[must_use]
    pub const fn user(uid: u32, gid: u32) -> Self {
        Self { uid, gid }
    }
}

/// What lives at a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    /// A directory.
    Directory,
    /// A regular file, with its contents.
    File(Vec<u8>),
    /// A symbolic link, stored verbatim and never resolved. What it points at
    /// means something in the finished image, not here.
    Symlink(String),
    /// Another name for a file, given by its path without a leading slash.
    ///
    /// Expressed rather than detected: two files with identical contents are
    /// not the same file, and a tree that decided otherwise would silently
    /// change what the image means.
    HardLink(String),
}

/// One thing in the image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// What lives here.
    pub content: Content,
    /// Permission bits only.
    pub mode: u32,
    /// Who owns it.
    pub owner: Owner,
    /// Extended attributes, by full name — `security.capability` and the like.
    ///
    /// Debian's packages ship capabilities on binaries, and an image that dropped
    /// them would fail at runtime in a way nothing in the build could explain.
    pub xattrs: BTreeMap<String, Vec<u8>>,
}

impl Entry {
    /// A file owned by root, which is what a system file is.
    #[must_use]
    pub fn file(contents: impl Into<Vec<u8>>, mode: u32) -> Self {
        Self {
            content: Content::File(contents.into()),
            mode,
            owner: Owner::ROOT,
            xattrs: BTreeMap::new(),
        }
    }

    /// A directory owned by root.
    #[must_use]
    pub fn directory(mode: u32) -> Self {
        Self {
            content: Content::Directory,
            mode,
            owner: Owner::ROOT,
            xattrs: BTreeMap::new(),
        }
    }

    /// A symbolic link to `target`, owned by root, `0777`: the mode of a link
    /// is not consulted by anything, and 0777 is what every tool writes and
    /// what Debian's own links carry.
    #[must_use]
    pub fn symlink(target: impl Into<String>) -> Self {
        Self {
            content: Content::Symlink(target.into()),
            mode: 0o777,
            owner: Owner::ROOT,
            xattrs: BTreeMap::new(),
        }
    }

    /// The same entry, owned by somebody else.
    #[must_use]
    pub fn owned_by(mut self, owner: Owner) -> Self {
        self.owner = owner;
        self
    }

    /// The same entry, carrying one extended attribute.
    #[must_use]
    pub fn with_xattr(mut self, name: impl Into<String>, value: impl Into<Vec<u8>>) -> Self {
        self.xattrs.insert(name.into(), value.into());
        self
    }
}

/// The mode a directory gets when nothing declared it: one a write needed,
/// and one a copy makes without a declared mode
/// ([`crate::sources::directory_mode`]).
///
/// The same as the packer's implied directory, and for the same reason: a
/// directory nobody described should be the least surprising thing it can be.
pub const IMPLIED_DIRECTORY_MODE: u32 = 0o755;

/// The image being built, and the only way into it.
#[derive(Debug, Default)]
pub struct Rootfs {
    /// Every path, without a leading slash, which is how a layer names them
    /// and how the packer wants them.
    entries: BTreeMap<String, Entry>,

    /// Where the image has been changed since somebody last asked.
    ///
    /// What the cache stores is what a step *did*, and this is how it finds
    /// out: a step's changes are the paths it touched, whatever it wrote at
    /// each of them. Tracking it here rather than by comparing before and
    /// after is the difference between a set of a dozen names and a copy of a
    /// root filesystem.
    changed: BTreeSet<String>,

    /// What a module wrote through this tree since somebody last asked: the
    /// part of `changed` that was decided here, as against what came back
    /// from somebody else's software in the sandbox. Which module writes which
    /// file is checked against this (§11c), whether or not the step also ran
    /// the sandbox.
    by_modules: BTreeSet<String>,

    /// The packages atomos built that a module installed since somebody last
    /// asked ([`Built`]): what the build's record names each by, in place of
    /// the archive's index, which does not name it (Q-084). Held beside the
    /// tree rather than in it, so that nothing a step runs in the sandbox,
    /// and no module writing a file where a configuration says, can add to
    /// it or change it: only [`Self::note_built`] can.
    built: Vec<Built>,

    /// The directories laying a package's archive made below a link that
    /// names nothing, since somebody last asked ([`Implied`]): held beside
    /// the tree as [`Self::built`] is, for the build to say each, whether the
    /// step ran or came from the cache. Only [`Self::note_implied`] adds to it.
    implied: Vec<Implied>,

    /// How the image's base was laid, where a step has laid it since
    /// somebody last asked ([`Laid`]): the build's record of it, from which
    /// the accounts the base fixes are read. Held beside the tree as
    /// [`Self::built`] is; only [`Self::note_base`] sets it.
    base: Option<Laid>,

    /// The directories that appeared where there were none, since somebody
    /// last asked, without a module making them itself: on the way to a path
    /// written below them, or in a tree that came back from the sandbox.
    new_directories: BTreeSet<String>,

    /// What was read through this tree since somebody last asked, so that a
    /// step can be held to what it declared it reads (Q-106). Behind a lock
    /// because reading takes `&self`, and a tree is read from several threads
    /// at once when it is packed.
    looked_at: std::sync::Mutex<Looked>,

    /// Which tree this is, for a [`Mark`].
    tree: Tree,

    /// Which [`Record`] the record of what was done through this tree is
    /// taken by: the one [`Self::recorded`] last gave, and no other; none,
    /// nought, until it is first recorded.
    custody: u64,

    /// How many changes this tree has had, and at which of them each path
    /// last changed: what something that keeps a copy of it -- the sandbox,
    /// on disk from one run to the next (Q-117) -- asks, to write again only
    /// what is not what it wrote.
    revision: u64,
    revised: BTreeMap<String, u64>,

    /// The unit builder's record of this tree: each path in one of
    /// systemd's directories at which the builder placed what is there now
    /// ([`Self::place_unit`]), with the entry it placed. A path changed by
    /// anything else afterwards -- a module's other write, the sandbox, a
    /// removal -- leaves it, so the record holds exactly the builder's
    /// entries the tree still has (archreview-r16 R16-5). Held beside the
    /// tree, as [`Self::built`] is: nothing a step runs in the sandbox adds
    /// to it.
    placed: BTreeMap<String, Entry>,

    /// Whether this is a package's tree ([`Self::payload`]) rather than an
    /// image: one whose units are the package's own.
    payload: bool,
}

/// The grant to write in systemd's directories
/// ([`atomos_config::schema::in_systemd_s_directories`]): what
/// [`Rootfs::place_unit`] takes, and what nothing else in a tree writes
/// there without.
///
/// A unit, a drop-in, a link that enables or masks one and a generator's
/// link are what systemd starts, so each is the unit builder's typed
/// record rendered with the baseline (§12), or the image does not carry
/// it. [`Self::issue`] is the one way to a grant, and Clippy refuses it
/// everywhere but the files `ci/owners.tsv` grants it to -- the unit
/// builder, and the cache's reader of a layer, which puts back what the
/// builder placed -- each with an `expect` that says why (§7a rule 17).
#[derive(Debug, Clone, Copy)]
pub struct UnitGrant(());

impl UnitGrant {
    /// A grant: the unit builder's, or the cache's for what the builder
    /// placed (`ci/owners.tsv`).
    #[must_use]
    pub const fn issue() -> Self {
        Self(())
    }
}

/// The grant to lay files in the directories the kernel is set by at boot
/// ([`Reserved::Kernel`]): what [`Rootfs::lay_kernel`] takes, and what
/// nothing else in a tree writes there without.
///
/// A file there is kernel parameters or modules' settings, each line a
/// resource a module declared, which the kernel's realisers make into its
/// instance's file (`atomos_composition`, decision 0275); text another
/// writer brought would set the kernel to what nothing declared.
/// [`Self::issue`] is the one way to a grant, and Clippy refuses it
/// everywhere but the files `ci/owners.tsv` grants it to -- the system file
/// module's `install_kernel`, which lays what the realisers make -- each
/// with an `expect` that says why (§7a rule 17).
#[derive(Debug, Clone, Copy)]
pub struct KernelGrant(());

impl KernelGrant {
    /// A grant: the system file module's (`ci/owners.tsv`).
    #[must_use]
    pub const fn issue() -> Self {
        Self(())
    }
}

/// A class of the tree's places one writer alone puts a file or a link at,
/// in or above its directories: what [`Error::Reserved`] names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reserved {
    /// systemd's directories
    /// ([`atomos_config::schema::in_systemd_s_directories`]), and a
    /// directory above one: the unit builder's ([`Rootfs::place_unit`],
    /// [`UnitGrant`]).
    Units,
    /// The directories the kernel is set by at boot, the files a package
    /// links into them, and a directory above one
    /// ([`KernelDirectory::decides`]): the kernel's realisers', laid by the
    /// system file module ([`Rootfs::lay_kernel`], [`KernelGrant`]).
    Kernel,
}

impl Reserved {
    /// The class `path` -- absolute, or as an image keys it -- is in or
    /// above: systemd's first, whose directories are above none of the
    /// kernel's.
    #[must_use]
    pub fn of(path: &str) -> Option<Self> {
        if atomos_config::schema::in_systemd_s_directories(path)
            || atomos_config::schema::leads_into_systemd_s_directories(path)
        {
            Some(Self::Units)
        } else if KernelDirectory::decides(path) {
            Some(Self::Kernel)
        } else {
            None
        }
    }

    /// Its directories, as a refusal says them.
    #[must_use]
    pub const fn directories(self) -> &'static str {
        match self {
            Self::Units => {
                "a directory systemd reads units or presets from, or runs generators or \
                 programs from"
            }
            Self::Kernel => {
                "a directory the kernel is set by at boot (sysctl.d, modules-load.d, \
                 modprobe.d), or a file a package links into one"
            }
        }
    }

    /// Its one writer, and what it does that no other writer does.
    #[must_use]
    pub const fn writer(self) -> &'static str {
        match self {
            Self::Units => {
                "the unit builder alone: it renders each unit with the baseline (§12) and notes \
                 it in the image's record of units"
            }
            Self::Kernel => {
                "the kernel's realisers alone: each line a resource a module declared, made \
                 into its instance's file and laid by systemfile::install_kernel"
            }
        }
    }
}

/// One tree among all the trees this process holds.
#[derive(Debug)]
struct Tree(u64);

impl Default for Tree {
    fn default() -> Self {
        Self(identity())
    }
}

/// A number no other tree, and no other record, of this process has.
fn identity() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    // Ordering: Relaxed -- a count that only makes each tree's and record's number its own;
    // the read-modify-write alone yields distinct values, and nothing is published through it.
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// The engine's hold on what was done through one tree: what was written,
/// made or taken away, what modules wrote, the packages atomos built that
/// were noted, and what was read -- the record a step is held to (Q-106)
/// and its layer is made of. Taking it is the engine's, once per step, and
/// a [`Record`] is the one way to: a module is handed the tree and no
/// record, so that it cannot take what it did out of the check by taking
/// the record (roadmap M0.266). What the record holds is the tree's methods'
/// to write; [`Rootfs::by_modules_as_before`], [`Rootfs::undergo`] and
/// [`Rootfs::restore`] are a module's to call too, and what they say of a
/// change is theirs to keep true.
///
/// It is given by [`Rootfs::recorded`], which takes the tree into a new
/// custody: a record given before it answers nothing more, and so does
/// this one of a tree that was replaced by another. A step that made its
/// tree's record its own, or swapped the tree it was handed for another,
/// is found the moment the engine takes the step's record.
#[derive(Debug)]
pub struct Record {
    custody: u64,
}

/// A record asked of a tree that is not in its custody (see [`Record`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "rootfs: the tree is not the one this record keeps: it was replaced by another, or its \
     record taken into another's custody"
)]
pub struct Unrecorded;

impl Record {
    /// Whether `tree` is in this record's custody.
    fn keeps(&self, tree: &Rootfs) -> Result<(), Unrecorded> {
        if tree.custody == self.custody {
            Ok(())
        } else {
            Err(Unrecorded)
        }
    }

    /// Every path that has been written, made or taken away in `tree` since
    /// the last time this was asked, and then forgotten -- with what
    /// modules wrote and the directories that appeared. Once per step.
    ///
    /// A path is in the answer whether it is still in the image or not --
    /// what is at it now is what the step left there, and nothing there is
    /// what the step removed.
    ///
    /// # Errors
    ///
    /// [`Unrecorded`], for a tree not in this record's custody.
    pub fn take_changes(&self, tree: &mut Rootfs) -> Result<BTreeSet<String>, Unrecorded> {
        self.keeps(tree)?;
        tree.by_modules.clear();
        tree.new_directories.clear();
        Ok(std::mem::take(&mut tree.changed))
    }

    /// The packages noted in `tree` since the last time this was asked, in
    /// the order they were noted, and then forgotten.
    ///
    /// # Errors
    ///
    /// [`Unrecorded`], for a tree not in this record's custody.
    pub fn take_built(&self, tree: &mut Rootfs) -> Result<Vec<Built>, Unrecorded> {
        self.keeps(tree)?;
        Ok(std::mem::take(&mut tree.built))
    }

    /// The directories noted in `tree` since the last time this was asked
    /// ([`Rootfs::note_implied`]), in the order they were made, and then
    /// forgotten.
    ///
    /// # Errors
    ///
    /// [`Unrecorded`], for a tree not in this record's custody.
    pub fn take_implied(&self, tree: &mut Rootfs) -> Result<Vec<Implied>, Unrecorded> {
        self.keeps(tree)?;
        Ok(std::mem::take(&mut tree.implied))
    }

    /// How `tree`'s base was laid, where it was noted since the last time
    /// this was asked ([`Rootfs::note_base`]), and then forgotten.
    ///
    /// # Errors
    ///
    /// [`Unrecorded`], for a tree not in this record's custody.
    pub fn take_base(&self, tree: &mut Rootfs) -> Result<Option<Laid>, Unrecorded> {
        self.keeps(tree)?;
        Ok(tree.base.take())
    }

    /// What was read through `tree` since the last time this was asked,
    /// and then forgotten.
    ///
    /// # Errors
    ///
    /// [`Unrecorded`], for a tree not in this record's custody.
    pub fn take_looked_at(&self, tree: &mut Rootfs) -> Result<Looked, Unrecorded> {
        self.keeps(tree)?;
        Ok(std::mem::take(
            tree.looked_at
                .get_mut()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        ))
    }
}

/// A tree as it was at one moment: which tree, and how far it had come.
///
/// What [`Rootfs::since`] answers from. A mark of another tree answers
/// nothing, so a copy kept of one tree is never taken for a copy of another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mark {
    tree: u64,
    revision: u64,
}

/// What was read through a tree.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Looked {
    /// Whether the whole tree was, through [`Rootfs::entries`].
    pub everything: bool,
    /// The paths that were, as the image keys them -- before they were
    /// changed, which is when what is there is what the step was given.
    pub paths: BTreeSet<String>,
}

/// A hard link from one place of a tree to a file of another
/// ([`Rootfs::places`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("/{path} is a hard link to /{target}, in another place")]
pub struct Crossing {
    /// The link.
    pub path: String,
    /// The file it names.
    pub target: String,
}

/// Why a path was refused.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A path that is not usable inside an image.
    #[error("rootfs: {path:?} is not a usable path: {why}")]
    Unusable {
        /// The path as the module gave it.
        path: String,
        /// What is wrong with it.
        why: &'static str,
    },

    /// A path that goes through a symbolic link.
    #[error(
        "rootfs: {path:?} passes through {link:?}, which is a symbolic link to {target:?}. \
         Following it would let a package decide where this is written"
    )]
    ThroughLink {
        /// The path as the module gave it.
        path: String,
        /// The component that is a link.
        link: String,
        /// What it points at.
        target: String,
    },

    /// A path that goes through something that is not a directory.
    #[error("rootfs: {path:?} passes through {part:?}, which is {what}")]
    ThroughFile {
        /// The path as the module gave it.
        path: String,
        /// The component in the way.
        part: String,
        /// What it is instead of a directory.
        what: &'static str,
    },

    /// Something else is already there.
    #[error("rootfs: {path:?} is already {what}, and this would replace it silently")]
    Occupied {
        /// The path as the module gave it.
        path: String,
        /// What is there.
        what: &'static str,
    },

    /// A file or a link in or above a class of directories one writer
    /// alone writes ([`Reserved`]) -- a unit, a drop-in or a link in one of
    /// systemd's directories, a file in one the kernel is set by --
    /// written or taken away other than by that writer.
    #[error(
        "rootfs: {path:?} lies in or above {}, which is written by {}",
        class.directories(),
        class.writer()
    )]
    Reserved {
        /// The path as the module gave it.
        path: String,
        /// The class of directories it is in or above.
        class: Reserved,
    },

    /// A hard link to something that is not a file in the image.
    #[error(
        "rootfs: {path:?} is a hard link to {target:?}, which is not a file in the image. \
         A hard link is another name for a file that is there; one to anything else would \
         be written somewhere this tree does not describe"
    )]
    Unlinked {
        /// The link.
        path: String,
        /// What it names.
        target: String,
    },
}

/// How many symbolic links one walk of a path follows at most: Linux's
/// `MAXSYMLINKS` (`include/linux/namei.h`). The one more is refused.
pub const MAXSYMLINKS: usize = 40;

/// Whether a symbolic link as a path's last component is followed
/// ([`Rootfs::resolve`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LastComponent {
    /// Followed, as `open(2)` follows it: the question is about the file the
    /// path reaches -- a program a unit starts, a library the loader finds.
    Follow,
    /// Kept, as `O_NOFOLLOW` or `lstat(2)` keep it: the question is about
    /// the name itself -- the path a package lists, where a member of its
    /// archive is laid, the file a hard link names.
    Keep,
}

/// A path resolved through the tree's symbolic links ([`Rootfs::resolve`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    /// The key the path names: that of the entry there, or, where there is
    /// none, that of the entry a write there would make. Empty for the
    /// tree's root.
    pub key: String,
    /// Each symbolic link followed, in the order the walk followed it: its
    /// key, and its target as the link holds it.
    pub links: Vec<(String, String)>,
    /// Where the entry at [`Self::key`] is a hard link: the key of the file
    /// it is another name for, which holds what the file holds.
    pub file: Option<String>,
}

impl Resolved {
    /// The key of the entry that holds what is at the path: the file a hard
    /// link names, or the key itself.
    #[must_use]
    pub fn holder(&self) -> &str {
        self.file.as_deref().unwrap_or(&self.key)
    }
}

/// Why a path does not resolve to a place in the tree ([`Rootfs::resolve`]):
/// the kernel's refusals, each naming the path, the part that ended the
/// walk and the links followed on the way to it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unresolvable {
    /// More symbolic links than Linux follows in one walk ([`MAXSYMLINKS`],
    /// `ELOOP`): a loop, or a chain longer than forty.
    #[error(
        "rootfs: {path:?} does not resolve: it follows more than the {MAXSYMLINKS} symbolic \
         links Linux follows, through {}",
        chain(links)
    )]
    Loop {
        /// The path as it was asked.
        path: String,
        /// Every link the walk followed, the one refused last: each its key
        /// and its target.
        links: Vec<(String, String)>,
    },

    /// A component on the way is not there (`ENOENT`).
    #[error(
        "rootfs: {path:?} does not resolve: it passes through /{component}, which is not \
         there{}",
        by_way_of(links)
    )]
    Missing {
        /// The path as it was asked.
        path: String,
        /// The key of the component that is missing.
        component: String,
        /// Every link the walk followed before it: each its key and its
        /// target.
        links: Vec<(String, String)>,
    },

    /// A component on the way is something other than a directory
    /// (`ENOTDIR`).
    #[error(
        "rootfs: {path:?} does not resolve: it passes through /{component}, which is {what} \
         and no directory{}",
        by_way_of(links)
    )]
    NotDirectory {
        /// The path as it was asked.
        path: String,
        /// The key of the component in the way.
        component: String,
        /// What it is instead.
        what: &'static str,
        /// Every link the walk followed before it: each its key and its
        /// target.
        links: Vec<(String, String)>,
    },

    /// A symbolic link on the way whose target is empty, which names
    /// nothing (`ENOENT`): a link no Linux filesystem can hold.
    #[error(
        "rootfs: {path:?} does not resolve: it follows {}, the last a symbolic link with an \
         empty target, which names nothing",
        chain(links)
    )]
    Empty {
        /// The path as it was asked.
        path: String,
        /// Every link the walk followed, the one with the empty target last:
        /// each its key and its target.
        links: Vec<(String, String)>,
    },
}

impl Unresolvable {
    /// Whether the path names nothing in the tree -- a component on the way
    /// is missing or no directory, or a link names nothing -- as against a
    /// walk that goes round the tree's links, which is a fault of whatever
    /// laid them, and which a caller says rather than answers for.
    #[must_use]
    pub fn names_nothing(&self) -> bool {
        !matches!(self, Self::Loop { .. })
    }
}

/// Links as an error says them: each distinct one once, in the order the
/// walk first followed it.
fn chain(links: &[(String, String)]) -> String {
    let mut said = BTreeSet::new();
    links
        .iter()
        .filter(|link| said.insert(*link))
        .map(|(key, target)| format!("/{key} -> {target}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The links a walk followed before what ended it, as an error says them
/// after its cause: nothing where it followed none.
fn by_way_of(links: &[(String, String)]) -> String {
    if links.is_empty() {
        String::new()
    } else {
        format!(", by way of {}", chain(links))
    }
}

/// The components of a path or a link's target in the order they are
/// walked, its empty ones left out, and a trailing slash read as the `.` it
/// asks for.
fn components(text: &str) -> impl DoubleEndedIterator<Item = &str> {
    let trailing = (text.len() > 1 && text.ends_with('/')).then_some(".");
    text.split('/')
        .filter(|part| !part.is_empty())
        .chain(trailing)
}

/// `path` resolved through the symbolic links of `entries` -- a tree's
/// entries by their keys, or a part of them borrowed from it -- by the walk
/// [`Rootfs::resolve`] makes (the module's documentation, "A path read
/// through the links"), its last component followed or kept as `last` says.
/// It notes no read: it is for a part of a tree held apart from the tree,
/// as the build's view of what an image cache is made from, whose walk is
/// the tree's own.
///
/// # Errors
///
/// As [`Rootfs::resolve`].
pub fn resolve_entries<E: Borrow<Entry>>(
    entries: &BTreeMap<String, E>,
    path: &str,
    last: LastComponent,
) -> Result<Resolved, Unresolvable> {
    // What is still to walk, the next component last; and the directory
    // reached, by its components, every one of them a directory.
    let mut left: Vec<&str> = components(path).rev().collect();
    let mut at: Vec<&str> = Vec::new();
    let mut links: Vec<(String, String)> = Vec::new();
    while let Some(part) = left.pop() {
        match part {
            "." => continue,
            ".." => {
                at.pop();
                continue;
            }
            _ => at.push(part),
        }
        let key = at.join("/");
        let is_last = left.is_empty();
        let content = entries.get(&key).map(|entry| &entry.borrow().content);
        match content {
            Some(Content::Symlink(target)) if !is_last || last == LastComponent::Follow => {
                links.push((key.clone(), target.clone()));
                if links.len() > MAXSYMLINKS {
                    return Err(Unresolvable::Loop {
                        path: path.to_owned(),
                        links,
                    });
                }
                if target.is_empty() {
                    return Err(Unresolvable::Empty {
                        path: path.to_owned(),
                        links,
                    });
                }
                at.pop();
                if target.starts_with('/') {
                    at.clear();
                }
                left.extend(components(target).rev());
            }
            _ if is_last => {}
            Some(Content::Directory) => {}
            None => {
                return Err(Unresolvable::Missing {
                    path: path.to_owned(),
                    component: key,
                    links,
                });
            }
            // A link before the last component is followed above, so
            // what stands in the way here is a file, or another name
            // for one.
            Some(other) => {
                return Err(Unresolvable::NotDirectory {
                    path: path.to_owned(),
                    component: key,
                    what: if matches!(other, Content::File(_)) {
                        "a file"
                    } else {
                        "a hard link"
                    },
                    links,
                });
            }
        }
    }
    let key = at.join("/");
    let file = match entries.get(&key).map(|entry| &entry.borrow().content) {
        Some(Content::HardLink(file)) => Some(file.clone()),
        _ => None,
    };
    Ok(Resolved { key, links, file })
}

impl Rootfs {
    /// An empty image.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// An empty package's tree: what a package atomos builds ships, which
    /// reaches an image only by the package manager in the sandbox, as
    /// every package's does ([`Self::undergo`]). Its own units are a
    /// package's, so systemd's directories are open in it, as they are in
    /// Debian's packages, and nothing in it is ever the unit builder's.
    /// Clippy refuses it but where `ci/owners.tsv` grants it: a module that
    /// held one could write a unit into it and copy it over an image.
    #[must_use]
    pub fn payload() -> Self {
        Self {
            payload: true,
            ..Self::default()
        }
    }

    /// An image that already contains something: a tree read back from the
    /// build sandbox, or a cached step's result put back.
    ///
    /// Takes the entries rather than copying them: a Debian root filesystem is
    /// several hundred megabytes. And holds them to what every other way in
    /// holds a path to, because these come from outside — a layer is somebody
    /// else's tar file — and the tree is later written out onto the build
    /// machine as it stands: every name is one the image can hold, nothing is
    /// below a link or a file, and a hard link names a file that is there.
    /// Nothing else: systemd's directories are open to it, and the tree it
    /// makes has an empty record of units, so Clippy refuses it but where
    /// `ci/owners.tsv` grants it ([`Self::undergo`]).
    ///
    /// # Errors
    ///
    /// [`Error`], naming the first entry that breaks one of those.
    pub fn seeded(entries: BTreeMap<String, Entry>) -> Result<Self, Error> {
        for (key, entry) in &entries {
            let path = format!("/{key}");
            if key_of(&path)? != *key {
                return Err(Error::Unusable {
                    path,
                    why: "a name that is not written the way the image writes names",
                });
            }
            let mut ancestors = key.match_indices('/').map(|(at, _)| &key[..at]);
            if let Some(blocked) = ancestors.find(|ancestor| {
                entries
                    .get(*ancestor)
                    .is_some_and(|above| !matches!(above.content, Content::Directory))
            }) {
                return Err(Error::ThroughFile {
                    path,
                    part: blocked.to_owned(),
                    what: "not a directory",
                });
            }
            if let Content::HardLink(target) = &entry.content {
                linked(&entries, &path, target)?;
            }
        }
        Ok(Self::unchecked(entries))
    }

    /// A tree of `entries` as they are, held to nothing: for entries that
    /// are already a tree's ([`Self::places`], [`Self::grafted`],
    /// [`Self::holding`]), each of which says why they hold.
    fn unchecked(entries: BTreeMap<String, Entry>) -> Self {
        Self {
            entries,
            // What the tree held already is not something a step did, so it
            // is not a change: the next step's layer holds what that step
            // wrote and nothing else.
            changed: BTreeSet::new(),
            by_modules: BTreeSet::new(),
            built: Vec::new(),
            implied: Vec::new(),
            base: None,
            new_directories: BTreeSet::new(),
            looked_at: std::sync::Mutex::default(),
            tree: Tree::default(),
            custody: 0,
            revision: 0,
            revised: BTreeMap::new(),
            // What a layer, the sandbox or a kept tree brings is no unit of the
            // builder's: a package's, or a step's put back with its own
            // record ([`Self::restore_unit`]).
            placed: BTreeMap::new(),
            payload: false,
        }
    }

    /// The tree taken apart into its places: for each name at its top, the
    /// tree below it, every path re-keyed below that name and every hard link
    /// re-targeted within it. The entries at the top are the places' own: what
    /// a place is is what lies below it.
    ///
    /// No place is held to [`Self::seeded`]'s checks again, for a part of a
    /// tree is a tree: a place's entries are the tree's below one name, each
    /// key shortened by that name and its slash. Each name is so the rest of
    /// a name the tree holds, its components unchanged, and written the way
    /// the image writes names; whatever is above an entry in its place is
    /// above it in the tree too, a directory where the tree has one; and a
    /// hard link names, in its place, the very entry it named in the tree.
    /// Whatever holds of the tree holds of each of its places.
    ///
    /// # Errors
    ///
    /// [`Crossing`] for a hard link to a file of another place, which no
    /// place alone can hold.
    pub fn places(&self) -> Result<BTreeMap<String, Self>, Crossing> {
        Self::placed(
            self.entries
                .iter()
                .map(|(key, entry)| (key.clone(), entry.clone())),
        )
    }

    /// [`Self::places`], the tree taken rather than copied: for a tree read
    /// back whole, which nothing else holds.
    ///
    /// # Errors
    ///
    /// As [`Self::places`].
    pub fn into_places(self) -> Result<BTreeMap<String, Self>, Crossing> {
        Self::placed(self.entries.into_iter())
    }

    /// The places of a tree of `entries`, as [`Self::places`] says.
    fn placed(
        entries: impl Iterator<Item = (String, Entry)>,
    ) -> Result<BTreeMap<String, Self>, Crossing> {
        let mut places: BTreeMap<String, BTreeMap<String, Entry>> = BTreeMap::new();
        for (key, mut entry) in entries {
            let (name, below) = key.split_once('/').unwrap_or((&key, ""));
            let place = places.entry(name.to_owned()).or_default();
            if below.is_empty() {
                continue;
            }
            if let Content::HardLink(target) = &entry.content {
                let within = (target.strip_prefix(name))
                    .and_then(|rest| rest.strip_prefix('/'))
                    .ok_or_else(|| Crossing {
                        path: key.clone(),
                        target: target.clone(),
                    })?;
                entry.content = Content::HardLink(within.to_owned());
            }
            place.insert(below.to_owned(), entry);
        }
        Ok(places
            .into_iter()
            .map(|(name, entries)| (name, Self::unchecked(entries)))
            .collect())
    }

    /// The trees of `places` grafted each below its name, a directory of its
    /// own: [`Self::places`] the other way round, so that what one took apart
    /// the other puts together.
    ///
    /// Each name is one component -- not empty, no slash, neither `.` nor
    /// `..` -- the caller's own constant, held to that by its tests; the
    /// tree is then a tree without [`Self::seeded`]'s checks: each key is a
    /// key of a tree with one component before it, every entry above it the
    /// name's directory or the grafted tree's own, and a hard link names the
    /// same file below the same name.
    #[must_use]
    pub fn grafted<'a>(places: impl IntoIterator<Item = (&'static str, &'a Self)>) -> Self {
        let mut entries = BTreeMap::new();
        for (name, tree) in places {
            entries.insert(name.to_owned(), Entry::directory(IMPLIED_DIRECTORY_MODE));
            for (path, entry) in &tree.entries {
                let mut entry = entry.clone();
                if let Content::HardLink(target) = &entry.content {
                    entry.content = Content::HardLink(format!("{name}/{target}"));
                }
                entries.insert(format!("{name}/{path}"), entry);
            }
        }
        Self::unchecked(entries)
    }

    /// A tree of one file, `contents` with `mode`, at the top under `name`:
    /// one component, as [`Self::grafted`] holds its names.
    #[must_use]
    pub fn holding(name: &'static str, contents: impl Into<Vec<u8>>, mode: u32) -> Self {
        Self::unchecked(BTreeMap::from([(
            name.to_owned(),
            Entry::file(contents, mode),
        )]))
    }

    /// Where this tree is now.
    #[must_use]
    pub fn mark(&self) -> Mark {
        Mark {
            tree: self.tree.0,
            revision: self.revision,
        }
    }

    /// Every path changed since a [`Mark`] of this tree -- written, made or
    /// taken away -- or `None` for a mark of another tree, of which nothing
    /// can be said.
    #[must_use]
    pub fn since(&self, mark: Mark) -> Option<BTreeSet<String>> {
        (mark.tree == self.tree.0).then(|| {
            self.revised
                .iter()
                .filter(|(_, revision)| **revision > mark.revision)
                .map(|(path, _)| path.clone())
                .collect()
        })
    }

    /// What has changed since its [`Record`] last took it, without taking
    /// it.
    ///
    /// For a module that has written something and now wants to know what it
    /// is about to hand to somebody else's software.
    #[must_use]
    pub fn changes(&self) -> &BTreeSet<String> {
        &self.changed
    }

    /// The tree taken into a new custody: what was recorded of it so far
    /// forgotten, and the [`Record`] that alone takes what is recorded of it
    /// from now on returned. Any record given before answers nothing more.
    ///
    /// The engine's, as a build begins and where it puts a tree together
    /// itself; a module that did it would be found as its step ends, as the
    /// engine's record of its tree would answer nothing.
    pub fn recorded(&mut self) -> Record {
        self.custody = identity();
        self.changed.clear();
        self.by_modules.clear();
        self.new_directories.clear();
        self.built.clear();
        *self
            .looked_at
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Looked::default();
        Record {
            custody: self.custody,
        }
    }

    /// The directories that appeared where there were none since its
    /// [`Record`] last took its changes, without a module making them itself -- as
    /// against one a module made, or one that was there and was changed,
    /// which are writes like any other.
    #[must_use]
    pub fn new_directories(&self) -> &BTreeSet<String> {
        &self.new_directories
    }

    /// What modules wrote through this tree since its [`Record`] last took
    /// its changes -- not what the sandbox handed back, which is
    /// somebody else's software's work, and not what was put back from the
    /// cache, which is a state that already existed.
    #[must_use]
    pub fn by_modules(&self) -> &BTreeSet<String> {
        &self.by_modules
    }

    /// Note a package atomos built, which a module has just installed: the
    /// one way a [`Built`] gets to the build's record.
    pub fn note_built(&mut self, built: Built) {
        self.built.push(built);
    }

    /// The packages noted since its [`Record`] last took them, in the order
    /// they were noted: what the cache keeps beside a step's changes.
    #[must_use]
    pub fn built(&self) -> &[Built] {
        &self.built
    }

    /// Note a directory laying a package's archive made below a link that
    /// names nothing: the one way an [`Implied`] gets to what the build says.
    pub fn note_implied(&mut self, implied: Implied) {
        self.implied.push(implied);
    }

    /// The directories noted since its [`Record`] last took them, in the
    /// order they were made: what the cache keeps beside a step's changes.
    #[must_use]
    pub fn implied(&self) -> &[Implied] {
        &self.implied
    }

    /// Note how the image's base was laid, by what has just laid it: the
    /// one way a [`Laid`] gets to the build's record. A second note before
    /// the engine asks stands in the first one's place.
    pub fn note_base(&mut self, laid: Laid) {
        self.base = Some(laid);
    }

    /// How the base was laid, where it was noted since its [`Record`] last
    /// took it: what the cache keeps beside a step's changes.
    #[must_use]
    pub fn base(&self) -> Option<&Laid> {
        self.base.as_ref()
    }
    /// Take back the record of what modules wrote, to what it was before.
    ///
    /// For code that writes on the packages' behalf -- configuring the
    /// package manager, handing the tree to the sandbox, tidying what comes
    /// back. What it does is a change of the step's, and it is not a module's
    /// decision about a file: every module that installs anything does the
    /// same, and none of them owns it.
    pub fn by_modules_as_before(&mut self, before: BTreeSet<String>) {
        self.by_modules = before;
    }

    /// A change a module made: the step's, and the module's own.
    fn wrote(&mut self, key: &str) {
        self.changed(key);
        self.by_modules.insert(key.to_owned());
    }

    /// A path whose entry is not what it was: a change of the step's, and
    /// one a [`Mark`] taken before it does not include -- and no longer what
    /// the unit builder placed there, unless it is the builder placing it
    /// ([`Self::place_unit`], which notes it after).
    fn changed(&mut self, key: &str) {
        self.changed.insert(key.to_owned());
        self.revision += 1;
        self.revised.insert(key.to_owned(), self.revision);
        self.placed.remove(key);
    }

    /// The unit builder's record of this tree, by the path the image keys
    /// each entry by: what it placed in systemd's directories
    /// ([`Self::place_unit`]) that is still there as it placed it.
    #[must_use]
    pub fn placed_units(&self) -> &BTreeMap<String, Entry> {
        &self.placed
    }

    /// Place `entry` -- a unit, a drop-in, or a link that enables, masks or
    /// names one, or links a generator -- at `path` in one of systemd's
    /// directories, and note it in the tree's record of units
    /// ([`Self::placed_units`]): the one way anything is written there, and
    /// the unit builder's alone ([`UnitGrant`]).
    ///
    /// A file goes as [`Self::put`] puts one; a link as [`Self::link`]
    /// makes one, in the place of a link that is there, with the mode and
    /// owner `entry` gives it.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] for a path outside systemd's directories, or an
    /// entry that is neither a file nor a link -- a grant to place a unit
    /// places nothing else -- and otherwise as [`Self::put`] and
    /// [`Self::link`].
    pub fn place_unit(&mut self, path: &str, entry: Entry, _: UnitGrant) -> Result<(), Error> {
        Self::placeable(path, &entry)?;
        let placed = entry.clone();
        let key = if matches!(entry.content, Content::Symlink(_)) {
            self.link_entry(path, entry)?
        } else {
            self.put_entry(path, entry)?
        };
        self.placed.insert(key, placed);
        Ok(())
    }

    /// Whether `entry` at `path` is what a unit builder places: a file or a
    /// link, in systemd's directories.
    fn placeable(path: &str, entry: &Entry) -> Result<(), Error> {
        let why = if !atomos_config::schema::in_systemd_s_directories(path) {
            "a path outside systemd's directories: the grant to place a unit places nothing else"
        } else if matches!(entry.content, Content::Directory | Content::HardLink(_)) {
            "neither a file nor a link, which are what a unit builder places"
        } else {
            return Ok(());
        };
        Err(Error::Unusable {
            path: path.to_owned(),
            why,
        })
    }

    /// Take a path in systemd's directories out of the image, with
    /// everything under it: [`Self::remove`] for the unit builder, which
    /// takes back what it placed and the links a package's script made to
    /// start a unit, and for the cache's layer of a step that did. A
    /// package's unit or drop-in -- a file the builder did not place -- is
    /// the package manager's to take away, not the grant's.
    ///
    /// # Errors
    ///
    /// As [`Self::remove`]; [`Error::Unusable`] for a path outside
    /// systemd's directories, and [`Error::Reserved`] where it would take
    /// a file the builder did not place.
    pub fn remove_unit(&mut self, path: &str, _: UnitGrant) -> Result<usize, Error> {
        if !atomos_config::schema::in_systemd_s_directories(path) {
            return Err(Error::Unusable {
                path: path.to_owned(),
                why: "a path outside systemd's directories: the grant to place a unit takes \
                      away nothing else",
            });
        }
        let key = self.reachable(path)?;
        if self.doomed(&key).any(|(at, entry)| {
            matches!(entry.content, Content::File(_) | Content::HardLink(_))
                && !self.placed.contains_key(at)
        }) {
            return Err(Error::Reserved {
                path: path.to_owned(),
                class: Reserved::Units,
            });
        }
        self.remove_entries(path)
    }

    /// Put back an entry the unit builder placed, exactly as a step left it,
    /// and note it in the tree's record of units again: [`Self::restore`]
    /// for the cache's layer of a step that placed it, which says so.
    ///
    /// # Errors
    ///
    /// As [`Self::restore`]; and [`Error::Unusable`] for a path outside
    /// systemd's directories, or an entry neither a file nor a link, which
    /// no builder placed.
    pub fn restore_unit(&mut self, path: &str, entry: Entry, _: UnitGrant) -> Result<(), Error> {
        Self::placeable(path, &entry)?;
        let key = self.restored(path, entry.clone())?;
        self.placed.insert(key, entry);
        Ok(())
    }

    /// Whether a writer of this tree's other than a class's one writer
    /// ([`Reserved`]) may put `content` at `path`: not where it is in one of
    /// systemd's directories or one the kernel is set by, or above one, and
    /// `content` is no directory. What is there is the unit builder's to
    /// write ([`Self::place_unit`]) or the kernel's realisers'
    /// ([`Self::lay_kernel`]), and a link above one --
    /// `/usr/local/lib/systemd` to a directory of the module's -- would
    /// decide where what systemd reads there is. A directory is no unit, and
    /// the one a unit's drop-in or a target's links go in is made as a write
    /// below it makes any directory -- but not over what is there, a unit or
    /// a link, which it would take away. [`Self::write`], [`Self::put`] and
    /// [`Self::link`] ask it first; a writer that takes something away
    /// before it puts the new entry asks it before it takes anything.
    ///
    /// # Errors
    ///
    /// [`Error::Reserved`] where it may not, naming the class.
    pub fn admits(&self, path: &str, content: &Content) -> Result<(), Error> {
        let Some(class) = Reserved::of(path).filter(|_| !self.payload) else {
            return Ok(());
        };
        let over_an_entry = key_of(path)
            .ok()
            .and_then(|key| self.entries.get(&key))
            .is_some_and(|there| !matches!(there.content, Content::Directory));
        if !matches!(content, Content::Directory) || over_an_entry {
            return Err(Error::Reserved {
                path: path.to_owned(),
                class,
            });
        }
        Ok(())
    }

    /// Everything in the image, in path order, for the packer -- and for a
    /// step, a read of all of it.
    #[must_use]
    pub fn entries(&self) -> &BTreeMap<String, Entry> {
        self.looking().everything = true;
        &self.entries
    }

    /// Everything below `directory`, in path order -- a read of the
    /// directory and of each entry there, and of nothing else: what a step
    /// that lists one directory declares it reads, rather than the whole
    /// image ([`Self::entries`]).
    #[must_use]
    pub fn under(&self, directory: &str) -> Vec<(&str, &Entry)> {
        let key = directory.trim_matches('/');
        let prefix = format!("{key}/");
        let found: Vec<(&str, &Entry)> = self
            .entries
            .range(prefix.clone()..)
            .take_while(|(path, _)| path.starts_with(&prefix))
            .map(|(path, entry)| (path.as_str(), entry))
            .collect();
        let mut looking = self.looking();
        looking.paths.insert(key.to_owned());
        looking
            .paths
            .extend(found.iter().map(|(path, _)| (*path).to_owned()));
        found
    }
    /// The record of what was read, whoever held it last: nothing that holds
    /// it can panic.
    fn looking(&self) -> std::sync::MutexGuard<'_, Looked> {
        self.looked_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Everything in the image, taken rather than copied: for a tree that is
    /// handed on whole, such as one put back together from the cache and then
    /// held to [`Self::seeded`]'s checks.
    #[must_use]
    pub fn into_entries(self) -> BTreeMap<String, Entry> {
        self.entries
    }

    /// The bytes of every regular file's contents: what the tree holds in
    /// memory of what it carries, the files' own bytes. Read without
    /// counting as a read of the tree.
    #[must_use]
    pub fn file_bytes(&self) -> u64 {
        (self.entries.values())
            .map(|entry| match &entry.content {
                Content::File(contents) => u64::try_from(contents.len()).unwrap_or(u64::MAX),
                Content::Directory | Content::Symlink(_) | Content::HardLink(_) => 0,
            })
            .fold(0, u64::saturating_add)
    }

    /// How many things are in it.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether there is nothing in it.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Write a file with its mode, owned by root.
    ///
    /// The directories above it are created if they are not there, the way a
    /// packager would expect. The mode is an argument rather than something
    /// set afterwards, because two calls are two places for one of them to be
    /// forgotten.
    ///
    /// # Errors
    ///
    /// [`Error`], naming the path as the module wrote it rather than a
    /// resolved form, because that is the one the module can go and fix.
    pub fn write(&mut self, path: &str, contents: &[u8], mode: u32) -> Result<(), Error> {
        self.put(path, Entry::file(contents, mode))
    }

    /// Put an entry at a path, whatever kind it is.
    ///
    /// The rich form (§5b): the caller says everything about the thing —
    /// owner, mode, extended attributes — and nothing about where it may go.
    ///
    /// # Errors
    ///
    /// As [`Self::write`]. A directory already at the path is refused rather
    /// than replaced: a module that turns a directory into a file has almost
    /// certainly misunderstood what is there.
    /// A file, a link or a hard link in one of systemd's directories or the
    /// kernel's is refused ([`Error::Reserved`]): what is there is the unit
    /// builder's to place ([`Self::place_unit`]) or the kernel's realisers'
    /// ([`Self::lay_kernel`]).
    pub fn put(&mut self, path: &str, entry: Entry) -> Result<(), Error> {
        self.admits(path, &entry.content)?;
        self.put_entry(path, entry).map(drop)
    }

    /// [`Self::put`] in any directory, answering the key it put `entry` at.
    fn put_entry(&mut self, path: &str, entry: Entry) -> Result<String, Error> {
        let key = self.reachable(path)?;
        match self.entries.get(&key).map(|existing| &existing.content) {
            // A module that turns a directory into a file has almost certainly
            // misunderstood what is there. A directory asked for again is the
            // directory that is there.
            Some(Content::Directory) if !matches!(entry.content, Content::Directory) => {
                return Err(Error::Occupied {
                    path: path.to_owned(),
                    what: "a directory",
                });
            }
            // A link at the destination is the classic way to have a write
            // land somewhere else, and a package is what shipped it.
            Some(Content::Symlink(target)) => {
                return Err(Error::ThroughLink {
                    path: path.to_owned(),
                    link: last(&key).to_owned(),
                    target: target.clone(),
                });
            }
            // A file, a hard link, a directory over a directory, or nothing:
            // all of them are replaced, which is what a second build does.
            _ => {}
        }
        if let Content::HardLink(target) = &entry.content {
            linked(&self.entries, path, target)?;
        }
        self.parents(&key);
        self.wrote(&key);
        self.entries.insert(key.clone(), entry);
        Ok(key)
    }

    /// What programs did to this tree somewhere else -- in the
    /// [sandbox](crate::sandbox), read back off the filesystem they ran on --
    /// put in as that filesystem has it.
    ///
    /// `gone` names what is not there any more, each path with everything
    /// under it; `kept` is what is at each path the programs left something
    /// at, a directory before what is in it -- a directory above it that
    /// neither the tree nor `kept` has is made as [`Self::write`] makes one.
    /// Where that is what was there already, nothing changes; where it is
    /// not, it is a change of the step's, and nobody's module's: what
    /// somebody else's software produced is not something a module decided
    /// to write (§12).
    ///
    /// **Systemd's directories are open to it**, as they are to the package
    /// manager whose work it puts in: no module writes through it. Clippy
    /// refuses it but where `ci/owners.tsv` grants it -- the sandbox's
    /// read-back, the root's unpacking, the build's tools, the cache, the
    /// package module's emulation of dpkg's filters -- as it refuses the
    /// tree's other
    /// doors that ask nothing of what they put in ([`Self::restore`],
    /// [`Self::seeded`], [`Self::payload`]).
    ///
    /// **A file's other names are as that filesystem keeps them.** The
    /// sandbox's is an overlay, which copies a file up to change it: the name
    /// the programs changed or took away stops being one of the file's, and
    /// the names left keep what it held -- the first of them, in path order,
    /// now the file, the others its names.
    ///
    /// # Errors
    ///
    /// [`Error`] for a record that does not describe a tree -- a path no
    /// image can hold, one below something that is not a directory, a hard
    /// link to something that is not a file -- found before anything is
    /// changed.
    pub fn undergo(&mut self, gone: &[String], kept: Vec<(String, Entry)>) -> Result<(), Error> {
        let kept: BTreeMap<String, Entry> = kept.into_iter().collect();
        // What ends up at each path this touches: nothing, or an entry.
        let mut after: BTreeMap<String, Option<Entry>> = BTreeMap::new();
        let hidden = |at: &str, after: &mut BTreeMap<String, Option<Entry>>| {
            let under = format!("{at}/");
            for (path, _) in self
                .entries
                .range(under.clone()..)
                .take_while(|(path, _)| path.starts_with(&under))
            {
                after.insert(path.clone(), None);
            }
        };
        for path in gone {
            if self.entries.contains_key(path) {
                after.insert(path.clone(), None);
            }
            hidden(path, &mut after);
        }
        // Whatever is not a directory has nothing under it.
        for (path, entry) in &kept {
            if !matches!(entry.content, Content::Directory) {
                hidden(path, &mut after);
            }
        }
        for (path, entry) in &kept {
            after.insert(path.clone(), Some(entry.clone()));
        }
        self.names_left(&mut after);
        // A directory above what is kept that neither the tree nor the
        // record names is made as a write makes one ([`Self::parents`]): a
        // package's archive need not name the directories it unpacks into.
        // One the record takes away stays away, and what is kept below it is
        // refused below. Only a name written as the image writes one implies
        // any: a badly written one is refused below by its own name, not by
        // the part above it -- `/` for a name written as a path.
        let implied: Vec<String> = after
            .iter()
            .filter(|(key, entry)| {
                entry.is_some() && key_of(&format!("/{key}")).is_ok_and(|well| well == **key)
            })
            .flat_map(|(key, _)| key.match_indices('/').map(|(at, _)| key[..at].to_owned()))
            .filter(|ancestor| {
                !after.contains_key(ancestor) && !self.entries.contains_key(ancestor)
            })
            .collect();
        for ancestor in implied {
            after.insert(ancestor, Some(Entry::directory(IMPLIED_DIRECTORY_MODE)));
        }

        // Held to what a tree is, before any of it is put in.
        let at = |path: &str| -> Option<&Entry> {
            match after.get(path) {
                Some(entry) => entry.as_ref(),
                None => self.entries.get(path),
            }
        };
        for (key, entry) in after
            .iter()
            .filter_map(|(key, entry)| Some((key, entry.as_ref()?)))
        {
            let path = format!("/{key}");
            if key_of(&path)? != *key {
                return Err(Error::Unusable {
                    path,
                    why: "a name that is not written the way the image writes names",
                });
            }
            let mut ancestors = key.match_indices('/').map(|(at, _)| &key[..at]);
            if let Some(blocked) = ancestors.find(|ancestor| {
                !at(ancestor).is_some_and(|above| matches!(above.content, Content::Directory))
            }) {
                return Err(Error::ThroughFile {
                    path,
                    part: blocked.to_owned(),
                    what: "not a directory",
                });
            }
            if let Content::HardLink(target) = &entry.content
                && !at(target).is_some_and(|file| matches!(file.content, Content::File(_)))
            {
                return Err(Error::Unlinked {
                    path,
                    target: target.clone(),
                });
            }
        }

        for (path, entry) in after {
            if self.entries.get(&path) == entry.as_ref() {
                continue;
            }
            match entry {
                None => {
                    self.entries.remove(&path);
                }
                Some(entry) => {
                    if !self.entries.contains_key(&path) && entry.content == Content::Directory {
                        self.new_directories.insert(path.clone());
                    }
                    self.entries.insert(path.clone(), entry);
                }
            }
            self.changed(&path);
        }
        Ok(())
    }

    /// Of every file a name of which [`Self::undergo`] takes or replaces, the
    /// names that are left: the first of them the file now, with what it
    /// held, the rest its names.
    fn names_left(&self, after: &mut BTreeMap<String, Option<Entry>>) {
        let mut names: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (path, entry) in &self.entries {
            if let Content::HardLink(target) = &entry.content {
                names.entry(target.as_str()).or_default().push(path);
            }
        }
        let mut moved = Vec::new();
        for (file, others) in names {
            let Some(left) = after.get(file) else {
                continue;
            };
            if left.as_ref() == self.entries.get(file) {
                continue;
            }
            let mut staying = others.into_iter().filter(|name| !after.contains_key(*name));
            let (Some(first), Some(held)) = (staying.next(), self.entries.get(file)) else {
                continue;
            };
            // The file itself -- contents, owner, mode, attributes -- under its
            // first name that is left; the others name it there.
            moved.push((first.to_owned(), Some(held.clone())));
            moved.extend(staying.map(|name| {
                let mut entry = self.entries[name].clone();
                entry.content = Content::HardLink(first.to_owned());
                (name.to_owned(), Some(entry))
            }));
        }
        after.extend(moved);
    }
    /// Put an entry back exactly as a step left it.
    ///
    /// For restoring a step's result — what the cache stored — rather than for
    /// a module deciding where to write. The checks [`Self::put`] makes are
    /// about that decision: whether a link may be followed, whether a
    /// directory may be replaced. Asking them again of a state that already
    /// existed would refuse the image for being what it was: a step that
    /// legitimately replaced `/etc/localtime` cannot have its own result put
    /// back, because what is there now is the link it wrote.
    ///
    /// The path is still checked for being one an image can hold, and
    /// nothing else: systemd's directories are open to it, so Clippy refuses
    /// it but where `ci/owners.tsv` grants it ([`Self::undergo`]).
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] for a path that is not one.
    pub fn restore(&mut self, path: &str, entry: Entry) -> Result<(), Error> {
        self.restored(path, entry).map(drop)
    }

    /// [`Self::restore`], answering the key it put `entry` at.
    fn restored(&mut self, path: &str, entry: Entry) -> Result<String, Error> {
        let key = key_of(path)?;
        self.parents(&key);
        self.changed(&key);
        self.entries.insert(key.clone(), entry);
        Ok(key)
    }

    /// Make a directory, with the directories above it.
    ///
    /// A directory that is already there keeps what it is: `base-files`'
    /// `/etc` is not replaced by a module that happens to write into it.
    ///
    /// # Errors
    ///
    /// As [`Self::write`].
    pub fn directory(&mut self, path: &str, mode: u32, owner: Owner) -> Result<(), Error> {
        let key = self.reachable(path)?;
        let occupied = |what| {
            Err(Error::Occupied {
                path: path.to_owned(),
                what,
            })
        };
        match self.entries.get(&key).map(|existing| &existing.content) {
            Some(Content::Directory) => return Ok(()),
            Some(Content::File(_)) => return occupied("a file"),
            Some(Content::Symlink(_)) => return occupied("a symbolic link"),
            Some(Content::HardLink(_)) => return occupied("a hard link"),
            None => {}
        }
        self.parents(&key);
        self.wrote(&key);
        self.entries
            .insert(key, Entry::directory(mode).owned_by(owner));
        Ok(())
    }

    /// Make a symbolic link, replacing one that is already there.
    ///
    /// The target is stored exactly as given: a link is resolved inside the
    /// finished image, where paths mean something different from here. A link
    /// that is already there is replaced, so a second build over the same tree
    /// ends where the first one did rather than failing on its own output.
    ///
    /// # Errors
    ///
    /// As [`Self::write`]: a link in one of systemd's directories enables,
    /// masks or names a unit, or runs a generator, and one in the kernel's
    /// sets it; both are refused ([`Error::Reserved`]).
    pub fn link(&mut self, path: &str, target: &str) -> Result<(), Error> {
        let entry = Entry::symlink(target);
        self.admits(path, &entry.content)?;
        self.link_entry(path, entry).map(drop)
    }

    /// [`Self::link`] in any directory, the link `entry` -- a
    /// [`Content::Symlink`] -- with its mode and owner, answering the key it
    /// made it at.
    fn link_entry(&mut self, path: &str, entry: Entry) -> Result<String, Error> {
        // The path above the link is checked; the last component is not, for
        // the same reason it is replaced -- on a second build it is this
        // link.
        let key = self.reachable(path)?;
        let occupied = |what| {
            Err(Error::Occupied {
                path: path.to_owned(),
                what,
            })
        };
        match self.entries.get(&key).map(|existing| &existing.content) {
            // The link this call is about to replace, which is what a second
            // build over the same tree finds.
            Some(Content::Symlink(_)) | None => {}
            Some(Content::Directory) => return occupied("a directory"),
            Some(Content::File(_)) => return occupied("a file"),
            Some(Content::HardLink(_)) => return occupied("a hard link"),
        }
        self.parents(&key);
        self.wrote(&key);
        self.entries.insert(key.clone(), entry);
        Ok(key)
    }

    /// Lay a realisation's patch (`atomos_composition::realise`): each of
    /// its entries at its path, in the paths' order -- a file with its
    /// bytes, a directory, each with its mode and owner, and a symbolic
    /// link with its target, as [`Self::put`], [`Self::directory`] and
    /// [`Self::link`] lay them.
    ///
    /// # Errors
    ///
    /// As [`Self::write`], naming the first path that could not be laid;
    /// what was laid before it stays. [`Error::Unusable`] for a unit said
    /// typed, which only the unit module lays.
    pub fn lay(&mut self, patch: &Patch) -> Result<(), Error> {
        for (path, entry) in patch.entries() {
            let owner = Owner::user(entry.uid, entry.gid);
            let mode = u32::from(entry.mode.bits());
            match &entry.body {
                Body::File(bytes) => {
                    self.put(
                        path.text(),
                        Entry::file(bytes.clone(), mode).owned_by(owner),
                    )?;
                }
                Body::Directory => self.directory(path.text(), mode, owner)?,
                Body::Link(target) => self.link(path.text(), target.text())?,
                Body::Unit(_) => {
                    return Err(Error::Unusable {
                        path: path.text().to_owned(),
                        why: "a unit, said typed: the unit module alone renders a unit and \
                              writes it, as it lays what is realised of its kinds",
                    });
                }
            }
        }
        Ok(())
    }

    /// Lay what the kernel's realisers made of a module instance's
    /// parameters or modules' settings (`atomos_composition`'s
    /// `realiser_sysctl`, `realiser_kmod`): each file of `patch` at its path
    /// with its mode and owner, as [`Self::put`] puts one -- the one way
    /// anything is written in the directories the kernel is set by
    /// ([`Reserved::Kernel`]), and the system file module's alone
    /// ([`KernelGrant`]).
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] for an entry outside those directories, or one
    /// that is no file -- a grant to lay the kernel's files lays nothing
    /// else -- naming it before anything is laid; otherwise as
    /// [`Self::put`], naming the first path that could not be laid.
    pub fn lay_kernel(&mut self, patch: &Patch, _: KernelGrant) -> Result<(), Error> {
        if let Some((path, why)) = patch.entries().iter().find_map(|(path, entry)| {
            let why = if Reserved::of(path.text()) != Some(Reserved::Kernel) {
                "a path outside the directories the kernel is set by: the grant to lay the \
                 kernel's files lays nothing else"
            } else if !matches!(entry.body, Body::File(_)) {
                "no file, which is all the kernel's realisers make"
            } else {
                return None;
            };
            Some((path, why))
        }) {
            return Err(Error::Unusable {
                path: path.text().to_owned(),
                why,
            });
        }
        for (path, entry) in patch.entries() {
            if let Body::File(bytes) = &entry.body {
                self.put_entry(
                    path.text(),
                    Entry::file(bytes.clone(), u32::from(entry.mode.bits()))
                        .owned_by(Owner::user(entry.uid, entry.gid)),
                )?;
            }
        }
        Ok(())
    }

    /// Read a file the image already has.
    ///
    /// `None` for a path that is not there, is not a file, or could not be
    /// reached — one answer, because every one of them means the same thing to
    /// a caller: there is nothing here to read.
    #[must_use]
    pub fn read(&self, path: &str) -> Option<&[u8]> {
        match &self.entry(path)?.content {
            Content::File(contents) => Some(contents),
            _ => None,
        }
    }

    /// The image's four account databases, read whole by their one reader
    /// ([`atomos_accounts::tables`], roadmap M3.207): an empty text where
    /// nothing is at a database's path. What every question of the build
    /// about the image's accounts and groups is asked of.
    ///
    /// # Errors
    ///
    /// [`atomos_accounts::tables::Unread`] for a database that is no file
    /// or no text, and for a line that is no entry.
    pub fn accounts(
        &self,
    ) -> Result<atomos_accounts::tables::Tables, atomos_accounts::tables::Unread> {
        use atomos_accounts::tables::{FILES, Tables, Unread};
        let mut texts: [String; 4] = Default::default();
        for (text, file) in texts.iter_mut().zip(FILES) {
            *text = match self.entry(file).map(|entry| &entry.content) {
                None => String::new(),
                Some(Content::File(bytes)) => {
                    String::from_utf8(bytes.clone()).map_err(|_| Unread::Text { file })?
                }
                Some(_) => return Err(Unread::NoFile { file }),
            };
        }
        let [passwd, group, shadow, gshadow] = &texts;
        Tables::read(passwd, group, shadow, gshadow)
    }

    /// The entry at a path, if there is one and it can be reached.
    #[must_use]
    pub fn entry(&self, path: &str) -> Option<&Entry> {
        let key = self.reachable(path).ok()?;
        // What the step has already changed it reads back as its own work;
        // what it has not is what the step was given, and that is a read.
        if !self.changed.contains(&key) {
            self.looking().paths.insert(key.clone());
        }
        self.entries.get(&key)
    }

    /// Whether something is there.
    #[must_use]
    pub fn exists(&self, path: &str) -> bool {
        self.entry(path).is_some()
    }

    /// `path` resolved through the tree's symbolic links, as the kernel
    /// resolves it on the running machine (the module's documentation, "A
    /// path read through the links"), its last component followed or kept as
    /// `last` says.
    ///
    /// What the walk reads is a read of the step's, as [`Self::entry`]'s is,
    /// whatever it answers: each link it follows, and the entry at the key
    /// it reaches or the component that ends it -- an answer that something
    /// is not there depends on it as much as one that it is.
    ///
    /// # Errors
    ///
    /// [`Unresolvable`], naming the path and what ended the walk: more links
    /// than [`MAXSYMLINKS`], a component on the way that is missing or no
    /// directory, or a link with an empty target.
    pub fn resolve(&self, path: &str, last: LastComponent) -> Result<Resolved, Unresolvable> {
        let walked = resolve_entries(&self.entries, path, last);
        let (links, reached) = match &walked {
            Ok(resolved) => (&resolved.links, Some(&resolved.key)),
            Err(
                Unresolvable::Missing {
                    links, component, ..
                }
                | Unresolvable::NotDirectory {
                    links, component, ..
                },
            ) => (links, Some(component)),
            Err(Unresolvable::Loop { links, .. } | Unresolvable::Empty { links, .. }) => {
                (links, None)
            }
        };
        let mut looking = self.looking();
        // The root is no entry, and what the step changed is its own work.
        for read in links
            .iter()
            .map(|(link, _)| link)
            .chain(reached)
            .filter(|read| !read.is_empty() && !self.changed.contains(*read))
        {
            looking.paths.insert(read.clone());
        }
        drop(looking);
        walked
    }

    /// Take a path out of the image, with everything under it.
    ///
    /// Answers how many entries went, so that a module that expected to remove
    /// something can say it found nothing. A directory takes its contents with
    /// it, because a directory removed halfway is a tree nothing can reach —
    /// the same rule the layer reader applies to a whiteout.
    ///
    /// # Errors
    ///
    /// As [`Self::write`]; and [`Error::Reserved`] where it would take
    /// away a file or a link in or above one of systemd's directories --
    /// what the unit builder placed ([`Self::placed_units`]), a drop-in
    /// that holds a package's unit to the baseline, or a package's own: a
    /// mask a package ships (`sudo.service` to `/dev/null`) taken away
    /// starts what it held back, and a package's drop-in taken away loosens
    /// its unit. What the builder placed is its own to take back
    /// ([`Self::remove_unit`]); a package's is the package manager's. And
    /// so in or above a directory the kernel is set by: a package's file of
    /// `sysctl.d` taken away undoes what it set.
    pub fn remove(&mut self, path: &str) -> Result<usize, Error> {
        let key = self.reachable(path)?;
        let reserved = self
            .doomed(&key)
            .filter(|(_, entry)| !matches!(entry.content, Content::Directory))
            .find_map(|(at, _)| Reserved::of(at));
        if let Some(class) = reserved.filter(|_| !self.payload) {
            return Err(Error::Reserved {
                path: path.to_owned(),
                class,
            });
        }
        self.remove_entries(path)
    }

    /// The entry at `key` and everything under it: the path itself, and then
    /// everything from `key/` on -- not one scan from `key`, because a
    /// sibling such as `doc-base` sorts between `doc` and `doc/`, and a scan
    /// that stopped at it would leave the contents.
    fn doomed<'tree>(
        &'tree self,
        key: &str,
    ) -> impl Iterator<Item = (&'tree String, &'tree Entry)> {
        let under = format!("{key}/");
        self.entries.get_key_value(key).into_iter().chain(
            self.entries
                .range(under.clone()..)
                .take_while(move |(path, _)| path.starts_with(&under)),
        )
    }

    /// [`Self::remove`], whatever was placed there.
    fn remove_entries(&mut self, path: &str) -> Result<usize, Error> {
        let key = self.reachable(path)?;
        let doomed: Vec<String> = self.doomed(&key).map(|(path, _)| path.clone()).collect();
        for path in &doomed {
            self.entries.remove(path);
            self.wrote(path);
        }
        Ok(doomed.len())
    }

    /// Check that every directory above a path is one, and turn the path into
    /// the key the map uses.
    ///
    /// What is *at* the path is the caller's business: every caller here does
    /// something different with what it finds, and saying so at each call site
    /// is what keeps the messages specific.
    fn reachable(&self, path: &str) -> Result<String, Error> {
        let key = key_of(path)?;
        let mut prefix = String::new();
        for part in key.split('/').take(key.matches('/').count()) {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(part);
            let through = |what| {
                Err(Error::ThroughFile {
                    path: path.to_owned(),
                    part: part.to_owned(),
                    what,
                })
            };
            match self.entries.get(&prefix).map(|entry| &entry.content) {
                Some(Content::Directory) | None => {}
                Some(Content::Symlink(target)) => {
                    return Err(Error::ThroughLink {
                        path: path.to_owned(),
                        link: part.to_owned(),
                        target: target.clone(),
                    });
                }
                Some(Content::File(_)) => return through("a file"),
                Some(Content::HardLink(_)) => return through("a hard link"),
            }
        }
        Ok(key)
    }

    /// Make sure every directory above a key is in the image.
    fn parents(&mut self, key: &str) {
        let mut prefix = String::new();
        for part in key.split('/').take(key.matches('/').count()) {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(part);
            if !self.entries.contains_key(&prefix) {
                self.entries
                    .insert(prefix.clone(), Entry::directory(IMPLIED_DIRECTORY_MODE));
                self.changed(&prefix);
                self.new_directories.insert(prefix.clone());
            }
        }
    }
}

/// The map key for a path a module wrote: absolute in, no leading slash out.
///
/// Public for whatever has to know before it changes an image that every path
/// it is about to hand over is one the image can hold — a cached layer, read
/// whole before any of it is put back.
///
/// # Errors
///
/// [`Error::Unusable`], saying why.
pub fn key_of(path: &str) -> Result<String, Error> {
    let refuse = |why| {
        Err(Error::Unusable {
            path: path.to_owned(),
            why,
        })
    };
    if !path.starts_with('/') {
        return refuse("a path inside the image is absolute; there is no working directory");
    }
    if path == "/" {
        return refuse("the image root, which is not something to write");
    }
    if path.ends_with('/') {
        return refuse("a trailing slash: this names a thing, not a directory to put it in");
    }
    let key = path.trim_start_matches('/');
    if key.split('/').any(str::is_empty) {
        return refuse("an empty component, which names nothing");
    }
    if key.split('/').any(|part| part == "." || part == "..") {
        return refuse("a `.` or `..` component; the image is not walked, it is named");
    }
    Ok(key.to_owned())
}

/// Whether a hard link's target is a file in the image, by the key it is
/// stored under.
fn linked(entries: &BTreeMap<String, Entry>, path: &str, target: &str) -> Result<(), Error> {
    match entries.get(target).map(|entry| &entry.content) {
        Some(Content::File(_)) => Ok(()),
        _ => Err(Error::Unlinked {
            path: path.to_owned(),
            target: target.to_owned(),
        }),
    }
}

/// The last component of a key, for a message about the thing itself.
fn last(key: &str) -> &str {
    key.rsplit('/').next().unwrap_or(key)
}
