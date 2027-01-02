// SPDX-License-Identifier: Apache-2.0

//! The recipe list (roadmap M24.8): every foreign source whose libraries
//! atomos's programs link, whose development files the build hosts hold
//! for building them, or whose packages an example image carries, by the
//! name it is known by, and what becomes of it -- an entry each, since a
//! source's name is a key of the list's table, which the reader takes once
//! (decision 0282).
//!
//! A source is named as an image's build record names it: by its Debian
//! source package's name today, since images are laid from Debian's
//! packages until stage B5 (decision 0300; roadmap M24.29), its grammar
//! Debian Policy 5.6.1's. Each entry says exactly one of:
//!
//! - **`recipe`**: the recipes of the line that build it -- an image's, or
//!   the toolchain's, whose passes ship into the line's root as well
//!   (glibc's `libc.so.6`, llvm-runtimes' `libgcc_s.so.1`); one source may be built
//!   by several (Debian's `linux` is the kernel's headers and the kernel),
//!   and a recipe is one source's;
//! - **`planned`**: the roadmap row that is to write its recipe, and the
//!   libraries that recipe will ship, each by its file name as a program's
//!   `DT_NEEDED` names it -- so that a library a program needs is planned
//!   before an image lacks it, never found missing when the base is laid;
//!   and, for a source the base keeps only because other sources link it,
//!   those sources (`linked_by`), each one the base keeps itself: it
//!   leaves with the last of them (GLib, which PipeWire, BlueZ and others
//!   link, the coordinator's ruling of 2026-12-29);
//! - **`replaced`**: the decision that puts atomos's own in its place, the
//!   roadmap row that builds that, and, once it exists, its crate; and the
//!   libraries atomos's programs link of it until then (the own interface
//!   library in place of GTK, libadwaita and the drawing beneath them,
//!   D-20261226-1736). While the row is below 100 the entry is not settled
//!   (the coordinator's ruling of 2026-12-29); once it is done, the entry
//!   names its crate and no library, which C-RECIPES-3 holds;
//! - **`module`**: built from its pinned source by a module's own recipe
//!   and laid by that module -- the recipe, one the build registers
//!   ([`ModuleRecipe`]: its release pinned by its content and built in the
//!   build sandbox, never a Debian package), and the libraries it ships
//!   (OpenZFS's, which the `zfs` module builds, decision 0054); and, where
//!   the line has a recipe of the same source that is to take the module's
//!   recipe's place, that recipe (`line`: OpenZFS's from its signed tag,
//!   roadmap M24.14), which builds every library the entry names and no
//!   other -- the module still lays them, and the line's recipe lays
//!   nothing until its entry says `recipe`;
//! - **`finished`**: taken finished from its project and never built, by
//!   the decision that says so -- never with the hosts' packages beside it,
//!   which are Debian's build of it: while the hosts hold them, the move to
//!   the project's release is planned (Debian's LLVM 19, M24.8);
//! - **`host`**: it stays on the build hosts and reaches no image, by the
//!   decision that keeps it there (dpkg's tools for the command line's own
//!   Debian package, decision 0069);
//! - **`left_out`**: an image's packages bring it today and no image laid
//!   from the line's recipes will, for a reason of the format's one
//!   vocabulary of justification ([`Reason`]): a decision; a roadmap row
//!   -- the one whose recipe leaves it out by a switch, whose own program
//!   takes its place, or M24.29 for Debian's own machinery of packages,
//!   which the exit leaves behind --; or a measurement. Never a departure
//!   from a decision still open, which leaves nothing out until its owner
//!   rules, nor an upstream's citation, which names a line of a release
//!   the list names none of; and never with a package of the hosts beside
//!   it, whose development files a program is built against.
//!
//! Beside it, **`asked`**: for a source left out or replaced, the examples
//! that still ask for one of its packages by name, and the brief that
//! changes them -- an entry that reads as settled while an example
//! contradicts it is refused by the effect stage (C-RECIPES-4).
//!
//! And **`development`**: the build hosts' packages that carry its
//! headers, its links or its tools today, each a package row of
//! `ci/tools.tsv`, which the base's SDK takes off the hosts once its
//! recipe builds them (M24.8, item 3). A package is one source's.
//!
//! **What the list answers is which source provides a library**
//! ([`RecipeList::provider`]): the source whose recipe ships a file by that
//! name, or whose plan or module's recipe names it. Two sources never name
//! one library: the list is refused where they would. A replaced source
//! provides none (the coordinator's ruling of 2026-12-29): the libraries
//! atomos's programs link of it until its replacement stands are awaited
//! ([`RecipeList::unbuilt`]), and once it stands its entry names none, so
//! that a program that still links one lacks it
//! ([`RecipeList::unprovided`]). A program of atomos's that needs a library no source provides is
//! one whose base would lack it -- archreview-r23 §7 found Giac and its
//! libraries missing from the first list of the base -- and
//! [`RecipeList::unprovided`] names each such library; the effect stage
//! holds every program of atomos's that ships to it, each program's
//! `DT_NEEDED` read by the one reader of ELF (`atomos_elf`).
//!
//! **Every source an example image carries has its entry**
//! ([`RecipeList::unlisted`]): the effect stage reads every build record of
//! every example it builds, by the build's own reader of its records, and
//! fails naming each source the list says nothing of (archreview-r43: of
//! the sources four real images carried, 142 had no disposition). A plan
//! or a replacement of such a source need name no library.
//!
//! **A module's library is provided only on an image its module is on:**
//! the module that builds its recipe lays it, and an image without that
//! module has no file of it, whatever its programs need
//! ([`ModuleRecipe::module`]). So what the base provides is asked of an
//! image -- its programs' needs, and the modules on it -- never of a
//! program alone: atomos-pools needs OpenZFS's libraries, which the `zfs`
//! module lays, and an image that carried the program without the module
//! would fail at its start. Every other source's library is asked of the
//! base as a whole, on every image alike: which of Debian's packages an
//! image takes is the archive's resolution, which nothing here reads, until
//! images are laid from the line's recipes (roadmap M24.29).
//!
//! **A planned library counts as provided, until the base is laid** (the
//! coordinator's ruling of 2026-12-27 on M24.8): the list says what the
//! base is to have, and a plan names its row. Those libraries no recipe of
//! the line ships yet, and those a replacement still to stand takes away,
//! are each program's [`RecipeList::unbuilt`]; the effect stage prints them by
//! program, and their number may only fall
//! (`atomos_base_line::UNBUILT`). A module's library is provided on an
//! image its module is on, and never unbuilt: its recipe builds it today,
//! from its pin, and the number is what still comes from Debian. From the
//! first image laid from the recipes (`atomos_engine::base::lay`'s first
//! caller), a planned library is no provider. What such an image has is
//! the loader's to say as well: laying atomos's programs into it refuses
//! one whose library its recipes did not lay
//! (`atomos_engine::deliver::loadable`, by the one reader's search). And
//! the list holds a program's own needs, not its libraries' needs: those
//! are their recipes' work, and the loader's search, which follows every
//! library's own `DT_NEEDED`, finds one missing as it finds a program's.

use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::Deserialize;

use super::Recipe;
use super::reason::{Decision, Reason, Row};
use super::value::{Name, Sha256};

/// Why a text is not a value of the list: each a sentence that names the
/// text and what the value takes, for the reader to place at its line.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// No [`Source`] or [`Package`]: no name Debian Policy 5.6.1 allows.
    #[error(
        "{0:?} is no package's name: lower-case letters, digits, + - and ., beginning with a \
         letter or a digit, at least two characters (Debian Policy 5.6.1)"
    )]
    Package(String),
    /// No [`Library`].
    #[error(
        "{0:?} is no library's file name: a stem of letters, digits and _ + . -, then .so, \
         then its version's numbers each after a dot, as DT_NEEDED names a library"
    )]
    Library(String),
    /// An entry of none, or more than one, of the kinds.
    #[error(
        "an entry says what becomes of its source by exactly one of recipe, planned, replaced, \
         module, finished, host or left_out"
    )]
    NotOneKind,
    /// A recipe entry that names no recipe.
    #[error("a recipe entry names the recipes that build its source: one at least")]
    NoRecipe,
    /// A module entry that names no library: what its recipe ships is what
    /// it is in the list for.
    #[error("a module entry names the libraries its module's recipe ships: one at least")]
    NoLibrary,
    /// A source left out for a departure from a decision its owner has
    /// not ruled: no disposition until the owner does.
    #[error(
        "a source is left out by a decision, a roadmap row or a measurement: a departure from \
         {0}, still open, leaves nothing out until its owner rules"
    )]
    Undecided(String),
    /// A source left out by an upstream's citation, which names a line of
    /// a release: the list names no release to read it at.
    #[error(
        "a source is left out by a decision, a roadmap row or a measurement: an upstream's \
         citation names a line of a release, and the list names none"
    )]
    Uncited,
    /// A left-out entry that names development packages of the hosts: a
    /// program is built against those, so an image laid from the recipes
    /// needs what it links -- a plan.
    #[error(
        "a left_out entry names no development package: a program is built against the hosts' \
         development files, so the source is planned, with its row"
    )]
    LeftOutOnHosts,
    /// A finished entry that names development packages of the hosts:
    /// those are Debian's build of the source, not its project's, so its
    /// move to its project's release is still to come -- a plan.
    #[error(
        "a finished entry names no development package: the hosts' packages are Debian's build, \
         so the move to the project's release is planned, with its row"
    )]
    FinishedOnHosts,
    /// A planned entry that says it is kept for the sources that link it,
    /// and names none.
    #[error(
        "a planned entry's linked_by names the sources that link it, one at least: with the last \
         of them it leaves"
    )]
    NoLinker,
    /// An entry that says which examples still ask for it, where none can
    /// contradict it -- or that names none.
    #[error(
        "asked names, for a source left out or replaced, the examples that still ask for it, one \
         at least, and the brief that changes them"
    )]
    Asked,
    /// A recipe, a library or a development package an entry names twice.
    #[error("{0} is named twice in one entry: an entry names each once")]
    Repeated(String),
}

/// A package's name, as Debian Policy 5.6.1 allows one: a source's, or a
/// build host's package's.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct Package(String);

impl Package {
    /// The name as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Package {
    type Error = Malformed;

    fn try_from(text: String) -> Result<Self, Malformed> {
        if atomos_debian::name::allowed(&text) {
            Ok(Self(text))
        } else {
            Err(Malformed::Package(text))
        }
    }
}

impl Borrow<str> for Package {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Package {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A source, by its name: a [`Package`]'s grammar.
pub type Source = Package;

/// A shared library's file name, as a program's `DT_NEEDED` names it and
/// as a recipe installs it: a stem, `.so`, and its version's numbers, each
/// after a dot -- `libc.so.6`, `ld-linux-x86-64.so.2`, `libgtk-4.so.1`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct Library(String);

impl Library {
    /// The file name as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Library {
    type Error = Malformed;

    fn try_from(text: String) -> Result<Self, Malformed> {
        if is_library(&text) {
            Ok(Self(text))
        } else {
            Err(Malformed::Library(text))
        }
    }
}

impl Borrow<str> for Library {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Library {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Whether `name` is a shared library's file name: a stem of ASCII
/// letters, digits and `_ + . -`, `.so`, and none or more numbers, each
/// after a dot -- at whichever `.so` that holds, so that a stem may hold
/// one itself.
fn is_library(name: &str) -> bool {
    let stem_valid = |stem: &str| {
        !stem.is_empty()
            && stem.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'+' | b'.' | b'-')
            })
    };
    let version_valid = |version: &str| {
        version.is_empty()
            || version.strip_prefix('.').is_some_and(|numbers| {
                numbers.split('.').all(|number| {
                    !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
                })
            })
    };
    name.match_indices(".so")
        .any(|(at, so)| stem_valid(&name[..at]) && version_valid(&name[at + so.len()..]))
}

/// What becomes of a source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Disposition {
    /// These recipes of the line build it, one at least.
    Recipe(Vec<Name>),
    /// A roadmap row is to write its recipe, which will ship these
    /// libraries.
    Planned {
        /// The row.
        row: Row,
        /// The libraries the recipe will ship.
        libraries: Vec<Library>,
        /// The sources the base keeps it for, which link it: none where it
        /// is kept for its own sake.
        linked_by: Vec<Source>,
    },
    /// Atomos's own takes its place, by this decision, built by this row;
    /// atomos's programs link these libraries of it until then.
    Replaced {
        /// The decision.
        decision: Decision,
        /// The roadmap row that builds the replacement: while it is below
        /// 100, the entry is not settled.
        row: Row,
        /// The replacement's crate, once it exists.
        replacement: Option<Name>,
        /// The libraries atomos's programs link of it.
        libraries: Vec<Library>,
    },
    /// A module's own recipe builds it from its pinned source, and that
    /// module lays these libraries of it: provided, and built today.
    Module {
        /// The module's recipe, one the build registers ([`ModuleRecipe`]).
        recipe: Name,
        /// The line's recipe of the same source, where the line has one:
        /// it builds every library of [`Disposition::Module::libraries`]
        /// and no other, and lays none while the module's recipe stands.
        line: Option<Name>,
        /// The libraries the recipe ships.
        libraries: Vec<Library>,
    },
    /// Taken finished from its project, by this decision.
    Finished(Decision),
    /// It stays on the build hosts and reaches no image, by this decision.
    Host(Decision),
    /// An image's packages bring it today, and no image laid from the
    /// line's recipes will: no recipe builds it, for this reason -- a
    /// decision, a roadmap row or a measurement, never a departure still
    /// open.
    LeftOut(Reason),
}

/// One source's entry.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawEntry")]
pub struct Entry {
    /// What becomes of it.
    pub disposition: Disposition,
    /// The build hosts' packages of its development files, each a package
    /// row of `ci/tools.tsv`.
    pub development: Vec<Package>,
    /// The examples that still ask for one of its packages, though it is
    /// left out or replaced: none where no example contradicts it. An entry
    /// that names one is not settled (the coordinator's ruling of
    /// 2026-12-29).
    pub asked: Option<Asked>,
}

/// The examples that ask for a source's package although the list takes
/// the source away, and the brief that changes them.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Asked {
    /// The examples, each by its directory's name under `examples/`.
    pub examples: Vec<Name>,
    /// The brief that changes them.
    pub brief: Name,
}

impl Asked {
    /// Whether the example `example` is one of those that still ask.
    #[must_use]
    pub fn by(&self, example: &str) -> bool {
        self.examples
            .iter()
            .any(|asking| asking.as_str() == example)
    }
}

/// A planned recipe, as written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPlanned {
    row: Row,
    #[serde(default)]
    libraries: Vec<Library>,
    linked_by: Option<Vec<Source>>,
}

/// A replacement, as written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReplaced {
    decision: Decision,
    row: Row,
    #[serde(rename = "crate")]
    replacement: Option<Name>,
    #[serde(default)]
    libraries: Vec<Library>,
}

/// A module's recipe, as written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawModule {
    recipe: Name,
    line: Option<Name>,
    #[serde(default)]
    libraries: Vec<Library>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntry {
    recipe: Option<Vec<Name>>,
    planned: Option<RawPlanned>,
    replaced: Option<RawReplaced>,
    module: Option<RawModule>,
    finished: Option<Decision>,
    host: Option<Decision>,
    left_out: Option<Reason>,
    #[serde(default)]
    development: Vec<Package>,
    asked: Option<Asked>,
}

impl TryFrom<RawEntry> for Entry {
    type Error = Malformed;

    fn try_from(raw: RawEntry) -> Result<Self, Malformed> {
        let recipes = raw.recipe.iter().flatten().map(Name::as_str);
        let libraries = (raw.planned.iter().flat_map(|planned| &planned.libraries))
            .chain(raw.replaced.iter().flat_map(|replaced| &replaced.libraries))
            .chain(raw.module.iter().flat_map(|module| &module.libraries))
            .map(Library::as_str);
        let linkers = raw
            .planned
            .iter()
            .flat_map(|planned| planned.linked_by.iter().flatten())
            .map(Package::as_str);
        let examples = raw.asked.iter().flat_map(|asked| &asked.examples);
        if let Some(repeated) = first_repeated(recipes)
            .or_else(|| first_repeated(libraries))
            .or_else(|| first_repeated(raw.development.iter().map(Package::as_str)))
            .or_else(|| first_repeated(linkers))
            .or_else(|| first_repeated(examples.map(Name::as_str)))
        {
            return Err(Malformed::Repeated(repeated.to_owned()));
        }
        if raw.asked.as_ref().is_some_and(|asked| {
            asked.examples.is_empty() || (raw.left_out.is_none() && raw.replaced.is_none())
        }) {
            return Err(Malformed::Asked);
        }
        let disposition = match (
            raw.recipe,
            raw.planned,
            raw.replaced,
            raw.module,
            raw.finished,
            raw.host,
            raw.left_out,
        ) {
            (Some(recipes), None, None, None, None, None, None) => {
                if recipes.is_empty() {
                    return Err(Malformed::NoRecipe);
                }
                Disposition::Recipe(recipes)
            }
            (None, Some(planned), None, None, None, None, None) => {
                if planned.linked_by.as_ref().is_some_and(Vec::is_empty) {
                    return Err(Malformed::NoLinker);
                }
                Disposition::Planned {
                    row: planned.row,
                    libraries: planned.libraries,
                    linked_by: planned.linked_by.unwrap_or_default(),
                }
            }
            (None, None, Some(replaced), None, None, None, None) => Disposition::Replaced {
                decision: replaced.decision,
                row: replaced.row,
                replacement: replaced.replacement,
                libraries: replaced.libraries,
            },
            (None, None, None, Some(module), None, None, None) => {
                if module.libraries.is_empty() {
                    return Err(Malformed::NoLibrary);
                }
                Disposition::Module {
                    recipe: module.recipe,
                    line: module.line,
                    libraries: module.libraries,
                }
            }
            (None, None, None, None, Some(decision), None, None) => {
                if !raw.development.is_empty() {
                    return Err(Malformed::FinishedOnHosts);
                }
                Disposition::Finished(decision)
            }
            (None, None, None, None, None, Some(decision), None) => Disposition::Host(decision),
            (None, None, None, None, None, None, Some(reason)) => {
                match &reason {
                    Reason::Open(decision) => {
                        return Err(Malformed::Undecided(decision.as_str().to_owned()));
                    }
                    Reason::Upstream(_) => return Err(Malformed::Uncited),
                    Reason::Decision(_) | Reason::Row(_) | Reason::Measurement(_) => {}
                }
                if !raw.development.is_empty() {
                    return Err(Malformed::LeftOutOnHosts);
                }
                Disposition::LeftOut(reason)
            }
            _ => return Err(Malformed::NotOneKind),
        };
        Ok(Self {
            disposition,
            development: raw.development,
            asked: raw.asked,
        })
    }
}

/// The first of `names` that comes again among them: none where each is
/// one.
fn first_repeated<'a>(names: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    let mut seen = std::collections::BTreeSet::new();
    names.into_iter().find(|name| !seen.insert(*name))
}

/// Why the list contradicts the line it is read against: each a sentence
/// that names the entries.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Contradiction {
    /// An entry names a recipe the line does not have.
    #[error("{entry}: the line has no recipe {recipe}")]
    NoSuchRecipe {
        /// The entry's source.
        entry: Source,
        /// The recipe it names.
        recipe: Name,
    },
    /// Two sources whose entries name one recipe: a recipe builds one
    /// source.
    #[error("the recipe {recipe} is named by {first} and by {second}: a recipe is one source's")]
    RecipeTwice {
        /// The recipe.
        recipe: Name,
        /// The source that names it first, in the order of the sources'
        /// names.
        first: Source,
        /// The other.
        second: Source,
    },
    /// A module entry names a recipe the build registers none of: no recipe
    /// of a module, pinned by its release's content and built in the build
    /// sandbox -- a Debian package, say, which is no module's recipe.
    #[error(
        "{entry}: {recipe} is no module's recipe the build registers, built from a release \
         pinned by its content in the build sandbox: a Debian package is none"
    )]
    NoSuchModuleRecipe {
        /// The entry's source.
        entry: Source,
        /// The recipe it names.
        recipe: Name,
    },
    /// A module entry's recipe of the line builds other libraries than the
    /// entry names: the module's recipe and the line's build another
    /// release, or one of them builds more.
    #[error(
        "{entry}: the line's recipe {recipe} builds other libraries than the entry names -- it \
         lacks [{missing}] and builds [{more}] besides: the line's recipe of a module's source \
         builds every library the module's recipe ships, and no other"
    )]
    LineBuildsOther {
        /// The entry's source.
        entry: Source,
        /// The line's recipe it names.
        recipe: Name,
        /// The libraries the entry names that the recipe builds not, a
        /// comma apart.
        missing: String,
        /// The libraries the recipe builds that the entry names not, a
        /// comma apart.
        more: String,
    },
    /// A recipe of the line that no entry names: a source the list lacks.
    #[error("the line's recipe {0} is no source's of the list: an entry says recipe: {0}")]
    RecipeUnlisted(Name),
    /// Two sources name one library, or ship it.
    #[error("{library} is named by {first} and by {second}: a library is one source's")]
    LibraryTwice {
        /// The library.
        library: Library,
        /// The source that provides it first, in the order of the sources'
        /// names.
        first: Source,
        /// The other.
        second: Source,
    },
    /// A planned entry kept for the sources that link it names one the
    /// base does not keep: a source with no entry, or one left out,
    /// replaced, finished or kept on the hosts, which links nothing of an
    /// image laid from the recipes.
    #[error(
        "{entry} is planned for the sources that link it, and {linker} is none the base keeps: \
         {entry} stays for {still}, and leaves with the last of them"
    )]
    LinkerLeaves {
        /// The planned entry's source.
        entry: Source,
        /// The source that leaves.
        linker: Source,
        /// Those of its linkers the base keeps, a comma apart: none where
        /// it leaves.
        still: String,
    },
    /// Two sources name one development package.
    #[error(
        "the development package {package} is named by {first} and by {second}: a package is \
         one source's"
    )]
    DevelopmentTwice {
        /// The package.
        package: Package,
        /// The source that names it first, in the order of the sources'
        /// names.
        first: Source,
        /// The other.
        second: Source,
    },
}

/// Why the list is refused: the line's recipes or its modules' are, its
/// text is no list, or it contradicts the line.
#[derive(Debug, thiserror::Error)]
pub enum Refused {
    /// A recipe of the line it is held to is refused.
    #[error(transparent)]
    Line(#[from] super::Refused),
    /// A module's recipe it is held to is none: no name, or no pin.
    #[error("a module's recipe of the line is refused")]
    Module(#[from] super::value::Malformed),
    /// Its text is no list.
    #[error("the recipe list is refused")]
    Read(#[source] Box<atomos_yaml::Error>),
    /// It contradicts the line.
    #[error("the recipe list contradicts the line")]
    Contradiction(#[from] Contradiction),
}

/// The recipe list, read and held to the line's recipes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipeList {
    entries: BTreeMap<Source, Entry>,
    /// Each library an entry names or its recipe ships, by its file name,
    /// with its source.
    sources: BTreeMap<Library, Source>,
    /// The libraries of a replaced source: none of them provided.
    replaced: BTreeSet<Library>,
    /// Each library a module's recipe builds, with the module that lays
    /// it: provided only on an image that module is on.
    laid_by: BTreeMap<Library, &'static str>,
    /// The libraries no recipe of the line ships yet: a plan's, and those a
    /// replacement still to stand takes away -- every one a replaced entry
    /// names --; never a module's.
    unbuilt: BTreeSet<Library>,
    /// Each development package an entry names, by its name.
    developers: BTreeMap<Package, Source>,
}

impl RecipeList {
    /// Each entry, by its source, in the order of their names.
    #[must_use]
    pub fn entries(&self) -> &BTreeMap<Source, Entry> {
        &self.entries
    }

    /// The source whose entry names the library `library`, or whose recipe
    /// ships it, whatever becomes of it: none where no source's does.
    #[must_use]
    pub fn source_of(&self, library: &str) -> Option<&Source> {
        self.sources.get(library)
    }

    /// The source that provides the library `library`: none where no
    /// recipe of the line ships it, no planned recipe will and no module's
    /// recipe builds it -- and where its source is replaced.
    #[must_use]
    pub fn provider(&self, library: &str) -> Option<&Source> {
        self.source_of(library)
            .filter(|_| !self.replaced.contains(library))
    }

    /// The module that lays the library `library`, by its name, where a
    /// module's recipe builds it ([`ModuleRecipe::module`]): none for a
    /// library of any other source, and for one no source provides.
    #[must_use]
    pub fn laid_by(&self, library: &str) -> Option<&'static str> {
        self.laid_by.get(library).copied()
    }

    /// The libraries of `needed` an image lacks whose modules are those
    /// `on_image` holds for, each module asked by its name, in their order:
    /// those no source provides and no replacement still to stand takes
    /// away -- a replaced entry names a library only until then --, and
    /// each a module lays that is not on the image ([`Self::laid_by`]).
    /// None where the base and the image's modules provide, or the base is
    /// yet to stop needing, every one.
    pub fn unprovided<'a>(
        &self,
        needed: impl IntoIterator<Item = &'a str>,
        on_image: impl Fn(&str) -> bool,
    ) -> Vec<&'a str> {
        needed
            .into_iter()
            .filter(|library| {
                (self.provider(library).is_none() && !self.unbuilt.contains(*library))
                    || self
                        .laid_by(library)
                        .is_some_and(|module| !on_image(module))
            })
            .collect()
    }

    /// The libraries of `needed` no recipe of the line ships yet -- a
    /// plan's, or one a replacement still to stand takes away --, in their
    /// order.
    pub fn unbuilt<'a>(&self, needed: impl IntoIterator<Item = &'a str>) -> Vec<&'a str> {
        needed
            .into_iter()
            .filter(|library| self.unbuilt.contains(*library))
            .collect()
    }

    /// The sources of `carried` the list has no entry for, in their order:
    /// none where it says what becomes of each -- every source an example
    /// image's build record names ([`Disposition`]).
    pub fn unlisted<'a>(&self, carried: impl IntoIterator<Item = &'a str>) -> Vec<&'a str> {
        carried
            .into_iter()
            .filter(|source| !self.entries.contains_key(*source))
            .collect()
    }

    /// The sources of `asked`, those the example `example` asks for a
    /// package of by name, whose entry takes them away -- left out or
    /// replaced -- and does not say the example still asks (its `asked`),
    /// in their order: none where the list contradicts no ask.
    pub fn unoffered<'a>(
        &self,
        example: &str,
        asked: impl IntoIterator<Item = &'a str>,
    ) -> Vec<&'a str> {
        asked
            .into_iter()
            .filter(|source| {
                self.entries.get(*source).is_some_and(|entry| {
                    matches!(
                        entry.disposition,
                        Disposition::LeftOut(_) | Disposition::Replaced { .. }
                    ) && !entry.asked.as_ref().is_some_and(|asked| asked.by(example))
                })
            })
            .collect()
    }

    /// The sources whose entry says the example `example` still asks for
    /// them, of which `asked`, those it asks for, holds none: an entry that
    /// reads as unsettled for an ask no longer made.
    pub fn no_longer_asked<'a>(
        &self,
        example: &str,
        asked: impl IntoIterator<Item = &'a str>,
    ) -> Vec<&Source> {
        let asked: BTreeSet<&str> = asked.into_iter().collect();
        self.entries
            .iter()
            .filter(|(source, entry)| {
                entry
                    .asked
                    .as_ref()
                    .is_some_and(|asking| asking.by(example))
                    && !asked.contains(source.as_str())
            })
            .map(|(source, _)| source)
            .collect()
    }

    /// The source whose entry names the build hosts' development package
    /// `package`: none where no entry does.
    #[must_use]
    pub fn developed_by(&self, package: &str) -> Option<&Source> {
        self.developers.get(package)
    }
}

/// A recipe of a module of the build's, which a `module` entry may name:
/// one of the build facility's closed list (`atomos_modulekit::recipes`),
/// which builds its source in the build sandbox from a release pinned by
/// its content, and whose module lays what it ships. Made only with that
/// pin, so that no Debian package, which the archive's state names and no
/// pin of its own, is one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleRecipe {
    /// Its name, as an entry names it.
    pub name: Name,
    /// The module that builds it and lays what it ships, by its name as the
    /// configuration and the registry call it (`atomos_modulekit`'s
    /// `ModuleId`): the module an image has on it for its libraries to be
    /// there.
    pub module: &'static str,
    /// The SHA-256 its release is pinned to.
    pub release: Sha256,
}

impl ModuleRecipe {
    /// The recipe `name`, which the module called `module` builds and
    /// lays, of the release whose SHA-256 is `release`, in hexadecimal.
    ///
    /// # Errors
    ///
    /// [`super::value::Malformed`]: no name of a recipe, or no SHA-256.
    pub fn new(
        name: &str,
        module: &'static str,
        release: &str,
    ) -> Result<Self, super::value::Malformed> {
        Ok(Self {
            name: Name::try_from(name.to_owned())?,
            module,
            release: Sha256::try_from(release.to_owned())?,
        })
    }
}

/// The recipe list `text`, held to `recipes`, every recipe of the line laid
/// out by `layout` -- an image's and the toolchain's -- and to `modules`,
/// every module's recipe the build registers: each entry's recipe one of
/// them, each recipe of the line some entry's, and each library and
/// development package one source's. A recipe's libraries are the files
/// and links it ships in the line's library directory whose names are a
/// library's ([`Library`]), as a loader finds them by name; a module's
/// recipe's, those its entry names.
///
/// # Errors
///
/// [`Refused::Read`], at the line and column of what is no list;
/// [`Refused::Contradiction`], for the first entry, in the order of the
/// sources' names, that contradicts the line.
pub fn read(
    text: &str,
    recipes: &[Recipe],
    modules: &[ModuleRecipe],
    layout: &crate::Layout,
) -> Result<RecipeList, Refused> {
    let entries: BTreeMap<Source, Entry> =
        atomos_yaml::read(text).map_err(|cause| Refused::Read(Box::new(cause)))?;
    let by_name: BTreeMap<&str, &Recipe> = recipes
        .iter()
        .map(|recipe| (recipe.name.as_str(), recipe))
        .collect();
    let mut sources: BTreeMap<Library, Source> = BTreeMap::new();
    let mut replaced: BTreeSet<Library> = BTreeSet::new();
    let mut laid_by: BTreeMap<Library, &'static str> = BTreeMap::new();
    let mut unbuilt: BTreeSet<Library> = BTreeSet::new();
    let mut developers: BTreeMap<Package, Source> = BTreeMap::new();
    let mut named: BTreeMap<&str, &Source> = BTreeMap::new();
    let mut modules_named: BTreeMap<&str, &Source> = BTreeMap::new();
    for (source, entry) in &entries {
        let provided: Vec<Library> = match &entry.disposition {
            Disposition::Recipe(builders) => {
                let mut provided = Vec::new();
                for recipe in builders {
                    let built = named_once(source, recipe, &by_name, &mut named)?;
                    provided.extend(shipped(built, layout));
                }
                provided
            }
            Disposition::Planned {
                libraries,
                linked_by,
                ..
            } => {
                linkers_kept(source, linked_by, &entries)?;
                unbuilt.extend(libraries.iter().cloned());
                libraries.clone()
            }
            Disposition::Replaced { libraries, .. } => {
                replaced.extend(libraries.iter().cloned());
                unbuilt.extend(libraries.iter().cloned());
                libraries.clone()
            }
            Disposition::Module {
                recipe,
                line,
                libraries,
            } => {
                let Some(registered) = modules.iter().find(|module| module.name == *recipe) else {
                    return Err(Contradiction::NoSuchModuleRecipe {
                        entry: source.clone(),
                        recipe: recipe.clone(),
                    }
                    .into());
                };
                if let Some(first) = modules_named.insert(recipe.as_str(), source) {
                    return Err(Contradiction::RecipeTwice {
                        recipe: recipe.clone(),
                        first: first.clone(),
                        second: source.clone(),
                    }
                    .into());
                }
                if let Some(line) = line {
                    let built = named_once(source, line, &by_name, &mut named)?;
                    builds_the_module_s(source, built, libraries, layout)?;
                }
                laid_by.extend(
                    libraries
                        .iter()
                        .map(|library| (library.clone(), registered.module)),
                );
                libraries.clone()
            }
            Disposition::Finished(_) | Disposition::Host(_) | Disposition::LeftOut(_) => Vec::new(),
        };
        each_one_source_s((source, entry), provided, (&mut sources, &mut developers))?;
    }
    if let Some(unlisted) = recipes
        .iter()
        .find(|recipe| !named.contains_key(recipe.name.as_str()))
    {
        return Err(Contradiction::RecipeUnlisted(unlisted.name.clone()).into());
    }
    Ok(RecipeList {
        entries,
        sources,
        replaced,
        laid_by,
        unbuilt,
        developers,
    })
}

/// The line's recipe `recipe`, which the entry `source` names, taken into
/// `named`: each recipe one source's.
///
/// # Errors
///
/// [`Contradiction::NoSuchRecipe`] where the line has none of that name;
/// [`Contradiction::RecipeTwice`] where another entry named it first.
fn named_once<'a>(
    source: &'a Source,
    recipe: &'a Name,
    by_name: &BTreeMap<&str, &'a Recipe>,
    named: &mut BTreeMap<&'a str, &'a Source>,
) -> Result<&'a Recipe, Contradiction> {
    let Some(built) = by_name.get(recipe.as_str()) else {
        return Err(Contradiction::NoSuchRecipe {
            entry: source.clone(),
            recipe: recipe.clone(),
        });
    };
    if let Some(first) = named.insert(recipe.as_str(), source) {
        return Err(Contradiction::RecipeTwice {
            recipe: recipe.clone(),
            first: first.clone(),
            second: source.clone(),
        });
    }
    Ok(built)
}

/// That `line`, the line's recipe of the module entry `source`, builds in
/// the line's library directory every library of `libraries` and no other:
/// each file and link there whose name is a library's, of its runtime and
/// its development part alike -- the unversioned link a compiler reads as
/// much as the one the loader finds, as the module's recipe ships both.
///
/// # Errors
///
/// [`Contradiction::LineBuildsOther`], naming what it lacks and what it
/// builds besides.
fn builds_the_module_s(
    source: &Source,
    line: &Recipe,
    libraries: &[Library],
    layout: &crate::Layout,
) -> Result<(), Contradiction> {
    let built: BTreeSet<Library> = (line.outputs.all())
        .filter(|output| !matches!(output.kind, crate::outputs::Kind::Directory))
        .filter_map(|output| {
            let (parent, name) = output.path.as_str().rsplit_once('/')?;
            (parent == layout.libraries).then_some(name)
        })
        .filter_map(|name| Library::try_from(name.to_owned()).ok())
        .collect();
    let missing: Vec<&str> = (libraries.iter())
        .filter(|library| !built.contains(*library))
        .map(Library::as_str)
        .collect();
    let more: Vec<&str> = (built.iter())
        .filter(|library| !libraries.contains(library))
        .map(Library::as_str)
        .collect();
    if missing.is_empty() && more.is_empty() {
        Ok(())
    } else {
        Err(Contradiction::LineBuildsOther {
            entry: source.clone(),
            recipe: line.name.clone(),
            missing: missing.join(", "),
            more: more.join(", "),
        })
    }
}

/// That each library of `provided` and each development package `entry`
/// names is no other source's than `source`'s, taken into `sources` and
/// `developers`.
///
/// # Errors
///
/// [`Contradiction::LibraryTwice`] or [`Contradiction::DevelopmentTwice`],
/// for the first that another source's entry took before.
fn each_one_source_s(
    (source, entry): (&Source, &Entry),
    provided: Vec<Library>,
    (sources, developers): (
        &mut BTreeMap<Library, Source>,
        &mut BTreeMap<Package, Source>,
    ),
) -> Result<(), Contradiction> {
    for library in provided {
        if let Some(first) = sources.get(&library) {
            return Err(Contradiction::LibraryTwice {
                library,
                first: first.clone(),
                second: source.clone(),
            });
        }
        sources.insert(library, source.clone());
    }
    for package in &entry.development {
        if let Some(first) = developers.insert(package.clone(), source.clone()) {
            return Err(Contradiction::DevelopmentTwice {
                package: package.clone(),
                first,
                second: source.clone(),
            });
        }
    }
    Ok(())
}

/// That the base keeps each source of `linked_by`, those the planned
/// `source` is kept for.
///
/// # Errors
///
/// [`Contradiction::LinkerLeaves`], for the first that leaves, naming
/// those that stay.
fn linkers_kept(
    source: &Source,
    linked_by: &[Source],
    entries: &BTreeMap<Source, Entry>,
) -> Result<(), Contradiction> {
    let Some(leaving) = linked_by.iter().find(|linker| !kept(entries, linker)) else {
        return Ok(());
    };
    let still: Vec<&str> = linked_by
        .iter()
        .filter(|linker| kept(entries, linker))
        .map(Package::as_str)
        .collect();
    Err(Contradiction::LinkerLeaves {
        entry: source.clone(),
        linker: leaving.clone(),
        still: if still.is_empty() {
            "none".to_owned()
        } else {
            still.join(", ")
        },
    })
}

/// Whether the base keeps `source`: its entry builds it by a recipe, plans
/// its recipe or lays it by a module's.
fn kept(entries: &BTreeMap<Source, Entry>, source: &Source) -> bool {
    entries.get(source).is_some_and(|entry| {
        matches!(
            entry.disposition,
            Disposition::Recipe(_) | Disposition::Planned { .. } | Disposition::Module { .. }
        )
    })
}

/// The libraries `recipe` ships to the loader's search: each file and link
/// of its runtime part in the line's library directory whose name is a
/// library's file name ([`super::outputs::Outputs::named_in`]), as the
/// loader finds it by a `DT_NEEDED` name. A library below a directory of
/// its own provides nothing here, by one rule: systemd's
/// `libsystemd-shared`, in a directory installed whole, which only
/// systemd's own programs load, from their `RUNPATH`; Chromium's own
/// `libvulkan.so.1`, in Chromium's directory, which ANGLE loads from
/// there alone (`third_party/angle/src/common/vulkan/libvulkan_loader.cpp:35-41@159.0.8154.112`).
/// The same file laid in the library directory provides, and is refused
/// where another source provides it too ([`Contradiction::LibraryTwice`]).
fn shipped(recipe: &Recipe, layout: &crate::Layout) -> Vec<Library> {
    let mut libraries: Vec<Library> = recipe
        .outputs
        .named_in(layout.libraries)
        .filter_map(|name| Library::try_from(name.to_owned()).ok())
        .collect();
    libraries.sort();
    libraries.dedup();
    libraries
}

#[cfg(test)]
mod tests {
    use super::{Contradiction, ModuleRecipe, Refused, read};

    /// A GN recipe that lays `outputs`, each a library from its build.
    fn recipe(outputs: &[&str]) -> crate::Recipe {
        let laid = (outputs.iter())
            .map(|path| {
                let name = path.rsplit('/').next().unwrap_or_default();
                format!("    - file: {path}\n      mode: \"0644\"\n      from: {name}\n")
            })
            .collect::<Vec<_>>()
            .concat();
        let text = format!(
            "name: gnt\nproject: gnt\nversion: 1.0.0\ntag: 1.0.0\n\
             released: 2026-12-17T23:40:56Z\nlicence:\n  \
             expression: BSD-3-Clause\n  verified_in: [LICENSE:1]\nsource:\n  url: \
             https://example.org/gnt-1.0.0.tar.xz\n  sha256: {}\n  size: 1\n  unsigned:\n    \
             reason: \"a test's\"\n    announced: https://example.org/\nwatch:\n  chromium: \
             Stable\n  fixes_in: point\nbuild:\n  gn:\n    gn: {{path: buildtools/linux64/gn, \
             verified_in: [DEPS:1]}}\n    ninja: {{path: third_party/ninja/ninja, verified_in: \
             [DEPS:2]}}\n    targets: {{targets: [chrome], verified_in: [BUILD.gn:3]}}\n\
             profile:\n  kept: \"its project's official configuration\"\noutputs:\n  runtime:\n\
             {laid}tag_tree:\n  absent: \"a test's\"\n",
            "0".repeat(64)
        );
        crate::read("gnt", &text).expect("a recipe")
    }

    /// The list of the recipe above and of a planned source that ships
    /// `libv.so.1`.
    const LIST: &str = "gnt:\n  recipe: [gnt]\nloader:\n  planned:\n    row: M24.8\n    \
                        libraries: [libv.so.1]\n";

    /// Requirement: a library in a program's own directory provides
    /// nothing to the loader's search, so another source may provide the
    /// same name; the same file laid in the line's library directory
    /// provides, and is refused where another source provides it too (the
    /// coordinator's ruling 2 on chromiumbuild, 2026-12-29: Chromium's own
    /// `libvulkan.so.1` beside the line's vulkan-loader, one rule with
    /// systemd's private library, with a breaker). Technique: equivalence
    /// partitioning -- the library in its program's directory, and in the
    /// library directory. Oracle: ld.so's search by directory, `ld.so(8)`;
    /// the list's rule that a library is one source's.
    #[test]
    fn a_library_in_a_program_s_own_directory_provides_nothing() {
        let own = read(
            LIST,
            &[recipe(&["/usr/lib/gnt/libv.so.1", "/usr/lib/libw.so.2"])],
            &[],
            &crate::LAYOUT,
        )
        .expect("a list");
        assert_eq!(
            own.provider("libv.so.1").map(super::Package::as_str),
            Some("loader")
        );
        assert_eq!(
            own.provider("libw.so.2").map(super::Package::as_str),
            Some("gnt")
        );
        let searched = read(
            LIST,
            &[recipe(&["/usr/lib/libv.so.1"])],
            &[],
            &crate::LAYOUT,
        )
        .expect_err("twice");
        assert!(
            matches!(
                &searched,
                Refused::Contradiction(Contradiction::LibraryTwice { library, .. })
                    if library.as_str() == "libv.so.1"
            ),
            "{searched:?}"
        );
    }

    /// A module entry of the module `m`'s recipe `modr` that names the
    /// line's recipe `gnt` beside it and the libraries `libraries`.
    fn module_entry(libraries: &str) -> String {
        format!(
            "source:\n  module:\n    recipe: modr\n    line: gnt\n    libraries: [{libraries}]\n"
        )
    }

    /// Verifies: M24.14. Technique: partition. Oracle: specification; the
    /// module's registration and the recipe's declared outputs.
    /// A module entry names the line's recipe of its source where the line
    /// has one (OpenZFS's from its signed tag): that recipe is the entry's,
    /// and builds every library the module's recipe ships and no other --
    /// runtime or development, the unversioned link as much as the one the
    /// loader finds -- while the module alone lays them; a recipe of another
    /// set, of no name the line has, or named by a second entry, is refused
    /// (brief zfsfromtag).
    #[test]
    fn a_module_entry_s_line_recipe_builds_its_libraries_alone() {
        let modules = [ModuleRecipe::new("modr", "m", &"0".repeat(64)).expect("a module's recipe")];
        let both = {
            let built = recipe(&["/usr/lib/libw.so.2"]);
            let mut outputs = built.outputs.clone();
            let mut link = outputs.runtime[0].clone();
            link.path =
                crate::value::ImagePath::try_from("/usr/lib/libw.so".to_owned()).expect("a path");
            outputs.development.push(link);
            crate::Recipe { outputs, ..built }
        };
        let list = read(
            &module_entry("libw.so, libw.so.2"),
            std::slice::from_ref(&both),
            &modules,
            &crate::LAYOUT,
        )
        .expect("a list");
        assert_eq!(list.laid_by("libw.so.2"), Some("m"));
        assert_eq!(list.laid_by("libw.so"), Some("m"));
        let refused = |text: &str, recipes: &[crate::Recipe]| match read(
            text,
            recipes,
            &modules,
            &crate::LAYOUT,
        ) {
            Err(Refused::Contradiction(contradiction)) => contradiction,
            other => panic!("a contradiction, not {other:?}"),
        };
        assert!(matches!(
            refused(&module_entry("libw.so, libw.so.2, libx.so.1"), std::slice::from_ref(&both)),
            Contradiction::LineBuildsOther { missing, more, .. }
                if missing == "libx.so.1" && more.is_empty()
        ));
        assert!(matches!(
            refused(&module_entry("libw.so.2"), std::slice::from_ref(&both)),
            Contradiction::LineBuildsOther { missing, more, .. }
                if missing.is_empty() && more == "libw.so"
        ));
        assert!(matches!(
            refused(&module_entry("libw.so.2"), &[]),
            Contradiction::NoSuchRecipe { recipe, .. } if recipe.as_str() == "gnt"
        ));
        assert!(matches!(
            refused(
                &format!("gnt:\n  recipe: [gnt]\n{}", module_entry("libw.so, libw.so.2")),
                std::slice::from_ref(&both)
            ),
            Contradiction::RecipeTwice { recipe, .. } if recipe.as_str() == "gnt"
        ));
    }
}
