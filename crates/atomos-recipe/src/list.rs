// SPDX-License-Identifier: Apache-2.0

//! The recipe list (roadmap M24.8): every foreign source whose libraries
//! atomos's programs link, or whose development files the build hosts hold
//! for building them, by the name it is known by, and what becomes of it
//! -- an entry each, since a source's name is a key of the list's table,
//! which the reader takes once (decision 0282).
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
//! - **`replaced`**: the decision that puts atomos's own in its place, and
//!   the libraries atomos's programs link of it until then (the own
//!   interface library in place of GTK, libadwaita, GLib and the drawing
//!   beneath them, D-20261226-1736);
//! - **`module`**: built from its pinned source by a module's own recipe
//!   and laid by that module -- the recipe, one the build registers
//!   ([`ModuleRecipe`]: its release pinned by its content and built in the
//!   build sandbox, never a Debian package), and the libraries it ships
//!   (OpenZFS's, which the `zfs` module builds, decision 0054);
//! - **`finished`**: taken finished from its project and never built, by
//!   the decision that says so -- never with the hosts' packages beside it,
//!   which are Debian's build of it: while the hosts hold them, the move to
//!   the project's release is planned (Debian's LLVM 19, M24.8);
//! - **`host`**: it stays on the build hosts and reaches no image, by the
//!   decision that keeps it there (dpkg's tools for the command line's own
//!   Debian package, decision 0069).
//!
//! Beside it, **`development`**: the build hosts' packages that carry its
//! headers, its links or its tools today, each a package row of
//! `ci/tools.tsv`, which the base's SDK takes off the hosts once its
//! recipe builds them (M24.8, item 3). A package is one source's.
//!
//! **What the list answers is which source provides a library**
//! ([`RecipeList::provider`]): the source whose recipe ships a file by that
//! name, or whose plan, replacement or module's recipe names it. Two
//! sources never provide one library: the list is refused where they
//! would. A program of atomos's that needs a library no source provides is
//! one whose base would lack it -- archreview-r23 §7 found Giac and its
//! libraries missing from the first list of the base -- and
//! [`RecipeList::unprovided_on`] names each such library; the effect stage
//! holds every program of atomos's that ships to it, each program's
//! `DT_NEEDED` read by the one reader of ELF (`atomos_elf`).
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
//! **A planned or a replaced library counts as provided, until the base is
//! laid** (the coordinator's ruling of 2026-12-27 on M24.8): the list says
//! what the base is to have, and a plan names its row, a replacement its
//! decision. Those libraries no recipe of the line ships yet are each
//! program's [`RecipeList::unbuilt`]; the effect stage prints them by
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
use super::reason::{Decision, Row};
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
         module, finished or host"
    )]
    NotOneKind,
    /// A recipe entry that names no recipe.
    #[error("a recipe entry names the recipes that build its source: one at least")]
    NoRecipe,
    /// A module entry that names no library: what its recipe ships is what
    /// it is in the list for.
    #[error("a module entry names the libraries its module's recipe ships: one at least")]
    NoLibrary,
    /// A planned or a replaced entry that names no library and no
    /// development package: an entry for nothing the list is about.
    #[error(
        "a planned or a replaced entry names the libraries atomos's programs link of it or the \
         development packages the hosts hold of it: one at least"
    )]
    ForNothing,
    /// A finished entry that names development packages of the hosts:
    /// those are Debian's build of the source, not its project's, so its
    /// move to its project's release is still to come -- a plan.
    #[error(
        "a finished entry names no development package: the hosts' packages are Debian's build, \
         so the move to the project's release is planned, with its row"
    )]
    FinishedOnHosts,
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
    },
    /// Atomos's own takes its place, by this decision; atomos's programs
    /// link these libraries of it until then.
    Replaced {
        /// The decision.
        decision: Decision,
        /// The libraries atomos's programs link of it.
        libraries: Vec<Library>,
    },
    /// A module's own recipe builds it from its pinned source, and that
    /// module lays these libraries of it: provided, and built today.
    Module {
        /// The module's recipe, one the build registers ([`ModuleRecipe`]).
        recipe: Name,
        /// The libraries the recipe ships.
        libraries: Vec<Library>,
    },
    /// Taken finished from its project, by this decision.
    Finished(Decision),
    /// It stays on the build hosts and reaches no image, by this decision.
    Host(Decision),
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
}

/// A planned recipe, as written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPlanned {
    row: Row,
    #[serde(default)]
    libraries: Vec<Library>,
}

/// A replacement, as written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReplaced {
    decision: Decision,
    #[serde(default)]
    libraries: Vec<Library>,
}

/// A module's recipe, as written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawModule {
    recipe: Name,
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
    #[serde(default)]
    development: Vec<Package>,
}

impl TryFrom<RawEntry> for Entry {
    type Error = Malformed;

    fn try_from(raw: RawEntry) -> Result<Self, Malformed> {
        let recipes = raw.recipe.iter().flatten().map(Name::as_str);
        let libraries = (raw.planned.iter().flat_map(|planned| &planned.libraries))
            .chain(raw.replaced.iter().flat_map(|replaced| &replaced.libraries))
            .chain(raw.module.iter().flat_map(|module| &module.libraries))
            .map(Library::as_str);
        if let Some(repeated) = first_repeated(recipes)
            .or_else(|| first_repeated(libraries))
            .or_else(|| first_repeated(raw.development.iter().map(Package::as_str)))
        {
            return Err(Malformed::Repeated(repeated.to_owned()));
        }
        let for_nothing =
            |libraries: &[Library]| libraries.is_empty() && raw.development.is_empty();
        let disposition = match (
            raw.recipe,
            raw.planned,
            raw.replaced,
            raw.module,
            raw.finished,
            raw.host,
        ) {
            (Some(recipes), None, None, None, None, None) => {
                if recipes.is_empty() {
                    return Err(Malformed::NoRecipe);
                }
                Disposition::Recipe(recipes)
            }
            (None, Some(planned), None, None, None, None) => {
                if for_nothing(&planned.libraries) {
                    return Err(Malformed::ForNothing);
                }
                Disposition::Planned {
                    row: planned.row,
                    libraries: planned.libraries,
                }
            }
            (None, None, Some(replaced), None, None, None) => {
                if for_nothing(&replaced.libraries) {
                    return Err(Malformed::ForNothing);
                }
                Disposition::Replaced {
                    decision: replaced.decision,
                    libraries: replaced.libraries,
                }
            }
            (None, None, None, Some(module), None, None) => {
                if module.libraries.is_empty() {
                    return Err(Malformed::NoLibrary);
                }
                Disposition::Module {
                    recipe: module.recipe,
                    libraries: module.libraries,
                }
            }
            (None, None, None, None, Some(decision), None) => {
                if !raw.development.is_empty() {
                    return Err(Malformed::FinishedOnHosts);
                }
                Disposition::Finished(decision)
            }
            (None, None, None, None, None, Some(decision)) => Disposition::Host(decision),
            _ => return Err(Malformed::NotOneKind),
        };
        Ok(Self {
            disposition,
            development: raw.development,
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
    /// A recipe of the line that no entry names: a source the list lacks.
    #[error("the line's recipe {0} is no source's of the list: an entry says recipe: {0}")]
    RecipeUnlisted(Name),
    /// Two sources provide one library.
    #[error("{library} is provided by {first} and by {second}: a library is one source's")]
    LibraryTwice {
        /// The library.
        library: Library,
        /// The source that provides it first, in the order of the sources'
        /// names.
        first: Source,
        /// The other.
        second: Source,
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
    /// Each library a source provides, by its file name.
    providers: BTreeMap<Library, Source>,
    /// Each library a module's recipe builds, with the module that lays
    /// it: provided only on an image that module is on.
    laid_by: BTreeMap<Library, &'static str>,
    /// The libraries a source provides that no recipe of the line ships
    /// yet: a plan's and a replacement's, never a module's.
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

    /// The source that provides the library `library`: none where no
    /// recipe of the line ships it, no planned recipe will, no replacement
    /// names it and no module's recipe builds it.
    #[must_use]
    pub fn provider(&self, library: &str) -> Option<&Source> {
        self.providers.get(library)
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
    /// each no source provides, and each a module lays that is not on the
    /// image ([`Self::laid_by`]). None where the base and the image's
    /// modules provide every one.
    pub fn unprovided_on<'a>(
        &self,
        needed: impl IntoIterator<Item = &'a str>,
        on_image: impl Fn(&str) -> bool,
    ) -> Vec<&'a str> {
        needed
            .into_iter()
            .filter(|library| {
                self.provider(library).is_none()
                    || self
                        .laid_by(library)
                        .is_some_and(|module| !on_image(module))
            })
            .collect()
    }

    /// The libraries of `needed` a source provides that no recipe of the
    /// line ships yet -- a plan's or a replacement's --, in their order.
    pub fn unbuilt<'a>(&self, needed: impl IntoIterator<Item = &'a str>) -> Vec<&'a str> {
        needed
            .into_iter()
            .filter(|library| self.unbuilt.contains(*library))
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

/// The recipe list `text`, held to `recipes`, every recipe of the line --
/// an image's and the toolchain's -- and to `modules`, every module's
/// recipe the build registers: each entry's recipe one of them, each recipe
/// of the line some entry's, and each library and development package one
/// source's. A recipe's libraries are the files and links it ships whose
/// names are a library's ([`Library`]), as a loader finds them by name; a
/// module's recipe's, those its entry names.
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
) -> Result<RecipeList, Refused> {
    let entries: BTreeMap<Source, Entry> =
        atomos_yaml::read(text).map_err(|cause| Refused::Read(Box::new(cause)))?;
    let by_name: BTreeMap<&str, &Recipe> = recipes
        .iter()
        .map(|recipe| (recipe.name.as_str(), recipe))
        .collect();
    let mut providers: BTreeMap<Library, Source> = BTreeMap::new();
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
                    let Some(built) = by_name.get(recipe.as_str()) else {
                        return Err(Contradiction::NoSuchRecipe {
                            entry: source.clone(),
                            recipe: recipe.clone(),
                        }
                        .into());
                    };
                    if let Some(first) = named.insert(recipe.as_str(), source) {
                        return Err(Contradiction::RecipeTwice {
                            recipe: recipe.clone(),
                            first: first.clone(),
                            second: source.clone(),
                        }
                        .into());
                    }
                    provided.extend(shipped(built));
                }
                provided
            }
            Disposition::Planned { libraries, .. } | Disposition::Replaced { libraries, .. } => {
                unbuilt.extend(libraries.iter().cloned());
                libraries.clone()
            }
            Disposition::Module { recipe, libraries } => {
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
                laid_by.extend(
                    libraries
                        .iter()
                        .map(|library| (library.clone(), registered.module)),
                );
                libraries.clone()
            }
            Disposition::Finished(_) | Disposition::Host(_) => Vec::new(),
        };
        for library in provided {
            if let Some(first) = providers.get(&library) {
                return Err(Contradiction::LibraryTwice {
                    library,
                    first: first.clone(),
                    second: source.clone(),
                }
                .into());
            }
            providers.insert(library, source.clone());
        }
        for package in &entry.development {
            if let Some(first) = developers.insert(package.clone(), source.clone()) {
                return Err(Contradiction::DevelopmentTwice {
                    package: package.clone(),
                    first,
                    second: source.clone(),
                }
                .into());
            }
        }
    }
    if let Some(unlisted) = recipes
        .iter()
        .find(|recipe| !named.contains_key(recipe.name.as_str()))
    {
        return Err(Contradiction::RecipeUnlisted(unlisted.name.clone()).into());
    }
    Ok(RecipeList {
        entries,
        providers,
        laid_by,
        unbuilt,
        developers,
    })
}

/// The libraries `recipe` ships: each file and link of its runtime part
/// whose name is a library's file name
/// ([`super::outputs::Outputs::shipped_names`]). A library below a
/// directory installed whole is no output of its own and provides nothing
/// here -- systemd's `libsystemd-shared`, which only systemd's own programs
/// load, from their `RUNPATH`.
fn shipped(recipe: &Recipe) -> Vec<Library> {
    let mut libraries: Vec<Library> = recipe
        .outputs
        .shipped_names()
        .filter_map(|name| Library::try_from(name.to_owned()).ok())
        .collect();
    libraries.sort();
    libraries.dedup();
    libraries
}
