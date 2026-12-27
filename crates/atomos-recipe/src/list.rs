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
//! [`RecipeList::unprovided`] names each such library; the effect stage
//! holds every program of atomos's that ships to it, each program's
//! `DT_NEEDED` read by the one reader of ELF (`atomos_elf`).
//!
//! **A planned or a replaced library counts as provided, until the base is
//! laid** (the coordinator's ruling of 2026-12-27 on M24.8): the list says
//! what the base is to have, and a plan names its row, a replacement its
//! decision. Those libraries no recipe of the line ships yet are each
//! program's [`RecipeList::unbuilt`]; the effect stage prints them by
//! program, and their number may only fall
//! (`atomos_base_line::UNBUILT`). A module's library is provided and never
//! unbuilt: its recipe builds it today, from its pin, and the number is
//! what still comes from Debian. From the first image laid from the recipes
//! (`atomos_engine::base::lay`'s first caller), a planned library is no
//! provider. What such an image has is the loader's to say as well:
//! laying atomos's programs into it refuses one whose library its recipes
//! did not lay (`atomos_engine::deliver::loadable`, by the one reader's
//! search). And the list holds a program's own needs, not its libraries'
//! needs: those are their recipes' work, and the loader's search, which
//! follows every library's own `DT_NEEDED`, finds one missing as it finds a
//! program's.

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

    /// The libraries of `needed` no source provides, in their order: none
    /// where the base provides every one.
    pub fn unprovided<'a>(&self, needed: impl IntoIterator<Item = &'a str>) -> Vec<&'a str> {
        needed
            .into_iter()
            .filter(|library| self.provider(library).is_none())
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
    /// The SHA-256 its release is pinned to.
    pub release: Sha256,
}

impl ModuleRecipe {
    /// The recipe `name`, of the release whose SHA-256 is `release`, in
    /// hexadecimal.
    ///
    /// # Errors
    ///
    /// [`super::value::Malformed`]: no name of a recipe, or no SHA-256.
    pub fn new(name: &str, release: &str) -> Result<Self, super::value::Malformed> {
        Ok(Self {
            name: Name::try_from(name.to_owned())?,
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
    let mut providers: BTreeMap<Library, Source> = BTreeMap::new();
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
                    provided.extend(shipped(built, layout));
                }
                provided
            }
            Disposition::Planned { libraries, .. } | Disposition::Replaced { libraries, .. } => {
                unbuilt.extend(libraries.iter().cloned());
                libraries.clone()
            }
            Disposition::Module { recipe, libraries } => {
                if !modules.iter().any(|module| module.name == *recipe) {
                    return Err(Contradiction::NoSuchModuleRecipe {
                        entry: source.clone(),
                        recipe: recipe.clone(),
                    }
                    .into());
                }
                if let Some(first) = modules_named.insert(recipe.as_str(), source) {
                    return Err(Contradiction::RecipeTwice {
                        recipe: recipe.clone(),
                        first: first.clone(),
                        second: source.clone(),
                    }
                    .into());
                }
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
        unbuilt,
        developers,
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
    use super::{Contradiction, Refused, read};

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
}
