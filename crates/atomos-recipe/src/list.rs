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
//!   (glibc's `libc.so.6`, GCC's `libgcc_s.so.1`); one source may be built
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
//! name, or whose plan or replacement names it. Two sources never provide
//! one library: the list is refused where they would. A program of
//! atomos's that needs a library no source provides is one whose base
//! would lack it -- archreview-r23 §7 found Giac and its libraries missing
//! from the first list of the base -- and [`RecipeList::unprovided`] names
//! each such library; the effect stage holds every program of atomos's that
//! ships to it, each program's `DT_NEEDED` read by the one reader of ELF
//! (`atomos_image::elf`).
//!
//! **A planned or a replaced library counts as provided, until the base is
//! laid** (the coordinator's ruling of 2026-12-27 on M24.8): the list says
//! what the base is to have, and a plan names its row, a replacement its
//! decision. Those libraries no recipe of the line ships yet are each
//! program's [`RecipeList::unbuilt`]; the effect stage prints them by
//! program, and their number may only fall
//! ([`super::line::UNBUILT`]). From the first image laid from the
//! recipes (`atomos_engine::base::lay`'s first caller), a planned library is
//! no provider. What such an image has is the loader's to say as well:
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
use super::value::Name;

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
         finished or host"
    )]
    NotOneKind,
    /// A recipe entry that names no recipe.
    #[error("a recipe entry names the recipes that build its source: one at least")]
    NoRecipe,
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntry {
    recipe: Option<Vec<Name>>,
    planned: Option<RawPlanned>,
    replaced: Option<RawReplaced>,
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
            raw.finished,
            raw.host,
        ) {
            (Some(recipes), None, None, None, None) => {
                if recipes.is_empty() {
                    return Err(Malformed::NoRecipe);
                }
                Disposition::Recipe(recipes)
            }
            (None, Some(planned), None, None, None) => {
                if for_nothing(&planned.libraries) {
                    return Err(Malformed::ForNothing);
                }
                Disposition::Planned {
                    row: planned.row,
                    libraries: planned.libraries,
                }
            }
            (None, None, Some(replaced), None, None) => {
                if for_nothing(&replaced.libraries) {
                    return Err(Malformed::ForNothing);
                }
                Disposition::Replaced {
                    decision: replaced.decision,
                    libraries: replaced.libraries,
                }
            }
            (None, None, None, Some(decision), None) => {
                if !raw.development.is_empty() {
                    return Err(Malformed::FinishedOnHosts);
                }
                Disposition::Finished(decision)
            }
            (None, None, None, None, Some(decision)) => Disposition::Host(decision),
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

/// Why the list is refused: the line's recipes are, its text is no list,
/// or it contradicts the line.
#[derive(Debug, thiserror::Error)]
pub enum Refused {
    /// A recipe of the line it is held to is refused.
    #[error(transparent)]
    Line(#[from] super::Refused),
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
    /// yet: a plan's and a replacement's.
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
    /// recipe of the line ships it, no planned recipe will and no
    /// replacement names it.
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

/// The recipe list `text`, held to `recipes`, every recipe of the line --
/// an image's and the toolchain's: each entry's recipe one of them, each of
/// them some entry's, and each library and development package one
/// source's. A recipe's libraries are the files and links it ships whose
/// names are a library's ([`Library`]), as a loader finds them by name.
///
/// # Errors
///
/// [`Refused::Read`], at the line and column of what is no list;
/// [`Refused::Contradiction`], for the first entry, in the order of the
/// sources' names, that contradicts the line.
pub fn read(text: &str, recipes: &[Recipe]) -> Result<RecipeList, Refused> {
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

#[cfg(test)]
mod tests {
    use super::{Contradiction, Disposition, Library, Malformed, Package, Refused, read};
    use crate::Recipe;
    use crate::line;
    use crate::value::Name;

    /// The line's recipes by their names.
    fn recipes(names: &[&str]) -> Vec<Recipe> {
        let mut every = line::recipes().expect("the line's recipes");
        every.extend(line::toolchain_recipes().expect("the toolchain's recipes"));
        names
            .iter()
            .map(|name| {
                every
                    .iter()
                    .find(|recipe| recipe.name.as_str() == *name)
                    .cloned()
                    .expect("a recipe of the line")
            })
            .collect()
    }

    /// What reading `text` against `recipes` contradicts, said.
    fn contradiction(text: &str, recipes: &[Recipe]) -> Contradiction {
        match read(text, recipes) {
            Err(Refused::Contradiction(contradiction)) => contradiction,
            other => panic!("a contradiction, not {other:?}"),
        }
    }

    /// The reader's refusal of `text`, said whole.
    fn refusal(text: &str) -> String {
        match read(text, &[]) {
            Err(error @ Refused::Read(_)) => atomos_error::said(&error),
            other => panic!("a refusal, not {other:?}"),
        }
    }

    // Requirement: a library is named as DT_NEEDED names it: a stem,
    // `.so`, its version's numbers each after a dot. Technique: boundary
    // values of each part. Oracle: the System V ABI's soname, as
    // ld.so(8) and the line's recipes write them.
    #[test]
    fn a_library_is_a_stem_so_and_its_version_s_numbers() {
        for name in [
            "libc.so.6",
            "ld-linux-x86-64.so.2",
            "libstdc++.so.6",
            "libgdk_pixbuf-2.0.so.0",
            "libbz2.so.1.0",
            "pam_systemd.so",
            "UTF-16.so",
            "libfoo.so-helper.so.2",
        ] {
            assert_eq!(
                Library::try_from(name.to_owned()).map(|library| library.to_string()),
                Ok(name.to_owned())
            );
        }
        for name in [
            "",
            ".so.1",
            "libc.so.",
            "libc.so.6.",
            "libc.so..6",
            "libc.so.6a",
            "libc.sox",
            "libc",
            "lib c.so.6",
            "dir/libc.so.6",
        ] {
            assert_eq!(
                Library::try_from(name.to_owned()),
                Err(Malformed::Library(name.to_owned())),
                "{name:?}"
            );
        }
    }

    // Requirement: a source and a package are named as Debian Policy 5.6.1
    // allows. Technique: one valid and one invalid name of each class.
    // Oracle: the policy's sentence, as atomos-debian reads it.
    #[test]
    fn a_source_and_a_package_are_named_as_debian_policy_allows() {
        assert_eq!(
            Package::try_from("libgtk-4-dev".to_owned()).map(|package| package.to_string()),
            Ok("libgtk-4-dev".to_owned())
        );
        for name in ["x", "Libgtk", "-dev", "lib_gtk"] {
            assert_eq!(
                Package::try_from(name.to_owned()),
                Err(Malformed::Package(name.to_owned()))
            );
        }
    }

    // Requirement: an entry says what becomes of its source by exactly one
    // kind, a recipe entry names a recipe, a plan and a replacement name
    // what they are for, and what is taken finished holds no host package.
    // Technique: every count of kinds but one, an empty recipe list, an
    // empty plan and an empty replacement, a finished entry with a host's
    // package. Oracle: the module's grammar.
    #[test]
    fn an_entry_says_exactly_one_kind_and_a_plan_says_what_for() {
        let none = refusal("zlib:\n  development: [zlib1g-dev]\n");
        assert!(none.contains(&Malformed::NotOneKind.to_string()), "{none}");
        let two = refusal("zlib:\n  recipe: [zlib-rs]\n  host: \"0069\"\n");
        assert!(two.contains(&Malformed::NotOneKind.to_string()), "{two}");
        let three = refusal(
            "gtk4:\n  planned:\n    row: M24.22\n    libraries: [libgtk-4.so.1]\n  \
             replaced:\n    decision: D-20261226-1736\n    libraries: [libadwaita-1.so.0]\n",
        );
        assert!(
            three.contains(&Malformed::NotOneKind.to_string()),
            "{three}"
        );
        let no_recipe = refusal("zlib:\n  recipe: []\n");
        assert!(
            no_recipe.contains(&Malformed::NoRecipe.to_string()),
            "{no_recipe}"
        );
        // One recipe is a list of one, not a name.
        let bare = refusal("zlib:\n  recipe: zlib-rs\n");
        assert!(bare.contains("expected a list here"), "{bare}");
        for empty in [
            "gtk4:\n  planned:\n    row: M24.22\n",
            "gtk4:\n  replaced:\n    decision: D-20261226-1736\n",
        ] {
            let said = refusal(empty);
            assert!(said.contains(&Malformed::ForNothing.to_string()), "{said}");
        }
        // Debian's LLVM on the hosts is no LLVM taken finished.
        let on_hosts = refusal(
            "llvm-toolchain-19:\n  finished: D-20261224-0014\n  \
             development: [libclang-common-19-dev]\n",
        );
        assert!(
            on_hosts.contains(&Malformed::FinishedOnHosts.to_string()),
            "{on_hosts}"
        );
        let unknown = refusal("zlib:\n  recipe: [zlib-rs]\n  rebuilt: yes\n");
        assert!(unknown.contains("rebuilt"), "{unknown}");
        let twice = refusal("zlib:\n  recipe: [zlib-rs]\nzlib:\n  recipe: [zlib-rs]\n");
        assert!(twice.contains("zlib"), "{twice}");
    }

    // Requirement: every kind reads into its disposition; the libraries a
    // recipe ships are its runtime files' and links' that are libraries --
    // not its development part, its directories or its other files --, a
    // source built by several recipes provides each one's; and a plan's
    // and a replacement's libraries are provided but unbuilt. Technique:
    // one entry of each kind against the line's zlib-rs, systemd, glibc
    // and linux-headers, one source of two recipes. Oracle: their recipes'
    // outputs.
    #[test]
    fn each_kind_reads_and_a_recipe_provides_the_libraries_it_ships() {
        let list = read(
            "zlib:\n  recipe: [zlib-rs]\n  development: [zlib1g-dev]\n\
             systemd:\n  recipe: [systemd]\n\
             glibc:\n  recipe: [glibc, linux-headers]\n\
             vte2.91:\n  planned:\n    row: M24.25\n    libraries: [libvte-2.91-gtk4.so.0]\n\
             gtk4:\n  replaced:\n    decision: D-20261226-1736\n    libraries: [libgtk-4.so.1]\n\
             llvm-toolchain-19:\n  finished: D-20261224-0014\n\
             dpkg:\n  host: \"0069\"\n  development: [dpkg-dev]\n",
            &recipes(&["zlib-rs", "systemd", "glibc", "linux-headers"]),
        )
        .expect("a list");
        let disposition = |source: &str| {
            &list
                .entries()
                .iter()
                .find(|(name, _)| name.as_str() == source)
                .expect("the entry")
                .1
                .disposition
        };
        let recipe_names = |source: &str| -> Vec<&str> {
            match disposition(source) {
                Disposition::Recipe(builders) => builders.iter().map(Name::as_str).collect(),
                other => panic!("a recipe entry, not {other:?}"),
            }
        };
        assert_eq!(recipe_names("zlib"), ["zlib-rs"]);
        assert_eq!(recipe_names("glibc"), ["glibc", "linux-headers"]);
        assert!(matches!(
            disposition("vte2.91"),
            Disposition::Planned { row, libraries }
                if row.as_str() == "M24.25" && libraries[0].as_str() == "libvte-2.91-gtk4.so.0"
        ));
        assert!(matches!(
            disposition("gtk4"),
            Disposition::Replaced { decision, libraries }
                if decision.as_str() == "D-20261226-1736"
                    && libraries[0].as_str() == "libgtk-4.so.1"
        ));
        assert!(
            matches!(disposition("llvm-toolchain-19"), Disposition::Finished(decision) if decision.as_str() == "D-20261224-0014")
        );
        assert!(
            matches!(disposition("dpkg"), Disposition::Host(decision) if decision.as_str() == "0069")
        );
        let provider = |library: &str| list.provider(library).map(Package::as_str);
        assert_eq!(provider("libz.so.1"), Some("zlib"));
        assert_eq!(provider("libgtk-4.so.1"), Some("gtk4"));
        assert_eq!(provider("libvte-2.91-gtk4.so.0"), Some("vte2.91"));
        assert_eq!(provider("libc.so.6"), Some("glibc"));
        assert_eq!(provider("libudev.so.1"), Some("systemd"));
        assert_eq!(provider("libsystemd.so.0"), Some("systemd"));
        // Its development part's link and its headers are no library it
        // ships.
        assert_eq!(provider("libz.so"), None);
        assert_eq!(provider("libgiac.so.0"), None);
        assert_eq!(
            list.unprovided([
                "libz.so.1",
                "libgiac.so.0",
                "libgtk-4.so.1",
                "libtss2-esys.so.0"
            ]),
            ["libgiac.so.0", "libtss2-esys.so.0"]
        );
        // Of what is provided, a plan's and a replacement's are unbuilt; a
        // recipe's and what no source provides are not.
        assert_eq!(
            list.unbuilt([
                "libz.so.1",
                "libvte-2.91-gtk4.so.0",
                "libc.so.6",
                "libgtk-4.so.1",
                "libgiac.so.0"
            ]),
            ["libvte-2.91-gtk4.so.0", "libgtk-4.so.1"]
        );
        assert_eq!(
            list.developed_by("zlib1g-dev").map(Package::as_str),
            Some("zlib")
        );
        assert_eq!(
            list.developed_by("dpkg-dev").map(Package::as_str),
            Some("dpkg")
        );
        assert_eq!(list.developed_by("libgtk-4-dev"), None);
        assert_eq!(list.developed_by("zlib1g"), None);
    }

    // Requirement: the list is held to the line -- each recipe it names is
    // the line's, each recipe of the line is named, and a library and a
    // development package are one source's. Technique: one breaker each.
    // Oracle: the module's contradictions.
    #[test]
    fn a_list_that_contradicts_the_line_is_refused_naming_the_entries() {
        let zlib = recipes(&["zlib-rs"]);
        assert_eq!(
            contradiction("zlib:\n  recipe: [zlib]\n", &zlib).to_string(),
            "zlib: the line has no recipe zlib"
        );
        assert_eq!(
            contradiction("dpkg:\n  host: \"0069\"\n", &zlib).to_string(),
            "the line's recipe zlib-rs is no source's of the list: an entry says recipe: zlib-rs"
        );
        assert_eq!(
            contradiction(
                "zlib:\n  recipe: [zlib-rs]\nzlib-ng:\n  planned:\n    row: M24.18\n    libraries: [libz.so.1]\n",
                &zlib
            )
            .to_string(),
            "libz.so.1 is provided by zlib and by zlib-ng: a library is one source's"
        );
        assert_eq!(
            contradiction(
                "zlib:\n  recipe: [zlib-rs]\n  development: [zlib1g-dev]\nzlib-ng:\n  planned:\n    row: M24.18\n  development: [zlib1g-dev]\n",
                &zlib
            )
            .to_string(),
            "the development package zlib1g-dev is named by zlib and by zlib-ng: a package is one source's"
        );
        assert_eq!(
            contradiction(
                "zlib:\n  recipe: [zlib-rs]\nzlib-ng:\n  recipe: [zlib-rs]\n",
                &zlib
            )
            .to_string(),
            "the recipe zlib-rs is named by zlib and by zlib-ng: a recipe is one source's"
        );
        // The second recipe of a source is held to the line as its first.
        assert_eq!(
            contradiction("zlib:\n  recipe: [zlib-rs, zlib-ng]\n", &zlib).to_string(),
            "zlib: the line has no recipe zlib-ng"
        );
        // The refusal says the contradiction as its cause, once.
        let Err(refused) = read("zlib:\n  recipe: [zlib]\n", &zlib) else {
            panic!("a contradiction");
        };
        assert_eq!(
            atomos_error::said(&refused),
            "the recipe list contradicts the line: zlib: the line has no recipe zlib"
        );
    }

    // Requirement: an entry names each recipe, each library and each
    // development package once. Technique: a repeat in each list. Oracle:
    // the module's grammar.
    #[test]
    fn an_entry_that_names_a_library_or_a_package_twice_is_refused() {
        for text in [
            "zlib:\n  recipe: [zlib-rs, zlib-rs]\n",
            "gtk4:\n  replaced:\n    decision: D-20261226-1736\n    libraries: [libgtk-4.so.1, libgtk-4.so.1]\n",
            "gtk4:\n  planned:\n    row: M24.22\n    libraries: [libgtk-4.so.1, libgtk-4.so.1]\n",
            "zlib:\n  recipe: [zlib-rs]\n  development: [zlib1g-dev, zlib1g-dev]\n",
        ] {
            let said = refusal(text);
            assert!(said.contains("is named twice in one entry"), "{said}");
        }
    }

    // Requirement: a list held to a line whose recipe is refused says the
    // recipe's refusal, as its own. Technique: one refused recipe.
    // Oracle: the recipe reader's refusal.
    #[test]
    fn a_refused_recipe_of_the_line_is_said_as_the_list_s_refusal() {
        let refused = crate::read("broken", "name: broken\n").expect_err("no recipe");
        let said = refused.to_string();
        assert_eq!(Refused::from(refused).to_string(), said);
    }

    // Requirement: the line's own list reads against the line, and names
    // the line's every recipe. Technique: the repository's data. Oracle:
    // the line's recipes.
    #[test]
    fn the_line_s_list_is_read() {
        let list = line::list().expect("the line's list");
        let mut every = line::recipes().expect("the recipes");
        every.extend(line::toolchain_recipes().expect("the toolchain's recipes"));
        for recipe in &every {
            assert!(
                list.entries().values().any(|entry| matches!(
                    &entry.disposition,
                    Disposition::Recipe(named) if named.contains(&recipe.name)
                )),
                "{}",
                recipe.name
            );
        }
    }
}
