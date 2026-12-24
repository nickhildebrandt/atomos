// SPDX-License-Identifier: Apache-2.0

//! Which packages, and in which order: the extractor's resolver
//! ([decision 0055]).
//!
//! What dpkg installs is worked out here, from the indexes the build
//! verified -- at the lock list's state of the archive -- and nowhere else:
//! no apt, on the build path or in the image.
//!
//! - **One candidate a package**: the newest version an index names for
//!   amd64, or else for `all`, in Debian's order of versions -- the one apt
//!   would take among the suites ([`Universe::of`]).
//! - **A relationship is satisfied** by a package the tree holds or one
//!   chosen already, at a version its constraint allows; a virtual package by
//!   one that provides it, at the version a versioned constraint asks for
//!   (Debian policy 7.5).
//! - **What satisfies none is chosen**: of its alternatives the first that
//!   can be installed -- a real package whose candidate the constraint
//!   allows, or else a virtual one's provider, the one of the highest
//!   `Priority` and then the first by name, as apt ranks them. Relationships
//!   are taken in one fixed order, each the first unsatisfied of the first
//!   package by name that has one, so that the same indexes and the same
//!   names give the same packages on every machine.
//! - **The order is dpkg's**: a package goes in a batch after every package
//!   it `Pre-Depends` on, and in no batch before one it `Depends` on: a
//!   batch is one `dpkg --install`, which unpacks all of it and configures it
//!   in an order of its own, and needs a pre-dependency configured before it
//!   unpacks (`batches`).
//! - **A root** is every package `Essential: yes` or `Priority: required`
//!   names, and what they need ([`root`]): the set debootstrap's `minbase`
//!   and mmdebstrap's `required` install, and Docker's `debian` images are
//!   made by debootstrap. Its essential part -- what `Essential: yes` names
//!   and what that needs, within the set -- is laid as files first and
//!   installed by one `dpkg --install`; the rest follows in batches.
//!
//! `Conflicts` and `Breaks` are dpkg's to refuse, which fails the step naming
//! them: no set Debian installs together has one.
//!
//! [decision 0055]: ../../../docs/decisions/0055-packages-extracted-and-installed-by-dpkg.md

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use atomos_modulekit::packages::{Chosen, Root};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sandbox::Wanted;

use crate::index::{Catalogue, Entry};
use crate::version::compare;

/// The architecture an image is built for, besides `all`.
const ARCHITECTURE: &str = "amd64";

/// Why no set of packages could be worked out.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A package asked for by name that no index names.
    #[error("{0}: no index this build verified names a package of that name")]
    Unknown(String),
    /// A relationship nothing the indexes name satisfies.
    #[error(
        "{package} {version} needs `{relation}`, and nothing the indexes this build verified \
         name satisfies it"
    )]
    Unsatisfiable {
        /// The package that needs it.
        package: String,
        /// Its version.
        version: String,
        /// The relationship, as the index writes it.
        relation: String,
    },
    /// Packages whose pre-dependencies go round in a circle.
    #[error(
        "the pre-dependencies of {} go round in a circle: dpkg cannot configure any of them first",
        .0.join(", ")
    )]
    Circular(Vec<String>),
    /// Indexes that name no package a root is made of.
    #[error("the indexes this build verified name no package that is essential or required")]
    NoRoot,
}

/// How a version must compare with the one a relationship names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Operator {
    /// `<<`
    Earlier,
    /// `<=`
    EarlierOrEqual,
    /// `=`
    Equal,
    /// `>=`
    LaterOrEqual,
    /// `>>`
    Later,
}

impl Operator {
    /// The operator a relationship writes, the obsolete `<` and `>` as dpkg
    /// still reads them: as `<=` and `>=`.
    fn of(written: &str) -> Option<Self> {
        Some(match written {
            "<<" => Self::Earlier,
            "<=" | "<" => Self::EarlierOrEqual,
            "=" => Self::Equal,
            ">=" | ">" => Self::LaterOrEqual,
            ">>" => Self::Later,
            _ => return None,
        })
    }

    /// Whether `ordering` -- a version against the named one -- is allowed.
    fn allows(self, ordering: Ordering) -> bool {
        match self {
            Self::Earlier => ordering == Ordering::Less,
            Self::EarlierOrEqual => ordering != Ordering::Greater,
            Self::Equal => ordering == Ordering::Equal,
            Self::LaterOrEqual => ordering != Ordering::Less,
            Self::Later => ordering == Ordering::Greater,
        }
    }
}

/// One alternative of a relationship: a name, and the versions it allows.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Alternative {
    name: String,
    constraint: Option<(Operator, String)>,
}

impl Alternative {
    /// Whether `version` of a real package is one this allows.
    fn allows(&self, version: &str) -> bool {
        self.constraint
            .as_ref()
            .is_none_or(|(operator, named)| operator.allows(compare(version, named)))
    }

    /// Whether a package that provides this name at `provided` -- a
    /// version, or none -- satisfies it: any does where no version is asked
    /// for, and only one that provides a version where one is (policy 7.5).
    fn provided(&self, provided: Option<&str>) -> bool {
        match (&self.constraint, provided) {
            (None, _) => true,
            (Some((operator, named)), Some(version)) => operator.allows(compare(version, named)),
            (Some(_), None) => false,
        }
    }
}

/// A relationship: alternatives, the first of which that can be installed is
/// taken where none is satisfied.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Relation {
    alternatives: Vec<Alternative>,
    /// As the index writes it, for a message.
    written: String,
}

/// The relationships a field names, between commas, each one's alternatives
/// between bars: `libc6 (>= 2.38), default-dbus | dbus-x11, perl:any`. An
/// architecture qualifier is dropped -- an image holds amd64 and `all`
/// alone -- and an alternative that does not read names nothing: no package
/// satisfies it, so the relationship needs another.
fn relations(field: &str) -> Vec<Relation> {
    field
        .split(',')
        .map(str::trim)
        .filter(|written| !written.is_empty())
        .map(|written| Relation {
            alternatives: written
                .split('|')
                .filter_map(|one| alternative(one.trim()))
                .collect(),
            written: written.to_owned(),
        })
        .collect()
}

/// One alternative, as a relationship writes it: `name[:arch] [(op version)]`.
fn alternative(written: &str) -> Option<Alternative> {
    let (head, constraint) = match written.split_once('(') {
        Some((head, rest)) => {
            let inside = rest.strip_suffix(')')?.trim();
            let split = inside
                .find(|character: char| !"<=>".contains(character))
                .unwrap_or(inside.len());
            let (operator, version) = inside.split_at(split);
            let version = version.trim();
            if version.is_empty() || version.contains(char::is_whitespace) {
                return None;
            }
            (head, Some((Operator::of(operator)?, version.to_owned())))
        }
        None => (written, None),
    };
    let name = head.trim().split(':').next()?;
    (!name.is_empty() && !name.contains(char::is_whitespace)).then(|| Alternative {
        name: name.to_owned(),
        constraint,
    })
}

/// What a package provides: each virtual package, at a version or none.
fn provides(field: &str) -> Vec<(String, Option<String>)> {
    relations(field)
        .into_iter()
        .filter_map(|relation| {
            let one = relation.alternatives.into_iter().next()?;
            let version = match one.constraint {
                Some((Operator::Equal, version)) => Some(version),
                Some(_) => return None,
                None => None,
            };
            Some((one.name, version))
        })
        .collect()
}

/// How apt ranks a provider by its `Priority`: required first.
fn rank(priority: &str) -> u8 {
    match priority {
        "required" => 0,
        "important" => 1,
        "standard" => 2,
        "optional" => 3,
        _ => 4,
    }
}

/// The one candidate of a package: the version a build installs.
#[derive(Debug, Clone)]
struct Candidate<'c> {
    name: &'c str,
    version: &'c str,
    architecture: &'c str,
    entry: &'c Entry,
    pre_depends: Vec<Relation>,
    depends: Vec<Relation>,
    provides: Vec<(String, Option<String>)>,
}

impl Candidate<'_> {
    /// Its relationships, the pre-dependencies first, each marked as one.
    fn relationships(&self) -> impl Iterator<Item = (&Relation, bool)> {
        self.pre_depends
            .iter()
            .map(|relation| (relation, true))
            .chain(self.depends.iter().map(|relation| (relation, false)))
    }

    /// It as the module is given it.
    fn chosen(&self) -> Chosen {
        Chosen {
            name: self.name.to_owned(),
            version: self.version.to_owned(),
            architecture: self.architecture.to_owned(),
            file: Wanted {
                url: self.entry.url.clone(),
                file: file_name(self.name, self.version, self.architecture),
                size: self.entry.size,
            },
        }
    }
}

/// The name a package's file is handed to dpkg under, as dpkg and apt name
/// one: `<name>_<version>_<architecture>.deb`, an epoch's colon written
/// `%3a` -- what [`crate::integrity`] looks for it by.
#[must_use]
pub fn file_name(name: &str, version: &str, architecture: &str) -> String {
    format!("{name}_{}_{architecture}.deb", version.replace(':', "%3a"))
}

/// Every package the indexes name, as its one candidate, and every virtual
/// package by what provides it.
#[derive(Debug)]
pub struct Universe<'c> {
    candidates: BTreeMap<&'c str, Candidate<'c>>,
    providers: BTreeMap<String, Vec<(&'c str, Option<String>)>>,
}

impl<'c> Universe<'c> {
    /// The candidates of what `catalogue` names: of each name the newest
    /// version for amd64, or else for `all`.
    #[must_use]
    pub fn of(catalogue: &'c Catalogue) -> Self {
        let mut newest: BTreeMap<&'c str, (&'c str, &'c str, &'c Entry)> = BTreeMap::new();
        for ((name, version, architecture), entry) in catalogue.packages() {
            if architecture != ARCHITECTURE && architecture != "all" {
                continue;
            }
            let better = newest.get(name).is_none_or(|(held, held_for, _)| {
                // amd64 before `all`, then the newer.
                match (*held_for == ARCHITECTURE, architecture == ARCHITECTURE) {
                    (false, true) => true,
                    (true, false) => false,
                    _ => compare(version, held) == Ordering::Greater,
                }
            });
            if better {
                newest.insert(name, (version, architecture, entry));
            }
        }
        let mut providers: BTreeMap<String, Vec<(&'c str, Option<String>)>> = BTreeMap::new();
        let candidates = newest
            .into_iter()
            .map(|(name, (version, architecture, entry))| {
                let candidate = Candidate {
                    name,
                    version,
                    architecture,
                    entry,
                    pre_depends: relations(&entry.pre_depends),
                    depends: relations(&entry.depends),
                    provides: provides(&entry.provides),
                };
                for (virtual_name, at) in &candidate.provides {
                    providers
                        .entry(virtual_name.clone())
                        .or_default()
                        .push((name, at.clone()));
                }
                (name, candidate)
            })
            .collect();
        Self {
            candidates,
            providers,
        }
    }

    /// The candidate that satisfies `alternative` and can be installed: the
    /// package of its name, where the constraint allows its candidate; or a
    /// provider, the one of the highest priority and then the first by name.
    fn installable(&self, alternative: &Alternative) -> Option<&Candidate<'c>> {
        if let Some(candidate) = self.candidates.get(alternative.name.as_str())
            && alternative.allows(candidate.version)
        {
            return Some(candidate);
        }
        self.providers
            .get(&alternative.name)?
            .iter()
            .filter(|(_, at)| alternative.provided(at.as_deref()))
            .filter_map(|(provider, _)| self.candidates.get(provider))
            .min_by_key(|candidate| (rank(&candidate.entry.priority), candidate.name))
    }
}

/// What a tree holds, as dpkg's status says: each package with its files on
/// disk, at its version, and what it provides.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Held {
    versions: BTreeMap<String, String>,
    provides: BTreeMap<String, Vec<(String, Option<String>)>>,
}

/// The states dpkg keeps a package in whose files are on disk.
const ON_DISK: [&str; 6] = [
    "installed",
    "half-installed",
    "unpacked",
    "half-configured",
    "triggers-awaited",
    "triggers-pending",
];

impl Held {
    /// What `tree`'s `/var/lib/dpkg/status` says is there; nothing for a
    /// tree without one.
    #[must_use]
    pub fn of(tree: &Rootfs) -> Self {
        let status = tree
            .read("/var/lib/dpkg/status")
            .map_or_else(Default::default, String::from_utf8_lossy);
        let mut held = Self::default();
        for stanza in status.split("\n\n") {
            let field = |name: &str| {
                stanza
                    .lines()
                    .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
                    .map(str::trim)
            };
            let on_disk = field("Status")
                .and_then(|status| status.split_whitespace().nth(2))
                .is_some_and(|state| ON_DISK.contains(&state));
            let (Some(name), Some(version)) = (field("Package"), field("Version")) else {
                continue;
            };
            if on_disk {
                held.add(name, version, field("Provides").unwrap_or_default());
            }
        }
        held
    }

    /// `name` at `version`, providing what `provided` names.
    pub(crate) fn add(&mut self, name: &str, version: &str, provided: &str) {
        self.versions.insert(name.to_owned(), version.to_owned());
        for (virtual_name, at) in provides(provided) {
            self.provides
                .entry(virtual_name)
                .or_default()
                .push((name.to_owned(), at));
        }
    }

    /// Whether it holds a package that satisfies `alternative`.
    fn satisfies(&self, alternative: &Alternative) -> bool {
        self.versions
            .get(&alternative.name)
            .is_some_and(|version| alternative.allows(version))
            || self.provides.get(&alternative.name).is_some_and(|all| {
                all.iter()
                    .any(|(_, at)| alternative.provided(at.as_deref()))
            })
    }
}

/// Packages chosen so far, by name.
type Set<'u, 'c> = BTreeMap<&'c str, &'u Candidate<'c>>;

/// The chosen package that satisfies `alternative`, if one does.
fn satisfier<'u, 'c>(chosen: &Set<'u, 'c>, alternative: &Alternative) -> Option<&'u Candidate<'c>> {
    if let Some(candidate) = chosen.get(alternative.name.as_str())
        && alternative.allows(candidate.version)
    {
        return Some(candidate);
    }
    chosen.values().copied().find(|candidate| {
        candidate
            .provides
            .iter()
            .any(|(name, at)| *name == alternative.name && alternative.provided(at.as_deref()))
    })
}

/// `roots` and everything they need that `held` does not satisfy.
fn closure<'u, 'c>(
    universe: &'u Universe<'c>,
    held: &Held,
    roots: impl IntoIterator<Item = &'u Candidate<'c>>,
) -> Result<Set<'u, 'c>, Error> {
    let mut chosen: Set<'u, 'c> = roots
        .into_iter()
        .map(|candidate| (candidate.name, candidate))
        .collect();
    let satisfied = |relation: &Relation, chosen: &Set<'u, 'c>| {
        relation.alternatives.iter().any(|alternative| {
            held.satisfies(alternative) || satisfier(chosen, alternative).is_some()
        })
    };
    loop {
        let unsatisfied = chosen.values().find_map(|candidate| {
            candidate
                .relationships()
                .find(|(relation, _)| !satisfied(relation, &chosen))
                .map(|(relation, _)| (*candidate, relation))
        });
        let Some((needing, relation)) = unsatisfied else {
            return Ok(chosen);
        };
        let installable = relation
            .alternatives
            .iter()
            .find_map(|alternative| universe.installable(alternative));
        let Some(found) = installable else {
            return Err(Error::Unsatisfiable {
                package: needing.name.to_owned(),
                version: needing.version.to_owned(),
                relation: relation.written.clone(),
            });
        };
        chosen.insert(found.name, found);
    }
}

/// `chosen` in batches, as dpkg needs them given `held`: each package after
/// what it pre-depends on, and in no batch before what it depends on.
fn batches(chosen: &Set<'_, '_>, held: &Held) -> Result<Vec<Vec<Chosen>>, Error> {
    // What each package waits for among the chosen: a satisfier that is
    // chosen and not held, by its name, and whether it is a pre-dependency.
    let waits: BTreeMap<&str, Vec<(&str, bool)>> = chosen
        .values()
        .map(|candidate| {
            let edges = candidate
                .relationships()
                .filter_map(|(relation, pre)| {
                    if relation
                        .alternatives
                        .iter()
                        .any(|alternative| held.satisfies(alternative))
                    {
                        return None;
                    }
                    let by = relation
                        .alternatives
                        .iter()
                        .find_map(|alternative| satisfier(chosen, alternative))?;
                    (by.name != candidate.name).then_some((by.name, pre))
                })
                .collect();
            (candidate.name, edges)
        })
        .collect();
    let mut level: BTreeMap<&str, usize> = chosen.keys().map(|name| (*name, 0)).collect();
    for _ in 0..=chosen.len() {
        let mut moved = false;
        for (name, edges) in &waits {
            let at = edges
                .iter()
                .map(|(by, pre)| level[by] + usize::from(*pre))
                .max()
                .unwrap_or(0);
            if at > level[name] {
                level.insert(name, at);
                moved = true;
            }
        }
        if !moved {
            let mut out: Vec<Vec<Chosen>> = Vec::new();
            for (name, at) in &level {
                if out.len() <= *at {
                    out.resize_with(at + 1, Vec::new);
                }
                out[*at].push(chosen[name].chosen());
            }
            out.retain(|batch| !batch.is_empty());
            return Ok(out);
        }
    }
    // Still moving after as many rounds as there are packages: a level can
    // only keep rising round a circle with a pre-dependency in it.
    let deepest = level.values().copied().max().unwrap_or(0);
    Err(Error::Circular(
        level
            .iter()
            .filter(|(_, at)| **at + chosen.len() >= deepest)
            .map(|(name, _)| (*name).to_owned())
            .collect(),
    ))
}

/// The packages of a root filesystem: every package the indexes name
/// `Essential: yes` or `Priority: required`, and what they need -- its
/// essential part first, in the order of its pre-dependencies, and the rest
/// in batches.
///
/// # Errors
///
/// [`Error`]: no such package, a relationship nothing satisfies, or
/// pre-dependencies in a circle.
pub fn root(universe: &Universe<'_>) -> Result<Root, Error> {
    let roots: Vec<&Candidate<'_>> = universe
        .candidates
        .values()
        .filter(|candidate| candidate.entry.essential || candidate.entry.priority == "required")
        .collect();
    if roots.is_empty() {
        return Err(Error::NoRoot);
    }
    let set = closure(universe, &Held::default(), roots)?;
    // The essential part: what `Essential: yes` names, and what that needs
    // within the set.
    let mut essential: Set<'_, '_> = BTreeMap::new();
    let mut next: Vec<&Candidate<'_>> = set
        .values()
        .copied()
        .filter(|candidate| candidate.entry.essential)
        .collect();
    while let Some(candidate) = next.pop() {
        if essential.insert(candidate.name, candidate).is_some() {
            continue;
        }
        next.extend(candidate.relationships().filter_map(|(relation, _)| {
            relation
                .alternatives
                .iter()
                .find_map(|alternative| satisfier(&set, alternative))
        }));
    }
    let laid_first = batches(&essential, &Held::default())?
        .into_iter()
        .flatten()
        .collect();
    let mut held = Held::default();
    for candidate in essential.values() {
        held.add(candidate.name, candidate.version, &candidate.entry.provides);
    }
    let rest: Set<'_, '_> = set
        .into_iter()
        .filter(|(name, _)| !essential.contains_key(name))
        .collect();
    Ok(Root {
        essential: laid_first,
        rest: batches(&rest, &held)?,
    })
}

/// What installing `names` into a tree that holds `held` installs, in
/// batches: each name not held at its candidate's version, and what they
/// need that `held` does not satisfy. Each name once, in whatever order.
///
/// # Errors
///
/// [`Error`]: a name no index names, a relationship nothing satisfies, or
/// pre-dependencies in a circle.
pub fn install(
    universe: &Universe<'_>,
    held: &Held,
    names: &[String],
) -> Result<Vec<Vec<Chosen>>, Error> {
    let wanted: BTreeSet<&str> = names.iter().map(String::as_str).collect();
    let mut roots = Vec::new();
    for name in wanted {
        let candidate = universe
            .candidates
            .get(name)
            .ok_or_else(|| Error::Unknown(name.to_owned()))?;
        if held.versions.get(name).map(String::as_str) != Some(candidate.version) {
            roots.push(candidate);
        }
    }
    let chosen = closure(universe, held, roots)?;
    batches(&chosen, held)
}

/// Every package of a root with `names` installed into it, in the order of
/// their names: [`root`], then [`install`] into what it holds -- what an
/// environment of the build facility holds ([`crate::facility`]).
///
/// # Errors
///
/// As [`root`] and [`install`].
pub fn environment(universe: &Universe<'_>, names: &[String]) -> Result<Vec<Chosen>, Error> {
    let laid = root(universe)?;
    let mut held = Held::default();
    for chosen in laid.all() {
        let provided = universe
            .candidates
            .get(chosen.name.as_str())
            .map_or("", |candidate| candidate.entry.provides.as_str());
        held.add(&chosen.name, &chosen.version, provided);
    }
    let mut all: Vec<Chosen> = laid
        .all()
        .cloned()
        .chain(install(universe, &held, names)?.into_iter().flatten())
        .collect();
    all.sort_by(|one, other| one.name.cmp(&other.name));
    all.dedup_by(|one, other| one.name == other.name);
    Ok(all)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fmt::Write as _;

    use atomos_modulekit::packages::Chosen;
    use atomos_modulekit::rootfs::Rootfs;
    use proptest::prelude::*;

    use super::{
        Error, Held, Operator, Universe, alternative, environment, file_name, install, provides,
        rank, root,
    };
    use crate::index::{Catalogue, derived};

    /// A catalogue of these stanzas, each a package of version 1 for amd64
    /// unless it says otherwise.
    fn catalogue(stanzas: &[&str]) -> Catalogue {
        let index =
            stanzas
                .iter()
                .enumerate()
                .fold(String::new(), |mut index, (number, stanza)| {
                    let has = |field: &str| stanza.lines().any(|line| line.starts_with(field));
                    index.push_str(stanza);
                    if !has("Version:") {
                        index.push_str("\nVersion: 1");
                    }
                    if !has("Architecture:") {
                        index.push_str("\nArchitecture: amd64");
                    }
                    let _ = write!(
                        index,
                        "\nFilename: pool/{number}.deb\nSize: 1\nSHA256: {number:064x}\n\n"
                    );
                    index
                });
        let table = derived(index.as_bytes()).expect("an index");
        Catalogue::of(
            std::str::from_utf8(&table).expect("text"),
            "http://archive",
            Some(crate::index::Component::Main),
        )
        .expect("a catalogue")
    }

    fn names(batch: &[Chosen]) -> Vec<&str> {
        batch.iter().map(|chosen| chosen.name.as_str()).collect()
    }

    #[test]
    fn an_alternative_reads_its_name_and_constraint_and_drops_its_architecture() {
        let read = |written: &str| {
            alternative(written).map(|one| (one.name, one.constraint.map(|(_, version)| version)))
        };
        assert_eq!(read("libc6"), Some(("libc6".to_owned(), None)));
        assert_eq!(
            read("libc6 (>= 2.38)"),
            Some(("libc6".to_owned(), Some("2.38".to_owned())))
        );
        assert_eq!(read("perl:any"), Some(("perl".to_owned(), None)));
        assert_eq!(read("a (>= 1"), None, "no closing parenthesis");
        assert_eq!(read("a (~ 1)"), None, "no operator");
        assert_eq!(read("a (>= )"), None, "no version");
        assert_eq!(read(""), None);
    }

    #[test]
    fn every_operator_dpkg_reads_allows_what_dpkg_allows() {
        use std::cmp::Ordering::{Equal, Greater, Less};

        for (written, less, equal, greater) in [
            ("<<", true, false, false),
            ("<=", true, true, false),
            ("<", true, true, false),
            ("=", false, true, false),
            (">=", false, true, true),
            (">", false, true, true),
            (">>", false, false, true),
        ] {
            let operator = Operator::of(written).expect("an operator");
            assert_eq!(
                [Less, Equal, Greater].map(|ordering| operator.allows(ordering)),
                [less, equal, greater],
                "{written}"
            );
        }
        assert_eq!(Operator::of("~"), None);
    }

    #[test]
    fn a_provider_provides_a_version_only_as_exactly_that_and_ranks_by_priority() {
        assert_eq!(
            provides("mail (>= 2), mta (= 1), smtp"),
            [
                ("mta".to_owned(), Some("1".to_owned())),
                ("smtp".to_owned(), None)
            ]
        );
        assert_eq!(
            ["required", "important", "standard", "optional", "extra"].map(rank),
            [0, 1, 2, 3, 4]
        );
    }

    #[test]
    fn a_candidate_is_the_newest_for_the_machine_s_architecture_before_one_for_all() {
        let indexes = catalogue(&[
            "Package: arm\nArchitecture: arm64",
            "Package: both\nArchitecture: all",
            "Package: both",
            "Package: native\nVersion: 1",
            "Package: native\nVersion: 2\nArchitecture: all",
            "Package: newer\nVersion: 10",
            "Package: newer\nVersion: 9",
        ]);
        let universe = Universe::of(&indexes);
        let candidate = |name: &str| {
            universe
                .candidates
                .get(name)
                .map(|candidate| (candidate.version, candidate.architecture))
        };
        assert_eq!(candidate("arm"), None, "not for this machine");
        assert_eq!(candidate("both"), Some(("1", "amd64")));
        assert_eq!(candidate("native"), Some(("1", "amd64")), "amd64 first");
        assert_eq!(candidate("newer"), Some(("10", "amd64")));
    }

    #[test]
    fn what_dpkg_holds_only_the_configuration_of_is_not_held_and_what_is_held_is_not_asked_for() {
        let indexes = catalogue(&["Package: a", "Package: b"]);
        let universe = Universe::of(&indexes);
        let mut tree = Rootfs::new();
        tree.write(
            "/var/lib/dpkg/status",
            b"Package: a\nStatus: install ok installed\nVersion: 1\n\n\
              Package: b\nStatus: deinstall ok config-files\nVersion: 1\n",
            0o644,
        )
        .expect("written");
        let batches = install(
            &universe,
            &Held::of(&tree),
            &["a".to_owned(), "b".to_owned()],
        )
        .expect("resolved");
        assert_eq!(
            batches.iter().map(|batch| names(batch)).collect::<Vec<_>>(),
            [vec!["b"]]
        );
    }

    #[test]
    fn a_file_is_named_as_dpkg_names_one_its_epoch_quoted() {
        assert_eq!(
            file_name("busybox-static", "1:1.37.0-1", "amd64"),
            "busybox-static_1%3a1.37.0-1_amd64.deb"
        );
    }

    #[test]
    fn a_root_is_the_essential_and_required_and_what_they_need_the_essential_first() {
        let indexes = catalogue(&[
            "Package: base-files\nEssential: yes\nPre-Depends: awk",
            "Package: dpkg\nEssential: yes\nPriority: required\nPre-Depends: libc6",
            "Package: libc6\nPriority: optional",
            "Package: mawk\nPriority: required\nProvides: awk",
            "Package: gawk\nPriority: optional\nProvides: awk",
            "Package: apt\nPriority: required\nDepends: libapt (>= 2)",
            "Package: libapt\nVersion: 2\nPre-Depends: libc6",
            "Package: vim\nPriority: optional",
        ]);
        let universe = Universe::of(&indexes);
        let laid = root(&universe).expect("a root");
        // awk from mawk, the required provider, not gawk, the first by name;
        // libc6 before what pre-depends on it.
        assert_eq!(
            names(&laid.essential),
            ["libc6", "mawk", "base-files", "dpkg"]
        );
        assert_eq!(
            laid.rest
                .iter()
                .map(|batch| names(batch))
                .collect::<Vec<_>>(),
            [vec!["apt", "libapt"]]
        );
    }

    #[test]
    fn what_the_tree_holds_is_not_installed_again_and_a_name_it_holds_older_is() {
        let indexes = catalogue(&[
            "Package: tcpdump\nDepends: libpcap (>= 1.10), libc6",
            "Package: libpcap\nVersion: 1.10",
            "Package: libc6",
            "Package: zlib\nVersion: 2",
        ]);
        let universe = Universe::of(&indexes);
        let mut tree = Rootfs::new();
        tree.write(
            "/var/lib/dpkg/status",
            b"Package: libc6\nStatus: install ok installed\nVersion: 1\n\n\
              Package: libpcap\nStatus: install ok installed\nVersion: 1.9\n\n\
              Package: zlib\nStatus: install ok installed\nVersion: 1\n",
            0o644,
        )
        .expect("written");
        let held = Held::of(&tree);
        let batches = install(
            &universe,
            &held,
            &[
                "tcpdump".to_owned(),
                "zlib".to_owned(),
                "tcpdump".to_owned(),
            ],
        )
        .expect("resolved");
        // libpcap held too old, so its candidate comes; zlib upgraded; libc6
        // held.
        assert_eq!(
            batches.iter().map(|batch| names(batch)).collect::<Vec<_>>(),
            [vec!["libpcap", "tcpdump", "zlib"]]
        );
        assert_eq!(
            install(&universe, &held, &["emacs".to_owned()]),
            Err(Error::Unknown("emacs".to_owned()))
        );
    }

    #[test]
    fn a_relationship_nothing_satisfies_or_pre_dependencies_in_a_circle_are_refused() {
        let indexes = catalogue(&[
            "Package: a\nPriority: required\nDepends: b (>= 2) | c",
            "Package: b",
        ]);
        assert_eq!(
            root(&Universe::of(&indexes)),
            Err(Error::Unsatisfiable {
                package: "a".to_owned(),
                version: "1".to_owned(),
                relation: "b (>= 2) | c".to_owned(),
            })
        );
        let circle = catalogue(&[
            "Package: a\nPriority: required\nPre-Depends: b",
            "Package: b\nPre-Depends: a",
        ]);
        assert!(matches!(
            root(&Universe::of(&circle)),
            Err(Error::Circular(_))
        ));
        assert_eq!(
            root(&Universe::of(&catalogue(&["Package: vim"]))),
            Err(Error::NoRoot)
        );
    }

    #[test]
    fn a_versioned_relationship_takes_only_a_provider_that_provides_a_version() {
        let indexes = catalogue(&[
            "Package: a\nPriority: required\nDepends: mail (>= 2) | b",
            "Package: x\nProvides: mail",
            "Package: y\nProvides: mail (= 3)",
            "Package: b",
        ]);
        let laid = root(&Universe::of(&indexes)).expect("a root");
        assert_eq!(
            laid.all()
                .map(|chosen| chosen.name.as_str())
                .collect::<Vec<_>>(),
            ["a", "y"]
        );
    }

    #[test]
    fn an_environment_is_a_root_with_the_recipe_s_packages() {
        let indexes = catalogue(&[
            "Package: dash\nEssential: yes",
            "Package: gcc\nDepends: binutils",
            "Package: binutils",
        ]);
        let all = environment(&Universe::of(&indexes), &["gcc".to_owned()]).expect("resolved");
        assert_eq!(names(&all), ["binutils", "dash", "gcc"]);
    }

    /// A universe of up to twelve packages, `p0` to `p11`, each with a few
    /// relationships to others, some of them pre-dependencies, some to a
    /// virtual name only some provide.
    fn universe_strategy() -> impl Strategy<Value = Vec<String>> {
        let relation =
            (0..14usize, any::<bool>(), 0..14usize).prop_map(|(one, alternative, two)| {
                let name = |at: usize| {
                    if at >= 12 {
                        "virtual".to_owned()
                    } else {
                        format!("p{at}")
                    }
                };
                if alternative {
                    format!("{} | {}", name(one), name(two))
                } else {
                    name(one)
                }
            });
        proptest::collection::vec(
            (
                proptest::collection::vec(relation.clone(), 0..3),
                proptest::collection::vec(relation, 0..2),
                any::<bool>(),
                0..4u8,
            ),
            12,
        )
        .prop_map(|packages| {
            packages
                .into_iter()
                .enumerate()
                .map(|(at, (depends, pre, provides, priority))| {
                    let mut stanza = format!(
                        "Package: p{at}\nPriority: {}",
                        ["required", "important", "optional", "extra"][usize::from(priority)]
                    );
                    if !depends.is_empty() {
                        let _ = write!(stanza, "\nDepends: {}", depends.join(", "));
                    }
                    if !pre.is_empty() {
                        let _ = write!(stanza, "\nPre-Depends: {}", pre.join(", "));
                    }
                    if provides {
                        stanza.push_str("\nProvides: virtual");
                    }
                    stanza
                })
                .collect()
        })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn what_is_resolved_satisfies_every_relationship_in_dpkg_s_order_and_the_same_every_time(
            stanzas in universe_strategy(),
            wanted in proptest::collection::vec(0..12usize, 0..4),
        ) {
            let borrowed: Vec<&str> = stanzas.iter().map(String::as_str).collect();
            let indexes = catalogue(&borrowed);
            let universe = Universe::of(&indexes);
            let names: Vec<String> = wanted.iter().map(|at| format!("p{at}")).collect();
            let Ok(batches) = install(&universe, &Held::default(), &names) else {
                return Ok(());
            };
            // The same names in another order, and twice, are the same.
            let mut again: Vec<String> = names.iter().rev().cloned().collect();
            again.extend(names.iter().cloned());
            prop_assert_eq!(install(&universe, &Held::default(), &again), Ok(batches.clone()));
            // Every name, once.
            let all: Vec<&str> = batches.iter().flatten().map(|chosen| chosen.name.as_str()).collect();
            let set: BTreeSet<&str> = all.iter().copied().collect();
            prop_assert_eq!(set.len(), all.len());
            for name in &names {
                prop_assert!(set.contains(name.as_str()));
            }
            // Every relationship satisfied, a pre-dependency by an earlier
            // batch and a dependency by one no later.
            let at = |name: &str| batches.iter().position(|batch| batch.iter().any(|chosen| chosen.name == name));
            let provides = |name: &str| stanzas[name[1..].parse::<usize>().unwrap()].contains("Provides: virtual");
            for (position, batch) in batches.iter().enumerate() {
                for chosen in batch {
                    let candidate = &universe.candidates[chosen.name.as_str()];
                    for (relation, pre) in candidate.relationships() {
                        let by = relation.alternatives.iter().filter_map(|one| {
                            if one.name == "virtual" {
                                set.iter().copied().filter(|name| provides(name)).filter_map(at).min()
                            } else {
                                at(&one.name)
                            }
                        }).min();
                        prop_assert!(by.is_some(), "{} needs {}", chosen.name, relation.written);
                        let by = by.unwrap_or_default();
                        // One the package satisfies itself, by its name or
                        // by what it provides, it satisfies in its own batch.
                        let itself = relation.alternatives.iter().any(|one| {
                            one.name == chosen.name || (one.name == "virtual" && provides(&chosen.name))
                        });
                        if by != position || !itself {
                            if pre { prop_assert!(by < position || set.len() == 1, "{} pre-depends on {}", chosen.name, relation.written); }
                            else { prop_assert!(by <= position, "{} depends on {}", chosen.name, relation.written); }
                        }
                    }
                }
            }
        }
    }
}
