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

use atomos_debian::provides::Provided;
use atomos_debian::relation::{Alternative, Relation};
use atomos_debian::status;
use atomos_debian::version::compare;
use atomos_modulekit::packages::{Chosen, Root, Variant};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sandbox::Wanted;

use crate::index::{Catalogue, Entry, Relationships};

/// The architecture an image is built for, besides `all`.
pub(crate) const ARCHITECTURE: &str = "amd64";

atomos_error::error! {
    /// Why no set of packages could be worked out.
    #[derive(Debug, Clone, PartialEq, Eq)]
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
            "the pre-dependencies of {} go round in a circle: dpkg cannot configure any of them first", .0.join(", ")
        )]
        Circular(Vec<String>),
        /// Indexes that name no package a root is made of.
        #[error("the indexes this build verified name no package that is essential or required")]
        NoRoot,
        /// A package chosen whose relationships, as the store kept its index,
        /// do not read ([`crate::index::Entry::relationships`]).
        #[error(transparent)]
        Unread(#[from] crate::index::Unread),
    }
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
#[derive(Debug, Clone, Copy)]
struct Candidate<'c> {
    name: &'c str,
    version: &'c str,
    architecture: &'c str,
    entry: &'c Entry,
}

impl<'c> Candidate<'c> {
    /// The package `entry` is, as a candidate.
    fn of(entry: &'c Entry) -> Self {
        let (name, version, architecture) = entry.key();
        Self {
            name,
            version,
            architecture,
            entry,
        }
    }

    /// It chosen: its relationships read, where they are first asked for
    /// ([`Entry::relationships`]).
    ///
    /// # Errors
    ///
    /// [`Error::Unread`], for relationships that do not read.
    fn chosen(self) -> Result<Picked<'c>, Error> {
        Ok(Picked {
            candidate: self,
            relationships: self.entry.relationships()?,
        })
    }

    /// It as the module is given it.
    fn given(&self) -> Chosen {
        Chosen {
            name: self.name.to_owned(),
            version: self.version.to_owned(),
            architecture: self.architecture.to_owned(),
            file: Wanted {
                path: self.entry.path.clone(),
                file: file_name(self.name, self.version, self.architecture),
                size: self.entry.size,
            },
        }
    }
}

/// A candidate chosen, with its relationships read: the resolver reads the
/// relationships of what it chooses and of nothing else.
#[derive(Debug, Clone, Copy)]
struct Picked<'c> {
    candidate: Candidate<'c>,
    relationships: &'c Relationships,
}

impl<'c> Picked<'c> {
    /// Its relationships, the pre-dependencies first, each marked as one.
    fn relationships(&self) -> impl Iterator<Item = (&'c Relation, bool)> + use<'c> {
        let relationships = self.relationships;
        relationships
            .pre_depends
            .iter()
            .map(|relation| (relation, true))
            .chain(
                relationships
                    .depends
                    .iter()
                    .map(|relation| (relation, false)),
            )
    }
}

/// The name a package's file is handed to dpkg under, as dpkg and apt name
/// one: `<name>_<version>_<architecture>.deb`, an epoch's colon written
/// `%3a`.
#[must_use]
pub fn file_name(name: &str, version: &str, architecture: &str) -> String {
    format!("{name}_{}_{architecture}.deb", version.replace(':', "%3a"))
}

/// Of each name a catalogue names, the version a build installs -- the
/// newest for amd64, or else for `all` -- and every virtual package by what
/// provides it: worked out once, as the catalogue is read
/// ([`Catalogue`]), and read by every [`Universe`] of it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Candidates {
    /// Of each name, its candidate's place among the catalogue's entries,
    /// in the order of the names.
    chosen: Vec<usize>,
    /// Every virtual package, by its name: each candidate that provides it,
    /// by its place among the entries, and the version it provides.
    providers: BTreeMap<String, Vec<(usize, Option<String>)>>,
}

impl Candidates {
    /// The candidates of `entries`, in the order of their names, versions
    /// and architectures: of each name the newest version for amd64, or
    /// else for `all`.
    pub(crate) fn of(entries: &[Entry]) -> Self {
        let mut chosen = Vec::new();
        let mut first = 0;
        for named in entries.chunk_by(|one, other| one.name() == other.name()) {
            let mut newest: Option<(usize, &str, &str)> = None;
            for (at, entry) in (first..).zip(named) {
                let (_, version, architecture) = entry.key();
                if architecture != ARCHITECTURE && architecture != "all" {
                    continue;
                }
                let better = newest.is_none_or(|(_, held, held_for)| {
                    // amd64 before `all`, then the newer.
                    match (held_for == ARCHITECTURE, architecture == ARCHITECTURE) {
                        (false, true) => true,
                        (true, false) => false,
                        _ => compare(version, held) == Ordering::Greater,
                    }
                });
                if better {
                    newest = Some((at, version, architecture));
                }
            }
            chosen.extend(newest.map(|(at, _, _)| at));
            first += named.len();
        }
        let mut providers: BTreeMap<String, Vec<(usize, Option<String>)>> = BTreeMap::new();
        for (at, entry) in chosen
            .iter()
            .filter_map(|at| Some((*at, entries.get(*at)?)))
        {
            for provided in &entry.provides {
                providers
                    .entry(provided.name.clone())
                    .or_default()
                    .push((at, provided.version.clone()));
            }
        }
        Self { chosen, providers }
    }
}

/// Every package the indexes name, as its one candidate, and every virtual
/// package by what provides it: what a catalogue worked out as it was read
/// (`Candidates`), so that making one reads nothing.
#[derive(Debug, Clone, Copy)]
pub struct Universe<'c> {
    catalogue: &'c Catalogue,
}

impl<'c> Universe<'c> {
    /// The candidates of what `catalogue` names: of each name the newest
    /// version for amd64, or else for `all`.
    #[must_use]
    pub fn of(catalogue: &'c Catalogue) -> Self {
        Self { catalogue }
    }

    /// The candidate at `at` among the catalogue's entries.
    fn at(self, at: usize) -> Option<Candidate<'c>> {
        self.catalogue.entries().get(at).map(Candidate::of)
    }

    /// Every candidate, in the order of their names.
    fn candidates(self) -> impl Iterator<Item = Candidate<'c>> + use<'c> {
        let candidates = self.catalogue.candidates();
        candidates.chosen.iter().filter_map(move |at| self.at(*at))
    }

    /// The candidate of the name `name`, if any index names one for amd64
    /// or for `all`.
    fn candidate(self, name: &str) -> Option<Candidate<'c>> {
        let chosen = &self.catalogue.candidates().chosen;
        let entries = self.catalogue.entries();
        let found = chosen
            .binary_search_by(|at| entries.get(*at).map_or("", Entry::name).cmp(name))
            .ok()?;
        self.at(*chosen.get(found)?)
    }

    /// The candidate that satisfies `alternative` and can be installed: the
    /// package of its name, where the constraint allows its candidate; or a
    /// provider, the one of the highest priority and then the first by name.
    fn installable(self, alternative: &Alternative) -> Option<Candidate<'c>> {
        if let Some(candidate) = self.candidate(&alternative.name)
            && alternative.allows(candidate.version)
        {
            return Some(candidate);
        }
        self.catalogue
            .candidates()
            .providers
            .get(alternative.name.as_str())?
            .iter()
            .filter(|(_, at)| alternative.allows_provided(at.as_deref()))
            .filter_map(|(provider, _)| self.at(*provider))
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

impl Held {
    /// What `tree`'s dpkg database says is there: each package whose files
    /// are on the disk ([`status::State::files_on_disk`]); nothing for a
    /// tree without one.
    ///
    /// # Errors
    ///
    /// [`status::Error`], for a database that does not read.
    pub fn of(tree: &Rootfs) -> Result<Self, status::Error> {
        let text = tree
            .read(status::PATH)
            .map_or_else(Default::default, String::from_utf8_lossy);
        let mut held = Self::default();
        for package in status::read(&text)? {
            let Some(version) = package.version() else {
                continue;
            };
            if package.status.state.files_on_disk() {
                held.add(package.name, version, &package.provides()?);
            }
        }
        Ok(held)
    }

    /// `name` at `version`, providing what `provided` names.
    pub(crate) fn add(&mut self, name: &str, version: &str, provided: &[Provided]) {
        self.versions.insert(name.to_owned(), version.to_owned());
        for one in provided {
            self.provides
                .entry(one.name.clone())
                .or_default()
                .push((name.to_owned(), one.version.clone()));
        }
    }

    /// Whether it holds a package that satisfies `alternative`.
    fn satisfies(&self, alternative: &Alternative) -> bool {
        self.versions
            .get(&alternative.name)
            .is_some_and(|version| alternative.allows(version))
            || self.provides.get(&alternative.name).is_some_and(|all| {
                all.iter()
                    .any(|(_, at)| alternative.allows_provided(at.as_deref()))
            })
    }
}

/// Packages chosen so far, by name.
type Set<'c> = BTreeMap<&'c str, Picked<'c>>;

/// The chosen package that satisfies `alternative`, if one does.
fn satisfier<'c>(chosen: &Set<'c>, alternative: &Alternative) -> Option<Picked<'c>> {
    if let Some(picked) = chosen.get(alternative.name.as_str())
        && alternative.allows(picked.candidate.version)
    {
        return Some(*picked);
    }
    chosen.values().copied().find(|picked| {
        picked.candidate.entry.provides.iter().any(|provided| {
            provided.name == alternative.name
                && alternative.allows_provided(provided.version.as_deref())
        })
    })
}

/// What `from` reaches in `set`: each relationship `held` does not satisfy
/// followed to its first alternative `set` satisfies ([`satisfier`]), as
/// [`batches`] orders by. The one walk that both keeps what [`closure`]
/// chose and finds [`root`]'s essential part, so that the two never follow
/// a relationship to different packages -- a provider chosen and then
/// passed over for another would be laid though nothing needs it.
fn reached<'c>(set: &Set<'c>, held: &Held, from: impl IntoIterator<Item = Picked<'c>>) -> Set<'c> {
    let mut reached: Set<'c> = BTreeMap::new();
    let mut next: Vec<Picked<'c>> = from.into_iter().collect();
    while let Some(picked) = next.pop() {
        if reached.insert(picked.candidate.name, picked).is_some() {
            continue;
        }
        next.extend(picked.relationships().filter_map(|(relation, _)| {
            if relation
                .alternatives
                .iter()
                .any(|alternative| held.satisfies(alternative))
            {
                return None;
            }
            relation
                .alternatives
                .iter()
                .find_map(|alternative| satisfier(set, alternative))
        }));
    }
    reached
}

/// `roots` and everything they need that `held` does not satisfy: what is
/// chosen while each relationship is met, then only what the roots reach
/// through it ([`reached`]).
fn closure<'c>(
    universe: Universe<'c>,
    held: &Held,
    roots: impl IntoIterator<Item = Candidate<'c>>,
) -> Result<Set<'c>, Error> {
    let roots: Vec<Picked<'c>> = roots
        .into_iter()
        .map(Candidate::chosen)
        .collect::<Result<_, _>>()?;
    let mut chosen: Set<'c> = roots
        .iter()
        .map(|picked| (picked.candidate.name, *picked))
        .collect();
    let satisfied = |relation: &Relation, chosen: &Set<'c>| {
        relation.alternatives.iter().any(|alternative| {
            held.satisfies(alternative) || satisfier(chosen, alternative).is_some()
        })
    };
    loop {
        let unsatisfied = chosen.values().find_map(|picked| {
            picked
                .relationships()
                .find(|(relation, _)| !satisfied(relation, &chosen))
                .map(|(relation, _)| (picked.candidate, relation))
        });
        let Some((needing, relation)) = unsatisfied else {
            return Ok(reached(&chosen, held, roots));
        };
        let installable = relation
            .alternatives
            .iter()
            .find_map(|alternative| universe.installable(alternative));
        let Some(found) = installable else {
            return Err(Error::Unsatisfiable {
                package: needing.name.to_owned(),
                version: needing.version.to_owned(),
                relation: relation.to_string(),
            });
        };
        chosen.insert(found.name, found.chosen()?);
    }
}

/// `chosen` in batches, as dpkg needs them given `held`: each package after
/// what it pre-depends on, and in no batch before what it depends on.
fn batches(chosen: &Set<'_>, held: &Held) -> Result<Vec<Vec<Chosen>>, Error> {
    // What each package waits for among the chosen: a satisfier that is
    // chosen and not held, by its name, and whether it is a pre-dependency.
    let waits: BTreeMap<&str, Vec<(&str, bool)>> = chosen
        .values()
        .map(|picked| {
            let edges = picked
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
                    (by.candidate.name != picked.candidate.name).then_some((by.candidate.name, pre))
                })
                .collect();
            (picked.candidate.name, edges)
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
                out[*at].push(chosen[name].candidate.given());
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

/// The packages of a root filesystem of `variant`: every package the
/// indexes name as one it starts from ([`Variant::starts_from`]: `Essential:
/// yes`, and `Priority: required` where the variant is
/// [`Variant::Required`]), and what they need -- its essential part first,
/// in the order of its pre-dependencies, and the rest in batches.
///
/// # Errors
///
/// [`Error`]: no such package, a relationship nothing satisfies, or
/// pre-dependencies in a circle.
pub fn root(universe: &Universe<'_>, variant: Variant) -> Result<Root, Error> {
    let roots: Vec<Candidate<'_>> = universe
        .candidates()
        .filter(|candidate| {
            variant.starts_from(candidate.entry.essential, &candidate.entry.priority)
        })
        .collect();
    if roots.is_empty() {
        return Err(Error::NoRoot);
    }
    let set = closure(*universe, &Held::default(), roots)?;
    // The essential part: what `Essential: yes` names, and what that needs
    // within the set, by the walk the closure kept the set by.
    let essential = reached(
        &set,
        &Held::default(),
        set.values()
            .copied()
            .filter(|picked| picked.candidate.entry.essential),
    );
    let laid_first = batches(&essential, &Held::default())?
        .into_iter()
        .flatten()
        .collect();
    let mut held = Held::default();
    for picked in essential.values() {
        let candidate = picked.candidate;
        held.add(candidate.name, candidate.version, &candidate.entry.provides);
    }
    let rest: Set<'_> = set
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
            .candidate(name)
            .ok_or_else(|| Error::Unknown(name.to_owned()))?;
        if held.versions.get(name).map(String::as_str) != Some(candidate.version) {
            roots.push(candidate);
        }
    }
    let chosen = closure(*universe, held, roots)?;
    batches(&chosen, held)
}

/// Every package of a root of `variant` with `names` installed into it, in
/// the order of their names: [`root`], then [`install`] into what it holds
/// -- what a Debian environment holds ([`crate::environment`]), and an
/// environment of the build facility ([`crate::facility`]).
///
/// # Errors
///
/// As [`root`] and [`install`].
pub fn environment(
    universe: &Universe<'_>,
    variant: Variant,
    names: &[String],
) -> Result<Vec<Chosen>, Error> {
    let laid = root(universe, variant)?;
    let mut held = Held::default();
    for chosen in laid.all() {
        let provided = universe
            .candidate(&chosen.name)
            .map_or(&[][..], |candidate| &candidate.entry.provides);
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
    use std::collections::{BTreeMap, BTreeSet};
    use std::fmt::Write as _;

    use atomos_modulekit::packages::{Chosen, Variant};
    use atomos_modulekit::rootfs::Rootfs;
    use proptest::prelude::*;

    use super::{Error, Held, Universe, environment, file_name, install, rank, root};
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

    /// Verifies: REQ-BUILD-787. Technique: a planted fault -- kept rows
    /// whose `Depends` no index reads as, of an essential package and of
    /// one nothing chooses; oracle: the resolver reads the relationships of
    /// what it chooses and of nothing else, and refuses what does not read,
    /// naming the table.
    #[test]
    fn a_chosen_package_whose_kept_relationships_do_not_read_is_refused_and_no_other_is_read() {
        let row = |name: &str, depends: &str, essential: &str| {
            format!("{name}\t1\tamd64\t00\t{name}.deb\t1\t1\t\t{depends}\t\t{essential}\t\t\t\t\n")
        };
        let table = [
            row("base", "b (>= )", "yes"),
            row("vim", "", "no"),
            row("unread", "c (= )", "no"),
        ]
        .concat();
        let catalogue = Catalogue::of(
            &table,
            "http://archive/debian",
            Some(crate::index::Component::Main),
        )
        .expect("a kept table: what does not read is read where it is asked for");
        let universe = Universe::of(&catalogue);
        let refused = root(&universe, Variant::Essential);
        let table = |unread: &crate::index::Unread| unread.table == "http://archive/debian";
        assert!(
            matches!(&refused, Err(Error::Unread(unread)) if table(unread)),
            "{refused:?}"
        );
        let said = refused.map_err(|error| atomos_error::said(&error));
        assert!(
            said.as_ref().is_err_and(|said| said.starts_with(
                "the table kept of http://archive/debian is not one this build reads: base: its \
                 Depends does not read"
            )),
            "{said:?}"
        );
        assert_eq!(
            install(&universe, &Held::default(), &["vim".to_owned()]).map(|batches| batches
                .iter()
                .map(|batch| names(batch).join(" "))
                .collect::<Vec<_>>()),
            Ok(vec!["vim".to_owned()]),
            "what is never chosen is never read"
        );
        assert!(matches!(
            install(&universe, &Held::default(), &["unread".to_owned()]),
            Err(Error::Unread(_))
        ));
    }

    #[test]
    fn a_provider_ranks_by_its_priority_as_apt_ranks_it() {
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
                .candidate(name)
                .map(|candidate| (candidate.version, candidate.architecture))
        };
        assert_eq!(candidate("arm"), None, "not for this machine");
        assert_eq!(candidate("both"), Some(("1", "amd64")));
        assert_eq!(candidate("native"), Some(("1", "amd64")), "amd64 first");
        assert_eq!(candidate("newer"), Some(("10", "amd64")));
    }

    /// Technique: an invalid input at the reader's boundary; oracle:
    /// dpkg(1), which writes a status into every paragraph. The reader
    /// before decision 0273 read such a database as holding nothing.
    #[test]
    fn a_database_that_does_not_read_is_refused_not_read_as_holding_nothing() {
        let mut tree = Rootfs::new();
        tree.write("/var/lib/dpkg/status", b"Package: a\nVersion: 1\n", 0o644)
            .expect("written");
        assert!(matches!(
            Held::of(&tree),
            Err(atomos_debian::status::Error::Missing {
                field: "Status",
                ..
            })
        ));
        // A package of no version, which dpkg writes only where its files
        // are gone: nothing held of it.
        tree.write(
            "/var/lib/dpkg/status",
            b"Package: a\nStatus: purge ok not-installed\n",
            0o644,
        )
        .expect("written");
        assert_eq!(Held::of(&tree), Ok(Held::default()));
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
            &Held::of(&tree).expect("a database that reads"),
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
        let laid = root(&universe, Variant::Required).expect("a root");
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
        let held = Held::of(&tree).expect("a database that reads");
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
            root(&Universe::of(&indexes), Variant::Required),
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
            root(&Universe::of(&circle), Variant::Required),
            Err(Error::Circular(_))
        ));
        assert_eq!(
            root(
                &Universe::of(&catalogue(&["Package: vim"])),
                Variant::Required
            ),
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
        let laid = root(&Universe::of(&indexes), Variant::Required).expect("a root");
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
        let all = environment(
            &Universe::of(&indexes),
            Variant::Required,
            &["gcc".to_owned()],
        )
        .expect("resolved");
        assert_eq!(names(&all), ["binutils", "dash", "gcc"]);
    }

    /// The two variants over one archive, partitioned by the fields that
    /// choose them: an essential package and what it needs is in both; a
    /// required one, and what only it needs, in the larger alone; an
    /// important one -- the priority just below the boundary -- in neither,
    /// unless a name asks for it.
    #[test]
    fn the_essential_variant_is_the_required_one_less_what_only_required_packages_bring() {
        let indexes = catalogue(&[
            "Package: dash
Essential: yes
Priority: required
Pre-Depends: libc6",
            "Package: libc6
Priority: optional",
            "Package: apt
Priority: required
Depends: libapt",
            "Package: libapt
Priority: optional
Depends: libc6",
            "Package: less
Priority: important",
            "Package: make
Priority: optional",
        ]);
        let universe = Universe::of(&indexes);
        let essential = root(&universe, Variant::Essential).expect("a root");
        assert_eq!(names(&essential.essential), ["libc6", "dash"]);
        assert!(essential.rest.is_empty(), "{:?}", essential.rest);
        let required = root(&universe, Variant::Required).expect("a root");
        assert_eq!(names(&required.essential), names(&essential.essential));
        assert_eq!(
            required
                .rest
                .iter()
                .map(|batch| names(batch))
                .collect::<Vec<_>>(),
            [vec!["apt", "libapt"]]
        );
        let named = |variant| {
            let all = environment(&universe, variant, &["make".to_owned()]).expect("resolved");
            all.into_iter()
                .map(|chosen| chosen.name)
                .collect::<Vec<_>>()
        };
        assert_eq!(named(Variant::Essential), ["dash", "libc6", "make"]);
        assert_eq!(
            named(Variant::Required),
            ["apt", "dash", "libapt", "libc6", "make"]
        );
        // An archive with nothing essential has no root of either variant,
        // however many required packages it names.
        let none = catalogue(&["Package: apt\nPriority: required"]);
        assert_eq!(
            root(&Universe::of(&none), Variant::Essential),
            Err(Error::NoRoot)
        );
    }

    /// The archive the property below found (stage 2 of 2026-12-24): p3
    /// and p7 essential, p3 needing `virtual`, which p1 (important) and p8
    /// (required) provide, and p7 needing p1. The closure chose p8 for
    /// `virtual`, the required provider, and then p1 for p7; the essential
    /// part's walk took p1 for `virtual`, the first by name, and p8 was laid
    /// as a rest nothing needs. One walk keeps the set: p1 meets both, and
    /// p8 is laid only where the variant starts from it.
    #[test]
    fn a_provider_chosen_and_then_reached_by_nothing_is_not_laid() {
        let mut stanzas: Vec<String> = (0..12)
            .map(|at| format!("Package: p{at}\nPriority: required"))
            .collect();
        stanzas[1] = "Package: p1\nPriority: important\nProvides: virtual".to_owned();
        stanzas[3] = "Package: p3\nPriority: required\nDepends: virtual\nEssential: yes".to_owned();
        stanzas[7] = "Package: p7\nPriority: required\nDepends: p1\nEssential: yes".to_owned();
        stanzas[8] = "Package: p8\nPriority: required\nProvides: virtual".to_owned();
        let borrowed: Vec<&str> = stanzas.iter().map(String::as_str).collect();
        let indexes = catalogue(&borrowed);
        let universe = Universe::of(&indexes);
        let essential = root(&universe, Variant::Essential).expect("a root");
        assert_eq!(names(&essential.essential), ["p1", "p3", "p7"]);
        assert!(essential.rest.is_empty(), "{:?}", essential.rest);
        let required = root(&universe, Variant::Required).expect("a root");
        assert_eq!(names(&required.essential), ["p1", "p3", "p7"]);
        let mut rest: Vec<&str> = required
            .rest
            .iter()
            .flat_map(|batch| names(batch))
            .collect();
        rest.sort_unstable();
        assert_eq!(
            rest,
            ["p0", "p10", "p11", "p2", "p4", "p5", "p6", "p8", "p9"]
        );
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
        // 20,000 archives: at 256 the run that found the provider chosen
        // and then passed over was one in many (stage 2 of 2026-12-24).
        #![proptest_config(atomos_testkit::properties::with_cases(20_000))]

        /// Whatever the archive, each variant's root holds every package
        /// it starts from, satisfies every relationship of what it holds
        /// within itself -- an alternative may be met by another package in
        /// each, as each set offers -- and is the same every time; the
        /// essential variant's has no rest.
        #[test]
        fn each_variant_s_root_holds_what_it_starts_from_closed_and_the_same_every_time(
            stanzas in universe_strategy(),
            essential in proptest::collection::vec(any::<bool>(), 12),
        ) {
            let marked: Vec<String> = stanzas
                .iter()
                .zip(&essential)
                .map(|(stanza, essential)| {
                    if *essential { format!("{stanza}\nEssential: yes") } else { stanza.clone() }
                })
                .collect();
            let borrowed: Vec<&str> = marked.iter().map(String::as_str).collect();
            let indexes = catalogue(&borrowed);
            let universe = Universe::of(&indexes);
            let provides = |name: &str| stanzas[name[1..].parse::<usize>().unwrap()].contains("Provides: virtual");
            for variant in [Variant::Essential, Variant::Required] {
                let Ok(laid) = root(&universe, variant) else {
                    continue;
                };
                prop_assert_eq!(root(&universe, variant), Ok(laid.clone()));
                if variant == Variant::Essential {
                    prop_assert!(laid.rest.is_empty());
                }
                let held: BTreeSet<&str> = laid.all().map(|chosen| chosen.name.as_str()).collect();
                for candidate in universe.candidates() {
                    if variant.starts_from(candidate.entry.essential, &candidate.entry.priority) {
                        prop_assert!(held.contains(candidate.name), "{:?} lacks {}", variant, candidate.name);
                    }
                }
                for chosen in laid.all() {
                    let candidate = universe.candidate(&chosen.name).expect("a candidate");
                    let picked = candidate.chosen().expect("read");
                    for (relation, _) in picked.relationships() {
                        let met = relation.alternatives.iter().any(|one| {
                            if one.name == "virtual" {
                                held.iter().any(|name| provides(name))
                            } else {
                                held.contains(one.name.as_str())
                            }
                        });
                        prop_assert!(met, "{:?}: {} needs {}", variant, chosen.name, relation);
                    }
                }
            }
        }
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
                    let candidate = universe.candidate(&chosen.name).expect("a candidate");
                    let picked = candidate.chosen().expect("read");
                    for (relation, pre) in picked.relationships() {
                        let by = relation.alternatives.iter().filter_map(|one| {
                            if one.name == "virtual" {
                                set.iter().copied().filter(|name| provides(name)).filter_map(at).min()
                            } else {
                                at(&one.name)
                            }
                        }).min();
                        prop_assert!(by.is_some(), "{} needs {}", chosen.name, relation);
                        let by = by.unwrap_or_default();
                        // One the package satisfies itself, by its name or
                        // by what it provides, it satisfies in its own batch.
                        let itself = relation.alternatives.iter().any(|one| {
                            one.name == chosen.name || (one.name == "virtual" && provides(&chosen.name))
                        });
                        if by != position || !itself {
                            if pre { prop_assert!(by < position || set.len() == 1, "{} pre-depends on {}", chosen.name, relation); }
                            else { prop_assert!(by <= position, "{} depends on {}", chosen.name, relation); }
                        }
                    }
                }
            }
        }
    }

    /// A package's name, version and architecture.
    type Key = (String, String, String);

    /// A package as the eager reader before measurement 0564 kept it: its
    /// facts and its relationships, every field read with its table.
    type Eager = (
        (String, String, u64, u64),
        (Vec<atomos_debian::provides::Provided>, bool, String),
        crate::index::Relationships,
    );

    /// What the catalogue read every row eagerly made of `tables` -- each
    /// with the archive its files are under -- as `Catalogue::add` did before
    /// measurement 0564: each package by its key, the first table's, and
    /// each place the package last named there.
    fn eagerly(tables: &[(String, &str)]) -> (BTreeMap<Key, Eager>, BTreeMap<String, Key>) {
        let (mut entries, mut at) = (BTreeMap::new(), BTreeMap::new());
        for (table, archive) in tables {
            for line in table.lines() {
                let fields: Vec<&str> = line.split('\t').collect();
                let [
                    name,
                    version,
                    architecture,
                    sha256,
                    file,
                    size,
                    installed,
                    pre,
                    depends,
                    provides,
                    essential,
                    priority,
                    source,
                    built,
                    linked,
                ] = fields[..]
                else {
                    panic!("a row of fifteen: {line}");
                };
                let key = (name.to_owned(), version.to_owned(), architecture.to_owned());
                if entries.contains_key(&key) {
                    continue;
                }
                let read = |field: &str| atomos_debian::relation::read(field).expect("read");
                let relationships = crate::index::Relationships {
                    pre_depends: read(pre),
                    depends: read(depends),
                    source: (!source.is_empty()).then(|| {
                        let named = atomos_debian::source::read(source).expect("read");
                        crate::index::Source {
                            name: named.name.to_owned(),
                            version: named.version.map(str::to_owned),
                        }
                    }),
                    built_using: read(built),
                    static_built_using: read(linked),
                };
                let path = format!("{archive}/{file}");
                at.insert(path.clone(), key.clone());
                let facts = (
                    sha256.to_owned(),
                    path,
                    size.parse().expect("a size"),
                    installed.parse().expect("a size"),
                );
                let offered = atomos_debian::provides::read(provides).expect("read");
                let said = (offered, essential == "yes", priority.to_owned());
                entries.insert(key, (facts, said, relationships));
            }
        }
        (entries, at)
    }

    /// Indexes of a few names, versions and architectures that meet --
    /// the same package in two, two at one place -- each package with its
    /// relationships, what it provides and its source, every field one the
    /// index's reader reads: each its archive's root.
    fn indexes() -> impl Strategy<Value = Vec<(String, &'static str)>> {
        const NAMES: [&str; 4] = ["a", "b", "libc", "v"];
        const VERSIONS: [&str; 5] = ["1", "1.0", "2", "1:0.9", "2~rc1"];
        const ARCHITECTURES: [&str; 3] = ["amd64", "all", "i386"];
        const RELATIONS: [&str; 5] = ["", "a", "b (>= 1)", "libc | v", "a, libc:any"];
        const PROVIDES: [&str; 3] = ["", "v", "v (= 2), w"];
        const SOURCES: [&str; 3] = ["", "src", "src (1:2.0)"];
        let package = (
            (0..4usize, 0..5usize, 0..3usize, 0..3usize),
            (0..5usize, 0..5usize, 0..5usize, 0..3usize),
            (0..3usize, any::<bool>(), 0..100u64),
        );
        let index = (proptest::collection::vec(package, 0..10), 0..2usize).prop_map(
            |(packages, archive)| {
                let mut index = String::new();
                for (
                    (name, version, architecture, file),
                    (pre, depends, built, provides),
                    (source, essential, size),
                ) in packages
                {
                    let _ = write!(
                        index,
                        "Package: {}\nVersion: {}\nArchitecture: {}\nFilename: pool/{file}.deb\n\
                         Size: {size}\nInstalled-Size: {}\nSHA256: {size:064x}\n",
                        NAMES[name],
                        VERSIONS[version],
                        ARCHITECTURES[architecture],
                        size * 3,
                    );
                    for (field, value) in [
                        ("Pre-Depends", RELATIONS[pre]),
                        ("Depends", RELATIONS[depends]),
                        ("Built-Using", RELATIONS[built]),
                        ("Static-Built-Using", RELATIONS[(built + 1) % 5]),
                        ("Provides", PROVIDES[provides]),
                        ("Source", SOURCES[source]),
                        ("Essential", if essential { "yes" } else { "" }),
                    ] {
                        if !value.is_empty() {
                            let _ = writeln!(index, "{field}: {value}");
                        }
                    }
                    index.push('\n');
                }
                let table = derived(index.as_bytes()).expect("an index of readable fields");
                let table = String::from_utf8(table).expect("text");
                (table, ["http://a", "http://b"][archive])
            },
        );
        proptest::collection::vec(index, 1..4)
    }

    /// Whether the catalogue reads `tables` as the eager reader did
    /// ([`eagerly`]): every entry, every place, and of each name the
    /// candidate, the newest and what it provides.
    fn read_alike(tables: &[(String, &str)]) -> Result<(), TestCaseError> {
        let catalogue = Catalogue::of_tables(
            tables
                .iter()
                .map(|(table, archive)| (table.as_str(), *archive, None)),
        )
        .expect("kept tables");
        let (entries, at) = eagerly(tables);
        let keys: Vec<(&str, &str, &str)> = catalogue.packages().map(|(key, _)| key).collect();
        let eager: Vec<(&str, &str, &str)> = (entries.keys())
            .map(|(name, version, architecture)| {
                (name.as_str(), version.as_str(), architecture.as_str())
            })
            .collect();
        prop_assert_eq!(keys, eager);
        for (
            (name, version, architecture),
            ((sha256, path, size, installed), (provides, essential, priority), relationships),
        ) in &entries
        {
            let entry = catalogue.entry(name, version, architecture).expect("named");
            prop_assert_eq!(
                (&entry.sha256, &entry.path, entry.size, entry.installed),
                (sha256, path, *size, *installed)
            );
            prop_assert_eq!(
                (&entry.provides, entry.essential, &entry.priority),
                (provides, *essential, priority)
            );
            prop_assert_eq!(entry.relationships(), Ok(relationships));
        }
        for (path, (name, version, architecture)) in &at {
            let entry = catalogue.at(path).expect("a package there");
            prop_assert_eq!(
                entry.key(),
                (name.as_str(), version.as_str(), architecture.as_str())
            );
        }
        prop_assert!(catalogue.at("http://a/pool/none.deb").is_none());
        // Of each name, the candidate the universe made of the eager
        // catalogue chose: amd64's newest, or else `all`'s.
        let universe = Universe::of(&catalogue);
        let mut providers: BTreeMap<String, Vec<(String, Option<String>)>> = BTreeMap::new();
        for name in ["a", "b", "libc", "v", "w"] {
            let mut newest: Option<(&str, &str)> = None;
            for (held, version, architecture) in entries.keys() {
                if held != name || !["amd64", "all"].contains(&architecture.as_str()) {
                    continue;
                }
                let better = newest.is_none_or(|(had, had_for)| {
                    match (had_for == "amd64", architecture == "amd64") {
                        (false, true) => true,
                        (true, false) => false,
                        _ => atomos_debian::version::compare(version, had).is_gt(),
                    }
                });
                if better {
                    newest = Some((version.as_str(), architecture.as_str()));
                }
            }
            let chosen = universe
                .candidate(name)
                .map(|candidate| (candidate.version, candidate.architecture));
            prop_assert_eq!(chosen, newest);
            if let Some((version, architecture)) = newest {
                let key = (name.to_owned(), version.to_owned(), architecture.to_owned());
                for provided in &entries[&key].1.0 {
                    providers
                        .entry(provided.name.clone())
                        .or_default()
                        .push((name.to_owned(), provided.version.clone()));
                }
            }
            for architecture in ["amd64", "all", "i386"] {
                let newest = (entries.keys())
                    .filter(|(held, _, built_for)| held == name && built_for == architecture)
                    .map(|(_, version, _)| version.as_str())
                    .max_by(|one, other| atomos_debian::version::compare(one, other));
                let found = catalogue
                    .newest(name, architecture)
                    .map(|(version, _)| version);
                prop_assert_eq!(found, newest);
            }
        }
        let entries = catalogue.entries();
        let provided: BTreeMap<String, Vec<(String, Option<String>)>> =
            (catalogue.candidates().providers.iter())
                .map(|(virtual_name, by)| {
                    let by = by
                        .iter()
                        .map(|(at, version)| (entries[*at].name().to_owned(), version.clone()));
                    (virtual_name.clone(), by.collect())
                })
                .collect();
        prop_assert_eq!(provided, providers);
        Ok(())
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-BUILD-787. Technique: property, a differential
        /// test -- seeded indexes read by the catalogue as it reads them
        /// now, and as the eager reader before measurement 0564 read them;
        /// oracle: the eager reader, entry for entry, place for place, and
        /// of each name the candidate and what it provides.
        #[test]
        fn the_catalogue_read_lazily_is_the_eager_reader_s_entry_for_entry(tables in indexes()) {
            read_alike(&tables)?;
        }
    }
}
