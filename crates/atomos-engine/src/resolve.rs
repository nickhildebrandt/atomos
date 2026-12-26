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

use crate::index::{Catalogue, Entry};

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
}

impl<'c> Candidate<'c> {
    /// Its relationships, the pre-dependencies first, each marked as one.
    fn relationships(&self) -> impl Iterator<Item = (&'c Relation, bool)> {
        self.entry
            .pre_depends
            .iter()
            .map(|relation| (relation, true))
            .chain(self.entry.depends.iter().map(|relation| (relation, false)))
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
    providers: BTreeMap<&'c str, Vec<(&'c str, Option<&'c str>)>>,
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
        let mut providers: BTreeMap<&'c str, Vec<(&'c str, Option<&'c str>)>> = BTreeMap::new();
        let candidates = newest
            .into_iter()
            .map(|(name, (version, architecture, entry))| {
                let candidate = Candidate {
                    name,
                    version,
                    architecture,
                    entry,
                };
                for provided in &entry.provides {
                    providers
                        .entry(provided.name.as_str())
                        .or_default()
                        .push((name, provided.version.as_deref()));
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
            .get(alternative.name.as_str())?
            .iter()
            .filter(|(_, at)| alternative.allows_provided(*at))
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
type Set<'u, 'c> = BTreeMap<&'c str, &'u Candidate<'c>>;

/// The chosen package that satisfies `alternative`, if one does.
fn satisfier<'u, 'c>(chosen: &Set<'u, 'c>, alternative: &Alternative) -> Option<&'u Candidate<'c>> {
    if let Some(candidate) = chosen.get(alternative.name.as_str())
        && alternative.allows(candidate.version)
    {
        return Some(candidate);
    }
    chosen.values().copied().find(|candidate| {
        candidate.entry.provides.iter().any(|provided| {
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
fn reached<'u, 'c>(
    set: &Set<'u, 'c>,
    held: &Held,
    from: impl IntoIterator<Item = &'u Candidate<'c>>,
) -> Set<'u, 'c> {
    let mut reached: Set<'u, 'c> = BTreeMap::new();
    let mut next: Vec<&'u Candidate<'c>> = from.into_iter().collect();
    while let Some(candidate) = next.pop() {
        if reached.insert(candidate.name, candidate).is_some() {
            continue;
        }
        next.extend(candidate.relationships().filter_map(|(relation, _)| {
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
fn closure<'u, 'c>(
    universe: &'u Universe<'c>,
    held: &Held,
    roots: impl IntoIterator<Item = &'u Candidate<'c>>,
) -> Result<Set<'u, 'c>, Error> {
    let roots: Vec<&'u Candidate<'c>> = roots.into_iter().collect();
    let mut chosen: Set<'u, 'c> = roots
        .iter()
        .map(|candidate| (candidate.name, *candidate))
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
    let roots: Vec<&Candidate<'_>> = universe
        .candidates
        .values()
        .filter(|candidate| {
            variant.starts_from(candidate.entry.essential, &candidate.entry.priority)
        })
        .collect();
    if roots.is_empty() {
        return Err(Error::NoRoot);
    }
    let set = closure(universe, &Held::default(), roots)?;
    // The essential part: what `Essential: yes` names, and what that needs
    // within the set, by the walk the closure kept the set by.
    let essential = reached(
        &set,
        &Held::default(),
        set.values()
            .copied()
            .filter(|candidate| candidate.entry.essential),
    );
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
            .candidates
            .get(chosen.name.as_str())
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
    use std::collections::BTreeSet;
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
                .candidates
                .get(name)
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
        #![proptest_config(atomos_testkit::properties::with_cases(
            20_000,
            "20,000 archives: at 256 the run that found the provider chosen and then passed over \
            was one in many (stage 2 of 2026-12-24)."
        ))]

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
                for candidate in universe.candidates.values() {
                    if variant.starts_from(candidate.entry.essential, &candidate.entry.priority) {
                        prop_assert!(held.contains(candidate.name), "{:?} lacks {}", variant, candidate.name);
                    }
                }
                for chosen in laid.all() {
                    let candidate = &universe.candidates[chosen.name.as_str()];
                    for (relation, _) in candidate.relationships() {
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
                    let candidate = &universe.candidates[chosen.name.as_str()];
                    for (relation, pre) in candidate.relationships() {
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
}
