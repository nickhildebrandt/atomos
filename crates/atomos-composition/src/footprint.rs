// SPDX-License-Identifier: Apache-2.0

//! What a resource claims, reads and needs, where its realisation runs and
//! what it may do there (decision 0275 points 1, 6 and 8): each derived
//! from the resource's kind and parameters ([`crate::Resource`]), never
//! written by hand, so that the footprint and the declaration cannot drift
//! apart.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

use atomos_objects::{Aggregate, Name, NormalPath, Object, PackageName, ProjectPath};
use serde::{Deserialize, Serialize};

use crate::declaration::Resource;
use crate::node::Interface;

/// One claim on an owned object (decision 0275 point 1).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Claim {
    /// The resource alone decides the object: a second claimant
    /// contradicts it.
    Exclusive(Object),
    /// The resource gives the object to an aggregate's owner, which
    /// composes every contribution (decision 0275 point 4). Two equal
    /// contributions are one; whether two resources' different
    /// contributions at one object hold together is the aggregate's rule of
    /// composition, which the judgement over claimants reads (roadmap
    /// M3.167): one port opened to two zones by two modules does, one
    /// account given two identifiers does not.
    Contributes {
        /// The aggregate.
        to: Aggregate,
        /// The object within it.
        at: Object,
    },
}

impl Claim {
    /// The object claimed.
    #[must_use]
    pub fn object(&self) -> &Object {
        match self {
            Self::Exclusive(object) | Self::Contributes { at: object, .. } => object,
        }
    }
}

/// What a realisation reads, whose content enters its key (decision 0275
/// point 7): listings and absences are reads too.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Read {
    /// A path's entry and content.
    Path(NormalPath),
    /// The names in a directory.
    Listing(NormalPath),
    /// That a path is not there.
    Absence(NormalPath),
    /// One owned object's resolved value: `account:<name>` gives that
    /// account's identifiers, never the whole of passwd, so that a new
    /// account elsewhere changes no key that reads this one (decision 0275
    /// point 2).
    Object(Object),
    /// A file of the project, by its path in the project.
    Project(ProjectPath),
    /// Every contribution to an aggregate: what its owner composes.
    Contributions(Aggregate),
    /// The lock's pin of a download, by the download's name: the digest
    /// its bytes are held to.
    Pin(Name),
    /// The whole tree before a program step, whose reads are not known.
    Tree,
    /// The closure of the recipe output that meets `interface:package:<name>`:
    /// its version and every dependency's, as resolved.
    Closure(PackageName),
    /// The build's `SOURCE_DATE_EPOCH` (Q-277), which every program step
    /// sees.
    SourceDate,
}

/// What must be there for a resource or a module's work to work: an
/// interface, met by a provider (decision 0264's typed needs). Which
/// interfaces a resource's parameters need is derived with the resource;
/// what a module's own code uses it states (roadmap M15.65), each kind by
/// its constructor and what meets it by [`crate::Composition::resolve`]
/// (the module `resolution`). Its interface is made by those constructors
/// and by a resource's derivation alone, never written raw, so that a need
/// is always one of the kinds a provider can declare; it is read by
/// [`Need::interface`]. Outside this crate a raw interface is refused:
///
/// ```compile_fail
/// use atomos_composition::{Interface, Need};
/// let raw = Need(Interface::Soname("libgcrypt.so.20".to_owned()));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Need(pub(crate) Interface);

/// Where a realisation runs (decision 0275 points 1 and 8). Never on the
/// booted machine: an image's programs there are its services.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Place {
    /// Computed by atomos from the parameters and what is read; no program
    /// runs.
    Computed,
    /// A program in the image's build sandbox, over the image's tree.
    ImageSandbox,
    /// A program in the build facility's own environment, never the
    /// image's tree (decision 0056).
    Facility,
    /// Outside any image: a download through the one cache.
    Outside,
}

impl Place {
    /// Every place, once.
    pub const EVERY: [Self; 4] = [
        Self::Computed,
        Self::ImageSandbox,
        Self::Facility,
        Self::Outside,
    ];

    /// The word a text writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Computed => "computed",
            Self::ImageSandbox => "image-sandbox",
            Self::Facility => "facility",
            Self::Outside => "outside",
        }
    }
}

/// The rights a program step holds beyond its place's (decision 0275 point
/// 8: confined by default, every further right granted one by one).
/// [`Grants::default`] grants none. The set of rights is closed by this
/// type: a build has no network -- what a command needs arrives as a pinned
/// download through the lock (Nick, 2026-12-23 06:41 and 06:53) -- and no
/// device is ever handed in, so neither is a member to grant.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[serde(rename = "grants")]
pub struct Grants {
    /// The vault's secrets it is handed, by their references, each as a
    /// file in the sandbox and never in its environment.
    pub secrets: BTreeSet<Name>,
    /// The project's files it may read, by their paths in the project.
    pub project: BTreeSet<ProjectPath>,
    /// Whether it may write anywhere in the tree beyond what it claims, a
    /// command's outputs among them.
    pub writes_tree: bool,
    /// More time than its kind's bound, in seconds.
    pub time: Option<NonZeroU32>,
    /// More memory than its kind's bound, in MiB.
    pub memory: Option<NonZeroU32>,
}

impl Grants {
    /// How many rights it grants: each a finding of the risk analysis
    /// (decision 0154), one per right.
    #[must_use]
    pub fn count(&self) -> usize {
        self.secrets.len()
            + self.project.len()
            + usize::from(self.writes_tree)
            + usize::from(self.time.is_some())
            + usize::from(self.memory.is_some())
    }
}

/// A resource's footprint, derived from its kind and parameters.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Footprint {
    /// What it decides or contributes.
    pub claims: BTreeSet<Claim>,
    /// What its realisation reads.
    pub reads: BTreeSet<Read>,
    /// What must be there for it to work.
    pub needs: BTreeSet<Need>,
}

impl Footprint {
    /// Whether the footprint declares `read`: it names it; or it reads an
    /// aggregate's contributions and `read` is of an account or a group
    /// they name, which the aggregate's owner resolves (`resolved`); or it
    /// reads the whole tree and `read` is of a path in it.
    #[must_use]
    pub fn covers(&self, read: &Read, resolved: &Resolved) -> bool {
        self.reads.contains(read)
            || self.reads.iter().any(|declared| match (declared, read) {
                (Read::Contributions(aggregate), Read::Object(object)) => {
                    resolved.names(aggregate, object)
                }
                (Read::Tree, Read::Path(_) | Read::Listing(_) | Read::Absence(_)) => true,
                _ => false,
            })
    }
}

/// What the owners of aggregates resolve of the contributions they compose
/// (decision 0275 points 4 and 7), by aggregate: every account and group a
/// contribution to it is at -- a membership at both its group and its
/// account. The one set an owner may read through its view beside its
/// footprint's reads ([`Footprint::covers`]) and the one its content key
/// answers (`crate::key`), so that what is read and what is keyed cannot
/// drift apart.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Resolved {
    /// Each aggregate's accounts and groups.
    by_aggregate: BTreeMap<Aggregate, BTreeSet<Object>>,
}

impl Resolved {
    /// Nothing composed yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The same, with what `contributions` to `aggregate` are at.
    pub fn add(&mut self, aggregate: &Aggregate, contributions: &[Resource]) {
        let named = self.by_aggregate.entry(aggregate.clone()).or_default();
        for contribution in contributions {
            for claim in contribution.footprint().claims {
                let Claim::Contributes { to, at } = claim else {
                    continue;
                };
                if to != *aggregate {
                    continue;
                }
                match at {
                    Object::Account(_) | Object::Group(_) => {
                        named.insert(at);
                    }
                    Object::Member { group, account } => {
                        named.insert(Object::Group(group));
                        named.insert(Object::Account(account));
                    }
                    _ => {}
                }
            }
        }
    }

    /// Every account and group the owner of `aggregate` resolves, in
    /// order.
    pub fn of(&self, aggregate: &Aggregate) -> impl Iterator<Item = &Object> {
        self.by_aggregate.get(aggregate).into_iter().flatten()
    }

    /// Whether the owner of `aggregate` resolves `object`.
    #[must_use]
    pub fn names(&self, aggregate: &Aggregate, object: &Object) -> bool {
        self.of(aggregate).any(|named| named == object)
    }
}

#[cfg(test)]
mod tests {
    use atomos_objects::{Aggregate, Name, NormalPath, Object, PackageName, ProjectPath};

    use super::{Need, Place, Read};
    use crate::node::Interface;
    use crate::term;

    /// Verifies: REQ-IMAGE-349. Technique: error guessing. Oracle:
    /// specification.
    /// The text `Need`'s documentation refuses to compile outside the crate
    /// is the text of this twin, which compiles inside it, where the field
    /// is in reach, and makes the need its constructor makes: so the
    /// doctest fails for the field's privacy alone, never for a typo.
    #[test]
    fn a_raw_need_is_refused_outside_the_crate_for_its_field_alone() {
        let source = include_str!("footprint.rs");
        let refused = between(source, "/// ```compile_fail\n", "/// ```\n")
            .lines()
            .map(|line| line.trim_start_matches("/// "))
            .collect::<Vec<_>>()
            .join("\n")
            .replace("use atomos_composition::{Interface, Need};\n", "");
        let twin = between(source, "// twin: begin\n", "        // twin: end")
            .lines()
            .map(str::trim_start)
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(refused, twin);
        // twin: begin
        let raw = Need(Interface::Soname("libgcrypt.so.20".to_owned()));
        // twin: end
        assert_eq!(raw, Need::soname("libgcrypt.so.20"));
    }

    /// The text of `source` between the first `start` and the `end` after
    /// it.
    fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
        let from = source.find(start).expect("the start") + start.len();
        let length = source[from..].find(end).expect("the end");
        &source[from..from + length]
    }

    /// Verifies: REQ-RESOURCE-13. Technique: partition, every variant. Oracle:
    /// specification.
    #[test]
    fn every_place_is_written_by_its_word() {
        // Partition: every place. Oracle: decision 0275 points 1 and 8.
        let words: Vec<&str> = Place::EVERY.into_iter().map(Place::word).collect();
        assert_eq!(words, ["computed", "image-sandbox", "facility", "outside"]);
    }

    /// Verifies: REQ-RESOURCE-13, REQ-RESOURCE-14. Technique: partition,
    /// every variant. Oracle: the known answer -- each text as the writer
    /// before serde wrote it of the same read (termserde, on 0e1ce673f80),
    /// so that every key made of a read is the key it was.
    #[test]
    fn every_read_s_text_is_its_word_and_what_it_reads() {
        fn valid<T, E: std::error::Error>(read: Result<T, E>) -> T {
            read.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        }
        let cases = [
            (
                Read::Path(valid(NormalPath::read("/etc/hosts"))),
                "(path /etc/hosts)",
            ),
            (
                Read::Listing(valid(NormalPath::read("/srv/a b"))),
                "(listing \"/srv/a b\")",
            ),
            (
                Read::Absence(valid(NormalPath::read("/etc/nologin"))),
                "(absence /etc/nologin)",
            ),
            (
                Read::Object(valid(Object::read("account:kea"))),
                "(object account:kea)",
            ),
            (
                Read::Project(valid(ProjectPath::read("certs/ca.pem"))),
                "(project certs/ca.pem)",
            ),
            (
                Read::Contributions(valid(Aggregate::read("firewall"))),
                "(contributions firewall)",
            ),
            (Read::Pin(valid(Name::read("kea"))), "(pin kea)"),
            (Read::Tree, "tree"),
            (
                Read::Closure(valid(PackageName::read("libc6"))),
                "(closure libc6)",
            ),
            (Read::SourceDate, "source-date"),
        ];
        for (read, text) in cases {
            assert_eq!(term::text(&read), text);
            assert_eq!(term::read::<Read>(text), Ok(read));
        }
    }
}
