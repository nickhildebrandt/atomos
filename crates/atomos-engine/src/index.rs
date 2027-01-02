// SPDX-License-Identifier: Apache-2.0

//! What the archive's package indexes say about each package (Q-084).
//!
//! A package's checksum worth recording is the SHA-256 of its `.deb` as
//! Debian's signed `Packages` index names it: the one anybody outside can
//! check against the archive or `snapshot.debian.org`. The verified
//! `InRelease` names each index by its hash, so an index is fetched by that
//! hash, checked against it twice -- compressed, and once unpacked -- and only
//! then read.
//!
//! Read once: the main suite's index is fifty-six megabytes unpacked, and
//! unpacking it takes longer than the rest of a warm build. What a build
//! needs of it -- each package's name, version, architecture, checksum, size
//! and file, and what the resolver reads: its relationships, what it
//! provides, whether it is essential and its priority ([`crate::resolve`])
//! -- is kept in the step store under the index's hash, as atomos's own
//! derived output (§13), and a later build reads that.
//!
//! Read back as little as a build asks: the catalogue holds the kept
//! tables' text, each package's facts where its row wrote them, and reads a
//! package's relationships and source at the first asking
//! ([`Entry::relationships`]) -- a build asks those of a few hundred of the
//! seventy thousand packages an archive names (measurement 0564). What the
//! resolver's candidates need of every package, what it provides, is read
//! with the table, and the candidates worked out once, as it is read
//! ([`crate::resolve::Universe`]).

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::sync::{Arc, OnceLock};

use atomos_archive_decoder::{Bounds, PRESET_MEMORY, decode};
use atomos_archive_methods::Xz;
use atomos_debian::packages::Package;
use atomos_debian::paragraph;
use atomos_debian::provides::{self, Provided};
use atomos_debian::relation::{self, Relation};
use atomos_modulekit::step::Step;
use atomos_oci::digest::Digest;

use crate::store::{Cache, Downloaded, Retention, Undownloaded, Unstored};
use crate::upstream::{Fetch, Unfetched};

atomos_error::error! {
    /// Why an index could not be had.
    #[derive(Debug)]
    pub enum Error {
        /// It could not be fetched.
        #[error(transparent)]
        Unfetched(#[from] Unfetched),
        /// What was fetched is not the file the release file names.
        #[error("{path} is not the file its release file names")]
        NotNamed {
            /// Its path below the archives' root.
            path: String,
        },
        /// Its release file says it is larger unpacked than an index is.
        #[error("{dists}/{path} is {size} bytes unpacked, past what an index is")]
        TooLarge {
            /// Its release file's directory.
            dists: String,
            /// Its path under that.
            path: String,
            /// Its size unpacked.
            size: u64,
        },
        /// It does not unpack.
        #[error("{path} does not unpack")]
        Unpacking {
            /// Its path below the archives' root.
            path: String,
            /// What unpacking it said.
            #[source]
            why: atomos_archive_decoder::Error,
        },
        /// It unpacks to other bytes than the release file names.
        #[error("{path} unpacks to something other than the index its release file names")]
        UnpacksOtherwise {
            /// Its path below the archives' root.
            path: String,
        },
        /// It unpacks, and is not an index.
        #[error("{dists}/{path}: {why}")]
        NotAnIndex {
            /// Its release file's directory.
            dists: String,
            /// Its path under that.
            path: String,
            /// What is wrong with it.
            why: Malformed,
        },
        /// What the store kept of an index is not what an index is kept as.
        #[error(transparent)]
        Kept(#[from] Malformed),
    }
}

atomos_error::error! {
    /// What is wrong with an index, or with what was kept of one.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// An index that is not UTF-8.
        #[error("an index that is not UTF-8")]
        NotUtf8,
        /// A package of the index that does not read.
        #[error("a package of the index does not read")]
        Package(#[source] atomos_debian::packages::Error),
        /// A field of relationships that does not read.
        #[error("{name}: its {field} does not read")]
        Relations {
            /// The package.
            name: String,
            /// The field.
            field: &'static str,
            /// Why it does not, boxed so that the error stays a few words wide.
            #[source]
            why: Box<relation::Error>,
        },
        /// A `Provides` that does not read.
        #[error("{name}: its Provides does not read")]
        Provides {
            /// The package.
            name: String,
            /// Why it does not, boxed so that the error stays a few words wide.
            #[source]
            why: Box<provides::Error>,
        },
        /// A `Source` that does not read: one a kept table's row holds, which
        /// [`derived`] never writes ([`Entry::relationships`]).
        #[error("{name}: its Source does not read")]
        Source {
            /// The package.
            name: String,
            /// Why it does not, boxed so that the error stays a few words wide.
            #[source]
            why: Box<atomos_debian::source::Error>,
        },
        /// A fact the table keeps between tabs that holds white space.
        #[error("{name}: a field that is not one value")]
        NotOneValue {
            /// The package.
            name: String,
        },
        /// A package whose facts the kept table cannot hold as a row.
        #[error("{name}: no row of the kept table")]
        Unwritable {
            /// The package.
            name: String,
            /// Why it is none.
            #[source]
            why: atomos_tsv::Unwritable,
        },
        /// What was kept is not text.
        #[error("a kept index that is not text")]
        KeptNotText,
        /// What was kept is not a table of packages.
        #[error("a kept index that is not one")]
        KeptNotATable,
    }
}

atomos_error::error! {
    /// A row of a kept table whose relationships or source do not read, found
    /// where they were first asked for ([`Entry::relationships`]): no table
    /// [`derived`] makes, whatever its seal says -- said with the index it was
    /// kept for.
    #[error("the table kept of {table} is not one this build reads: {why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unread {
        /// The index the table was kept for, `<dists>/<path>`; the archive's
        /// root for a table [`Catalogue::of`] was given.
        pub table: String,
        /// What of the row does not read.
        pub why: Malformed,
    }
}

/// One package index a verified release file names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Index {
    /// The archive, by its name below the root of Debian's archives, which
    /// a package's file is under: `debian`.
    pub archive: String,
    /// Where the release file named it from: `<archive>/dists/<suite>`, a
    /// path below the same root.
    pub dists: String,
    /// Its path there: `main/binary-amd64/Packages`.
    pub path: String,
    /// Its SHA-256, unpacked, in hex.
    pub sha256: String,
    /// Its size, unpacked.
    pub size: u64,
    /// The SHA-256 of its xz-compressed form, which is what is fetched.
    pub xz_sha256: String,
    /// And that form's size.
    pub xz_size: u64,
}

/// The indexes of a remembered answer, a row each: the table's columns, by
/// which [`Index::line`] writes a row and [`Index::from_line`] reads it.
const INDEXES: atomos_tsv::Form<7> = atomos_tsv::Form::new([
    "archive",
    "dists",
    "path",
    "sha256",
    "size",
    "xz_sha256",
    "xz_size",
]);

impl Index {
    /// The index as one row of a remembered answer's table of indexes.
    ///
    /// # Errors
    ///
    /// [`atomos_tsv::Unwritable`]: a field empty, or holding a tab or a
    /// line's end, which no row can hold.
    pub fn line(&self) -> Result<String, atomos_tsv::Unwritable> {
        INDEXES.write([
            &self.archive,
            &self.dists,
            &self.path,
            &self.sha256,
            &self.size.to_string(),
            &self.xz_sha256,
            &self.xz_size.to_string(),
        ])
    }

    /// The index a row of a remembered answer's table is, if it is one.
    #[must_use]
    pub fn from_line(line: &str) -> Option<Self> {
        let [archive, dists, path, sha256, size, xz_sha256, xz_size] = INDEXES.row(line).ok()?;
        Some(Self {
            archive: archive.to_owned(),
            dists: dists.to_owned(),
            path: path.to_owned(),
            sha256: sha256.to_owned(),
            size: size.parse().ok()?,
            xz_sha256: xz_sha256.to_owned(),
            xz_size: xz_size.parse().ok()?,
        })
    }
}

/// A package as an index names it.
///
/// What the resolver reads of a package only where it installs it -- its
/// relationships and the source it was built from -- is read where it is
/// first asked for ([`Entry::relationships`]) and kept; the rest is read
/// with its table.
#[derive(Debug, Clone)]
pub struct Entry {
    /// The SHA-256 of its `.deb`.
    pub sha256: String,
    /// Where the `.deb` is below the root of Debian's archives:
    /// `debian/pool/main/v/vim/vim_9.1.1230-2_amd64.deb`.
    pub path: String,
    /// The size of its `.deb`, in bytes; nought where the index does not say.
    pub size: u64,
    /// What it takes unpacked, in kibibytes (`Installed-Size`); nought where
    /// the index does not say.
    pub installed: u64,
    /// The virtual packages it provides (`Provides`); none where it names
    /// nothing. Read with its table: the resolver's candidates are every
    /// package's, each by what it provides ([`crate::resolve::Universe`]).
    pub provides: Vec<Provided>,
    /// Whether it is `Essential: yes`: part of every Debian system.
    pub essential: bool,
    /// Its `Priority`, as the index writes it; empty where it says none.
    pub priority: String,
    /// The component of the archive the index that named it lists -- what
    /// the archive says the package is in, whatever directory of its pool
    /// the file lies in -- or none, for an index of no component Debian has.
    pub component: Option<Component>,
    /// Where its row lies in the kept table it was read from, and what its
    /// relationships and source say once asked for
    /// ([`Entry::relationships`]).
    pub row: Row,
}

/// What a package says of the others, as its index writes it and the kept
/// table keeps it: its relationships (Debian Policy 7) and the source
/// package it was built from (5.6.1) -- read at the first asking
/// ([`Entry::relationships`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Relationships {
    /// What it needs configured before it is unpacked (`Pre-Depends`);
    /// none where it names nothing.
    pub pre_depends: Vec<Relation>,
    /// What it needs configured with it (`Depends`), the same way.
    pub depends: Vec<Relation>,
    /// The source package it was built from, as its `Source` field names
    /// it -- `busybox (1:1.37.0-6)` where a binary-only upload gave the
    /// package a version of its own -- read by atomos-debian; none where
    /// the index names none and the package is its own source (Debian
    /// Policy 5.6.1).
    pub source: Option<Source>,
    /// The source packages it carries the code of (`Built-Using`, Debian
    /// Policy 7.8), read as every relationship is; none where it names none.
    pub built_using: Vec<Relation>,
    /// The source packages linked statically into it
    /// (`Static-Built-Using`), the same way.
    pub static_built_using: Vec<Relation>,
}

impl Entry {
    /// Its name, version and architecture, as its row writes them.
    pub(crate) fn key(&self) -> (&str, &str, &str) {
        let [name, version, architecture] = &self.row.key;
        (
            self.row.at(name),
            self.row.at(version),
            self.row.at(architecture),
        )
    }

    /// Its name.
    pub(crate) fn name(&self) -> &str {
        self.key().0
    }

    /// Every fact of it, those read at the first asking as its row writes
    /// them.
    fn facts(&self) -> Facts<'_> {
        (
            (&self.sha256, &self.path, self.size, self.installed),
            (
                &self.provides,
                self.essential,
                &self.priority,
                self.component,
            ),
            self.key(),
            self.row.unread.clone().map(|range| self.row.at(&range)),
        )
    }

    /// What it says of the others -- its relationships and the source it
    /// was built from -- read from its row at the first asking, and kept.
    ///
    /// # Errors
    ///
    /// [`Unread`]: a row whose relationships or source do not read, naming
    /// the index its table was kept for -- the same at every asking.
    pub fn relationships(&self) -> Result<&Relationships, Unread> {
        let row = &self.row;
        match &**row.read.get_or_init(|| Box::new(row.read())) {
            Ok(relationships) => Ok(relationships),
            Err(unread) => Err(unread.clone()),
        }
    }
}

impl PartialEq for Entry {
    /// One where every fact of theirs is, the relationships and the source
    /// as their rows write them: whether either was asked for yet is no
    /// fact of the package.
    fn eq(&self, other: &Self) -> bool {
        self.facts() == other.facts()
    }
}

/// Every fact of an entry, those read at the first asking as its row
/// writes them ([`Entry::facts`]).
type Facts<'e> = (
    (&'e str, &'e str, u64, u64),
    (&'e [Provided], bool, &'e str, Option<Component>),
    (&'e str, &'e str, &'e str),
    [&'e str; 5],
);

impl Eq for Entry {}

/// A kept table as a catalogue holds it: its text, which every entry read
/// from it lies in, and the index it was kept for, which a row that does
/// not read is said with.
#[derive(Default)]
struct TableText {
    /// The table.
    text: String,
    /// The index, `<dists>/<path>`.
    table: String,
}

impl std::fmt::Debug for TableText {
    /// The index and the table's size: every entry of the table holds it,
    /// and the table is megabytes.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TableText")
            .field("table", &self.table)
            .field("bytes", &self.text.len())
            .finish()
    }
}

/// Where one entry's row lies in its kept table -- what of it is read only
/// where it is asked for -- and what that says, once it was.
#[derive(Debug, Clone)]
pub struct Row {
    /// The table.
    kept: Arc<TableText>,
    /// Its name, version and architecture.
    key: [Range<usize>; 3],
    /// Its `Pre-Depends`, `Depends`, `Source`, `Built-Using` and
    /// `Static-Built-Using`, as the table writes them.
    unread: [Range<usize>; 5],
    /// What they say, read at the first asking.
    read: OnceLock<Box<Result<Relationships, Unread>>>,
}

impl Row {
    /// What the table holds at `range`, one of this row's.
    fn at(&self, range: &Range<usize>) -> &str {
        &self.kept.text[range.clone()]
    }

    /// Its relationships and source, read: what [`derived`] read each of
    /// already, which a table it made reads again.
    fn read(&self) -> Result<Relationships, Unread> {
        let name = self.at(&self.key[0]);
        let [
            pre_depends,
            depends,
            source,
            built_using,
            static_built_using,
        ] = self.unread.clone().map(|range| self.at(&range));
        let relations = |field: &'static str, text: &str| {
            relation::read(text).map_err(|why| Malformed::Relations {
                name: name.to_owned(),
                field,
                why: Box::new(why),
            })
        };
        let read = || -> Result<Relationships, Malformed> {
            let source = (!source.is_empty())
                .then(|| atomos_debian::source::read(source))
                .transpose()
                .map_err(|why| Malformed::Source {
                    name: name.to_owned(),
                    why: Box::new(why),
                })?;
            Ok(Relationships {
                pre_depends: relations("Pre-Depends", pre_depends)?,
                depends: relations("Depends", depends)?,
                source: source.map(|named| Source {
                    name: named.name.to_owned(),
                    version: named.version.map(str::to_owned),
                }),
                built_using: relations("Built-Using", built_using)?,
                static_built_using: relations("Static-Built-Using", static_built_using)?,
            })
        };
        read().map_err(|why| Unread {
            table: self.kept.table.clone(),
            why,
        })
    }
}

/// Where `part` -- a slice of `text`, as the table's form reads its
/// columns -- lies in it; none where it does not lie in it whole, which
/// the form never hands back and the catalogue never reads.
fn within(text: &str, part: &str) -> Option<Range<usize>> {
    let start = part.as_ptr().addr().checked_sub(text.as_ptr().addr())?;
    let end = start.checked_add(part.len())?;
    (end <= text.len()).then_some(start..end)
}

/// The source package an entry was built from, as its `Source` field
/// names it ([`atomos_debian::source`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// Its name.
    pub name: String,
    /// Its version, where the field names one: where it does not, it is
    /// the package's own.
    pub version: Option<String>,
}

impl Source {
    /// The source as atomos-debian names one.
    #[must_use]
    pub fn named(&self) -> atomos_debian::source::Source<'_> {
        atomos_debian::source::Source {
            name: &self.name,
            version: self.version.as_deref(),
        }
    }
}

/// A component of Debian's archive (Debian Policy 2.2): what an index lists,
/// the first part of its path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Component {
    /// Free software that needs nothing outside it.
    Main,
    /// Free software that needs something that is not.
    Contrib,
    /// What is not free, but for firmware.
    NonFree,
    /// Firmware that is not free.
    NonFreeFirmware,
}

impl Component {
    /// The component the index at `path` lists -- `main` for
    /// `main/binary-amd64/Packages` -- if it is one of Debian's.
    #[must_use]
    pub fn of_index(path: &str) -> Option<Self> {
        match path.split('/').next()? {
            "main" => Some(Self::Main),
            "contrib" => Some(Self::Contrib),
            "non-free" => Some(Self::NonFree),
            "non-free-firmware" => Some(Self::NonFreeFirmware),
            _ => None,
        }
    }

    /// Its name, as the archive writes it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Main => "main",
            Self::Contrib => "contrib",
            Self::NonFree => "non-free",
            Self::NonFreeFirmware => "non-free-firmware",
        }
    }

    /// Whether what it holds is free software, as the Debian Free Software
    /// Guidelines have it: `main`'s and `contrib`'s.
    #[must_use]
    pub fn is_free(self) -> bool {
        matches!(self, Self::Main | Self::Contrib)
    }
}

/// What installing some packages takes: unpacked. Their fetching is no
/// part of a step's limit ([`crate::watchdog`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Weight {
    /// Packages.
    pub packages: u64,
    /// Kibibytes unpacked.
    pub installed: u64,
}

/// Every package the indexes name.
///
/// Its packages in one list, in the order of their names, versions and
/// architectures, each once -- the first an index named -- their facts where
/// their kept tables wrote them: no name is copied out of a table, and no
/// lookup allocates. The resolver's candidates are worked out of it once,
/// as it is read ([`crate::resolve::Universe`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Catalogue {
    /// Every package, in the order of its name, version and architecture.
    entries: Vec<Entry>,
    /// Each entry by where its file is: its place among `entries`, in the
    /// order of the places.
    at: Vec<usize>,
    /// Of each name, the version the resolver installs, and every virtual
    /// package by what provides it.
    candidates: crate::resolve::Candidates,
}

impl Catalogue {
    /// The package of this name, version and architecture, if an index names
    /// it.
    #[must_use]
    pub fn entry(&self, name: &str, version: &str, architecture: &str) -> Option<&Entry> {
        let found = self
            .entries
            .binary_search_by(|entry| entry.key().cmp(&(name, version, architecture)))
            .ok()?;
        self.entries.get(found)
    }

    /// Every package any index names, by name, version and architecture.
    pub fn packages(&self) -> impl Iterator<Item = ((&str, &str, &str), &Entry)> {
        self.entries.iter().map(|entry| (entry.key(), entry))
    }

    /// Every package, in the order of its name, version and architecture:
    /// what the resolver's candidates are places among.
    pub(crate) fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Of each name, the version the resolver installs, and every virtual
    /// package by what provides it.
    pub(crate) fn candidates(&self) -> &crate::resolve::Candidates {
        &self.candidates
    }

    /// The package whose file is at `path`, if an index names one there.
    #[must_use]
    pub fn at(&self, path: &str) -> Option<&Entry> {
        let found = self
            .at
            .binary_search_by(|at| self.entries[*at].path.as_str().cmp(path))
            .ok()?;
        self.entries.get(self.at[found])
    }

    /// Every package of this name, in the order of their versions and
    /// architectures.
    pub(crate) fn named(&self, name: &str) -> &[Entry] {
        let from = self.entries.partition_point(|entry| entry.name() < name);
        let named = &self.entries[from..];
        &named[..named.partition_point(|entry| entry.name() == name)]
    }

    /// The newest version of a package any index names for this
    /// architecture, as apt would choose it among the suites: Debian's order
    /// of versions, not a string's.
    #[must_use]
    pub fn newest(&self, name: &str, architecture: &str) -> Option<(&str, &Entry)> {
        self.named(name)
            .iter()
            .map(|entry| (entry.key(), entry))
            .filter(|((_, _, built_for), _)| *built_for == architecture)
            .map(|((_, version, _), entry)| (version, entry))
            .max_by(|(one, _), (other, _)| atomos_debian::version::compare(one, other))
    }

    /// What installing these packages takes at most, each with what it
    /// needs, and what that needs: every package once, the newest of it --
    /// for this architecture, or for all -- leaving out those `counted`
    /// already, and counting these.
    ///
    /// At most, nearly: a package the image has already, from the base or a
    /// step before, is counted as if it had not, unless it was counted
    /// before; and of a choice the first the archive has is taken, which may
    /// be the larger. A choice of virtual packages only -- which an index
    /// names only as what another provides -- counts as nothing.
    ///
    /// # Errors
    ///
    /// [`Unread`]: the relationships of a package it weighs do not read.
    pub fn weight<'a>(
        &self,
        names: impl IntoIterator<Item = &'a str>,
        architecture: &str,
        counted: &mut BTreeSet<String>,
    ) -> Result<Weight, Unread> {
        let mut weight = Weight::default();
        let mut next: Vec<String> = names.into_iter().map(str::to_owned).collect();
        while let Some(name) = next.pop() {
            if counted.contains(&name) {
                continue;
            }
            let Some((_, entry)) = self
                .newest(&name, architecture)
                .or_else(|| self.newest(&name, "all"))
            else {
                continue;
            };
            weight.packages += 1;
            weight.installed += entry.installed;
            let relationships = entry.relationships()?;
            // Of a choice, the first the archive has: a virtual package is
            // provided by another, which an index names only as itself.
            next.extend(
                relationships
                    .pre_depends
                    .iter()
                    .chain(&relationships.depends)
                    .filter_map(|relation| {
                        relation
                            .alternatives
                            .iter()
                            .map(|alternative| alternative.name.as_str())
                            .find(|name| self.names(name) || counted.contains(*name))
                    })
                    .filter(|name| !counted.contains(*name))
                    .map(str::to_owned),
            );
            counted.insert(name);
        }
        Ok(weight)
    }

    /// Whether any index names a package of this name.
    #[must_use]
    pub fn names(&self, name: &str) -> bool {
        !self.named(name).is_empty()
    }

    /// Whether no index was read into it.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Every name these steps install that no index names, in the order the
    /// steps come, each once (Q-090).
    ///
    /// A virtual package is one of them: apt installs one only when a single
    /// package provides it, and which one that is belongs in the
    /// configuration rather than in apt's choice.
    #[must_use]
    pub fn unknown<'a>(&self, steps: impl IntoIterator<Item = &'a Step>) -> Vec<Unknown> {
        let mut seen = BTreeSet::new();
        let mut unknown = Vec::new();
        for step in steps {
            for name in &step.installs {
                if self.names(name) || !seen.insert(name.as_str()) {
                    continue;
                }
                unknown.push(Unknown {
                    name: name.clone(),
                    asked: step.declared.as_ref().map_or_else(
                        || format!("the step `{}`", step.summary),
                        ToString::to_string,
                    ),
                    nearest: self.nearest(name),
                });
            }
        }
        unknown
    }

    /// The names an index does have that are nearest this one: what was
    /// probably meant.
    fn nearest(&self, name: &str) -> Vec<String> {
        let names = self
            .entries
            .chunk_by(|one, other| one.name() == other.name())
            .filter_map(|named| named.first().map(Entry::name));
        atomos_yaml::near::nearest(name, names)
            .into_iter()
            .map(str::to_owned)
            .collect()
    }
}

/// A package a step installs that the archive does not have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unknown {
    /// The name, as the step gave it.
    pub name: String,
    /// Where it was asked for: the field and line, or the step.
    pub asked: String,
    /// The names the archive has that are nearest it, if any is near.
    pub nearest: Vec<String>,
}

impl std::fmt::Display for Unknown {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "`{}`, which {} asks for", self.name, self.asked)?;
        match self.nearest.as_slice() {
            [] => Ok(()),
            [one] => write!(formatter, " (`{one}` is a package)"),
            several => write!(
                formatter,
                " ({} are packages)",
                atomos_yaml::near::listed(several)
            ),
        }
    }
}

/// The largest an index may be unpacked: the main suite's is fifty-six
/// megabytes.
const LARGEST: u64 = 512 << 20;

/// An index's table, unpacked, and what the cache could not keep of it --
/// the table, the index as it was fetched -- where anything.
type Table = (Vec<u8>, Vec<Unstored>);

/// Read every index into one catalogue, fetching an index only when the store
/// does not hold what was read of it before -- and say which the store could
/// not keep.
///
/// # Errors
///
/// Why an index could not be had: not fetched, not the bytes its hash says,
/// not unpacked, or not an index. A build says so rather than recording
/// packages without their checksums in silence (§6a).
pub fn read(
    indexes: &[Index],
    cache: &Cache,
    fetch: Fetch<'_>,
) -> Result<(Catalogue, Vec<Unstored>), Error> {
    // Every index at once, each fetched and unpacked on a thread of its
    // own: the main suite's takes 0.7 s to unpack, and the others need not
    // wait for it (the performance research of 2026-12-17, §9 rank 4). Two
    // suites' indexes of the same bytes -- each empty one -- are fetched
    // once. Added in the order given, so that the same indexes are the same
    // catalogue.
    let mut firsts = std::collections::BTreeSet::new();
    let distinct: Vec<&Index> = indexes
        .iter()
        .filter(|index| firsts.insert(index.sha256.as_str()))
        .collect();
    let tables: Vec<Result<Table, Error>> = std::thread::scope(|scope| {
        let reading: Vec<_> = distinct
            .iter()
            .map(|index| scope.spawn(crate::spent::accounted(move || table(index, cache, fetch))))
            .collect();
        reading
            .into_iter()
            .map(|reading| {
                reading
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            })
            .collect()
    });
    let mut tables: std::collections::BTreeMap<&str, Result<Table, Error>> = distinct
        .iter()
        .map(|index| index.sha256.as_str())
        .zip(tables)
        .collect();
    // Each table once, however many indexes are of its bytes, named by the
    // first of them.
    let mut kept: BTreeMap<&str, Arc<TableText>> = BTreeMap::new();
    let mut read = Vec::with_capacity(indexes.len());
    let mut unkept = Vec::new();
    for index in indexes {
        let sha256 = index.sha256.as_str();
        let table = match tables.remove(sha256) {
            Some(table) => {
                let (table, unstored) = table?;
                unkept.extend(unstored);
                let text = String::from_utf8(table).map_err(|_| Malformed::KeptNotText)?;
                let table = format!("{}/{}", index.dists, index.path);
                Arc::clone(
                    kept.entry(sha256)
                        .or_insert(Arc::new(TableText { text, table })),
                )
            }
            None => Arc::clone(kept.entry(sha256).or_default()),
        };
        read.push((
            table,
            index.archive.as_str(),
            Component::of_index(&index.path),
        ));
    }
    Ok((Catalogue::of_kept(read)?, unkept))
}

/// What is kept of one index: from the store, or fetched, read and kept --
/// and, where the store could not keep it, why, for the build to say.
fn table(index: &Index, cache: &Cache, fetch: Fetch<'_>) -> Result<Table, Error> {
    let served = || {
        let table = cache.index_table(&index.sha256)?;
        // The index it was read from is what the build is made of too,
        // and stays while the build's record does: a fresh build reads it
        // again from there rather than from the archive (Q-307).
        if let Ok(digest) = xz_digest(index) {
            cache.marks_used(&digest);
        }
        Some((table, Vec::new()))
    };
    if let Some(table) = served() {
        return Ok(table);
    }
    // Held in the run's share while it is derived and kept, where the cache
    // names one, and looked for there again once held: a test of the run
    // that held it first has kept it by then (D-20261230-1927-17).
    let held = cache.index_table_making(&index.sha256);
    if held.is_some()
        && let Some(table) = served()
    {
        return Ok(table);
    }
    let (unpacked, mut unkept) = unpacked(index, cache, fetch)?;
    let table = derived(&unpacked).map_err(|why| Error::NotAnIndex {
        dists: index.dists.clone(),
        path: index.path.clone(),
        why,
    })?;
    // A store that cannot keep it costs the next build a download; this one
    // has what it needs.
    unkept.extend(
        cache
            .keep_index_table(&index.sha256, &table)
            .err()
            .map(|error| Unstored {
                summary: format!("{}/{}", index.dists, index.path),
                why: error.to_string(),
            }),
    );
    // Let go of once it is kept: a test of the run waiting for it is
    // served it now.
    drop(held);
    Ok((table, unkept))
}

/// An index in its xz form, by the hash the verified release file names:
/// from the cache where it is kept and holds, or fetched by that hash, held
/// to it and to its size, and kept ([`Cache::download`]) -- and, where it
/// was not kept, why.
///
/// # Errors
///
/// Why it could not be had: not fetched, or not those bytes.
fn compressed(
    index: &Index,
    cache: &Cache,
    fetch: Fetch<'_>,
) -> Result<(Vec<u8>, Option<Unstored>), Error> {
    let directory = index
        .path
        .rsplit_once('/')
        .map_or("", |(directory, _)| directory);
    let path = format!(
        "{}/{directory}/by-hash/SHA256/{}",
        index.dists, index.xz_sha256
    );
    let digest = xz_digest(index).map_err(|_| Error::NotNamed { path: path.clone() })?;
    match cache.download(Retention::Collected, &digest, Some(index.xz_size), || {
        fetch(&path)
    }) {
        Ok(Downloaded { bytes, unkept }) => Ok((
            bytes,
            unkept.map(|error| Unstored {
                summary: format!("{}/{}.xz", index.dists, index.path),
                why: error.to_string(),
            }),
        )),
        Err(Undownloaded::Unfetched(error)) => Err(error.into()),
        Err(Undownloaded::Mismatched { .. }) => Err(Error::NotNamed { path }),
    }
}

/// The digest an index's xz form is kept under: the SHA-256 its verified
/// release file names.
fn xz_digest(index: &Index) -> Result<Digest, atomos_oci::digest::Error> {
    Digest::read(&format!("sha256:{}", index.xz_sha256))
}

/// An index no larger than an index is, had by its hash and held to it
/// before and after unpacking --
/// and, where its xz form was fetched and not kept, why.
fn unpacked(
    index: &Index,
    cache: &Cache,
    fetch: Fetch<'_>,
) -> Result<(Vec<u8>, Vec<Unstored>), Error> {
    // Refused for its size before anything is fetched or kept of it.
    if index.size > LARGEST {
        return Err(Error::TooLarge {
            dists: index.dists.clone(),
            path: index.path.clone(),
            size: index.size,
        });
    }
    let (compressed, unkept) = compressed(index, cache, fetch)?;
    let path = format!("{}/{}.xz", index.dists, index.path);
    // Unpacked to the size the release file names at most: a byte more is
    // other bytes than it names, refused there and never read on.
    let bounds = Bounds {
        expanded_bytes: index.size,
        memory_bytes: PRESET_MEMORY,
    };
    let unpacked = match decode(Xz::default(), &compressed, bounds) {
        Ok(unpacked) => unpacked,
        Err(atomos_archive_decoder::Error::Expanded { .. }) => {
            return Err(Error::UnpacksOtherwise { path });
        }
        Err(why) => return Err(Error::Unpacking { path, why }),
    };
    if unpacked.len() as u64 != index.size || crate::manifest::digest(&unpacked) != index.sha256 {
        return Err(Error::UnpacksOtherwise { path });
    }
    Ok((unpacked, unkept.into_iter().collect()))
}

/// What is kept of an index: a line a package, its name, version,
/// architecture, checksum, file, size, installed size, pre-dependencies,
/// dependencies, what it provides, whether it is essential, its priority,
/// its source and the sources it carries the code of, built in and linked
/// statically, each row written by the table's one form (`KEPT`) -- a
/// table [`Catalogue::of`] reads back, whatever the index held. A
/// relationship field is kept as the index writes it, its white space each
/// one space, so that no tab of an index is one in the table.
///
/// # Errors
///
/// [`Malformed`], for an index that is not UTF-8, a package of it that
/// does not read (atomos-debian's reader, decision 0273), relationships or
/// a `Provides` that do not, a fact the table keeps that is not one value,
/// or a package the form cannot write as a row.
pub fn derived(index: &[u8]) -> Result<Vec<u8>, Malformed> {
    let text = std::str::from_utf8(index).map_err(|_| Malformed::NotUtf8)?;
    let mut out = String::with_capacity(index.len() / 4);
    for paragraph in paragraph::paragraphs(text) {
        let package = paragraph
            .map_err(|error| Malformed::Package(atomos_debian::packages::Error::Paragraph(error)))
            .and_then(|paragraph| Package::of(paragraph).map_err(Malformed::Package))?;
        let name = package.name;
        if [package.architecture, package.filename]
            .iter()
            .any(|value| value.contains(['\t', ' ']))
        {
            return Err(Malformed::NotOneValue {
                name: name.to_owned(),
            });
        }
        // A field with the lines that continue it -- a long relationship
        // field may be folded -- as one line, each run of white space one
        // space: no tab of an index is one in the table.
        let folded = |field: &str| {
            package
                .paragraph
                .get(field)
                .map_or_default(|value| value.folded().into_owned())
        };
        for field in [
            "Pre-Depends",
            "Depends",
            "Built-Using",
            "Static-Built-Using",
        ] {
            relation::read(&folded(field)).map_err(|why| Malformed::Relations {
                name: name.to_owned(),
                field,
                why: Box::new(why),
            })?;
        }
        provides::read(&folded("Provides")).map_err(|why| Malformed::Provides {
            name: name.to_owned(),
            why: Box::new(why),
        })?;
        let essential = if package.essential { "yes" } else { "no" };
        let row = KEPT
            .write([
                name,
                package.version,
                package.architecture,
                &package.sha256.to_ascii_lowercase(),
                package.filename,
                &package.size.unwrap_or(0).to_string(),
                &package.installed_size.unwrap_or(0).to_string(),
                &folded("Pre-Depends"),
                &folded("Depends"),
                &folded("Provides"),
                essential,
                &folded("Priority"),
                &folded("Source"),
                &folded("Built-Using"),
                &folded("Static-Built-Using"),
            ])
            .map_err(|why| Malformed::Unwritable {
                name: name.to_owned(),
                why,
            })?;
        out.push_str(&row);
        out.push('\n');
    }
    Ok(out.into_bytes())
}

/// The kept table of an index ([`derived`], [`Catalogue::of`]): a row a
/// package, its columns in this order. What the index may leave unsaid of
/// a package -- its relationships, what it provides, its priority, its
/// source and the sources it carries the code of -- is an optional column,
/// empty where the index names nothing.
const KEPT: atomos_tsv::Form<15> = atomos_tsv::Form::new([
    "name",
    "version",
    "architecture",
    "sha256",
    "file",
    "size",
    "installed",
    "pre_depends",
    "depends",
    "provides",
    "essential",
    "priority",
    "source",
    "built_using",
    "static_built_using",
])
.with_optional(&[
    "pre_depends",
    "depends",
    "provides",
    "priority",
    "source",
    "built_using",
    "static_built_using",
]);

impl Catalogue {
    /// A catalogue of what a kept table says, its files under this archive's
    /// root and its packages in `component`: for a test of what reads one,
    /// and the fuzz targets that hold [`derived`] to making only tables this
    /// reads. A row that does not read is said with the archive's root
    /// ([`Unread::table`]).
    ///
    /// # Errors
    ///
    /// [`Malformed`], for a table that is not one.
    pub fn of(table: &str, archive: &str, component: Option<Component>) -> Result<Self, Malformed> {
        Self::of_tables([(table, archive, component)])
    }

    /// [`Catalogue::of`] these tables, in their order, each with the
    /// archive's root its files are under and the component of its
    /// packages: of a package two of them name, the first's.
    ///
    /// # Errors
    ///
    /// [`Malformed`], for a table that is not one.
    pub fn of_tables<'a>(
        tables: impl IntoIterator<Item = (&'a str, &'a str, Option<Component>)>,
    ) -> Result<Self, Malformed> {
        Self::of_kept(tables.into_iter().map(|(table, archive, component)| {
            let kept = TableText {
                text: table.to_owned(),
                table: archive.to_owned(),
            };
            (Arc::new(kept), archive, component)
        }))
    }

    /// A catalogue of what these kept tables say, in their order, each with
    /// the archive's root its files are under and the component of the index
    /// it was read from: of a package two of them name, the first's.
    fn of_kept<'a>(
        tables: impl IntoIterator<Item = (Arc<TableText>, &'a str, Option<Component>)>,
    ) -> Result<Self, Malformed> {
        let mut read = Vec::new();
        for (kept, archive, component) in tables {
            rows(&kept, archive, component, &mut read)?;
        }
        // Each package once, the first an index named: the places they were
        // read in, in the order of their keys and of equals the first, each
        // key once -- sorted where they lie, not moved.
        let mut order: Vec<usize> = (0..read.len()).collect();
        {
            let keys: Vec<(&str, &str, &str)> = read.iter().map(Entry::key).collect();
            order.sort_unstable_by(|one, other| (keys[*one], one).cmp(&(keys[*other], other)));
            order.dedup_by(|later, first| keys[*later] == keys[*first]);
        }
        let mut read: Vec<Option<Entry>> = read.into_iter().map(Some).collect();
        let entries: Vec<Entry> = (order.iter())
            .filter_map(|place| read.get_mut(*place).and_then(Option::take))
            .collect();
        // Of two packages at one place, the one named last.
        let mut at: Vec<usize> = (0..entries.len()).collect();
        at.sort_unstable_by(|one, other| {
            let (first, second) = (&entries[*one].path, &entries[*other].path);
            (first, std::cmp::Reverse(order[*one])).cmp(&(second, std::cmp::Reverse(order[*other])))
        });
        at.dedup_by(|later, kept| entries[*later].path == entries[*kept].path);
        let candidates = crate::resolve::Candidates::of(&entries);
        Ok(Self {
            entries,
            at,
            candidates,
        })
    }
}

/// Every row of the kept table `kept` an entry, its file under `archive`'s
/// root and its package in `component`, put after those `into` holds: its
/// relationships and source left in the table until they are asked for
/// ([`Entry::relationships`]).
fn rows(
    kept: &Arc<TableText>,
    archive: &str,
    component: Option<Component>,
    into: &mut Vec<Entry>,
) -> Result<(), Malformed> {
    let text = kept.text.as_str();
    for row in KEPT.rows(text) {
        let Ok(row) = row else {
            return Err(Malformed::KeptNotATable);
        };
        let [
            name,
            version,
            architecture,
            sha256,
            file,
            size,
            installed,
            pre_depends,
            depends,
            provides,
            essential,
            priority,
            source,
            built_using,
            static_built_using,
        ] = row.values;
        let (Ok(size), Ok(installed)) = (size.parse(), installed.parse()) else {
            return Err(Malformed::KeptNotATable);
        };
        let essential = match essential {
            "yes" => true,
            "no" => false,
            _ => return Err(Malformed::KeptNotATable),
        };
        let Ok(provides) = provides::read(provides) else {
            return Err(Malformed::KeptNotATable);
        };
        let place = |part: &str| within(text, part).ok_or(Malformed::KeptNotATable);
        let entry = Entry {
            sha256: sha256.to_owned(),
            path: [archive, file].join("/"),
            size,
            installed,
            provides,
            essential,
            priority: priority.to_owned(),
            component,
            row: Row {
                kept: Arc::clone(kept),
                key: [place(name)?, place(version)?, place(architecture)?],
                unread: [
                    place(pre_depends)?,
                    place(depends)?,
                    place(source)?,
                    place(built_using)?,
                    place(static_built_using)?,
                ],
                read: OnceLock::new(),
            },
        };
        into.push(entry);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use atomos_archive_encoder::{Encoder, Encoding};
    use atomos_archive_methods::Xz;
    use atomos_debian::relation::Relation;

    use super::{
        Catalogue, Component, Index, LARGEST, Malformed, Unknown, Weight, derived, read, within,
    };
    use crate::manifest::digest;
    use crate::store::Cache;

    /// A catalogue of the kept table `table`, its files under `archive`'s
    /// root, its packages in `main`.
    fn kept(table: &[u8], archive: &str) -> Catalogue {
        Catalogue::of(
            std::str::from_utf8(table).expect("text"),
            archive,
            Some(Component::Main),
        )
        .expect("a table")
    }

    #[test]
    fn an_index_says_the_component_it_lists_by_its_path() {
        for (path, component, free) in [
            ("main/binary-amd64/Packages", Component::Main, true),
            ("contrib/binary-amd64/Packages", Component::Contrib, true),
            ("non-free/binary-amd64/Packages", Component::NonFree, false),
            (
                "non-free-firmware/binary-amd64/Packages",
                Component::NonFreeFirmware,
                false,
            ),
        ] {
            assert_eq!(Component::of_index(path), Some(component), "{path}");
            assert_eq!(
                path.split('/').next(),
                Some(component.word()),
                "the archive's own name"
            );
            assert_eq!(component.is_free(), free, "{path}");
        }
        // No component Debian has: a package of it is of none.
        assert_eq!(
            Component::of_index("restricted/binary-amd64/Packages"),
            None
        );
        assert_eq!(Component::of_index(""), None);
    }

    #[test]
    fn several_names_as_near_are_all_said() {
        let unknown = |nearest: &[&str]| {
            Unknown {
                name: "vimm".to_owned(),
                asked: "`packages` at line 4, column 5".to_owned(),
                nearest: nearest.iter().map(|name| (*name).to_owned()).collect(),
            }
            .to_string()
        };
        assert_eq!(
            unknown(&["vifm", "vim", "vimb"]),
            "`vimm`, which `packages` at line 4, column 5 asks for (`vifm`, `vim` and `vimb` are \
             packages)"
        );
        assert_eq!(
            unknown(&["vifm", "vim"]),
            "`vimm`, which `packages` at line 4, column 5 asks for (`vifm` and `vim` are packages)"
        );
    }

    #[test]
    fn the_newest_of_a_package_is_debians_newest_for_the_architecture() {
        let index = b"Package: busybox-static\nVersion: 1:1.37.0-6+b9\nArchitecture: amd64\n\
                      Filename: pool/main/b/busybox/old.deb\n\
                      SHA256: 0000000000000000000000000000000000000000000000000000000000000001\n\n\
                      Package: busybox-static\nVersion: 1:1.37.0-6+deb13u1\nArchitecture: amd64\n\
                      Filename: pool/updates/b/busybox/new.deb\n\
                      SHA256: 0000000000000000000000000000000000000000000000000000000000000002\n\n\
                      Package: busybox-static\nVersion: 1:1.38.0-1\nArchitecture: arm64\n\
                      Filename: pool/main/b/busybox/arm.deb\n\
                      SHA256: 0000000000000000000000000000000000000000000000000000000000000003\n\n\
                      Package: busybox-staticx\nVersion: 9\nArchitecture: amd64\n\
                      Filename: pool/main/x.deb\n\
                      SHA256: 0000000000000000000000000000000000000000000000000000000000000004\n";
        let catalogue = kept(&derived(index).expect("an index"), "debian");
        let (version, entry) = catalogue.newest("busybox-static", "amd64").expect("named");
        assert_eq!(version, "1:1.37.0-6+deb13u1");
        assert!(entry.path.ends_with("new.deb"), "{}", entry.path);
        assert_eq!(catalogue.newest("busybox", "amd64"), None);
    }

    #[test]
    fn what_is_kept_of_a_package_is_its_five_facts() {
        let index = b"Package: busybox\nVersion: 1:1.37.0-6+b9\nArchitecture: amd64\n\
                      Source: busybox  (1:1.37.0-6)\nBuilt-Using: glibc (= 2.41-12)\n\
                      Static-Built-Using: golang-1.24 (= 1.24.4-1),\n rust-x (= 1)\n\
                      Description: a shell\n and more\nFilename: pool/main/b/busybox/b.deb\n\
                      Size: 400\nSHA256: ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef0123456789\n\n\
                      Package: vim\nVersion: 2:9.1\nArchitecture: amd64\n\
                      Filename: pool/main/v/vim/v.deb\n\
                      SHA256: 0000000000000000000000000000000000000000000000000000000000000000\n";
        let catalogue = kept(&derived(index).expect("an index"), "debian");
        let busybox = catalogue
            .entry("busybox", "1:1.37.0-6+b9", "amd64")
            .expect("named");
        let read = busybox.relationships().expect("its relationships read");
        assert_eq!(
            busybox.sha256,
            "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
        );
        assert_eq!(busybox.path, "debian/pool/main/b/busybox/b.deb");
        let written = |relations: &[Relation]| {
            relations
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        };
        assert_eq!(
            read.source,
            Some(super::Source {
                name: "busybox".to_owned(),
                version: Some("1:1.37.0-6".to_owned())
            })
        );
        assert_eq!(
            read.source.as_ref().map(super::Source::named),
            Some(atomos_debian::source::Source {
                name: "busybox",
                version: Some("1:1.37.0-6")
            })
        );
        assert_eq!(
            (
                written(&read.built_using).as_str(),
                written(&read.static_built_using).as_str()
            ),
            (
                "glibc (= 2.41-12)",
                "golang-1.24 (= 1.24.4-1), rust-x (= 1)"
            ),
            "kept as the index writes them, folded lines one, each space one"
        );
        let vim = catalogue.entry("vim", "2:9.1", "amd64").expect("named");
        let vim = vim.relationships().expect("its relationships read");
        assert!(vim.source.is_none() && vim.built_using.is_empty());
        assert!(catalogue.names("vim"));
        assert!(!catalogue.names("emacs"));
        assert!(catalogue.entry("busybox", "1:1.36", "amd64").is_none());
    }

    /// Technique: a round trip through the kept table; oracle: Debian
    /// Policy 7.1, by which a tab in a relationship field is white space
    /// like any other and a folded field one logical line.
    #[test]
    fn what_a_package_needs_and_provides_is_kept_as_the_index_says_it() {
        let table = derived(
            format!(
                "Package: a\nVersion: 1\nArchitecture: all\nSHA256: {}\nFilename: a.deb\n\
                 Depends: b\t(>= 1),\n c | d\nProvides: e (= 2)\nEssential: yes\nPriority: required\n",
                "0".repeat(64)
            )
            .as_bytes(),
        )
        .expect("an index");
        let text = std::str::from_utf8(&table).expect("text");
        assert!(text.contains("\tb (>= 1), c | d\te (= 2)\t"), "{text}");
        let catalogue =
            Catalogue::of(text, "http://archive", Some(Component::Main)).expect("read back");
        let entry = catalogue.entry("a", "1", "all").expect("named");
        let read = entry.relationships().expect("its relationships read");
        let depends: Vec<String> = read.depends.iter().map(ToString::to_string).collect();
        assert_eq!(depends, ["b (>= 1)", "c | d"]);
        assert_eq!(read.pre_depends, Vec::new());
        assert_eq!(
            (
                entry.provides[0].name.as_str(),
                entry.provides[0].version.as_deref()
            ),
            ("e", Some("2"))
        );
        assert_eq!(
            (entry.essential, entry.priority.as_str()),
            (true, "required")
        );
    }

    /// Technique: one invalid field per kind of relationship; oracle:
    /// Debian Policy 7.1 and 7.5. Before decision 0273 the index's reader
    /// kept a field like these, and the resolver read each alternative that
    /// did not read as naming nothing.
    #[test]
    fn an_index_whose_relationships_do_not_read_is_refused() {
        let stanza = |extra: &str| {
            format!(
                "Package: a\nVersion: 1\nArchitecture: all\nSHA256: {}\nFilename: a.deb\n{extra}\n",
                "0".repeat(64)
            )
        };
        for (extra, field) in [
            ("Depends: b (>= )", "Depends"),
            ("Pre-Depends: B", "Pre-Depends"),
            ("Built-Using: (= 2)", "Built-Using"),
            ("Static-Built-Using: c (= )", "Static-Built-Using"),
        ] {
            assert!(
                matches!(
                    derived(stanza(extra).as_bytes()),
                    Err(Malformed::Relations { field: refused, .. }) if refused == field
                ),
                "{extra}"
            );
        }
        assert!(matches!(
            derived(stanza("Provides: b (>= 1)").as_bytes()),
            Err(Malformed::Provides { .. })
        ));
        // A source of a name Policy forbids, its version left open: once
        // read as `Busybox` and written into the record (the review of
        // 2026-12-22).
        assert!(matches!(
            derived(stanza("Source: Busybox (1:1.37.0-6").as_bytes()),
            Err(Malformed::Package(
                atomos_debian::packages::Error::Source { .. }
            ))
        ));
        // A table nobody derived, whose `Provides` does not read: the
        // candidates read every package's, so the table is refused whole.
        assert_eq!(
            Catalogue::of(
                "a\t1\tall\t00\ta.deb\t1\t1\t\t\tB (>= 1)\tno\t\t\t\t",
                "http://x",
                Some(Component::Main)
            ),
            Err(Malformed::KeptNotATable)
        );
    }

    /// Verifies: REQ-BUILD-787. Technique: boundary values -- a column at
    /// the table's start and end, one past its end, one in another text.
    /// Oracle: a column is placed only where it lies in the table whole, so
    /// that no row is read from what its table does not hold.
    #[test]
    fn a_column_is_placed_only_where_it_lies_in_its_table() {
        let row = "a\t1\tall";
        let table = &row[..5];
        assert_eq!(within(table, &table[..1]), Some(0..1));
        assert_eq!(within(table, &table[2..5]), Some(2..5));
        assert_eq!(within(table, &table[5..]), Some(5..5));
        assert_eq!(within(table, &row[4..7]), None, "past its end");
        assert_eq!(within(&row[2..], &row[..1]), None, "before its start");
        assert_eq!(within(table, &String::from("a")), None, "another text's");
    }

    /// Verifies: REQ-BUILD-787. Technique: a planted fault -- a table the
    /// store keeps under its seal, whose row holds a `Depends` no index
    /// reads as, read as a build reads its indexes; oracle: the build goes
    /// on to the first asking for that row, refused there naming the index
    /// the table was kept for -- and the row beside it reads.
    #[test]
    fn a_sealed_table_whose_row_does_not_read_is_refused_naming_its_index() {
        let directory = tempfile::Builder::new()
            .prefix("atomos-index-sealed-")
            .tempdir()
            .expect("a directory of the test's own");
        let kept = Cache::at(directory.path()).expect("a cache");
        let index = index_of(b"never fetched", 10);
        kept.keep_index_table(
            &index.sha256,
            b"a\t1\tall\t00\ta.deb\t1\t1\t\tb (>= )\t\tno\t\t\t\t\n\
              b\t1\tall\t01\tb.deb\t1\t1\t\t\t\tno\t\t\t\t\n",
        )
        .expect("kept");
        let (catalogue, _) = read(&[index], &kept, &|url: &str| panic!("{url} asked for"))
            .expect("read: what does not read is refused where it is asked for");
        let unasked = catalogue.clone();
        let refused = (catalogue.entry("a", "1", "all").expect("named"))
            .relationships()
            .expect_err("a row no index reads as");
        assert_eq!(
            refused.table,
            "http://x/dists/trixie/main/binary-amd64/Packages"
        );
        let said = atomos_error::said(&refused);
        assert!(
            said.starts_with(
                "the table kept of http://x/dists/trixie/main/binary-amd64/Packages is not one \
                 this build reads: a: its Depends does not read"
            ),
            "{said}"
        );
        let b = catalogue.entry("b", "1", "all").expect("named");
        assert!(b.relationships().is_ok());
        // Whether a package's relationships were asked for yet is no fact
        // of it: the catalogue is the one read before anything was asked.
        assert_eq!(catalogue, unasked);
        assert_ne!(Some(b), unasked.entry("a", "1", "all"));
        // Said for a reader, an entry names its table and its size, not the
        // table, which every entry of it holds.
        let said = format!("{b:?}");
        assert!(
            said.contains("bytes: 69") && !said.contains("(>= )"),
            "{said}"
        );
    }

    /// Verifies: REQ-BUILD-787. Technique: a planted fault -- a table under
    /// its seal whose row holds what no index reads as, one field of the
    /// five read at the first asking each time; oracle: the refusal the
    /// eager reader gave the same row, now said with the table at the first
    /// asking, and the same at every asking after.
    #[test]
    fn a_kept_row_whose_relationships_do_not_read_is_refused_where_they_are_asked_for() {
        let row = |fields: [&str; 5]| {
            let [
                pre_depends,
                depends,
                source,
                built_using,
                static_built_using,
            ] = fields;
            format!(
                "a\t1\tall\t00\ta.deb\t1\t1\t{pre_depends}\t{depends}\t\tno\t\t{source}\t\
                 {built_using}\t{static_built_using}\nb\t1\tall\t01\tb.deb\t1\t1\t\t\t\tno\t\t\t\t\n"
            )
        };
        for (fields, field) in [
            (["B", "", "", "", ""], "Pre-Depends"),
            (["", "b (>= )", "", "", ""], "Depends"),
            (["", "", "", "(= 2)", ""], "Built-Using"),
            (["", "", "", "", "c (= )"], "Static-Built-Using"),
        ] {
            let catalogue = Catalogue::of(&row(fields), "http://x/debian", Some(Component::Main))
                .expect("read: its relationships are read where they are asked for");
            let entry = catalogue.entry("a", "1", "all").expect("named");
            assert_eq!(entry.sha256, "00", "what is read with the table reads");
            let refused = entry.relationships().expect_err("a row no index reads as");
            assert!(
                matches!(&refused.why, Malformed::Relations { name, field: said, .. }
                    if name == "a" && *said == field),
                "{refused:?}"
            );
            assert_eq!(refused.table, "http://x/debian");
            let said = atomos_error::said(&refused);
            assert!(
                said.starts_with(
                    "the table kept of http://x/debian is not one this build reads: a:"
                ),
                "{said}"
            );
            assert_eq!(
                entry.relationships(),
                Err(refused),
                "the same at every asking"
            );
            assert!(
                catalogue
                    .entry("b", "1", "all")
                    .expect("named")
                    .relationships()
                    .is_ok(),
                "a row beside it reads"
            );
        }
        // A source of a name Policy forbids.
        let catalogue = Catalogue::of(
            &row(["", "", "Busybox", "", ""]),
            "http://x/debian",
            Some(Component::Main),
        )
        .expect("read");
        let refused = catalogue
            .entry("a", "1", "all")
            .expect("named")
            .relationships()
            .expect_err("a source no index reads as");
        assert!(
            matches!(&refused.why, Malformed::Source { name, .. } if name == "a"),
            "{refused:?}"
        );
        // What weighs it reads them: refused, naming the table.
        let catalogue = Catalogue::of(
            &row(["", "b (>= )", "", "", ""]),
            "http://x/debian",
            Some(Component::Main),
        )
        .expect("read");
        let weighed = catalogue.weight(["a"], "amd64", &mut BTreeSet::new());
        assert!(
            weighed
                .as_ref()
                .is_err_and(|unread| unread.table == "http://x/debian"),
            "{weighed:?}"
        );
    }

    #[test]
    fn what_packages_weigh_is_theirs_and_what_they_need_once() {
        let index = b"Package: a\nVersion: 1\nArchitecture: amd64\nFilename: a.deb\nSize: 100\n\
                      Installed-Size: 10\nDepends: b (>= 1), c | d\nPre-Depends: e\n\
                      SHA256: 0000000000000000000000000000000000000000000000000000000000000001\n\n\
                      Package: b\nVersion: 1\nArchitecture: all\nFilename: b.deb\nSize: 200\n\
                      Installed-Size: 20\nDepends: a\n\
                      SHA256: 0000000000000000000000000000000000000000000000000000000000000002\n\n\
                      Package: c\nVersion: 1\nArchitecture: amd64\nFilename: c.deb\nSize: 400\n\
                      Installed-Size: 40\n\
                      SHA256: 0000000000000000000000000000000000000000000000000000000000000003\n\n\
                      Package: d\nVersion: 1\nArchitecture: amd64\nFilename: d.deb\nSize: 800\n\
                      Installed-Size: 80\n\
                      SHA256: 0000000000000000000000000000000000000000000000000000000000000004\n";
        let catalogue = kept(&derived(index).expect("an index"), "http://x");
        let mut counted = BTreeSet::new();
        // `e` is virtual: nothing; `d` is the second of a choice: not taken.
        assert_eq!(
            catalogue.weight(["a"], "amd64", &mut counted),
            Ok(Weight {
                packages: 3,
                installed: 70
            })
        );
        // Counted already: a later step that asks again adds nothing.
        assert_eq!(
            catalogue.weight(["c", "d"], "amd64", &mut counted),
            Ok(Weight {
                packages: 1,
                installed: 80
            })
        );
    }

    #[test]
    fn of_a_choice_the_first_the_archive_has_is_weighed() {
        let index = b"Package: f\nVersion: 1\nArchitecture: amd64\nFilename: f.deb\nSize: 1\n\
                      Installed-Size: 1\nDepends: virtual-thing | d\n\
                      SHA256: 0000000000000000000000000000000000000000000000000000000000000001\n\n\
                      Package: d\nVersion: 1\nArchitecture: amd64\nFilename: d.deb\nSize: 800\n\
                      Installed-Size: 80\n\
                      SHA256: 0000000000000000000000000000000000000000000000000000000000000004\n";
        let catalogue = kept(&derived(index).expect("an index"), "http://x");
        assert_eq!(
            catalogue.weight(["f"], "amd64", &mut BTreeSet::new()),
            Ok(Weight {
                packages: 2,
                installed: 81
            })
        );
    }

    #[test]
    fn an_index_that_is_not_one_is_refused() {
        assert!(derived(b"Package: a\nVersion: 1\n").is_err(), "no checksum");
        assert!(
            derived(b"Package: a\nVersion: 1\nArchitecture: all\nFilename: f\nSHA256: 12\n")
                .is_err(),
            "a checksum that is not one"
        );
        assert!(derived(&[0xff, 0xfe]).is_err(), "not text");
        assert!(
            matches!(
                derived(b"nothing\n"),
                Err(Malformed::Package(
                    atomos_debian::packages::Error::Paragraph(_)
                ))
            ),
            "not paragraphs"
        );
        let sha = "0".repeat(64);
        for (version, what) in [("1 2", "two values"), ("", "no value")] {
            let stanza = format!(
                "Package: a\nVersion: {version}\nArchitecture: all\nFilename: f\nSHA256: {sha}\n"
            );
            assert!(
                matches!(derived(stanza.as_bytes()), Err(Malformed::Package(_))),
                "a version of {what}"
            );
        }
        // A file's place with white space in it, which the table could not
        // keep as one value.
        let stanza =
            format!("Package: a\nVersion: 1\nArchitecture: all\nFilename: f g\nSHA256: {sha}\n");
        assert!(
            derived(stanza.as_bytes())
                .is_err_and(|error| error.to_string().contains("not one value"))
        );
        assert!(Catalogue::of("a\tb\n", "x", Some(Component::Main)).is_err());
        assert!(
            derived(
                b"Package: a\nVersion: 1\nArchitecture: all\nFilename: f\nSize: big\n\
                  SHA256: 0000000000000000000000000000000000000000000000000000000000000001\n"
            )
            .is_err(),
            "a size that is not one"
        );
        // A kept table whose sizes are no numbers.
        assert!(Catalogue::of("a\t1\tall\t00\tf\tbig\t1\t\n", "x", Some(Component::Main)).is_err());
    }

    #[test]
    fn a_package_kept_twice_is_one_and_nothing_is_none() {
        let line = "a\t1\tall\t00\ta.deb\t100\t10\t\t\t\tno\t\t\t\t\n";
        assert!(Catalogue::default().is_empty());
        let catalogue = Catalogue::of(&format!("{line}{line}"), "http://x", Some(Component::Main))
            .expect("a table");
        assert!(!catalogue.is_empty());
        // Weighed once; and a name no index has weighs nothing.
        assert_eq!(
            catalogue.weight(["a", "nothing"], "amd64", &mut BTreeSet::new()),
            Ok(Weight {
                packages: 1,
                installed: 10
            })
        );
    }

    /// The index of the archive at `http://x` whose xz form is `compressed`,
    /// said to be `size` bytes unpacked.
    fn index_of(compressed: &[u8], size: u64) -> Index {
        Index {
            archive: "http://x".to_owned(),
            dists: "http://x/dists/trixie".to_owned(),
            path: "main/binary-amd64/Packages".to_owned(),
            sha256: digest(b"the unpacked index"),
            size,
            xz_sha256: digest(compressed),
            xz_size: compressed.len() as u64,
        }
    }

    #[test]
    fn an_index_too_large_or_not_xz_is_refused_and_a_kept_one_not_fetched() {
        // The bytes the release file names, which are not xz: refused for
        // their size before they are unpacked, or for what they are.
        let named = b"not xz at all".to_vec();
        let fetch = |_: &str| Ok(named.clone());
        let large = read(&[index_of(&named, LARGEST + 1)], &Cache::none(), &fetch);
        assert!(large.is_err_and(|error| error.to_string().contains("past what an index is")));
        let not_xz = read(&[index_of(&named, 10)], &Cache::none(), &fetch);
        assert!(not_xz.is_err_and(|error| error.to_string().contains("does not unpack")));
        // Named by an xz hash that is no SHA-256: refused before anything
        // is asked, since nothing could be held to it.
        let unhashed = Index {
            xz_sha256: "no-sha256".to_owned(),
            ..index_of(&named, 10)
        };
        let refused = read(&[unhashed], &Cache::none(), &|url: &str| {
            panic!("{url} asked for")
        });
        assert!(
            refused.as_ref().is_err_and(|error| error
                .to_string()
                .ends_with("by-hash/SHA256/no-sha256 is not the file its release file names")),
            "{refused:?}"
        );
        // Its table kept, it is read from there all the same, and there is
        // no download to mark used under a hash that is none.
        let directory = tempfile::Builder::new()
            .prefix("atomos-index-unhashed-")
            .tempdir()
            .expect("a directory of the test's own");
        let kept = Cache::at(directory.path()).expect("a cache");
        let unhashed = Index {
            xz_sha256: "no-sha256".to_owned(),
            ..index_of(&named, 10)
        };
        kept.keep_index_table(
            &unhashed.sha256,
            b"a\t1\tall\t00\ta.deb\t100\t10\t\t\t\tno\t\t\t\t\n",
        )
        .expect("kept");
        let (catalogue, _) = read(&[unhashed], &kept, &|url: &str| panic!("{url} asked for"))
            .expect("from its kept table");
        assert!(catalogue.names("a"));
        assert!(
            kept.used()
                .iter()
                .all(|reference| reference.place != "blobs"),
            "{:?}",
            kept.used()
        );
        // The largest an index may be is not refused for its size.
        let largest = read(&[index_of(&named, LARGEST)], &Cache::none(), &fetch);
        assert!(largest.is_err_and(|error| error.to_string().contains("does not unpack")));
        // xz that holds more than the release file names, the named part
        // first: refused, rather than read to the named size and stopped.
        let named_part = b"Package: a\nVersion: 1\n";
        let mut longer = Encoder::new(Encoding::Xz(Xz::preset(6)), Vec::new()).expect("an encoder");
        std::io::Write::write_all(&mut longer, named_part).expect("compressed");
        std::io::Write::write_all(&mut longer, b"Package: b\n").expect("compressed");
        let longer = longer.finish().expect("compressed");
        let index = Index {
            sha256: digest(named_part),
            ..index_of(&longer, named_part.len() as u64)
        };
        let past = read(&[index], &Cache::none(), &|_: &str| Ok(longer.clone()));
        assert!(
            past.as_ref()
                .is_err_and(|error| error.to_string().contains("unpacks to something other")),
            "{past:?}"
        );
        // xz, and what it unpacks to the release file names, and still no
        // index: said with the index it is.
        let unpacked = b"Package: a\nVersion: 1\n";
        let mut xz = Encoder::new(Encoding::Xz(Xz::preset(6)), Vec::new()).expect("an encoder");
        std::io::Write::write_all(&mut xz, unpacked).expect("compressed");
        let xz = xz.finish().expect("compressed");
        let index = Index {
            sha256: digest(unpacked),
            ..index_of(&xz, unpacked.len() as u64)
        };
        let unread = read(&[index], &Cache::none(), &|_: &str| Ok(xz.clone()));
        assert!(
            unread.is_err_and(|error| error.to_string().starts_with("http://x/dists/trixie/main/"))
        );
        // Kept in the store by its hash: read from there, nothing fetched.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-index-kept-")
            .tempdir()
            .expect("a directory of the test's own");
        let root = temporary.path();
        let cache = Cache::at(root).expect("a cache");
        let index = index_of(&named, 10);
        cache
            .keep_index_table(
                &index.sha256,
                b"a\t1\tall\t00\ta.deb\t100\t10\t\t\t\tno\t\t\t\t\n",
            )
            .expect("kept");
        let nowhere = |url: &str| {
            Err(atomos_oci::fetch::Error::Unfetched {
                url: url.to_owned(),
                why: "nothing is fetched".to_owned(),
            }
            .into())
        };
        let read = read(&[index], &cache, &nowhere);
        let (catalogue, unkept) = read.expect("from the store");
        assert!(catalogue.names("a"));
        assert_eq!(unkept.len(), 0, "kept already");
    }

    /// Verifies: REQ-CI-6087. Technique: partition over the kept table's
    /// columns -- every optional one empty, one written; a required one
    /// empty; an optional one white space alone. Oracle: specification (the
    /// kept table's form: what an index leaves unsaid of a package is an
    /// empty column, read back as nothing said; every other column is
    /// written).
    #[test]
    fn an_empty_optional_column_of_the_kept_table_reads_back_as_nothing_said() {
        let table = derived(
            format!(
                "Package: a\nVersion: 1\nArchitecture: all\nSHA256: {}\nFilename: a.deb\n\n\
                 Package: b\nVersion: 2\nArchitecture: all\nSHA256: {}\nFilename: b.deb\n\
                 Depends: a\n",
                "0".repeat(64),
                "1".repeat(64)
            )
            .as_bytes(),
        )
        .expect("an index");
        let text = std::str::from_utf8(&table).expect("text");
        assert_eq!(
            text.lines().next(),
            Some(
                format!(
                    "a\t1\tall\t{}\ta.deb\t0\t0\t\t\t\tno\t\t\t\t",
                    "0".repeat(64)
                )
                .as_str()
            )
        );
        let catalogue = Catalogue::of(text, "http://archive", None).expect("read back");
        let a = catalogue.entry("a", "1", "all").expect("named");
        assert!(a.provides.is_empty() && a.priority.is_empty(), "{a:?}");
        assert_eq!(a.relationships(), Ok(&super::Relationships::default()));
        let b = catalogue.entry("b", "2", "all").expect("named");
        let b = b.relationships().expect("its relationships read");
        let depends: Vec<String> = b.depends.iter().map(ToString::to_string).collect();
        assert_eq!(depends, ["a"]);
        // A carriage return the index's field holds, which no column can.
        let refused = derived(
            format!(
                "Package: a\nVersion: 1\nArchitecture: all\nSHA256: {}\nFilename: a.deb\n\
                 Priority: optional\rextra\n",
                "0".repeat(64)
            )
            .as_bytes(),
        );
        assert!(
            matches!(
                &refused,
                Err(Malformed::Unwritable { name, why: atomos_tsv::Unwritable::Separator("priority") })
                    if name == "a"
            ),
            "{refused:?}"
        );
        for table in [
            "a\t\tall\t00\ta.deb\t1\t1\t\t\t\tno\t\t\t\t",
            "a\t1\tall\t00\ta.deb\t1\t1\t \t\t\tno\t\t\t\t",
        ] {
            assert!(
                matches!(
                    Catalogue::of(table, "http://archive", None),
                    Err(Malformed::KeptNotATable)
                ),
                "{table:?}"
            );
        }
    }

    #[test]
    fn a_kept_table_whose_numbers_or_essential_field_are_not_its_own_is_not_one() {
        let row = |size: &str, installed: &str, essential: &str| {
            format!("a\t1\tall\t00\ta.deb\t{size}\t{installed}\t\t\t\t{essential}\t\t\t\t\n")
        };
        assert!(
            Catalogue::of(
                &row("100", "10", "yes"),
                "http://archive",
                Some(Component::Main)
            )
            .is_ok()
        );
        for (table, wrong) in [
            (row("many", "10", "no"), "a size that is no number"),
            (
                row("100", "-1", "no"),
                "an installed size that is no number",
            ),
            (row("100", "10", "maybe"), "essential neither yes nor no"),
            ("a\t1\tall\n".to_owned(), "too few fields"),
        ] {
            assert!(
                matches!(
                    Catalogue::of(&table, "http://archive", Some(Component::Main)),
                    Err(Malformed::KeptNotATable)
                ),
                "{wrong}"
            );
        }
    }
}
