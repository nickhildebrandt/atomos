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

use std::collections::{BTreeMap, BTreeSet};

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

/// Why an index could not be had.
#[derive(Debug, thiserror::Error)]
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

/// What is wrong with an index, or with what was kept of one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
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
#[derive(Debug, Clone, PartialEq, Eq)]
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
    /// What it needs configured before it is unpacked (`Pre-Depends`);
    /// none where it names nothing.
    pub pre_depends: Vec<Relation>,
    /// What it needs configured with it (`Depends`), the same way.
    pub depends: Vec<Relation>,
    /// The virtual packages it provides (`Provides`), the same way.
    pub provides: Vec<Provided>,
    /// Whether it is `Essential: yes`: part of every Debian system.
    pub essential: bool,
    /// Its `Priority`, as the index writes it; empty where it says none.
    pub priority: String,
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
    /// The component of the archive the index that named it lists -- what
    /// the archive says the package is in, whatever directory of its pool
    /// the file lies in -- or none, for an index of no component Debian has.
    pub component: Option<Component>,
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
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Catalogue {
    entries: BTreeMap<(String, String, String), Entry>,
    names: BTreeSet<String>,
    /// Each entry's key, by where its file is.
    at: BTreeMap<String, (String, String, String)>,
}

impl Catalogue {
    /// The package of this name, version and architecture, if an index names
    /// it.
    #[must_use]
    pub fn entry(&self, name: &str, version: &str, architecture: &str) -> Option<&Entry> {
        self.entries
            .get(&(name.to_owned(), version.to_owned(), architecture.to_owned()))
    }

    /// Every package any index names, by name, version and architecture.
    pub fn packages(&self) -> impl Iterator<Item = ((&str, &str, &str), &Entry)> {
        self.entries
            .iter()
            .map(|((name, version, architecture), entry)| {
                (
                    (name.as_str(), version.as_str(), architecture.as_str()),
                    entry,
                )
            })
    }

    /// The package whose file is at `path`, if an index names one there.
    #[must_use]
    pub fn at(&self, path: &str) -> Option<&Entry> {
        self.at.get(path).and_then(|key| self.entries.get(key))
    }

    /// The newest version of a package any index names for this
    /// architecture, as apt would choose it among the suites: Debian's order
    /// of versions, not a string's.
    #[must_use]
    pub fn newest(&self, name: &str, architecture: &str) -> Option<(&str, &Entry)> {
        self.entries
            .range((name.to_owned(), String::new(), String::new())..)
            .take_while(|((listed, _, _), _)| listed == name)
            .filter(|((_, _, built_for), _)| built_for == architecture)
            .map(|((_, version, _), entry)| (version.as_str(), entry))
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
    pub fn weight<'a>(
        &self,
        names: impl IntoIterator<Item = &'a str>,
        architecture: &str,
        counted: &mut BTreeSet<String>,
    ) -> Weight {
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
            // Of a choice, the first the archive has: a virtual package is
            // provided by another, which an index names only as itself.
            next.extend(
                entry
                    .pre_depends
                    .iter()
                    .chain(&entry.depends)
                    .filter_map(|relation| {
                        relation
                            .alternatives
                            .iter()
                            .map(|alternative| alternative.name.as_str())
                            .find(|name| self.names.contains(*name) || counted.contains(*name))
                    })
                    .filter(|name| !counted.contains(*name))
                    .map(str::to_owned),
            );
            counted.insert(name);
        }
        weight
    }

    /// Whether any index names a package of this name.
    #[must_use]
    pub fn names(&self, name: &str) -> bool {
        self.names.contains(name)
    }

    /// Whether no index was read into it.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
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
                if self.names.contains(name) || !seen.insert(name.as_str()) {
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
        atomos_yaml::near::nearest(name, self.names.iter().map(String::as_str))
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
            .map(|index| {
                scope.spawn(atomos_journal::event::inherited(move || {
                    table(index, cache, fetch)
                }))
            })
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
    let mut read: std::collections::BTreeMap<&str, Vec<u8>> = std::collections::BTreeMap::new();
    let mut catalogue = Catalogue::default();
    let mut unkept = Vec::new();
    for index in indexes {
        let sha256 = index.sha256.as_str();
        let table = match tables.remove(sha256) {
            Some(table) => {
                let (table, unstored) = table?;
                unkept.extend(unstored);
                read.entry(sha256).or_insert(table)
            }
            None => read.entry(sha256).or_default(),
        };
        catalogue.add(table, &index.archive, Component::of_index(&index.path))?;
    }
    Ok((catalogue, unkept))
}

/// What is kept of one index: from the store, or fetched, read and kept --
/// and, where the store could not keep it, why, for the build to say.
fn table(index: &Index, cache: &Cache, fetch: Fetch<'_>) -> Result<Table, Error> {
    if let Some(table) = cache.index_table(&index.sha256) {
        // The index it was read from is what the build is made of too,
        // and stays while the build's record does: a fresh build reads it
        // again from there rather than from the archive (Q-307).
        if let Ok(digest) = xz_digest(index) {
            cache.marks_used(&digest);
        }
        return Ok((table, Vec::new()));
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
    /// and the fuzz target that holds [`derived`] to making only tables this
    /// reads.
    ///
    /// # Errors
    ///
    /// [`Malformed`], for a table that is not one.
    pub fn of(table: &str, archive: &str, component: Option<Component>) -> Result<Self, Malformed> {
        let mut catalogue = Self::default();
        catalogue.add(table.as_bytes(), archive, component)?;
        Ok(catalogue)
    }

    /// Add what a kept table says, its files under this archive's root, its
    /// packages in the component of the index it was read from.
    pub(crate) fn add(
        &mut self,
        table: &[u8],
        archive: &str,
        component: Option<Component>,
    ) -> Result<(), Malformed> {
        let text = std::str::from_utf8(table).map_err(|_| Malformed::KeptNotText)?;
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
            // What derived it read each field already; a table whose fields
            // do not read again is not one it made.
            let (
                Ok(pre_depends),
                Ok(depends),
                Ok(provides),
                Ok(built_using),
                Ok(static_built_using),
                Ok(source),
            ) = (
                relation::read(pre_depends),
                relation::read(depends),
                provides::read(provides),
                relation::read(built_using),
                relation::read(static_built_using),
                (!source.is_empty())
                    .then(|| atomos_debian::source::read(source))
                    .transpose(),
            )
            else {
                return Err(Malformed::KeptNotATable);
            };
            self.names.insert(name.to_owned());
            let key = (name.to_owned(), version.to_owned(), architecture.to_owned());
            let path = format!("{archive}/{file}");
            if !self.entries.contains_key(&key) {
                self.at.insert(path.clone(), key.clone());
                self.entries.insert(
                    key,
                    Entry {
                        sha256: sha256.to_owned(),
                        path,
                        size,
                        installed,
                        pre_depends,
                        depends,
                        provides,
                        essential,
                        priority: priority.to_owned(),
                        source: source.map(|named| Source {
                            name: named.name.to_owned(),
                            version: named.version.map(str::to_owned),
                        }),
                        built_using,
                        static_built_using,
                        component,
                    },
                );
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use atomos_archive_encoder::{Encoder, Encoding};
    use atomos_archive_methods::Xz;
    use atomos_debian::relation::Relation;

    use super::{Catalogue, Component, Index, LARGEST, Malformed, Unknown, Weight, derived, read};
    use crate::manifest::digest;
    use crate::store::Cache;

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
        // No component Debian has: a package of it is of no provenance the
        // consent can tell.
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
        let mut catalogue = Catalogue::default();
        catalogue
            .add(
                &derived(index).expect("an index"),
                "debian",
                Some(Component::Main),
            )
            .expect("a table");
        let (version, entry) = catalogue.newest("busybox-static", "amd64").expect("named");
        assert_eq!(version, "1:1.37.0-6+deb13u1");
        assert!(entry.path.ends_with("new.deb"), "{}", entry.path);
        assert_eq!(catalogue.newest("busybox", "amd64"), None);
    }

    /// Verifies: REQ-SIGN-28. Technique: partition. Oracle: specification.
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
        let table = derived(index).expect("an index");
        let mut catalogue = Catalogue::default();
        catalogue
            .add(&table, "debian", Some(Component::Main))
            .expect("a table");
        let busybox = catalogue
            .entry("busybox", "1:1.37.0-6+b9", "amd64")
            .expect("named");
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
            busybox.source,
            Some(super::Source {
                name: "busybox".to_owned(),
                version: Some("1:1.37.0-6".to_owned())
            })
        );
        assert_eq!(
            busybox.source.as_ref().map(super::Source::named),
            Some(atomos_debian::source::Source {
                name: "busybox",
                version: Some("1:1.37.0-6")
            })
        );
        assert_eq!(
            (
                written(&busybox.built_using).as_str(),
                written(&busybox.static_built_using).as_str()
            ),
            (
                "glibc (= 2.41-12)",
                "golang-1.24 (= 1.24.4-1), rust-x (= 1)"
            ),
            "kept as the index writes them, folded lines one, each space one"
        );
        let vim = catalogue.entry("vim", "2:9.1", "amd64").expect("named");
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
        let depends: Vec<String> = entry.depends.iter().map(ToString::to_string).collect();
        assert_eq!(depends, ["b (>= 1)", "c | d"]);
        assert_eq!(entry.pre_depends, Vec::new());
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
        // A table nobody derived, whose relationships or source do not read.
        for table in [
            "a\t1\tall\t00\ta.deb\t1\t1\t\tB\t\tno\t\t\t\t",
            "a\t1\tall\t00\ta.deb\t1\t1\t\t\t\tno\t\tBusybox\t\t",
        ] {
            assert!(
                matches!(
                    Catalogue::of(table, "http://x", Some(Component::Main)),
                    Err(Malformed::KeptNotATable)
                ),
                "{table:?}"
            );
        }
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
        let mut catalogue = Catalogue::default();
        catalogue
            .add(
                &derived(index).expect("an index"),
                "http://x",
                Some(Component::Main),
            )
            .expect("a table");
        let mut counted = BTreeSet::new();
        // `e` is virtual: nothing; `d` is the second of a choice: not taken.
        assert_eq!(
            catalogue.weight(["a"], "amd64", &mut counted),
            Weight {
                packages: 3,
                installed: 70
            }
        );
        // Counted already: a later step that asks again adds nothing.
        assert_eq!(
            catalogue.weight(["c", "d"], "amd64", &mut counted),
            Weight {
                packages: 1,
                installed: 80
            }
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
        let mut catalogue = Catalogue::default();
        catalogue
            .add(
                &derived(index).expect("an index"),
                "http://x",
                Some(Component::Main),
            )
            .expect("a table");
        assert_eq!(
            catalogue.weight(["f"], "amd64", &mut BTreeSet::new()),
            Weight {
                packages: 2,
                installed: 81
            }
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
        assert!(
            Catalogue::default()
                .add(b"a\tb\n", "x", Some(Component::Main))
                .is_err()
        );
        assert!(
            derived(
                b"Package: a\nVersion: 1\nArchitecture: all\nFilename: f\nSize: big\n\
                  SHA256: 0000000000000000000000000000000000000000000000000000000000000001\n"
            )
            .is_err(),
            "a size that is not one"
        );
        // A kept table whose sizes are no numbers.
        assert!(
            Catalogue::default()
                .add(b"a\t1\tall\t00\tf\tbig\t1\t\n", "x", Some(Component::Main))
                .is_err()
        );
    }

    #[test]
    fn a_package_kept_twice_is_one_and_nothing_is_none() {
        let line = "a\t1\tall\t00\ta.deb\t100\t10\t\t\t\tno\t\t\t\t\n";
        let mut catalogue = Catalogue::default();
        assert!(catalogue.is_empty());
        catalogue
            .add(
                format!("{line}{line}").as_bytes(),
                "http://x",
                Some(Component::Main),
            )
            .expect("a table");
        assert!(!catalogue.is_empty());
        // Weighed once; and a name no index has weighs nothing.
        assert_eq!(
            catalogue.weight(["a", "nothing"], "amd64", &mut BTreeSet::new()),
            Weight {
                packages: 1,
                installed: 10
            }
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

    /// Verifies: REQ-SIGN-27. Technique: fault-injection, boundary. Oracle: specification.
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
        assert!(
            a.pre_depends.is_empty()
                && a.depends.is_empty()
                && a.provides.is_empty()
                && a.priority.is_empty()
                && a.source.is_none()
                && a.built_using.is_empty()
                && a.static_built_using.is_empty(),
            "{a:?}"
        );
        let b = catalogue.entry("b", "2", "all").expect("named");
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
