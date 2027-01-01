// SPDX-License-Identifier: Apache-2.0

//! The entries a version keeps workloads' data in (roadmap M5.87; research
//! `platform-services.md` §4.1 item 2): what an image carries
//! (`/etc/atomos/entries`) and an update's manifest declares, so that the
//! machine that takes the update counts each entry the update would take
//! away as a deletion before a byte of it is written (decision 0097).
//!
//! A workload keeps nothing of its own: its data is in entries written on
//! their own lines -- a database cluster and its databases, a key-value
//! store that does not evict, a bucket, a volume -- and a workload taken
//! out takes none of them along. An entry taken out is a destructive act:
//! the version without it withdraws the object that holds its data. A line
//! for each, the kind's word and the entry's name, in the order of the two;
//! a database named by its cluster's name and its own, as a database moved
//! to another cluster is taken out of the one it was in:
//!
//! ```text
//! database_cluster shop-db
//! database shop-db/shop
//! volume search-index
//! ```
//!
//! What a version keeps is a set: the order the project writes its entries
//! in changes nothing of it.
//!
//! **A workload's mount, until its volume is retained apart from it.** A
//! volume's claim stands in the namespace of the workload that mounts it,
//! and taking the workload out withdraws the namespace. Until the CSI
//! driver (roadmap M19.29) derives each volume's data as a volume of the
//! cluster's own, retained and withdrawn only with its entry (decision 0148
//! as amended 2026-12-25), a workload's mount of a volume is kept too,
//! `mount <workload>/<volume>`: a workload that mounts one, taken out or
//! renamed, is a deletion the velocity brake counts, never a silent one. A
//! workload that mounts none is kept nowhere, and taking it out counts
//! nothing.

use std::collections::BTreeSet;
use std::fmt;

/// Where the image carries them.
pub const IN_IMAGE: &str = "/etc/atomos/entries";

/// A kind of entry that keeps data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// A database cluster: every database in it, its write-ahead log.
    DatabaseCluster,
    /// A database of a cluster.
    Database,
    /// A key-value store that does not evict: what it persists.
    KeyValueStore,
    /// A bucket.
    Bucket,
    /// A volume.
    Volume,
    /// A workload's mount of a volume, whose claim stands in the
    /// workload's namespace until roadmap M19.29 retains the volume apart.
    Mount,
}

impl Kind {
    /// Every kind, in the order a list of them is written in.
    pub const ALL: [Self; 6] = [
        Self::DatabaseCluster,
        Self::Database,
        Self::KeyValueStore,
        Self::Bucket,
        Self::Volume,
        Self::Mount,
    ];

    /// The word a line writes it with: the project file's list of it, in
    /// the singular.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::DatabaseCluster => "database_cluster",
            Self::Database => "database",
            Self::KeyValueStore => "key_value_store",
            Self::Bucket => "bucket",
            Self::Volume => "volume",
            Self::Mount => "mount",
        }
    }

    /// The kind `word` names.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.word() == word)
    }
}

/// One entry a version keeps.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Entry {
    /// Its kind.
    pub kind: Kind,
    /// Its name, as the project or the module that constructs it names it;
    /// a database's `<cluster>/<database>`, a mount's `<workload>/<volume>`.
    pub name: String,
}

impl fmt::Display for Entry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} {}", self.kind.word(), self.name)
    }
}

atomos_error::error! {
    /// A line that does not read as an entry.
    #[error(
        "line {number} is no entry a version keeps, `<kind> <name>` with the kind one of \
         database_cluster, database, key_value_store, bucket, volume and mount, a database's name \
         `<cluster>/<database>` and a mount's `<workload>/<volume>`, each line once, in order and \
         ended: {line:?}"
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Error {
        /// Its number, counted from one.
        pub number: usize,
        /// What it says.
        pub line: String,
    }
}

/// The entries a version keeps, a set.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Kept(BTreeSet<Entry>);

impl Kept {
    /// The entries `entries` lists, whatever their order.
    pub fn of(entries: impl IntoIterator<Item = Entry>) -> Self {
        Self(entries.into_iter().collect())
    }

    /// Each, in the order of its kind and then its name.
    pub fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.0.iter()
    }

    /// Whether it keeps none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The entries this keeps that `newer` does not: what a version that
    /// keeps `newer` takes away.
    pub fn removed_by<'a>(&'a self, newer: &'a Self) -> impl Iterator<Item = &'a Entry> {
        self.0.difference(&newer.0)
    }

    /// As the image carries it: a line for each, in order.
    #[must_use]
    pub fn text(&self) -> String {
        self.0.iter().fold(String::new(), |mut text, entry| {
            text.push_str(&entry.to_string());
            text.push('\n');
            text
        })
    }

    /// The entry one line says, its number `number`: `<kind> <name>`.
    ///
    /// # Errors
    ///
    /// [`Error`] where it says no kind, or no name the kind's entries have,
    /// or more.
    pub fn read_line(number: usize, line: &str) -> Result<Entry, Error> {
        let refused = || Error {
            number,
            line: line.to_owned(),
        };
        let mut words = line.split(' ');
        let kind = words.next().and_then(Kind::named).ok_or_else(refused)?;
        let name = words
            .next()
            .filter(|name| named(kind, name))
            .ok_or_else(refused)?;
        if words.next().is_some() {
            return Err(refused());
        }
        Ok(Entry {
            kind,
            name: name.to_owned(),
        })
    }

    /// What `text` says, as the image carries it: the lines beginning with
    /// `#` that say what wrote it, then [`Kept::text`] -- every line an
    /// entry ended by its newline, each after the one before it, none twice.
    ///
    /// # Errors
    ///
    /// [`Error`] at the first line that is none, out of order or not ended,
    /// or a `#` line after an entry.
    pub fn read(text: &str) -> Result<Self, Error> {
        let mut kept = BTreeSet::new();
        for (index, ended) in text.split_inclusive('\n').enumerate() {
            let refused = || Error {
                number: index + 1,
                line: ended.to_owned(),
            };
            let line = ended.strip_suffix('\n').ok_or_else(refused)?;
            if kept.is_empty() && line.starts_with('#') {
                continue;
            }
            let entry = Self::read_line(index + 1, line)?;
            if kept.last().is_some_and(|last| *last >= entry) {
                return Err(refused());
            }
            kept.insert(entry);
        }
        Ok(Self(kept))
    }
}

/// Whether `name` names an entry of `kind`: a database its cluster's name
/// and its own, `<cluster>/<database>`, a mount its workload's and its
/// volume's, `<workload>/<volume>`, any other one name ([`is_name`]).
fn named(kind: Kind, name: &str) -> bool {
    let two = matches!(kind, Kind::Database | Kind::Mount);
    match (two, name.split_once('/')) {
        (true, Some((within, own))) => is_name(within, NAME) && is_name(own, NAME),
        (true, None) | (false, Some(_)) => false,
        (false, None) => is_name(name, NAME),
    }
}

/// The longest name: one DNS label, since a machine's name becomes its host
/// name and `<name>.<domain>`.
pub const NAME: usize = 63;

/// Whether `text` is a name by the one grammar every name the operator gives
/// follows -- the project's and so an entry's: lowercase letters, digits and
/// hyphens, a letter first, no hyphen last, `longest` characters at most.
#[must_use]
pub fn is_name(text: &str, longest: usize) -> bool {
    text.len() <= longest
        && text.starts_with(|first: char| first.is_ascii_lowercase())
        && !text.ends_with('-')
        && text
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

#[cfg(test)]
mod tests {
    use super::{Entry, Kept, Kind};

    fn entry(kind: Kind, name: &str) -> Entry {
        Entry {
            kind,
            name: name.to_owned(),
        }
    }

    /// Requirement: what the image carries reads back as itself, in the
    /// order of the kind and then the name whatever order it was made in
    /// (research `platform-services.md` §4.1 item 2: a set). Technique:
    /// example over every kind. Oracle: the module's own grammar.
    #[test]
    fn what_a_version_keeps_reads_back_as_itself_in_one_order() {
        let kept = Kept::of([
            entry(Kind::Volume, "search-index"),
            entry(Kind::Mount, "search/search-index"),
            entry(Kind::Database, "shop-db/shop"),
            entry(Kind::DatabaseCluster, "shop-db"),
            entry(Kind::Bucket, "shop-media"),
            entry(Kind::KeyValueStore, "shop-jobs"),
        ]);
        let text = kept.text();
        assert_eq!(
            text,
            "database_cluster shop-db\ndatabase shop-db/shop\nkey_value_store shop-jobs\n\
             bucket shop-media\nvolume search-index\nmount search/search-index\n"
        );
        assert_eq!(Kept::read(&text), Ok(kept.clone()));
        assert_eq!(
            Kept::read(&format!("# Written by atomos.\n# Of the entries.\n{text}")),
            Ok(kept)
        );
        assert_eq!(Kept::read(""), Ok(Kept::default()));
    }

    /// Requirement: a line out of its order, twice, of no kind, without a
    /// name, with more than a name, a name no entry of its kind can have,
    /// not ended, empty or a `#` line after an entry is refused, naming its
    /// number. Technique: partition over the ways a line is none. Oracle:
    /// the grammar of the module's documentation.
    #[test]
    fn a_line_that_is_no_entry_or_out_of_order_is_refused_by_its_number() {
        for (text, number) in [
            ("volume a\ndatabase b\n", 2),
            ("bucket a\nbucket a\n", 2),
            ("disk a\n", 1),
            ("volume\n", 1),
            ("volume a b\n", 1),
            ("volume A\n", 1),
            ("bucket a\nvolume \n", 2),
            ("database shop\n", 1),
            ("database a/b/c\n", 1),
            ("database /b\n", 1),
            ("volume a/b\n", 1),
            ("bucket a\nvolume b", 2),
            ("bucket a\r\n", 1),
            ("bucket a\n\n", 2),
            ("bucket a\n# later\n", 2),
            // The project's one grammar of a name: a letter first, no
            // hyphen last.
            ("volume 1a\n", 1),
            ("volume -a\n", 1),
            ("volume a-\n", 1),
            ("database a-/b\n", 1),
            ("mount search\n", 1),
            ("mount a/b/c\n", 1),
        ] {
            let refused = Kept::read(text).expect_err(text);
            assert_eq!(refused.number, number, "{text:?}");
            assert!(refused.to_string().contains(&format!("line {number} ")));
        }
        let longest = "a".repeat(63);
        assert!(Kept::read(&format!("volume {longest}\n")).is_ok());
        assert!(Kept::read(&format!("volume {longest}a\n")).is_err());
        assert!(Kept::read(&format!("database {longest}/{longest}\n")).is_ok());
        assert!(Kept::read(&format!("database {longest}a/a\n")).is_err());
    }

    /// Requirement: what a newer version takes away is each entry the
    /// older keeps and the newer does not, and nothing it adds (§4.1 item
    /// 2). Technique: state transition over kept, added and removed.
    /// Oracle: set difference, stated as the expected entries.
    #[test]
    fn what_a_newer_version_takes_away_is_what_it_no_longer_keeps() {
        let older = Kept::of([entry(Kind::Volume, "a"), entry(Kind::Bucket, "b")]);
        let newer = Kept::of([entry(Kind::Bucket, "b"), entry(Kind::Database, "c")]);
        let removed: Vec<&Entry> = older.removed_by(&newer).collect();
        assert_eq!(removed, vec![&entry(Kind::Volume, "a")]);
        // A database moved to another cluster is taken out of the one it
        // was in.
        let moved = Kept::of([entry(Kind::Database, "b-db/shop")]);
        let was = Kept::of([entry(Kind::Database, "a-db/shop")]);
        assert_eq!(
            was.removed_by(&moved).collect::<Vec<_>>(),
            vec![&entry(Kind::Database, "a-db/shop")]
        );
        assert_eq!(newer.removed_by(&newer).count(), 0);
        assert!(Kept::default().is_empty());
        assert_eq!(older.entries().count(), 2);
    }
}
