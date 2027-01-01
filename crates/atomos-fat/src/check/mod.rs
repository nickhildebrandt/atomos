// SPDX-License-Identifier: Apache-2.0

//! A FAT volume checked: read-only, bounded, and every finding typed with
//! its class of damage ([`Damage`]).
//!
//! The rules are Microsoft's FAT specification's (fatgen103), and what
//! `fsck.fat`'s manual page says it checks, read as a black box: the boot
//! sector and its copy, the kind by the count of clusters, the file system
//! information sector, the tables' copies against each other, the table's
//! own two entries and the marks of a volume not let go, every chain --
//! numbers no cluster has, loops, chains crossing, chains longer or shorter
//! than their file, clusters nobody's -- every directory -- `.` and `..`,
//! names, the same name twice, sizes, first clusters -- the pieces of long
//! names and their checksums, the volume's label against its boot
//! sector's, and clusters marked bad.
//!
//! **Read-only by its type:** it reads through a [`Source`], which has no
//! way to write. **Bounded:** the tables are read only where they lie within
//! the bytes the volume was opened in, so a boot sector cannot make it
//! allocate more than its source holds; every cluster is walked at most
//! once, its owner kept in the one record of owners the reader's walk of a
//! tree keeps too ([`Owners`]), as large as the volume's bytes; the walk of
//! the tree is iterative, never recursive, with each directory's place an
//! index into one list, so a cycle of directories, a depth of ten thousand,
//! or a path no buffer would hold is a finding or nothing, never a fault of
//! the checker's own.
//!
//! What each class means is bootheal's damage model's (its D-numbers): the
//! ESP's healer takes the class from here and heals by it; a person's
//! repair plans by it. Nothing here mends anything.

use std::collections::{BTreeMap, BTreeSet};

use crate::boot::{Directory, FIRST_CLUSTER, Geometry, Kind, Link, Owners, State, Unusable};
use crate::entry::{self, Found, Listed};
use crate::medium::Source;
use crate::read::DIRECTORY_LARGEST;

/// The class of damage a finding is, as bootheal's damage model names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Damage {
    /// The boot sector says no volume a reader can agree on, or one past
    /// its partition (D12).
    BootSector,
    /// The volume is marked as held for writing or not shut down cleanly
    /// (D1).
    Unclean,
    /// Clusters in use that no file or directory reaches (D2).
    Lost,
    /// Two chains through one cluster (D3).
    Crossed,
    /// A chain broken: a cycle, a cluster past the volume, a free or bad
    /// cluster inside it, or a length its entry does not say (D4).
    Chain,
    /// The tables' copies differ (D5).
    Copies,
    /// A directory's entries are wrong: names, `.` and `..`, sizes, first
    /// clusters, long names' pieces, a directory reached twice (D6).
    Directory,
    /// The table's own two entries are not what the boot sector says.
    TableHead,
    /// What only hints and is checked by no reader: the file system
    /// information sector, the boot sector's copy, the label's two places.
    Hint,
    /// The medium: clusters marked bad, or a disk error recorded (D7, D10).
    Medium,
}

impl Damage {
    /// Its name, as a report says it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::BootSector => "boot sector",
            Self::Unclean => "unclean",
            Self::Lost => "lost clusters",
            Self::Crossed => "crossed chains",
            Self::Chain => "broken chain",
            Self::Copies => "table copies",
            Self::Directory => "directory",
            Self::TableHead => "table head",
            Self::Hint => "hint",
            Self::Medium => "medium",
        }
    }
}

/// Where in the tree a finding is: an index into [`Report::places`].
pub type Place = usize;

/// A file or a directory of the tree the check walked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    /// The directory it is in; none for the root.
    pub parent: Option<Place>,
    /// Its name.
    pub name: String,
}

/// What the check found wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// Fewer bytes than a boot sector.
    Truncated {
        /// The bytes there are.
        bytes: u64,
    },
    /// The boot sector describes no volume; nothing further is read.
    Unusable(Unusable),
    /// The boot sector says more sectors than the bytes it was opened in.
    PastPartition {
        /// The bytes its sectors make.
        said: u64,
        /// The bytes there are.
        bytes: u64,
    },
    /// A FAT32 layout whose count of clusters is another kind's, which a
    /// reader that goes by the count alone, as fatgen103 says, reads as that
    /// kind.
    Counted(Kind),
    /// A media byte FAT does not have.
    Media(u8),
    /// The sectors of the disk before it are not where it lies.
    Hidden {
        /// What its boot sector says.
        said: u32,
        /// Where its partition begins.
        first: u32,
    },
    /// FAT32's copy of the boot sector differs from it, or there is none.
    Backup {
        /// Whether there is one at all.
        present: bool,
    },
    /// FAT32's file system information sector is missing or unsigned.
    InformationUnsigned,
    /// It says another count of free clusters than the table has.
    InformationFree {
        /// What it says.
        said: u32,
        /// What the table has.
        counted: u32,
    },
    /// It names a next free cluster the volume does not have.
    InformationNext(u32),
    /// The state byte or `FAT[1]` says the volume was not let go cleanly.
    Unclean(State),
    /// `FAT[1]` says a disk error was met.
    DiskError,
    /// A table entry nought or one is not what the boot sector says.
    TableHead {
        /// Which, nought or one.
        entry: u32,
        /// Its value.
        value: u32,
    },
    /// A copy of the table differs from the first.
    Copies {
        /// Which copy, counted from nought.
        copy: u32,
        /// How many entries differ.
        entries: u32,
        /// The first that does.
        first: u32,
    },
    /// Clusters marked bad.
    Bad {
        /// How many.
        clusters: u32,
    },
    /// An entry's first cluster is none the volume has.
    StartOutside {
        /// The file or directory.
        place: Place,
        /// The cluster it names.
        cluster: u32,
    },
    /// A chain goes on to a number no cluster of the volume has.
    Outside {
        /// Whose chain.
        place: Place,
        /// The number.
        value: u32,
    },
    /// A chain goes through a free cluster.
    Free {
        /// Whose chain.
        place: Place,
        /// The cluster before it.
        after: u32,
    },
    /// A chain goes through a cluster marked bad.
    BadInChain {
        /// Whose chain.
        place: Place,
        /// The cluster.
        cluster: u32,
    },
    /// A chain comes back to a cluster of its own.
    Looped {
        /// Whose chain.
        place: Place,
        /// The cluster.
        cluster: u32,
    },
    /// A chain runs into another's.
    Crossed {
        /// Whose chain.
        place: Place,
        /// The one it runs into.
        other: Place,
        /// The cluster they share.
        cluster: u32,
    },
    /// A file's chain has more clusters than its size takes.
    Longer {
        /// The file.
        place: Place,
        /// The clusters it has.
        clusters: u32,
        /// The clusters its size takes.
        needed: u32,
    },
    /// A file's chain has fewer.
    Shorter {
        /// The file.
        place: Place,
        /// The clusters it has.
        clusters: u32,
        /// The clusters its size takes.
        needed: u32,
    },
    /// A directory longer than FAT lets one be.
    DirectoryLong {
        /// The directory.
        place: Place,
    },
    /// Clusters in use that nothing reaches.
    Lost {
        /// How many chains they make.
        chains: u32,
        /// How many clusters.
        clusters: u32,
    },
    /// A directory reached a second time: from two entries, or from below
    /// itself.
    DirectoryTwice {
        /// The entry that reaches it again.
        place: Place,
        /// Its first cluster.
        cluster: u32,
    },
    /// A directory whose first two entries are not `.` and `..`, or whose
    /// `.` or `..` points elsewhere than itself and its parent.
    Dots {
        /// The directory.
        place: Place,
    },
    /// `.` or `..` in the root, which has neither.
    DotsInRoot,
    /// Eleven characters no short name has.
    BadName {
        /// The directory the entry is in.
        place: Place,
        /// The characters.
        own: [u8; 11],
    },
    /// One name twice in a directory.
    Duplicate {
        /// The directory.
        place: Place,
        /// The name.
        name: String,
    },
    /// A directory whose entry gives it a size.
    DirectorySized {
        /// The directory.
        place: Place,
        /// The size.
        size: u32,
    },
    /// A file of no bytes with a cluster, or one of some with none.
    SizeWithoutChain {
        /// The file.
        place: Place,
        /// Its size.
        size: u32,
        /// Its first cluster.
        cluster: u32,
    },
    /// Pieces of a long name no entry owns.
    Orphans {
        /// The directory.
        place: Place,
        /// How many pieces.
        pieces: usize,
    },
    /// The volume's label outside the root, or twice in it.
    LabelPlace {
        /// The directory.
        place: Place,
    },
    /// The root's label entry differs from the boot sector's label.
    Label {
        /// The entry's.
        entry: [u8; 11],
        /// The boot sector's.
        boot: [u8; 11],
    },
}

impl Finding {
    /// Its class of damage.
    #[must_use]
    pub fn damage(&self) -> Damage {
        match self {
            Self::Truncated { .. }
            | Self::Unusable(_)
            | Self::PastPartition { .. }
            | Self::Counted(_)
            | Self::Media(_) => Damage::BootSector,
            Self::Unclean(_) => Damage::Unclean,
            Self::DiskError | Self::Bad { .. } | Self::BadInChain { .. } => Damage::Medium,
            Self::TableHead { .. } => Damage::TableHead,
            Self::Copies { .. } => Damage::Copies,
            Self::Lost { .. } => Damage::Lost,
            Self::Crossed { .. } => Damage::Crossed,
            Self::StartOutside { .. }
            | Self::Outside { .. }
            | Self::Free { .. }
            | Self::Looped { .. }
            | Self::Longer { .. }
            | Self::Shorter { .. }
            | Self::DirectoryLong { .. } => Damage::Chain,
            Self::DirectoryTwice { .. }
            | Self::Dots { .. }
            | Self::DotsInRoot
            | Self::BadName { .. }
            | Self::Duplicate { .. }
            | Self::DirectorySized { .. }
            | Self::SizeWithoutChain { .. }
            | Self::Orphans { .. }
            | Self::LabelPlace { .. } => Damage::Directory,
            Self::Hidden { .. }
            | Self::Backup { .. }
            | Self::InformationUnsigned
            | Self::InformationFree { .. }
            | Self::InformationNext(_)
            | Self::Label { .. } => Damage::Hint,
        }
    }
}

/// What a volume is, for the check: where it lies in its source, how many
/// bytes are its own, and where its partition begins on its disk, where
/// that is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Volume {
    /// Where it starts in the source, in bytes.
    pub at: u64,
    /// How many bytes are its own.
    pub bytes: u64,
    /// Its partition's first sector on its disk, which its boot sector's
    /// `BPB_HiddSec` says; none where the caller does not know it.
    pub first: Option<u32>,
}

/// What the check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// The volume's numbers; none where its boot sector says none.
    pub geometry: Option<Geometry>,
    /// What it found, in the order it found it.
    pub findings: Vec<Finding>,
    /// Every file and directory a finding can name, the root first.
    pub places: Vec<Named>,
}

impl Report {
    /// Whether it found nothing.
    #[must_use]
    pub fn clean(&self) -> bool {
        self.findings.is_empty()
    }

    /// The path of `place` from the root, its names joined by `/`.
    #[must_use]
    pub fn path(&self, place: Place) -> String {
        path(&self.places, place)
    }
}

/// The path of `place` among `places` from the root, its names joined by
/// `/`: the check's places and the reader's walk of a tree
/// ([`crate::read::Reader::files`]), each place a parent and a name, never
/// a path held for each, which a tree ten thousand deep would make a
/// square of its depth.
pub(crate) fn path(places: &[Named], place: Place) -> String {
    let mut names = Vec::new();
    let mut at = Some(place);
    // Each place's parent was listed before it, so the walk up ends at the
    // root, which has no name of its own.
    while let Some(here) = at.and_then(|here| places.get(here)) {
        if here.parent.is_some() {
            names.push(here.name.as_str());
        }
        at = here.parent;
    }
    names.reverse();
    names.join("/")
}

/// The check of the volume `volume` says, in `source`.
///
/// # Errors
///
/// What the source said where it could not be read; a volume that is
/// wrong is findings, never an error.
pub fn check(source: &dyn Source, volume: Volume) -> Result<Report, std::io::Error> {
    let mut boot = [0u8; 512];
    let mut report = Report {
        geometry: None,
        findings: Vec::new(),
        places: vec![Named {
            parent: None,
            name: String::new(),
        }],
    };
    if volume.bytes < 512 {
        report.findings.push(Finding::Truncated {
            bytes: volume.bytes,
        });
        return Ok(report);
    }
    source.load(&mut boot, volume.at)?;
    let geometry = match Geometry::of(&boot, volume.bytes) {
        Ok(geometry) => geometry,
        Err(unusable) => {
            report.findings.push(Finding::Unusable(unusable));
            return Ok(report);
        }
    };
    report.geometry = Some(geometry);
    let said = u64::from(geometry.sectors) * u64::from(geometry.sector);
    if said > volume.bytes {
        report.findings.push(Finding::PastPartition {
            said,
            bytes: volume.bytes,
        });
        // Not even its tables and its root are there to read.
        if geometry.data_at > volume.bytes {
            return Ok(report);
        }
    }
    let mut checking = Checking {
        source,
        at: volume.at,
        geometry,
        report,
        owners: Owners::of(&geometry),
        directories: match geometry.root {
            Directory::Chain(first) => BTreeMap::from([(0, first)]),
            Directory::Region { .. } => BTreeMap::new(),
        },
        table: Vec::new(),
        label: None,
        media: boot[21],
    };
    checking.boot_sector(&boot, volume.first)?;
    checking.tables()?;
    checking.tree()?;
    checking.lost();
    checking.information()?;
    Ok(checking.report)
}

/// A check under way.
struct Checking<'s> {
    source: &'s dyn Source,
    at: u64,
    geometry: Geometry,
    report: Report,
    /// The table in use, an entry a cluster, the two first included.
    table: Vec<u32>,
    /// Which place's chain each cluster is in, of the clusters within the
    /// volume's bytes.
    owners: Owners,
    /// The places that are directories, each with its first cluster: the
    /// root's among them where it is a chain.
    directories: BTreeMap<Place, u32>,
    /// The label the boot sector carries, where its extended signature says
    /// it carries one.
    label: Option<[u8; 11]>,
    /// The media byte it says.
    media: u8,
}

/// A directory waiting to be walked: its place, where its entries are, and
/// what its `.` and `..` have to say -- none for the root.
struct Waiting {
    place: Place,
    directory: Directory,
    dots: Option<(u32, u32)>,
}

impl Checking<'_> {
    /// `into` from the volume's bytes at `from`.
    fn load(&self, from: u64, into: &mut [u8]) -> Result<(), std::io::Error> {
        self.source.load(into, self.at + from)
    }

    /// A finding.
    fn found(&mut self, finding: Finding) {
        self.report.findings.push(finding);
    }

    /// A new place in the tree, below `parent`.
    fn place(&mut self, parent: Place, name: String) -> Place {
        self.report.places.push(Named {
            parent: Some(parent),
            name,
        });
        self.report.places.len() - 1
    }

    /// How many clusters lie within the volume's bytes: those its chains
    /// may go through.
    fn reachable(&self) -> u32 {
        self.geometry.within
    }

    /// The boot sector's own fields beyond its numbers, and FAT32's copy of
    /// it.
    fn boot_sector(&mut self, boot: &[u8; 512], first: Option<u32>) -> Result<(), std::io::Error> {
        if self.geometry.counted != self.geometry.kind {
            self.found(Finding::Counted(self.geometry.counted));
        }
        let media = boot[21];
        if media != 0xF0 && media < 0xF8 {
            self.found(Finding::Media(media));
        }
        if let Some(first) = first.filter(|first| *first != self.geometry.hidden) {
            self.found(Finding::Hidden {
                said: self.geometry.hidden,
                first,
            });
        }
        if self.geometry.kind == Kind::Fat32 {
            let same = match self.geometry.backup {
                Some(at) => {
                    let mut copy = [0u8; 512];
                    self.load(at, &mut copy)?;
                    copy == *boot
                }
                None => false,
            };
            if !same {
                self.found(Finding::Backup {
                    present: self.geometry.backup.is_some(),
                });
            }
        }
        // BS_VolLab is there only where BS_BootSig, 0x29, says so
        // (fatgen103): at 66 of a FAT32 boot sector, at 38 of another.
        let signature = if self.geometry.kind == Kind::Fat32 {
            66
        } else {
            38
        };
        if boot[signature] == 0x29 {
            let mut label = [0u8; 11];
            label.copy_from_slice(&boot[signature + 5..signature + 16]);
            self.label = Some(label);
        }
        // The table's second entry is read with the table.
        let state = State::of(self.geometry.kind, boot, u32::MAX);
        if state.held_for_writing {
            self.found(Finding::Unclean(state));
        }
        Ok(())
    }

    /// Every copy of the table: the one in use read whole -- the first, or
    /// the one FAT32's flags name where its mirroring is off -- its own two
    /// entries and the marks of a volume not let go checked, every other
    /// compared with it where they are kept alike, and the clusters marked
    /// bad counted.
    fn tables(&mut self) -> Result<(), std::io::Error> {
        let kind = self.geometry.kind;
        let entries = self.geometry.clusters + FIRST_CLUSTER;
        // Within the bytes it was opened in: `check` returned before where
        // the tables lie past them.
        let length = usize::try_from(self.geometry.entries_bytes()).unwrap_or(usize::MAX);
        let mut first = vec![0u8; length];
        self.load(self.geometry.table_in_use(), &mut first)?;
        self.table = kind.entries(&first, entries);
        let head = kind.mask() & !0xFF | u32::from(self.media);
        if self.table[0] & kind.mask() != head {
            self.found(Finding::TableHead {
                entry: 0,
                value: self.table[0],
            });
        }
        let (flags, clean, sound) = match kind {
            Kind::Fat12 => (0, 0, 0),
            Kind::Fat16 => (0xC000, 0x8000, 0x4000),
            Kind::Fat32 => (0x0C00_0000, 0x0800_0000, 0x0400_0000),
        };
        let second = self.table[1];
        if (second | flags) & kind.mask() != kind.mask() {
            self.found(Finding::TableHead {
                entry: 1,
                value: second,
            });
        }
        if clean != 0 && second & clean == 0 {
            self.found(Finding::Unclean(State {
                held_for_writing: false,
                shut_down_uncleanly: true,
                disk_error: false,
            }));
        }
        if sound != 0 && second & sound == 0 {
            self.found(Finding::DiskError);
        }
        // Where FAT32's mirroring is off, the table in use is the only one
        // the volume has, and the others may say anything (fatgen103).
        let copies = if self.geometry.active.is_some() {
            0
        } else {
            self.geometry.tables
        };
        let mut copy = vec![0u8; length];
        for number in 1..copies {
            self.load(
                self.geometry.table_at + u64::from(number) * self.geometry.table_bytes(),
                &mut copy,
            )?;
            if copy == first {
                continue;
            }
            let other = kind.entries(&copy, entries);
            let differing: Vec<u32> = (0..entries)
                .filter(|cluster| other[*cluster as usize] != self.table[*cluster as usize])
                .collect();
            self.found(Finding::Copies {
                copy: number,
                entries: u32::try_from(differing.len()).unwrap_or(u32::MAX),
                first: differing.first().copied().unwrap_or(0),
            });
        }
        let clusters = self.reachable();
        let bad = (FIRST_CLUSTER..clusters + FIRST_CLUSTER)
            .filter(|cluster| kind.link(self.table[*cluster as usize], clusters) == Link::Bad)
            .count();
        if bad > 0 {
            self.found(Finding::Bad {
                clusters: u32::try_from(bad).unwrap_or(u32::MAX),
            });
        }
        Ok(())
    }

    /// The chain of `place` from `first`, each cluster given to it: its
    /// clusters, or none where it could not be walked to its end. At most
    /// `most` clusters are walked.
    fn chain(&mut self, place: Place, first: u32, most: u32) -> Option<u32> {
        let kind = self.geometry.kind;
        let clusters = self.reachable();
        let within = |cluster: u32| (FIRST_CLUSTER..clusters + FIRST_CLUSTER).contains(&cluster);
        if !within(first) {
            self.found(Finding::StartOutside {
                place,
                cluster: first,
            });
            return None;
        }
        let mut cluster = first;
        let mut count = 0;
        loop {
            match self.owners.give(cluster, place) {
                Ok(()) => {}
                Err(owner) if owner == place => {
                    self.found(Finding::Looped { place, cluster });
                    return None;
                }
                Err(other) => {
                    self.found(Finding::Crossed {
                        place,
                        other,
                        cluster,
                    });
                    return None;
                }
            }
            count += 1;
            if count > most {
                return Some(count);
            }
            match kind.link(self.table[cluster as usize], clusters) {
                Link::Next(next) => cluster = next,
                Link::End => return Some(count),
                Link::Free => {
                    self.found(Finding::Free {
                        place,
                        after: cluster,
                    });
                    return None;
                }
                Link::Bad => {
                    self.found(Finding::BadInChain { place, cluster });
                    return None;
                }
                Link::Reserved(value) => {
                    self.found(Finding::Outside { place, value });
                    return None;
                }
            }
        }
    }

    /// The tree, from the root: every directory walked once, iteratively,
    /// and every file's chain.
    fn tree(&mut self) -> Result<(), std::io::Error> {
        let cluster = self.geometry.cluster;
        let most_directory =
            u32::try_from(DIRECTORY_LARGEST / u64::from(cluster)).unwrap_or(u32::MAX);
        let mut waiting = vec![Waiting {
            place: 0,
            directory: self.geometry.root,
            dots: None,
        }];
        while let Some(Waiting {
            place,
            directory,
            dots,
        }) = waiting.pop()
        {
            if let Directory::Chain(first) = directory
                && place != 0
                && self.reached(place, first)
            {
                continue;
            }
            let Some(entries) = self.entries(place, directory, most_directory)? else {
                continue;
            };
            // What the `..` of a directory in it points at: nought in the
            // root, whatever cluster the root is.
            let own = match directory {
                Directory::Chain(first) if place != 0 => first,
                _ => 0,
            };
            self.dots(place, &entries, dots);
            let mut shorts = BTreeSet::new();
            let mut longs = BTreeSet::new();
            let mut labels = 0;
            for found in entry::walked(&entries) {
                let listed = match found {
                    Found::Held(listed) => listed,
                    Found::Orphaned(pieces) => {
                        self.found(Finding::Orphans {
                            place,
                            pieces: pieces.len(),
                        });
                        continue;
                    }
                };
                if listed.entry.label() {
                    labels += 1;
                    self.label_entry(place, &listed, labels);
                    continue;
                }
                if listed.entry.dot() {
                    continue;
                }
                if !valid_short(&listed.entry.own()) {
                    self.found(Finding::BadName {
                        place,
                        own: listed.entry.own(),
                    });
                }
                let name = listed.name();
                let long_twice = listed
                    .long
                    .as_ref()
                    .is_some_and(|long| !longs.insert(long.to_ascii_uppercase()));
                if !shorts.insert(listed.entry.own()) || long_twice {
                    self.found(Finding::Duplicate {
                        place,
                        name: name.clone(),
                    });
                }
                let below = self.place(place, name);
                if listed.entry.directory() {
                    self.directory_entry(below, &listed, own, &mut waiting);
                } else {
                    self.file(below, &listed);
                }
            }
        }
        Ok(())
    }

    /// The entries of `directory`, the directory at `place`: its region,
    /// or its chain walked and given to it; none where the chain could not
    /// be walked.
    fn entries(
        &mut self,
        place: Place,
        directory: Directory,
        most: u32,
    ) -> Result<Option<Vec<[u8; 32]>>, std::io::Error> {
        let bytes = match directory {
            Directory::Region { at, entries } => {
                let mut bytes = vec![0u8; entries as usize * 32];
                self.load(at, &mut bytes)?;
                bytes
            }
            Directory::Chain(first) => {
                let Some(count) = self.chain(place, first, most) else {
                    return Ok(None);
                };
                if count > most {
                    self.found(Finding::DirectoryLong { place });
                    return Ok(None);
                }
                // The clusters it was given, in the chain's order.
                let mut bytes = vec![0u8; count as usize * self.geometry.cluster as usize];
                let mut at = first;
                for part in bytes.chunks_mut(self.geometry.cluster as usize) {
                    self.load(self.geometry.cluster_at(at), part)?;
                    if let Link::Next(next) = self
                        .geometry
                        .kind
                        .link(self.table[at as usize], self.reachable())
                    {
                        at = next;
                    }
                }
                bytes
            }
        };
        Ok(Some(bytes.as_chunks::<32>().0.to_vec()))
    }

    /// A directory's `.` and `..`: first and pointing at itself and its
    /// parent, as `dots` says, where it is no root; none where it is.
    fn dots(&mut self, place: Place, entries: &[[u8; 32]], dots: Option<(u32, u32)>) {
        let dot = |index: usize, name: &[u8; 11]| {
            entries
                .get(index)
                .map(|entry| crate::entry::Entry(*entry))
                .filter(|entry| entry.own() == *name && entry.directory())
                .map(|entry| entry.first())
        };
        if let Some((own, parent)) = dots {
            let right =
                dot(0, b".          ") == Some(own) && dot(1, b"..         ") == Some(parent);
            if !right {
                self.found(Finding::Dots { place });
            }
        } else if entry::held(entries).any(|listed| listed.entry.dot()) {
            self.found(Finding::DotsInRoot);
        }
    }

    /// The label entry `listed`, the `count`th of the directory at
    /// `place`: in the root alone, once, and saying what the boot sector
    /// says.
    fn label_entry(&mut self, place: Place, listed: &Listed, count: u32) {
        if place != 0 || count > 1 {
            self.found(Finding::LabelPlace { place });
            return;
        }
        let entry = listed.entry.own();
        if let Some(boot) = self.label.filter(|boot| *boot != entry) {
            self.found(Finding::Label { entry, boot });
        }
    }

    /// Whether the first cluster of the directory at `place`, about to be
    /// walked, is in another's chain already: a directory reached twice
    /// where it is another directory's first cluster too, and chains
    /// crossing where it is a file's or lies further along a directory's.
    /// Decided when it is walked, not when its entry is met, so that the
    /// class is the same whichever of two entries the walk takes first: a
    /// chain run into further along is crossed whichever is walked first.
    fn reached(&mut self, place: Place, first: u32) -> bool {
        let Some(other) = self.owners.owner(first) else {
            return false;
        };
        if self.directories.get(&other) == Some(&first) {
            self.found(Finding::DirectoryTwice {
                place,
                cluster: first,
            });
        } else {
            self.found(Finding::Crossed {
                place,
                other,
                cluster: first,
            });
        }
        true
    }

    /// A directory's entry: no size, and the directory waiting to be walked.
    fn directory_entry(
        &mut self,
        place: Place,
        listed: &Listed,
        parent: u32,
        waiting: &mut Vec<Waiting>,
    ) {
        let size = listed.entry.size();
        if size != 0 {
            self.found(Finding::DirectorySized { place, size });
        }
        let first = listed.entry.first();
        self.directories.insert(place, first);
        waiting.push(Waiting {
            place,
            directory: Directory::Chain(first),
            dots: Some((first, parent)),
        });
    }

    /// A file's entry: a chain as long as its size takes, and none for a
    /// file of no bytes.
    fn file(&mut self, place: Place, listed: &Listed) {
        let (size, first) = (listed.entry.size(), listed.entry.first());
        if (size == 0) != (first == 0) {
            self.found(Finding::SizeWithoutChain {
                place,
                size,
                cluster: first,
            });
            return;
        }
        if size == 0 {
            return;
        }
        let needed = size.div_ceil(self.geometry.cluster);
        // The whole chain, so that each of its clusters is the file's.
        let Some(clusters) = self.chain(place, first, u32::MAX) else {
            return;
        };
        if clusters > needed {
            self.found(Finding::Longer {
                place,
                clusters,
                needed,
            });
        } else if clusters < needed {
            self.found(Finding::Shorter {
                place,
                clusters,
                needed,
            });
        }
    }

    /// Clusters in use that nothing reached, and the chains they make: a
    /// chain's head is a lost cluster no other lost cluster points at.
    fn lost(&mut self) {
        let kind = self.geometry.kind;
        let clusters = self.reachable();
        let lost: Vec<u32> = (FIRST_CLUSTER..clusters + FIRST_CLUSTER)
            .filter(|cluster| {
                let link = kind.link(self.table[*cluster as usize], clusters);
                self.owners.owner(*cluster).is_none() && link != Link::Free && link != Link::Bad
            })
            .collect();
        if lost.is_empty() {
            return;
        }
        let pointed: BTreeSet<u32> = lost
            .iter()
            .filter_map(
                |cluster| match kind.link(self.table[*cluster as usize], clusters) {
                    Link::Next(next) => Some(next),
                    _ => None,
                },
            )
            .collect();
        let chains = lost
            .iter()
            .filter(|cluster| !pointed.contains(cluster))
            .count();
        self.found(Finding::Lost {
            chains: u32::try_from(chains).unwrap_or(u32::MAX),
            clusters: u32::try_from(lost.len()).unwrap_or(u32::MAX),
        });
    }

    /// FAT32's file system information sector: signed, its free count the
    /// table's or unknown, its hint a cluster of the volume's or unknown.
    fn information(&mut self) -> Result<(), std::io::Error> {
        if self.geometry.kind != Kind::Fat32 {
            return Ok(());
        }
        let Some(at) = self.geometry.information else {
            self.found(Finding::InformationUnsigned);
            return Ok(());
        };
        let mut sector = [0u8; 512];
        self.load(at, &mut sector)?;
        let le32 = |from: usize| {
            u32::from_le_bytes([
                sector[from],
                sector[from + 1],
                sector[from + 2],
                sector[from + 3],
            ])
        };
        if le32(0) != 0x4161_5252 || le32(484) != 0x6141_7272 || le32(508) != 0xAA55_0000 {
            self.found(Finding::InformationUnsigned);
            return Ok(());
        }
        let clusters = self.reachable();
        let kind = self.geometry.kind;
        let counted = (FIRST_CLUSTER..clusters + FIRST_CLUSTER)
            .filter(|cluster| kind.link(self.table[*cluster as usize], clusters) == Link::Free)
            .count();
        let counted = u32::try_from(counted).unwrap_or(u32::MAX);
        let said = le32(488);
        if said != u32::MAX && said != counted {
            self.found(Finding::InformationFree { said, counted });
        }
        let next = le32(492);
        if next != u32::MAX && !(FIRST_CLUSTER..clusters + FIRST_CLUSTER).contains(&next) {
            self.found(Finding::InformationNext(next));
        }
        Ok(())
    }
}

/// Whether eleven characters are a short name fatgen103 allows: no space
/// first, nothing below `0x20` but `0x05` first (a name beginning with
/// `0xE5`), no lower case, and none of `" * + , . / : ; < = > ? [ \ ] |`.
fn valid_short(own: &[u8; 11]) -> bool {
    own[0] != b' '
        && own.iter().enumerate().all(|(index, byte)| {
            let control = *byte < 0x20 && !(index == 0 && *byte == 0x05);
            !control && !byte.is_ascii_lowercase() && !b"\"*+,./:;<=>?[\\]|".contains(byte)
        })
}
