// SPDX-License-Identifier: Apache-2.0

//! An EFI System Partition another system made, written in place (decision
//! 0061): atomos's own files put on it, and every other file, directory and
//! cluster left as it was.
//!
//! A disk that holds another system keeps its ESP, and atomos shares it,
//! writing only under `EFI/atomos/` and the fallback path where atomos owns
//! it. So this is the one place a FAT volume is changed rather than written
//! whole (`atomos_image::fat`): FAT32 alone -- what an ESP of a gibibyte or more
//! is, whoever made it. A name that fits eight-and-three is written as one,
//! in upper case; any other -- a version's UKI under `EFI/atomos/`, its
//! entries under `loader/entries/` -- as a long name beside an alias the
//! directory has no other of (`long_names`).
//! Both are matched as FAT matches them, in any case, a long name by the
//! pieces before its entry where they are whole and its.
//!
//! The order is what keeps a cut power harmless: a file's new clusters are
//! written and chained first, its entry is pointed at them next, and only
//! then are its old clusters given back. A file is put in place by
//! [`Shared::renamed`]: written whole under a name of its own first, and
//! then its entry taken away before the one it replaces is pointed at its
//! clusters -- a cut power between the two leaves clusters nobody's, which
//! `fsck.fat` gives back, and never two entries on one chain. The
//! information sector's free count and its hint of where the next free
//! cluster is are kept as the table says after every write.
//!
//! Every read and write goes through a [`Medium`]: the disk, or a trial of
//! it (`atomos_image::medium::Pretend`) over which [`Shared::with_room`] counts
//! how many clusters an installation takes at its most before a byte of it
//! is written.
//!
//! [decision 0061]: ../../../../docs/decisions/0061-the-system-on-partitions-of-its-own.md

use super::long_names;
use super::medium::Medium;

/// The highest cluster number a chain goes on through: FAT32's entries are 28
/// bits, and what is above this ends a chain or marks a bad cluster.
const LAST_CLUSTER: u32 = 0x0FFF_FFF6;

/// What ends a chain.
const END_OF_CHAIN: u32 = 0x0FFF_FFFF;

/// The bits of an entry FAT32 uses; the top four are reserved and kept.
const CLUSTER_BITS: u32 = 0x0FFF_FFFF;

/// A directory entry's attribute bits this reads.
const VOLUME_LABEL: u8 = 0x08;
const DIRECTORY: u8 = 0x10;

/// The first byte of an entry given back.
const DELETED: u8 = 0xE5;

/// The largest table this reads into memory: a gibibyte of ESP at clusters of
/// a sector is eight mebibytes of it, so this is far beyond any ESP.
const LARGEST_TABLE: u64 = 256 << 20;

/// How much of the table is read at once: a mebibyte, a multiple of every
/// sector size FAT32 has.
const TABLE_PIECE: usize = 1 << 20;

/// The longest a directory is, in bytes: FAT's 65,536 entries of 32 bytes.
/// A chain longer than that is no directory's, and is never read into
/// memory -- PID 1 reads the ESP before it is mounted.
const LONGEST_DIRECTORY: u64 = 65_536 * 32;

/// Why the ESP could not be written.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Not FAT32.
    #[error("the EFI System Partition is not FAT32, the one filesystem atomos writes into")]
    NotFat32,
    /// A name atomos does not write on an ESP.
    #[error(
        "{name:?} is no name atomos writes on an ESP: one to 255 of letters, digits, `.`, `_`, \
         `+` and `-`, neither beginning nor ending with a dot"
    )]
    Name {
        /// The name.
        name: String,
    },
    /// A file where a directory has to be.
    #[error("{name:?} on the EFI System Partition is a file, where atomos needs a directory")]
    NotADirectory {
        /// Its name.
        name: String,
    },
    /// Too little free room.
    #[error(
        "the EFI System Partition has {free} free clusters of {cluster} bytes, and what atomos \
         writes on it needs {needs}"
    )]
    Full {
        /// The clusters needed.
        needs: usize,
        /// The clusters free.
        free: usize,
        /// How large a cluster is, in bytes.
        cluster: u64,
    },
    /// No file where one is to be put in place.
    #[error("there is no {path} on the EFI System Partition to put in place")]
    Missing {
        /// Where it was looked for.
        path: String,
    },
    /// A file of four gibibytes or more, which FAT cannot hold.
    #[error("a file of four gibibytes or more, which FAT cannot hold")]
    TooLarge,
    /// A file whose directory entry says it is larger than the most a
    /// reader takes of it.
    #[error(
        "a file on the EFI System Partition is {size} bytes by its directory entry, more than \
         the {most} read of it; nothing of it is read"
    )]
    Larger {
        /// The size its directory entry says.
        size: u32,
        /// The most the reader takes.
        most: u32,
    },
    /// A volume whose own numbers or chains do not hold.
    #[error("the EFI System Partition is damaged: {why}; nothing is written to it")]
    Damaged {
        /// What does not hold.
        why: &'static str,
    },
    /// The disk could not be read or written.
    #[error("the EFI System Partition could not be read or written")]
    Io(#[source] std::io::Error),
}

/// An ESP on a disk, opened to have files put on it.
pub struct Shared<'f> {
    medium: &'f dyn Medium,
    /// Where the volume starts on the disk, in bytes.
    at: u64,
    /// Where the first table is, in bytes from the volume's start.
    table_at: u64,
    /// How many tables there are, one after the other.
    tables: u64,
    /// Where cluster 2 is, in bytes from the volume's start.
    data_at: u64,
    cluster: u64,
    /// How many clusters the volume has.
    clusters: u32,
    /// How many clusters the volume itself has: those past it are room a
    /// trial counts on ([`Self::with_room`]).
    own: u32,
    /// How many entries of the table on the disk were read, and are
    /// written back.
    written_entries: usize,
    /// How long each copy of the table is, in bytes: where the next begins.
    table_bytes: u64,
    root: u32,
    /// The information sector, where it is, in bytes from the volume's start.
    information: Option<u64>,
    table: Vec<u32>,
    /// How many clusters are in use, and the most that ever were.
    in_use: u32,
    most_in_use: u32,
}

impl std::fmt::Debug for Shared<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Shared")
            .field("at", &self.at)
            .field("cluster", &self.cluster)
            .field("clusters", &self.clusters)
            .field("in_use", &self.in_use)
            .finish_non_exhaustive()
    }
}

impl<'f> Shared<'f> {
    /// The FAT32 volume of `bytes` at `at` on `medium`.
    ///
    /// # Errors
    ///
    /// [`Error::NotFat32`] where it is not, [`Error::Damaged`] where its
    /// numbers disagree, and [`Error::Io`].
    pub fn open(medium: &'f dyn Medium, at: u64, bytes: u64) -> Result<Self, Error> {
        Self::with_room(medium, at, bytes, 0)
    }

    /// As [`Self::open`], with `room` free clusters past the volume's last
    /// counted as if it had them: for a trial over a
    /// `atomos_image::medium::Pretend`, which reads noughts there, so that what
    /// an installation would take is counted whole -- [`Self::most_in_use`]
    /// -- where the volume could not hold it.
    ///
    /// # Errors
    ///
    /// As [`Self::open`].
    pub fn with_room(
        medium: &'f dyn Medium,
        at: u64,
        bytes: u64,
        room: u32,
    ) -> Result<Self, Error> {
        let mut boot = [0u8; 512];
        medium.load(&mut boot, at).map_err(Error::Io)?;
        let le16 = |from: usize| u64::from(u16::from_le_bytes([boot[from], boot[from + 1]]));
        let le32 = |from: usize| {
            u32::from_le_bytes([boot[from], boot[from + 1], boot[from + 2], boot[from + 3]])
        };
        // FAT32 has no root directory of a fixed size, and the size of its
        // tables in a field of its own: the FAT16 fields for both are nought.
        if le16(17) != 0 || le16(22) != 0 || boot[510..] != [0x55, 0xAA] {
            return Err(Error::NotFat32);
        }
        let sector = le16(11);
        let per_cluster = u64::from(boot[13]);
        let tables = u64::from(boot[16]);
        let table_bytes = u64::from(le32(36)) * sector;
        if !sector.is_power_of_two()
            || !(512..=4096).contains(&sector)
            || !per_cluster.is_power_of_two()
            || tables == 0
            || table_bytes == 0
            || table_bytes > LARGEST_TABLE
        {
            return Err(Error::Damaged {
                why: "its boot sector's numbers are none FAT32 has",
            });
        }
        let table_at = le16(14) * sector;
        let data_at = table_at + tables * table_bytes;
        let cluster = per_cluster * sector;
        // As many as the boot sector says the volume has, which may stop
        // short of its partition's end.
        let said = u64::from(le32(32)) * sector;
        let volume = if said == 0 { bytes } else { said.min(bytes) };
        let clusters = volume.saturating_sub(data_at) / cluster;
        let entries = table_bytes / 4;
        if clusters == 0 || entries < clusters + 2 {
            return Err(Error::Damaged {
                why: "its table does not cover its clusters",
            });
        }
        // As much of the table as its clusters need, whatever larger one
        // the boot sector says: what is read is the volume's size, never
        // the boot sector's word.
        let needed = ((clusters + 2) * 4)
            .next_multiple_of(sector)
            .min(table_bytes);
        // Read a piece at a time, so that no more than the table and one
        // piece are held at once: a large removable disk's table may fill
        // [`LARGEST_TABLE`].
        let needed = usize::try_from(needed).unwrap_or(usize::MAX);
        let mut table = Vec::with_capacity(needed / 4);
        let mut piece = vec![0u8; needed.min(TABLE_PIECE)];
        for from in (0..needed).step_by(TABLE_PIECE) {
            let piece = &mut piece[..(needed - from).min(TABLE_PIECE)];
            medium
                .load(piece, at + table_at + from as u64)
                .map_err(Error::Io)?;
            table.extend(
                piece
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|entry| u32::from_le_bytes(*entry)),
            );
        }
        let written_entries = table.len();
        let own = u32::try_from(clusters).unwrap_or(LAST_CLUSTER);
        let clusters = own;
        let real = (clusters + 2) as usize;
        let in_use = table[2..real]
            .iter()
            .filter(|entry| **entry & CLUSTER_BITS != 0)
            .count();
        // The room a trial counts on, past the last cluster the volume has.
        let clusters = clusters.saturating_add(room).min(LAST_CLUSTER - 1);
        table.resize(table.len().max((clusters + 2) as usize), 0);
        table[real..(clusters + 2) as usize].fill(0);
        let information = Some(le16(48) * sector).filter(|from| (1..table_at).contains(from));
        let in_use = u32::try_from(in_use).unwrap_or(u32::MAX);
        Ok(Self {
            medium,
            at,
            table_at,
            tables,
            data_at,
            cluster,
            clusters,
            own,
            written_entries,
            table_bytes,
            root: le32(44),
            information,
            table,
            in_use,
            most_in_use: in_use,
        })
    }

    /// How large a cluster is, in bytes.
    #[must_use]
    pub fn cluster(&self) -> u64 {
        self.cluster
    }

    /// How many clusters are in use now.
    #[must_use]
    pub fn in_use(&self) -> u32 {
        self.in_use
    }

    /// The most clusters that were in use at once since it was opened.
    #[must_use]
    pub fn most_in_use(&self) -> u32 {
        self.most_in_use
    }

    /// How many clusters the volume has, the room of a trial among them.
    #[must_use]
    pub fn clusters(&self) -> u32 {
        self.clusters
    }

    /// What the file at `path` holds, at most `most` bytes of it; nothing
    /// where there is none.
    ///
    /// The size the directory entry says is compared with `most` before its
    /// chain is walked or anything is allocated: a volume not atomos's own
    /// -- a second ESP read in PID 1, a disk attached at boot -- may say
    /// four gibibytes for any file. The walk then takes as many clusters as
    /// that size needs and no more, and a chain that comes back on itself
    /// among them is damaged, as FAT's specification has no cluster in two
    /// places of a chain.
    ///
    /// # Errors
    ///
    /// [`Error::Larger`] where the entry says more than `most`, and
    /// otherwise [`Error`]: a name atomos does not write, a damaged chain,
    /// or the disk.
    pub fn file(&self, path: &str, most: u32) -> Result<Option<Vec<u8>>, Error> {
        let (directories, name) = split(path)?;
        let mut directory = self.root;
        for part in &directories {
            match self.find(directory, part)? {
                Some(found) if found.directory => directory = found.cluster,
                _ => return Ok(None),
            }
        }
        let Some(found) = self
            .find(directory, &name)?
            .filter(|found| !found.directory)
        else {
            return Ok(None);
        };
        if found.size > most {
            return Err(Error::Larger {
                size: found.size,
                most,
            });
        }
        // As many clusters as its length takes, and never more walked or
        // read.
        let needed =
            usize::try_from(u64::from(found.size).div_ceil(self.cluster)).unwrap_or(usize::MAX);
        let clusters = self.walked(found.cluster, needed)?;
        if clusters.len() < needed {
            return Err(Error::Damaged {
                why: "a file is longer than its chain",
            });
        }
        let mut seen = clusters.clone();
        seen.sort_unstable();
        if seen.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(Error::Damaged {
                why: "a chain comes back on itself",
            });
        }
        let mut out = self.contents(&clusters)?;
        out.truncate(found.size as usize);
        Ok(Some(out))
    }

    /// Put `contents` at `path`, making the directories on the way and
    /// replacing a file there.
    ///
    /// # Errors
    ///
    /// [`Error`]: a name atomos does not write, a file where a directory has
    /// to be, no room, a damaged chain, or the disk.
    pub fn put(&mut self, path: &str, contents: &[u8]) -> Result<(), Error> {
        let (directories, name) = split(path)?;
        let mut directory = self.root;
        for part in &directories {
            directory = match self.find(directory, part)? {
                Some(found) if found.directory => found.cluster,
                Some(_) => {
                    return Err(Error::NotADirectory { name: part.clone() });
                }
                None => self.made_directory(directory, part)?,
            };
        }
        let existing = self.find(directory, &name)?;
        if existing.as_ref().is_some_and(|found| found.directory) {
            return Err(Error::NotADirectory { name });
        }
        let length = u32::try_from(contents.len()).map_err(|_| Error::TooLarge)?;
        let cluster_bytes = usize::try_from(self.cluster).unwrap_or(usize::MAX);
        let clusters = self.allocated(contents.len().div_ceil(cluster_bytes))?;
        for (piece, number) in contents.chunks(cluster_bytes).zip(&clusters) {
            let mut whole = piece.to_vec();
            whole.resize(cluster_bytes, 0);
            self.write(self.cluster_at(*number), &whole)?;
        }
        self.flushed()?;
        let first = clusters.first().copied().unwrap_or(0);
        if let Some(found) = existing {
            let mut entry = found.entry;
            set_cluster(&mut entry, first);
            entry[28..32].copy_from_slice(&length.to_le_bytes());
            self.write(found.at, &entry)?;
            self.given_back(found.cluster)?;
        } else {
            let new = self.spelled(directory, &name, (false, first, length))?;
            self.added(directory, &new)?;
        }
        Ok(())
    }

    /// The file at `from` put in place of the one at `to`, in the same or
    /// another directory there is already: `from`'s entry taken away first,
    /// then `to`'s pointed at its clusters, or made -- a long name with the
    /// pieces it takes. What `to` held becomes the file at `displaced` where
    /// one is named -- replacing what is there, whose clusters are given
    /// back -- and is given back where none is. `from` is an eight-and-three
    /// name, a file's staged one: its entry is one, taken away in one write.
    ///
    /// # Errors
    ///
    /// [`Error`]: `from` no eight-and-three name or no file, a directory
    /// where a file has to be or is missing, a damaged chain, or the disk.
    pub fn renamed(&mut self, from: &str, to: &str, displaced: Option<&str>) -> Result<(), Error> {
        if short(&split(from)?.1).is_none() {
            return Err(Error::Name {
                name: from.to_owned(),
            });
        }
        let source = self.located(from)?.1.ok_or_else(|| Error::Missing {
            path: from.to_owned(),
        })?;
        let (directory, target) = self.located(to)?;
        let mut taken = source.entry;
        taken[0] = DELETED;
        self.write(source.at, &taken)?;
        let Some(held) = target else {
            self.pointed(to, (directory, None), &source)?;
            return self.flushed();
        };
        self.pointed(to, (directory, Some(&held)), &source)?;
        let Some(displaced) = displaced else {
            return self.given_back(held.cluster);
        };
        let (directory, before) = self.located(displaced)?;
        self.pointed(displaced, (directory, before.as_ref()), &held)?;
        match before {
            Some(before) => self.given_back(before.cluster),
            None => self.flushed(),
        }
    }

    /// The file at `path` taken away, its entry first and its clusters
    /// given back after, where there is one: whether there was. `path` is
    /// an eight-and-three name, whose entry is one, taken away in one write.
    ///
    /// # Errors
    ///
    /// [`Error`]: `path` no eight-and-three name, a directory where a file
    /// has to be or is missing, a damaged chain, or the disk.
    pub fn removed(&mut self, path: &str) -> Result<bool, Error> {
        if short(&split(path)?.1).is_none() {
            return Err(Error::Name {
                name: path.to_owned(),
            });
        }
        let Some(found) = self.located(path)?.1 else {
            return Ok(false);
        };
        let mut taken = found.entry;
        taken[0] = DELETED;
        self.write(found.at, &taken)?;
        self.given_back(found.cluster)?;
        Ok(true)
    }

    /// The files of the directory at `directory` whose entries point at one
    /// chain, each such set by their names -- the long ones, where they have
    /// them -- in the order the directory lists them: what a rename cut
    /// short leaves on FAT, whoever renamed. Taking either name away the
    /// usual way would give back clusters the other still names; so each
    /// but one is [`Self::forgotten`].
    ///
    /// # Errors
    ///
    /// [`Error`]: a name atomos does not write, a file where a directory has
    /// to be or is missing, a damaged chain, or the disk.
    pub fn sharing(&self, directory: &str) -> Result<Vec<Vec<String>>, Error> {
        let mut sets: Vec<(u32, Vec<String>)> = Vec::new();
        for listed in self.listed(self.directory(directory)?)? {
            if listed.found.cluster == 0 {
                continue;
            }
            match sets
                .iter_mut()
                .find(|(cluster, _)| *cluster == listed.found.cluster)
            {
                Some((_, names)) => names.push(listed.name),
                None => sets.push((listed.found.cluster, vec![listed.name])),
            }
        }
        Ok(sets
            .into_iter()
            .filter(|(_, names)| names.len() > 1)
            .map(|(_, names)| names)
            .collect())
    }

    /// The names of the files of the directory at `directory` -- the long
    /// ones, where they have them -- in the order it lists them.
    ///
    /// # Errors
    ///
    /// As [`Self::sharing`].
    pub fn names(&self, directory: &str) -> Result<Vec<String>, Error> {
        Ok(self
            .listed(self.directory(directory)?)?
            .into_iter()
            .map(|listed| listed.name)
            .collect())
    }

    /// The entry of the file at `path` taken away -- the pieces of its long
    /// name with it -- and its clusters kept where another entry of its
    /// directory points at them ([`Self::sharing`]), given back where none
    /// does: whether there was one. The entry goes in one write, its pieces
    /// after it from the last, which a cut power leaves as pieces nobody's
    /// that `fsck.fat` takes away. The file's own name is matched as
    /// [`Self::sharing`] lists it, whoever wrote it -- an alias whose long
    /// name's pieces a cut power left deleted, `20261~1.NEW`, among them.
    ///
    /// # Errors
    ///
    /// [`Error`]: a file where a directory has to be, or none there, a
    /// damaged chain, or the disk.
    pub fn forgotten(&mut self, path: &str) -> Result<bool, Error> {
        let (directories, name) = path.rsplit_once('/').unwrap_or(("", path));
        let directory = self.directory(directories)?;
        let mut files = self.listed(directory)?;
        let Some(index) = files
            .iter()
            .position(|listed| listed.name.eq_ignore_ascii_case(name))
        else {
            return Ok(false);
        };
        let listed = files.swap_remove(index);
        let mut taken = listed.found.entry;
        taken[0] = DELETED;
        self.write(listed.found.at, &taken)?;
        for at in listed.pieces.iter().rev() {
            self.write(*at, &[DELETED])?;
        }
        if files
            .iter()
            .all(|other| other.found.cluster != listed.found.cluster)
        {
            self.given_back(listed.found.cluster)?;
        }
        Ok(true)
    }

    /// The first cluster of the directory at `path`, which has to be there.
    fn directory(&self, path: &str) -> Result<u32, Error> {
        let mut directory = self.root;
        for part in path.split('/').filter(|part| !part.is_empty()) {
            directory = match self.find(directory, part)? {
                Some(found) if found.directory => found.cluster,
                _ => {
                    return Err(Error::NotADirectory {
                        name: part.to_owned(),
                    });
                }
            };
        }
        Ok(directory)
    }

    /// The files of the directory at `directory`, each with its name -- the
    /// long one where its pieces are whole and its, its eleven characters
    /// otherwise -- and where those pieces are; the volume's label, its
    /// directories and what was given back passed over.
    fn listed(&self, directory: u32) -> Result<Vec<Listed>, Error> {
        let chain = self.directory_chain(directory)?;
        let contents = self.contents(&chain)?;
        let mut reading = long_names::Reading::default();
        let mut pieces = Vec::new();
        let mut out = Vec::new();
        for (index, entry) in contents.as_chunks::<32>().0.iter().enumerate() {
            if entry[0] == 0 {
                break;
            }
            if entry[0] == DELETED {
                reading = long_names::Reading::default();
                pieces.clear();
                continue;
            }
            if entry[11] == long_names::PIECE {
                reading.piece(entry);
                pieces.push(self.entry_at(&chain, index));
                continue;
            }
            let mut own = [0u8; 11];
            own.copy_from_slice(&entry[..11]);
            let long = reading.of(&own);
            let pieces = std::mem::take(&mut pieces);
            if entry[11] & (VOLUME_LABEL | DIRECTORY) != 0 {
                continue;
            }
            let (name, pieces) = match long {
                Some(long) => (long, pieces),
                None => (short_name(&own), Vec::new()),
            };
            out.push(Listed {
                name,
                pieces,
                found: Found {
                    at: self.entry_at(&chain, index),
                    entry: *entry,
                    directory: false,
                    cluster: (u32::from(u16::from_le_bytes([entry[20], entry[21]])) << 16)
                        | u32::from(u16::from_le_bytes([entry[26], entry[27]])),
                    size: u32::from_le_bytes([entry[28], entry[29], entry[30], entry[31]]),
                },
            });
        }
        Ok(out)
    }

    /// The entry of the file at `path` in `directory` -- `found`, or one
    /// made there with the pieces of its long name -- pointed at the
    /// clusters `chained` points at, with its length.
    fn pointed(
        &mut self,
        path: &str,
        (directory, found): (u32, Option<&Found>),
        chained: &Found,
    ) -> Result<(), Error> {
        let (_, name) = split(path)?;
        if let Some(found) = found {
            let mut entry = found.entry;
            entry[20..22].copy_from_slice(&chained.entry[20..22]);
            entry[26..32].copy_from_slice(&chained.entry[26..32]);
            return self.write(found.at, &entry);
        }
        let new = self.spelled(directory, &name, (false, chained.cluster, chained.size))?;
        self.added(directory, &new)
    }

    /// The directory `path` is in, which has to be there, and the file at
    /// it, where there is one.
    fn located(&self, path: &str) -> Result<(u32, Option<Found>), Error> {
        let (directories, name) = split(path)?;
        let mut directory = self.root;
        for part in &directories {
            directory = match self.find(directory, part)? {
                Some(found) if found.directory => found.cluster,
                _ => {
                    return Err(Error::NotADirectory { name: part.clone() });
                }
            };
        }
        match self.find(directory, &name)? {
            Some(found) if found.directory => Err(Error::NotADirectory { name }),
            found => Ok((directory, found)),
        }
    }

    /// The chain that starts at `first` given back, and the tables written.
    fn given_back(&mut self, first: u32) -> Result<(), Error> {
        for number in self.chain(first)? {
            self.set(number, 0);
        }
        self.flushed()
    }

    /// A new directory `name` in `parent`, a cluster of its own holding `.`
    /// and `..`: its cluster.
    fn made_directory(&mut self, parent: u32, name: &str) -> Result<u32, Error> {
        // As many as asked, or an error: one.
        let cluster = self.allocated(1)?[0];
        let mut contents = vec![0u8; usize::try_from(self.cluster).unwrap_or(usize::MAX)];
        let mut dot = [b' '; 11];
        dot[0] = b'.';
        contents[..32].copy_from_slice(&entry(&dot, true, cluster, 0));
        dot[1] = b'.';
        let up = if parent == self.root { 0 } else { parent };
        contents[32..64].copy_from_slice(&entry(&dot, true, up, 0));
        self.write(self.cluster_at(cluster), &contents)?;
        self.flushed()?;
        let new = self.spelled(parent, name, (true, cluster, 0))?;
        self.added(parent, &new)?;
        Ok(cluster)
    }

    /// The entries that carry `name` in the directory at `directory`, for a
    /// file or a directory at `cluster` of `size` bytes: its own, and the
    /// pieces of a long name before it, under an alias no other entry of the
    /// directory has.
    fn spelled(
        &self,
        directory: u32,
        name: &str,
        (is_directory, cluster, size): (bool, u32, u32),
    ) -> Result<Vec<[u8; 32]>, Error> {
        if let Some(short) = short(name) {
            return Ok(vec![entry(&short, is_directory, cluster, size)]);
        }
        let contents = self.contents(&self.directory_chain(directory)?)?;
        let taken: Vec<[u8; 11]> = contents
            .as_chunks::<32>()
            .0
            .iter()
            .take_while(|entry| entry[0] != 0)
            .filter(|entry| entry[0] != DELETED && entry[11] != long_names::PIECE)
            .map(|entry| {
                let mut short = [0u8; 11];
                short.copy_from_slice(&entry[..11]);
                short.make_ascii_uppercase();
                short
            })
            .collect();
        let alias = long_names::alias(name, |candidate| taken.contains(candidate));
        let mut out = long_names::pieces(name, &alias);
        out.push(entry(&alias, is_directory, cluster, size));
        Ok(out)
    }

    /// `new`, one name's entries, in the first run of as many free entries of
    /// the directory at `directory`; where it has none, in a cluster it grows
    /// by.
    fn added(&mut self, directory: u32, new: &[[u8; 32]]) -> Result<(), Error> {
        let chain = self.directory_chain(directory)?;
        let Some(&last) = chain.last() else {
            return Err(Error::Damaged {
                why: "a directory's entry names no cluster",
            });
        };
        let contents = self.contents(&chain)?;
        let entries = contents.as_chunks::<32>().0;
        let free = |entry: &[u8; 32]| entry[0] == 0 || entry[0] == DELETED;
        // Past an entry that began with nought every entry is free, whatever
        // it holds.
        let end = entries
            .iter()
            .position(|entry| entry[0] == 0)
            .unwrap_or(entries.len());
        let fits = |index: usize| {
            index + new.len() <= entries.len()
                && (index..index + new.len()).all(|at| at >= end || free(&entries[at]))
        };
        if let Some(index) = (0..entries.len()).find(|index| fits(*index)) {
            // An entry that began with nought said the rest are free: the one
            // after the run says so now.
            let after = index + new.len();
            if after > end && after < entries.len() {
                self.write(self.entry_at(&chain, after), &[0])?;
            }
            for (offset, one) in new.iter().enumerate() {
                self.write(self.entry_at(&chain, index + offset), one)?;
            }
            return Ok(());
        }
        let grown = self.allocated(1)?[0];
        let mut contents = vec![0u8; usize::try_from(self.cluster).unwrap_or(usize::MAX)];
        contents[..32 * new.len()].copy_from_slice(new.as_flattened());
        self.write(self.cluster_at(grown), &contents)?;
        self.set(last, grown);
        self.flushed()
    }

    /// `count` free clusters, chained to each other in order and ended.
    fn allocated(&mut self, count: usize) -> Result<Vec<u32>, Error> {
        let free: Vec<u32> = (2..self.clusters + 2)
            .filter(|number| self.table[*number as usize] & CLUSTER_BITS == 0)
            .take(count)
            .collect();
        if free.len() < count {
            return Err(Error::Full {
                needs: count,
                free: free.len(),
                cluster: self.cluster,
            });
        }
        for pair in free.windows(2) {
            self.set(pair[0], pair[1]);
        }
        if let Some(last) = free.last() {
            self.set(*last, END_OF_CHAIN);
        }
        Ok(free)
    }

    /// Point the table's entry for `number` at `next`, its reserved bits
    /// kept, and count the clusters in use.
    fn set(&mut self, number: u32, next: u32) {
        let entry = &mut self.table[number as usize];
        let was = *entry & CLUSTER_BITS != 0;
        *entry = (*entry & !CLUSTER_BITS) | next;
        match (was, next != 0) {
            (false, true) => self.in_use += 1,
            (true, false) => self.in_use -= 1,
            _ => {}
        }
        self.most_in_use = self.most_in_use.max(self.in_use);
    }

    /// Every copy of the table written -- the entries the disk holds, never
    /// the room of a trial -- and the information sector's free count and
    /// hint of the next free cluster set as the table says, so that
    /// `fsck.fat` finds them right.
    fn flushed(&mut self) -> Result<(), Error> {
        let bytes: Vec<u8> = self.table[..self.written_entries]
            .iter()
            .flat_map(|entry| entry.to_le_bytes())
            .collect();
        for copy in 0..self.tables {
            self.write(self.table_at + copy * self.table_bytes, &bytes)?;
        }
        if let Some(information) = self.information {
            let mut sector = [0u8; 512];
            self.medium
                .load(&mut sector, self.at + information)
                .map_err(Error::Io)?;
            if sector[..4] == *b"RRaA" && sector[484..488] == *b"rrAa" {
                let mut free = (2..self.own + 2)
                    .filter(|number| self.table[*number as usize] & CLUSTER_BITS == 0);
                let next = free.next();
                let count = u32::from(next.is_some()) + u32::try_from(free.count()).unwrap_or(0);
                let mut said = [0u8; 8];
                said[..4].copy_from_slice(&count.to_le_bytes());
                said[4..].copy_from_slice(&next.unwrap_or(u32::MAX).to_le_bytes());
                self.write(information + 488, &said)?;
            }
        }
        Ok(())
    }

    /// The clusters of the chain that starts at `first`, in order.
    fn chain(&self, first: u32) -> Result<Vec<u32>, Error> {
        self.walked(first, usize::MAX)
    }

    /// The chain from `first`, as [`Self::chain`], its walk stopped after
    /// `most` clusters.
    fn walked(&self, first: u32, most: usize) -> Result<Vec<u32>, Error> {
        let mut out = Vec::new();
        let mut number = first;
        while (2..=LAST_CLUSTER).contains(&number) && out.len() < most {
            if number >= self.clusters + 2 {
                return Err(Error::Damaged {
                    why: "a chain runs past the volume",
                });
            }
            if out.len() > self.clusters as usize {
                return Err(Error::Damaged {
                    why: "a chain comes back on itself",
                });
            }
            out.push(number);
            number = self.table[number as usize] & CLUSTER_BITS;
        }
        Ok(out)
    }

    /// The chain of the directory whose first cluster is `first`: no longer
    /// than a directory may be ([`LONGEST_DIRECTORY`]).
    fn directory_chain(&self, first: u32) -> Result<Vec<u32>, Error> {
        let most = usize::try_from(LONGEST_DIRECTORY / self.cluster).unwrap_or(usize::MAX);
        let chain = self.walked(first, most + 1)?;
        if chain.len() > most {
            return Err(Error::Damaged {
                why: "a directory is longer than FAT lets one be",
            });
        }
        Ok(chain)
    }

    /// What `clusters` hold, one after the other.
    fn contents(&self, clusters: &[u32]) -> Result<Vec<u8>, Error> {
        let cluster = usize::try_from(self.cluster).unwrap_or(usize::MAX);
        let mut out = vec![0u8; clusters.len() * cluster];
        for (part, number) in out.chunks_mut(cluster).zip(clusters) {
            self.medium
                .load(part, self.at + self.cluster_at(*number))
                .map_err(Error::Io)?;
        }
        Ok(out)
    }

    /// The entry named `name` in the directory at `directory`, as FAT
    /// matches a name, in any case: by its eleven characters where `name` is
    /// an eight-and-three one, and by the long name the pieces before it
    /// carry; the volume's label and what was given back passed over.
    fn find(&self, directory: u32, name: &str) -> Result<Option<Found>, Error> {
        let chain = self.directory_chain(directory)?;
        let contents = self.contents(&chain)?;
        let wanted = short(name);
        let mut reading = long_names::Reading::default();
        Ok(contents
            .as_chunks::<32>()
            .0
            .iter()
            .enumerate()
            .take_while(|(_, entry)| entry[0] != 0)
            .find(|(_, entry)| {
                if entry[0] == DELETED {
                    reading = long_names::Reading::default();
                    return false;
                }
                if entry[11] == long_names::PIECE {
                    reading.piece(entry);
                    return false;
                }
                let mut own = [0u8; 11];
                own.copy_from_slice(&entry[..11]);
                let long = reading.of(&own);
                entry[11] & VOLUME_LABEL == 0
                    && (wanted.is_some_and(|wanted| own.eq_ignore_ascii_case(&wanted))
                        || long.is_some_and(|long| long.eq_ignore_ascii_case(name)))
            })
            .map(|(index, entry)| Found {
                at: self.entry_at(&chain, index),
                entry: *entry,
                directory: entry[11] & DIRECTORY != 0,
                cluster: (u32::from(u16::from_le_bytes([entry[20], entry[21]])) << 16)
                    | u32::from(u16::from_le_bytes([entry[26], entry[27]])),
                size: u32::from_le_bytes([entry[28], entry[29], entry[30], entry[31]]),
            }))
    }

    /// Where the `index`th entry of a directory in `chain` is, in bytes from
    /// the volume's start.
    fn entry_at(&self, chain: &[u32], index: usize) -> u64 {
        let per_cluster = usize::try_from(self.cluster / 32).unwrap_or(usize::MAX);
        let within = (index % per_cluster) as u64;
        self.cluster_at(chain[index / per_cluster]) + within * 32
    }

    /// Where cluster `number` is, in bytes from the volume's start.
    fn cluster_at(&self, number: u32) -> u64 {
        self.data_at + u64::from(number - 2) * self.cluster
    }

    /// `bytes` at `from`, in bytes from the volume's start.
    fn write(&self, from: u64, bytes: &[u8]) -> Result<(), Error> {
        self.medium.store(bytes, self.at + from).map_err(Error::Io)
    }
}

/// A file a directory lists: its name, the entry, and where the pieces of
/// its long name are, in bytes from the volume's start.
struct Listed {
    name: String,
    found: Found,
    pieces: Vec<u64>,
}

/// The name eleven characters of an entry say, as it is written: the stem,
/// and a dot and the extension where there is one.
fn short_name(own: &[u8; 11]) -> String {
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).trim_end().to_owned();
    let (stem, extension) = (text(&own[..8]), text(&own[8..]));
    if extension.is_empty() {
        stem
    } else {
        format!("{stem}.{extension}")
    }
}

/// An entry found in a directory.
struct Found {
    /// Where it is, in bytes from the volume's start.
    at: u64,
    entry: [u8; 32],
    directory: bool,
    cluster: u32,
    size: u32,
}

/// A path's directories and its file, each a name atomos writes: one that
/// fits eight-and-three in any case, or a long one.
fn split(path: &str) -> Result<(Vec<String>, String), Error> {
    let mut parts = Vec::new();
    for part in path.split('/').filter(|part| !part.is_empty()) {
        if short(part).is_none() && !long_names::usable(part) {
            return Err(Error::Name {
                name: part.to_owned(),
            });
        }
        parts.push(part.to_owned());
    }
    let name = parts.pop().ok_or_else(|| Error::Name {
        name: path.to_owned(),
    })?;
    Ok((parts, name))
}

/// A name as the eleven characters of an 8.3 one, in upper case, where it
/// fits one in any case: `atomos` is `ATOMOS`, which FAT matches it by.
fn short(name: &str) -> Option<[u8; 11]> {
    long_names::short(&name.to_ascii_uppercase())
}

/// The date every entry atomos writes carries, as FAT encodes one: FAT's
/// own epoch, 1980-01-01 -- the year counted from 1980 in the top seven
/// bits, the month and the day below -- at 00:00:00, its time zero. What
/// `mkfs.fat --invariant` writes: the same on every volume, so that two
/// builds of one disk are the same bytes, and a date the firmware's FAT
/// driver takes, where it refuses to rename an entry whose date is none --
/// month and day zero -- as systemd-boot renames a version's system entry
/// to count its tries (EDK2's `FatSetInfo`).
pub const DATE: u16 = 1 << 5 | 1;

/// A directory entry, as both of atomos's FAT writers write one -- this
/// one and the image's (`atomos_image::fat`): its eleven characters as
/// they are, no attribute but a directory's, and created, written and
/// last read on [`DATE`] at time zero.
#[must_use]
pub fn entry(name: &[u8; 11], directory: bool, cluster: u32, size: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..11].copy_from_slice(name);
    out[11] = if directory { DIRECTORY } else { 0 };
    // Created (16), last read (18) and written (24); every time, and the
    // creation's hundredths, zero.
    for at in [16, 18, 24] {
        out[at..at + 2].copy_from_slice(&DATE.to_le_bytes());
    }
    set_cluster(&mut out, cluster);
    out[28..32].copy_from_slice(&size.to_le_bytes());
    out
}

/// An entry's first cluster, split as FAT splits it: the high half first.
fn set_cluster(entry: &mut [u8; 32], cluster: u32) {
    let [low_0, low_1, high_0, high_1] = cluster.to_le_bytes();
    entry[20..22].copy_from_slice(&[high_0, high_1]);
    entry[26..28].copy_from_slice(&[low_0, low_1]);
}
