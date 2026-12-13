// SPDX-License-Identifier: Apache-2.0

//! An EFI System Partition another system made, written in place (decision
//! 0061): atomos's own files put on it, and every other file, directory and
//! cluster left as it was.
//!
//! A disk that holds another system keeps its ESP, and atomos shares it,
//! writing only under `EFI/atomos/` and the fallback path where atomos owns
//! it. So this is the one place a FAT volume is changed rather than written
//! whole ([`crate::fat`]): FAT32 alone -- what an ESP of a gibibyte or more
//! is, whoever made it. A name that fits eight-and-three is written as one,
//! in upper case; any other -- a version's UKI under `EFI/Linux/` -- as a long
//! name beside an alias the directory has no other of (`long_names`).
//! Both are matched as FAT matches them, in any case, a long name by the
//! pieces before its entry where they are whole and its.
//!
//! The order is what keeps a cut power harmless: a file's new clusters are
//! written and chained first, its entry is pointed at them next, and only
//! then are its old clusters given back. The free count the information
//! sector keeps is set to unknown, which every reader takes as a request to
//! count again, rather than kept by arithmetic here.
//!
//! [decision 0061]: ../../../docs/decisions/0061-the-system-on-partitions-of-its-own.md

use std::fs::File;
use std::os::unix::fs::FileExt as _;

use crate::long_names;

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
    /// A file of four gibibytes or more, which FAT cannot hold.
    #[error("a file of four gibibytes or more, which FAT cannot hold")]
    TooLarge,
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
#[derive(Debug)]
pub struct Shared<'f> {
    file: &'f File,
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
    root: u32,
    /// The information sector, where it is, in bytes from the volume's start.
    information: Option<u64>,
    table: Vec<u32>,
}

impl<'f> Shared<'f> {
    /// The FAT32 volume of `bytes` at `at` on `file`.
    ///
    /// # Errors
    ///
    /// [`Error::NotFat32`] where it is not, [`Error::Damaged`] where its
    /// numbers disagree, and [`Error::Io`].
    pub fn open(file: &'f File, at: u64, bytes: u64) -> Result<Self, Error> {
        let mut boot = [0u8; 512];
        file.read_exact_at(&mut boot, at).map_err(Error::Io)?;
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
        let clusters = bytes.saturating_sub(data_at) / cluster;
        let entries = table_bytes / 4;
        if clusters == 0 || entries < clusters + 2 {
            return Err(Error::Damaged {
                why: "its table does not cover its clusters",
            });
        }
        let mut raw = vec![0u8; usize::try_from(table_bytes).unwrap_or(usize::MAX)];
        file.read_exact_at(&mut raw, at + table_at)
            .map_err(Error::Io)?;
        let table = raw
            .as_chunks::<4>()
            .0
            .iter()
            .map(|entry| u32::from_le_bytes(*entry))
            .collect();
        let information = Some(le16(48) * sector).filter(|from| (1..table_at).contains(from));
        Ok(Self {
            file,
            at,
            table_at,
            tables,
            data_at,
            cluster,
            clusters: u32::try_from(clusters).unwrap_or(LAST_CLUSTER),
            root: le32(44),
            information,
            table,
        })
    }

    /// What the file at `path` holds; nothing where there is none.
    ///
    /// # Errors
    ///
    /// [`Error`]: a name atomos does not write, a damaged chain, or the disk.
    pub fn file(&self, path: &str) -> Result<Option<Vec<u8>>, Error> {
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
        let clusters = self.chain(found.cluster)?;
        let mut out = self.contents(&clusters)?;
        if (out.len() as u64) < u64::from(found.size) {
            return Err(Error::Damaged {
                why: "a file is longer than its chain",
            });
        }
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
            let old = self.chain(found.cluster)?;
            for number in old {
                self.set(number, 0);
            }
            self.flushed()?;
        } else {
            let new = self.spelled(directory, &name, (false, first, length))?;
            self.added(directory, &new)?;
        }
        Ok(())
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
        let contents = self.contents(&self.chain(directory)?)?;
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
        let chain = self.chain(directory)?;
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

    /// Point the table's entry for `number` at `next`, its reserved bits kept.
    fn set(&mut self, number: u32, next: u32) {
        let entry = &mut self.table[number as usize];
        *entry = (*entry & !CLUSTER_BITS) | next;
    }

    /// Every copy of the table written, and the free count said unknown.
    fn flushed(&mut self) -> Result<(), Error> {
        let bytes: Vec<u8> = self
            .table
            .iter()
            .flat_map(|entry| entry.to_le_bytes())
            .collect();
        for copy in 0..self.tables {
            self.write(self.table_at + copy * bytes.len() as u64, &bytes)?;
        }
        if let Some(information) = self.information {
            let mut sector = [0u8; 512];
            self.file
                .read_exact_at(&mut sector, self.at + information)
                .map_err(Error::Io)?;
            if sector[..4] == *b"RRaA" && sector[484..488] == *b"rrAa" {
                self.write(information + 488, &[0xFF; 8])?;
            }
        }
        Ok(())
    }

    /// The clusters of the chain that starts at `first`, in order.
    fn chain(&self, first: u32) -> Result<Vec<u32>, Error> {
        let mut out = Vec::new();
        let mut number = first;
        while (2..=LAST_CLUSTER).contains(&number) {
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

    /// What `clusters` hold, one after the other.
    fn contents(&self, clusters: &[u32]) -> Result<Vec<u8>, Error> {
        let cluster = usize::try_from(self.cluster).unwrap_or(usize::MAX);
        let mut out = vec![0u8; clusters.len() * cluster];
        for (part, number) in out.chunks_mut(cluster).zip(clusters) {
            self.file
                .read_exact_at(part, self.at + self.cluster_at(*number))
                .map_err(Error::Io)?;
        }
        Ok(out)
    }

    /// The entry named `name` in the directory at `directory`, as FAT
    /// matches a name, in any case: by its eleven characters where `name` is
    /// an eight-and-three one, and by the long name the pieces before it
    /// carry; the volume's label and what was given back passed over.
    fn find(&self, directory: u32, name: &str) -> Result<Option<Found>, Error> {
        let chain = self.chain(directory)?;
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
        self.file
            .write_all_at(bytes, self.at + from)
            .map_err(Error::Io)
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

/// A directory entry: no timestamps and no attribute but a directory's, as
/// atomos's own FAT writer writes one ([`crate::fat`]).
fn entry(name: &[u8; 11], directory: bool, cluster: u32, size: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..11].copy_from_slice(name);
    out[11] = if directory { DIRECTORY } else { 0 };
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
