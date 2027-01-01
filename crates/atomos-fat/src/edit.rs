// SPDX-License-Identifier: Apache-2.0

//! A FAT32 volume another made, written in place: files put on it,
//! renamed and taken away, and every other file, directory and cluster left
//! as it was.
//!
//! A disk that holds another system keeps its ESP, and atomos shares it
//! (decision 0061), writing only under `EFI/ATOMOS/` and the fallback path
//! where atomos owns it. So this is where a FAT volume is changed rather
//! than written whole ([`crate::write`]): FAT32 alone -- what an ESP of a
//! gibibyte or more is, whoever made it. Names are spelled as the writer of
//! a whole volume spells them ([`names::spelled`]) and found as FAT finds
//! them, in any case ([`names::matches`]), by the one walk of a directory
//! ([`entry::walked`]).
//!
//! The order is what keeps a cut power harmless: a file's new clusters are
//! written and chained first, its entry is pointed at them next, and only
//! then are its old clusters given back. A file is put in place by
//! [`Editor::renamed`]: written whole under a name of its own first, and
//! then its entry taken away before the one it replaces is pointed at its
//! clusters -- a cut power between the two leaves clusters nobody's, which
//! a check gives back, and never two entries on one chain. The information
//! sector's free count and its hint of where the next free cluster is are
//! kept as the table says after every write.
//!
//! Every read and write goes through a [`Medium`]: the disk, or a trial of
//! it (`atomos_image::medium::Pretend`) over which [`Editor::with_room`]
//! counts how many clusters an installation takes at its most before a byte
//! of it is written.
//!
//! [decision 0061]: ../../../docs/decisions/0061-the-system-on-partitions-of-its-own.md

use crate::boot::{self, Broken, Geometry, Kind, Unusable};
use crate::entry::{self, Listed};
use crate::medium::Medium;
use crate::names::{self, LongName, Spelling};
use crate::read::DIRECTORY_LARGEST;

/// FAT32, the one kind this edits.
const KIND: Kind = Kind::Fat32;

/// How much of the table is read at once: a mebibyte, a multiple of every
/// sector size FAT32 has.
const TABLE_PIECE: usize = 1 << 20;

atomos_error::error! {
    /// Why the ESP could not be written.
    #[derive(Debug)]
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
        /// A name of more than one entry -- a long name beside its alias -- to
        /// be taken away or renamed, which one write does not do.
        #[error(
            "{name:?} is written in more than one entry, and only a name of one -- an \
             eight-and-three name in capitals -- is taken away or renamed in one write"
        )]
        Long {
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
}

/// An ESP on a disk, opened to have files put on it.
pub struct Editor<'f> {
    medium: &'f dyn Medium,
    /// Where the volume starts on the disk, in bytes.
    at: u64,
    /// Its numbers: where its tables and its clusters are, and which of
    /// the tables it keeps.
    geometry: Geometry,
    /// How many clusters the volume has.
    clusters: u32,
    /// How many clusters the volume itself has: those past it are room a
    /// trial counts on ([`Self::with_room`]).
    own: u32,
    /// How many entries of the table on the disk were read, and are
    /// written back.
    written_entries: usize,
    root: u32,
    table: Vec<u32>,
    /// How many clusters are in use, and the most that ever were.
    in_use: u32,
    most_in_use: u32,
}

impl std::fmt::Debug for Editor<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Editor")
            .field("at", &self.at)
            .field("cluster", &self.geometry.cluster)
            .field("clusters", &self.clusters)
            .field("in_use", &self.in_use)
            .finish_non_exhaustive()
    }
}

impl<'f> Editor<'f> {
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
        let geometry = Geometry::of(&boot, bytes).map_err(|unusable| match unusable {
            Unusable::Unsigned | Unusable::Kind(_) | Unusable::Root { .. } => Error::NotFat32,
            Unusable::TableShort { .. } => Error::Damaged {
                why: "its table does not cover its clusters",
            },
            _ => Error::Damaged {
                why: "its boot sector's numbers are none FAT32 has",
            },
        })?;
        // FAT32's root is a chain; FAT12's and FAT16's a region.
        let boot::Directory::Chain(first_of_root) = geometry.root else {
            return Err(Error::NotFat32);
        };
        // As many clusters as lie within the volume's bytes and its boot
        // sector says it has.
        let clusters = geometry.within;
        if clusters == 0 {
            return Err(Error::Damaged {
                why: "its table does not cover its clusters",
            });
        }
        let sector = u64::from(geometry.sector);
        let table_bytes = geometry.table_bytes();
        // As much of the table as its clusters need, whatever larger one
        // the boot sector says: what is read is the volume's size, never
        // the boot sector's word.
        let needed = KIND
            .table_bytes(u64::from(clusters) + 2)
            .next_multiple_of(sector)
            .min(table_bytes);
        // Read a piece at a time, so that no more than the table and one
        // piece are held at once: a large removable disk's table may fill
        // [`boot::LARGEST_TABLE`].
        let needed = usize::try_from(needed).unwrap_or(usize::MAX);
        let mut table = Vec::with_capacity(needed / 4);
        let mut piece = vec![0u8; needed.min(TABLE_PIECE)];
        for from in (0..needed).step_by(TABLE_PIECE) {
            let piece = &mut piece[..(needed - from).min(TABLE_PIECE)];
            medium
                .load(piece, at + geometry.table_in_use() + from as u64)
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
        let own = clusters;
        let real = (clusters + 2) as usize;
        let in_use = table[2..real]
            .iter()
            .filter(|entry| **entry & KIND.mask() != 0)
            .count();
        // The room a trial counts on, past the last cluster the volume has.
        let clusters = clusters.saturating_add(room).min(KIND.last_cluster() - 1);
        table.resize(table.len().max((clusters + 2) as usize), 0);
        table[real..(clusters + 2) as usize].fill(0);
        let in_use = u32::try_from(in_use).unwrap_or(u32::MAX);
        Ok(Self {
            medium,
            at,
            geometry,
            clusters,
            own,
            written_entries,
            root: first_of_root,
            table,
            in_use,
            most_in_use: in_use,
        })
    }

    /// How large a cluster is, in bytes.
    #[must_use]
    pub fn cluster(&self) -> u64 {
        u64::from(self.geometry.cluster)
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
            usize::try_from(u64::from(found.size).div_ceil(self.cluster())).unwrap_or(usize::MAX);
        // A chain that comes back on itself among them is refused by the
        // walk.
        let clusters = self.walked(found.cluster, needed)?.clusters;
        if clusters.len() < needed {
            return Err(Error::Damaged {
                why: "a file is longer than its chain",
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
        let cluster_bytes = usize::try_from(self.cluster()).unwrap_or(usize::MAX);
        let clusters = self.allocated(contents.len().div_ceil(cluster_bytes))?;
        for (piece, number) in contents.chunks(cluster_bytes).zip(&clusters) {
            let mut whole = piece.to_vec();
            whole.resize(cluster_bytes, 0);
            self.write(self.geometry.cluster_at(*number), &whole)?;
        }
        self.flushed()?;
        let first = clusters.first().copied().unwrap_or(0);
        if let Some(found) = existing {
            let mut entry = found.entry;
            entry::pointed(&mut entry, first);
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
    /// [`Error`]: `from` no name of one entry ([`Error::Long`]) or no file, a directory
    /// where a file has to be or is missing, a damaged chain, or the disk.
    pub fn renamed(&mut self, from: &str, to: &str, displaced: Option<&str>) -> Result<(), Error> {
        if !one_entry(&split(from)?.1) {
            return Err(Error::Long {
                name: from.to_owned(),
            });
        }
        let source = self.located(from)?.1.ok_or_else(|| Error::Missing {
            path: from.to_owned(),
        })?;
        let (directory, target) = self.located(to)?;
        let mut taken = source.entry;
        taken[0] = entry::GIVEN_BACK;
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
    /// [`Error`]: `path` no name of one entry ([`Error::Long`]), a directory where a file
    /// has to be or is missing, a damaged chain, or the disk.
    pub fn removed(&mut self, path: &str) -> Result<bool, Error> {
        if !one_entry(&split(path)?.1) {
            return Err(Error::Long {
                name: path.to_owned(),
            });
        }
        let Some(found) = self.located(path)?.1 else {
            return Ok(false);
        };
        let mut taken = found.entry;
        taken[0] = entry::GIVEN_BACK;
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

    /// The names of the directories within the directory at `directory`
    /// -- the long ones, where they have them; its own `.` and its
    /// parent's `..` passed over -- in the order it lists them: for a walk
    /// down a tree, which [`Self::names`], a directory's files alone, does
    /// not give.
    ///
    /// # Errors
    ///
    /// As [`Self::sharing`].
    pub fn directories(&self, directory: &str) -> Result<Vec<String>, Error> {
        let chain = self.directory_chain(self.directory(directory)?)?;
        let contents = self.contents(&chain)?;
        Ok(entry::held(contents.as_chunks::<32>().0)
            .filter(|listed| listed.entry.directory() && !listed.entry.label())
            .map(|listed| listed.name())
            .filter(|name| name != "." && name != "..")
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
        taken[0] = entry::GIVEN_BACK;
        self.write(listed.found.at, &taken)?;
        for at in listed.pieces.iter().rev() {
            self.write(*at, &[entry::GIVEN_BACK])?;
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
    fn listed(&self, directory: u32) -> Result<Vec<Named>, Error> {
        let chain = self.directory_chain(directory)?;
        let contents = self.contents(&chain)?;
        Ok(entry::held(contents.as_chunks::<32>().0)
            .filter(|listed| !listed.entry.label() && !listed.entry.directory())
            .map(|listed| Named {
                name: listed.name(),
                pieces: listed
                    .pieces
                    .iter()
                    .map(|index| self.entry_at(&chain, *index))
                    .collect(),
                found: self.found(&chain, &listed),
            })
            .collect())
    }

    /// What the walk of a directory in `chain` listed, where it is.
    fn found(&self, chain: &[u32], listed: &Listed) -> Found {
        Found {
            at: self.entry_at(chain, listed.index),
            entry: listed.entry.0,
            directory: listed.entry.directory(),
            cluster: listed.entry.first(),
            size: listed.entry.size(),
        }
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
        let mut contents = vec![0u8; usize::try_from(self.cluster()).unwrap_or(usize::MAX)];
        let mut dot = [b' '; 11];
        dot[0] = b'.';
        contents[..32].copy_from_slice(&entry::made(&dot, true, cluster, 0));
        dot[1] = b'.';
        let up = if parent == self.root { 0 } else { parent };
        contents[32..64].copy_from_slice(&entry::made(&dot, true, up, 0));
        self.write(self.geometry.cluster_at(cluster), &contents)?;
        self.flushed()?;
        let new = self.spelled(parent, name, (true, cluster, 0))?;
        self.added(parent, &new)?;
        Ok(cluster)
    }

    /// The entries that carry `name` in the directory at `directory`, for a
    /// file or a directory at `cluster` of `size` bytes, as
    /// [`names::spelled`] spells it: its own, and the pieces of a long name
    /// before it, under an alias no other entry of the directory has.
    fn spelled(
        &self,
        directory: u32,
        name: &str,
        (is_directory, cluster, size): (bool, u32, u32),
    ) -> Result<Vec<[u8; 32]>, Error> {
        if let Some(short) = names::short(name) {
            return Ok(vec![entry::made(&short, is_directory, cluster, size)]);
        }
        let long = LongName::new(name).ok_or_else(|| unnamed(name))?;
        let contents = self.contents(&self.directory_chain(directory)?)?;
        let taken: Vec<[u8; 11]> = entry::held(contents.as_chunks::<32>().0)
            .map(|listed| {
                let mut own = listed.entry.own();
                own.make_ascii_uppercase();
                own
            })
            .collect();
        // A directory of FAT's most entries leaves an alias free.
        let alias = long
            .alias(|candidate| taken.contains(candidate))
            .ok_or(Error::Damaged {
                why: "a directory is longer than FAT lets one be",
            })?;
        let mut out = long.pieces(&alias);
        out.push(entry::made(&alias, is_directory, cluster, size));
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
        let free = |entry: &[u8; 32]| entry[0] == entry::END || entry[0] == entry::GIVEN_BACK;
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
        // As many clusters as the run takes: a long name of twenty pieces
        // is more than a cluster of 512 bytes holds.
        let cluster = usize::try_from(self.cluster()).unwrap_or(usize::MAX);
        let run = new.as_flattened();
        let grown = self.allocated(run.len().div_ceil(cluster).max(1))?;
        let mut contents = vec![0u8; grown.len() * cluster];
        contents[..run.len()].copy_from_slice(run);
        for (number, part) in grown.iter().zip(contents.chunks(cluster)) {
            self.write(self.geometry.cluster_at(*number), part)?;
        }
        self.set(last, grown[0]);
        self.flushed()
    }

    /// `count` free clusters, chained to each other in order and ended.
    fn allocated(&mut self, count: usize) -> Result<Vec<u32>, Error> {
        let free: Vec<u32> = (2..self.clusters + 2)
            .filter(|number| self.table[*number as usize] & KIND.mask() == 0)
            .take(count)
            .collect();
        if free.len() < count {
            return Err(Error::Full {
                needs: count,
                free: free.len(),
                cluster: self.cluster(),
            });
        }
        for pair in free.windows(2) {
            self.set(pair[0], pair[1]);
        }
        if let Some(last) = free.last() {
            self.set(*last, KIND.end());
        }
        Ok(free)
    }

    /// Point the table's entry for `number` at `next`, its reserved bits
    /// kept, and count the clusters in use.
    fn set(&mut self, number: u32, next: u32) {
        let entry = &mut self.table[number as usize];
        let was = *entry & KIND.mask() != 0;
        *entry = (*entry & !KIND.mask()) | next;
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
        // Every copy, or the one in use alone where FAT32's mirroring is
        // off: the others are no table of the volume's then (fatgen103).
        for copy in self.geometry.kept_tables() {
            self.write(
                self.geometry.table_at + u64::from(copy) * self.geometry.table_bytes(),
                &bytes,
            )?;
        }
        if let Some(information) = self.geometry.information {
            let mut sector = [0u8; 512];
            self.medium
                .load(&mut sector, self.at + information)
                .map_err(Error::Io)?;
            if sector[..4] == *b"RRaA" && sector[484..488] == *b"rrAa" {
                let mut free = (2..self.own + 2)
                    .filter(|number| self.table[*number as usize] & KIND.mask() == 0);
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
        self.walked(first, usize::MAX).map(|walked| walked.clusters)
    }

    /// The chain from `first`, as [`Self::chain`], its walk stopped after
    /// `most` clusters: the one walk of a chain ([`boot::walk`]).
    fn walked(&self, first: u32, most: usize) -> Result<boot::Walked, Error> {
        boot::walk((KIND, self.clusters), first, most, |number| {
            Ok(self.table[number as usize])
        })
        .map_err(|broken| match broken {
            Broken::Outside(_) => Error::Damaged {
                why: "a chain runs past the volume",
            },
            Broken::Looped(_) => Error::Damaged {
                why: "a chain comes back on itself",
            },
            Broken::Unread(error) => Error::Io(error),
        })
    }

    /// The chain of the directory whose first cluster is `first`: no longer
    /// than a directory may be ([`DIRECTORY_LARGEST`]).
    fn directory_chain(&self, first: u32) -> Result<Vec<u32>, Error> {
        let most = usize::try_from(DIRECTORY_LARGEST / self.cluster()).unwrap_or(usize::MAX);
        let walked = self.walked(first, most)?;
        if walked.further {
            return Err(Error::Damaged {
                why: "a directory is longer than FAT lets one be",
            });
        }
        Ok(walked.clusters)
    }

    /// What `clusters` hold, one after the other.
    fn contents(&self, clusters: &[u32]) -> Result<Vec<u8>, Error> {
        let cluster = usize::try_from(self.cluster()).unwrap_or(usize::MAX);
        let mut out = vec![0u8; clusters.len() * cluster];
        for (part, number) in out.chunks_mut(cluster).zip(clusters) {
            self.medium
                .load(part, self.at + self.geometry.cluster_at(*number))
                .map_err(Error::Io)?;
        }
        Ok(out)
    }

    /// The entry named `name` in the directory at `directory`, as FAT
    /// matches a name ([`names::matches`]); the volume's label passed over.
    fn find(&self, directory: u32, name: &str) -> Result<Option<Found>, Error> {
        let chain = self.directory_chain(directory)?;
        let contents = self.contents(&chain)?;
        Ok(entry::held(contents.as_chunks::<32>().0)
            .find(|listed| !listed.entry.label() && listed.named(name))
            .map(|listed| self.found(&chain, &listed)))
    }

    /// Where the `index`th entry of a directory in `chain` is, in bytes from
    /// the volume's start.
    fn entry_at(&self, chain: &[u32], index: usize) -> u64 {
        let per_cluster = usize::try_from(self.cluster() / 32).unwrap_or(usize::MAX);
        let within = (index % per_cluster) as u64;
        self.geometry.cluster_at(chain[index / per_cluster]) + within * 32
    }

    /// `bytes` at `from`, in bytes from the volume's start.
    fn write(&self, from: u64, bytes: &[u8]) -> Result<(), Error> {
        self.medium.store(bytes, self.at + from).map_err(Error::Io)
    }
}

/// A file a directory lists: its name, the entry, and where the pieces of
/// its long name are, in bytes from the volume's start.
struct Named {
    name: String,
    found: Found,
    pieces: Vec<u64>,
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

/// A path's directories and its file, each a name atomos writes
/// ([`names::spelled`]).
fn split(path: &str) -> Result<(Vec<String>, String), Error> {
    let mut parts = Vec::new();
    for part in path.split('/').filter(|part| !part.is_empty()) {
        if names::spelled(part).is_none() {
            return Err(unnamed(part));
        }
        parts.push(part.to_owned());
    }
    let name = parts.pop().ok_or_else(|| unnamed(path))?;
    Ok((parts, name))
}

/// The refusal of `name`, no name atomos writes.
fn unnamed(name: &str) -> Error {
    Error::Name {
        name: name.to_owned(),
    }
}

/// Whether `name` is written in one entry, an eight-and-three name as it
/// is written: what is taken away in one write.
fn one_entry(name: &str) -> bool {
    matches!(names::spelled(name), Some(Spelling::Short(_)))
}
