// SPDX-License-Identifier: Apache-2.0

//! A FAT volume read: its directories, its files and what it records of how
//! it was let go -- FAT12, FAT16 or FAT32, through a [`Source`], which
//! cannot write.
//!
//! What finds the UKI on a disk a build or the installer wrote
//! (`atomos_image::read`) reads its ESP through this; so does whatever reads
//! a volume it did not write. The volume may be anyone's, so nothing it
//! says is taken on trust: the boot sector's numbers are worked out once
//! ([`Geometry`]); a chain is walked by the one walk ([`boot::walk`]), within
//! the clusters its length takes, and one that loops or leaves the volume
//! ends as an error; a directory is no longer than FAT lets one be, and a
//! tree that reaches a directory twice, or names more bytes than the volume
//! holds, is read no further. What is wrong with a volume, in full, is the
//! check's ([`crate::check`]).

use crate::boot::{self, Broken, Directory, Geometry, State, Unusable};
use crate::entry::{self, Listed};
use crate::medium::Source;

/// The most a directory holds: 65 536 entries of 32 bytes, which FAT says and
/// which bounds the chain of one that loops.
pub const DIRECTORY_LARGEST: u64 = 65_536 * 32;

/// Why a volume, or a part of it, could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The source could not be read: what it said in the message, which a
    /// reader of a disk image says in its own.
    #[error("the FAT volume could not be read: {0}")]
    Unread(std::io::Error),
    /// A boot sector that describes no volume: its reason said in the
    /// message, a reason of this crate's that a caller matches as a value.
    #[error("no FAT volume: {0}")]
    Unusable(Unusable),
    /// A chain longer than its size allows.
    #[error("a FAT chain that goes on past the {most} clusters its size allows")]
    ChainOverlong {
        /// The most clusters it may have.
        most: u64,
    },
    /// A chain through a cluster past the volume.
    #[error("a FAT chain through cluster {cluster}, past the volume")]
    ChainOutside {
        /// The cluster.
        cluster: u32,
    },
    /// A chain that loops.
    #[error("a FAT chain that comes back to cluster {cluster}")]
    ChainLoop {
        /// The cluster it comes back to.
        cluster: u32,
    },
    /// A directory reached twice, from two entries or from below itself.
    #[error("a FAT directory at cluster {cluster} reached twice")]
    DirectoryTwice {
        /// Its first cluster.
        cluster: u32,
    },
    /// Files whose lengths together are more than the volume holds: one
    /// cluster's bytes named by two of them.
    #[error("files of {length} bytes on a FAT volume that holds {held}")]
    FilesOverlong {
        /// Their lengths, together.
        length: u64,
        /// What the volume's clusters hold.
        held: u64,
    },
    /// A file longer than its clusters.
    #[error("a file of {length} bytes in {held} bytes of clusters")]
    FileOverlong {
        /// The length it says.
        length: u64,
        /// What its clusters hold.
        held: u64,
    },
    /// A file whose entry says it is larger than the most a reader takes.
    #[error("a file of {size} bytes by its directory entry, more than the {most} read of it")]
    Larger {
        /// The size its directory entry says.
        size: u32,
        /// The most the reader takes.
        most: u32,
    },
}

impl From<Unusable> for Error {
    fn from(unusable: Unusable) -> Self {
        Self::Unusable(unusable)
    }
}

impl From<Broken> for Error {
    fn from(broken: Broken) -> Self {
        match broken {
            Broken::Outside(cluster) => Self::ChainOutside { cluster },
            Broken::Looped(cluster) => Self::ChainLoop { cluster },
            Broken::Unread(error) => Self::Unread(error),
        }
    }
}

/// A FAT volume opened to be read.
pub struct Reader<'s> {
    source: &'s dyn Source,
    /// Where the volume starts in the source, in bytes.
    at: u64,
    /// How many bytes of the source are the volume's.
    bytes: u64,
    geometry: Geometry,
    state: State,
}

impl std::fmt::Debug for Reader<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Reader")
            .field("at", &self.at)
            .field("geometry", &self.geometry)
            .finish_non_exhaustive()
    }
}

impl<'s> Reader<'s> {
    /// The volume of `bytes` at `at` in `source`: its partition, or its file.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] for a boot sector that describes no volume, and
    /// [`Error::Unread`].
    pub fn open(source: &'s dyn Source, at: u64, bytes: u64) -> Result<Self, Error> {
        let mut boot = [0u8; 512];
        load(source, (at, bytes), 0, &mut boot).map_err(Error::Unread)?;
        let geometry = Geometry::of(&boot, bytes)?;
        let mut second = [0u8; 4];
        let (from, length) = geometry.kind.entry_at(1);
        load(
            source,
            (at, bytes),
            geometry.table_in_use() + from,
            &mut second[..length],
        )
        .map_err(Error::Unread)?;
        let second = geometry.kind.entry(1, &second);
        Ok(Self {
            source,
            at,
            bytes,
            state: State::of(geometry.kind, &boot, second),
            geometry,
        })
    }

    /// Its numbers.
    #[must_use]
    pub fn geometry(&self) -> &Geometry {
        &self.geometry
    }

    /// What it records of how it was last let go.
    #[must_use]
    pub fn state(&self) -> State {
        self.state
    }

    /// Its root directory.
    #[must_use]
    pub fn root(&self) -> Directory {
        self.geometry.root
    }

    /// The directory an entry of one names: its chain, or the root where it
    /// names cluster nought, as `..` of a directory in the root does.
    #[must_use]
    pub fn below(&self, listed: &Listed) -> Directory {
        match listed.entry.first() {
            0 => self.geometry.root,
            first => Directory::Chain(first),
        }
    }

    /// The clusters of the chain from `first`, which end within the `most`
    /// its size allows: a chain that goes on past them -- a loop that comes
    /// back only later, or a file longer than its length -- is no chain FAT
    /// makes.
    ///
    /// # Errors
    ///
    /// [`Error::ChainOverlong`], [`Error::ChainOutside`],
    /// [`Error::ChainLoop`], and [`Error::Unread`].
    pub fn chain(&self, first: u32, most: u64) -> Result<Vec<u32>, Error> {
        let kind = self.geometry.kind;
        let walked = boot::walk(
            (kind, self.geometry.within),
            first,
            usize::try_from(most).unwrap_or(usize::MAX),
            |cluster| {
                let (from, length) = kind.entry_at(cluster);
                let mut bytes = [0u8; 4];
                load(
                    self.source,
                    (self.at, self.bytes),
                    self.geometry.table_in_use() + from,
                    &mut bytes[..length],
                )?;
                Ok(kind.entry(cluster, &bytes))
            },
        )?;
        if walked.further {
            return Err(Error::ChainOverlong { most });
        }
        Ok(walked.clusters)
    }

    /// The first `length` bytes of what is in `clusters`.
    ///
    /// # Errors
    ///
    /// [`Error::FileOverlong`] where they hold fewer, and [`Error::Unread`].
    pub fn contents(&self, clusters: &[u32], length: u64) -> Result<Vec<u8>, Error> {
        let cluster = u64::from(self.geometry.cluster);
        let held = clusters.len() as u64 * cluster;
        if length > held {
            return Err(Error::FileOverlong { length, held });
        }
        // At most the volume's own bytes, which its source holds.
        let mut out =
            vec![0u8; usize::try_from(length).map_err(|_| Error::FileOverlong { length, held })?];
        let each = usize::try_from(cluster).unwrap_or(usize::MAX);
        for (part, number) in out.chunks_mut(each).zip(clusters) {
            self.load(self.geometry.cluster_at(*number), part)?;
        }
        Ok(out)
    }

    /// `into` filled from what `clusters` hold -- a file's, in the order
    /// [`Self::chain`] walks them -- from its byte `at`: a part of a file,
    /// read without the rest of it.
    ///
    /// # Errors
    ///
    /// [`Error::FileOverlong`] where `clusters` end before the part does,
    /// and [`Error::Unread`].
    pub fn part(&self, clusters: &[u32], at: u64, into: &mut [u8]) -> Result<(), Error> {
        let cluster = u64::from(self.geometry.cluster);
        let mut done = 0;
        while done < into.len() {
            let offset = at + done as u64;
            let within = offset % cluster;
            let number = usize::try_from(offset / cluster)
                .ok()
                .and_then(|index| clusters.get(index))
                .ok_or(Error::FileOverlong {
                    length: offset + 1,
                    held: clusters.len() as u64 * cluster,
                })?;
            let take = usize::try_from(cluster - within)
                .unwrap_or(usize::MAX)
                .min(into.len() - done);
            self.load(
                self.geometry.cluster_at(*number) + within,
                &mut into[done..done + take],
            )?;
            done += take;
        }
        Ok(())
    }

    /// The raw entries of `directory`, every one of its region or chain.
    ///
    /// # Errors
    ///
    /// As [`Self::chain`], for a directory longer than FAT lets one be too.
    pub fn entries(&self, directory: Directory) -> Result<Vec<[u8; 32]>, Error> {
        let bytes = match directory {
            Directory::Region { at, entries } => {
                let mut bytes = vec![0u8; entries as usize * 32];
                self.load(at, &mut bytes)?;
                bytes
            }
            Directory::Chain(first) => {
                let cluster = u64::from(self.geometry.cluster);
                let clusters = self.chain(first, DIRECTORY_LARGEST.div_ceil(cluster))?;
                self.contents(&clusters, clusters.len() as u64 * cluster)?
            }
        };
        Ok(bytes.as_chunks::<32>().0.to_vec())
    }

    /// Every entry of `directory` that holds something -- a file, a
    /// directory, `.`, `..`, the volume's label -- by the one walk of a
    /// directory ([`entry::walked`]).
    ///
    /// # Errors
    ///
    /// As [`Self::entries`].
    pub fn listed(&self, directory: Directory) -> Result<Vec<Listed>, Error> {
        Ok(entry::held(&self.entries(directory)?).collect())
    }

    /// The entry named `name` in `directory`, as FAT matches a name, of a
    /// directory or a file as `is_directory` asks; nothing where there is
    /// none. The volume's label is no file.
    ///
    /// # Errors
    ///
    /// As [`Self::entries`].
    pub fn find(
        &self,
        directory: Directory,
        name: &str,
        is_directory: bool,
    ) -> Result<Option<Listed>, Error> {
        Ok(self.listed(directory)?.into_iter().find(|listed| {
            !listed.entry.label() && listed.entry.directory() == is_directory && listed.named(name)
        }))
    }

    /// The directory at `path`, each of its components found as
    /// [`Self::find`] finds one: nothing where any is not there.
    ///
    /// # Errors
    ///
    /// As [`Self::entries`].
    pub fn directory(&self, path: &str) -> Result<Option<Directory>, Error> {
        let mut directory = self.geometry.root;
        for part in path.split('/').filter(|part| !part.is_empty()) {
            match self.find(directory, part, true)? {
                Some(found) => directory = self.below(&found),
                None => return Ok(None),
            }
        }
        Ok(Some(directory))
    }

    /// The file at `path`, at most `most` bytes of it, its directories and
    /// its name found as [`Self::find`] finds one: nothing where any of
    /// them is not there. The size its entry says is compared with `most`
    /// before its chain is walked or anything allocated.
    ///
    /// # Errors
    ///
    /// [`Error::Larger`] where its entry says more than `most`, and as
    /// [`Self::read`].
    pub fn file(&self, path: &str, most: u32) -> Result<Option<Vec<u8>>, Error> {
        let (directories, name) = path.rsplit_once('/').unwrap_or(("", path));
        let Some(directory) = self.directory(directories)? else {
            return Ok(None);
        };
        let Some(found) = self.find(directory, name, false)? else {
            return Ok(None);
        };
        let size = found.entry.size();
        if size > most {
            return Err(Error::Larger { size, most });
        }
        self.read(&found).map(Some)
    }

    /// What the file `listed` holds, its whole length.
    ///
    /// # Errors
    ///
    /// As [`Self::chain`], and [`Error::FileOverlong`].
    pub fn read(&self, listed: &Listed) -> Result<Vec<u8>, Error> {
        let length = u64::from(listed.entry.size());
        let clusters = self.chain(
            listed.entry.first(),
            length.div_ceil(u64::from(self.geometry.cluster)),
        )?;
        self.contents(&clusters, length)
    }

    /// Every file on the volume, by its path from the root, in the order
    /// the directories list them: each directory's entries but `.`, `..`
    /// and the label, under the long name where it has one. A directory
    /// reached twice is no tree FAT makes, and files longer together than
    /// the volume holds are clusters named twice: neither is read on, as
    /// either would have this read the same bytes without end.
    ///
    /// # Errors
    ///
    /// [`Error::DirectoryTwice`], [`Error::FilesOverlong`], and as
    /// [`Self::read`].
    pub fn files(&self) -> Result<Vec<(String, Vec<u8>)>, Error> {
        let held = u64::from(self.geometry.within) * u64::from(self.geometry.cluster);
        let (mut files, mut length) = (Vec::new(), 0u64);
        let mut seen = std::collections::HashSet::new();
        let mut directories = vec![(String::new(), self.geometry.root)];
        while let Some((path, directory)) = directories.pop() {
            if !seen.insert(directory) {
                let cluster = match directory {
                    Directory::Chain(cluster) => cluster,
                    Directory::Region { .. } => 0,
                };
                return Err(Error::DirectoryTwice { cluster });
            }
            for listed in self.listed(directory)? {
                if listed.entry.dot() || listed.entry.label() {
                    continue;
                }
                let named = match path.as_str() {
                    "" => listed.name(),
                    path => format!("{path}/{}", listed.name()),
                };
                if listed.entry.directory() {
                    directories.push((named, self.below(&listed)));
                    continue;
                }
                length = length.saturating_add(u64::from(listed.entry.size()));
                if length > held {
                    return Err(Error::FilesOverlong { length, held });
                }
                files.push((named, self.read(&listed)?));
            }
        }
        Ok(files)
    }

    /// `into` filled from the volume's bytes at `from`.
    fn load(&self, from: u64, into: &mut [u8]) -> Result<(), Error> {
        load(self.source, (self.at, self.bytes), from, into).map_err(Error::Unread)
    }
}

/// `into` filled from the bytes at `from` of the volume of `bytes` at `at`
/// in `source`: a read past the volume's end is the error a file gives.
fn load(
    source: &dyn Source,
    (at, bytes): (u64, u64),
    from: u64,
    into: &mut [u8],
) -> Result<(), std::io::Error> {
    let within = from
        .checked_add(into.len() as u64)
        .is_some_and(|end| end <= bytes);
    if !within {
        return Err(std::io::ErrorKind::UnexpectedEof.into());
    }
    source.load(into, at + from)
}
