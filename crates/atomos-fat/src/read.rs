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
//! ends as an error; a directory is no longer than FAT lets one be. A tree
//! read whole is read no further where a directory's chain reaches a
//! cluster an earlier directory's holds, or its own again, or where its
//! files name more bytes than the volume holds: what it reads for its
//! directories is each of the volume's clusters once at most, and for its
//! files the volume's bytes at most, their paths no longer together,
//! however the volume is laid out or however deep its tree. What is wrong
//! with a volume, in full, is the check's ([`crate::check`]).

use crate::boot::{self, Broken, Directory, Geometry, Owners, State, Unusable};
use crate::check::{self, Named, Place};
use crate::entry::{self, Listed};
use crate::medium::Source;

/// The most a directory holds: 65 536 entries of 32 bytes, which FAT says and
/// which bounds the chain of one that loops.
pub const DIRECTORY_LARGEST: u64 = 65_536 * 32;

atomos_error::error! {
    /// Why a volume, or a part of it, could not be read.
    #[derive(Debug)]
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
        /// A directory whose chain reaches a cluster an earlier directory's
        /// holds -- two chains that run into one tail, a directory reached from
        /// two entries or from below itself -- or comes back to a cluster of its
        /// own: cluster nought where an entry names a FAT12 or FAT16 root, a
        /// region of its own, again. Each directory is said by its path and its
        /// first cluster, so that two of one name in one directory are told
        /// apart.
        #[error(
            "the FAT directory {} reaches cluster {cluster}, which {} holds",
            from_root(directory, *directory_at),
            from_root(earlier, *earlier_at)
        )]
        DirectoryShared {
            /// The directory, by its path from the root.
            directory: String,
            /// Its first cluster.
            directory_at: u32,
            /// The one that holds the cluster: the directory itself, where its
            /// chain loops.
            earlier: String,
            /// Its first cluster.
            earlier_at: u32,
            /// The cluster.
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
        /// Paths of files longer together than the volume holds: a tree so
        /// deep that the names of its files outgrow the volume they are on.
        #[error("paths of files {length} bytes long together, on a FAT volume that holds {held}")]
        PathsOverlong {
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
}

/// A directory's path from the root and its first cluster `at`, as an
/// error says them: the root by name, any other from a `/`, with its
/// cluster.
fn from_root(path: &str, at: u32) -> String {
    if path.is_empty() {
        "the root".to_owned()
    } else {
        format!("/{path} (cluster {at})")
    }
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
        self.given_chain(first, most, |_| true)
    }

    /// As [`Self::chain`], each cluster the walk reaches offered to `given`
    /// before its link is read: where `given` does not take it, the chain
    /// ends with it, its link unread -- as a walk ends at a link that names
    /// no cluster.
    fn given_chain(
        &self,
        first: u32,
        most: u64,
        mut given: impl FnMut(u32) -> bool,
    ) -> Result<Vec<u32>, Error> {
        let kind = self.geometry.kind;
        let walked = boot::walk(
            (kind, self.geometry.within),
            first,
            usize::try_from(most).unwrap_or(usize::MAX),
            |cluster| {
                if !given(cluster) {
                    return Ok(0);
                }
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
    /// and the label, under the long name where it has one.
    ///
    /// Bounded by the volume's own size, whatever its tables say, however
    /// deep its tree: a directory waits to be read as the one it is in and
    /// its name, and its path is made only for its files or a refusal, so
    /// that a tree ten thousand deep costs its names, never a path a level.
    /// Each cluster a directory's chain reaches is given to that directory
    /// in one record of owners ([`Owners`], the check's), before its link
    /// is read, and a chain that reaches one an earlier directory holds --
    /// or one of its own again -- is no tree FAT makes and is read no
    /// further: so the clusters read for directories are the volume's at
    /// most, each once, and their links read with them. Files whose
    /// lengths together pass the bytes the volume holds are clusters named
    /// twice, and are not read: so what is read of files is the volume's
    /// bytes at most, two files that share a tail among them, and they are
    /// no more than the entries of the directories read.
    ///
    /// Their paths, together, are no longer than the bytes the volume's
    /// clusters hold either, and a volume whose paths are longer is
    /// refused although it may be sound -- three hundred levels of
    /// eight-and-three names with some six thousand empty files at the
    /// bottom pass `fsck.fat` -- as the paths handed back would otherwise
    /// grow with the square of the tree's depth, past any bound the volume
    /// sets.
    ///
    /// # Errors
    ///
    /// [`Error::DirectoryShared`], [`Error::FilesOverlong`],
    /// [`Error::PathsOverlong`], and as [`Self::read`].
    pub fn files(&self) -> Result<Vec<(String, Vec<u8>)>, Error> {
        self.files_in(&mut Tree::of(&self.geometry))
    }

    /// As [`Self::files`], the directories read kept in `tree`.
    ///
    /// # Errors
    ///
    /// As [`Self::files`].
    fn files_in(&self, tree: &mut Tree) -> Result<Vec<(String, Vec<u8>)>, Error> {
        let held = u64::from(self.geometry.within) * u64::from(self.geometry.cluster);
        let (mut files, mut length, mut paths) = (Vec::new(), 0u64, 0u64);
        // Each directory waiting by the one it is in and its name: its path
        // is made only where it holds a file.
        let root = Named {
            parent: None,
            name: String::new(),
        };
        let mut directories = vec![(root, self.geometry.root)];
        while let Some((named, directory)) = directories.pop() {
            let place = tree.places.len();
            let entries = self.owned(directory, named, tree)?;
            let mut path = None;
            for listed in entry::held(&entries) {
                if listed.entry.dot() || listed.entry.label() {
                    continue;
                }
                if listed.entry.directory() {
                    let below = Named {
                        parent: Some(place),
                        name: listed.name(),
                    };
                    directories.push((below, self.below(&listed)));
                    continue;
                }
                length = length.saturating_add(u64::from(listed.entry.size()));
                if length > held {
                    return Err(Error::FilesOverlong { length, held });
                }
                let named = match path.get_or_insert_with(|| tree.path(place)).as_str() {
                    "" => listed.name(),
                    path => format!("{path}/{}", listed.name()),
                };
                paths = paths.saturating_add(named.len() as u64);
                if paths > held {
                    return Err(Error::PathsOverlong {
                        length: paths,
                        held,
                    });
                }
                files.push((named, self.read(&listed)?));
            }
        }
        Ok(files)
    }

    /// The raw entries of `directory`, the directory `named`, as
    /// [`Self::files`] reads it: each cluster of its chain given to it in
    /// `tree` as the walk reaches it, and none read where one is another's
    /// already or its own again. A FAT12 or FAT16 root, a region, is read
    /// once, first.
    ///
    /// # Errors
    ///
    /// [`Error::DirectoryShared`], and as [`Self::entries`].
    fn owned(
        &self,
        directory: Directory,
        named: Named,
        tree: &mut Tree,
    ) -> Result<Vec<[u8; 32]>, Error> {
        let mine = tree.places.len();
        tree.places.push(named);
        tree.firsts.push(match directory {
            Directory::Chain(first) => first,
            Directory::Region { .. } => 0,
        });
        let Directory::Chain(first) = directory else {
            // An entry that names cluster nought names the root again.
            if mine != 0 {
                return Err(tree.shared(mine, 0, 0));
            }
            return self.entries(directory);
        };
        let size = u64::from(self.geometry.cluster);
        let (owners, mut had) = (&mut tree.owners, None);
        let walked = self.given_chain(
            first,
            DIRECTORY_LARGEST.div_ceil(size),
            |number| match owners.give(number, mine) {
                Ok(()) => true,
                // Another directory's: never its own, as the walk's own
                // record of its clusters finds a loop before it asks.
                Err(earlier) => {
                    had = Some((earlier, number));
                    false
                }
            },
        );
        if let Some((earlier, number)) = had {
            return Err(tree.shared(mine, earlier, number));
        }
        let clusters = match walked {
            // The walk's own record of its clusters finds a loop before
            // the owners do: the same refusal.
            Err(Error::ChainLoop { cluster }) => return Err(tree.shared(mine, mine, cluster)),
            walked => walked?,
        };
        let bytes = self.contents(&clusters, clusters.len() as u64 * size)?;
        Ok(bytes.as_chunks::<32>().0.to_vec())
    }

    /// `into` filled from the volume's bytes at `from`.
    fn load(&self, from: u64, into: &mut [u8]) -> Result<(), Error> {
        load(self.source, (self.at, self.bytes), from, into).map_err(Error::Unread)
    }
}

/// The directories a walk of a tree has read, each as the check keeps a
/// place -- the one it is in and its name -- with its first cluster, and
/// whose each cluster is: an owner is an index into the places.
struct Tree {
    places: Vec<Named>,
    /// Each place's first cluster: nought for a root that is a region.
    firsts: Vec<u32>,
    owners: Owners,
}

impl Tree {
    /// No directory of the volume of `geometry` read yet.
    fn of(geometry: &Geometry) -> Self {
        Self {
            places: Vec::new(),
            firsts: Vec::new(),
            owners: Owners::of(geometry),
        }
    }

    /// The path of the directory `place` from the root.
    fn path(&self, place: Place) -> String {
        check::path(&self.places, place)
    }

    /// The refusal of the directory `mine`, whose chain reached `cluster`,
    /// which the directory `earlier` holds.
    fn shared(&self, mine: Place, earlier: Place, cluster: u32) -> Error {
        let first = |place: Place| self.firsts.get(place).copied().unwrap_or(0);
        Error::DirectoryShared {
            directory: self.path(mine),
            directory_at: first(mine),
            earlier: self.path(earlier),
            earlier_at: first(earlier),
            cluster,
        }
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

#[cfg(test)]
mod tests {
    use super::{Reader, Tree};
    use crate::boot::{Directory, FIRST_CLUSTER, Kind, Sector};
    use crate::{entry, write};

    /// A FAT16 volume of `README.TXT` and `DEEP`, `DEEP/DEEP` and on,
    /// `depth` directories, each in a cluster of its own.
    fn deep(depth: u32) -> Vec<u8> {
        let readme = [write::File {
            path: "README.TXT",
            contents: b"deep below",
        }];
        let layout = write::Layout {
            hidden: 0,
            sectors: 24_000,
            sector: Sector::Bytes512,
        };
        let format = write::Format {
            kind: Some(Kind::Fat16),
            cluster: Some(512),
            label: *b"DEEP       ",
            serial: 1,
            room: write::Room::Whole,
        };
        let mut bytes = write::write(&readme, layout, &format)
            .expect("a volume")
            .laid()
            .expect("in memory");
        let geometry = *Reader::open(&bytes, 0, bytes.len() as u64)
            .expect("readable")
            .geometry();
        let Directory::Region { at: root, .. } = geometry.root else {
            panic!("a FAT16 root is a region");
        };
        // The entry at `at` of a directory `name` whose chain is `first`.
        let put = |bytes: &mut Vec<u8>, at: u64, name: &[u8; 11], first: u32| {
            let at = usize::try_from(at).expect("small");
            bytes[at..at + 32].copy_from_slice(&entry::made(name, true, first, 0));
        };
        // The volume's label takes the root's first entry, README.TXT the
        // second and the first cluster.
        let first = FIRST_CLUSTER + 1;
        put(&mut bytes, root + 64, b"DEEP       ", first);
        for level in 0..depth {
            let here = first + level;
            let up = if level == 0 { 0 } else { here - 1 };
            let at = geometry.cluster_at(here);
            put(&mut bytes, at, b".          ", here);
            put(&mut bytes, at + 32, b"..         ", up);
            if level + 1 < depth {
                put(&mut bytes, at + 64, b"DEEP       ", here + 1);
            }
            for copy in 0..u64::from(geometry.tables) {
                let table = geometry.table_at + copy * geometry.table_bytes();
                let table = usize::try_from(table).expect("small");
                Kind::Fat16.set(&mut bytes[table..], here, Kind::Fat16.end());
            }
        }
        bytes
    }

    /// Verifies: REQ-BOOT-242. Technique: boundary. Oracle: invariant.
    #[test]
    fn a_tree_four_times_as_deep_keeps_four_times_the_text_while_it_is_read() {
        // What the walk keeps of each directory is its name: the text kept
        // grows with the depth, never with its square, as a path kept for
        // each level would.
        let kept = |depth: u32| {
            let bytes = deep(depth);
            let reader = Reader::open(&bytes, 0, bytes.len() as u64).expect("readable");
            let mut tree = Tree::of(reader.geometry());
            let files = reader.files_in(&mut tree).expect("every file");
            assert_eq!(files, [("README.TXT".to_owned(), b"deep below".to_vec())]);
            let levels = usize::try_from(depth).expect("small");
            assert_eq!(tree.places.len(), 1 + levels);
            let names = tree.places.iter().map(|place| place.name.len());
            names.sum::<usize>()
        };
        assert_eq!(kept(2_000), 4 * kept(500));
    }
}
