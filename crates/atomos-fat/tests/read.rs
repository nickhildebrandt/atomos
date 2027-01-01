// SPDX-License-Identifier: Apache-2.0

//! The reader: a volume the writer wrote found by its paths, and each way
//! a volume is no tree FAT makes -- a chain past the volume, one that
//! comes back, one longer than its file, a directory reached twice, two
//! directories' chains run into one tail, a directory's chain back into
//! itself, files longer together than the volume -- refused, never walked
//! without end, and a tree read whole in no more reads of clusters than the
//! volume has (fatgen103 as the specification).

use std::cell::Cell;

use atomos_fat::boot::{Directory, FIRST_CLUSTER, Kind, Sector};
use atomos_fat::entry;
use atomos_fat::medium::Source;
use atomos_fat::read::{Error, Reader};
use atomos_fat::write::{self, File, Format, Layout, Room};

/// A FAT16 volume of a file in the root and one in a directory, at
/// clusters of 512 bytes.
fn volume() -> Bytes {
    let files = [
        File {
            path: "README.TXT",
            contents: &[7u8; 700],
        },
        File {
            path: "docs/Notes.txt",
            contents: b"notes",
        },
    ];
    let layout = Layout {
        hidden: 0,
        sectors: 4_400,
        sector: Sector::Bytes512,
    };
    let format = Format {
        kind: Some(Kind::Fat16),
        cluster: Some(512),
        label: *b"NO NAME    ",
        serial: 1,
        room: Room::Whole,
    };
    Bytes(
        write::write(&files, layout, &format)
            .expect("a volume")
            .laid()
            .expect("in memory"),
    )
}

/// A volume's bytes, which the reader reads as its source.
struct Bytes(Vec<u8>);

impl Bytes {
    fn opened(&self) -> Reader<'_> {
        Reader::open(&self.0, 0, self.0.len() as u64).expect("readable")
    }

    /// Where the entry named `name` is in the FAT16 root, in bytes.
    fn in_root(&self, name: &str) -> usize {
        let reader = self.opened();
        let Directory::Region { at, .. } = reader.root() else {
            panic!("a FAT16 root is a region");
        };
        let listed = reader
            .find(reader.root(), name, name == "docs")
            .expect("read")
            .expect("there");
        usize::try_from(at).expect("small") + listed.index * 32
    }

    /// The table's entry of `cluster` set to `value` in both copies.
    fn linked(&mut self, cluster: u32, value: u32) {
        let geometry = *self.opened().geometry();
        for copy in 0..u64::from(geometry.tables) {
            let at =
                usize::try_from(geometry.table_at + copy * geometry.table_bytes()).expect("small");
            Kind::Fat16.set(&mut self.0[at..], cluster, value);
        }
    }

    /// The first cluster of the directory at `path`, a chain.
    fn first_of(&self, path: &str) -> u32 {
        match self.opened().directory(path).expect("read").expect("there") {
            Directory::Chain(first) => first,
            Directory::Region { .. } => panic!("a directory below the root is a chain"),
        }
    }

    /// A directory `name` put in the FAT16 root after its last entry, its
    /// chain from `first`.
    fn rooted(&mut self, name: &[u8; 11], first: u32) {
        let reader = self.opened();
        let Directory::Region { at, .. } = reader.root() else {
            panic!("a FAT16 root is a region");
        };
        let next = reader
            .listed(reader.root())
            .expect("read")
            .iter()
            .map(|listed| listed.index + 1)
            .max()
            .unwrap_or(0);
        let at = usize::try_from(at).expect("small") + next * 32;
        self.0[at..at + 32].copy_from_slice(&entry::made(name, true, first, 0));
    }
}

/// A volume's bytes read as a source that counts every read of a cluster:
/// each read at or past where its clusters begin, which the reader makes
/// one cluster at most at a time.
struct ClusterReads<'b> {
    bytes: &'b [u8],
    clusters_at: u64,
    reads: Cell<u64>,
}

impl Source for ClusterReads<'_> {
    fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error> {
        if at >= self.clusters_at {
            self.reads.set(self.reads.get() + 1);
        }
        self.bytes.load(bytes, at)
    }
}

/// Verifies: REQ-BOOT-242. Technique: partition. Oracle: specification.
#[test]
fn a_file_and_a_directory_are_found_by_their_paths_in_any_case_and_none_else() {
    let bytes = volume();
    let reader = bytes.opened();
    assert!(format!("{reader:?}").starts_with("Reader {"));
    assert_eq!(
        reader.state(),
        atomos_fat::boot::State {
            held_for_writing: false,
            shut_down_uncleanly: false,
            disk_error: false,
        }
    );
    assert_eq!(
        reader.file("docs/notes.TXT", 100).expect("read"),
        Some(b"notes".to_vec())
    );
    // Nothing where a directory or the file is not there, nor a file by a
    // directory's name.
    assert_eq!(reader.file("nothing/README.TXT", 100).expect("read"), None);
    assert_eq!(reader.file("docs/other.txt", 100).expect("read"), None);
    assert_eq!(reader.file("docs", 100).expect("read"), None);
    assert_eq!(reader.directory("README.TXT").expect("read"), None);
    // A file larger than asked for is refused before it is read.
    assert!(matches!(
        reader.file("README.TXT", 699),
        Err(Error::Larger {
            size: 700,
            most: 699
        })
    ));
    // `..` of a directory in the root names cluster nought: the root.
    let docs = reader.directory("docs").expect("read").expect("there");
    let up = reader
        .listed(docs)
        .expect("read")
        .into_iter()
        .find(|listed| listed.entry.own() == *b"..         ")
        .expect("dot dot");
    assert_eq!(reader.below(&up), reader.root());
    let mut files = reader.files().expect("read");
    files.sort();
    assert_eq!(
        files,
        [
            ("README.TXT".to_owned(), vec![7u8; 700]),
            ("docs/Notes.txt".to_owned(), b"notes".to_vec()),
        ]
    );
}

/// Verifies: REQ-BOOT-242. Technique: boundary. Oracle: specification.
#[test]
fn a_part_of_a_file_is_read_across_its_clusters_and_none_past_them() {
    let contents: Vec<u8> = (0..700u32)
        .map(|at| u8::try_from(at % 251).expect("small"))
        .collect();
    let files = [File {
        path: "UKI.EFI",
        contents: &contents,
    }];
    let format = Format {
        kind: Some(Kind::Fat16),
        cluster: Some(512),
        label: *b"NO NAME    ",
        serial: 1,
        room: Room::Whole,
    };
    let layout = Layout {
        hidden: 0,
        sectors: 4_400,
        sector: Sector::Bytes512,
    };
    let bytes = Bytes(
        write::write(&files, layout, &format)
            .expect("a volume")
            .laid()
            .expect("in memory"),
    );
    let reader = bytes.opened();
    let listed = reader
        .find(reader.root(), "UKI.EFI", false)
        .expect("read")
        .expect("there");
    let clusters = reader.chain(listed.entry.first(), 2).expect("its chain");
    // Within the first cluster, and across into the second.
    for (at, length) in [(0, 16), (500, 20), (512, 188)] {
        let mut part = vec![0u8; length];
        reader.part(&clusters, at, &mut part).expect("read");
        let from = usize::try_from(at).expect("small");
        assert_eq!(part, contents[from..from + length], "{at}");
    }
    // Past the clusters it is in, never another's bytes.
    assert!(matches!(
        reader.part(&clusters, 1_020, &mut [0u8; 8]),
        Err(Error::FileOverlong {
            length: 1_025,
            held: 1_024
        })
    ));
}

/// Verifies: REQ-BOOT-242. Technique: partition, boundary. Oracle: specification.
#[test]
fn chains_past_the_volume_back_on_themselves_or_past_their_file_are_refused() {
    let mut bytes = volume();
    let readme = bytes.in_root("README.TXT");
    let first = u32::from(u16::from_le_bytes([
        bytes.0[readme + 26],
        bytes.0[readme + 27],
    ]));
    let clusters = bytes.opened().geometry().clusters;
    // The first pointing past the volume's last cluster.
    bytes.linked(first, clusters + FIRST_CLUSTER);
    assert!(matches!(
        bytes.opened().file("README.TXT", 1_000),
        Err(Error::ChainOutside { .. })
    ));
    // The first pointing back at itself.
    bytes.linked(first, first);
    assert!(matches!(
        bytes.opened().file("README.TXT", 1_000),
        Err(Error::ChainLoop { cluster }) if cluster == first
    ));
    // A chain longer than the clusters asked for.
    bytes.linked(first, first + 1);
    bytes.linked(first + 1, first + 2);
    bytes.linked(first + 2, Kind::Fat16.end());
    let reader = bytes.opened();
    assert!(matches!(
        reader.chain(first, 2),
        Err(Error::ChainOverlong { most: 2 })
    ));
    // Contents longer than their clusters hold.
    assert!(matches!(
        reader.contents(&[first], 513),
        Err(Error::FileOverlong {
            length: 513,
            held: 512
        })
    ));
}

/// Verifies: REQ-BOOT-242. Technique: partition. Oracle: specification.
#[test]
fn a_directory_reached_twice_and_files_longer_than_the_volume_are_refused() {
    // A directory entry naming cluster nought names the root: the root is
    // reached twice.
    let mut bytes = volume();
    let docs = bytes.in_root("docs");
    bytes.0[docs + 26..docs + 28].copy_from_slice(&[0, 0]);
    let said = bytes.opened().files().expect_err("the root twice");
    assert!(
        matches!(
            &said,
            Error::DirectoryShared { directory, earlier, cluster: 0, .. }
                if directory == "docs" && earlier.is_empty()
        ),
        "{}",
        atomos_error::said(&said)
    );
    assert_eq!(
        atomos_error::said(&said),
        "the FAT directory /docs (cluster 0) reaches cluster 0, which the root holds"
    );
    // A directory holding itself under a name of its own.
    let mut bytes = volume();
    let docs = bytes
        .opened()
        .directory("docs")
        .expect("read")
        .expect("there");
    let Directory::Chain(cluster) = docs else {
        panic!("a directory below the root is a chain");
    };
    let notes = bytes
        .opened()
        .listed(docs)
        .expect("read")
        .into_iter()
        .find(|listed| listed.named("Notes.txt"))
        .expect("there");
    let at = usize::try_from(bytes.opened().geometry().cluster_at(cluster)).expect("small")
        + notes.index * 32;
    bytes.0[at + 11] = atomos_fat::entry::DIRECTORY;
    bytes.0[at + 26..at + 28]
        .copy_from_slice(&u16::try_from(cluster).expect("small").to_le_bytes());
    assert!(matches!(
        bytes.opened().files(),
        Err(Error::DirectoryShared { directory, earlier, cluster: twice, .. })
            if twice == cluster && directory == "docs/Notes.txt" && earlier == "docs"
    ));
    // A file whose entry says more than the whole volume holds.
    let mut bytes = volume();
    let readme = bytes.in_root("README.TXT");
    bytes.0[readme + 28..readme + 32].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(
        bytes.opened().files(),
        Err(Error::FilesOverlong { .. })
    ));
}

/// Verifies: REQ-BOOT-242. Technique: partition. Oracle: specification.
#[test]
fn two_directories_whose_chains_run_into_one_tail_are_refused_naming_both() {
    // `docs` and a directory of its own, each a cluster, both linked on to
    // one cluster of no directory's: whichever is walked second reaches a
    // cluster the first holds.
    let mut bytes = volume();
    let docs = bytes.first_of("docs");
    let clusters = bytes.opened().geometry().within;
    let (other, tail) = (clusters, clusters + 1);
    bytes.rooted(b"OTHER      ", other);
    bytes.linked(docs, tail);
    bytes.linked(other, tail);
    bytes.linked(tail, Kind::Fat16.end());
    let said = bytes.opened().files().expect_err("one tail");
    let Error::DirectoryShared {
        directory,
        earlier,
        cluster,
        ..
    } = &said
    else {
        panic!("{}", atomos_error::said(&said));
    };
    assert_eq!(*cluster, tail);
    let mut both = [directory.as_str(), earlier.as_str()];
    both.sort_unstable();
    assert_eq!(both, ["OTHER", "docs"]);
    // The same two read alone, each by its path, as a lookup reads them.
    let reader = bytes.opened();
    for path in ["docs", "OTHER"] {
        let directory = reader.directory(path).expect("read").expect("there");
        reader.listed(directory).expect("its entries");
    }
}

/// Verifies: REQ-BOOT-242. Technique: boundary. Oracle: specification.
#[test]
fn a_directory_whose_chain_comes_back_into_itself_is_refused_as_its_own() {
    // `docs` grown by a cluster whose link names `docs`' first again.
    let mut bytes = volume();
    let docs = bytes.first_of("docs");
    let next = bytes.opened().geometry().within;
    bytes.linked(docs, next);
    bytes.linked(next, docs);
    let said = bytes.opened().files().expect_err("a loop");
    assert!(
        matches!(
            &said,
            Error::DirectoryShared { directory, earlier, cluster, .. }
                if directory == "docs" && earlier == "docs" && *cluster == docs
        ),
        "{}",
        atomos_error::said(&said)
    );
    assert_eq!(
        atomos_error::said(&said),
        format!(
            "the FAT directory /docs (cluster {docs}) reaches cluster {docs}, which /docs \
             (cluster {docs}) holds"
        )
    );
}

/// Verifies: REQ-BOOT-242. Technique: boundary. Oracle: invariant.
#[test]
fn a_tree_run_into_one_long_tail_reads_no_more_clusters_than_the_volume_has() {
    // Forty directories in the root, each its own first cluster, all
    // linked on to one tail of 200: read one after the other, as a walk
    // that refused only a directory's first cluster read twice did, they
    // are 40 * 201 reads of clusters, past every cluster the volume has.
    const DIRECTORIES: u32 = 40;
    const TAIL: u32 = 200;
    let mut bytes = volume();
    let geometry = *bytes.opened().geometry();
    let last = FIRST_CLUSTER + geometry.within - 1;
    let tail: Vec<u32> = (last + 1 - TAIL..=last).collect();
    for pair in tail.windows(2) {
        bytes.linked(pair[0], pair[1]);
    }
    bytes.linked(last, Kind::Fat16.end());
    for number in 0..DIRECTORIES {
        let first = tail[0] - 1 - number;
        let mut name = *b"D          ";
        name[1..3].copy_from_slice(format!("{number:02}").as_bytes());
        bytes.rooted(&name, first);
        bytes.linked(first, tail[0]);
    }
    assert!(DIRECTORIES * (TAIL + 1) > geometry.within);
    let counted = ClusterReads {
        bytes: &bytes.0,
        clusters_at: geometry.data_at,
        reads: Cell::new(0),
    };
    let reader = Reader::open(&counted, 0, bytes.0.len() as u64).expect("readable");
    let said = reader.files().expect_err("one tail");
    assert!(
        matches!(&said, Error::DirectoryShared { cluster, .. } if *cluster == tail[0]),
        "{}",
        atomos_error::said(&said)
    );
    // The first directory walked, read whole -- its own cluster and the
    // tail -- and `README.TXT`'s two before it: no other directory's
    // cluster is read.
    let reads = counted.reads.get();
    assert_eq!(reads, u64::from(TAIL + 1) + 2);
    assert!(reads <= u64::from(geometry.within));
}

/// Verifies: REQ-BOOT-242. Technique: boundary. Oracle: specification.
#[test]
fn a_tree_so_deep_that_its_files_paths_outgrow_the_volume_is_refused() {
    // `DEEP` in the root, `DEEP/DEEP` below it and on, 3,000 deep, a
    // cluster each, and at the bottom 200 files of no bytes in a chain of
    // 14 clusters: their paths, 15,000 bytes each, are longer together than
    // the volume holds, though each level costs its name alone.
    const DEPTH: u32 = 3_000;
    const FILES: usize = 200;
    let mut bytes = volume();
    let geometry = *bytes.opened().geometry();
    let first = FIRST_CLUSTER + geometry.within - DEPTH - 14;
    bytes.rooted(b"DEEP       ", first);
    let at = |cluster: u32| usize::try_from(geometry.cluster_at(cluster)).expect("small");
    // The `index`th entry of the directory at `cluster`: `name`, of a
    // directory or a file, its chain from `first`, of no bytes.
    let put = |bytes: &mut Bytes, cluster: u32, index: usize, name: &[u8; 11], directory, first| {
        let place = at(cluster) + index * 32;
        bytes.0[place..place + 32].copy_from_slice(&entry::made(name, directory, first, 0));
    };
    for depth in 0..DEPTH {
        let here = first + depth;
        let up = if depth == 0 { 0 } else { here - 1 };
        put(&mut bytes, here, 0, b".          ", true, here);
        put(&mut bytes, here, 1, b"..         ", true, up);
        put(&mut bytes, here, 2, b"DEEP       ", true, here + 1);
        bytes.linked(here, Kind::Fat16.end());
    }
    // The bottom: `.`, `..` and the files, sixteen entries a cluster.
    let bottom: Vec<u32> = (first + DEPTH..first + DEPTH + 14).collect();
    for (index, cluster) in bottom.iter().enumerate() {
        let next = bottom.get(index + 1).copied();
        bytes.linked(*cluster, next.unwrap_or(Kind::Fat16.end()));
    }
    let up = first + DEPTH - 1;
    put(&mut bytes, bottom[0], 0, b".          ", true, bottom[0]);
    put(&mut bytes, bottom[0], 1, b"..         ", true, up);
    for file in 2..FILES + 2 {
        let mut name = *b"F          ";
        name[1..4].copy_from_slice(format!("{file:03}").as_bytes());
        put(&mut bytes, bottom[file / 16], file % 16, &name, false, 0);
    }
    let said = bytes.opened().files().expect_err("paths past the volume");
    assert!(
        matches!(&said, Error::PathsOverlong { length, held }
            if *held == u64::from(geometry.within) * 512 && length > held),
        "{}",
        atomos_error::said(&said)
    );
}

/// Verifies: REQ-BOOT-242. Technique: boundary. Oracle: specification.
#[test]
fn a_volume_cut_short_is_unread_and_a_boot_sector_of_no_fat_is_unusable() {
    let bytes = volume();
    assert!(matches!(
        Reader::open(&bytes.0[..100].to_vec(), 0, 100),
        Err(Error::Unread(_))
    ));
    let mut unsigned = bytes.0.clone();
    unsigned[510] = 0;
    let said = Reader::open(&unsigned, 0, unsigned.len() as u64).expect_err("unsigned");
    assert!(matches!(
        said,
        Error::Unusable(atomos_fat::boot::Unusable::Unsigned)
    ));
    assert_eq!(
        atomos_error::said(&said),
        "no FAT volume: its boot sector has no signature"
    );
    // The volume said larger than the bytes it is read in: what lies past
    // them is unread, never read from beyond.
    let reader = Reader::open(&bytes.0, 0, 30_000).expect("its tables are within");
    assert!(matches!(reader.files(), Err(Error::Unread(_))));
}
