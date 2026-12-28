// SPDX-License-Identifier: Apache-2.0

//! The reader: a volume the writer wrote found by its paths, and each way
//! a volume is no tree FAT makes -- a chain past the volume, one that
//! comes back, one longer than its file, a directory reached twice, files
//! longer together than the volume -- refused, never walked without end
//! (fatgen103 as the specification).

use atomos_fat::boot::{Directory, FIRST_CLUSTER, Kind, Sector};
use atomos_fat::read::{Error, Reader};
use atomos_fat::write::{self, File, Format, Layout};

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
}

/// Verifies: REQ-BOOT-242. Technique: partition. Oracle: specification.
#[test]
fn a_file_and_a_directory_are_found_by_their_paths_in_any_case_and_none_else() {
    let bytes = volume();
    let reader = bytes.opened();
    assert!(format!("{reader:?}").starts_with("Reader {"));
    assert_eq!(reader.state(), atomos_fat::boot::State::CLEAN);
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
    assert!(matches!(
        bytes.opened().files(),
        Err(Error::DirectoryTwice { cluster: 0 })
    ));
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
        Err(Error::DirectoryTwice { cluster: twice }) if twice == cluster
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
