// SPDX-License-Identifier: Apache-2.0

//! The filesystem firmware reads.
//!
//! Every structural claim here is checked twice: once against what this writer
//! meant, and once — in the tests marked `#[ignore]`, which the `mechanism` stage
//! runs — against `mtools`, which is an implementation of FAT written by somebody
//! else, and `fsck.fat`: Debian's, pinned (decision 0077). A boot sector whose numbers disagree with each other is a filesystem
//! some firmware mounts and others do not, and that is not a fault worth finding
//! on a machine.

use std::io::Write as _;
use std::path::Path;

use atomos_fat::boot::Sector as Size;
use atomos_fat::write::{self as fat, Error, File, Format, Layout, Room};

/// Big enough to be FAT32 at all: the specification's floor is 65 525 clusters,
/// which at four kilobytes each is a little over 256 MiB.
const SECTORS: u32 = 768 * 1024 * 2;

/// Where the volumes here begin on their disk, in its sectors: a mebibyte
/// in, as every disk atomos lays out places its ESP.
const FIRST: u32 = 2048;

/// The bytes an ESP keeps before its first table, in sectors of either
/// size: four mebibytes, the machine record's copy A among them (decision
/// 0304 §3, [`Room::MachineRecord`]). Its partition's last four mebibytes
/// lie beyond the volume, which the smallest partitions below count beside
/// their reserved sectors.
const RESERVED_BYTES: usize = 4 << 20;

/// The most a test reads of a file on a volume it made itself: FAT's
/// largest, as the test knows every file there.
const WHOLE: u32 = u32::MAX;

/// An image on disk, for the tools that read one, removed when it goes out of
/// scope — including when an assertion fails, because a volume is 768 MiB and
/// a test that leaves one behind per failure fills a disk.
struct Written(tempfile::NamedTempFile);

impl std::ops::Deref for Written {
    type Target = Path;
    fn deref(&self) -> &Path {
        self.0.path()
    }
}

fn image_file(name: &str, image: &[u8]) -> Written {
    let mut file = tempfile::Builder::new()
        .prefix(&format!("atomos-fat-{name}-"))
        .tempfile_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a writable file");
    file.write_all(image).expect("written");
    Written(file)
}

/// The pinned mtools program `arguments[0]`, asked with the rest: what it
/// said, on either stream, where it succeeded.
fn mtools(arguments: &[&str]) -> String {
    let produced = atomos_testkit_oracles::oracle::pinned(arguments[0])
        .args(&arguments[1..])
        .env("MTOOLS_SKIP_CHECK", "1")
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "unshare could not be run for {}: {}",
                arguments[0],
                atomos_error::said(&error)
            )
        });
    let mut said = String::from_utf8_lossy(&produced.stdout).into_owned();
    said.push_str(&String::from_utf8_lossy(&produced.stderr));
    assert!(produced.status.success(), "{arguments:?}: {said}");
    said
}

/// The volume as one image, the way a disk holds it: every piece in its place
/// and zeros between them.
fn write(files: &[File<'_>], sectors: u32) -> Result<Vec<u8>, Error> {
    write_in(files, sectors, Size::Bytes512)
}

/// [`write`], in sectors of `sector`'s size.
fn write_in(files: &[File<'_>], sectors: u32, sector: Size) -> Result<Vec<u8>, Error> {
    let volume = fat::write(
        files,
        Layout {
            hidden: FIRST,
            sectors,
            sector,
        },
        &Format::ESP,
    )?;
    let mut image = vec![0u8; usize::try_from(volume.bytes).expect("in memory")];
    for piece in &volume.pieces {
        let at = usize::try_from(piece.at).expect("in memory");
        image[at..at + piece.bytes.len()].copy_from_slice(&piece.bytes);
    }
    Ok(image)
}

fn esp(uki: &[u8]) -> Vec<u8> {
    write(
        &[File {
            path: "EFI/BOOT/BOOTX64.EFI",
            contents: uki,
        }],
        SECTORS,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

// --- what this writer means -------------------------------------------

/// Verifies: REQ-BOOT-241. Technique: partition. Oracle: specification.
#[test]
fn the_volume_is_exactly_the_size_it_was_asked_for() {
    let image = esp(b"MZ and the rest of a kernel image");
    assert_eq!(
        u32::try_from(image.len()).expect("a volume this size"),
        SECTORS * 512
    );
}

/// Verifies: REQ-BOOT-241. Technique: partition. Oracle: specification.
#[test]
fn it_says_it_is_fat32_where_every_tool_looks() {
    let image = esp(b"MZ");
    assert_eq!(&image[82..90], b"FAT32   ");
    assert_eq!(&image[3..11], b"atomos  ");
    assert_eq!(image[510], 0x55, "the signature every reader checks first");
    assert_eq!(image[511], 0xAA);
    // And the backup at sector six, which is where a tool looks when the first
    // one is unreadable.
    assert_eq!(&image[6 * 512..6 * 512 + 11], &image[..11]);
}

/// Verifies: REQ-BOOT-241. Technique: boundary. Oracle: specification.
#[test]
fn a_file_larger_than_a_cluster_gets_a_chain() {
    // The case that a single small file does not exercise at all: four kilobytes
    // is one cluster, and a file that needs three has to say which cluster
    // follows which. Read out of the table this writer wrote, because a chain
    // that ends early is a file that is silently truncated.
    let contents = vec![b'R'; 10 * 1024];
    let image = write(
        &[File {
            path: "BIG.BIN",
            contents: &contents,
        }],
        SECTORS,
    )
    .expect("a filesystem");

    // The table starts after the reserved sectors; entry two is the root
    // directory, so the file's own chain starts at three.
    let entry = |index: usize| {
        let at = RESERVED_BYTES + index * 4;
        u32::from_le_bytes([image[at], image[at + 1], image[at + 2], image[at + 3]])
    };
    assert_eq!(entry(0), 0x0FFF_FFF8, "the media descriptor every FAT has");
    assert_eq!(entry(1), 0x0FFF_FFFF);
    assert_eq!(entry(2), 0x0FFF_FFFF, "the root, one cluster and no more");
    assert_eq!(entry(3), 4, "and the file: three clusters, chained");
    assert_eq!(entry(4), 5);
    assert_eq!(entry(5), 0x0FFF_FFFF);
    assert_eq!(entry(6), 0, "nothing beyond it is claimed");
}

/// Verifies: REQ-BOOT-241. Technique: boundary. Oracle: specification.
#[test]
fn an_empty_file_has_no_cluster() {
    // The specification's rule: no bytes, no chain, and cluster zero in the
    // entry. A chain on an empty file is one a checker cuts off.
    let volume = fat::write(
        &[
            File {
                path: "A.TXT",
                contents: b"a",
            },
            File {
                path: "EMPTY",
                contents: b"",
            },
        ],
        Layout {
            hidden: FIRST,
            sectors: SECTORS,
            sector: Size::Bytes512,
        },
        &Format::ESP,
    )
    .expect("a filesystem");
    // The table is in the piece the volume starts with.
    let head = &volume
        .pieces
        .iter()
        .find(|piece| piece.at == 0)
        .expect("the reserved sectors and the tables")
        .bytes;
    let entry = |index: usize| {
        let at = RESERVED_BYTES + index * 4;
        u32::from_le_bytes([head[at], head[at + 1], head[at + 2], head[at + 3]])
    };
    assert_eq!(entry(3), 0x0FFF_FFFF, "the file with a byte in it");
    assert_eq!(entry(4), 0, "and nothing claimed for the one without");

    let listed = volume
        .pieces
        .iter()
        .find_map(|piece| {
            piece
                .bytes
                .chunks(32)
                .find(|entry| entry.starts_with(b"EMPTY      "))
        })
        .expect("the empty file has an entry");
    let cluster = u32::from(u16::from_le_bytes([listed[20], listed[21]])) << 16
        | u32::from(u16::from_le_bytes([listed[26], listed[27]]));
    assert_eq!(cluster, 0);
    assert_eq!(&listed[28..32], &[0, 0, 0, 0], "and no size");
}

/// Verifies: REQ-BOOT-241. Technique: partition. Oracle: invariant.
#[test]
fn a_file_is_handed_on_rather_than_copied_and_the_rest_is_left_out() {
    // A UKI is a few hundred megabytes on a volume of a gibibyte: copying it,
    // and holding the zeros around it, is what this is not.
    let uki = vec![b'U'; 3 * 4096 + 1];
    let volume = fat::write(
        &[File {
            path: "EFI/BOOT/BOOTX64.EFI",
            contents: &uki,
        }],
        Layout {
            hidden: FIRST,
            sectors: SECTORS,
            sector: Size::Bytes512,
        },
        &Format::ESP,
    )
    .expect("a filesystem");

    let file = volume
        .pieces
        .iter()
        .find(|piece| piece.bytes.len() == uki.len())
        .expect("the file is one piece");
    assert!(
        matches!(file.bytes, std::borrow::Cow::Borrowed(bytes) if std::ptr::eq(bytes, uki.as_slice())),
        "the caller's own bytes"
    );
    // In order and apart, as a disk wants them; and far less than the volume.
    for pair in volume.pieces.windows(2) {
        assert!(
            pair[0].at + pair[0].bytes.len() as u64 <= pair[1].at,
            "{pair:?}"
        );
    }
    let held: usize = volume.pieces.iter().map(|piece| piece.bytes.len()).sum();
    assert!(
        (held as u64) < volume.bytes / 8,
        "{held} of {}",
        volume.bytes
    );
}

/// Verifies: REQ-BOOT-241. Technique: scenario. Oracle: specification.
#[test]
fn every_entry_is_dated_as_firmware_takes_a_date_and_the_same_on_every_volume() {
    // A date of month and day zero is none, and EDK2's FAT driver refuses
    // to rename an entry that carries one -- as systemd-boot renames a UKI
    // to count its tries. Created, last read and written: FAT's epoch.
    let image = write(
        &[
            File {
                path: "EFI/BOOT/BOOTX64.EFI",
                contents: b"MZ, the boot loader",
            },
            File {
                path: "EFI/Linux/atomos_20261209t0130z.efi",
                contents: b"MZ, a version",
            },
        ],
        SECTORS,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let reading = Reading::of(&image);
    let mut directories = vec![reading.root];
    let mut dated = 0;
    while let Some(first) = directories.pop() {
        for entry in reading.bytes(first).chunks(32) {
            // Free, and a long name's piece, which carries no date.
            if entry[0] == 0 || entry[0] == 0xE5 || entry[11] == 0x0F {
                continue;
            }
            let at = |at: usize| u16::from_le_bytes([entry[at], entry[at + 1]]);
            assert_eq!(
                [at(16), at(18), at(24)],
                [atomos_fat::entry::DATE; 3],
                "{:?}",
                String::from_utf8_lossy(&entry[..11])
            );
            assert_eq!(
                [entry[13], entry[14], entry[15], entry[22], entry[23]],
                [0; 5]
            );
            let cluster = u32::from(at(26)) | u32::from(at(20)) << 16;
            if entry[11] == 0x10 && entry[0] != b'.' {
                directories.push(cluster);
            }
            dated += 1;
        }
    }
    // The volume's label, EFI, BOOT, BOOTX64.EFI, Linux and the UKI, and
    // the dots of three.
    assert_eq!(dated, 12);
    // 1980-01-01: the year from 1980 in the top seven bits, then the month
    // in four and the day in five.
    let date = atomos_fat::entry::DATE;
    assert_eq!((date >> 9, date >> 5 & 0xF, date & 0x1F), (0, 1, 1));
}

/// Verifies: REQ-BOOT-241. Technique: metamorphic. Oracle: relation.
#[test]
fn the_same_contents_give_the_same_bytes() {
    // §13, and the reason the directories are walked in name order.
    assert_eq!(esp(b"one"), esp(b"one"));
}

/// Verifies: REQ-BOOT-241. Technique: boundary. Oracle: specification.
#[test]
fn a_volume_too_small_to_be_fat32_is_refused_rather_than_written() {
    // Below the specification's floor a volume that says FAT32 is one some
    // firmware refuses, which is the worst kind of wrong: it works on the machine
    // it was tested on.
    let Err(error) = write(
        &[File {
            path: "EFI/BOOT/BOOTX64.EFI",
            contents: b"MZ",
        }],
        2048,
    ) else {
        panic!("four megabytes is not a FAT32 volume");
    };
    assert!(matches!(error, Error::Clusters { .. }));
    assert!(
        error.to_string().contains("65525"),
        "{}",
        atomos_error::said(&error)
    );
}

/// Verifies: REQ-BOOT-241. Technique: boundary. Oracle: specification.
#[test]
fn a_volume_that_cannot_hold_what_is_on_it_says_so() {
    // The smallest partition FAT32 permits an ESP -- 65 525 clusters of four
    // kilobytes, its two tables, the reserved sectors and the record's room
    // beyond the volume -- and a file larger than the data area it leaves.
    let smallest = 8192 + 2 * 512 + 65_525 * 8 + 8192;
    let big = vec![0u8; 300 * 1024 * 1024];
    let Err(error) = write(
        &[File {
            path: "EFI/BOOT/BOOTX64.EFI",
            contents: &big,
        }],
        smallest,
    ) else {
        panic!("three hundred megabytes do not fit in two hundred and fifty-six");
    };
    assert!(
        matches!(error, Error::Full { .. }),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        !error.to_string().contains("FAT32 needs"),
        "a full volume is not one below FAT32's floor, and the message says which: {}",
        atomos_error::said(&error)
    );
}

/// Verifies: REQ-BOOT-88. Technique: syntax, boundary. Oracle: specification.
#[test]
fn a_name_firmware_would_not_find_is_refused() {
    let too_long = format!("EFI/{}", "a".repeat(256));
    for path in [
        "EFI/BOOT/.EFI",
        "EFI/BOOT/BOOTX64.",
        "EFI/BOOT/BOOT X64.EFI",
        "EFI/BOOT/BOOT:X64.EFI",
        &too_long,
        "",
    ] {
        let Err(error) = write(
            &[File {
                path,
                contents: b"MZ",
            }],
            SECTORS,
        ) else {
            panic!("{path:?} is not a name this writer will produce");
        };
        assert!(
            matches!(error, Error::Name { .. }),
            "{path:?}: {}",
            atomos_error::said(&error)
        );
    }
}

/// Verifies: REQ-BOOT-88. Technique: partition. Oracle: specification.
#[test]
fn two_names_that_differ_only_in_case_are_one_name_asked_for_twice() {
    // FAT matches a name in any case.
    for second in ["efi/boot/bootx64.efi", "EFI/Boot/OTHER.EFI"] {
        let Err(error) = write(
            &[
                File {
                    path: "EFI/BOOT/BOOTX64.EFI",
                    contents: b"MZ",
                },
                File {
                    path: second,
                    contents: b"MZ",
                },
            ],
            SECTORS,
        ) else {
            panic!("{second:?} is a name already there");
        };
        assert!(
            matches!(error, Error::Twice { .. }),
            "{second}: {}",
            atomos_error::said(&error)
        );
    }
}

/// Verifies: REQ-BOOT-88, REQ-BOOT-241. Technique: differential. Oracle: reference.
#[test]
#[ignore = "an oracle: needs the pinned mtools, and the mechanism stage runs it"]
fn mtools_reads_long_names_beside_their_aliases() {
    // Decision 0061: names of the form a version's files take on an ESP --
    // here UKIs under `EFI/Linux/`, where systemd-boot reads them; atomos's
    // own lie under `EFI/ATOMOS/` and `loader/entries/` and are spelled
    // alike -- each a long name, two of them sharing the first six letters
    // of their alias, beside the fallback path's 8.3 one.
    let first = b"MZ, the first version".to_vec();
    let second = vec![0x44; 9000];
    let image = write(
        &[
            File {
                path: "EFI/BOOT/BOOTX64.EFI",
                contents: b"MZ, the boot loader",
            },
            File {
                path: "EFI/Linux/atomos_20261209t0130z.efi",
                contents: &first,
            },
            File {
                path: "EFI/Linux/atomos_20261210t0800z+3-0.efi",
                contents: &second,
            },
        ],
        SECTORS,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let at = image_file("long", &image);
    let path = at.to_string_lossy().into_owned();
    let listing = mtools(&["mdir", "-i", &path, "::/EFI/Linux"]);
    for name in [
        "atomos_20261209t0130z.efi",
        "atomos_20261210t0800z+3-0.efi",
        "ATOMOS~1 EFI",
        "ATOMOS~2 EFI",
    ] {
        assert!(listing.contains(name), "{name}:\n{listing}");
    }
    // Each dated as mtools reads a date, FAT's epoch: the two UKIs, and
    // the directory's `.` and `..`.
    assert_eq!(listing.matches("1980-01-01   0:00").count(), 4, "{listing}");
    for (name, contents) in [
        ("atomos_20261209t0130z.efi", &first),
        ("atomos_20261210t0800z+3-0.efi", &second),
    ] {
        let produced = atomos_testkit_oracles::oracle::pinned("mtype")
            .args(["-i", &path, &format!("::/EFI/Linux/{name}")])
            .env("MTOOLS_SKIP_CHECK", "1")
            .output()
            .expect("unshare runs");
        assert!(produced.status.success(), "{name}");
        assert_eq!(&produced.stdout, contents, "{name}");
    }
}

/// Verifies: REQ-BOOT-241. Technique: partition. Oracle: specification.
#[test]
fn a_file_where_a_directory_has_to_be_is_refused() {
    // `EFI` cannot be both the loader's own file and the directory the second
    // path needs. Refused rather than resolved, because either answer loses one
    // of the two files somebody asked for.
    let Err(error) = write(
        &[
            File {
                path: "EFI",
                contents: b"a file",
            },
            File {
                path: "EFI/BOOT/BOOTX64.EFI",
                contents: b"and a path through it",
            },
        ],
        SECTORS,
    ) else {
        panic!("a file is not a directory");
    };
    assert!(
        matches!(error, Error::Twice { .. }),
        "{}",
        atomos_error::said(&error)
    );
}

/// Verifies: REQ-BOOT-241. Technique: boundary. Oracle: specification.
#[test]
fn a_volume_of_no_sectors_at_all_is_refused_rather_than_divided_by() {
    let Err(error) = write(&[], 0) else {
        panic!("nothing is not a volume");
    };
    assert!(
        matches!(error, Error::Clusters { .. }),
        "{}",
        atomos_error::said(&error)
    );
}

/// Verifies: REQ-BOOT-241. Technique: partition. Oracle: specification.
#[test]
fn one_path_asked_for_twice_is_refused() {
    let Err(error) = write(
        &[
            File {
                path: "EFI/BOOT/BOOTX64.EFI",
                contents: b"one",
            },
            File {
                path: "EFI/BOOT/BOOTX64.EFI",
                contents: b"two",
            },
        ],
        SECTORS,
    ) else {
        panic!("two files under one name are one file and a surprise");
    };
    assert!(
        matches!(error, Error::Twice { .. }),
        "{}",
        atomos_error::said(&error)
    );
}

// --- what somebody else's implementation reads ------------------------

/// Verifies: REQ-BOOT-241. Technique: differential. Oracle: reference.
#[test]
#[ignore = "an oracle: needs the pinned mtools, and the mechanism stage runs it"]
fn mtools_reads_the_filesystem_and_finds_the_path_firmware_looks_for() {
    let uki = b"MZ, and then two hundred megabytes of kernel in the real thing";
    let at = image_file("mdir", &esp(uki));
    let path = at.to_string_lossy().into_owned();

    let information = mtools(&["minfo", "-i", &path]);
    assert!(information.contains("FAT32"), "{information}");
    assert!(information.contains("sector size: 512"), "{information}");

    // Two spaces: `mdir` prints the 8.3 fields padded, which is also how they
    // sit in the directory entry this writer produced.
    let listing = mtools(&["mdir", "-i", &path, "::/EFI/BOOT"]);
    assert!(listing.contains("BOOTX64  EFI"), "{listing}");
    assert!(
        listing.contains(".            <DIR>") && listing.contains("..           <DIR>"),
        "and the two entries every directory but the root has:\n{listing}"
    );

    // And the file itself, byte for byte, read back by somebody else's code.
    let produced = atomos_testkit_oracles::oracle::pinned("mtype")
        .args(["-i", &path, "::/EFI/BOOT/BOOTX64.EFI"])
        .env("MTOOLS_SKIP_CHECK", "1")
        .output()
        .expect("unshare runs");
    assert!(produced.status.success());
    assert_eq!(produced.stdout, uki);
}

/// Verifies: REQ-BOOT-241. Technique: differential, boundary. Oracle: reference.
#[test]
#[ignore = "an oracle: needs the pinned mtools, and the mechanism stage runs it"]
fn mtools_reads_a_volume_whose_last_cluster_once_had_no_table_entry() {
    // 507 MiB is the smallest of the sizes -- then every 513 MiB, among them
    // sizes an ESP grows to around a large UKI -- where the table was sized
    // for one cluster fewer than every reader counts, and mtools refused the
    // volume as having too few sectors in its table.
    let image = write(
        &[File {
            path: "EFI/BOOT/BOOTX64.EFI",
            contents: b"MZ",
        }],
        507 * 1024 * 2,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let at = image_file("odd", &image);
    let path = at.to_string_lossy().into_owned();
    let information = mtools(&["minfo", "-i", &path]);
    assert!(information.contains("FAT32"), "{information}");
    let listing = mtools(&["mdir", "-i", &path, "::/EFI/BOOT"]);
    assert!(listing.contains("BOOTX64  EFI"), "{listing}");
}

/// Verifies: REQ-BOOT-241. Technique: differential. Oracle: reference.
#[test]
#[ignore = "an oracle: needs the pinned mtools, and the mechanism stage runs it"]
fn mtools_walks_a_tree_this_writer_made() {
    // More than one file and more than one directory, because a single file in a
    // single chain is the case that works by accident.
    let image = write(
        &[
            File {
                path: "EFI/BOOT/BOOTX64.EFI",
                contents: b"the loader",
            },
            File {
                path: "EFI/ATOMOS/TARGET",
                contents: b"vm\n",
            },
            File {
                // No bytes, so no cluster: an entry another implementation
                // has to read as a file all the same.
                path: "EFI/ATOMOS/EMPTY",
                contents: b"",
            },
            File {
                // Larger than a cluster, so its chain is a chain rather than one
                // entry: a file that fits in four kilobytes is the case that
                // works whether or not the chain is written at all.
                path: "README.TXT",
                contents: &vec![b'R'; 10 * 1024],
            },
        ],
        SECTORS,
    )
    .expect("a filesystem");
    let at = image_file("tree", &image);
    let path = at.to_string_lossy().into_owned();

    for (where_, what) in [
        ("::/", "EFI"),
        ("::/", "README   TXT"),
        ("::/EFI", "BOOT"),
        ("::/EFI", "ATOMOS"),
        ("::/EFI/ATOMOS", "TARGET"),
        ("::/EFI/ATOMOS", "EMPTY"),
    ] {
        let listing = mtools(&["mdir", "-i", &path, where_]);
        assert!(
            listing.contains(what),
            "{where_} should hold {what}:\n{listing}"
        );
    }

    let produced = atomos_testkit_oracles::oracle::pinned("mtype")
        .args(["-i", &path, "::/EFI/ATOMOS/TARGET"])
        .env("MTOOLS_SKIP_CHECK", "1")
        .output()
        .expect("unshare runs");
    assert_eq!(produced.stdout, b"vm\n");

    // And the file whose chain crosses a cluster boundary, byte for byte.
    let produced = atomos_testkit_oracles::oracle::pinned("mtype")
        .args(["-i", &path, "::/README.TXT"])
        .env("MTOOLS_SKIP_CHECK", "1")
        .output()
        .expect("unshare runs");
    assert_eq!(produced.stdout, vec![b'R'; 10 * 1024]);
}

// --- read back by a reader of its own ---------------------------------

/// FAT32 read as its specification says, written here rather than shared
/// with the writer: what the two agree on is then the format and not a
/// mistake they share. The pinned `mtools` asks the same of the volume where
/// the oracles' environment is laid out; this asks it in every run.
struct Reading<'a> {
    image: &'a [u8],
    sector: usize,
    per_cluster: usize,
    table: usize,
    table_bytes: usize,
    data: usize,
    clusters: u32,
    root: u32,
}

/// One directory entry: its name as `stem.ext`, whether it is a directory,
/// its first cluster and its size.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Listed {
    name: String,
    directory: bool,
    cluster: u32,
    size: u32,
}

impl<'a> Reading<'a> {
    fn of(image: &'a [u8]) -> Self {
        let u16_at = |at: usize| usize::from(u16::from_le_bytes([image[at], image[at + 1]]));
        let u32_at =
            |at: usize| u32::from_le_bytes(image[at..at + 4].try_into().expect("four bytes"));
        let sector = u16_at(11);
        let per_cluster = usize::from(image[13]) * sector;
        let reserved = u16_at(14);
        let tables = usize::from(image[16]);
        let table_sectors = u32_at(36) as usize;
        let data_sector = reserved + tables * table_sectors;
        let total = u32_at(32) as usize;
        Self {
            image,
            sector,
            per_cluster,
            table: reserved * sector,
            table_bytes: table_sectors * sector,
            data: data_sector * sector,
            clusters: u32::try_from((total - data_sector) * sector / per_cluster).expect("a count"),
            root: u32_at(44),
        }
    }

    /// A table's entry, from the first copy or the second.
    fn entry(&self, copy: usize, cluster: u32) -> u32 {
        let at = self.table + copy * self.table_bytes + cluster as usize * 4;
        u32::from_le_bytes(self.image[at..at + 4].try_into().expect("four bytes")) & 0x0FFF_FFFF
    }

    fn chain(&self, first: u32) -> Vec<u32> {
        let mut out = vec![first];
        loop {
            let next = self.entry(0, *out.last().expect("one"));
            if next >= 0x0FFF_FFF8 {
                return out;
            }
            assert!(
                (2..self.clusters + 2).contains(&next) && !out.contains(&next),
                "a chain from {first} goes to {next}"
            );
            out.push(next);
        }
    }

    fn bytes(&self, first: u32) -> Vec<u8> {
        self.chain(first)
            .into_iter()
            .flat_map(|cluster| {
                let at = self.data + (cluster as usize - 2) * self.per_cluster;
                self.image[at..at + self.per_cluster].iter().copied()
            })
            .collect()
    }

    fn listed(&self, first: u32) -> Vec<Listed> {
        let bytes = self.bytes(first);
        bytes
            .chunks(32)
            .take_while(|entry| entry[0] != 0)
            .map(|entry| {
                let stem = String::from_utf8_lossy(&entry[..8]).trim_end().to_owned();
                let extension = String::from_utf8_lossy(&entry[8..11]).trim_end().to_owned();
                Listed {
                    name: if extension.is_empty() {
                        stem
                    } else {
                        format!("{stem}.{extension}")
                    },
                    directory: entry[11] & 0x10 != 0,
                    cluster: u32::from(u16::from_le_bytes([entry[20], entry[21]])) << 16
                        | u32::from(u16::from_le_bytes([entry[26], entry[27]])),
                    size: u32::from_le_bytes(entry[28..32].try_into().expect("four bytes")),
                }
            })
            .collect()
    }

    /// Every cluster the tree holds, its directories' and its files', with
    /// each directory held to its `.` -- itself -- and its `..` -- the one
    /// above it, zero for the root.
    fn walked(&self) -> Vec<u32> {
        let mut directories = vec![(self.root, 0u32, String::new())];
        let mut used = Vec::new();
        while let Some((cluster, parent, path)) = directories.pop() {
            used.extend(self.chain(cluster));
            let listed = self.listed(cluster);
            let rest = if cluster == self.root {
                &listed[..]
            } else {
                assert_eq!(
                    listed[..2],
                    [
                        Listed {
                            name: ".".to_owned(),
                            directory: true,
                            cluster,
                            size: 0
                        },
                        Listed {
                            name: "..".to_owned(),
                            directory: true,
                            cluster: parent,
                            size: 0
                        },
                    ],
                    "{path}"
                );
                &listed[2..]
            };
            for entry in rest {
                let below = format!("{path}/{}", entry.name);
                if entry.directory {
                    let parent = if cluster == self.root { 0 } else { cluster };
                    directories.push((entry.cluster, parent, below));
                } else if entry.cluster != 0 {
                    used.extend(self.chain(entry.cluster));
                }
            }
        }
        used
    }

    /// A directory's first cluster.
    fn directory(&self, path: &str) -> u32 {
        path.split('/').fold(self.root, |cluster, name| {
            let found = self
                .listed(cluster)
                .into_iter()
                .find(|listed| listed.name == name && listed.directory)
                .unwrap_or_else(|| panic!("{path}: no directory {name}"));
            found.cluster
        })
    }

    fn file(&self, path: &str) -> Vec<u8> {
        let mut cluster = self.root;
        let names: Vec<&str> = path.split('/').collect();
        for (index, name) in names.iter().enumerate() {
            let found = self
                .listed(cluster)
                .into_iter()
                .find(|listed| listed.name == *name)
                .unwrap_or_else(|| panic!("{path}: no {name}"));
            if index + 1 == names.len() {
                assert!(!found.directory, "{path} is a directory");
                if found.size == 0 {
                    assert_eq!(found.cluster, 0, "{path}: an empty file has no cluster");
                    return Vec::new();
                }
                let mut bytes = self.bytes(found.cluster);
                bytes.truncate(found.size as usize);
                return bytes;
            }
            assert!(found.directory, "{path}: {name} is a file");
            cluster = found.cluster;
        }
        unreachable!("a path has a last name")
    }
}

/// Verifies: REQ-BOOT-241. Technique: boundary. Oracle: specification.
#[test]
fn a_tree_reads_back_as_it_was_written() {
    let deep: Vec<u8> = (0..9000u32).map(|at| (at % 251) as u8).collect();
    let readme = vec![b'R'; 10 * 1024];
    let many: Vec<String> = (0..127)
        .map(|number| format!("EFI/MANY/F{number:03}"))
        .collect();
    let mut files = vec![
        File {
            path: "EFI/BOOT/BOOTX64.EFI",
            contents: b"the loader",
        },
        File {
            path: "EFI/ATOMOS/TARGET",
            contents: b"vm\n",
        },
        File {
            path: "EFI/ATOMOS/EMPTY",
            contents: b"",
        },
        File {
            path: "EFI/ATOMOS/DEEP/ER/FILE.BIN",
            contents: &deep,
        },
        File {
            path: "README.TXT",
            contents: &readme,
        },
    ];
    // A directory of one entry more than a cluster holds -- 127 files, `.`
    // and `..` -- a chain of two.
    files.extend(many.iter().map(|path| File {
        path,
        contents: b"x",
    }));
    let image = write(&files, SECTORS).expect("a filesystem");
    let volume = Reading::of(&image);

    for file in &files {
        assert_eq!(volume.file(file.path), file.contents, "{}", file.path);
    }

    let used = volume.walked();
    assert_eq!(
        volume.listed(volume.root).len(),
        3,
        "the volume's label, EFI and README.TXT"
    );
    assert_eq!(
        volume.chain(volume.directory("EFI/MANY")).len(),
        2,
        "129 entries are more than a cluster's 128"
    );

    // Nothing is in two chains, and nothing is taken that no chain holds:
    // the table and the tree agree, and both copies of the table say it.
    let held: std::collections::BTreeSet<u32> = used.iter().copied().collect();
    assert_eq!(held.len(), used.len(), "a cluster in two chains");
    let taken: Vec<u32> = (2..volume.clusters + 2)
        .filter(|cluster| volume.entry(0, *cluster) != 0)
        .collect();
    assert_eq!(taken, held.iter().copied().collect::<Vec<_>>());
    for cluster in 0..volume.clusters + 2 {
        assert_eq!(
            volume.entry(0, cluster),
            volume.entry(1, cluster),
            "{cluster}"
        );
    }

    // The information sector: what is free, and the first free cluster.
    let information = &image[volume.sector..2 * volume.sector];
    let u32_at = |at: usize| u32::from_le_bytes(information[at..at + 4].try_into().expect("four"));
    assert_eq!(
        (u32_at(0), u32_at(484), u32_at(508)),
        (0x4161_5252, 0x6141_7272, 0xAA55_0000)
    );
    assert_eq!(
        u32_at(488),
        volume.clusters - u32::try_from(taken.len()).expect("a count")
    );
    assert_eq!(u32_at(492), taken.last().expect("something") + 1);
}

/// Verifies: REQ-BOOT-241. Technique: boundary. Oracle: specification.
#[test]
fn a_volume_holds_exactly_as_much_as_it_has_clusters_for() {
    // What a tree needs, counted before anything is written: a directory of
    // exactly a cluster's 128 entries -- three directories, 123 files, `.`
    // and `..` -- takes one, and one of 129 takes two; on a volume each, a
    // file the rest of it to the byte fits, and a byte more does not.
    let smallest = 8192 + 2 * 512 + 65_525 * 8 + 8192;
    let mut full: Vec<String> = (0..123)
        .map(|number| format!("EFI/MANY/F{number:03}"))
        .collect();
    full.extend(["A", "B", "C"].map(|name| format!("EFI/MANY/{name}/X")));
    let over: Vec<String> = (0..127)
        .map(|number| format!("EFI/MORE/F{number:03}"))
        .collect();
    let probe = vec![0u8; 300 * 1024 * 1024];
    // The root, EFI and BOOT a cluster each, and what the tree adds.
    for (paths, theirs) in [(&full, 4), (&over, 2)] {
        let written = |big: &[u8]| -> Result<(), Error> {
            let mut files = vec![File {
                path: "EFI/BOOT/BOOTX64.EFI",
                contents: big,
            }];
            files.extend(paths.iter().map(|path| File {
                path,
                contents: b"",
            }));
            let layout = Layout {
                hidden: FIRST,
                sectors: smallest,
                sector: Size::Bytes512,
            };
            fat::write(&files, layout, &Format::ESP).map(|_| ())
        };
        let Err(Error::Full { clusters, .. }) = written(&probe) else {
            panic!("three hundred megabytes do not fit");
        };
        let fits = (clusters as usize - 3 - theirs) * 4096;
        written(&probe[..fits]).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let Err(Error::Full { needed, .. }) = written(&probe[..=fits]) else {
            panic!("a byte more does not fit");
        };
        assert_eq!(needed, clusters + 1);
    }
}

// --- in sectors of 4096 bytes (decision 0133) ---------------------------

/// [`SECTORS`] in sectors of 4096 bytes: the same 768 MiB.
const LARGE_SECTORS: u32 = SECTORS / 8;

/// An ESP holding `uki` at the fallback path, in sectors of 4096 bytes.
fn large_esp(uki: &[u8]) -> Vec<u8> {
    write_in(
        &[File {
            path: "EFI/BOOT/BOOTX64.EFI",
            contents: uki,
        }],
        LARGE_SECTORS,
        Size::Bytes4096,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Verifies: REQ-BOOT-241. Technique: partition. Oracle: specification.
#[test]
fn a_volume_of_4096_byte_sectors_counts_in_them_a_cluster_one_sector() {
    // A FAT whose sector is the disk's own: 4096 bytes, one to a cluster of
    // the same four kibibytes, 1024 reserved sectors, the boot sector's backup
    // at sector six and the information sector at the second -- each a
    // sector of 4096, its fields where the specification places them.
    let image = large_esp(b"MZ");
    assert_eq!(image.len(), 768 << 20, "the same bytes as in 512");
    let u16_at = |at: usize| u16::from_le_bytes([image[at], image[at + 1]]);
    let u32_at = |at: usize| u32::from_le_bytes(image[at..at + 4].try_into().expect("four"));
    assert_eq!(u16_at(11), 4096, "bytes per sector");
    assert_eq!(image[13], 1, "sectors per cluster");
    assert_eq!(u16_at(14), 1024, "reserved sectors");
    assert_eq!(u32_at(32), LARGE_SECTORS - 1024, "the volume's sectors");
    assert_eq!(&image[82..90], b"FAT32   ");
    assert_eq!(&image[510..512], &[0x55, 0xAA], "the signature at 510");
    assert_eq!(
        &image[6 * 4096..7 * 4096],
        &image[..4096],
        "the backup boot sector, whole, at sector six"
    );
    assert_eq!(
        (u32_at(4096), u32_at(4096 + 484), u32_at(4096 + 508)),
        (0x4161_5252, 0x6141_7272, 0xAA55_0000),
        "the information sector at the second sector of 4096"
    );
    // The first table after the reserved sectors, at byte 1024 * 4096.
    assert_eq!(u32_at(RESERVED_BYTES), 0x0FFF_FFF8, "the media descriptor");
}

/// Verifies: REQ-BOOT-247. Technique: partition (each sector size; the
/// ESP's room and none). Oracle: specification (decision 0304 §3: four
/// mebibytes reserved before the tables, the volume ending four mebibytes
/// before its partition).
#[test]
fn an_esp_keeps_the_machine_record_s_room_before_its_tables_and_beyond_its_end() {
    let files = [File {
        path: "EFI/BOOT/BOOTX64.EFI",
        contents: b"MZ",
    }];
    for (sector, sectors, reserved) in [
        (Size::Bytes512, SECTORS, 8192),
        (Size::Bytes4096, LARGE_SECTORS, 1024),
    ] {
        let image = write_in(&files, sectors, sector)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let u16_at = |at: usize| u16::from_le_bytes([image[at], image[at + 1]]);
        let u32_at = |at: usize| u32::from_le_bytes(image[at..at + 4].try_into().expect("four"));
        let bytes = usize::try_from(sector.bytes()).expect("small");
        assert_eq!(image.len(), 768 << 20, "{sector:?}: the partition, whole");
        assert_eq!(u16_at(14), reserved, "{sector:?}: the reserved sectors");
        assert_eq!(
            usize::from(u16_at(14)) * bytes,
            RESERVED_BYTES,
            "{sector:?}: four mebibytes"
        );
        // The boot sector counts the volume alone: the partition less the
        // record's room beyond it, which nothing is written to.
        assert_eq!(
            u32_at(32),
            sectors - u32::from(reserved),
            "{sector:?}: the volume's sectors"
        );
        let beyond = image.len() - RESERVED_BYTES;
        assert!(
            image[beyond..].iter().all(|byte| *byte == 0),
            "{sector:?}: the room beyond the volume"
        );
        // Copy A's room, from 256 KiB to the first table: past the boot
        // sector, the information sector and their backups, and empty.
        assert!(
            image[256 << 10..RESERVED_BYTES]
                .iter()
                .all(|byte| *byte == 0),
            "{sector:?}: copy A's room"
        );
        assert_eq!(u32_at(RESERVED_BYTES), 0x0FFF_FFF8, "{sector:?}: the table");
    }
    // A volume whose format keeps no room is its whole partition, with the
    // 32 reserved sectors FAT32 keeps.
    let whole = fat::write(
        &files,
        Layout {
            hidden: FIRST,
            sectors: SECTORS,
            sector: Size::Bytes512,
        },
        &Format {
            room: Room::Whole,
            ..Format::ESP
        },
    )
    .expect("a filesystem");
    let head = &whole
        .pieces
        .iter()
        .find(|piece| piece.at == 0)
        .expect("the reserved sectors")
        .bytes;
    assert_eq!(u16::from_le_bytes([head[14], head[15]]), 32);
    assert_eq!(
        u32::from_le_bytes(head[32..36].try_into().expect("four")),
        SECTORS
    );
    assert_eq!(whole.bytes, u64::from(SECTORS) * 512);
}

/// Verifies: REQ-BOOT-241. Technique: partition. Oracle: specification.
#[test]
fn a_volume_says_the_sectors_of_its_disk_before_it_in_each_sector_size() {
    // BPB_HiddSec (fatgen103): the partition's first sector on its disk, in
    // the disk's own sectors, in the boot sector and in its backup at sector
    // six -- a mebibyte in, 2048 sectors of 512 bytes and 256 of 4096.
    for (sector, first, sectors) in [
        (Size::Bytes512, 2048, SECTORS),
        (Size::Bytes4096, 256, LARGE_SECTORS),
    ] {
        let volume = fat::write(
            &[File {
                path: "EFI/BOOT/BOOTX64.EFI",
                contents: b"MZ",
            }],
            Layout {
                hidden: first,
                sectors,
                sector,
            },
            &Format::ESP,
        )
        .expect("a filesystem");
        let head = &volume
            .pieces
            .iter()
            .find(|piece| piece.at == 0)
            .expect("the reserved sectors")
            .bytes;
        let one = usize::try_from(sector.bytes()).expect("small");
        for at in [0, 6 * one] {
            assert_eq!(
                u32::from_le_bytes(head[at + 28..at + 32].try_into().expect("four")),
                first,
                "the sectors before the volume, in {sector:?} sectors, at byte {at}"
            );
        }
    }
}

/// Verifies: REQ-BOOT-241. Technique: metamorphic. Oracle: relation.
#[test]
fn a_tree_in_4096_byte_sectors_reads_back_as_in_512() {
    // The same files in the same clusters, read back by the reader written
    // from the specification, which takes the sector the boot sector says.
    let deep: Vec<u8> = (0..9000u32).map(|at| (at % 251) as u8).collect();
    let files = [
        File {
            path: "EFI/BOOT/BOOTX64.EFI",
            contents: b"the loader",
        },
        File {
            path: "EFI/ATOMOS/EMPTY",
            contents: b"",
        },
        File {
            path: "EFI/ATOMOS/DEEP/ER/FILE.BIN",
            contents: &deep,
        },
        File {
            path: "EFI/LINUX/UKI.EFI",
            contents: &deep[..5000],
        },
    ];
    let small = write(&files, SECTORS).expect("a filesystem");
    let large = write_in(&files, LARGE_SECTORS, Size::Bytes4096).expect("a filesystem");
    let (small, large) = (Reading::of(&small), Reading::of(&large));
    assert_eq!((small.sector, large.sector), (512, 4096));
    assert_eq!(large.per_cluster, small.per_cluster, "four kibibytes each");
    for file in &files {
        assert_eq!(large.file(file.path), file.contents, "{}", file.path);
    }
    assert_eq!(large.walked(), small.walked(), "the same clusters taken");
}

/// Verifies: REQ-BOOT-87, REQ-BOOT-241, REQ-BOOT-242. Technique: scenario. Oracle: relation.
#[test]
fn a_volume_of_4096_byte_sectors_is_read_and_written_by_atomos_s_own_reader() {
    // What an installation beside another system and atomos-init edit an
    // ESP in place with: the shared reader, which takes the sector the boot
    // sector says -- a file read, a file written and read again.
    let image = large_esp(b"MZ, the loader");
    let at = image_file("shared-4096", &image);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&*at)
        .expect("opened");
    let mut volume = atomos_fat::edit::Editor::open(&file, 0, 768 << 20).expect("FAT32 in 4096");
    assert_eq!(volume.cluster(), 4096);
    assert_eq!(
        volume.file("EFI/BOOT/BOOTX64.EFI", WHOLE).expect("read"),
        Some(b"MZ, the loader".to_vec())
    );
    volume
        .put(
            "EFI/ATOMOS/MACHINE.ID",
            b"0123456789abcdef0123456789abcdef\n",
        )
        .expect("written");
    let again = atomos_fat::edit::Editor::open(&file, 0, 768 << 20).expect("again");
    assert_eq!(
        again.file("EFI/ATOMOS/MACHINE.ID", WHOLE).expect("read"),
        Some(b"0123456789abcdef0123456789abcdef\n".to_vec())
    );
    let written = std::fs::read(&*at).expect("read");
    assert_eq!(
        Reading::of(&written).file("EFI/ATOMOS/MACHINE.ID"),
        b"0123456789abcdef0123456789abcdef\n"
    );
}

/// Verifies: REQ-BOOT-86, REQ-BOOT-242. Technique: partition. Oracle: specification.
#[test]
fn a_volume_whose_boot_sector_says_another_sector_than_it_was_laid_out_in_is_not_read_as_it() {
    // A FAT of 4096-byte sectors whose boot sector is made to say 512: its
    // tables and its data are then where they are not, and the shared
    // reader finds no root it can read as the volume's.
    let mut image = large_esp(b"MZ, the loader");
    image[11..13].copy_from_slice(&512u16.to_le_bytes());
    let at = image_file("misread-4096", &image);
    let file = std::fs::File::open(&*at).expect("opened");
    let read = atomos_fat::edit::Editor::open(&file, 0, 768 << 20)
        .and_then(|volume| volume.file("EFI/BOOT/BOOTX64.EFI", WHOLE));
    assert!(
        !matches!(read, Ok(Some(ref contents)) if contents == b"MZ, the loader"),
        "{read:?}"
    );
    // And one that says a sector no FAT has is refused outright.
    image[11..13].copy_from_slice(&8192u16.to_le_bytes());
    let at = image_file("refused-8192", &image);
    let file = std::fs::File::open(&*at).expect("opened");
    assert!(atomos_fat::edit::Editor::open(&file, 0, 768 << 20).is_err());
}

/// Verifies: REQ-BOOT-241. Technique: boundary. Oracle: specification.
#[test]
fn a_volume_of_4096_byte_sectors_below_fat32_s_floor_is_refused() {
    // The floor is clusters, not sectors: 65 525 clusters of four kibibytes,
    // whatever counts them -- one sector short of it is refused.
    let smallest = 1024 + 2 * 64 + 65_525 + 1024;
    let files = [File {
        path: "EFI/BOOT/BOOTX64.EFI",
        contents: b"MZ",
    }];
    write_in(&files, smallest, Size::Bytes4096)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(matches!(
        write_in(&files, smallest - 1, Size::Bytes4096),
        Err(Error::Clusters { .. })
    ));
}

/// Verifies: REQ-BOOT-241. Technique: differential. Oracle: reference.
#[test]
#[ignore = "an oracle: needs the pinned mtools, and the mechanism stage runs it"]
fn mtools_reads_a_volume_of_4096_byte_sectors() {
    let uki = b"MZ, and then two hundred megabytes of kernel in the real thing";
    let at = image_file("mdir-4096", &large_esp(uki));
    let path = at.to_string_lossy().into_owned();
    let information = mtools(&["minfo", "-i", &path]);
    assert!(information.contains("FAT32"), "{information}");
    assert!(information.contains("sector size: 4096"), "{information}");
    let listing = mtools(&["mdir", "-i", &path, "::/EFI/BOOT"]);
    assert!(listing.contains("BOOTX64  EFI"), "{listing}");
    let produced = atomos_testkit_oracles::oracle::pinned("mtype")
        .args(["-i", &path, "::/EFI/BOOT/BOOTX64.EFI"])
        .env("MTOOLS_SKIP_CHECK", "1")
        .output()
        .expect("unshare runs");
    assert!(produced.status.success());
    assert_eq!(produced.stdout, uki);
}

/// Verifies: REQ-BOOT-241. Technique: differential. Oracle: reference.
#[test]
#[ignore = "an oracle: needs the pinned fsck.fat, and the mechanism stage runs it"]
fn fsck_fat_finds_a_volume_of_either_sector_size_clean() {
    // Another's checker of the whole volume -- boot sector, its backup,
    // the information sector, both tables and every chain -- reading, never
    // mending (`-n`), on a volume of each sector size.
    for (sector, sectors) in [(Size::Bytes512, SECTORS), (Size::Bytes4096, LARGE_SECTORS)] {
        let image = write_in(
            &[
                File {
                    path: "EFI/BOOT/BOOTX64.EFI",
                    contents: &vec![b'U'; 3 * 4096 + 1],
                },
                File {
                    path: "EFI/ATOMOS/EMPTY",
                    contents: b"",
                },
            ],
            sectors,
            sector,
        )
        .expect("a filesystem");
        // Judged as written: its label in the boot sector and in the root's
        // first entry, where fsck.fat looks for it too.
        let at = image_file("fsck", &image);
        let checked = atomos_testkit_oracles::oracle::pinned("/usr/sbin/fsck.fat")
            .args(["-n", "-v"])
            .arg(&*at)
            .output()
            .expect("unshare runs");
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&checked.stdout),
            String::from_utf8_lossy(&checked.stderr)
        );
        assert!(checked.status.success(), "{sector:?}: {said}");
        assert!(
            said.contains(&format!("{} bytes per logical sector", sector.bytes())),
            "{sector:?}: {said}"
        );
    }
}

/// Verifies: REQ-BOOT-241. Technique: partition (a labelled volume, one
/// named nothing). Oracle: specification -- `mkfs.fat`'s form.
#[test]
fn a_labelled_volume_names_itself_first_in_its_root_and_one_named_nothing_does_not() {
    use atomos_fat::entry::Entry;
    let files = [File {
        path: "EFI/BOOT/BOOTX64.EFI",
        contents: b"UKI",
    }];
    let labelled = write(&files, SECTORS).expect("a filesystem");
    let reader =
        atomos_fat::read::Reader::open(&labelled, 0, labelled.len() as u64).expect("readable");
    let root = reader.entries(reader.root()).expect("its root");
    let first = Entry(root[0]);
    assert!(first.label(), "{:?}", root[0]);
    assert_eq!(&root[0][..11], b"ATOMOS ESP ");
    assert_eq!(&labelled[71..82], b"ATOMOS ESP ");
    assert_eq!(&root[0][20..22], &[0, 0], "no cluster");
    assert_eq!(&root[0][26..32], &[0; 6], "no cluster and no size");
    assert!(Entry(root[1]).directory(), "EFI follows it");
    let nameless = fat::write(
        &files,
        small(20_000),
        &kind_format(atomos_fat::boot::Kind::Fat16, None),
    )
    .expect("a volume")
    .laid()
    .expect("in memory");
    let reader =
        atomos_fat::read::Reader::open(&nameless, 0, nameless.len() as u64).expect("readable");
    let root = reader.entries(reader.root()).expect("its root");
    assert!(!Entry(root[0]).label(), "{:?}", root[0]);
    assert!(Entry(root[0]).directory(), "EFI first");
}

/// A format of `kind`, its cluster `cluster` or fatgen103's.
fn kind_format(kind: atomos_fat::boot::Kind, cluster: Option<u32>) -> Format {
    Format {
        kind: Some(kind),
        cluster,
        label: *b"NO NAME    ",
        serial: 1,
        room: Room::Whole,
    }
}

/// `sectors` sectors of 512 bytes, a mebibyte into their disk.
fn small(sectors: u32) -> Layout {
    Layout {
        hidden: FIRST,
        sectors,
        sector: Size::Bytes512,
    }
}

/// Verifies: REQ-BOOT-241. Technique: partition. Oracle: specification.
#[test]
fn a_cluster_of_no_power_of_two_sectors_is_refused() {
    use atomos_fat::boot::Kind;
    for cluster in [1_000, 3 * 512, 128 * 1024] {
        assert!(matches!(
            fat::write(&[], small(20_000), &kind_format(Kind::Fat16, Some(cluster))),
            Err(Error::Cluster { bytes, sector: 512 }) if bytes == cluster
        ));
    }
}

/// Verifies: REQ-BOOT-241. Technique: boundary. Oracle: specification.
#[test]
fn fat12_asked_of_a_size_too_large_for_its_cluster_takes_a_larger_one() {
    use atomos_fat::boot::Kind;
    let laid = fat::write(&[], small(16_000), &kind_format(Kind::Fat12, None))
        .expect("a volume")
        .laid()
        .expect("in memory");
    let reader = atomos_fat::read::Reader::open(&laid, 0, laid.len() as u64).expect("readable");
    let geometry = reader.geometry();
    assert_eq!(geometry.kind, Kind::Fat12);
    assert!(geometry.cluster > 512, "{geometry:?}");
    assert!(geometry.clusters < 4_085, "{geometry:?}");
}

/// Verifies: REQ-BOOT-241. Technique: boundary. Oracle: specification.
#[test]
fn a_root_region_of_more_names_than_it_holds_and_a_directory_past_fat_s_entries_are_refused() {
    use atomos_fat::boot::Kind;
    let names: Vec<String> = (0..65_537).map(|index| format!("F{index:07}")).collect();
    // FAT12's and FAT16's root holds 512 entries, and a 513th is refused.
    let files: Vec<File<'_>> = names[..513]
        .iter()
        .map(|path| File {
            path,
            contents: &[],
        })
        .collect();
    assert!(matches!(
        fat::write(&files, small(4_000), &kind_format(Kind::Fat12, Some(512))),
        Err(Error::RootFull {
            entries: 513,
            most: 512
        })
    ));
    assert!(
        fat::write(
            &files[..512],
            small(4_000),
            &kind_format(Kind::Fat12, Some(512))
        )
        .is_ok()
    );
    // A directory holds 65,536 entries (fatgen103), and one more is refused.
    let files: Vec<File<'_>> = names
        .iter()
        .map(|path| File {
            path,
            contents: &[],
        })
        .collect();
    assert!(matches!(
        fat::write(&files, small(70_000), &kind_format(Kind::Fat32, Some(512))),
        Err(Error::Crowded { entries: 65_537 })
    ));
    assert!(
        fat::write(
            &files[..65_536],
            small(70_000),
            &kind_format(Kind::Fat32, Some(512))
        )
        .is_ok()
    );
    // Every other directory's `.` and `..` count among its entries.
    let below: Vec<String> = names[..65_535]
        .iter()
        .map(|name| format!("D/{name}"))
        .collect();
    let files: Vec<File<'_>> = below
        .iter()
        .map(|path| File {
            path,
            contents: &[],
        })
        .collect();
    assert!(matches!(
        fat::write(&files, small(70_000), &kind_format(Kind::Fat32, Some(512))),
        Err(Error::Crowded { entries: 65_537 })
    ));
    assert!(
        fat::write(
            &files[1..],
            small(70_000),
            &kind_format(Kind::Fat32, Some(512))
        )
        .is_ok()
    );
}

/// Verifies: REQ-BOOT-241. Technique: boundary. Oracle: specification.
#[test]
fn a_volume_of_some_megabytes_in_4096_byte_sectors_is_the_kind_its_clusters_make() {
    use atomos_fat::boot::Kind;
    // Ten mebibytes: FAT16 by fatgen103's size, but a cluster is a sector
    // at least, and 2,560 of them are FAT12's count.
    let format = Format {
        kind: None,
        cluster: None,
        label: *b"NO NAME    ",
        serial: 1,
        room: Room::Whole,
    };
    let layout = Layout {
        hidden: 256,
        sectors: 2_560,
        sector: Size::Bytes4096,
    };
    let laid = fat::write(&[], layout, &format)
        .expect("a volume")
        .laid()
        .expect("in memory");
    let reader = atomos_fat::read::Reader::open(&laid, 0, laid.len() as u64).expect("readable");
    assert_eq!(reader.geometry().kind, Kind::Fat12);
    assert_eq!(reader.geometry().cluster, 4_096);
}
