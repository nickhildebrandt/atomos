// SPDX-License-Identifier: Apache-2.0

//! The filesystem firmware reads.
//!
//! Every structural claim here is checked twice: once against what this writer
//! meant, and once — in the tests marked `#[ignore]`, which the `mechanism` stage
//! runs — against `mtools`, which is an implementation of FAT written by somebody
//! else. A boot sector whose numbers disagree with each other is a filesystem
//! some firmware mounts and others do not, and that is not a fault worth finding
//! on a machine.

use std::io::Write as _;
use std::path::Path;
use std::process::Command;

use atomos_image::fat::{self, Error, File};

/// Big enough to be FAT32 at all: the specification's floor is 65 525 clusters,
/// which at four kilobytes each is a little over 256 MiB.
const SECTORS: u32 = 768 * 1024 * 2;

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

fn mtools(arguments: &[&str]) -> String {
    let produced = Command::new(arguments[0])
        .args(&arguments[1..])
        .env("MTOOLS_SKIP_CHECK", "1")
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "{} could not be run: {}",
                arguments[0],
                atomos_journal::said(&error)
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
    let volume = fat::write(files, sectors)?;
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
    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)))
}

// --- what this writer means -------------------------------------------

#[test]
fn the_volume_is_exactly_the_size_it_was_asked_for() {
    let image = esp(b"MZ and the rest of a kernel image");
    assert_eq!(
        u32::try_from(image.len()).expect("a volume this size"),
        SECTORS * 512
    );
}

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
        let at = 32 * 512 + index * 4;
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
        SECTORS,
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
        let at = 32 * 512 + index * 4;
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
        SECTORS,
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
                path: "EFI/Linux/atomos_20261209T0130Z.efi",
                contents: b"MZ, a version",
            },
        ],
        SECTORS,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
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
                [atomos_init::esp::shared::DATE; 3],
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
    // EFI, BOOT, BOOTX64.EFI, Linux and the UKI, and the dots of three.
    assert_eq!(dated, 11);
    // 1980-01-01: the year from 1980 in the top seven bits, then the month
    // in four and the day in five.
    let date = atomos_init::esp::shared::DATE;
    assert_eq!((date >> 9, date >> 5 & 0xF, date & 0x1F), (0, 1, 1));
}

#[test]
fn the_same_contents_give_the_same_bytes() {
    // §13, and the reason the directories are walked in name order.
    assert_eq!(esp(b"one"), esp(b"one"));
}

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
    assert!(matches!(error, Error::BelowFat32 { .. }));
    assert!(
        error.to_string().contains("65525"),
        "{}",
        atomos_journal::said(&error)
    );
}

#[test]
fn a_volume_that_cannot_hold_what_is_on_it_says_so() {
    // The smallest volume FAT32 permits -- 65 525 clusters of four kilobytes,
    // its two tables and the reserved sectors -- and a file larger than the data
    // area it leaves.
    let smallest = 32 + 2 * 512 + 65_525 * 8;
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
        atomos_journal::said(&error)
    );
    assert!(
        !error.to_string().contains("FAT32 needs"),
        "a full volume is not one below FAT32's floor, and the message says which: {}",
        atomos_journal::said(&error)
    );
}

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
            atomos_journal::said(&error)
        );
    }
}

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
            atomos_journal::said(&error)
        );
    }
}

#[test]
#[ignore = "an oracle: needs mtools, and the mechanism stage runs it"]
fn mtools_reads_long_names_beside_their_aliases() {
    // Decision 0061: each version's UKI under `EFI/Linux/`, which takes a
    // long name, two of them sharing the first six letters of their alias,
    // beside the fallback path's 8.3 one.
    let first = b"MZ, the first version".to_vec();
    let second = vec![0x44; 9000];
    let image = write(
        &[
            File {
                path: "EFI/BOOT/BOOTX64.EFI",
                contents: b"MZ, the boot loader",
            },
            File {
                path: "EFI/Linux/atomos_20261209T0130Z.efi",
                contents: &first,
            },
            File {
                path: "EFI/Linux/atomos_20261210T0800Z+3-0.efi",
                contents: &second,
            },
        ],
        SECTORS,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let at = image_file("long", &image);
    let path = at.to_string_lossy().into_owned();
    let listing = mtools(&["mdir", "-i", &path, "::/EFI/Linux"]);
    for name in [
        "atomos_20261209T0130Z.efi",
        "atomos_20261210T0800Z+3-0.efi",
        "ATOMOS~1 EFI",
        "ATOMOS~2 EFI",
    ] {
        assert!(listing.contains(name), "{name}:\n{listing}");
    }
    // Each dated as mtools reads a date, FAT's epoch: the two UKIs, and
    // the directory's `.` and `..`.
    assert_eq!(listing.matches("1980-01-01   0:00").count(), 4, "{listing}");
    for (name, contents) in [
        ("atomos_20261209T0130Z.efi", &first),
        ("atomos_20261210T0800Z+3-0.efi", &second),
    ] {
        let produced = Command::new("mtype")
            .args(["-i", &path, &format!("::/EFI/Linux/{name}")])
            .env("MTOOLS_SKIP_CHECK", "1")
            .output()
            .expect("mtype");
        assert!(produced.status.success(), "{name}");
        assert_eq!(&produced.stdout, contents, "{name}");
    }
}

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
        atomos_journal::said(&error)
    );
}

#[test]
fn a_volume_of_no_sectors_at_all_is_refused_rather_than_divided_by() {
    let Err(error) = write(&[], 0) else {
        panic!("nothing is not a volume");
    };
    assert!(
        matches!(error, Error::BelowFat32 { .. }),
        "{}",
        atomos_journal::said(&error)
    );
}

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
        atomos_journal::said(&error)
    );
}

// --- what somebody else's implementation reads ------------------------

#[test]
#[ignore = "an oracle: needs mtools, and the mechanism stage runs it"]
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
    let produced = Command::new("mtype")
        .args(["-i", &path, "::/EFI/BOOT/BOOTX64.EFI"])
        .env("MTOOLS_SKIP_CHECK", "1")
        .output()
        .expect("mtype");
    assert!(produced.status.success());
    assert_eq!(produced.stdout, uki);
}

#[test]
#[ignore = "an oracle: needs mtools, and the mechanism stage runs it"]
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
    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let at = image_file("odd", &image);
    let path = at.to_string_lossy().into_owned();
    let information = mtools(&["minfo", "-i", &path]);
    assert!(information.contains("FAT32"), "{information}");
    let listing = mtools(&["mdir", "-i", &path, "::/EFI/BOOT"]);
    assert!(listing.contains("BOOTX64  EFI"), "{listing}");
}

#[test]
#[ignore = "an oracle: needs mtools, and the mechanism stage runs it"]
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

    let produced = Command::new("mtype")
        .args(["-i", &path, "::/EFI/ATOMOS/TARGET"])
        .env("MTOOLS_SKIP_CHECK", "1")
        .output()
        .expect("mtype");
    assert_eq!(produced.stdout, b"vm\n");

    // And the file whose chain crosses a cluster boundary, byte for byte.
    let produced = Command::new("mtype")
        .args(["-i", &path, "::/README.TXT"])
        .env("MTOOLS_SKIP_CHECK", "1")
        .output()
        .expect("mtype");
    assert_eq!(produced.stdout, vec![b'R'; 10 * 1024]);
}

// --- read back by a reader of its own ---------------------------------

/// FAT32 read as its specification says, written here rather than shared
/// with the writer: what the two agree on is then the format and not a
/// mistake they share. `mtools` asks the same of the volume where it is
/// installed; this asks it in every run.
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
    assert_eq!(volume.listed(volume.root).len(), 2, "EFI and README.TXT");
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

#[test]
fn a_volume_holds_exactly_as_much_as_it_has_clusters_for() {
    // What a tree needs, counted before anything is written: a directory of
    // exactly a cluster's 128 entries -- three directories, 123 files, `.`
    // and `..` -- takes one, and one of 129 takes two; on a volume each, a
    // file the rest of it to the byte fits, and a byte more does not.
    let smallest = 32 + 2 * 512 + 65_525 * 8;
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
            fat::write(&files, smallest).map(|_| ())
        };
        let Err(Error::Full { clusters, .. }) = written(&probe) else {
            panic!("three hundred megabytes do not fit");
        };
        let fits = (clusters as usize - 3 - theirs) * 4096;
        written(&probe[..fits]).unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        let Err(Error::Full { needed, .. }) = written(&probe[..=fits]) else {
            panic!("a byte more does not fit");
        };
        assert_eq!(needed, clusters + 1);
    }
}
