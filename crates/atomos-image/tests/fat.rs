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
use std::path::PathBuf;
use std::process::Command;

use atomos_image::fat::{self, Error, File};

/// Big enough to be FAT32 at all: the specification's floor is 65 525 clusters,
/// which at four kilobytes each is a little over 256 MiB.
const SECTORS: u32 = 768 * 1024 * 2;

/// An image on disk, for the tools that read one, removed when it goes out of
/// scope — including when an assertion fails, because a volume is 768 MiB and
/// a test that leaves one behind per failure fills a machine's `/tmp`.
struct Written(PathBuf);

impl std::ops::Deref for Written {
    type Target = PathBuf;
    fn deref(&self) -> &PathBuf {
        &self.0
    }
}

impl Drop for Written {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn written(name: &str, image: &[u8]) -> Written {
    let at = std::env::temp_dir().join(format!("atomos-fat-{name}-{}", std::process::id()));
    let mut file = std::fs::File::create(&at).expect("a writable file");
    file.write_all(image).expect("written");
    Written(at)
}

fn mtools(arguments: &[&str]) -> String {
    let produced = Command::new(arguments[0])
        .args(&arguments[1..])
        .env("MTOOLS_SKIP_CHECK", "1")
        .output()
        .unwrap_or_else(|error| panic!("{} could not be run: {error}", arguments[0]));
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
    .unwrap_or_else(|error| panic!("{error}"))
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
    assert!(error.to_string().contains("65525"), "{error}");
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
    assert!(matches!(error, Error::Full { .. }), "{error}");
    assert!(
        !error.to_string().contains("FAT32 needs"),
        "a full volume is not one below FAT32's floor, and the message says which: {error}"
    );
}

#[test]
fn a_name_firmware_would_not_find_is_refused() {
    for path in [
        "efi/boot/bootx64.efi",
        "EFI/BOOT/A-VERY-LONG-NAME.EFI",
        "EFI/BOOT/BOOTX64.EFII",
        "EFI/BOOT/BOOT.X64.EFI",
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
        assert!(matches!(error, Error::Name { .. }), "{path:?}: {error}");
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
    assert!(matches!(error, Error::Twice { .. }), "{error}");
}

#[test]
fn a_volume_of_no_sectors_at_all_is_refused_rather_than_divided_by() {
    let Err(error) = write(&[], 0) else {
        panic!("nothing is not a volume");
    };
    assert!(matches!(error, Error::BelowFat32 { .. }), "{error}");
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
    assert!(matches!(error, Error::Twice { .. }), "{error}");
}

// --- what somebody else's implementation reads ------------------------

#[test]
#[ignore = "needs mtools; the mechanism stage runs it where that is installed"]
fn mtools_reads_the_filesystem_and_finds_the_path_firmware_looks_for() {
    let uki = b"MZ, and then two hundred megabytes of kernel in the real thing";
    let at = written("mdir", &esp(uki));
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
#[ignore = "needs mtools; the mechanism stage runs it where that is installed"]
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
    .unwrap_or_else(|error| panic!("{error}"));
    let at = written("odd", &image);
    let path = at.to_string_lossy().into_owned();
    let information = mtools(&["minfo", "-i", &path]);
    assert!(information.contains("FAT32"), "{information}");
    let listing = mtools(&["mdir", "-i", &path, "::/EFI/BOOT"]);
    assert!(listing.contains("BOOTX64  EFI"), "{listing}");
}

#[test]
#[ignore = "needs mtools; the mechanism stage runs it where that is installed"]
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
    let at = written("tree", &image);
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
