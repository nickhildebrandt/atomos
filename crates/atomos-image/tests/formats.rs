// SPDX-License-Identifier: Apache-2.0

//! The disk formats beside qcow2 (Q-085): raw, fixed VHD, stream-optimised
//! VMDK.
//!
//! Each describes the same disk, so each is held to the same claim: read back,
//! it is the disk that was put in -- what the extents hold where they hold it,
//! and zeroes everywhere else. By a reader here for the structure, and by
//! `qemu-img`, which is how every hypervisor reads these formats, in the tests
//! marked `#[ignore]` that the `mechanism` stage runs (§7).

use std::io::{Cursor, Read as _};
use std::path::PathBuf;
use std::process::Command;

use atomos_image::sparse::{Disk, Extent};
use atomos_image::{raw, vhd, vmdk};

/// A disk of sixty-four mebibytes, in sectors.
const SECTORS: u64 = 64 * 1024 * 2;

/// Something at the front, something across a grain's edge in the middle, and
/// something at the very end, as a partition table has.
fn extents<'a>(front: &'a [u8], middle: &'a [u8], back: &'a [u8]) -> Vec<Extent<'a>> {
    vec![
        Extent {
            at: 0,
            bytes: front,
        },
        Extent {
            at: 10 * 65_536 - 1000,
            bytes: middle,
        },
        Extent {
            at: SECTORS * 512 - back.len() as u64,
            bytes: back,
        },
    ]
}

/// The disk as a guest sees it.
fn whole(extents: &[Extent<'_>]) -> Vec<u8> {
    let mut disk = vec![0u8; usize::try_from(SECTORS * 512).expect("it fits")];
    for extent in extents {
        let at = usize::try_from(extent.at).expect("it fits");
        disk[at..at + extent.bytes.len()].copy_from_slice(extent.bytes);
    }
    disk
}

/// The three pieces, with something in them that is not one byte repeated.
fn pieces() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let pattern = |length: usize, seed: u8| -> Vec<u8> {
        (0..length)
            .map(|index| {
                u8::try_from(index % 256)
                    .expect("a byte")
                    .wrapping_mul(31)
                    .wrapping_add(seed)
            })
            .collect()
    };
    (pattern(512, 1), pattern(200_000, 7), pattern(16_896, 3))
}

#[test]
fn a_raw_disk_is_the_disk_with_holes_where_nothing_is() {
    let (front, middle, back) = pieces();
    let extents = extents(&front, &middle, &back);
    let mut out = Cursor::new(Vec::new());
    let bytes = raw::write(
        &Disk {
            sectors: SECTORS,
            extents: &extents,
        },
        &mut out,
    )
    .expect("a disk");
    assert_eq!(bytes, SECTORS * 512);
    assert!(
        out.into_inner() == whole(&extents),
        "the disk, byte for byte"
    );
}

#[test]
fn a_vhd_is_the_raw_disk_and_its_footer() {
    let (front, middle, back) = pieces();
    let extents = extents(&front, &middle, &back);
    let disk = Disk {
        sectors: SECTORS,
        extents: &extents,
    };
    let mut out = Cursor::new(Vec::new());
    let bytes = vhd::write(&disk, [9; 16], &mut out).expect("a disk");
    let file = out.into_inner();
    assert_eq!(bytes, SECTORS * 512 + 512);
    assert_eq!(file.len() as u64, bytes);
    let (raw, footer) = file.split_at(file.len() - 512);
    assert!(raw == whole(&extents), "the disk, byte for byte");
    assert_eq!(footer, vhd::footer(SECTORS * 512, [9; 16]));
    assert_eq!(&footer[60..64], &2u32.to_be_bytes(), "fixed");
    assert_eq!(&footer[68..84], &[9; 16], "the identifier the caller gave");
}

/// A stream-optimised VMDK read back: every grain where its marker says, the
/// rest zeroes -- and every grain the tables point at is one that is there.
fn vmdk_read(file: &[u8]) -> Vec<u8> {
    let u32_at = |at: usize| u32::from_le_bytes(file[at..at + 4].try_into().expect("four"));
    let u64_at = |at: usize| u64::from_le_bytes(file[at..at + 8].try_into().expect("eight"));
    assert_eq!(&file[..4], b"KDMV");
    let sectors = u64_at(12);
    let mut disk = vec![0u8; usize::try_from(sectors * 512).expect("it fits")];
    let mut at = usize::try_from(u64_at(64) * 512).expect("it fits");
    let mut grains = Vec::new();
    loop {
        let value = u64_at(at);
        let size = u32_at(at + 8) as usize;
        if size == 0 {
            // A marker: the tables, the directory, the footer, or the end.
            let kind = u32_at(at + 12);
            if kind == 0 {
                break;
            }
            at += 512 + usize::try_from(value * 512).expect("it fits");
            continue;
        }
        let mut decoded = Vec::new();
        flate2::read::ZlibDecoder::new(&file[at + 12..at + 12 + size])
            .read_to_end(&mut decoded)
            .expect("a grain inflates");
        assert_eq!(decoded.len(), 65_536, "a whole grain");
        let lba = usize::try_from(value * 512).expect("it fits");
        disk[lba..lba + decoded.len()].copy_from_slice(&decoded);
        grains.push(u32::try_from(at / 512).expect("fits"));
        at = (at + 12 + size).next_multiple_of(512);
    }
    // Every grain is in a table, at the sector its marker is.
    let footer = file.len() - 1024;
    assert_eq!(
        &file[footer..footer + 4],
        b"KDMV",
        "the header again, at the end"
    );
    let directory = usize::try_from(
        u64::from_le_bytes(file[footer + 56..footer + 64].try_into().expect("eight")) * 512,
    )
    .expect("it fits");
    let tables = usize::try_from(sectors.div_ceil(128).div_ceil(512)).expect("fits");
    let mut pointed = Vec::new();
    for index in 0..tables {
        let table = u32_at(directory + index * 4) as usize * 512;
        if table == 0 {
            continue;
        }
        for entry in 0..512 {
            let grain = u32_at(table + entry * 4);
            if grain != 0 {
                pointed.push(grain);
            }
        }
    }
    pointed.sort_unstable();
    assert_eq!(
        pointed, grains,
        "the tables point at every grain and only at them"
    );
    disk
}

#[test]
fn a_vmdk_holds_every_grain_with_anything_in_it_and_tables_that_find_them() {
    let (front, middle, back) = pieces();
    let extents = extents(&front, &middle, &back);
    let disk = Disk {
        sectors: SECTORS,
        extents: &extents,
    };
    let mut file = Vec::new();
    let bytes = vmdk::write(&disk, "gw.vmdk", 0x1234_5678, &mut file).expect("a disk");
    assert_eq!(bytes, file.len() as u64);
    assert!(
        vmdk_read(&file) == whole(&extents),
        "the disk, byte for byte"
    );
    let description = String::from_utf8_lossy(&file[512..1024]);
    assert!(
        description.contains("createType=\"streamOptimized\""),
        "{description}"
    );
    assert!(description.contains("CID=12345678"), "{description}");
    assert!(
        description.contains("RW 131072 SPARSE \"gw.vmdk\""),
        "{description}"
    );
    // Far smaller than the disk: the grains of zeroes are not there.
    assert!(file.len() < 1 << 20, "{} bytes", file.len());

    // And the same disk twice is the same file (§13).
    let mut again = Vec::new();
    vmdk::write(&disk, "gw.vmdk", 0x1234_5678, &mut again).expect("a disk");
    assert!(again == file, "two writes of one disk differ");
}

/// A terabyte with something at each end, as a partition table has: the
/// largest sort of disk a virtual machine is given, nearly all of it nothing.
const LARGE: u64 = 2 << 30;

fn large_vmdk() -> Vec<u8> {
    let (front, _, back) = pieces();
    let extents = [
        Extent {
            at: 0,
            bytes: &front,
        },
        Extent {
            at: LARGE * 512 - back.len() as u64,
            bytes: &back,
        },
    ];
    let mut file = Vec::new();
    vmdk::write(
        &Disk {
            sectors: LARGE,
            extents: &extents,
        },
        "large.vmdk",
        1,
        &mut file,
    )
    .expect("a disk");
    file
}

#[test]
fn a_large_vmdk_has_grain_tables_only_where_something_is() {
    // Two tables of the thirty-two thousand a terabyte has, and nought in the
    // directory for every one between: the file holds the grains with
    // something in them. What writing it holds in memory is not asserted --
    // the old writer made this same file from a table for every grain, and a
    // test cannot weigh an allocation; the writer's comment is where that is
    // said.
    let file = large_vmdk();
    let u32_at = |at: usize| u32::from_le_bytes(file[at..at + 4].try_into().expect("four"));
    let footer = file.len() - 1024;
    let directory = usize::try_from(
        u64::from_le_bytes(file[footer + 56..footer + 64].try_into().expect("eight")) * 512,
    )
    .expect("it fits");
    let tables = usize::try_from(LARGE.div_ceil(128).div_ceil(512)).expect("fits");
    let pointing: Vec<usize> = (0..tables)
        .filter(|index| u32_at(directory + index * 4) != 0)
        .collect();
    assert_eq!(pointing, [0, tables - 1]);
    // The last grain of the last table, and the first of the first.
    let last = u32_at(directory + (tables - 1) * 4) as usize * 512;
    assert_ne!(u32_at(last + 511 * 4), 0);
    assert_eq!(u32_at(last), 0);
    let first = u32_at(directory) as usize * 512;
    assert_ne!(u32_at(first), 0);
    assert!(file.len() < 1 << 20, "{} bytes", file.len());
}

#[test]
fn a_disk_that_cannot_be_described_is_refused_by_every_format() {
    let bytes = vec![1u8; 1024];
    let past = [Extent {
        at: 0,
        bytes: &bytes,
    }];
    let disk = Disk {
        sectors: 1,
        extents: &past,
    };
    assert!(raw::write(&disk, &mut Cursor::new(Vec::new())).is_err());
    assert!(vhd::write(&disk, [0; 16], &mut Cursor::new(Vec::new())).is_err());
    assert!(vmdk::write(&disk, "x", 1, &mut Vec::new()).is_err());
    let large = Disk {
        sectors: (vhd::LARGEST / 512) + 2048,
        extents: &[],
    };
    assert!(matches!(
        vhd::write(&large, [0; 16], &mut Cursor::new(Vec::new())),
        Err(vhd::Error::TooLarge { .. })
    ));
}

// --- the oracle --------------------------------------------------------

/// Each format on disk, for the tool that reads them, in a directory of the
/// test's own: the disk, the directory, and each file.
fn files(name: &str) -> (Vec<u8>, tempfile::TempDir, Vec<(&'static str, PathBuf)>) {
    let (front, middle, back) = pieces();
    let extents = extents(&front, &middle, &back);
    let disk = Disk {
        sectors: SECTORS,
        extents: &extents,
    };
    let temporary = tempfile::Builder::new()
        .prefix(&format!("atomos-formats-{name}-"))
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let base = temporary.path().join("disk");
    let raw_at = base.with_extension("img");
    raw::write(
        &disk,
        &mut std::fs::File::create(&raw_at).expect("a writable file"),
    )
    .expect("written");
    let vhd_at = base.with_extension("vhd");
    vhd::write(
        &disk,
        [5; 16],
        &mut std::fs::File::create(&vhd_at).expect("a writable file"),
    )
    .expect("written");
    let vmdk_at = base.with_extension("vmdk");
    vmdk::write(
        &disk,
        "disk.vmdk",
        7,
        &mut std::fs::File::create(&vmdk_at).expect("a writable file"),
    )
    .expect("written");
    (
        whole(&extents),
        temporary,
        vec![("raw", raw_at), ("vpc", vhd_at), ("vmdk", vmdk_at)],
    )
}

fn qemu_img(arguments: &[&str]) -> (bool, String) {
    let found = Command::new("qemu-img")
        .args(arguments)
        .output()
        .expect("qemu-img runs");
    (
        found.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&found.stdout),
            String::from_utf8_lossy(&found.stderr)
        ),
    )
}

#[test]
#[ignore = "an oracle: needs qemu-img, and the mechanism stage runs it"]
fn qemu_img_reads_every_format_as_the_disk_that_was_written() {
    let (expected, _directory, files) = files("read");
    for (format, at) in &files {
        let path = at.to_str().expect("a path");
        let (ok, said) = qemu_img(&["info", "-f", format, path]);
        assert!(ok, "{format}: {said}");
        assert!(said.contains("virtual size: 64 MiB"), "{format}: {said}");
        if *format == "vmdk" {
            assert!(said.contains("streamOptimized"), "{said}");
            let (ok, said) = qemu_img(&["check", "-f", format, path]);
            assert!(ok && said.contains("No errors"), "{format}: {said}");
        }
        let converted = at.with_extension(format!("{format}.raw"));
        let (ok, said) = qemu_img(&[
            "convert",
            "-f",
            format,
            "-O",
            "raw",
            path,
            converted.to_str().expect("a path"),
        ]);
        assert!(ok, "{format}: {said}");
        let read = std::fs::read(&converted).expect("the converted disk");
        assert!(read == expected, "{format} does not read back as the disk");
    }

    // A terabyte of nothing between two ends, as a hypervisor reads it:
    // consistent, and with data where the ends are and nowhere else.
    let large = tempfile::Builder::new()
        .prefix("atomos-large-")
        .suffix(".vmdk")
        .tempfile_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a file of the test's own");
    std::fs::write(large.path(), large_vmdk()).expect("written");
    let path = large.path().to_str().expect("a path");
    let (checked, said) = qemu_img(&["check", "-f", "vmdk", path]);
    let (mapped, map) = qemu_img(&["map", "--output=json", "-f", "vmdk", path]);
    assert!(checked && said.contains("No errors"), "{said}");
    assert!(mapped, "{map}");
    let data: Vec<&str> = map
        .lines()
        .filter(|line| line.contains("\"data\": true"))
        .collect();
    assert_eq!(data.len(), 2, "{map}");
    assert!(data[0].contains("\"start\": 0,"), "{map}");
    assert!(
        data[1].contains(&format!("\"start\": {},", LARGE * 512 - 65_536)),
        "{map}"
    );
}

#[test]
fn a_disk_whose_extents_end_early_is_zeroes_to_its_end_through_any_sink() {
    use atomos_image::sparse::Stretch;
    let front = [7u8; 512];
    let only = [Extent {
        at: 0,
        bytes: &front,
    }];
    let disk = Disk {
        sectors: 4,
        extents: &only,
    };
    assert_eq!(
        disk.stretches(),
        [Stretch::Bytes(&front), Stretch::Zeroes(3 * 512)]
    );
    // A sink behind a box, as the outputs hand one over, is set to the
    // disk's length as the file itself would be.
    let mut boxed = Box::new(Cursor::new(Vec::new()));
    assert_eq!(raw::write(&disk, &mut boxed).unwrap(), 4 * 512);
    let written = boxed.into_inner();
    assert_eq!(written.len(), 4 * 512);
    assert_eq!(written[..512], front);
    assert!(written[512..].iter().all(|&byte| byte == 0));
}
