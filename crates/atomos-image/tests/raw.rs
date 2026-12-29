// SPDX-License-Identifier: Apache-2.0

//! The one image every hypervisor imports (Q-427, decision 0141 as amended):
//! the disk as a sparse raw file, and the flat VMDK descriptor VMware reads
//! it through.
//!
//! The raw file is held to the claim every disk is: read back, it is the disk
//! that was put in -- what the extents hold where they hold it, and zeroes
//! everywhere else -- and on a file system it takes only what the extents
//! hold, its allocation measured. The descriptor is held to the format's own
//! grammar (*Virtual Disk Format 1.1*): one `FLAT` extent that names the raw
//! file and counts its exact size. Both are read by `qemu-img`, an
//! independent reader of both formats, in the tests marked `#[ignore]` that
//! the `mechanism` stage runs (§7): the disk QEMU reads through the
//! descriptor is the raw file, byte for byte.

mod common;

use std::io::Cursor;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use atomos_image::sparse::{Disk, Extent};
use atomos_image::{raw, vmdk};

use common::qemu_img;

/// A disk of sixty-four mebibytes, in sectors.
const SECTORS: u64 = 64 * 1024 * 2;

/// Something at the front, something across a cluster's edge in the middle,
/// and something at the very end, as a partition table has.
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

/// The disk of [`pieces`] written as a raw file `disk.img` in `at`, and its
/// descriptor `disk.vmdk` beside it, as the installer writes a virtual
/// machine's disk: the disk as a guest sees it, and both files.
fn written(at: &Path) -> (Vec<u8>, PathBuf, PathBuf) {
    let (front, middle, back) = pieces();
    let extents = extents(&front, &middle, &back);
    let disk = Disk {
        sectors: SECTORS,
        extents: &extents,
    };
    let raw_at = at.join("disk.img");
    raw::write(
        &disk,
        &mut std::fs::File::create(&raw_at).expect("a writable file"),
    )
    .expect("written");
    let descriptor_at = at.join("disk.vmdk");
    std::fs::write(
        &descriptor_at,
        vmdk::descriptor(&disk, "disk.img", 0x1234_5678).expect("a descriptor"),
    )
    .expect("written");
    (whole(&extents), raw_at, descriptor_at)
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
fn a_raw_disk_s_file_takes_only_what_its_extents_hold() {
    // Measured, not assumed: what the file system allocated for the file
    // (its blocks, as `du` counts them) against what was written into it.
    // The extents hold 217 408 bytes of a disk of 64 MiB; each may round up
    // to the file system's block at either end, and a file system may
    // allocate a little ahead, which a quarter of a mebibyte for each extent
    // more than covers -- the holes between them, 63.5 MiB, never. (No
    // floor: a file system that compresses stores less than was written.)
    let temporary = atomos_testkit::directory!();
    let (expected, raw_at, _) = written(temporary.path());
    let metadata = std::fs::metadata(&raw_at).expect("written");
    assert_eq!(metadata.len(), SECTORS * 512, "the disk's length");
    let (front, middle, back) = pieces();
    let held = (front.len() + middle.len() + back.len()) as u64;
    let allocated = metadata.blocks() * 512;
    assert!(
        allocated <= held + 3 * (256 << 10),
        "{allocated} bytes allocated for {held} bytes written into a disk of {}",
        metadata.len()
    );
    // And what is read from it is the disk, holes and all.
    assert!(
        std::fs::read(&raw_at).expect("read") == expected,
        "the disk, byte for byte"
    );
}

/// The extents a descriptor describes, as a reader of the format reads its
/// extent description: each line of access, size in sectors, type, quoted
/// file name and offset -- the size and the name of each.
fn extents_of(descriptor: &str) -> Vec<(u64, String)> {
    descriptor
        .lines()
        .filter(|line| line.starts_with("RW ") || line.starts_with("RDONLY "))
        .map(|line| {
            let mut fields = line.splitn(4, ' ');
            let (_, size, kind, rest) = (
                fields.next(),
                fields.next().expect("a size"),
                fields.next().expect("a type"),
                fields.next().expect("a file and an offset"),
            );
            assert_eq!(kind, "FLAT", "{line}");
            let (name, offset) = rest
                .strip_prefix('"')
                .and_then(|rest| rest.rsplit_once("\" "))
                .expect("a quoted name, then an offset");
            assert_eq!(offset, "0", "{line}");
            (size.parse().expect("sectors"), name.to_owned())
        })
        .collect()
}

#[test]
fn the_descriptor_names_the_raw_file_and_its_exact_size() {
    let temporary = atomos_testkit::directory!();
    let (_, raw_at, descriptor_at) = written(temporary.path());
    let descriptor = std::fs::read_to_string(&descriptor_at).expect("text");
    assert_eq!(
        extents_of(&descriptor),
        [(
            std::fs::metadata(&raw_at).expect("written").len() / 512,
            "disk.img".to_owned()
        )],
        "{descriptor}"
    );
}

#[test]
fn the_descriptor_is_a_flat_vmdk_s_as_the_format_writes_it() {
    // The whole file, as *Virtual Disk Format 1.1* lays a descriptor out:
    // its header of keys, a monolithic flat disk of no parent; its one
    // extent, read and written, of the disk's sectors, flat in the file it
    // names from its start; and the disk database, the geometry of a disk on
    // a SCSI adapter -- 255 heads, 63 sectors a track, and the cylinders
    // they leave of 64 MiB. Nothing in it is drawn or the moment's: written
    // twice, it is the same text.
    let disk = Disk {
        sectors: SECTORS,
        extents: &[],
    };
    let descriptor = vmdk::descriptor(&disk, "runner.img", 0x0a1b_2c3d).expect("a descriptor");
    assert_eq!(
        descriptor,
        "# Disk DescriptorFile\n\
         version=1\n\
         encoding=\"UTF-8\"\n\
         CID=0a1b2c3d\n\
         parentCID=ffffffff\n\
         createType=\"monolithicFlat\"\n\
         \n\
         # Extent description\n\
         RW 131072 FLAT \"runner.img\" 0\n\
         \n\
         # The Disk Data Base\n\
         #DDB\n\
         \n\
         ddb.virtualHWVersion = \"4\"\n\
         ddb.geometry.cylinders = \"8\"\n\
         ddb.geometry.heads = \"255\"\n\
         ddb.geometry.sectors = \"63\"\n\
         ddb.adapterType = \"lsilogic\"\n"
    );
    assert_eq!(
        vmdk::descriptor(&disk, "runner.img", 0x0a1b_2c3d).expect("a descriptor"),
        descriptor
    );
}

#[test]
fn a_disk_that_cannot_be_described_is_refused_by_the_raw_writer() {
    let bytes = vec![1u8; 1024];
    let past = [Extent {
        at: 0,
        bytes: &bytes,
    }];
    let disk = Disk {
        sectors: 1,
        extents: &past,
    };
    assert!(matches!(
        raw::write(&disk, &mut Cursor::new(Vec::new())),
        Err(raw::Error::Disk(atomos_image::sparse::Error::OutOfRange {
            at: 0,
            length: 1024,
            bytes: 512
        }))
    ));
    assert!(matches!(
        vmdk::descriptor(&disk, "disk.img", 1),
        Err(vmdk::Error::Disk(atomos_image::sparse::Error::OutOfRange {
            at: 0,
            length: 1024,
            bytes: 512
        }))
    ));
}

#[test]
fn a_disk_whose_extents_end_early_is_zeroes_to_its_end() {
    let front = [7u8; 512];
    let only = [Extent {
        at: 0,
        bytes: &front,
    }];
    let disk = Disk {
        sectors: 4,
        extents: &only,
    };
    // The sink is set to the disk's length, as the file itself would be.
    let mut out = Cursor::new(Vec::new());
    assert_eq!(raw::write(&disk, &mut out).expect("written"), 4 * 512);
    let written = out.into_inner();
    assert_eq!(written.len(), 4 * 512);
    assert_eq!(written[..512], front);
    assert!(written[512..].iter().all(|&byte| byte == 0));
}

// --- the oracle --------------------------------------------------------

#[test]
#[ignore = "an oracle: needs qemu-img, and the mechanism stage runs it"]
fn qemu_img_reads_the_raw_disk_and_through_its_descriptor_the_same_disk() {
    let temporary = atomos_testkit::directory!();
    let (expected, raw_at, descriptor_at) = written(temporary.path());
    let (raw_path, descriptor_path) = (
        raw_at.to_str().expect("a path"),
        descriptor_at.to_str().expect("a path"),
    );
    // The descriptor, as QEMU's VMDK driver reads it: a monolithic flat
    // disk of 64 MiB, its one extent the raw file beside it, flat.
    let (ok, said) = qemu_img(&["info", "--output=json", "-f", "vmdk", descriptor_path]);
    assert!(ok, "{said}");
    for wanted in [
        "\"virtual-size\": 67108864".to_owned(),
        "\"create-type\": \"monolithicFlat\"".to_owned(),
        "\"cid\": 305419896".to_owned(),
        format!("\"filename\": \"{raw_path}\""),
        "\"format\": \"FLAT\"".to_owned(),
    ] {
        assert!(said.contains(&wanted), "{wanted} in:\n{said}");
    }
    // What QEMU reads through it is the raw file, byte for byte, and both
    // the disk that was written.
    let (ok, said) = qemu_img(&[
        "compare",
        "-f",
        "vmdk",
        "-F",
        "raw",
        descriptor_path,
        raw_path,
    ]);
    assert!(ok && said.contains("Images are identical"), "{said}");
    let converted = raw_at.with_extension("by-qemu.raw");
    let (ok, said) = qemu_img(&[
        "convert",
        "-f",
        "vmdk",
        "-O",
        "raw",
        descriptor_path,
        converted.to_str().expect("a path"),
    ]);
    assert!(ok, "{said}");
    assert!(
        std::fs::read(&converted).expect("converted") == expected,
        "the disk read through the descriptor"
    );
    // The raw file, as QEMU maps it: data where the three extents are, and
    // nowhere else -- the holes it reads as zeroes without reading.
    let (ok, map) = qemu_img(&["map", "--output=json", "-f", "raw", raw_path]);
    assert!(ok, "{map}");
    let data = map
        .lines()
        .filter(|line| line.contains("\"data\": true"))
        .count();
    assert!((1..=3).contains(&data), "{map}");
    assert!(
        map.lines().any(|line| line.contains("\"data\": false")),
        "no hole:\n{map}"
    );
}
