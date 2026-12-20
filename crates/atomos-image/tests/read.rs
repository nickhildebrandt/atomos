// SPDX-License-Identifier: Apache-2.0

//! Reading the UKI back out of what a build wrote, as `atomos test <image>`
//! does with an image it is handed.
//!
//! Each disk format is held to one claim: the UKI a disk was written with is
//! what is read back off it -- through the format, the partition table and
//! FAT32 -- byte for byte. What is no image, or one this reader must not guess
//! at, is refused by name and never read wrong, and what a file says about
//! itself does not make the reader allocate without bound or go round a loop.
//! In the test marked `#[ignore]` that the `mechanism` stage runs, the same
//! disk as `qemu-img` writes each format -- another implementation's layout of
//! it -- reads the same.

mod common;

use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::Command;

use atomos_image::disk::{self, Data, Layout};
use atomos_image::read::Format;
use atomos_image::sector::Size;
use atomos_image::sparse::Disk;
use atomos_image::{qcow2, raw, read, vhd, vmdk};

use common::guid;

/// A UKI as far as the reader is concerned: what a PE file begins with, and
/// enough after it to cross clusters, grains and a FAT chain of many links,
/// not one byte repeated.
fn uki() -> Vec<u8> {
    let mut uki: Vec<u8> = (0..1_234_567u32)
        .map(|n| u8::try_from((n % 251) ^ ((n >> 11) & 0xff)).expect("a byte"))
        .collect();
    uki[..2].copy_from_slice(b"MZ");
    uki
}

/// Where what was read first differs from what was written, if it does: for
/// a failure that says so rather than printing a megabyte twice.
fn differs(read: &[u8], written: &[u8]) -> Option<usize> {
    read.iter()
        .zip(written)
        .position(|(one, other)| one != other)
        .or_else(|| (read.len() != written.len()).then(|| read.len().min(written.len())))
}

/// A place for one test's files, gone when the test is.
fn place(name: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(&format!("atomos-read-{name}-"))
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own")
}

const FORMATS: [Format; 4] = [Format::Qcow2, Format::Raw, Format::Vhd, Format::Vmdk];

/// The disk of a machine with one pool and `uki` on its ESP, as `format`.
fn disk_file(at: &Path, format: Format, uki: &[u8]) -> PathBuf {
    disk_beside(at, format, uki, &[])
}

/// [`disk_file`], `beside` the UKI on its ESP.
fn disk_beside(
    at: &Path,
    format: Format,
    uki: &[u8],
    beside: &[atomos_image::fat::File<'_>],
) -> PathBuf {
    disk_in(at, (format, Size::Bytes512), uki, beside)
}

/// [`disk_beside`], laid out in sectors of `sector`'s size.
fn disk_in(
    at: &Path,
    (format, sector): (Format, Size),
    uki: &[u8],
    beside: &[atomos_image::fat::File<'_>],
) -> PathBuf {
    let layout = Layout {
        sector,
        guid: guid(0),
        esp: guid(1),
        uki,
        beside,
        system: None,
        data: vec![Data {
            name: "data".to_owned(),
            bytes: 64 << 20,
            guid: guid(2),
        }],
        whole: None,
    };
    let laid = disk::lay_out(&layout).expect("laid out");
    let extents = laid.extents();
    let disk = Disk {
        sectors: laid.bytes() / 512,
        extents: &extents,
    };
    let path = at.join(format!("disk-{}.{format:?}", sector.bytes()).to_ascii_lowercase());
    let mut file = File::create(&path).expect("a writable file");
    match format {
        Format::Qcow2 => drop(qcow2::write(&disk, &mut file).expect("written")),
        Format::Raw => drop(raw::write(&disk, &mut file).expect("written")),
        Format::Vhd => drop(vhd::write(&disk, [5; 16], &mut file).expect("written")),
        Format::Vmdk => drop(vmdk::write(&disk, "disk.vmdk", 7, &mut file).expect("written")),
        Format::Uki => unreachable!("a UKI is not a disk"),
    }
    path
}

/// Overwrite the file at `at` with `bytes`.
fn patch(path: &Path, at: u64, bytes: &[u8]) {
    use std::io::{Seek as _, SeekFrom, Write as _};
    let mut file = File::options().write(true).open(path).expect("the file");
    file.seek(SeekFrom::Start(at)).expect("seeks");
    file.write_all(bytes).expect("written");
}

/// What the file holds at `at`.
fn peek<const N: usize>(path: &Path, at: u64) -> [u8; N] {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let mut file = File::open(path).expect("the file");
    file.seek(SeekFrom::Start(at)).expect("seeks");
    let mut bytes = [0u8; N];
    file.read_exact(&mut bytes).expect("read");
    bytes
}

/// Why the file is refused, which must say which file it was.
fn refused(path: &Path) -> read::Error {
    let error = read::image(path)
        .err()
        .unwrap_or_else(|| panic!("{} is read", path.display()));
    assert!(
        error.to_string().starts_with(&path.display().to_string()),
        "the error names the file: {}",
        atomos_journal::said(&error)
    );
    error
}

#[test]
fn a_uki_is_read_as_it_is() {
    let temporary = place("uki");
    let at = temporary.path();
    let uki = uki();
    let path = at.join("image.efi");
    std::fs::write(&path, &uki).expect("written");
    let read = read::image(&path).expect("read");
    assert_eq!(read.format, Format::Uki);
    assert_eq!(differs(&read.uki, &uki), None);
    assert_eq!(read.started, None, "a UKI is started by what holds it");
    assert!(read.partitions.is_empty(), "a UKI has no table");
}

/// A source that holds `start` and fails every read past it, as a file cut
/// off by its device does.
struct CutOff {
    start: std::io::Cursor<Vec<u8>>,
}

impl std::io::Read for CutOff {
    fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
        let length = u64::try_from(self.start.get_ref().len()).expect("a length");
        if self.start.position() >= length {
            return Err(std::io::Error::other("the device went away"));
        }
        self.start.read(into)
    }
}

impl std::io::Seek for CutOff {
    fn seek(&mut self, to: std::io::SeekFrom) -> std::io::Result<u64> {
        self.start.seek(to)
    }
}

#[test]
fn a_uki_that_cannot_be_read_to_its_end_is_refused_by_its_name() {
    let path = Path::new("/somewhere/image.efi");
    let refused = read::from_reader(
        CutOff {
            start: std::io::Cursor::new(b"MZ\x90\x00".to_vec()),
        },
        1 << 20,
        path,
    )
    .expect_err("cut off");
    let said = refused.to_string();
    assert!(
        matches!(&refused, read::Error::Io { path: named, .. } if named == path),
        "{said}"
    );
    assert!(said.contains("/somewhere/image.efi"), "{said}");
}

#[test]
fn the_uki_on_a_disk_is_read_back_out_of_every_format_byte_for_byte() {
    let temporary = place("formats");
    let at = temporary.path();
    let uki = uki();
    for format in FORMATS {
        let path = disk_file(at, format, &uki);
        let read = read::image(&path)
            .unwrap_or_else(|error| panic!("{format:?}: {}", atomos_journal::said(&error)));
        assert_eq!(read.format, format, "what the file is");
        assert_eq!(
            differs(&read.uki, &uki),
            None,
            "{format:?}: another UKI was read back"
        );
        assert_eq!(read.started, None, "the firmware starts it itself");
    }
    // An empty file is a file on FAT too: the firmware would find nothing to
    // start, and the reader says it found nothing.
    let path = disk_file(at, Format::Qcow2, b"");
    assert_eq!(read::image(&path).expect("read").uki, b"");
}

#[test]
fn on_a_disk_with_a_system_in_its_slot_the_newest_version_s_uki_is_read() {
    // Decision 0061: systemd-boot at the fallback path, each version's UKI
    // under `EFI/Linux/`, one an update wrote with its boots counted.
    let image = vec![5; 2 * atomos_image::verity::BLOCK];
    let held = atomos_image::verity::write(&image, [1; 32], [2; 16]).expect("held");
    let (first, newer) = (uki(), b"MZ, the newer version".to_vec());
    let beside = [
        atomos_image::fat::File {
            path: "EFI/Linux/atomos_20261210T0800Z+3-0.efi",
            contents: &newer,
        },
        atomos_image::fat::File {
            path: "EFI/Linux/another.efi",
            contents: b"MZ, not atomos's",
        },
    ];
    let mut layout = Layout {
        sector: Size::Bytes512,
        guid: guid(0),
        esp: guid(1),
        uki: &first,
        beside: &[],
        system: Some(disk::System {
            image: &image,
            verity: &held.partition,
            held: held.verity,
            version: "20261209T0130Z",
            loader: b"MZ, systemd-boot",
            proof: None,
        }),
        data: Vec::new(),
        whole: None,
    };
    let place = place("versions");
    let read_back = |layout: &Layout<'_>, name: &str| {
        let path = place.path().join(name);
        disk::write(layout, &mut File::create(&path).expect("a file")).expect("a disk");
        read::image(&path).expect("read")
    };
    // Each with the version it is and what starts it, systemd-boot at the
    // fallback path: what a disk that starts it elsewhere holds as well.
    let one = read_back(&layout, "one.qcow2");
    assert!(differs(&one.uki, &first).is_none());
    assert_eq!(
        one.started,
        Some(read::Started {
            version: "20261209T0130Z".to_owned(),
            name: "atomos_20261209T0130Z.efi".to_owned(),
            loader: b"MZ, systemd-boot".to_vec(),
        })
    );
    // An update not yet started, its three tries all left, beside a version
    // that counts no boots: ranked below it, as systemd-boot 257 ranks an
    // uncounted entry of the same version -- every UKI of atomos's says
    // Debian's -- above a counted one. The reason the writer gives the
    // version that runs boots to count before it puts an update in place
    // (`atomos_update::esp::Esp::ranked_below`).
    layout.beside = &beside;
    let two = read_back(&layout, "two.qcow2");
    assert!(differs(&two.uki, &first).is_none());
    let started = two.started.expect("started by systemd-boot");
    assert_eq!(
        (started.version.as_str(), started.name.as_str()),
        ("20261209T0130Z", "atomos_20261209T0130Z.efi")
    );
    // An update with no tries left, which never completed a boot: ranked
    // last, so the version before is the one the machine starts.
    let spent = [atomos_image::fat::File {
        path: "EFI/Linux/atomos_20261210T0800Z+0-3.EFI",
        contents: &newer,
    }];
    layout.beside = &spent;
    let three = read_back(&layout, "three.qcow2");
    assert!(
        differs(&three.uki, &first).is_none(),
        "the spent update was read"
    );
    assert_eq!(
        three.started.map(|started| started.name).as_deref(),
        Some("atomos_20261209T0130Z.efi")
    );
    // A newer version marked good, counting no boots: the newest of those
    // that count none, the one the machine starts.
    let blessed = [atomos_image::fat::File {
        path: "EFI/Linux/atomos_20261210T0800Z.efi",
        contents: &newer,
    }];
    layout.beside = &blessed;
    let four = read_back(&layout, "four.qcow2");
    assert_eq!(four.uki, newer);
    assert_eq!(
        four.started.map(|started| started.name).as_deref(),
        Some("atomos_20261210T0800Z.efi")
    );
}

#[test]
fn on_an_esp_shared_with_another_system_the_version_atomos_put_there_is_read() {
    // Decision 0061, stage 3: `atomos install --beside` writes `EFI/Linux`
    // as the eight-and-three `LINUX`, with no long name, and systemd-boot
    // under `EFI/atomos/` -- the fallback path stays the other system's.
    // Their loader is no UKI; the version's is what the disk starts, by
    // atomos's systemd-boot.
    let temporary = place("beside");
    let theirs = b"MZ, the other system's boot loader";
    let path = disk_file(temporary.path(), Format::Raw, theirs);
    let (esp, sectors) = disk::place(&[], Size::Bytes512).esp;
    let file = File::options()
        .read(true)
        .write(true)
        .open(&path)
        .expect("the disk");
    let mut shared =
        atomos_init::esp::shared::Shared::open(&file, esp * 512, sectors * 512).expect("their ESP");
    let ours = uki();
    shared
        .put(&disk::boot_image("20261209T0130Z"), &ours)
        .expect("the version's UKI");
    shared
        .put(disk::BESIDE_LOADER, b"MZ, atomos's systemd-boot")
        .expect("atomos's loader");
    let read = read::image(&path).expect("read");
    assert_eq!(differs(&read.uki, &ours), None, "their loader was read");
    assert_eq!(
        read.started,
        Some(read::Started {
            version: "20261209T0130Z".to_owned(),
            name: "atomos_20261209T0130Z.efi".to_owned(),
            loader: b"MZ, atomos's systemd-boot".to_vec(),
        })
    );
    // Their loader at the fallback path: the firmware starts atomos only by
    // a boot entry naming its own on the ESP, by its number, GUID, first
    // sector and size -- what `atomos test` gives the firmware it starts
    // this disk in.
    let mut front = vec![0u8; 34 * 512];
    std::os::unix::fs::FileExt::read_exact_at(&file, &mut front, 0).expect("its table");
    let held = atomos_image::gpt::read(&front, Size::Bytes512)
        .expect("a table")
        .held();
    let partition = held
        .iter()
        .find(|held| held.kind == atomos_image::gpt::Kind::EfiSystem.guid())
        .expect("the ESP");
    assert_eq!(
        read.entry,
        Some(atomos_image::load_option::LoadOption::atomos(
            &[],
            atomos_image::load_option::HardDrive::of_a_gpt(
                partition.number,
                partition.guid,
                esp,
                sectors
            ),
            atomos_image::load_option::LOADER,
        ))
    );
    // The fallback path atomos's own, the systemd-boot under EFI/atomos/
    // there too: the firmware starts it by itself, and no entry is given.
    shared
        .put(disk::BOOT_FILE, b"MZ, atomos's systemd-boot")
        .expect("atomos's loader at the fallback path");
    assert_eq!(read::image(&path).expect("read").entry, None);
    // And a disk whose fallback path atomos owns from the start, as a build
    // writes one, none either.
    assert_eq!(
        read::image(&disk_file(temporary.path(), Format::Qcow2, &ours))
            .expect("read")
            .entry,
        None
    );
}

#[test]
fn what_is_no_image_is_refused_by_what_it_lacks() {
    let temporary = place("nothing");
    let at = temporary.path();
    let text = at.join("notes.txt");
    std::fs::write(&text, "not a disk\n".repeat(200)).expect("written");
    says(&refused(&text), "no GPT");

    let empty = at.join("empty");
    std::fs::write(&empty, b"").expect("written");
    assert!(matches!(read::image(&empty), Err(read::Error::Io { .. })));

    // A disk whose only partition of the ESP's type is now another type: what
    // the firmware looks for is not there, wherever the UKI's bytes are.
    let raw = disk_file(at, Format::Raw, &uki());
    let first_entry = 2 * 512;
    patch(&raw, first_entry, &guid(9).bytes());
    says(&refused(&raw), "no EFI System Partition");

    // A disk whose ESP holds no boot file.
    let raw = disk_file(at, Format::Raw, &uki());
    let (esp, _) = disk::place(&[], Size::Bytes512).esp;
    let boot: [u8; 512] = peek(&raw, esp * 512);
    let reserved = u64::from(u16::from_le_bytes([boot[14], boot[15]]));
    let tables =
        u64::from(boot[16]) * u64::from(u32::from_le_bytes(boot[36..40].try_into().expect("four")));
    let root = (esp + reserved + tables) * 512;
    let mut entry: [u8; 32] = peek(&raw, root);
    assert_eq!(
        &entry[..11],
        b"EFI        ",
        "the root directory's first entry"
    );
    entry[..11].copy_from_slice(b"LINUX      ");
    patch(&raw, root, &entry);
    says(&refused(&raw), "no EFI/BOOT/BOOTX64.EFI");
}

#[test]
fn what_this_does_not_read_is_refused_by_name_rather_than_read_wrong() {
    let temporary = place("unread");
    let at = temporary.path();
    let uki = uki();

    let vhd = disk_file(at, Format::Vhd, &uki);
    let length = std::fs::metadata(&vhd).expect("there").len();
    patch(&vhd, length - 512 + 60, &3u32.to_be_bytes());
    assert!(
        refused(&vhd).to_string().contains("a VHD of type 3"),
        "a dynamic VHD"
    );

    let with_backing = disk_file(at, Format::Qcow2, &uki);
    patch(&with_backing, 8, &4096u64.to_be_bytes());
    says(&refused(&with_backing), "backing file");

    // Extended second-level entries, which are twice as long.
    let extended = disk_file(at, Format::Qcow2, &uki);
    patch(&extended, 72, &(1u64 << 4).to_be_bytes());
    says(&refused(&extended), "features this does not read (0x10)");

    let compressed = disk_file(at, Format::Qcow2, &uki);
    let l1_at = u64::from_be_bytes(peek(&compressed, 40));
    let l2_at = u64::from_be_bytes(peek(&compressed, l1_at)) & 0x00ff_ffff_ffff_fe00;
    let first = u64::from_be_bytes(peek(&compressed, l2_at));
    assert_ne!(first, 0, "the partition table's cluster is in the file");
    patch(&compressed, l2_at, &(first | 1 << 62).to_be_bytes());
    says(&refused(&compressed), "compressed qcow2 cluster");

    let monolithic = disk_file(at, Format::Vmdk, &uki);
    let flags = u32::from_le_bytes(peek(&monolithic, 8));
    patch(&monolithic, 8, &(flags & !(1 << 16)).to_le_bytes());
    says(&refused(&monolithic), "not stream-optimised");
}

#[test]
fn what_a_file_says_of_itself_does_not_make_the_reader_allocate_or_go_round() {
    let temporary = place("hostile");
    let at = temporary.path();
    let uki = uki();

    // A first table of four billion entries: 32 GiB, were it believed.
    let huge = disk_file(at, Format::Qcow2, &uki);
    patch(&huge, 36, &u32::MAX.to_be_bytes());
    says(&refused(&huge), "first table of");

    // A grain said to be four gibibytes compressed.
    let vmdk = disk_file(at, Format::Vmdk, &uki);
    let first_grain = 128 * 512;
    patch(&vmdk, first_grain + 8, &u32::MAX.to_le_bytes());
    says(&refused(&vmdk), "compressed bytes");

    // A grain that inflates to twice a grain: a bomb, in a small way.
    let vmdk = disk_file(at, Format::Vmdk, &uki);
    let mut bomb = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    std::io::Write::write_all(&mut bomb, &vec![0u8; 2 * 65_536]).expect("compressed");
    let bomb = bomb.finish().expect("compressed");
    let held = u32::from_le_bytes(peek(&vmdk, first_grain + 8));
    assert!(bomb.len() <= held as usize, "it fits where the grain was");
    patch(
        &vmdk,
        first_grain + 8,
        &u32::try_from(bomb.len()).expect("small").to_le_bytes(),
    );
    patch(&vmdk, first_grain + 12, &bomb);
    says(&refused(&vmdk), "inflates past a grain");

    // A root directory whose chain leads back to itself.
    let raw = disk_file(at, Format::Raw, &uki);
    let (esp, _) = disk::place(&[], Size::Bytes512).esp;
    let boot: [u8; 512] = peek(&raw, esp * 512);
    let reserved = u64::from(u16::from_le_bytes([boot[14], boot[15]]));
    let root = u32::from_le_bytes(boot[44..48].try_into().expect("four"));
    let entry = (esp + reserved) * 512 + u64::from(root) * 4;
    patch(&raw, entry, &root.to_le_bytes());
    says(&refused(&raw), &format!("comes back to cluster {root}"));
}

#[test]
fn what_a_file_counts_in_does_not_overflow_what_the_reader_counts_in() {
    // Found by the fuzz target `read_image`; with overflow checks on, as the
    // release build has them, each was a panic rather than an error.
    let temporary = place("counted");
    let at = temporary.path();
    let uki = uki();

    // Grains of 2^64 - 1 sectors: in the footer, which a stream-optimised
    // file's directory is found by.
    let vmdk = disk_file(at, Format::Vmdk, &uki);
    let footer = std::fs::metadata(&vmdk).expect("there").len() - 2 * 512;
    patch(&vmdk, footer + 20, &u64::MAX.to_le_bytes());
    says(&refused(&vmdk), &format!("grains of {} sectors", u64::MAX));

    // An ESP that ends at the last sector a GPT can name -- its size one
    // sector more than a count holds -- and one that starts there, past any
    // disk. Each is refused for what it then reads.
    for (first, last, why) in [
        (0, u64::MAX, "sectors of 0 bytes"),
        (u64::MAX, u64::MAX, "past the end of the disk"),
    ] {
        let raw = disk_file(at, Format::Raw, &uki);
        let header: [u8; 92] = peek(&raw, 512);
        let entries = u64::from_le_bytes(header[72..80].try_into().expect("eight")) * 512;
        let size = u64::from(u32::from_le_bytes(header[84..88].try_into().expect("four")));
        let esp = atomos_image::gpt::Kind::EfiSystem.guid().bytes();
        let entry = (0..128)
            .map(|index| entries + index * size)
            .find(|entry| peek::<16>(&raw, *entry) == esp)
            .expect("an ESP");
        patch(&raw, entry + 32, &first.to_le_bytes());
        patch(&raw, entry + 40, &last.to_le_bytes());
        says(&refused(&raw), why);
    }
}

#[test]
fn what_a_container_leaves_out_reads_as_zeroes_and_what_it_gets_wrong_is_said() {
    let temporary = place("damaged");
    let at = temporary.path();
    let uki = uki();

    // Not there, and too short for any format's header or footer.
    let missing = at.join("missing.qcow2");
    assert!(matches!(read::image(&missing), Err(read::Error::Io { .. })));
    let short = at.join("short");
    std::fs::write(&short, [0u8; 100]).expect("written");
    assert!(read::image(&short).is_err());

    // qcow2: clusters of a size no qcow2 has; and a first table that holds
    // nothing, or no entries at all, so that every cluster reads as zeroes
    // and no GPT is found.
    let clusters = disk_file(at, Format::Qcow2, &uki);
    patch(&clusters, 20, &30u32.to_be_bytes());
    says(&refused(&clusters), "qcow2 clusters of 2^30 bytes");
    let encrypted = disk_file(at, Format::Qcow2, &uki);
    patch(&encrypted, 32, &1u32.to_be_bytes());
    says(&refused(&encrypted), "an encrypted qcow2");
    // A version before and after the two there are.
    for version in [1u32, 4] {
        let versioned = disk_file(at, Format::Qcow2, &uki);
        patch(&versioned, 4, &version.to_be_bytes());
        says(&refused(&versioned), &format!("qcow2 version {version}"));
    }
    // A first table said to be far past the end of the file.
    let beyond = disk_file(at, Format::Qcow2, &uki);
    patch(&beyond, 40, &(1u64 << 40).to_be_bytes());
    says(&refused(&beyond), "the qcow2's first table: ");
    let emptied = disk_file(at, Format::Qcow2, &uki);
    let l1_at = u64::from_be_bytes(peek(&emptied, 40));
    patch(&emptied, l1_at, &0u64.to_be_bytes());
    says(&refused(&emptied), "no GPT");
    let none = disk_file(at, Format::Qcow2, &uki);
    patch(&none, 36, &0u32.to_be_bytes());
    says(&refused(&none), "no GPT");

    // VMDK: a directory entry and a table entry left out, each read as
    // zeroes where the GPT was.
    let vmdk_table = |path: &Path| {
        let footer = std::fs::metadata(path).expect("there").len() - 2 * 512;
        let directory = u64::from_le_bytes(peek(path, footer + 56)) * 512;
        let table = u64::from(u32::from_le_bytes(peek(path, directory))) * 512;
        (directory, table)
    };
    let undirected = disk_file(at, Format::Vmdk, &uki);
    let (directory, _) = vmdk_table(&undirected);
    patch(&undirected, directory, &0u32.to_le_bytes());
    says(&refused(&undirected), "no GPT");
    let ungrained = disk_file(at, Format::Vmdk, &uki);
    let (_, table) = vmdk_table(&ungrained);
    patch(&ungrained, table, &0u32.to_le_bytes());
    says(&refused(&ungrained), "no GPT");
    // A header that says the directory is in the footer, and no footer
    // there.
    let footless = disk_file(at, Format::Vmdk, &uki);
    let footer = std::fs::metadata(&footless).expect("there").len() - 2 * 512;
    patch(&footless, footer, b"none");
    says(&refused(&footless), "footer is not where");
    // The first grain, where the GPT is, compressed by nothing zlib reads:
    // its data starts after the marker's sector number and length.
    let uninflated = disk_file(at, Format::Vmdk, &uki);
    let (_, table) = vmdk_table(&uninflated);
    let grain = u64::from(u32::from_le_bytes(peek(&uninflated, table))) * 512;
    patch(&uninflated, grain + 12, &[0xFF; 4]);
    says(&refused(&uninflated), "does not inflate");
    // A header that says where the directory is itself, rather than "at
    // the end": read from there, the footer not looked for.
    let headed = disk_file(at, Format::Vmdk, &uki);
    let footer = std::fs::metadata(&headed).expect("there").len() - 2 * 512;
    let directory: [u8; 8] = peek(&headed, footer + 56);
    patch(&headed, 56, &directory);
    patch(&headed, footer, b"none");
    let image = read::image(&headed).expect("read from the header's directory");
    assert_eq!(differs(&image.uki, &uki), None);
    // A grain whose marker, in the file's last sector, says more bytes
    // follow than the file holds.
    let cut = disk_file(at, Format::Vmdk, &uki);
    let last = std::fs::metadata(&cut).expect("there").len() / 512 - 1;
    let (_, table) = vmdk_table(&cut);
    patch(
        &cut,
        table,
        &u32::try_from(last).expect("small").to_le_bytes(),
    );
    patch(&cut, last * 512 + 8, &1000u32.to_le_bytes());
    says(&refused(&cut), "a VMDK grain: ");
    // A directory larger than any disk this reads needs: a capacity of
    // 2^40 sectors, in the footer.
    let vast = disk_file(at, Format::Vmdk, &uki);
    let footer = std::fs::metadata(&vast).expect("there").len() - 2 * 512;
    patch(&vast, footer + 12, &(1u64 << 40).to_le_bytes());
    says(&refused(&vast), "a VMDK directory of");
}

#[test]
fn a_partition_table_that_is_none_is_said_to_be_none() {
    let temporary = place("tabled");
    let at = temporary.path();
    let uki = uki();
    // Entries of a size no table has; an ESP that ends before it starts.
    let sized = disk_file(at, Format::Raw, &uki);
    patch(&sized, 512 + 84, &100u32.to_le_bytes());
    says(&refused(&sized), "entries of 100 bytes");
    let backwards = disk_file(at, Format::Raw, &uki);
    let table: [u8; 92] = peek(&backwards, 512);
    let entries = u64::from_le_bytes(table[72..80].try_into().expect("eight")) * 512;
    let size = u64::from(u32::from_le_bytes(table[84..88].try_into().expect("four")));
    let esp_guid = atomos_image::gpt::Kind::EfiSystem.guid().bytes();
    let entry = (0..128)
        .map(|index| entries + index * size)
        .find(|entry| peek::<16>(&backwards, *entry) == esp_guid)
        .expect("an ESP");
    patch(&backwards, entry + 32, &100u64.to_le_bytes());
    patch(&backwards, entry + 40, &50u64.to_le_bytes());
    says(&refused(&backwards), "ends before it starts");
}

#[test]
fn a_volume_that_is_no_fat32_or_leads_past_itself_is_said_to_be() {
    let temporary = place("fat");
    let at = temporary.path();
    let uki = uki();
    // A boot sector without its signature, or with the size of a root
    // directory or of a table in the fields FAT16 has them in; of sectors and
    // clusters of sizes no volume has; a chain that leads past the volume; a
    // file longer than its clusters.
    let (esp, _) = disk::place(&[], Size::Bytes512).esp;
    let boot_at = esp * 512;
    for (offset, bytes, why) in [
        (510, &[0u8, 0][..], "not FAT32"),
        (17, &512u16.to_le_bytes()[..], "not FAT32"),
        (22, &1u16.to_le_bytes()[..], "not FAT32"),
        (11, &1000u16.to_le_bytes()[..], "sectors of 1000 bytes"),
        (13, &[3u8][..], "clusters of 3 sectors"),
    ] {
        let raw = disk_file(at, Format::Raw, &uki);
        patch(&raw, boot_at + offset, bytes);
        says(&refused(&raw), why);
    }
    let chained = disk_file(at, Format::Raw, &uki);
    let boot: [u8; 512] = peek(&chained, boot_at);
    let reserved = u64::from(u16::from_le_bytes([boot[14], boot[15]]));
    let root = u32::from_le_bytes(boot[44..48].try_into().expect("four"));
    patch(
        &chained,
        boot_at + reserved * 512 + u64::from(root) * 4,
        &0x0FFF_FF00_u32.to_le_bytes(),
    );
    says(&refused(&chained), "past the volume");
    // The boot file's entry is in the first mebibyte after the tables,
    // where the directories are written first.
    let longer = disk_file(at, Format::Raw, &uki);
    let tables =
        u64::from(boot[16]) * u64::from(u32::from_le_bytes(boot[36..40].try_into().expect("four")));
    let data_at = boot_at + (reserved + tables) * 512;
    let mut window = vec![0u8; 1 << 20];
    {
        use std::io::{Read as _, Seek as _, SeekFrom};
        let mut file = File::open(&longer).expect("the file");
        file.seek(SeekFrom::Start(data_at)).expect("seeks");
        file.read_exact(&mut window).expect("read");
    }
    let named = window
        .windows(11)
        .position(|name| name == b"BOOTX64 EFI")
        .expect("the boot file's entry") as u64;
    patch(&longer, data_at + named + 28, &u32::MAX.to_le_bytes());
    says(&refused(&longer), &format!("a file of {} bytes", u32::MAX));
}

/// A small disk -- a UKI of a few kilobytes, a data partition of one
/// mebibyte -- as qcow2 and as VMDK, written once: what each case below
/// changes a copy of. The two formats that hold a disk in less than the disk,
/// so that a copy per case is cheap; a raw disk is the ESP's five gibibytes.
fn small_disks() -> &'static [(Format, Vec<u8>)] {
    static DISKS: std::sync::OnceLock<Vec<(Format, Vec<u8>)>> = std::sync::OnceLock::new();
    DISKS.get_or_init(|| {
        let temporary = place("small");
        let at = temporary.path();
        let uki = small_uki();
        let layout = Layout {
            sector: Size::Bytes512,
            guid: guid(0),
            esp: guid(1),
            uki: &uki,
            beside: &[],
            system: None,
            data: vec![Data {
                name: "data".to_owned(),
                bytes: 1 << 20,
                guid: guid(2),
            }],
            whole: None,
        };
        let laid = disk::lay_out(&layout).expect("laid out");
        let extents = laid.extents();
        let disk = Disk {
            sectors: laid.bytes() / 512,
            extents: &extents,
        };
        let written: Vec<(Format, Vec<u8>)> = [Format::Qcow2, Format::Vmdk]
            .into_iter()
            .map(|format| {
                let path = at.join(format!("small.{format:?}"));
                let mut file = File::create(&path).expect("a writable file");
                match format {
                    Format::Qcow2 => drop(qcow2::write(&disk, &mut file).expect("written")),
                    _ => drop(vmdk::write(&disk, "small.vmdk", 7, &mut file).expect("written")),
                }
                (format, std::fs::read(&path).expect("read"))
            })
            .collect();
        for (format, bytes) in &written {
            let read = read_bytes(bytes)
                .unwrap_or_else(|error| panic!("{format:?}: {}", atomos_journal::said(&error)));
            assert_eq!(read.uki, uki, "{format:?}: the disk as written is read");
        }
        written
    })
}

/// [`read::from_reader`] over bytes in memory, which it calls `input`.
fn read_bytes(bytes: &[u8]) -> Result<read::Image, read::Error> {
    read::from_reader(
        std::io::Cursor::new(bytes),
        bytes.len() as u64,
        Path::new("input"),
    )
}

/// The UKI on each of [`small_disks`].
fn small_uki() -> Vec<u8> {
    let mut uki = vec![7u8; 3000];
    uki[..2].copy_from_slice(b"MZ");
    uki
}

/// A copy of the one of [`small_disks`] in `format`.
fn small(format: Format) -> Vec<u8> {
    small_disks()
        .iter()
        .find(|(written, _)| *written == format)
        .map(|(_, bytes)| bytes.clone())
        .expect("a small disk in the format")
}

/// Overwrite `bytes` at `at` with `value`, as [`patch`] does a file.
fn put(bytes: &mut [u8], at: u64, value: &[u8]) {
    let at = usize::try_from(at).expect("in memory");
    bytes[at..at + value.len()].copy_from_slice(value);
}

/// What `bytes` hold at `at`, as [`peek`] reads a file.
fn get<const N: usize>(bytes: &[u8], at: u64) -> [u8; N] {
    let at = usize::try_from(at).expect("in memory");
    bytes[at..at + N].try_into().expect("N bytes")
}

/// The UKI read from `bytes`.
fn read_uki(bytes: &[u8]) -> Vec<u8> {
    read_bytes(bytes)
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)))
        .uki
}

/// Why `bytes` are refused, which must say they were the input.
fn refused_bytes(bytes: &[u8]) -> read::Error {
    let error = read_bytes(bytes)
        .err()
        .unwrap_or_else(|| panic!("the input is read"));
    assert!(
        error.to_string().starts_with("input"),
        "the error names the input: {}",
        atomos_journal::said(&error)
    );
    error
}

/// That `error` says `text` in its own message; where it does not, the
/// failure shows the whole of it, every cause under it.
fn says(error: &read::Error, text: &str) {
    assert!(
        error.to_string().contains(text),
        "{} does not say {text:?}",
        atomos_journal::said(error)
    );
}

/// Where in the small qcow2 the disk's first cluster is: 64 KiB, which holds
/// the GPT's header and its entries.
fn first_cluster(qcow2: &[u8]) -> u64 {
    assert_eq!(u32::from_be_bytes(get(qcow2, 20)), 16, "clusters of 64 KiB");
    let offset = |entry: [u8; 8]| u64::from_be_bytes(entry) & 0x00ff_ffff_ffff_fe00;
    let l1 = u64::from_be_bytes(get(qcow2, 40));
    let l2 = offset(get(qcow2, l1));
    offset(get(qcow2, l2))
}

/// Where in a VMDK of `bytes` its footer is, and the grain table of its
/// first grains.
fn vmdk_parts(vmdk: &[u8]) -> (u64, u64) {
    let footer = vmdk.len() as u64 - 2 * 512;
    let directory = u64::from_le_bytes(get(vmdk, footer + 56)) * 512;
    let table = u64::from(u32::from_le_bytes(get(vmdk, directory))) * 512;
    (footer, table)
}

#[test]
fn a_vhd_is_its_footer_only_when_it_is_long_enough_for_one() {
    // A file of one footer and nothing else, of a type this does not read:
    // it is that footer, and refused for the type.
    let mut footer = [0u8; 512];
    footer[..8].copy_from_slice(b"conectix");
    footer[60..64].copy_from_slice(&3u32.to_be_bytes());
    says(&refused_bytes(&footer), "a VHD of type 3");

    // An ESP moved onto the footer's sector: the footer is no part of the
    // disk, and a read of it is a read past the disk's end.
    let temporary = place("footer");
    let at = temporary.path();
    let vhd = disk_file(at, Format::Vhd, &uki());
    let footer = std::fs::metadata(&vhd).expect("there").len() / 512 - 1;
    let header: [u8; 92] = peek(&vhd, 512);
    let entry = u64::from_le_bytes(header[72..80].try_into().expect("eight")) * 512;
    let esp = atomos_image::gpt::Kind::EfiSystem.guid().bytes();
    assert_eq!(peek::<16>(&vhd, entry), esp, "the ESP is the first entry");
    patch(&vhd, entry + 32, &footer.to_le_bytes());
    patch(&vhd, entry + 40, &footer.to_le_bytes());
    says(
        &refused(&vhd),
        &format!("512 bytes at {} are past the end of the disk", footer * 512),
    );
}

#[test]
fn a_qcow2_first_table_of_the_largest_size_is_read() {
    // 2^22 entries, 32 MiB, the largest allowed: read, and longer than the
    // file.
    let mut qcow2 = small(Format::Qcow2);
    put(&mut qcow2, 36, &(4u32 << 20).to_be_bytes());
    says(&refused_bytes(&qcow2), "the qcow2's first table: ");
}

#[test]
fn a_vmdk_is_read_at_the_largest_grain_and_directory_and_refused_past_them() {
    let vmdk = small(Format::Vmdk);
    let (footer, _) = vmdk_parts(&vmdk);
    // Grains of a mebibyte, the largest, are taken: read as such, the ESP's
    // first sector, a mebibyte into the disk, is in the second grain, which
    // the file does not hold. Grains of a sector more are refused.
    let mut largest = vmdk.clone();
    put(&mut largest, footer + 20, &2048u64.to_le_bytes());
    says(&refused_bytes(&largest), "not FAT32");
    let mut larger = vmdk.clone();
    put(&mut larger, footer + 20, &2049u64.to_le_bytes());
    says(&refused_bytes(&larger), "grains of 2049 sectors");

    // A capacity of 2^39 sectors: 2^23 tables of 512 grains of 64 KiB, a
    // directory of 32 MiB, the largest allowed -- read, and longer than the
    // file.
    let mut vast = vmdk.clone();
    put(&mut vast, footer + 12, &(1u64 << 39).to_le_bytes());
    says(&refused_bytes(&vast), "the VMDK's directory: ");
}

#[test]
fn a_vmdk_grain_of_one_is_zeroes_where_the_header_says_so_and_only_there() {
    let vmdk = small(Format::Vmdk);
    let (footer, table) = vmdk_parts(&vmdk);
    let flags = u32::from_le_bytes(get(&vmdk, footer + 8));
    assert_eq!(flags & (1 << 2), 0, "written without the flag");

    // With the flag, which the footer says: each grain written is read as
    // written, and the first, where the GPT is, entered as one reads as
    // zeroes.
    let mut flagged = vmdk.clone();
    put(&mut flagged, footer + 8, &(flags | 1 << 2).to_le_bytes());
    assert_eq!(read_uki(&flagged), small_uki());
    put(&mut flagged, table, &1u32.to_le_bytes());
    says(&refused_bytes(&flagged), "no GPT");

    // Without it, one is sector 1, where the description is, read as a
    // grain: its text is no marker's length.
    let mut unflagged = vmdk.clone();
    put(&mut unflagged, table, &1u32.to_le_bytes());
    says(&refused_bytes(&unflagged), "compressed bytes");
}

#[test]
fn a_vmdk_grain_is_as_long_as_deflate_makes_a_grain_and_no_longer() {
    // A grain of 64 KiB that does not compress at all: deflate makes of it
    // at most 65 536 + 65 + 64 bytes. A marker that says so is read -- the
    // stream ends where it ends, before what follows it -- and one that says
    // a byte more is refused.
    let temporary = place("grain");
    let at = temporary.path();
    let uki = uki();
    let vmdk = disk_file(at, Format::Vmdk, &uki);
    assert_eq!(u64::from_le_bytes(peek(&vmdk, 20)), 128, "grains of 64 KiB");
    let first_grain = 128 * 512;
    let largest = 65_536u32 + 65_536 / 1000 + 64;
    patch(&vmdk, first_grain + 8, &largest.to_le_bytes());
    let read = read::image(&vmdk).expect("read");
    assert_eq!(differs(&read.uki, &uki), None);
    patch(&vmdk, first_grain + 8, &(largest + 1).to_le_bytes());
    says(
        &refused(&vmdk),
        &format!("a VMDK grain of {} compressed bytes", largest + 1),
    );
}

#[test]
fn a_partition_table_is_read_at_every_size_and_count_a_gpt_may_have_and_no_other() {
    let qcow2 = small(Format::Qcow2);
    let disk = first_cluster(&qcow2);
    let header = disk + 512;
    assert_eq!(&get::<8>(&qcow2, header), b"EFI PART");
    for (count, size, read) in [
        (128u32, 256u32, true),
        (128, 4096, true),
        (1024, 128, true),
        (128, 64, false),
        (128, 200, false),
        (128, 8192, false),
        (2048, 128, false),
    ] {
        let mut changed = qcow2.clone();
        put(&mut changed, header + 80, &count.to_le_bytes());
        put(&mut changed, header + 84, &size.to_le_bytes());
        if read {
            assert_eq!(read_uki(&changed), small_uki(), "{count} of {size}");
        } else {
            says(
                &refused_bytes(&changed),
                &format!("a partition table of {count} entries of {size} bytes, which no GPT is"),
            );
        }
    }

    // The ESP second, after the data partition: each entry is read where it
    // is.
    let entries = disk + u64::from_le_bytes(get(&qcow2, header + 72)) * 512;
    let first: [u8; 128] = get(&qcow2, entries);
    let second: [u8; 128] = get(&qcow2, entries + 128);
    assert_eq!(
        first[..16],
        atomos_image::gpt::Kind::EfiSystem.guid().bytes(),
        "the ESP is the first entry"
    );
    let mut swapped = qcow2.clone();
    put(&mut swapped, entries, &second);
    put(&mut swapped, entries + 128, &first);
    assert_eq!(read_uki(&swapped), small_uki());
}

/// A chain's end, as FAT32 writes it.
const END: u32 = 0x0FFF_FFFF;

/// The FAT32 volume on the ESP of a raw disk, where the reader finds each part
/// of it: in bytes from the start of the file, and clusters of 4 KiB.
struct Volume {
    /// The first table.
    table: u64,
    /// Cluster 2.
    data: u64,
    /// How many clusters the volume has.
    clusters: u64,
    /// The root directory's first cluster.
    root: u32,
}

impl Volume {
    fn of(raw: &Path) -> Self {
        let header: [u8; 92] = peek(raw, 512);
        let entries = u64::from_le_bytes(header[72..80].try_into().expect("eight")) * 512;
        let entry: [u8; 128] = peek(raw, entries);
        assert_eq!(
            entry[..16],
            atomos_image::gpt::Kind::EfiSystem.guid().bytes(),
            "the ESP is the first entry"
        );
        let first = u64::from_le_bytes(entry[32..40].try_into().expect("eight"));
        let last = u64::from_le_bytes(entry[40..48].try_into().expect("eight"));
        let boot: [u8; 512] = peek(raw, first * 512);
        assert_eq!(
            (u16::from_le_bytes([boot[11], boot[12]]), boot[13]),
            (512, 8),
            "sectors of 512 bytes, eight to a cluster"
        );
        let reserved = u64::from(u16::from_le_bytes([boot[14], boot[15]])) * 512;
        let tables = u64::from(boot[16])
            * u64::from(u32::from_le_bytes(boot[36..40].try_into().expect("four")))
            * 512;
        Self {
            table: first * 512 + reserved,
            data: first * 512 + reserved + tables,
            clusters: ((last - first + 1) * 512 - reserved - tables) / 4096,
            root: u32::from_le_bytes(boot[44..48].try_into().expect("four")),
        }
    }

    /// Where cluster `number` is.
    fn at(&self, number: u32) -> u64 {
        self.data + (u64::from(number) - 2) * 4096
    }

    /// What follows cluster `number` in its chain.
    fn next(&self, raw: &Path, number: u32) -> u32 {
        u32::from_le_bytes(peek(raw, self.table + u64::from(number) * 4)) & END
    }

    /// Make `next` follow cluster `number`, in the first table.
    fn link(&self, raw: &Path, number: u32, next: u32) {
        patch(raw, self.table + u64::from(number) * 4, &next.to_le_bytes());
    }
}

/// The first cluster a directory entry names, in its two halves.
fn first_of(entry: &[u8; 32]) -> u32 {
    u32::from(u16::from_le_bytes([entry[20], entry[21]])) << 16
        | u32::from(u16::from_le_bytes([entry[26], entry[27]]))
}

#[test]
fn the_list_of_members_is_read_off_the_esp_where_it_is_and_refused_where_it_is_broken() {
    // Q-370: the list beside the UKI, read back whole; none where there is
    // none; and one whose chain leads off the volume refused, not read as
    // none -- a list that is there and broken is never no list.
    let temporary = place("members");
    let at = temporary.path();
    let uki = uki();
    let listed = b"data:1 00112233-4455-4677-8899-aabbccddeeff\n";
    let beside = [atomos_image::fat::File {
        path: disk::MEMBERS_FILE,
        contents: listed,
    }];
    assert_eq!(
        read::image(&disk_file(at, Format::Raw, &uki))
            .expect("read")
            .members,
        None
    );
    let raw = disk_beside(at, Format::Raw, &uki, &beside);
    let read = read::image(&raw).expect("read");
    assert_eq!(read.members.as_deref(), Some(&listed[..]));
    let volume = Volume::of(&raw);
    // The entry named so in the directory at `cluster`.
    let entry_in = |cluster: u32, name: &[u8; 11]| -> [u8; 32] {
        let directory: [u8; 4096] = peek(&raw, volume.at(cluster));
        directory
            .as_chunks::<32>()
            .0
            .iter()
            .find(|entry| entry[..11] == *name)
            .copied()
            .expect("the entry")
    };
    let efi = first_of(&entry_in(volume.root, b"EFI        "));
    let atomos = first_of(&entry_in(efi, b"ATOMOS     "));
    let entry = entry_in(atomos, b"MEMBERS ID ");
    // A list of a few bytes, one cluster: a chain on past it.
    volume.link(&raw, first_of(&entry), first_of(&entry) + 1);
    says(
        &refused(&raw),
        "a FAT chain that goes on past the 1 clusters its size allows",
    );
    // And a directory on the way to it whose chain leads off the volume.
    let raw = disk_beside(at, Format::Raw, &uki, &beside);
    let past = u32::try_from(volume.clusters + 2).expect("a cluster number");
    volume.link(&raw, atomos, past);
    says(
        &refused(&raw),
        &format!("a FAT chain through cluster {past}, past the volume"),
    );
}

#[test]
fn a_fat_chain_reaches_the_volumes_last_cluster_and_no_further() {
    let temporary = place("bounds");
    let at = temporary.path();
    let uki = uki();
    // The root directory's chain on through the volume's last cluster: the
    // directory as it was, and a cluster of nothing more.
    let raw = disk_file(at, Format::Raw, &uki);
    let volume = Volume::of(&raw);
    assert_eq!(volume.next(&raw, volume.root), END, "a root of one cluster");
    let last = u32::try_from(volume.clusters + 1).expect("a cluster number");
    volume.link(&raw, volume.root, last);
    volume.link(&raw, last, END);
    let read = read::image(&raw).expect("read");
    assert_eq!(differs(&read.uki, &uki), None);
    // And through the one after it, which is not on the volume.
    let raw = disk_file(at, Format::Raw, &uki);
    volume.link(&raw, volume.root, last + 1);
    says(
        &refused(&raw),
        &format!("a FAT chain through cluster {}, past the volume", last + 1),
    );
}

#[test]
fn a_chain_ends_where_its_directory_or_its_file_does_or_is_refused() {
    let temporary = place("lengths");
    let at = temporary.path();
    let uki = uki();
    // A directory may be 2 MiB, 512 clusters: a root whose chain comes back
    // to it after 64 is followed until it does.
    let raw = disk_file(at, Format::Raw, &uki);
    let volume = Volume::of(&raw);
    let mut previous = volume.root;
    for number in 100_000..100_063 {
        volume.link(&raw, previous, number);
        previous = number;
    }
    volume.link(&raw, previous, volume.root);
    says(
        &refused(&raw),
        &format!("comes back to cluster {}", volume.root),
    );
    // One that comes back only after the 512 clusters a directory may have:
    // refused as longer than any directory, not read as its first 512.
    let raw = disk_file(at, Format::Raw, &uki);
    let mut previous = volume.root;
    for number in 100_000..100_600 {
        volume.link(&raw, previous, number);
        previous = number;
    }
    volume.link(&raw, previous, volume.root);
    says(
        &refused(&raw),
        "goes on past the 512 clusters its size allows",
    );

    // A boot file whose last cluster leads back to its first: a chain longer
    // than its length, which FAT does not make.
    let raw = disk_file(at, Format::Raw, &uki);
    let mut window = vec![0u8; 1 << 20];
    {
        use std::io::{Read as _, Seek as _, SeekFrom};
        let mut file = File::open(&raw).expect("the file");
        file.seek(SeekFrom::Start(volume.data)).expect("seeks");
        file.read_exact(&mut window).expect("read");
    }
    let named = window
        .windows(11)
        .position(|name| name == b"BOOTX64 EFI")
        .expect("the boot file's entry") as u64;
    let entry: [u8; 32] = peek(&raw, volume.data + named);
    let first = first_of(&entry);
    let length = u64::from(u32::from_le_bytes(entry[28..32].try_into().expect("four")));
    assert_eq!(length, uki.len() as u64);
    let mut last = first;
    for _ in 1..length.div_ceil(4096) {
        last = volume.next(&raw, last);
    }
    assert_eq!(volume.next(&raw, last), END, "the file's last cluster");
    volume.link(&raw, last, first);
    says(
        &refused(&raw),
        &format!(
            "goes on past the {} clusters its size allows",
            length.div_ceil(4096)
        ),
    );
}

#[test]
fn a_directory_entry_is_found_by_its_name_kind_and_both_halves_of_its_cluster() {
    let temporary = place("entries");
    let at = temporary.path();
    let uki = uki();
    // A volume label of the EFI directory's name, before it in the root and
    // with the directory bit too, as on a volume something has damaged: a
    // label is no directory, and the entry after it is the one read.
    let raw = disk_file(at, Format::Raw, &uki);
    let volume = Volume::of(&raw);
    let root = volume.at(volume.root);
    let efi: [u8; 32] = peek(&raw, root);
    assert_eq!(&efi[..11], b"EFI        ", "the root's first entry");
    let free = (1..128)
        .map(|slot| root + slot * 32)
        .find(|entry| peek::<1>(&raw, *entry) == [0])
        .expect("room in the root");
    patch(&raw, free, &efi);
    let mut label = [0u8; 32];
    label[..11].copy_from_slice(b"EFI        ");
    label[11] = 0x08 | 0x10;
    patch(&raw, root, &label);
    let read = read::image(&raw).expect("read");
    assert_eq!(differs(&read.uki, &uki), None);

    // The EFI directory moved to a cluster past 65 535, whose number is in
    // both halves of the entry's.
    let raw = disk_file(at, Format::Raw, &uki);
    let mut efi: [u8; 32] = peek(&raw, root);
    let was = first_of(&efi);
    let moved = 70_000u32;
    let directory: [u8; 4096] = peek(&raw, volume.at(was));
    patch(&raw, volume.at(moved), &directory);
    volume.link(&raw, moved, END);
    let [low, high] = [moved & 0xFFFF, moved >> 16]
        .map(|half| u16::try_from(half).expect("sixteen bits").to_le_bytes());
    efi[20..22].copy_from_slice(&high);
    efi[26..28].copy_from_slice(&low);
    patch(&raw, root, &efi);
    let read = read::image(&raw).expect("read");
    assert_eq!(differs(&read.uki, &uki), None);
}

proptest::proptest! {
    // More than the tier's count: a change matters only where it lands on a
    // field the reader trusts, and a disk is read in memory.
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(512))]

    /// Whatever is changed in a disk -- bytes overwritten, most of them in
    /// the first pages where the headers, the GPT and the tables are, and
    /// the file cut short -- the reader ends in the UKI or in an error that
    /// names the file, and never in a panic. The fuzz target `read_image`
    /// goes further; this runs with every test.
    #[test]
    fn no_change_to_a_disk_makes_the_reader_panic(
        which in 0usize..2,
        changes in proptest::collection::vec(
            (proptest::num::usize::ANY, proptest::bool::ANY, proptest::num::u8::ANY),
            1..24,
        ),
        cut in proptest::option::of(proptest::num::usize::ANY),
    ) {
        let (_, written) = &small_disks()[which];
        let mut bytes = written.clone();
        for (at, in_head, byte) in changes {
            let span = if in_head { bytes.len().min(16 << 10) } else { bytes.len() };
            bytes[at % span] = byte;
        }
        if let Some(cut) = cut {
            bytes.truncate(cut % (bytes.len() + 1));
        }
        if let Err(error) = read_bytes(&bytes) {
            proptest::prop_assert!(
                error.to_string().starts_with("input"),
                "{}",
                atomos_journal::said(&error)
            );
        }
    }
}

// --- the oracle --------------------------------------------------------

#[test]
#[ignore = "an oracle: needs qemu-img, and the mechanism stage runs it"]
fn what_qemu_img_writes_in_each_format_is_read_the_same() {
    let temporary = place("oracle");
    let at = temporary.path();
    let uki = uki();
    let ours = disk_file(at, Format::Qcow2, &uki);
    let converted = |name: &str, arguments: &[&str]| -> PathBuf {
        let out = at.join(name);
        let found = Command::new("qemu-img")
            .arg("convert")
            .args(["-f", "qcow2"])
            .args(arguments)
            .arg(&ours)
            .arg(&out)
            .output()
            .expect("qemu-img runs");
        assert!(
            found.status.success(),
            "qemu-img convert {arguments:?}: {}",
            String::from_utf8_lossy(&found.stderr)
        );
        out
    };
    for (name, format, arguments) in [
        ("theirs.qcow2", Format::Qcow2, &["-O", "qcow2"][..]),
        (
            "theirs.qcow2-v2",
            Format::Qcow2,
            &["-O", "qcow2", "-o", "compat=0.10"][..],
        ),
        ("theirs.img", Format::Raw, &["-O", "raw"][..]),
        (
            "theirs.vhd",
            Format::Vhd,
            &["-O", "vpc", "-o", "subformat=fixed,force_size=on"][..],
        ),
        (
            "theirs.vmdk",
            Format::Vmdk,
            &["-O", "vmdk", "-o", "subformat=streamOptimized"][..],
        ),
    ] {
        let path = converted(name, arguments);
        let read = read::image(&path)
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_journal::said(&error)));
        assert_eq!(read.format, format, "{name}");
        assert_eq!(
            differs(&read.uki, &uki),
            None,
            "{name}: another UKI was read back"
        );
    }
    // What qemu-img compresses, this refuses by name.
    let compressed = converted("theirs-compressed.qcow2", &["-O", "qcow2", "-c"]);
    says(&refused(&compressed), "compressed qcow2 cluster");
}

// --- a disk of 4096-byte sectors (decision 0133) -------------------------

#[test]
fn a_disk_of_4096_byte_sectors_is_read_out_of_every_format_in_its_own_sectors() {
    // The table is found where it is: its header at byte 4096 on a disk laid
    // out in 4096-byte sectors, and the ESP where its entry says in those.
    let temporary = place("large");
    let at = temporary.path();
    let uki = uki();
    for format in FORMATS {
        let path = disk_in(at, (format, Size::Bytes4096), &uki, &[]);
        let read = read::image(&path)
            .unwrap_or_else(|error| panic!("{format:?}: {}", atomos_journal::said(&error)));
        assert_eq!(read.format, format);
        assert_eq!(differs(&read.uki, &uki), None, "{format:?}");
        let esp = read::esp(&path)
            .unwrap_or_else(|error| panic!("{format:?}: {}", atomos_journal::said(&error)));
        assert_eq!(esp.sector, Size::Bytes4096, "{format:?}");
        assert_eq!((esp.at, esp.size), (1 << 20, disk::ESP), "{format:?}");
    }
    let small = read::esp(&disk_file(at, Format::Raw, &uki)).expect("read");
    assert_eq!(small.sector, Size::Bytes512);
    assert_eq!((small.at, small.size), (1 << 20, disk::ESP));
}

#[test]
fn on_a_shared_esp_of_4096_byte_sectors_the_entry_counts_in_them() {
    // The boot entry the firmware is given names the ESP by its first
    // sector and its size in the disk's own sectors -- 256 and 262 144 of
    // 4096 bytes, where a disk of 512 says 2048 and 2 097 152.
    let temporary = place("large-beside");
    let path = disk_in(
        temporary.path(),
        (Format::Raw, Size::Bytes4096),
        b"MZ, the other system's boot loader",
        &[],
    );
    let (esp, sectors) = disk::place(&[], Size::Bytes4096).esp;
    assert_eq!((esp, sectors), (256, 262_144));
    let file = File::options()
        .read(true)
        .write(true)
        .open(&path)
        .expect("the disk");
    let mut shared = atomos_init::esp::shared::Shared::open(&file, esp * 4096, sectors * 4096)
        .expect("their ESP");
    let ours = uki();
    shared
        .put(&disk::boot_image("20261209T0130Z"), &ours)
        .expect("the version's UKI");
    shared
        .put(disk::BESIDE_LOADER, b"MZ, atomos's systemd-boot")
        .expect("atomos's loader");
    let read = read::image(&path).expect("read");
    assert_eq!(differs(&read.uki, &ours), None);
    let Some(entry) = read.entry else {
        panic!("no entry for a disk whose fallback path is another's");
    };
    assert_eq!(
        entry,
        atomos_image::load_option::LoadOption::atomos(
            &[],
            atomos_image::load_option::HardDrive::of_a_gpt(1, guid(1), 256, 262_144),
            atomos_image::load_option::LOADER,
        )
    );
}

#[test]
fn a_disk_whose_header_is_at_neither_sector_is_no_partitioned_disk() {
    // Noughts at byte 512 and at byte 4096: no table in either size.
    let temporary = place("neither");
    let path = disk_in(temporary.path(), (Format::Raw, Size::Bytes4096), b"MZ", &[]);
    patch(&path, 4096, &[0; 8]);
    let error = refused(&path);
    assert!(
        matches!(
            error,
            read::Error::Unreadable {
                why: read::Unreadable::Unpartitioned,
                ..
            }
        ),
        "{}",
        atomos_journal::said(&error)
    );
}

#[test]
fn a_disk_s_sectors_are_read_off_where_its_table_s_header_is_in_every_format() {
    // Decision 0133: the header at byte 512 or at byte 4096, in whatever
    // container holds the disk; a UKI, and a disk with no table, have none.
    let temporary = place("sectors");
    let at = temporary.path();
    let uki = uki();
    for format in FORMATS {
        for sector in Size::ALL {
            let disk = disk_in(at, (format, sector), &uki, &[]);
            assert_eq!(
                read::sector(&disk).expect("a table"),
                sector,
                "{format:?} of {sector}"
            );
        }
    }
    let alone = at.join("alone.efi");
    std::fs::write(&alone, &uki).expect("written");
    says(
        &read::sector(&alone).expect_err("a UKI has no table"),
        "no GPT partition table",
    );
    let blank = disk_file(at, Format::Raw, &uki);
    patch(&blank, 512, b"NOT PART");
    says(
        &read::sector(&blank).expect_err("no header at either"),
        "no GPT partition table",
    );
}
