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

use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::Command;

use atomos_image::disk::{self, Data, Layout};
use atomos_image::gpt::Guid;
use atomos_image::read::Format;
use atomos_image::sparse::Disk;
use atomos_image::{qcow2, raw, read, vhd, vmdk};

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

fn guid(last: u8) -> Guid {
    let mut bytes = [0x33; 16];
    bytes[15] = last;
    Guid::from_bytes(bytes)
}

/// A place for one test's files, emptied first.
fn place(name: &str) -> PathBuf {
    let at = std::env::temp_dir().join(format!("atomos-read-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&at);
    std::fs::create_dir_all(&at).expect("a directory");
    at
}

const FORMATS: [Format; 4] = [Format::Qcow2, Format::Raw, Format::Vhd, Format::Vmdk];

/// The disk of a machine with one pool and `uki` on its ESP, as `format`.
fn written(at: &Path, format: Format, uki: &[u8]) -> PathBuf {
    let layout = Layout {
        guid: guid(0),
        esp: guid(1),
        uki,
        beside: &[],
        data: vec![Data {
            name: "data".to_owned(),
            bytes: 64 << 20,
            guid: guid(2),
            filesystem: None,
        }],
        whole: None,
    };
    let laid = disk::lay_out(&layout).expect("laid out");
    let extents = laid.extents(&layout.data);
    let disk = Disk {
        sectors: laid.sectors(),
        extents: &extents,
    };
    let path = at.join(format!("disk.{format:?}").to_ascii_lowercase());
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
fn refused(path: &Path) -> String {
    let error = read::image(path)
        .err()
        .unwrap_or_else(|| panic!("{} is read", path.display()))
        .to_string();
    assert!(
        error.starts_with(&path.display().to_string()),
        "the error names the file: {error}"
    );
    error
}

#[test]
fn a_uki_is_read_as_it_is() {
    let at = place("uki");
    let uki = uki();
    let path = at.join("image.efi");
    std::fs::write(&path, &uki).expect("written");
    let read = read::image(&path).expect("read");
    assert_eq!(read.format, Format::Uki);
    assert_eq!(differs(&read.uki, &uki), None);
    let _ = std::fs::remove_dir_all(&at);
}

#[test]
fn the_uki_on_a_disk_is_read_back_out_of_every_format_byte_for_byte() {
    let at = place("formats");
    let uki = uki();
    for format in FORMATS {
        let path = written(&at, format, &uki);
        let read = read::image(&path).unwrap_or_else(|error| panic!("{format:?}: {error}"));
        assert_eq!(read.format, format, "what the file is");
        assert_eq!(
            differs(&read.uki, &uki),
            None,
            "{format:?}: another UKI was read back"
        );
    }
    // An empty file is a file on FAT too: the firmware would find nothing to
    // start, and the reader says it found nothing.
    let path = written(&at, Format::Qcow2, b"");
    assert_eq!(read::image(&path).expect("read").uki, b"");
    let _ = std::fs::remove_dir_all(&at);
}

#[test]
fn what_is_no_image_is_refused_by_what_it_lacks() {
    let at = place("nothing");
    let text = at.join("notes.txt");
    std::fs::write(&text, "not a disk\n".repeat(200)).expect("written");
    assert!(refused(&text).contains("no GPT"));

    let empty = at.join("empty");
    std::fs::write(&empty, b"").expect("written");
    assert!(matches!(read::image(&empty), Err(read::Error::Io { .. })));

    // A disk whose only partition of the ESP's type is now another type: what
    // the firmware looks for is not there, wherever the UKI's bytes are.
    let raw = written(&at, Format::Raw, &uki());
    let first_entry = 2 * 512;
    patch(&raw, first_entry, &guid(9).bytes());
    assert!(refused(&raw).contains("no EFI System Partition"));

    // A disk whose ESP holds no boot file.
    let raw = written(&at, Format::Raw, &uki());
    let (esp, _) = disk::place(disk::SMALLEST_ESP, &[]).esp;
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
    assert!(refused(&raw).contains("no EFI/BOOT/BOOTX64.EFI"));
    let _ = std::fs::remove_dir_all(&at);
}

#[test]
fn what_this_does_not_read_is_refused_by_name_rather_than_read_wrong() {
    let at = place("unread");
    let uki = uki();

    let vhd = written(&at, Format::Vhd, &uki);
    let length = std::fs::metadata(&vhd).expect("there").len();
    patch(&vhd, length - 512 + 60, &3u32.to_be_bytes());
    assert!(refused(&vhd).contains("a VHD of type 3"), "a dynamic VHD");

    let with_backing = written(&at, Format::Qcow2, &uki);
    patch(&with_backing, 8, &4096u64.to_be_bytes());
    assert!(refused(&with_backing).contains("backing file"));

    // Extended second-level entries, which are twice as long.
    let extended = written(&at, Format::Qcow2, &uki);
    patch(&extended, 72, &(1u64 << 4).to_be_bytes());
    assert!(refused(&extended).contains("features this does not read (0x10)"));

    let compressed = written(&at, Format::Qcow2, &uki);
    let l1_at = u64::from_be_bytes(peek(&compressed, 40));
    let l2_at = u64::from_be_bytes(peek(&compressed, l1_at)) & 0x00ff_ffff_ffff_fe00;
    let first = u64::from_be_bytes(peek(&compressed, l2_at));
    assert_ne!(first, 0, "the partition table's cluster is in the file");
    patch(&compressed, l2_at, &(first | 1 << 62).to_be_bytes());
    assert!(refused(&compressed).contains("compressed qcow2 cluster"));

    let monolithic = written(&at, Format::Vmdk, &uki);
    let flags = u32::from_le_bytes(peek(&monolithic, 8));
    patch(&monolithic, 8, &(flags & !(1 << 16)).to_le_bytes());
    assert!(refused(&monolithic).contains("not stream-optimised"));
    let _ = std::fs::remove_dir_all(&at);
}

#[test]
fn what_a_file_says_of_itself_does_not_make_the_reader_allocate_or_go_round() {
    let at = place("hostile");
    let uki = uki();

    // A first table of four billion entries: 32 GiB, were it believed.
    let huge = written(&at, Format::Qcow2, &uki);
    patch(&huge, 36, &u32::MAX.to_be_bytes());
    assert!(refused(&huge).contains("first table of"));

    // A grain said to be four gibibytes compressed.
    let vmdk = written(&at, Format::Vmdk, &uki);
    let first_grain = 128 * 512;
    patch(&vmdk, first_grain + 8, &u32::MAX.to_le_bytes());
    assert!(refused(&vmdk).contains("compressed bytes"));

    // A grain that inflates to twice a grain: a bomb, in a small way.
    let vmdk = written(&at, Format::Vmdk, &uki);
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
    assert!(refused(&vmdk).contains("inflates past a grain"));

    // A root directory whose chain leads back to itself.
    let raw = written(&at, Format::Raw, &uki);
    let (esp, _) = disk::place(disk::SMALLEST_ESP, &[]).esp;
    let boot: [u8; 512] = peek(&raw, esp * 512);
    let reserved = u64::from(u16::from_le_bytes([boot[14], boot[15]]));
    let root = u32::from_le_bytes(boot[44..48].try_into().expect("four"));
    let entry = (esp + reserved) * 512 + u64::from(root) * 4;
    patch(&raw, entry, &root.to_le_bytes());
    assert!(refused(&raw).contains(&format!("comes back to cluster {root}")));
    let _ = std::fs::remove_dir_all(&at);
}

#[test]
fn what_a_file_counts_in_does_not_overflow_what_the_reader_counts_in() {
    // Found by the fuzz target `read_image`; with overflow checks on, as the
    // release build has them, each was a panic rather than an error.
    let at = place("counted");
    let uki = uki();

    // Grains of 2^64 - 1 sectors: in the footer, which a stream-optimised
    // file's directory is found by.
    let vmdk = written(&at, Format::Vmdk, &uki);
    let footer = std::fs::metadata(&vmdk).expect("there").len() - 2 * 512;
    patch(&vmdk, footer + 20, &u64::MAX.to_le_bytes());
    assert!(refused(&vmdk).contains(&format!("grains of {} sectors", u64::MAX)));

    // An ESP that ends at the last sector a GPT can name -- its size one
    // sector more than a count holds -- and one that starts there, past any
    // disk. Each is refused for what it then reads.
    for (first, last, why) in [
        (0, u64::MAX, "sectors of 0 bytes"),
        (u64::MAX, u64::MAX, "past the end of the disk"),
    ] {
        let raw = written(&at, Format::Raw, &uki);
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
        let error = refused(&raw);
        assert!(error.contains(why), "{error}");
    }
    let _ = std::fs::remove_dir_all(&at);
}

#[test]
fn what_a_container_leaves_out_reads_as_zeroes_and_what_it_gets_wrong_is_said() {
    let at = place("damaged");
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
    let clusters = written(&at, Format::Qcow2, &uki);
    patch(&clusters, 20, &30u32.to_be_bytes());
    assert!(refused(&clusters).contains("qcow2 clusters of 2^30 bytes"));
    let encrypted = written(&at, Format::Qcow2, &uki);
    patch(&encrypted, 32, &1u32.to_be_bytes());
    assert!(refused(&encrypted).contains("an encrypted qcow2"));
    // A version before and after the two there are.
    for version in [1u32, 4] {
        let versioned = written(&at, Format::Qcow2, &uki);
        patch(&versioned, 4, &version.to_be_bytes());
        let error = refused(&versioned);
        assert!(
            error.contains(&format!("qcow2 version {version}")),
            "{error}"
        );
    }
    // A first table said to be far past the end of the file.
    let beyond = written(&at, Format::Qcow2, &uki);
    patch(&beyond, 40, &(1u64 << 40).to_be_bytes());
    let error = refused(&beyond);
    assert!(error.contains("the qcow2's first table: "), "{error}");
    let emptied = written(&at, Format::Qcow2, &uki);
    let l1_at = u64::from_be_bytes(peek(&emptied, 40));
    patch(&emptied, l1_at, &0u64.to_be_bytes());
    assert!(refused(&emptied).contains("no GPT"));
    let none = written(&at, Format::Qcow2, &uki);
    patch(&none, 36, &0u32.to_be_bytes());
    assert!(refused(&none).contains("no GPT"));

    // VMDK: a directory entry and a table entry left out, each read as
    // zeroes where the GPT was.
    let vmdk_table = |path: &Path| {
        let footer = std::fs::metadata(path).expect("there").len() - 2 * 512;
        let directory = u64::from_le_bytes(peek(path, footer + 56)) * 512;
        let table = u64::from(u32::from_le_bytes(peek(path, directory))) * 512;
        (directory, table)
    };
    let undirected = written(&at, Format::Vmdk, &uki);
    let (directory, _) = vmdk_table(&undirected);
    patch(&undirected, directory, &0u32.to_le_bytes());
    assert!(refused(&undirected).contains("no GPT"));
    let ungrained = written(&at, Format::Vmdk, &uki);
    let (_, table) = vmdk_table(&ungrained);
    patch(&ungrained, table, &0u32.to_le_bytes());
    assert!(refused(&ungrained).contains("no GPT"));
    // A header that says the directory is in the footer, and no footer
    // there.
    let footless = written(&at, Format::Vmdk, &uki);
    let footer = std::fs::metadata(&footless).expect("there").len() - 2 * 512;
    patch(&footless, footer, b"none");
    let error = refused(&footless);
    assert!(error.contains("footer is not where"), "{error}");
    // The first grain, where the GPT is, compressed by nothing zlib reads:
    // its data starts after the marker's sector number and length.
    let uninflated = written(&at, Format::Vmdk, &uki);
    let (_, table) = vmdk_table(&uninflated);
    let grain = u64::from(u32::from_le_bytes(peek(&uninflated, table))) * 512;
    patch(&uninflated, grain + 12, &[0xFF; 4]);
    let error = refused(&uninflated);
    assert!(error.contains("does not inflate"), "{error}");
    // A header that says where the directory is itself, rather than "at
    // the end": read from there, the footer not looked for.
    let headed = written(&at, Format::Vmdk, &uki);
    let footer = std::fs::metadata(&headed).expect("there").len() - 2 * 512;
    let directory: [u8; 8] = peek(&headed, footer + 56);
    patch(&headed, 56, &directory);
    patch(&headed, footer, b"none");
    let image = read::image(&headed).expect("read from the header's directory");
    assert_eq!(differs(&image.uki, &uki), None);
    // A grain whose marker, in the file's last sector, says more bytes
    // follow than the file holds.
    let cut = written(&at, Format::Vmdk, &uki);
    let last = std::fs::metadata(&cut).expect("there").len() / 512 - 1;
    let (_, table) = vmdk_table(&cut);
    patch(
        &cut,
        table,
        &u32::try_from(last).expect("small").to_le_bytes(),
    );
    patch(&cut, last * 512 + 8, &1000u32.to_le_bytes());
    assert!(refused(&cut).contains("a VMDK grain: "));
    // A directory larger than any disk this reads needs: a capacity of
    // 2^40 sectors, in the footer.
    let vast = written(&at, Format::Vmdk, &uki);
    let footer = std::fs::metadata(&vast).expect("there").len() - 2 * 512;
    patch(&vast, footer + 12, &(1u64 << 40).to_le_bytes());
    assert!(refused(&vast).contains("a VMDK directory of"));

    let _ = std::fs::remove_dir_all(&at);
}

#[test]
fn a_partition_table_that_is_none_is_said_to_be_none() {
    let at = place("tabled");
    let uki = uki();
    // Entries of a size no table has; an ESP that ends before it starts.
    let sized = written(&at, Format::Raw, &uki);
    patch(&sized, 512 + 84, &100u32.to_le_bytes());
    assert!(refused(&sized).contains("entries of 100 bytes"));
    let backwards = written(&at, Format::Raw, &uki);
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
    assert!(refused(&backwards).contains("ends before it starts"));

    let _ = std::fs::remove_dir_all(&at);
}

#[test]
fn a_volume_that_is_no_fat32_or_leads_past_itself_is_said_to_be() {
    let at = place("fat");
    let uki = uki();
    // A boot sector without its signature, of sectors and clusters of sizes
    // no volume has; a chain that leads past the volume; a file longer than
    // its clusters.
    let (esp, _) = disk::place(disk::SMALLEST_ESP, &[]).esp;
    let boot_at = esp * 512;
    for (offset, bytes, why) in [
        (510, &[0u8, 0][..], "not FAT32"),
        (11, &1000u16.to_le_bytes()[..], "sectors of 1000 bytes"),
        (13, &[3u8][..], "clusters of 3 sectors"),
    ] {
        let raw = written(&at, Format::Raw, &uki);
        patch(&raw, boot_at + offset, bytes);
        let error = refused(&raw);
        assert!(error.contains(why), "{error}");
    }
    let chained = written(&at, Format::Raw, &uki);
    let boot: [u8; 512] = peek(&chained, boot_at);
    let reserved = u64::from(u16::from_le_bytes([boot[14], boot[15]]));
    let root = u32::from_le_bytes(boot[44..48].try_into().expect("four"));
    patch(
        &chained,
        boot_at + reserved * 512 + u64::from(root) * 4,
        &0x0FFF_FF00_u32.to_le_bytes(),
    );
    assert!(refused(&chained).contains("past the volume"));
    // The boot file's entry is in the first mebibyte after the tables,
    // where the directories are written first.
    let longer = written(&at, Format::Raw, &uki);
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
    assert!(refused(&longer).contains(&format!("a file of {} bytes", u32::MAX)));
    let _ = std::fs::remove_dir_all(&at);
}

/// A small disk -- a UKI of a few kilobytes, a data partition of one
/// mebibyte -- as qcow2 and as VMDK, written once: what each case below
/// changes a copy of. The two formats that hold a disk in less than the disk,
/// so that a copy per case is cheap; a raw disk is the ESP's five gibibytes.
fn small_disks() -> &'static [(Format, Vec<u8>)] {
    static DISKS: std::sync::OnceLock<Vec<(Format, Vec<u8>)>> = std::sync::OnceLock::new();
    DISKS.get_or_init(|| {
        let at = place("small");
        let mut uki = vec![7u8; 3000];
        uki[..2].copy_from_slice(b"MZ");
        let layout = Layout {
            guid: guid(0),
            esp: guid(1),
            uki: &uki,
            beside: &[],
            data: vec![Data {
                name: "data".to_owned(),
                bytes: 1 << 20,
                guid: guid(2),
                filesystem: None,
            }],
            whole: None,
        };
        let laid = disk::lay_out(&layout).expect("laid out");
        let extents = laid.extents(&layout.data);
        let disk = Disk {
            sectors: laid.sectors(),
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
        let _ = std::fs::remove_dir_all(&at);
        for (format, bytes) in &written {
            let read = read_bytes(bytes).unwrap_or_else(|error| panic!("{format:?}: {error}"));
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

proptest::proptest! {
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
            proptest::prop_assert!(error.to_string().starts_with("input"), "{error}");
        }
    }
}

// --- the oracle --------------------------------------------------------

#[test]
#[ignore = "an oracle: needs qemu-img, and the mechanism stage runs it"]
fn what_qemu_img_writes_in_each_format_is_read_the_same() {
    let at = place("oracle");
    let uki = uki();
    let ours = written(&at, Format::Qcow2, &uki);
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
        let read = read::image(&path).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(read.format, format, "{name}");
        assert_eq!(
            differs(&read.uki, &uki),
            None,
            "{name}: another UKI was read back"
        );
    }
    // What qemu-img compresses, this refuses by name.
    let compressed = converted("theirs-compressed.qcow2", &["-O", "qcow2", "-c"]);
    assert!(refused(&compressed).contains("compressed qcow2 cluster"));
    let _ = std::fs::remove_dir_all(&at);
}
