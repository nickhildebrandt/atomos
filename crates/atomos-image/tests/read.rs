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

use atomos_boot_disk::disk::boot_image;
use atomos_boot_disk::sector::Size;
use atomos_image::disk::{self, Data, Layout};
use atomos_image::entries::{self, Kind, Version};
use atomos_image::read::Format;
use atomos_image::sparse::Disk;
use atomos_image::{qcow2, raw, read, vmdk};

use common::{guid, place};

/// A UKI as far as the reader is concerned: what a PE file begins with, and
/// enough after it to cross clusters and a FAT chain of many links,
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

/// The disks atomos writes: the raw disk every hypervisor imports, and the
/// qcow2 a test starts a machine from.
const FORMATS: [Format; 2] = [Format::Qcow2, Format::Raw];

/// The disk of a machine with one pool and `uki` on its ESP, as `format`.
fn disk_file(at: &Path, format: Format, uki: &[u8]) -> PathBuf {
    disk_beside(at, format, uki, &[])
}

/// [`disk_file`], `beside` the UKI on its ESP.
fn disk_beside(
    at: &Path,
    format: Format,
    uki: &[u8],
    beside: &[atomos_fat::write::File<'_>],
) -> PathBuf {
    disk_in(at, (format, Size::Bytes512), uki, beside)
}

/// [`disk_beside`], laid out in sectors of `sector`'s size.
fn disk_in(
    at: &Path,
    (format, sector): (Format, Size),
    uki: &[u8],
    beside: &[atomos_fat::write::File<'_>],
) -> PathBuf {
    let layout = Layout {
        sector,
        guid: guid(0),
        boot: Some(disk::Boot {
            esp: guid(1),
            uki,
            beside,
            system: None,
        }),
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

/// [`patch`] the partition table of the raw disk image at `path`, and seal
/// it again as its tool would: the entry array's checksum, then the
/// header's (the UEFI Specification 2.10, 5.3.2). What is read is then what
/// was patched, not a table whose checksum fails, which the reader refuses
/// before it reads a word of it.
fn patch_table(path: &Path, at: u64, bytes: &[u8]) {
    patch(path, at, bytes);
    reseal(path);
}

/// Seal the partition table of the raw disk image at `path` again, as
/// [`patch_table`] does.
fn reseal(path: &Path) {
    let mut disk = std::fs::read(path).expect("the disk");
    let held = u64::try_from(disk.len()).expect("a length");
    seal(&mut disk, 0, held);
    std::fs::write(path, disk).expect("written");
}

/// Seal the partition table of the disk of 512-byte sectors that begins at
/// `disk` in `bytes`, of which `held` bytes are there and the rest reads as
/// noughts: its entry array's checksum over the entries its header says,
/// then its header's.
fn seal(bytes: &mut [u8], disk: u64, held: u64) {
    let header = disk + 512;
    let count = u64::from(u32::from_le_bytes(get(bytes, header + 80)));
    let size = u64::from(u32::from_le_bytes(get(bytes, header + 84)));
    let entries = disk + u64::from_le_bytes(get(bytes, header + 72)) * 512;
    let length = count * size;
    let there = (disk + held).min(entries + length).saturating_sub(entries);
    let mut array = vec![0u8; usize::try_from(length).expect("in memory")];
    let (from, there) = (
        usize::try_from(entries).expect("in memory"),
        usize::try_from(there).expect("in memory"),
    );
    array[..there].copy_from_slice(&bytes[from..from + there]);
    put(
        bytes,
        header + 88,
        &atomos_checksum::IEEE.checksum(&array).to_le_bytes(),
    );
    put(bytes, header + 16, &[0; 4]);
    let sealed = atomos_checksum::IEEE.checksum(&get::<92>(bytes, header));
    put(bytes, header + 16, &sealed.to_le_bytes());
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
        atomos_error::said(&error)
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
            .unwrap_or_else(|error| panic!("{format:?}: {}", atomos_error::said(&error)));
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

/// A UKI of atomos's that says `version` in its `.osrel`, as systemd-boot
/// reads one ([`atomos_testkit::uki`]), its command line `word` and enough
/// after it to cross clusters and a FAT chain of many links.
fn version_uki(version: &str, word: &str) -> Vec<u8> {
    let long: String = (0..1_234_567u32)
        .map(|n| char::from(b'a' + u8::try_from(n % 26).expect("a letter")))
        .collect();
    atomos_testkit::uki::of_version(version, &format!("{word} {long}"))
}

/// The word `image`'s command line begins with: which of a test's UKIs it
/// is.
fn word_of(image: &[u8]) -> String {
    atomos_testkit::uki::said(image)
        .split(' ')
        .next()
        .unwrap_or_default()
        .to_owned()
}

/// The version a disk of [`slotted`] runs.
const RUNNING: &str = "20261209t0130z";

/// A disk whose system is in its slot, the version [`RUNNING`], started by
/// systemd-boot at the fallback path: its ESP holds `uki` under that
/// version's name, the version's two entries and atomos's `loader.conf`,
/// as a build lays them, and `beside` them the files given -- written in
/// `at` as `name`.
fn slotted(at: &Path, name: &str, uki: &[u8], beside: &[atomos_fat::write::File<'_>]) -> PathBuf {
    let image = vec![5; 2 * atomos_image::verity::BLOCK];
    let held = atomos_image::verity::write(&image, [1; 32]).expect("held");
    let layout = Layout {
        sector: Size::Bytes512,
        guid: guid(0),
        boot: Some(disk::Boot {
            esp: guid(1),
            uki,
            beside,
            system: Some(disk::System {
                image: &image,
                verity: &held.partition,
                held: held.verity,
                version: RUNNING,
                loader: b"MZ, systemd-boot",
            }),
        }),
        data: Vec::new(),
        whole: None,
    };
    let path = at.join(name);
    disk::write(&layout, &mut File::create(&path).expect("a file")).expect("a disk");
    path
}

/// A disk of no system, in a directory `name` of `at`: systemd-boot at the
/// fallback path and `beside` it on its ESP the files given -- UKIs under
/// `EFI/Linux/`, of which systemd-boot makes entries by itself, and no
/// settings of atomos's to name a default.
fn unified(at: &Path, name: &str, beside: &[atomos_fat::write::File<'_>]) -> PathBuf {
    let within = at.join(name);
    std::fs::create_dir_all(&within).expect("made");
    disk_beside(&within, Format::Raw, b"MZ, systemd-boot", beside)
}

/// The name of the entry `read::image` says the disk at `path` starts.
fn started_name(path: &Path) -> Option<String> {
    read::image(path)
        .expect("read")
        .started
        .map(|started| started.name)
}

/// The UKI of `version`, `uki`, and its two entries, beside a layout's:
/// its system entry named with `count` -- `+3-0`, `+0-3`, or nothing -- and
/// written as an update writes it; its UKI left out where there is none.
fn a_version(version: &str, count: &str, uki: Option<&[u8]>) -> Vec<(String, Vec<u8>)> {
    let named = Version::new(version).expect("a moment");
    let mut files = vec![
        (
            format!("{}/atomos_{version}{count}.conf", entries::ENTRIES),
            entries::installed(named, Kind::System).into_bytes(),
        ),
        (
            entries::path(named, Kind::Setup),
            entries::installed(named, Kind::Setup).into_bytes(),
        ),
    ];
    if let Some(uki) = uki {
        files.push((boot_image(version), uki.to_vec()));
    }
    files
}

/// `files` as the FAT writer takes them.
fn as_files(files: &[(String, Vec<u8>)]) -> Vec<atomos_fat::write::File<'_>> {
    files
        .iter()
        .map(|(path, contents)| atomos_fat::write::File { path, contents })
        .collect()
}

/// Verifies: REQ-BOOT-216, REQ-BOOT-233. Technique: decision-table.
/// Oracle: specification.
#[test]
fn on_a_disk_with_a_system_in_its_slot_the_uki_systemd_boot_starts_is_read() {
    // decision 0061 and decision 0067 as amended, roadmap M9.84 and M8.32
    // -- systemd-boot at the fallback path, each version's UKI once under
    // `EFI/ATOMOS/` and its entries under `loader/entries/`: the system's,
    // its boots counted where an update wrote it, and atomos Setup's. The
    // UKI read is the one systemd-boot 257 starts, by the entries' one sort
    // key and versions before their counts, a row for each state an update
    // leaves. Oracle: systemd-boot's order, measured in `qemu::ranked` and
    // `setup_entry`.
    let (first, newer) = (
        version_uki(RUNNING, "running"),
        version_uki("20261210t0800z", "newer"),
    );
    let place = place("versions");
    let at = place.path();
    // Each with its entry's name and what starts it, systemd-boot at the
    // fallback path: what a disk that starts it elsewhere holds as well.
    let one = read::image(&slotted(at, "one.qcow2", &first, &[])).expect("read");
    assert!(differs(&one.uki, &first).is_none());
    assert_eq!(
        one.started,
        Some(read::Started {
            name: "atomos_20261209t0130z.conf".to_owned(),
            loader: b"MZ, systemd-boot".to_vec(),
        })
    );
    // An update not yet started, its three tries all left, beside the
    // version that runs, which counts no boots, and a UKI and an entry of
    // another's and a UKI staged under a name nothing reads: the newer
    // version, as systemd-boot 257 ranks the entries by the version each
    // says, under atomos's one sort key -- the disk `atomos test` acts on
    // is the newer, never the one that runs (M9.84).
    let mut update = a_version("20261210t0800z", "+3-0", Some(&newer));
    update.push((
        "EFI/ATOMOS/another.efi".to_owned(),
        b"MZ, not atomos's".to_vec(),
    ));
    update.push((
        "loader/entries/another.conf".to_owned(),
        b"title another\nefi /EFI/ATOMOS/another.efi\n".to_vec(),
    ));
    update.push((
        "EFI/ATOMOS/20261211t0800z.new".to_owned(),
        b"MZ, a UKI staged".to_vec(),
    ));
    let two = read::image(&slotted(at, "two.qcow2", &first, &as_files(&update))).expect("read");
    assert_eq!(word_of(&two.uki), "newer");
    assert_eq!(
        two.started.map(|started| started.name).as_deref(),
        Some("atomos_20261210t0800z+3-0.conf")
    );
    // An update with no tries left, which never completed a boot -- its
    // ending in capitals, as FAT keeps any case: ranked last, so the
    // version before is the one the machine starts.
    let spent: Vec<(String, Vec<u8>)> = a_version("20261210t0800z", "+0-3", Some(&newer))
        .into_iter()
        .map(|(path, contents)| (path.replace("+0-3.conf", "+0-3.CONF"), contents))
        .collect();
    let three = read::image(&slotted(at, "three.qcow2", &first, &as_files(&spent))).expect("read");
    assert!(
        differs(&three.uki, &first).is_none(),
        "the spent update was read"
    );
    assert_eq!(
        three.started.map(|started| started.name).as_deref(),
        Some("atomos_20261209t0130z.conf")
    );
    // A newer version marked good, counting no boots: the machine starts it.
    let blessed = a_version("20261210t0800z", "", Some(&newer));
    let four = read::image(&slotted(at, "four.qcow2", &first, &as_files(&blessed))).expect("read");
    assert_eq!(word_of(&four.uki), "newer");
    assert_eq!(
        four.started.map(|started| started.name).as_deref(),
        Some("atomos_20261210t0800z.conf")
    );
}

/// Verifies: REQ-BOOT-233, REQ-BOOT-239. Technique: partition. Oracle:
/// specification -- systemd-boot 257's `boot_entry_add_type1` and
/// `config_select_default_entry`.
#[test]
fn on_a_disk_with_a_system_in_its_slot_an_entry_systemd_boot_would_not_start_is_passed_over() {
    // Roadmap M8.32: beside the version in its slot, a newer version whose
    // entries systemd-boot would not start it by.
    let place = place("passed-over");
    let at = place.path();
    let (first, newer) = (
        version_uki(RUNNING, "running"),
        version_uki("20261210t0800z", "newer"),
    );
    // A newer version's atomos Setup entry alone, its UKI beside it: no
    // system entry of it, and atomos's default names system entries alone,
    // so never the one systemd-boot is read to start.
    let setup: Vec<(String, Vec<u8>)> = a_version("20261210t0800z", "", Some(&newer))
        .into_iter()
        .filter(|(path, _)| !path.ends_with("atomos_20261210t0800z.conf"))
        .collect();
    let five = slotted(at, "five.qcow2", &first, &as_files(&setup));
    assert_eq!(word_of(&read::image(&five).expect("read").uki), "running");
    assert_eq!(
        started_name(&five).as_deref(),
        Some("atomos_20261209t0130z.conf")
    );
    // The entry systemd-boot would rank first naming a UKI that is not
    // there: systemd-boot 257 lists no such entry, so the next is the one
    // it starts.
    let missing = a_version("20261210t0800z", "+3-0", None);
    let six = slotted(at, "six.qcow2", &first, &as_files(&missing));
    assert_eq!(
        started_name(&six).as_deref(),
        Some("atomos_20261209t0130z.conf")
    );
    // Nor one that names no UKI at all: cut short before its `efi` line.
    let cut: Vec<(String, Vec<u8>)> = a_version("20261210t0800z", "+3-0", Some(&newer))
        .into_iter()
        .map(|(path, contents)| {
            if path.ends_with("+3-0.conf") {
                (path, b"title atomos\n".to_vec())
            } else {
                (path, contents)
            }
        })
        .collect();
    let seven = slotted(at, "seven.qcow2", &first, &as_files(&cut));
    assert_eq!(word_of(&read::image(&seven).expect("read").uki), "running");
    assert_eq!(
        started_name(&seven).as_deref(),
        Some("atomos_20261209t0130z.conf")
    );
}

/// An ESP's files, each its path from the root and its contents, as
/// `read::started_in` takes them: `versions`' UKIs and entries, each its
/// version and the count its system entry's name carries, and atomos's
/// `loader.conf` where `defaulted`.
fn esp_of(versions: &[(&str, &str)], defaulted: bool) -> Vec<(String, Vec<u8>)> {
    let mut files: Vec<(String, Vec<u8>)> = versions
        .iter()
        .flat_map(|(version, count)| a_version(version, count, Some(b"MZ, a UKI")))
        .collect();
    if defaulted {
        files.push((
            entries::LOADER_CONF.to_owned(),
            entries::loader_conf().into_bytes(),
        ));
    }
    files
}

/// `files` as `read::started_in` takes them.
fn listed(files: &[(String, Vec<u8>)]) -> Vec<(&str, &[u8])> {
    files
        .iter()
        .map(|(path, contents)| (path.as_str(), contents.as_slice()))
        .collect()
}

/// Verifies: REQ-BOOT-239. Technique: decision-table, with its breaker.
/// Oracle: specification -- systemd-boot 257's `config_select_default_entry`,
/// measured in `setup_entry` (QEMU).
#[test]
fn where_every_system_entry_is_out_of_tries_atomos_s_default_starts_a_system_and_never_setup() {
    // Roadmap M8.32, the coordinator's ruling of 2026-12-28 19:09: a failed
    // update, its three tries spent, and the version before's try cut
    // short by a power cut -- no system entry has a try left. Setup's
    // entries count none, so they rank before every entry out of tries.
    let cut = [("20261213t1300z", "+0-3"), ("20261213t1200z", "+0-1")];
    let started = |files: &[(&str, &[u8])], default: Option<&str>| {
        atomos_image::boot_entries::started(&read::menu_of(files), default, |_, _| false)
            .expect("no tie")
            .map(|entry| entry.file.clone())
    };
    let laid = esp_of(&cut, true);
    let files = listed(&laid);
    assert_eq!(
        started(&files, Some(entries::DEFAULT)).as_deref(),
        Some("atomos_20261213t1300z+0-3.conf"),
        "the newest system, out of tries, never a Setup"
    );
    assert_eq!(
        read::started_in(&files).expect("one starts"),
        boot_image("20261213t1300z")
    );
    assert_eq!(
        read::menu_of(&files)
            .first()
            .map(|entry| entry.file.as_str()),
        Some("atomos_20261213t1300z-setup.conf"),
        "Setup ranks first, and only the default passes it over"
    );
    // The breaker: the same ESP without atomos's `loader.conf` starts the
    // first of the menu, the newer version's Setup entry -- its UKI, in the
    // profile that installs over the disks.
    let bare = esp_of(&cut, false);
    assert_eq!(
        started(&listed(&bare), None).as_deref(),
        Some("atomos_20261213t1300z-setup.conf")
    );
}

/// Verifies: REQ-BOOT-217. Technique: decision-table. Oracle: specification.
#[test]
fn where_only_the_directory_orders_two_ukis_the_one_started_is_read_only_of_the_same_bytes() {
    // roadmap M9.84 -- two names systemd-boot ranks the same, first: all
    // lower case, one counted and one not. Of the same bytes, either starts
    // the same; of others, which starts is the directory's order, which a
    // rename changes, and the disk is refused, both named. And UKIs of
    // which systemd-boot makes no entry, and none other: no UKI is started,
    // and the fallback path's loader is never taken for one.
    let (first, newer, copy) = (
        version_uki(RUNNING, "running"),
        version_uki("20261210t0800z", "newer"),
        version_uki("20261210t0800z", "copy"),
    );
    let place = place("tied");
    let at = place.path();
    let tied = |other| {
        [
            atomos_fat::write::File {
                path: "EFI/Linux/atomos_20261210t0800z+3-0.efi",
                contents: newer.as_slice(),
            },
            atomos_fat::write::File {
                path: "EFI/Linux/atomos_20261210t0800z.efi",
                contents: other,
            },
            // No UKI: no entry, and no part of the menu.
            atomos_fat::write::File {
                path: "EFI/Linux/README",
                contents: b"not a UKI",
            },
        ]
    };
    let same = read::image(&unified(at, "same", &tied(newer.as_slice()))).expect("read");
    assert_eq!(word_of(&same.uki), "newer");
    let tie = refused(&unified(at, "others", &tied(copy.as_slice())));
    assert!(
        matches!(
            &tie,
            read::Error::Unreadable {
                why: read::Unreadable::Tie(atomos_image::boot_entries::Error::Tie { one, other }),
                ..
            } if one == "atomos_20261210t0800z+3-0.efi" && other == "atomos_20261210t0800z.efi"
        ),
        "{}",
        atomos_error::said(&tie)
    );
    // Two system entries of one version, counted and not, rank the same:
    // the same text starts the same, another is refused.
    let entry = entries::installed(
        Version::new("20261210t0800z").expect("a moment"),
        Kind::System,
    );
    let other_entry =
        "title another\nsort-key atomos\nversion 20261210t0800z\nefi /EFI/BOOT/BOOTX64.EFI\n";
    let entries_tied = |other: &str, name: &str| {
        let files = [
            atomos_fat::write::File {
                path: "loader/entries/atomos_20261210t0800z+3-0.conf",
                contents: entry.as_bytes(),
            },
            atomos_fat::write::File {
                path: "loader/entries/atomos_20261210t0800z.conf",
                contents: other.as_bytes(),
            },
            atomos_fat::write::File {
                path: "EFI/ATOMOS/atomos_20261210t0800z.efi",
                contents: newer.as_slice(),
            },
        ];
        slotted(at, name, &first, &files)
    };
    assert_eq!(
        word_of(
            &read::image(&entries_tied(&entry, "texts.qcow2"))
                .expect("read")
                .uki
        ),
        "newer"
    );
    let tie = refused(&entries_tied(other_entry, "text-others.qcow2"));
    assert!(
        matches!(
            &tie,
            read::Error::Unreadable {
                why: read::Unreadable::Tie(_),
                ..
            }
        ),
        "{}",
        atomos_error::said(&tie)
    );
    // UKIs systemd-boot makes no entry of, and no entry beside them: the
    // disk is refused, every such file named.
    let none = refused(&disk_beside(
        at,
        Format::Raw,
        b"MZ, the fallback path's",
        &[atomos_fat::write::File {
            path: "EFI/Linux/atomos_20261209t0130z.efi",
            contents: b"MZ, a UKI with no .osrel",
        }],
    ));
    assert!(
        matches!(
            &none,
            read::Error::Unreadable { why: read::Unreadable::NoEntry { files }, .. }
                if files == &["EFI/Linux/atomos_20261209t0130z.efi".to_owned()]
        ),
        "{}",
        atomos_error::said(&none)
    );
}

/// A disk image in memory, `held`, whose read that covers the byte
/// `failing` fails, as a sector its device cannot read does; where each
/// read began, and how long it was, is kept in `reads`.
struct Faulted {
    held: std::io::Cursor<Vec<u8>>,
    failing: Option<u64>,
    reads: Vec<(u64, usize)>,
}

impl std::io::Read for Faulted {
    fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
        let at = self.held.position();
        let end = at + u64::try_from(into.len()).expect("a length");
        if self
            .failing
            .is_some_and(|failing| (at..end).contains(&failing))
        {
            return Err(std::io::Error::other("a sector that cannot be read"));
        }
        self.reads.push((at, into.len()));
        self.held.read(into)
    }
}

impl std::io::Seek for Faulted {
    fn seek(&mut self, to: std::io::SeekFrom) -> std::io::Result<u64> {
        self.held.seek(to)
    }
}

/// Verifies: REQ-BOOT-217. Technique: fault-injection. Oracle:
/// specification.
#[test]
fn two_ukis_ranked_alike_of_which_one_cannot_be_read_whole_refuse_the_disk() {
    // roadmap M9.84 -- two UKIs systemd-boot ranks the same are held to the
    // same bytes; where one of them cannot be read whole, whether they are
    // the same is not known, and the disk is refused, never read as though
    // they were. The fault is a cluster in the middle of one of them, one
    // the ranking does not read: of the reads of a whole disk, the middle
    // one of those of a cluster's size read once.
    let newer = version_uki("20261210t0800z", "newer");
    let place = place("tied-unread");
    let tied = [
        atomos_fat::write::File {
            path: "EFI/Linux/atomos_20261210t0800z+3-0.efi",
            contents: newer.as_slice(),
        },
        atomos_fat::write::File {
            path: "EFI/Linux/atomos_20261210t0800z.efi",
            contents: newer.as_slice(),
        },
    ];
    let path = unified(place.path(), "same", &tied);
    let bytes = std::fs::read(&path).expect("the disk");
    let length = u64::try_from(bytes.len()).expect("a length");
    let mut whole = Faulted {
        held: std::io::Cursor::new(bytes.clone()),
        failing: None,
        reads: Vec::new(),
    };
    let read = read::from_reader(&mut whole, length, &path).expect("read");
    assert_eq!(word_of(&read.uki), "newer");
    let mut counted = std::collections::BTreeMap::<u64, usize>::new();
    for (at, _) in &whole.reads {
        *counted.entry(*at).or_default() += 1;
    }
    let once: Vec<u64> = whole
        .reads
        .iter()
        .filter(|(at, size)| *size >= 4096 && counted[at] == 1)
        .map(|(at, _)| *at)
        .collect();
    assert!(once.len() > 100, "{} clusters read once", once.len());
    let mut faulted = Faulted {
        held: std::io::Cursor::new(bytes),
        failing: Some(once[once.len() / 2]),
        reads: Vec::new(),
    };
    let refused = read::from_reader(&mut faulted, length, &path).expect_err("refused");
    let said = atomos_error::said(&refused);
    assert!(said.contains("a sector that cannot be read"), "{said}");
}

/// Verifies: REQ-BOOT-216, REQ-BOOT-233. Technique: partition,
/// fault-injection. Oracle: specification.
#[test]
fn a_disk_whose_menu_starts_an_entry_reads_the_uki_it_names_and_a_kernel_s_is_said() {
    // roadmap M9.84 and M8.32 -- systemd-boot ranks the `.conf` entries
    // under `loader/entries/` with the UKIs; the one it starts names the
    // UKI that is read, by its `efi` line. A `.conf` whose program is not there is no entry, a file there that is
    // no `.conf` is none either, and a directory the program's path goes
    // through that does not read is said. The disk's reader and the reader
    // of its ESP alone (`read::esp`) answer alike. Oracle:
    // `boot_entry_add_type1`, `boot_entry_compare` and
    // `config_select_default_entry`.
    let first = version_uki(RUNNING, "running");
    let trial: &[u8] = b"title trial\nsort-key atomos\nversion 99999999\nefi /EFI/ATOMOS/atomos_20261209t0130z.efi\n";
    let lost: &[u8] = b"title trial\nsort-key atomos\nversion 99999999\nefi /EFI/ATOMOS/gone.efi\n";
    let rooted: &[u8] = b"title trial\nsort-key atomos\nversion 99999999\nefi gone.efi\n";
    let elsewhere: &[u8] = b"title trial\nsort-key atomos\nversion 99999999\nefi /OTHER/x.efi\n";
    let place = place("described");
    let at = place.path();
    let written = |conf: &[u8], name: &str| {
        let beside = [
            atomos_fat::write::File {
                path: "loader/entries/atomos-rollback-trial+1.conf",
                contents: conf,
            },
            atomos_fat::write::File {
                path: "loader/entries/README",
                contents: b"version 99999999\nefi /EFI/ATOMOS/atomos_20261209t0130z.efi\n",
            },
            atomos_fat::write::File {
                path: "OTHER/Y",
                contents: b"y",
            },
        ];
        slotted(at, name, &first, &beside)
    };
    // The trial ranks first, and atomos's default names it not: the
    // version's system entry starts.
    let path = written(trial, "trial.qcow2");
    assert_eq!(
        started_name(&path).as_deref(),
        Some("atomos_20261209t0130z.conf")
    );
    let esp = read::esp(&path).expect("the ESP");
    let menu = esp.menu();
    assert_eq!(
        menu.iter()
            .map(|entry| (entry.file.as_str(), entry.kind))
            .collect::<Vec<_>>(),
        [
            (
                "atomos-rollback-trial+1.conf",
                atomos_image::boot_entries::Kind::Described
            ),
            (
                "atomos_20261209t0130z.conf",
                atomos_image::boot_entries::Kind::Described
            ),
            (
                "atomos_20261209t0130z-setup.conf",
                atomos_image::boot_entries::Kind::Described
            ),
        ]
    );
    assert_eq!(esp.started().expect("started"), boot_image(RUNNING));
    // Without a default the first of the menu starts, a `.conf` as any:
    // the UKI its `efi` names.
    let files: Vec<(&str, &[u8])> = vec![
        ("loader/entries/atomos-rollback-trial+1.conf", trial),
        ("EFI/ATOMOS/atomos_20261209t0130z.efi", &b"MZ"[..]),
    ];
    assert_eq!(
        read::started_in(&files).expect("started"),
        "EFI/ATOMOS/atomos_20261209t0130z.efi"
    );
    for (conf, name) in [(lost, "lost.qcow2"), (rooted, "rooted.qcow2")] {
        let path = written(conf, name);
        assert_eq!(
            started_name(&path).as_deref(),
            Some("atomos_20261209t0130z.conf"),
            "an entry whose program is not there is none: {name}"
        );
        let esp = read::esp(&path).expect("the ESP");
        assert_eq!(esp.menu().len(), 2, "{name}");
        assert_eq!(esp.started().expect("started"), boot_image(RUNNING));
    }
    // An entry whose program is not there, and no other: no entry starts.
    // Then a directory on the program's path whose chain leads off the
    // volume: on a raw disk, whose FAT is patched in place.
    let beside = [
        atomos_fat::write::File {
            path: "loader/entries/elsewhere.conf",
            contents: elsewhere,
        },
        atomos_fat::write::File {
            path: "OTHER/Y",
            contents: b"y",
        },
    ];
    let path = disk_beside(at, Format::Raw, &first, &beside);
    let none = refused(&path);
    assert!(
        matches!(
            &none,
            read::Error::Unreadable { why: read::Unreadable::NoEntry { files }, .. }
                if files == &["loader/entries/elsewhere.conf".to_owned()]
        ),
        "{}",
        atomos_error::said(&none)
    );
    let volume = Volume::of(&path);
    let other = first_of(&volume.entry(&path, volume.root, b"OTHER      "));
    let past = u32::try_from(volume.clusters + 2).expect("a cluster number");
    volume.link(&path, other, past);
    says(
        &refused(&path),
        &format!("a FAT chain through cluster {past}, past the volume"),
    );
}

/// Verifies: REQ-BOOT-216. Technique: partition. Oracle: specification.
#[test]
fn a_disk_whose_menu_starts_a_kernel_s_entry_says_so() {
    // roadmap M9.84 and M8.32 -- an entry that names a kernel (`linux`)
    // starts no UKI a test's image is laid over: said by the disk and its
    // ESP alike, the entry named. Oracle: `boot_entry_add_type1`.
    let kernel: &[u8] = b"title kernel\nsort-key atomos\nversion 99999999\nlinux /OTHER/Y\n";
    let place = place("kernel");
    let path = disk_beside(
        place.path(),
        Format::Raw,
        &version_uki(RUNNING, "running"),
        &[
            atomos_fat::write::File {
                path: "loader/entries/kernel.conf",
                contents: kernel,
            },
            atomos_fat::write::File {
                path: "OTHER/Y",
                contents: b"y",
            },
        ],
    );
    let said = refused(&path);
    assert!(
        matches!(
            &said,
            read::Error::Unreadable { why: read::Unreadable::Kernel { file }, .. }
                if file == "kernel.conf"
        ),
        "{}",
        atomos_error::said(&said)
    );
    assert!(matches!(
        read::esp(&path).expect("the ESP").started(),
        Err(read::Unreadable::Kernel { file }) if file == "kernel.conf"
    ));
}

#[test]
fn on_an_esp_shared_with_another_system_the_version_atomos_put_there_is_read() {
    // Decision 0061, stage 3: `atomos install --beside` writes the
    // directories it makes as eight-and-three names, with no long name, the
    // version's UKI and its system entry, and systemd-boot under
    // `EFI/atomos/` -- the fallback path stays the other system's. Their
    // loader is no UKI; the version's is what the disk starts, by atomos's
    // systemd-boot.
    let temporary = place("beside");
    let theirs = b"MZ, the other system's boot loader";
    let path = disk_file(temporary.path(), Format::Raw, theirs);
    let (esp, sectors) = disk::place(true, &[], Size::Bytes512)
        .region
        .expect("a disk of the boot set")
        .esp;
    let file = File::options()
        .read(true)
        .write(true)
        .open(&path)
        .expect("the disk");
    let mut shared =
        atomos_fat::edit::Editor::open(&file, esp * 512, sectors * 512).expect("their ESP");
    let ours = version_uki("20261209t0130z", "ours");
    shared
        .put(&boot_image("20261209t0130z"), &ours)
        .expect("the version's UKI");
    let version = Version::new("20261209t0130z").expect("a moment");
    shared
        .put(
            &entries::path(version, Kind::System),
            entries::installed(version, Kind::System).as_bytes(),
        )
        .expect("the version's system entry");
    shared
        .put(
            atomos_boot_disk::disk::BESIDE_LOADER,
            b"MZ, atomos's systemd-boot",
        )
        .expect("atomos's loader");
    let read = read::image(&path).expect("read");
    assert_eq!(differs(&read.uki, &ours), None, "their loader was read");
    assert_eq!(
        read.started,
        Some(read::Started {
            name: "atomos_20261209t0130z.conf".to_owned(),
            loader: b"MZ, atomos's systemd-boot".to_vec(),
        })
    );
    // Their loader at the fallback path: the firmware starts atomos only by
    // a boot entry naming its own on the ESP, by its number, GUID, first
    // sector and size -- what `atomos test` gives the firmware it starts
    // this disk in.
    let mut front = vec![0u8; 34 * 512];
    std::os::unix::fs::FileExt::read_exact_at(&file, &mut front, 0).expect("its table");
    let held = atomos_boot_disk::gpt::read(&front, Size::Bytes512)
        .expect("a table")
        .held();
    let partition = held
        .iter()
        .find(|held| held.kind == atomos_boot_disk::gpt::Kind::EfiSystem.guid())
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
        .put(
            atomos_boot_disk::disk::BOOT_FILE,
            b"MZ, atomos's systemd-boot",
        )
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
    patch_table(&raw, first_entry, &guid(9).bytes());
    says(&refused(&raw), "no EFI System Partition");

    // A disk whose ESP holds no boot file.
    let raw = disk_file(at, Format::Raw, &uki());
    let (esp, _) = disk::place(true, &[], Size::Bytes512)
        .region
        .expect("a disk of the boot set")
        .esp;
    let boot: [u8; 512] = peek(&raw, esp * 512);
    let reserved = u64::from(u16::from_le_bytes([boot[14], boot[15]]));
    let tables =
        u64::from(boot[16]) * u64::from(u32::from_le_bytes(boot[36..40].try_into().expect("four")));
    let root = (esp + reserved + tables) * 512;
    // The volume's label stands first in the root, the EFI directory after.
    let label: [u8; 32] = peek(&raw, root);
    assert_eq!(
        &label[..11],
        b"ATOMOS ESP ",
        "the root directory's first entry"
    );
    let mut entry: [u8; 32] = peek(&raw, root + 32);
    assert_eq!(
        &entry[..11],
        b"EFI        ",
        "the root directory's second entry"
    );
    entry[..11].copy_from_slice(b"LINUX      ");
    patch(&raw, root + 32, &entry);
    says(&refused(&raw), "no EFI/BOOT/BOOTX64.EFI");
}

#[test]
fn what_this_does_not_read_is_refused_by_name_rather_than_read_wrong() {
    let temporary = place("unread");
    let at = temporary.path();
    let uki = uki();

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

    // The descriptor VMware reads a raw disk through holds no disk: the raw
    // file it names is what is read, and it says so.
    let raw = disk_file(at, Format::Raw, &uki);
    let descriptor = at.join("disk.vmdk");
    std::fs::write(
        &descriptor,
        vmdk::descriptor(
            &Disk {
                sectors: std::fs::metadata(&raw).expect("there").len() / 512,
                extents: &[],
            },
            "disk-512.raw",
            7,
        )
        .expect("a descriptor"),
    )
    .expect("written");
    says(
        &refused(&descriptor),
        "a VMDK descriptor, which holds no disk",
    );
    says(&refused(&descriptor), "name the raw disk it describes");
    // Only the whole of its first line: a file that begins as one would but
    // stops short is read as a disk, which it is too short to be.
    let short = at.join("short.vmdk");
    std::fs::write(&short, b"# Disk Desc").expect("written");
    says(
        &refused(&short),
        "92 bytes at 512 are past the end of the disk",
    );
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

    // A root directory whose chain leads back to itself.
    let raw = disk_file(at, Format::Raw, &uki);
    let (esp, _) = disk::place(true, &[], Size::Bytes512)
        .region
        .expect("a disk of the boot set")
        .esp;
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

    // An ESP that ends at the last sector a GPT can name -- its size one
    // sector more than a count holds -- and one that starts there, past any
    // disk. Each is refused by the one check of a table's partitions, for
    // where it lies, before anything is counted of it (archreview-r28
    // R28-8).
    for (first, last, why) in [
        (
            0,
            u64::MAX,
            "starts before the first sector its table lets a partition use",
        ),
        (u64::MAX, u64::MAX, "and the disk's last usable sector is"),
    ] {
        let raw = disk_file(at, Format::Raw, &uki);
        let (entry, number) = esp_entry(&raw);
        patch_table(&raw, entry + 32, &first.to_le_bytes());
        patch_table(&raw, entry + 40, &last.to_le_bytes());
        let refused = refused(&raw);
        says(
            &refused,
            &format!("the partition table's entry {number} is no partition a disk can hold"),
        );
        says(&refused, why);
    }
}

/// The disk image at `path` with every entry but the ESP's given up -- its
/// type nought -- so that the ESP may be moved to any sector.
fn esp_alone(path: &Path) {
    let header: [u8; 92] = peek(path, 512);
    let entries = u64::from_le_bytes(header[72..80].try_into().expect("eight")) * 512;
    let size = u64::from(u32::from_le_bytes(header[84..88].try_into().expect("four")));
    let (esp, _) = esp_entry(path);
    for entry in (0..128).map(|index| entries + index * size) {
        if entry != esp {
            patch(path, entry, &[0; 16]);
        }
    }
    reseal(path);
}

/// Where the ESP's entry of the disk image at `path` is, in bytes, and its
/// number, as the kernel numbers a partition.
fn esp_entry(path: &Path) -> (u64, u64) {
    let header: [u8; 92] = peek(path, 512);
    let entries = u64::from_le_bytes(header[72..80].try_into().expect("eight")) * 512;
    let size = u64::from(u32::from_le_bytes(header[84..88].try_into().expect("four")));
    let esp = atomos_boot_disk::gpt::Kind::EfiSystem.guid().bytes();
    (0..128)
        .map(|index| (entries + index * size, index + 1))
        .find(|(entry, _)| peek::<16>(path, *entry) == esp)
        .expect("an ESP")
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
}

/// Verifies: REQ-BOOT-164. The image reader takes a partition table through
/// atomos's one checked reader of a table, which holds both its checksums
/// and a header of the 92 bytes atomos's tools write: a table
/// whose checksums hold is read; one whose header fails its checksum is
/// refused, and so is one whose entry array fails its own -- each by name,
/// before a word of it is read -- and the same change sealed again is read,
/// so that the checksum alone is what refused it. Technique: fault
/// injection, one byte the reader otherwise ignores changed in the header
/// and in an entry, and each stored checksum changed alone. Oracle: the
/// UEFI Specification 2.10, 5.3.2 -- the header's CRC32 over its 92 bytes
/// with the field itself nought, and the entry array's over every entry the
/// header counts -- and `HeaderSize`, which UEFI allows up to a block and
/// atomos's tools write as 92: a header of 96 sealed over its first 92 is
/// refused by it alone.
#[test]
fn a_table_whose_header_or_entries_fail_their_checksum_is_refused() {
    let temporary = place("checksums");
    let at = temporary.path();
    let uki = uki();
    let both_right = disk_file(at, Format::Raw, &uki);
    let image = read::image(&both_right).expect("a table whose checksums hold");
    assert_eq!(differs(&image.uki, &uki), None);

    // The disk's own GUID, which nothing of the reading asks, and the
    // header's checksum itself.
    let guid = disk_file(at, Format::Raw, &uki);
    patch(&guid, 512 + 56, &[peek::<1>(&guid, 512 + 56)[0] ^ 0x01]);
    says(
        &refused(&guid),
        "the partition table's header fails its checksum",
    );
    let stored = disk_file(at, Format::Raw, &uki);
    let checksum = u32::from_le_bytes(peek(&stored, 512 + 16));
    patch(&stored, 512 + 16, &checksum.wrapping_add(1).to_le_bytes());
    says(
        &refused(&stored),
        "the partition table's header fails its checksum",
    );

    // A byte of the ESP's name, which nothing of the reading asks either,
    // and the entry array's checksum, which the header holds -- the header
    // sealed again over it, so that only the array's fails.
    let raw = disk_file(at, Format::Raw, &uki);
    let (entry, _) = esp_entry(&raw);
    patch(&raw, entry + 56, &[peek::<1>(&raw, entry + 56)[0] ^ 0x01]);
    says(
        &refused(&raw),
        "the partition table's entry array fails its checksum",
    );
    let raw = disk_file(at, Format::Raw, &uki);
    let array = u32::from_le_bytes(peek(&raw, 512 + 88));
    patch(&raw, 512 + 88, &array.wrapping_add(1).to_le_bytes());
    let mut disk = std::fs::read(&raw).expect("the disk");
    put(&mut disk, 512 + 16, &[0; 4]);
    let sealed = atomos_checksum::IEEE.checksum(&get::<92>(&disk, 512));
    put(&mut disk, 512 + 16, &sealed.to_le_bytes());
    std::fs::write(&raw, disk).expect("written");
    says(
        &refused(&raw),
        "the partition table's entry array fails its checksum",
    );

    // The same change to the name, sealed again as its tool would: read.
    let raw = disk_file(at, Format::Raw, &uki);
    let (entry, _) = esp_entry(&raw);
    patch_table(&raw, entry + 56, &[peek::<1>(&raw, entry + 56)[0] ^ 0x01]);
    let image = read::image(&raw).expect("the changed table, sealed again");
    assert_eq!(differs(&image.uki, &uki), None);

    // A header that says it is 96 bytes long, its checksum over the 92 the
    // reader takes: refused by its size alone, a change against the image
    // reader before it (UEFI allows up to a block; atomos writes 92).
    let longer = disk_file(at, Format::Raw, &uki);
    let mut disk = std::fs::read(&longer).expect("the disk");
    put(&mut disk, 512 + 12, &96u32.to_le_bytes());
    put(&mut disk, 512 + 16, &[0; 4]);
    let sealed = atomos_checksum::IEEE.checksum(&get::<92>(&disk, 512));
    put(&mut disk, 512 + 16, &sealed.to_le_bytes());
    std::fs::write(&longer, disk).expect("written");
    says(
        &refused(&longer),
        "the partition table's header fails its checksum",
    );
}

#[test]
fn a_partition_table_that_is_none_is_said_to_be_none() {
    let temporary = place("tabled");
    let at = temporary.path();
    let uki = uki();
    // Entries of a size no table has; an ESP that ends before it starts.
    let sized = disk_file(at, Format::Raw, &uki);
    patch_table(&sized, 512 + 84, &100u32.to_le_bytes());
    says(&refused(&sized), "entries of 100 bytes");
    // Boundary values of the ESP's entry against the header's usable
    // sectors and the disk (the UEFI Specification 2.11, 5.3.2 and 5.3.3):
    // ending before it begins, ending on the last usable sector -- read --
    // and on the one after it, each refused naming the entry.
    let backwards = disk_file(at, Format::Raw, &uki);
    let (entry, number) = esp_entry(&backwards);
    let named = format!("the partition table's entry {number} is no partition a disk can hold");
    patch_table(&backwards, entry + 32, &100u64.to_le_bytes());
    patch_table(&backwards, entry + 40, &50u64.to_le_bytes());
    let reversed = refused(&backwards);
    says(&reversed, &named);
    says(&reversed, "ends before it begins");
    let header: [u8; 92] = peek(&backwards, 512);
    let last_usable = u64::from_le_bytes(header[48..56].try_into().expect("eight"));
    let whole = disk_file(at, Format::Raw, &uki);
    esp_alone(&whole);
    patch_table(&whole, entry + 40, &last_usable.to_le_bytes());
    let image = read::image(&whole).expect("an ESP to the last usable sector");
    assert_eq!(differs(&image.uki, &uki), None);
    let past = disk_file(at, Format::Raw, &uki);
    esp_alone(&past);
    patch_table(&past, entry + 40, &(last_usable + 1).to_le_bytes());
    let outside = refused(&past);
    says(&outside, &named);
    says(
        &outside,
        &format!("and the disk's last usable sector is {last_usable}"),
    );
    // A header that says the disk is larger than it is: an ESP inside its
    // usable sectors is still held to the disk -- to its last sector, read;
    // to the one after it, refused.
    let disk_sectors = std::fs::metadata(&past).expect("there").len() / 512;
    for (last, read) in [(disk_sectors - 1, true), (disk_sectors, false)] {
        let larger = disk_file(at, Format::Raw, &uki);
        esp_alone(&larger);
        patch_table(&larger, 512 + 48, &(disk_sectors + 100).to_le_bytes());
        patch_table(&larger, entry + 40, &last.to_le_bytes());
        if read {
            let image = read::image(&larger).expect("an ESP to the disk's last sector");
            assert_eq!(differs(&image.uki, &uki), None);
        } else {
            let first = u64::from_le_bytes(peek(&larger, entry + 32));
            says(
                &refused(&larger),
                &format!(
                    "an EFI System Partition from sector {first} to {last}, and the disk's last \
                     sector is {}",
                    disk_sectors - 1
                ),
            );
        }
    }
}

#[test]
fn a_volume_that_is_no_fat_or_leads_past_itself_is_said_to_be() {
    let temporary = place("fat");
    let at = temporary.path();
    let uki = uki();
    // A boot sector without its signature, or with the size of a root
    // directory or of a table in the fields FAT16 has them in -- a root
    // region beside FAT32's root chain, a 16-bit table of FAT32's count of
    // clusters; of sectors and clusters of sizes no volume has; a chain that
    // leads past the volume; a file longer than its clusters.
    let (esp, _) = disk::place(true, &[], Size::Bytes512)
        .region
        .expect("a disk of the boot set")
        .esp;
    let boot_at = esp * 512;
    for (offset, bytes, why) in [
        (
            510,
            &[0u8, 0][..],
            "no FAT volume: its boot sector has no signature",
        ),
        (
            17,
            &512u16.to_le_bytes()[..],
            "laid out as FAT32's and says a root region of 512 entries",
        ),
        (
            22,
            &1u16.to_le_bytes()[..],
            "laid out as FAT12's or FAT16's and counts",
        ),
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
/// mebibyte -- as qcow2, written once: what each case below changes a copy
/// of. The format that holds a disk in less than the disk, so that a copy
/// per case is cheap; a raw disk is the ESP's five gibibytes.
fn small_disk() -> &'static [u8] {
    static DISK: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    DISK.get_or_init(|| {
        let uki = small_uki();
        let layout = Layout {
            sector: Size::Bytes512,
            guid: guid(0),
            boot: Some(disk::Boot {
                esp: guid(1),
                uki: &uki,
                beside: &[],
                system: None,
            }),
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
        let mut written = Vec::new();
        qcow2::write(&disk, &mut written).expect("written");
        let read =
            read_bytes(&written).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(read.uki, uki, "the disk as written is read");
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

/// The UKI on [`small_disk`].
fn small_uki() -> Vec<u8> {
    let mut uki = vec![7u8; 3000];
    uki[..2].copy_from_slice(b"MZ");
    uki
}

/// A copy of [`small_disk`].
fn small() -> Vec<u8> {
    small_disk().to_vec()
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
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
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
        atomos_error::said(&error)
    );
    error
}

/// That `error` says `text` in its own message; where it does not, the
/// failure shows the whole of it, every cause under it.
fn says(error: &read::Error, text: &str) {
    assert!(
        atomos_error::said(error).contains(text),
        "{} does not say {text:?}",
        atomos_error::said(error)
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

/// [`seal`] the table of the small qcow2's disk, whose first cluster alone
/// holds the table: the rest of its first megabyte, where its first
/// partition begins, is in no cluster and reads as noughts.
fn seal_cluster(qcow2: &mut [u8]) {
    let disk = first_cluster(qcow2);
    seal(qcow2, disk, 64 << 10);
}

#[test]
fn a_qcow2_first_table_of_the_largest_size_is_read() {
    // 2^22 entries, 32 MiB, the largest allowed: read, and longer than the
    // file.
    let mut qcow2 = small();
    put(&mut qcow2, 36, &(4u32 << 20).to_be_bytes());
    says(&refused_bytes(&qcow2), "the qcow2's first table: ");
}

#[test]
fn a_partition_table_is_read_at_every_size_and_count_a_gpt_may_have_and_no_other() {
    let qcow2 = small();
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
        seal_cluster(&mut changed);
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
        atomos_boot_disk::gpt::Kind::EfiSystem.guid().bytes(),
        "the ESP is the first entry"
    );
    let mut swapped = qcow2.clone();
    put(&mut swapped, entries, &second);
    put(&mut swapped, entries + 128, &first);
    seal_cluster(&mut swapped);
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
        // The ESP's entry, wherever the table lists it.
        let entry: [u8; 128] = (0..128)
            .map(|index| peek(raw, entries + index * 128))
            .find(|entry: &[u8; 128]| {
                entry[..16] == atomos_boot_disk::gpt::Kind::EfiSystem.guid().bytes()
            })
            .expect("an ESP in the table");
        let first = u64::from_le_bytes(entry[32..40].try_into().expect("eight"));
        let boot: [u8; 512] = peek(raw, first * 512);
        assert_eq!(
            (u16::from_le_bytes([boot[11], boot[12]]), boot[13]),
            (512, 8),
            "sectors of 512 bytes, eight to a cluster"
        );
        let reserved = u64::from(u16::from_le_bytes([boot[14], boot[15]])) * 512;
        // The volume's own length, which its boot sector says: the ESP keeps
        // the machine record's room past it (`atomos_fat::write::Room::MachineRecord`).
        let sectors = u64::from(u32::from_le_bytes(boot[32..36].try_into().expect("four")));
        let tables = u64::from(boot[16])
            * u64::from(u32::from_le_bytes(boot[36..40].try_into().expect("four")))
            * 512;
        Self {
            table: first * 512 + reserved,
            data: first * 512 + reserved + tables,
            clusters: (sectors * 512 - reserved - tables) / 4096,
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

    /// The entry named `name`, as an 8.3 name is written, in the directory
    /// whose first cluster is `cluster`.
    fn entry(&self, raw: &Path, cluster: u32, name: &[u8; 11]) -> [u8; 32] {
        let directory: [u8; 4096] = peek(raw, self.at(cluster));
        directory
            .as_chunks::<32>()
            .0
            .iter()
            .find(|entry| entry[..11] == *name)
            .copied()
            .expect("the entry")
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
    let beside = [atomos_fat::write::File {
        path: atomos_boot_disk::disk::MEMBERS_FILE,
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
    let efi = first_of(&volume.entry(&raw, volume.root, b"EFI        "));
    let atomos = first_of(&volume.entry(&raw, efi, b"ATOMOS     "));
    let entry = volume.entry(&raw, atomos, b"MEMBERS ID ");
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
    // The volume's label stands first in the root, the EFI directory after.
    let label: [u8; 32] = peek(&raw, root);
    assert_eq!(&label[..11], b"ATOMOS ESP ", "the root's first entry");
    let at_efi = root + 32;
    let efi: [u8; 32] = peek(&raw, at_efi);
    assert_eq!(&efi[..11], b"EFI        ", "the root's second entry");
    let free = (1..128)
        .map(|slot| root + slot * 32)
        .find(|entry| peek::<1>(&raw, *entry) == [0])
        .expect("room in the root");
    patch(&raw, free, &efi);
    let mut label = [0u8; 32];
    label[..11].copy_from_slice(b"EFI        ");
    label[11] = 0x08 | 0x10;
    patch(&raw, at_efi, &label);
    let read = read::image(&raw).expect("read");
    assert_eq!(differs(&read.uki, &uki), None);

    // The EFI directory moved to a cluster past 65 535, whose number is in
    // both halves of the entry's.
    let raw = disk_file(at, Format::Raw, &uki);
    let mut efi: [u8; 32] = peek(&raw, at_efi);
    let was = first_of(&efi);
    let moved = 70_000u32;
    let directory: [u8; 4096] = peek(&raw, volume.at(was));
    patch(&raw, volume.at(moved), &directory);
    volume.link(&raw, moved, END);
    let [low, high] = [moved & 0xFFFF, moved >> 16]
        .map(|half| u16::try_from(half).expect("sixteen bits").to_le_bytes());
    efi[20..22].copy_from_slice(&high);
    efi[26..28].copy_from_slice(&low);
    patch(&raw, at_efi, &efi);
    let read = read::image(&raw).expect("read");
    assert_eq!(differs(&read.uki, &uki), None);
}

proptest::proptest! {
    // More than the tier's count: a change matters only where it lands on a
    // field the reader trusts, and a disk is read in memory.
    #![proptest_config(atomos_testkit::properties::with_cases(512))]

    /// Whatever is changed in a disk -- bytes overwritten, most of them in
    /// the first pages where the headers, the GPT and the tables are, and
    /// the file cut short -- the reader ends in the UKI or in an error that
    /// names the file, and never in a panic. The fuzz target `read_image`
    /// goes further; this runs with every test.
    #[test]
    fn no_change_to_a_disk_makes_the_reader_panic(
        changes in proptest::collection::vec(
            (proptest::num::usize::ANY, proptest::bool::ANY, proptest::num::u8::ANY),
            1..24,
        ),
        cut in proptest::option::of(proptest::num::usize::ANY),
    ) {
        let mut bytes = small();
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
                atomos_error::said(&error)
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
        let found = atomos_testkit::run::command("qemu-img")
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
    ] {
        let path = converted(name, arguments);
        let read = read::image(&path)
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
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
            .unwrap_or_else(|error| panic!("{format:?}: {}", atomos_error::said(&error)));
        assert_eq!(read.format, format);
        assert_eq!(differs(&read.uki, &uki), None, "{format:?}");
        let esp = read::esp(&path)
            .unwrap_or_else(|error| panic!("{format:?}: {}", atomos_error::said(&error)));
        assert_eq!(esp.sector, Size::Bytes4096, "{format:?}");
        assert_eq!(
            (esp.at, esp.size),
            (1 << 20, atomos_boot_disk::disk::ESP),
            "{format:?}"
        );
    }
    let small = read::esp(&disk_file(at, Format::Raw, &uki)).expect("read");
    assert_eq!(small.sector, Size::Bytes512);
    assert_eq!(
        (small.at, small.size),
        (1 << 20, atomos_boot_disk::disk::ESP)
    );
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
    let (esp, sectors) = disk::place(true, &[], Size::Bytes4096)
        .region
        .expect("a disk of the boot set")
        .esp;
    assert_eq!((esp, sectors), (256, 262_144));
    let file = File::options()
        .read(true)
        .write(true)
        .open(&path)
        .expect("the disk");
    let mut shared =
        atomos_fat::edit::Editor::open(&file, esp * 4096, sectors * 4096).expect("their ESP");
    let ours = version_uki("20261209t0130z", "ours");
    shared
        .put(&boot_image("20261209t0130z"), &ours)
        .expect("the version's UKI");
    let version = Version::new("20261209t0130z").expect("a moment");
    shared
        .put(
            &entries::path(version, Kind::System),
            entries::installed(version, Kind::System).as_bytes(),
        )
        .expect("the version's system entry");
    shared
        .put(
            atomos_boot_disk::disk::BESIDE_LOADER,
            b"MZ, atomos's systemd-boot",
        )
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
        atomos_error::said(&error)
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

#[test]
fn on_an_installer_medium_the_uki_its_menu_starts_where_nobody_chooses_is_read() {
    // Requirement: what a medium starts is its first machine's UKI, by its
    // entry (decision 0133 as amended 2026-12-26), which `atomos test`'s
    // overlay and a test of Setup put a UKI of theirs in place of. Technique:
    // partition -- every link from systemd-boot's settings to the UKI there,
    // or one missing: no default starts the first entry, no entry the file
    // at the fallback path, and an entry of nothing to start none. Oracle:
    // the Boot Loader Specification -- the settings' `default` names an
    // entry by its identifier, its file's name under `loader/entries/`,
    // whose `efi` names the program from the ESP's root.
    let directory = tempfile::tempdir().expect("a directory");
    let fallback = uki();
    let theirs = b"MZ, the gateway's UKI";
    let entry =
        b"title atomos Setup: gw\nefi /EFI/atomos/gw/atomos_20261226t0900z.efi\noptions @1\n";
    let read_with = |files: &[(&str, &[u8])]| {
        let beside: Vec<atomos_fat::write::File<'_>> = files
            .iter()
            .map(|&(path, contents)| atomos_fat::write::File { path, contents })
            .collect();
        let path = disk_beside(directory.path(), Format::Raw, &fallback, &beside);
        (
            read::image(&path).expect("a disk"),
            read::esp(&path).expect("its ESP"),
        )
    };
    // A key said again is taken in its last place, as systemd-boot takes it.
    let conf: &[u8] = b"default desk.conf\ntimeout menu-force\ndefault gw.conf\n";
    let uki_at = "EFI/atomos/gw/atomos_20261226t0900z.efi";
    let (read, esp) = read_with(&[
        ("loader/loader.conf", conf),
        ("loader/entries/gw.conf", entry),
        (uki_at, theirs),
    ]);
    assert_eq!(read.uki, theirs);
    assert_eq!(
        read.started,
        Some(read::Started {
            name: "gw.conf".to_owned(),
            loader: fallback.clone(),
        })
    );
    assert_eq!(esp.started().expect("one starts"), uki_at);
    // No default: the first of the menu starts, the one entry there.
    let (read, esp) = read_with(&[
        ("loader/loader.conf", &b"timeout menu-force\ndefault\n"[..]),
        ("loader/entries/gw.conf", &entry[..]),
        (uki_at, &theirs[..]),
    ]);
    assert_eq!(read.uki, theirs, "no default");
    assert_eq!(
        read.started.map(|started| started.name).as_deref(),
        Some("gw.conf")
    );
    assert_eq!(esp.started().expect("one starts"), uki_at);
    // A program named as no version's UKI is the program the entry starts,
    // as systemd-boot starts it.
    let (read, esp) = read_with(&[
        ("loader/loader.conf", conf),
        (
            "loader/entries/gw.conf",
            &b"efi /EFI/atomos/gw/shell.efi\n"[..],
        ),
        ("EFI/atomos/gw/shell.efi", &theirs[..]),
    ]);
    assert_eq!(read.uki, theirs, "the shell's");
    assert_eq!(
        esp.started().expect("one starts"),
        "EFI/atomos/gw/shell.efi"
    );
    // No entry at all: the file at the fallback path.
    let (read, esp) = read_with(&[("loader/loader.conf", conf), (uki_at, &theirs[..])]);
    assert!(
        differs(&read.uki, &fallback).is_none(),
        "no such entry: another UKI read"
    );
    assert_eq!(read.started, None, "no such entry");
    assert_eq!(
        esp.started().expect("one starts"),
        atomos_boot_disk::disk::BOOT_FILE
    );
    // An entry systemd-boot makes nothing of, and no other: it starts
    // none, and the disk is refused, the entry named.
    for (what, files) in [
        (
            "an entry that starts no program",
            vec![
                ("loader/loader.conf", conf),
                ("loader/entries/gw.conf", &b"title gw\n"[..]),
                (uki_at, &theirs[..]),
            ],
        ),
        (
            "a UKI not there",
            vec![
                ("loader/loader.conf", conf),
                ("loader/entries/gw.conf", &entry[..]),
            ],
        ),
    ] {
        refused_naming_its_entry(directory.path(), &fallback, what, &files);
    }
}

/// A disk laid with `files` beside the UKI `fallback` at the fallback
/// path, whose entry `loader/entries/gw.conf` systemd-boot makes nothing
/// of: refused, that entry named, and its ESP's start said as none.
fn refused_naming_its_entry(at: &Path, fallback: &[u8], what: &str, files: &[(&str, &[u8])]) {
    let beside: Vec<atomos_fat::write::File<'_>> = files
        .iter()
        .map(|&(path, contents)| atomos_fat::write::File { path, contents })
        .collect();
    let path = disk_beside(at, Format::Raw, fallback, &beside);
    let none = refused(&path);
    assert!(
        matches!(
            &none,
            read::Error::Unreadable { why: read::Unreadable::NoEntry { files }, .. }
                if files == &["loader/entries/gw.conf".to_owned()]
        ),
        "{what}: {}",
        atomos_error::said(&none)
    );
    assert!(
        matches!(
            read::esp(&path).expect("its ESP").started(),
            Err(read::Unreadable::NoEntry { .. })
        ),
        "{what}"
    );
}
