// SPDX-License-Identifier: Apache-2.0

//! The disk `atomos test` starts a disk image from: a qcow2 over the image,
//! holding its ESP again around the test's UKI, and read back through the
//! image it is over -- and every file of an ESP, which it holds again.
//!
//! The test marked `#[ignore]`, which the `mechanism` stage runs, hands the
//! overlay to `qemu-img`, which reads it as every QEMU that boots it does.

mod common;

use std::fs::File;
use std::path::{Path, PathBuf};

use atomos_boot_disk::sector::Size;
use atomos_image::disk::{self, Data, Layout};
use atomos_image::entries::{self, Kind, Version};
use atomos_image::overlay::{self, Started};
use atomos_image::read::{self, Format};
use atomos_image::sparse::Disk;
use atomos_image::{qcow2, raw};
use atomos_testkit::uki::of_version;

use common::{guid, qemu_img};

/// The update's system entry, which starts it: its name, its tries to
/// count. systemd-boot 257 ranks the entries by the version each says,
/// under atomos's one sort key, once those with no tries left are last --
/// the update's above the build's, which counts none (roadmap M8.32).
const ENTRY_NAME: &str = "atomos_20261214t0900z+3-0.conf";

/// The version the update says.
const UPDATE: &str = "20261214t0900z";

/// The version the build says.
const BUILT: &str = "20261209t0130z";

/// The test's UKI: one of the update's version, as a test's image of it
/// says its version ([`atomos_testkit::uki`]), and enough after it to cross
/// clusters.
fn test_uki() -> Vec<u8> {
    let long: String = (0..300_000u32)
        .map(|n| char::from(b'a' + u8::try_from(n % 26).expect("a letter")))
        .collect();
    of_version(UPDATE, &format!("the-test's-UKI {long}"))
}

/// The build's UKI.
fn built_uki() -> Vec<u8> {
    of_version(BUILT, "the-UKI-the-build-wrote")
}

/// The update's UKI.
fn update_uki() -> Vec<u8> {
    of_version(UPDATE, "the-update's-UKI")
}

/// A directory of the test's own, gone when the test is.
fn of_its_own(name: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(&format!("atomos-overlay-{name}-"))
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own")
}

/// A machine's disk as a build and an update write one, as `format`, in
/// `at`: systemd-boot at the fallback path, the version before's and the
/// update's UKI under `EFI/atomos/` and their entries in
/// `loader/entries/`, the list of its pool's members, the system in slot A
/// and the pool's partition.
fn a_machine_s_disk(at: &Path, format: Format) -> PathBuf {
    a_machine_s_disk_in(at, format, Size::Bytes512)
}

/// [`a_machine_s_disk`], laid out in sectors of `sector`'s size.
fn a_machine_s_disk_in(at: &Path, format: Format, sector: Size) -> PathBuf {
    let image = vec![5; 2 * atomos_image::verity::BLOCK];
    let held = atomos_image::verity::write(&image, [1; 32]).expect("held");
    let (built, update) = (built_uki(), update_uki());
    let version = Version::new(UPDATE).expect("a moment");
    let (system, setup) = (
        entries::installed(version, Kind::System),
        entries::installed(version, Kind::Setup),
    );
    let (uki, setup_path) = (
        atomos_boot_disk::disk::boot_image(UPDATE),
        entries::path(version, Kind::Setup),
    );
    let system_path = format!("{}/{ENTRY_NAME}", entries::ENTRIES);
    let beside = [
        atomos_fat::write::File {
            path: &uki,
            contents: &update,
        },
        atomos_fat::write::File {
            path: &system_path,
            contents: system.as_bytes(),
        },
        atomos_fat::write::File {
            path: &setup_path,
            contents: setup.as_bytes(),
        },
        atomos_fat::write::File {
            path: atomos_boot_disk::disk::MEMBERS_FILE,
            contents: b"data:1 own\n",
        },
    ];
    let layout = Layout {
        sector,
        guid: guid(0),
        boot: Some(disk::Boot {
            esp: guid(1),
            uki: &built,
            beside: &beside,
            system: Some(disk::System {
                image: &image,
                verity: &held.partition,
                held: held.verity,
                version: BUILT,
                loader: b"MZ, systemd-boot",
            }),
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
    let path = at.join(format!("machine.{}", format.qemu().expect("a disk")));
    let mut file = File::create(&path).expect("a writable file");
    match format {
        Format::Qcow2 => drop(qcow2::write(&disk, &mut file).expect("written")),
        Format::Raw => drop(raw::write(&disk, &mut file).expect("written")),
        Format::Uki => unreachable!("a UKI is not a disk"),
    }
    path
}

/// The overlay over the disk at `image`, as `started` says, written to
/// `start.qcow2` beside it.
fn started_over(image: &Path, started: Started<'_>) -> PathBuf {
    let start = image.with_file_name("start.qcow2");
    let mut file = File::create(&start).expect("a writable file");
    overlay::write(image, started, &mut file).expect("an overlay");
    start
}

#[test]
fn an_esp_says_how_it_was_last_let_go_where_the_fat_specification_puts_it() {
    // A volume as the build writes it was never held: fatgen103's FAT32
    // boot sector has nought in BS_Reserved1 (0x41), and FAT[1] both its
    // high bits set. Then each mark, written where the specification puts
    // it on the raw disk -- Linux's held-for-writing bit in the state byte,
    // ClnShutBitMask (bit 27) and HrdErrBitMask (bit 26) cleared in FAT[1],
    // the table found by the boot sector's own BPB_RsvdSecCnt -- read back.
    use std::os::unix::fs::FileExt as _;

    use atomos_fat::boot::State;

    // A volume let go cleanly, with no disk error met.
    const CLEAN: State = State {
        held_for_writing: false,
        shut_down_uncleanly: false,
        disk_error: false,
    };

    let place = of_its_own("state");
    let image = a_machine_s_disk(place.path(), Format::Raw);
    let esp = read::esp(&image).expect("read");
    assert_eq!(esp.state, CLEAN);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&image)
        .expect("the disk");
    let field = |at: u64| {
        let mut bytes = [0u8; 2];
        file.read_exact_at(&mut bytes, esp.at + at)
            .expect("the boot sector");
        u64::from(u16::from_le_bytes(bytes))
    };
    // BPB_RsvdSecCnt sectors of BPB_BytsPerSec bytes, then FAT[0] and FAT[1].
    let second_entry = esp.at + field(14) * field(11) + 4;
    let marked = |state: u8, entry: u32| {
        file.write_all_at(&[state], esp.at + 0x41)
            .expect("the state byte");
        file.write_all_at(&entry.to_le_bytes(), second_entry)
            .expect("FAT[1]");
        read::esp(&image).expect("read").state
    };
    assert_eq!(
        marked(0x01, 0x0FFF_FFFF),
        State {
            held_for_writing: true,
            ..CLEAN
        }
    );
    assert_eq!(
        marked(0x00, 0x07FF_FFFF),
        State {
            shut_down_uncleanly: true,
            ..CLEAN
        }
    );
    assert_eq!(
        marked(0x00, 0x0BFF_FFFF),
        State {
            disk_error: true,
            ..CLEAN
        }
    );
    assert_eq!(marked(0x00, 0x0FFF_FFFF), CLEAN);
}

#[test]
fn every_file_on_an_esp_is_read_with_its_path_and_where_it_lies() {
    let place = of_its_own("esp");
    let image = a_machine_s_disk(place.path(), Format::Raw);
    let esp = read::esp(&image).expect("read");
    assert_eq!(esp.format, Format::Raw);
    assert_eq!(
        (esp.at, esp.size, esp.disk),
        (
            2048 * 512,
            atomos_boot_disk::disk::ESP,
            std::fs::metadata(&image).expect("there").len()
        )
    );
    let mut files: Vec<(String, Vec<u8>)> = esp.files.clone();
    files.sort_unstable();
    let (built, update) = (built_uki(), update_uki());
    let (built_version, version) = (
        Version::new(BUILT).expect("a moment"),
        Version::new(UPDATE).expect("a moment"),
    );
    let entry = |version, kind| {
        (
            entries::path(version, kind),
            entries::installed(version, kind).into_bytes(),
        )
    };
    let mut wanted = vec![
        (
            atomos_boot_disk::disk::MEMBERS_FILE.to_owned(),
            b"data:1 own\n".to_vec(),
        ),
        // The installation's mark (roadmap M4.276).
        (
            atomos_boot_disk::disk::HOST_KEY_TO_MAKE.to_owned(),
            atomos_boot_disk::disk::HOST_KEY_TO_MAKE_SAYS.to_vec(),
        ),
        (
            atomos_boot_disk::disk::BOOT_FILE.to_owned(),
            b"MZ, systemd-boot".to_vec(),
        ),
        (atomos_boot_disk::disk::boot_image(BUILT), built),
        (atomos_boot_disk::disk::boot_image(UPDATE), update.clone()),
        entry(built_version, Kind::System),
        entry(built_version, Kind::Setup),
        (
            format!("{}/{ENTRY_NAME}", entries::ENTRIES),
            entries::installed(version, Kind::System).into_bytes(),
        ),
        entry(version, Kind::Setup),
        // atomos's own ESP: systemd-boot's default names the system entries
        // alone (REQ-BOOT-239).
        (
            entries::LOADER_CONF.to_owned(),
            entries::loader_conf().into_bytes(),
        ),
    ];
    wanted.sort_unstable();
    assert_eq!(files, wanted);
    // The UKI the disk starts is the one `read::image` reads: the one the
    // system entry systemd-boot ranks first names, the update's.
    assert_eq!(
        esp.started().expect("one starts"),
        atomos_boot_disk::disk::boot_image(UPDATE)
    );
    assert_eq!(
        read::image(&image).expect("the image").uki,
        update,
        "the newer version, never the one beside it"
    );
    // A UKI has no ESP, and a disk without one is said to be.
    let uki = place.path().join("uki.efi");
    std::fs::write(&uki, test_uki()).expect("written");
    let said = read::esp(&uki).expect_err("no disk").to_string();
    assert!(said.contains("no GPT partition table"), "{said}");
}

#[test]
fn a_disk_started_again_holds_the_image_s_own_but_the_test_s_uki() {
    // The raw disk the installer writes, and the qcow2 a test lays out
    // itself, each the backing file under the name and format the overlay
    // gives it, which QEMU reads it by.
    let uki = test_uki();
    for format in [Format::Qcow2, Format::Raw] {
        let place = of_its_own("started");
        let image = a_machine_s_disk(place.path(), format);
        // A raw disk is gibibytes, holes and all: what it was is its
        // length and the moment it was last written.
        let written = |image: &Path| {
            let metadata = std::fs::metadata(image).expect("there");
            (metadata.len(), metadata.modified().expect("a moment"))
        };
        let before = written(&image);
        let start = started_over(
            &image,
            Started {
                uki: &uki,
                members: b"data:1 own\ndata:2 stood-in\n",
            },
        );
        let own = read::image(&image).expect("the image");
        let again = read::overlay(&start, &std::fs::canonicalize(&image).expect("there"))
            .unwrap_or_else(|why| panic!("{format:?}: {why}"));
        // The machine starts the test's UKI as it would the image's: by the
        // image's systemd-boot, by the version's system entry, boots and
        // all.
        assert!(again.uki == uki, "{format:?}: the test's UKI");
        assert_eq!(again.started, own.started, "{format:?}");
        assert_eq!(
            again.started.as_ref().map(|started| started.name.as_str()),
            Some(ENTRY_NAME)
        );
        // Its pool's members, the stand-ins after them; and every partition
        // the image's, the ESP's GUID the firmware names among them.
        assert_eq!(
            again.members.as_deref(),
            Some(b"data:1 own\ndata:2 stood-in\n".as_slice())
        );
        assert_eq!(again.partitions, own.partitions, "{format:?}");
        assert_eq!(again.format, Format::Qcow2);
        // The ESP and nothing else: a file the size of what is on it.
        let length = std::fs::metadata(&start).expect("there").len();
        assert!(length < 8 << 20, "{format:?}: an overlay of {length} bytes");
        assert_eq!(
            written(&image),
            before,
            "{format:?}: the image is never written to"
        );
    }
}

#[test]
fn an_overlay_is_read_over_the_image_it_names_and_no_other() {
    let place = of_its_own("named");
    let image = a_machine_s_disk(place.path(), Format::Qcow2);
    let start = started_over(
        &image,
        Started {
            uki: &test_uki(),
            members: b"",
        },
    );
    let refusal = |path: &Path, backing: &Path| {
        read::overlay(path, backing)
            .err()
            .unwrap_or_else(|| panic!("{} read over {}", path.display(), backing.display()))
            .to_string()
    };
    // Read as any image, it is refused: a backing file is a file a reader
    // of anyone's image never opens.
    let said = read::image(&start).expect_err("backed").to_string();
    assert!(said.contains("a qcow2 with a backing file"), "{said}");
    // Over another file than it names -- a copy of the image, the image by
    // a path that is not the one it names.
    let copy = place.path().join("copy.qcow2");
    std::fs::copy(&image, &copy).expect("copied");
    let said = refusal(&start, &copy);
    assert!(
        said.starts_with(&format!(
            "{}: an overlay of {}, not of the disk it is read over",
            start.display(),
            std::fs::canonicalize(&image).expect("there").display()
        )),
        "{said}"
    );
    // A file that is no overlay: the image itself, a UKI, and an overlay
    // over a UKI.
    let real = std::fs::canonicalize(&image).expect("there");
    let said = refusal(&image, &real);
    assert!(
        said.ends_with("not the disk a test starts a disk image from"),
        "{said}"
    );
    let uki = place.path().join("uki.efi");
    std::fs::write(&uki, test_uki()).expect("written");
    let said = refusal(&uki, &real);
    assert!(
        said.ends_with("not the disk a test starts a disk image from"),
        "{said}"
    );
    let said = refusal(&start, &uki);
    assert!(
        said.ends_with("not the disk a test starts a disk image from"),
        "{said}"
    );
    // One that names another format than the image has, which QEMU would
    // read it as.
    let wrong = place.path().join("wrong.qcow2");
    let esp = read::esp(&image).expect("read");
    qcow2::overlay(
        &Disk {
            sectors: esp.disk / 512,
            extents: &[],
        },
        &qcow2::Backing {
            file: &real,
            format: "raw",
            covered: esp.at..esp.at + esp.size,
        },
        &mut File::create(&wrong).expect("a file"),
    )
    .expect("written");
    let said = refusal(&wrong, &real);
    assert!(
        said.ends_with(
            "an overlay that names \"raw\" as its backing file's format, which is qcow2: QEMU \
             would read the disk otherwise than this does"
        ),
        "{said}"
    );
    // A file too short to say what it is.
    let empty = place.path().join("empty.qcow2");
    std::fs::write(&empty, b"QF").expect("written");
    let said = refusal(&empty, &real);
    assert!(said.contains("the overlay's header"), "{said}");
    // A backing file that is not there.
    let gone = place.path().join("gone.qcow2");
    let said = read::overlay(&start, &gone).expect_err("gone").to_string();
    assert!(said.starts_with(&gone.display().to_string()), "{said}");
}

#[test]
fn an_overlay_is_written_over_a_disk_that_is_there_and_nothing_else() {
    let place = of_its_own("written");
    let gone = place.path().join("gone.qcow2");
    let said = overlay::write(
        &gone,
        Started {
            uki: b"MZ",
            members: b"",
        },
        &mut Vec::new(),
    )
    .expect_err("gone")
    .to_string();
    assert_eq!(said, format!("finding where {} is", gone.display()));
    // Nor over what is no disk.
    let uki = place.path().join("uki.efi");
    std::fs::write(&uki, test_uki()).expect("written");
    let said = overlay::write(
        &uki,
        Started {
            uki: b"MZ",
            members: b"",
        },
        &mut Vec::new(),
    )
    .expect_err("a UKI")
    .to_string();
    assert!(
        said.ends_with("no GPT partition table: not a disk an image is on"),
        "{said}"
    );
}

#[test]
fn an_overlay_names_its_backing_file_and_its_format_and_reads_its_esp_whole() {
    // A qcow2 over a qcow2, read field by field: version 3, the name the
    // image is found by at the offset the header gives, the format in its
    // extension, and the ESP's clusters each the overlay's own -- data, or
    // zeroes -- and none beyond it.
    let place = of_its_own("fields");
    let image = a_machine_s_disk(place.path(), Format::Qcow2);
    let start = started_over(
        &image,
        Started {
            uki: &test_uki(),
            members: b"",
        },
    );
    let bytes = std::fs::read(&start).expect("the overlay");
    let be32 = |at: usize| u32::from_be_bytes(bytes[at..at + 4].try_into().expect("four"));
    let be64 = |at: usize| u64::from_be_bytes(bytes[at..at + 8].try_into().expect("eight"));
    let real = std::fs::canonicalize(&image).expect("there");
    let named = real.to_str().expect("a path in UTF-8");
    let address = |value: u64| usize::try_from(value).expect("an offset in the file");
    let (at, length) = (address(be64(8)), be32(16) as usize);
    assert_eq!(&bytes[at..at + length], named.as_bytes());
    assert_eq!(be32(4), 3, "version three");
    assert_eq!(
        (be32(112), be32(116)),
        (0xE279_2ACA, 5),
        "the format's extension"
    );
    assert_eq!(&bytes[120..125], b"qcow2");
    assert_eq!(be32(128), 0, "and the end of the extensions");
    assert_eq!(at, 136, "the name after them");
    // Every cluster of the ESP has an entry: 16 384 of 64 KiB.
    let l1 = address(be64(40));
    let file = bytes.as_slice();
    let entries: Vec<u64> = (0..be32(36) as usize)
        .map(|index| be64(l1 + index * 8) & 0x00ff_ffff_ffff_fe00)
        .filter(|table| *table != 0)
        .flat_map(|table| {
            (0..8192).map(move |index| {
                let at = address(table) + index * 8;
                u64::from_be_bytes(file[at..at + 8].try_into().expect("eight"))
            })
        })
        .collect();
    let first = (2048 * 512 / 65_536) as usize;
    let esp = &entries[first..first + 16_384];
    assert!(
        esp.iter().all(|entry| *entry != 0),
        "a cluster left to the image"
    );
    assert!(esp.contains(&1), "a cluster of zeroes");
    assert!(
        entries[..first]
            .iter()
            .chain(&entries[first + 16_384..])
            .all(|entry| *entry == 0),
        "a cluster outside the ESP is the image's"
    );
}

#[test]
fn a_fat_tree_that_loops_or_names_clusters_twice_is_refused() {
    // The ESP may be anyone's: a directory that leads back to one above it,
    // or files longer together than the volume holds, would have the
    // reader read the same clusters without end.
    let place = of_its_own("loops");
    let image = a_machine_s_disk(place.path(), Format::Raw);
    let esp = read::esp(&image).expect("read");
    // The reserved four mebibytes (the machine record's room, decision
    // 0304), both tables and the first clusters.
    let window = 8 << 20;
    let read_window = || {
        let mut bytes = vec![0u8; window];
        let mut file = File::open(&image).expect("the image");
        std::io::Seek::seek(&mut file, std::io::SeekFrom::Start(esp.at)).expect("seeks");
        std::io::Read::read_exact(&mut file, &mut bytes).expect("read");
        bytes
    };
    let entry = |bytes: &[u8], short: &[u8; 11]| {
        32 * bytes
            .as_chunks::<32>()
            .0
            .iter()
            .position(|entry| entry[..11] == short[..])
            .unwrap_or_else(|| panic!("no entry {short:?} in the ESP's first clusters"))
    };
    let patched = |at: usize, value: &[u8]| {
        use std::io::{Seek as _, SeekFrom, Write as _};
        let mut file = File::options().write(true).open(&image).expect("the image");
        file.seek(SeekFrom::Start(esp.at + at as u64))
            .expect("seeks");
        file.write_all(value).expect("written");
    };
    let bytes = read_window();
    let root = u32::from_le_bytes(bytes[44..48].try_into().expect("four"));
    // `EFI/BOOT` led back to the root.
    let boot = entry(&bytes, b"BOOT       ");
    let kept: Vec<u8> = bytes[boot + 20..boot + 28].to_vec();
    let (high, low) = (
        u16::try_from(root >> 16).expect("high"),
        u16::try_from(root & 0xFFFF).expect("low"),
    );
    patched(boot + 20, &high.to_le_bytes());
    patched(boot + 26, &low.to_le_bytes());
    let said = atomos_error::said(&read::esp(&image).expect_err("loops"));
    assert!(
        said.ends_with(&format!(
            "the FAT directory /EFI/BOOT (cluster {root}) reaches cluster {root}, which the root \
             holds"
        )),
        "{said}"
    );
    patched(boot + 20, &kept);
    read::esp(&image).expect("as it was");
    // The members' list said to be four gibibytes long.
    let members = entry(&bytes, b"MEMBERS ID ");
    patched(members + 28, &u32::MAX.to_le_bytes());
    let said = atomos_error::said(&read::esp(&image).expect_err("overlong"));
    assert!(said.contains("on a FAT volume that holds"), "{said}");
}

#[test]
#[ignore = "an oracle: needs qemu-img, and the mechanism stage runs it"]
fn qemu_img_reads_the_overlay_over_its_image_as_this_does() {
    // What QEMU makes of the overlay is what every test boots: no fault in
    // it, its backing file and that file's format as written, the ESP read
    // from it and everything else from the image beneath.
    let place = of_its_own("qemu-img");
    let image = a_machine_s_disk(place.path(), Format::Qcow2);
    let uki = test_uki();
    let start = started_over(
        &image,
        Started {
            uki: &uki,
            members: b"",
        },
    );
    let path = start.to_str().expect("a path in UTF-8");
    let real = std::fs::canonicalize(&image).expect("there");
    let (ok, said) = qemu_img(&["check", path]);
    assert!(ok && said.contains("No errors were found"), "{said}");
    let (ok, said) = qemu_img(&["info", path]);
    assert!(ok, "{said}");
    assert!(
        said.contains(&format!("backing file: {}", real.display()))
            && said.contains("backing file format: qcow2"),
        "{said}"
    );
    // The first byte QEMU reads otherwise than the image is in the ESP, and
    // what it reads there is the ESP the overlay holds.
    let (_, said) = qemu_img(&["compare", path, real.to_str().expect("UTF-8")]);
    let mismatch: u64 = said
        .split("Content mismatch at offset ")
        .nth(1)
        .and_then(|rest| rest.split('!').next())
        .and_then(|offset| offset.parse().ok())
        .unwrap_or_else(|| panic!("no mismatch said: {said}"));
    let esp = read::esp(&image).expect("read");
    assert!((esp.at..esp.at + esp.size).contains(&mismatch), "{said}");
    // Every stretch the overlay maps itself lies in the ESP; the rest of
    // the disk QEMU reads from the image.
    let (ok, said) = qemu_img(&["map", path]);
    assert!(ok, "{said}");
    for line in said.lines().skip(1).filter(|line| line.ends_with(path)) {
        let fields: Vec<u64> = line
            .split_whitespace()
            .take(2)
            .map(|field| u64::from_str_radix(field.trim_start_matches("0x"), 16).expect("hex"))
            .collect();
        assert!(
            fields[0] >= esp.at && fields[0] + fields[1] <= esp.at + esp.size,
            "{line}"
        );
    }
    let flattened = place.path().join("flattened.raw");
    let (ok, said) = qemu_img(&[
        "convert",
        "-O",
        "raw",
        path,
        flattened.to_str().expect("UTF-8"),
    ]);
    assert!(ok, "{said}");
    let flat = read::image(&flattened).expect("the disk QEMU reads");
    assert!(flat.uki == uki, "QEMU reads the test's UKI");
    assert_eq!(
        flat.started,
        read::image(&image).expect("the image").started
    );
}

#[test]
fn a_disk_of_4096_byte_sectors_is_started_again_in_its_own_sectors() {
    // The ESP written again in the sectors the image was laid out in: read
    // through the overlay, the test's UKI where the image's was, every
    // partition the image's.
    let uki = test_uki();
    for format in [Format::Qcow2, Format::Raw] {
        let place = of_its_own("started-4096");
        let image = a_machine_s_disk_in(place.path(), format, Size::Bytes4096);
        let esp = read::esp(&image).expect("read");
        assert_eq!((esp.sector, esp.at), (Size::Bytes4096, 1 << 20));
        let start = started_over(
            &image,
            Started {
                uki: &uki,
                members: b"",
            },
        );
        let own = read::image(&image).expect("the image");
        let again = read::overlay(&start, &std::fs::canonicalize(&image).expect("there"))
            .unwrap_or_else(|why| panic!("{format:?}: {why}"));
        assert!(again.uki == uki, "{format:?}: the test's UKI");
        assert_eq!(again.started, own.started, "{format:?}");
        assert_eq!(again.partitions, own.partitions, "{format:?}");
    }
}

#[test]
#[ignore = "an oracle: needs qemu-img, and the mechanism stage runs it"]
fn qemu_img_reads_an_overlay_over_a_disk_of_4096_byte_sectors_with_its_fat_in_them() {
    // What QEMU reads of the overlay, flattened: an ESP whose FAT counts in
    // 4096-byte sectors, as the disk beneath it does.
    let place = of_its_own("qemu-img-4096");
    let image = a_machine_s_disk_in(place.path(), Format::Qcow2, Size::Bytes4096);
    let uki = test_uki();
    let start = started_over(
        &image,
        Started {
            uki: &uki,
            members: b"",
        },
    );
    let flattened = place.path().join("flattened.raw");
    let (ok, said) = qemu_img(&[
        "convert",
        "-O",
        "raw",
        start.to_str().expect("UTF-8"),
        flattened.to_str().expect("UTF-8"),
    ]);
    assert!(ok, "{said}");
    let esp = read::esp(&flattened).expect("the disk QEMU reads");
    assert_eq!(esp.sector, Size::Bytes4096);
    let mut boot = [0u8; 14];
    std::os::unix::fs::FileExt::read_exact_at(
        &File::open(&flattened).expect("there"),
        &mut boot,
        esp.at,
    )
    .expect("read");
    assert_eq!(
        u16::from_le_bytes([boot[11], boot[12]]),
        4096,
        "bytes per sector"
    );
    assert_eq!(boot[13], 1, "sectors per cluster");
    assert!(read::image(&flattened).expect("read").uki == uki);
}
