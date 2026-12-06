// SPDX-License-Identifier: Apache-2.0

//! A virtual machine's whole disk: table, ESP, data partitions, qcow2.
//!
//! Each layer is tested on its own next door. What is asserted here is the
//! arithmetic that puts them together — where each partition starts, how large
//! the disk is — and, in the test marked `#[ignore]` that the `mechanism` stage
//! runs, that three tools written by other people read the result the way a
//! firmware and a kernel would: `qemu-img` turns it back into a raw disk,
//! `partx` finds the partitions on it, and `mtype` reads the UKI off the ESP.

use std::process::Command;

use atomos_image::btrfs::{self, Filesystem, Subvolume};
use atomos_image::disk::{self, Data, Layout, SMALLEST_ESP};
use atomos_image::gpt::Guid;

fn guid(last: u8) -> Guid {
    let mut bytes = [0x22; 16];
    bytes[15] = last;
    Guid::from_bytes(bytes)
}

fn two_pools() -> Vec<Data> {
    vec![
        Data {
            name: "data".to_owned(),
            bytes: 512 * 1024 * 1024,
            guid: guid(2),
            filesystem: None,
        },
        Data {
            name: "logs".to_owned(),
            // Not a whole mebibyte, so the next thing has to be aligned.
            bytes: 200 * 1024 * 1024 + 4096,
            guid: guid(3),
            filesystem: None,
        },
    ]
}

#[test]
fn everything_starts_on_a_mebibyte_and_the_disk_is_the_sum() {
    let placed = disk::place(SMALLEST_ESP, &two_pools());

    assert_eq!(
        placed.esp,
        (2048, SMALLEST_ESP / 512),
        "the ESP first, at one MiB"
    );
    let (data, logs) = (placed.data[0], placed.data[1]);
    assert_eq!(data.0, 2048 + SMALLEST_ESP / 512, "straight after the ESP");
    assert_eq!(data.1, 512 * 2048);
    assert_eq!(logs.0 % 2048, 0, "aligned, although the one before was not");
    assert!(logs.0 >= data.0 + data.1);

    // The disk is the partitions plus the backup table, rounded to a MiB --
    // and not a sector more, because a size nobody asked for is a surprise.
    let end = logs.0 + logs.1;
    assert_eq!(placed.sectors % 2048, 0);
    assert!(placed.sectors >= end + 33);
    assert!(placed.sectors < end + 33 + 2048);
}

#[test]
fn a_machine_with_no_pools_is_a_disk_with_only_the_esp() {
    // The stateless VM (Q-063): nothing but the ESP.
    let placed = disk::place(SMALLEST_ESP, &[]);
    assert_eq!(placed.data, Vec::<(u64, u64)>::new());
    assert_eq!(
        placed.sectors,
        (2048 + SMALLEST_ESP / 512 + 33).next_multiple_of(2048)
    );
}

#[test]
fn the_disk_stores_what_is_on_it_and_not_the_room_around_it() {
    // Five gibibytes of ESP and seven hundred mebibytes of empty partitions, and a
    // file of about the size of what was actually written.
    let uki = vec![0xAB; 3 * 1024 * 1024];
    let mut out = Vec::new();
    let packed = disk::write(
        &Layout {
            guid: guid(0),
            esp: guid(1),
            uki: &uki,
            beside: &[],
            data: two_pools(),
            whole: None,
        },
        &mut out,
    )
    .expect("a disk");
    assert!(
        packed.bytes < 16 * 1024 * 1024,
        "{} bytes for three megabytes of content",
        packed.bytes
    );
    assert_eq!(&out[0..4], b"QFI\xfb");
}

#[test]
fn a_pool_s_filesystem_is_on_its_partition_where_the_kernel_looks() {
    // Q-118: the kernel finds btrfs by its superblock, 64 KiB into the
    // partition -- not into the disk. Every piece of the filesystem is at its
    // own offset from the partition's first byte; the pool beside it, which
    // has none, adds nothing.
    let mut data = two_pools();
    let filesystem = btrfs::write(&Filesystem {
        bytes: data[0].bytes,
        label: "data",
        fsid: [1; 16],
        device: [2; 16],
        chunk_tree: [3; 16],
        top: [4; 16],
        subvolumes: vec![Subvolume {
            name: "work",
            uuid: [5; 16],
        }],
        time: 0,
    })
    .expect("a filesystem");
    data[0].filesystem = Some(filesystem.clone());
    let uki = vec![0xAB; 4096];
    let layout = Layout {
        guid: guid(0),
        esp: guid(1),
        uki: &uki,
        beside: &[],
        data,
        whole: None,
    };
    let laid = disk::lay_out(&layout).expect("laid out");
    let first = disk::place(SMALLEST_ESP, &layout.data).data[0].0 * 512;
    let extents = laid.extents(&layout.data);

    let superblock = extents
        .iter()
        .find(|extent| extent.at == first + 64 * 1024)
        .expect("the superblock, 64 KiB into the partition");
    assert_eq!(&superblock.bytes[64..72], b"_BHRfS_M");
    for (offset, bytes) in &filesystem.pieces {
        assert!(
            extents
                .iter()
                .any(|extent| extent.at == first + offset && extent.bytes == bytes.as_slice()),
            "the piece at {offset} is on the partition"
        );
    }
    let second = disk::place(SMALLEST_ESP, &layout.data).data[1];
    let (start, end) = (second.0 * 512, (second.0 + second.1) * 512);
    assert!(
        !extents
            .iter()
            .any(|extent| (start..end).contains(&extent.at)),
        "the pool without a filesystem is a hole"
    );
}

#[test]
fn the_disk_ends_in_the_backup_table_and_its_header() {
    // The last 33 sectors: the backup array, then the backup header in the
    // very last one -- where a tool looks when the front is damaged.
    let uki = vec![0xAB; 4096];
    let layout = Layout {
        guid: guid(0),
        esp: guid(1),
        uki: &uki,
        beside: &[],
        data: two_pools(),
        whole: None,
    };
    let laid = disk::lay_out(&layout).expect("laid out");
    let extents = laid.extents(&layout.data);
    let back = extents.last().expect("something");
    let size = laid.sectors() * 512;
    assert_eq!(
        back.at + back.bytes.len() as u64,
        size,
        "it ends where the disk does"
    );
    assert_eq!(back.bytes.len(), 33 * 512);
    let header = &back.bytes[32 * 512..];
    assert_eq!(&header[..8], b"EFI PART");
    assert_eq!(
        u64::from_le_bytes(header[24..32].try_into().expect("eight")),
        laid.sectors() - 1,
        "the header says it is in the last sector"
    );
}

#[test]
fn the_esp_holds_three_images_half_again_as_large_and_never_less_than_five_gibibytes() {
    // Q-138: max(5 GiB, 3 × (1.5 × the UKI) + 2 × the configuration files).
    // Five gibibytes is the largest UKI there can be -- FAT32's largest file,
    // decision 0002's limit -- and one of room; that a volume of that size
    // holds that file is the FAT writer's own test.
    const MIB: u64 = 1 << 20;
    assert_eq!(SMALLEST_ESP, 5 * 1024 * MIB);
    assert_eq!(disk::esp_size(0, 0), SMALLEST_ESP);
    assert_eq!(disk::esp_size(220 * MIB, 0), SMALLEST_ESP, "a UKI of today");
    assert_eq!(disk::esp_size(2 * 1024 * MIB, 0), 9 * 1024 * MIB);
    assert_eq!(
        disk::esp_size(2 * 1024 * MIB, 512 * MIB),
        10 * 1024 * MIB,
        "and twice what else is on it"
    );
    // The largest UKI there can be, with room for three of its successors.
    let largest = u64::from(u32::MAX);
    assert!(disk::esp_size(largest, 0) >= largest * 9 / 2);
    // Always whole mebibytes, rounded up and never down.
    for uki in [1_234_567_891, 1_500_000_001, 3_000_000_007] {
        let size = disk::esp_size(uki, 3);
        assert_eq!(size % MIB, 0, "{uki}");
        assert!(size >= uki * 9 / 2 + 6, "{uki}");
        assert!(size < uki * 9 / 2 + 6 + MIB + 1, "{uki}");
    }
}

#[test]
fn a_disk_s_esp_is_the_size_its_uki_asks_for() {
    // The layout asks the formula for its ESP: a UKI of today's size gets
    // the smallest, and the disk is that and its table. What a larger UKI
    // gets is the formula's own test, above.
    let uki = vec![0x5A; 2 * 1024 * 1024];
    let laid = disk::lay_out(&Layout {
        guid: guid(0),
        esp: guid(1),
        uki: &uki,
        beside: &[],
        data: Vec::new(),
        whole: None,
    })
    .expect("laid out");
    assert_eq!(
        laid.sectors(),
        (2048 + SMALLEST_ESP / 512 + 33).next_multiple_of(2048),
        "a small UKI, the smallest ESP"
    );
}

#[test]
#[ignore = "an oracle: needs qemu-img, partx and mtools, and the mechanism stage runs it"]
fn the_whole_disk_reads_back_as_firmware_and_a_kernel_would() {
    let at = std::env::temp_dir().join(format!("atomos-disk-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&at);
    std::fs::create_dir_all(&at).expect("a directory");
    let (qcow2, raw) = (at.join("vm.qcow2"), at.join("vm.raw"));

    let uki: Vec<u8> = (0..700_000u32).map(|n| (n % 251) as u8).collect();
    let mut file = std::fs::File::create(&qcow2).expect("a file");
    disk::write(
        &Layout {
            guid: guid(0),
            esp: guid(1),
            uki: &uki,
            beside: &[],
            data: two_pools(),
            whole: None,
        },
        &mut file,
    )
    .expect("a disk");
    drop(file);

    let ran = |program: &str, arguments: &[&str]| {
        let out = Command::new(program)
            .args(arguments)
            .output()
            .unwrap_or_else(|error| panic!("{program} runs: {error}"));
        assert!(
            out.status.success(),
            "{program} refused: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    };
    let path = |p: &std::path::Path| p.display().to_string();

    ran("qemu-img", &["check", &path(&qcow2)]);
    ran(
        "qemu-img",
        &[
            "convert",
            "-f",
            "qcow2",
            "-O",
            "raw",
            &path(&qcow2),
            &path(&raw),
        ],
    );

    // The table: three partitions, where the arithmetic said.
    let listed = String::from_utf8(ran(
        "partx",
        &[
            "--show",
            "--noheadings",
            "--output",
            "START,SECTORS",
            &path(&raw),
        ],
    ))
    .expect("text");
    let placed = disk::place(SMALLEST_ESP, &two_pools());
    let expected = [placed.esp, placed.data[0], placed.data[1]];
    let found: Vec<(u64, u64)> = listed
        .lines()
        .map(|line| {
            let mut fields = line
                .split_whitespace()
                .map(|f| f.parse::<u64>().expect("a number"));
            (
                fields.next().expect("start"),
                fields.next().expect("sectors"),
            )
        })
        .collect();
    assert_eq!(found, expected, "partx read:\n{listed}");

    // The backup header in the disk's last sector, the two pointing at each
    // other: where a tool looks when the front of the disk is damaged.
    let whole = std::fs::read(&raw).expect("the raw disk");
    let last = whole.len() as u64 / 512 - 1;
    let header = |sector: u64| {
        let at = usize::try_from(sector * 512).expect("in memory");
        let field = |offset: usize| {
            u64::from_le_bytes(
                whole[at + offset..at + offset + 8]
                    .try_into()
                    .expect("eight"),
            )
        };
        (&whole[at..at + 8], field(24), field(32))
    };
    assert_eq!(header(1), (&b"EFI PART"[..], 1, last), "the primary");
    assert_eq!(header(last), (&b"EFI PART"[..], last, 1), "the backup");

    // The ESP: mtools, pointed at its offset, reads the UKI back byte for byte.
    let esp = format!("{}@@{}", path(&raw), placed.esp.0 * 512);
    let read = ran("mtype", &["-i", &esp, "::EFI/BOOT/BOOTX64.EFI"]);
    assert_eq!(read, uki, "the firmware would start something else");

    let _ = std::fs::remove_dir_all(&at);
}

#[test]
fn a_destination_that_cannot_be_written_says_it_was_the_disk_image() {
    // A full disk, a closed pipe: the image is refused by name rather than left
    // half-written without a word.
    struct Full;
    impl std::io::Write for Full {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("no space left"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let error = disk::write(
        &Layout {
            guid: guid(0),
            esp: guid(1),
            uki: b"an image",
            beside: &[],
            data: Vec::new(),
            whole: None,
        },
        &mut Full,
    )
    .expect_err("nowhere to write");
    // Which part failed is the error's own; why is its cause (§6).
    let said = error.to_string();
    assert!(said.contains("disk image"), "{said}");
    let why = std::iter::successors(std::error::Error::source(&error), |cause| cause.source())
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(": ");
    assert!(why.contains("no space left"), "{said}: {why}");
}

#[test]
fn a_disk_that_cannot_hold_its_esp_and_a_pool_is_refused_naming_what_it_would_need() {
    // Q-070: every disk of a pool carries an ESP (decision 0003) and a
    // partition of the pool, laid out as a disk is: five gibibytes of ESP
    // for a UKI of today, and the pool's floor after it.
    const MIB: u64 = 1 << 20;
    let uki = 220 * MIB;
    let pool = 128 * MIB;
    let needs = disk::fits(0, (uki, 0), pool)
        .expect_err("nothing fits on nothing")
        .needs;
    assert!(needs > SMALLEST_ESP + pool, "{needs}");
    assert!(
        needs < SMALLEST_ESP + pool + 4 * MIB,
        "only the tables and alignment: {needs}"
    );
    // Exactly enough is enough, and a sector less is not.
    assert_eq!(disk::fits(needs, (uki, 0), pool), Ok(()));
    let refused = disk::fits(needs - 512, (uki, 0), pool).expect_err("a sector short");
    assert_eq!(refused.esp, SMALLEST_ESP);
    assert_eq!(refused.pool, pool);
    let said = refused.to_string();
    assert!(
        said.contains("an ESP of 5120 MiB") && said.contains("at least 128 MiB for the pool"),
        "{said}"
    );
    // A larger UKI asks for a larger ESP, and so a larger disk.
    let larger = disk::fits(0, (2 * 1024 * MIB, 0), pool).expect_err("nothing");
    assert_eq!(larger.esp, 9 * 1024 * MIB);
    assert!(larger.needs > needs);
}

#[test]
fn what_an_installed_disk_carries_beside_its_uki_is_on_its_esp() {
    // Q-130: without mtools, which the test below asks: each file beside the
    // UKI is among the ESP's pieces, its bytes as they were given.
    let uki = vec![0xAB; 4096];
    let (id, settings) = (b"0123456789abcdef0123456789abcdef\n", b"hostname: gw01\n");
    let beside = [
        atomos_image::fat::File {
            path: "EFI/ATOMOS/MACHINE.ID",
            contents: id,
        },
        atomos_image::fat::File {
            path: "EFI/ATOMOS/SETTINGS.YML",
            contents: settings,
        },
    ];
    let laid = disk::lay_out(&Layout {
        guid: guid(0),
        esp: guid(1),
        uki: &uki,
        beside: &beside,
        data: Vec::new(),
        whole: None,
    })
    .expect("laid out");
    let esp = disk::place(SMALLEST_ESP, &[]).esp;
    let (first, last) = (esp.0 * 512, (esp.0 + esp.1) * 512);
    for contents in [&id[..], &settings[..]] {
        assert!(
            laid.extents(&[]).iter().any(|extent| {
                (first..last).contains(&extent.at) && extent.bytes.starts_with(contents)
            }),
            "{:?} is on the ESP",
            String::from_utf8_lossy(contents)
        );
    }
}

#[test]
#[ignore = "an oracle: needs mtools, and the mechanism stage runs it"]
fn what_an_installed_disk_carries_beside_its_uki_reads_back_by_its_names() {
    // Q-130: an installed machine's disk carries its machine ID and the copy
    // of its settings on its ESP, beside the UKI -- read by mtools, the ID by
    // the name atomos-init reads it by, in whichever case, as FAT names are.
    let at = std::env::temp_dir().join(format!("atomos-beside-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&at);
    std::fs::create_dir_all(&at).expect("a directory");
    let uki: Vec<u8> = (0..70_000u32).map(|n| (n % 251) as u8).collect();
    let (id, settings) = (b"0123456789abcdef0123456789abcdef\n", b"hostname: gw01\n");
    let beside = [
        atomos_image::fat::File {
            path: "EFI/ATOMOS/MACHINE.ID",
            contents: id,
        },
        atomos_image::fat::File {
            path: "EFI/ATOMOS/SETTINGS.YML",
            contents: settings,
        },
    ];
    let data = Vec::new();
    let laid = disk::lay_out(&Layout {
        guid: guid(0),
        esp: guid(1),
        uki: &uki,
        beside: &beside,
        data: Vec::new(),
        whole: None,
    })
    .expect("laid out");
    // The ESP alone, as a file of its own: its extents where they are on it.
    let esp = disk::place(SMALLEST_ESP, &data).esp;
    let (first, last) = (esp.0 * 512, (esp.0 + esp.1) * 512);
    let path = at.join("esp.img");
    let file = std::fs::File::create(&path).expect("a file");
    file.set_len(last - first).expect("sized");
    for extent in laid.extents(&data) {
        if extent.at >= first && extent.at < last {
            std::os::unix::fs::FileExt::write_all_at(&file, extent.bytes, extent.at - first)
                .expect("written");
        }
    }
    drop(file);
    let read = |name: &str| {
        let out = Command::new("mtype")
            .args(["-i", &path.display().to_string(), name])
            .env("MTOOLS_SKIP_CHECK", "1")
            .output()
            .expect("mtype runs");
        assert!(
            out.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    };
    assert_eq!(read("::EFI/BOOT/BOOTX64.EFI"), uki);
    assert_eq!(read("::EFI/atomos/machine.id"), id);
    assert_eq!(read("::EFI/ATOMOS/SETTINGS.YML"), settings);
    let _ = std::fs::remove_dir_all(&at);
}

#[test]
fn a_real_disk_larger_than_its_layout_has_its_backup_table_at_its_end() {
    // A real disk is seldom whole mebibytes: the table says the disk ends
    // where it does, and the backup is at its last sector, where firmware
    // looks; a disk smaller than what is laid out on it is refused.
    let uki = vec![0xAB; 4096];
    let layout = |whole| Layout {
        guid: guid(0),
        esp: guid(1),
        uki: &uki,
        beside: &[],
        data: Vec::new(),
        whole,
    };
    let laid = disk::lay_out(&layout(None)).expect("laid out").sectors();
    let whole = laid + 48;
    let larger = disk::lay_out(&layout(Some(whole))).expect("laid out");
    assert_eq!(larger.sectors(), whole);
    let last = larger
        .extents(&[])
        .into_iter()
        .map(|extent| extent.at + extent.bytes.len() as u64)
        .max()
        .expect("something on it");
    assert_eq!(last, whole * 512, "the backup table ends the disk");
    assert!(matches!(
        disk::lay_out(&layout(Some(laid - 1))),
        Err(disk::Error::Smaller { .. })
    ));
}
