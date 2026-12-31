// SPDX-License-Identifier: Apache-2.0

//! A FAT32 volume another system made, written in place (decision 0061):
//! atomos's files put on it, and every other file on it read back as it
//! was.

use std::fs::File;
use std::os::unix::fs::FileExt as _;

use atomos_fat::boot::Sector;
use atomos_fat::edit::{Editor as Shared, Error};
use atomos_fat::medium::{Medium, Source};
use atomos_fat::read::Reader;
use atomos_fat::write::{self as fat, Format, Layout, Room};

/// What the machine's `program` wrote to its standard output, run with
/// `arguments`, as [`output_of`] runs it.
fn ran(program: &str, arguments: &[&str]) -> Vec<u8> {
    output_of(atomos_testkit::run::command(program), arguments)
}

/// What the pinned `program` -- Debian's, laid over the machine's in a
/// namespace of its own (decision 0077) -- wrote to its standard output, run
/// with `arguments`, as [`output_of`] runs it.
fn pinned(program: &str, arguments: &[&str]) -> Vec<u8> {
    output_of(atomos_testkit_oracles::oracle::pinned(program), arguments)
}

/// What `command` wrote to its standard output, run with `arguments` --
/// mtools told not to second-guess the geometry of a volume it is pointed
/// into; the test fails, saying what it said, where it refused.
fn output_of(mut command: std::process::Command, arguments: &[&str]) -> Vec<u8> {
    let produced = command
        .args(arguments)
        .env("MTOOLS_SKIP_CHECK", "1")
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "{command:?} could not be run: {}",
                atomos_error::said(&error)
            )
        });
    assert!(
        produced.status.success(),
        "{command:?}: {}{}",
        String::from_utf8_lossy(&produced.stdout),
        String::from_utf8_lossy(&produced.stderr)
    );
    produced.stdout
}

/// Where the volume starts in the file that stands for the disk: a
/// mebibyte in, as a partition does.
const AT: u64 = 1 << 20;

/// The volume's size: an ESP of a gibibyte, as atomos's own.
const BYTES: u64 = 1 << 30;

/// The most a test reads of a file on a volume it made itself: FAT's
/// largest, as the test knows every file there.
const WHOLE: u32 = u32::MAX;

/// A disk of one FAT32 volume at [`AT`] holding another system's files.
fn a_disk_with_another_system_s_esp() -> (tempfile::TempDir, File) {
    let directory = tempfile::tempdir().expect("a directory");
    let path = directory.path().join("disk.raw");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .expect("made");
    file.set_len(AT + BYTES).expect("sized");
    let theirs = vec![0x5A; 9000];
    let volume = fat::write(
        &[
            fat::File {
                path: "EFI/BOOT/BOOTX64.EFI",
                contents: &theirs,
            },
            fat::File {
                path: "EFI/MICROSOF/BOOT/BOOTMGFW.EFI",
                contents: b"windows boot manager",
            },
        ],
        Layout {
            hidden: u32::try_from(AT / 512).expect("sectors"),
            sectors: u32::try_from(BYTES / 512).expect("sectors"),
            sector: Sector::Bytes512,
        },
        &Format::ESP,
    )
    .expect("a volume");
    for piece in &volume.pieces {
        file.write_all_at(&piece.bytes, AT + piece.at)
            .expect("written");
    }
    (directory, file)
}

/// Where the entry of the eleven characters `name` first is on the disk.
fn entry_of(file: &File, name: &[u8; 11]) -> u64 {
    let mut head = vec![0u8; 64 << 20];
    file.read_exact_at(&mut head, AT).expect("read");
    let found = head
        .as_chunks::<32>()
        .0
        .iter()
        .position(|entry| &entry[..11] == name)
        .expect("the entry is there");
    AT + found as u64 * 32
}

/// Verifies: REQ-BOOT-87, REQ-BOOT-88. Technique: scenario. Oracle: relation.
#[test]
fn a_file_put_on_a_shared_esp_reads_back_and_every_other_file_stays_as_it_was() {
    let (_directory, file) = a_disk_with_another_system_s_esp();
    let mut esp = Shared::open(&file, AT, BYTES).expect("FAT32");
    let uki: Vec<u8> = (0..10_000u32).map(|byte| byte.to_le_bytes()[0]).collect();
    esp.put("EFI/ATOMOS/ATOMOS.EFI", &uki).expect("put");
    esp.put("EFI/ATOMOS/MACHINE.ID", b"0123\n").expect("put");
    esp.put("EFI/ATOMOS/EMPTY", b"").expect("put");
    // Read again from the disk, not from what this one holds.
    let again = Shared::open(&file, AT, BYTES).expect("FAT32");
    assert_eq!(
        again.file("EFI/ATOMOS/ATOMOS.EFI", WHOLE).expect("read"),
        Some(uki.clone())
    );
    assert_eq!(
        again.file("efi/atomos/machine.id", WHOLE).expect("read"),
        Some(b"0123\n".to_vec()),
        "found in whichever case, as FAT finds a name"
    );
    assert_eq!(
        again.file("EFI/ATOMOS/EMPTY", WHOLE).expect("read"),
        Some(Vec::new())
    );
    assert_eq!(
        again.file("EFI/BOOT/BOOTX64.EFI", WHOLE).expect("read"),
        Some(vec![0x5A; 9000])
    );
    assert_eq!(
        again
            .file("EFI/MICROSOF/BOOT/BOOTMGFW.EFI", WHOLE)
            .expect("read"),
        Some(b"windows boot manager".to_vec())
    );
    // A file replaced by a shorter one, its old clusters given back.
    let mut esp = again;
    esp.put("EFI/ATOMOS/ATOMOS.EFI", b"shorter").expect("put");
    assert_eq!(
        esp.file("EFI/ATOMOS/ATOMOS.EFI", WHOLE).expect("read"),
        Some(b"shorter".to_vec())
    );
    // The information sector's free count and next free cluster as the
    // table says them.
    free_as_the_table_says(&file);
}

/// The information sector's free count is the table's, and the cluster it
/// says is free next is free.
fn free_as_the_table_says(file: &File) {
    let mut information = [0u8; 512];
    file.read_exact_at(&mut information, AT + 512)
        .expect("read");
    let word = |at: usize| {
        u32::from_le_bytes([
            information[at],
            information[at + 1],
            information[at + 2],
            information[at + 3],
        ])
    };
    let volume = Shared::open(file, AT, BYTES).expect("FAT32");
    assert_eq!(
        word(488),
        volume.clusters() - volume.in_use(),
        "the free count"
    );
    let mut boot = [0u8; 512];
    file.read_exact_at(&mut boot, AT).expect("read");
    let table_at = u64::from(u16::from_le_bytes([boot[14], boot[15]])) * 512;
    let mut next = [0u8; 4];
    file.read_exact_at(&mut next, AT + table_at + u64::from(word(492)) * 4)
        .expect("read");
    assert_eq!(
        u32::from_le_bytes(next) & 0x0FFF_FFFF,
        0,
        "the next free cluster"
    );
    assert!(word(492) >= 2);
}

/// Verifies: REQ-BOOT-87. Technique: scenario, state-transition. Oracle: specification.
#[test]
fn a_file_put_in_place_takes_its_clusters_and_what_it_replaced_is_given_back_or_kept() {
    // Decision 0061: what an installation writes goes under a name of its
    // own first, and is put in place whole; the UKI at the fallback path
    // before becomes the previous one, by its clusters, and the previous
    // one before it is given back.
    let (_directory, file) = a_disk_with_another_system_s_esp();
    let mut esp = Shared::open(&file, AT, BYTES).expect("FAT32");
    let start = esp.in_use();
    esp.put("EFI/ATOMOS/PREVIOUS.EFI", &vec![1; 20_000])
        .expect("put");
    esp.put("EFI/BOOT/BOOTX64.NEW", &[2; 9000]).expect("put");
    esp.renamed(
        "EFI/BOOT/BOOTX64.NEW",
        "EFI/BOOT/BOOTX64.EFI",
        Some("EFI/ATOMOS/PREVIOUS.EFI"),
    )
    .expect("put in place");
    let again = Shared::open(&file, AT, BYTES).expect("FAT32");
    let read = |path: &str| again.file(path, WHOLE).expect("read");
    assert_eq!(read("EFI/BOOT/BOOTX64.EFI"), Some(vec![2; 9000]));
    assert_eq!(read("EFI/ATOMOS/PREVIOUS.EFI"), Some(vec![0x5A; 9000]));
    assert_eq!(read("EFI/BOOT/BOOTX64.NEW"), None, "its entry taken away");
    // The old previous one's five clusters given back: in use besides what
    // was, the directory made and the three of the one written.
    assert_eq!(again.in_use(), start + 1 + 3);
    free_as_the_table_says(&file);
    // Where nothing is to be displaced: given back; where nothing was at
    // the name: made there; where nothing is displaced into: made too.
    let mut esp = again;
    esp.put("EFI/ATOMOS/A.NEW", b"a").expect("put");
    esp.renamed("EFI/ATOMOS/A.NEW", "EFI/ATOMOS/A.EFI", None)
        .expect("made");
    esp.put("EFI/ATOMOS/A.NEW", b"b").expect("put");
    esp.renamed("EFI/ATOMOS/A.NEW", "EFI/ATOMOS/A.EFI", None)
        .expect("replaced");
    esp.put("EFI/ATOMOS/A.NEW", b"c").expect("put");
    esp.renamed(
        "EFI/ATOMOS/A.NEW",
        "EFI/ATOMOS/A.EFI",
        Some("EFI/ATOMOS/B.EFI"),
    )
    .expect("kept as another");
    esp.put("EFI/ATOMOS/A.NEW", b"d").expect("put");
    esp.renamed(
        "EFI/ATOMOS/A.NEW",
        "EFI/ATOMOS/C.EFI",
        Some("EFI/ATOMOS/B.EFI"),
    )
    .expect("nothing displaced");
    assert_eq!(
        esp.file("EFI/ATOMOS/A.EFI", WHOLE).expect("read"),
        Some(b"c".to_vec())
    );
    assert_eq!(
        esp.file("EFI/ATOMOS/B.EFI", WHOLE).expect("read"),
        Some(b"b".to_vec())
    );
    assert_eq!(
        esp.file("EFI/ATOMOS/C.EFI", WHOLE).expect("read"),
        Some(b"d".to_vec())
    );
    // Nothing to put in place, or no directory for it.
    let missing = esp
        .renamed("EFI/ATOMOS/NONE.NEW", "EFI/ATOMOS/A.EFI", None)
        .expect_err("nothing there");
    assert_eq!(
        missing.to_string(),
        "there is no EFI/ATOMOS/NONE.NEW on the EFI System Partition to put in place"
    );
    for (from, to) in [
        ("EFI/NOWHERE/A.NEW", "EFI/ATOMOS/A.EFI"),
        ("EFI/ATOMOS/C.EFI", "EFI/ATOMOS"),
    ] {
        let error = esp.renamed(from, to, None).expect_err("no directory");
        assert!(
            matches!(error, Error::NotADirectory { .. }),
            "{from} {to}: {}",
            atomos_error::said(&error)
        );
    }
    // A long name put in place, and over: its entry, with the pieces it
    // takes, made once, and the file its name stands for replaced after.
    let long = "EFI/ATOMOS/atomos_20261209t0130z.efi";
    for contents in [b"e", b"f"] {
        esp.put("EFI/ATOMOS/L.NEW", contents).expect("put");
        esp.renamed("EFI/ATOMOS/L.NEW", long, None)
            .expect("put in place");
        assert_eq!(
            esp.file(long, WHOLE).expect("read"),
            Some(contents.to_vec())
        );
    }
    // What is put in place goes under an eight-and-three name first.
    esp.put(long, b"g").expect("put");
    let error = esp
        .renamed(long, "EFI/ATOMOS/D.EFI", None)
        .expect_err("a long name staged");
    assert!(
        matches!(&error, Error::Long { name } if name == long),
        "{}",
        atomos_error::said(&error)
    );
    // Taken away, its clusters given back; what is not there, nothing; a
    // long name, refused as one put in place is.
    let in_use = esp.in_use();
    assert!(esp.removed("EFI/ATOMOS/C.EFI").expect("taken away"));
    assert_eq!(esp.file("EFI/ATOMOS/C.EFI", WHOLE).expect("read"), None);
    assert_eq!(esp.in_use(), in_use - 1);
    assert!(!esp.removed("EFI/ATOMOS/C.EFI").expect("not there"));
    assert!(matches!(esp.removed(long), Err(Error::Long { .. })));
    free_as_the_table_says(&file);
    assert!(format!("{esp:?}").starts_with("Editor"));
}

/// Verifies: REQ-BOOT-87. Technique: scenario. Oracle: specification.
#[test]
fn a_trial_with_room_counts_what_writing_takes_at_its_most_and_never_writes() {
    let (_directory, file) = a_disk_with_another_system_s_esp();
    let mut before = vec![0u8; 8 << 20];
    file.read_exact_at(&mut before, AT).expect("read");
    let real = Shared::open(&file, AT, BYTES).expect("FAT32");
    let trial = Overlay::over(&file);
    let mut esp = Shared::with_room(&trial, AT, BYTES, 1000).expect("FAT32");
    assert_eq!(esp.clusters(), real.clusters() + 1000);
    assert_eq!(esp.cluster(), 4096);
    let start = esp.in_use();
    // Every cluster the volume has taken, and more: the room counts them.
    let free = usize::try_from(real.clusters() - real.in_use()).expect("small");
    esp.put("EFI/BIG.BIN", &vec![3; (free + 10) * 4096])
        .expect("in the room");
    esp.put("EFI/BIG.BIN", b"small").expect("replaced");
    assert_eq!(
        esp.most_in_use(),
        start + u32::try_from(free).expect("small") + 10 + 1
    );
    assert_eq!(esp.in_use(), start + 1);
    let mut after = vec![0u8; 8 << 20];
    file.read_exact_at(&mut after, AT).expect("read");
    assert!(after == before, "nothing reached the disk");
}

/// Verifies: REQ-BOOT-88. Technique: partition, syntax. Oracle: specification.
#[test]
fn nothing_that_is_not_there_is_read_and_no_file_is_taken_for_a_directory() {
    let (_directory, file) = a_disk_with_another_system_s_esp();
    let mut esp = Shared::open(&file, AT, BYTES).expect("FAT32");
    for missing in [
        "EFI/ATOMOS/MACHINE.ID",
        "EFI/BOOT/BOOTX64.EFI/MORE",
        "EFI/BOOT",
    ] {
        assert_eq!(esp.file(missing, WHOLE).expect("read"), None, "{missing}");
    }
    for refused in ["EFI/BOOT/BOOTX64.EFI/MORE", "EFI/BOOT"] {
        let error = esp.put(refused, b"x").expect_err("refused");
        assert!(matches!(error, Error::NotADirectory { .. }), "{refused}");
    }
    assert_eq!(
        esp.put("EFI/BOOT/BOOTX64.EFI/MORE", b"x")
            .expect_err("refused")
            .to_string(),
        "\"BOOTX64.EFI\" on the EFI System Partition is a file, where atomos needs a directory"
    );
    for name in [
        "EFI/ATOMOS/.EFI",
        "EFI/ATOMOS/TRAILING.",
        "EFI/ATOMOS/A B",
        "EFI/ATOMOS/A:B",
        "",
        "/",
    ] {
        let error = esp.put(name, b"x").expect_err("refused");
        assert!(matches!(error, Error::Name { .. }), "{name}");
    }
}

/// Verifies: REQ-BOOT-88. Technique: scenario. Oracle: specification.
#[test]
fn a_long_name_is_put_beside_an_alias_of_its_own_and_found_again_in_any_case() {
    // Decision 0061: a name of the form a version's file takes on an ESP --
    // here a counted UKI's, as systemd-boot reads them under `EFI/Linux/`
    // -- which is no eight-and-three name, and two that would share an
    // alias; atomos's own lie under `EFI/ATOMOS/` and `loader/entries/`
    // and are spelled alike.
    let (_directory, file) = a_disk_with_another_system_s_esp();
    let mut esp = Shared::open(&file, AT, BYTES).expect("FAT32");
    let first = "EFI/Linux/atomos_20261209t0130z+3-0.efi";
    let second = "EFI/Linux/atomos_20261210t0800z.efi";
    esp.put(first, b"the first").expect("put");
    esp.put(second, b"the second").expect("put");
    // Replaced where it is, found by its long name in another case.
    esp.put("efi/LINUX/ATOMOS_20261209t0130z+3-0.EFI", b"again")
        .expect("replaced");
    let again = Shared::open(&file, AT, BYTES).expect("FAT32");
    assert_eq!(
        again.file(first, WHOLE).expect("read").as_deref(),
        Some(&b"again"[..])
    );
    assert_eq!(
        again.file(second, WHOLE).expect("read").as_deref(),
        Some(&b"the second"[..])
    );
    // Each under an alias of its own; and the directory as the writer of a
    // whole volume spells it (`atomos_fat::names::spelled`, archreview-r35):
    // `Linux` is no eight-and-three name as it is written, so a long name
    // beside an alias, its case kept.
    for alias in [b"ATOMOS~1EFI", b"ATOMOS~2EFI", b"LINUX~1    "] {
        entry_of(&file, alias);
    }
    // A long name that is not there is not found, though its alias's stem
    // is another's.
    assert_eq!(
        again.file("EFI/Linux/atomos.efi", WHOLE).expect("read"),
        None
    );
}

/// Verifies: REQ-BOOT-87, REQ-BOOT-88. Technique: boundary. Oracle: specification.
#[test]
fn a_long_name_takes_a_run_of_free_entries_and_a_cluster_where_none_is_long_enough() {
    let (_directory, file) = a_disk_with_another_system_s_esp();
    let mut esp = Shared::open(&file, AT, BYTES).expect("FAT32");
    // 126 short entries beside the two dot entries fill the first cluster;
    // giving one back leaves a run of one, too short for a long name's
    // three entries, which go into a cluster the directory grows by.
    for number in 0..126 {
        esp.put(&format!("EFI/MANY/F{number}"), b"x").expect("put");
    }
    let mut taken = [b' '; 11];
    taken[..3].copy_from_slice(b"F60");
    let at = entry_of(&file, &taken);
    file.write_all_at(&[0xE5], at).expect("given back");
    let long = "EFI/MANY/a-name-of-two-pieces.efi";
    esp.put(long, b"long").expect("put");
    let again = Shared::open(&file, AT, BYTES).expect("FAT32");
    assert_eq!(
        again.file(long, WHOLE).expect("read").as_deref(),
        Some(&b"long"[..])
    );
    // The given-back entry is still free, and a short name takes it.
    esp.put("EFI/MANY/G", b"g").expect("put");
    let mut g = [b' '; 11];
    g[0] = b'G';
    assert_eq!(entry_of(&file, &g), at);
}

/// Verifies: REQ-BOOT-87. Technique: boundary. Oracle: specification.
#[test]
fn a_directory_grows_by_a_cluster_when_its_entries_are_taken_and_a_given_back_one_is_used() {
    let (_directory, file) = a_disk_with_another_system_s_esp();
    let mut esp = Shared::open(&file, AT, BYTES).expect("FAT32");
    // A cluster of four kibibytes holds 128 entries; the dot entries take
    // two of the first.
    for number in 0..200 {
        esp.put(&format!("EFI/MANY/F{number}.BIN"), &[1; 10])
            .expect("put");
    }
    let again = Shared::open(&file, AT, BYTES).expect("FAT32");
    for number in [0, 125, 126, 199] {
        assert_eq!(
            again
                .file(&format!("EFI/MANY/F{number}.BIN"), WHOLE)
                .expect("read"),
            Some(vec![1; 10]),
            "{number}"
        );
    }
    // An entry given back is where the next one goes.
    let given_back = entry_of(&file, b"F7      BIN");
    file.write_all_at(&[0xE5], given_back).expect("written");
    let mut esp = Shared::open(&file, AT, BYTES).expect("FAT32");
    assert_eq!(esp.file("EFI/MANY/F7.BIN", WHOLE).expect("read"), None);
    esp.put("EFI/MANY/NEW.BIN", b"new").expect("put");
    assert_eq!(entry_of(&file, b"NEW     BIN"), given_back);
}

/// Verifies: REQ-BOOT-87. Technique: boundary. Oracle: specification.
#[test]
fn a_volume_with_no_free_cluster_is_refused_naming_what_it_needs() {
    let (_directory, file) = a_disk_with_another_system_s_esp();
    // Every entry of both tables taken, each the end of a chain of one, as a
    // full volume's are.
    let mut boot = [0u8; 512];
    file.read_exact_at(&mut boot, AT).expect("read");
    let table_at = u64::from(u16::from_le_bytes([boot[14], boot[15]])) * 512;
    let table = u64::from(u32::from_le_bytes([boot[36], boot[37], boot[38], boot[39]])) * 512;
    let taken: Vec<u8> = std::iter::repeat_n(
        [0xFF, 0xFF, 0xFF, 0x0F],
        usize::try_from(table / 2).expect("small"),
    )
    .flatten()
    .collect();
    file.write_all_at(&taken, AT + table_at).expect("written");
    let mut esp = Shared::open(&file, AT, BYTES).expect("FAT32");
    let refused = esp.put("A.BIN", b"x").expect_err("full");
    assert_eq!(
        refused.to_string(),
        "the EFI System Partition has 0 free clusters of 4096 bytes, and what atomos writes on \
         it needs 1"
    );
}

/// Verifies: REQ-BOOT-86. Technique: partition. Oracle: specification.
#[test]
fn a_volume_that_is_no_fat32_or_whose_numbers_disagree_is_refused_before_it_is_written() {
    let (_directory, file) = a_disk_with_another_system_s_esp();
    let mut boot = [0u8; 512];
    file.read_exact_at(&mut boot, AT).expect("read");
    let opened = |boot: &[u8; 512]| {
        file.write_all_at(boot, AT).expect("written");
        Shared::open(&file, AT, BYTES).map(|_| ())
    };
    let mut unsigned = boot;
    unsigned[510] = 0;
    assert!(matches!(opened(&unsigned), Err(Error::NotFat32)));
    let mut odd = boot;
    odd[11..13].copy_from_slice(&1000u16.to_le_bytes());
    assert!(matches!(opened(&odd), Err(Error::Damaged { .. })));
    let mut short = boot;
    short[36..40].copy_from_slice(&1u32.to_le_bytes());
    let error = opened(&short).expect_err("a table too short");
    assert_eq!(
        error.to_string(),
        "the EFI System Partition is damaged: its table does not cover its clusters; nothing \
         is written to it"
    );
    opened(&boot).expect("as it was");
    assert!(matches!(
        Shared::open(&file, AT + BYTES, BYTES),
        Err(Error::Io(_))
    ));
    // Opened in fewer bytes than its first cluster lies at: no cluster of
    // it is within them.
    let tables = u64::from(boot[16])
        * u64::from(u32::from_le_bytes([boot[36], boot[37], boot[38], boot[39]]));
    let data_at = (u64::from(u16::from_le_bytes([boot[14], boot[15]])) + tables) * 512;
    assert!(matches!(
        Shared::open(&file, AT, data_at),
        Err(Error::Damaged {
            why: "its table does not cover its clusters"
        })
    ));
    // Its names, as they are spelled.
    let names = Shared::open(&file, AT, BYTES)
        .expect("FAT32")
        .names("EFI/BOOT")
        .expect("read");
    assert!(names.iter().any(|name| name == "BOOTX64.EFI"), "{names:?}");
    // Its directories, a level at a time, and none of a directory's own.
    let opened = Shared::open(&file, AT, BYTES).expect("FAT32");
    assert!(
        opened
            .directories("")
            .expect("read")
            .iter()
            .any(|name| name == "EFI"),
        "{:?}",
        opened.directories("")
    );
    assert_eq!(
        opened.directories("EFI/BOOT").expect("read"),
        Vec::<String>::new()
    );
    assert!(matches!(
        opened.directories("EFI/BOOT/BOOTX64.EFI"),
        Err(Error::NotADirectory { .. })
    ));
    // A FAT16 volume, whose root is a region of its own: no ESP the editor
    // writes in place.
    let fat16 = fat::write(
        &[],
        Layout {
            hidden: 0,
            sectors: 20_000,
            sector: Sector::Bytes512,
        },
        &Format {
            kind: Some(atomos_fat::boot::Kind::Fat16),
            cluster: Some(512),
            label: *b"NO NAME    ",
            serial: 1,
            room: Room::Whole,
        },
    )
    .expect("a volume")
    .laid()
    .expect("in memory");
    let (_place, other) = a_disk_with_another_system_s_esp();
    other.write_all_at(&fat16, 0).expect("written");
    assert!(matches!(
        Shared::open(&other, 0, fat16.len() as u64),
        Err(Error::NotFat32)
    ));
}

/// Verifies: REQ-BOOT-86. Technique: partition. Oracle: specification.
#[test]
fn a_chain_that_runs_past_the_volume_loops_or_is_shorter_than_its_file_is_refused() {
    let (_directory, file) = a_disk_with_another_system_s_esp();
    let entry = entry_of(&file, b"BOOTX64 EFI");
    let mut original = [0u8; 32];
    file.read_exact_at(&mut original, entry).expect("read");
    let read = |changed: &[u8; 32]| {
        file.write_all_at(changed, entry).expect("written");
        Shared::open(&file, AT, BYTES)
            .expect("FAT32")
            .file("EFI/BOOT/BOOTX64.EFI", WHOLE)
    };
    let mut past = original;
    past[20..22].copy_from_slice(&0x0FFFu16.to_le_bytes());
    assert!(matches!(read(&past), Err(Error::Damaged { .. })));
    let mut longer = original;
    longer[28..32].copy_from_slice(&u32::MAX.to_le_bytes());
    let error = read(&longer).expect_err("longer than its chain");
    assert!(
        error.to_string().contains("longer than its chain"),
        "{}",
        atomos_error::said(&error)
    );
    // Its first cluster made to point at itself.
    let first = u32::from(u16::from_le_bytes([original[26], original[27]]));
    let mut boot = [0u8; 512];
    file.read_exact_at(&mut boot, AT).expect("read");
    let table_at = u64::from(u16::from_le_bytes([boot[14], boot[15]])) * 512;
    file.write_all_at(&first.to_le_bytes(), AT + table_at + u64::from(first) * 4)
        .expect("written");
    let error = read(&original).expect_err("a loop");
    assert!(
        error.to_string().contains("comes back on itself"),
        "{}",
        atomos_error::said(&error)
    );
}

/// The disk at `file`, the bytes read from it counted.
struct Counted<'f> {
    file: &'f File,
    read: std::cell::Cell<u64>,
}

impl Source for Counted<'_> {
    fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error> {
        self.read.set(self.read.get() + bytes.len() as u64);
        self.file.load(bytes, at)
    }
}

impl Medium for Counted<'_> {
    fn store(&self, bytes: &[u8], at: u64) -> Result<(), std::io::Error> {
        self.file.store(bytes, at)
    }

    fn settled(&self) -> Result<(), std::io::Error> {
        self.file.settled()
    }
}

/// Verifies: REQ-BOOT-86, REQ-BOOT-242. Technique: boundary. Oracle: specification.
#[test]
fn a_file_is_read_up_to_its_bound_and_one_its_entry_says_is_larger_is_refused_unread() {
    // Boundary values of the bound a reader gives, by FAT's specification:
    // a file's size is its directory entry's DIR_FileSize, 32 bits -- four
    // gibibytes less a byte at most, whatever its chain holds -- and its
    // clusters are its chain's, one cluster nowhere twice in it.
    let (_directory, file) = a_disk_with_another_system_s_esp();
    let path = "EFI/BOOT/BOOTX64.EFI";
    let counted = Counted {
        file: &file,
        read: std::cell::Cell::new(0),
    };
    let volume = Shared::open(&counted, AT, BYTES).expect("FAT32");
    let read_by = |what: &dyn Fn() -> Result<Option<Vec<u8>>, Error>| {
        let before = counted.read.get();
        let result = what();
        (result, counted.read.get() - before)
    };
    // What a look for a name that is not there reads: the directories on
    // the way, and no file's contents.
    let (none, directories) = read_by(&|| volume.file("EFI/BOOT/NONE.EFI", WHOLE));
    assert_eq!(none.expect("read"), None);
    // At the bound, read whole; a byte below the file's size, refused,
    // having read no more than the directories.
    assert_eq!(
        volume.file(path, 9000).expect("read"),
        Some(vec![0x5A; 9000])
    );
    let (larger, read) = read_by(&|| volume.file(path, 8999));
    assert!(matches!(
        larger,
        Err(Error::Larger {
            size: 9000,
            most: 8999
        })
    ));
    assert_eq!(read, directories);
    // Its entry made to say FAT's largest size over the same short chain: a
    // reader with a bound refuses it unread, nothing allocated for it.
    let entry = entry_of(&file, b"BOOTX64 EFI");
    file.write_all_at(&u32::MAX.to_le_bytes(), entry + 28)
        .expect("written");
    let (larger, read) = read_by(&|| volume.file(path, 9000));
    assert!(matches!(
        larger,
        Err(Error::Larger {
            size: u32::MAX,
            most: 9000
        })
    ));
    assert_eq!(read, directories);
    // A reader that takes FAT's largest walks the chain no further than it
    // goes: shorter than the size said, damaged, and still nothing of it
    // read.
    let (short, read) = read_by(&|| volume.file(path, WHOLE));
    assert!(
        matches!(&short, Err(Error::Damaged { why }) if why.contains("longer than its chain")),
        "{short:?}"
    );
    assert_eq!(read, directories);
    // And over a chain whose first cluster names itself: the walk ends
    // within the volume's own clusters, damaged -- a loop in the table does
    // not make it longer -- and nothing of it is read.
    let mut said = [0u8; 32];
    file.read_exact_at(&mut said, entry).expect("read");
    let first = u32::from(u16::from_le_bytes([said[26], said[27]]));
    let mut boot = [0u8; 512];
    file.read_exact_at(&mut boot, AT).expect("read");
    let table_at = u64::from(u16::from_le_bytes([boot[14], boot[15]])) * 512;
    file.write_all_at(&first.to_le_bytes(), AT + table_at + u64::from(first) * 4)
        .expect("written");
    let looped = Shared::open(&counted, AT, BYTES).expect("FAT32");
    let before = counted.read.get();
    let error = looped.file(path, WHOLE).expect_err("a loop");
    assert!(
        error.to_string().contains("comes back on itself"),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(counted.read.get() - before, directories);
}

/// Verifies: REQ-BOOT-86. Technique: boundary. Oracle: specification.
#[test]
fn a_directory_longer_than_fat_lets_one_be_is_refused_before_it_is_read() {
    // `EFI/BOOT`'s chain run on through free clusters, past FAT's 65,536
    // entries: refused as damaged, and never read into memory -- PID 1
    // reads the ESP before it is mounted.
    let (_directory, file) = a_disk_with_another_system_s_esp();
    let entry = entry_of(&file, b"BOOT       ");
    let mut boot_entry = [0u8; 32];
    file.read_exact_at(&mut boot_entry, entry).expect("read");
    let first = u32::from(u16::from_le_bytes([boot_entry[26], boot_entry[27]]));
    let mut boot = [0u8; 512];
    file.read_exact_at(&mut boot, AT).expect("read");
    let table_at = AT + u64::from(u16::from_le_bytes([boot[14], boot[15]])) * 512;
    let at_most = Shared::open(&file, AT, BYTES).expect("FAT32");
    let long = u32::try_from((1 << 21) / at_most.cluster()).expect("small") + 1;
    let free: Vec<u32> = (200_000..200_000 + long).collect();
    let mut number = first;
    for next in &free {
        file.write_all_at(&next.to_le_bytes(), table_at + u64::from(number) * 4)
            .expect("chained");
        number = *next;
    }
    file.write_all_at(
        &0x0FFF_FFFFu32.to_le_bytes(),
        table_at + u64::from(number) * 4,
    )
    .expect("ended");
    let error = Shared::open(&file, AT, BYTES)
        .expect("FAT32")
        .file("EFI/BOOT/BOOTX64.EFI", WHOLE)
        .expect_err("too long");
    assert!(
        error.to_string().contains("longer than FAT lets one be"),
        "{}",
        atomos_error::said(&error)
    );
}

/// Verifies: REQ-BOOT-87, REQ-BOOT-88. Technique: differential. Oracle: reference.
#[test]
#[ignore = "an oracle: needs the pinned mkfs.fat, fsck.fat and mtools, and the mechanism stage runs it"]
fn an_esp_mkfs_fat_made_takes_atomos_s_files_and_fsck_fat_and_mtools_find_it_whole() {
    // An ESP as another system's installer makes one -- mkfs.fat's, with a
    // directory of a long name and a file of the other system's -- and
    // atomos's files put on it: fsck.fat finds nothing wrong, mtools reads
    // what was put and the other system's file as it was. dosfstools and
    // mtools are Debian's, pinned (decision 0077).
    let directory = tempfile::tempdir().expect("a directory");
    let image = directory.path().join("esp.img");
    let path = image.to_string_lossy().into_owned();
    let file = File::create(&image).expect("made");
    file.set_len(BYTES).expect("sized");
    drop(file);
    pinned("/usr/sbin/mkfs.fat", &["-F", "32", "-n", "ESP", &path]);
    let theirs = directory.path().join("theirs.efi");
    std::fs::write(&theirs, vec![0x33; 70_000]).expect("written");
    let theirs = theirs.to_string_lossy().into_owned();
    pinned(
        "mmd",
        &["-i", &path, "::/EFI", "::/EFI/atomos", "::/EFI/Microsoft"],
    );
    pinned(
        "mcopy",
        &["-i", &path, &theirs, "::/EFI/Microsoft/bootmgfw.efi"],
    );
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&image)
        .expect("opened");
    let mut esp = Shared::open(&file, 0, BYTES).expect("FAT32");
    let uki: Vec<u8> = (0..300_000u32).map(|byte| byte.to_le_bytes()[1]).collect();
    esp.put("EFI/ATOMOS/ATOMOS.EFI", &uki).expect("put");
    esp.put("EFI/BOOT/BOOTX64.EFI", &uki).expect("put");
    esp.put("EFI/ATOMOS/ATOMOS.EFI", &uki[..1000])
        .expect("replaced");
    // A long name, under a directory of one, and the other system's long
    // name, as mtools wrote it, read back.
    let version = "EFI/Linux/atomos_20261209t0130z+3-0.efi";
    esp.put(version, &uki[..5000]).expect("put");
    assert_eq!(
        esp.file("EFI/Microsoft/bootmgfw.efi", WHOLE).expect("read"),
        Some(vec![0x33; 70_000])
    );
    // Put in place as an installation does: the fallback's UKI before kept
    // as the previous one, by its clusters; and a version's UKI staged
    // under a short name, put in place under its long one.
    esp.put("EFI/BOOT/BOOTX64.NEW", &uki[..5000]).expect("put");
    esp.renamed(
        "EFI/BOOT/BOOTX64.NEW",
        "EFI/BOOT/BOOTX64.EFI",
        Some("EFI/ATOMOS/PREVIOUS.EFI"),
    )
    .expect("put in place");
    let next = "EFI/Linux/atomos_20261210t0800z.efi";
    esp.put("EFI/Linux/UKI.NEW", &uki[..3000]).expect("put");
    esp.renamed("EFI/Linux/UKI.NEW", next, None)
        .expect("put in place");
    drop(file);
    // Clean, the information sector's free count and hint among it: fsck.fat
    // says nothing of either where they are the table's.
    let said =
        String::from_utf8_lossy(&pinned("/usr/sbin/fsck.fat", &["-n", "-v", &path])).into_owned();
    assert!(!said.contains("Free cluster summary"), "{said}");
    assert!(
        !said.contains("orphan") && !said.contains("Orphan"),
        "{said}"
    );
    assert_eq!(
        pinned("mtype", &["-i", &path, "::/EFI/atomos/atomos.efi"]),
        uki[..1000]
    );
    assert_eq!(
        pinned("mtype", &["-i", &path, "::/EFI/BOOT/BOOTX64.EFI"]),
        uki[..5000]
    );
    assert_eq!(
        pinned("mtype", &["-i", &path, "::/EFI/atomos/previous.efi"]),
        uki
    );
    assert_eq!(
        pinned("mtype", &["-i", &path, &format!("::/{version}")]),
        uki[..5000]
    );
    assert_eq!(
        pinned("mtype", &["-i", &path, &format!("::/{next}")]),
        uki[..3000]
    );
    let listing =
        String::from_utf8_lossy(&pinned("mdir", &["-i", &path, "::/EFI/Linux"])).into_owned();
    assert!(
        listing.contains("atomos_20261209t0130z+3-0.efi"),
        "{listing}"
    );
    assert_eq!(
        pinned("mtype", &["-i", &path, "::/EFI/Microsoft/bootmgfw.efi"]),
        vec![0x33; 70_000]
    );
}

/// The first cluster of the volume at the start of `image` that holds
/// `contents` at its start, as the boot sector numbers clusters.
fn cluster_holding(image: &[u8], contents: &[u8]) -> u32 {
    let sector = u64::from(u16::from_le_bytes([image[11], image[12]]));
    let per_cluster = u64::from(image[13]);
    let reserved = u64::from(u16::from_le_bytes([image[14], image[15]]));
    let tables = u64::from(image[16]);
    let table = u64::from(u32::from_le_bytes(
        image[36..40].try_into().expect("four bytes"),
    ));
    let data = (reserved + tables * table) * sector;
    let cluster = per_cluster * sector;
    let at = image
        .windows(contents.len())
        .position(|window| window == contents)
        .expect("the contents are there") as u64;
    u32::try_from((at - data) / cluster + 2).expect("a cluster")
}

/// The entry at `at` in `file` pointed at the chain from cluster `first`,
/// `size` bytes long, as the kernel's FAT driver writes a renamed file's new
/// name: the first cluster's high half at 20, its low half at 26.
fn pointed(file: &File, at: usize, first: u32, size: u32) {
    let at = at as u64;
    let mut entry = [0u8; 32];
    file.read_exact_at(&mut entry, at).expect("read");
    let first = first.to_le_bytes();
    entry[20..22].copy_from_slice(&first[2..]);
    entry[26..28].copy_from_slice(&first[..2]);
    entry[28..32].copy_from_slice(&size.to_le_bytes());
    file.write_all_at(&entry, at).expect("written");
}

/// A file made at `path`, its eight-and-three entry `short`, and pointed at
/// the chain `(first, size)`: another name of a file the volume holds.
fn named_too(file: &File, path: &str, short: &[u8; 11], (first, size): (u32, u32)) {
    Shared::open(file, 0, BYTES)
        .expect("FAT32")
        .put(path, b"")
        .expect("its name made");
    let mut head = vec![0u8; 64 << 20];
    file.read_exact_at(&mut head, 0).expect("read");
    let at = head
        .as_chunks::<32>()
        .0
        .iter()
        .position(|entry| &entry[..11] == short)
        .expect("its entry")
        * 32;
    pointed(file, at, first, size);
}

/// Every file on the volume in `file`, of [`BYTES`] at its start, read whole
/// by the reader ([`Reader::files`]), by its path.
fn read_whole(file: &File) -> Vec<(String, Vec<u8>)> {
    Reader::open(file, 0, BYTES)
        .expect("FAT32")
        .files()
        .expect("every file")
}

/// Verifies: REQ-BOOT-87, REQ-BOOT-242. Technique: fault-injection, scenario. Oracle: reference.
#[test]
fn a_rename_cut_short_is_found_and_the_name_it_left_forgotten_its_clusters_kept() {
    // A UKI staged, and put in place by the kernel's FAT driver -- the new
    // name's entries written, then the staged name's to be taken away --
    // cut between the two: both names point at one chain. The staged one
    // is forgotten, its long name's pieces with it, and nothing given back:
    // the UKI reads whole, and fsck.fat finds the volume clean.
    let directory = tempfile::tempdir().expect("a directory");
    let image = directory.path().join("esp.img");
    let path = image.to_string_lossy().into_owned();
    let file = File::create(&image).expect("made");
    file.set_len(BYTES).expect("sized");
    drop(file);
    ran("/usr/sbin/mkfs.fat", &["-F", "32", "-n", "ESP", &path]);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&image)
        .expect("opened");
    let (staged, placed) = (
        "EFI/Linux/20261213t1200z.new",
        "EFI/Linux/atomos_20261213t1200z+3-0.efi",
    );
    let uki: Vec<u8> = (0..20_000u32)
        .map(|byte| byte.to_le_bytes()[0] ^ 0x5A)
        .collect();
    {
        let mut esp = Shared::open(&file, 0, BYTES).expect("FAT32");
        esp.put("EFI/Linux/atomos_20261201t0800z.efi", b"the running one")
            .expect("put");
        esp.put(staged, &uki).expect("staged");
        esp.put(placed, b"").expect("its name made");
        assert_eq!(
            esp.sharing("EFI/Linux").expect("listed"),
            Vec::<Vec<String>>::new()
        );
    }
    // The new name's entry pointed at the staged file's chain, its length
    // set, as the driver writes it.
    let bytes = std::fs::read(&image).expect("read");
    let first = cluster_holding(&bytes, &uki);
    let size = u32::try_from(uki.len()).expect("small");
    let entries: Vec<usize> = bytes
        .as_chunks::<32>()
        .0
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry[11] == 0x20 || entry[11] == 0)
        .filter(|(_, entry)| entry[0] != 0 && entry[0] != 0xE5)
        .filter(|(_, entry)| {
            entry[28..32] == [0, 0, 0, 0] && entry[20..22] == [0, 0] && entry[26..28] == [0, 0]
        })
        .filter(|(_, entry)| entry[..6].eq_ignore_ascii_case(b"ATOMOS"))
        .map(|(index, _)| index * 32)
        .collect();
    assert_eq!(entries.len(), 1, "the new name's one entry");
    pointed(&file, entries[0], first, size);
    // And a third name on the chain, eight-and-three with no extension:
    // listed as it is written.
    named_too(&file, "EFI/Linux/DOUBLE", b"DOUBLE     ", (first, size));
    // The volume mkfs.fat made read whole by the reader: each name on the
    // one chain read as the file it names, as files may share clusters.
    let whole = read_whole(&file);
    for name in [
        "20261213t1200z.new",
        "DOUBLE",
        "atomos_20261213t1200z+3-0.efi",
    ] {
        let path = format!("EFI/Linux/{name}");
        assert!(whole.contains(&(path, uki.clone())), "{name}");
    }
    assert_eq!(whole.len(), 4, "and the running one");
    let mut esp = Shared::open(&file, 0, BYTES).expect("FAT32");
    assert_eq!(
        esp.sharing("EFI/Linux").expect("listed"),
        [[
            "20261213t1200z.new",
            "atomos_20261213t1200z+3-0.efi",
            "DOUBLE"
        ]]
    );
    let in_use = esp.in_use();
    assert!(esp.forgotten(staged).expect("forgotten"));
    assert_eq!(
        esp.sharing("EFI/Linux").expect("listed"),
        [["atomos_20261213t1200z+3-0.efi", "DOUBLE"]]
    );
    assert!(esp.forgotten("EFI/Linux/DOUBLE").expect("forgotten"));
    assert_eq!(esp.in_use(), in_use, "nothing given back");
    assert_eq!(esp.file(placed, WHOLE).expect("read"), Some(uki.clone()));
    assert_eq!(esp.file(staged, WHOLE).expect("read"), None);
    assert_eq!(
        esp.sharing("EFI/Linux").expect("listed"),
        Vec::<Vec<String>>::new()
    );
    // Again, nothing: what was forgotten is not there.
    assert!(!esp.forgotten(staged).expect("not there"));
    // An eight-and-three name no other entry shares, in any case: its
    // clusters given back. And a directory that is none.
    esp.put("EFI/Linux/A.NEW", b"a").expect("put");
    assert!(esp.forgotten("EFI/Linux/a.new").expect("forgotten"));
    assert_eq!(esp.in_use(), in_use, "its cluster given back");
    assert!(matches!(
        esp.sharing("EFI/Linux/atomos_20261201t0800z.efi"),
        Err(Error::NotADirectory { .. })
    ));
    drop(file);
    let said =
        String::from_utf8_lossy(&ran("/usr/sbin/fsck.fat", &["-n", "-v", &path])).into_owned();
    assert!(
        !said.contains("rphan")
            && !said.contains("share")
            && !said.contains("Free cluster summary"),
        "{said}"
    );
    assert_eq!(ran("mtype", &["-i", &path, &format!("::/{placed}")]), uki);
}

/// Verifies: REQ-BOOT-86, REQ-BOOT-87. Technique: partition. Oracle: specification.
#[test]
fn a_directory_that_names_no_cluster_is_refused_and_an_information_sector_not_one_is_left() {
    let (_directory, file) = a_disk_with_another_system_s_esp();
    // The information sector's signature spoiled: it is no information
    // sector, and nothing is written into it.
    let mut information = [0u8; 512];
    file.read_exact_at(&mut information, AT + 512)
        .expect("read");
    information[0] = b'X';
    file.write_all_at(&information, AT + 512).expect("written");
    let mut esp = Shared::open(&file, AT, BYTES).expect("FAT32");
    esp.put("EFI/A.BIN", b"a").expect("put");
    let mut after = [0u8; 512];
    file.read_exact_at(&mut after, AT + 512).expect("read");
    assert_eq!(after, information);
    // A boot sector that names none: nothing is looked for.
    let mut boot = [0u8; 512];
    file.read_exact_at(&mut boot, AT).expect("read");
    boot[48..50].fill(0);
    file.write_all_at(&boot, AT).expect("written");
    let mut esp = Shared::open(&file, AT, BYTES).expect("FAT32");
    esp.put("EFI/B.BIN", b"b").expect("put");
    assert_eq!(
        esp.file("EFI/B.BIN", WHOLE).expect("read"),
        Some(b"b".to_vec())
    );
    // A directory whose entry names no cluster.
    let entry = entry_of(&file, b"EFI        ");
    file.write_all_at(&[0; 2], entry + 20).expect("written");
    file.write_all_at(&[0; 2], entry + 26).expect("written");
    let mut esp = Shared::open(&file, AT, BYTES).expect("FAT32");
    let error = esp.put("EFI/C.BIN", b"c").expect_err("no cluster");
    assert!(
        error.to_string().contains("names no cluster"),
        "{}",
        atomos_error::said(&error)
    );
}

/// A disk held in memory: what lies where, noughts elsewhere, each write
/// laid over what was, in order.
struct InMemory(std::cell::RefCell<Vec<(u64, Vec<u8>)>>);

impl Source for InMemory {
    fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error> {
        bytes.fill(0);
        let end = at.saturating_add(bytes.len() as u64);
        for (from, piece) in self.0.borrow().iter() {
            let (start, stop) = (at.max(*from), end.min(from + piece.len() as u64));
            if start < stop {
                let into = usize::try_from(start - at).expect("in range");
                let out = usize::try_from(start - from).expect("in range");
                let length = usize::try_from(stop - start).expect("in range");
                bytes[into..into + length].copy_from_slice(&piece[out..out + length]);
            }
        }
        Ok(())
    }
}

impl Medium for InMemory {
    fn store(&self, bytes: &[u8], at: u64) -> Result<(), std::io::Error> {
        self.0.borrow_mut().push((at, bytes.to_vec()));
        Ok(())
    }

    fn settled(&self) -> Result<(), std::io::Error> {
        Ok(())
    }
}

/// The smallest FAT32 volume atomos's writer makes, holding a version's
/// UKI, its staged copy and another system's loader: what lies where.
fn a_small_esp() -> (u64, Vec<(u64, Vec<u8>)>) {
    let uki = vec![0xA5; 9_000];
    let volume = fat::write(
        &[
            fat::File {
                path: "EFI/Linux/atomos_20261213t1200z+3-0.efi",
                contents: &uki,
            },
            fat::File {
                path: "EFI/Linux/20261213t1200z.new",
                contents: &uki,
            },
            fat::File {
                path: "EFI/BOOT/BOOTX64.EFI",
                contents: b"another system's",
            },
        ],
        Layout {
            hidden: 0,
            sectors: 600_000,
            sector: Sector::Bytes512,
        },
        &Format::ESP,
    )
    .expect("a volume");
    let pieces = volume
        .pieces
        .iter()
        .map(|piece| (piece.at, piece.bytes.to_vec()))
        .collect();
    (volume.bytes, pieces)
}

proptest::proptest! {
    // Fewer than the tier's count: each case writes a volume of its own, and
    // the fuzz target repair_esp runs the long search.
    #![proptest_config(atomos_testkit::properties::with_cases(64))]

    /// Verifies: REQ-BOOT-86. Technique: property, fault-injection. Oracle: invariant.
    #[test]
    fn a_damaged_volume_is_read_and_written_without_a_panic(
        flips in proptest::collection::vec(
            (
                proptest::sample::select(&[0usize, 1, 2, 3][..]),
                0usize..4096,
                proptest::num::u8::ANY,
            ),
            1..48,
        ),
    ) {
        // Bytes of the boot sector, the tables and the directories changed
        // as a failing disk or another tool may leave them: each reading
        // and each write ends in an answer or an error.
        let (bytes, mut pieces) = a_small_esp();
        let metadata = pieces.len().min(4);
        for (piece, at, value) in flips {
            let piece = &mut pieces[piece % metadata].1;
            let at = at % piece.len();
            piece[at] = value;
        }
        let disk = InMemory(std::cell::RefCell::new(pieces));
        let Ok(mut volume) = Shared::open(&disk, 0, bytes) else {
            return Ok(());
        };
        let _ = volume.file("EFI/Linux/atomos_20261213t1200z+3-0.efi", WHOLE);
        if let Ok(sharing) = volume.sharing("EFI/Linux") {
            for set in &sharing {
                for name in set.iter().skip(1) {
                    let _ = volume.forgotten(&format!("EFI/Linux/{name}"));
                }
            }
        }
        let _ = volume.put("EFI/Linux/STAGED.NEW", b"a staged UKI");
    }
}

/// A trial of a disk: its writes kept in memory over what `under` holds,
/// noughts past its end, so that nothing reaches it.
struct Overlay<'f> {
    under: &'f File,
    written: InMemory,
}

impl<'f> Overlay<'f> {
    fn over(under: &'f File) -> Self {
        Self {
            under,
            written: InMemory(std::cell::RefCell::new(Vec::new())),
        }
    }
}

impl Source for Overlay<'_> {
    fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error> {
        let length = self.under.metadata()?.len();
        let held =
            usize::try_from(length.saturating_sub(at).min(bytes.len() as u64)).expect("in memory");
        self.under.load(&mut bytes[..held], at)?;
        bytes[held..].fill(0);
        let end = at + bytes.len() as u64;
        for (from, piece) in self.written.0.borrow().iter() {
            let (start, stop) = (at.max(*from), end.min(from + piece.len() as u64));
            if start < stop {
                let into = usize::try_from(start - at).expect("in range");
                let out = usize::try_from(start - from).expect("in range");
                let count = usize::try_from(stop - start).expect("in range");
                bytes[into..into + count].copy_from_slice(&piece[out..out + count]);
            }
        }
        Ok(())
    }
}

impl Medium for Overlay<'_> {
    fn store(&self, bytes: &[u8], at: u64) -> Result<(), std::io::Error> {
        self.written.store(bytes, at)
    }

    fn settled(&self) -> Result<(), std::io::Error> {
        Ok(())
    }
}

/// Verifies: REQ-BOOT-87, REQ-BOOT-88. Technique: boundary. Oracle: specification.
#[test]
fn a_full_directory_grows_by_as_many_clusters_as_a_longest_name_takes() {
    // FAT32 at clusters of 512 bytes, a directory of sixteen entries, its
    // two dots and fourteen names, full: the longest name is twenty pieces
    // and its entry, two clusters' worth.
    let names: Vec<String> = (0..14).map(|number| format!("D/F{number:02}")).collect();
    let files: Vec<fat::File<'_>> = names
        .iter()
        .map(|path| fat::File {
            path,
            contents: b"1",
        })
        .collect();
    let laid = fat::write(
        &files,
        Layout {
            hidden: 0,
            sectors: 70_000,
            sector: Sector::Bytes512,
        },
        &Format {
            kind: Some(atomos_fat::boot::Kind::Fat32),
            cluster: Some(512),
            label: *b"NO NAME    ",
            serial: 1,
            room: Room::Whole,
        },
    )
    .expect("a volume")
    .laid()
    .expect("in memory");
    let directory = tempfile::tempdir().expect("a directory");
    let path = directory.path().join("volume");
    std::fs::write(&path, &laid).expect("written");
    let file = File::options()
        .read(true)
        .write(true)
        .open(&path)
        .expect("the volume");
    let bytes = laid.len() as u64;
    let longest = format!("{}.efi", "a".repeat(251));
    let mut volume = Shared::open(&file, 0, bytes).expect("FAT32");
    volume
        .put(&format!("D/{longest}"), b"the longest")
        .expect("put");
    let again = Shared::open(&file, 0, bytes).expect("FAT32");
    assert_eq!(
        again.file(&format!("D/{longest}"), WHOLE).expect("read"),
        Some(b"the longest".to_vec())
    );
    assert_eq!(
        again.file("D/F13", WHOLE).expect("read"),
        Some(b"1".to_vec())
    );
    let report = atomos_fat::check::check(
        &file,
        atomos_fat::check::Volume {
            at: 0,
            bytes,
            first: Some(0),
        },
    )
    .expect("read");
    assert!(report.clean(), "{report:#?}");
}
