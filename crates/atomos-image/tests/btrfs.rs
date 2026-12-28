// SPDX-License-Identifier: Apache-2.0

//! The btrfs writer against `mkfs.btrfs` itself (Q-118).
//!
//! The writer is held to be the filesystem `mkfs.btrfs --rootdir` makes, but
//! for what the configuration decides. So each case here makes one with the
//! real tool -- btrfs-progs, Debian's, pinned (decision 0077), as root in a
//! user and mount namespace of its own, so that the directories it copies
//! are root's, as a build's are -- reads the UUIDs it drew, has the writer
//! make one with those UUIDs, and requires three things:
//!
//! - `btrfs check` finds nothing wrong with the writer's;
//! - `btrfs inspect-internal dump-tree` and `dump-super` print the same for
//!   both, line for line, but for the times, which the writer takes from the
//!   configuration and `mkfs.btrfs` from the clock;
//! - every byte of a tree block and a superblock copy that btrfs reads is the
//!   same in both, at both copies a block has -- but for the checksum, which
//!   covers the times, and the times themselves, each of which has to be the
//!   writer's time where `mkfs.btrfs` wrote one and nought where it wrote
//!   nought. What btrfs never reads -- a leaf's free space between its item
//!   headers and its items, the superblock past its system chunk array --
//!   holds what `mkfs.btrfs`'s deleted items left, and zeroes in the writer's.
//!
//! Over sizes either side of where the metadata chunk's rule turns, over
//! no subvolumes to sixteen with names one to sixty-four characters long,
//! and over a subvolume and a top level closed, `0700`, as a person's home
//! is made.

use std::path::{Path, PathBuf};

use atomos_image::btrfs::{self, Filesystem, Owner, Subvolume};
use atomos_testkit::run::Command;
use atomos_testkit::timeout::Timeout;

/// The time the writer stamps, which no clock will say.
const TIME: u64 = 1_600_000_000;

const NODE: usize = 16_384;

struct Case {
    bytes: u64,
    label: &'static str,
    names: Vec<String>,
    /// The directories made closed, `0700`, as a person's home is made
    /// (D-20261226-1659): subvolumes by their names, and the top level as
    /// `.`. Every other one is `0755`.
    closed: &'static [&'static str],
}

fn cases() -> Vec<Case> {
    let long = |i: usize| format!("{}{i:02}", "s".repeat(62));
    vec![
        Case {
            bytes: 128 << 20,
            label: "data",
            names: Vec::new(),
            closed: &[],
        },
        Case {
            bytes: 256 << 20,
            label: "data",
            names: vec!["srv".to_owned(), "builds".to_owned()],
            closed: &[],
        },
        Case {
            bytes: 700 << 20,
            label: "a_pool_with_a_longer_name_here",
            names: (0..8).map(|i| format!("v{i}")).collect(),
            closed: &[],
        },
        Case {
            bytes: 1 << 30,
            label: "data",
            names: vec!["one".to_owned()],
            closed: &[],
        },
        Case {
            bytes: 2 << 30,
            label: "cache",
            names: vec!["x".to_owned(), "builds".to_owned(), "srv".to_owned()],
            closed: &[],
        },
        Case {
            bytes: 2560 << 20,
            label: "data",
            names: vec![long(1)],
            closed: &[],
        },
        Case {
            bytes: 51 << 30,
            label: "big",
            names: (0..16).map(long).collect(),
            closed: &[],
        },
        Case {
            bytes: 300 << 30,
            label: "huge",
            names: vec!["srv".to_owned()],
            closed: &[],
        },
        // A person's home: a subvolume closed, and a top level closed, as
        // its maker makes them.
        Case {
            bytes: 256 << 20,
            label: "home",
            names: vec!["home-ada".to_owned(), "srv".to_owned()],
            closed: &["home-ada"],
        },
        Case {
            bytes: 128 << 20,
            label: "home",
            names: Vec::new(),
            closed: &["."],
        },
        // Two names of one hash, which btrfs keeps as one directory item.
        Case {
            bytes: 512 << 20,
            label: "collide",
            names: vec!["jofsdkozio".to_owned(), "yipaolackd".to_owned()],
            closed: &[],
        },
    ]
}

fn scratch(name: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(&format!("atomos-btrfs-{name}-"))
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own")
}

/// What `command` wrote to its standard output, run with `args`; the test
/// fails, saying what it said, where it refused. The machine's program
/// (`atomos_testkit::run::command`) or the pinned one
/// (`atomos_testkit::run::pinned`), as the caller asks.
fn run(mut command: Command, args: &[&str]) -> String {
    let out = command
        .args(args)
        .timeout(Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{command:?}: {}", atomos_error::said(&error)));
    assert!(
        out.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("text")
}

/// A UUID as `btrfs inspect-internal` prints it, as bytes.
fn uuid(text: &str) -> [u8; 16] {
    let hex: String = text.chars().filter(|c| *c != '-').collect();
    let mut out = [0u8; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex");
    }
    out
}

/// The value after `label` on the first line that has it.
fn after<'a>(text: &'a str, label: &str) -> &'a str {
    text.lines()
        .find_map(|line| line.trim_start().strip_prefix(label))
        .unwrap_or_else(|| panic!("no {label:?} in the dump"))
        .split_whitespace()
        .next()
        .expect("a value")
}

/// The UUID of the root item of `tree`, as the dump prints it.
fn root_uuid(dump: &str, tree: &str) -> [u8; 16] {
    let head = format!("key ({tree} ROOT_ITEM 0)");
    let at = dump.find(&head).unwrap_or_else(|| panic!("no {head}"));
    uuid(after(&dump[at..], "uuid "))
}

/// What is printed, with every time but nought made one and the lines that
/// name the file or say the superblock's checksum left out.
fn comparable(dump: &str) -> Vec<String> {
    dump.lines()
        .filter(|line| !line.starts_with("superblock: bytenr=") && !line.starts_with("csum\t"))
        .map(|line| {
            let mut out = String::new();
            for word in line.split_inclusive(' ') {
                let trimmed = word.trim_end();
                let is_time = trimmed.split_once('.').is_some_and(|(seconds, nanos)| {
                    !seconds.is_empty()
                        && seconds.chars().all(|c| c.is_ascii_digit())
                        && !nanos.is_empty()
                        && nanos.chars().all(|c| c.is_ascii_digit())
                        && seconds != "0"
                });
                if is_time {
                    out.push_str("TIME ");
                } else {
                    out.push_str(word);
                }
            }
            // The date a time is printed as, beside it.
            match out.find("TIME (") {
                Some(at) => format!("{}TIME", &out[..at]),
                None => out,
            }
        })
        .collect()
}

/// The places in an item a time is: the four of an inode, and the two a root
/// item has besides its own inode's.
fn times_in(kind: u8) -> &'static [usize] {
    match kind {
        1 => &[112, 124, 136, 148],
        132 => &[112, 124, 136, 148, 327, 339, 351, 363],
        _ => &[],
    }
}

/// A tree block made comparable: no checksum, and each time slot either
/// nought, as `reference` has it, or a mark -- after checking the writer's has
/// the writer's time exactly where the reference has one.
fn masked(reference: &[u8], ours: &[u8], at: u64) -> (Vec<u8>, Vec<u8>) {
    let (mut theirs, mut mine) = (reference.to_vec(), ours.to_vec());
    let items = u32::from_le_bytes(reference[96..100].try_into().expect("four")) as usize;
    // The free space: from the last item header to the first item's data,
    // which is the last item's, the lowest offset.
    let lowest = (0..items)
        .map(|i| {
            let header = 101 + i * 25;
            u32::from_le_bytes(
                reference[header + 17..header + 21]
                    .try_into()
                    .expect("four"),
            ) as usize
        })
        .min()
        .unwrap_or(NODE - 101);
    for block in [&mut theirs, &mut mine] {
        block[..32].fill(0);
        block[101 + items * 25..101 + lowest].fill(0);
    }
    for i in 0..items {
        let header = 101 + i * 25;
        let kind = reference[header + 8];
        let offset = u32::from_le_bytes(
            reference[header + 17..header + 21]
                .try_into()
                .expect("four"),
        ) as usize;
        for slot in times_in(kind) {
            let field = 101 + offset + slot;
            let theirs_seconds =
                u64::from_le_bytes(reference[field..field + 8].try_into().expect("eight"));
            let mine_seconds =
                u64::from_le_bytes(ours[field..field + 8].try_into().expect("eight"));
            let expected = if theirs_seconds == 0 { 0 } else { TIME };
            assert_eq!(
                mine_seconds, expected,
                "the time at {field} of item {i} (type {kind}) of the block at {at}"
            );
            theirs[field..field + 12].fill(0xAA);
            mine[field..field + 12].fill(0xAA);
        }
    }
    (theirs, mine)
}

/// The first byte two blocks differ at, said so a person can find it.
fn differ(theirs: &[u8], mine: &[u8], what: &str) {
    if let Some(at) = theirs.iter().zip(mine).position(|(a, b)| a != b) {
        let from = at.saturating_sub(8);
        panic!(
            "{what} differs from byte {at}: mkfs {:02x?}, ours {:02x?}",
            &theirs[from..(at + 24).min(theirs.len())],
            &mine[from..(at + 24).min(mine.len())]
        );
    }
}

/// What `mkfs.btrfs` made of a case: the order it read the subvolumes in,
/// its image, and its two dumps.
struct Reference {
    order: Vec<String>,
    image: PathBuf,
    superblock: String,
    trees: String,
}

/// Make the case with the real tool, as root in a namespace of its own whose
/// `/usr` and `/etc` are the pinned environment's laid over the machine's.
fn reference(case: &Case, at: &Path) -> Reference {
    let root = at.join("root");
    std::fs::create_dir_all(&root).expect("made");
    for name in &case.names {
        std::fs::create_dir(root.join(name)).expect("made");
    }
    run(
        atomos_testkit::run::command("chmod"),
        &["-R", "755", root.to_str().expect("text")],
    );
    for closed in case.closed {
        run(
            atomos_testkit::run::command("chmod"),
            &["700", root.join(closed).to_str().expect("text")],
        );
    }
    // The order `mkfs.btrfs` reads the directory in is the order it numbers
    // the subvolumes: the writer is given them the same way.
    let order: Vec<String> = std::fs::read_dir(&root)
        .expect("read")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .into_string()
                .expect("text")
        })
        .collect();
    let image = at.join("mkfs.img");
    std::fs::File::create(&image)
        .and_then(|file| file.set_len(case.bytes))
        .expect("a sparse file");
    let mut args = vec![
        "--map-root-user".to_owned(),
        "--mount".to_owned(),
        "sh".to_owned(),
        "-c".to_owned(),
        format!("{}; exec \"$@\"", atomos_testkit::oracle::laid_over()),
        "sh".to_owned(),
        "/usr/sbin/mkfs.btrfs".to_owned(),
        "-q".to_owned(),
        "-L".to_owned(),
        case.label.to_owned(),
        "--rootdir".to_owned(),
        root.to_str().expect("text").to_owned(),
    ];
    for name in &order {
        args.push("--subvol".to_owned());
        args.push(format!("rw:{name}"));
    }
    args.push(image.to_str().expect("text").to_owned());
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    run(atomos_testkit::run::command("unshare"), &args);
    let text = image.to_str().expect("text");
    Reference {
        order,
        superblock: run(
            atomos_testkit::run::pinned("btrfs"),
            &["inspect-internal", "dump-super", "-f", text],
        ),
        trees: run(
            atomos_testkit::run::pinned("btrfs"),
            &["inspect-internal", "dump-tree", text],
        ),
        image,
    }
}

/// Whose the case's directory `name` is -- `.` the top level's: root's, as
/// `mkfs.btrfs` copies them in a namespace where the test is root, and
/// closed where the case closes it.
fn owner(case: &Case, name: &str) -> Owner {
    Owner {
        mode: if case.closed.contains(&name) {
            0o700
        } else {
            0o755
        },
        ..Owner::ROOT
    }
}

/// The writer's filesystem for the case, with the UUIDs `mkfs.btrfs` drew,
/// written to a sparse file beside the reference.
fn our_filesystem(case: &Case, reference: &Reference, at: &Path) -> (btrfs::Written, PathBuf) {
    let subvolumes: Vec<Subvolume<'_>> = reference
        .order
        .iter()
        .enumerate()
        .map(|(i, name)| Subvolume {
            name,
            uuid: root_uuid(&reference.trees, &(256 + i).to_string()),
            owner: owner(case, name),
        })
        .collect();
    let filesystem = Filesystem {
        bytes: case.bytes,
        label: case.label,
        fsid: uuid(after(&reference.superblock, "fsid\t")),
        device: uuid(after(&reference.superblock, "dev_item.uuid\t")),
        chunk_tree: uuid(after(&reference.trees, "chunk uuid ")),
        top: root_uuid(&reference.trees, "FS_TREE"),
        owner: owner(case, "."),
        subvolumes,
        time: TIME,
    };
    let written = btrfs::write(&filesystem).expect("written");
    assert_eq!(
        btrfs::write(&filesystem).expect("again"),
        written,
        "the same filesystem twice is the same bytes"
    );
    let path = at.join("ours.img");
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut file = std::fs::File::create(&path).expect("a file");
        file.set_len(case.bytes).expect("sized");
        for (offset, bytes) in &written.pieces {
            file.seek(SeekFrom::Start(*offset)).expect("seek");
            file.write_all(bytes).expect("written");
        }
    }
    (written, path)
}

/// Every piece the writer wrote is the reference's bytes there -- read piece
/// by piece: the image is as large as the case, and mostly a hole.
fn the_same_bytes(reference: &Reference, written: &btrfs::Written) {
    use std::io::{Read, Seek, SeekFrom};
    let mut image = std::fs::File::open(&reference.image).expect("open");
    for (offset, bytes) in &written.pieces {
        let mut theirs = vec![0u8; bytes.len()];
        image.seek(SeekFrom::Start(*offset)).expect("seek");
        image.read_exact(&mut theirs).expect("read");
        if bytes.len() == NODE {
            let (theirs, mine) = masked(&theirs, bytes, *offset);
            differ(&theirs, &mine, &format!("the block at {offset}"));
        } else {
            // Up to the end of the system chunk array's entries.
            let array = u32::from_le_bytes(bytes[160..164].try_into().expect("four")) as usize;
            let read = 811 + array;
            differ(
                &theirs[32..read],
                &bytes[32..read],
                &format!("the superblock at {offset}"),
            );
            differ(
                &theirs[2859..],
                &bytes[2859..],
                &format!("the superblock's backup roots at {offset}"),
            );
        }
    }
}

fn compare(case: &Case, at: &Path) {
    let reference = reference(case, at);
    let (written, path) = our_filesystem(case, &reference, at);
    let ours_text = path.to_str().expect("text");
    let checked = atomos_testkit::run::pinned("btrfs")
        .args(["check", "--readonly", ours_text])
        .output()
        .expect("unshare runs");
    assert!(
        checked.status.success(),
        "btrfs check: {}{}",
        String::from_utf8_lossy(&checked.stdout),
        String::from_utf8_lossy(&checked.stderr)
    );
    for (theirs, mine, what) in [
        (
            &reference.superblock,
            run(
                atomos_testkit::run::pinned("btrfs"),
                &["inspect-internal", "dump-super", "-f", ours_text],
            ),
            "dump-super",
        ),
        (
            &reference.trees,
            run(
                atomos_testkit::run::pinned("btrfs"),
                &["inspect-internal", "dump-tree", ours_text],
            ),
            "dump-tree",
        ),
    ] {
        let (theirs, mine) = (comparable(theirs), comparable(&mine));
        for (line, (a, b)) in theirs.iter().zip(&mine).enumerate() {
            assert_eq!(a, b, "{what}, line {}", line + 1);
        }
        assert_eq!(theirs.len(), mine.len(), "{what}: lines");
    }
    the_same_bytes(&reference, &written);
}

/// Verifies: REQ-PERM-277. Technique: differential. Oracle: reference.
#[test]
#[ignore = "an oracle: needs the pinned mkfs.btrfs and btrfs, and unshare, and the mechanism stage runs it"]
fn mkfs_btrfs_makes_the_filesystem_the_writer_makes() {
    for (n, case) in cases().iter().enumerate() {
        let temporary = scratch(&n.to_string());
        let at = temporary.path();
        compare(case, at);
    }
}
