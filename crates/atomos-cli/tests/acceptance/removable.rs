// SPDX-License-Identifier: Apache-2.0

//! A folder a person copies, moves or renames on a FAT stick with Files,
//! and the stick pulled out the moment Files says it is done, before any
//! eject (assurance-r14's finding 5; REQ-FILE-10): on a desktop with ada
//! logged in and a USB controller (`hosted_sound`'s machine), each draw's
//! stick -- a raw image written here by atomos's own FAT writer, FAT32 as
//! sticks are sold -- is plugged in over QMP and mounted as root mounts a
//! stick for ada (no mounter of atomos's is on the image yet: the options
//! 01-mediamounts plans, ada given its files); a folder made in ada's home
//! is copied, or moved, onto it by Files' own operations, or, copied there
//! first and the stick synced, renamed on it or moved by a rename into
//! another of its folders -- the model's `copy`, `move_to` and `rename`,
//! which Files' window calls, run by ada through the model's test program
//! `removable` -- and the stick pulled out the moment the program says the
//! operation is done. The kernel's own write-back is held off while the
//! draws run, so that what is on a stick at its pull is what Files' syncs
//! put there, however long the pull takes after the word: the claim waits
//! on no clock, and the time from the word to the pull is said. The stick is plugged in again and mounted: every
//! file of the folder is at its new place, whole by its sha256, none at
//! its old place on the stick, and a moved folder's source is gone from
//! ada's home only where its copy on the stick is whole. The stick's
//! image, as the pull left it and once it is unmounted at the end, is
//! checked by atomos's own FAT check: nothing wrong but the mark of a
//! volume not let go, which every pull leaves and Linux's FAT keeps through
//! the mount after it, and what only hints. Every finding is a line that
//! starts with [`MEASURED`].

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::collections::BTreeMap;
use std::io::{BufRead as _, BufReader};
use std::os::unix::fs::FileExt as _;
use std::path::Path;
use std::sync::mpsc;
use std::time::Instant;

use atomos_fat::boot::{Kind, Sector};
use atomos_fat::check::{self, Damage, Volume};
use atomos_fat::write::{self, Format, Layout};
use atomos_qemu::monitor::Qmp;
use atomos_testkit::timeout::Timeout;

use super::alarms::Desktop;
use super::pooled::a_crate_s_tests;

/// What every finding's line starts with.
const MEASURED: &str = "MEASURED removable";

/// The model's test program in ada's home.
const PROGRAM: &str = "atomos-files-removable";

/// Its one test.
const THE_TEST: &str =
    "a_folder_copied_moved_or_renamed_is_whole_at_its_new_place_once_the_operation_is_done";

/// The kernel's knob of its periodic write-back, in hundredths of a
/// second: none at all while it is 0.
const WRITE_BACK: &str = "/proc/sys/vm/dirty_writeback_centisecs";

/// The kernel's knob of the age, in hundredths of a second, past which its
/// write-back writes what changed.
const EXPIRE: &str = "/proc/sys/vm/dirty_expire_centisecs";

/// That age while the draws run: a day, which no draw comes near.
const HELD_EXPIRE: u32 = 8_640_000;

/// A stick's sectors of 512 bytes: half a gibibyte, which FAT32 holds at
/// clusters of four kibibytes, as a stick is sold formatted.
const STICK_SECTORS: u32 = 1 << 20;

/// The files of the folder each draw copies or moves, below the folder,
/// and their sizes: pictures of a few megabytes and small ones, and a
/// folder of them within.
const FILES: [(&str, u64); 12] = [
    ("IMG_0001.jpg", 4_718_592),
    ("IMG_0002.jpg", 3_145_728),
    ("IMG_0003.jpg", 6_291_456),
    ("IMG_0004.jpg", 1_048_577),
    ("notes.txt", 1_234),
    ("Long name of a picture taken in the garden.jpg", 2_097_151),
    ("Album/IMG_0101.jpg", 5_242_880),
    ("Album/IMG_0102.jpg", 4_096),
    ("Album/IMG_0103.jpg", 7_340_032),
    ("Album/IMG_0104.jpg", 512),
    ("Album/cover.png", 65_536),
    ("Album/empty.txt", 0),
];

/// What each draw does, and the stick it does it on.
#[derive(Debug, Clone, Copy)]
struct Draw {
    /// `copy`, `move` or `rename`, as the program takes it.
    operation: &'static str,
    /// The stick: its node, device and serial number on the machine, and
    /// its mount's name.
    stick: &'static str,
    /// The folder made in ada's home.
    folder: &'static str,
    /// Where the operation takes the folder on the stick, where it starts
    /// there -- the folder copied onto the stick first and the stick
    /// synced --: the folder of the stick it is moved into, made beside
    /// it, or its new name; none where it starts in ada's home.
    on_the_stick: Option<&'static str>,
}

impl Draw {
    /// Where its stick is mounted.
    fn point(self) -> String {
        format!("/run/media/ada/{}", self.stick)
    }

    /// The folder the operation takes, as ada's shell reads it.
    fn from(self) -> String {
        match self.on_the_stick {
            None => format!("$HOME/fatmoved/{}", self.folder),
            Some(_) => format!("{}/{}", self.point(), self.folder),
        }
    }

    /// Where the operation puts it: a folder, or a rename's new name.
    fn into(self) -> String {
        match (self.operation, self.on_the_stick) {
            (_, None) => self.point(),
            ("rename", Some(name)) => name.to_owned(),
            (_, Some(folder)) => format!("{}/{folder}", self.point()),
        }
    }

    /// Where the folder is to be on the stick once the operation is done.
    fn placed(self) -> String {
        match (self.operation, self.on_the_stick) {
            (_, None) => format!("{}/{}", self.point(), self.folder),
            ("rename", Some(name)) => format!("{}/{name}", self.point()),
            (_, Some(folder)) => format!("{}/{folder}/{}", self.point(), self.folder),
        }
    }

    /// Whether ada's home keeps the folder: all but a move from it.
    fn keeps_home(self) -> bool {
        self.operation != "move" || self.on_the_stick.is_some()
    }
}

/// A copy and a move from ada's home onto the stick, a rename on the stick
/// and a move by rename into another folder of the stick, each on a stick
/// of its own.
const DRAWS: [Draw; 4] = [
    Draw {
        operation: "copy",
        stick: "fatcopy",
        folder: "Photos copied",
        on_the_stick: None,
    },
    Draw {
        operation: "move",
        stick: "fatmove",
        folder: "Photos moved",
        on_the_stick: None,
    },
    Draw {
        operation: "rename",
        stick: "fatrename",
        folder: "Photos renamed",
        on_the_stick: Some("Pictures renamed"),
    },
    Draw {
        operation: "move",
        stick: "fatwithin",
        folder: "Photos within",
        on_the_stick: Some("Archive"),
    },
];

/// Each file's sha256 by its path below a folder.
type Sums = BTreeMap<String, String>;

/// What a draw found once the stick was plugged in again.
#[derive(Debug)]
struct Replugged {
    /// The draw.
    draw: Draw,
    /// The folder's files before the operation.
    source: Sums,
    /// The folder's files on the stick, as it was plugged in again.
    on_the_stick: Sums,
    /// What is left of the folder in ada's home after the operation.
    left_home: Sums,
    /// Whether the folder's place on the stick before the operation still
    /// holds it, where it started there.
    left_behind: bool,
}

/// The claim (the module's words), on a desktop with a USB port made
/// beneath `at`.
pub(crate) fn a_folder_on_a_fat_stick_is_whole_once_the_stick_is_pulled_after_done(
    desktop: &Desktop,
    at: &Path,
) {
    let mut qmp = desktop.machine.monitor().expect("QMP");
    desktop.write_as_ada(
        PROGRAM,
        &a_crate_s_tests(at, "atomos-files-model", "removable"),
    );
    desktop.as_ada(&format!("chmod 0700 {PROGRAM}"));
    // The kernel's own write-back held off while the draws run (the
    // module's words), and given back as it was after them.
    let before = desktop.as_root(&format!("cat {WRITE_BACK} {EXPIRE}"));
    let before: Vec<&str> = before.split_whitespace().collect();
    assert_eq!(before.len(), 2, "the write-back as it was: {before:?}");
    let held = desktop.as_root(&format!(
        "echo 0 > {WRITE_BACK} && echo {HELD_EXPIRE} > {EXPIRE}; echo \"held $?\""
    ));
    say("write-back", &held);
    assert!(held.contains("held 0"), "the write-back not held off");
    let mut found = Vec::new();
    for draw in DRAWS {
        found.push(stick_drawn(desktop, &mut qmp, at, draw));
    }
    let given = desktop.as_root(&format!(
        "echo {} > {WRITE_BACK} && echo {} > {EXPIRE}; echo \"given back $?\"",
        before[0], before[1]
    ));
    say("write-back", &given);
    // Every draw's evidence first, every fault of them said together.
    let mut wrong = Vec::new();
    for draw in DRAWS {
        for when in ["at the pull", "at the end"] {
            wrong.extend(volume_findings(&stick_image(at, draw, when), draw, when));
        }
    }
    for Replugged {
        draw,
        source,
        on_the_stick,
        left_home,
        left_behind,
    } in found
    {
        assert_eq!(source.len(), FILES.len(), "{draw:?}: the source as made");
        if on_the_stick != source {
            wrong.push(format!(
                "{draw:?}: on the stick {on_the_stick:?}, not the folder {source:?}"
            ));
        }
        let kept = if draw.keeps_home() {
            source.clone()
        } else {
            Sums::new()
        };
        if left_home != kept {
            wrong.push(format!("{draw:?}: left in ada's home {left_home:?}"));
        }
        if left_behind {
            wrong.push(format!("{draw:?}: still at its old place on the stick"));
        }
        // Whatever the operation: each file whole in one place at least.
        for (path, sum) in &source {
            if on_the_stick.get(path) != Some(sum) && left_home.get(path) != Some(sum) {
                wrong.push(format!("{draw:?}: {path} is whole nowhere"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// `draw` on its own stick: the folder made, the stick plugged in and
/// mounted, where the draw starts on the stick the folder copied there and
/// the stick synced, the operation run and the stick pulled out the moment
/// it says done; the stick plugged in again and read, then unmounted and
/// pulled out.
fn stick_drawn(desktop: &Desktop, qmp: &mut Qmp, at: &Path, draw: Draw) -> Replugged {
    let stick = stick_image(at, draw, "");
    made(&stick);
    let source = source_made(desktop, draw);
    plugged_and_mounted(desktop, qmp, draw, &stick);
    let point = draw.point();
    if let Some(on_the_stick) = draw.on_the_stick {
        let laid = desktop.as_ada(&format!(
            "{} && {} sync -f {point}; echo \"laid $?\"",
            operation_script("copy", &format!("$HOME/fatmoved/{}", draw.folder), &point),
            if draw.operation == "move" {
                format!("mkdir '{point}/{on_the_stick}' &&")
            } else {
                String::new()
            },
        ));
        say(&format!("{} laid", draw.stick), &laid);
        // The copy's own word, which the script's `&&` after it does not
        // read -- its last command an `echo` --, and the rest's.
        assert!(
            laid.lines().any(|line| line == "exited 0") && laid.contains("laid 0"),
            "{draw:?}: not laid on the stick"
        );
    }

    operated_and_pulled(desktop, qmp, at, draw);
    say(
        &format!("{} gone", draw.stick),
        &desktop.as_root(&format!(
            "udevadm wait --removed --timeout={} {}; umount -l {point}; echo \"umount rc=$?\"; \
             journalctl -b -k -q --no-pager -n 30",
            Timeout::Answer.duration().as_secs(),
            by_id(draw)
        )),
    );

    plugged_and_mounted(desktop, qmp, draw, &stick);
    let on_the_stick = sums_of(
        desktop,
        &format!(
            "cd '{}' && find . -type f -print0 | sort -z | xargs -0 -r sha256sum; \
             echo \"listed $?\"",
            draw.placed()
        ),
    );
    let left_home = sums_of(desktop, &source_list(draw));
    let left_behind = draw.on_the_stick.is_some()
        && desktop
            .as_ada(&format!(
                "test -e '{point}/{}' && echo there || echo gone",
                draw.folder
            ))
            .contains("there");
    say(
        &format!("{} plugged in again", draw.stick),
        &desktop.as_root(&format!(
            "ls -laR {point} 2>&1 | head -60; df -B1 {point}; journalctl -b -k -q --no-pager -n 20"
        )),
    );
    say(
        &format!("{} unmounted", draw.stick),
        &desktop.as_root(&format!("umount {point} 2>&1; echo \"umount rc=$?\"")),
    );
    qmp.stick_pulled(draw.stick, Timeout::Answer.duration())
        .unwrap_or_else(|why| panic!("{draw:?}: not pulled: {}", atomos_error::said(&why)));
    std::fs::copy(&stick, stick_image(at, draw, "at the end")).expect("the image kept");
    desktop.as_root(&format!(
        "udevadm wait --removed --timeout={} {}",
        Timeout::Answer.duration().as_secs(),
        by_id(draw)
    ));
    Replugged {
        draw,
        source,
        on_the_stick,
        left_home,
        left_behind,
    }
}

/// The script that runs the model's program in ada's home for `operation`
/// of `from` into `into`, each as ada's shell reads it, and says how it
/// exited.
fn operation_script(operation: &str, from: &str, into: &str) -> String {
    format!(
        "cd ~ && ATOMOS_FILES_OPERATION={operation} ATOMOS_FILES_FROM=\"{from}\" \
         ATOMOS_FILES_INTO=\"{into}\" ./{PROGRAM} --exact {THE_TEST} --nocapture \
         --test-threads=1 2>&1; echo \"exited $?\""
    )
}

/// The operation of `draw` run by ada through the model's program, and
/// its stick pulled out the moment the program says done, the image kept
/// as the pull left it, and how long after the program's word the stick
/// was gone from the machine said.
fn operated_and_pulled(desktop: &Desktop, qmp: &mut Qmp, at: &Path, draw: Draw) {
    let mut child = desktop.started(
        "ada",
        &operation_script(draw.operation, &draw.from(), &draw.into()),
    );
    let out = child.stdout.take().expect("its output");
    let (lines, said) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(out).lines() {
            let Ok(line) = line else { break };
            if lines.send((Instant::now(), line)).is_err() {
                break;
            }
        }
    });
    let done = loop {
        let (when, line) = said
            .recv_timeout(Timeout::Scenario.duration())
            .unwrap_or_else(|why| panic!("{draw:?}: the program said no DONE: {why}"));
        println!("{MEASURED} {} the program: {line}", draw.stick);
        assert!(!line.starts_with("exited"), "{draw:?}: ended before DONE");
        if line.contains("DONE ") {
            break when;
        }
    };
    let deleted = qmp
        .stick_pulled(draw.stick, Timeout::Answer.duration())
        .unwrap_or_else(|why| panic!("{draw:?}: not pulled: {}", atomos_error::said(&why)));
    let pulled_after = done.elapsed();
    println!(
        "{MEASURED} {} gone {pulled_after:?} after done: {deleted}",
        draw.stick
    );
    std::fs::copy(
        stick_image(at, draw, ""),
        stick_image(at, draw, "at the pull"),
    )
    .expect("the image kept");
    let ended = loop {
        let (_, line) = said
            .recv_timeout(Timeout::Answer.duration())
            .unwrap_or_else(|why| panic!("{draw:?}: the program did not end: {why}"));
        println!("{MEASURED} {} the program: {line}", draw.stick);
        if let Some(code) = line.strip_prefix("exited ") {
            break code.to_owned();
        }
    };
    let _ = child.wait();
    assert_eq!(ended, "0", "{draw:?}: the program failed");
}

/// The folder of `draw` made in ada's home, its files of [`FILES`]'s sizes
/// filled from the kernel's randomness: each file's sha256.
fn source_made(desktop: &Desktop, draw: Draw) -> Sums {
    let made = FILES
        .iter()
        .map(|(path, bytes)| format!("head -c {bytes} /dev/urandom > '{path}'"))
        .collect::<Vec<_>>()
        .join(" && ");
    desktop.as_ada(&format!(
        "rm -rf ~/fatmoved/'{0}' && mkdir -p ~/fatmoved/'{0}'/Album && cd ~/fatmoved/'{0}' && {made}",
        draw.folder
    ));
    sums_of(desktop, &source_list(draw))
}

/// The script that lists the files of `draw`'s folder in ada's home, each
/// with its sha256, and says it listed.
fn source_list(draw: Draw) -> String {
    format!(
        "cd ~/fatmoved/'{}' 2>/dev/null && find . -type f -print0 | sort -z | xargs -0 -r \
         sha256sum; echo \"listed $?\"",
        draw.folder
    )
}

/// Each file's sha256 by its path, as `script`, run by ada, lists them:
/// each line `sha256sum` says, every line said.
fn sums_of(desktop: &Desktop, script: &str) -> Sums {
    let said = desktop.as_ada(script);
    say("listed", &said);
    said.lines()
        .filter_map(|line| line.split_once("  "))
        .filter(|(sum, _)| sum.len() == 64 && sum.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .map(|(sum, path)| (path.to_owned(), sum.to_owned()))
        .collect()
}

/// The stick of `draw` plugged in, its disk waited for by its serial
/// number, and mounted for ada.
fn plugged_and_mounted(desktop: &Desktop, qmp: &mut Qmp, draw: Draw, stick: &Path) {
    qmp.stick_plugged(draw.stick, stick)
        .unwrap_or_else(|why| panic!("{draw:?}: not plugged: {}", atomos_error::said(&why)));
    let point = draw.point();
    say(
        &format!("{} plugged in", draw.stick),
        &desktop.as_root(&format!(
            "udevadm wait --settle --timeout={} {disk} && mkdir -p {point} && \
             mount -t vfat -o nosuid,nodev,noexec,nosymfollow,uid=$(id -u ada),gid=$(id -g ada) \
             {disk} {point} && findmnt -rno SOURCE,FSTYPE,OPTIONS {point}",
            Timeout::Answer.duration().as_secs(),
            disk = by_id(draw),
        )),
    );
}

/// Where udev names the disk of `draw`'s stick: by its serial number.
fn by_id(draw: Draw) -> String {
    format!("/dev/disk/by-id/usb-QEMU_QEMU_HARDDISK_{}-0:0", draw.stick)
}

/// The image of `draw`'s stick beneath `at`, or a copy of it `when`.
fn stick_image(at: &Path, draw: Draw, when: &str) -> std::path::PathBuf {
    if when.is_empty() {
        at.join(format!("{}.raw", draw.stick))
    } else {
        at.join(format!("{} {when}.raw", draw.stick))
    }
}

/// An empty FAT32 volume written whole to `stick` by atomos's own writer:
/// a stick as it is sold, holes where it holds nothing.
fn made(stick: &Path) {
    let layout = Layout {
        hidden: 0,
        sectors: STICK_SECTORS,
        sector: Sector::Bytes512,
    };
    let format = Format {
        kind: Some(Kind::Fat32),
        cluster: Some(4_096),
        label: *b"FATMOVED   ",
        serial: 0x4641_544d,
        room: write::Room::Whole,
    };
    let volume = write::write(&[], layout, &format)
        .unwrap_or_else(|why| panic!("no volume: {}", atomos_error::said(&why)));
    let file = std::fs::File::create(stick).expect("the stick's image");
    file.set_len(volume.bytes).expect("its size");
    for piece in &volume.pieces {
        file.write_all_at(&piece.bytes, piece.at).expect("written");
    }
}

/// The image `image` of `draw`'s stick checked by atomos's own FAT check
/// `when`: what is wrong with it, every finding said. Nothing may be but
/// the mark of a volume not let go -- which every pull of a mounted stick
/// leaves, and which Linux's FAT keeps where it found it at the mount
/// (`fat_set_state`), so at the end too -- and what only hints, as the
/// boot sector's copy differing from it in that mark.
fn volume_findings(image: &Path, draw: Draw, when: &str) -> Vec<String> {
    let file = std::fs::File::open(image).expect("the image");
    let bytes = file.metadata().expect("its size").len();
    let report = check::check(
        &file,
        Volume {
            at: 0,
            bytes,
            first: Some(0),
        },
    )
    .expect("read");
    for finding in &report.findings {
        println!(
            "{MEASURED} {} {when}: {:?} ({})",
            draw.stick,
            finding,
            finding.damage().word()
        );
    }
    report
        .findings
        .iter()
        .filter(|finding| !matches!(finding.damage(), Damage::Unclean | Damage::Hint))
        .map(|finding| format!("{draw:?} {when}: the stick's volume: {finding:?}"))
        .collect()
}

/// Each line of `text` said under `what`.
fn say(what: &str, text: &str) {
    for line in text.lines() {
        println!("{MEASURED} {what}: {line}");
    }
}
