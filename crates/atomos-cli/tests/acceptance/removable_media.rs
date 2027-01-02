// SPDX-License-Identifier: Apache-2.0

//! Removable media on a desktop session (roadmap M22.755; the
//! household's first day: a stick attached to a running desktop session
//! is mounted below `/run/media/<person>/`, listed by Files, readable).
//!
//! The machine starts with two USB sticks in, each QEMU's `usb-storage`
//! with `removable=on` as most sticks say they are: one that holds a JFS
//! superblock alone, and one of FAT. While `ada` is logged in on the
//! seat, a third, of FAT and labelled `FOTOS`, is plugged in over QMP --
//! QEMU's `usb-storage` with `removable=on`, on the xHCI controller the
//! sticks at the start gave the machine. What each step proves is read
//! back from the machine: the kernel's mount table, as root reads it and
//! as Files' own process sees it; the media service's answers on the
//! system bus, asked by `ada` as Files asks; the kernel's refusals; and
//! the service's journal.
//!
//! - **The stick plugged in while she is present** is mounted for her
//!   below `/run/media/ada/`, by its label, with `nosuid`, `nodev`,
//!   `noexec` and `nosymfollow`, owned by her; she reads its file, and
//!   Files' process sees the mount (which `atomos-files-model`'s drives
//!   list for her, as their unit tests hold). Its device is not opened
//!   for writing while it is mounted, root's write refused by the kernel
//!   (`bdev_allow_write_mounted=0`; `block/bdev.c`, `bdev_permission`:
//!   `EBUSY`).
//! - **The sticks in at the start** are not mounted by themselves
//!   (attack-r13, item 2): the FAT one is listed `unmounted`, and mounted
//!   when she asks; ejected at her word, its disk goes. The JFS one is
//!   listed `not-mounted`, its type named, and the journal names it;
//!   mounting it is refused.
//! - **Nobody but the person present** is granted a request: root's
//!   `Mount` is refused.
//! - **A port a stick came to while her seat was locked** holds what comes
//!   there next (attack-r27-1): a stick plugged into the controller's
//!   fourth port while her session's lock is shown is listed and not
//!   mounted once it is unlocked; the stick pulled out and another, of
//!   another serial, put into the same port is listed and not mounted;
//!   and so is the medium changed in it (`blockdev-change-medium`).
//! - **Her logout** unmounts what was mounted in her session.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::Child;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use atomos_config::schema::Target;
use atomos_qemu::machine;
use atomos_qemu::monitor::Qmp;
use atomos_testkit::qemu::beside;
use atomos_testkit::timeout::Timeout;

use super::alarms::{Desktop, a_desktop_with};
use super::desktop::its_hardware;

/// What starts every line the test reads off the machine.
const READ: &str = "READ media";

/// How the media service is asked on the system bus: its name, object
/// and interface (`atomos_media_interface::NAME` and `PATH`).
const CALL: &str = "busctl call de.ts13.atomos.Media /de/ts13/atomos/Media de.ts13.atomos.Media";

/// The media service's unit, whose journal is read.
const UNIT: &str = atomos_config::expectations::MEDIA_UNIT;

/// Where the person's media are mounted.
const MEDIA: &str = "/run/media/ada";

/// The label of the stick plugged in while the machine runs, which names
/// its directory.
const LABEL: &str = "FOTOS";

/// The file on each FAT stick, and what it says.
const NOTE: (&str, &[u8]) = ("NOTE.TXT", b"from the household's camera\n");

/// The id QEMU knows the stick plugged in by, its device's and its
/// drive's.
const PLUGGED: &str = "fotos";

/// The port of the controller the sticks of attack-r27-1 are plugged into,
/// as QEMU's `usb-storage` takes it: one the sticks before it left free.
const MARKED_PORT: &str = "4";

/// The sticks of attack-r27-1, in their order: each its QEMU id -- its
/// device's and its drive's --, its label, and its FAT volume's serial
/// number, so that each is another medium to the media service.
const MARKED: [(&str, &str, u32); 3] = [
    ("locked", "LOCKED", 0x4c4f_434b),
    ("other", "OTHER", 0x4f54_4852),
    ("changed", "CHANGED", 0x4348_4e47),
];

/// A stick of 288 MiB at `path` -- enough clusters of 4 KiB for FAT32 --,
/// FAT32 over the whole of it, as many cameras format a card, labelled
/// `label` -- in its boot sector and its root directory, where libblkid
/// reads a FAT volume's label -- and holding [`NOTE`].
fn a_fat_stick(path: &Path, label: &str) {
    a_fat_stick_numbered(path, label, 0x464f_544f);
}

/// [`a_fat_stick`] whose volume's serial number is `serial`: `BS_VolID` of
/// its FAT32 boot sector, which libblkid reads as its UUID.
fn a_fat_stick_numbered(path: &Path, label: &str, serial: u32) {
    const SECTORS: u32 = 589_824;
    let file = std::fs::File::create(path).expect("a stick");
    file.set_len(u64::from(SECTORS) * 512).expect("its size");
    let mut named = [b' '; 11];
    named[..label.len()].copy_from_slice(label.as_bytes());
    let volume = atomos_fat::write::write(
        &[atomos_fat::write::File {
            path: NOTE.0,
            contents: NOTE.1,
        }],
        atomos_fat::write::Layout {
            hidden: 0,
            sectors: SECTORS,
            sector: atomos_fat::boot::Sector::Bytes512,
        },
        &atomos_fat::write::Format {
            kind: Some(atomos_fat::boot::Kind::Fat32),
            cluster: Some(4_096),
            label: named,
            serial,
            room: atomos_fat::write::Room::Whole,
        },
    )
    .expect("a FAT volume");
    for piece in &volume.pieces {
        std::os::unix::fs::FileExt::write_all_at(&file, &piece.bytes, piece.at).expect("written");
    }
}

/// A stick of 16 MiB at `path` that holds a JFS superblock alone, at
/// 32 KiB, as libblkid (`libblkid/src/superblocks/jfs.c`) knows one: its
/// magic, and block sizes that agree with their logarithms.
fn a_jfs_stick(path: &Path) {
    let file = std::fs::File::create(path).expect("a stick");
    file.set_len(16 << 20).expect("its size");
    let mut superblock = [0_u8; 512];
    superblock[..4].copy_from_slice(b"JFS1");
    superblock[4..8].copy_from_slice(&1_u32.to_le_bytes());
    superblock[8..16].copy_from_slice(&4096_u64.to_le_bytes());
    // Its block of 4096 bytes, 2^12; 2^3 hardware blocks of 512, 2^9.
    superblock[16..20].copy_from_slice(&4096_u32.to_le_bytes());
    superblock[20..22].copy_from_slice(&12_u16.to_le_bytes());
    superblock[22..24].copy_from_slice(&3_u16.to_le_bytes());
    superblock[24..28].copy_from_slice(&512_u32.to_le_bytes());
    superblock[28..30].copy_from_slice(&9_u16.to_le_bytes());
    superblock[136..152].copy_from_slice(b"atomos-jfs-stick");
    std::os::unix::fs::FileExt::write_all_at(&file, &superblock, 32 << 10).expect("written");
}

/// A desktop session for `ada` on the test machine's own hardware, two
/// sticks in from the start ([`a_jfs_stick`] on the xHCI controller's
/// first port, [`a_fat_stick`] labelled `LEFT` on its second), and the
/// stick to plug in later made beside them.
pub(crate) fn a_desktop_with_sticks_in(at: &Path) -> Desktop {
    let jfs = at.join("jfs.raw");
    a_jfs_stick(&jfs);
    let left = at.join("left.raw");
    a_fat_stick(&left, "LEFT");
    a_fat_stick(&at.join("fotos.raw"), LABEL);
    for (id, label, serial) in MARKED {
        a_fat_stick_numbered(&at.join(format!("{id}.raw")), label, serial);
    }
    a_desktop_with(
        at,
        "",
        "",
        |network| machine::Machine {
            disks: vec![
                beside(&jfs, machine::Bus::UsbRemovable, 0),
                beside(&left, machine::Bus::UsbRemovable, 1),
            ],
            ..its_hardware(at, network)
        },
        &[],
        Target::Vm,
    )
    .0
}

/// The kernel's mount table as it changes, `findmnt --poll` run by root:
/// each mount and unmount a line, `ACTION TARGET SOURCE FSTYPE OPTIONS`.
struct Changes {
    follower: Child,
    lines: mpsc::Receiver<String>,
}

impl Changes {
    /// The table followed from now on: the follower's first line awaited,
    /// said before it polls.
    fn followed(desktop: &Desktop) -> Self {
        let mut follower = desktop.started(
            "root",
            "echo polling; exec findmnt --poll=mount,umount -r -n -o ACTION,TARGET,SOURCE,FSTYPE,OPTIONS",
        );
        let out = follower.stdout.take().expect("its output");
        let (sender, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        let first = lines
            .recv_timeout(Timeout::Answer.duration())
            .expect("findmnt runs");
        assert_eq!(first, "polling");
        Self { follower, lines }
    }

    /// The first change of `action` (`mount` or `umount`) at a target
    /// below `below`, within `patience`, its words after the action.
    fn awaited(&self, action: &str, below: &str, patience: Duration) -> Vec<String> {
        let until = Instant::now() + patience;
        loop {
            let left = until.saturating_duration_since(Instant::now());
            let line = self
                .lines
                .recv_timeout(left)
                .unwrap_or_else(|_| panic!("no {action} below {below} within {patience:?}"));
            println!("{READ} the mount table changed: {line}");
            let words: Vec<String> = line.split(' ').map(str::to_owned).collect();
            if words.first().map(String::as_str) == Some(action)
                && words.get(1).is_some_and(|target| target.starts_with(below))
            {
                return words[1..].to_vec();
            }
        }
    }
}

impl Drop for Changes {
    fn drop(&mut self) {
        let _ = self.follower.kill();
        let _ = self.follower.wait();
    }
}

/// What `ada` -- or `user` -- is answered by the media service for
/// `member` with `arguments`, refusals among them.
fn asked_the_service(desktop: &Desktop, user: &str, member: &str, arguments: &str) -> String {
    let script = format!("{CALL} {member} {arguments} 2>&1 || true");
    if user == "root" {
        desktop.as_root(&script)
    } else {
        desktop.as_ada(&script)
    }
}

/// The volume of the media service's list one of whose fields holds
/// `holding`: its name and its disk, the first two of its fields
/// (`a(ssssss)`: name, disk, label, signature, state, what is said of
/// it).
fn volume_holding(listed: &str, holding: &str) -> (String, String) {
    let fields: Vec<&str> = listed.split('"').collect();
    // busctl prints each string quoted: the fields are the odd pieces,
    // six to a volume.
    let strings: Vec<&str> = fields.iter().skip(1).step_by(2).copied().collect();
    strings
        .chunks(6)
        .find(|volume| volume.iter().any(|field| field.contains(holding)))
        .map_or_else(
            || panic!("no volume holding {holding:?} is listed: {listed}"),
            |volume| (volume[0].to_owned(), volume[1].to_owned()),
        )
}

/// The stick's life on the desktop, as the module doc says it.
pub(crate) fn a_stick_s_life_on_a_desktop(desktop: &Desktop, at: &Path) {
    let (left, disk) = the_sticks_in_at_the_start(desktop);
    let changes = Changes::followed(desktop);
    let target = the_stick_plugged_in(desktop, at, &changes);
    files_sees(desktop, &target);
    mounted_at_her_word_and_ejected(desktop, &changes, (&left, &disk));
    a_port_marked_while_locked_holds_what_comes_there(desktop, at);
    her_logout_unmounts(desktop, &changes);
}

/// The sticks in at the start listed, neither mounted, the JFS one's type
/// named and its mount refused, and root's request refused: the FAT
/// stick's name and disk.
fn the_sticks_in_at_the_start(desktop: &Desktop) -> (String, String) {
    assert_eq!(
        desktop
            .as_root(&format!("systemctl is-active {UNIT}"))
            .trim(),
        "active",
        "the media service does not run"
    );

    let listed = asked_the_service(desktop, "ada", "Volumes", "");
    println!("{READ} listed at the start: {listed}");
    assert!(
        listed.contains("\"jfs\" \"not-mounted\""),
        "the JFS stick is not listed as one atomos does not mount: {listed}"
    );
    assert!(
        listed.contains("\"LEFT\" \"vfat\" \"unmounted\""),
        "the FAT stick in at the start is not listed unmounted: {listed}"
    );
    let (jfs, jfs_disk) = volume_holding(&listed, "jfs");
    let (left, disk) = volume_holding(&listed, "LEFT");
    // Both say they are removable, as most sticks do: the claim holds for
    // a person's medium as the kernel knows one (attack-r13's Tests).
    for stick in [&jfs_disk, &disk] {
        assert_eq!(
            desktop
                .as_root(&format!("cat /sys/block/{stick}/removable"))
                .trim(),
            "1",
            "{stick} does not say it is removable"
        );
    }
    assert!(
        !desktop
            .as_root("cat /proc/self/mountinfo")
            .contains(" /run/media/"),
        "a stick in at the start was mounted by itself"
    );
    let said = desktop.journal(&format!("-u {UNIT}"));
    assert!(
        said.contains(&format!("{jfs} holds jfs, which atomos does not mount")),
        "the journal does not name the JFS stick's type:\n{said}"
    );
    let refused = asked_the_service(desktop, "ada", "Mount", &format!("s {jfs}"));
    assert!(
        refused.contains("holds jfs"),
        "mounting the JFS stick was not refused for its type: {refused}"
    );
    // busctl says an access refused in its own words; the service's own
    // are in its journal.
    let refused = asked_the_service(desktop, "root", "Mount", &format!("s {left}"));
    assert!(
        refused.contains("Access denied"),
        "root, not the person present, was not refused: {refused}"
    );
    let said = desktop.journal(&format!("-u {UNIT}"));
    assert!(
        said.contains("the account 0 was refused: only the person present at the seat"),
        "the journal does not say why root was refused:\n{said}"
    );
    (left, disk)
}

/// The stick plugged in over QMP while she is present, mounted for her,
/// read by her, its device's writes refused: where it is mounted.
fn the_stick_plugged_in(desktop: &Desktop, at: &Path, changes: &Changes) -> String {
    let image = at.join("fotos.raw");
    let path = image.to_str().expect("a path of UTF-8");
    assert!(!path.contains(['"', '\\']), "a path JSON holds as it is");
    let mut qmp = desktop.machine.monitor().expect("QMP");
    qmp.execute(&format!(
        r#"{{"execute": "blockdev-add", "arguments": {{"driver": "raw", "node-name": "{PLUGGED}", "file": {{"driver": "file", "filename": "{path}"}}}}}}"#
    ))
    .unwrap_or_else(|why| panic!("the stick's drive was refused: {}", atomos_error::said(&why)));
    qmp.execute(&format!(
        r#"{{"execute": "device_add", "arguments": {{"driver": "usb-storage", "id": "{PLUGGED}", "drive": "{PLUGGED}", "bus": "usb.0", "removable": true}}}}"#
    ))
    .unwrap_or_else(|why| panic!("the stick was not plugged in: {}", atomos_error::said(&why)));
    let mounted = changes.awaited("mount", MEDIA, Timeout::Start.duration());
    let [target, source, kind, options] = &mounted[..] else {
        panic!("a change of four words: {mounted:?}");
    };
    assert_eq!(target, &format!("{MEDIA}/{LABEL}"));
    assert_eq!(kind, "vfat");
    let options: Vec<&str> = options.split(',').collect();
    for option in ["rw", "nosuid", "nodev", "noexec", "nosymfollow"] {
        assert!(options.contains(&option), "{option} not among {options:?}");
    }
    let note = desktop.as_ada(&format!("cat {target}/{}", NOTE.0));
    assert_eq!(
        note.as_bytes(),
        NOTE.1,
        "ada does not read the stick's file"
    );
    let owner = desktop.as_root(&format!("stat -c %U {target}"));
    assert_eq!(owner.trim(), "ada", "the stick's root is not hers");
    let refused = desktop.as_root(&format!(
        "dd if=/dev/zero of={source} bs=512 count=1 conv=notrunc 2>&1 && echo written || true"
    ));
    println!("{READ} root's write to {source}: {refused}");
    assert!(
        refused.contains("Device or resource busy") && !refused.contains("written"),
        "the mounted stick's device was opened for writing: {refused}"
    );
    target.clone()
}

/// Files sees the stick mounted at `target`: its own process's mount
/// table holds it below her directory, which its drives list.
fn files_sees(desktop: &Desktop, target: &str) {
    let files = "de.ts13.atomos.Files";
    desktop.as_ada(&format!(
        "busctl --user --timeout={} call {files} /de/ts13/atomos/Files \
         org.freedesktop.Application Activate 'a{{sv}}' 0",
        Timeout::Start.duration().as_secs()
    ));
    let unit = atomos_app_id::app_unit(files);
    let seen = desktop.as_ada(&format!(
        "cat /proc/$(systemctl --user show -P MainPID '{unit}')/mountinfo"
    ));
    assert!(
        seen.lines()
            .any(|line| line.contains(&format!(" {target} ")) && line.contains(" - vfat ")),
        "Files' process does not see the stick mounted:\n{seen}"
    );
}

/// The stick in at the start, `left` on `disk`, mounted at her word and
/// ejected: its disk gone.
fn mounted_at_her_word_and_ejected(
    desktop: &Desktop,
    changes: &Changes,
    (left, disk): (&str, &str),
) {
    let bound = Timeout::Start.duration();
    let place = asked_the_service(desktop, "ada", "Mount", &format!("s {left}"));
    assert_eq!(
        place.trim(),
        format!("s \"{MEDIA}/LEFT\""),
        "{left} not mounted"
    );
    changes.awaited("mount", &format!("{MEDIA}/LEFT"), bound);
    let ejected = asked_the_service(desktop, "ada", "Eject", &format!("s {disk}"));
    assert_eq!(ejected.trim(), "", "{disk} not ejected: {ejected}");
    changes.awaited("umount", &format!("{MEDIA}/LEFT"), bound);
    let gone = desktop.as_root(&format!(
        "udevadm wait --removed --timeout={} /sys/class/block/{disk} 2>&1 && echo gone",
        bound.as_secs()
    ));
    assert!(gone.contains("gone"), "{disk} is still there: {gone}");
}

/// Her session's lock hint set to `locked` by root, as her lock screen
/// sets it, and the media service's answer to her awaited: refused while
/// it is locked, answered once it is not.
fn her_lock_shown(desktop: &Desktop, locked: bool) {
    let session = desktop.as_root("loginctl show-seat seat0 -P ActiveSession");
    let set = desktop.as_root(&format!(
        "path=$(busctl call org.freedesktop.login1 /org/freedesktop/login1 \
         org.freedesktop.login1.Manager GetSession s {} | cut -d '\"' -f 2) && \
         busctl call org.freedesktop.login1 \"$path\" org.freedesktop.login1.Session \
         SetLockedHint b {locked} 2>&1 && echo set",
        session.trim()
    ));
    assert!(set.contains("set"), "her lock hint was not set: {set}");
    let until = Instant::now() + Timeout::Answer.duration();
    // Refused, busctl says it in its own words (`Access denied`).
    while asked_the_service(desktop, "ada", "Volumes", "").contains("Access denied") != locked {
        assert!(
            Instant::now() < until,
            "the media service did not hear her lock hint {locked}"
        );
    }
}

/// The media service's list once it holds `label`, asked until it does
/// within the start's bound.
fn listed_with(desktop: &Desktop, label: &str) -> String {
    let until = Instant::now() + Timeout::Start.duration();
    loop {
        let listed = asked_the_service(desktop, "ada", "Volumes", "");
        if listed.contains(&format!("\"{label}\"")) {
            return listed;
        }
        assert!(Instant::now() < until, "{label} was never listed: {listed}");
    }
}

/// The stick `label` listed unmounted and mounted nowhere: held by the
/// mark on its port.
fn held_by_its_port(desktop: &Desktop, label: &str) {
    let listed = listed_with(desktop, label);
    println!("{READ} listed with {label}: {listed}");
    assert!(
        listed.contains(&format!("\"{label}\" \"vfat\" \"unmounted\"")),
        "{label}, on a port marked while she was away, is not listed unmounted: {listed}"
    );
    assert!(
        !desktop
            .as_root("cat /proc/self/mountinfo")
            .contains(&format!(" {MEDIA}/{label} ")),
        "{label}, on a port marked while she was away, was mounted by itself"
    );
}

/// attack-r27-1: a stick plugged into [`MARKED_PORT`] while her lock is
/// shown, then another of another serial in its place on the same port,
/// then the medium changed in that one -- each listed and none mounted by
/// itself once she is back.
fn a_port_marked_while_locked_holds_what_comes_there(desktop: &Desktop, at: &Path) {
    let bound = Timeout::Start.duration();
    let mut qmp = desktop.machine.monitor().expect("QMP");
    let [
        (locked, locked_label, _),
        (other, other_label, _),
        (changed, changed_label, _),
    ] = MARKED;
    her_lock_shown(desktop, true);
    plugged_into_the_port(&mut qmp, at, locked, "LOCKED0001");
    let there = desktop.as_root(&format!(
        "udevadm wait --timeout={} /dev/disk/by-label/{locked_label} 2>&1 && echo there",
        bound.as_secs()
    ));
    assert!(
        there.contains("there"),
        "{locked_label} never came: {there}"
    );
    her_lock_shown(desktop, false);
    held_by_its_port(desktop, locked_label);

    qmp.execute(&format!(
        r#"{{"execute": "device_del", "arguments": {{"id": "{locked}"}}}}"#
    ))
    .unwrap_or_else(|why| panic!("{locked} was not pulled out: {}", atomos_error::said(&why)));
    qmp.awaited("DEVICE_DELETED", bound).unwrap_or_else(|why| {
        panic!(
            "QEMU did not say {locked} gone: {}",
            atomos_error::said(&why)
        )
    });
    let gone = desktop.as_root(&format!(
        "udevadm wait --removed --timeout={} /dev/disk/by-label/{locked_label} 2>&1 && echo gone",
        bound.as_secs()
    ));
    assert!(
        gone.contains("gone"),
        "{locked_label} is still there: {gone}"
    );
    plugged_into_the_port(&mut qmp, at, other, "OTHER00002");
    held_by_its_port(desktop, other_label);

    // The medium in the stick's own drive: the SCSI disk usb-storage makes
    // on its bus, the one with a tray.
    let disk = desktop.as_root(&format!(
        "basename \"$(readlink -f /dev/disk/by-label/{other_label})\""
    ));
    let image = at.join(format!("{changed}.raw"));
    let path = image.to_str().expect("a path of UTF-8");
    qmp.execute(&format!(
        r#"{{"execute": "blockdev-change-medium", "arguments": {{"id": "/machine/peripheral/{other}/{other}.0/legacy[0]", "filename": "{path}", "format": "raw"}}}}"#
    ))
    .unwrap_or_else(|why| panic!("{other}'s medium was not changed: {}", atomos_error::said(&why)));
    // Nothing polls the disk for its medium: the kernel sees the change
    // when the disk is next opened, as a person's tool opening it would.
    let changed_there = desktop.as_root(&format!(
        "blockdev --rereadpt /dev/{} 2>&1; \
         udevadm wait --timeout={} /dev/disk/by-label/{changed_label} 2>&1 && echo there",
        disk.trim(),
        bound.as_secs()
    ));
    assert!(
        changed_there.contains("there"),
        "{changed_label} was never seen in {other}: {changed_there}"
    );
    held_by_its_port(desktop, changed_label);
}

/// The stick `id` -- its image beside the machine's, `id.raw` -- plugged
/// into [`MARKED_PORT`] over QMP with `serial`.
fn plugged_into_the_port(qmp: &mut Qmp, at: &Path, id: &str, serial: &str) {
    let image = at.join(format!("{id}.raw"));
    let path = image.to_str().expect("a path of UTF-8");
    assert!(!path.contains(['"', '\\']), "a path JSON holds as it is");
    qmp.execute(&format!(
        r#"{{"execute": "blockdev-add", "arguments": {{"driver": "raw", "node-name": "{id}", "file": {{"driver": "file", "filename": "{path}"}}}}}}"#
    ))
    .unwrap_or_else(|why| panic!("{id}'s drive was refused: {}", atomos_error::said(&why)));
    qmp.execute(&format!(
        r#"{{"execute": "device_add", "arguments": {{"driver": "usb-storage", "id": "{id}", "drive": "{id}", "bus": "usb.0", "port": "{MARKED_PORT}", "serial": "{serial}", "removable": true}}}}"#
    ))
    .unwrap_or_else(|why| panic!("{id} was not plugged in: {}", atomos_error::said(&why)));
}

/// Her logout: what was mounted in her session unmounted, and said.
fn her_logout_unmounts(desktop: &Desktop, changes: &Changes) {
    let session = desktop.as_root("loginctl show-seat seat0 -P ActiveSession");
    desktop.as_ada(&format!("loginctl terminate-session {}", session.trim()));
    changes.awaited(
        "umount",
        &format!("{MEDIA}/{LABEL}"),
        Timeout::Boot.duration(),
    );
    let said = desktop.journal(&format!("-u {UNIT}"));
    println!("{READ} the media service's journal:\n{said}");
    assert!(
        said.contains("unmounted from /run/media/ada/FOTOS: the session it was mounted in ended"),
        "the journal does not say the logout's unmount:\n{said}"
    );
}
