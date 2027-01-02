// SPDX-License-Identifier: Apache-2.0

//! What a full place answers a program that starts on it (startsonfullplace,
//! measurement 0595): on each file system atomos keeps a program's state on
//! -- a dataset of the pool, its quota met; ext4; the ESP's FAT -- filled to
//! its last block by root, a sync of a file nothing changed, of a directory
//! nothing changed, a name taken away and the sync of its directory after
//! it each answer none. What a start that only reads what is there and
//! takes away what a cut writer left does is so on a full place as on any
//! other -- what the kept handle's `synced` and `removed`
//! (`atomos_syscall_process::kept`) and the ledger's store, which sync and
//! take away at every start, rely on; the questions are asked by the
//! system's own `sync(1)` and `rm(1)`, the same calls. The kit's full
//! place of a test's own, tmpfs, refuses a program a block as these do
//! (`atomos_testkit::full_place`); its syncs do nothing, which this holds
//! for the file systems whose syncs write. And the machine is started
//! again on a full ESP and a full pool, the places no process of a test's
//! own can fill.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::{Path, PathBuf};

use atomos_qemu::machine::{Bus, Disk};
use atomos_testkit::qemu::{Machine, beside, plain, serial_number};
use atomos_testkit::timeout::Timeout;

use super::booted::{
    every_claim_it_makes_about_itself, no_generator_failed, nothing_failed_in_its_stops, tail,
};
use super::pooled::{
    RESTARTING, a_crate_s_library_tests, a_move_s_place_taken_between_is_refused_on_openzfs,
    as_root, started_on_its_pool_beside,
};
use super::vm::root_logs_in;
use crate::common::value_of;

/// The serial the ext4 disk beside the machine's own is named by.
const EXT4: &str = "ATOMOS-FULL-EXT4";

/// The serial the FAT disk beside it is named by.
const FAT: &str = "ATOMOS-FULL-FAT";

/// How large the FAT disk is, in bytes: FAT32, as every ESP atomos writes
/// is (`atomos_fat::write::Format::ESP`), at clusters of 512 bytes, the
/// 65,525 clusters FAT32 needs at the least within it.
const FAT_BYTES: u64 = 128 << 20;

/// The quota of the dataset filled, in bytes: as little as fills in
/// seconds, and more than the 16 MiB ZFS holds back of a dataset's room
/// for the transaction group in flight.
const QUOTA: u64 = 64 << 20;

/// What lays, fills and asks a place, on top of [`FILLED`]: `laid` lays
/// at `$1` a kept directory, its file and the file to be taken away, and
/// syncs them while there is room (`laid=`); `asked` asks a place filled a
/// byte more of a new file (`control=`, its exit status and words) and
/// then each question, a line `<question>=<status>|<what it said>` each;
/// `measured` lays the place at `$1`, runs `$3` where it is given -- a
/// snapshot taken of what was laid --, fills it with `$2` between the
/// rounds, asks it and empties it again.
const MEASURED: &str = r#"laid() {
    d=$1
    mkdir "$d/kept" && printf kept > "$d/kept/file" && printf gone > "$d/kept/gone" &&
        sync "$d/kept/file" "$d/kept/gone" "$d/kept" "$d"
    echo "laid=$?"
}
asked() {
    d=$1
    said=$( (printf x > "$d/one-more") 2>&1); echo "control=$?|$said"
    answered() { said=$("$@" 2>&1); echo "$?|$said"; }
    echo "clean-file=$(answered sync "$d/kept/file")"
    echo "clean-directory=$(answered sync "$d/kept")"
    echo "root-directory=$(answered sync "$d")"
    echo "removal=$(answered rm "$d/kept/gone")"
    echo "directory-after-removal=$(answered sync "$d/kept")"
    rm -f "$d/one-more"
}
measured() {
    laid "$1"
    $3
    filled "$1" "$2" measured-
    asked "$1"
    rm -rf "$1"/atomos-full-filler-* "$1/kept"
}
"#;

/// A file of 128 MiB in `at` made a filesystem by this command, which is
/// given the file last.
fn filesystem(at: &Path, name: &str, command: &[&str]) -> PathBuf {
    let file = at.join(name);
    std::fs::File::create(&file)
        .and_then(|made| made.set_len(128 << 20))
        .expect("a file for the filesystem");
    let made = atomos_testkit::run::command(command[0])
        .args(&command[1..])
        .arg(&file)
        .output()
        .expect("the filesystem's tool runs");
    assert!(
        made.status.success(),
        "{}: {}",
        command[0],
        String::from_utf8_lossy(&made.stderr)
    );
    file
}

/// The disks beside the machine's own, made in `at`: ext4 of 128 MiB, no
/// block of it held back for root (`-m 0`), as `mkfs.ext4` makes it; and
/// FAT32 of [`FAT_BYTES`] laid by atomos's own FAT writer.
pub(crate) fn full_places_beside(at: &Path) -> Vec<Disk> {
    let ext4 = filesystem(
        at,
        "full-ext4.img",
        &["/usr/sbin/mkfs.ext4", "-q", "-m", "0", "-L", "atomos-full"],
    );
    let fat = at.join("full-fat.img");
    let volume = atomos_fat::write::write(
        &[],
        atomos_fat::write::Layout {
            hidden: 0,
            sectors: u32::try_from(FAT_BYTES / 512).expect("small"),
            sector: atomos_fat::boot::Sector::Bytes512,
        },
        &atomos_fat::write::Format {
            cluster: Some(512),
            label: *b"ATOMOS FULL",
            ..atomos_fat::write::Format::ESP
        },
    )
    .expect("an empty FAT32 volume");
    std::fs::write(&fat, volume.laid().expect("a volume in memory")).expect("the FAT disk");
    [(ext4, EXT4), (fat, FAT)]
        .into_iter()
        .enumerate()
        .map(|(n, (file, serial))| Disk {
            serial: Some(serial_number(serial)),
            ..beside(&file, Bus::Virtio, n)
        })
        .collect()
}

/// Each file system of [`full_places_beside`]'s machine, reached through
/// `port` as root by `root`, filled by [`MEASURED`] -- a dataset of the
/// pool below its root with its quota, [`QUOTA`]; another whose snapshot
/// holds what was laid, so that the removal gives back no block; the ext4
/// and the FAT disk, each mounted -- and its answers held: every question answered
/// none on each, once it refused a byte for want of room (the control:
/// `ENOSPC`, or `EDQUOT` where the dataset's quota is met).
/// What it answered is printed for the record.
pub(crate) fn a_full_place_answers_a_clean_sync_and_a_removal(port: u16, root: &Path) {
    let said = as_root(
        port,
        root,
        &format!(
            "{FILLED}{MEASURED}\
             zfs create -o quota={QUOTA} -o compression=off -o mountpoint=/root/full-zfs \
             data/atomos-full-place && measured /root/full-zfs 'zpool sync data' | sed 's/^/zfs-/'\n\
             zfs destroy -r data/atomos-full-place\n\
             zfs create -o quota={QUOTA} -o compression=off -o mountpoint=/root/full-held \
             data/atomos-full-held && measured /root/full-held 'zpool sync data' \
             'zfs snapshot data/atomos-full-held@held' | sed 's/^/zfs-held-/'\n\
             zfs destroy -r data/atomos-full-held\n\
             mkdir -p /root/full-ext4 /root/full-fat\n\
             mount -t ext4 /dev/disk/by-id/virtio-{EXT4} /root/full-ext4 && \
             measured /root/full-ext4 'sync -f /root/full-ext4' | sed 's/^/ext4-/'\n\
             umount /root/full-ext4\n\
             mount -t vfat /dev/disk/by-id/virtio-{FAT} /root/full-fat && \
             measured /root/full-fat 'sync -f /root/full-fat' | sed 's/^/vfat-/'\n\
             umount /root/full-fat; true\n"
        ),
    );
    println!("{said}");
    for system in ["zfs", "zfs-held", "ext4", "vfat"] {
        assert_eq!(value_of(&said, &format!("{system}-laid")), "0", "{said}");
        held_full(&said, system);
    }
}

/// That the place `place` of `said`, as [`MEASURED`]'s `asked` says it
/// with the prefix `<place>-`, refused a byte more for want of room --
/// `ENOSPC`, or `EDQUOT` where a dataset's quota is met -- and answered
/// every question none.
fn held_full(said: &str, place: &str) {
    let control = value_of(said, &format!("{place}-control"));
    assert!(
        !control.starts_with("0|")
            && (control.ends_with("No space left on device")
                || control.ends_with("Disk quota exceeded")),
        "{place} took a byte more: not full\n{said}"
    );
    for question in [
        "clean-file",
        "clean-directory",
        "root-directory",
        "removal",
        "directory-after-removal",
    ] {
        assert_eq!(
            value_of(said, &format!("{place}-{question}")),
            "0|",
            "{place}'s {question}\n{said}"
        );
    }
}

/// The pooled machine built in `at`, booted with [`full_places_beside`]'s
/// disks beside its own once every claim it makes about itself held, asked
/// what the one replacement and the kept handle rely on of the file systems
/// atomos keeps its data on: a move onto a place another writer filled is
/// refused on OpenZFS
/// ([`a_move_s_place_taken_between_is_refused_on_openzfs`]), and a full
/// place answers a clean sync and a removal none
/// ([`a_full_place_answers_a_clean_sync_and_a_removal`]) -- one machine for
/// both.
pub(crate) fn the_replacement_s_premises_hold_on_the_machine_s_file_systems(at: &Path) {
    let tests = a_crate_s_library_tests(at, "atomos-syscall-process");
    let (machine, port, root, said) = started_on_its_pool_beside(at, None, &full_places_beside(at));
    every_claim_it_makes_about_itself(&said, &[], 20);
    a_move_s_place_taken_between_is_refused_on_openzfs(port, &root, &tests);
    a_full_place_answers_a_clean_sync_and_a_removal(port, &root);
    starts_again_on_a_full_esp_and_a_full_pool(&machine, port, &root);
}

/// What fills the place at `$1` to its last block, `$2` between the
/// rounds -- what lets the file system count again what it held back for
/// writes in flight (ZFS's transaction group) -- with files named
/// `atomos-full-filler-$3*`: a round writes files of random bytes -- no
/// compression makes room in them -- each until the file system refuses,
/// in blocks of a mebibyte, then of four kibibytes, of 512 bytes and of
/// one, as a file system refuses a large write while a small one fits.
const FILLED: &str = r#"filled() {
    d=$1; settle=$2; tag=$3
    for round in 1 2 3 4 5 6; do
        for block in 1M 4K 512 1; do
            dd if=/dev/urandom of="$d/atomos-full-filler-$tag$round-$block" bs=$block \
                iflag=fullblock status=none 2>/dev/null
        done
        $settle
    done
}
"#;

/// The units that may fail on a start on a full ESP and a full pool, each
/// with why it is no start refused: every other unit that fails there is.
const FAILING_WHEN_FULL: [(&str, &str); 2] = [
    (
        "atomos-pool-room-data.service",
        "the pool's room watch, whose failure is its word that the pool is full",
    ),
    (
        "systemd-boot-random-seed.service",
        "systemd's, which writes the boot loader's random seed on the ESP anew at \
         every start: its failure said, the start goes on",
    ),
];

/// The places a machine starts on that no process of a test's own can
/// fill -- the ESP, whose machine ID PID 1 reads and whose boot entries it
/// counts, and the pool, whose datasets atomos-pools imports and sets --
/// filled to their last block by root -- the pool's free room, what its
/// datasets' reservations hold aside theirs still -- on the machine booted in
/// [`the_replacement_s_premises_hold_on_the_machine_s_file_systems`],
/// reached through `port` by `root`, and the machine started again on
/// them as a person asks, by Ctrl-Alt-Del: every claim it makes about
/// itself held once more but the pool's room, which its watch says full,
/// no unit failed but those of [`FAILING_WHEN_FULL`], root logs in, and the
/// machine's ID and its pool are what they were -- nothing made anew for
/// want of room (`atomos_testkit::full_place::MACHINE`).
fn starts_again_on_a_full_esp_and_a_full_pool(machine: &Machine, port: u16, root: &Path) {
    let machine_id = esp_and_pool_filled(port, root);
    // Started again as a person asks for it, and only this start's lines
    // read: what the console and the daemon's transcript held before.
    let said = machine.said();
    let (since, from) = (said.len(), said.transcript().len());
    machine
        .press_together(&["ctrl", "alt", "delete"])
        .unwrap_or_else(|why| panic!("Ctrl-Alt-Del: {why}"));
    let again = machine.waiting_for(
        "a restart on a full ESP and a full pool, and its summary",
        Timeout::Boot.duration() * 2,
        |said| {
            said.get(since..)
                .is_some_and(|own| own.contains(RESTARTING))
                && said
                    .transcript()
                    .get(from..)
                    .is_some_and(|own| own.contains("TESTD summary"))
        },
    );
    let console = plain(again.get(since..).unwrap_or_default());
    assert!(
        console.contains(RESTARTING),
        "the reboot asked was not done:\n{}",
        tail(&console)
    );
    // Every claim holds but the pool's room, whose watch says the pool full
    // -- as it must: the one claim a full pool makes untrue is the one that
    // tells a person so, and its unit's failure is its word.
    let answered = again.transcript().since(from);
    assert!(
        answered
            .as_str()
            .contains("TESTD failed storage:room/data "),
        "the room watch did not say the pool full:\n{}",
        tail(answered.as_str())
    );
    let declared = [(
        "storage:room/data",
        "the pool filled on purpose, which its watch says",
    )];
    every_claim_it_makes_about_itself(&answered, &declared, 20);
    let (_, restarted) = console.split_once(RESTARTING).unwrap_or_default();
    let failed: Vec<&str> = restarted
        .lines()
        .filter_map(|line| line.split_once("systemd[1]: Failed to start "))
        .map(|(_, what)| what.split(" - ").next().unwrap_or(what))
        .collect();
    assert!(
        failed
            .iter()
            .all(|unit| FAILING_WHEN_FULL.iter().any(|(failing, _)| failing == unit)),
        "a start refused for want of room: {failed:?}\n{}",
        tail(restarted)
    );
    no_generator_failed(restarted);
    nothing_failed_in_its_stops(machine);
    root_logs_in(machine, port, root);
    still_full_and_the_same(port, root, &machine_id);
}

/// The ESP and a dataset of the pool of the machine reached through `port`
/// by `root` filled to their last block -- the dataset laid first and
/// asked, full, what [`MEASURED`] asks, then filled again -- and each
/// proven full. The machine's ID, read before.
fn esp_and_pool_filled(port: u16, root: &Path) -> String {
    let esp = atomos_image_names::ESP;
    let before = as_root(
        port,
        root,
        &format!(
            "{FILLED}{MEASURED}\
             echo \"machine=$(cat /etc/machine-id)\"\n\
             filled {esp} 'sync -f {esp}'\n\
             zfs create -o compression=off -o mountpoint=/root/full-pool data/atomos-full-pool \
             && laid /root/full-pool | sed 's/^/pool-/' \
             && filled /root/full-pool 'zpool sync data'\n\
             asked /root/full-pool | sed 's/^/pool-/'\n\
             filled /root/full-pool 'zpool sync data' again-\n\
             said=$( (printf x > {esp}/atomos-full-one-more) 2>&1); echo \"esp=$?|$said\"\n\
             said=$( (printf x > /root/full-pool/atomos-full-one-more) 2>&1); \
             echo \"pool=$?|$said\"\n"
        ),
    );
    println!("{before}");
    // The pool full, not a dataset's quota: a clean sync and a removal,
    // its directory's sync after it, answered as on a dataset at its
    // quota (measurement 0595); and then filled again, what the removal
    // gave back taken.
    assert_eq!(value_of(&before, "pool-laid"), "0", "{before}");
    held_full(&before, "pool");
    for place in ["esp", "pool"] {
        let control = value_of(&before, place);
        assert!(
            !control.starts_with("0|") && control.ends_with("No space left on device"),
            "the {place} took a byte more: not full\n{before}"
        );
    }
    value_of(&before, "machine").to_owned()
}

/// The machine reached through `port` by `root`, started again on its
/// full ESP and pool: its ID `machine_id` still, its pool healthy, no unit
/// failed but those of [`FAILING_WHEN_FULL`], and both places still full;
/// what was filled taken away again.
fn still_full_and_the_same(port: u16, root: &Path, machine_id: &str) {
    let esp = atomos_image_names::ESP;
    // Each unit as systemd holds it now -- a mount, a service that ended
    // after its start, one a timer started -- and the places still full:
    // what the start freed on its way is room a write after it took.
    let after = as_root(
        port,
        root,
        &format!(
            "echo \"machine=$(cat /etc/machine-id)\"\n\
             echo \"health=$(zpool list -H -o health data)\"\n\
             echo \"failed=$(systemctl --failed --plain --no-legend | cut -d ' ' -f 1 | \
             tr '\\n' ' ')\"\n\
             said=$( (printf x > {esp}/atomos-full-one-more) 2>&1); echo \"esp=$?|$said\"\n\
             echo \"room=$(zfs list -H -p -o available data/atomos-full-pool)\"\n"
        ),
    );
    assert_eq!(value_of(&after, "machine"), machine_id, "{after}");
    assert_eq!(value_of(&after, "health"), "ONLINE", "{after}");
    let unheld: Vec<&str> = value_of(&after, "failed")
        .split_whitespace()
        .filter(|unit| !FAILING_WHEN_FULL.iter().any(|(failing, _)| failing == unit))
        .collect();
    assert!(
        unheld.is_empty(),
        "failed on full places: {unheld:?}\n{after}"
    );
    // The filled dataset is not mounted again where it was, below root's
    // home, which every start makes anew: its room is asked of ZFS.
    let esp_again = value_of(&after, "esp");
    assert!(
        !esp_again.starts_with("0|") && esp_again.ends_with("No space left on device"),
        "the ESP took a byte more after the start: not full\n{after}"
    );
    assert_eq!(
        value_of(&after, "room"),
        "0",
        "the pool's room after the start\n{after}"
    );
    as_root(
        port,
        root,
        &format!(
            "rm -f {esp}/atomos-full-filler-* {esp}/atomos-full-one-more\n\
             zfs destroy -r data/atomos-full-pool\n"
        ),
    );
}
