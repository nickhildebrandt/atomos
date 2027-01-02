// SPDX-License-Identifier: Apache-2.0

//! `atomos-zfs`'s and `atomos-pools-model`'s own tests, handed to the pooled
//! machine and run there as root, where `/dev/zfs` is: what of their
//! binding and their look before a write only a machine with ZFS shows.
//! And a pool's change recorded beneath the machine and replayed to each
//! of its flushes there (roadmap M0.136); and `atomos-installer`'s one test
//! of a pool's disk said in use, which only a pool imported shows.

use std::path::Path;

use atomos_qemu::machine::{Bus, Disk, Written};
use atomos_testkit::qemu::{beside, serial_number};
use atomos_testkit::timeout::Timeout;

use super::super::booted::nothing_failed_to_start;
use super::super::kept::vault_secret;
use super::super::login::handed_as;
use super::super::vm::root_logs_in;
use super::{Handed, handed_tests, scratch_disks, scratch_named, started_on_its_pool_beside};

/// What `tests`, handed to the machine reached through `port` as root by
/// `root`'s key where `/dev/zfs` is, said when run there with `arguments`
/// and `environment` beside its own: whether they all passed, and what
/// they said. Ended by coreutils' `timeout` on the machine, a scenario's
/// bound: a test that hangs fails there, never the tier.
fn run_where_zfs_is(
    (port, root): (u16, &Path),
    tests: &Handed,
    environment: &str,
    arguments: &str,
) -> (bool, String) {
    let limit = Timeout::Scenario.duration().as_secs();
    handed_as(
        "root",
        port,
        root,
        &format!(
            "test -c /dev/zfs && echo 'ZFS DEVICE' && cat > /root/atomos-zfs-tests && \
             chmod 0700 /root/atomos-zfs-tests && {}{environment}timeout {limit} \
             /root/atomos-zfs-tests {arguments} --test-threads=1; ended=$?; \
             rm -f /root/atomos-zfs-tests; exit $ended",
            tests.environment
        ),
        &tests.program,
    )
}

/// The tests of `atomos-zfs`'s own, run as root on the machine reached
/// through `port` by `root`'s key, where `/dev/zfs` is and the pool is
/// imported: each precondition of its binding (CONTRIBUTING §3, ZF-1 to
/// ZF-12) -- the half of ZF-2's, ZF-9's, ZF-10's and ZF-12's oracles a host
/// without ZFS never sees, a library, an init after the lock and a hold's
/// cleanup descriptor had where ZFS opens -- the opening held to the
/// module's release, and its calls of snapshots, bookmarks, holds, sends,
/// receives, delegation and members on pools of files of each test's own
/// (its tests' `pools_of_files`, REQ-ZFS-13 to REQ-ZFS-18); then its tests on
/// pools of their own (`tests/pooled.rs`, roadmap M0.358), on the disks of
/// [`scratch_disks`](super::scratch_disks): every call and every refusal of OpenZFS's held to
/// what the image's own OpenZFS answers, of the build the binding is of,
/// and RAIDZ laid out as `zpool create` lays it out; and the backup
/// endpoint's store on a pool of files (`atomos-backup-endpoint`'s
/// `store::tests::pools_of_files`). Built for the host by cargo, beneath
/// `at`, and handed to the machine on standard input.
pub(super) fn binding_held_where_zfs_is(at: &Path, port: u16, root: &Path) {
    let own = handed_tests(at, "atomos-zfs", &["--lib"], "atomos_zfs");
    // The address sanitiser's test is the host's: an image has no compiler,
    // so no sanitiser runtime to preload.
    let (ran, said) = run_where_zfs_is(
        (port, root),
        &own,
        "",
        "--skip raw::tests::a_list_packed_and_freed_passes_the_address_sanitiser",
    );
    assert!(
        ran && said.contains("ZFS DEVICE") && said.contains("test result: ok."),
        "atomos-zfs's tests did not pass where /dev/zfs is:\n{said}"
    );
    for held in [
        "raw::tests::a_library_is_had_only_where_zfs_opens_and_no_handle_is_copied",
        "raw::tests::an_init_waits_for_the_features_table_s_lock",
        "tests::the_libraries_open_only_beside_a_module_and_libraries_of_the_pin",
        "raw::tests::a_cleanup_descriptor_is_had_only_where_zfs_opens_and_never_copied",
        "tests::pools_of_files::a_raw_incremental_from_a_bookmark_is_received_and_its_key_stays_unloaded",
        "tests::pools_of_files::a_held_snapshot_is_not_destroyed_until_its_hold_is_let_go",
        "tests::pools_of_files::a_receive_over_a_changed_copy_is_refused_and_rolls_nothing_back",
        "tests::pools_of_files::a_stream_cut_short_is_kept_only_on_the_inter_site_path_and_resumed_from_its_token",
        "tests::pools_of_files::a_grant_is_set_and_read_back_as_it_was_meant",
        "tests::pools_of_files::a_reservation_beyond_a_pool_s_room_is_refused_for_room_and_asked_once_more_only",
        "tests::pools_of_files::a_member_is_attached_taken_offline_brought_back_detached_and_replaced",
        "tests::pools_of_files::a_device_in_use_is_refused_before_it_is_attached_and_left_as_it_was",
    ] {
        assert!(
            said.contains(&format!("test {held} ... ok")),
            "{held} did not pass where /dev/zfs is:\n{said}"
        );
    }
    let pooled = handed_tests(at, "atomos-zfs", &["--test", "pooled"], "pooled");
    let (ran, said) = run_where_zfs_is(
        (port, root),
        &pooled,
        &format!("ATOMOS_ZFS_SCRATCH='{}' ", scratch_named()),
        "",
    );
    assert!(
        ran && said.contains("ZFS DEVICE") && said.contains("test result: ok. 8 passed"),
        "atomos-zfs's tests on pools of their own did not pass where /dev/zfs is:\n{said}"
    );
    // The pools' own look before every write, on a real disk: nothing
    // written on it since it was looked at is ever written over. And a
    // creation on a real disk killed between any two of its acts -- each
    // write of its labels, `zpool create`, the GUID kept -- finished by the
    // next start, nothing of it lost (roadmap M24.79).
    let looked = handed_tests(at, "atomos-pools-model", &["--lib"], "atomos_pools_model");
    let real = [
        "labels::tests::a_real_disk_holding_anything_since_it_was_looked_at_is_never_written_over",
        "labels::tests::killed::\
         a_creation_on_a_real_disk_killed_between_any_two_acts_is_finished_by_the_next_start",
    ];
    let (ran, said) = run_where_zfs_is(
        (port, root),
        &looked,
        &format!("ATOMOS_ZFS_SCRATCH='{}' ", scratch_named()),
        &format!("--exact {}", real.join(" ")),
    );
    assert!(
        ran && said.contains("ZFS DEVICE")
            && real
                .iter()
                .all(|test| said.contains(&format!("test {test} ... ok")))
            && said.contains("test result: ok. 2 passed"),
        "the pools' look before a write, or a creation killed and finished, did not hold on a \
         real disk:\n{said}"
    );
    // The backup endpoint's store on a pool of files of its own: what it
    // lists, a sealed dataset told from one in the clear, a send's holds
    // however it ends, and its streams -- whole,
    // from a bookmark and from a snapshot -- received by ZFS itself
    // (REQ-BACKUP-157, REQ-ZFS-15; decision 0054 as the coordinator amended
    // it 2026-12-30).
    let endpoint = handed_tests(
        at,
        "atomos-backup-endpoint",
        &["--lib"],
        "atomos_backup_endpoint",
    );
    let stored = [
        "store::tests::pools_of_files::the_store_lists_what_a_real_pool_holds",
        "store::tests::pools_of_files::the_store_tells_a_sealed_dataset_from_one_in_the_clear",
        "store::tests::pools_of_files::\
         a_send_on_a_real_pool_holds_its_snapshots_while_it_is_written_and_lets_go_however_it_ends",
    ];
    let (ran, said) = run_where_zfs_is(
        (port, root),
        &endpoint,
        "",
        &format!("--exact {}", stored.join(" ")),
    );
    assert!(
        ran && said.contains("ZFS DEVICE")
            && stored
                .iter()
                .all(|test| said.contains(&format!("test {test} ... ok")))
            && said.contains("test result: ok. 3 passed"),
        "the backup endpoint's store did not hold on a real pool:\n{said}"
    );
}

/// How large the disk is whose writes are recorded while a pool is changed
/// on it, and each disk its record is replayed into: 128 MiB, above the
/// 64 MiB ZFS takes a device of at the least and small enough to be
/// copied whole at each point within the scenario's bound. Sparse on the
/// host.
const RECORDED_BYTES: u64 = 128 << 20;

/// The test of `atomos-zfs`'s `tests/replayed.rs` the recorded start runs.
const CHANGED: &str = "a_pool_is_made_changed_act_by_act_trimmed_and_exported_on_the_disk_recorded";

/// The test of `atomos-zfs`'s `tests/replayed.rs` the next start runs.
const REPLAYED: &str = "a_pool_replayed_to_any_flush_imports_scrubs_clean_and_holds_its_acts_whole";

/// A disk of [`RECORDED_BYTES`] of zeros made at `file`, on virtio with the
/// serial `serial`, by which the machine names it, what the machine writes
/// to it `written`.
fn zeroed_disk(file: &Path, serial: &str, written: Written) -> Disk {
    std::fs::File::create(file)
        .and_then(|made| made.set_len(RECORDED_BYTES))
        .unwrap_or_else(|why| panic!("{}: {why}", file.display()));
    Disk {
        serial: Some(serial_number(serial)),
        written,
        ..beside(file, Bus::Virtio, 0)
    }
}

/// Where the machine names the disk of the serial `serial`.
fn by_serial(serial: &str) -> String {
    format!("/dev/disk/by-id/virtio-{serial}")
}

/// Roadmap M0.136, a pool's change (REQ-TEST-90; openzfs/zfs#20273): on
/// the pooled machine built in `at`, a pool made, changed act by act,
/// trimmed and exported on a disk whose writes the hypervisor records
/// beneath the machine, in the dm-log-writes format; then, on the next
/// start, the record replayed in the machine to each of its flushes, and
/// each point imported without force, scrubbed and read: the pool holds
/// its acts of the point before or more, whole, never neither, and its
/// scrub finds nothing wrong (`atomos-zfs`'s `tests/replayed.rs`, handed to
/// the machine and run there as root). The record is read and replayed by
/// atomos-qemu's own reader and replayer, the record's end held to the
/// disk the machine left.
///
/// # Panics
///
/// Where either start, either test or anything they hold fails.
pub(crate) fn changes_its_pool_whole_at_any_flush(at: &Path) {
    let log = at.join("recorded.log");
    let recorded = zeroed_disk(
        &at.join("recorded.img"),
        "ATOMOS-RECORDED",
        Written::Recorded { log: log.clone() },
    );
    let left = recorded.file.clone();
    let (machine, port, root, _) = super::started_on_its_pool_beside(at, None, &[recorded]);
    let tests = handed_tests(at, "atomos-zfs", &["--test", "replayed"], "replayed");
    let (ran, said) = run_where_zfs_is(
        (port, &root),
        &tests,
        &format!("ATOMOS_ZFS_RECORDED={} ", by_serial("ATOMOS-RECORDED")),
        &format!("--exact {CHANGED}"),
    );
    assert!(
        ran && said.contains("ZFS DEVICE") && said.contains("test result: ok. 1 passed"),
        "the pool was not changed on the recorded disk:\n{said}"
    );
    // Nothing is written to the disk after the pool's export: the record
    // is whole however QEMU ends.
    drop(machine);
    let again = at.join("replayed");
    std::fs::create_dir_all(&again).expect("a directory for the start that replays");
    let kept = |file: &Path, serial: &str| Disk {
        serial: Some(serial_number(serial)),
        written: Written::Discarded,
        ..beside(file, Bus::Virtio, 0)
    };
    let disks = [
        kept(&log, "ATOMOS-WRITE-LOG"),
        kept(&left, "ATOMOS-RECORDED-LEFT"),
        zeroed_disk(
            &again.join("replayed.img"),
            "ATOMOS-REPLAYED",
            Written::Kept,
        ),
        zeroed_disk(
            &again.join("imported.img"),
            "ATOMOS-IMPORTED",
            Written::Kept,
        ),
    ];
    let own = vault_secret(at, "machines/pooled/passphrase");
    let (machine, port) = super::started_in(
        at,
        (&again, "pooled"),
        &own,
        super::ORDINARY,
        (None, &[]),
        &disks,
    );
    let said = machine
        .until(&["TESTD summary"], Timeout::Boot.duration())
        .plain();
    nothing_failed_to_start(&said, &machine);
    root_logs_in(&machine, port, &root);
    let handed: Vec<String> = [
        "ATOMOS-WRITE-LOG",
        "ATOMOS-RECORDED-LEFT",
        "ATOMOS-REPLAYED",
        "ATOMOS-IMPORTED",
    ]
    .iter()
    .map(|serial| by_serial(serial))
    .collect();
    let (ran, said) = run_where_zfs_is(
        (port, &root),
        &tests,
        &format!("ATOMOS_ZFS_REPLAYED='{}' ", handed.join(" ")),
        &format!("--exact {REPLAYED} --nocapture"),
    );
    assert!(
        ran && said.contains("ZFS DEVICE") && said.contains("test result: ok. 1 passed"),
        "the pool replayed to a flush was not whole:\n{said}"
    );
    drop(machine);
}

/// The installer's test of a pool's disk in a refusal
/// (`attached::tests::a_disk_of_an_imported_pool_is_said_in_use_and_one_beside_it_free`).
const POOLED_SAID: &str =
    "attached::tests::a_disk_of_an_imported_pool_is_said_in_use_and_one_beside_it_free";

/// The setupserials review's finding 1, the coordinator's ruling 1 (a)
/// (roadmap M8.64): the pooled machine built in `at`, started beside the
/// disks of [`scratch_disks`], a pool of its OpenZFS imported on the second
/// of them -- whose device no mount table names -- and `atomos-installer`'s
/// test handed to it and run there as root: the refusal of a serial no disk
/// has says that disk in use, never to be written over, as the admission's
/// exclusive open finds it, and the first, which nothing holds, free. The
/// machine's own pool lies on a partition of the disk it starts from,
/// which has no serial, so no link of udev's names it by one: the refusal
/// offers it in no part. The pool destroyed after, however the test ended.
///
/// # Panics
///
/// Where the machine does not start, the pool is not made or destroyed,
/// or the test does not pass there, naming what was said.
pub(crate) fn installer_s_refusal_held_where_zfs_is(at: &Path) {
    let tests = handed_tests(at, "atomos-installer", &["--lib"], "atomos_installer");
    let (_machine, port, root, _) = started_on_its_pool_beside(at, None, &scratch_disks(at));
    let limit = Timeout::Scenario.duration().as_secs();
    let (pooled, beside) = (
        "/dev/disk/by-id/virtio-ATOMOS-SCRATCH-1",
        "/dev/disk/by-id/virtio-ATOMOS-SCRATCH-0",
    );
    let (ran, said) = handed_as(
        "root",
        port,
        &root,
        &format!(
            "test -c /dev/zfs && echo 'ZFS DEVICE' && \
             zpool create -o cachefile=none -O mountpoint=none offered {pooled} && \
             echo 'POOL IMPORTED' && cat > /root/atomos-installer-tests && \
             chmod 0700 /root/atomos-installer-tests && \
             {}ATOMOS_INSTALLER_POOLED='{pooled} {beside}' timeout {limit} \
             /root/atomos-installer-tests --exact {POOLED_SAID} --test-threads=1; \
             ended=$?; rm -f /root/atomos-installer-tests; \
             zpool destroy offered && echo 'POOL DESTROYED' || ended=1; exit $ended",
            tests.environment
        ),
        &tests.program,
    );
    assert!(
        ran && said.contains("ZFS DEVICE")
            && said.contains("POOL IMPORTED")
            && said.contains(&format!("test {POOLED_SAID} ... ok"))
            && said.contains("test result: ok. 1 passed")
            && said.contains("POOL DESTROYED"),
        "a disk of a pool imported was not said in use where /dev/zfs is:\n{said}"
    );
}
