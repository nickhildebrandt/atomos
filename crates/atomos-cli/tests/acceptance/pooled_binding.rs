// SPDX-License-Identifier: Apache-2.0

//! `atomos-zfs`'s and `atomos-pools-model`'s own tests, handed to the pooled
//! machine and run there as root, where `/dev/zfs` is: what of their
//! binding and their look before a write only a machine with ZFS shows.
//! And `atomos-installer`'s one test of a pool's disk said in use, which
//! only a pool imported shows.

use std::path::Path;

use atomos_testkit::timeout::Timeout;

use super::super::login::handed_as;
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
/// and RAIDZ laid out as `zpool create` lays it out. Built for the host by
/// cargo, beneath `at`, and handed to the machine on standard input.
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
