// SPDX-License-Identifier: Apache-2.0

//! The memory read from a machine laid out under a directory, as the
//! kernel lays its files out.

use std::path::Path;

use atomos_syscall_process::control_group::Holding;

use super::account::tests::LAPTOP;
use super::breakdown::Part;
use super::{Error, MEMINFO, graphics, groups, read, stalled};
use crate::disk::tests::put;
use crate::inventory::Unread;

/// A group at the hierarchy's top holding `held` KiB, `kernel` of them
/// the kernel's for it, beside a page cache the kernel takes back.
fn group(root: &Path, name: &str, held: u64, kernel: u64) {
    let cache = 4096_u64;
    put(
        root,
        &format!("sys/fs/cgroup/{name}/memory.current"),
        format!("{}\n", (held + cache) << 10),
    );
    put(
        root,
        &format!("sys/fs/cgroup/{name}/memory.stat"),
        format!(
            "anon {}\nfile {}\nkernel {}\nshmem 0\nactive_file {}\ninactive_file 0\n\
             slab_reclaimable 1024\n",
            (held - kernel) << 10,
            cache << 10,
            (kernel << 10) + 1024,
            (cache << 10) - 1024,
        ),
    );
}

/// The laptop laid out: its account, its session's, services' and
/// manager's groups, its pressure stall information.
fn laptop(root: &Path) {
    put(root, MEMINFO, LAPTOP);
    group(root, "user.slice", 800_000, 45_000);
    group(root, "system.slice", 180_000, 14_000);
    group(root, "init.scope", 7_735, 1_000);
    // The hierarchy's own files, and a group without the controller.
    put(root, "sys/fs/cgroup/cgroup.procs", "1\n");
    put(root, "sys/fs/cgroup/dev-hugepages.mount/cgroup.procs", "");
    put(
        root,
        "proc/pressure/memory",
        "some avg10=0.00 avg60=0.00 avg300=0.00 total=1873645\n\
         full avg10=0.00 avg60=0.00 avg300=0.00 total=612307\n",
    );
}

/// Verifies: M22.828. Technique: scenario. Oracle: specification.
/// The laptop's memory read from its files -- the groups summed over the
/// hierarchy's top, the stalls -- makes the parts the breakdown reckons.
#[test]
fn the_laptop_s_memory_is_read_from_its_files() {
    let root = tempfile::tempdir().expect("a directory");
    laptop(root.path());
    let memory = read(root.path(), Some(32 << 30)).expect("read");
    assert_eq!(
        memory.readings.groups,
        Some(Holding {
            held: 987_735 << 10,
            kernel: 60_000 << 10,
        })
    );
    assert_eq!(memory.readings.graphics, None);
    assert_eq!(memory.readings.arc, None);
    // The totals the laid pressure file says, in microseconds.
    let stalled = memory.stalled.expect("stalls");
    assert_eq!(
        (stalled.some.as_micros(), stalled.full.as_micros()),
        (1_873_645, 612_307)
    );
    let breakdown = memory.breakdown();
    assert_eq!(breakdown.programs, Some(927_735 << 10));
    assert_eq!(
        breakdown
            .parts()
            .iter()
            .map(|(_, bytes)| bytes)
            .sum::<u64>(),
        32 << 30
    );
    assert_eq!(breakdown.parts()[0], (Part::Reserved, 1_059_720 << 10));
}

/// Verifies: M22.828. Technique: partition. Oracle: specification.
/// The graphics cards' drivers' memory is summed over the cards that say
/// it, a connector and a card without it passed over; a pool's cache is
/// read.
#[test]
fn the_cards_that_say_their_memory_are_summed_and_a_pool_s_cache_read() {
    let root = tempfile::tempdir().expect("a directory");
    laptop(root.path());
    assert_eq!(graphics(root.path()).expect("no cards"), None);
    put(
        root.path(),
        "sys/class/drm/card0/device/mem_info_gtt_used",
        "8388608\n",
    );
    put(root.path(), "sys/class/drm/card1/device/vendor", "0x8086\n");
    put(
        root.path(),
        "sys/class/drm/card0-eDP-1/device/mem_info_gtt_used",
        "1\n",
    );
    put(
        root.path(),
        "sys/class/drm/card/device/mem_info_gtt_used",
        "1\n",
    );
    put(
        root.path(),
        "sys/class/drm/renderD128/device/mem_info_gtt_used",
        "1\n",
    );
    put(
        root.path(),
        "sys/class/drm/card2/device/mem_info_gtt_used",
        "4096\n",
    );
    put(
        root.path(),
        crate::zfs::ARCSTATS,
        "name type data\nsize 4 300\nc_min 4 100\nc_max 4 1000\n",
    );
    let memory = read(root.path(), None).expect("read");
    assert_eq!(memory.readings.graphics, Some(8_388_608 + 4096));
    assert_eq!(
        memory.readings.arc.map(crate::zfs::Arc::shrinkable),
        Some(200)
    );
    put(
        root.path(),
        "sys/class/drm/card2/device/mem_info_gtt_used",
        "lots\n",
    );
    assert!(matches!(
        graphics(root.path()),
        Err(Unread::Malformed { .. })
    ));
}

/// Verifies: M22.828. Technique: partition. Oracle: specification.
/// A machine that keeps no stalls or has no groups says none; an account, a
/// group or a stall that does not read is said with its file.
#[test]
fn what_a_machine_does_not_say_is_none_and_what_does_not_read_is_said() {
    let root = tempfile::tempdir().expect("a directory");
    let error = read(root.path(), None).expect_err("no account");
    assert!(
        matches!(&error, Error::Unread(Unread::File { .. })),
        "{}",
        atomos_error::said(&error)
    );
    put(root.path(), MEMINFO, "MemTotal:       1 kB\n");
    let error = read(root.path(), None).expect_err("no whole account");
    assert!(
        atomos_error::said(&error).contains("is no account of the memory"),
        "{}",
        atomos_error::said(&error)
    );
    put(root.path(), MEMINFO, LAPTOP);
    let bare = read(root.path(), None).expect("read");
    assert_eq!((bare.readings.groups, bare.stalled), (None, None));
    assert_eq!(stalled(root.path()).expect("none"), None);
    put(
        root.path(),
        "proc/pressure/memory",
        "some avg10=0.00 avg60=0.00 avg300=0.00 total=1\n",
    );
    assert!(matches!(
        stalled(root.path()),
        Err(Unread::Malformed { .. })
    ));
    put(
        root.path(),
        "proc/pressure/memory",
        "some avg10=0.00 avg60=0.00 avg300=0.00 total=1\n\
         full avg10=0.00 avg60=0.00 avg300=0.00 total=2\n",
    );
    group(root.path(), "system.slice", 10, 1);
    // A group that went between its two files holds none.
    put(
        root.path(),
        "sys/fs/cgroup/gone.scope/memory.current",
        "4096\n",
    );
    assert_eq!(
        groups(root.path()).expect("read"),
        Some(Holding {
            held: 10 << 10,
            kernel: 1 << 10
        })
    );
    put(
        root.path(),
        "sys/fs/cgroup/system.slice/memory.stat",
        "anon 1\n",
    );
    let error = groups(root.path()).expect_err("no stat");
    assert!(
        matches!(&error, Error::Group(_)),
        "{}",
        atomos_error::said(&error)
    );
}
