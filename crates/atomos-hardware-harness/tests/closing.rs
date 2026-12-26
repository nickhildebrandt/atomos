// SPDX-License-Identifier: Apache-2.0

//! A lid's closing split by the harness as `lid` splits each (decision
//! 0263, amended 2026-12-26).
//!
//! `fixtures/closing/fast.trace` is a closing as fast as the test laptop's
//! usual ones -- 51 to 82 ms in round r9, of 2026-12-26 -- written in the
//! kernel's format for each event the recorder enables (Linux 6.12's
//! `cgroup.h`, `sched.h`, `power.h` and `trace_stack_print`), with the
//! person's slice as the lidfreeze study found it at a closing: root's
//! lingering manager, the compositor's session, the session manager, and
//! the person's manager with the Files service and PipeWire under it. It is
//! constructed, not recorded: no closing has been recorded with these
//! events yet. Its Files service waits out an `fsync` and freezes last;
//! the devices' suspend takes 80 ms after the processes' freeze.
//!
//! `fixtures/resume/lid.trace` is the laptop's lid cycle of 2026-12-23
//! (measurement 0336), recorded before the recorder recorded a closing: its
//! phases are not split, the step they lack named, and the sleep after its
//! entry is measured all the same.

use atomos_hardware_harness::closing::{self, Last, Suspend, Synced, Unsplit};
use atomos_hardware_harness::machine::Machine;
use atomos_hardware_harness::resume::trace;

/// The fast closing.
const FAST: &str = include_str!("fixtures/closing/fast.trace");

/// The lid closed, on the wall clock: 325 s of the fixture's boot clock.
const CLOSED: i64 = 1_798_022_808_001_988_000;

#[test]
fn a_fast_closing_is_split_into_four_phases_that_together_are_the_closing() {
    let trace = trace::read(FAST).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!((trace.kept, trace.lost()), (40, 0));
    let whole = closing::split(&trace, CLOSED)
        .unwrap_or_else(|unsplit| panic!("{}", atomos_error::said(&unsplit)));
    // The sleep after its entry: the file systems' sync, the processes'
    // freeze and the devices' suspend, to the machine's.
    assert_eq!(
        whole.suspend,
        Suspend {
            to_machine: Some(85_266_000),
            synced: Synced::Took(65_000)
        }
    );
    let split = whole
        .phases
        .clone()
        .unwrap_or_else(|unsplit| panic!("{}", atomos_error::said(&unsplit)));
    assert_eq!(split.phases, [41_312_000, 13_709_000, 1_402_000, 1_511_000]);
    assert_eq!(split.whole(), 57_934_000);
    // PID 1 wrote the slice's own freeze last, after every member's.
    assert_eq!(split.slice_written, 160_000);
    assert_eq!(split.own(), 56_423_000);
    assert_eq!(
        split.last,
        Last {
            path:
                "/user.slice/user-40907.slice/user@40907.service/app.slice/app-atomos-files.service"
                    .to_owned(),
            after: 1_400_000,
            pid: 2290,
        }
    );
    assert_eq!(
        split
            .sleepers
            .iter()
            .map(|sleeper| (
                sleeper.pid,
                sleeper.sleeps,
                sleeper.last,
                sleeper.stack.len()
            ))
            .collect::<Vec<_>>(),
        [(2290, 2, 890_000, 11)]
    );
    // Said for a machine on which the Files service still runs, from the
    // machine's own root and mount namespace, and whose image defines each
    // unit of its group.
    let directory = tempfile::tempdir().expect("a directory");
    let machine = Machine::under(directory.path());
    for unit in [
        "/usr/lib/systemd/system/user.slice",
        "/usr/lib/systemd/system/user@.service",
        "/usr/lib/systemd/user/app.slice",
        "/usr/lib/systemd/user/app-atomos-files.service",
    ] {
        std::fs::create_dir_all(machine.path(unit).parent().expect("a directory"))
            .expect("laid out");
        machine.write(unit, "[Unit]\n").expect("written");
    }
    std::fs::create_dir_all(machine.path("/proc/2290")).expect("laid out");
    std::os::unix::fs::symlink("/usr/bin/atomos-files", machine.path("/proc/2290/exe"))
        .expect("linked");
    std::os::unix::fs::symlink("/", machine.path("/proc/2290/root")).expect("linked");
    for process in ["/proc/1", "/proc/2290"] {
        std::fs::create_dir_all(machine.path(&format!("{process}/ns"))).expect("laid out");
        std::os::unix::fs::symlink(
            "mnt:[4026531841]",
            machine.path(&format!("{process}/ns/mnt")),
        )
        .expect("linked");
    }
    assert_eq!(
        whole.said(&machine),
        "exec 41.3 ms, request 13.7 ms, freeze 1.4 ms, entry 1.5 ms, 57.9 ms from the lid to \
         suspend_enter, 56.4 ms of it the closing's own to the slice frozen; suspend 85.2 ms \
         from suspend_enter to machine_suspend, the kernel's sync of the file systems 0.0 ms in \
         it; 143.2 ms from the lid to machine_suspend; PID 1 wrote the slice's own freeze 0.1 \
         ms after its first; the last control group to freeze was \
         /user.slice/user-40907.slice/user@40907.service/app.slice/app-atomos-files.service, \
         1.4 ms after the first write, its last task atomos-files (pid 2290); in it 1 task \
         went into an uninterruptible sleep from the lid to the slice frozen: atomos-files \
         (pid 2290) 2 times, the last 0.8 ms after the first write, its stack innermost \
         first: io_schedule, folio_wait_bit_common, folio_wait_writeback, \
         __filemap_fdatawait_range, file_write_and_wait_range, ext4_sync_file"
    );
}

#[test]
fn the_laptop_s_lid_cycle_recorded_without_the_closing_s_events_still_measures_its_sleep() {
    let trace = trace::read(include_str!("fixtures/resume/lid.trace"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // Closed at the cycle's first mark: its phases lack systemd-sleep's
    // start, named; the sleep after its entry is the kernel's own steps,
    // which the resume's events hold -- 489 ms to the machine's suspend,
    // the sync 64 us of it.
    let whole = closing::split(&trace, 1_798_022_814_439_374_482)
        .unwrap_or_else(|unsplit| panic!("{}", atomos_error::said(&unsplit)));
    assert_eq!(
        whole.phases,
        Err(Unsplit::Missing(
            "start of systemd-sleep before suspend_enter"
        ))
    );
    assert_eq!(
        whole.suspend,
        Suspend {
            to_machine: Some(489_494_000),
            synced: Synced::Took(64_000)
        }
    );
}
