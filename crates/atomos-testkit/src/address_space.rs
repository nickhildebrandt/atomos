// SPDX-License-Identifier: Apache-2.0

//! A test's work in a process of its own whose address space is bounded:
//! where the work takes memory without end -- a library's loop that raises
//! its working precision forever, as MPC's inverse sine does on the unit
//! hyperbola, which took 214 GiB of a build VM and its gate with it -- it
//! ends that process at the bound, not the machine at the machine's, and
//! the test that started it says how it ended.
//!
//! The test starts its own binary again for itself [`alone`], with a
//! variable set that it finds in that process, and there it does its work
//! after it has [`bound`] the address space: by a room beyond what the
//! process has mapped by then -- its program, its libraries, its threads'
//! stacks and arenas -- so that the room is the work's own, whatever the
//! build maps (a build measured for coverage maps more). What the work had
//! begun last, written before it began, is the test's to say with the end.
//!
//! The process allocates from the C library's one main arena alone
//! ([`ONE_ARENA`]): the test harness runs a test on a thread of its own,
//! and glibc gives such a thread an arena of its own, reserving its 64 MiB
//! whole when the thread first allocates -- before the bound -- and growing
//! into that reservation by `mprotect`, which the address space's limit
//! does not hold. The main arena grows by `brk` and `mmap`, which it
//! holds, so that every allocation of the work counts against its room.

use std::ffi::OsStr;
use std::process::Output;

use atomos_syscall_process::Errno;
use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit, setrlimit};

use crate::run::{Error, Run};
use crate::timeout::Timeout;

/// The C library's setting that [`alone`] starts the process with: one
/// arena for every thread, the main one (glibc's `glibc.malloc.arena_max`).
pub const ONE_ARENA: (&str, &str) = ("GLIBC_TUNABLES", "glibc.malloc.arena_max=1");

/// This test binary run for the test `test` alone, on one thread, with
/// `variable` set to `value`, its allocations from one arena
/// ([`ONE_ARENA`]) and its output not held back by the test harness, to
/// its end within `within` of its own time: what it said on both its
/// streams together, as a terminal shows them, and its status.
///
/// # Errors
///
/// As [`Run::output`]: the binary could not be started, or had not ended
/// within its time.
///
/// # Panics
///
/// Where the binary ran no test or more than one: a test name it holds no
/// test of would let it end well having done nothing.
pub fn alone(
    test: &str,
    variable: &str,
    value: impl AsRef<OsStr>,
    within: Timeout,
) -> Result<Output, Error> {
    // The kernel's name of this process's own executable, whatever path
    // started it.
    let output = Run::new("/proc/self/exe")
        .args(["--exact", test, "--test-threads=1", "--nocapture"])
        .env(variable, value)
        .env(ONE_ARENA.0, ONE_ARENA.1)
        .timeout(within)
        .stderr_to_stdout()
        .output()?;
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(
        said.lines().any(|line| line == "running 1 test"),
        "{test} ran as no test of its binary's, or as several: {said}"
    );
    Ok(output)
}

/// Why an address space was not bounded: a test that meets it is to fail,
/// never to run unbounded.
#[derive(Debug, thiserror::Error)]
pub enum Unbounded {
    /// `/proc/self/status` could not be read.
    #[error("/proc/self/status could not be read")]
    Unread(#[source] std::io::Error),
    /// `/proc/self/status` said no `VmSize`.
    #[error("/proc/self/status says no VmSize")]
    NoSize,
    /// The kernel refused to say or to set the limit: a hard limit below
    /// the one asked for.
    #[error("the address space's limit could not be read or set")]
    Refused(#[source] Errno),
}

/// This process's address space bounded, its soft limit, by `room` bytes
/// beyond what it maps now (`VmSize` of `/proc/self/status`), its hard
/// limit kept: a mapping, an allocation among them, that would pass it is
/// refused, and GMP, the C library or Rust's allocator end the process. A
/// limit already lower -- the soft one a caller set, as `prlimit` sets it
/// around a hunt, or the hard one -- is kept: the bound never loosens one.
///
/// # Errors
///
/// [`Unbounded`]: `/proc/self/status` unread or without a size, or the
/// limit refused.
pub fn bound(room: u64) -> Result<(), Unbounded> {
    bound_by(std::fs::read_to_string("/proc/self/status"), room)
}

/// [`bound`] of the status read.
fn bound_by(status: Result<String, std::io::Error>, room: u64) -> Result<(), Unbounded> {
    let mapped = mapped(&status.map_err(Unbounded::Unread)?).ok_or(Unbounded::NoSize)?;
    let before = getrlimit(Resource::AddressSpace).map_err(Unbounded::Refused)?;
    setrlimit(
        Resource::AddressSpace,
        tightened(before, mapped.saturating_add(room)),
    )
    .map_err(Unbounded::Refused)
}

/// The limits `before` with the soft one at most `ceiling`, never above
/// either limit it had (`None` is no limit), the hard one kept.
fn tightened(before: Rlimit, ceiling: u64) -> Rlimit {
    let current = [before.current, before.maximum]
        .into_iter()
        .flatten()
        .fold(ceiling, u64::min);
    Rlimit {
        current: Some(current),
        maximum: before.maximum,
    }
}

/// The bytes a process maps, from its `/proc/<pid>/status`: its `VmSize`
/// line, in KiB.
fn mapped(status: &str) -> Option<u64> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmSize:"))
        .and_then(|size| size.trim().strip_suffix("kB"))
        .and_then(|size| size.trim().parse::<u64>().ok())
        .and_then(|kibibytes| kibibytes.checked_mul(1024))
}

#[cfg(test)]
mod tests {
    use std::os::unix::process::ExitStatusExt;

    use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit, setrlimit};

    use super::{Timeout, Unbounded, alone, bound, bound_by, mapped, tightened};

    /// The signal `abort` raises.
    const SIGABRT: i32 = 6;

    /// The variable that makes this binary the bounded process of
    /// [`an_allocation_beyond_the_room_ends_the_bounded_process_alone`].
    const BOUNDED: &str = "ATOMOS_TESTKIT_ADDRESS_SPACE_ROOM";

    /// The variable that makes this binary the process of
    /// [`a_hard_limit_below_the_room_is_kept_and_bounds`] whose hard limit
    /// is lowered first.
    const HARD_BELOW: &str = "ATOMOS_TESTKIT_ADDRESS_SPACE_HARD_BELOW";

    /// The variable that makes this binary the bounded process of
    /// [`an_allocation_of_the_test_s_thread_is_held_to_the_room`].
    const THREAD: &str = "ATOMOS_TESTKIT_ADDRESS_SPACE_THREAD";

    /// Verifies: roadmap M12.112. Technique: boundary. Oracle: specification.
    ///
    /// In the process [`alone`] starts, the test's own thread -- where a
    /// test's work runs -- is held to the room: 24 MiB asked of a room of
    /// 16 MiB is refused after a freed buffer of 30 MiB has raised the C
    /// library's threshold for mapping a buffer apart, so that the 24 MiB
    /// would come from an arena, which a thread's own would grow unheld
    /// inside the 64 MiB it reserved before the bound.
    #[test]
    fn an_allocation_of_the_test_s_thread_is_held_to_the_room() {
        if std::env::var_os(THREAD).is_some() {
            drop(std::hint::black_box(vec![1u8; 30 << 20]));
            bound(16 << 20).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let mut past: Vec<u8> = Vec::new();
            let refused = past.try_reserve_exact(24 << 20).is_err();
            println!("PAST THE ROOM REFUSED {refused}");
            return;
        }
        let output = alone(
            "address_space::tests::an_allocation_of_the_test_s_thread_is_held_to_the_room",
            THREAD,
            "1",
            Timeout::Start,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let said = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{}: {said}", output.status);
        assert!(said.contains("PAST THE ROOM REFUSED true"), "{said}");
    }

    /// Verifies: roadmap M12.112. Technique: decision-table. Oracle: specification.
    ///
    /// The soft limit is the ceiling asked for, or the lower of the limits
    /// already set, soft or hard; none set is no lower one.
    #[test]
    fn the_soft_limit_is_the_lowest_of_the_ceiling_and_the_limits_set() {
        let limits = |current, maximum| Rlimit { current, maximum };
        for (before, ceiling, soft) in [
            (limits(None, None), 100, 100),
            (limits(Some(500), None), 100, 100),
            (limits(Some(50), None), 100, 50),
            (limits(None, Some(80)), 100, 80),
            (limits(Some(90), Some(80)), 100, 80),
            (limits(Some(60), Some(80)), 100, 60),
        ] {
            let after = tightened(before, ceiling);
            assert_eq!(after.current, Some(soft), "{before:?} and {ceiling}");
            assert_eq!(after.maximum, before.maximum, "{before:?}");
        }
    }

    /// Verifies: roadmap M12.112. Technique: boundary. Oracle: specification.
    ///
    /// In the process [`alone`] starts, whose hard limit is first lowered
    /// to 64 MiB beyond what it maps, a bound of a whole GiB of room is
    /// had, at that hard limit -- as `prlimit --as=N:N` sets it around a
    /// hunt -- where the kernel refuses a soft limit above the hard one.
    #[test]
    fn a_hard_limit_below_the_room_is_kept_and_bounds() {
        if std::env::var_os(HARD_BELOW).is_some() {
            let status = std::fs::read_to_string("/proc/self/status")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let hard = mapped(&status).map(|size| size + (64 << 20));
            setrlimit(
                Resource::AddressSpace,
                Rlimit {
                    current: hard,
                    maximum: hard,
                },
            )
            .unwrap_or_else(|errno| panic!("{}", atomos_error::said(&errno)));
            bound(1 << 30).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let after = getrlimit(Resource::AddressSpace)
                .unwrap_or_else(|errno| panic!("{}", atomos_error::said(&errno)));
            println!(
                "SOFT AT HARD {}",
                after.current == hard && after.maximum == hard
            );
            return;
        }
        let output = alone(
            "address_space::tests::a_hard_limit_below_the_room_is_kept_and_bounds",
            HARD_BELOW,
            "1",
            Timeout::Start,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let said = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{}: {said}", output.status);
        assert!(said.contains("SOFT AT HARD true"), "{said}");
    }

    /// Verifies: roadmap M12.112. Technique: boundary. Oracle: specification.
    ///
    /// The size is read from the `VmSize` line, in KiB, whatever the lines
    /// around it; a status without one says no size.
    #[test]
    fn the_size_mapped_is_the_vmsize_line_in_bytes() {
        let status = "Name:\ttest\nVmPeak:\t  9000 kB\nVmSize:\t    8192 kB\nVmRSS:\t 100 kB\n";
        assert_eq!(mapped(status), Some(8192 * 1024));
        assert_eq!(mapped("Name:\ttest\nVmRSS:\t 100 kB\n"), None);
    }

    /// Verifies: roadmap M12.112. Technique: error guessing. Oracle: specification.
    ///
    /// A status that could not be read, or says no size, bounds nothing and
    /// says why.
    #[test]
    fn a_status_unread_or_without_a_size_is_said_and_bounds_nothing() {
        let unread = bound_by(Err(std::io::Error::other("gone")), 1 << 20);
        assert!(matches!(unread, Err(Unbounded::Unread(_))), "{unread:?}");
        let sizeless = bound_by(Ok("Name:\ttest\n".to_owned()), 1 << 20);
        assert!(matches!(sizeless, Err(Unbounded::NoSize)), "{sizeless:?}");
    }

    /// Verifies: roadmap M12.112. Technique: partition. Oracle: specification.
    ///
    /// A name the binary holds no test of runs no test, which is no end
    /// of the work, and is said so.
    #[test]
    #[should_panic(expected = "ran as no test of its binary's")]
    fn a_name_of_no_test_runs_none_and_is_said_so() {
        drop(alone("no_such_test", BOUNDED, "1", Timeout::Start));
    }

    /// Verifies: roadmap M12.112. Technique: boundary. Oracle: specification.
    ///
    /// In the process [`alone`] starts, bounded to 64 MiB of room, a
    /// buffer of 16 MiB is had and one of 256 MiB refused -- the C
    /// library's `malloc` answers no memory, as GMP's allocator meets it --
    /// and an allocation beyond the room that cannot be refused aborts the
    /// process, as GMP aborts on it; the test that started it reads that
    /// end, by `SIGABRT`, and what the process said before it.
    #[test]
    fn an_allocation_beyond_the_room_ends_the_bounded_process_alone() {
        if std::env::var_os(BOUNDED).is_some() {
            bound(64 << 20).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let mut within: Vec<u8> = Vec::new();
            let had = within.try_reserve_exact(16 << 20).is_ok();
            let mut beyond: Vec<u8> = Vec::new();
            let refused = beyond.try_reserve_exact(256 << 20).is_err();
            println!("WITHIN {had} BEYOND REFUSED {refused}");
            drop(std::hint::black_box(vec![1u8; 256 << 20]));
            return;
        }
        let output = alone(
            "address_space::tests::an_allocation_beyond_the_room_ends_the_bounded_process_alone",
            BOUNDED,
            "1",
            Timeout::Start,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let said = String::from_utf8_lossy(&output.stdout);
        assert_eq!(
            output.status.signal(),
            Some(SIGABRT),
            "{}: {said}",
            output.status
        );
        assert!(said.contains("WITHIN true BEYOND REFUSED true"), "{said}");
    }
}
