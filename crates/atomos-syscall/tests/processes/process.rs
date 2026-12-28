// SPDX-License-Identifier: Apache-2.0

//! `atomos_syscall::process` in a process of its own: what is the whole
//! process's -- its mask, its session, its limits, its working directory,
//! its program, whether it may be dumped, its signals -- changed in a child,
//! where no thread of the test's sees it change.

use std::os::unix::fs::MetadataExt as _;

use atomos_error::said;
use atomos_syscall::fs::Mode;
use atomos_syscall::process::{
    ChildStatus, SignalSet, block_signals, chdir, dumpable, execv, geteuid, getpid, set_dumpable,
    set_mapped_allocation_threshold, set_transparent_huge_pages_disabled, setsid, sigwait,
    transparent_huge_pages_disabled, umask,
};
use atomos_syscall_process::Errno;
use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit, limit_of, prlimit, setrlimit};
use atomos_syscall_process::process::{Pid, Signal, kill_process};
use atomos_test_harness::Failed;
use atomos_testkit::timeout::Timeout;

use crate::{DIRECTORY, Part, Start, Test, check, ran, the_test_s_directory, why};

/// The topic's tests.
pub(crate) const TESTS: &[Test] = &[
    Test {
        name: "the_mask_is_set_and_the_one_before_handed_back",
        body: the_mask_is_set_and_the_one_before_handed_back,
    },
    Test {
        name: "a_session_of_its_own_is_had_once",
        body: a_session_of_its_own_is_had_once,
    },
    Test {
        name: "a_limit_is_read_lowered_and_raised_again",
        body: a_limit_is_read_lowered_and_raised_again,
    },
    Test {
        name: "the_working_directory_is_changed_in_a_process_of_its_own",
        body: the_working_directory_is_changed_in_a_process_of_its_own,
    },
    Test {
        name: "a_program_is_become_and_a_missing_one_said",
        body: a_program_is_become_and_a_missing_one_said,
    },
    Test {
        name: "a_process_made_undumpable_says_so_and_its_proc_entry_is_root_s",
        body: a_process_made_undumpable_says_so_and_its_proc_entry_is_root_s,
    },
    Test {
        name: "root_is_the_namespace_s_own_where_it_maps_one_and_the_overflow_id_elsewhere",
        body: root_is_the_namespace_s_own_where_it_maps_one_and_the_overflow_id_elsewhere,
    },
    Test {
        name: "the_limits_of_memory_a_file_a_dump_processor_time_the_stack_data_and_processes_are_lowered",
        body: the_limits_of_memory_a_file_a_dump_processor_time_the_stack_data_and_processes_are_lowered,
    },
    Test {
        name: "a_blocked_signal_waits_for_sigwait",
        body: a_blocked_signal_waits_for_sigwait,
    },
    Test {
        name: "a_child_part_s_panic_fails_its_test_with_its_place_and_words",
        body: a_child_part_s_panic_fails_its_test_with_its_place_and_words,
    },
    Test {
        name: "a_process_kept_off_huge_pages_says_so_and_its_status_shows_it",
        body: a_process_kept_off_huge_pages_says_so_and_its_status_shows_it,
    },
    Test {
        name: "a_large_allocation_freed_goes_back_to_the_kernel_with_the_threshold_fixed",
        body: a_large_allocation_freed_goes_back_to_the_kernel_with_the_threshold_fixed,
    },
    Test {
        name: "a_locked_memory_limit_is_set_read_back_and_held_to",
        body: a_locked_memory_limit_is_set_read_back_and_held_to,
    },
];

/// The topic's child parts.
pub(crate) const PARTS: &[Part] = &[
    Part {
        name: "memory_lock_lowered",
        run: memory_lock_lowered,
    },
    Part {
        name: "mask_set",
        run: mask_set,
    },
    Part {
        name: "session_had",
        run: session_had,
    },
    Part {
        name: "limit_lowered",
        run: limit_lowered,
    },
    Part {
        name: "directory_changed",
        run: directory_changed,
    },
    Part {
        name: "true_become",
        run: true_become,
    },
    Part {
        name: "shell_become",
        run: shell_become,
    },
    Part {
        name: "undumpable",
        run: undumpable,
    },
    Part {
        name: "limits_lowered",
        run: limits_lowered,
    },
    Part {
        name: "signal_awaited",
        run: signal_awaited,
    },
    Part {
        name: "panicking",
        run: panicking,
    },
    Part {
        name: "huge_pages_kept_off",
        run: huge_pages_kept_off,
    },
    Part {
        name: "threshold_fixed",
        run: threshold_fixed,
    },
    Part {
        name: "threshold_raised",
        run: threshold_raised,
    },
];

/// Technique: state transition (a mask set, then the one before put back);
/// oracle: umask(2) -- it sets the mask and returns the previous one.
fn the_mask_is_set_and_the_one_before_handed_back() -> Result<(), Failed> {
    // In a child: the mask is the process's, and the test's threads
    // make files.
    ran("mask_set", Start::bare())?.passed()
}

fn mask_set() -> Result<(), String> {
    let before = umask(Mode::from_raw_mode(0o027));
    let set = umask(before).as_raw_mode();
    check(set == 0o027, || format!("the mask was {set:#o}"))
}

/// Technique: state transition (no session of its own, then one, then
/// asked again); oracle: setsid(2) -- the caller becomes the leader of a
/// new session whose ID is its own, and `EPERM` for a process group leader,
/// which it then is.
fn a_session_of_its_own_is_had_once() -> Result<(), Failed> {
    ran("session_had", Start::bare())?.passed()
}

fn session_had() -> Result<(), String> {
    let session = setsid();
    let own = getpid();
    check(session.is_ok() && session == own, || {
        format!("{session:?} of {own:?}")
    })?;
    let again = setsid();
    check(again == Err(Errno::PERM), || format!("again: {again:?}"))
}

/// Technique: state transition (read, lowered, raised again) and boundary
/// (a soft limit above the hard one); oracle: getrlimit(2) -- `prlimit`
/// hands back the limit before, `EINVAL` for a soft limit above the hard
/// one -- and that another process's limit is set by its ID.
fn a_limit_is_read_lowered_and_raised_again() -> Result<(), Failed> {
    ran("limit_lowered", Start::bare())?.passed()?;
    let mut child = atomos_testkit::run::command("/bin/sleep")
        .arg("60")
        .spawn()
        .map_err(|error| format!("started: {}", said(&error)))?;
    let set = Pid::from_child(child.id())
        .ok_or(Errno::INVAL)
        .and_then(|pid| {
            let limit = getrlimit(Resource::Nofile)?;
            // A child's limit is read as its parent gave it, and read alone.
            let read = limit_of(pid, Resource::Nofile)?;
            prlimit(Some(pid), Resource::Nofile, limit).map(|_| read == limit)
        });
    child
        .kill()
        .map_err(|error| format!("killed: {}", said(&error)))?;
    atomos_testkit::run::reaped(&mut child, Timeout::Answer)
        .map_err(|error| format!("waited: {}", said(&error)))?;
    assert_eq!(set, Ok(true));
    Ok(())
}

fn limit_lowered() -> Result<(), String> {
    let read = || getrlimit(Resource::Nofile).map_err(|error| format!("read: {}", said(&error)));
    let limit = read()?;
    let lowered = Rlimit {
        current: Some(64),
        maximum: limit.maximum,
    };
    setrlimit(Resource::Nofile, lowered).map_err(|error| format!("lowered: {}", said(&error)))?;
    let now = read()?;
    check(now == lowered, || format!("lowered to {now:?}"))?;
    let before = prlimit(None, Resource::Nofile, limit);
    check(before == Ok(lowered), || format!("raised from {before:?}"))?;
    let now = read()?;
    check(now == limit, || format!("raised to {now:?}"))?;
    // A soft limit above the hard one is refused.
    let above = setrlimit(
        Resource::Nofile,
        Rlimit {
            current: None,
            maximum: limit.maximum,
        },
    );
    check(above == Err(Errno::INVAL), || format!("above: {above:?}"))
}

/// Technique: partition (a directory there, one not); oracle: chdir(2) --
/// the working directory becomes the path, `ENOENT` for one not there --
/// read back by getcwd(3).
fn the_working_directory_is_changed_in_a_process_of_its_own() -> Result<(), Failed> {
    let directory = tempfile::tempdir().map_err(|error| said(&error))?;
    let start = Start::bare().set(DIRECTORY, directory.path().to_string_lossy());
    ran("directory_changed", start)?.passed()
}

fn directory_changed() -> Result<(), String> {
    let path = the_test_s_directory()?;
    chdir(&path).map_err(|error| format!("changed: {}", said(&error)))?;
    let now = std::env::current_dir().map_err(|error| format!("read back: {}", said(&error)))?;
    check(now == path, || format!("now {}", now.display()))?;
    let missing = chdir("/nonexistent/atomos");
    check(missing == Err(Errno::NOENT), || format!("{missing:?}"))
}

/// Technique: partition (a program there, with arguments; one not there);
/// oracle: execve(2) -- the process becomes the program, which ends it as
/// the program ends, and `ENOENT` for a path that is not there.
///
/// Verifies: SC-9
#[expect(
    clippy::disallowed_methods,
    reason = "execv, which the test asks for a missing program to see it said (ci/owners.tsv)"
)]
fn a_program_is_become_and_a_missing_one_said() -> Result<(), Failed> {
    ran("true_become", Start::bare())?.passed()?;
    let ended = ran("shell_become", Start::bare())?;
    assert_eq!(
        ended.status,
        ChildStatus::Exited(7),
        "its arguments reached it: {}",
        ended.said
    );
    assert_eq!(execv(c"/nonexistent/atomos", &[c"atomos"]), Errno::NOENT);
    Ok(())
}

#[expect(
    clippy::disallowed_methods,
    reason = "execv, which this child runs to become a program (ci/owners.tsv)"
)]
fn true_become() -> Result<(), String> {
    // /bin/true ran and ended well, or this says why not.
    let error = execv(c"/bin/true", &[c"true"]);
    Err(format!("/bin/true: {}", said(&error)))
}

#[expect(
    clippy::disallowed_methods,
    reason = "execv, which this child runs to become a program with its arguments (ci/owners.tsv)"
)]
fn shell_become() -> Result<(), String> {
    let error = execv(c"/bin/sh", &[c"sh", c"-c", c"exit 7"]);
    Err(format!("/bin/sh: {}", said(&error)))
}

/// Technique: state transition (dumpable, then not); oracle: prctl(2)'s
/// `PR_SET_DUMPABLE` and proc(5) -- the files of a process that is not
/// dumpable are owned by root.
fn a_process_made_undumpable_says_so_and_its_proc_entry_is_root_s() -> Result<(), Failed> {
    use linux_raw_sys::prctl as kernel;
    assert_eq!(
        libc::PR_GET_DUMPABLE.cast_unsigned(),
        kernel::PR_GET_DUMPABLE
    );
    assert_eq!(
        libc::PR_SET_DUMPABLE.cast_unsigned(),
        kernel::PR_SET_DUMPABLE
    );
    ran("undumpable", Start::bare())?.passed()
}

fn undumpable() -> Result<(), String> {
    let map = std::fs::read_to_string("/proc/self/uid_map")
        .map_err(|error| format!("the namespace's user map: {}", said(&error)))?;
    let root = root_as_seen(&map, overflow_uid()?);
    let user = geteuid().as_raw();
    // Dumpable, the process's entry is its user's; undumpable, root's as
    // its namespace shows root. Where the user is not that root -- every
    // run but one as its namespace's root -- the first owner is the
    // breaker of the second: an entry that is not root's.
    let owner = || {
        std::fs::metadata("/proc/self/fd")
            .map(|status| status.uid())
            .map_err(|error| format!("/proc/self/fd: {}", said(&error)))
    };
    let first = owner()?;
    check(first == user, || {
        format!("/proc/self/fd is {first}'s, not the user {user}'s")
    })?;
    let before = dumpable();
    check(before == Ok(true), || format!("before: {before:?}"))?;
    set_dumpable(false).map_err(|error| format!("set: {}", said(&error)))?;
    let after = dumpable();
    check(after == Ok(false), || format!("after: {after:?}"))?;
    // Its own /proc entry is root's now, as its namespace shows root.
    let then = owner()?;
    check(then == root, || {
        format!("/proc/self/fd is {then}'s, root as seen {root} ({map})")
    })
}

/// Whom the kernel makes the owner of an undumpable process's `/proc`
/// entries, as a process of the user namespace whose map is `uid_map`
/// sees it, where that is the namespace the process's program was
/// started in (proc(5), `PR_SET_DUMPABLE`; `user_namespaces(7)`): the
/// namespace's own root, where the map holds it; else the initial
/// namespace's root, shown as the overflow ID, `overflow`, as every
/// unmapped ID is. A namespace that maps the initial root without its
/// own is one only a privileged process makes, and is not modelled.
fn root_as_seen(uid_map: &str, overflow: u32) -> u32 {
    let maps_its_root = uid_map.lines().any(|extent| {
        let mut fields = extent.split_whitespace();
        fields.next() == Some("0") && fields.nth(1).is_some_and(|count| count != "0")
    });
    if maps_its_root { 0 } else { overflow }
}

/// The ID the kernel shows for one a namespace does not map
/// (`/proc/sys/kernel/overflowuid`, `user_namespaces(7)`).
fn overflow_uid() -> Result<u32, String> {
    let read = std::fs::read_to_string("/proc/sys/kernel/overflowuid")
        .map_err(|error| format!("the overflow ID: {}", said(&error)))?;
    read.trim()
        .parse()
        .map_err(|_| format!("the overflow ID {read:?} is no number"))
}

/// Technique: partition (a namespace that maps its own root, one that
/// does not, one not mapped yet); oracle: `user_namespaces(7)`.
fn root_is_the_namespace_s_own_where_it_maps_one_and_the_overflow_id_elsewhere()
-> Result<(), Failed> {
    // The initial namespace, and one of a range of subordinate IDs whose
    // root is its maker: their own root.
    assert_eq!(root_as_seen("         0          0 4294967295\n", 65534), 0);
    assert_eq!(root_as_seen("0 1000 1\n1 100000 65536\n", 65534), 0);
    // One that maps its maker alone, as a gate's network of a binary's
    // own does: the overflow ID, as the kernel reads it.
    assert_eq!(
        root_as_seen("      1000       1000          1\n", 65534),
        65534
    );
    assert_eq!(root_as_seen("1000 1000 1\n", 4242), 4242);
    // A namespace whose map is not written yet maps nothing.
    let unwritten = root_as_seen("", 65534);
    if unwritten == 65534 {
        Ok(())
    } else {
        Err(format!("an unwritten map's root is {unwritten}, not the overflow ID").into())
    }
}

/// Technique: state transition (each limit lowered, read back); oracle:
/// getrlimit(2) -- a limit set is the one read, hard and soft.
fn the_limits_of_memory_a_file_a_dump_processor_time_the_stack_data_and_processes_are_lowered()
-> Result<(), Failed> {
    // A file's limit lowered, not to nought: an instrumented child
    // writes its coverage counters as it ends, and nought would end it
    // by `SIGXFSZ` there. atomos-confinement's breakers show nought.
    ran("limits_lowered", Start::bare())?.passed()
}

fn limits_lowered() -> Result<(), String> {
    for (resource, bytes) in [
        (Resource::AddressSpace, 1 << 40),
        (Resource::FileSize, 1 << 40),
        (Resource::Core, 0),
        (Resource::ProcessorTime, 3600),
        (Resource::Stack, 512 << 10),
        (Resource::Data, 1 << 40),
        // Below any hard limit a machine sets: only lowered here.
        (Resource::Processes, 512),
    ] {
        let limit = Rlimit {
            current: Some(bytes),
            maximum: Some(bytes),
        };
        setrlimit(resource, limit).map_err(|error| format!("{resource:?}: {}", said(&error)))?;
        let read = getrlimit(resource);
        check(read == Ok(limit), || format!("{resource:?} read {read:?}"))?;
    }
    Ok(())
}

/// Technique: state transition (blocked, sent, taken) and boundary (signal
/// nought); oracle: sigwait(3) -- a blocked signal sent to the process
/// waits pending and is taken by it -- and sigaddset(3) -- `EINVAL` for a
/// number that is no signal.
fn a_blocked_signal_waits_for_sigwait() -> Result<(), Failed> {
    // In a child of its own, whose one thread blocks SIGTERM, signals
    // itself and takes the signal: the test process's other threads
    // never see it.
    ran("signal_awaited", Start::bare())?.passed()?;
    assert_eq!(
        SignalSet::of(&[Signal::from_raw(0)]).map(drop),
        Err(Errno::INVAL),
        "0 is no signal"
    );
    assert_eq!(
        format!("{:?}", SignalSet::of(&[]).map_err(|error| said(&error))?),
        "SignalSet { .. }"
    );
    assert_eq!(Signal::INT.as_raw(), libc::SIGINT);
    Ok(())
}

fn signal_awaited() -> Result<(), String> {
    let set = SignalSet::of(&[Signal::TERM, Signal::INT]).map_err(|error| said(&error))?;
    block_signals(&set).map_err(|error| format!("blocked: {}", said(&error)))?;
    let pid = getpid().map_err(|error| format!("its ID: {}", said(&error)))?;
    kill_process(pid, Signal::TERM).map_err(|error| format!("signalled: {}", said(&error)))?;
    let taken = sigwait(&set);
    check(taken == Ok(Signal::TERM), || format!("took {taken:?}"))
}

/// Verifies: REQ-SYSCALL-103. Technique: fault-injection. Oracle:
/// specification. A child part that panics fails its test with its own
/// words and place: a failure under load is then known by its cause, never
/// by a status alone.
fn a_child_part_s_panic_fails_its_test_with_its_place_and_words() -> Result<(), Failed> {
    let Err(failed) = ran("panicking", Start::bare())?.passed() else {
        return Err("the child that panicked passed".into());
    };
    let said = why(&failed);
    check(
        said.contains(&format!("{}:{PANICKED_AT}:", file!()))
            && said.contains("the child's own words, 42"),
        || format!("the test's failure said {said:?}"),
    )?;
    Ok(())
}

/// The line of [`panicking`]'s panic, which its test finds in what the
/// child said.
const PANICKED_AT: u32 = line!() + 2;
fn panicking() -> Result<(), String> {
    panic!("the child's own words, {}", 7 * 6)
}

/// Verifies: REQ-COMPOSITOR-11. Technique: state-transition. Oracle:
/// observation -- a process kept off transparent huge pages and let on them
/// again, each read back by `PR_GET_THP_DISABLE` and by the kernel's own
/// word of the process in `/proc/self/status` (`THP_enabled`).
fn a_process_kept_off_huge_pages_says_so_and_its_status_shows_it() -> Result<(), Failed> {
    use linux_raw_sys::prctl as kernel;
    assert_eq!(
        libc::PR_GET_THP_DISABLE.cast_unsigned(),
        kernel::PR_GET_THP_DISABLE
    );
    assert_eq!(
        libc::PR_SET_THP_DISABLE.cast_unsigned(),
        kernel::PR_SET_THP_DISABLE
    );
    ran("huge_pages_kept_off", Start::bare())?.passed()
}

/// The kernel's word of this process's transparent huge pages,
/// `THP_enabled` in `/proc/self/status`.
fn huge_pages_shown() -> Result<String, String> {
    let status = std::fs::read_to_string("/proc/self/status")
        .map_err(|error| format!("/proc/self/status: {}", said(&error)))?;
    status
        .lines()
        .find_map(|line| line.strip_prefix("THP_enabled:"))
        .map(|value| value.trim().to_owned())
        .ok_or_else(|| format!("no THP_enabled in /proc/self/status: {status}"))
}

fn huge_pages_kept_off() -> Result<(), String> {
    set_transparent_huge_pages_disabled(true).map_err(|error| format!("set: {}", said(&error)))?;
    let off = transparent_huge_pages_disabled();
    check(off == Ok(true), || format!("kept off: {off:?}"))?;
    let shown = huge_pages_shown()?;
    check(shown == "0", || {
        format!("kept off, the kernel says {shown}")
    })?;
    set_transparent_huge_pages_disabled(false)
        .map_err(|error| format!("let on: {}", said(&error)))?;
    let on = transparent_huge_pages_disabled();
    check(on == Ok(false), || format!("let on: {on:?}"))?;
    let shown = huge_pages_shown()?;
    check(shown == "1", || format!("let on, the kernel says {shown}"))
}

/// Verifies: REQ-COMPOSITOR-10. Technique: partition. Oracle: observation
/// -- an allocation past the threshold, freed, is given back to the kernel
/// with the threshold fixed, and kept by the process without it -- glibc
/// raising the threshold past it at the first one freed --, each read from
/// the kernel's account of the process's anonymous memory (`RssAnon` in
/// `/proc/self/status`); and a threshold past what the C library's `int`
/// holds is refused.
fn a_large_allocation_freed_goes_back_to_the_kernel_with_the_threshold_fixed() -> Result<(), Failed>
{
    ran("threshold_fixed", Start::bare())?.passed()?;
    ran("threshold_raised", Start::bare())?.passed()?;
    assert_eq!(set_mapped_allocation_threshold(u32::MAX), Err(Errno::INVAL));
    Ok(())
}

/// Large enough that no free space an arena of the test's holds already
/// could take it.
const LARGE: usize = 8 << 20;

/// The kernel's account of this process's anonymous memory, in KiB.
fn anonymous() -> Result<u64, String> {
    let status = std::fs::read_to_string("/proc/self/status")
        .map_err(|error| format!("/proc/self/status: {}", said(&error)))?;
    status
        .lines()
        .find_map(|line| line.strip_prefix("RssAnon:"))
        .and_then(|value| value.trim().strip_suffix(" kB"))
        .and_then(|kib| kib.trim().parse::<u64>().ok())
        .ok_or_else(|| format!("no RssAnon in /proc/self/status: {status}"))
}

/// Allocated whole, written, and freed; then the same once more: what the
/// process holds after the second, beyond what it held after the first, in
/// KiB.
fn kept() -> Result<u64, String> {
    drop(std::hint::black_box(vec![1_u8; LARGE]));
    let before = anonymous()?;
    drop(std::hint::black_box(vec![1_u8; LARGE]));
    Ok(anonymous()?.saturating_sub(before))
}

fn threshold_fixed() -> Result<(), String> {
    set_mapped_allocation_threshold(128 << 10)
        .map_err(|error| format!("fixed: {}", said(&error)))?;
    let kib = kept()?;
    check(kib < 1024, || {
        format!("the threshold fixed, the second allocation kept {kib} KiB")
    })
}

fn threshold_raised() -> Result<(), String> {
    let kib = kept()?;
    check(kib >= 4096, || {
        format!("without it, the second allocation gave back all but {kib} KiB")
    })
}

/// Technique: boundary -- a bound of one page, a lock of two. Oracle:
/// getrlimit(2) and the kernel's table of the process's limits -- a bound of
/// locked memory set is the one read back and the one the kernel says, and
/// a lock past it is refused (the way to sleep and back, decision 0400).
fn a_locked_memory_limit_is_set_read_back_and_held_to() -> Result<(), Failed> {
    ran("memory_lock_lowered", Start::bare())?.passed()
}

fn memory_lock_lowered() -> Result<(), String> {
    let page = atomos_syscall_process::memory::page_size()
        .map_err(|error| format!("the page size: {}", said(&error)))?;
    let bound = u64::try_from(page).map_err(|_| format!("a page of {page} bytes"))?;
    let lowered = Rlimit {
        current: Some(bound),
        maximum: Some(bound),
    };
    setrlimit(Resource::MemoryLock, lowered)
        .map_err(|error| format!("lowered: {}", said(&error)))?;
    let now = getrlimit(Resource::MemoryLock).map_err(|error| format!("read: {}", said(&error)))?;
    check(now == lowered, || format!("lowered to {now:?}"))?;
    let limits = std::fs::read_to_string("/proc/self/limits")
        .map_err(|error| format!("the kernel's table: {}", said(&error)))?;
    check(
        limits.lines().any(|line| {
            line.starts_with("Max locked memory")
                && line.split_whitespace().nth(3) == Some(&*bound.to_string())
        }),
        || format!("the kernel's table says otherwise:\n{limits}"),
    )?;
    let file = std::fs::File::open("/proc/self/exe")
        .map_err(|error| format!("the program: {}", said(&error)))?;
    let mapping = atomos_syscall::memory::Mapping::of(&file, 2 * page)
        .map_err(|error| format!("mapped: {}", said(&error)))?;
    let locked = mapping.lock();
    check(matches!(locked, Err(Errno::NOMEM | Errno::PERM)), || {
        format!("two pages locked under a bound of one: {locked:?}")
    })
}
