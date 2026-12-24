// SPDX-License-Identifier: Apache-2.0

//! `atomos_syscall::process` in a process of its own: what is the whole
//! process's -- its mask, its session, its limits, its working directory,
//! its program, whether it may be dumped, its signals -- changed in a child,
//! where no thread of the test's sees it change.

use std::os::unix::fs::MetadataExt as _;

use atomos_error::said;
use atomos_syscall::fs::Mode;
use atomos_syscall::process::{
    ChildStatus, Resource, Rlimit, SignalSet, block_signals, chdir, dumpable, execv, getpid,
    getrlimit, prlimit, set_dumpable, setrlimit, setsid, sigwait, umask,
};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::{Pid, Signal, kill_process};
use libtest_mimic::Failed;

use crate::{DIRECTORY, Part, Start, Test, check, ran, the_test_s_directory};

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
        name: "the_limits_of_memory_a_file_a_dump_and_processor_time_are_lowered",
        body: the_limits_of_memory_a_file_a_dump_and_processor_time_are_lowered,
    },
    Test {
        name: "a_blocked_signal_waits_for_sigwait",
        body: a_blocked_signal_waits_for_sigwait,
    },
];

/// The topic's child parts.
pub(crate) const PARTS: &[Part] = &[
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
            prlimit(Some(pid), Resource::Nofile, limit).map(drop)
        });
    child
        .kill()
        .map_err(|error| format!("killed: {}", said(&error)))?;
    child
        .wait()
        .map_err(|error| format!("waited: {}", said(&error)))?;
    assert_eq!(set, Ok(()));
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

fn true_become() -> Result<(), String> {
    // /bin/true ran and ended well, or this says why not.
    let error = execv(c"/bin/true", &[c"true"]);
    Err(format!("/bin/true: {}", said(&error)))
}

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
    let before = dumpable();
    check(before == Ok(true), || format!("before: {before:?}"))?;
    set_dumpable(false).map_err(|error| format!("set: {}", said(&error)))?;
    let after = dumpable();
    check(after == Ok(false), || format!("after: {after:?}"))?;
    // Its own /proc entry is root's now.
    let owner = std::fs::metadata("/proc/self/fd")
        .map_err(|error| format!("/proc/self/fd: {}", said(&error)))?
        .uid();
    check(owner == 0, || format!("/proc/self/fd is {owner}'s"))
}

/// Technique: state transition (each limit lowered, read back); oracle:
/// getrlimit(2) -- a limit set is the one read, hard and soft.
fn the_limits_of_memory_a_file_a_dump_and_processor_time_are_lowered() -> Result<(), Failed> {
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
