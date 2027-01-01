// SPDX-License-Identifier: Apache-2.0

//! The grant of a thread, once its caller may ask (`atomos_realtime::grant`):
//! the caller this test process, named by a pidfd as the bus names it; its
//! threads real threads, each named by the kernel; the kernel's files of
//! the process written under the test's own directory, as `/proc` says
//! them; and the scheduling set by a scheduler of the test's own that keeps
//! what it was asked -- no test holds `CAP_SYS_NICE` -- beside one test of
//! the machine's own scheduler, on a policy any thread may take.

mod common;

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

use atomos_realtime::grant::{
    self, Caller, MOST_PRIORITY, MOST_REALTIME_TIME, Machine, Refusal, Scheduler, granted,
};
use atomos_realtime::limits::RealtimeTimeout;
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::process::{PidfdFlags, Scheduling, SchedulingPolicy};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Pid;
use atomos_testkit::run::{ended, test_started};
use atomos_testkit::timeout::Timeout;
use proptest::prelude::*;

use common::{BATCH, Kept, Then, a_thread, own_pidfd, waited_out};

/// The variable that makes this test binary a child that ends at once.
const CHILD: &str = "ATOMOS_REALTIME_GRANT_CHILD";

/// The kernel's files of process `process` under `at`, as `/proc` says
/// them: `thread` among its tasks where given, and its limits' realtime
/// line `realtime` where given.
fn proc_of(at: &Path, process: u32, thread: Option<Pid>, realtime: Option<&str>) -> PathBuf {
    let proc = at.join("proc");
    std::fs::remove_dir_all(&proc).ok();
    let directory = proc.join(process.to_string());
    std::fs::create_dir_all(directory.join("task")).expect("the process's directory");
    if let Some(thread) = thread {
        std::fs::create_dir(
            directory
                .join("task")
                .join(thread.as_raw_nonzero().get().to_string()),
        )
        .expect("the thread's directory");
    }
    if let Some(realtime) = realtime {
        std::fs::write(
            directory.join("limits"),
            format!(
                "Limit                     Soft Limit           Hard Limit           Units     \n\
                 Max realtime timeout      {realtime}\n"
            ),
        )
        .expect("its limits");
    }
    proc
}

/// The line of a bounded process.
const BOUNDED: &str = "200000               200000               us        ";

#[test]
fn a_child_that_ends_at_once() {
    // The child's part, where its variable is set: nothing to do but end.
    // Run on its own, it ends just the same.
    assert!(std::env::var_os(CHILD).is_none_or(|value| value == "1"));
}

#[test]
fn a_thread_of_the_caller_s_own_bounded_in_time_is_granted() {
    let directory = tempfile::tempdir().expect("a directory");
    let process = std::process::id();
    let (thread, handle, sender) = a_thread();
    let proc = proc_of(directory.path(), process, Some(thread), Some(BOUNDED));
    let pidfd = own_pidfd();
    let caller = Caller {
        pidfd: &pidfd,
        process,
    };
    let kept = Kept::default();
    let named = grant::grant(&proc, &kept, &caller, thread, MOST_PRIORITY).expect("granted");
    // What is handed back names the thread: it runs, and ends with it.
    assert_eq!(atomos_syscall::process::pidfd_ended(&named), Ok(false));
    assert_eq!(
        kept.asked(),
        [(
            thread.as_raw_nonzero().get(),
            Scheduling {
                policy: SchedulingPolicy::RoundRobin,
                priority: 20,
                reset_on_fork: true
            }
        )]
    );
    drop(sender);
    handle.join().expect("ended");
    waited_out(&named);
}

/// Verifies: R22.47.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn a_thread_that_is_not_the_caller_s_or_none_is_refused_and_said() {
    let directory = tempfile::tempdir().expect("a directory");
    let process = std::process::id();
    let (thread, handle, sender) = a_thread();
    let pidfd = own_pidfd();
    let caller = Caller {
        pidfd: &pidfd,
        process,
    };
    let kept = Kept::default();
    let number = thread.as_raw_nonzero().get();
    // Not among the caller's tasks.
    let proc = proc_of(directory.path(), process, None, Some(BOUNDED));
    let refused = grant::grant(&proc, &kept, &caller, thread, 1).expect_err("refused");
    assert_eq!(
        atomos_error::said(&refused),
        format!("thread {number} is not one of process {process}'s")
    );
    // A thread that ended: its number no thread's once the kernel let the
    // thread go, a moment after it ended, a moment after it left its code.
    // A pidfd of it opened before says the release by a hang-up: the
    // kernel wakes its waiters as it takes the thread off its number
    // (`__change_pid`, kernel/pid.c), and reports `POLLHUP` from then
    // (`pidfd_poll`, fs/pidfs.c; Linux 6.9, as `PIDFD_THREAD`). Asked for
    // nothing else, the poll ends at the hang-up alone, not at the end
    // before it. The number itself is freed a moment after the wake, and
    // the grant says no thread has it either way.
    let named = atomos_syscall::process::pidfd_open(thread, PidfdFlags::THREAD).expect("a pidfd");
    drop(sender);
    handle.join().expect("ended");
    let mut asked = [PollFd::new(&named, PollFlags::empty())];
    let released =
        atomos_testkit::polled::within(Instant::now() + Timeout::Answer.duration(), |left| {
            poll(&mut asked, Some(left))
        });
    assert_eq!(released, Ok(1), "the thread was never let go");
    assert_eq!(asked[0].revents(), PollFlags::HUP);
    let refused = grant::grant(&proc, &kept, &caller, thread, 1).expect_err("refused");
    assert_eq!(
        atomos_error::said(&refused),
        format!("there is no thread {number}")
    );
    assert_eq!(kept.asked(), Vec::<(i32, Scheduling)>::new());
}

/// Verifies: R22.47.
#[test]
fn a_caller_whose_realtime_time_is_not_bounded_is_refused_and_said() {
    let directory = tempfile::tempdir().expect("a directory");
    let process = std::process::id();
    let (thread, handle, sender) = a_thread();
    let pidfd = own_pidfd();
    let caller = Caller {
        pidfd: &pidfd,
        process,
    };
    let kept = Kept::default();
    for (realtime, said) in [
        (
            Some("200000 unlimited us"),
            format!(
                "process {process} has set no hard RLIMIT_RTTIME: it must be at most 200000 us \
                 before it asks"
            ),
        ),
        (
            Some("1000 200001 us"),
            format!("process {process}'s hard RLIMIT_RTTIME of 200001 us is above 200000 us"),
        ),
        (
            Some("1000 us"),
            format!(
                "the limits of process {process} do not read: the process's limits say \
                 \"1000 us\" of the realtime timeout, which the kernel does not write"
            ),
        ),
    ] {
        let proc = proc_of(directory.path(), process, Some(thread), realtime);
        let refused = grant::grant(&proc, &kept, &caller, thread, 5).expect_err("refused");
        assert_eq!(atomos_error::said(&refused), said);
    }
    // No limits at all to read.
    let proc = proc_of(directory.path(), process, Some(thread), None);
    let refused = grant::grant(&proc, &kept, &caller, thread, 5).expect_err("refused");
    assert!(
        matches!(&refused, Refusal::Unreadable { path, .. } if path.ends_with("limits")),
        "{refused:?}"
    );
    // A task list that cannot be read: the process's directory a file.
    let proc = directory.path().join("proc");
    std::fs::remove_dir_all(&proc).expect("removed");
    std::fs::create_dir_all(&proc).expect("made");
    std::fs::write(proc.join(process.to_string()), "").expect("a file in its place");
    let refused = grant::grant(&proc, &kept, &caller, thread, 5).expect_err("refused");
    assert!(
        matches!(&refused, Refusal::Unreadable { path, .. } if path.ends_with(thread.as_raw_nonzero().get().to_string())),
        "{refused:?}"
    );
    assert_eq!(kept.asked(), Vec::<(i32, Scheduling)>::new());
    drop(sender);
    handle.join().expect("ended");
}

#[test]
fn a_caller_that_ended_while_it_was_judged_is_refused() {
    let directory = tempfile::tempdir().expect("a directory");
    let mut child = test_started("a_child_that_ends_at_once", CHILD, "1").expect("started");
    let pid = Pid::from_child(child.id()).expect("a child");
    // Opened while the child runs or is a zombie: it names that process.
    let pidfd = atomos_syscall::process::pidfd_open(pid, PidfdFlags::empty()).expect("a pidfd");
    assert!(ended(&child, Timeout::Start).expect("waited for"));
    let (thread, handle, sender) = a_thread();
    // The control: its files say the thread is its own, its time bounded.
    let proc = proc_of(directory.path(), child.id(), Some(thread), Some(BOUNDED));
    let caller = Caller {
        pidfd: &pidfd,
        process: child.id(),
    };
    let kept = Kept::default();
    let refused = grant::grant(&proc, &kept, &caller, thread, 5).expect_err("refused");
    assert_eq!(
        atomos_error::said(&refused),
        "the caller or its thread ended while it was judged"
    );
    assert_eq!(kept.asked(), Vec::<(i32, Scheduling)>::new());
    assert!(child.wait().expect("reaped").success());
    drop(sender);
    handle.join().expect("ended");
}

#[test]
fn a_thread_that_ended_before_it_is_set_is_left_alone() {
    // As the watchdog demotes a thread held: one that ended already is not
    // set, and its number, perhaps another's by now, not asked about.
    let (thread, handle, sender) = a_thread();
    let named = atomos_syscall::process::pidfd_open(thread, PidfdFlags::THREAD).expect("a pidfd");
    drop(sender);
    handle.join().expect("ended");
    waited_out(&named);
    let kept = Kept {
        then: Then::Unread,
        ..Kept::default()
    };
    assert_eq!(
        grant::set_running(&kept, thread, &named, grant::ORDINARY)
            .map_err(|refused| atomos_error::said(&refused)),
        Ok(false)
    );
    assert_eq!(kept.asked(), Vec::<(i32, Scheduling)>::new());
}

#[test]
fn a_thread_that_ended_as_it_was_set_has_its_number_given_back_what_it_had() {
    let directory = tempfile::tempdir().expect("a directory");
    let process = std::process::id();
    let pidfd = own_pidfd();
    let caller = Caller {
        pidfd: &pidfd,
        process,
    };
    // The number taken by another thread meanwhile, which is given back
    // what it had; free, which leaves nothing to give back; or held by one
    // the kernel will not set back, which is said.
    for (later, said) in [
        (
            Ok(()),
            "the caller or its thread ended while it was judged".to_owned(),
        ),
        (
            Err(Errno::SRCH),
            "the caller or its thread ended while it was judged".to_owned(),
        ),
        (
            Err(Errno::PERM),
            "the kernel refused to set back the scheduling of a thread that ended: Operation \
             not permitted (os error 1)"
                .to_owned(),
        ),
    ] {
        let (thread, handle, sender) = a_thread();
        let proc = proc_of(directory.path(), process, Some(thread), Some(BOUNDED));
        let kept = Kept {
            then: Then::EndTheThread(Mutex::new(Some(handle)), Mutex::new(Some(sender)), later),
            ..Kept::default()
        };
        let refused = grant::grant(&proc, &kept, &caller, thread, 7).expect_err("refused");
        assert_eq!(atomos_error::said(&refused), said);
        // Set, and then set back as it was.
        let number = thread.as_raw_nonzero().get();
        assert_eq!(kept.asked(), [(number, granted(7)), (number, BATCH)]);
    }
}

#[test]
fn a_thread_whose_scheduling_the_kernel_will_not_say_is_not_set() {
    let directory = tempfile::tempdir().expect("a directory");
    let process = std::process::id();
    let (thread, handle, sender) = a_thread();
    let proc = proc_of(directory.path(), process, Some(thread), Some(BOUNDED));
    let pidfd = own_pidfd();
    let caller = Caller {
        pidfd: &pidfd,
        process,
    };
    let kept = Kept {
        then: Then::Unread,
        ..Kept::default()
    };
    let refused = grant::grant(&proc, &kept, &caller, thread, 3).expect_err("refused");
    assert_eq!(
        atomos_error::said(&refused),
        "the kernel refused to read the thread's scheduling: Operation not permitted (os error 1)"
    );
    assert_eq!(kept.asked(), Vec::<(i32, Scheduling)>::new());
    drop(sender);
    handle.join().expect("ended");
}

#[test]
fn what_the_kernel_refuses_is_said() {
    let directory = tempfile::tempdir().expect("a directory");
    let process = std::process::id();
    let (thread, handle, sender) = a_thread();
    let proc = proc_of(directory.path(), process, Some(thread), Some(BOUNDED));
    let pidfd = own_pidfd();
    let caller = Caller {
        pidfd: &pidfd,
        process,
    };
    let kept = Kept {
        then: Then::Refuse,
        ..Kept::default()
    };
    let refused = grant::grant(&proc, &kept, &caller, thread, 3).expect_err("refused");
    assert_eq!(
        atomos_error::said(&refused),
        "the kernel refused to set the thread's scheduling: Operation not permitted (os error 1)"
    );
    drop(sender);
    handle.join().expect("ended");
}

#[test]
fn the_machine_s_scheduler_sets_a_thread_s_scheduling() {
    // A policy every thread may take for itself: the machine's scheduler
    // sets it, and the kernel says it back.
    let (thread, handle, sender) = a_thread();
    let batch = Scheduling {
        policy: SchedulingPolicy::Batch,
        priority: 0,
        reset_on_fork: true,
    };
    Machine.set(thread, batch).expect("set");
    assert_eq!(Machine.get(thread), Ok(batch));
    assert_eq!(
        atomos_syscall::process::sched_getscheduler(thread),
        Ok(batch)
    );
    drop(sender);
    handle.join().expect("ended");
}

#[test]
fn the_bounds_are_realtime_kit_s() {
    assert_eq!((MOST_PRIORITY, MOST_REALTIME_TIME), (20, 200_000));
    assert_eq!(
        granted(1),
        Scheduling {
            policy: SchedulingPolicy::RoundRobin,
            priority: 1,
            reset_on_fork: true
        }
    );
    for (asked, said) in [
        (0, "priority 0 is outside 1 to 20"),
        (21, "priority 21 is outside 1 to 20"),
    ] {
        assert_eq!(
            atomos_error::said(&grant::bounded(asked).expect_err("refused")),
            said
        );
    }
    for asked in [0, u64::from(u32::MAX), 1 << 31] {
        assert_eq!(
            atomos_error::said(&grant::thread_of(asked).expect_err("refused")),
            format!("{asked} is no thread's number")
        );
    }
    assert_eq!(
        atomos_error::said(
            &grant::timed(
                7,
                RealtimeTimeout {
                    soft: Some(1),
                    hard: None
                }
            )
            .expect_err("refused")
        ),
        "process 7 has set no hard RLIMIT_RTTIME: it must be at most 200000 us before it asks"
    );
    assert_eq!(
        atomos_error::said(&Refusal::AnotherProcess {
            named: 9,
            caller: 7
        }),
        "the call names process 9, not the caller's own, 7"
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_priority_is_granted_exactly_within_the_bounds(asked in any::<u32>()) {
        prop_assert_eq!(grant::bounded(asked).is_ok(), (1..=20).contains(&asked));
    }

    #[test]
    fn a_thread_s_number_is_one_of_the_kernel_s(asked in any::<u64>()) {
        let read = grant::thread_of(asked);
        prop_assert_eq!(read.is_ok(), (1..=u64::from(i32::MAX.cast_unsigned())).contains(&asked));
        if let Ok(thread) = read {
            prop_assert_eq!(u64::from(thread.as_raw_nonzero().get().cast_unsigned()), asked);
        }
    }

    #[test]
    fn a_hard_limit_is_bounded_exactly_within_the_bound(
        soft in proptest::option::of(any::<u64>()),
        hard in proptest::option::of(any::<u64>()),
    ) {
        let bounded = grant::timed(1, RealtimeTimeout { soft, hard }).is_ok();
        prop_assert_eq!(bounded, hard.is_some_and(|hard| hard <= MOST_REALTIME_TIME));
    }
}
