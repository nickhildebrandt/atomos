// SPDX-License-Identifier: GPL-3.0-or-later

//! Signals sent through the reader to a process this test started: End,
//! Pause and Resume reach it; another user's process, and a process whose
//! ID now names another, are refused before any signal is sent; and where
//! the model's own check is passed, the kernel refuses another user's
//! process all the same.

use std::os::fd::AsFd as _;
use std::os::unix::process::ExitStatusExt as _;
use std::path::Path;

use atomos_syscall::process::{PidfdFlags, pidfd_open};
use atomos_syscall_process::process::{WaitId, WaitIdOptions, waitid};
use atomos_syscall_process::supervision::Started;
use atomos_system_monitor_model::proc::stat::{self, State};
use atomos_system_monitor_model::proc::status;
use atomos_system_monitor_model::reader::Reader;
use atomos_system_monitor_model::sample::Source as _;
use atomos_system_monitor_model::signal::{Action, Error, Target};
use atomos_testkit::timeout::Timeout;
use atomos_user_database::{Database, WITHIN};

/// A user database these tests never ask: a signal names no account, and
/// a test never asks the machine's own (§7).
fn never_asked() -> Database {
    Database::at(
        std::path::PathBuf::from("/nonexistent/io.systemd.Multiplexer"),
        WITHIN,
    )
}

/// A process of this user's that waits, long enough for any test.
fn sleeper() -> Started {
    atomos_testkit::run::command("sleep")
        .arg("120")
        .spawn()
        .expect("sleep started")
}

/// `child` as the list shows it.
fn target_of(child: &Started, reader: &Reader) -> Target {
    let pid = u32::from(child.id().expect("it runs"));
    Target {
        pid,
        start_ticks: read_stat(pid).start_ticks,
        uid: reader.own_uid(),
        name: "sleep".to_owned(),
    }
}

/// The `stat` of the process `pid`, now.
fn read_stat(pid: u32) -> stat::Stat {
    let written = std::fs::read(format!("/proc/{pid}/stat")).expect("its stat");
    stat::read(&written).expect("a stat line")
}

/// The state `child` is in, as its `stat` says, once the kernel told this
/// process's wait that it is in the state `options` asks for -- stopped,
/// or continued -- or that it ended; the report is left for the next wait
/// (`WNOWAIT`). The wait is bounded by [`Timeout::Answer`]: past it the
/// child is killed, which ends the wait, and its state is a zombie's then.
fn reaches(child: &Started, options: WaitIdOptions) -> State {
    let pid = child.id().expect("a child's ID");
    let named = pidfd_open(pid, PidfdFlags::empty()).expect("its pidfd");
    let told = atomos_testkit::run::watched(named.as_fd(), Timeout::Answer, || {
        waitid(
            WaitId::Pid(pid),
            options | WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
        )
    })
    .expect("watched");
    assert_eq!(told, Ok(Some(pid)), "the kernel's report");
    read_stat(u32::from(pid)).state
}

#[test]
fn end_pause_and_resume_reach_the_person_s_own_process() {
    let reader = Reader::open(Path::new("/"), never_asked()).expect("a reader");
    let mut child = sleeper();
    let target = target_of(&child, &reader);
    reader.send(&target, Action::Pause).expect("paused");
    assert_eq!(
        reaches(&child, WaitIdOptions::STOPPED),
        State::Stopped,
        "paused, as waitid's WSTOPPED said; a zombie: no stop said within the bound"
    );
    // Continued: running again, or already back asleep.
    reader.send(&target, Action::Resume).expect("resumed");
    let resumed = reaches(&child, WaitIdOptions::CONTINUED);
    assert!(
        matches!(resumed, State::Running | State::Sleeping),
        "{resumed:?}: resumed, as waitid's WCONTINUED said; a zombie: none said within the bound"
    );
    reader.send(&target, Action::End).expect("ended");
    let status = atomos_testkit::run::reaped(&mut child, Timeout::Answer).expect("its end");
    // `SIGTERM`, 15 on Linux.
    assert_eq!(status.signal(), Some(15));
}

#[test]
fn force_stop_ends_the_process_at_once() {
    let reader = Reader::open(Path::new("/"), never_asked()).expect("a reader");
    let mut child = sleeper();
    let target = target_of(&child, &reader);
    reader.send(&target, Action::ForceStop).expect("stopped");
    // `SIGKILL`, 9 on Linux.
    assert_eq!(
        atomos_testkit::run::reaped(&mut child, Timeout::Answer)
            .expect("its end")
            .signal(),
        Some(9)
    );
}

#[test]
fn another_user_s_process_is_refused_before_any_signal() {
    let reader = Reader::open(Path::new("/"), never_asked()).expect("a reader");
    let mut child = sleeper();
    let mut target = target_of(&child, &reader);
    target.uid = reader.own_uid().wrapping_add(1);
    assert_eq!(
        reader.send(&target, Action::ForceStop),
        Err(Error::NotPermitted)
    );
    assert!(
        !atomos_testkit::run::has_ended(&mut child).expect("a status"),
        "the process lives on"
    );
    child.kill();
    atomos_testkit::run::reaped(&mut child, Timeout::Answer).expect("its end");
}

#[test]
fn a_process_whose_start_differs_is_gone_and_untouched() {
    let reader = Reader::open(Path::new("/"), never_asked()).expect("a reader");
    let mut child = sleeper();
    let mut target = target_of(&child, &reader);
    target.start_ticks += 1;
    assert_eq!(reader.send(&target, Action::ForceStop), Err(Error::Gone));
    assert!(
        !atomos_testkit::run::has_ended(&mut child).expect("a status"),
        "the process lives on"
    );
    child.kill();
    atomos_testkit::run::reaped(&mut child, Timeout::Answer).expect("its end");
}

#[test]
fn a_process_that_ended_is_gone() {
    let reader = Reader::open(Path::new("/"), never_asked()).expect("a reader");
    let mut child = sleeper();
    let target = target_of(&child, &reader);
    child.kill();
    atomos_testkit::run::reaped(&mut child, Timeout::Answer).expect("its end");
    assert_eq!(reader.send(&target, Action::End), Err(Error::Gone));
    let mut beyond = target;
    beyond.pid = u32::MAX;
    assert_eq!(
        reader.send(&beyond, Action::End),
        Err(Error::Gone),
        "no process has the ID"
    );
}

#[test]
fn the_kernel_refuses_another_user_s_process_the_model_let_through() {
    let reader = Reader::open(Path::new("/"), never_asked()).expect("a reader");
    let owner = status::read(&std::fs::read("/proc/1/status").expect("the first process's status"))
        .expect("a status")
        .real_uid;
    // Only a process of another user proves the kernel's refusal: as root,
    // or where the first process is this user's (a container of its own),
    // the signal would be delivered, so none is sent.
    if reader.own_uid() == 0 || owner == reader.own_uid() {
        return;
    }
    // The first process, with the person's own user ID written in its place
    // so that the model's check lets it through; Resume (`SIGCONT`) would
    // change nothing even where it reached it.
    let target = Target {
        pid: 1,
        start_ticks: read_stat(1).start_ticks,
        uid: reader.own_uid(),
        name: "init".to_owned(),
    };
    assert_eq!(
        reader.send(&target, Action::Resume),
        Err(Error::NotPermitted)
    );
}
