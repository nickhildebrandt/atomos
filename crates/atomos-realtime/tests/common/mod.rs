// SPDX-License-Identifier: Apache-2.0

//! What the crate's tests share: a bus of the test's own -- Debian's
//! `dbus-daemon` on a socket in a shallow directory of its own, with a
//! configuration that reads nothing of the machine's, so that it activates
//! nothing, and lets every connection own every name and send to every
//! other, or refuses as the system bus does but for the policy given --
//! and a client's call on it; a scheduler of the test's own, as no test
//! holds `CAP_SYS_NICE`; threads of this process to grant; this
//! process's pidfd, as the bus hands a caller's; and logind's record of a
//! session as systemd 263 writes it.
//!
//! The bus is the testkit's (`atomos_testkit::dbus_daemon::DbusDaemon`):
//! listening once it is started, and stopped, its directory removed, when
//! it is dropped.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use std::os::fd::{AsFd as _, OwnedFd};
use std::sync::{Condvar, Mutex, mpsc};
use std::time::Duration;

use atomos_dbus::connection::Connection;
use atomos_dbus::message::Message;
use atomos_dbus::value::Value;
use atomos_namespace::ReverseDomainName;
use atomos_realtime::caller::DESKTOP_SESSION;
use atomos_realtime::grant::Scheduler;
use atomos_syscall::process::{PidfdFlags, Scheduling, SchedulingPolicy};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Pid;
use atomos_testkit::timeout::Timeout;

/// How long a bus is waited for, and every answer on it.
pub(crate) const PATIENCE: Duration = Timeout::Answer.duration();

/// The call of `member` of `interface` on `path` of `destination`, its
/// arguments `body`.
pub(crate) fn call(
    destination: &str,
    path: &str,
    interface: ReverseDomainName,
    member: &str,
    body: Vec<Value>,
) -> Message {
    Message::method_call(path, member)
        .and_then(|call| call.with_interface(interface))
        .and_then(|call| call.with_destination(destination))
        .and_then(|call| call.with_body(body))
        .expect("a call")
}

/// What `client` is answered to `call`: the body, or the error's name and
/// text.
pub(crate) fn answered(
    client: &mut Connection,
    call: &Message,
) -> Result<Vec<Value>, (String, String)> {
    match client.call(call, PATIENCE) {
        Ok(answer) => Ok(answer.body().expect("a body").to_vec()),
        Err(atomos_dbus::connection::Error::Refused { name, text }) => Err((name, text)),
        Err(other) => panic!("the call failed: {}", atomos_error::said(&other)),
    }
}

/// What the scheduler of the test's own is asked to do besides keeping
/// what it was asked.
#[derive(Debug, Default)]
pub(crate) enum Then {
    /// Nothing: it is set.
    #[default]
    Set,
    /// The kernel refuses to set it.
    Refuse,
    /// The kernel refuses to say it.
    Unread,
    /// The thread ends as it is set: its number free for another. Every
    /// later call is answered the last.
    EndTheThread(
        Mutex<Option<std::thread::JoinHandle<()>>>,
        Mutex<Option<mpsc::Sender<()>>>,
        Result<(), Errno>,
    ),
}

/// A scheduling no grant gives, which a thread may have had before.
pub(crate) const BATCH: Scheduling = Scheduling {
    policy: SchedulingPolicy::Batch,
    priority: 0,
    reset_on_fork: false,
};

/// A scheduler of the test's own: what it was asked to set, in order;
/// every thread's scheduling [`BATCH`] as it says it; and the canary's
/// thread and its watchdog's, each by its name, as they set their own --
/// which they may not, where it is to refuse them. Each scheduling it is
/// asked to set wakes a test waiting for it ([`Kept::asked_until`]).
#[derive(Debug, Default)]
pub(crate) struct Kept {
    pub(crate) asked: Mutex<Vec<(i32, Scheduling)>>,
    pub(crate) then: Then,
    pub(crate) own: Mutex<Vec<(&'static str, Pid)>>,
    pub(crate) unguarded: bool,
    /// Told each time it is asked to set a scheduling.
    pub(crate) set: Condvar,
}

impl Scheduler for Kept {
    fn get(&self, _: Pid) -> Result<Scheduling, Errno> {
        match &self.then {
            Then::Unread => Err(Errno::PERM),
            _ => Ok(BATCH),
        }
    }

    fn set(&self, thread: Pid, scheduling: Scheduling) -> Result<(), Errno> {
        self.asked
            .lock()
            .expect("the list")
            .push((thread.as_raw_nonzero().get(), scheduling));
        self.set.notify_all();
        match &self.then {
            Then::Set | Then::Unread => Ok(()),
            Then::Refuse => Err(Errno::PERM),
            Then::EndTheThread(handle, sender, later) => {
                let Some(handle) = handle.lock().expect("held").take() else {
                    return *later;
                };
                let named = atomos_syscall::process::pidfd_open(thread, PidfdFlags::THREAD)
                    .expect("a pidfd");
                drop(sender.lock().expect("held").take());
                handle.join().expect("the thread ended");
                waited_out(&named);
                Ok(())
            }
        }
    }

    fn canary(&self) -> Result<(), Errno> {
        self.owned("canary", Errno::ACCESS)
    }

    fn watchdog(&self) -> Result<(), Errno> {
        self.owned("watchdog", Errno::PERM)
    }
}

impl Kept {
    /// What it was asked to set, in order.
    pub(crate) fn asked(&self) -> Vec<(i32, Scheduling)> {
        self.asked.lock().expect("the list").clone()
    }

    /// What it was asked to set, in order, once that is `enough`: looked
    /// at again each time it is asked to set one, within
    /// [`Timeout::Answer`], past which the test fails saying what it was
    /// asked.
    pub(crate) fn asked_until(
        &self,
        enough: impl Fn(&[(i32, Scheduling)]) -> bool,
    ) -> Vec<(i32, Scheduling)> {
        let asked = self.asked.lock().expect("the list");
        let (asked, waited) =
            atomos_testkit::waited::notified(&self.set, asked, Timeout::Answer, |asked| {
                !enough(asked)
            })
            .expect("the list");
        assert!(!waited.timed_out(), "never asked enough: {:?}", *asked);
        asked.clone()
    }

    /// The calling thread kept as `name`, or refused as the kernel does
    /// with `refused`.
    fn owned(&self, name: &'static str, refused: Errno) -> Result<(), Errno> {
        if self.unguarded {
            return Err(refused);
        }
        let thread = atomos_syscall::thread::gettid().expect("its number");
        self.own.lock().expect("the list").push((name, thread));
        Ok(())
    }

    /// The thread that set its own scheduling as `name`.
    pub(crate) fn own(&self, name: &str) -> Pid {
        self.own
            .lock()
            .expect("the list")
            .iter()
            .find_map(|(own, thread)| (*own == name).then_some(*thread))
            .unwrap_or_else(|| panic!("no {name} set its scheduling"))
    }
}

/// Waits, within [`Timeout::Answer`], for the kernel to say the thread
/// `pidfd` names ended: a joined thread has left its code, and the kernel
/// says so of it a moment later, its pidfd ready to read then.
pub(crate) fn waited_out(pidfd: &OwnedFd) {
    assert_eq!(
        atomos_syscall_process::process::ended_by(
            pidfd.as_fd(),
            std::time::Instant::now() + Timeout::Answer.duration()
        ),
        Ok(true),
        "the thread never ended"
    );
}

/// A thread of this process that runs until its sender is dropped: its
/// number, its handle, and the sender.
pub(crate) fn a_thread() -> (Pid, std::thread::JoinHandle<()>, mpsc::Sender<()>) {
    let (number, told) = mpsc::channel();
    let (sender, received) = mpsc::channel::<()>();
    let handle = std::thread::spawn(move || {
        number
            .send(atomos_syscall::thread::gettid().expect("its number"))
            .expect("told");
        // Runs until the sender is dropped.
        let _ = received.recv();
    });
    let thread = told.recv().expect("the thread's number");
    (thread, handle, sender)
}

/// A pidfd of this process, as the bus hands the caller's.
pub(crate) fn own_pidfd() -> OwnedFd {
    let pid = atomos_syscall::process::getpid().expect("ours");
    atomos_syscall::process::pidfd_open(pid, PidfdFlags::empty()).expect("a pidfd")
}

/// logind's record of session `c1` of `uid`'s, opened through `service`
/// on seat0 at the machine, led by `leader`, in `state`, as systemd 263
/// writes it.
pub(crate) fn record(uid: u32, service: &str, leader: u32, state: &str) -> String {
    format!(
        "UID={uid}\nSTATE={state}\nREMOTE=0\nCLASS=user\nSCOPE=session-c1.scope\nSEAT=seat0\n\
         SERVICE={service}\nLEADER={leader}\n"
    )
}

/// The desktop's session `c1` of `uid`'s, led by `leader`, in `state`.
pub(crate) fn desktop(uid: u32, leader: u32, state: &str) -> String {
    record(uid, DESKTOP_SESSION.service, leader, state)
}
