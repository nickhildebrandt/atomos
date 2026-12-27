// SPDX-License-Identifier: Apache-2.0

//! The one way a seccomp filter's listener answers a call it was handed
//! (decision 0139; SC-12 as amended 2026-12-26): a [`trace`](crate::trace)
//! notes each call and lets it run; the build sandbox's machine
//! (roadmap M24.72) answers three calls in the kernel's place. Both take a
//! call, and answer it, through [`answer_one`]; what each does with it is
//! its [`Answer`].
//!
//! A call answered with a value is answered only once what it returns is
//! written into the caller's memory through `/proc/<pid>/mem`, the
//! notification found still waiting after the file was opened, so that the
//! memory is the caller's and no later process's of its ID
//! (`seccomp_unotify(2)`). A call that cannot be answered so is let run,
//! never left waiting, and said ([`Answered::LetRun`]): its program then
//! saw the machine it runs on, which the caller holds against it. A
//! buffer that is not there is the one exception: the call is let run, and
//! the kernel's `EFAULT` is the same on every machine ([`Answered::Faulted`]).

use std::os::fd::OwnedFd;
use std::os::unix::fs::FileExt as _;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, PoisonError};

use atomos_syscall::seccomp::{
    Instruction, Notification, SystemCall, seccomp_notify_answer, seccomp_notify_continue,
    seccomp_notify_id_valid, seccomp_notify_receive, seccomp_set_mode_filter,
};
use atomos_syscall_process::Errno;

/// What a listener does with a call it was handed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// Let it run, as the kernel answers it.
    Run,
    /// Write `written` at the caller's address `at`, then return `value`
    /// and no error, in the kernel's place.
    Written {
        /// What the call writes into the caller's buffer.
        written: Vec<u8>,
        /// The buffer's address, the call's own argument.
        at: u64,
        /// What the call returns: nought, or the length written.
        value: u32,
    },
}

/// Why a call was not answered as its [`Answer`] said, or the listener
/// could not go on.
#[derive(Debug, thiserror::Error)]
pub enum Unanswered {
    /// The listener has no answer for the call.
    #[error("{call} is no call this listener answers")]
    NotAnswered {
        /// The call, by its name.
        call: &'static str,
    },
    /// The caller's memory could not be opened.
    #[error("the memory of process {pid}, which waits in {call}, could not be opened")]
    Opened {
        /// The call.
        call: &'static str,
        /// The caller, in the listener's PID namespace.
        pid: u32,
        /// Why not.
        source: std::io::Error,
    },
    /// The caller no longer waited once its memory was opened.
    #[error("process {pid} no longer waits in {call}")]
    Gone {
        /// The call.
        call: &'static str,
        /// The caller.
        pid: u32,
        /// What the kernel answered.
        source: Errno,
    },
    /// What the call returns could not be written into the caller's buffer.
    #[error("the buffer process {pid} gave {call} could not be written")]
    Unwritten {
        /// The call.
        call: &'static str,
        /// The caller.
        pid: u32,
        /// Why not.
        source: std::io::Error,
    },
    /// The answer was refused.
    #[error("the answer to process {pid}'s {call} was refused")]
    Refused {
        /// The call.
        call: &'static str,
        /// The caller.
        pid: u32,
        /// What the kernel answered.
        source: Errno,
    },
    /// The thread that answers could not confine itself.
    #[error("the thread that answers could not confine itself")]
    Confined(#[source] Errno),
    /// The listener refused to hand over a call or to take an answer: no
    /// call is answered from here on.
    #[error("the listener could not be read")]
    Listener(#[source] Errno),
}

/// What became of a call [`answer_one`] took.
#[derive(Debug)]
pub enum Answered {
    /// No call: its thread ended before it was received or answered, or a
    /// signal interrupted the wait.
    Gone,
    /// The call was answered as its [`Answer`] said.
    Given,
    /// The caller's buffer is not there: the call was let run, and the
    /// kernel answers `EFAULT`, as it would on any machine.
    Faulted,
    /// The call could not be answered as its [`Answer`] said -- or no
    /// answer was made of it -- and was let run instead.
    LetRun(Unanswered),
}

/// The name of `notification`'s call.
fn called(notification: &Notification) -> &'static str {
    u32::try_from(notification.number)
        .ok()
        .and_then(SystemCall::from_number)
        .map_or("an unknown call", SystemCall::word)
}

/// Take the next call `listener` hands over, waiting for one, and answer
/// it as `decide` says of it -- an error of `decide` letting it run, said
/// to `noted` before the call goes on, so that whoever holds the reason
/// has it before the caller can end: a build that reads its listener's
/// failure once its programs ended never misses one.
///
/// # Errors
///
/// The listener's refusal, but for a thread that ended (`ENOENT`) and a
/// wait a signal interrupted (`EINTR`), which are [`Answered::Gone`].
pub fn answer_one(
    listener: &OwnedFd,
    decide: impl FnOnce(&Notification) -> Result<Answer, Unanswered>,
    noted: impl FnOnce(&Unanswered),
) -> Result<Answered, Errno> {
    let notification = match seccomp_notify_receive(listener) {
        Ok(notification) => notification,
        Err(error) if error == Errno::NOENT || error == Errno::INTR => {
            return Ok(Answered::Gone);
        }
        Err(error) => return Err(error),
    };
    let let_run = match decide(&notification) {
        Ok(Answer::Run) => None,
        Ok(Answer::Written { written, at, value }) => {
            match written_into(listener, &notification, &written, at).and_then(|()| {
                seccomp_notify_answer(listener, notification.id, value).map_err(|source| {
                    Unanswered::Refused {
                        call: called(&notification),
                        pid: notification.pid,
                        source,
                    }
                })
            }) {
                Ok(()) => return Ok(Answered::Given),
                Err(why) => Some(why),
            }
        }
        Err(why) => Some(why),
    };
    // An address the caller has no memory at: `/proc/<pid>/mem` says so as
    // `EIO`, and the kernel's `EFAULT` is the same on every machine.
    let faulted = matches!(
        &let_run,
        Some(Unanswered::Unwritten { source, .. })
            if source.raw_os_error() == Some(Errno::IO.raw_os_error())
    );
    if let Some(why) = let_run.as_ref().filter(|_| !faulted) {
        noted(why);
    }
    match seccomp_notify_continue(listener, notification.id) {
        Ok(()) => Ok(match let_run {
            None => Answered::Given,
            Some(_) if faulted => Answered::Faulted,
            Some(why) => Answered::LetRun(why),
        }),
        Err(error) if error == Errno::NOENT => Ok(Answered::Gone),
        Err(error) => Err(error),
    }
}

/// `written` written into the memory of `notification`'s caller at `at`:
/// its memory opened, then the notification found still waiting, so that
/// what was opened is the caller's.
fn written_into(
    listener: &OwnedFd,
    notification: &Notification,
    written: &[u8],
    at: u64,
) -> Result<(), Unanswered> {
    let (call, pid) = (called(notification), notification.pid);
    let memory = std::fs::OpenOptions::new()
        .write(true)
        .open(format!("/proc/{pid}/mem"))
        .map_err(|source| Unanswered::Opened { call, pid, source })?;
    seccomp_notify_id_valid(listener, notification.id).map_err(|source| Unanswered::Gone {
        call,
        pid,
        source,
    })?;
    memory
        .write_all_at(written, at)
        .map_err(|source| Unanswered::Unwritten { call, pid, source })
}

/// A thread that answers every call a listener hands it, as its decision
/// says, until the process ends -- and the first call it had to let run
/// instead, or the listener's refusal, said.
///
/// It is started before the filter is installed ([`Answering::ready`]),
/// and handed the filter's listener after ([`Answering::listen`]): a
/// filter is the thread's that installs it and its children's, so the
/// answering thread is not under it -- its own start asks the processors
/// it may run on (`pthread_getattr_np(3)`), which under the filter would
/// wait for an answer from itself. It confines itself instead, before it
/// takes the listener: `no_new_privs` and a filter of its own without a
/// listener -- the programs' calls and no more, so that a program that
/// reached it would gain no call it lacks.
#[derive(Debug)]
pub struct Answering {
    /// Where the listener is handed to the thread.
    listener: Sender<OwnedFd>,
    /// The first call let run where it was to be answered, or the
    /// listener's refusal, said.
    failed: Arc<Mutex<Option<String>>>,
}

impl Answering {
    /// The thread, started and confined by `filter`, waiting for a
    /// listener, to answer every call that listener hands over as `decide`
    /// says.
    ///
    /// # Errors
    ///
    /// The thread could not be started.
    pub fn ready(
        decide: fn(&Notification) -> Result<Answer, Unanswered>,
        filter: Vec<Instruction>,
    ) -> Result<Self, std::io::Error> {
        let failed = Arc::new(Mutex::new(None));
        let noted = Arc::clone(&failed);
        let note = move |why: &Unanswered| {
            noted
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get_or_insert_with(|| atomos_error::said(why));
        };
        let (listener, handed) = std::sync::mpsc::channel::<OwnedFd>();
        std::thread::Builder::new()
            .name("answering".to_owned())
            .spawn(move || {
                let confined = atomos_syscall::thread::set_no_new_privs(true)
                    .and_then(|()| seccomp_set_mode_filter(&filter));
                // No listener: the filter was never installed.
                let Ok(listener) = handed.recv() else {
                    return;
                };
                if let Err(error) = confined {
                    // Dropped, the listener answers every call `ENOSYS`:
                    // the build fails for it, said.
                    note(&Unanswered::Confined(error));
                    return;
                }
                loop {
                    // A call let run is said before it goes on (`noted`).
                    match answer_one(&listener, decide, &note) {
                        Ok(_) => {}
                        Err(error) => {
                            note(&Unanswered::Listener(error));
                            return;
                        }
                    }
                }
            })?;
        Ok(Self { listener, failed })
    }

    /// Hand the thread the filter's `listener`, installed since: from here
    /// on every call the filter hands over is answered.
    ///
    /// # Errors
    ///
    /// The thread is gone, and nothing would answer.
    pub fn listen(&self, listener: OwnedFd) -> Result<(), std::io::Error> {
        self.listener.send(listener).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "the thread that answers for the filter is gone",
            )
        })
    }

    /// The first call let run where it was to be answered, or the
    /// listener's refusal, said; or nothing.
    #[must_use]
    pub fn failure(&self) -> Option<String> {
        self.failed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use atomos_syscall::seccomp::{SystemCall, seccomp_set_mode_filter_listener};
    use atomos_testkit::timeout::Timeout;

    use super::{Answered, Unanswered, answer_one};

    /// Verifies: REQ-BUILD-721. Technique: state-transition -- a call
    /// handed over, refused by the decision, said, then let run. Oracle:
    /// `seccomp_unotify(2)`: the caller stays in its call until the listener
    /// answers it, so a reason said while the caller is still in `uname` --
    /// proc(5)'s `syscall` of its thread names the call -- and has not come
    /// back was said before the call went on -- a build that reads its listener's
    /// failure once its programs ended cannot miss it.
    #[test]
    fn a_call_let_run_is_said_before_it_goes_on() {
        let (handed, listening) = std::sync::mpsc::channel();
        let returned = Arc::new(AtomicBool::new(false));
        let came_back = Arc::clone(&returned);
        let watched = std::thread::spawn(move || {
            let uname: SystemCall = "uname".parse().expect("a call");
            atomos_syscall::thread::set_no_new_privs(true).expect("set");
            let listener = seccomp_set_mode_filter_listener(&crate::program::filter(&[uname]))
                .expect("installed");
            let thread = atomos_syscall::thread::gettid().expect("its ID");
            handed.send((listener, thread)).expect("handed over");
            let named = atomos_syscall::system::nodename();
            came_back.store(true, Ordering::SeqCst);
            named
        });
        let (listener, thread) = listening
            .recv_timeout(Timeout::Answer.duration())
            .expect("the watched thread's listener");
        let mut said_while_waiting = None;
        let answered = answer_one(
            &listener,
            |_| Err(Unanswered::NotAnswered { call: "uname" }),
            |why| {
                let calling = std::fs::read_to_string(format!(
                    "/proc/self/task/{}/syscall",
                    thread.as_raw_nonzero()
                ))
                .expect("the caller's call");
                said_while_waiting = Some((
                    atomos_error::said(why),
                    returned.load(Ordering::SeqCst),
                    calling,
                ));
            },
        )
        .expect("answered");
        assert!(matches!(
            answered,
            Answered::LetRun(Unanswered::NotAnswered { call: "uname" })
        ));
        let (said, caller_back, calling) = said_while_waiting.expect("said");
        assert!(said.contains("uname"), "{said}");
        assert!(!caller_back, "said only after the call went on");
        let uname: SystemCall = "uname".parse().expect("a call");
        assert_eq!(
            calling.split_whitespace().next(),
            Some(uname.number().to_string().as_str()),
            "the caller was not in its call when it was said: {calling}"
        );
        assert!(watched.join().expect("joined").is_ok());
    }
}
