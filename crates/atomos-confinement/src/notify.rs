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

atomos_error::error! {
    /// Why a call was not answered as its [`Answer`] said, or the listener
    /// could not go on.
    #[derive(Debug)]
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
            #[source]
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
            #[source]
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
            #[source]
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
            #[source]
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
/// failure once its programs ended never misses one. A caller that left
/// its call before it was answered is [`Answered::Gone`], and nothing is
/// said of it.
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
        Err(error) => return gone_or(error),
    };
    let let_run = match decide(&notification) {
        Ok(Answer::Run) => None,
        Ok(Answer::Written { written, at, value }) => {
            match written_into(listener, &notification, &written, at)
                .and_then(|()| answered(listener, &notification, value))
            {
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
    // A caller that no longer waits -- a signal took it out of its call,
    // which the kernel starts again and hands over anew, or it ended --
    // saw nothing of this machine: no call let run, and nothing said; the
    // call goes on to `ENOENT` below.
    let left = let_run.is_some() && !faulted && caller_left(listener, &notification);
    if let Some(why) = let_run.as_ref().filter(|_| !faulted && !left) {
        noted(why);
    }
    match seccomp_notify_continue(listener, notification.id) {
        Ok(()) => Ok(match let_run {
            None => Answered::Given,
            Some(_) if faulted => Answered::Faulted,
            Some(why) => Answered::LetRun(why),
        }),
        Err(error) => gone_or(error),
    }
}

/// A listener's refusal, read: a thread that ended or left its call
/// (`ENOENT`), or a wait a signal interrupted (`EINTR`), is
/// [`Answered::Gone`]; any other is the listener's.
fn gone_or(error: Errno) -> Result<Answered, Errno> {
    if error == Errno::NOENT || error == Errno::INTR {
        Ok(Answered::Gone)
    } else {
        Err(error)
    }
}

/// `notification`'s call answered `value`, in the kernel's place.
fn answered(listener: &OwnedFd, notification: &Notification, value: u32) -> Result<(), Unanswered> {
    seccomp_notify_answer(listener, notification.id, value).map_err(|source| Unanswered::Refused {
        call: called(notification),
        pid: notification.pid,
        source,
    })
}

/// Whether `notification`'s caller has left its call: the notification no
/// longer valid (`seccomp_unotify(2)`, `SECCOMP_IOCTL_NOTIF_ID_VALID`).
fn caller_left(listener: &OwnedFd, notification: &Notification) -> bool {
    seccomp_notify_id_valid(listener, notification.id).is_err()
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
        let (listener, handed) = std::sync::mpsc::channel::<OwnedFd>();
        std::thread::Builder::new()
            .name("answering".to_owned())
            .spawn(move || {
                let confined = atomos_syscall::thread::set_no_new_privs(true)
                    .and_then(|()| seccomp_set_mode_filter(&filter));
                // No listener: the filter was never installed.
                let _ = handed
                    .recv()
                    .map(|listener| answer_all(&listener, confined, decide, &noted));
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

/// Every call `listener` hands over, answered as `decide` says, until the
/// listener refuses -- or none, where the thread that answers could not
/// confine itself (`confined`): dropped, the listener answers every call
/// `ENOSYS`, and the build fails for it. The first failure is said in
/// `failed`.
fn answer_all(
    listener: &OwnedFd,
    confined: Result<(), Errno>,
    decide: fn(&Notification) -> Result<Answer, Unanswered>,
    failed: &Mutex<Option<String>>,
) {
    let note = |why: &Unanswered| first_said(failed, why);
    let failure = match confined {
        Err(error) => Unanswered::Confined(error),
        // A call let run is said before it goes on (`noted`).
        Ok(()) => loop {
            if let Err(error) = answer_one(listener, decide, note) {
                break Unanswered::Listener(error);
            }
        },
    };
    note(&failure);
}

/// Nothing said of a call let run: for a listener that lets every call
/// run as it decided ([`crate::trace`]).
pub fn unsaid(_: &Unanswered) {}

/// The first failure said in `failed`; a later one is not.
fn first_said(failed: &Mutex<Option<String>>, why: &Unanswered) {
    failed
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get_or_insert_with(|| atomos_error::said(why));
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use atomos_syscall::seccomp::{
        Notification, SystemCall, seccomp_notify_id_valid, seccomp_set_mode_filter_listener,
    };
    use atomos_testkit::timeout::Timeout;

    use super::{Answer, Answered, Unanswered, answer_one};

    /// A thread under a filter whose listener `uname` waits for: it hands
    /// the listener over, calls `uname`, says so on `back` once that came
    /// back, and waits for `release` before it ends, so that its memory
    /// stays while a test looks at it.
    fn watched(
        release: std::sync::mpsc::Receiver<()>,
        back: std::sync::mpsc::Sender<()>,
    ) -> (
        std::os::fd::OwnedFd,
        std::thread::JoinHandle<Result<Vec<u8>, atomos_syscall_process::Errno>>,
    ) {
        let (handed, listening) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            let uname: SystemCall = "uname".parse().expect("a call");
            atomos_syscall::thread::set_no_new_privs(true).expect("set");
            let listener = crate::program::deny_system_calls(&[uname])
                .expect("installed")
                .expect("its listener");
            handed.send(listener).expect("handed over");
            let named = atomos_syscall::system::nodename();
            let _ = back.send(());
            let _ = release.recv_timeout(Timeout::Answer.duration());
            named
        });
        let listener = listening
            .recv_timeout(Timeout::Answer.duration())
            .expect("the watched thread's listener");
        (listener, thread)
    }

    /// What says a call let run into `said`, the first one only, as the
    /// answering thread says it.
    fn noting(said: &Mutex<Option<String>>) -> impl FnOnce(&Unanswered) + '_ {
        move |why| super::first_said(said, why)
    }

    /// Verifies: REQ-BUILD-721. Technique: state-transition -- the
    /// answering thread started, handed the listener of a filter that
    /// answers `uname`, and the caller's call answered. Oracle:
    /// `seccomp_unotify(2)` and uname(2): the caller's own `uname` comes
    /// back with the name the answer wrote, and nothing was let run.
    #[test]
    fn an_answering_thread_writes_its_answer_into_the_caller() {
        // The answer to `uname`: every name empty but the node's,
        // `answered`, written into the caller's buffer.
        let named = |notification: &Notification| -> Result<Answer, Unanswered> {
            let [buffer, ..] = notification.arguments;
            let node = 65;
            let written = std::iter::repeat_n(0, node)
                .chain(*b"answered")
                .chain(std::iter::repeat_n(0, 6 * 65 - node - 8))
                .collect();
            Ok(Answer::Written {
                written,
                at: buffer,
                value: 0,
            })
        };
        let answering =
            super::Answering::ready(named, crate::program::filter(&[])).expect("started");
        let (release, released) = std::sync::mpsc::channel();
        let (came_back, back) = std::sync::mpsc::channel();
        let (listener, thread) = watched(released, came_back);
        answering.listen(listener).expect("handed over");
        back.recv_timeout(Timeout::Answer.duration()).expect("back");
        release.send(()).expect("released");
        assert_eq!(thread.join().expect("joined").expect("named"), b"answered");
        assert_eq!(answering.failure(), None);
    }

    /// Verifies: REQ-BUILD-721. Technique: state-transition -- a call
    /// handed over, refused by the decision, said, then let run. Oracle:
    /// `seccomp_unotify(2)`: the caller stays in its call until the listener
    /// answers it, and its notification is valid (`SECCOMP_IOCTL_NOTIF_ID_VALID`)
    /// until then and no longer, so a reason said while the notification of
    /// its `uname` is still valid, the caller not come back, was said before
    /// the call went on -- a build that reads its listener's failure once its
    /// programs ended cannot miss it. proc(5)'s `syscall` is no such word:
    /// it says `running` of a thread not asleep, as a caller is between
    /// handing its call over and sleeping in it.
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
            handed.send(listener).expect("handed over");
            let named = atomos_syscall::system::nodename();
            came_back.store(true, Ordering::SeqCst);
            named
        });
        let listener = listening
            .recv_timeout(Timeout::Answer.duration())
            .expect("the watched thread's listener");
        let handed_over = std::cell::Cell::new(None);
        let mut said_while_waiting = None;
        let answered = answer_one(
            &listener,
            |notification| {
                handed_over.set(Some((notification.id, notification.number)));
                Err(Unanswered::NotAnswered { call: "uname" })
            },
            |why| {
                let (id, _) = handed_over.get().expect("the call handed over");
                said_while_waiting = Some((
                    atomos_error::said(why),
                    returned.load(Ordering::SeqCst),
                    seccomp_notify_id_valid(&listener, id),
                ));
            },
        )
        .expect("answered");
        assert!(matches!(
            answered,
            Answered::LetRun(Unanswered::NotAnswered { call: "uname" })
        ));
        let (said, caller_back, waiting) = said_while_waiting.expect("said");
        assert!(said.contains("uname"), "{said}");
        assert!(!caller_back, "said only after the call went on");
        assert_eq!(
            waiting,
            Ok(()),
            "the caller no longer waited when it was said"
        );
        let uname: SystemCall = "uname".parse().expect("a call");
        let (_, number) = handed_over.get().expect("the call handed over");
        assert_eq!(
            u32::try_from(number),
            Ok(uname.number()),
            "the call handed over"
        );
        assert!(watched.join().expect("joined").is_ok());
    }

    /// Verifies: REQ-BUILD-721. Technique: error guessing -- an answer
    /// written at address nought, which no caller has. Oracle: proc(5)'s
    /// `/proc/<pid>/mem` answers `EIO` there, and the call is let run, to
    /// the kernel's `EFAULT` for such a buffer on every machine: no failure
    /// said, and the caller's own `uname` comes back.
    #[test]
    fn a_buffer_the_caller_lacks_is_let_run_unsaid() {
        let (release, released) = std::sync::mpsc::channel();
        let (listener, thread) = watched(released, std::sync::mpsc::channel().0);
        let said = Mutex::new(None);
        let answered = answer_one(
            &listener,
            |_| {
                Ok(Answer::Written {
                    written: vec![0; 390],
                    at: 0,
                    value: 0,
                })
            },
            noting(&said),
        )
        .expect("answered");
        assert!(matches!(answered, Answered::Faulted), "{answered:?}");
        assert_eq!(said.into_inner().expect("held"), None);
        release.send(()).expect("released");
        assert!(thread.join().expect("joined").is_ok());
    }

    /// Verifies: REQ-BUILD-721. Technique: state-transition -- a caller
    /// that left its call between the hand-over and the answer, as one a
    /// signal took out of it does. Oracle: `seccomp_unotify(2)`: the
    /// notification is no longer valid, and its `CONTINUE` is `ENOENT`; the
    /// caller saw nothing of this machine, so nothing is said.
    #[test]
    fn a_caller_that_left_before_its_answer_is_gone_and_unsaid() {
        use atomos_syscall::seccomp::seccomp_notify_continue;
        let (release, released) = std::sync::mpsc::channel();
        let (came_back, back) = std::sync::mpsc::channel();
        let (listener, thread) = watched(released, came_back);
        let said = Mutex::new(None);
        let answered = answer_one(
            &listener,
            |notification| {
                // Let go, and back from its call: the kernel took the
                // notification away as the caller left it.
                seccomp_notify_continue(&listener, notification.id).expect("let go");
                back.recv_timeout(Timeout::Answer.duration()).expect("back");
                Err(Unanswered::NotAnswered { call: "uname" })
            },
            noting(&said),
        )
        .expect("answered");
        assert!(matches!(answered, Answered::Gone), "{answered:?}");
        assert_eq!(said.into_inner().expect("held"), None);
        release.send(()).expect("released");
        assert!(thread.join().expect("joined").is_ok());
    }

    /// Verifies: REQ-BUILD-721. Technique: state-transition -- a
    /// notification answered already, its caller still there, then ended,
    /// and a caller no process has. Oracle: `seccomp_unotify(2)` and
    /// proc(5): a stale notification is neither written into, though the
    /// caller's memory opens, nor answered; an ended caller is never
    /// written into -- its join returns once the kernel cleared its ID,
    /// before the kernel let go of the thread, whose memory may then still
    /// open with nothing in it, the notification invalid -- and the memory
    /// of a caller past `pid_max`'s limit, 2^22, does not open.
    #[test]
    fn a_stale_notification_is_neither_written_nor_answered() {
        use atomos_syscall::seccomp::{seccomp_notify_continue, seccomp_notify_receive};
        let (release, released) = std::sync::mpsc::channel();
        let (listener, thread) = watched(released, std::sync::mpsc::channel().0);
        let notification = seccomp_notify_receive(&listener).expect("its call");
        seccomp_notify_continue(&listener, notification.id).expect("let run");
        let written = super::written_into(&listener, &notification, b"x", 0);
        assert!(
            matches!(written, Err(Unanswered::Gone { call: "uname", .. })),
            "{written:?}"
        );
        let answered = super::answered(&listener, &notification, 0);
        assert!(
            matches!(answered, Err(Unanswered::Refused { call: "uname", .. })),
            "{answered:?}"
        );
        release.send(()).expect("released");
        assert!(thread.join().expect("joined").is_ok());
        let written = super::written_into(&listener, &notification, b"x", 0);
        assert!(
            matches!(
                written,
                Err(Unanswered::Opened { call: "uname", .. }
                    | Unanswered::Gone { call: "uname", .. })
            ),
            "{written:?}"
        );
        let nobody = Notification {
            pid: u32::MAX,
            ..notification
        };
        let written = super::written_into(&listener, &nobody, b"x", 0);
        assert!(
            matches!(written, Err(Unanswered::Opened { call: "uname", .. })),
            "{written:?}"
        );
    }

    /// Verifies: REQ-BUILD-721. Technique: partition of a listener's
    /// refusals -- `ENOENT`, `EINTR`, any other -- and a descriptor that is
    /// no listener. Oracle: `seccomp_unotify(2)`'s errors and ioctl(2)'s
    /// `ENOTTY`.
    #[test]
    fn a_listener_that_refuses_is_gone_or_said_as_its_refusal() {
        use atomos_syscall_process::Errno;
        assert!(matches!(super::gone_or(Errno::NOENT), Ok(Answered::Gone)));
        assert!(matches!(super::gone_or(Errno::INTR), Ok(Answered::Gone)));
        assert!(matches!(super::gone_or(Errno::BADF), Err(Errno::BADF)));
        super::unsaid(&Unanswered::NotAnswered { call: "uname" });
        let none: std::os::fd::OwnedFd = std::fs::File::open("/dev/null").expect("opened").into();
        let refused = answer_one(&none, |_| Ok(Answer::Run), |_| {});
        assert!(matches!(refused, Err(Errno::NOTTY)), "{refused:?}");
    }

    /// Verifies: REQ-BUILD-721. Technique: error guessing -- the answering
    /// thread unconfined, a listener that refuses, and a thread gone.
    /// Oracle: the answerer's own rule: no call is answered by an
    /// unconfined thread, the first failure is the one said, and a
    /// listener handed to no thread is refused.
    #[test]
    fn an_answerer_that_cannot_answer_says_why_once() {
        use atomos_syscall_process::Errno;
        let failed = std::sync::Mutex::new(None);
        let none: std::os::fd::OwnedFd = std::fs::File::open("/dev/null").expect("opened").into();
        super::answer_all(&none, Err(Errno::INVAL), |_| Ok(Answer::Run), &failed);
        super::answer_all(&none, Ok(()), |_| Ok(Answer::Run), &failed);
        noting(&failed)(&Unanswered::NotAnswered { call: "uname" });
        let said = failed.lock().expect("held").clone().expect("said");
        assert!(said.contains("could not confine itself"), "{said}");
        let failed = std::sync::Mutex::new(None);
        super::answer_all(&none, Ok(()), |_| Ok(Answer::Run), &failed);
        let said = failed.lock().expect("held").clone().expect("said");
        assert!(said.contains("listener could not be read"), "{said}");
        let (listener, handed) = std::sync::mpsc::channel();
        drop(handed);
        let answering = super::Answering {
            listener,
            failed: Arc::default(),
        };
        let refused = answering.listen(none).expect_err("no thread");
        assert_eq!(refused.kind(), std::io::ErrorKind::BrokenPipe);
        assert_eq!(answering.failure(), None);
    }

    /// Verifies: REQ-BUILD-721. Technique: state-transition -- a call
    /// handed over and waiting, then answered. Oracle: `seccomp_unotify(2)`:
    /// a notification is valid while its caller waits in the call, and no
    /// longer once the call went on -- as when a signal takes the caller out
    /// of it, or it ends -- so a caller that left is never said as a call
    /// let run.
    #[test]
    fn a_caller_that_left_its_call_is_told_from_one_still_waiting() {
        use atomos_syscall::seccomp::{seccomp_notify_continue, seccomp_notify_receive};
        let (handed, listening) = std::sync::mpsc::channel();
        let watched = std::thread::spawn(move || {
            let uname: SystemCall = "uname".parse().expect("a call");
            atomos_syscall::thread::set_no_new_privs(true).expect("set");
            let listener = seccomp_set_mode_filter_listener(&crate::program::filter(&[uname]))
                .expect("installed");
            handed.send(listener).expect("handed over");
            atomos_syscall::system::nodename()
        });
        let listener = listening
            .recv_timeout(Timeout::Answer.duration())
            .expect("the watched thread's listener");
        let notification = seccomp_notify_receive(&listener).expect("its call");
        assert!(!super::caller_left(&listener, &notification), "it waits");
        seccomp_notify_continue(&listener, notification.id).expect("let run");
        assert!(super::caller_left(&listener, &notification), "it went on");
        assert!(watched.join().expect("joined").is_ok());
    }
}
