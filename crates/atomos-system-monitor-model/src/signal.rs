// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-system-monitor`: `src/procdialogs.cpp`, `src/procactions.cpp`,
//! `src/action-impls/gsm-kill.c`; ported to Rust, sent through a pidfd and only to the
//! person's own processes.
//!
//! A signal sent to a process: End, Force Stop, Pause and Resume, which a
//! person confirms first (upstream's `src/procdialogs.cpp`), and who may
//! send them.
//!
//! Upstream sends by `kill(2)` with the process's ID, through a `pkexec`
//! helper where the process is another user's. Both are left behind:
//!
//! - **Only the person's own processes** ([`permitted`]): the System
//!   Monitor has no privileged path to another user's, by default and so
//!   far at all; the kernel refuses the same (kill(2): the sender's user ID
//!   is the target's). A privileged method that a caller is checked by is
//!   a later row of the roadmap's (M22.29).
//! - **Never a process the ID has been given to since.** Between the list
//!   a person read and the moment they confirm, the process may end and its
//!   ID be given to another, which a signal by ID would then reach.
//!   Instead the process is opened by its ID (`pidfd_open(2)`), its start
//!   is read again and held to the one the list showed -- the ID and the
//!   start together are one process -- and the signal is sent through the
//!   descriptor (`pidfd_send_signal(2)`), which can reach no other process
//!   whatever happens to the ID afterwards. A process that ended meanwhile
//!   is [`Error::Gone`], and nothing is signalled.

use std::os::fd::AsFd;
use std::str::FromStr;

use atomos_gettext::Message;
use atomos_syscall::process::PidfdFlags;
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::{Pid, Signal};

use crate::processes::Process;
use crate::text::Text;

/// What a person asks a process to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    /// End it, letting it clean up: `SIGTERM`.
    End,
    /// End it at once: `SIGKILL`.
    ForceStop,
    /// Stop it where it is: `SIGSTOP`.
    Pause,
    /// Let a stopped one run again: `SIGCONT`.
    Resume,
}

/// The process a signal is for, as the list showed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// Its ID.
    pub pid: u32,
    /// When it started, in clock ticks after boot: with the ID, the
    /// process itself.
    pub start_ticks: u64,
    /// Its real user ID.
    pub uid: u32,
    /// Its name, as the list showed it.
    pub name: String,
}

impl From<&Process> for Target {
    fn from(process: &Process) -> Self {
        Self {
            pid: process.pid,
            start_ticks: process.start_ticks,
            uid: process.uid,
            name: process.name.clone(),
        }
    }
}

/// Why a signal was not sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The process is another user's, which this program does not signal.
    #[error("the process is another user's")]
    NotPermitted,
    /// The process has ended, or its ID now names another.
    #[error("the process has ended")]
    Gone,
    /// The kernel refused for another reason.
    #[error("the signal could not be sent")]
    Failed {
        /// What the kernel answered.
        #[source]
        source: Errno,
    },
}

impl Error {
    /// The error number the failure is said by in [`KILL_FAILED`], as
    /// upstream's helper says it: the kernel's own for each case. The
    /// program writes it in words, the C library's text for it
    /// (`strerror_r(3)`, in the locale's language), as upstream's
    /// `g_strerror` does.
    #[must_use]
    pub const fn errno(self) -> Errno {
        match self {
            Self::NotPermitted => Errno::PERM,
            Self::Gone => Errno::SRCH,
            Self::Failed { source } => source,
        }
    }
}

/// The alert's heading where a signal failed.
pub const CANNOT_KILL: Message = Message::new("Cannot Kill Process");
/// The alert's text where a signal failed, `%i` the process's ID and `%s`
/// why: [`Error::errno`] in words (upstream's `src/action-impls/gsm-kill.c`).
pub const KILL_FAILED: Message = Message::new("Kill failed on %i: %s");
/// The question before ending one process, `%s` its name.
pub(crate) const END_ONE: Message = Message::new("End %s?");
/// The question before forcing one process to stop.
pub(crate) const FORCE_STOP_ONE: Message = Message::new("Force Stop %s?");
/// The question before pausing one process.
pub(crate) const PAUSE_ONE: Message = Message::new("Temporarily Stop %s?");
/// The question before ending several, `%d` how many.
pub(crate) const END_SELECTED: Message =
    Message::counted("End Selected Process?", "End %d Selected Processes?");
/// The question before forcing several to stop.
pub(crate) const FORCE_STOP_SELECTED: Message = Message::counted(
    "Force Stop Selected Process?",
    "Force Stop %d Selected Processes?",
);
/// The question before pausing several.
pub(crate) const PAUSE_SELECTED: Message = Message::counted(
    "Temporarily Stop Selected Process?",
    "Temporarily Stop %d Selected Processes?",
);
/// What ending risks.
pub(crate) const END_WARNING: Message =
    Message::new("Ending processes can result in data loss, crashes, and system failures");
/// What forcing a stop risks.
pub(crate) const FORCE_STOP_WARNING: Message =
    Message::new("Force stopping processes can result in data loss, crashes, and system failures");
/// What pausing risks.
pub(crate) const PAUSE_WARNING: Message = Message::new(
    "Stopping (pausing) processes can result in data loss, crashes, and system failures",
);
/// The button that ends.
pub const END_BUTTON: Message = Message::new("_End");
/// The button that forces a stop.
pub const FORCE_STOP_BUTTON: Message = Message::new("_Force Stop");
/// The button that pauses.
pub const PAUSE_BUTTON: Message = Message::new("_Pause");

/// Upstream's note of each single process's question.
const SINGLE_KILL: &str = "xgettext: primary alert message for killing single process";
/// Of ending one.
const SINGLE_END: &str = "xgettext: primary alert message for ending single process";
/// Of pausing one.
const SINGLE_PAUSE: &str = "SIGSTOP\nxgettext: primary alert message for stopping single process";
/// Of the questions for several.
const MULTIPLE_KILL: &str = "xgettext: primary alert message for killing multiple processes";
/// Of ending several.
const MULTIPLE_END: &str = "xgettext: primary alert message for ending multiple processes";
/// Of pausing several.
const MULTIPLE_PAUSE: &str =
    "SIGSTOP\nxgettext: primary alert message for stopping multiple processes";
/// Of a warning.
const SECONDARY: &str = "xgettext: secondary alert message";
/// Of pausing's warning.
const SECONDARY_PAUSE: &str = "SIGSTOP\nxgettext: secondary alert message";

/// A word that names no [`Action`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("\"{word}\" names no signal a person sends: end, force-stop, pause or resume")]
pub struct Unknown {
    /// The word.
    pub word: String,
}

impl FromStr for Action {
    type Err = Unknown;

    fn from_str(word: &str) -> Result<Self, Unknown> {
        [Self::End, Self::ForceStop, Self::Pause, Self::Resume]
            .into_iter()
            .find(|action| action.word() == word)
            .ok_or_else(|| Unknown {
                word: word.to_owned(),
            })
    }
}

impl Action {
    /// The word it is named by, the window's action's target.
    #[must_use]
    pub(crate) const fn word(self) -> &'static str {
        match self {
            Self::End => "end",
            Self::ForceStop => "force-stop",
            Self::Pause => "pause",
            Self::Resume => "resume",
        }
    }

    /// The signal it sends.
    #[must_use]
    pub(crate) const fn signal(self) -> Signal {
        match self {
            Self::End => Signal::TERM,
            Self::ForceStop => Signal::KILL,
            Self::Pause => Signal::STOP,
            Self::Resume => Signal::CONT,
        }
    }

    /// The question a person confirms before it is sent to `targets`, and
    /// what it risks and the button that sends it: nothing for Resume,
    /// which upstream sends at once.
    #[must_use]
    pub fn confirmation(self, targets: &[Target]) -> Option<Confirmation> {
        let (one, several, warning, button) = match self {
            Self::End => (END_ONE, END_SELECTED, END_WARNING, END_BUTTON),
            Self::ForceStop => (
                FORCE_STOP_ONE,
                FORCE_STOP_SELECTED,
                FORCE_STOP_WARNING,
                FORCE_STOP_BUTTON,
            ),
            Self::Pause => (PAUSE_ONE, PAUSE_SELECTED, PAUSE_WARNING, PAUSE_BUTTON),
            Self::Resume => return None,
        };
        let question = match targets {
            [target] => Text::with(one, &[short_name(&target.name)]),
            _ => Text::counting(several, u64::try_from(targets.len()).unwrap_or(u64::MAX)),
        };
        Some(Confirmation {
            question,
            warning,
            button,
        })
    }
}

/// What a person reads before a signal is sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Confirmation {
    /// The alert's heading.
    pub question: Text,
    /// What the signal risks.
    pub warning: Message,
    /// The button that sends it; the other cancels.
    pub button: Message,
}

/// A name as the question shows it: up to its first ` -`, as upstream cuts
/// a name that carries its arguments (`sshd: ada -- x`).
fn short_name(name: &str) -> &str {
    name.find(" -").map_or(name, |at| &name[..at])
}

/// Whether the person whose user ID is `own_uid` may signal `target`: only
/// where it is their own process.
#[must_use]
pub const fn permitted(target: &Target, own_uid: u32) -> bool {
    target.uid == own_uid
}

/// Sends `action` to `target` through `proc`, a descriptor of `/proc`: the
/// process opened by its ID, its start read again and held to the
/// target's, the signal sent through the process's descriptor.
pub(crate) fn deliver(
    proc: impl AsFd,
    target: &Target,
    action: Action,
    own_uid: u32,
) -> Result<(), Error> {
    if !permitted(target, own_uid) {
        return Err(Error::NotPermitted);
    }
    let pid = i32::try_from(target.pid)
        .ok()
        .and_then(Pid::from_raw)
        .ok_or(Error::Gone)?;
    let process = atomos_syscall::process::pidfd_open(pid, PidfdFlags::empty()).map_err(refusal)?;
    let stat = crate::reader::process_file(proc.as_fd(), target.pid, "stat").map_err(refusal)?;
    let now = crate::proc::stat::read(&stat).map_err(|_| Error::Gone)?;
    if now.start_ticks != target.start_ticks {
        return Err(Error::Gone);
    }
    atomos_syscall::process::pidfd_send_signal(&process, action.signal()).map_err(refusal)
}

/// The kernel's answer as why a signal was not sent: no such process is
/// [`Error::Gone`], a refusal [`Error::NotPermitted`].
fn refusal(errno: Errno) -> Error {
    match errno {
        Errno::SRCH | Errno::NOENT => Error::Gone,
        Errno::PERM => Error::NotPermitted,
        source => Error::Failed { source },
    }
}

/// Every message of this module.
pub(crate) fn messages() -> Vec<Message> {
    vec![
        CANNOT_KILL,
        KILL_FAILED,
        FORCE_STOP_ONE,
        END_ONE,
        PAUSE_ONE,
        FORCE_STOP_SELECTED,
        END_SELECTED,
        PAUSE_SELECTED,
        FORCE_STOP_WARNING,
        FORCE_STOP_BUTTON,
        END_WARNING,
        END_BUTTON,
        PAUSE_WARNING,
        PAUSE_BUTTON,
    ]
}

/// Upstream's note of `message`, where it has one.
pub(crate) fn note(message: Message) -> Option<&'static str> {
    Some(match message {
        FORCE_STOP_ONE => SINGLE_KILL,
        END_ONE => SINGLE_END,
        PAUSE_ONE => SINGLE_PAUSE,
        FORCE_STOP_SELECTED => MULTIPLE_KILL,
        END_SELECTED => MULTIPLE_END,
        PAUSE_SELECTED => MULTIPLE_PAUSE,
        FORCE_STOP_WARNING | END_WARNING => SECONDARY,
        PAUSE_WARNING => SECONDARY_PAUSE,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::Errno;
    use atomos_syscall_process::process::Signal;

    use super::{
        Action, Confirmation, END_BUTTON, END_WARNING, Error, PAUSE_WARNING, Target, note,
        permitted, refusal, short_name,
    };

    fn target(name: &str) -> Target {
        Target {
            pid: 42,
            start_ticks: 7,
            uid: 1000,
            name: name.to_owned(),
        }
    }

    #[test]
    fn each_action_is_named_by_its_word() {
        for action in [
            Action::End,
            Action::ForceStop,
            Action::Pause,
            Action::Resume,
        ] {
            assert_eq!(action.word().parse::<Action>(), Ok(action));
        }
        let unknown = "kill".parse::<Action>().expect_err("no action");
        assert_eq!(
            unknown,
            super::Unknown {
                word: "kill".to_owned()
            }
        );
        assert_eq!(
            unknown.to_string(),
            "\"kill\" names no signal a person sends: end, force-stop, pause or resume"
        );
    }

    #[test]
    fn each_action_sends_its_signal() {
        assert_eq!(Action::End.signal(), Signal::TERM);
        assert_eq!(Action::ForceStop.signal(), Signal::KILL);
        assert_eq!(Action::Pause.signal(), Signal::STOP);
        assert_eq!(Action::Resume.signal(), Signal::CONT);
    }

    #[test]
    fn a_confirmation_asks_by_name_or_by_count_and_resume_asks_nothing() {
        let one = Action::End
            .confirmation(&[target("sshd: ada -- x")])
            .expect("a question");
        assert_eq!(
            one,
            Confirmation {
                question: crate::text::Text::with(super::END_ONE, &["sshd: ada"]),
                warning: END_WARNING,
                button: END_BUTTON,
            }
        );
        assert_eq!(one.question.to_string(), "End sshd: ada?");
        let several = Action::ForceStop
            .confirmation(&[target("a"), target("b")])
            .expect("a question");
        assert_eq!(
            several.question.to_string(),
            "Force Stop 2 Selected Processes?"
        );
        assert_eq!(several.button.identifier, "_Force Stop");
        let paused = Action::Pause
            .confirmation(&[target("bash")])
            .expect("a question");
        assert_eq!(paused.question.to_string(), "Temporarily Stop bash?");
        assert_eq!(paused.warning, PAUSE_WARNING);
        assert_eq!(paused.button.identifier, "_Pause");
        assert_eq!(Action::Resume.confirmation(&[target("bash")]), None);
        assert_eq!(short_name("bash"), "bash");
    }

    #[test]
    fn only_the_person_s_own_processes_are_permitted() {
        assert!(permitted(&target("a"), 1000));
        assert!(!permitted(&target("a"), 1001));
        assert!(!permitted(&target("a"), 0));
    }

    #[test]
    fn the_kernel_s_answers_are_the_reasons_a_person_reads() {
        assert_eq!(refusal(Errno::SRCH), Error::Gone);
        assert_eq!(refusal(Errno::NOENT), Error::Gone);
        assert_eq!(refusal(Errno::PERM), Error::NotPermitted);
        assert_eq!(
            refusal(Errno::INVAL),
            Error::Failed {
                source: Errno::INVAL
            }
        );
        assert_eq!(Error::NotPermitted.errno(), Errno::PERM);
        assert_eq!(Error::Gone.errno(), Errno::SRCH);
        assert_eq!(
            Error::Failed {
                source: Errno::INVAL
            }
            .errno(),
            Errno::INVAL
        );
        assert_eq!(
            Error::NotPermitted.to_string(),
            "the process is another user's"
        );
        assert_eq!(Error::Gone.to_string(), "the process has ended");
        assert_eq!(
            atomos_error::said(&Error::Failed {
                source: Errno::INVAL
            }),
            format!("the signal could not be sent: {}", Errno::INVAL)
        );
    }

    #[test]
    fn every_question_and_warning_carries_upstream_s_note() {
        for message in super::messages() {
            let noted = note(message).is_some();
            let is_heading = matches!(
                message.identifier,
                "Cannot Kill Process" | "Kill failed on %i: %s" | "_End" | "_Force Stop" | "_Pause"
            );
            assert_eq!(noted, !is_heading, "{}", message.identifier);
        }
    }
}
