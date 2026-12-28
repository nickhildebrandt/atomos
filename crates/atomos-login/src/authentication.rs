// SPDX-License-Identifier: Apache-2.0

//! One authentication: a PAM transaction of the service [`SERVICE`] for one
//! account, on a thread of its own -- a transaction belongs to the thread
//! that started it, and its modules block while they wait for an answer or
//! delay a failure -- talked to over two channels: the steps it reaches,
//! and the answers to its prompts.
//!
//! The transaction authenticates (`pam_authenticate`), then checks the
//! account (`pam_acct_mgmt`); a password that has expired is refused, with
//! what the module says of it, and not changed here: `pam_unix` writes the
//! shadow file only as root, which the daemon is not. Then it holds PAM to the account it was
//! started for: a module that changed `PAM_USER` fails the authentication,
//! so that a session only ever starts as the person who was asked for.
//!
//! It fails closed, always (desktop-quality SE-24): an answer that does not
//! come within the time given, a conversation abandoned, a style of message
//! PAM's standard does not define, or a module that cannot reach what it
//! needs (`PAM_AUTHINFO_UNAVAIL`) each end it without success.
//!
//! A transaction given up runs on until its module returns: a client that
//! begins anew while a module still blocks leaves a thread behind. At most
//! [`MOST_RUNNING`] run at once; a further one is not begun.
//!
//! A helper a module starts -- `unix_chkpwd`, a program of `pam_exec`'s --
//! inherits the thread's signal mask, the daemon's, in which `SIGTERM` and
//! `SIGINT` are blocked for the main thread to wait for: when the daemon
//! is stopped, such a helper is ended by the `SIGKILL` systemd sends what
//! is left of the unit.

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, SyncSender};
use std::time::Duration;

use atomos_journal::message as catalogue;
use atomos_pam::{Answer, Conversation, Flags, Item, Message, Pam, Status, Style};
use atomos_secret::{Bytes, SecretString};

use crate::places::{Held, Places};
use crate::protocol::{Note, NoteKind, Prompt, PromptStyle};

/// The PAM service: `/etc/pam.d/atomos-login`.
pub const SERVICE: &str = "atomos-login";

/// The most transactions whose threads run at once: one for each
/// connection served.
pub const MOST_RUNNING: usize = crate::server::MOST_CONNECTIONS;

/// How an authentication ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The person is who the account is, and may log in now.
    Authenticated,
    /// A guess failed: a wrong password, or a module's own limit reached.
    /// It counts against the account's run of failures (the throttle of
    /// decision 0270).
    Guessed(Status),
    /// The account may not log in now -- expired, refused, a new password
    /// refused, or `PAM_USER` changed by a module. No guess was spent.
    Refused(Status),
    /// It failed for a reason of the system's, or the conversation was
    /// abandoned: it failed closed, and no guess was spent.
    Unavailable(Status),
}

impl Outcome {
    /// The outcome of what the transaction ended with.
    fn of(ended: Result<(), Status>) -> Self {
        match ended {
            Ok(()) => Self::Authenticated,
            Err(
                status @ (Status::AUTH_ERR
                | Status::USER_UNKNOWN
                | Status::MAXTRIES
                | Status::CRED_INSUFFICIENT),
            ) => Self::Guessed(status),
            Err(
                status @ (Status::ACCT_EXPIRED
                | Status::PERM_DENIED
                | Status::AUTHTOK_ERR
                | Status::NEW_AUTHTOK_REQD),
            ) => Self::Refused(status),
            Err(status) => Self::Unavailable(status),
        }
    }
}

/// A step the transaction reached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A module asks: the notes said before, and the prompt.
    Asked {
        /// What the modules said since the last step.
        notes: Vec<Note>,
        /// What they ask.
        prompt: Prompt,
    },
    /// The transaction ended.
    Ended {
        /// What the modules said since the last step.
        notes: Vec<Note>,
        /// How it ended.
        outcome: Outcome,
    },
}

/// The conversation of the transaction's thread: notes gathered, each
/// prompt sent as a step and its answer awaited.
struct Bridge {
    /// The notes said since the last step, shared with the thread, which
    /// sends what is left when the transaction ends.
    notes: Rc<RefCell<Vec<Note>>>,
    /// Where the steps go.
    events: Sender<Event>,
    /// Where the answers come from.
    answers: Receiver<SecretString>,
    /// How long an answer is waited for.
    within: Duration,
    /// Whether a round has failed: every later one fails too.
    failed: bool,
}

impl Conversation for Bridge {
    fn converse(&mut self, messages: &[Message]) -> Option<Vec<Option<Answer>>> {
        // A conversation that failed once stays failed: an answer that
        // came too late for its prompt is never taken for the next one's.
        if self.failed {
            return None;
        }
        let answers = self.conversed(messages);
        self.failed = answers.is_none();
        answers
    }
}

impl Bridge {
    /// One round of the conversation.
    fn conversed(&mut self, messages: &[Message]) -> Option<Vec<Option<Answer>>> {
        let mut answers = Vec::with_capacity(messages.len());
        for message in messages {
            let style = match message.style {
                Style::Secret => PromptStyle::Secret,
                Style::Visible => PromptStyle::Visible,
                Style::Error | Style::Information => {
                    let kind = if message.style == Style::Error {
                        NoteKind::Error
                    } else {
                        NoteKind::Information
                    };
                    self.notes.borrow_mut().push(Note {
                        kind,
                        text: message.text.clone(),
                    });
                    answers.push(None);
                    continue;
                }
                Style::Unknown(_) => return None,
            };
            let asked = Event::Asked {
                notes: std::mem::take(&mut *self.notes.borrow_mut()),
                prompt: Prompt {
                    style,
                    text: message.text.clone(),
                },
            };
            self.events.send(asked).ok()?;
            #[expect(
                clippy::disallowed_methods,
                reason = "the person's answer is waited for within the conversation's own patience, `within`, which its caller set"
            )]
            let answer = self.answers.recv_timeout(self.within).ok()?;
            answers.push(Some(Bytes::from(answer)));
        }
        Some(answers)
    }
}

/// An authentication under way, from the side that talks to it.
#[derive(Debug)]
pub struct Authentication {
    /// Where the answers go; dropped, it abandons the conversation.
    answers: SyncSender<SecretString>,
    /// Where the steps come from.
    events: Receiver<Event>,
}

/// How a wait for the next step ended without one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Silent {
    /// No step within the time given.
    Late,
    /// The transaction's thread is gone.
    Gone,
}

impl Authentication {
    /// Begins authenticating `account` for `asker` -- the account of the
    /// caller that asks, which the modules see as `PAM_RUSER` and
    /// `pam_unix` writes in its line of each failure --, the stack read
    /// from `/etc/pam.d` or from `confdir` where one is given (a test's);
    /// each prompt's answer waited for at most `within`. Counted among
    /// `running` while its thread runs; `None`, and not begun, where
    /// [`MOST_RUNNING`] do already.
    #[must_use]
    pub fn begin(
        account: &str,
        asker: &str,
        confdir: Option<PathBuf>,
        within: Duration,
        running: &Arc<Places>,
    ) -> Option<Self> {
        // A place among those running, given back when the thread ends -- or,
        // never made, with the closure that owned it.
        let place = Held::among(running, MOST_RUNNING)?;
        let (answers, answered) = std::sync::mpsc::sync_channel(1);
        let (events, stepped) = std::sync::mpsc::channel();
        let (account, asker) = (account.to_owned(), asker.to_owned());
        let spawned = std::thread::Builder::new()
            .name("pam".to_owned())
            .spawn(move || {
                let transaction = Asked {
                    account: &account,
                    asker: &asker,
                    confdir: confdir.as_deref(),
                };
                transact(&transaction, answered, &events, within);
                drop(place);
            });
        // A thread that could not be made leaves the steps' channel closed:
        // the first wait says the transaction is gone, which fails closed.
        drop(spawned);
        Some(Self {
            answers,
            events: stepped,
        })
    }

    /// The next step, waited for at most `within`.
    ///
    /// # Errors
    ///
    /// [`Silent`]: none came in time, or the transaction is gone.
    #[expect(
        clippy::disallowed_methods,
        reason = "the next step is waited for within the caller's own patience, `within`"
    )]
    pub fn next(&self, within: Duration) -> Result<Event, Silent> {
        self.events
            .recv_timeout(within)
            .map_err(|error| match error {
                RecvTimeoutError::Timeout => Silent::Late,
                RecvTimeoutError::Disconnected => Silent::Gone,
            })
    }

    /// Hands the transaction the answer to its prompt; `false` where it
    /// no longer waits for one.
    #[must_use]
    pub fn answer(&self, answer: SecretString) -> bool {
        self.answers.try_send(answer).is_ok()
    }
}

/// What a transaction is asked: for whom, by whom, and with which stacks.
struct Asked<'a> {
    /// The account authenticated.
    account: &'a str,
    /// The account of the caller that asks.
    asker: &'a str,
    /// The stacks' directory, a test's; `None` for `/etc/pam.d`.
    confdir: Option<&'a Path>,
}

/// The transaction, on its own thread, to its end.
fn transact(
    asked: &Asked<'_>,
    answers: Receiver<SecretString>,
    events: &Sender<Event>,
    within: Duration,
) {
    let notes = Rc::new(RefCell::new(Vec::new()));
    let bridge = Bridge {
        notes: Rc::clone(&notes),
        events: events.clone(),
        answers,
        within,
        failed: false,
    };
    let ended =
        Pam::start(SERVICE, Some(asked.account), bridge, asked.confdir).and_then(|mut pam| {
            pam.set_item(Item::RemoteUser, asked.asker)?;
            authenticated(pam, asked.account)
        });
    // The other side may be gone: then nobody waits for the end.
    let _ = events.send(Event::Ended {
        notes: notes.take(),
        outcome: Outcome::of(ended),
    });
}

/// The person authenticated, the account checked, and PAM still holding
/// the account asked for.
fn authenticated(mut pam: Pam, account: &str) -> Result<(), Status> {
    let flags = Flags::DISALLOW_NULL_AUTHTOK;
    pam.authenticate(flags)?;
    // An expired password is refused, not changed: `pam_unix` writes the
    // shadow file only as root, which the daemon is not.
    pam.acct_mgmt(flags)?;
    same_account(pam.user()?.as_deref(), account)
}

/// Whether PAM still holds `account`: a module that changed `PAM_USER`
/// is refused (`PAM_PERM_DENIED`).
fn same_account(held: Option<&str>, account: &str) -> Result<(), Status> {
    if held == Some(account) {
        Ok(())
    } else {
        Err(Status::PERM_DENIED)
    }
}

/// The catalogue's message an authentication's outcome is recorded as,
/// and the PAM status it ended with where it failed (decision 0256): a
/// security receiver takes it by its identity (`atomos_node::security`).
#[must_use]
pub fn recorded(outcome: Outcome) -> (&'static catalogue::Message, Option<Status>) {
    match outcome {
        Outcome::Authenticated => (&catalogue::AUTHENTICATION_SUCCEEDED, None),
        Outcome::Guessed(status) | Outcome::Refused(status) | Outcome::Unavailable(status) => {
            (&catalogue::AUTHENTICATION_FAILED, Some(status))
        }
    }
}

/// The status an authentication's outcome is said with in the journal.
#[must_use]
pub fn said(outcome: Outcome) -> String {
    match outcome {
        Outcome::Authenticated => "authenticated".to_owned(),
        Outcome::Guessed(status) => format!("failed ({})", status.name()),
        Outcome::Refused(status) => format!("refused ({})", status.name()),
        Outcome::Unavailable(status) => format!("failed closed ({})", status.name()),
    }
}

/// How a wait for a step that ended without one is said in the journal,
/// the step waited for `within`.
#[must_use]
pub fn silent_said(silent: Silent, within: Duration) -> String {
    match silent {
        Silent::Late => format!(
            "failed closed (no step of PAM's within {} s)",
            within.as_secs_f64()
        ),
        Silent::Gone => "failed closed (the transaction's thread is gone)".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::time::Duration;

    use atomos_pam::{Conversation as _, Message, Status, Style};
    use atomos_secret::SecretString;

    use super::{
        Authentication, Bridge, Event, Outcome, SERVICE, Silent, recorded, said, same_account,
        silent_said,
    };
    use crate::protocol::{Note, NoteKind, Prompt, PromptStyle};

    fn message(style: Style, text: &str) -> Message {
        Message {
            style,
            text: text.to_owned(),
        }
    }

    /// Verifies: REQ-LOGIN-44. Technique: partition. Oracle: specification (no step in
    /// time is late, a thread gone is gone).
    ///
    /// Partition of a wait for the next step that ends without one: the
    /// bound under test, 10 ms, passed with nothing sent, and the
    /// transaction's side gone. Oracle: [`Authentication::next`]'s
    /// contract, `Late` and `Gone`. The bound is held by its cause, never by
    /// how soon it came (§5d rule 45): nothing is ever sent on the channel,
    /// so no load can make a step arrive within it.
    #[test]
    fn a_transaction_that_says_nothing_is_late_and_one_gone_is_gone() {
        let (events, stepped) = std::sync::mpsc::channel();
        let (answers, _answered) = std::sync::mpsc::sync_channel(1);
        let authentication = Authentication {
            answers,
            events: stepped,
        };
        assert_eq!(
            authentication.next(Duration::from_millis(10)).err(),
            Some(Silent::Late)
        );
        drop(events);
        assert_eq!(
            authentication.next(Duration::from_millis(10)).err(),
            Some(Silent::Gone)
        );
    }

    #[test]
    fn notes_go_with_the_next_prompt_and_its_answer_comes_back() {
        let (events, stepped) = std::sync::mpsc::channel();
        let (answers, answered) = std::sync::mpsc::sync_channel(1);
        let mut bridge = Bridge {
            notes: Rc::new(RefCell::new(Vec::new())),
            events,
            answers: answered,
            within: atomos_testkit::timeout::Timeout::Answer.duration(),
            failed: false,
        };
        answers.send(SecretString::from("right")).expect("sent");
        let given = bridge
            .converse(&[
                message(Style::Information, "Welcome"),
                message(Style::Error, "Caps Lock is on"),
                message(Style::Secret, "Password: "),
            ])
            .expect("answered");
        assert_eq!(given.len(), 3);
        assert!(given[0].is_none() && given[1].is_none());
        assert_eq!(
            given[2]
                .as_ref()
                .map(atomos_secret::SecretBox::expose_secret),
            Some(&b"right"[..])
        );
        assert_eq!(
            stepped.try_recv(),
            Ok(Event::Asked {
                notes: vec![
                    Note {
                        kind: NoteKind::Information,
                        text: "Welcome".to_owned()
                    },
                    Note {
                        kind: NoteKind::Error,
                        text: "Caps Lock is on".to_owned()
                    },
                ],
                prompt: Prompt {
                    style: PromptStyle::Secret,
                    text: "Password: ".to_owned()
                },
            })
        );
    }

    #[test]
    fn a_visible_prompt_is_asked_as_visible_and_its_answer_comes_back() {
        // Technique: equivalence class of PAM's styles, the one the
        // conversation above leaves out. Oracle: PAM's PAM_PROMPT_ECHO_ON
        // is the interface's "visible" (docs/desktop/login.md), whose
        // answer goes back to the module as typed.
        let (mut bridge, answers, stepped) =
            bridged(atomos_testkit::timeout::Timeout::Answer.duration());
        answers.send(SecretString::from("4711")).expect("sent");
        let given = bridge
            .converse(&[message(Style::Visible, "Token: ")])
            .expect("answered");
        assert_eq!(
            given
                .iter()
                .map(|answer| answer.as_ref().map(atomos_secret::SecretBox::expose_secret))
                .collect::<Vec<_>>(),
            [Some(&b"4711"[..])]
        );
        assert_eq!(
            stepped.try_recv(),
            Ok(Event::Asked {
                notes: Vec::new(),
                prompt: Prompt {
                    style: PromptStyle::Visible,
                    text: "Token: ".to_owned()
                },
            })
        );
    }

    /// A bridge waiting `within` for an answer, with the ends of its
    /// channels: where answers go in, and where steps come out.
    fn bridged(
        within: Duration,
    ) -> (
        Bridge,
        std::sync::mpsc::SyncSender<SecretString>,
        std::sync::mpsc::Receiver<Event>,
    ) {
        let (events, stepped) = std::sync::mpsc::channel();
        let (answers, answered) = std::sync::mpsc::sync_channel(1);
        let bridge = Bridge {
            notes: Rc::new(RefCell::new(Vec::new())),
            events,
            answers: answered,
            within,
            failed: false,
        };
        (bridge, answers, stepped)
    }

    /// Verifies: REQ-LOGIN-44. Technique: partition. Oracle: specification.
    ///
    /// Partition of a conversation's failures: a style the standard does not
    /// define, no answer within the bound under test (10 ms), the answers'
    /// side gone, the steps' side gone. Oracle: the module's contract, it
    /// fails closed (desktop-quality SE-24). The bound is held by its cause,
    /// never by how soon it came (§5d rule 45): the prompt was sent and no
    /// answer is ever, so no load can make one arrive within it.
    #[test]
    fn a_conversation_fails_closed() {
        let within = Duration::from_millis(10);
        // A style the standard does not define.
        let (mut bridge, _answers, _stepped) = bridged(within);
        assert!(
            bridge
                .converse(&[message(Style::Unknown(7), "?")])
                .is_none()
        );
        // No answer in time: the prompt was asked, and the wait ran out.
        let (mut bridge, _answers, stepped) = bridged(within);
        assert!(
            bridge
                .converse(&[message(Style::Visible, "Name: ")])
                .is_none()
        );
        assert!(
            matches!(stepped.try_recv(), Ok(Event::Asked { .. })),
            "the prompt was asked before the wait"
        );
        // The answers' side gone; the steps' side gone.
        let (mut bridge, answers, _stepped) = bridged(within);
        drop(answers);
        assert!(
            bridge
                .converse(&[message(Style::Visible, "Name: ")])
                .is_none()
        );
        let (mut bridge, _answers, stepped) = bridged(within);
        drop(stepped);
        assert!(
            bridge
                .converse(&[message(Style::Secret, "Password: ")])
                .is_none()
        );
    }

    /// Verifies: REQ-LOGIN-45. Technique: state-transition. Oracle: specification.
    ///
    /// State transition of a conversation: failed for want of an answer
    /// within the bound under test (10 ms), then asked again with the late
    /// answer waiting. Oracle: the module's contract, an answer too late for
    /// its prompt is never taken for the next one's. The bound is held by
    /// its cause, never by how soon it came (§5d rule 45): the answer is sent
    /// only after the first round has failed, so no load can bring it within
    /// the bound.
    #[test]
    fn an_answer_too_late_for_its_prompt_is_never_taken_for_the_next() {
        let (mut bridge, answers, _stepped) = bridged(Duration::from_millis(10));
        assert!(
            bridge
                .converse(&[message(Style::Secret, "Password: ")])
                .is_none()
        );
        // The late answer comes, and a module asks again: the conversation
        // stays failed, and the answer is never judged.
        answers.send(SecretString::from("late")).expect("sent");
        assert!(
            bridge
                .converse(&[message(Style::Secret, "Code: ")])
                .is_none()
        );
    }

    /// Verifies: REQ-LOGIN-42, REQ-LOGIN-44. Technique: partition. Oracle: specification.
    #[test]
    fn an_outcome_is_a_guess_a_refusal_or_a_failure_of_the_system_s() {
        assert_eq!(Outcome::of(Ok(())), Outcome::Authenticated);
        for status in [
            Status::AUTH_ERR,
            Status::USER_UNKNOWN,
            Status::MAXTRIES,
            Status::CRED_INSUFFICIENT,
        ] {
            assert_eq!(Outcome::of(Err(status)), Outcome::Guessed(status));
        }
        for status in [
            Status::ACCT_EXPIRED,
            Status::PERM_DENIED,
            Status::AUTHTOK_ERR,
            Status::NEW_AUTHTOK_REQD,
        ] {
            assert_eq!(Outcome::of(Err(status)), Outcome::Refused(status));
        }
        for status in [
            Status::AUTHINFO_UNAVAIL,
            Status::CONV_ERR,
            Status::SYSTEM_ERR,
        ] {
            assert_eq!(Outcome::of(Err(status)), Outcome::Unavailable(status));
        }
        assert_eq!(said(Outcome::Authenticated), "authenticated");
        assert_eq!(
            said(Outcome::Guessed(Status::AUTH_ERR)),
            "failed (PAM_AUTH_ERR)"
        );
        assert_eq!(
            said(Outcome::Refused(Status::ACCT_EXPIRED)),
            "refused (PAM_ACCT_EXPIRED)"
        );
        assert_eq!(
            said(Outcome::Unavailable(Status::CONV_ERR)),
            "failed closed (PAM_CONV_ERR)"
        );
        assert_eq!(
            silent_said(Silent::Late, Duration::from_millis(10)),
            "failed closed (no step of PAM's within 0.01 s)"
        );
        assert_eq!(
            silent_said(Silent::Gone, Duration::from_millis(10)),
            "failed closed (the transaction's thread is gone)"
        );
    }

    /// Verifies: REQ-LOGIN-43. Technique: partition. Oracle: specification.
    #[test]
    fn an_outcome_is_recorded_as_the_catalogue_s_message_with_the_status_it_failed_with() {
        // Decision 0256: a reader -- the security receiver's selection --
        // finds the outcome by its identity; only a failure has a status.
        let (message, status) = recorded(Outcome::Authenticated);
        assert_eq!(message.name, "authentication-succeeded");
        assert_eq!(status, None);
        for (outcome, failed_with) in [
            (Outcome::Guessed(Status::AUTH_ERR), Status::AUTH_ERR),
            (Outcome::Refused(Status::ACCT_EXPIRED), Status::ACCT_EXPIRED),
            (Outcome::Unavailable(Status::SYSTEM_ERR), Status::SYSTEM_ERR),
        ] {
            let (message, status) = recorded(outcome);
            assert_eq!(message.name, "authentication-failed", "{outcome:?}");
            assert_eq!(status, Some(failed_with), "{outcome:?}");
        }
    }

    #[test]
    fn the_unit_a_siem_takes_its_outcomes_from_is_named_as_the_program() {
        // Decision 0356: a security receiver takes the outcomes only where
        // journald says this unit wrote them; the daemon's unit is named
        // as its program, `atomos-login`, as its PAM service is.
        assert_eq!(
            atomos_journal::message::LOGIN_UNIT,
            format!("{}.service", env!("CARGO_PKG_NAME"))
        );
        assert_eq!(
            atomos_journal::message::LOGIN_UNIT,
            format!("{SERVICE}.service")
        );
    }

    #[test]
    fn a_module_that_changed_the_account_is_refused() {
        assert_eq!(same_account(Some("alice"), "alice"), Ok(()));
        assert_eq!(
            same_account(Some("root"), "alice"),
            Err(Status::PERM_DENIED)
        );
        assert_eq!(same_account(None, "alice"), Err(Status::PERM_DENIED));
    }
}
