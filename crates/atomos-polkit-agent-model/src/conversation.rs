// SPDX-License-Identifier: GPL-3.0-or-later

//! One authentication's dialog: GNOME Shell's `AuthenticationDialog`
//! (`js/ui/components/polkitAgent.js`, `main`) as a state machine. Each
//! [`Event`] -- a message of PAM's the authentication service says, the
//! person's answer, the service gone, the dialog dismissed, the asker's
//! withdrawal -- gives the [`Effect`]s the program carries out on the
//! screen and its connection to the service. The service is the party that
//! runs PAM's conversation for the dialog and tells the asker its verdict
//! itself; the dialog only shows what it says and hands it the answers.
//!
//! GNOME Shell's rules, kept:
//!
//! - a prompt shows the entry, empty, and its hint: PAM's own word, its
//!   last colon and the spaces around it taken away, or the translated
//!   "Password" where PAM asks `Password:`; an echoed prompt shows what is
//!   typed;
//! - an error or an information replaces the other;
//! - an answer hides both and waits;
//! - a failure says "Sorry, that didn't work. Please try again." unless
//!   PAM's own error is showing, and starts the conversation again for the
//!   same identity; the person tries again as often as PAM lets them;
//! - success, a dismissal or a withdrawal ends the dialog, once.
//!
//! **Departure.** GNOME Shell starts the conversation again whenever one
//! fails or its connection is lost, whatever came before. Where nothing the
//! person did came before -- the service unreachable, PAM unable to start,
//! the asker refusing the service, an account PAM locked before asking
//! (`pam_faillock`'s check), a service that dies while it asks -- that is a
//! loop with no end, each round a new conversation of root's and a journal
//! line. Here a conversation starts again only after an answer was written
//! on it. One that ends before the service said a word is the service
//! unavailable; one that ends after PAM spoke, with no answer given, is a
//! failure that stops: the dialog says so and leaves the person the cancel
//! and the choice of another identity, which starts anew.

use atomos_gettext::Message;

use crate::text;

/// What the authentication service says: one of PAM's messages, or its
/// verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Said {
    /// PAM asks for an answer: `PAM_PROMPT_ECHO_OFF` (a password, not
    /// shown) or `PAM_PROMPT_ECHO_ON` (shown as it is typed).
    Prompt {
        /// What it asks, as PAM's module words it.
        text: String,
        /// Whether the answer is shown as it is typed.
        echo: bool,
    },
    /// PAM's `PAM_ERROR_MSG`: something went wrong, said to the person.
    Error(String),
    /// PAM's `PAM_TEXT_INFO`: something to know.
    Info(String),
    /// PAM authenticated the account, and the asker was told.
    Success,
    /// The authentication failed, or the asker could not be told.
    Failure,
}

/// What happens to a dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The service said a message.
    Said(Said),
    /// The person gave an answer, which the program wrote to the service.
    Answered,
    /// The connection to the service ended without its last word, or could
    /// not be made.
    Lost,
    /// The person dismissed the dialog.
    Dismissed,
    /// The asker withdrew the question.
    Withdrawn,
}

/// What is shown in the dialog's line for messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shown {
    /// A message of the dialog's, translated by the program.
    Message(Message),
    /// What PAM said, in the language PAM's module said it in.
    Said(String),
}

/// How a dialog ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The service authenticated the person and told the asker.
    Authenticated,
    /// The person dismissed it.
    Dismissed,
    /// The asker withdrew the question.
    Withdrawn,
}

/// What the program does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// Show the entry, empty and open to typing, with its hint, the typing
    /// shown or not.
    Prompt {
        /// The entry's hint.
        hint: Shown,
        /// Whether what is typed is shown.
        echo: bool,
    },
    /// Show an error, and hide the information.
    Error(Shown),
    /// Show an information, and hide the error.
    Info(String),
    /// Hide the error and the information, and close the entry to typing
    /// while the service judges the answer.
    Wait,
    /// Close the connection to the service and open a new one, for the same
    /// identity.
    Restart,
    /// The conversation stops without an answer to try again with: close
    /// the connection, hide the entry, and leave the person the cancel and
    /// the choice of another identity.
    Stop,
    /// Close the connection and the dialog, and answer the asker.
    End(Outcome),
}

/// Where a dialog is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// A connection is opened, and the service has said nothing on it yet.
    Opened,
    /// The service has spoken on this connection, and asks nothing now.
    Speaking,
    /// The service asks; the entry is open.
    Asking,
    /// An answer was written; the service judges it.
    Judging,
    /// The conversation stopped, with nothing to try again with.
    Stopped,
    /// Over.
    Ended,
}

/// One authentication's dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conversation {
    phase: Phase,
    /// Whether an error is shown, which a failure does not overwrite.
    error_shown: bool,
}

impl Default for Conversation {
    fn default() -> Self {
        Self::new()
    }
}

impl Conversation {
    /// A dialog whose first connection to the service is being opened.
    #[must_use]
    pub fn new() -> Self {
        Self {
            phase: Phase::Opened,
            error_shown: false,
        }
    }

    /// Whether the dialog is over.
    #[must_use]
    pub fn ended(&self) -> bool {
        self.phase == Phase::Ended
    }

    /// Whether the service asks for an answer now.
    #[must_use]
    pub fn asking(&self) -> bool {
        self.phase == Phase::Asking
    }

    /// What `event` does.
    pub fn on(&mut self, event: Event) -> Vec<Effect> {
        if self.phase == Phase::Ended {
            return Vec::new();
        }
        match event {
            Event::Dismissed => self.end(Outcome::Dismissed),
            Event::Withdrawn => self.end(Outcome::Withdrawn),
            Event::Said(said) => self.said(said),
            Event::Answered if self.phase == Phase::Asking => {
                self.phase = Phase::Judging;
                self.error_shown = false;
                vec![Effect::Wait]
            }
            Event::Answered => Vec::new(),
            Event::Lost if self.phase == Phase::Opened => self.unavailable(),
            Event::Lost if self.phase == Phase::Stopped => Vec::new(),
            Event::Lost => self.failed(),
        }
    }

    /// What a message of the service's does.
    fn said(&mut self, said: Said) -> Vec<Effect> {
        if self.phase == Phase::Stopped {
            return Vec::new();
        }
        match said {
            Said::Prompt { text, echo } => {
                self.phase = Phase::Asking;
                vec![Effect::Prompt {
                    hint: hint(&text),
                    echo,
                }]
            }
            Said::Error(text) => {
                self.speaking();
                self.error_shown = true;
                vec![Effect::Error(Shown::Said(text))]
            }
            Said::Info(text) => {
                self.speaking();
                self.error_shown = false;
                vec![Effect::Info(text)]
            }
            Said::Success => self.end(Outcome::Authenticated),
            Said::Failure if self.phase == Phase::Opened => self.unavailable(),
            Said::Failure => self.failed(),
        }
    }

    /// The service has spoken on this connection: it is reached.
    fn speaking(&mut self) {
        if self.phase == Phase::Opened {
            self.phase = Phase::Speaking;
        }
    }

    /// The service ended a conversation without a word before its last:
    /// PAM could not start, or the asker refused the service. Trying again
    /// would meet the same at once, without end.
    fn unavailable(&mut self) -> Vec<Effect> {
        self.phase = Phase::Stopped;
        vec![
            Effect::Error(Shown::Message(text::UNAVAILABLE)),
            Effect::Stop,
        ]
    }

    /// A failure: said, unless PAM's own error shows; tried again where it
    /// judged an answer, and stopped where none was given.
    fn failed(&mut self) -> Vec<Effect> {
        let mut effects = Vec::new();
        if !self.error_shown {
            self.error_shown = true;
            effects.push(Effect::Error(Shown::Message(text::FAILED)));
        }
        if self.phase == Phase::Judging {
            self.phase = Phase::Opened;
            effects.push(Effect::Restart);
        } else {
            self.phase = Phase::Stopped;
            effects.push(Effect::Stop);
        }
        effects
    }

    /// The end, once.
    fn end(&mut self, outcome: Outcome) -> Vec<Effect> {
        self.phase = Phase::Ended;
        vec![Effect::End(outcome)]
    }
}

/// The entry's hint for PAM's prompt `text`: the translated "Password"
/// where PAM asks `Password:`, else its words without their last colon and
/// the spaces around them.
#[must_use]
pub(crate) fn hint(text: &str) -> Shown {
    if text == "Password:" || text == "Password: " {
        return Shown::Message(text::PASSWORD);
    }
    let trimmed = text.trim_end_matches(' ');
    Shown::Said(
        trimmed
            .strip_suffix(':')
            .unwrap_or(trimmed)
            .trim()
            .to_owned(),
    )
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Conversation, Effect, Event, Outcome, Said, Shown, hint};
    use crate::text;

    fn prompt(text: &str) -> Event {
        Event::Said(Said::Prompt {
            text: text.to_owned(),
            echo: false,
        })
    }

    #[test]
    fn a_password_asked_answered_and_accepted_ends_authenticated() {
        let mut dialog = Conversation::new();
        assert_eq!(
            dialog.on(prompt("Password: ")),
            [Effect::Prompt {
                hint: Shown::Message(text::PASSWORD),
                echo: false
            }]
        );
        assert!(dialog.asking());
        assert_eq!(dialog.on(Event::Answered), [Effect::Wait]);
        assert!(!dialog.asking());
        assert_eq!(
            dialog.on(Event::Said(Said::Success)),
            [Effect::End(Outcome::Authenticated)]
        );
        assert!(dialog.ended());
        assert_eq!(dialog.on(Event::Dismissed), []);
    }

    #[test]
    fn a_failure_says_sorry_and_tries_again() {
        let mut dialog = Conversation::default();
        dialog.on(prompt("Password: "));
        dialog.on(Event::Answered);
        assert_eq!(
            dialog.on(Event::Said(Said::Failure)),
            [Effect::Error(Shown::Message(text::FAILED)), Effect::Restart]
        );
        // The new connection asks again; the error stays until the answer.
        assert_eq!(dialog.on(prompt("Password:")).len(), 1);
        assert_eq!(dialog.on(Event::Answered), [Effect::Wait]);
        assert_eq!(
            dialog.on(Event::Said(Said::Failure)),
            [Effect::Error(Shown::Message(text::FAILED)), Effect::Restart]
        );
    }

    #[test]
    fn pam_s_own_error_is_not_overwritten_by_the_failure() {
        let mut dialog = Conversation::new();
        dialog.on(prompt("Password: "));
        dialog.on(Event::Answered);
        assert_eq!(
            dialog.on(Event::Said(Said::Error("Account locked".to_owned()))),
            [Effect::Error(Shown::Said("Account locked".to_owned()))]
        );
        assert_eq!(dialog.on(Event::Said(Said::Failure)), [Effect::Restart]);
        // An information replaces the error, and a failure then says sorry.
        dialog.on(prompt("Password: "));
        dialog.on(Event::Answered);
        assert_eq!(
            dialog.on(Event::Said(Said::Info("Touch the key".to_owned()))),
            [Effect::Info("Touch the key".to_owned())]
        );
        assert_eq!(
            dialog.on(Event::Said(Said::Failure)),
            [Effect::Error(Shown::Message(text::FAILED)), Effect::Restart]
        );
    }

    #[test]
    fn a_service_that_cannot_be_reached_leaves_only_the_cancel() {
        let mut dialog = Conversation::new();
        assert_eq!(
            dialog.on(Event::Lost),
            [
                Effect::Error(Shown::Message(text::UNAVAILABLE)),
                Effect::Stop
            ]
        );
        assert_eq!(dialog.on(Event::Lost), []);
        assert_eq!(dialog.on(prompt("Password:")), []);
        assert_eq!(dialog.on(Event::Answered), []);
        assert_eq!(
            dialog.on(Event::Dismissed),
            [Effect::End(Outcome::Dismissed)]
        );
    }

    #[test]
    fn a_failure_before_the_service_spoke_is_the_service_unavailable() {
        let mut dialog = Conversation::new();
        assert_eq!(
            dialog.on(Event::Said(Said::Failure)),
            [
                Effect::Error(Shown::Message(text::UNAVAILABLE)),
                Effect::Stop
            ]
        );
        assert_eq!(dialog.on(Event::Said(Said::Failure)), []);
    }

    #[test]
    fn a_failure_with_no_answer_given_stops() {
        // A fingerprint reader that gives up: a failure, not tried again.
        let mut dialog = Conversation::new();
        dialog.on(Event::Said(Said::Info("Place your finger".to_owned())));
        assert_eq!(
            dialog.on(Event::Said(Said::Failure)),
            [Effect::Error(Shown::Message(text::FAILED)), Effect::Stop]
        );
        assert_eq!(dialog.on(Event::Said(Said::Failure)), []);
        assert_eq!(dialog.on(prompt("Password:")), []);
        // An account PAM locked before it asked: its own error stays.
        let mut dialog = Conversation::new();
        dialog.on(Event::Said(Said::Error("The account is locked".to_owned())));
        assert_eq!(dialog.on(Event::Said(Said::Failure)), [Effect::Stop]);
        // A service that fails while it asks, before an answer.
        let mut dialog = Conversation::new();
        dialog.on(prompt("Password: "));
        assert_eq!(
            dialog.on(Event::Said(Said::Failure)),
            [Effect::Error(Shown::Message(text::FAILED)), Effect::Stop]
        );
    }

    #[test]
    fn a_connection_lost_after_the_service_spoke_is_a_failure() {
        let mut dialog = Conversation::new();
        dialog.on(Event::Said(Said::Info("Starting".to_owned())));
        assert_eq!(
            dialog.on(Event::Lost),
            [Effect::Error(Shown::Message(text::FAILED)), Effect::Stop]
        );
        let mut dialog = Conversation::new();
        dialog.on(Event::Said(Said::Error("No".to_owned())));
        assert_eq!(dialog.on(Event::Lost), [Effect::Stop]);
        let mut dialog = Conversation::new();
        dialog.on(prompt("Password: "));
        dialog.on(Event::Answered);
        assert_eq!(dialog.on(Event::Lost).last(), Some(&Effect::Restart));
    }

    #[test]
    fn an_answer_nobody_asked_for_does_nothing() {
        let mut dialog = Conversation::new();
        assert_eq!(dialog.on(Event::Answered), []);
        dialog.on(prompt("Password: "));
        dialog.on(Event::Answered);
        assert_eq!(dialog.on(Event::Answered), []);
    }

    #[test]
    fn a_withdrawal_ends_the_dialog_once() {
        let mut dialog = Conversation::new();
        assert_eq!(
            dialog.on(Event::Withdrawn),
            [Effect::End(Outcome::Withdrawn)]
        );
        assert_eq!(dialog.on(Event::Withdrawn), []);
        assert_eq!(dialog.on(Event::Said(Said::Success)), []);
    }

    #[test]
    fn an_echoed_prompt_shows_what_is_typed() {
        let mut dialog = Conversation::new();
        assert_eq!(
            dialog.on(Event::Said(Said::Prompt {
                text: "One-time code: ".to_owned(),
                echo: true
            })),
            [Effect::Prompt {
                hint: Shown::Said("One-time code".to_owned()),
                echo: true
            }]
        );
    }

    #[test]
    fn a_hint_is_pam_s_words_without_their_last_colon() {
        assert_eq!(hint("Password:"), Shown::Message(text::PASSWORD));
        assert_eq!(hint("Password: "), Shown::Message(text::PASSWORD));
        assert_eq!(hint("Passwort: "), Shown::Said("Passwort".to_owned()));
        assert_eq!(hint("  PIN :  "), Shown::Said("PIN".to_owned()));
        assert_eq!(hint("Token"), Shown::Said("Token".to_owned()));
        assert_eq!(hint("a: b:"), Shown::Said("a: b".to_owned()));
        assert_eq!(hint(""), Shown::Said(String::new()));
    }

    /// Any event.
    fn event() -> impl Strategy<Value = Event> {
        prop_oneof![
            "\\PC{0,8}".prop_map(|text| Event::Said(Said::Prompt { text, echo: false })),
            "\\PC{0,8}".prop_map(|text| Event::Said(Said::Error(text))),
            "\\PC{0,8}".prop_map(|text| Event::Said(Said::Info(text))),
            Just(Event::Said(Said::Success)),
            Just(Event::Said(Said::Failure)),
            Just(Event::Answered),
            Just(Event::Lost),
            Just(Event::Dismissed),
            Just(Event::Withdrawn),
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_dialog_ends_at_most_once_and_is_silent_after(
            events in proptest::collection::vec(event(), 0..40),
        ) {
            let mut dialog = Conversation::new();
            let mut ends = 0;
            for event in events {
                let ended_before = dialog.ended();
                let effects = dialog.on(event);
                if ended_before {
                    prop_assert!(effects.is_empty());
                }
                let ending = effects.iter().filter(|effect| matches!(effect, Effect::End(_))).count();
                prop_assert!(ending <= 1);
                if ending == 1 {
                    prop_assert_eq!(effects.len(), 1);
                    prop_assert!(dialog.ended());
                }
                ends += ending;
            }
            prop_assert!(ends <= 1);
        }

        #[test]
        fn the_conversation_is_started_again_only_for_an_answer(
            events in proptest::collection::vec(event(), 0..40),
        ) {
            let mut dialog = Conversation::new();
            let mut answers = 0_usize;
            let mut restarts = 0_usize;
            for event in events {
                let effects = dialog.on(event);
                answers += effects.iter().filter(|effect| **effect == Effect::Wait).count();
                restarts += effects.iter().filter(|effect| **effect == Effect::Restart).count();
                prop_assert!(restarts <= answers);
            }
        }
    }
}
