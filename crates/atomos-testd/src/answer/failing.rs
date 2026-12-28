// SPDX-License-Identifier: Apache-2.0

//! How an asking failed, as a type and as a line (M3.226): what a
//! system error's kind makes of it, and how a program of this daemon's run
//! by the prober says it.

use super::{Answer, Outcome, Unran};

/// Why an asking came to no answer it takes, and how ([`Outcome`]): the
/// one place a system error's kind is made an outcome ([`Failing::of`]),
/// and the one line a program of this daemon's run again -- inside the
/// namespace a claim is asked from (`ask-time`, `ask-nts`,
/// `time-connections`) or as the prober's auditor (`audit-tls`,
/// `audit-ssh`) -- says it in on its standard output, the outcome's word
/// first ([`Failing::written`]), read back by the prober into the claim's
/// answer ([`Failing::answer`]). So a question that went unanswered is kept
/// apart from one turned away or answered otherwise across the run between
/// them (M3.226).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Failing {
    /// How it failed.
    pub(crate) outcome: Outcome,
    /// What it met, as a person reads it.
    pub(crate) why: String,
}

impl Failing {
    /// How a step failed whose socket failed with an error of the kind
    /// `kind` -- or, where none, which answered and not as a client takes:
    /// no answer where its wait timed out; a refusal where the peer, or the
    /// way to it, turned it away -- the connection refused, reset or
    /// aborted, no route, not permitted; another answer otherwise.
    pub(crate) fn of(kind: Option<std::io::ErrorKind>, why: String) -> Self {
        use std::io::ErrorKind;

        let outcome = match kind {
            Some(ErrorKind::TimedOut | ErrorKind::WouldBlock) => Outcome::Silent,
            Some(
                ErrorKind::ConnectionRefused
                | ErrorKind::ConnectionReset
                | ErrorKind::ConnectionAborted
                | ErrorKind::HostUnreachable
                | ErrorKind::NetworkUnreachable
                | ErrorKind::PermissionDenied,
            ) => Outcome::Refused,
            Some(_) | None => Outcome::Otherwise,
        };
        Self { outcome, why }
    }

    /// The same, said after what was `asked`.
    pub(crate) fn after(self, asked: &str) -> Self {
        Self {
            why: format!("{asked}: {}", self.why),
            ..self
        }
    }

    /// The line it is said in: `<outcome>: <why>`, the outcome as its word
    /// ([`Outcome::word`]).
    pub(crate) fn written(&self) -> String {
        format!("{}: {}", self.outcome.word(), self.why)
    }

    /// The line `line` is, read back: none where it starts with no
    /// outcome's word.
    pub(crate) fn read(line: &str) -> Option<Self> {
        let (word, why) = line.split_once(": ")?;
        Some(Self {
            outcome: Outcome::read(word)?,
            why: why.to_owned(),
        })
    }

    /// The claim's answer where its asking failed so.
    pub(crate) fn answer(self) -> Answer {
        match self.outcome {
            Outcome::Otherwise => Answer::Failed(self.why),
            Outcome::Refused => Answer::Refused(self.why),
            Outcome::Silent => Answer::Silent(self.why),
            Outcome::Stopped => Answer::Stopped(self.why),
        }
    }

    /// The answer of a program that failed, `printed` what it said on its
    /// standard output and `said` all it said: as its line says it failed
    /// ([`Self::written`]), or, where it said no such line, another
    /// answer, what it said.
    pub(crate) fn of_program(printed: &str, said: &str) -> Answer {
        Self::read(printed.trim())
            .map_or_else(|| Answer::Failed(said.trim().to_owned()), Self::answer)
    }

    /// A step that failed with `outcome`, `why` what it met.
    pub(crate) fn new(outcome: Outcome, why: String) -> Self {
        Self { outcome, why }
    }

    /// The same, what it says said again by `say`: how it failed kept.
    pub(crate) fn reworded(self, say: impl FnOnce(&str) -> String) -> Self {
        Self {
            why: say(&self.why),
            ..self
        }
    }
}

/// What was found otherwise, as it is said: another answer.
impl From<String> for Failing {
    fn from(why: String) -> Self {
        Self::new(Outcome::Otherwise, why)
    }
}

/// A program a step asked that said nothing: not started, another answer;
/// not ended within its patience, no answer.
impl From<Unran> for Failing {
    fn from(unran: Unran) -> Self {
        match unran {
            Unran::Unstarted(why) => Self::new(Outcome::Otherwise, why),
            Unran::Unanswered(why) => Self::new(Outcome::Silent, why),
        }
    }
}

/// The claim's failed answer, as the step came to it.
impl From<Failing> for Answer {
    fn from(failing: Failing) -> Self {
        failing.answer()
    }
}

/// What it met.
impl std::fmt::Display for Failing {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.why)
    }
}

impl From<Failing> for String {
    /// What it met, where only a text is wanted: how it failed is then not
    /// a question.
    fn from(failing: Failing) -> Self {
        failing.why
    }
}

#[cfg(test)]
mod tests {
    use super::Failing;
    use crate::answer::{Answer, Outcome};

    #[test]
    fn how_an_asking_failed_is_its_socket_s_error_and_said_on_a_line_read_back_whole() {
        // Technique: partition of the kinds of error a socket fails with.
        // Oracle: the outcome rules of M3.226 -- a wait timed out is
        // no answer, a connection turned away a refusal, anything else
        // another answer.
        use std::io::ErrorKind;

        let of = |kind| Failing::of(kind, "why".to_owned()).outcome;
        for silent in [ErrorKind::TimedOut, ErrorKind::WouldBlock] {
            assert_eq!(of(Some(silent)), Outcome::Silent, "{silent:?}");
        }
        for refused in [
            ErrorKind::ConnectionRefused,
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::HostUnreachable,
            ErrorKind::NetworkUnreachable,
            ErrorKind::PermissionDenied,
        ] {
            assert_eq!(of(Some(refused)), Outcome::Refused, "{refused:?}");
        }
        assert_eq!(of(Some(ErrorKind::InvalidData)), Outcome::Otherwise);
        assert_eq!(of(None), Outcome::Otherwise);
        for outcome in Outcome::ALL {
            let failing = Failing {
                outcome,
                why: "no answer: timed out".to_owned(),
            };
            assert_eq!(Failing::read(&failing.written()), Some(failing));
        }
        assert_eq!(
            Failing::read("silent: no connection is made to 192.0.2.1:22: timed out")
                .map(Failing::answer),
            Some(Answer::Silent(
                "no connection is made to 192.0.2.1:22: timed out".to_owned()
            ))
        );
        assert_eq!(
            Failing::read("refused: no answer: Connection refused (os error 111)")
                .map(|failing| failing.after("the clock").answer()),
            Some(Answer::Refused(
                "the clock: no answer: Connection refused (os error 111)".to_owned()
            ))
        );
        assert_eq!(
            Failing::read("otherwise: the answer is no time").map(Failing::answer),
            Some(Answer::Failed("the answer is no time".to_owned()))
        );
        assert_eq!(
            Failing::read("stopped: the clock is not running").map(Failing::answer),
            Some(Answer::Stopped("the clock is not running".to_owned()))
        );
        assert_eq!(Failing::read("no connection is made: timed out"), None);
    }

    /// Requirement: M3.226 -- a program that failed is answered as its
    /// line says it failed, and with what it said where it said no such
    /// line. Technique: partition -- a line of how, and none. Oracle: the
    /// line's form, [`Failing::written`].
    #[test]
    fn a_program_that_failed_is_answered_as_its_line_says() {
        assert_eq!(
            Failing::of_program("silent: no answer\n", "silent: no answer\nwhy\n"),
            Answer::Silent("no answer".to_owned())
        );
        assert_eq!(
            Failing::of_program("", " it ended badly \n"),
            Answer::Failed("it ended badly".to_owned())
        );
    }
}
