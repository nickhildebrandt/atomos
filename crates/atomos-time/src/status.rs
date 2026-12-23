// SPDX-License-Identifier: Apache-2.0

//! What the time service knows, in a file of its own, [`FILE`]: whether the
//! clock is synchronised, how far off it is thought and how surely, and
//! each source's part in it. Written whole after every poll by
//! `atomos-time synchronise` -- into a file beside it, then renamed over it,
//! so that a reader never sees half of one -- and read by `atomos-time
//! status`, which the claims and `atomos-node` ask. No listener: nothing
//! answers on a socket for it (the observation socket of ntpd-rs, mode
//! 0666, was audit finding NTP-041).
//!
//! ```text
//! # atomos-time status (decision 0207)
//! synchronised yes
//! offset -123456
//! uncertainty 456789
//! quorum 2
//! source ptbtime1.ptb.de ptb.de agreeing 12000 300000
//! source sth1.nts.netnod.se netnod.se unreached - - no answer to the key exchange
//! source 192.0.2.1 - agreeing 15000 310000
//! source hypervisor kvm agreeing 1000 2000
//! ```
//!
//! Times are whole nanoseconds; `-` is none known -- of a source's
//! operator, a server of no known operator (decision 0207). A line ends at
//! its line feed alone and holds no control character; a reason, the rest
//! of its line, is said last.

use std::fmt::Write as _;

/// Where the record is.
pub const FILE: &str = "/run/atomos-time/status";

/// What the time service knows.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Status {
    /// Whether the clock was set from sources that met the quorum, and has
    /// been kept since.
    pub synchronised: bool,
    /// How far the clock is thought off, in nanoseconds: positive where it
    /// is behind.
    pub offset: Option<i64>,
    /// How surely, one standard deviation, in nanoseconds.
    pub uncertainty: Option<i64>,
    /// How many known operators must agree (decision 0207).
    pub quorum: usize,
    /// Each source, in the order the configuration names them.
    pub sources: Vec<Source>,
}

/// A source's part in the clock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// A server's name, or `hypervisor`.
    pub name: String,
    /// Its operator (decision 0207), or the hypervisor's kind; none where
    /// it is not known, `-` in the record.
    pub operator: Option<String>,
    /// Where it stands.
    pub state: State,
    /// Its offset, in nanoseconds, where measured.
    pub offset: Option<i64>,
    /// Its uncertainty, in nanoseconds, where measured.
    pub uncertainty: Option<i64>,
    /// Why it stands where it does, where something went wrong: the
    /// refusal of its key exchange, a packet it sent that was not proven.
    pub reason: Option<String>,
}

/// Where a source stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Among those that agree, and so keeping the clock.
    Agreeing,
    /// Answering, but outside the interval the majority agrees on.
    Outvoted,
    /// Answering, but not synchronised itself.
    Unsynchronised,
    /// Not answering, or not with anything proven.
    Unreached,
}

impl State {
    /// The word the record writes it with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Agreeing => "agreeing",
            Self::Outvoted => "outvoted",
            Self::Unsynchronised => "unsynchronised",
            Self::Unreached => "unreached",
        }
    }
}

impl std::str::FromStr for State {
    type Err = Malformed;

    fn from_str(word: &str) -> Result<Self, Malformed> {
        Ok(match word {
            "agreeing" => Self::Agreeing,
            "outvoted" => Self::Outvoted,
            "unsynchronised" => Self::Unsynchronised,
            "unreached" => Self::Unreached,
            _ => return Err(Malformed::Word(word.to_owned())),
        })
    }
}

/// Why a record is not one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// A line that holds a control character.
    #[error("line {0}: a control character, which no record has")]
    Control(usize),
    /// A line that is none of the record's.
    #[error("line {0}: no line of the record's")]
    Unknown(usize),
    /// A line said twice that is said once.
    #[error("line {0}: said twice")]
    Twice(usize),
    /// A value that is not what its place takes.
    #[error("{0:?} is not what its place in the record takes")]
    Word(String),
    /// A line the record must have, missing.
    #[error("{0} is not said")]
    Missing(&'static str),
}

impl Status {
    /// The record as the service writes it, which [`Status::read`] reads
    /// back as this value. A reason's control characters are written as
    /// spaces.
    #[must_use]
    pub fn written(&self) -> String {
        let mut out = String::from("# atomos-time status (decision 0207)\n");
        let _ = writeln!(
            out,
            "synchronised {}",
            if self.synchronised { "yes" } else { "no" }
        );
        let _ = writeln!(out, "offset {}", known(self.offset));
        let _ = writeln!(out, "uncertainty {}", known(self.uncertainty));
        let _ = writeln!(out, "quorum {}", self.quorum);
        for source in &self.sources {
            let _ = write!(
                out,
                "source {} {} {} {} {}",
                source.name,
                source.operator.as_deref().unwrap_or("-"),
                source.state.word(),
                known(source.offset),
                known(source.uncertainty)
            );
            if let Some(reason) = &source.reason {
                let reason: String = reason
                    .chars()
                    .map(|character| {
                        if character.is_control() {
                            ' '
                        } else {
                            character
                        }
                    })
                    .collect();
                let _ = write!(out, " {reason}");
            }
            out.push('\n');
        }
        out
    }

    /// The record `text` is.
    ///
    /// # Errors
    ///
    /// [`Malformed`], at the first line that is not one of the record's,
    /// or naming a line it must have and does not.
    pub fn read(text: &str) -> Result<Self, Malformed> {
        let mut status = Self::default();
        let mut said = [false; 4];
        for (index, line) in text.split_terminator('\n').enumerate() {
            let number = index + 1;
            if line.chars().any(char::is_control) {
                return Err(Malformed::Control(number));
            }
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line.split_once(' ').ok_or(Malformed::Unknown(number))?;
            let once = |said: &mut [bool; 4], place: usize| {
                if said[place] {
                    Err(Malformed::Twice(number))
                } else {
                    said[place] = true;
                    Ok(())
                }
            };
            match key {
                "synchronised" => {
                    once(&mut said, 0)?;
                    status.synchronised = match value {
                        "yes" => true,
                        "no" => false,
                        other => return Err(Malformed::Word(other.to_owned())),
                    };
                }
                "offset" => {
                    once(&mut said, 1)?;
                    status.offset = nanoseconds(value)?;
                }
                "uncertainty" => {
                    once(&mut said, 2)?;
                    status.uncertainty = nanoseconds(value)?;
                }
                "quorum" => {
                    once(&mut said, 3)?;
                    status.quorum = value
                        .parse()
                        .map_err(|_| Malformed::Word(value.to_owned()))?;
                }
                "source" => status.sources.push(source(value, number)?),
                _ => return Err(Malformed::Unknown(number)),
            }
        }
        for (place, key) in ["synchronised", "offset", "uncertainty", "quorum"]
            .into_iter()
            .enumerate()
        {
            if !said[place] {
                return Err(Malformed::Missing(key));
            }
        }
        Ok(status)
    }
}

/// A time as the record writes it: its nanoseconds, or `-`.
fn known(value: Option<i64>) -> String {
    value.map_or_else(|| "-".to_owned(), |value| value.to_string())
}

/// A time as the record writes it, read.
fn nanoseconds(word: &str) -> Result<Option<i64>, Malformed> {
    if word == "-" {
        return Ok(None);
    }
    word.parse()
        .map(Some)
        .map_err(|_| Malformed::Word(word.to_owned()))
}

/// A source's line, after its key.
fn source(value: &str, number: usize) -> Result<Source, Malformed> {
    let mut words = value.splitn(6, ' ');
    let mut next = || words.next().ok_or(Malformed::Unknown(number));
    let name = next()?.to_owned();
    let operator = Some(next()?).filter(|word| *word != "-").map(str::to_owned);
    let state = next()?.parse()?;
    let offset = nanoseconds(next()?)?;
    let uncertainty = nanoseconds(next()?)?;
    let reason = words.next().map(str::to_owned);
    if name.is_empty() || operator.as_deref() == Some("") {
        return Err(Malformed::Unknown(number));
    }
    Ok(Source {
        name,
        operator,
        state,
        offset,
        uncertainty,
        reason,
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop_assert_eq, proptest};

    use super::{Malformed, Source, State, Status};

    fn status() -> Status {
        Status {
            synchronised: true,
            offset: Some(-123_456),
            uncertainty: Some(456_789),
            quorum: 2,
            sources: vec![
                Source {
                    name: "ptbtime1.ptb.de".to_owned(),
                    operator: Some("ptb.de".to_owned()),
                    state: State::Agreeing,
                    offset: Some(12_000),
                    uncertainty: Some(300_000),
                    reason: None,
                },
                Source {
                    name: "sth1.nts.netnod.se".to_owned(),
                    operator: Some("netnod.se".to_owned()),
                    state: State::Unreached,
                    offset: None,
                    uncertainty: None,
                    reason: Some("no answer to the key exchange".to_owned()),
                },
                Source {
                    name: "192.0.2.1".to_owned(),
                    operator: None,
                    state: State::Agreeing,
                    offset: Some(15_000),
                    uncertainty: Some(310_000),
                    reason: None,
                },
                Source {
                    name: "hypervisor".to_owned(),
                    operator: Some("kvm".to_owned()),
                    state: State::Outvoted,
                    offset: Some(-1),
                    uncertainty: Some(2),
                    reason: None,
                },
                Source {
                    name: "gw.example".to_owned(),
                    operator: Some("gw.example".to_owned()),
                    state: State::Unsynchronised,
                    offset: None,
                    uncertainty: None,
                    reason: None,
                },
            ],
        }
    }

    #[test]
    fn a_written_record_reads_back_as_itself() {
        let status = status();
        let written = status.written();
        assert_eq!(Status::read(&written), Ok(status));
        let empty = Status::default();
        assert_eq!(Status::read(&empty.written()), Ok(empty));
    }

    #[test]
    fn a_reason_s_control_characters_are_written_as_spaces() {
        let mut status = status();
        status.sources[1].reason = Some("line\none\ttwo".to_owned());
        let read = Status::read(&status.written()).expect("reads");
        assert_eq!(read.sources[1].reason.as_deref(), Some("line one two"));
    }

    #[test]
    fn what_is_no_record_is_refused_where_it_is_wrong() {
        let whole = "synchronised no\noffset -\nuncertainty -\nquorum 1\n";
        for (text, refusal) in [
            ("synchronised no\r\n", Malformed::Control(1)),
            ("synchronised\n", Malformed::Unknown(1)),
            ("port 123\n", Malformed::Unknown(1)),
            ("synchronised maybe\n", Malformed::Word("maybe".to_owned())),
            ("offset 1.5\n", Malformed::Word("1.5".to_owned())),
            ("quorum two\n", Malformed::Word("two".to_owned())),
            ("quorum 1\nquorum 1\n", Malformed::Twice(2)),
            ("synchronised no\nsynchronised no\n", Malformed::Twice(2)),
            ("offset 1\noffset 1\n", Malformed::Twice(2)),
            ("uncertainty 1\nuncertainty 1\n", Malformed::Twice(2)),
            ("source a b agreeing 1\n", Malformed::Unknown(1)),
            ("source a b lost 1 2\n", Malformed::Word("lost".to_owned())),
            ("source  b agreeing 1 2\n", Malformed::Unknown(1)),
            (
                "offset -\nuncertainty -\nquorum 1\n",
                Malformed::Missing("synchronised"),
            ),
            (
                "synchronised no\nuncertainty -\nquorum 1\n",
                Malformed::Missing("offset"),
            ),
            (
                "synchronised no\noffset -\nquorum 1\n",
                Malformed::Missing("uncertainty"),
            ),
            (
                "synchronised no\noffset -\nuncertainty -\n",
                Malformed::Missing("quorum"),
            ),
        ] {
            assert_eq!(Status::read(text), Err(refusal), "{text:?}");
        }
        assert!(Status::read(whole).is_ok());
        assert!(Malformed::Missing("quorum").to_string().contains("quorum"));
    }

    proptest! {
        #[test]
        fn any_text_is_read_or_refused_and_a_read_one_writes_back(text in "\\PC{0,200}") {
            if let Ok(status) = Status::read(&text) {
                prop_assert_eq!(Status::read(&status.written()), Ok(status));
            }
        }
    }
}
