// SPDX-License-Identifier: Apache-2.0

//! The endpoint's first line to a request ([`Answer`]): given, and what
//! was asked follows in frames ([`crate::frame`]), whole only at the frame
//! of none; or refused, and why, and nothing follows.

use crate::words::{asked_word, printable};

/// What the endpoint answers a request with, its first line: `given`, and
/// the list or the stream follows in frames until the frame of none
/// ([`crate::frame::Giving`], D-20270101-1455-7); or `refused <why>`, the
/// refusal in the endpoint's words, and nothing follows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// What was asked follows.
    Given,
    /// Nothing follows, for the reason it says.
    Refused(Reason),
}

/// Why the endpoint refused a request, as it writes it: words of printable
/// ASCII one space apart, a client's own words among them escaped as
/// [`printable`] escapes them -- made by [`Answer::refused`] or read by
/// [`Answer::read`] alone, so that every reason reads back as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reason(String);

impl Reason {
    /// Its words.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Why a line is no answer of an endpoint's.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unanswered {
    /// Neither `given` nor `refused` and a reason.
    #[error("{} is neither `given` nor `refused <why>`", asked_word(.0))]
    Unshaped(String),
    /// A refusal whose reason holds what no reason the endpoint writes
    /// holds: a character other than printable ASCII or a space, or a space
    /// first or last.
    #[error("{} is no reason the endpoint writes", asked_word(.0))]
    Unwritten(String),
}

/// Whether `why` is a reason the endpoint writes: printable ASCII and
/// single spaces, neither first nor last.
fn is_written(why: &str) -> bool {
    !why.is_empty()
        && !crate::words::is_spaced(why)
        && why
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte == b' ')
}

impl Answer {
    /// A refusal for `why`, every character of it that is not printable
    /// ASCII or a space escaped, so that it reads back as written.
    #[must_use]
    pub fn refused(why: &str) -> Self {
        let written: Vec<String> = why
            .split(' ')
            .filter(|word| !word.is_empty())
            .map(printable)
            .collect();
        let written = written.join(" ");
        Self::Refused(Reason(if written.is_empty() {
            "nothing said".to_owned()
        } else {
            written
        }))
    }

    /// The answer `line` -- without the line feed that ends it -- says, or
    /// why it says none.
    ///
    /// # Errors
    ///
    /// [`Unanswered`]: neither shape, or a reason the endpoint never
    /// writes.
    pub fn read(line: &str) -> Result<Self, Unanswered> {
        match line.split_once(' ') {
            None if line == "given" => Ok(Self::Given),
            Some(("refused", why)) if is_written(why) => Ok(Self::Refused(Reason(why.to_owned()))),
            Some(("refused", why)) => Err(Unanswered::Unwritten(why.to_owned())),
            _ => Err(Unanswered::Unshaped(line.to_owned())),
        }
    }

    /// The answer's line, its line feed included, as [`Answer::read`] reads
    /// it back without it.
    #[must_use]
    pub fn line(&self) -> String {
        match self {
            Self::Given => "given\n".to_owned(),
            Self::Refused(Reason(why)) => format!("refused {why}\n"),
        }
    }
}
