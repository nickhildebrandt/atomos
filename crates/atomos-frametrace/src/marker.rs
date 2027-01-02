// SPDX-License-Identifier: Apache-2.0

//! The harness's own marks in the kernel's trace: written to tracefs's
//! `trace_marker`, so that the kernel stamps each with the trace's own
//! clock, in the trace's own order, beside the events it marks. The
//! research's prototype kept them in a file of its own, stamped by the
//! script's clock; one file and one clock leave nothing to line up.
//!
//! A mark is a line beginning `frametrace `: `start` and `stop` bound the
//! recording, `trigger <name>` is the moment a reference animation was
//! asked for, `input key` or `input motion` the moment an input was
//! injected, written just before it, and `span open` and `span close` the
//! ends of a span the machine's readings measure, so that what the trace
//! counts is counted over that span alone.

use std::str::FromStr;

/// What every mark of the harness begins with.
pub const PREFIX: &str = "frametrace ";

/// The longest name a trigger may have, in bytes.
pub const NAME_MOST: usize = 64;

/// A mark of the harness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Marker {
    /// The recording began.
    Start,
    /// The recording ends.
    Stop,
    /// A reference animation was asked for, by its name.
    Trigger(String),
    /// An input was injected.
    Input(Input),
    /// A measured span opened or closed: the readings at its start were
    /// taken, or those at its end are about to be.
    Span(Edge),
}

/// An end of a measured span.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Edge {
    /// The span opened.
    Open,
    /// The span closed.
    Close,
}

impl Edge {
    /// The word the edge is written with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Close => "close",
        }
    }
}

impl FromStr for Edge {
    type Err = Error;

    fn from_str(word: &str) -> Result<Self, Error> {
        match word {
            "open" => Ok(Self::Open),
            "close" => Ok(Self::Close),
            other => Err(Error::Unknown(format!("span {other}"))),
        }
    }
}

/// The kind of an injected input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Input {
    /// A key, whose answer is a glyph: a new frame of the primary plane.
    Key,
    /// A pointer's motion, whose answer is any commit: the cursor plane's
    /// counts.
    Motion,
}

atomos_error::error! {
    /// Why a mark does not read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// It does not begin with the harness's prefix.
        #[error("a mark of the harness begins with \"{PREFIX}\"")]
        Foreign,
        /// It begins so, but says nothing the harness writes.
        #[error(
            "\"{0}\" is no mark of the harness: start, stop, trigger <name>, input key|motion or span open|close"
        )]
        Unknown(String),
        /// A trigger's name is empty, too long, or holds more than lower-case
        /// letters, digits and hyphens.
        #[error(
            "the trigger's name \"{0}\" is not 1 to {NAME_MOST} lower-case letters, digits and hyphens"
        )]
        Name(String),
    }
}

impl Input {
    /// The word the input is written with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Key => "key",
            Self::Motion => "motion",
        }
    }
}

impl FromStr for Input {
    type Err = Error;

    fn from_str(word: &str) -> Result<Self, Error> {
        match word {
            "key" => Ok(Self::Key),
            "motion" => Ok(Self::Motion),
            other => Err(Error::Unknown(format!("input {other}"))),
        }
    }
}

impl Marker {
    /// A trigger, its name held to what a mark may carry.
    ///
    /// # Errors
    ///
    /// [`Error::Name`] for a name that is empty, longer than
    /// [`NAME_MOST`], or holds anything but lower-case ASCII letters, digits
    /// and hyphens.
    pub fn trigger(name: &str) -> Result<Self, Error> {
        let fits = (1..=NAME_MOST).contains(&name.len())
            && name
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
        if fits {
            Ok(Self::Trigger(name.to_owned()))
        } else {
            Err(Error::Name(name.to_owned()))
        }
    }

    /// The line written to `trace_marker`, without a line end.
    #[must_use]
    pub fn line(&self) -> String {
        match self {
            Self::Start => format!("{PREFIX}start"),
            Self::Stop => format!("{PREFIX}stop"),
            Self::Trigger(name) => format!("{PREFIX}trigger {name}"),
            Self::Input(input) => format!("{PREFIX}input {}", input.word()),
            Self::Span(edge) => format!("{PREFIX}span {}", edge.word()),
        }
    }
}

impl FromStr for Marker {
    type Err = Error;

    fn from_str(line: &str) -> Result<Self, Error> {
        let said = line.strip_prefix(PREFIX).ok_or(Error::Foreign)?;
        match said.split_once(' ') {
            None if said == "start" => Ok(Self::Start),
            None if said == "stop" => Ok(Self::Stop),
            Some(("trigger", name)) => Self::trigger(name),
            Some(("input", word)) => word.parse().map(Self::Input),
            Some(("span", word)) => word.parse().map(Self::Span),
            _ => Err(Error::Unknown(said.to_owned())),
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

    use super::{Edge, Error, Input, Marker};

    #[test]
    fn every_mark_reads_back_as_itself() {
        for marker in [
            Marker::Start,
            Marker::Stop,
            Marker::Trigger("workspace-switch-2".to_owned()),
            Marker::Input(Input::Key),
            Marker::Input(Input::Motion),
            Marker::Span(Edge::Open),
            Marker::Span(Edge::Close),
        ] {
            assert_eq!(marker.line().parse::<Marker>(), Ok(marker.clone()));
        }
        assert_eq!(Marker::Span(Edge::Open).line(), "frametrace span open");
        assert_eq!(Marker::Start.line(), "frametrace start");
        assert_eq!(
            Marker::Input(Input::Motion).line(),
            "frametrace input motion"
        );
    }

    #[test]
    fn a_line_of_another_writer_is_foreign() {
        assert_eq!("tracing on".parse::<Marker>(), Err(Error::Foreign));
        assert_eq!("frametrace".parse::<Marker>(), Err(Error::Foreign));
    }

    #[test]
    fn a_mark_the_harness_never_writes_is_refused() {
        for (line, said) in [
            ("frametrace begin", "begin"),
            ("frametrace start now", "start now"),
            ("frametrace input wheel", "input wheel"),
            ("frametrace span half", "span half"),
        ] {
            assert_eq!(line.parse::<Marker>(), Err(Error::Unknown(said.to_owned())));
        }
        assert_eq!(
            Error::Unknown("begin".to_owned()).to_string(),
            "\"begin\" is no mark of the harness: start, stop, trigger <name>, input key|motion or span open|close"
        );
    }

    #[test]
    fn a_trigger_s_name_is_held_to_what_a_line_carries() {
        for name in ["", "Overview", "a b", "tab\there", &"x".repeat(65)] {
            assert_eq!(Marker::trigger(name), Err(Error::Name(name.to_owned())));
        }
        assert_eq!(
            Marker::trigger(&"x".repeat(64)).map(|marker| marker.line().len()),
            Ok(64 + "frametrace trigger ".len())
        );
        assert_eq!(
            Error::Name(String::new()).to_string(),
            "the trigger's name \"\" is not 1 to 64 lower-case letters, digits and hyphens"
        );
        assert_eq!(
            Error::Foreign.to_string(),
            "a mark of the harness begins with \"frametrace \""
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_trigger_reads_back_whatever_name_it_was_given(name in "[a-z0-9-]{1,64}") {
            let marker = Marker::trigger(&name);
            prop_assert!(marker.is_ok(), "{:?}", marker);
            if let Ok(marker) = marker {
                prop_assert_eq!(marker.line().parse::<Marker>(), Ok(marker));
            }
        }
    }
}
