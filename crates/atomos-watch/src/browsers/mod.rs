// SPDX-License-Identifier: Apache-2.0

//! What the browsers' projects say of what they ship, read for the
//! conditions the watch keeps beside the upstreams ([`super::conditions`];
//! roadmap M24.85): each answer read by one pure reader that answers or
//! refuses and never asks the network itself.
//!
//! - Chrome's, from chromestatus.com, Chrome's own register of its
//!   features: a feature's entry ([`feature`]), its search ([`search`]) and
//!   the schedule of its milestones ([`schedule`]) -- one host, as its API
//!   serves them under `/api/v0/`, each answer behind the line `)]}'` that
//!   keeps a script from reading it as one ([`PREFIX`]);
//! - Firefox's, from Mozilla: a bug of Bugzilla, by its REST interface,
//!   asked for the fields the watch reads alone ([`bug`]), and the day each
//!   major release came out, by Mozilla's product details ([`releases`]).
//!
//! None of them is held to say anything of a browser's present state but
//! what it said on the day it was read.

pub mod bug;
pub mod feature;
pub mod releases;
pub mod schedule;
pub mod search;

use jiff::civil::Date;
use serde::de::DeserializeOwned;

use super::feeds::MAX_FEED;

/// What chromestatus.com writes before each answer of its API: a line no
/// script runs, so that a page of another site cannot read the answer as
/// one.
pub const PREFIX: &[u8] = b")]}'";

/// Why an answer could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unreadable {
    /// It is larger than a feed is read from ([`MAX_FEED`]).
    #[error("it is {0} bytes, more than a feed is read from")]
    Large(usize),
    /// A chromestatus answer without the line it opens with.
    #[error("it does not open with the line chromestatus writes before an answer")]
    Unprefixed,
    /// It is no JSON of the form asked: why, by kind and place.
    #[error("it is not of its form: {0}")]
    Json(atomos_ci::json::Unparsed),
    /// A field that is no value of its kind: which, never what it held
    /// (CONTRIBUTING §6).
    #[error("its field {0} is no value of its kind")]
    Field(&'static str),
    /// A search that lists fewer entries than it counts: cut short.
    #[error("it lists {listed} of the {counted} entries it counts")]
    Cut {
        /// The entries it lists.
        listed: usize,
        /// The entries it counts.
        counted: usize,
    },
    /// An answer of Bugzilla's that holds other bugs than the one asked,
    /// or more: how many.
    #[error("it holds {0} bugs where one was asked")]
    Bugs(usize),
}

/// `bytes`, an answer no larger than a feed, read as `T`: behind
/// chromestatus's line where `prefixed`, a line's end after it.
fn answer<T: DeserializeOwned>(bytes: &[u8], prefixed: bool) -> Result<T, Unreadable> {
    if bytes.len() > MAX_FEED {
        return Err(Unreadable::Large(bytes.len()));
    }
    let body = if prefixed {
        let rest = bytes.strip_prefix(PREFIX).ok_or(Unreadable::Unprefixed)?;
        rest.strip_prefix(b"\n").unwrap_or(rest)
    } else {
        bytes
    };
    atomos_json::from_slice(body)
        .map_err(|error| Unreadable::Json(atomos_ci::json::Unparsed::of(&error)))
}

/// The day a moment `text` begins with -- `2024-04-16T00:00:00`, or a day
/// alone -- names; a text that begins with none is no value of `field`.
fn day_of(text: &str, field: &'static str) -> Result<Date, Unreadable> {
    text.get(..10)
        .and_then(|day| day.parse().ok())
        .ok_or(Unreadable::Field(field))
}

#[cfg(test)]
mod tests {
    //! What every answer is held to before its form: its size, and
    //! chromestatus's line before it; and a moment read as its day. The
    //! oracle is chromestatus's answers as served on 2026-12-29.

    use jiff::civil::date;

    use super::{MAX_FEED, Unreadable, answer, day_of};

    /// Verifies: REQ-DEP-281.
    /// Technique: partition -- an answer behind chromestatus's line, with
    /// its line's end and without; one that lacks the line; one too large;
    /// one of no JSON; a day of a moment, a day alone, and none.
    #[test]
    fn an_answer_is_read_behind_its_line_and_within_its_bound() {
        assert_eq!(answer::<u32>(b")]}'\n7", true), Ok(7));
        assert_eq!(answer::<u32>(b")]}'7", true), Ok(7));
        assert_eq!(answer::<u32>(b"7", false), Ok(7));
        assert_eq!(answer::<u32>(b"7", true), Err(Unreadable::Unprefixed));
        assert_eq!(
            answer::<u32>(&vec![b' '; MAX_FEED + 1], false),
            Err(Unreadable::Large(MAX_FEED + 1))
        );
        let unparsed = answer::<Vec<u32>>(b"[", false).expect_err("no JSON whole");
        assert!(matches!(unparsed, Unreadable::Json(_)));
        let said = atomos_error::said(&unparsed);
        assert!(said.starts_with("it is not of its form: "), "{said}");
        assert_eq!(day_of("2024-04-16T00:00:00", "day"), Ok(date(2024, 4, 16)));
        assert_eq!(day_of("2004-11-09", "day"), Ok(date(2004, 11, 9)));
        assert_eq!(
            day_of("2024-13-16T00", "day"),
            Err(Unreadable::Field("day"))
        );
        assert_eq!(
            day_of("soon", "day").map_err(|error| error.to_string()),
            Err("its field day is no value of its kind".to_owned())
        );
    }
}
