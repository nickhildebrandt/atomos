// SPDX-License-Identifier: Apache-2.0

//! The name of a mutation run's directory under the results'
//! `mutants/`, which says what the run tried and when (decision 0059: the
//! workspace's mutants in parts, a part a run, and the code a move of
//! `develop` changed first):
//!
//! - `<shard>-<revision>-<time>`: the part numbered `<shard>`, two digits,
//!   of every mutant of the workspace at `<revision>`;
//! - `diff-<from>-<to>-<time>`: the mutants of the lines `develop` changed
//!   from `<from>` to `<to>`.
//!
//! A revision is a commit's name, abbreviated -- seven to forty hexadecimal
//! digits -- and the time the run began, UTC, `YYYYMMDDTHHMM`.

use jiff::Timestamp;
use jiff::civil::DateTime;
use jiff::tz::Offset;

use super::is_revision;

/// What a run tried.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tried {
    /// A part of every mutant of the workspace.
    Shard {
        /// The part's number, from nought.
        index: u16,
        /// The revision.
        revision: String,
    },
    /// The mutants of the code a move of `develop` changed.
    Changed {
        /// Where the move began.
        from: String,
        /// Where it ended: the revision the run tested.
        to: String,
    },
}

/// A run's directory, its name read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Name {
    /// What it tried.
    pub tried: Tried,
    /// When it began.
    pub began: Timestamp,
}

impl Name {
    /// The revision the run tested.
    #[must_use]
    pub fn revision(&self) -> &str {
        match &self.tried {
            Tried::Shard { revision, .. } => revision,
            Tried::Changed { to, .. } => to,
        }
    }

    /// What it tried, as a person reads it.
    #[must_use]
    pub fn said(&self) -> String {
        match &self.tried {
            Tried::Shard { index, .. } => format!("shard {index}"),
            Tried::Changed { from, to } => format!("the code changed from {from} to {to}"),
        }
    }
}

/// What makes a name no run's, each condition a variant.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Misread {
    /// Neither form's parts.
    #[error("{0:?} is neither <shard>-<revision>-<time> nor diff-<from>-<to>-<time>")]
    Form(String),
    /// A shard that is not two digits.
    #[error("{0:?} names its shard otherwise than by two digits")]
    Shard(String),
    /// A revision that is not seven to forty hexadecimal digits.
    #[error("{0:?} names a revision otherwise than by seven to forty hexadecimal digits")]
    Revision(String),
    /// A time that is not `YYYYMMDDTHHMM`.
    #[error("{0:?} names its time otherwise than as YYYYMMDDTHHMM")]
    Time(String),
}

/// The run a directory named `name` holds.
///
/// # Errors
///
/// A name of neither form, or a part of it out of its form.
pub fn read(name: &str) -> Result<Name, Misread> {
    let parts: Vec<&str> = name.split('-').collect();
    let misread = |make: fn(String) -> Misread| make(name.to_owned());
    let (tried, time) = match parts.as_slice() {
        ["diff", from, to, time] => {
            if !is_revision(from) || !is_revision(to) {
                return Err(misread(Misread::Revision));
            }
            (
                Tried::Changed {
                    from: (*from).to_owned(),
                    to: (*to).to_owned(),
                },
                *time,
            )
        }
        [shard, revision, time] => {
            let index = (shard.len() == 2 && shard.bytes().all(|byte| byte.is_ascii_digit()))
                .then(|| shard.parse::<u16>().ok())
                .flatten()
                .ok_or_else(|| misread(Misread::Shard))?;
            if !is_revision(revision) {
                return Err(misread(Misread::Revision));
            }
            (
                Tried::Shard {
                    index,
                    revision: (*revision).to_owned(),
                },
                *time,
            )
        }
        _ => return Err(misread(Misread::Form)),
    };
    let began = (time.len() == 13)
        .then(|| DateTime::strptime("%Y%m%dT%H%M", time).ok())
        .flatten()
        .and_then(|civil| Offset::UTC.to_timestamp(civil).ok())
        .ok_or_else(|| misread(Misread::Time))?;
    Ok(Name { tried, began })
}

#[cfg(test)]
mod tests {
    use super::{Misread, Name, Tried, read};

    /// Specification (the module's two forms), one of each.
    #[test]
    fn a_run_s_name_says_what_it_tried_and_when() {
        let shard = read("07-cbcbf3c4-20261210T2206").expect("a shard's");
        assert_eq!(
            shard.tried,
            Tried::Shard {
                index: 7,
                revision: "cbcbf3c4".to_owned()
            }
        );
        assert_eq!(shard.began.to_string(), "2026-12-10T22:06:00Z");
        assert_eq!(shard.revision(), "cbcbf3c4");
        assert_eq!(shard.said(), "shard 7");
        let changed: Name = read("diff-155858e2-7e69e03b-20261212T1637").expect("a move's");
        assert_eq!(changed.revision(), "7e69e03b");
        assert_eq!(changed.said(), "the code changed from 155858e2 to 7e69e03b");
    }

    /// Partition of the names out of form, and boundaries of each part.
    #[test]
    fn a_name_out_of_form_is_refused_naming_the_part() {
        let refused = |name: &str| read(name).expect_err(name);
        assert_eq!(refused("x"), Misread::Form("x".to_owned()));
        assert_eq!(refused("a-b-c-d-e"), Misread::Form("a-b-c-d-e".to_owned()));
        assert!(matches!(
            refused("7-cbcbf3c4-20261210T2206"),
            Misread::Shard(_)
        ));
        assert!(matches!(
            refused("0x-cbcbf3c4-20261210T2206"),
            Misread::Shard(_)
        ));
        assert!(matches!(
            refused("07-cbcbf3-20261210T2206"),
            Misread::Revision(_)
        ));
        assert!(matches!(
            refused("07-CBCBF3C4-20261210T2206"),
            Misread::Revision(_)
        ));
        assert!(matches!(
            refused("diff-155858e2-7e69e0g3-20261212T1637"),
            Misread::Revision(_)
        ));
        assert!(matches!(
            refused("07-cbcbf3c4-20261310T2206"),
            Misread::Time(_)
        ));
        assert!(matches!(
            refused("07-cbcbf3c4-20261210T22060"),
            Misread::Time(_)
        ));
        assert!(read(&format!("07-{}-20261210T2206", "a".repeat(40))).is_ok());
        assert!(matches!(
            refused(&format!("07-{}-20261210T2206", "a".repeat(41))),
            Misread::Revision(_)
        ));
    }
}
