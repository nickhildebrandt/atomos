// SPDX-License-Identifier: Apache-2.0

//! The name of a mutation run's directory under the results'
//! `mutants/`, which says what the run tried and when (decision 0059: the
//! workspace's mutants in parts, a part a run, and the code a move of
//! `develop` changed first):
//!
//! - `<shard>-<revision>-<time>`: the part numbered `<shard>`, two digits,
//!   of every mutant of the workspace at `<revision>`;
//! - `diff-<from>-<to>-<time>`: the mutants of the lines `develop` changed
//!   from `<from>` to `<to>`;
//! - `<crate>.<part>of<parts>-<revision>-<time>`: a part of one crate's
//!   mutants, as the continuous job runs them ([`super::mutate`]) -- the
//!   crate's name holds `-` and never `.`, so the name is read from its
//!   end;
//! - `scoped-<revision>-<time>`: the mutants of the files a block names,
//!   `cargo mutants --file <path>...` at its tree on a build VM: the proof
//!   a block that closes survivors gives with its tests, so that their rows
//!   leave in the commit that kills them (roadmap M0.10, archreview-r48's
//!   addendum to 02-survivors). Its revision is the commit of the tree it
//!   measured, the block's tests committed in its measurement checkout; the
//!   run is laid in that checkout's results alone, never in the hosts', and
//!   counts only where the importing checkout's `HEAD` holds its revision
//!   (decision 1 (a) of the survivors block's second review).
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
    /// The mutants of the files a block named, every mutant of each.
    Scoped {
        /// The commit of the tree it measured, the block's tests committed
        /// in its measurement checkout: the revision its rows are written
        /// with. A run whose revision the importing checkout's `HEAD` does
        /// not hold counts for nothing.
        revision: String,
    },
    /// A part of one crate's mutants.
    Part {
        /// The crate.
        package: String,
        /// The part.
        part: crate::mutation::Part,
        /// The revision.
        revision: String,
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
            Tried::Shard { revision, .. }
            | Tried::Part { revision, .. }
            | Tried::Scoped { revision } => revision,
            Tried::Changed { to, .. } => to,
        }
    }

    /// What it tried, as a person reads it.
    #[must_use]
    pub fn said(&self) -> String {
        match &self.tried {
            Tried::Shard { index, .. } => format!("shard {index}"),
            Tried::Changed { from, to } => format!("the code changed from {from} to {to}"),
            Tried::Part { package, part, .. } => format!("{package} part {part}"),
            Tried::Scoped { .. } => format!("the files scoped at {}", self.began),
        }
    }
}

atomos_error::error! {
    /// What makes a name no run's, each condition a variant.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Misread {
        /// None of the forms' parts.
        #[error(
            "{0:?} is none of <shard>-<revision>-<time>, diff-<from>-<to>-<time>, scoped-<revision>-<time> and <crate>.<part>of<parts>-<revision>-<time>"
        )]
        Form(String),
        /// A crate's part that is not `<crate>.<part>of<parts>`, the part
        /// below the parts.
        #[error("{0:?} names its crate's part otherwise than as <crate>.<part>of<parts>")]
        Part(String),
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
}

/// The run a directory named `name` holds.
///
/// # Errors
///
/// A name of none of the forms, or a part of it out of its form.
pub fn read(name: &str) -> Result<Name, Misread> {
    let misread = |make: fn(String) -> Misread| make(name.to_owned());
    // A crate's part: its name holds `-`, so read from the end.
    if let Some((rest, time)) = name.rsplit_once('-')
        && let Some((crate_part, revision)) = rest.rsplit_once('-')
        && let Some((package, part)) = crate_part.split_once('.')
    {
        let part = part
            .split_once("of")
            .and_then(|(index, count)| {
                let digits =
                    |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
                (digits(index) && digits(count)).then_some(())?;
                Some(crate::mutation::Part {
                    index: index.parse().ok()?,
                    count: count.parse().ok()?,
                })
            })
            .filter(|part| part.index < part.count)
            .filter(|_| super::is_name(package) && !package.contains('.'))
            .ok_or_else(|| misread(Misread::Part))?;
        if !is_revision(revision) {
            return Err(misread(Misread::Revision));
        }
        return Ok(Name {
            tried: Tried::Part {
                package: package.to_owned(),
                part,
                revision: revision.to_owned(),
            },
            began: began(name, time)?,
        });
    }
    let parts: Vec<&str> = name.split('-').collect();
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
        ["scoped", revision, time] => {
            if !is_revision(revision) {
                return Err(misread(Misread::Revision));
            }
            (
                Tried::Scoped {
                    revision: (*revision).to_owned(),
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
    Ok(Name {
        tried,
        began: began(name, time)?,
    })
}

/// When the run named `name` began, its `time` read: `YYYYMMDDTHHMM`, UTC.
fn began(name: &str, time: &str) -> Result<Timestamp, Misread> {
    (time.len() == 13)
        .then(|| DateTime::strptime("%Y%m%dT%H%M", time).ok())
        .flatten()
        .and_then(|civil| Offset::UTC.to_timestamp(civil).ok())
        .ok_or_else(|| Misread::Time(name.to_owned()))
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

    /// Verifies: REQ-CI-328. Technique: equivalence partitioning of a
    /// crate's part's names -- a crate with `-` in its name, the part's
    /// boundaries (the last part, the part past the last), digits and no
    /// digits, a crate's name out of form. Oracle: the module's third form,
    /// read from its end.
    #[test]
    fn a_crate_s_part_is_read_from_the_name_s_end() {
        let part = read("atomos-vault.2of3-0442d3ba-20261223T0730").expect("a part's");
        assert_eq!(
            part.tried,
            Tried::Part {
                package: "atomos-vault".to_owned(),
                part: crate::mutation::Part { index: 2, count: 3 },
                revision: "0442d3ba".to_owned()
            }
        );
        assert_eq!(part.revision(), "0442d3ba");
        assert_eq!(part.said(), "atomos-vault part 2/3");
        assert_eq!(part.began.to_string(), "2026-12-23T07:30:00Z");
        let refused = |name: &str| read(name).expect_err(name);
        for name in [
            "atomos-vault.3of3-0442d3ba-20261223T0730",
            "atomos-vault.xof3-0442d3ba-20261223T0730",
            "atomos-vault.1of-0442d3ba-20261223T0730",
            "atomos-vault.1to3-0442d3ba-20261223T0730",
            "Atomos.0of1-0442d3ba-20261223T0730",
            "a.b.0of1-0442d3ba-20261223T0730",
        ] {
            assert!(matches!(refused(name), Misread::Part(_)), "{name}");
        }
        assert!(matches!(
            refused("atomos-vault.0of1-0442-20261223T0730"),
            Misread::Revision(_)
        ));
        assert!(matches!(
            refused("atomos-vault.0of1-0442d3ba-2026122"),
            Misread::Time(_)
        ));
    }

    /// Verifies: REQ-CI-440. Technique: equivalence partitioning of a scoped
    /// run's names -- one in form, a revision out of form, a time out of
    /// form, the word misspelt. Oracle: the module's fourth form,
    /// `scoped-<revision>-<time>`.
    #[test]
    fn a_block_s_scoped_run_is_named_by_its_revision_and_time() {
        let scoped = read("scoped-d2e9486d-20261231T0406").expect("a scoped run's");
        assert_eq!(
            scoped.tried,
            Tried::Scoped {
                revision: "d2e9486d".to_owned()
            }
        );
        assert_eq!(scoped.began.to_string(), "2026-12-31T04:06:00Z");
        let refused = |name: &str| read(name).expect_err(name);
        assert!(matches!(
            refused("scoped-d2e9-20261231T0406"),
            Misread::Revision(_)
        ));
        assert!(matches!(
            refused("scoped-d2e9486d-20261231T04"),
            Misread::Time(_)
        ));
        assert!(matches!(
            refused("scope-d2e9486d-20261231T0406"),
            Misread::Shard(_)
        ));
    }
}
