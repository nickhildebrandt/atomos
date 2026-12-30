// SPDX-License-Identifier: Apache-2.0

//! A rollout's course as data (decision 0359): every input that changed it,
//! in order, so that a driver started again -- `atomos publish` on a laptop
//! through a week's window, the executor of `atomos-migrate` on another
//! node -- takes the course up where it stood and hands nothing out twice.
//!
//! Its text is written one way, as a plan's is, and read back as itself:
//!
//! ```text
//! atomos rollout record
//! plan 1f0c…
//! begun 0
//! deadline 172800
//! observed 10 desk-1 runs 20261201t0000z settled yes failing - fell-back-from -
//! pushed 20
//! observed 60 desk-1 unreached
//! observed 70 desk-1 written 20261225t0600z restarts-by 900
//! elapsed 3620
//! resumed 3700
//! acknowledged desk-3 since 3620 missed-arrival
//! ```
//!
//! The plan is named by its digest; a record of another plan is taken up
//! with none.

use std::fmt::Write as _;

use crate::rollout::{Deviation, Kind, Observation};
use crate::text::{Error, Lines, name, seconds, version};

/// The first line of every record: the format's name.
pub const FIRST_LINE: &str = "atomos rollout record";

/// An input that changed a rollout's course.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    /// A machine's report ([`crate::rollout::Rollout::observed`]).
    Observed {
        /// The machine.
        machine: String,
        /// What it reported.
        observation: Observation,
        /// When, in seconds since the epoch.
        at: u64,
    },
    /// The next wave pushed ([`crate::rollout::Rollout::pushed`]).
    Pushed {
        /// When, in seconds since the epoch.
        at: u64,
    },
    /// The time told ([`crate::rollout::Rollout::elapsed`]).
    Elapsed {
        /// The time, in seconds since the epoch.
        now: u64,
    },
    /// A person's act ([`crate::rollout::Rollout::resume`]).
    Resumed {
        /// The deviations acknowledged.
        acknowledged: Vec<Deviation>,
        /// When, in seconds since the epoch.
        at: u64,
    },
}

/// A rollout's course.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// The digest of the plan carried out ([`crate::plan::WavePlan::digest`]).
    pub plan: [u8; atomos_cryptography::digest::SHA256],
    /// When the rollout began, in seconds since the epoch.
    pub begun: u64,
    /// The version's deadline, in seconds since the epoch.
    pub deadline: u64,
    /// Every input that changed the course, in order.
    pub entries: Vec<Entry>,
}

/// Whether `text` can be a claim's name in a record: not empty, not `-`,
/// without space, comma or control character.
#[must_use]
pub(crate) fn claim_text(text: &str) -> bool {
    !text.is_empty()
        && text != "-"
        && !text.chars().any(|character| {
            character == ',' || character.is_whitespace() || character.is_control()
        })
}

/// `values` joined by commas, or `-` where there is none.
fn listed<'a>(values: impl Iterator<Item = &'a String>) -> String {
    let values: Vec<&str> = values.map(String::as_str).collect();
    if values.is_empty() {
        "-".to_owned()
    } else {
        values.join(",")
    }
}

/// `kind`'s word, and its value where it has one.
fn kind_text(kind: &Kind) -> String {
    let word = kind.word();
    match kind {
        Kind::FellBack { runs } | Kind::UnplannedVersion { runs } => format!("{word} {runs}"),
        Kind::ClaimFails { claim } => format!("{word} {claim}"),
        Kind::LateRestart { restarts_by } => format!("{word} {restarts_by}"),
        Kind::Unseen | Kind::MissedArrival => word.to_owned(),
    }
}

impl Record {
    /// Its text, in its one way of being written.
    #[must_use]
    pub fn text(&self) -> String {
        let mut text = format!(
            "{FIRST_LINE}\nplan {}\nbegun {}\ndeadline {}\n",
            atomos_hexadecimal::encode(self.plan),
            self.begun,
            self.deadline
        );
        for entry in &self.entries {
            match entry {
                Entry::Observed {
                    machine,
                    observation,
                    at,
                } => {
                    let said = match observation {
                        Observation::Unreached => "unreached".to_owned(),
                        Observation::Runs {
                            version,
                            settled,
                            failing,
                            fell_back_from,
                        } => format!(
                            "runs {version} settled {} failing {} fell-back-from {}",
                            if *settled { "yes" } else { "no" },
                            listed(failing.iter()),
                            fell_back_from.as_deref().unwrap_or("-"),
                        ),
                        Observation::Written {
                            version,
                            restarts_by,
                        } => format!("written {version} restarts-by {restarts_by}"),
                    };
                    let _ = writeln!(text, "observed {at} {machine} {said}");
                }
                Entry::Pushed { at } => {
                    let _ = writeln!(text, "pushed {at}");
                }
                Entry::Elapsed { now } => {
                    let _ = writeln!(text, "elapsed {now}");
                }
                Entry::Resumed { acknowledged, at } => {
                    let _ = writeln!(text, "resumed {at}");
                    for deviation in acknowledged {
                        let _ = writeln!(
                            text,
                            "acknowledged {} since {} {}",
                            deviation.machine,
                            deviation.since,
                            kind_text(&deviation.kind)
                        );
                    }
                }
            }
        }
        text
    }
}

/// The kind of deviation `words` say, a word and its value.
fn kind(words: &[&str]) -> Option<Kind> {
    match words {
        ["fell-back", runs] => version(runs).map(|runs| Kind::FellBack { runs }),
        ["claim-fails", claim] => claim_text(claim).then(|| Kind::ClaimFails {
            claim: (*claim).to_owned(),
        }),
        ["unseen"] => Some(Kind::Unseen),
        ["missed-arrival"] => Some(Kind::MissedArrival),
        ["late-restart", restarts_by] => {
            seconds(restarts_by).map(|restarts_by| Kind::LateRestart { restarts_by })
        }
        ["unplanned-version", runs] => version(runs).map(|runs| Kind::UnplannedVersion { runs }),
        _ => None,
    }
}

/// The claims `text` lists: `-`, or names in order, each once.
fn claims(text: &str) -> Option<std::collections::BTreeSet<String>> {
    if text == "-" {
        return Some(std::collections::BTreeSet::new());
    }
    let listed: Vec<&str> = text.split(',').collect();
    let set: std::collections::BTreeSet<String> =
        listed.iter().map(|claim| (*claim).to_owned()).collect();
    (listed.iter().all(|claim| claim_text(claim))
        && set.iter().map(String::as_str).eq(listed.iter().copied()))
    .then_some(set)
}

/// What a machine reported, as `words` after its name say it.
fn observation(words: &[&str]) -> Option<Observation> {
    match words {
        ["unreached"] => Some(Observation::Unreached),
        [
            "runs",
            runs,
            "settled",
            settled,
            "failing",
            failing,
            "fell-back-from",
            from,
        ] => Some(Observation::Runs {
            version: version(runs)?,
            settled: match *settled {
                "yes" => true,
                "no" => false,
                _ => return None,
            },
            failing: claims(failing)?,
            fell_back_from: match *from {
                "-" => None,
                from => Some(version(from)?),
            },
        }),
        ["written", written, "restarts-by", restarts_by] => Some(Observation::Written {
            version: version(written)?,
            restarts_by: seconds(restarts_by)?,
        }),
        _ => None,
    }
}

/// The entry the next line begins, with the lines it takes.
fn entry(lines: &mut Lines<'_>) -> Result<Entry, Error> {
    const EXPECTED: &str = "an entry: `observed <seconds> <machine> <report>`, `pushed \
                            <seconds>`, `elapsed <seconds>` or `resumed <seconds>`";
    let refused = lines.refused(EXPECTED);
    let words: Vec<&str> = lines.take(EXPECTED)?.split(' ').collect();
    let entry = match words.as_slice() {
        ["observed", at, machine, said @ ..] => Entry::Observed {
            at: seconds(at).ok_or_else(|| refused.clone())?,
            machine: name(machine).ok_or_else(|| refused.clone())?,
            observation: observation(said).ok_or_else(|| refused.clone())?,
        },
        ["pushed", at] => Entry::Pushed {
            at: seconds(at).ok_or_else(|| refused.clone())?,
        },
        ["elapsed", now] => Entry::Elapsed {
            now: seconds(now).ok_or_else(|| refused.clone())?,
        },
        ["resumed", at] => {
            let at = seconds(at).ok_or_else(|| refused.clone())?;
            let mut acknowledged = Vec::new();
            while lines
                .peek()
                .is_some_and(|line| line.starts_with("acknowledged "))
                || acknowledged.is_empty()
            {
                const DEVIATION: &str = "a deviation acknowledged, `acknowledged <machine> \
                                         since <seconds> <kind> [<value>]`";
                let refused = lines.refused(DEVIATION);
                let words: Vec<&str> = lines.after("acknowledged", DEVIATION)?.split(' ').collect();
                let [machine, "since", since, said @ ..] = words.as_slice() else {
                    return Err(refused);
                };
                acknowledged.push(Deviation {
                    machine: name(machine).ok_or_else(|| refused.clone())?,
                    since: seconds(since).ok_or_else(|| refused.clone())?,
                    kind: kind(said).ok_or(refused)?,
                });
            }
            Entry::Resumed { acknowledged, at }
        }
        _ => return Err(refused),
    };
    Ok(entry)
}

/// The record `bytes` hold.
///
/// # Errors
///
/// [`Error`] for anything that is not every line in its one way of being
/// written, in order, and nothing after them: a record read is written
/// again byte for byte by [`Record::text`].
pub fn read(bytes: &[u8]) -> Result<Record, Error> {
    let text = std::str::from_utf8(bytes).map_err(|_| Error::Text)?;
    let mut lines = Lines {
        lines: text.split_inclusive('\n').collect(),
        next: 1,
    };
    if !lines.exactly(FIRST_LINE) {
        return Err(lines.refused("the format's name, `atomos rollout record`"));
    }
    let refused = lines.refused("the plan's digest, `plan <64 hexadecimal digits>`");
    let plan = atomos_update_interface::sha256(lines.after("plan", "the plan's digest")?)
        .ok_or(refused)?;
    let refused = lines.refused("the moment it began, `begun <seconds>`");
    let begun = seconds(lines.after("begun", "the moment it began")?).ok_or(refused)?;
    let refused = lines.refused("the version's deadline, `deadline <seconds>`");
    let deadline = seconds(lines.after("deadline", "the version's deadline")?).ok_or(refused)?;
    let mut entries = Vec::new();
    while lines.next <= lines.lines.len() {
        entries.push(entry(&mut lines)?);
    }
    Ok(Record {
        plan,
        begun,
        deadline,
        entries,
    })
}
