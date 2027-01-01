// SPDX-License-Identifier: Apache-2.0

//! What each job that keeps a record of its own results came to by that
//! record: a run systemd saw end well is no good run where the job's own
//! result is none (decision 0059: "a job that tests no mutant is no good
//! run"; REQ-CI-6119). A fuzzing campaign is good where it ran its time over
//! programs `develop`'s line did not replace more than a day before it
//! ended -- a loop that stopped building fuzzes days-old programs and ends
//! well every round (the router's fuzzing, 2026-12-23 to 2026-12-28) --; a
//! part of a crate's mutants where it tested a mutant; the sanitizers'
//! job where each sanitizer's newest run ran every unit and judged its
//! reports.
//!
//! The records are read where the jobs run, from the continuous jobs'
//! results directory beneath the person's home
//! ([`crate::continuous::results::HOME`], [`crate::continuous::results::records`]),
//! into the machine's reading ([`Produced`]); the line of `develop` a
//! campaign is held to is the watch's checkout's ([`line_of`]), and the
//! judging the watch's ([`lacks`]).

use std::path::Path;
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};

use super::reading::{of_quoted, quoted};
use crate::continuous::campaigns::{Campaign, Ended};
use crate::continuous::is_revision;
use crate::continuous::mutate::{Kept, Ran};
use crate::continuous::results::Records;
use crate::continuous::sanitizer_record::Recorded;
use crate::process::Program;
use crate::sanitizers::selection::Sanitizer;
use crate::schedule::{FUZZING, Job, MUTATION, SANITIZERS};

/// How much older than the line's newest the programs a good campaign
/// fuzzed may be: a day.
const DAY: SignedDuration = SignedDuration::from_hours(24);

/// The names of the jobs that keep a record of their own results, each
/// with its record's file in the results directory.
pub const KEEPING: [(&str, &str); 3] = [
    (FUZZING.name, crate::continuous::campaigns::RECORD),
    (MUTATION.name, crate::continuous::mutate::RECORD),
    (SANITIZERS.name, crate::sanitizers::RECORD),
];

/// The record of its own results `job` keeps, its file's name; none for a
/// job that keeps none.
#[must_use]
pub fn record_of(job: &str) -> Option<&'static str> {
    KEEPING
        .iter()
        .find(|(name, _)| *name == job)
        .map(|(_, record)| *record)
}

/// What a job's own record says on its machine: its newest result and
/// its last good one.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Produced {
    /// When its newest result ended, and what it came to, said.
    pub newest: Option<(Timestamp, String)>,
    /// When its last good result ended, and the revision it tested.
    pub good: Option<(Timestamp, String)>,
}

impl Produced {
    /// The reading's columns of it: the newest result's end and what it
    /// came to, quoted; the last good result's end and its revision -- `-`
    /// for none.
    #[must_use]
    pub fn columns(&self) -> [String; 4] {
        let none = || "-".to_owned();
        let (newest, said) = self.newest.as_ref().map_or_else(
            || (none(), none()),
            |(at, said)| (at.to_string(), quoted(said)),
        );
        let (good, revision) = self.good.as_ref().map_or_else(
            || (none(), none()),
            |(at, revision)| (at.to_string(), revision.clone()),
        );
        [newest, said, good, revision]
    }

    /// What `columns` write -- or the column out of its kind, and what it
    /// should be.
    ///
    /// # Errors
    ///
    /// The first column that holds no value of its kind, or a result's end
    /// without the rest of it.
    pub fn of_columns(
        [newest, said, good, revision]: [&str; 4],
    ) -> Result<Self, (&'static str, &'static str)> {
        let newest = match (newest, said) {
            ("-", "-") => None,
            (at, said) => Some((
                at.parse()
                    .map_err(|_| ("newest result", "moment in RFC 3339"))?,
                of_quoted(said).ok_or(("result said", "quoted text"))?,
            )),
        };
        let good = match (good, revision) {
            ("-", "-") => None,
            (at, revision) => Some((
                at.parse()
                    .map_err(|_| ("good result", "moment in RFC 3339"))?,
                is_revision(revision)
                    .then(|| revision.to_owned())
                    .ok_or(("good revision", "revision"))?,
            )),
        };
        Ok(Self { newest, good })
    }
}

/// What `job`'s own record among `records` says of it: nothing for a job
/// that keeps none.
#[must_use]
pub fn produced(job: &str, records: &Records) -> Produced {
    if job == FUZZING.name {
        fuzzing(&records.campaigns)
    } else if job == MUTATION.name {
        mutation(&records.parts)
    } else if job == SANITIZERS.name {
        sanitizers(&records.sanitizers)
    } else {
        Produced::default()
    }
}

/// The fuzzing job's, from its campaigns: its last good one the newest
/// that ran its time, which the watch holds to `develop`'s line.
fn fuzzing(campaigns: &[Campaign]) -> Produced {
    let newest = campaigns.iter().max_by_key(|campaign| campaign.ended_at);
    let good = campaigns
        .iter()
        .filter(|campaign| campaign.ended == Ended::Completed)
        .max_by_key(|campaign| campaign.ended_at);
    Produced {
        newest: newest.map(|campaign| {
            let how = match campaign.ended {
                Ended::Completed => "ran its campaign",
                Ended::Failed => "did not run its campaign's time",
            };
            (
                campaign.ended_at.instant(),
                format!("{}: {how} over {}", campaign.target, campaign.revision),
            )
        }),
        good: good.map(|campaign| (campaign.ended_at.instant(), campaign.revision.clone())),
    }
}

/// The mutation job's, from the parts its machine ran: its last good one
/// the newest that tested a mutant -- one whose baseline passed and that
/// tested none did nothing (the owner, 2026-12-23: a run that tests
/// nothing fails loudly).
fn mutation(parts: &[Ran]) -> Produced {
    let tested = |ran: &Ran| match ran.kept {
        Kept::Tested {
            caught,
            missed,
            timeout,
            unviable,
        } => caught + missed + timeout + unviable,
        Kept::BaselineFailed | Kept::Unfinished | Kept::Empty => 0,
    };
    let newest = parts.iter().max_by_key(|ran| ran.ended);
    let good = parts
        .iter()
        .filter(|ran| tested(ran) > 0)
        .max_by_key(|ran| ran.ended);
    Produced {
        newest: newest.map(|ran| {
            let how = match ran.kept {
                Kept::Tested { missed, .. } if tested(ran) > 0 => {
                    format!("{} mutant(s) tested, {missed} survived", tested(ran))
                }
                Kept::Tested { .. } | Kept::Empty => "it tested no mutant".to_owned(),
                Kept::BaselineFailed => {
                    "its baseline failed: the crate, unchanged, did not build or pass its tests, \
                     so it tested no mutant"
                        .to_owned()
                }
                Kept::Unfinished => "it came to no result".to_owned(),
            };
            (
                ran.ended.instant(),
                format!(
                    "{} part {} at {}: {how}",
                    ran.package, ran.part, ran.revision
                ),
            )
        }),
        good: good.map(|ran| (ran.ended.instant(), ran.revision.clone())),
    }
}

/// The sanitizers' job's, from its runs: good as far as both sanitizers
/// are -- its last good result the older of their newest runs that ran
/// every unit and judged their reports, none while either has none -- so
/// that one sanitizer that stopped working reads as that, whatever the
/// other does.
fn sanitizers(runs: &[Recorded]) -> Produced {
    let newest_of = |sanitizer: Sanitizer, judged: bool| {
        runs.iter()
            .filter(|run| run.sanitizer == sanitizer && (!judged || run.ended == Ended::Completed))
            .max_by_key(|run| run.ended_at)
    };
    let good = Sanitizer::ALL
        .iter()
        .map(|sanitizer| newest_of(*sanitizer, true))
        .collect::<Option<Vec<&Recorded>>>()
        .and_then(|both| both.into_iter().min_by_key(|run| run.ended_at));
    let newest = runs.iter().map(|run| run.ended_at).max().map(|at| {
        let each: Vec<String> = Sanitizer::ALL
            .iter()
            .map(|sanitizer| match newest_of(*sanitizer, false) {
                None => format!("no {} run", sanitizer.word()),
                Some(run) if run.ended == Ended::Completed => format!(
                    "{} at {}: ran every unit and judged its reports",
                    run.run, run.revision
                ),
                Some(run) => format!(
                    "{} at {}: did not run every unit and judge its reports",
                    run.run, run.revision
                ),
            })
            .collect();
        (at, each.join("; "))
    });
    Produced {
        newest,
        good: good.map(|run| (run.ended_at, run.revision.clone())),
    }
}

/// A commit of `develop`'s line, and when it was committed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Landed {
    /// Its whole name.
    pub commit: String,
    /// When it was committed.
    pub at: Timestamp,
}

atomos_error::error! {
    /// Why the line of the watch's checkout could not be read.
    #[derive(Debug)]
    pub enum Unlined {
        /// Git could not be asked.
        #[error("git could not be asked for the first-parent line of HEAD")]
        Git(#[source] atomos_syscall_process::supervision::Error),
        /// Git refused.
        #[error("git refused to say the first-parent line of HEAD: {0}")]
        Refused(String),
        /// An entry that is no commit's name and time: it, as Git said it.
        #[error("{0:?} is no commit's name and time")]
        Entry(String),
    }
}

/// The line `git log --first-parent --format='%H %ct'` says: a commit's
/// name and its committer's time in seconds, a line each, newest first.
///
/// # Errors
///
/// [`Unlined::Entry`]: a line that is no name and time.
pub fn line(said: &str) -> Result<Vec<Landed>, Unlined> {
    said.lines()
        .map(|entry| {
            entry
                .split_once(' ')
                .and_then(|(commit, at)| {
                    let at = Timestamp::from_second(at.parse().ok()?).ok()?;
                    is_revision(commit).then(|| Landed {
                        commit: commit.to_owned(),
                        at,
                    })
                })
                .ok_or_else(|| Unlined::Entry(entry.to_owned()))
        })
        .collect()
}

/// The first-parent line of the checkout at `root`, newest first: the
/// watch runs in a checkout of `develop` brought to its newest before each
/// run, so that its line is the line programs land on.
///
/// # Errors
///
/// [`Unlined`]: Git could not be asked, refused, or said a line out of
/// its form.
pub fn line_of(root: &Path) -> Result<Vec<Landed>, Unlined> {
    let said = Program::new("git")
        .args(["log", "--first-parent", "--format=%H %ct", "HEAD", "--"])
        .current_dir(root)
        .output(Duration::from_secs(60))
        .map_err(Unlined::Git)?;
    if !said.exit.success() {
        return Err(Unlined::Refused(
            String::from_utf8_lossy(&said.errors).trim().to_owned(),
        ));
    }
    line(&String::from_utf8_lossy(&said.output))
}

/// Why a campaign over `revision` that ended at `ended` fuzzed programs
/// older than `line`'s newest by more than a day, where it did: its
/// revision is on no commit of `line`, or the line's next commit after it
/// was committed more than a day before the campaign ended.
#[must_use]
pub fn stale(line: &[Landed], revision: &str, ended: Timestamp) -> Option<String> {
    let Some(at) = line
        .iter()
        .position(|landed| landed.commit.starts_with(revision))
    else {
        return Some(format!(
            "it fuzzed {revision}, which is no commit of develop's line"
        ));
    };
    let next = at.checked_sub(1).and_then(|newer| line.get(newer))?;
    (ended.duration_since(next.at) > DAY).then(|| {
        format!(
            "it fuzzed {revision}, which {} replaced at {}, more than a day before it ended: its \
             programs were old",
            next.commit.get(..8).unwrap_or(&next.commit),
            next.at
        )
    })
}

/// What `job`'s own results lack at `now`, where it keeps a record of
/// them: no good result, or its last good one older than twice its
/// `period` -- a campaign over programs `line` replaced more than a day
/// before it ended none --, said with its newest.
#[must_use]
pub fn lacks(
    job: &Job,
    period: SignedDuration,
    produced: &Produced,
    line: &[Landed],
    now: Timestamp,
) -> Option<String> {
    let record = record_of(job.name)?;
    let newest = produced.newest.as_ref().map_or_else(
        || format!("its results' {record} holds no result"),
        |(at, said)| format!("its newest result, ended {at}: {said}"),
    );
    let Some((at, revision)) = &produced.good else {
        return Some(format!("it has no good result; {newest}"));
    };
    if job.name == FUZZING.name
        && let Some(why) = stale(line, revision, *at)
    {
        return Some(format!(
            "its last good result, ended {at}, is none: {why}; {newest}"
        ));
    }
    let bound = period.saturating_mul(2);
    (now.duration_since(*at) > bound).then(|| {
        format!(
            "its last good result ended {at}, {} ago: more than twice its period of {}; {newest}",
            super::age(now.duration_since(*at)),
            super::age(period)
        )
    })
}

#[cfg(test)]
mod tests {
    //! Each job's own record read to its newest and last good result, the
    //! reading's columns of them, `develop`'s line, and the judging.

    use jiff::Timestamp;

    use super::{Landed, Produced, Unlined, lacks, line, line_of, produced, record_of, stale};
    use crate::continuous::campaigns::{Campaign, Ended};
    use crate::continuous::mutate::{Kept, Ran};
    use crate::continuous::results::Records;
    use crate::continuous::sanitizer_record::Recorded;
    use crate::continuous::tables::Second;
    use crate::mutation::Part;
    use crate::sanitizers::selection::Sanitizer;
    use crate::schedule::{BUDGETS_JUDGED, FUZZING, MUTATION, SANITIZERS};

    fn moment(text: &str) -> Timestamp {
        text.parse().expect("a moment")
    }

    fn campaign(at: &str, revision: &str, ended: Ended) -> Campaign {
        Campaign {
            ended_at: Second::containing(moment(at)),
            revision: revision.to_owned(),
            target: "read_tar".to_owned(),
            ended,
        }
    }

    fn part(at: &str, kept: Kept) -> Ran {
        Ran {
            ended: Second::containing(moment(at)),
            package: "atomos-tar".to_owned(),
            key: "k".to_owned(),
            part: Part { index: 1, count: 4 },
            revision: "0123abcd".to_owned(),
            kept,
        }
    }

    fn run(at: &str, sanitizer: Sanitizer, ended: Ended) -> Recorded {
        Recorded {
            ended_at: moment(at),
            revision: "0123456789ab".to_owned(),
            sanitizer,
            run: format!("{}-0123456789ab", sanitizer.word()),
            ended,
        }
    }

    /// Verifies: REQ-CI-6119, REQ-CI-6239. Technique: decision table --
    /// each job's record, its newest result good or not, a good one older.
    /// Oracle: specification -- a campaign that ran its time, a part that
    /// tested a mutant, both sanitizers' runs judged, each the last good
    /// result; the newest said as it came out.
    #[test]
    fn each_job_s_record_reads_as_its_newest_and_last_good_result() {
        assert_eq!(record_of("fuzzing"), Some("fuzzing.tsv"));
        assert_eq!(record_of("mutation"), Some("mutation.tsv"));
        assert_eq!(record_of("sanitizers"), Some("sanitizers.tsv"));
        assert_eq!(record_of("coverage"), None);
        let none = Records::default();
        for job in ["fuzzing", "mutation", "sanitizers", "coverage"] {
            assert_eq!(produced(job, &none), Produced::default(), "{job}");
        }
        let records = Records {
            campaigns: vec![
                campaign("2099-02-01T01:00:00Z", "0123abcd", Ended::Completed),
                campaign("2099-02-01T03:00:00Z", "4567abcd", Ended::Failed),
                campaign("2099-01-31T01:00:00Z", "89abcdef", Ended::Completed),
            ],
            parts: vec![
                part(
                    "2099-02-01T01:00:00Z",
                    Kept::Tested {
                        caught: 3,
                        missed: 1,
                        timeout: 0,
                        unviable: 1,
                    },
                ),
                part("2099-02-01T02:00:00Z", Kept::Empty),
            ],
            sanitizers: vec![
                run("2099-02-01T01:00:00Z", Sanitizer::Address, Ended::Completed),
                run("2099-02-01T02:00:00Z", Sanitizer::Thread, Ended::Completed),
                run("2099-02-01T03:00:00Z", Sanitizer::Thread, Ended::Failed),
            ],
        };
        assert_eq!(
            produced("fuzzing", &records),
            Produced {
                newest: Some((
                    moment("2099-02-01T03:00:00Z"),
                    "read_tar: did not run its campaign's time over 4567abcd".to_owned()
                )),
                good: Some((moment("2099-02-01T01:00:00Z"), "0123abcd".to_owned())),
            }
        );
        assert_eq!(
            produced("mutation", &records),
            Produced {
                newest: Some((
                    moment("2099-02-01T02:00:00Z"),
                    "atomos-tar part 1/4 at 0123abcd: it tested no mutant".to_owned()
                )),
                good: Some((moment("2099-02-01T01:00:00Z"), "0123abcd".to_owned())),
            }
        );
        assert_eq!(
            produced("sanitizers", &records),
            Produced {
                newest: Some((
                    moment("2099-02-01T03:00:00Z"),
                    "address-0123456789ab at 0123456789ab: ran every unit and judged its \
                     reports; thread-0123456789ab at 0123456789ab: did not run every unit and \
                     judge its reports"
                        .to_owned()
                )),
                good: Some((moment("2099-02-01T01:00:00Z"), "0123456789ab".to_owned())),
            }
        );
    }

    /// Verifies: REQ-CI-6239. Technique: equivalence partitioning of the
    /// ways a result is none: each way a part tests no mutant, one
    /// sanitizer alone judged. Oracle: decision 0059 -- a job that tests no
    /// mutant is no good run; each said as it came out.
    #[test]
    fn a_result_that_tested_nothing_is_no_good_one() {
        for (kept, said) in [
            (
                Kept::Tested {
                    caught: 0,
                    missed: 0,
                    timeout: 0,
                    unviable: 0,
                },
                "it tested no mutant",
            ),
            (
                Kept::BaselineFailed,
                "its baseline failed: the crate, unchanged, did not build or pass its tests, so \
                 it tested no mutant",
            ),
            (Kept::Unfinished, "it came to no result"),
        ] {
            let alone = Records {
                parts: vec![part("2099-02-01T01:00:00Z", kept)],
                ..Records::default()
            };
            assert_eq!(
                produced("mutation", &alone),
                Produced {
                    newest: Some((
                        moment("2099-02-01T01:00:00Z"),
                        format!("atomos-tar part 1/4 at 0123abcd: {said}")
                    )),
                    good: None,
                }
            );
        }
        let tested = Records {
            parts: vec![part(
                "2099-02-01T01:00:00Z",
                Kept::Tested {
                    caught: 2,
                    missed: 1,
                    timeout: 1,
                    unviable: 0,
                },
            )],
            ..Records::default()
        };
        assert_eq!(
            produced("mutation", &tested).newest,
            Some((
                moment("2099-02-01T01:00:00Z"),
                "atomos-tar part 1/4 at 0123abcd: 4 mutant(s) tested, 1 survived".to_owned()
            ))
        );
        let alone = Records {
            sanitizers: vec![run(
                "2099-02-01T01:00:00Z",
                Sanitizer::Address,
                Ended::Completed,
            )],
            ..Records::default()
        };
        let address = produced("sanitizers", &alone);
        assert_eq!(address.good, None);
        assert_eq!(
            address.newest.map(|(_, said)| said),
            Some(
                "address-0123456789ab at 0123456789ab: ran every unit and judged its reports; no \
                 thread run"
                    .to_owned()
            )
        );
    }

    /// Verifies: REQ-CI-6239. Technique: syntax -- the columns written and
    /// read back, and each column out of its kind. Oracle: round trip, and
    /// the column named.
    #[test]
    fn a_job_s_result_is_written_as_columns_and_read_back() {
        let produced = Produced {
            newest: Some((
                moment("2099-02-01T03:00:00Z"),
                "read_tar: ran\tits campaign".to_owned(),
            )),
            good: Some((moment("2099-02-01T01:00:00Z"), "0123abcd".to_owned())),
        };
        let columns = produced.columns();
        assert_eq!(
            Produced::of_columns(columns.each_ref().map(String::as_str)),
            Ok(produced)
        );
        let none = Produced::default();
        assert_eq!(none.columns(), ["-", "-", "-", "-"].map(str::to_owned));
        assert_eq!(Produced::of_columns(["-"; 4]), Ok(none));
        let quoted = super::quoted("x");
        for (columns, wrong) in [
            (["yesterday", &quoted, "-", "-"], "newest result"),
            (["2099-02-01T03:00:00Z", "x", "-", "-"], "result said"),
            (["-", "-", "today", "0123abcd"], "good result"),
            (["-", "-", "2099-02-01T03:00:00Z", "HEAD"], "good revision"),
        ] {
            assert_eq!(
                Produced::of_columns(columns).map_err(|(column, _)| column),
                Err(wrong)
            );
        }
    }

    /// Verifies: REQ-CI-6119. Technique: boundary -- a campaign over the
    /// line's newest commit, over one replaced less and more than a day
    /// before it ended, over none of the line; the line read and refused.
    /// Oracle: specification -- a day's bound, said with both commits.
    #[test]
    fn a_campaign_over_programs_replaced_a_day_before_is_stale() {
        let line = line(
            "89abcdef00000000000000000000000000000000 4071002400\n\
             0123abcd00000000000000000000000000000000 4070916000\n",
        )
        .expect("a line");
        assert_eq!(
            line[0],
            Landed {
                commit: "89abcdef00000000000000000000000000000000".to_owned(),
                at: Timestamp::from_second(4_071_002_400).expect("a moment"),
            }
        );
        let replaced = line[0].at;
        assert_eq!(
            stale(&line, "89abcdef", moment("2099-12-31T00:00:00Z")),
            None
        );
        assert_eq!(
            stale(
                &line,
                "0123abcd",
                replaced + jiff::SignedDuration::from_hours(24)
            ),
            None
        );
        assert_eq!(
            stale(
                &line,
                "0123abcd",
                replaced + jiff::SignedDuration::from_secs(86_401)
            ),
            Some(format!(
                "it fuzzed 0123abcd, which 89abcdef replaced at {replaced}, more than a day \
                 before it ended: its programs were old"
            ))
        );
        assert_eq!(
            stale(&line, "fedcba98", replaced),
            Some("it fuzzed fedcba98, which is no commit of develop's line".to_owned())
        );
        for said in ["0123abcd", "0123abcd soon", "HEAD 4071002400"] {
            assert!(
                matches!(super::line(said), Err(Unlined::Entry(entry)) if entry == said),
                "{said}"
            );
        }
    }

    /// Verifies: REQ-CI-6119, REQ-CI-6242. Technique: decision table -- a
    /// job of no record, no good result, a stale campaign, a good result
    /// older and younger than twice the period. Oracle: specification --
    /// the lack said with the newest result, none where it is good.
    #[test]
    fn a_job_s_own_results_lack_where_its_last_good_one_is_none_or_old() {
        let now = moment("2099-02-02T12:00:00Z");
        let period = jiff::SignedDuration::from_hours(12);
        let line = line("0123abcd00000000000000000000000000000000 4070908800\n").expect("a line");
        let good = |at: &str, revision: &str| Produced {
            newest: Some((moment(at), "read_tar: ran its campaign over x".to_owned())),
            good: Some((moment(at), revision.to_owned())),
        };
        assert_eq!(
            lacks(&BUDGETS_JUDGED, period, &Produced::default(), &line, now),
            None
        );
        assert_eq!(
            lacks(&FUZZING, period, &Produced::default(), &line, now),
            Some("it has no good result; its results' fuzzing.tsv holds no result".to_owned())
        );
        assert_eq!(
            lacks(
                &FUZZING,
                period,
                &good("2099-02-02T00:00:00Z", "fedcba98"),
                &line,
                now
            ),
            Some(
                "its last good result, ended 2099-02-02T00:00:00Z, is none: it fuzzed \
                 fedcba98, which is no commit of develop's line; its newest result, ended \
                 2099-02-02T00:00:00Z: read_tar: ran its campaign over x"
                    .to_owned()
            )
        );
        assert_eq!(
            lacks(
                &FUZZING,
                period,
                &good("2099-02-02T00:00:00Z", "0123abcd"),
                &line,
                now
            ),
            None
        );
        // A mutation part's revision is held to no line.
        assert_eq!(
            lacks(
                &MUTATION,
                period,
                &good("2099-02-01T12:00:00Z", "fedcba98"),
                &[],
                now
            ),
            None
        );
        assert_eq!(
            lacks(
                &SANITIZERS,
                period,
                &good("2099-02-01T11:59:59Z", "fedcba98"),
                &[],
                now
            ),
            Some(
                "its last good result ended 2099-02-01T11:59:59Z, 1 d 0 h ago: more than twice \
                 its period of 12 h 0 min; its newest result, ended 2099-02-01T11:59:59Z: \
                 read_tar: ran its campaign over x"
                    .to_owned()
            )
        );
    }

    /// Verifies: REQ-CI-6119. Technique: scenario -- a checkout of two
    /// commits, a directory of none, a directory that is not there. Oracle:
    /// Git's own line, newest first; a refusal and an unasked Git said.
    #[test]
    fn the_line_is_the_checkout_s_first_parents() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        atomos_testkit::repository::made(root, &[]);
        for message in ["first", "second"] {
            let said = atomos_testkit::run::Run::new("git")
                .args([
                    "-c",
                    "user.name=breaker",
                    "-c",
                    "user.email=",
                    "-c",
                    "commit.gpgsign=false",
                    "commit",
                    "--quiet",
                    "--allow-empty",
                    "--message",
                    message,
                ])
                .current_dir(root)
                .env_remove("GIT_DIR")
                .env_remove("GIT_INDEX_FILE")
                .env_remove("GIT_WORK_TREE")
                .timeout(atomos_testkit::timeout::Timeout::Start)
                .output()
                .expect("git runs");
            assert!(said.status.success(), "{said:?}");
        }
        let landed = line_of(root).expect("the line");
        assert_eq!(landed.len(), 2);
        assert!(landed[0].at >= landed[1].at);
        let none = tempfile::tempdir().expect("a directory of the test's own");
        assert!(matches!(line_of(none.path()), Err(Unlined::Refused(_))));
        assert!(matches!(
            line_of(&none.path().join("absent")),
            Err(Unlined::Git(_))
        ));
    }
}
