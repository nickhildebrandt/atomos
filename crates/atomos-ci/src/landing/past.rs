// SPDX-License-Identifier: Apache-2.0

//! The known reds' last days, judged at the landing (decision 0424 points 3
//! and 5; decisions-r33-1): `cargo xtask __overdue --onto COMMIT COMMIT`
//! ([`said_in`]).
//!
//! A row of `ci/quarantine.tsv` -- of either kind, a flaky test's or a red
//! landed until 1.0 -- stands seven days from its entry and is never
//! extended. No stage judges its day: past it, a run honours a flaky row as
//! before it, and the lists' rule reads only that its `until:` is a day of
//! the calendar. The landing judges it, here, by one code for every kind
//! ([`holding`]): past its last day ([`quarantine::past`]) a row holds the
//! landings that change its test program's own crate -- a file of the
//! crate's directory, its sources, its manifest and its tests; never a
//! crate that depends on it -- and no others. It never holds the landing
//! of its owner's mend: the landing of the lane its `owner:` names, which
//! the landing says (`--lane NAME`) -- a landing of another lane that
//! takes the row out of the list is held all the same (decision 0424 point
//! 5; decision 0438 point 5; the coordinator's ruling on pastdaystop's
//! review, decision 2 (a)); nor a revert: a commit whose message names a
//! commit of `<onto>`'s history it reverts, the reverted commit no revert
//! itself and its change that one's inverse as Git's patch identity says
//! without context lines, changes nothing here. A row naming a job of the
//! driver's holds by the crate it names (`<stage>/<job>/<crate>`); one of
//! the whole workspace (`<stage>/<job>`) by the place it measures, its
//! `measures:`, a file or directory the tree holds, and by nothing else
//! (decision 1 (a) of the same ruling).
//!
//! The rows judged are `<onto>`'s, as develop holds them when the landing
//! comes; the day is the landing's, UTC; the landing is every commit of
//! `<onto>..<candidate>`, the candidate lying on `<onto>`.
//!
//! The exit code: 0 no row holds the landing; 1 a row holds it -- each
//! named with its last day, its owner, and the crate the landing changes
//! with the commits that change it -- or the landing could not be judged,
//! why said; 3 asked wrongly.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;
use std::process::ExitCode;

use atomos_arguments::Invocation;
use atomos_conformance::Day;
use atomos_conformance::domains::in_crate;
use atomos_conformance::quarantine::{self, Listing};
use atomos_output::Output;
use atomos_task_grammar::landing::LANE;

use crate::repository;
use crate::task::grammar::ONTO;
use crate::task::{Misread, operand, optional, required};

/// The command that asks this judgement, hidden: the start set's script
/// asks it.
pub const COMMAND: &str = "__overdue";

/// A commit of a landing, read: its object name, its subject, the paths it
/// changes against its first parent, and whether it is a revert of a
/// commit of the history the landing lands onto: its message names that
/// commit, which is no revert itself, and its change is that one's inverse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commit {
    /// Its object name, in full.
    pub name: String,
    /// The first line of its message.
    pub subject: String,
    /// The paths it changes, from the repository's root.
    pub paths: Vec<String>,
    /// Whether it reverts a commit of the history it lands onto.
    pub reverts: bool,
}

/// What a landing brings, as the past-day judgement reads it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Brought {
    /// Each crate, by its package's name, whose directory the landing
    /// changes, with the commits of it that change it -- a commit's name
    /// shortened to twelve digits and its subject -- no revert among them;
    /// a crate whose every changing commit is a revert, or that the landing
    /// leaves as it was, is not here.
    pub changed: BTreeMap<String, Vec<String>>,
    /// Each file the landing changes, from the repository's root, with the
    /// commits of it that change it, as [`Brought::changed`] has them.
    pub files: BTreeMap<String, Vec<String>>,
    /// The lane whose landing it is, where the landing says it: no row
    /// that lane owns holds it, its owner's mend; a landing that says none
    /// is no owner's.
    pub lane: Option<String>,
}

/// What a landing of no lane's brings: `net`, the paths it changes from
/// the tree it lands onto to its own, and `commits`, its commits. A file
/// counts where the landing changes it and a commit of it that is no revert
/// does too; a crate where a file of its directory counts.
#[must_use]
pub fn brought(net: &[String], commits: &[Commit]) -> Brought {
    let net: BTreeSet<&str> = net.iter().map(String::as_str).collect();
    let mut changed: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut files: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for commit in commits.iter().filter(|commit| !commit.reverts) {
        let said = format!(
            "{} {}",
            commit.name.get(..12).unwrap_or(&commit.name),
            commit.subject
        );
        let paths: BTreeSet<&str> = commit
            .paths
            .iter()
            .map(String::as_str)
            .filter(|path| net.contains(path))
            .collect();
        let crates: BTreeSet<&str> = paths
            .iter()
            .filter_map(|path| in_crate(path))
            .map(|krate| krate.folder)
            .collect();
        for krate in crates {
            changed
                .entry(krate.to_owned())
                .or_default()
                .push(said.clone());
        }
        for path in paths {
            files.entry(path.to_owned()).or_default().push(said.clone());
        }
    }
    Brought {
        changed,
        files,
        lane: None,
    }
}

/// Whether `path` is the place `place` or lies beneath it.
fn beneath(path: &str, place: &str) -> bool {
    path.strip_prefix(place)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// A row past its last day that holds a landing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hold {
    /// Its line in the list.
    pub line: usize,
    /// What it names, a test or a job, as written.
    pub identity: String,
    /// Its last day.
    pub until: Day,
    /// The lane that mends it.
    pub owner: String,
    /// What of its own the landing changes -- each crate of its program;
    /// each file of the place a job of the whole workspace measures --
    /// with the commits that change it.
    pub changes: Vec<(String, Vec<String>)>,
}

/// Whether the landing that brings `brought` is the owner's of `row`, its
/// mend: the landing says its lane, and the row's `owner:` names it.
fn owners(row: &Listing<'_>, brought: &Brought) -> bool {
    brought.lane.as_deref() == Some(row.owner)
}

/// What of the row `row`'s own the landing that brings `brought` changes,
/// with the commits that change it: the crate of its test's program or its
/// job's; for a job of the whole workspace, the files of the place it
/// measures; nothing for a row of neither, which the list's rule refuses.
fn own_changes(row: &Listing<'_>, brought: &Brought) -> Vec<(String, Vec<String>)> {
    let named = |(name, commits): (&String, &Vec<String>)| (name.clone(), commits.clone());
    match (row.identity.crate_name(), row.measures) {
        (Some(own), _) => brought
            .changed
            .iter()
            .filter(|(krate, _)| krate.as_str() == own)
            .map(named)
            .collect(),
        (None, Some(place)) => brought
            .files
            .iter()
            .filter(|(path, _)| beneath(path, place))
            .map(named)
            .collect(),
        (None, None) => Vec::new(),
    }
}

/// The rows of `rows` that hold the landing that brings `brought` on
/// `day`: each past its last day, the landing not its owner's, whose own --
/// the crate of its program, or the place a job of the whole workspace
/// measures -- the landing changes; no other row holds it.
#[must_use]
pub fn holding(rows: &[Listing<'_>], brought: &Brought, day: Day) -> Vec<Hold> {
    rows.iter()
        .filter(|row| quarantine::past(row.until, day))
        .filter(|row| !owners(row, brought))
        .filter_map(|row| {
            let changes = own_changes(row, brought);
            (!changes.is_empty()).then(|| Hold {
                line: row.line,
                identity: row.identity.to_string(),
                until: row.until,
                owner: row.owner.to_owned(),
                changes,
            })
        })
        .collect()
}

/// The judgement said: each row that holds the landing, and each other row
/// past its last day, that it holds the landing not; then its end.
#[must_use]
pub fn said(rows: &[Listing<'_>], brought: &Brought, holds: &[Hold], day: Day) -> String {
    let mut text = String::new();
    for hold in holds {
        let changes = hold
            .changes
            .iter()
            .map(|(krate, commits)| format!("{krate} by {}", commits.join(", ")))
            .collect::<Vec<_>>()
            .join("; ");
        let _ = writeln!(
            text,
            "{}:{}: {} is past its last day, {}, owned by {}: it holds the landing, which \
             changes {changes} (decision 0424 point 5)",
            quarantine::LIST,
            hold.line,
            hold.identity,
            hold.until,
            hold.owner
        );
    }
    for row in rows
        .iter()
        .filter(|row| quarantine::past(row.until, day))
        .filter(|row| !holds.iter().any(|hold| hold.line == row.line))
    {
        let why = match (
            owners(row, brought),
            row.identity.crate_name(),
            row.measures,
        ) {
            (true, _, _) => format!("the landing is its owner's, {}'s, its mend", row.owner),
            (false, Some(own), _) => {
                format!("the landing changes nothing of {own}, or by reverts alone")
            }
            (false, None, Some(place)) => {
                format!("the landing changes nothing of {place}, or by reverts alone")
            }
            (false, None, None) => {
                "it names neither a crate nor a place it measures (C-QUARANTINE-1)".to_owned()
            }
        };
        let _ = writeln!(
            text,
            "{}:{}: {} is past its last day, {}, owned by {}: it holds the landing not -- {why}",
            quarantine::LIST,
            row.line,
            row.identity,
            row.until,
            row.owner
        );
    }
    let _ = writeln!(
        text,
        "{}",
        if holds.is_empty() {
            format!(
                "no row of {} past its last day holds the landing",
                quarantine::LIST
            )
        } else {
            format!(
                "{} row(s) of {} past their last day hold the landing: it does not land until \
                 each is mended or the commits named leave it",
                holds.len(),
                quarantine::LIST
            )
        }
    );
    text
}

/// The first line of a judgement said: what it judged, the landing of
/// `candidate` onto `onto` on `day`, each commit in full, and the lane
/// whose landing it is where it says one, so that its log names what it is
/// the verdict of.
#[must_use]
pub fn heading(candidate: &str, onto: &str, day: Day, lane: Option<&str>) -> String {
    let of = lane.map_or_else(String::new, |lane| format!(", the lane {lane}'s"));
    format!("{COMMAND}: the landing of {candidate} onto {onto}, judged on {day}{of}\n")
}

/// What `__overdue` takes.
pub const USAGE_WORDS: &str = "__overdue takes the landing's last commit and the commit it lands \
                               onto, --onto, each in full, and the lane whose landing it is, \
                               --lane, where it is a lane's, a lane's name";

/// `__overdue --onto COMMIT [--lane NAME] COMMIT`: the judgement of the
/// landing of the operand onto `--onto`, the lane `--lane`'s where it says
/// one, asked in the working directory's repository on the day now.
///
/// # Errors
///
/// [`Misread`]: the tree declares the flags or the operand otherwise.
pub(crate) fn run(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let candidate: String = operand(invocation, 0)?;
    let onto: String = required(invocation, &ONTO)?;
    let lane: Option<String> = optional(invocation, &LANE)?;
    Ok(ExitCode::from(said_in(
        &std::env::current_dir().unwrap_or_default(),
        (&candidate, &onto),
        lane.as_deref(),
        crate::verdict::today(),
        output,
    )))
}

/// The judgement of the landing of `landed`'s candidate onto its commit,
/// the lane `lane`'s where it says one, asked in the repository at `here`,
/// on `day`, said through `output`, and its status: 0 not held, 1 held or
/// not judged, 3 where a commit is no object's full name or the lane no
/// lane's name.
#[must_use]
pub fn said_in(
    here: &Path,
    landed: (&str, &str),
    lane: Option<&str>,
    day: Day,
    output: &Output,
) -> u8 {
    let (candidate, onto) = landed;
    if !(super::is_object_name(candidate)
        && super::is_object_name(onto)
        && lane.is_none_or(quarantine::is_lane))
    {
        output.error(&format!("{}: {USAGE_WORDS}", crate::task::grammar::NAME));
        return crate::task::USAGE;
    }
    match judged(here, candidate, onto, day, lane) {
        Ok(text) => {
            output.answer(&text.said);
            if text.held {
                output.error("a row past its last day holds the landing: the rows above");
                1
            } else {
                0
            }
        }
        Err(why) => {
            output.error(&format!(
                "the landing of {candidate} onto {onto} could not be judged against the known \
                 reds' last days, and so does not land: {}",
                atomos_error::said(&why)
            ));
            1
        }
    }
}

atomos_error::error! {
    /// Why a landing could not be judged: it does not land.
    #[derive(Debug)]
    enum Unjudged {
        /// Git could not be asked, or refused.
        #[error("Git could not be asked")]
        Git(#[from] repository::Error),
        /// A commit the repository does not hold.
        #[error("{0} names no commit of the repository")]
        NoCommit(String),
        /// The candidate is not laid on what it lands onto.
        #[error("{candidate} does not lie on {onto}: a landing is laid on the commit it lands onto")]
        NotOn {
            /// The landing's last commit.
            candidate: String,
            /// What it lands onto.
            onto: String,
        },
        /// The known reds' list of a commit does not read.
        #[error("{list} of {commit} does not read: {wrong}", list = quarantine::LIST)]
        Unread {
            /// The commit whose list it is.
            commit: String,
            /// Each line that does not read, and why.
            wrong: String,
        },
    }
}

/// A judgement said, and whether a row holds the landing.
struct Judged {
    /// What it says.
    said: String,
    /// Whether a row holds the landing.
    held: bool,
}

/// The landing of `candidate` onto `onto` in the repository at `here`,
/// the lane `lane`'s where it says one, judged on `day`, or why it cannot
/// be.
fn judged(
    here: &Path,
    candidate: &str,
    onto: &str,
    day: Day,
    lane: Option<&str>,
) -> Result<Judged, Unjudged> {
    let root = repository::root(here)?;
    for commit in [candidate, onto] {
        if repository::named_commit(&root, commit).is_none() {
            return Err(Unjudged::NoCommit(commit.to_owned()));
        }
    }
    if !repository::is_ancestor(&root, onto, candidate) {
        return Err(Unjudged::NotOn {
            candidate: candidate.to_owned(),
            onto: onto.to_owned(),
        });
    }
    // The rows judged: develop's, as the landing finds them.
    let tree = repository::committed(&root, onto, &[quarantine::LIST])?;
    let listed = match tree.file(quarantine::LIST) {
        None => quarantine::Listed::default(),
        Some(bytes) => {
            quarantine::read(&String::from_utf8_lossy(bytes)).map_err(|wrong| Unjudged::Unread {
                commit: onto.to_owned(),
                wrong: wrong
                    .iter()
                    .map(|(line, why)| format!("line {line}, {why}"))
                    .collect::<Vec<_>>()
                    .join("; "),
            })?
        }
    };
    let rows = listed.rows();
    let net = repository::names(&repository::asked(
        &root,
        &["diff", "--name-only", "--no-renames", "-z", onto, candidate],
        None,
    )?);
    let commits = commits(&root, onto, candidate)?;
    let brought = Brought {
        lane: lane.map(str::to_owned),
        ..brought(&net, &commits)
    };
    let holds = holding(&rows, &brought, day);
    Ok(Judged {
        said: format!(
            "{}{}",
            heading(candidate, onto, day, lane),
            said(&rows, &brought, &holds, day)
        ),
        held: !holds.is_empty(),
    })
}

/// The commits of `onto..candidate` in the repository at `root`, oldest
/// first, each read ([`Commit`]).
///
/// # Errors
///
/// Git could not be asked, or refused.
fn commits(root: &Path, onto: &str, candidate: &str) -> Result<Vec<Commit>, repository::Error> {
    let range = format!("{onto}..{candidate}");
    let listed = repository::asked(root, &["rev-list", "--reverse", &range], None)?;
    let mut commits = Vec::new();
    for name in String::from_utf8_lossy(&listed).split_whitespace() {
        let message = repository::asked(root, &["show", "-s", "--format=%B", name], None)?;
        let message = String::from_utf8_lossy(&message).into_owned();
        let first = format!("{name}^1");
        let paths = repository::names(&repository::asked(
            root,
            &["diff", "--name-only", "--no-renames", "-z", &first, name],
            None,
        )?);
        commits.push(Commit {
            name: name.to_owned(),
            subject: message.lines().next().unwrap_or_default().to_owned(),
            paths,
            reverts: reverting(root, name, &message, onto)?,
        });
    }
    Ok(commits)
}

/// The commit a message says it reverts, `This reverts commit <object
/// name>.` as `git revert` writes it; none where it says none.
fn reverted_by(message: &str) -> Option<&str> {
    message.lines().find_map(|line| {
        line.trim()
            .strip_prefix("This reverts commit ")
            .and_then(|rest| rest.strip_suffix('.'))
            .filter(|object| super::is_object_name(object))
    })
}

/// Whether the commit `name`, its message `message`, reverts a commit of
/// `onto`'s history in the repository at `root`: its message says `This
/// reverts commit <object name>.`, as `git revert` writes it, that commit
/// is `onto` or one before it and says itself it reverts none -- a revert
/// of a revert brings back what that took out -- and its change is that
/// commit's inverse -- Git's patch identity of its change taken backwards
/// the reverted one's, without context lines, so that a revert after other
/// changes around it is known as one. A message alone shows nothing.
///
/// # Errors
///
/// Git could not be asked, or refused.
fn reverting(
    root: &Path,
    name: &str,
    message: &str,
    onto: &str,
) -> Result<bool, repository::Error> {
    let Some(reverted) = reverted_by(message) else {
        return Ok(false);
    };
    if !repository::is_ancestor(root, reverted, onto) {
        return Ok(false);
    }
    let its_message = repository::asked(root, &["show", "-s", "--format=%B", reverted], None)?;
    if reverted_by(&String::from_utf8_lossy(&its_message)).is_some() {
        return Ok(false);
    }
    // Git's patch identity of the change from `from` to `to`; none where
    // the change is empty.
    let identity = |from: &str, to: &str| -> Result<Option<String>, repository::Error> {
        let difference = repository::asked(
            root,
            &[
                "diff",
                "--unified=0",
                "--no-color",
                "--no-renames",
                "--no-ext-diff",
                from,
                to,
            ],
            None,
        )?;
        let said = repository::asked(root, &["patch-id", "--stable"], Some(difference))?;
        Ok(String::from_utf8_lossy(&said)
            .split_whitespace()
            .next()
            .map(str::to_owned))
    };
    let (parent, reverted_parent) = (format!("{name}^1"), format!("{reverted}^1"));
    // A commit without a parent has no change to take backwards.
    if repository::named_commit(root, &reverted_parent).is_none() {
        return Ok(false);
    }
    let backwards = identity(name, &parent)?;
    Ok(backwards.is_some() && backwards == identity(&reverted_parent, reverted)?)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;

    use atomos_conformance::Day;
    use atomos_conformance::lists::identity::Identity;
    use atomos_conformance::quarantine::Listing;
    use proptest::prelude::*;

    use super::{Brought, Commit, Hold, brought, holding};

    /// The day the landings of these tests come: 2026-12-31.
    fn day(written: &str) -> Day {
        Day::written(written).expect("a day")
    }

    /// A landed row at `line` naming `named`, owned by `owner`, its last day
    /// `until`, seven days after it entered, measuring nothing: the
    /// judgement reads every kind by the same code.
    fn listing<'a>(line: usize, named: &str, owner: &'a str, until: &str) -> Listing<'a> {
        Listing {
            line,
            identity: Identity::of(named).expect("a test or a job"),
            signature: "src/lib.rs:<n>: boom",
            measures: None,
            owner,
            entered: day(until).plus(-7),
            until: day(until),
        }
    }

    /// A commit of a landing changing `paths`, a revert where `reverts`.
    fn commit(name: &str, paths: &[&str], reverts: bool) -> Commit {
        Commit {
            name: name.repeat(40 / name.len()),
            subject: format!("change {name}"),
            paths: paths.iter().map(|path| (*path).to_owned()).collect(),
            reverts,
        }
    }

    /// What a landing of `commits` of no lane's brings, its net change
    /// every path its commits change.
    fn landing(commits: &[Commit]) -> Brought {
        let net: Vec<String> = commits
            .iter()
            .flat_map(|commit| commit.paths.clone())
            .collect();
        brought(&net, commits)
    }

    /// What `brought` is as the lane `lane`'s landing.
    fn of_lane(brought: &Brought, lane: &str) -> Brought {
        Brought {
            lane: Some(lane.to_owned()),
            ..brought.clone()
        }
    }

    /// The lines of the rows that hold `brought` on `day`.
    fn held(rows: &[Listing<'_>], brought: &Brought, on: Day) -> Vec<usize> {
        holding(rows, brought, on)
            .iter()
            .map(|hold| hold.line)
            .collect()
    }

    /// The rule made wide, a breaker: past its last day a row holds every
    /// landing.
    fn wide(rows: &[Listing<'_>], _: &Brought, on: Day) -> Vec<usize> {
        rows.iter()
            .filter(|row| atomos_conformance::quarantine::past(row.until, on))
            .map(|row| row.line)
            .collect()
    }

    /// The owner's exemption dropped, a breaker: a row holds its owner's
    /// landing.
    fn mend_held(rows: &[Listing<'_>], brought: &Brought, on: Day) -> Vec<usize> {
        let lane_dropped = Brought {
            lane: None,
            ..brought.clone()
        };
        held(rows, &lane_dropped, on)
    }

    /// Verifies: REQ-CI-6230, REQ-CI-457. Technique: decision table over
    /// one row a day past its last day -- its test's crate changed, only a
    /// crate that depends on it changed, the landing its owning lane's or
    /// another lane's or of no lane, its crate changed by a revert alone --
    /// and on its last day. Oracle: decision 0424 point 5: past its last
    /// day a row holds the landings that change the test program's own
    /// crate, never the landing of its owner's mend -- its owning lane's,
    /// the coordinator's ruling on the review, decision 2 (a) -- and never
    /// a revert, and no others; on its last day it holds none. Breakers:
    /// the stop made wide holds the dependent's landing; the owner's
    /// exemption dropped holds the owner's; the revert's dropped holds the
    /// revert.
    #[test]
    fn a_row_past_its_day_holds_only_a_landing_that_changes_its_own_crate() {
        let rows = [listing(
            4,
            "atomos-a/test/window/a_window_opens",
            "00-amend",
            "2026-12-30",
        )];
        let past = day("2026-12-31");
        let own = landing(&[commit("a1", &["crates/atomos-a/src/lib.rs"], false)]);
        assert_eq!(held(&rows, &own, past), [4]);
        assert_eq!(
            holding(&rows, &own, past),
            [Hold {
                line: 4,
                identity: "atomos-a/test/window/a_window_opens".to_owned(),
                until: day("2026-12-30"),
                owner: "00-amend".to_owned(),
                changes: vec![(
                    "atomos-a".to_owned(),
                    vec!["a1a1a1a1a1a1 change a1".to_owned()]
                )],
            }]
        );
        // Its manifest and its tests are its crate's too.
        for path in [
            "crates/atomos-a/Cargo.toml",
            "crates/atomos-a/tests/window.rs",
        ] {
            assert_eq!(
                held(&rows, &landing(&[commit("a2", &[path], false)]), past),
                [4]
            );
        }
        // A crate that depends on it, a file outside every crate: no hold.
        let dependent = landing(&[commit(
            "b1",
            &["crates/atomos-b/src/lib.rs", "docs/ci.md", "Cargo.lock"],
            false,
        )]);
        assert_eq!(held(&rows, &dependent, past), Vec::<usize>::new());
        assert_eq!(wide(&rows, &dependent, past), [4]);
        // Its owner's landing, its mend; another lane's.
        let owners = of_lane(&own, "00-amend");
        assert_eq!(held(&rows, &owners, past), Vec::<usize>::new());
        assert_eq!(mend_held(&rows, &owners, past), [4]);
        assert_eq!(held(&rows, &of_lane(&own, "00-other"), past), [4]);
        // A revert.
        let reverted = [commit("r1", &["crates/atomos-a/src/lib.rs"], true)];
        assert_eq!(held(&rows, &landing(&reverted), past), Vec::<usize>::new());
        let counted = Commit {
            reverts: false,
            ..reverted[0].clone()
        };
        assert_eq!(held(&rows, &landing(&[counted]), past), [4]);
        // On its last day it holds nothing.
        assert_eq!(held(&rows, &own, day("2026-12-30")), Vec::<usize>::new());
    }

    /// Verifies: REQ-CI-6230. Technique: state transition of two rows past
    /// their last days, of two crates and two owners, over two landings in
    /// turn, each changing one of them, and over a landing that changes
    /// both, one owner's. Oracle: decision 0424 point 5: each row holds the
    /// landings that change its own crate alone, but its owner's; each
    /// holding names the commits that change it.
    #[test]
    fn two_rows_past_their_day_each_hold_the_landing_of_its_own_crate() {
        let rows = [
            listing(
                3,
                "atomos-a/test/window/a_window_opens",
                "00-amend",
                "2026-12-28",
            ),
            listing(5, "atomos-b/lib/atomos_b/reads", "00-bmend", "2026-12-29"),
        ];
        let past = day("2026-12-31");
        let of_a = landing(&[commit("a1", &["crates/atomos-a/src/x.rs"], false)]);
        let of_b = landing(&[
            commit("b1", &["crates/atomos-b/src/x.rs"], false),
            commit("b2", &["crates/atomos-b/src/y.rs"], false),
        ]);
        assert_eq!(held(&rows, &of_a, past), [3]);
        assert_eq!(held(&rows, &of_b, past), [5]);
        assert_eq!(
            holding(&rows, &of_b, past)[0].changes,
            [(
                "atomos-b".to_owned(),
                vec![
                    "b1b1b1b1b1b1 change b1".to_owned(),
                    "b2b2b2b2b2b2 change b2".to_owned()
                ]
            )]
        );
        let both = landing(&[commit(
            "c1",
            &["crates/atomos-a/src/x.rs", "crates/atomos-b/src/x.rs"],
            false,
        )]);
        assert_eq!(held(&rows, &both, past), [3, 5]);
        assert_eq!(held(&rows, &of_lane(&both, "00-bmend"), past), [3]);
        assert_eq!(wide(&rows, &both, past), [3, 5]);
    }

    /// Verifies: REQ-CI-6230, REQ-CI-6231. Technique: equivalence
    /// partitioning over a row keyed by a job, not a test -- of one crate's
    /// program; of the whole workspace, measuring a file or a directory;
    /// measuring nothing, which the list's rule refuses -- each past its
    /// last day. Oracle: decision 0424 point 5 and the coordinator's ruling
    /// on the review, decision 1 (a): a job's row holds by the crate its
    /// program is of; one of the whole workspace by the place its
    /// `measures:` names, a landing that changes nothing of it never held,
    /// and no row by every crate.
    #[test]
    fn a_row_keyed_by_a_job_holds_by_the_crate_its_job_measures() {
        let of_tpm = listing(2, "coverage/measured/atomos-tpm", "00-tpm", "2026-12-28");
        let legacy = Listing {
            measures: Some("README.md"),
            ..listing(6, "readme/legacy", "00-readme", "2026-12-28")
        };
        let of_crates = Listing {
            measures: Some("crates"),
            ..listing(7, "coverage/measured", "00-floor", "2026-12-28")
        };
        let unplaced = listing(8, "coverage/whole", "00-floor", "2026-12-28");
        let rows = [of_tpm, legacy, of_crates, unplaced];
        let past = day("2026-12-31");
        let tpm = landing(&[commit("t1", &["crates/atomos-tpm/src/lib.rs"], false)]);
        assert_eq!(held(&rows, &tpm, past), [2, 7]);
        let other = landing(&[commit("o1", &["crates/atomos-zz/src/lib.rs"], false)]);
        assert_eq!(held(&rows, &other, past), [7]);
        let docs = landing(&[commit("d1", &["docs/ci.md"], false)]);
        assert_eq!(held(&rows, &docs, past), Vec::<usize>::new());
        // Each says why it holds the landing not, by what it measures.
        let said = super::said(&rows, &docs, &[], past);
        for why in [
            "coverage/measured/atomos-tpm is past its last day, 2026-12-28, owned by 00-tpm: it \
             holds the landing not -- the landing changes nothing of atomos-tpm, or by reverts \
             alone",
            "readme/legacy is past its last day, 2026-12-28, owned by 00-readme: it holds the \
             landing not -- the landing changes nothing of README.md, or by reverts alone",
            "coverage/whole is past its last day, 2026-12-28, owned by 00-floor: it holds the \
             landing not -- it names neither a crate nor a place it measures (C-QUARANTINE-1)",
        ] {
            assert!(said.contains(why), "{why}: {said}");
        }
        let read_me = landing(&[commit("r1", &["README.md"], false)]);
        assert_eq!(held(&rows, &read_me, past), [6]);
        assert_eq!(
            holding(&rows, &read_me, past)[0].changes,
            [(
                "README.md".to_owned(),
                vec!["r1r1r1r1r1r1 change r1".to_owned()]
            )]
        );
        // A file whose name begins as the place's, beside it: no hold.
        let beside = landing(&[commit("r2", &["README.md.orig"], false)]);
        assert_eq!(held(&rows, &beside, past), Vec::<usize>::new());
    }

    /// Verifies: REQ-CI-6230. Technique: scenario over a landing's net
    /// change -- a crate changed and changed back within the landing, and
    /// a crate placed by a domain. Oracle: decision 0424 point 5: what a
    /// landing changes is what it brings onto develop; a crate is known by
    /// its folder, its package's name, wherever it lies.
    #[test]
    fn a_crate_counts_by_what_the_landing_brings_onto_develop() {
        let commits = [
            commit("a1", &["crates/atomos-a/src/lib.rs"], false),
            commit("a2", &["crates/atomos-a/src/lib.rs"], false),
            commit("p1", &["crates/foundation/atomos-p/src/lib.rs"], false),
        ];
        let brought = brought(
            &["crates/foundation/atomos-p/src/lib.rs".to_owned()],
            &commits,
        );
        assert_eq!(
            brought.changed,
            BTreeMap::from([(
                "atomos-p".to_owned(),
                vec!["p1p1p1p1p1p1 change p1".to_owned()]
            )])
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-6230. Technique: property over any rows of
        /// tests and jobs of a set of crates and of the whole workspace,
        /// measuring a place or naming none, any last days and owners, and
        /// any landing of commits changing any of those crates' files or a
        /// file of none, reverts among them, some changed back within it,
        /// of any owner's lane or none. Oracle: decision 0424 point 5: a
        /// landing that changes no crate of a past-day row's test, nor the
        /// place its job measures, is never held by it; nor a landing that
        /// is its owner's; nor one by a row on or before its last day, nor
        /// by a row of neither a crate nor a place; and every other row
        /// past its day whose own the landing changes holds it.
        #[test]
        fn a_landing_that_changes_no_crate_of_a_row_is_never_held_by_it(
            named in proptest::collection::vec(
                (0_usize..4, 0_usize..4, -3_i64..3, 0_usize..3),
                1..6,
            ),
            changes in proptest::collection::vec(
                (proptest::collection::vec(0_usize..5, 0..3), any::<bool>()),
                0..5,
            ),
            kept in proptest::collection::vec(any::<bool>(), 5),
            lane in proptest::option::of(0_usize..3),
        ) {
            let crates = ["atomos-a", "atomos-b", "atomos-c", "atomos-d"];
            let owners = ["00-o", "00-p", "00-q"];
            // The files of the landings: one of each crate, and one of none.
            let file = |at: usize| {
                crates.get(at).map_or_else(
                    || "README.md".to_owned(),
                    |krate| format!("crates/{krate}/src/lib.rs"),
                )
            };
            let on = day("2026-12-31");
            let names: Vec<(String, Option<&str>)> = named
                .iter()
                .map(|(krate, form, _, _)| match form {
                    0 => (format!("{}/test/t/a_test", crates[*krate]), None),
                    1 => (format!("coverage/measured/{}", crates[*krate]), None),
                    2 => ("readme/legacy".to_owned(), Some("README.md")),
                    // Of neither a crate nor a place, which C-QUARANTINE-1
                    // refuses: it holds nothing.
                    _ => ("clippy/sanitizer-targets".to_owned(), None),
                })
                .collect();
            let rows: Vec<Listing<'_>> = named
                .iter()
                .zip(&names)
                .enumerate()
                .map(|(line, ((_, _, offset, owner), (name, measures)))| Listing {
                    until: on.plus(*offset),
                    measures: *measures,
                    ..listing(line + 1, name, owners[*owner], "2026-12-31")
                })
                .collect();
            let commits: Vec<Commit> = changes
                .iter()
                .enumerate()
                .map(|(at, (touched, reverts))| Commit {
                    name: format!("{at:012}{}", "f".repeat(28)),
                    subject: "a change".to_owned(),
                    paths: touched.iter().map(|at| file(*at)).collect(),
                    reverts: *reverts,
                })
                .collect();
            // The landing's net change: a file changed and changed back
            // within it is none of it.
            let net: Vec<String> = (0..5)
                .filter(|at| kept[*at])
                .map(file)
                .filter(|path| commits.iter().any(|commit| commit.paths.contains(path)))
                .collect();
            let brought = Brought {
                lane: lane.map(|at| owners[at].to_owned()),
                ..brought(&net, &commits)
            };
            let holds = holding(&rows, &brought, on);
            // Every row holds as the rule says, and by nothing else.
            for row in &rows {
                let own = |path: &str| match (row.identity.crate_name(), row.measures) {
                    (Some(own), _) => path.starts_with(&format!("crates/{own}/")),
                    (None, Some(place)) => path == place,
                    (None, None) => false,
                };
                let changes_own = commits.iter().any(|commit| {
                    !commit.reverts
                        && commit.paths.iter().any(|path| own(path) && net.contains(path))
                });
                let should = atomos_conformance::quarantine::past(row.until, on)
                    && brought.lane.as_deref() != Some(row.owner)
                    && changes_own;
                let hold = holds.iter().find(|hold| hold.line == row.line);
                prop_assert_eq!(hold.is_some(), should);
                for (_, by) in hold.map_or(&[][..], |hold| hold.changes.as_slice()) {
                    // Each named by a commit that is no revert.
                    let named_by_commits = by.iter().all(|said| {
                        commits
                            .iter()
                            .any(|commit| !commit.reverts && said.starts_with(&commit.name[..12]))
                    });
                    prop_assert!(named_by_commits);
                }
            }
        }
    }

    /// Git asked in `root`, which must agree: what it said, trimmed.
    fn git(root: &Path, arguments: &[&str]) -> String {
        let said = crate::repository::asked(root, arguments, None);
        let said = said.expect("git answers in the test's own repository");
        String::from_utf8_lossy(&said).trim().to_owned()
    }

    /// Everything in `root` committed by `message`, and the commit's name.
    fn committed(root: &Path, message: &str) -> String {
        git(root, &["add", "-A"]);
        git(
            root,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                message,
            ],
        );
        git(root, &["rev-parse", "HEAD"])
    }

    /// `text` written to `path` beneath `root`.
    fn written(root: &Path, path: &str, text: &str) {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
        std::fs::write(path, text).expect("written");
    }

    /// The known reds' list of `rows`, as the repository holds it.
    fn list(rows: &[&str]) -> String {
        format!(
            "# kind: exceptions\n# columns:\ttest\tsignature\t[kind:]\t[class:]\t[verifies:]\t\
             [measures:]\t[failed:]\t[runs:]\t[condition:]\t[captured:]\t[owner:]\t[entered:]\twhy\n{}",
            rows.concat()
        )
    }

    /// A landed row of `named`, owned by `owner`, entered 2026-12-23, its
    /// last day 2026-12-30.
    fn landed(named: &str, owner: &str) -> String {
        format!(
            "{named}\tsrc/lib.rs:1: boom\tkind: landed\tclass: other, a race\tcaptured: \
             0123456789abcdef0123456789abcdef01234567 run-1\towner: {owner}\tentered: 2026-12-23\t\
             until: 2026-12-30\trow: M0.8\tred since its landing\n"
        )
    }

    /// The judgement asked in `root` of the landing of `landed`'s
    /// candidate onto its commit, the lane `lane`'s where it says one, on
    /// `on`: its status, and what it answered and said.
    fn asked(
        root: &Path,
        landed: (&str, &str),
        lane: Option<&str>,
        on: &str,
    ) -> (u8, String, String) {
        let (output, kept) = atomos_output::Output::kept(false);
        let status = super::said_in(root, landed, lane, day(on), &output);
        (status, kept.answered(), kept.status())
    }

    /// Git asked in `root` as a person of the tests who signs nothing.
    fn as_one(root: &Path, arguments: &[&str]) -> String {
        let person = [
            "-c",
            "user.name=test",
            "-c",
            "user.email=",
            "-c",
            "commit.gpgsign=false",
        ];
        git(root, &[&person[..], arguments].concat())
    }

    /// A repository at `root` whose develop holds atomos-a and atomos-b, a
    /// commit changing atomos-a, and on it a list holding a landed row of
    /// atomos-a's test owned by 00-amend, past its last day on 2026-12-31:
    /// the commit that changed atomos-a, and develop's last.
    fn develop(root: &Path) -> (String, String) {
        atomos_testkit::repository::made(root, &["-b", "develop"]);
        written(root, "crates/atomos-a/src/lib.rs", "a\n");
        written(root, "crates/atomos-b/src/lib.rs", "b\n");
        committed(root, "the crates");
        written(root, "crates/atomos-a/src/lib.rs", "a\nmore\n");
        let changed_a = committed(root, "change atomos-a");
        written(
            root,
            atomos_conformance::quarantine::LIST,
            &list(&[&landed("atomos-a/test/window/a_window_opens", "00-amend")]),
        );
        (changed_a, committed(root, "a red landed"))
    }

    /// The landing `name` laid on `onto` in `root`: what `change` writes,
    /// committed.
    fn landing_on(root: &Path, onto: &str, name: &str, change: &dyn Fn()) -> String {
        git(root, &["checkout", "-q", "-B", name, onto]);
        change();
        committed(root, name)
    }

    /// Verifies: REQ-CI-6230. Technique: scenario over a repository's landings
    /// onto one develop whose list holds a landed row of atomos-a's test past
    /// its last day: a change of atomos-a, on the row's last day and after it;
    /// of atomos-b alone; the mend, which takes the row out, as its owning
    /// lane's, another lane's and of no lane; the change of atomos-a as its
    /// owning lane's and as another's. Oracle: decision 0424 points 3 and 5, as
    /// `__overdue` exits 0 or 1 and names each holding row with its day, its
    /// owner, its crate and the commits; the coordinator's ruling on the
    /// review, decision 2 (a): the owner's mend is its owning lane's landing
    /// alone.
    #[test]
    fn the_landing_s_past_day_judgement_holds_only_a_change_of_the_row_s_crate() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let (_, onto) = develop(root);
        let landing = |name: &str, change: &dyn Fn()| landing_on(root, &onto, name, change);
        let own = landing("own", &|| written(root, "crates/atomos-a/src/x.rs", "x\n"));
        let (status, answered, said) = asked(root, (&own, &onto), None, "2026-12-31");
        assert_eq!(status, 1, "{answered}{said}");
        assert!(
            answered.starts_with(&format!(
                "__overdue: the landing of {own} onto {onto}, judged on 2026-12-31\n"
            )),
            "{answered}"
        );
        assert!(
            answered.contains(&format!(
                "ci/quarantine.tsv:3: atomos-a/test/window/a_window_opens is past its last day, \
                 2026-12-30, owned by 00-amend: it holds the landing, which changes atomos-a by \
                 {} own (decision 0424 point 5)",
                &own[..12]
            )),
            "{answered}"
        );
        assert!(
            answered.contains("1 row(s) of ci/quarantine.tsv past their last day hold the landing")
        );
        assert!(
            said.contains("a row past its last day holds the landing"),
            "{said}"
        );
        // On its last day it holds nothing.
        assert_eq!(asked(root, (&own, &onto), None, "2026-12-30").0, 0);
        // A crate beside it.
        let beside = landing("beside", &|| {
            written(root, "crates/atomos-b/src/x.rs", "x\n");
        });
        let (status, answered, _) = asked(root, (&beside, &onto), None, "2026-12-31");
        assert_eq!(status, 0, "{answered}");
        assert!(
            answered.contains(
                "it holds the landing not -- the landing changes nothing of atomos-a, or by \
                 reverts alone"
            ),
            "{answered}"
        );
        assert!(
            answered.contains("no row of ci/quarantine.tsv past its last day holds the landing")
        );
        // The mend, the row taken out with its crate's change: its owning
        // lane's lands; of another lane or of none, it is held.
        let mend = landing("mend", &|| {
            written(root, "crates/atomos-a/src/x.rs", "mended\n");
            written(root, atomos_conformance::quarantine::LIST, &list(&[]));
        });
        assert_eq!(
            asked(root, (&mend, &onto), Some("00-amend"), "2026-12-31").0,
            0
        );
        for lane in [Some("00-x"), None] {
            let (status, answered, _) = asked(root, (&mend, &onto), lane, "2026-12-31");
            assert_eq!(status, 1, "{lane:?}: {answered}");
        }
        // Its owner's landing, the row still in the list, holds not; another
        // lane's does.
        let (status, answered, _) = asked(root, (&own, &onto), Some("00-amend"), "2026-12-31");
        assert_eq!(status, 0, "{answered}");
        assert!(
            answered.starts_with(&format!(
                "__overdue: the landing of {own} onto {onto}, judged on 2026-12-31, the lane \
                 00-amend's\n"
            )),
            "{answered}"
        );
        assert!(
            answered.contains(
                "it holds the landing not -- the landing is its owner's, 00-amend's, its mend"
            ),
            "{answered}"
        );
        assert_eq!(
            asked(root, (&own, &onto), Some("00-other"), "2026-12-31").0,
            1
        );
    }

    /// Verifies: REQ-CI-6230, REQ-CI-6231. Technique: scenario over a
    /// develop whose list holds a landed row of a job of the whole
    /// workspace, past its last day, measuring `README.md`: a landing that
    /// changes it, and one that changes a crate; and a landing onto a
    /// develop without the list. Oracle: the coordinator's ruling on the
    /// review, decision 1 (a): such a row holds by the place its
    /// `measures:` names, read from the list, and by no crate; where
    /// develop holds no list, no row holds anything.
    #[test]
    fn a_job_of_the_whole_workspace_holds_by_the_place_it_measures() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        atomos_testkit::repository::made(root, &["-b", "develop"]);
        written(root, "README.md", "atomos\n");
        written(root, "crates/atomos-a/src/lib.rs", "a\n");
        let bare = committed(root, "no list yet");
        written(
            root,
            atomos_conformance::quarantine::LIST,
            &list(&[&landed("readme/legacy", "00-readme").replace(
                "class: other, a race\t",
                "class: other, a race\tmeasures: README.md\t",
            )]),
        );
        let onto = committed(root, "a red of the readme landed");
        let readme = landing_on(root, &onto, "readme", &|| {
            written(root, "README.md", "atomos, again\n");
        });
        let (status, answered, _) = asked(root, (&readme, &onto), None, "2026-12-31");
        assert_eq!(status, 1, "{answered}");
        assert!(
            answered.contains(&format!(
                "readme/legacy is past its last day, 2026-12-30, owned by 00-readme: it holds the \
                 landing, which changes README.md by {} readme",
                &readme[..12]
            )),
            "{answered}"
        );
        let of_a = landing_on(root, &onto, "of-a", &|| {
            written(root, "crates/atomos-a/src/x.rs", "x\n");
        });
        let (status, answered, _) = asked(root, (&of_a, &onto), None, "2026-12-31");
        assert_eq!(status, 0, "{answered}");
        // Onto a develop without the list: no row, nothing held.
        let on_bare = landing_on(root, &bare, "bare", &|| {
            written(root, "README.md", "atomos, bare\n");
        });
        let (status, answered, _) = asked(root, (&on_bare, &bare), None, "2026-12-31");
        assert_eq!(status, 0, "{answered}");
    }

    /// Verifies: REQ-CI-6230. Technique: scenario over reverts landed onto
    /// a develop whose list holds a landed row of atomos-a's test past its
    /// last day: a `git revert` of a commit of develop that changed
    /// atomos-a; a revert of that revert; a commit whose message says it
    /// reverts that commit, or develop's first, which has no change to take
    /// back, and which changes something else; a change and its revert
    /// within the landing. Oracle: decision 0424 point 5: a revert is never
    /// held; a revert of a revert brings the change back and a message
    /// alone shows nothing, so both are held; a landing whose change of the
    /// crate its own revert takes back changes nothing of it.
    #[test]
    fn a_revert_holds_not_and_what_a_revert_brings_back_does() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let (changed_a, onto) = develop(root);
        git(root, &["checkout", "-q", "-B", "revert", &onto]);
        as_one(root, &["revert", "--no-edit", &changed_a]);
        let revert = git(root, &["rev-parse", "HEAD"]);
        let (status, answered, _) = asked(root, (&revert, &onto), None, "2026-12-31");
        assert_eq!(status, 0, "{answered}");
        as_one(root, &["revert", "--no-edit", &revert]);
        let again = git(root, &["rev-parse", "HEAD"]);
        let (status, answered, _) = asked(root, (&again, &revert), None, "2026-12-31");
        assert_eq!(status, 1, "{answered}");
        landing_on(root, &onto, "feigned", &|| {
            written(root, "crates/atomos-a/src/y.rs", "y\n");
        });
        as_one(
            root,
            &[
                "commit",
                "-q",
                "--amend",
                "-m",
                &format!("Revert \"change atomos-a\"\n\nThis reverts commit {changed_a}."),
            ],
        );
        let feigned = git(root, &["rev-parse", "HEAD"]);
        assert_eq!(asked(root, (&feigned, &onto), None, "2026-12-31").0, 1);
        let first = git(root, &["rev-list", "--max-parents=0", &onto]);
        as_one(
            root,
            &[
                "commit",
                "-q",
                "--amend",
                "-m",
                &format!("Revert \"the crates\"\n\nThis reverts commit {first}."),
            ],
        );
        let of_the_first = git(root, &["rev-parse", "HEAD"]);
        assert_eq!(asked(root, (&of_the_first, &onto), None, "2026-12-31").0, 1);
        // A change and its revert within the landing: a revert of no commit
        // of develop's, and the landing changes nothing of atomos-a.
        let within = landing_on(root, &onto, "within", &|| {
            written(root, "crates/atomos-a/src/z.rs", "z\n");
        });
        as_one(root, &["revert", "--no-edit", &within]);
        let back = git(root, &["rev-parse", "HEAD"]);
        let (status, answered, _) = asked(root, (&back, &onto), None, "2026-12-31");
        assert_eq!(status, 0, "{answered}");
    }

    /// Verifies: REQ-CI-6230. Technique: equivalence partitioning over what
    /// the judgement cannot judge -- a candidate not laid on what it lands
    /// onto, a commit the repository does not hold, a list that does not
    /// read, a place outside any repository -- and how it is asked. Oracle:
    /// a landing not judged does not land: 1, why said; asked wrongly, 3.
    #[test]
    fn a_landing_that_cannot_be_judged_does_not_land() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("repository");
        std::fs::create_dir_all(&root).expect("made");
        atomos_testkit::repository::made(&root, &["-b", "develop"]);
        let onto = committed(&root, "develop");
        let candidate = committed(&root, "a landing");
        let (status, _, said) = asked(&root, (&onto, &candidate), None, "2026-12-31");
        assert_eq!(status, 1);
        assert!(said.contains("does not lie on"), "{said}");
        let unknown = "2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b";
        let (status, _, said) = asked(&root, (unknown, &onto), None, "2026-12-31");
        assert_eq!(status, 1);
        assert!(said.contains("names no commit of the repository"), "{said}");
        written(&root, atomos_conformance::quarantine::LIST, "not a list\n");
        let unread = committed(&root, "a list that does not read");
        let on_it = committed(&root, "a landing onto it");
        let (status, _, said) = asked(&root, (&on_it, &unread), None, "2026-12-31");
        assert_eq!(status, 1);
        assert!(said.contains("does not read"), "{said}");
        let (status, _, said) = asked(directory.path(), (&candidate, &onto), None, "2026-12-31");
        assert_eq!(status, 1, "{said}");
        for (landed, lane) in [
            ((candidate.as_str(), "develop"), None),
            (("develop", onto.as_str()), None),
            ((&candidate[..12], onto.as_str()), None),
            ((candidate.as_str(), onto.as_str()), Some("Not-A-Lane")),
            ((candidate.as_str(), onto.as_str()), Some("")),
        ] {
            let (status, _, said) = asked(&root, landed, lane, "2026-12-31");
            assert_eq!(status, crate::task::USAGE, "{landed:?} {lane:?}");
            assert!(said.contains(super::USAGE_WORDS), "{said}");
        }
    }
}
