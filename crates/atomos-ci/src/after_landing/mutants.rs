// SPDX-License-Identifier: Apache-2.0

//! The mutants of a landed range, and who changed the line a survivor
//! stands on (decision 0059 as amended 2026-12-23, the owner's
//! D-20261223-0803; until 1.0 after the landing, the owner's "adopt first,
//! prove after" of 2026-12-30 and the coordinator's ruling mut-3 (a)).
//!
//! The mutation stage of the tier after landing judges the core's lines
//! the landed range changed, as one change at the tree it ends on
//! ([`crate::mutation::Cut::Range`]); its survivors are what cargo-mutants
//! wrote as missed, each unit's list under [`crate::mutation::RESULTS`].
//!
//! **A survivor's culprit is read, never bisected.** A mutant that
//! survives is a test nobody wrote: no tree of the range fails it, so no
//! bisect can find who let it in. Its culprit is the commit of the range
//! that last changed the line it stands on -- Git's blame over the range
//! at the tree it ends on ([`culprit`]); a line older than the range is
//! blamed on the range's boundary and names none, for the duty to name.
//! Its lane is the one whose landed block holds that commit, by the
//! record's batches ([`lane_of`]). A survivor is kept in develop's record
//! ([`super::record::SURVIVORS`]) and said for the duty with its culprit
//! and lane; it is never queued for the bisect, and no revert is prepared
//! for it: a revert would take a change away for a test it never had.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use atomos_output::Output;

use super::bisect::{Block, Trees};
use super::record::{
    self, MUTATIONS, MUTATIONS_FORM, MutationRow, RunRow, SURVIVORS, SURVIVORS_FORM, SurvivorRow,
    UNSAID,
};
use super::{Outcome, Places};
use crate::continuous::mutants::{self, Mutant};
use crate::model::{Stage, Tier};

/// How long a run of the job may take of the clock: two days -- the
/// stage's deadline after a landing, forty-six hours
/// ([`crate::deadline::bounds_of`]), the range's own bound within it
/// ([`crate::mutation::LANDED_WITHIN`]), and two hours for the driver's
/// own build and the crates' fetch. Its copies give way to every gate,
/// frozen while one holds the machine, so its clock runs on while they
/// wait: a job after a landing has days, never the machines others need
/// within the hour (the coordinator, 2027-01-01). Past it the run is
/// `cut`, said, and the range is judged again with what lands next
/// ([`next_range`]).
pub const WALL: Duration = Duration::from_hours(48);

/// The tree the job's first range begins after, where no run of it that
/// judged its range whole is recorded: the `develop` before cuts 6 and 7
/// landed, so that the first range the job takes is theirs and cut 8's,
/// up to the top that landed before the tier first runs -- every landing
/// since the last one the tier's stages measured -- never only what lands
/// on the day it starts (the coordinator, 2027-01-01 04:2x,
/// archreview-r177-1 (b); its ruling of 12:26 on archreview-r184 R184-3
/// (b), cut 8 included). A `develop` refolded past it leaves it aside
/// ([`begun`]).
pub const FIRST_BASE: &str = "2e09ef8e6bc63b2a7528a98c7614ee6a9f83ce3b";

/// The stages a whole run of the tier after landing leaves to a run of
/// their own, which this job runs by name ([`Stage::apart_in`]): the
/// mutants alone (measurement 0597).
#[must_use]
pub fn apart() -> Vec<Stage> {
    Stage::ALL
        .into_iter()
        .filter(|stage| stage.runs_in(Tier::AfterLanding) && stage.apart_in(Tier::AfterLanding))
        .collect()
}

/// Why the survivors of a run could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A unit's list could not be read.
    #[error("{} could not be read", path.display())]
    Unread {
        /// The list.
        path: std::path::PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A unit's list names a line that is no mutant.
    #[error("{} is no list of mutants", path.display())]
    Misread {
        /// The list.
        path: std::path::PathBuf,
        /// Why.
        #[source]
        misread: mutants::Misread,
    },
}

/// The directories of the units the mutation stage's run in the tree at
/// `root` wrote its results into under [`crate::mutation::RESULTS`], in
/// their order; none where it wrote none.
fn units(root: &Path) -> Vec<std::path::PathBuf> {
    let results = root.join(crate::mutation::RESULTS);
    let mut units: Vec<(usize, std::path::PathBuf)> = std::fs::read_dir(&results)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let index = entry.file_name().to_str()?.parse::<usize>().ok()?;
            Some((index, entry.path()))
        })
        .collect();
    units.sort();
    units.into_iter().map(|(_, unit)| unit).collect()
}

/// Every mutant the mutation stage's run in the tree at `root` left as
/// survived: each unit's `missed.txt` under [`crate::mutation::RESULTS`],
/// the units in their order; none where the stage wrote no results. A
/// change's text is held to one line of printable characters, each
/// control character a space, so that a row of the record holds it.
///
/// # Errors
///
/// A unit's list is there and could not be read, or names a line that is
/// no mutant.
pub fn survived(root: &Path) -> Result<Vec<Mutant>, Error> {
    listed(root, "missed.txt")
}

/// Every mutant whose tests the mutation stage's run in the tree at `root`
/// ended at their time, each unit's `timeout.txt`, as [`survived`] reads
/// the survivors: counted caught, yet a landed range's copies are frozen
/// while a gate holds the machine, and the clock cargo-mutants times a
/// test by runs on meanwhile, so that a survivor may be among them.
///
/// # Errors
///
/// As [`survived`]'s.
pub fn timed_out(root: &Path) -> Result<Vec<Mutant>, Error> {
    listed(root, "timeout.txt")
}

/// Whether the mutation stage's run in the tree at `root` came to a
/// verdict on every mutant of each unit it wrote results for
/// ([`crate::mutation::WHOLE`]), and wrote some.
#[must_use]
pub fn whole_in(root: &Path) -> bool {
    let units = units(root);
    !units.is_empty()
        && units
            .iter()
            .all(|unit| unit.join(crate::mutation::WHOLE).exists())
}

/// The mutants each unit's list `name` under the results in the tree at
/// `root` names, the units in their order, each change on one line.
fn listed(root: &Path, name: &str) -> Result<Vec<Mutant>, Error> {
    let mut found = Vec::new();
    for unit in units(root) {
        let path = unit.join(name);
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(source) => return Err(Error::Unread { path, source }),
        };
        let read = mutants::read(&text).map_err(|misread| Error::Misread {
            path: path.clone(),
            misread,
        })?;
        found.extend(read.into_iter().map(|mutant| {
            Mutant {
                mutation: mutant
                    .mutation
                    .chars()
                    .map(|character| {
                        if character.is_control() {
                            ' '
                        } else {
                            character
                        }
                    })
                    .collect(),
                ..mutant
            }
        }));
    }
    Ok(found)
}

/// The commit of the range after `base` up to `top`, in the repository at
/// `repository`, that last changed the line `line` of `path` as `top`
/// holds it: Git's blame over the range (`git blame --porcelain -L
/// <line>,<line> <base>..<top>`). None where the line is older than the
/// range -- blamed on its boundary.
///
/// # Errors
///
/// Git could not be asked, or refused: a path or a line `top` does not
/// hold, a base that is no commit.
pub fn culprit(
    repository: &Path,
    base: &str,
    top: &str,
    path: &str,
    line: u32,
) -> Result<Option<String>, crate::repository::Error> {
    let lines = format!("{line},{line}");
    let range = format!("{base}..{top}");
    let said = crate::repository::asked(
        repository,
        &["blame", "--porcelain", "-L", &lines, &range, "--", path],
        None,
    )?;
    Ok(blamed(&String::from_utf8_lossy(&said)))
}

/// The commit `git blame --porcelain` says of the one line it was asked
/// of, `said`: the first word of its first line; none where the commit is
/// the range's boundary -- a line older than the range -- or the answer
/// names no commit.
#[must_use]
pub fn blamed(said: &str) -> Option<String> {
    let mut lines = said.lines();
    let commit = lines.next()?.split_whitespace().next()?;
    // The headers of the line's commit, up to the line's own text, which
    // Git writes after a tab.
    let boundary = lines
        .take_while(|line| !line.starts_with('\t'))
        .any(|line| line == "boundary");
    let hexadecimal = !commit.is_empty() && commit.bytes().all(|byte| byte.is_ascii_hexdigit());
    (hexadecimal && !boundary).then(|| commit.to_owned())
}

/// The lane of the landed block, among `batches` (the record's, by their
/// tops), that holds `commit` -- by its full name, as the landing writes
/// it into the spool; none where no block holds it.
#[must_use]
pub fn lane_of(batches: &BTreeMap<String, (u64, Vec<Block>)>, commit: &str) -> Option<String> {
    batches
        .values()
        .flat_map(|(_, blocks)| blocks)
        .find(|block| block.commits.iter().any(|landed| landed == commit))
        .map(|block| block.lane.clone())
}

/// What the duty is told of `survivor`: the mutant, the tree and range it
/// survived on, its culprit and its lane -- or that the duty names them
/// -- and that it is neither bisected nor reverted; its row in the
/// coordinator's list of open reds is the duty's to open.
#[must_use]
pub fn said(survivor: &SurvivorRow) -> String {
    let culprit = survivor.culprit.as_deref().map_or_else(
        || {
            "no commit of the range is blamed for its line -- a line older than the range, or \
             one Git could not say, as the job's output tells: the duty's to name the commit \
             and lane"
                .to_owned()
        },
        |culprit| {
            format!(
                "its line was last changed in the range by {culprit}, landed by {}",
                survivor
                    .lane
                    .as_deref()
                    .unwrap_or("a lane the record's batches do not name, the duty's to name")
            )
        },
    );
    format!(
        "a mutant survived develop's tests on {}, of the lines the range after {} changed: {} -- \
         {culprit}; not bisected and no revert prepared: a test that tells it from the code, or \
         .cargo/mutants.toml with the proof why none can, is that lane's, and its row in the \
         list of open reds the duty's",
        survivor.tree,
        survivor.base,
        survivor.mutant.name()
    )
}

/// What a start of the job came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mutated {
    /// No landed range waits: every tree the judging run judged is
    /// mutated, or none is judged yet.
    Idle,
    /// A move of `develop` waits in the spool: nothing was run, so that
    /// the move is judged first. Its unit's timer starts it again.
    Waited,
    /// A landed range was run, and came out so.
    Judged(Outcome),
}

/// Whether `commit` is `top` or below it in the repository at
/// `repository`.
fn below(repository: &Path, commit: &str, top: &str) -> bool {
    crate::repository::asked(
        repository,
        &["merge-base", "--is-ancestor", commit, top],
        None,
    )
    .is_ok()
}

/// Where the next range begins, up to `top`: after the tree the job last
/// mutated whole, else after the tree the judging run's own range began
/// after (`judged`), the first of them `top` descends from -- a refold
/// of `develop` leaves an older tree aside -- else after `top`'s parent,
/// as the driver's base is where none is named ([`crate::base`]).
///
/// # Errors
///
/// Git could not say `top`'s parent.
pub fn begun(
    repository: &Path,
    top: &str,
    mutated: Option<&str>,
    judged: Option<&str>,
) -> Result<String, crate::repository::Error> {
    if let Some(base) = [mutated, judged]
        .into_iter()
        .flatten()
        .find(|base| below(repository, base, top))
    {
        return Ok(base.to_owned());
    }
    let parent = format!("{top}~1");
    Ok(String::from_utf8_lossy(&crate::repository::asked(
        repository,
        &["rev-parse", "--verify", &parent],
        None,
    )?)
    .trim()
    .to_owned())
}

/// The range the job is to run next, in the record at `record` of the
/// repository at `repository`: the tree the judging run last judged, and
/// where its range begins ([`begun`]) -- after the tree of the job's last
/// run that came to a verdict on every mutant of its range
/// ([`MutationRow::whole`]), else after `first`, the tree its first range
/// begins after ([`FIRST_BASE`]); none where the job tried that tree
/// already, whatever came of it, or none is judged. A range cut at its
/// wall, or not judged whole -- a copy cut short, a baseline that failed --
/// is so run again, with what landed since, once something more lands:
/// never at once, and never lost.
///
/// # Errors
///
/// The record could not be read, or Git could not say where the range
/// begins.
pub fn next_range(
    repository: &Path,
    record: &Path,
    first: &str,
) -> Result<Option<(String, String)>, super::Error> {
    let judged = record::read(record)?;
    let Some(last) = judged.last_judged() else {
        return Ok(None);
    };
    let runs = record::table(record, MUTATIONS, &MUTATIONS_FORM, MutationRow::read)?;
    let tried = runs
        .iter()
        .rev()
        .find(|row| row.run.outcome != Outcome::Unjudged.word());
    if tried.is_some_and(|row| row.run.tree == last.tree) {
        return Ok(None);
    }
    let mutated = runs
        .iter()
        .rev()
        .find(|row| row.whole)
        .map_or(first, |row| row.run.tree.as_str());
    let base = begun(repository, &last.tree, Some(mutated), last.base.as_deref())?;
    Ok(Some((last.tree.clone(), base)))
}

/// The newest landed range the judging run judged and this job did not,
/// run -- unless a move waits in the spool, which is judged first --
/// in a fresh tree of the range's top, with the crates fetched once and
/// the run offline, by the driver's tier after landing over the stages it
/// leaves apart ([`apart`]), the range's base named to it, within
/// `wall`; each survivor kept in develop's record with its culprit and
/// lane, and said. Its builds go to a target directory of the job's own,
/// never the judging run's, so that neither waits on the other's lock.
///
/// # Errors
///
/// A place could not be read or written, or Git could not say where the
/// range begins.
pub fn mutated_next(
    places: &Places,
    trees: &mut dyn Trees,
    wall: Duration,
    output: &Output,
) -> Result<Mutated, super::Error> {
    if !super::spool_files(&places.spool).is_empty() {
        output.note("a move of develop waits in the spool: it is judged first");
        return Ok(Mutated::Waited);
    }
    let stages = apart();
    let Some((top, base)) =
        next_range(&places.repository, &places.record, FIRST_BASE)?.filter(|_| !stages.is_empty())
    else {
        return Ok(Mutated::Idle);
    };
    // The batches that landed the range are read before it runs, so that a
    // table that does not read refuses the run before its two days, never
    // after them.
    let batches = super::batches_listed(&places.record)?;
    let started = super::now();
    let target = places.target.join("mutation");
    let drive = drive(places, (&stages, &base, &target), started, wall);
    let (judging, left) = run_laid(trees, &top, &drive, output);
    let ended = super::now();
    let found = rows_of(
        places,
        &batches,
        [&base, &top],
        left.survivors,
        ended,
        output,
    );
    let outcome = judging.outcome;
    // A failure is whole where the stage came to every mutant: it failed
    // by its survivors alone.
    let whole = outcome == Outcome::Passed || (outcome == Outcome::Failed && left.whole);
    let new = kept(
        &places.record,
        &found,
        &MutationRow {
            run: RunRow {
                tree: top.clone(),
                base: Some(base.clone()),
                started,
                ended,
                outcome: outcome.word().to_owned(),
            },
            whole,
        },
    )?;
    let log = judging
        .log
        .map_or_else(|| UNSAID.to_owned(), |log| log.display().to_string());
    let timed_out = left
        .timed_out
        .iter()
        .map(|mutant| timed_out_said(mutant, [&base, &top]));
    for line in new.iter().map(said).chain(timed_out).chain(reported(
        outcome,
        whole,
        [&base, &top, &log],
        wall,
    )) {
        super::attention(places, output, &line);
    }
    output.note(&format!(
        "the mutants of develop {top} since {base}: {}",
        outcome.word()
    ));
    Ok(Mutated::Judged(outcome))
}

/// What the job asks of the driver over `stages` for the range after
/// `base`, its builds in `target`, started at `started`, within `wall`:
/// its log in the task's directory, and it a guest of the machine, which
/// claims it for no gate.
pub(super) fn drive<'a>(
    places: &Places,
    (stages, base, target): (&'a [Stage], &'a str, &'a Path),
    started: u64,
    wall: Duration,
) -> super::Drive<'a> {
    super::Drive {
        stages,
        base: Some(base),
        target,
        log: places
            .target
            .join(super::TASK)
            .join(format!("mutation-{started}.log")),
        wall,
        guest: true,
    }
}

/// What a run of the stage left in its tree: the survivors, the mutants
/// whose tests ran into their time, and whether it judged every mutant.
#[derive(Debug, Default)]
struct Left {
    /// Its survivors.
    survivors: Vec<Mutant>,
    /// Its mutants timed out.
    timed_out: Vec<Mutant>,
    /// Whether its every unit came to a verdict on every mutant.
    whole: bool,
}

/// The mutants of the range up to `top` run by `drive` in a fresh tree of
/// `top` from `trees`, and what it left: nothing judged where no tree
/// could be laid, and no list where a list could not be read, which is
/// said, and the run then no whole one.
fn run_laid(
    trees: &mut dyn Trees,
    top: &str,
    drive: &super::Drive<'_>,
    output: &Output,
) -> (super::Judging, Left) {
    match trees.laid(top) {
        Ok(tree) => {
            let judging = super::driven(&tree, drive, output);
            let read = |listed: Result<Vec<Mutant>, Error>| {
                listed.unwrap_or_else(|error| {
                    output.error(&atomos_error::said(&error));
                    Vec::new()
                })
            };
            let (survivors, timed_out) = (survived(&tree), timed_out(&tree));
            // A list that could not be read may hide a survivor: no run
            // whose lists did not read is whole, whatever its marks say.
            let whole = survivors.is_ok() && timed_out.is_ok() && whole_in(&tree);
            let left = Left {
                survivors: read(survivors),
                timed_out: read(timed_out),
                whole,
            };
            trees.removed(&tree);
            (judging, left)
        }
        Err(error) => {
            output.error(&format!(
                "no tree of {top} could be laid: {}",
                atomos_error::said(&error)
            ));
            (
                super::Judging {
                    outcome: Outcome::Unjudged,
                    run: None,
                    log: None,
                },
                Left::default(),
            )
        }
    }
}

/// The rows of `survivors` of the range after `base` up to `top`, found
/// at `ended`: each with the commit of the range that last changed its
/// line and the lane of `batches` that landed it -- none where Git could
/// not say, which is said.
fn rows_of(
    places: &Places,
    batches: &BTreeMap<String, (u64, Vec<Block>)>,
    [base, top]: [&str; 2],
    survivors: Vec<Mutant>,
    ended: u64,
    output: &Output,
) -> Vec<SurvivorRow> {
    survivors
        .into_iter()
        .map(|mutant| {
            let culprit = culprit(&places.repository, base, top, &mutant.path, mutant.line)
                .unwrap_or_else(|error| {
                    output.error(&format!(
                        "the culprit of {} could not be read: {}",
                        mutant.name(),
                        atomos_error::said(&error)
                    ));
                    None
                });
            SurvivorRow {
                tree: top.to_owned(),
                base: base.to_owned(),
                lane: culprit
                    .as_deref()
                    .and_then(|commit| lane_of(batches, commit)),
                culprit,
                mutant,
                when: ended,
            }
        })
        .collect()
}

/// What the duty is told of `mutant` of the range after `base` up to
/// `top` whose tests ran into their time: counted caught, yet its copy may
/// have been frozen while a gate held the machine, the clock its tests are
/// timed by running on meanwhile, so that it may be a survivor -- until
/// cargo-mutants times a test by the processor (M0.806).
#[must_use]
pub fn timed_out_said(mutant: &Mutant, [base, top]: [&str; 2]) -> String {
    format!(
        "a mutant of the lines the range after {base} changed ran into its time on develop \
         {top}: {} -- counted caught, yet its copy may have been frozen while a gate held the \
         machine, which no timeout tells from a slow test: the duty's to judge, a survivor \
         possibly",
        mutant.name()
    )
}

/// What the duty is told of a run of the job that came out `outcome`,
/// `whole` where it came to a verdict on every mutant, over the range after
/// `base` up to `top`, its driver's words in `log`, cut at `wall`: a
/// failure short of that -- a baseline that failed, a copy cut short, lists
/// unread, whatever survivors it named -- and a run past its wall, each
/// with its log; nothing of a run that passed, of one that failed by its
/// survivors alone, which are said each, or of one that judged nothing,
/// which the next start runs again.
#[must_use]
pub fn reported(
    outcome: Outcome,
    whole: bool,
    [base, top, log]: [&str; 3],
    wall: Duration,
) -> Option<String> {
    match outcome {
        Outcome::Failed if !whole => Some(format!(
            "the mutants of the range after {base} up to develop {top} came to no verdict on \
             every mutant -- a baseline that failed, a copy cut short, or lists that could not \
             be read: the duty's; the range is judged again with what lands next; the driver's \
             log: {log}"
        )),
        Outcome::Cut => Some(format!(
            "the mutants of the range after {base} up to develop {top} ran past the job's wall \
             of {} minutes and were cut: the range is judged again, with what lands next; \
             the driver's log: {log}",
            wall.as_secs() / 60
        )),
        Outcome::Passed | Outcome::Failed | Outcome::Unjudged => None,
    }
}

/// `found` and the job's run `run` kept in the record at `record`: each
/// added to its table of the job's own, the rows older than
/// [`record::KEPT_FOR`] dropped -- all but the newest run judged whole
/// where `run` is not --, each table replaced whole; the survivors
/// of `found` the table did not hold yet -- the same mutant with the same
/// culprit, of an earlier run over its line -- returned, so that only they
/// are said.
///
/// # Errors
///
/// A table could not be read or written.
pub(super) fn kept(
    record: &Path,
    found: &[SurvivorRow],
    run: &MutationRow,
) -> Result<Vec<SurvivorRow>, record::Error> {
    let young = |when: u64| run.run.ended.saturating_sub(when) <= record::KEPT_FOR;
    let mut survivors = record::table(record, SURVIVORS, &SURVIVORS_FORM, SurvivorRow::read)?;
    survivors.retain(|survivor| young(survivor.when));
    let new: Vec<SurvivorRow> = found
        .iter()
        .filter(|row| {
            !survivors
                .iter()
                .any(|kept| kept.mutant == row.mutant && kept.culprit == row.culprit)
        })
        .cloned()
        .collect();
    survivors.extend(found.iter().cloned());
    let mut runs = record::table(record, MUTATIONS, &MUTATIONS_FORM, MutationRow::read)?;
    // The newest run that judged its range whole is where the next range
    // begins ([`next_range`]): kept, however old, until a whole run follows
    // it, lest the next begin at the first base and take every landing since.
    let begins = if run.whole {
        None
    } else {
        runs.iter().rposition(|kept| kept.whole)
    };
    let mut at = 0;
    runs.retain(|kept| {
        let kept = young(kept.run.ended) || Some(at) == begins;
        at += 1;
        kept
    });
    runs.push(run.clone());
    std::fs::create_dir_all(record).map_err(|source| record::Error::Written {
        path: record.to_owned(),
        source,
    })?;
    let rows: Vec<[String; 9]> = survivors.iter().map(SurvivorRow::columns).collect();
    record::table_written(&record.join(SURVIVORS), &SURVIVORS_FORM, &rows)?;
    let rows: Vec<[String; 6]> = runs.iter().map(MutationRow::columns).collect();
    record::table_written(&record.join(MUTATIONS), &MUTATIONS_FORM, &rows)?;
    Ok(new)
}
