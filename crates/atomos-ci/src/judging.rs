// SPDX-License-Identifier: Apache-2.0

//! The tasks over a machine's history of times: `cargo xtask judge`, a
//! run's times on a tree judged against it ([`crate::judge`]), and `cargo xtask
//! deadlines`, the deadline of each job named and the histories replayed
//! against the deadlines ([`crate::deadline`]), and `cargo xtask
//! stage-one`, stage 1's processor time over the histories against its
//! bound ([`crate::times`]); and `cargo xtask keep`, a run the shell script
//! timed kept in its history ([`crate::history`]). Each that reads a
//! history of an older form, left behind, says once per program that its
//! level begins anew ([`crate::history::begun_anew`]).

use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use atomos_output::Output;

use crate::deadline::{self, Bounds};
use crate::task::{RECORDED, USAGE, failed, usage_error};
use crate::{history, times};

/// `cargo xtask judge`.
pub(crate) fn judge(arguments: &[String], output: &Output) -> ExitCode {
    let (replay, rest) = match arguments.split_first() {
        Some((first, rest)) if first == "--replay" => (true, rest),
        _ => (false, arguments),
    };
    let (path, tier, tree, recorded) = match rest {
        [path, tier] if replay => (path, tier, crate::history::UNSAID, None),
        [path, tier, tree] if !replay => (path, tier, tree.as_str(), None),
        [path, tier, tree, records, phases] if !replay => (
            path,
            tier,
            tree.as_str(),
            Some((Path::new(records), Path::new(phases))),
        ),
        _ => {
            usage_error(
                output,
                "judge takes a history, a tier and the tree the run was on, and a run's records \
                 of its tests with the history of their phases: judge <history> <tier> <tree> \
                 [<records> <phases>], judge --replay <history> <tier>",
            );
            return ExitCode::from(USAGE);
        }
    };
    let (history, mut left) = match history::read_file(Path::new(path)) {
        Ok(read) => (read.kept, left_behind(read.left_behind, path)),
        Err(error) => return failed(output, &atomos_error::said(&error)),
    };
    if replay {
        said_anew(output, &left);
        output.answer(&crate::judge::replay(
            &history,
            tier,
            crate::judge::Time::Wall,
        ));
        return ExitCode::SUCCESS;
    }
    let mut results = String::new();
    if let Err(error) = std::io::Read::read_to_string(&mut std::io::stdin(), &mut results) {
        return failed(
            output,
            &format!(
                "the results could not be read: {}",
                atomos_error::said(&error)
            ),
        );
    }
    let phases = match recorded {
        Some((records, file)) => match recorded_phases(records, file, &results) {
            Ok((phases, anew)) => {
                left.extend(left_behind(anew, file));
                Some(phases)
            }
            Err(error) => return failed(output, &atomos_error::said(&error)),
        },
        None => None,
    };
    // Said once, whichever of the two was left behind.
    said_anew(output, &left);
    // A record that could not be read is said whatever its test's verdict:
    // the judge holds the test to its time alone.
    for (test, recorded) in phases.iter().flat_map(|phases| &phases.of) {
        if let crate::judge::Recorded::Unread { why } = recorded {
            output.note(&format!("{test}: {why}"));
        }
    }
    let here = std::env::current_dir();
    let named = std::env::var(crate::base::VARIABLE).ok();
    let base = based_at(here.as_deref().ok(), named.as_deref(), output);
    let trees = develop_trees(here, base.as_deref(), output);
    let answer =
        match crate::judge::judge((&history, &trees), tier, tree, &results, phases.as_ref()) {
            Ok(answer) => answer,
            Err(error) => return failed(output, &atomos_error::said(&error)),
        };
    if let (Some(phases), Some((_, file))) = (&phases, recorded) {
        let when = history::when(std::time::SystemTime::now());
        for row in phases.rows(&answer, tier, (&when, tree)) {
            if let Err(error) = history::append(file, &row) {
                return failed(output, &atomos_error::said(&error));
            }
        }
    }
    output.answer(&answer);
    ExitCode::SUCCESS
}

/// The trees of `develop` in the repository at `here` -- where this
/// process runs -- which alone make a level ([`crate::judge::levelled`]),
/// and the tree of the change's base commit `base`, which a slow or
/// unjudged time is compared with ([`crate::judge::against_base`]); none,
/// said on `output`, where there is no `develop` to read: every test is
/// then unjudged, said and never failed. A base whose tree cannot be read
/// is said, and nothing is compared with it.
pub(crate) fn develop_trees(
    here: Result<std::path::PathBuf, std::io::Error>,
    base: Option<&str>,
    output: &Output,
) -> crate::judge::Trees {
    let read = here
        .map_err(|error| atomos_error::said(&error))
        .and_then(|here| {
            crate::repository::develop_trees(&here)
                .map(|trees| (trees, here))
                .map_err(|error| atomos_error::said(&error))
        });
    let (trees, here) = match read {
        Ok(read) => read,
        Err(why) => {
            output.note(&format!(
                "no tree of develop could be read, and every time is unjudged: {why}"
            ));
            return crate::judge::Trees::default();
        }
    };
    let base = base.and_then(
        |commit| match crate::repository::commit_tree(&here, commit) {
            Ok(tree) => Some(tree),
            Err(error) => {
                output.note(&format!(
                    "the tree of the change's base {commit} could not be read, and no time is \
                 compared with it: {}",
                    atomos_error::said(&error)
                ));
                None
            }
        },
    );
    crate::judge::Trees::of(trees).based_on(base)
}

/// The commit the change at `here` begins at ([`crate::base::resolved`]:
/// the one `named` names, as [`crate::base::VARIABLE`] holds it, or the
/// one found): none where nothing is before, or `here` could not be read,
/// and none, said on `output`, where no base is found.
fn based_at(here: Option<&Path>, named: Option<&str>, output: &Output) -> Option<String> {
    match crate::base::resolved(here?, named) {
        Ok(base) => base.commit().map(str::to_owned),
        Err(baseless) => {
            output.note(&format!(
                "no base of the change, and no time is compared with one: {}",
                baseless.reported()
            ));
            None
        }
    }
}

/// The history `path` in a list of those left behind, where `left` says it
/// was ([`history::Read::left_behind`]): none where it was not.
fn left_behind(left: bool, path: &(impl AsRef<Path> + ?Sized)) -> Vec<&Path> {
    if left {
        vec![path.as_ref()]
    } else {
        Vec::new()
    }
}

/// Said on `output`, once per program, where any of the histories `left` a
/// task judges by was left behind: that its level begins anew
/// ([`history::begun_anew`]).
fn said_anew(output: &Output, left: &[&Path]) {
    if let Some(said) = history::begun_anew(left) {
        output.note(&said);
    }
}

/// The phases each test of `results` -- a line a test, its name first --
/// spent its time in, by its record under `records`, where it kept one,
/// with the history of phases in the file `file`; and whether that history
/// was of an older form, left behind.
///
/// # Errors
///
/// The history cannot be read. A record that is there and cannot be read
/// is its test's, said beside it.
fn recorded_phases(
    records: &Path,
    file: &Path,
    results: &str,
) -> Result<(crate::judge::Phases, bool), history::Error> {
    let history::Read {
        kept: history,
        left_behind,
    } = history::read_file(file)?;
    let mut of = Vec::new();
    for line in results.lines() {
        let mut fields = line.split_whitespace();
        // A line that is no test and its seconds is the judge's to say.
        let (Some(test), Some(Ok(seconds))) = (fields.next(), fields.next().map(str::parse)) else {
            continue;
        };
        let path = records.join(test).join(RECORDED);
        let read = match std::fs::read_to_string(&path) {
            Ok(read) => crate::bench::timeline::read(&read)
                .map(|timed| crate::judge::phases_of(&timed, test, seconds))
                .map_or_else(
                    |error| unread_record(&path, &error),
                    crate::judge::Recorded::Phases,
                ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => unread_record(&path, &error),
        };
        of.push((test.to_owned(), read));
    }
    Ok((crate::judge::Phases { history, of }, left_behind))
}

/// `cargo xtask deadlines <history> <tier> <floor> <unmeasured> <counted>`:
/// the deadline of each name on standard input, a line each -- its whole
/// seconds, a tab, the name -- by the CI's one rule over its runs in the
/// history kept under the tier whose result is one of the words of
/// `counted`, `floor` seconds at the least and `unmeasured` where none
/// counts, which is the ceiling of a run that hung too. The shell script's
/// test steps and acceptance tests are held to it, rather than to a rule
/// of the script's own.
pub(crate) fn deadlines(arguments: &[String], output: &Output) -> ExitCode {
    if let Some((first, histories)) = arguments.split_first()
        && first == "--replay"
    {
        return replayed(output, histories);
    }
    let [path, tier, floor, unmeasured, counted] = arguments else {
        usage_error(
            output,
            "deadlines takes a history, a tier, a floor, a bound and the results counted: \
             deadlines <history> <tier> <floor> <unmeasured> <counted>",
        );
        return ExitCode::from(USAGE);
    };
    let (Ok(floor), Ok(unmeasured)) = (floor.parse::<u64>(), unmeasured.parse::<u64>()) else {
        usage_error(
            output,
            "deadlines takes its floor and its bound in whole seconds",
        );
        return ExitCode::from(USAGE);
    };
    let history = match history::read(Path::new(path)) {
        Ok(read) => {
            said_anew(output, &left_behind(read.left_behind, path));
            read.kept
        }
        Err(error) => return failed(output, &atomos_error::said(&error)),
    };
    // Read, matched and answered as the script's awk did, by their bytes,
    // whatever they are: a name is answered as it was asked, never refused.
    let mut names = Vec::new();
    if let Err(error) = std::io::Read::read_to_end(&mut std::io::stdin(), &mut names) {
        return failed(
            output,
            &format!(
                "the names could not be read: {}",
                atomos_error::said(&error)
            ),
        );
    }
    output.answer_bytes(&deadline::said(
        &history::fields(&history),
        tier,
        counted,
        &names,
        Bounds::new(Duration::from_secs(floor), Duration::from_secs(unmeasured)),
    ));
    ExitCode::SUCCESS
}

/// `cargo xtask deadlines --replay <history>...`: each machine's stage
/// history replayed against the deadlines the driver holds its jobs to
/// ([`deadline::replay`], measurement 0194), what each would have ended
/// and the least room each stage's passing runs had said: 0 where no run
/// that passed would have been ended, 1 where one would, or where a
/// history could not be read.
fn replayed(output: &Output, histories: &[String]) -> ExitCode {
    if histories.is_empty() {
        usage_error(
            output,
            "deadlines --replay takes the stage histories to replay: \
             deadlines --replay <history>...",
        );
        return ExitCode::from(USAGE);
    }
    let mut passed_ended = 0;
    let mut left = Vec::new();
    for path in histories {
        let history = match history::read_file(Path::new(path)) {
            Ok(read) => {
                left.extend(left_behind(read.left_behind, path));
                read.kept
            }
            Err(error) => return failed(output, &atomos_error::said(&error)),
        };
        let replay = deadline::replay(&history);
        passed_ended += replay.passed_ended();
        output.answer(&format!("{path}\n{replay}"));
    }
    said_anew(output, &left);
    if passed_ended == 0 {
        return ExitCode::SUCCESS;
    }
    failed(
        output,
        &format!(
            "the deadlines would have ended {passed_ended} run(s) that passed: \
             raise their stages' bounds (atomos_ci::deadline::bounds_of, measurement 0194)"
        ),
    )
}

/// `cargo xtask stage-one <history>...`: stage 1's processor time over the
/// whole runs of the commit tier the machines' stage histories kept since
/// its bound last stepped ([`times::stage_one`]) -- their count on each
/// machine, the directory a history lies in naming it, as the driver keeps
/// one a machine; the least and the most, their level and robust spread,
/// and the level and three spreads, the figure its next step is written
/// with (measurement 0220), against the bound in force, as the
/// repository's index writes it; and the same again in each band of the
/// machine's load a core the runs were made under: 0 where there is a
/// figure, 1 where no run was kept since, or what was to be read could not
/// be.
pub(crate) fn stage_one_figure(arguments: &[String], output: &Output) -> ExitCode {
    if arguments.is_empty() {
        usage_error(
            output,
            "stage-one takes the stage histories of the machines that ran stage 1: \
             stage-one <history>...",
        );
        return ExitCode::from(USAGE);
    }
    let mut read: Vec<&String> = Vec::new();
    let mut kept: Vec<(String, Vec<history::Row>)> = Vec::new();
    let mut left = Vec::new();
    for path in arguments {
        // A history named twice is counted once.
        if read.contains(&path) {
            continue;
        }
        read.push(path);
        match history::read_file(Path::new(path)) {
            Ok(rows) => {
                left.extend(left_behind(rows.left_behind, path));
                kept.push((machine_of(path), rows.kept));
            }
            Err(error) => return failed(output, &atomos_error::said(&error)),
        }
    }
    said_anew(output, &left);
    let stepped = std::env::current_dir()
        .map_err(crate::task::Error::Unplaced)
        .and_then(|here| Ok(crate::repository::root(&here)?))
        .and_then(|root| {
            let bound = crate::task::stage_one(&root)?;
            let stepped = last_step(&root)?;
            Ok((bound, stepped))
        });
    let (bound, (commit, since)) = match stepped {
        Ok((bound, Some(stepped))) => (bound, stepped),
        Ok((_, None)) => {
            return failed(
                output,
                &format!(
                    "no commit up to HEAD wrote stage 1's bound, the row {} of {}",
                    times::STAGE_ONE,
                    atomos_conformance::budgets::LIST
                ),
            );
        }
        Err(error) => return failed(output, &atomos_error::said(&error)),
    };
    let Some(figures) = times::stage_one(&kept, since) else {
        return failed(
            output,
            &format!(
                "no whole run of the commit tier that says its processor time was kept since \
                 {commit}, which last stepped the bound, the row {} of {}: there is no figure \
                 yet",
                times::STAGE_ONE,
                atomos_conformance::budgets::LIST
            ),
        );
    };
    let mut machines: Vec<&str> = kept.iter().map(|(machine, _)| machine.as_str()).collect();
    machines.sort_unstable();
    machines.dedup();
    output.answer(&said_figure(&figures, &bound, &commit, &machines));
    ExitCode::SUCCESS
}

/// `cargo xtask keep <history> <tier> <tree> <seconds> <result> <name>`: a
/// run the shell script timed -- a test step's, an acceptance test's, the
/// most memory one held -- kept in the history `history` as the driver
/// keeps every row ([`history::append`]): ended now, under the tier and
/// the tree named, the fields it does not measure unsaid. 0 where it was
/// kept, 1 where it could not be.
pub(crate) fn keep(arguments: &[String], output: &Output) -> ExitCode {
    let [path, tier, tree, seconds, result, name] = arguments else {
        usage_error(
            output,
            "keep takes a history, a tier, a tree, the seconds, the result and the name: \
             keep <history> <tier> <tree> <seconds> <result> <name>",
        );
        return ExitCode::from(USAGE);
    };
    let Some(seconds) = seconds
        .parse::<f64>()
        .ok()
        .filter(|seconds| seconds.is_finite())
    else {
        usage_error(output, "keep takes its seconds as a finite number");
        return ExitCode::from(USAGE);
    };
    let row = history::Row {
        when: history::when(std::time::SystemTime::now()),
        tier: tier.clone(),
        tree: tree.clone(),
        seconds,
        result: result.clone(),
        name: name.clone(),
        processor: None,
        work: None,
        load: None,
    };
    match history::append(Path::new(path), &row) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => failed(output, &atomos_error::said(&error)),
    }
}

/// The machine whose history `path` is: the name of the directory it lies
/// in, as the driver keeps a machine's in one of its own
/// ([`crate::history::Places::directory`]); the path itself where it lies
/// in none it names.
fn machine_of(path: &str) -> String {
    Path::new(path)
        .parent()
        .and_then(Path::file_name)
        .map_or_else(
            || path.to_owned(),
            |name| name.to_string_lossy().into_owned(),
        )
}

/// The last commit up to `HEAD` that stepped stage 1's bound -- wrote one
/// other than its parent's, or the first -- and when it was committed, in
/// seconds since the epoch; none where no commit wrote one. A commit that
/// changed the file's comment alone is no step.
///
/// # Errors
///
/// Git could not be asked, refused, or answered out of its form.
fn last_step(root: &Path) -> Result<Option<(String, u64)>, crate::task::Error> {
    let bound_at = |revision: &str| -> Result<Option<Duration>, crate::task::Error> {
        let tree = crate::repository::commit(root, revision, &[atomos_conformance::budgets::LIST])?;
        Ok(tree
            .as_ref()
            .and_then(|tree| tree.file(atomos_conformance::budgets::LIST))
            .and_then(|bytes| times::Bound::read(&String::from_utf8_lossy(bytes)).ok())
            .map(|bound| bound.within))
    };
    for (commit, when) in crate::repository::changes(root, atomos_conformance::budgets::LIST)? {
        if bound_at(&commit)? != bound_at(&format!("{commit}^"))? {
            return Ok(Some((commit, when)));
        }
    }
    Ok(None)
}

/// What `figures` say against `bound`, last stepped by `commit`, over the
/// histories of `machines`, each named with its count of runs, none among
/// them.
fn said_figure(
    figures: &times::Figures,
    bound: &times::Bound,
    commit: &str,
    machines: &[&str],
) -> String {
    let all = &figures.all;
    let counts: Vec<String> = machines
        .iter()
        .map(|machine| {
            let runs = all.machines.get(*machine).copied().unwrap_or_default();
            format!("  {machine}: {runs}")
        })
        .collect();
    let said_of = |figure: &times::Figure| {
        format!(
            "processor: least {:.1} s, most {:.1} s; level {:.1} s, spread {:.1} s; \
             the level and three spreads: {:.1} s, {:.1} % of the bound left as room",
            figure.least,
            figure.most,
            figure.level,
            figure.spread,
            figure.figure(),
            100.0 * figure.room(bound.within),
        )
    };
    let bands: Vec<String> = figures
        .bands
        .iter()
        .map(|(band, figure)| {
            format!(
                "  {}: {} run(s); {}",
                band.said(),
                figure.runs(),
                said_of(figure)
            )
        })
        .collect();
    format!(
        "stage 1's bound: {} s, stepped down by {}; the row {} of {} last stepped by {commit}\n\
         whole runs of the commit tier kept since: {}, by machine\n{}\n{}\n\
         by the machine's load a core as the run started:\n{}\n",
        bound.within.as_secs(),
        times::STAGE_ONE_STEPS,
        times::STAGE_ONE,
        atomos_conformance::budgets::LIST,
        all.runs(),
        counts.join("\n"),
        said_of(all),
        bands.join("\n"),
    )
}

/// The record at `path` unread, for `error`: said beside its test, which
/// is judged as a test that kept none.
fn unread_record(path: &Path, error: &dyn std::error::Error) -> crate::judge::Recorded {
    crate::judge::Recorded::Unread {
        why: format!(
            "its record {} could not be read: {}",
            path.display(),
            atomos_error::said(error)
        ),
    }
}

#[cfg(test)]
mod tests {
    use atomos_output::Output;

    use super::{based_at, develop_trees};

    /// Git asked in `directory`, which must agree: what it said.
    fn git(directory: &std::path::Path, arguments: &[&str]) -> String {
        let said = crate::process::Program::new("git")
            .args(arguments)
            .current_dir(directory)
            .output(atomos_testkit::timeout::Timeout::Answer.duration())
            .expect("git ran");
        assert!(said.exit.success(), "git {arguments:?}: {said:?}");
        String::from_utf8_lossy(&said.output).trim().to_owned()
    }

    /// Verifies: REQ-CI-389 (archreview-r57 R57-6.1). Technique:
    /// partition -- a repository with `develop` of two commits, one
    /// without it, a place that is none. Oracle: Git's own name of each
    /// commit's tree; none where there is no `develop`, said.
    #[test]
    fn the_trees_of_develop_make_a_level_and_none_are_said() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        git(root, &["init", "-q", "-b", "develop"]);
        let commit = |message: &str| {
            git(
                root,
                &[
                    "-c",
                    "user.name=the test",
                    "-c",
                    "user.email=",
                    "-c",
                    "commit.gpgsign=false",
                    "commit",
                    "-q",
                    "--no-verify",
                    "--allow-empty",
                    "-m",
                    message,
                ],
            );
        };
        commit("first");
        std::fs::write(root.join("a"), "a\n").expect("written");
        git(root, &["add", "a"]);
        commit("second");
        let (output, kept) = Output::kept(false);
        let tree = |commit: &str| git(root, &["rev-parse", &format!("{commit}^{{tree}}")]);
        let trees = develop_trees(Ok(root.to_owned()), Some("develop~1"), &output);
        for commit in ["develop", "develop~1"] {
            assert!(trees.holds(&tree(commit)));
        }
        assert_eq!(trees.base(), Some(tree("develop~1").as_str()));
        assert!(trees.younger_than_base(&tree("develop")));
        assert!(!trees.younger_than_base(&tree("develop~1")));
        assert_eq!(kept.status(), "");
        // HEAD a commit of develop and nothing changed: its parent.
        assert_eq!(
            based_at(Some(root), None, &output),
            Some(git(root, &["rev-parse", "develop~1"]))
        );
        assert_eq!(based_at(None, None, &output), None);
        assert_eq!(kept.status(), "");
        assert_eq!(based_at(Some(root), Some("no-such-commit"), &output), None);
        assert!(
            kept.status()
                .contains("no base of the change, and no time is compared with one: "),
            "{}",
            kept.status()
        );
        let unbased = develop_trees(Ok(root.to_owned()), Some("no-such-commit"), &output);
        assert_eq!(unbased.base(), None);
        assert!(unbased.holds(&tree("develop")));
        assert!(
            kept.status()
                .contains("the tree of the change's base no-such-commit could not be read"),
            "{}",
            kept.status()
        );
        git(root, &["branch", "-q", "-m", "develop", "main"]);
        assert_eq!(
            develop_trees(Ok(root.to_owned()), None, &output),
            crate::judge::Trees::default()
        );
        assert!(
            kept.status()
                .contains("no tree of develop could be read, and every time is unjudged: ")
        );
        assert_eq!(
            develop_trees(Err(std::io::Error::other("gone")), None, &output),
            crate::judge::Trees::default()
        );
        assert!(
            kept.status().contains("every time is unjudged: gone"),
            "{}",
            kept.status()
        );
    }
}
