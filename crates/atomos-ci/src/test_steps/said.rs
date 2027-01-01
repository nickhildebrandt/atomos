// SPDX-License-Identifier: Apache-2.0

//! What each step came to, said as the shell's test steps said it
//! (`test_step_said`, `test_steps_run`): a step that failed shows what
//! its programs said and fails, named -- past its deadline by its
//! `DEADLINE` line, which names what was still running; a `skipped:` line
//! a program says is a skip; a step that counted no test is a skip, or a
//! failure where it names what it runs; a step that passed says how many
//! tests in how many programs and how long they took. The step of the
//! tests over the network that met a registry's limit of anonymous calls
//! is a skip, never the block's failure.

use std::fmt::Write as _;

use super::{Ran, Step};
use crate::programs::bound::Network;
use crate::run::Outcome;
use crate::skips::{Allowed, judged};

/// What a line of a test program's output opens with where the program
/// says a case of it did not run: the one place a reader of such lines
/// names it, so that the contract's search for a test printing a skip of
/// its own (`check_skips_allowed`) excepts this file alone.
pub const SKIPPED: &str = "skipped: ";

/// How a step came out, as the runner's `.done` line says it: the outcome,
/// the seconds its programs took together, the seconds of the slowest, how
/// many programs, the deadline, the seconds the named program had run, how
/// many never started, and the named program's log; and, on a line of
/// its own where a program ran past its deadline, what that deadline was
/// drawn from.
#[derive(Debug, Clone, PartialEq)]
pub struct Done {
    /// `ok`, `failed`, `hung` or `ended`.
    pub outcome: String,
    /// The seconds its programs took together.
    pub took: f64,
    /// The seconds of the slowest.
    pub slowest: f64,
    /// How many programs it has.
    pub programs: usize,
    /// The deadline it passed, or the one a program ran past.
    pub deadline: String,
    /// The seconds the named program had run, `-` for none.
    pub ran: String,
    /// How many of its programs never started.
    pub unstarted: usize,
    /// The log of the program named, `-` for none.
    pub late: String,
    /// What the late program's deadline was drawn from; empty for none.
    pub basis: String,
}

impl Done {
    /// The `.done` file's text `text`, its first line and the basis on
    /// the line after it; none where it is not one.
    #[must_use]
    pub fn of(text: &str) -> Option<Self> {
        let mut lines = text.lines();
        let words: Vec<&str> = lines.next()?.split_whitespace().collect();
        let [
            outcome,
            took,
            slowest,
            programs,
            deadline,
            ran,
            unstarted,
            late,
        ] = words[..]
        else {
            return None;
        };
        Some(Self {
            outcome: outcome.to_owned(),
            took: took.parse().ok()?,
            slowest: slowest.parse().ok()?,
            programs: programs.parse().ok()?,
            deadline: deadline.to_owned(),
            ran: ran.to_owned(),
            unstarted: unstarted.parse().ok()?,
            late: late.to_owned(),
            basis: lines.next().unwrap_or_default().trim().to_owned(),
        })
    }

    /// The result its time is kept with: `ok`, `hung` where a program ran
    /// past its deadline or the run was ended, `failed` otherwise.
    #[must_use]
    pub fn result(&self) -> &'static str {
        match self.outcome.as_str() {
            "ok" => "ok",
            "hung" | "ended" => "hung",
            _ => "failed",
        }
    }
}

/// What one step came to.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Said {
    /// Its lines, in order.
    pub lines: Vec<String>,
    /// Its failure, where it failed.
    pub failure: Option<String>,
    /// Its skips, each a reason.
    pub skips: Vec<String>,
    /// Its time and the result it is kept with, where it ran.
    pub kept: Option<(f64, &'static str)>,
}

/// What the job says where the run builds alone and it built `programs`
/// test programs of every crate, none of them run.
#[must_use]
pub fn built_alone(programs: usize) -> String {
    format!(
        "        every crate's test programs built, {programs} of them, and none run: the run \
         builds alone"
    )
}

/// How many tests libtest's summaries in `log` say passed.
#[must_use]
pub fn passed(log: &str) -> u64 {
    log.lines()
        .filter(|line| line.starts_with("test result:"))
        .map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            words
                .windows(2)
                .filter(|pair| pair[1] == "passed;")
                .filter_map(|pair| pair[0].parse::<u64>().ok())
                .sum::<u64>()
        })
        .sum()
}

/// What a run cut off at its deadline was still running, from what libtest
/// said in `log` in its full form: where it runs one test at a time, the
/// test whose line has no result; where it runs more, those it said had run
/// for over a minute and never said the end of; else the program cargo
/// started last.
#[must_use]
pub fn still_running(log: &str) -> String {
    let mut overlong: Vec<String> = Vec::new();
    let mut program: Option<String> = None;
    let mut last = "";
    for line in log.lines() {
        if let Some(name) = line
            .strip_suffix(" has been running for over 60 seconds")
            .and_then(|rest| rest.split_whitespace().nth(1))
        {
            overlong.push(name.to_owned());
            continue;
        }
        if line.starts_with("test ")
            && line.contains(" ... ")
            && let Some(name) = line.split_whitespace().nth(1)
        {
            overlong.retain(|running| running != name);
        }
        if let Some(started) = line.trim_start().strip_prefix("Running ") {
            program = Some(started.to_owned());
        }
        last = line;
    }
    let unfinished =
        last.starts_with("test ") && (last.ends_with(" ...") || last.ends_with(" ... "));
    if unfinished && let Some(name) = last.split_whitespace().nth(1) {
        return format!("still running {name}");
    }
    let mut seen: Vec<&String> = Vec::new();
    for name in &overlong {
        if !seen.contains(&name) {
            seen.push(name);
        }
    }
    if !seen.is_empty() {
        return format!(
            "still running {}",
            seen.iter()
                .map(|name| name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    program.map_or_else(
        || "still building or starting".to_owned(),
        |program| format!("still in {program}"),
    )
}

/// The step `step`, numbered `number`, as `ran` says it ran, `late` the
/// log the runner named of a program that ran past its deadline or was
/// cut short, read where there is one.
#[must_use]
pub fn step(step: &Step, number: usize, ran: &Ran, late: &dyn Fn(&str) -> String) -> Said {
    let mut said = Said::default();
    if let Some(skipped) = &step.skipped {
        said.skips.push(skipped.clone());
        return said;
    }
    if let Some(refused) = &step.refused {
        said.failure = Some(refused.clone());
        return said;
    }
    let Some(done) = ran.done.get(&number).and_then(|line| Done::of(line)) else {
        let why = ran.runner.as_deref().map_or_else(
            || "the driver's runner said nothing of this step".to_owned(),
            |runner| {
                format!("the driver's runner ended before this step was done, saying: {runner}")
            },
        );
        said.lines.push(format!("{}: {why}", step.name));
        said.failure = Some(format!("{} failed", step.name));
        return said;
    };
    let mut log = ran.said.get(&number).cloned().unwrap_or_default();
    match done.outcome.as_str() {
        "hung" => {
            let _ = write!(
                log,
                "\nDEADLINE: {} ran past its deadline of {} s{}, {}\n",
                step.name,
                done.deadline,
                if done.basis.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", done.basis)
                },
                still_running(&late(&done.late))
            );
        }
        "ended" => {
            let at = if done.late == "-" {
                "no program of it was running then".to_owned()
            } else {
                format!(
                    "the program that had run longest of those still running, for {} s, was {}",
                    done.ran,
                    still_running(&late(&done.late))
                )
            };
            let _ = write!(
                log,
                "\nDEADLINE: {} was ended with the steps run beside it, by a signal to the job: \
                 {at}; {} of its {} program(s) not started\n",
                step.name, done.unstarted, done.programs
            );
        }
        _ => {}
    }
    said.kept = Some((done.took, done.result()));
    let deadline_line = log
        .lines()
        .find_map(|line| line.strip_prefix("DEADLINE: "))
        .map(str::to_owned);
    if done.outcome != "ok" {
        // A registry limits anonymous callers, and a run that gates many
        // commits in a row meets that limit: known by what the registry and
        // atomos-oci say of it alone, never a word a build may hold.
        let lowered = log.to_lowercase();
        if step.network == Network::Machine
            && deadline_line.is_none()
            && (lowered.contains("answered 429") || lowered.contains("toomanyrequests"))
        {
            said.skips.push(format!(
                "{}: the registry is rate-limiting anonymous callers right now",
                step.name
            ));
            return said;
        }
        said.lines.extend(log.lines().map(str::to_owned));
        said.failure = Some(deadline_line.unwrap_or_else(|| format!("{} failed", step.name)));
        return said;
    }
    for reason in log.lines().filter_map(|line| line.strip_prefix(SKIPPED)) {
        said.skips.push(format!("{}: {reason}", step.name));
    }
    let total = passed(&log);
    if total == 0 && step.nothing_fails {
        said.failure = Some(format!("{}: {}", step.name, step.nothing));
    } else if total == 0 {
        said.skips.push(format!("{}: {}", step.name, step.nothing));
    } else {
        said.lines.push(format!(
            "        {} passed ({total} tests in {} program(s), {:.1} s together, the slowest \
             {:.1} s)",
            step.name, done.programs, done.took, done.slowest
        ));
    }
    said
}

/// Every step's [`Said`], in order, said to `say`, its skips judged by
/// `allowed` in a run `strict` or not: the job's outcome -- failed,
/// naming each step's failure, where a step failed or a skip is refused.
pub fn concluded(
    said_by_step: &[Said],
    allowed: &Allowed,
    strict: bool,
    say: &mut dyn FnMut(&str),
) -> Outcome {
    let mut failures = Vec::new();
    let mut skips = Vec::new();
    for said in said_by_step {
        for line in &said.lines {
            say(line);
        }
        if let Some(failure) = &said.failure {
            say(&format!("  FAIL  {failure}"));
            failures.push(failure.clone());
        }
        skips.extend(said.skips.iter().cloned());
    }
    let (judged, outcome) = judged(&skips, allowed, strict, failures.len());
    for each in &judged {
        say(&format!("  {each}"));
    }
    match outcome {
        Outcome::Failed(_) if !failures.is_empty() => Outcome::Failed(failures.join("; ")),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use crate::run::Outcome;

    /// Verifies: REQ-CI-6274. Technique: scenario -- the affected stage's job
    /// in a run that builds alone, on a workspace of one crate, with no base
    /// and a recorder of the test's that notes each program cargo hands it.
    /// Oracle: specification (docs/ci.md, "A run that builds alone"): the job
    /// builds every crate's test programs through its recorder, whatever the
    /// change -- it asks no base -- and ends there, saying how many it built
    /// and that it ran none, and passes.
    #[test]
    fn the_affected_tests_built_alone_build_every_crate_s_programs_and_run_none() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("workspace");
        for (path, text) in [
            (
                "Cargo.toml",
                "[package]\nname = \"atomos-built-alone\"\nversion = \"0.1.0\"\n\
                 edition = \"2024\"\n\n[workspace]\n",
            ),
            (
                "Cargo.lock",
                "version = 4\n\n[[package]]\nname = \"atomos-built-alone\"\nversion = \"0.1.0\"\n",
            ),
            (
                "src/lib.rs",
                "#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() {}\n}\n",
            ),
        ] {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
            std::fs::write(path, text).expect("written");
        }
        // The recorder as cargo starts it: `programs record <recording>
        // <program>`, noting the program as the driver's recorder does.
        let recorder = directory.path().join("recorder");
        atomos_testkit::executable::write(
            &recorder,
            "#!/bin/sh\nprintf '{\"program\":\"%s\",\"arguments\":[],\"directory\":\"%s\",\
             \"environment\":{}}\\n' \"$4\" \"$PWD\" >>\"$3\"\n",
            0o755,
        );
        let run = directory.path().join("run");
        std::fs::create_dir_all(&run).expect("the run's directory");
        let within = crate::task::Within {
            tier: crate::model::Tier::Commit,
            strict: false,
            run,
            history: directory.path().join("history"),
            driver: recorder,
            base: None,
            handed: crate::base::Handed::default(),
            cores: None,
            record: None,
            built_only: true,
        };
        let path = directory.path().join("log");
        let log = std::fs::File::create(&path).expect("made");
        let (outcome, counted) = crate::task::ran(
            &crate::plan::Work::Tests { affected: true },
            &root,
            log,
            &within,
        );
        let said = std::fs::read_to_string(&path).expect("its log");
        assert_eq!(outcome, Outcome::Passed, "{said}");
        assert_eq!(counted, None);
        assert!(
            said.ends_with(
                "        every crate's test programs built, 1 of them, and none run: the run \
                 builds alone\n"
            ),
            "{said}"
        );
    }
}
