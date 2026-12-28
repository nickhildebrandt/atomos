// SPDX-License-Identifier: Apache-2.0

//! The tests of `cargo xtask`'s commands: each read from its words, run,
//! and said. Apart from the commands so that each file stays within
//! CONTRIBUTING.md 5d rule 10's 3,000 lines.

#![cfg(test)]

use std::ffi::OsString;
use std::process::ExitCode;
use std::time::{Duration, SystemTime};

use atomos_arguments::{Asked as Read, Environment};
use atomos_output::Output;

use super::{
    Error, Misread, Misused, NO_BUS, failures_of, fix, fixed, grammar, outcome_said, summarised,
    summary_of,
};
use crate::commits::Messages;
use crate::machine::Machine;
use crate::model::{Stage, Tier};
use crate::plan::{self, Asked, GIB};
use crate::run::{Done, Outcome};
use crate::times::Said;

#[test]
fn the_driver_closes_both_buses_at_the_testkit_s_own_closed_address() {
    // One address, named twice: atomos-ci depends on the testkit only
    // for its tests.
    assert_eq!(NO_BUS, atomos_testkit::bus::CLOSED);
}

/// The plan of `asked` on a machine of 4 cores and 8 GiB.
fn planned(asked: &Asked) -> plan::Plan {
    plan::plan(
        asked,
        &Machine {
            cores: 4,
            memory: 8 * GIB,
            key: "builder".to_owned(),
        },
        crate::inputs::Inputs::default(),
    )
}

/// A job that ran three minutes, and spent ten seconds of the
/// processor, as `outcome` says.
fn done(outcome: Outcome) -> Done {
    Done {
        outcome,
        ran: Some((SystemTime::now(), Duration::from_mins(3))),
        processor: Some(Duration::from_secs(10)),
    }
}

#[test]
fn a_run_s_status_is_its_signal_s_its_failure_s_its_time_s_or_its_skips() {
    let output = Output::new(false);
    let directory = std::path::Path::new("/run/ci");
    let whole = planned(&Asked::default());
    let passed: Vec<Done> = whole.jobs.iter().map(|_| done(Outcome::Passed)).collect();
    let quiet = Said::default();
    let status = |plan: &plan::Plan, done: &[Done], said: &Said, signal: i32| {
        format!(
            "{:?}",
            summarised(
                plan,
                (done, &[]),
                &output,
                (said, signal, Duration::from_mins(4)),
                (directory, &[]),
            )
        )
    };
    let code = |code: u8| format!("{:?}", std::process::ExitCode::from(code));
    // What the times say and fails nothing passes.
    let said = Said {
        notes: vec!["the commit tier spent 80.0 s of the processor: a debt".to_owned()],
        failures: Vec::new(),
    };
    assert_eq!(status(&whole, &passed, &said, 0), code(0));
    // A time that fails the run fails a run whose every job passed.
    let failing = Said {
        notes: Vec::new(),
        failures: vec!["format: 105.0 s of the processor".to_owned()],
    };
    assert_eq!(status(&whole, &passed, &failing, 0), code(1));
    assert_eq!(status(&whole, &passed, &quiet, 15), code(143));
    let mut ended = passed.clone();
    ended[1] = done(Outcome::Cancelled);
    ended[2] = Done {
        outcome: Outcome::NotRun,
        ran: None,
        processor: None,
    };
    ended[3] = done(Outcome::Failed("it ended with status 1".to_owned()));
    assert_eq!(status(&whole, &ended, &quiet, 0), code(1));
    // A job cancelled, or never run, with no signal to the run and no
    // failure: no pass, and no skip either.
    ended[3] = done(Outcome::Skipped(vec!["no vale".to_owned()]));
    assert_eq!(status(&whole, &ended, &quiet, 0), code(1));
    ended[2] = done(Outcome::Passed);
    assert_eq!(status(&whole, &ended, &quiet, 0), code(1));
    ended[1] = done(Outcome::Passed);
    assert_eq!(status(&whole, &ended, &quiet, 0), code(2));
    let strict = planned(&Asked {
        strict: true,
        ..Asked::default()
    });
    assert_eq!(status(&strict, &ended, &quiet, 0), code(1));
    // What a run leaves out by ci/obsolete.tsv changes no status: each
    // job's own outcome says it (REQ-CI-617).
    let feature = planned(&Asked {
        tier: Some(Tier::Feature),
        ..Asked::default()
    });
    let all_passed: Vec<Done> = feature.jobs.iter().map(|_| done(Outcome::Passed)).collect();
    let left = [atomos_conformance::obsolete::Left {
        test: "tests::old_case".to_owned(),
        program: "a/lib/a".to_owned(),
        name: "a/lib/a/tests::old_case".to_owned(),
        decision: "D-20261224-0210".to_owned(),
        row: "M0.1".to_owned(),
        until: atomos_conformance::Day::from_unix_days(20_810),
    }];
    assert_eq!(
        format!(
            "{:?}",
            summarised(
                &feature,
                (&all_passed, &[]),
                &output,
                (&quiet, 0, Duration::from_mins(4)),
                (directory, &left)
            )
        ),
        code(0)
    );
    let mut one_failed = all_passed;
    one_failed[0] = done(Outcome::Failed("it ended with status 1".to_owned()));
    assert_eq!(
        format!(
            "{:?}",
            summarised(
                &feature,
                (&one_failed, &[]),
                &output,
                (&quiet, 0, Duration::from_mins(4)),
                (directory, &left)
            )
        ),
        code(1)
    );
}

/// Verifies: REQ-CI-603, REQ-CI-604. Technique: decision table over a
/// run's outcomes -- a quarantined job beside a skip, alone, in a
/// strict run, and two failures at once. Oracle: 0259 §9 (a
/// quarantined failure exits 2, never 0, counted apart from a skip)
/// and CONTRIBUTING §10's exit codes.
#[test]
fn a_quarantined_job_exits_2_counted_apart_and_every_failure_is_said() {
    let output = Output::new(false);
    let directory = std::path::Path::new("/run/ci");
    let whole = planned(&Asked::default());
    let status = |plan: &plan::Plan, done: &[Done]| {
        format!(
            "{:?}",
            summarised(
                plan,
                (done, &[]),
                &output,
                (&Said::default(), 0, Duration::from_mins(4)),
                (directory, &[]),
            )
        )
    };
    let code = |code: u8| format!("{:?}", std::process::ExitCode::from(code));
    let mut ended: Vec<Done> = whole.jobs.iter().map(|_| done(Outcome::Passed)).collect();
    ended[1] = done(Outcome::Quarantined(vec![
        "a b c: failed 2 of 5 runs".to_owned(),
    ]));
    assert_eq!(status(&whole, &ended), code(2));
    ended[2] = done(Outcome::Skipped(vec!["no vale".to_owned()]));
    assert_eq!(status(&whole, &ended), code(2));
    let strict = planned(&Asked {
        strict: true,
        ..Asked::default()
    });
    ended[2] = done(Outcome::Passed);
    assert_eq!(status(&strict, &ended), code(1));
    ended[2] = done(Outcome::Failed("it ended with status 1".to_owned()));
    ended[3] = done(Outcome::Failed("it ended with status 2".to_owned()));
    assert_eq!(status(&whole, &ended), code(1));
    assert_eq!(Outcome::Quarantined(Vec::new()).word(), "quarantined");
    assert_eq!(Outcome::Quarantined(Vec::new()).failure(), None);
}

/// Verifies: REQ-CI-604, REQ-CI-603. Technique: decision table of a
/// run's summary -- two jobs failed in a run that kept going, then a
/// skip beside a job in quarantine. Oracle: archreview-r27 point 5
/// (with `--keep-going` every failure is said) and 0259 §9 (a
/// quarantined failure counted apart from a skip).
#[test]
fn every_failure_is_said_and_a_skip_and_a_quarantine_each_have_their_section() {
    let whole = planned(&Asked::default());
    let directory = std::path::Path::new("/run/ci");
    let mut ended: Vec<Done> = whole.jobs.iter().map(|_| done(Outcome::Passed)).collect();
    ended[1] = done(Outcome::Failed("it ended with status 1".to_owned()));
    ended[3] = done(Outcome::Failed("it ended with status 2".to_owned()));
    let said = failures_of(&whole, &ended, directory);
    assert_eq!(said.len(), 2, "{said:?}");
    for (said, (job, why)) in said.iter().zip([(1, "status 1"), (3, "status 2")]) {
        assert!(
            said.starts_with(&format!(
                "the pipeline failed at {}: it ended with {why}; its log is above, and in \
                 /run/ci; rerun it alone with: cargo xtask {} {}",
                whole.jobs[job].id(),
                whole.tier.verb(),
                whole.jobs[job].stage
            )),
            "{said}"
        );
    }
    ended[1] = done(Outcome::Skipped(vec!["no vale".to_owned()]));
    ended[3] = done(Outcome::Quarantined(vec![
        "a b c: failed 2 of 5 runs".to_owned(),
    ]));
    assert_eq!(failures_of(&whole, &ended, directory), Vec::<String>::new());
    let (summary, skipped, quarantined) = summary_of(&whole, &ended, &[]);
    assert_eq!(skipped, [format!("{}: no vale", whole.jobs[1].stage)]);
    assert_eq!(
        quarantined,
        [format!(
            "{}: a b c: failed 2 of 5 runs",
            whole.jobs[3].stage
        )]
    );
    let text = format!("{summary:?}");
    assert!(text.contains("1 check(s) did not run"), "{text}");
    assert!(
        text.contains("1 test(s) in quarantine failed sometimes"),
        "{text}"
    );
    assert!(text.contains("The commit tier"), "{text}");
    // A run of stages named is titled so.
    let named = planned(&Asked {
        stages: vec![Stage::Commit],
        ..Asked::default()
    });
    let passed: Vec<Done> = named.jobs.iter().map(|_| done(Outcome::Passed)).collect();
    let (summary, skipped, quarantined) = summary_of(&named, &passed, &[]);
    assert!(
        format!("{summary:?}").contains("The stages named"),
        "{summary:?}"
    );
    assert!(skipped.is_empty() && quarantined.is_empty());
}

/// Verifies: REQ-CI-593 (§5d rule 51). Technique: decision table (the
/// jobs passed or signalled, a place unread or none). Oracle:
/// specification -- a place the run could not read for its kept cases
/// fails a run whose jobs all passed (fail closed); a signal is still
/// the run's status.
#[test]
fn a_place_the_run_could_not_read_for_its_kept_cases_fails_it() {
    let output = Output::new(false);
    let directory = std::path::Path::new("/run/ci");
    let whole = planned(&Asked::default());
    let passed: Vec<Done> = whole.jobs.iter().map(|_| done(Outcome::Passed)).collect();
    let unread = ["crates/a/tests: Permission denied (os error 13)".to_owned()];
    let quiet = Said::default();
    let status = |unread: &[String], signal: i32| {
        format!(
            "{:?}",
            summarised(
                &whole,
                (&passed, unread),
                &output,
                (&quiet, signal, Duration::from_mins(4)),
                (directory, &[])
            )
        )
    };
    let code = |code: u8| format!("{:?}", std::process::ExitCode::from(code));
    assert_eq!(status(&[], 0), code(0));
    assert_eq!(status(&unread, 0), code(1));
    assert_eq!(status(&unread, 15), code(143));
}

// Requirement: a run whose driver cannot find its own program, which
// its jobs of its own run as, fails before any job, naming it (review
// finding 7 of 2026-12-23), as the reaper does. Technique: error
// guessing (no /proc in a sandbox). Oracle: the error's words.
#[test]
fn a_driver_that_cannot_find_its_own_program_fails_naming_it() {
    let lost = super::found(Err(std::io::Error::from(std::io::ErrorKind::NotFound)));
    assert_eq!(
        lost.map_err(|error| error.to_string()),
        Err("the driver's own program could not be found (/proc/self/exe)".to_owned())
    );
    let here = std::path::PathBuf::from("/usr/bin/atomos-xtask");
    assert_eq!(super::found(Ok(here.clone())).ok(), Some(here));
}

// Requirement: the driver's own jobs are programs whose status says
// how they came out (crate::run): a pass 0, a failure 1 with its reason
// said, an end the run asked for 128 and its signal. Technique:
// partition over the outcomes. Oracle: the status every job of the run
// is read by (crate::run's outcome of a program).
#[test]
fn a_job_of_the_driver_s_own_ends_with_the_status_of_its_outcome() {
    let output = Output::new(false);
    let code = |code: u8| format!("{:?}", std::process::ExitCode::from(code));
    let status = |outcome: Outcome| format!("{:?}", outcome_said(&output, &outcome, None));
    assert_eq!(status(Outcome::Passed), code(0));
    assert_eq!(
        status(Outcome::Failed(
            "1 finding(s) of the repository's rules".to_owned()
        )),
        code(1)
    );
    assert_eq!(status(Outcome::NotRun), code(1));
    // No signal noted in the test's process: 128 and nought.
    assert_eq!(status(Outcome::Cancelled), code(128));
    // A skip is said where the run asks, as a stage of the shell script
    // says one, a line each; with nowhere to say it, a failure.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let skips = directory.path().join("rules.skips");
    let skipped = Outcome::Skipped(vec!["a page due again".to_owned(), "another".to_owned()]);
    assert_eq!(
        format!("{:?}", outcome_said(&output, &skipped, Some(&skips))),
        code(2)
    );
    assert_eq!(
        std::fs::read_to_string(&skips).expect("said"),
        "a page due again\nanother\n"
    );
    assert_eq!(status(skipped.clone()), code(1));
    assert_eq!(
        format!(
            "{:?}",
            outcome_said(
                &output,
                &skipped,
                Some(&directory.path().join("none/skips"))
            )
        ),
        code(1)
    );
}

// Requirement: a job of the driver's own is told the run it is a job
// of by the run's environment, and runs only within one (decision
// 0200; every job a program). Technique: equivalence partitions (a
// run's variables, one missing, a tier that is none). Oracle: the
// variables the run sets (crate::task's pipeline).
#[test]
fn a_job_of_the_driver_s_own_is_told_its_run_by_the_run_s_environment() {
    let run = |tier: &str, strict: Option<&str>| {
        let (tier, strict) = (tier.to_owned(), strict.map(str::to_owned));
        super::Within::of(move |name| match name {
            "ATOMOS_CI_TIER" => Some(tier.clone().into()),
            "ATOMOS_CI_STRICT" => strict.clone().map(Into::into),
            "ATOMOS_CI_RUN" => Some("/run/1-2".into()),
            _ => None,
        })
    };
    assert_eq!(
        run("feature", Some("1")).expect("within a run"),
        super::Within {
            tier: Tier::Feature,
            strict: true,
            run: std::path::PathBuf::from("/run/1-2"),
            base: None,
        }
    );
    // The base the caller gave the run, which every job inherits.
    let based = super::Within::of(|name| match name {
        "ATOMOS_CI_TIER" => Some("commit".into()),
        "ATOMOS_CI_STRICT" => Some("0".into()),
        "ATOMOS_CI_RUN" => Some("/run/1-2".into()),
        crate::repository::BASE => Some("develop".into()),
        _ => None,
    });
    assert_eq!(
        based.expect("within a run").base.as_deref(),
        Some("develop")
    );
    assert!(!run("commit", Some("0")).expect("within a run").strict);
    let unrun = |within: Result<super::Within, Error>| {
        within.map_err(|error| atomos_error::said(&error)).err()
    };
    assert_eq!(
        unrun(run("commit", None)).as_deref(),
        Some("a job of the driver's own runs within a run, which sets ATOMOS_CI_STRICT")
    );
    assert_eq!(
        unrun(run("nightly", Some("0"))).as_deref(),
        Some("a job of the driver's own runs within a run, which sets ATOMOS_CI_TIER")
    );
    // What is no job of the driver's own is refused, naming itself.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let log = std::fs::File::create(directory.path().join("log")).expect("made");
    let within = run("commit", Some("0")).expect("within a run");
    assert_eq!(
        super::ran(&plan::Work::Format, directory.path(), log, &within),
        Outcome::Failed("Format is no job of the driver's own".to_owned())
    );
    // The budgets' job is the stage's own: in a directory of no list it
    // fails at once, naming the list.
    let log = std::fs::File::create(directory.path().join("budgets")).expect("made");
    let budgets = super::ran(&plan::Work::Budgets, directory.path(), log, &within);
    assert!(
        matches!(&budgets, Outcome::Failed(why) if why.starts_with("budgets: ci/absolute-budgets.tsv could not be read")),
        "{budgets:?}"
    );
}

// Requirement: REQ-CI-607 -- the driver's own program runs the job that
// builds the lists of compromised passwords again. Technique: the one
// partition that needs no cache, a repository without the record.
// Oracle: the job's own refusal, naming the record it reads first.
#[test]
fn the_driver_s_own_program_runs_the_lists_job() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let log = std::fs::File::create(directory.path().join("log")).expect("made");
    let within = super::Within {
        tier: Tier::Release,
        strict: false,
        run: directory.path().join("run"),
        base: None,
    };
    let outcome = super::ran(&plan::Work::PasswordLists, directory.path(), log, &within);
    assert!(
        matches!(&outcome, Outcome::Failed(why)
            if why.starts_with(&format!("{} could not be read", crate::password_lists::RECORD))),
        "{outcome:?}"
    );
}

/// `words` read by `cargo xtask`'s tree, in an environment that sets
/// nothing: the invocation, or the refusal.
fn reading(words: &[&str]) -> Result<atomos_arguments::Invocation, atomos_arguments::Error> {
    let words: Vec<OsString> = words.iter().map(OsString::from).collect();
    match atomos_arguments::read(&grammar::PROGRAM, &words, &Environment::default()) {
        Ok(Read::Run(invocation)) => Ok(invocation),
        Ok(other) => panic!("{words:?} asks no run: {other:?}"),
        Err(error) => Err(error),
    }
}

/// What the tier's verb `words` begin with asks of a run.
fn read(words: &[&str]) -> Result<Asked, Misused> {
    let invocation = reading(words).expect("read by the tree");
    let tier = match invocation.command().name {
        "validate" => Tier::Commit,
        "test" => Tier::Feature,
        "publish" => Tier::Release,
        other => panic!("{other} is no tier's verb"),
    };
    super::asked_of(&invocation, tier).expect("read as declared")
}

/// What `cargo xtask` writes to standard error refusing `words`, and the
/// status it exits with.
fn refusal(words: &[&str]) -> (String, u8) {
    let error = reading(words).expect_err("refused");
    let said = String::from_utf8(error.report(std::ffi::OsStr::new(grammar::NAME))).expect("text");
    (said, error.status)
}

/// Verifies: M3.221, a choice's words taken from the one place its kind is
/// declared (the coordinator's design change of 2026-12-27). Technique:
/// boundary -- no word, one, several. Oracle: specification (each word of
/// the registry a choice of that one word, in the registry's order).
#[test]
fn a_registry_s_words_are_a_choice_word_for_word_in_its_order() {
    static NONE: [&str; 0] = [];
    static ONE: [&str; 1] = ["office-cold"];
    static SEVERAL: [&str; 3] = ["V5", "V6", "V11"];
    assert_eq!(grammar::choices(&NONE), [] as [&[&str]; 0]);
    assert_eq!(grammar::choices(&ONE), [&["office-cold"][..]]);
    assert_eq!(
        grammar::choices(&SEVERAL),
        [&["V5"][..], &["V6"][..], &["V11"][..]]
    );
}

/// Verifies: M3.221, the pipeline's verbs. Technique: partition -- each
/// verb, bare, with its stages, with each flag of a run. Oracle:
/// specification (docs/cli/standard.md: the verb is the tier; the feature
/// tier keeps going asked or not, another tier only where asked).
#[test]
fn each_verb_of_the_pipeline_asks_its_tier() {
    for (verb, tier) in [
        ("validate", Tier::Commit),
        ("test", Tier::Feature),
        ("publish", Tier::Release),
    ] {
        assert_eq!(
            read(&[verb]),
            Ok(Asked {
                keep_going: tier == Tier::Feature,
                tier: Some(tier),
                ..Asked::default()
            }),
            "{verb}"
        );
        assert_eq!(
            read(&[verb, "--strict", "--keep-going", "docs", "lint"]),
            Ok(Asked {
                strict: true,
                keep_going: true,
                tier: Some(tier),
                stages: vec![Stage::Docs, Stage::Lint],
                ..Asked::default()
            }),
            "{verb}"
        );
    }
    let said = reading(&["test", "-n", "docbuild"]).expect("read");
    assert!(said.flag(&grammar::DRY_RUN));
    let said = reading(&["validate", "--dry-run"]).expect("read");
    assert!(said.flag(&grammar::DRY_RUN));
}

/// Verifies: M3.221, one meaning per verb (the coordinator's ruling of
/// 2026-12-27 on the review): a stage named under a verb whose meaning
/// does not hold it is refused, naming the verb that does. Technique:
/// the whole domain, every stage under every verb. Oracle: specification
/// (docs/cli/standard.md: `validate` checks without building anything;
/// the stages' tiers, [`Stage::tiers`]).
#[test]
fn a_stage_is_named_only_under_the_verb_whose_meaning_holds_it() {
    for tier in Tier::ALL {
        for stage in Stage::ALL {
            let said = read(&[tier.verb(), stage.word()]);
            if stage.covered_by(tier) {
                assert!(said.is_ok(), "{} {stage}: {said:?}", tier.verb());
            } else {
                assert_eq!(
                    said,
                    Err(Misused::Uncovered {
                        stage,
                        asked: tier.verb(),
                        verb: stage.covering().verb(),
                    }),
                    "{} {stage}",
                    tier.verb()
                );
            }
        }
    }
    // What validate holds builds nothing; test holds what the feature tier
    // runs and the stages no tier runs; publish what the release tier runs.
    assert_eq!(
        read(&["validate", "clippy"]),
        Err(Misused::Uncovered {
            stage: Stage::Clippy,
            asked: "validate",
            verb: "test"
        })
    );
    assert_eq!(
        Misused::Uncovered {
            stage: Stage::Clippy,
            asked: "validate",
            verb: "test"
        }
        .to_string(),
        "clippy is no stage of validate: it runs under test, as cargo xtask test clippy"
    );
    assert!(read(&["test", "docbuild", "affected"]).is_ok());
    assert!(read(&["test", "fuzz"]).is_ok());
    assert_eq!(
        read(&["test", "effect"]),
        Err(Misused::Uncovered {
            stage: Stage::Effect,
            asked: "test",
            verb: "publish"
        })
    );
    assert!(read(&["publish", "lint", "effect"]).is_ok());
}

/// Verifies: M3.221, the commit stage's input named, never told by its
/// content. Technique: partition -- a message, a range, both, either
/// without the commit stage first. Oracle: specification (the hook's
/// line, CONTRIBUTING §9).
#[test]
fn the_commit_stage_is_handed_a_message_or_a_range_by_name() {
    assert_eq!(
        read(&["validate", "--message", ".git/COMMIT_EDITMSG", "commit"]),
        Ok(Asked {
            tier: Some(Tier::Commit),
            stages: vec![Stage::Commit],
            messages: Messages::File(".git/COMMIT_EDITMSG".into()),
            ..Asked::default()
        })
    );
    assert_eq!(
        read(&["validate", "commit", "--commits", "HEAD~2..HEAD"]),
        Ok(Asked {
            tier: Some(Tier::Commit),
            stages: vec![Stage::Commit],
            messages: Messages::Range("HEAD~2..HEAD".to_owned()),
            ..Asked::default()
        })
    );
    assert_eq!(
        read(&["validate", "--message", "m", "--commits", "HEAD", "commit"]),
        Err(Misused::Both)
    );
    for words in [
        &["validate", "--message", "m"][..],
        &["validate", "--commits", "HEAD", "lint"],
        &["validate", "--message", "m", "lint", "commit"],
    ] {
        assert_eq!(read(words), Err(Misused::Uncommitted), "{words:?}");
    }
    assert_eq!(
        atomos_error::said(&Misused::Uncommitted),
        "--message and --commits are the commit stage's, named first: validate --message \
         <FILE> commit"
    );
}

// Requirement: M0.306, a part is one part of the effect stage, named
// alone. Technique: partition over what `--part` names and its
// boundaries. Oracle: the brief's grammar, `publish --part i/n effect`.
#[test]
fn a_part_is_asked_of_the_effect_stage_alone() {
    let part = |index, count| crate::partition::Part::new(index, count).expect("a part");
    assert_eq!(
        read(&["publish", "--part", "2/2", "effect"]),
        Ok(Asked {
            tier: Some(Tier::Release),
            stages: vec![Stage::Effect],
            part: Some(part(2, 2)),
            ..Asked::default()
        })
    );
    assert_eq!(
        read(&["publish", "-n", "--part", "1/16", "effect"]),
        Ok(Asked {
            tier: Some(Tier::Release),
            stages: vec![Stage::Effect],
            part: Some(part(1, 16)),
            ..Asked::default()
        })
    );
    // The effect stage is the release tier's: `test` holds it not.
    assert_eq!(
        read(&["test", "--part", "1/16", "effect"]),
        Err(Misused::Uncovered {
            stage: Stage::Effect,
            asked: "test",
            verb: "publish",
        })
    );
    // The whole tier, another stage, the effect stage beside another are
    // no part.
    for words in [
        &["publish", "--part", "1/2"][..],
        &["publish", "--part", "1/2", "coverage"],
        &["publish", "--part", "1/2", "effect", "package"],
    ] {
        assert_eq!(read(words), Err(Misused::Parted), "{words:?}");
    }
    assert_eq!(
        atomos_error::said(&Misused::Parted),
        "--part runs a part of the effect stage, named alone: --part 1/2 effect"
    );
    // A part that is none is refused by the reader, in GNU's words.
    let (said, status) = refusal(&["publish", "--part", "3/2", "effect"]);
    assert!(
        said.starts_with("cargo xtask: invalid argument '3/2' for '--part'"),
        "{said}"
    );
    assert_eq!(status, super::USAGE);
}

/// Verifies: M3.221, `--record` in place of `rerun`. Technique: partition
/// -- the run and its test, either alone, `--program` and `--times`
/// without them. Oracle: specification (the relations the tree declares).
#[test]
fn a_test_of_a_record_is_run_again_by_its_run_and_its_name() {
    let said =
        reading(&["test", "--record", "r1", "--only", "a::b", "--times", "3"]).expect("read");
    assert!(said.flag(&grammar::RECORD));
    assert_eq!(
        said.value::<String>(&grammar::ONLY),
        Ok(Some("a::b".to_owned()))
    );
    assert_eq!(
        said.value::<std::num::NonZeroU32>(&grammar::TIMES),
        Ok(std::num::NonZeroU32::new(3))
    );
    for words in [
        &["test", "--record", "r1"][..],
        &["test", "--only", "a::b"],
        &["test", "--times", "2"],
        &["test", "--program", "atomos-ci"],
        &["test", "--record", "r1", "--only", "a::b", "--times", "0"],
        // A run's flags beside the record: a test run again is no run.
        &["test", "-n", "--record", "r1", "--only", "a::b"],
        &["test", "--record", "r1", "--only", "a::b", "--strict"],
        &["test", "--record", "r1", "--only", "a::b", "--keep-going"],
        &["test", "--record", "r1", "--only", "a::b", "--part", "1/2"],
        &[
            "test",
            "--record",
            "r1",
            "--only",
            "a::b",
            "--commits",
            "a..b",
        ],
        &["test", "--record", "r1", "--only", "a::b", "--message", "m"],
    ] {
        let (said, status) = refusal(words);
        assert!(said.starts_with("cargo xtask: "), "{words:?}: {said}");
        assert!(
            said.ends_with("Try 'cargo xtask test --help' for more information.\n"),
            "{words:?}: {said}"
        );
        assert_eq!(status, super::USAGE, "{words:?}");
    }
    // A stage beside the record: refused by the verb, before anything runs.
    let staged = reading(&["test", "--record", "r1", "--only", "a::b", "clippy"]).expect("read");
    assert_eq!(super::rerun_of(&staged), Ok(Err(Misused::Recorded)));
    let asked = super::rerun_of(&said)
        .expect("read as declared")
        .expect("a test again");
    assert_eq!(
        (asked.run.as_str(), asked.test.as_str(), asked.times),
        ("r1", "a::b", 3)
    );
    // The record is the feature tier's: stage 1 and stage 3 take none.
    let (said, _) = refusal(&["validate", "--record", "r1", "--only", "a::b"]);
    assert!(
        said.starts_with("cargo xtask: unrecognized option '--record'"),
        "{said}"
    );
}

/// Verifies: M3.221, `doctor` and `setup` name what to set up for.
/// Technique: partition -- nothing, one stage, a group, a misspelling.
/// Oracle: specification (`ci/tools.tsv`'s stages; Q-318: doctor is
/// setup's look).
#[test]
fn setup_and_doctor_name_what_to_set_up_for() {
    let scope = |words: &[&str]| {
        reading(words)
            .expect("read")
            .value::<crate::tools::Scope>(&grammar::FOR)
            .expect("readable")
            .map(|scope| scope.0)
    };
    assert_eq!(scope(&["setup"]), None);
    assert_eq!(
        scope(&["doctor", "--for", "package"]),
        Some(vec![Stage::Package])
    );
    assert_eq!(
        scope(&["setup", "-n", "--for", "docs,docbuild"]),
        Some(vec![Stage::Docs, Stage::Docbuild])
    );
    let (said, status) = refusal(&["setup", "--for", "pakage"]);
    assert!(
        said.starts_with("cargo xtask: invalid argument 'pakage' for '--for'"),
        "{said}"
    );
    assert_eq!(status, super::USAGE);
    let (said, _) = refusal(&["doctor", "now"]);
    assert_eq!(
        said,
        "cargo xtask: extra operand 'now'\nTry 'cargo xtask doctor --help' for more \
         information.\n"
    );
}

/// `cargo xtask` run in this process with `words` after its name: what it
/// exits with.
fn exits(words: &[&str]) -> ExitCode {
    let mut arguments = vec![OsString::from(grammar::NAME)];
    arguments.extend(words.iter().map(OsString::from));
    super::main(arguments)
}

/// Verifies: M3.221, CLI-041 (review of 2026-12-27, findings 1 and 9).
/// Technique: partition -- the version, a command that answers a JSON
/// document, one that answers none yet, a verb misused each way only the
/// verb sees, a command its module runs, a task of the driver's own that
/// cannot read its history. Oracle: specification (docs/cli/standard.md's
/// statuses: 0 done, 1 failed, 3 the command line wrong; `--json` is every
/// command's flag, so a command that answers no document yet fails, and
/// does not call a line the tree took wrong).
#[test]
fn the_driver_exits_with_what_each_command_line_comes_to() {
    assert_eq!(exits(&["--version"]), ExitCode::SUCCESS);
    assert_eq!(exits(&["stage", "list", "--json"]), ExitCode::SUCCESS);
    assert_ne!(grammar::FAILED.status, super::USAGE);
    assert_eq!(
        exits(&["fold", "verify", "--onto", "HEAD", "block", "--json"]),
        ExitCode::from(grammar::FAILED.status)
    );
    // Misuses only the verb sees: usage errors, before anything runs.
    assert_eq!(
        exits(&["publish", "--part", "1/2", "lint"]),
        ExitCode::from(super::USAGE)
    );
    assert_eq!(
        exits(&["test", "--record", "r1", "--only", "a::b", "clippy"]),
        ExitCode::from(super::USAGE)
    );
    // The move's comparison of two checkouts that are not there fails.
    assert_eq!(
        exits(&[
            "layout",
            "verify",
            "--before",
            "/nonexistent/before",
            "--after",
            "/nonexistent/after",
        ]),
        ExitCode::FAILURE
    );
    // A history that cannot be read -- a directory -- judges nothing: the
    // judge fails before it reads the run's results.
    assert_eq!(
        exits(&[
            "__judge",
            "--history",
            env!("CARGO_MANIFEST_DIR"),
            "--tier",
            "commit"
        ]),
        ExitCode::FAILURE
    );
}

/// Verifies: M3.221 (review of 2026-12-27, finding 1): a misreading is said
/// in one place for every command. Technique: error guessing -- a word the
/// reader refuses, handed past it; an operand the tree requires, taken
/// away. Oracle: specification (`Misread`: the program's fault, never the
/// command line's, which fails with status 1 naming what was misread).
#[test]
fn a_misreading_of_any_command_is_said_by_the_one_dispatch_and_fails() {
    let words: Vec<OsString> = ["__shares", "shares", "run"]
        .iter()
        .map(OsString::from)
        .collect();
    let mut invocation = reading(&["__shares", "shares", "run"]).expect("read");
    // A path is never empty: the reader refuses one.
    *invocation.operands.first_mut().expect("an operand") = OsString::new();
    assert!(
        matches!(
            super::dispatched(&invocation, &words),
            Err(Misread::Unreadable { ref of, .. }) if of == "SHARES"
        ),
        "{:?}",
        super::dispatched(&invocation, &words)
    );
    assert_eq!(super::run_command(&invocation, &words), ExitCode::FAILURE);
    invocation.operands.clear();
    invocation.assigned.clear();
    assert_eq!(
        super::dispatched(&invocation, &words),
        Err(Misread::Absent("SHARES".to_owned()))
    );
    assert_eq!(super::run_command(&invocation, &words), ExitCode::FAILURE);
}

/// Verifies: M3.221, CLI-041: `doctor --json` answers what is lacking, and
/// what cannot be written is said. Technique: partition -- a host lacking
/// everything, a result that serialises, one that does not. Oracle:
/// specification (the envelope of docs/cli/standard.md; status 1 where
/// something is lacking, as `doctor` exits).
#[test]
fn doctor_s_document_fails_where_something_is_lacking_or_cannot_be_written() {
    let invocation = reading(&["doctor", "--json"]).expect("read");
    let bare = crate::tools::Host::default;
    assert_eq!(
        super::set_up(&invocation, true, &Stage::ALL, &bare),
        ExitCode::FAILURE
    );
    let output = Output::new(false);
    assert_eq!(
        super::json_answered(&output, &["lint"], ExitCode::SUCCESS),
        ExitCode::SUCCESS
    );
    // A map whose keys are no strings is no JSON object.
    let unwritable = std::collections::BTreeMap::from([((1_u8, 2_u8), 3_u8)]);
    assert_eq!(
        super::json_answered(&output, &unwritable, ExitCode::SUCCESS),
        ExitCode::FAILURE
    );
}

/// Verifies: M3.221, refusals in GNU's words, each kind once. Technique:
/// partition over the refusal's kinds. Oracle: glibc's `getopt_long` and
/// coreutils' texts, as atomos-arguments words them.
#[test]
fn a_refused_command_line_is_said_in_gnu_s_words() {
    for (words, first) in [
        (&["--fast"][..], "unrecognized option '--fast'"),
        (&["test", "-Q"], "invalid option -- 'Q'"),
        (&["test", "--part"], "option '--part' requires an argument"),
        (
            &["test", "--strict=yes"],
            "option '--strict' doesn't allow an argument",
        ),
        (
            &["test", "lint", "dcos"],
            "invalid argument 'dcos' for 'STAGE'",
        ),
        (&[], "missing command"),
        (&["history", "verify"], "missing history operand"),
        (&["history", "verify", "h.tsv"], "missing option '--tier'"),
    ] {
        let (said, status) = refusal(words);
        assert!(
            said.starts_with(&format!("cargo xtask: {first}")),
            "{words:?}: {said}"
        );
        assert_eq!(status, super::USAGE, "{words:?}");
    }
}

/// The spellings of `cargo xtask` before the command-line standard's
/// grammar (decision 0285): none is read, translated or warned of.
const FORMER: &[&str] = &[
    "ci",
    "ci --fix",
    "ci --plan",
    "ci coverage --write-gaps",
    "rerun",
    "job",
    "judge",
    "deadlines",
    "suites",
    "gating",
    "conservation",
    "shares",
    "programs",
    "parts",
    "recipes",
    "control-groups",
    "adopted",
    "continuous",
    "release request",
    "release sign",
    "judge --replay",
    "deadlines --replay",
    "parts times",
    "parts verdict",
    "suites list",
    "adopted register",
    "adopted compare",
    "fold rows",
    "fold locks",
    "fold numbers",
    "fold check",
    "bless",
    "generate",
    "binding",
    "unicode",
    "features regenerate",
    "features check",
    "setup --check",
    "schedule check",
    "schedule code",
    "release compare",
    "continuous watch",
    "bench",
    "frametrace",
    "hardware",
    "restructure",
    "manual check",
    "manual links",
    "site pin",
    "oracles",
    "wayland update",
    "pdf-lab survey",
    "pdf-lab fill",
    "pdf-lab seeds",
    "verdict",
    "--plan",
    "--tier",
    "--fix",
    "--list",
    "--check",
    "--write-gaps",
];

/// Verifies: M3.221, decision 0082 (as the coordinator ruled on
/// 2026-12-27: before 1.0 no former spelling is read or warned of) -- a
/// former spelling is refused as any unknown word. Technique: the whole
/// list of the spellings the standard's grammar replaced. Oracle:
/// specification (the reader's refusal of what it does not know, in GNU's
/// words, at the usage status, and nothing beside it).
#[test]
fn a_former_spelling_is_refused_as_any_unknown_word() {
    for spelling in FORMER {
        let words: Vec<&str> = spelling.split(' ').collect();
        let (said, status) = refusal(&words);
        assert_eq!(status, super::USAGE, "{spelling}");
        assert!(said.starts_with("cargo xtask: "), "{spelling}: {said}");
        assert!(
            said.ends_with(" for more information.\n"),
            "{spelling}: {said}"
        );
        for warned in ["former", "spelled", "decision 0082"] {
            assert!(!said.contains(warned), "{spelling}: {said}");
        }
    }
    // A former word is refused as a word never spelled is.
    for word in ["rerun", "nonesuch"] {
        let error = reading(&[word]).expect_err(word);
        assert!(
            matches!(
                &error.refusal,
                atomos_arguments::Refusal::UnknownCommand { word: refused, .. }
                    if refused.as_os_str() == std::ffi::OsStr::new(word)
            ),
            "{word}: {:?}",
            error.refusal
        );
    }
}

/// The golden `name` under `tests/golden/<topic>/`, held to `now` by the
/// testkit's one compare-or-bless (`cargo xtask golden regenerate` writes
/// it anew): the diff is then read as the change it is.
fn golden(topic: &str, name: &str, now: &str) {
    let path: std::path::PathBuf = [env!("CARGO_MANIFEST_DIR"), "tests", "golden", topic, name]
        .iter()
        .collect();
    atomos_testkit::golden::held(&path, now);
}

/// Every command of the tree with the commands above it, the root first,
/// depth first in the tree's order.
fn every_path() -> Vec<Vec<&'static atomos_arguments::Command>> {
    fn walk(
        path: &mut Vec<&'static atomos_arguments::Command>,
        found: &mut Vec<Vec<&'static atomos_arguments::Command>>,
    ) {
        found.push(path.clone());
        let below = path.last().map_or(&[][..], |command| command.commands);
        for command in below {
            path.push(command);
            walk(path, found);
            path.pop();
        }
    }
    let mut found = Vec::new();
    walk(&mut vec![grammar::PROGRAM.root], &mut found);
    found
}

/// Verifies: M3.221 (brief: golden help), REQ-CI-28. Technique: syntax,
/// every command of the tree, the hidden ones too. Oracle: approved (the
/// GNU Coding Standards' layout atomos-arguments writes, read in review):
/// a description, a flag or a command dropped from the tree changes its
/// golden.
#[test]
fn the_help_of_every_command_is_its_golden() {
    let mut all = String::new();
    for path in every_path() {
        let words: Vec<&str> = path.iter().skip(1).map(|command| command.name).collect();
        std::fmt::Write::write_fmt(
            &mut all,
            format_args!("==> cargo xtask {} <==\n", words.join(" ")),
        )
        .expect("a String takes the line");
        all.push_str(&atomos_arguments::help(&grammar::PROGRAM, &path));
        all.push('\n');
    }
    golden("help", "xtask.txt", &all);
}

/// Verifies: M3.221, CLI-095. Technique: syntax, the whole tree. Oracle:
/// approved (the surface, read in review as the change to the command
/// line).
#[test]
fn the_surface_of_the_tree_is_its_golden() {
    golden(
        "surface",
        "xtask.txt",
        &atomos_arguments::surface(&grammar::PROGRAM),
    );
}

/// Verifies: M3.221, the tree is whole. Technique: the reader's own
/// checks of a tree. Oracle: atomos-arguments' `faults`.
#[test]
fn the_tree_has_no_fault() {
    assert_eq!(
        atomos_arguments::faults(&grammar::PROGRAM),
        Vec::<String>::new()
    );
}

/// Verifies: REQ-CI-28. Technique: partition. Oracle: specification.
/// §5d: `format` mends the order rules' departures; it takes no stage.
#[test]
fn format_takes_no_stage() {
    assert_eq!(reading(&["format"]).expect("read").command().name, "format");
    let (said, _) = refusal(&["format", "lint"]);
    assert!(
        said.starts_with("cargo xtask: extra operand 'lint'"),
        "{said}"
    );
}

/// Git asked in `root`.
fn git(root: &std::path::Path, arguments: &[&str]) {
    let said = atomos_testkit::run::Run::new("git")
        .args(arguments)
        .current_dir(root)
        .env_remove("GIT_DIR")
        .env_remove("GIT_INDEX_FILE")
        .timeout(atomos_testkit::timeout::Timeout::Start)
        .output()
        .expect("asked");
    assert!(
        said.status.success(),
        "{}",
        String::from_utf8_lossy(&said.stderr)
    );
}

/// Verifies: REQ-CI-28. Technique: partition. Oracle: specification.
/// §5d rules 24 and 25: the fix writes again exactly the files out of
/// order, tracked or not yet, leaves an ordered one and one deleted
/// alone, says what it cannot mend, and fails on a file it cannot read,
/// or cannot open beneath the root through no symbolic link -- a link
/// out of the crates' sources, to one out of order outside the
/// repository, left as it is.
#[test]
fn the_fix_writes_again_only_what_is_out_of_order() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path();
    git(root, &["init", "-q"]);
    let write = |path: &str, text: &[u8]| {
        let at = root.join(path);
        std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
        std::fs::write(at, text).expect("written");
    };
    write(
        "crates/a/src/ordered.rs",
        b"#[derive(Debug, Clone)]\nstruct A;\n",
    );
    write(
        "crates/a/src/tracked.rs",
        b"#[derive(Clone, Debug)]\nstruct B;\n",
    );
    write("crates/a/src/gone.rs", b"struct C;\n");
    git(root, &["add", "."]);
    std::fs::remove_file(root.join("crates/a/src/gone.rs")).expect("removed");
    write(
        "crates/a/src/untracked.rs",
        b"#[derive(PartialEq, Debug)]\nstruct D;\n",
    );
    write("crates/a/src/broken.rs", b"fn (\n");
    write("notes.txt", b"#[derive(Clone, Debug)]\n");
    let (written, unmended) = fixed(root).expect("fixed");
    assert_eq!(
        written,
        ["crates/a/src/tracked.rs", "crates/a/src/untracked.rs"]
    );
    assert_eq!(
        std::fs::read_to_string(root.join("crates/a/src/tracked.rs")).expect("read"),
        "#[derive(Debug, Clone)]\nstruct B;\n"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("crates/a/src/untracked.rs")).expect("read"),
        "#[derive(Debug, PartialEq)]\nstruct D;\n"
    );
    assert!(
        !unmended.is_empty()
            && unmended
                .iter()
                .all(|finding| finding.path == "crates/a/src/broken.rs"),
        "{unmended:?}"
    );
    // Fixed once, nothing is left to write.
    std::fs::remove_file(root.join("crates/a/src/broken.rs")).expect("removed");
    assert_eq!(fixed(root).expect("fixed"), (Vec::new(), Vec::new()));
    // A link the rule does not find, out of the crates' sources: not
    // opened, as no name of a path is followed.
    let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
    let outside = elsewhere.path().join("outside.rs");
    std::fs::write(&outside, b"#[derive(Clone, Debug)]\nstruct E;\n").expect("written");
    std::fs::create_dir(root.join("tools")).expect("made");
    std::os::unix::fs::symlink(&outside, root.join("tools/linked.rs")).expect("linked");
    let refused = fixed(root).expect_err("a link is opened through");
    assert!(
        matches!(&refused, Error::Unread { path, .. } if path.ends_with("tools/linked.rs")),
        "{}",
        atomos_error::said(&refused)
    );
    assert_eq!(
        std::fs::read_to_string(&outside).expect("read"),
        "#[derive(Clone, Debug)]\nstruct E;\n",
        "nothing written through a link"
    );
    std::fs::remove_file(root.join("tools/linked.rs")).expect("removed");
    write("crates/a/src/latin1.rs", b"// caf\xe9\n");
    assert!(matches!(fixed(root), Err(Error::Unread { .. })));
    assert!(fixed(&root.join("nowhere")).is_err());
}

/// Verifies: REQ-OUT-4. Technique: state-transition (no table, the
/// table made, nothing left to make, a file that does not read, a file
/// missing). Oracle: specification -- the fix writes what the files
/// make, once, and fails naming what keeps it from making it.
#[test]
fn the_fix_writes_the_width_table_the_character_database_makes() {
    use atomos_conformance::character_database::{DIRECTORY, FILES, TABLE, generated};
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path();
    git(root, &["init", "-q"]);
    std::fs::create_dir_all(root.join(DIRECTORY)).expect("made");
    std::fs::create_dir_all(root.join(TABLE).parent().expect("a directory")).expect("made");
    let texts = FILES.map(|file| {
        let text = if file == "emoji-data.txt" {
            "# emoji-data.txt\n# Version: 18.0\n2764 ; Emoji\n".to_owned()
        } else {
            format!("# {}-18.0.0.txt\n", file.trim_end_matches(".txt"))
        };
        std::fs::write(root.join(DIRECTORY).join(file), &text).expect("written");
        text
    });
    let (written, unmended) = fixed(root).expect("fixed");
    assert_eq!((written, unmended), (vec![TABLE.to_owned()], Vec::new()));
    assert_eq!(
        std::fs::read_to_string(root.join(TABLE)).expect("read"),
        generated(texts.each_ref().map(String::as_str)).expect("a table")
    );
    assert_eq!(fixed(root).expect("fixed"), (Vec::new(), Vec::new()));
    std::fs::write(root.join(DIRECTORY).join(FILES[1]), "no version\n").expect("written");
    assert!(matches!(fixed(root), Err(Error::Table(_))));
    std::fs::remove_file(root.join(DIRECTORY).join(FILES[1])).expect("removed");
    assert!(matches!(fixed(root), Err(Error::Unread { .. })));
}

/// Verifies: REQ-CI-57. Technique: partition. Oracle: specification.
/// \u{a7}7a rule 17: the fix writes the owner table's entries into
/// `deny.toml` and `clippy.toml` where they are not the table's, leaves
/// the rest of each file as it was, says what it cannot mend, and opens
/// each beneath the root through no symbolic link -- a linked
/// `deny.toml` is refused, and the file it leads to left as it is.
#[test]
fn the_fix_writes_the_owner_table_s_entries_beneath_the_root_alone() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path();
    git(root, &["init", "-q"]);
    let write = |path: &str, text: &[u8]| {
        let at = root.join(path);
        std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
        std::fs::write(at, text).expect("written");
    };
    // The owner table's entries are written where they are not the
    // table's, and the rest of the file is left as it was (§7a rule 17).
    let begin = atomos_conformance::owners::BEGIN;
    let end = atomos_conformance::owners::END;
    write("ci/owners.tsv", b"crate\tzbus\t-\t-\tits own client\n");
    write(
        "deny.toml",
        format!("[bans]\n{begin}\ndeny = []\n{end}\n").as_bytes(),
    );
    let (written, unmended) = fixed(root).expect("fixed");
    assert_eq!(
        (written, unmended),
        (vec!["deny.toml".to_owned()], Vec::new())
    );
    assert_eq!(
        std::fs::read_to_string(root.join("deny.toml")).expect("read"),
        format!(
            "[bans]\n{begin}\ndeny = [\n    {{ crate = \"zbus\", reason = \"its own client\" }},\n]\n{end}\n"
        )
    );
    // A row of the format table out of its form would drop its library's
    // refusal (C-FORMATS-1): it is said, and nothing is written while it is.
    let formats = atomos_conformance::formats::TABLE;
    write(
        formats,
        b"# kind: data\n\
          # columns:\tformat\towner\taccess\tlibraries\tfuzz\t[foreign:]\t[tests:]\t[standard:]\t[versions:]\twhy\n\
          a format\tatomos-a\tsees\tpng\t-\twhy\n",
    );
    let (written, unmended) = fixed(root).expect("fixed");
    assert_eq!(written, Vec::<String>::new());
    assert!(
        !unmended.is_empty() && unmended.iter().all(|finding| finding.path == formats),
        "{unmended:?}"
    );
    std::fs::remove_file(root.join(formats)).expect("removed");
    // A clippy.toml without its region is what the fix cannot mend.
    write("clippy.toml", b"doc-valid-idents = []\n");
    let (written, unmended) = fixed(root).expect("fixed");
    assert_eq!(written, Vec::<String>::new());
    assert_eq!(
        unmended
            .iter()
            .map(|finding| finding.path.as_str())
            .collect::<Vec<_>>(),
        ["clippy.toml"]
    );
    std::fs::remove_file(root.join("clippy.toml")).expect("removed");
    assert_eq!(fixed(root).expect("fixed"), (Vec::new(), Vec::new()));
    std::fs::remove_file(root.join("deny.toml")).expect("removed");
    std::fs::create_dir(root.join("deny.toml")).expect("made");
    assert!(matches!(fixed(root), Err(Error::Unread { .. })));
    std::fs::remove_dir(root.join("deny.toml")).expect("removed");
    // A deny.toml that is a link, to a file outside the repository:
    // refused, and nothing written through it.
    let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
    let outside = elsewhere.path().join("deny.toml");
    let unmended = format!("[bans]\n{begin}\ndeny = []\n{end}\n");
    std::fs::write(&outside, &unmended).expect("written");
    std::os::unix::fs::symlink(&outside, root.join("deny.toml")).expect("linked");
    let refused = fixed(root).expect_err("a link is opened through");
    assert!(
        matches!(&refused, Error::Unread { path, .. } if path.ends_with("deny.toml")),
        "{}",
        atomos_error::said(&refused)
    );
    assert_eq!(
        std::fs::read_to_string(&outside).expect("read"),
        unmended,
        "nothing written through a link"
    );
}

/// A workspace of one crate, `crates/a`, its library `lib`, in a
/// repository of its own at `root` that ignores rustfmt's backups, as
/// atomos's does, every file staged.
fn workspace(root: &std::path::Path, lib: &str) {
    git(root, &["init", "-q"]);
    std::fs::create_dir_all(root.join("crates/a/src")).expect("made");
    std::fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nresolver = \"3\"\nmembers = [\"crates/a\"]\n",
    )
    .expect("written");
    std::fs::write(
        root.join("crates/a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("written");
    std::fs::write(root.join("crates/a/src/lib.rs"), lib).expect("written");
    std::fs::write(root.join(".gitignore"), "*.rs.bk\n").expect("written");
    git(root, &["add", "."]);
}

/// Out of rustfmt's form, and of rule 24's order.
const UNFORMED: &str = "#[derive(Clone, Debug)]\nstruct   S ;\n";

/// Verifies: REQ-CI-28. Technique: breakers, each a symbolic link the
/// working tree holds among a crate's sources whatever its name, red
/// without the fix -- a directory of modules linked out of the
/// repository (`mod part;`), and a file no `.rs` names that a `#[path]`
/// module is, both not yet tracked; one that Git ignores; the tracked
/// link to a Rust file.
/// Oracle: specification -- the fix ends in 1 naming the link, and
/// neither it nor rustfmt, which is not started, writes what the link
/// points at.
#[test]
fn the_fix_writes_through_no_linked_module_and_starts_no_rustfmt() {
    for (lib, link, target) in [
        ("mod part;\n", "part", "mod.rs"),
        (
            "#[path = \"data.txt\"]\nmod data;\n",
            "data.txt",
            "data.txt",
        ),
        ("#[path = \"x.rs.bk\"]\nmod x;\n", "x.rs.bk", "x.rs.bk"),
        ("mod linked;\n", "linked.rs", "linked.rs"),
    ] {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        workspace(root, lib);
        let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
        let outside = elsewhere.path().join(target);
        std::fs::write(&outside, UNFORMED).expect("written");
        let pointed = if target == "mod.rs" {
            elsewhere.path().to_owned()
        } else {
            outside.clone()
        };
        std::os::unix::fs::symlink(&pointed, root.join("crates/a/src").join(link)).expect("linked");
        if link == "linked.rs" {
            git(root, &["add", "."]);
        }
        let ended = fix(root, &Output::new(false));
        assert_eq!(
            std::fs::read_to_string(&outside).expect("read"),
            UNFORMED,
            "nothing written through {link}"
        );
        assert_eq!(
            format!("{ended:?}"),
            format!("{:?}", std::process::ExitCode::FAILURE),
            "{link}"
        );
        let Err(Error::Linked(found)) = fixed(root) else {
            panic!("{link} is no finding");
        };
        assert_eq!(
            found
                .iter()
                .map(|finding| (finding.path.as_str(), finding.rule))
                .collect::<Vec<_>>(),
            [(format!("crates/a/src/{link}").as_str(), "C-UNSAFE-1")]
        );
    }
}

/// Verifies: REQ-CI-28. Technique: equivalence partitioning over where
/// the link stands, a fault each -- a tracked crate's source directory
/// (beneath the crates' place), the crates' place itself, and the
/// directory above the fuzz targets' place -- replaced in the working
/// tree by a link to a directory outside the repository that holds a
/// file out of order. Oracle: specification -- the fix fails naming the
/// link, and writes nothing beneath it.
#[test]
fn the_fix_writes_beneath_no_linked_parent_of_a_tracked_file() {
    for (link, inside) in [
        ("crates/a/src", "lib.rs"),
        ("crates", "a/src/lib.rs"),
        ("fuzz", "targets/x.rs"),
    ] {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        workspace(root, UNFORMED);
        let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
        let outside = elsewhere.path().join(inside);
        std::fs::create_dir_all(outside.parent().expect("in a directory")).expect("made");
        std::fs::write(&outside, UNFORMED).expect("written");
        let replaced = root.join(link);
        if replaced.exists() {
            std::fs::remove_dir_all(&replaced).expect("removed");
        }
        std::os::unix::fs::symlink(elsewhere.path(), &replaced).expect("linked");
        let refused = fixed(root).expect_err("a linked parent");
        assert_eq!(
            atomos_error::said(&refused),
            format!(
                "the working tree holds symbolic links among its Rust, which rustfmt follows to whatever they point at: {link}"
            )
        );
        let ended = fix(root, &Output::new(false));
        assert_eq!(
            format!("{ended:?}"),
            format!("{:?}", std::process::ExitCode::FAILURE),
            "{link}"
        );
        assert_eq!(
            std::fs::read_to_string(&outside).expect("read"),
            UNFORMED,
            "nothing written beneath {link}"
        );
    }
}

/// Every `cargo xtask` command line the documentation shows is one the tree
/// takes (CLI-071 of docs/cli/standard.md, roadmap M3.221): each line of
/// the pages of `docs/` -- but its records, whose commands are what was
/// decided, measured, planned or asked at the time -- of `CONTRIBUTING.md`,
/// `README.md` and `fuzz/README.md`, and every command's examples, read as
/// a shell reads it by the one reader of documented command lines,
/// `atomos_conformance::command_line::shown`, and read by the reader the
/// driver reads its own command line with, `atomos_arguments::read`, over
/// [`PROGRAM`].
mod documented {
    use std::ffi::{OsStr, OsString};
    use std::path::{Path, PathBuf};

    use atomos_arguments::{Command, Environment, Refusal};
    use atomos_conformance::command_line::shown::{Shown, shown_in, shown_on_page};

    use crate::task::grammar::{NAME, PROGRAM};

    /// The pages of the brain, `docs/`, named from the crate as the tests'
    /// affected run (ci/affected.py) reads what a test reads.
    const DOCS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs");

    /// The places of `docs/` that are records -- of a decision, a measurement,
    /// a plan, a question -- and show a command as it was, or as it was to be,
    /// when they were written, as paths from `docs/`.
    const RECORDS: [&str; 4] = ["decisions", "measurements", "planning", "QUESTIONS.md"];

    /// The pages outside `docs/` a contributor reads the tasks from, each
    /// named from the crate, with the name a failure says it by.
    const PAGES: [(&str, &str); 3] = [
        (
            "CONTRIBUTING.md",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../CONTRIBUTING.md"),
        ),
        (
            "README.md",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../README.md"),
        ),
        (
            "fuzz/README.md",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../fuzz/README.md"),
        ),
    ];

    /// The program's words, as a command line names it: `cargo xtask`.
    fn program() -> Vec<&'static str> {
        NAME.split(' ').collect()
    }

    /// Every Markdown page beneath `docs/` but its records, as a path from
    /// `docs/`, in the order of their paths.
    fn pages() -> Vec<PathBuf> {
        let docs = Path::new(DOCS);
        let mut found = Vec::new();
        let mut waiting = vec![docs.to_owned()];
        while let Some(place) = waiting.pop() {
            for entry in std::fs::read_dir(&place).expect("a directory of docs/ is listed") {
                let path = entry.expect("an entry is read").path();
                if path.is_dir() {
                    waiting.push(path);
                } else if path.extension().is_some_and(|ending| ending == "md") {
                    found.push(path.strip_prefix(docs).expect("beneath docs/").to_owned());
                }
            }
        }
        found.retain(|page| !RECORDS.iter().any(|record| page.starts_with(record)));
        found.sort();
        found
    }

    /// Every command `command`, reached by `path`, and the commands beneath it
    /// show as their examples, each at `the examples of <path>:<n>`; and an
    /// example that shows no command of the program, said as wrong.
    fn examples(command: &Command, path: &str, found: &mut Vec<Shown>, wrong: &mut Vec<String>) {
        let program = program();
        for (place, example) in command.examples.iter().enumerate() {
            let at = format!("the examples of `{path}`");
            let shown = shown_in(example.line, &at, place + 1, false, &program);
            if shown.is_empty() {
                wrong.push(format!(
                    "{at}:{}: `{}` is no command line of {NAME}",
                    place + 1,
                    example.line
                ));
            }
            found.extend(shown);
        }
        for beneath in command.commands {
            examples(beneath, &format!("{path} {}", beneath.name), found, wrong);
        }
    }

    /// Why the tree refuses `shown`, or nothing where it takes it: a line
    /// typed whole must be read (to run, to help or to say the version); a
    /// sentence's name of a command may leave out an operand, a command or a
    /// flag the command requires.
    fn refused(shown: &Shown) -> Option<String> {
        let words: Vec<OsString> = shown
            .words
            .iter()
            .skip(program().len())
            .map(OsString::from)
            .collect();
        let Err(error) = atomos_arguments::read(&PROGRAM, &words, &Environment::default()) else {
            return None;
        };
        let named = !shown.whole
            && matches!(
                error.refusal,
                Refusal::MissingOperand(_) | Refusal::MissingCommand | Refusal::Missing(_)
            );
        (!named).then(|| {
            let report = error.report(OsStr::new(NAME));
            format!(
                "{}: `{}` is not a command {NAME} takes: {}",
                shown.at,
                shown.words.join(" "),
                String::from_utf8_lossy(&report)
                    .trim_end()
                    .replace('\n', " ")
            )
        })
    }

    /// Verifies: CLI-071, M3.221. Technique: model check over every documented
    /// command line -- each page's blocks and prose spans, and each command's
    /// examples. Oracle: the tree the driver reads its own command line by --
    /// a line it refuses names a command, a flag or a value `cargo xtask` does
    /// not take (CLI-071); a sentence's name of a command may leave out only
    /// what the command requires.
    #[test]
    fn every_cargo_xtask_line_the_documentation_and_the_examples_show_is_one_the_tree_takes() {
        let program = program();
        let mut shown = Vec::new();
        for page in pages() {
            let text =
                std::fs::read_to_string(Path::new(DOCS).join(&page)).expect("a page is readable");
            let named = format!("docs/{}", page.display());
            shown.extend(shown_on_page(&named, &text, &program));
        }
        for (named, path) in PAGES {
            let text = std::fs::read_to_string(path).expect("a page is readable");
            shown.extend(shown_on_page(named, &text, &program));
        }
        let from_pages = shown.len();
        let mut wrong = Vec::new();
        examples(PROGRAM.root, NAME, &mut shown, &mut wrong);
        wrong.extend(shown.iter().filter_map(refused));
        assert!(from_pages > 0, "no page shows a {NAME} command line");
        assert!(
            wrong.is_empty(),
            "{} of {} command lines are wrong ({from_pages} of the pages):\n{}",
            wrong.len(),
            shown.len(),
            wrong.join("\n")
        );
    }

    /// Verifies: CLI-071, M3.221. Technique: partition over where a page shows
    /// a command of a program of two words -- a block's line behind a prompt,
    /// a prose span -- and over lines of other programs beside them: `cargo
    /// test` and `cargo xtask-other`. Oracle: the `cargo xtask` commands a
    /// reader types or is named, with their words and their lines, and no
    /// other.
    #[test]
    fn the_reader_finds_cargo_xtask_lines_in_blocks_and_prose_and_no_other() {
        let text = "# Tasks\n\nRun `cargo xtask fold merge`, not `cargo test`.\n\n\
                    ```console\n$ cargo test -p atomos-ci\n$ cargo xtask-other check\n\
                    $ cargo xtask golden verify --list a.tsv\n```\n";
        let shown = shown_on_page("CONTRIBUTING.md", text, &program());
        let found: Vec<(&str, String, bool)> = shown
            .iter()
            .map(|one| (one.at.as_str(), one.words.join(" "), one.whole))
            .collect();
        assert_eq!(
            found,
            [
                (
                    "CONTRIBUTING.md:8",
                    "cargo xtask golden verify --list a.tsv".to_owned(),
                    true
                ),
                (
                    "CONTRIBUTING.md:3",
                    "cargo xtask fold merge".to_owned(),
                    false
                ),
            ]
        );
    }

    /// Verifies: CLI-071, M3.221. Technique: decision table over a line typed
    /// whole or named in a sentence, and the tree's answer -- help, the
    /// version, a missing command, a command it does not know. Oracle:
    /// CLI-071 -- a typed line is one the tree reads; a sentence may leave out
    /// what a command requires, and nothing else.
    #[test]
    fn a_typed_line_must_be_read_and_a_named_one_may_leave_out_what_is_required() {
        let line = |words: &str, whole: bool| Shown {
            at: "README.md:1".to_owned(),
            words: words.split(' ').map(str::to_owned).collect(),
            whole,
        };
        for taken in [
            line("cargo xtask --help", true),
            line("cargo xtask --version", true),
            line("cargo xtask", false),
        ] {
            assert_eq!(refused(&taken), None, "{taken:?}");
        }
        for (wrong, why) in [
            (line("cargo xtask", true), "missing command"),
            (line("cargo xtask frobnicate", true), "frobnicate"),
            (line("cargo xtask frobnicate", false), "frobnicate"),
        ] {
            let said = refused(&wrong).expect("refused");
            assert!(
                said.starts_with(&format!(
                    "README.md:1: `{}` is not a command cargo xtask takes: cargo xtask: ",
                    wrong.words.join(" ")
                )) && said.contains(why),
                "{said}"
            );
        }
    }
}
