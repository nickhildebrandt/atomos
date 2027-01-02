// SPDX-License-Identifier: Apache-2.0

//! The tests of `cargo xtask machine`, `trend` and `compositor`: each
//! command read by its tree, and the runs asked of a machine. Apart from
//! the module's code so that each file stays within CONTRIBUTING.md 5d
//! rule 10's 3,000 lines.

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use atomos_arguments::{Asked, Environment, Refusal, Unreadable, Why};
use atomos_task_grammar::hardware::{self, CLAIMS};
use proptest::prelude::*;

use super::remote::Remote;
use super::{
    Error, Fault, MARK, Numbers, QUIET, RESIZE_CLAIMS, Reboot, Run, Task, now, resize_within,
    task_of, within,
};
use crate::continuous::tables::Second;
use crate::task::grammar::PROGRAM;

/// What words after `cargo xtask` come to for a command of `machine`:
/// the task, the module's own refusal, or the tree's.
#[derive(Debug, PartialEq)]
pub(in crate::hardware) enum Read {
    /// The task the handler reads.
    Task(Task),
    /// What the module refuses that the tree cannot say.
    Usage(Error),
    /// What the tree refuses, with the usage status.
    Refused(Refusal),
    /// Help or the version asked: nothing run.
    Answered,
}

/// `words` after `cargo xtask` read by its tree, then by `machine`'s
/// handler.
pub(in crate::hardware) fn read(words: &[&str]) -> Read {
    let given: Vec<OsString> = words.iter().map(OsString::from).collect();
    match atomos_arguments::read(&PROGRAM, &given, &Environment::default()) {
        Ok(Asked::Run(invocation)) => match task_of(&invocation) {
            Ok(task) => Read::Task(task),
            Err(error) => Read::Usage(error),
        },
        Ok(Asked::Help(_) | Asked::Version) => Read::Answered,
        Err(error) => {
            assert_eq!(error.status, 3, "{words:?}");
            Read::Refused(error.refusal)
        }
    }
}

/// `machine verb` with the words of `rest` after them.
fn line(verb: &str, rest: &str) -> Read {
    let mut words = vec!["machine", verb];
    words.extend(rest.split_whitespace());
    read(&words)
}

/// `machine verify` with `words` after it.
fn verify(words: &str) -> Read {
    line("verify", words)
}

/// `machine restart` with `words` after it.
fn restart(words: &str) -> Read {
    line("restart", words)
}

/// Whether `read` is the tree's refusal of an argument.
fn invalid(read: &Read, flag: &str) -> bool {
    matches!(read, Read::Refused(Refusal::InvalidArgument { of, .. }) if of == flag)
}

fn laptop() -> Remote {
    Remote {
        destination: "root@192.0.2.7".to_owned(),
        known_hosts: None,
    }
}

/// A row of a latency claim on `image`, undecided, keeping the
/// evidence `against_within` and `against_above`.
fn latency_row(image: &str, against_within: i64, against_above: i64) -> super::Row {
    use super::record::{Measure, Record, Unit, Verdict};
    let measure = |name: &str, value| Measure {
        name: name.to_owned(),
        value,
        unit: Unit::PerMille,
    };
    super::Row {
        time: "2026-12-24T17:00:00Z".to_owned(),
        machine: "root@192.0.2.7".to_owned(),
        boot: "boot".to_owned(),
        image: Some(image.to_owned()),
        harness: Some("atomos-hardware-harness 0.1.0".to_owned()),
        status: Some(75),
        renderer: "Mesa Intel(R) Graphics (ADL GT2) on /dev/dri/card0, on the GPU".to_owned(),
        record: Record {
            claim: "pointer-latency".to_owned(),
            requirements: Vec::new(),
            verdict: Verdict::Undecided,
            measures: vec![
                measure(super::combined::EVIDENCE_AGAINST_WITHIN, against_within),
                measure(super::combined::EVIDENCE_AGAINST_ABOVE, against_above),
            ],
            evidence: Vec::new(),
        },
    }
}

/// Verifies: REQ-CI-661. Technique: scenario (a first run, a second
/// on the same image, one on another, a trend that does not read).
/// Oracle: specification -- an undecided run ends 75, to be run again;
/// its evidence and the run's before it on the image decide together;
/// a broken trend is said, not read in part.
#[test]
fn a_claim_s_runs_kept_in_the_trend_are_combined_on_their_image() {
    let directory = tempfile::tempdir().expect("a directory");
    let trend = directory.path().join("trend.jsonl");
    let (output, _kept) = atomos_output::Output::kept(false);
    let keep = |row: super::Row| super::kept(row, Some(&trend), "192.0.2.7", &output);
    assert_eq!(keep(latency_row("aaaa", -500, 2_000)), 75);
    assert_eq!(keep(latency_row("bbbb", -500, 2_000)), 75);
    assert_eq!(keep(latency_row("aaaa", -500, 2_000)), 0);
    assert_eq!(keep(latency_row("bbbb", 5_000, -4_000)), 1);
    let rows = std::fs::read_to_string(&trend).expect("the trend");
    assert_eq!(rows.lines().count(), 4);
    std::fs::write(&trend, "not a row\n").expect("written");
    assert_eq!(keep(latency_row("aaaa", 0, 0)), 1);
    assert_eq!(
        std::fs::read_to_string(&trend).expect("the trend"),
        "not a row\n",
        "nothing kept over a trend that does not read"
    );
    assert_eq!(
        Fault::TrendMalformed {
            path: trend.clone(),
            line: 1
        }
        .to_string(),
        format!("line 1 of the trend {} is no row", trend.display())
    );
    let unreadable = directory.path().join("a-directory");
    std::fs::create_dir(&unreadable).expect("made");
    assert_eq!(
        super::kept(
            latency_row("aaaa", 0, 0),
            Some(&unreadable),
            "192.0.2.7",
            &output
        ),
        1
    );
}

/// Verifies: REQ-ARG-3 (decision 0285: no help word, --help every
/// command's). Technique: partition. Oracle: specification.
#[test]
fn help_is_every_commands_and_a_verb_that_is_none_is_refused() {
    for words in [
        &["machine", "--help"][..],
        &["machine", "verify", "--help"][..],
        &["machine", "restart", "--host", "x", "--help"][..],
    ] {
        assert_eq!(read(words), Read::Answered, "{words:?}");
    }
    assert!(matches!(
        read(&["machine", "run"]),
        Read::Refused(Refusal::UnknownCommand { .. })
    ));
    assert_eq!(read(&["machine"]), Read::Refused(Refusal::MissingCommand));
}

/// Verifies: M22.738. Technique: decision-table. Oracle: specification.
///
/// `--app` names the app the at-once claims open, one of the
/// harness's, and is handed to it; no other claim takes it.
#[test]
fn an_at_once_claim_takes_its_app_and_hands_it_on() {
    let Read::Task(Task::Run(run)) =
        verify("typed-at-once --host root@192.0.2.7 --harness /p --app weather")
    else {
        panic!("the run reads");
    };
    assert_eq!(run.claim, "typed-at-once");
    assert_eq!(run.numbers.app, Some("weather"));
    assert_eq!(run.numbers.options(), ["--app", "weather"]);
    assert!(matches!(
        verify("clicked-at-once --host root@192.0.2.7 --harness /p --app clocks"),
        Read::Refused(Refusal::InvalidArgument {
            why: Why::Choices { .. },
            ..
        })
    ));
    assert_eq!(
        verify("overview --host root@192.0.2.7 --harness /p --app files"),
        Read::Usage(Error::AppUntaken("overview"))
    );
}

/// Verifies: REQ-ARG-6, the tree of `cargo xtask machine verify`.
/// Technique: partition (every flag given, every claim, the machine
/// by --host). Oracle: specification (the run as the
/// harness is asked it).
#[test]
fn a_run_names_its_machine_and_one_claim_with_its_numbers() {
    assert_eq!(
        verify(
            "suspend --host root@192.0.2.7 --cycles 5 --seconds 20 \
             --known-hosts /k --harness /p --trend /t --within 90"
        ),
        Read::Task(Task::Run(Run {
            remote: Remote {
                destination: "root@192.0.2.7".to_owned(),
                known_hosts: Some(PathBuf::from("/k")),
            },
            program: PathBuf::from("/p"),
            trend: Some(PathBuf::from("/t")),
            claim: "suspend",
            numbers: Numbers {
                cycles: Some(5),
                seconds: Some(20),
                samples: None,
                app: None,
            },
            within: Some(Duration::from_secs(90)),
        }))
    );
    // Every claim of the one list, and only those: the command line's
    // choice is written from it.
    for claim in CLAIMS {
        assert!(
            matches!(
                verify(&format!("--host laptop --harness /p {claim}")),
                Read::Task(Task::Run(Run { claim: read, .. })) if read == claim
            ),
            "{claim}"
        );
    }
    // A prefix that names one claim alone is the claim (gnulib's
    // argmatch).
    assert!(matches!(
        verify("--host laptop --harness /p touch"),
        Read::Task(Task::Run(Run {
            claim: "touchpad-latency",
            ..
        }))
    ));
}

/// The workspaces' two claims, the slide by a key and the swipe of three
/// fingers (roadmap M22.7, rule R20.3), are asked by their words and act
/// in the person's session, after a quiet seat.
#[test]
fn the_workspaces_claims_are_asked_by_their_words_and_wait_for_quiet() {
    for claim in ["workspace-switch", "workspace-swipe"] {
        assert!(CLAIMS.contains(&claim), "{claim}");
        assert!(super::acts_in_the_session(&[claim]), "{claim}");
        match verify(&format!("--host laptop --harness /p {claim}")) {
            Read::Task(Task::Run(run)) => assert_eq!(run.claim, claim),
            other => panic!("{other:?}"),
        }
    }
}

/// The dmabuf claim (roadmap M22.5) is asked by the harness's word for it
/// and, reading only the Calculator the person opened, neither acts in the
/// session nor starts an app anew.
#[test]
fn the_dmabuf_claim_is_asked_by_its_word_and_starts_nothing() {
    assert!(CLAIMS.contains(&"dmabuf"));
    assert!(!super::acts_in_the_session(&["dmabuf"]));
    assert!(!super::starts_apps_anew(&["dmabuf"]));
    match verify("--host laptop --harness /p dmabuf") {
        Read::Task(Task::Run(run)) => assert_eq!(run.claim, "dmabuf"),
        other => panic!("{other:?}"),
    }
}

/// A resize claim is given its runs at their cost, not two seconds a
/// sample: seventy seconds a run, ten where `--samples` says nothing,
/// and fifteen minutes besides; `--within` still says it alone.
#[test]
fn a_resize_claim_is_given_its_runs_at_their_cost() {
    let given = |words: &str| match verify(words) {
        Read::Task(Task::Run(run)) => run,
        other => panic!("{other:?}"),
    };
    for claim in RESIZE_CLAIMS {
        assert!(CLAIMS.contains(&claim), "{claim}");
        let resize = |words: &str| within(&given(words)).map(|within| within.as_secs());
        // Ten runs of 70 s and fifteen minutes besides.
        assert_eq!(
            resize(&format!("--host laptop --harness /p {claim}")),
            Some(15 * 60 + 10 * 70)
        );
        assert_eq!(
            resize(&format!("--host laptop --harness /p {claim} --samples 30")),
            Some(15 * 60 + 30 * 70)
        );
        assert_eq!(
            resize(&format!("--host laptop --harness /p {claim} --within 90")),
            Some(90)
        );
    }
    let plain = given("--host laptop --harness /p camera");
    assert_eq!(within(&plain), None);
    assert_eq!(
        resize_within(Some(u32::MAX)).as_secs(),
        70 * u64::from(u32::MAX) + 15 * 60
    );
}

/// Verifies: REQ-ARG-6. Technique: partition (a refusal of each kind:
/// a flag missing, an operand missing, extra or of no claim, a flag
/// the command does not take, a number out of its type, a machine SSH
/// would misread). Oracle: specification (GNU's refusals, status 3).
#[test]
fn a_run_that_does_not_read_is_said_why() {
    assert_eq!(
        verify("camera"),
        Read::Refused(Refusal::Missing(vec!["--host".to_owned()]))
    );
    assert_eq!(
        verify("--host laptop camera"),
        Read::Refused(Refusal::Missing(vec!["--harness".to_owned()]))
    );
    assert_eq!(
        verify("--host laptop --harness /p"),
        Read::Refused(Refusal::MissingOperand("CLAIM"))
    );
    assert!(matches!(
        verify("--host laptop --harness /p hibernate"),
        Read::Refused(Refusal::InvalidArgument {
            why: Why::Choices { .. },
            ..
        })
    ));
    assert!(matches!(
        verify("--host laptop --harness /p camera gpu"),
        Read::Refused(Refusal::ExtraOperand(_))
    ));
    assert!(matches!(
        verify("--host laptop --harness /p camera --reason x"),
        Read::Refused(Refusal::Scan(..))
    ));
    assert!(matches!(verify("--host"), Read::Refused(Refusal::Scan(..))));
    assert!(invalid(
        &verify("--host laptop --harness /p camera --cycles 0"),
        "--cycles"
    ));
    assert!(invalid(
        &verify("--host laptop --harness /p camera --samples x"),
        "--samples"
    ));
    for wrong in ["-oProxyCommand=x", "root@", "a/b", "root@..", ".", "a b"] {
        assert!(
            invalid(
                &read(&[
                    "machine",
                    "verify",
                    "--host",
                    wrong,
                    "--harness",
                    "/p",
                    "lid"
                ]),
                "--host"
            ),
            "{wrong}"
        );
    }
}

/// The harness's own bounds and the suspend claim's least sleep,
/// refused before a machine is asked: a number the program would refuse
/// is a usage error here, not a run that fails on the machine.
///
/// Verifies: decision 0263 (the harness's bounds). Technique: boundary
/// values (each most and one above it, the least sleep and one below; a
/// duration's part of a second and its units). Oracle: specification
/// (the harness's `data/bounds`).
#[test]
fn a_run_is_held_to_the_harness_s_bounds_before_a_machine_is_asked() {
    for (option, most) in [
        ("--cycles", 10_000),
        ("--seconds", 86_400),
        ("--samples", 100_000),
    ] {
        let over = most + 1;
        assert!(
            matches!(
                verify(&format!(
                    "--host laptop --harness /p camera {option} {over}"
                )),
                Read::Refused(Refusal::InvalidArgument { ref of, .. }) if of == option
            ),
            "{option} above its most is refused by the reader, in its words"
        );
        assert!(matches!(
            verify(&format!(
                "--host laptop --harness /p camera {option} {most}"
            )),
            Read::Task(_)
        ));
    }
    assert_eq!(
        verify("--host laptop --harness /p suspend --seconds 9"),
        Read::Usage(Error::Short(9))
    );
    assert_eq!(
        Error::Short(2).to_string(),
        "suspend takes --seconds of at least 10, not 2: an alarm that fires before the sleep is entered leaves the machine asleep with nothing to wake it"
    );
    assert!(matches!(
        verify("--host laptop --harness /p suspend --seconds 10"),
        Read::Task(_)
    ));
    assert!(matches!(
        verify("--host laptop --harness /p suspend --seconds 1min"),
        Read::Task(_)
    ));
    assert!(matches!(
        verify("--host laptop --harness /p camera --seconds 1500ms"),
        Read::Refused(Refusal::InvalidArgument { ref of, .. }) if of == "--seconds"
    ));
    assert!(
        matches!(
            verify("--host laptop --harness /p camera --within 0"),
            Read::Refused(Refusal::InvalidArgument { of, .. }) if of == "--within"
        ),
        "no time at all is refused by the reader, as every --within is"
    );
    let week = Error::Bound {
        option: "--within".to_owned(),
        value: "604801".to_owned(),
        why: Unreadable::because("write whole seconds from 1 to 604800, such as 61 or 61s"),
    };
    assert_eq!(
        verify("--host laptop --harness /p camera --within 604801"),
        Read::Usage(week.clone())
    );
    assert_eq!(
        week.to_string(),
        "invalid argument '604801' for '--within': write whole seconds from 1 to 604800, such \
         as 61 or 61s"
    );
    assert!(matches!(
        verify("--host laptop --harness /p camera --within 500ms"),
        Read::Usage(Error::Bound { ref value, .. }) if value == "500ms"
    ));
    assert!(matches!(
        verify("--host laptop --harness /p camera --within 604800"),
        Read::Task(_)
    ));
    assert!(matches!(
        verify("--host laptop --harness /p lid --seconds 2"),
        Read::Task(_)
    ));
}

/// Verifies: REQ-ARG-17. Technique: partition -- every claim the
/// controller asks, the rollback's trial among them, plain and, for the
/// claims that open an app, with each app, and the gestures' script.
/// Oracle: specification (the words the controller writes; the
/// harness's own tests read the golden by its tree).
#[test]
fn every_start_line_of_the_harness_is_held_for_its_tree() {
    let mut starts = Vec::new();
    let apps = |claim: &str| {
        let mut each = vec![None];
        if super::AT_ONCE.contains(&claim) {
            each.extend(atomos_task_grammar::hardware::APPS.map(Some));
        }
        each
    };
    for claim in CLAIMS.into_iter().chain([super::TRIAL]) {
        for app in apps(claim) {
            let numbers = Numbers {
                app,
                ..Numbers::default()
            };
            starts.push(super::started_with(&[claim], &numbers));
        }
    }
    starts.push(super::started_with(
        &["script"],
        &Numbers {
            seconds: Some(60),
            ..Numbers::default()
        },
    ));
    super::held_by_the_harness("claims", &starts);
}

/// Verifies: REQ-ARG-6, the tree of `cargo xtask machine restart`.
/// Technique: partition (every flag, --restore repeated, --within
/// given and left to its default). Oracle: specification.
#[test]
fn a_reboot_names_its_machine_and_why_and_what_it_restores() {
    let mut words = vec![
        "machine",
        "restart",
        "--host",
        "root@192.0.2.7",
        "--within",
        "90",
        "--trend",
        "/t",
        "--known-hosts",
        "/k",
        "--restore",
        "/run/a.conf",
        "--restore",
        "/run/b.conf",
        "--reason",
    ];
    words.push("the GPU's hand fix, a second time");
    assert_eq!(
        read(&words),
        Read::Task(Task::Reboot(Reboot {
            remote: Remote {
                destination: "root@192.0.2.7".to_owned(),
                known_hosts: Some(PathBuf::from("/k")),
            },
            reason: "the GPU's hand fix, a second time".to_owned(),
            trend: Some(PathBuf::from("/t")),
            within: Duration::from_secs(90),
            restore: vec!["/run/a.conf".to_owned(), "/run/b.conf".to_owned()],
            rollback: None,
            rehearsal: false,
        }))
    );
    assert!(matches!(
        restart("-n --host laptop --reason test"),
        Read::Task(Task::Reboot(Reboot {
            rehearsal: true,
            ..
        }))
    ));
    assert!(matches!(
        restart("--host laptop --reason test"),
        Read::Task(Task::Reboot(Reboot { within, .. })) if within == Duration::from_mins(10)
    ));
}

/// Verifies: M3.221 (review of 2026-12-27, finding 1). Technique: error
/// guessing -- a reason that is no text, handed past the reader.
/// Oracle: specification (a misreading is the program's fault, handed
/// to the one dispatch that says it, never a usage error of the line).
#[test]
fn a_misread_word_of_a_machine_s_command_goes_to_the_one_dispatch() {
    use std::os::unix::ffi::OsStrExt;
    let words: Vec<OsString> = ["machine", "restart", "--host", "laptop", "--reason", "x"]
        .iter()
        .map(OsString::from)
        .collect();
    let Ok(Asked::Run(mut invocation)) =
        atomos_arguments::read(&PROGRAM, &words, &Environment::default())
    else {
        panic!("{words:?} is a run");
    };
    let reason = invocation
        .given
        .iter_mut()
        .find(|given| given.flag.long == Some("reason"))
        .expect("--reason given");
    reason.argument = Some(std::ffi::OsStr::from_bytes(b"\xff").to_owned());
    let (output, _kept) = atomos_output::Output::kept(false);
    let ran = super::run(&invocation, &output);
    assert!(
        matches!(ran, Err(crate::task::Misread::Unreadable { .. })),
        "{ran:?}"
    );
}

/// Verifies: REQ-ARG-6. Technique: partition (each refusal of
/// `machine restart`). Oracle: specification.
#[test]
fn a_reboot_that_does_not_read_is_said_why() {
    assert_eq!(
        restart("--host laptop"),
        Read::Refused(Refusal::Missing(vec!["--reason".to_owned()]))
    );
    assert_eq!(
        read(&["machine", "restart", "--host", "laptop", "--reason", " "]),
        Read::Usage(Error::Blank)
    );
    assert_eq!(
        restart("--reason test"),
        Read::Refused(Refusal::Missing(vec!["--host".to_owned()]))
    );
    assert!(matches!(
        restart("--host laptop --reason a camera"),
        Read::Refused(Refusal::ExtraOperand(_))
    ));
    assert!(matches!(
        restart("--host laptop --reason a --cycles 3"),
        Read::Refused(Refusal::Scan(..))
    ));
    // The last one given counts, as in every GNU program.
    assert!(matches!(
        restart("--host a --host b --reason a --reason c"),
        Read::Task(Task::Reboot(Reboot { ref remote, ref reason, .. }))
            if remote.destination == "b" && reason == "c"
    ));
}

/// The controller's bounds are the harness program's own, as the
/// harness keeps them in its `data/bounds`.
#[test]
fn the_bounds_are_the_harness_program_s() {
    let written = include_str!("../../../atomos-hardware-harness/data/bounds");
    let bound = |name: &str| {
        written
            .lines()
            .filter(|line| !line.starts_with('#'))
            .find_map(|line| line.strip_prefix(name)?.strip_prefix('\t'))
            .and_then(|value| value.parse::<u32>().ok())
    };
    let wide = |name: &str| bound(name).map(u64::from);
    assert_eq!(wide("most-cycles"), Some(hardware::MOST_CYCLES));
    assert_eq!(wide("most-seconds"), Some(hardware::MOST_SECONDS));
    assert_eq!(wide("most-samples"), Some(hardware::MOST_SAMPLES));
    assert_eq!(bound("least-sleep"), Some(super::LEAST_SLEEP));
    assert_eq!(bound("idle-seconds"), Some(super::IDLE_SECONDS));
    assert_eq!(bound("idle-blanking"), Some(super::IDLE_BLANKING));
    assert_eq!(bound("idle-settling"), Some(super::IDLE_SETTLING));
    assert_eq!(bound("workload-seconds"), Some(super::WORKLOAD_SECONDS));
}

/// Technique: equivalence classes. Oracle: measurement 0337 -- no look
/// at a resting machine while it rests, and its time its longest wait
/// for blanking with its rest.
#[test]
fn a_resting_claim_is_looked_at_after_its_rest_and_once_a_minute() {
    use super::{
        IDLE_BLANKING, IDLE_SECONDS, IDLE_SETTLING, Looks, POLL, RESTING_GRACE, RESTING_POLL, looks,
    };
    let seconds = |count: u32| Duration::from_secs(u64::from(count));
    let lit = seconds(IDLE_SECONDS + IDLE_SETTLING) + RESTING_POLL;
    assert_eq!(
        looks("idle-lit", &Numbers::default(), None),
        Looks {
            quiet: lit,
            every: RESTING_POLL,
            within: lit + RESTING_GRACE,
        }
    );
    // A blanked run waits for blanking first: no look before the
    // longest wait and its rest have passed.
    let blanked = lit + seconds(IDLE_BLANKING);
    assert_eq!(
        looks("idle-blanked", &Numbers::default(), None).quiet,
        blanked
    );
    let short = Numbers {
        seconds: Some(1),
        ..Numbers::default()
    };
    let given = RESTING_GRACE;
    assert_eq!(
        looks("idle-lit", &short, Some(given)),
        Looks {
            quiet: seconds(1 + IDLE_SETTLING) + RESTING_POLL,
            every: RESTING_POLL,
            within: given,
        }
    );
    // A measured workload is looked at after its time, the settling
    // and its scene's opening: never while it plays.
    let working =
        seconds(super::WORKLOAD_SECONDS + IDLE_SETTLING + super::WORKLOAD_OPENING) + RESTING_POLL;
    for workload in ["typing", "scrolling"] {
        assert_eq!(
            looks(workload, &Numbers::default(), None),
            Looks {
                quiet: working,
                every: RESTING_POLL,
                within: working + RESTING_GRACE,
            }
        );
    }
    assert_eq!(
        looks("power", &short, None),
        Looks {
            quiet: Duration::ZERO,
            every: POLL,
            within: short.within(),
        }
    );
}

/// Verifies: REQ-CI-661 (`trend verify` read by the tree and made).
/// Technique: scenario. Oracle: specification -- both trends by name,
/// and a trend that cannot be read ends the run with its own status.
#[test]
fn a_comparison_is_read_and_made_through_the_command() {
    assert_eq!(
        read(&[
            "trend",
            "verify",
            "--reference",
            "g.jsonl",
            "--candidate",
            "a.jsonl"
        ]),
        Read::Task(Task::Compare(super::compare::Comparison {
            reference: PathBuf::from("g.jsonl"),
            candidate: PathBuf::from("a.jsonl"),
            again: None,
        }))
    );
    let directory = tempfile::tempdir().expect("a directory");
    let missing = directory.path().join("none.jsonl");
    let missing = missing.to_str().expect("a UTF-8 path");
    let given: Vec<OsString> = [
        "trend",
        "verify",
        "--reference",
        missing,
        "--candidate",
        missing,
    ]
    .into_iter()
    .map(OsString::from)
    .collect();
    let Ok(Asked::Run(invocation)) =
        atomos_arguments::read(&PROGRAM, &given, &Environment::default())
    else {
        panic!("trend verify is read");
    };
    let (output, kept) = atomos_output::Output::kept(false);
    assert_eq!(
        super::run(&invocation, &output).map(|status| format!("{status:?}")),
        Ok(format!(
            "{:?}",
            std::process::ExitCode::from(super::compare::UNREAD)
        ))
    );
    assert!(
        kept.status().contains(&format!(
            "error: {missing} could not be read: No such file or directory (os error 2)\n"
        )),
        "{}",
        kept.status()
    );
}

/// Verifies: REQ-ARG-6 (a flag only with another, both ways).
/// Technique: decision table (--rollback by --harness). Oracle:
/// specification.
#[test]
fn a_rollback_names_the_program_that_arms_and_judges_its_trial() {
    assert!(matches!(
        restart("--host laptop --reason trial --rollback --harness /p"),
        Read::Task(Task::Reboot(Reboot { rollback: Some(ref program), within, .. }))
            if *program == std::path::Path::new("/p") && within == Duration::from_mins(15)
    ));
    assert_eq!(
        restart("--host laptop --reason trial --rollback"),
        Read::Refused(Refusal::Requires(
            "--rollback".to_owned(),
            "--harness".to_owned()
        ))
    );
    assert_eq!(
        restart("--host laptop --reason trial --harness /p"),
        Read::Refused(Refusal::Requires(
            "--harness".to_owned(),
            "--rollback".to_owned()
        ))
    );
    assert!(matches!(
        restart("--host laptop --reason trial --rollback --rollback --harness /p"),
        Read::Task(Task::Reboot(Reboot {
            rollback: Some(_),
            ..
        }))
    ));
}

#[test]
fn a_rollback_holds_only_where_the_machine_came_back_and_its_trial_was_judged_held() {
    use super::joined;
    use super::record::Verdict;
    assert_eq!(joined(Verdict::Held, Verdict::Held), Verdict::Held);
    assert_eq!(joined(Verdict::Failed, Verdict::Held), Verdict::Failed);
    assert_eq!(joined(Verdict::Held, Verdict::Failed), Verdict::Failed);
    assert_eq!(joined(Verdict::Held, Verdict::Unmet), Verdict::Failed);
    assert_eq!(joined(Verdict::Held, Verdict::Invalid), Verdict::Invalid);
    assert_eq!(joined(Verdict::Failed, Verdict::Invalid), Verdict::Failed);
}

/// Verifies: decision 0263 (only runtime files restored). Technique:
/// partition (a relative path, another file system, /run/ itself, a
/// way out by ..), error guessing. Oracle: specification.
#[test]
fn only_a_runtime_file_is_restored() {
    for wrong in [
        "run/a.conf",
        "/boot/efi/EFI/a.efi",
        "/run/",
        "/run/../etc/a",
        "/run/a/../../b",
        "/run/a\nb",
    ] {
        let refused = read(&[
            "machine",
            "restart",
            "--host",
            "laptop",
            "--reason",
            "a",
            "--restore",
            wrong,
        ]);
        assert!(invalid(&refused, "--restore"), "{wrong:?}: {refused:?}");
    }
}

#[test]
fn a_claim_s_numbers_go_on_as_the_harness_s_options_and_size_its_time() {
    let numbers = Numbers {
        cycles: Some(200),
        seconds: Some(15),
        samples: None,
        app: None,
    };
    assert_eq!(numbers.options(), ["--cycles", "200", "--seconds", "15"]);
    assert_eq!(numbers.within(), Duration::from_mins(10 + 200 * 75 / 60));
    assert_eq!(Numbers::default().options(), Vec::<String>::new());
    // Three cycles of sixty seconds where none are named: the suspend
    // claim's own default, which covers idle-memory's 300 s at rest
    // and the ten minutes every claim is given beside it.
    assert_eq!(Numbers::default().within(), Duration::from_mins(16));
    let sampled = Numbers {
        samples: Some(100),
        ..Numbers::default()
    };
    assert_eq!(sampled.within(), Duration::from_secs(1160));
    // `machine verify suspend --seconds 600`: three cycles of ten
    // minutes and more.
    let long = Numbers {
        seconds: Some(600),
        ..Numbers::default()
    };
    assert_eq!(long.within(), Duration::from_mins(43));
    let most = Numbers {
        cycles: Some(u32::MAX),
        seconds: Some(u32::MAX),
        samples: Some(u32::MAX),
        app: None,
    };
    assert_eq!(most.within(), Duration::from_secs(u64::MAX));
    // Every start app-memory's series may take, and no more than its
    // most; another claim as it was.
    // 600 s, and 30 s for each of eighteen series' forty-five starts.
    assert_eq!(
        Numbers::default().within_for("app-memory").as_secs(),
        600 + 18 * 45 * 30
    );
    assert_eq!(sampled.within_for("app-memory").as_secs(), 24_900);
    let few = Numbers {
        samples: Some(3),
        ..Numbers::default()
    };
    // Fewer than rule 45's first look are raised to it.
    assert_eq!(few.within_for("app-memory").as_secs(), 600 + 18 * 15 * 30);
    // app-starts: 600 s, and 20 s for each of eighteen series' starts,
    // twice the fifteen it counts by default or the three asked, never
    // more than forty-five.
    assert_eq!(
        Numbers::default().within_for("app-starts").as_secs(),
        600 + 18 * 2 * 15 * 20
    );
    assert_eq!(
        few.within_for("app-starts").as_secs(),
        600 + 18 * 2 * 3 * 20
    );
    assert_eq!(
        sampled.within_for("app-starts").as_secs(),
        600 + 18 * 2 * 45 * 20
    );
    assert_eq!(
        sampled.within_for("app-starts-uncached"),
        sampled.within_for("app-starts")
    );
    // app-searches: 600 s, and 20 s for each of five apps' starts, twice
    // the five it counts by default or the three asked, never more than
    // fifteen.
    assert_eq!(
        Numbers::default().within_for("app-searches").as_secs(),
        600 + 5 * 2 * 5 * 20
    );
    assert_eq!(
        few.within_for("app-searches").as_secs(),
        600 + 5 * 2 * 3 * 20
    );
    assert_eq!(
        sampled.within_for("app-searches").as_secs(),
        600 + 5 * 2 * 15 * 20
    );
    assert_eq!(long.within_for("suspend"), long.within());
}

/// The mark, the wait and which claims act in the session or start the
/// apps anew are the harness program's own, as its `data/guards` says
/// them; what starts the apps anew is asked of a test machine alone,
/// and what acts in the session is given the wait for a quiet seat on
/// top of its time, named or sized.
#[test]
fn what_starts_the_apps_is_for_a_marked_machine_and_what_acts_waits_for_quiet() {
    let written = include_str!("../../../atomos-hardware-harness/data/guards");
    let value = |name: &str| {
        written
            .lines()
            .filter(|line| !line.starts_with('#'))
            .find_map(|line| line.strip_prefix(name)?.strip_prefix('\t'))
    };
    assert_eq!(value("mark"), Some(MARK));
    assert_eq!(
        value("quiet-minutes").and_then(|minutes| minutes.parse::<u64>().ok()),
        Some(QUIET.as_secs() / 60)
    );
    // Each claim by its word, and `capture frames` as its record names
    // it.
    let words = |held: fn(&[&str]) -> bool| {
        CLAIMS
            .into_iter()
            .filter(|claim| held(&[claim]))
            .map(str::to_owned)
            .chain(
                atomos_task_grammar::hardware::TOPICS
                    .into_iter()
                    .filter(|topic| held(&["capture", topic]))
                    .map(|topic| format!("capture-{topic}")),
            )
            .collect::<Vec<_>>()
            .join(" ")
    };
    assert_eq!(
        value("acting").map(str::to_owned),
        Some(words(super::acts_in_the_session))
    );
    assert_eq!(
        value("restarting").map(str::to_owned),
        Some(words(super::starts_apps_anew))
    );
    // Sixteen minutes of no numbers, and the thirty of a quiet seat.
    let sized = Numbers::default().within();
    assert_eq!(
        super::given(&["app-motion"], sized),
        Duration::from_mins(46)
    );
    assert_eq!(super::given(&["power"], sized), Duration::from_mins(16));
    let named = Duration::from_secs(90);
    assert_eq!(super::given(&["app-motion"], named), named + QUIET);
    assert_eq!(super::given(&["power"], named), named);
    let unmarked = Fault::Unmarked {
        machine: laptop().destination,
        asked: "capture frames".to_owned(),
    };
    assert_eq!(unmarked.status(), 2);
    // The look at the mark: held where it is there, refused where
    // `test` says it is not, and a look that failed said as it failed;
    // the claims that start no app are not looked for (the run's own
    // test, atomos-xtask's tests/hardware.rs).
    let refused = |status| Fault::Refused {
        machine: laptop().destination,
        command: format!("test -e {MARK}"),
        status,
        said: String::new(),
    };
    let machine = laptop().destination;
    assert!(super::held_to_the_mark(&["app-motion"], &machine, Ok(Vec::new())).is_ok());
    assert!(matches!(
        super::held_to_the_mark(&["capture", "frames"], &machine, Err(refused(1))),
        Err(Fault::Unmarked { .. })
    ));
    assert!(matches!(
        super::held_to_the_mark(&["click-after-drag"], &machine, Err(refused(255))),
        Err(Fault::Refused { status: 255, .. })
    ));

    assert_eq!(
        atomos_error::said(&unmarked),
        "root@192.0.2.7 carries no test machine's mark, /var/lib/atomos-hardware-harness/test-machine: capture frames starts its person's apps anew, which loses what is unsaved in them, and is asked of a test machine alone"
    );
}

#[test]
fn only_an_unreachable_machine_is_run_again() {
    let unreachable = Fault::Unreachable {
        machine: laptop().destination,
        said: "Connection timed out".to_owned(),
    };
    assert_eq!(unreachable.status(), 75);
    let homeless = Fault::Homeless(atomos_directories::Error::Homeless(
        atomos_directories::Base::State,
    ));
    assert_eq!(homeless.status(), 1);
    assert_eq!(
        unreachable.to_string(),
        "root@192.0.2.7 could not be reached: Connection timed out"
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-ARG-6. Technique: property (any words after
    /// `machine verify`). Oracle: specification (a run read names a
    /// claim the harness asks, and a machine SSH takes for none of
    /// its options).
    #[test]
    fn a_run_read_from_any_words_names_a_claim_the_harness_asks(
        line in proptest::collection::vec("[a-z0-9@./-]{0,14}", 0..8)
    ) {
        let mut words = vec!["machine", "verify"];
        words.extend(line.iter().map(String::as_str));
        if let Read::Task(Task::Run(run)) = read(&words) {
            prop_assert!(CLAIMS.contains(&run.claim));
            prop_assert!(!run.remote.destination.starts_with('-'));
        }
    }
}

/// Verifies: REQ-CI-6090. Technique: property. Oracle: relation (the
/// clock read before and after). The time a trend's row is written with
/// is a second of UTC as the CI writes one, read back as itself, no
/// earlier than the second the clock was in before and no later than
/// the one after.
#[test]
fn a_row_s_time_is_the_second_the_clock_is_in() {
    let before = Second::now();
    let written = now();
    let after = Second::now();
    let read = Second::read(&written).expect("a second as the CI writes one");
    assert!(before <= read && read <= after, "{written}");
}
