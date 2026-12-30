// SPDX-License-Identifier: Apache-2.0

//! The bench run end to end on two planted versions of `atomos`, a
//! shell script each that builds nothing, writes a timeline and sleeps
//! as long as it is told: the comparison's verdicts, its files and its
//! exit status held to the bench's definitions (roadmap M15.49).

#![cfg(test)]

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_arguments::{Asked as Read, Environment, Refusal, Why};
use atomos_output::Output;

use super::{Asked, Error, Misused, Task, drawn, task_of};
use crate::task::grammar::PROGRAM;

/// `words` after `cargo xtask`, as its tree reads them and the bench runs
/// them, said on `output`, a count's instructions counted by `valgrind`:
/// the status, the usage status for a refusal of the tree's.
pub(in crate::bench) fn ran_with(words: &[String], output: &Output, valgrind: &Path) -> ExitCode {
    let words: Vec<OsString> = words.iter().map(OsString::from).collect();
    match atomos_arguments::read(&PROGRAM, &words, &Environment::default()) {
        Ok(Read::Run(invocation)) => super::run_with(&invocation, output, valgrind)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        Ok(Read::Help(_) | Read::Version) => ExitCode::SUCCESS,
        Err(error) => ExitCode::from(error.status),
    }
}

/// [`ran_with`], a count's instructions counted by Valgrind where the
/// hosts' tools install it.
pub(in crate::bench) fn ran(words: &[String], output: &Output) -> ExitCode {
    ran_with(words, output, Path::new(super::instructions::VALGRIND))
}

/// What `line`'s words after `cargo xtask` come to: the bench's task, its
/// own refusal, or the tree's.
pub(in crate::bench) fn read(line: &str) -> Result<Result<Task, Misused>, Refusal> {
    let words: Vec<OsString> = line.split_whitespace().map(OsString::from).collect();
    match atomos_arguments::read(&PROGRAM, &words, &Environment::default()) {
        Ok(Read::Run(invocation)) => Ok(task_of(&invocation)),
        Ok(other) => panic!("{line}: {other:?}"),
        Err(error) => {
            assert_eq!(error.status, 3, "{line}");
            Err(error.refusal)
        }
    }
}

/// What `scenario verify` with `line`'s words after it comes to: the
/// comparison asked, the bench's own refusal, or the tree's.
fn measured(line: &str) -> Result<Result<Asked, Misused>, Refusal> {
    read(&format!("scenario verify {line}")).map(|task| {
        task.map(|task| match task {
            Task::Run(asked) => asked,
            other => panic!("{line}: {other:?}"),
        })
    })
}

/// A run's passphrase is 39 decimal digits, two runs' are two, and a
/// draw the kernel refused is said with its answer beneath.
#[test]
fn a_passphrase_is_39_digits_drawn_anew_for_every_run() {
    let (one, two) = (drawn().expect("drawn"), drawn().expect("drawn"));
    for passphrase in [&one, &two] {
        assert_eq!(passphrase.len(), 39, "{passphrase}");
        assert!(passphrase.bytes().all(|byte| byte.is_ascii_digit()));
    }
    assert_ne!(one, two);
    let refused = Error::Undrawn(atomos_syscall_process::Errno::NOSYS);
    assert_eq!(
        atomos_error::said(&refused),
        format!(
            "the kernel's randomness could not be drawn for the run's passphrase: {}",
            std::io::Error::from(atomos_syscall_process::Errno::NOSYS)
        )
    );
}

/// Requirement: a version whose programs are not built is named with
/// where they were looked for and the one command that builds them
/// (decision 0318). Technique: a checkout with no target. Oracle:
/// `atomos_programs::BUILT_BY`.
#[test]
fn a_version_not_built_is_said_with_the_command_that_builds_it() {
    let checkout = tempfile::tempdir().expect("a directory of the test's own");
    let refused = super::arm("before", checkout.path(), checkout.path())
        .err()
        .expect("not built");
    assert_eq!(
        atomos_error::said(&refused),
        format!(
            "{} is not there: the before version's programs are built as a release builds \
             them, into its checkout's target/release (the effect stage, or `{}`)",
            checkout.path().join("target/release/atomos").display(),
            atomos_programs::BUILT_BY
        )
    );
}

/// A planted `atomos`'s timeline: one step of the fetch phase.
const TIMED: &str = r#"printf '[\n{"name":"Read package indexes","cat":"fetch","ph":"X","ts":0,"dur":%s,"pid":1,"tid":1,"args":{"route":"Build kiosk01","outcome":"ran"}}' 1000 > "$ATOMOS_TIMINGS""#;

/// A timeline of two steps, the second's result the cache's.
const CACHED: &str = r#"printf '[\n{"name":"Read package indexes","cat":"fetch","ph":"X","ts":0,"dur":1000,"pid":1,"tid":1,"args":{"route":"Build kiosk01","outcome":"ran"}},\n{"name":"Install packages","cat":"step","ph":"X","ts":1000,"dur":10,"pid":1,"tid":1,"args":{"route":"Build kiosk01","outcome":"cached","module":"kiosk"}}' > "$ATOMOS_TIMINGS""#;

/// A timeline cut off inside its first event.
const UNREADABLE: &str = r#"printf '[\n{' > "$ATOMOS_TIMINGS""#;

/// Every place of the cache a build makes.
const PLACES: &str = r#"mkdir -p "$cache/steps" "$cache/recipes" "$cache/packages" "$cache/blobs""#;

/// A planted version of `atomos`: shell commands that write its
/// timeline, make its cache's places, and end it. Each run's arguments
/// are kept in its project's `asked.log`.
#[derive(Clone)]
struct Planted {
    /// Writes the timeline.
    timed: String,
    /// Makes the cache's places.
    made: String,
    /// Ends it.
    then: String,
    /// The shift its table holds every wall time to, an A/B regression;
    /// none where it keeps the repository's rows, which count the wall time
    /// with its gate off.
    wall: Option<String>,
}

impl Planted {
    /// One that sleeps `sleep` seconds and exits `status`.
    fn new(sleep: &str, status: u8) -> Self {
        Self {
            timed: TIMED.to_owned(),
            made: PLACES.to_owned(),
            then: format!("sleep {sleep}; exit {status}"),
            wall: None,
        }
    }

    /// Its table holding every wall time to `shift`, a gate.
    fn walled(mut self, shift: &str) -> Self {
        self.wall = Some(shift.to_owned());
        self
    }

    /// Its timeline written by `timed` instead.
    fn timed(mut self, timed: &str) -> Self {
        self.timed = timed.to_owned();
        self
    }

    /// Its places made by `made` instead.
    fn made(mut self, made: &str) -> Self {
        self.made = made.to_owned();
        self
    }

    /// Ended by `then` instead.
    fn then(mut self, then: &str) -> Self {
        self.then = then.to_owned();
        self
    }

    /// Answering as [`OPERATED`] first, as a project that needs an
    /// operator is asked.
    fn operated(mut self) -> Self {
        self.timed = format!("{OPERATED}\n{}", self.timed);
        self
    }

    /// Keeping a processor busy for `count` turns of a loop before it
    /// ends: some fifty thousand a hundredth of a second, the kernel's
    /// tick.
    fn busy(mut self, count: u32) -> Self {
        self.then = format!(
            "i=0; while [ $i -lt {count} ]; do i=$((i + 1)); done; {}",
            self.then
        );
        self
    }

    /// Its checkout in `root`: its `atomos`, and the lobby's project.
    fn checkout(&self, root: &Path) -> PathBuf {
        let programs = root.join("target/release");
        std::fs::create_dir_all(&programs).expect("made");
        atomos_testkit::executable::write(
            programs.join("atomos"),
            format!(
                "#!/bin/sh\n\
                     verb=$1; printf '%s\\n' \"$*\" >> asked.log\n\
                     cache=; while [ $# -gt 0 ]; do [ \"$1\" = --cache ] && cache=$2; shift; done\n\
                     {}\n{}\n{}\n",
                self.timed, self.made, self.then
            ),
            0o755,
        );
        // The repository's own table of budgets, every scenario's
        // shifts, which the candidate is judged by -- its wall times'
        // made gates held to the planted version's own shift, where it
        // has one.
        std::fs::create_dir_all(root.join("ci")).expect("made");
        let table =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/budgets.tsv"))
                .expect("the repository's table of budgets");
        let walled: Vec<String> = table
            .lines()
            .map(|line| {
                let mut columns: Vec<&str> = line.split('\t').collect();
                if let Some(wall) = &self.wall
                    && columns.get(2) == Some(&"wall-seconds")
                    && columns.get(7).is_some_and(|instrument| instrument.starts_with("bench:"))
                {
                    columns[4] = "ab-regression";
                    columns[5] = wall;
                    columns[10] = "crates/atomos-ci/src/bench/tests.rs::a_candidate_whose_run_waits_longer_fails_by_its_wall_time_once_measured_again";
                }
                if let Some((_, bound)) = COUNTED.iter().find(|(row, _)| columns.first() == Some(row)) {
                    columns[5] = bound;
                }
                columns.join("\t")
            })
            .collect();
        std::fs::write(
            root.join(atomos_conformance::budgets::LIST),
            walled.join("\n") + "\n",
        )
        .expect("the table of budgets written");
        // The release tool whose engine the candidate's instructions are
        // counted on too, where every scenario is asked: the stand-in
        // Valgrind runs nothing, and says the same count for any number of
        // renders, nought a render.
        std::fs::write(root.join(super::engine::PROGRAM), "").expect("written");
        // The schema's reference project, which the candidate's
        // instructions are counted over where every scenario is asked, and
        // over it grown by desks, copies of its class of them.
        let reference = root.join(super::instructions::PROJECT);
        std::fs::create_dir_all(&reference).expect("made");
        std::fs::write(
            reference.join("atomos.project.yaml"),
            "name: reference\nmachines:\n  - name: desk\n    instances: many\n",
        )
        .expect("written");
        let project = root.join("examples/lobby");
        std::fs::create_dir_all(&project).expect("made");
        std::fs::write(project.join("atomos.project.yaml"), "name: lobby\n").expect("written");
        std::fs::write(project.join("kiosk01.atomos.yaml"), "description: kiosk\n")
            .expect("written");
        root.to_owned()
    }
}

/// The bounds the planted checkouts' rows of the count hold
/// ([`Planted::checkout`]), whatever the repository's own rows say: the
/// reference's count, the grown reference's, and what a machine more
/// costs, (1,640,000 - 1,000,000) / 64 = 10,000; and the bytes the grown
/// reference holds at once, the 1,000 the stand-in for DHAT says -- so that
/// a count at each bound is held by every row and followed by it.
const COUNTED: [(&str, &str); 4] = [
    (super::instructions::ROW, "<= 1000000"),
    (super::instructions::MANY_ROW, "<= 1640000"),
    (super::instructions::MACHINE_ROW, "<= 10000"),
    (super::instructions::PEAK_ROW, "<= 1000"),
];

/// The bench run as a person runs it: its status, and the files it
/// wrote, by name -- the candidate's instructions, where they are counted,
/// at its row's bound, which holds them and follows them; 1 where the
/// candidate plants no row.
fn benched(asked: &Asked) -> (u8, impl Fn(&str) -> String + use<>) {
    let table = asked.candidate.join(atomos_conformance::budgets::LIST);
    let [count, grown] = [super::instructions::ROW, super::instructions::MANY_ROW]
        .map(|row| super::instructions::bound(&table, row).unwrap_or(1));
    let (status, file, _) = benched_counting(asked, (count, grown));
    (status, file)
}

/// A stand-in for Valgrind beside the checkout `beside`: it runs nothing,
/// and says `count` instructions in the file `--callgrind-out-file=` names,
/// `many` where it is asked of the reference grown by desks; asked for
/// DHAT, 1,000 bytes held at once, as its summary says them.
fn valgrind(beside: &Path, (count, many): (u64, u64)) -> PathBuf {
    let path = beside.with_extension(format!("valgrind-{count}-{many}"));
    atomos_testkit::executable::write(
        &path,
        format!(
            "#!/bin/sh\n[ \"$1\" != --tool=dhat ] || {{ echo '==1== At t-gmax: 1,000 bytes in 1 blocks' >&2; exit 0; }}\n\
             case \"$5\" in */{}) n={many} ;; *) n={count} ;; esac\n\
             printf 'summary: %s\\n' \"$n\" > \"${{2#--callgrind-out-file=}}\"\n",
            super::instructions::MANY
        ),
        0o755,
    );
    path
}

/// [`benched`], the candidate's instructions, where they are counted,
/// `count` over the reference and `many` over it grown by desks; and every
/// line of status the bench said.
pub(in crate::bench) fn benched_counting(
    asked: &Asked,
    (count, many): (u64, u64),
) -> (u8, impl Fn(&str) -> String + use<>, String) {
    let arguments: Vec<String> = [
        "scenario",
        "verify",
        "--before",
        &asked.before.display().to_string(),
        "--candidate",
        &asked.candidate.display().to_string(),
        "--into",
        &asked.into.display().to_string(),
        "--rounds",
        &asked.rounds.to_string(),
        "--warm-rounds",
        &asked.warm_rounds.to_string(),
        "--seed-room",
        &(asked.seed_room / super::GIB).to_string(),
    ]
    .iter()
    .map(|word| (*word).to_owned())
    .chain(
        asked
            .scenarios
            .iter()
            .flat_map(|name| ["--scenario".to_owned(), name.clone()]),
    )
    .collect();
    let into = asked.into.clone();
    let valgrind = valgrind(&asked.candidate, (count, many));
    // What the bench says, kept: the test reads what it wrote and said.
    let (output, kept) = atomos_output::Output::kept(false);
    (
        status(ran_with(&arguments, &output, &valgrind)),
        move |name: &str| std::fs::read_to_string(into.join(name)).unwrap_or_default(),
        kept.status(),
    )
}

/// An exit code as its number.
fn status(code: std::process::ExitCode) -> u8 {
    [0, 1, 3, crate::task::INCOMPLETE]
        .into_iter()
        .find(|status| code == std::process::ExitCode::from(*status))
        .expect("one of the bench's statuses")
}

/// What the bench is asked in a test: `before` against `candidate`, the
/// `scenarios` named, written under `root`, six rounds of each; the count's
/// test in `instructions` asks the same.
pub(in crate::bench) fn asked(
    root: &Path,
    (before, candidate): (&Path, &Path),
    scenarios: &[&str],
) -> Asked {
    Asked {
        before: before.to_owned(),
        candidate: candidate.to_owned(),
        into: root.join("into"),
        deadline: super::DEADLINE,
        rounds: 6,
        warm_rounds: 6,
        scenarios: scenarios.iter().map(|name| (*name).to_owned()).collect(),
        seed_room: 0,
    }
}

#[test]
fn a_candidate_clearly_slower_fails_once_measured_again_and_says_so_with_the_load() {
    // Technique: example, a planted regression eight times the version
    // before's processor time. Oracle: the verdict's definition -- the
    // whole interval of the processor time above 1.03, measured again
    // and above again; the wall time said, never the gate -- the CI's
    // exit status 1, the files every result names its runs, phases and
    // verdicts in, the rounds in turn and each version first as often,
    // and `--locked` (the manual's "Debian underneath", "The lock
    // list"): the seed writes the lock list, every measured run takes it.
    let root = tempfile::tempdir().expect("a directory");
    let before = Planted::new("0", 0)
        .busy(50_000)
        .checkout(&root.path().join("before"));
    let candidate = Planted::new("0", 0)
        .busy(400_000)
        .timed(CACHED)
        .checkout(&root.path().join("candidate"));
    let (status, file) = benched(&asked(root.path(), (&before, &candidate), &["lobby-cold"]));
    assert_eq!(status, 1);
    let verdicts = file("verdicts.tsv");
    assert!(
        verdicts.starts_with("scenario\tpass\tmeasure\t"),
        "{verdicts}"
    );
    for pass in ["first", "again"] {
        let line = |measure: &str| {
            verdicts
                .lines()
                .find(|line| line.starts_with(&format!("lobby-cold\t{pass}\t{measure}\t")))
                .unwrap_or_default()
        };
        assert!(line("cpu").ends_with("\tslower\tslower"), "{verdicts}");
        assert!(line("wall").ends_with("\tsaid"), "{verdicts}");
    }
    let runs = file("runs.tsv");
    assert!(runs.starts_with(
            "scenario\tversion\tround\twall_s\tcpu_s\tother_threads\tload1_at_start\tsteps\tcached\tended\n"
        ));
    assert_eq!(
        runs.lines().count(),
        1 + 24,
        "six rounds of two, twice: {runs}"
    );
    assert!(
        runs.lines()
            .skip(1)
            .all(|line| line.ends_with(if line.contains("\tbefore\t") {
                "\t0\t0\tdone"
            } else {
                "\t1\t1\tdone"
            })),
        "{runs}"
    );
    let order: Vec<(&str, &str)> = runs
        .lines()
        .skip(1)
        .map(|line| {
            let mut fields = line.split('\t').skip(1);
            (
                fields.next().expect("version"),
                fields.next().expect("round"),
            )
        })
        .collect();
    assert_eq!(
        order[..4],
        [
            ("before", "0"),
            ("candidate", "0"),
            ("candidate", "1"),
            ("before", "1")
        ],
        "the versions in turn, the first changing every round"
    );
    assert_eq!(order[12], ("before", "6"), "measured again, numbered on");
    let firsts = order
        .iter()
        .step_by(2)
        .filter(|(version, _)| *version == "before");
    assert_eq!(
        firsts.count(),
        6,
        "each version first in six rounds of twelve"
    );
    assert!(
        file("phases.tsv")
            .contains("lobby-cold\tbefore\t0\tBuild kiosk01\tfetch\t-\tran\tRead package indexes"),
        "{}",
        file("phases.tsv")
    );
    assert_eq!(file("left-out.tsv"), "scenario\tcause\n");
    laid_out_and_seeded_once(root.path(), 12);
}

/// Verifies: the owner's 2 % (decision 0279, question 12.1).
#[test]
fn a_candidate_whose_run_waits_longer_fails_by_its_wall_time_once_measured_again() {
    // Technique: fault injection, the breaker of every wall time's row
    // of ci/budgets.tsv: a deliberate sleep in the candidate's run, ten
    // times the version before's, its processor's work the same.
    // Oracle: question 12.1's criterion -- the estimate above +2 % and
    // the 95 % interval above no change, measured again and slower
    // again -- the CI's exit status 1, while the processor time, which
    // a sleep does not spend, is held.
    let root = tempfile::tempdir().expect("a directory");
    let before = Planted::new("0.05", 0)
        .busy(50_000)
        .walled("+2 %")
        .checkout(&root.path().join("before"));
    let candidate = Planted::new("0.5", 0)
        .busy(50_000)
        .walled("+2 %")
        .checkout(&root.path().join("candidate"));
    let (status, file) = benched(&asked(root.path(), (&before, &candidate), &["lobby-cold"]));
    let verdicts = file("verdicts.tsv");
    assert_eq!(status, 1, "{verdicts}");
    for pass in ["first", "again"] {
        let line = |measure: &str| {
            verdicts
                .lines()
                .find(|line| line.starts_with(&format!("lobby-cold\t{pass}\t{measure}\t")))
                .unwrap_or_default()
                .to_owned()
        };
        let wall = line("wall");
        let fields: Vec<&str> = wall.split('\t').collect();
        let confidence: f64 = fields
            .get(9)
            .and_then(|field| field.parse().ok())
            .expect("the interval's confidence");
        assert!(
            (0.95..0.99).contains(&confidence),
            "the 95 % interval, at least 95 % attained: {verdicts}"
        );
        assert_eq!(fields.get(10), Some(&"0.02"), "the owner's 2 %: {verdicts}");
        assert!(wall.ends_with("\tslower\tslower"), "{verdicts}");
        assert!(line("cpu").ends_with("\theld"), "{verdicts}");
    }
    assert_eq!(
        file("runs.tsv").lines().count(),
        1 + 24,
        "six rounds of two, twice"
    );
    assert_eq!(file("left-out.tsv"), "scenario\tcause\n");
}

/// Verifies: the coordinator's ruling of 2026-12-26 on question 12.1 --
/// a wall time counted and not gated says its shift, its runs' spread, and
/// whether its runs resolve the owner's 2 % or how many rounds would.
#[test]
fn a_wall_time_counted_and_not_gated_says_its_shift_its_spread_and_the_rounds_it_would_ask() {
    // Technique: equivalence classes of what the count has to say -- a
    // shift its runs resolve, one they do not, and none, where a run took
    // nought. Oracle: the bench's sentence (docs/ci.md, "said").
    let scenario = super::scenario::named("lobby-cold").expect("the lobby's cold build");
    let shift = atomos_statistics::Shift {
        factor: 1.1,
        low: 0.98,
        high: 1.22,
        confidence: 0.95,
    };
    let before = [1.0, 1.1, 0.9];
    let candidate = [1.1, 1.21, 0.99];
    let classes = [
        (
            Some(shift),
            Some(140),
            "lobby-cold: its wall time counted, not gated (its row a measurement): \u{d7}1.100 \
             [0.980, 1.220] at 95 %, its runs spread 14.1 %; 140 rounds a version would resolve 2 \
             % on this machine's noise",
        ),
        (
            Some(shift),
            None,
            "lobby-cold: its wall time counted, not gated (its row a measurement): \u{d7}1.100 \
             [0.980, 1.220] at 95 %, its runs spread 14.1 %; resolved against 2 %",
        ),
        (
            None,
            None,
            "lobby-cold: its wall time counted, not gated (its row a measurement): a run took \
             nought at 95 %, its runs spread 14.1 %; resolved against 2 %",
        ),
    ];
    for (shift, wanted, said) in classes {
        assert_eq!(
            super::counted(scenario, shift, (&before, &candidate), wanted),
            said
        );
    }
}

/// Verifies: the coordinator's ruling of 2026-12-26 on question 12.1 --
/// the wall time counted with its gate off until measurement 0428 shows
/// the release machine resolves it.
#[test]
fn a_wall_time_whose_row_is_a_measurement_is_counted_and_said_and_fails_nothing() {
    // Technique: example, the repository's own table, whose wall times'
    // rows are measurements: a candidate whose run waits ten times the
    // version before's, its processor's work the same. Oracle: rule 45 --
    // a measurement is never a gate -- and the ruling: the CI's status 0,
    // the wall time said with its shift and its spread, no second stage.
    let root = tempfile::tempdir().expect("a directory");
    let before = Planted::new("0.05", 0)
        .busy(50_000)
        .checkout(&root.path().join("before"));
    let candidate = Planted::new("0.5", 0)
        .busy(50_000)
        .checkout(&root.path().join("candidate"));
    let (status, file) = benched(&asked(root.path(), (&before, &candidate), &["lobby-cold"]));
    let verdicts = file("verdicts.tsv");
    assert_eq!(status, 0, "{verdicts}");
    let wall = verdicts
        .lines()
        .find(|line| line.starts_with("lobby-cold\tfirst\twall\t"))
        .unwrap_or_default();
    assert!(wall.ends_with("\tslower\tsaid"), "{verdicts}");
    assert!(!verdicts.contains("\tagain\t"), "{verdicts}");
    assert_eq!(
        file("runs.tsv").lines().count(),
        1 + 12,
        "six rounds of two"
    );
    assert_eq!(file("left-out.tsv"), "scenario\tcause\n");
}

/// The planted run's end: `sleep` the first of every two of its own
/// runs, `other` the second.
fn alternating(sleep: &str, other: &str) -> String {
    format!(
        "n=$(cat runs 2>/dev/null || echo 0); echo $((n + 1)) > runs; \
             if [ $((n % 2)) -eq 0 ]; then sleep {sleep}; else sleep {other}; fi"
    )
}

/// The rounds a version both tests of the second stage give each
/// scenario's first: the bench's fewest.
const FIRST_ROUNDS: usize = 6;

/// Verifies: decision 0279, question 12.1 -- enough rounds that the
/// shift is told from noise.
#[test]
fn a_wall_time_its_runs_cannot_resolve_is_measured_on_and_said_not_resolved() {
    // Technique: equivalence classes of the rounds a wall time's noise
    // asks for -- a candidate whose runs alternate a short and a long
    // wait, a ratio of eight, three or five, so that its interval stays
    // far wider than its shift however many rounds it takes: within the
    // most the bench takes (a shift of 100 %: 26 to 28), beyond it and up
    // to four times it (20 %: 88 to 120 in fifteen runs alone on two build
    // VMs, 2027-01-01, held to fifty -- the middle of 51 to 200, where a
    // ratio of five asked 202 to 216), and beyond that (2 %: thousands, no
    // second stage at all). The waits of the first two are a tenth of a
    // second and more apart, beyond the bench's look at a run's end every
    // 20 ms and long beside what a loaded host adds to every run, which
    // narrows their relative spread (waits of 0.05 and 0.4 s were resolved
    // within 100 % under the whole suite's load), and the version before
    // runs the same counter, so that its processor time is the
    // candidate's. Oracle: the sample size re-estimated after Stein (1945)
    // -- recomputed from the first six rounds runs.tsv writes, within a
    // round of their rounding to the millisecond -- the second stage's
    // rounds measured up to fifty, numbered on after the first's, and none
    // where the first asks for more than 200 (the coordinator,
    // 2026-12-26); and question 12.1: an interval still wider than the
    // shift resolves nothing, said in left-out.tsv by its fixed cause, the
    // CI's status for a run with a skip (decision 0424).
    let root = tempfile::tempdir().expect("a directory");
    let classes = [
        ("within", "+100 %", 1.0, ["0.45", "0.15", "1.2"], 7..=49),
        ("held", "+20 %", 0.2, ["0.15", "0.09", "0.27"], 51..=200),
        (
            "futile",
            "+2 %",
            0.02,
            ["0.05", "0.02", "0.1"],
            201..=usize::MAX,
        ),
    ];
    for (name, shift, least, [wait, short, long], asks) in classes {
        let before = Planted::new("0", 0)
            .then(&alternating(wait, wait))
            .walled(shift)
            .checkout(&root.path().join(format!("{name}-before")));
        let candidate = Planted::new("0", 0)
            .then(&alternating(short, long))
            .walled(shift)
            .checkout(&root.path().join(format!("{name}-candidate")));
        let (status, file) = benched(&asked(
            &root.path().join(name),
            (&before, &candidate),
            &["lobby-cold"],
        ));
        let verdicts = file("verdicts.tsv");
        assert_eq!(status, super::LEFT_OUT_STATUS, "{name}: {verdicts}");
        assert_eq!(
            file("left-out.tsv"),
            format!("scenario\tcause\nlobby-cold\t{}\n", super::UNRESOLVED),
            "{name}"
        );
        assert!(
            verdicts
                .lines()
                .any(|line| line.starts_with("lobby-cold\tfirst\twall\t")
                    && line.ends_with("\tunresolved")),
            "{name}: {verdicts}"
        );
        let runs = file("runs.tsv");
        let wanted = first_stage_asks(&runs, least);
        assert!(asks.contains(&wanted), "{name}: {wanted} rounds asked");
        if wanted > super::FUTILE {
            assert_eq!(
                runs.lines().count(),
                1 + 2 * FIRST_ROUNDS,
                "{name}: no second stage: {runs}"
            );
        } else {
            let taken = second_stage(&runs);
            assert!(
                taken.abs_diff(wanted.min(50)) <= 2,
                "{name}: {taken} rounds a version, the noise's {wanted}"
            );
        }
    }
}

/// Verifies: decision 0279, question 12.1 -- enough rounds that the
/// shift is told from noise.
#[test]
fn a_wall_time_its_first_rounds_cannot_resolve_is_held_once_its_noise_is_measured_out() {
    // Technique: example, the same waits in both versions, each run's
    // drawn by its own count from eleven between 60 and 260 ms, 20 ms
    // apart as the bench looks at a run's end: six rounds leave the
    // interval some 40 % wide either side of no change, past a shift of
    // 30 %, and the 26 to 50 rounds the noise asks for bring it within
    // some 17 %. Oracle: the sample size re-estimated after Stein (1945),
    // recomputed from the first six rounds runs.tsv writes, and question
    // 12.1 -- a wall time resolved and not slower is held: the CI's status
    // 0, nothing left out, a first pass alone.
    let root = tempfile::tempdir().expect("a directory");
    let spread = "n=$(cat runs 2>/dev/null || echo 0); echo $((n + 1)) > runs; \
                  sleep \"$(printf '0.%03d' $((60 + n * 7 % 11 * 20)))\"";
    let [before, candidate] = ["before", "candidate"].map(|version| {
        Planted::new("0", 0)
            .then(spread)
            .walled("+30 %")
            .checkout(&root.path().join(version))
    });
    let (status, file) = benched(&asked(root.path(), (&before, &candidate), &["lobby-cold"]));
    let verdicts = file("verdicts.tsv");
    assert_eq!(status, 0, "{verdicts}");
    assert_eq!(file("left-out.tsv"), "scenario\tcause\n");
    let wall = verdicts
        .lines()
        .find(|line| line.starts_with("lobby-cold\tfirst\twall\t"))
        .unwrap_or_default();
    assert!(wall.ends_with("\tsame\theld"), "{verdicts}");
    assert!(!verdicts.contains("\tagain\t"), "{verdicts}");
    let runs = file("runs.tsv");
    let wanted = first_stage_asks(&runs, 0.3);
    assert!(
        second_stage(&runs).abs_diff(wanted.min(50)) <= 2,
        "the noise's {wanted}: {runs}"
    );
}

/// The rounds a version the wall times of the first six rounds of `runs`,
/// a runs.tsv of one scenario, ask for against a shift of `least`, as the
/// bench sizes its second stage: nought where they resolve it.
fn first_stage_asks(runs: &str, least: f64) -> usize {
    let mut walls = [Vec::new(), Vec::new()];
    for line in runs.lines().skip(1) {
        let fields: Vec<&str> = line.split('\t').collect();
        let round: usize = fields[2].parse().expect("a round");
        if round < FIRST_ROUNDS {
            let version = usize::from(fields[1] == "candidate");
            walls[version].push(fields[3].parse::<f64>().expect("a wall time"));
        }
    }
    let confidence = atomos_statistics::Criterion::Estimate.confidence();
    atomos_statistics::compared(&walls[0], &walls[1], confidence)
        .ok()
        .and_then(|shift| shift.rounds_to_resolve(least, FIRST_ROUNDS))
        .unwrap_or_default()
}

/// The rounds a version `runs`, a runs.tsv of one scenario, took: whole
/// rounds, each version first as often, numbered from nought on without a
/// gap from the first stage into the second.
fn second_stage(runs: &str) -> usize {
    let rounds: Vec<(&str, usize)> = runs
        .lines()
        .skip(1)
        .map(|line| {
            let mut fields = line.split('\t').skip(1);
            let version = fields.next().expect("version");
            let round = fields.next().and_then(|round| round.parse().ok());
            (version, round.expect("a round's number"))
        })
        .collect();
    let taken = rounds.len() / 2;
    assert!(taken > FIRST_ROUNDS, "a second stage: {runs}");
    assert_eq!(taken % 2, 0, "whole rounds, each version first as often");
    for (index, pair) in rounds.chunks(2).enumerate() {
        assert_eq!(
            [pair[0].1, pair[1].1],
            [index, index],
            "round {index} numbered on, both versions in it: {runs}"
        );
        let first = if index % 2 == 0 {
            "before"
        } else {
            "candidate"
        };
        assert_eq!(pair[0].0, first, "round {index} in turn: {runs}");
    }
    taken
}

/// Requirement: decision 0279, question 12.1 -- a scenario fails only
/// where the same time is slower in both passes, and a wall time the first
/// pass left not resolved is not passed by a second that finds it slower.
#[test]
fn measured_again_only_a_time_slower_in_both_passes_fails_and_an_unresolved_wall_time_stays_so() {
    // Technique: decision table over the second pass -- what the first
    // found of each time against what the second finds -- on runs whose
    // times are given, six a version, half again as long where a time is
    // slower. Oracle: the bench's rule of measuring again (docs/ci.md,
    // "Measured again before it fails").
    let scenario = super::scenario::named("lobby-cold").expect("the lobby's cold build");
    let bound = super::bounds::Judged {
        processor: super::bounds::Bounded {
            least: 0.03,
            accepted: None,
            gates: true,
        },
        wall: super::bounds::Bounded {
            least: 0.02,
            accepted: None,
            gates: true,
        },
    };
    let runs = |[wall, cpu]: [f64; 2]| -> Vec<super::Measurement> {
        [1.0, 1.01, 0.99, 1.005, 0.995, 1.002]
            .into_iter()
            .map(|spread| super::Measurement {
                wall: 60.0 * spread * wall,
                host: super::host::Shared {
                    cpu: 200.0 * spread * cpu,
                    others: 0.0,
                    load: 0.0,
                },
                phases: Vec::new(),
                timed: Vec::new(),
                machine: None,
                images: Vec::new(),
            })
            .collect()
    };
    let unresolved = super::Came::LeftOut(super::UNRESOLVED.to_owned());
    // What the first pass found: the measures slower, wall not resolved;
    // the candidate's factors now, wall and cpu; how it comes out, and the
    // gate's words of the second pass, wall's and cpu's.
    let table = [
        (
            (["wall"].as_slice(), false),
            [1.5, 1.0],
            super::Came::Slower,
            ["slower", "held"],
        ),
        (
            (["wall"].as_slice(), false),
            [1.0, 1.5],
            super::Came::Held,
            ["held", "held"],
        ),
        (
            (["cpu"].as_slice(), true),
            [1.5, 1.0],
            unresolved,
            ["unresolved", "held"],
        ),
        (
            (["cpu"].as_slice(), false),
            [1.5, 1.5],
            super::Came::Slower,
            ["held", "slower"],
        ),
    ];
    let output = atomos_output::Output::new(false);
    for ((slowed, was_unresolved), factors, came, words) in table {
        let mut rows = super::Rows::default();
        let first = super::Found {
            slowed: slowed.iter().map(|&name| name.to_owned()).collect(),
            unresolved: was_unresolved,
        };
        let (judged, _) = super::judged(
            scenario,
            (&[runs([1.0, 1.0]), runs(factors)], false),
            (&bound, &super::Pass::Again(6, first.clone())),
            (&output, &mut rows),
        );
        assert_eq!(judged, came, "{first:?}, {factors:?}");
        for (measure, word) in ["wall", "cpu"].into_iter().zip(words) {
            assert!(
                rows.verdicts.lines().any(|line| line
                    .starts_with(&format!("lobby-cold\tagain\t{measure}\t"))
                    && line.ends_with(&format!("\t{word}"))),
                "{first:?}, {factors:?}: {}",
                rows.verdicts
            );
        }
    }
}

/// Requirement: decision 0279, question 12.1, with C-BUDGETS-2's
/// acceptance -- a wall time a shift accepted for this release passes is
/// resolved against that shift, not held as not resolved by its row's own.
#[test]
fn a_wall_time_within_a_shift_accepted_for_this_release_is_resolved_against_it() {
    // Technique: example and its control, on given runs: the candidate's
    // wall time some 10 % slower, its 95 % interval 0.98 to 1.22, judged
    // with an acceptance of 15 % and without one. Oracle: the review's
    // case -- the interval's half-width, 0.11 in the logarithm, within
    // ln 1.15 (0.14) and beyond ln 1.02: undecided against the row's own
    // 2 %, and so judged against the accepted shift, which decides it and
    // is said as needed; not resolved without it.
    let scenario = super::scenario::named("lobby-cold").expect("the lobby's cold build");
    let made = |walls: [f64; 6]| -> Vec<super::Measurement> {
        walls
            .into_iter()
            .map(|wall| super::Measurement {
                wall: 60.0 * wall,
                host: super::host::Shared {
                    cpu: 200.0,
                    others: 0.0,
                    load: 0.0,
                },
                phases: Vec::new(),
                timed: Vec::new(),
                machine: None,
                images: Vec::new(),
            })
            .collect()
    };
    let runs = [
        made([1.0, 1.01, 0.99, 1.005, 0.995, 1.002]),
        made([0.88, 1.12, 0.90, 1.10, 0.92, 1.08].map(|wall| 1.1 * wall)),
    ];
    let output = atomos_output::Output::new(false);
    for (accepted, came, word) in [
        (Some(0.15), super::Came::Held, "accepted"),
        (
            None,
            super::Came::LeftOut(super::UNRESOLVED.to_owned()),
            "unresolved",
        ),
    ] {
        let bound = super::bounds::Judged {
            processor: super::bounds::Bounded {
                least: 0.03,
                accepted: None,
                gates: true,
            },
            wall: super::bounds::Bounded {
                least: 0.02,
                accepted: accepted.map(|least| super::bounds::Accepted {
                    least,
                    cell: "accepted: +15 % by D-20261230-1200 for M0.1 until 2027-01-12".to_owned(),
                    reason: "a longer build for a faster machine".to_owned(),
                    idle: None,
                }),
                gates: true,
            },
        };
        let mut rows = super::Rows::default();
        let (judged, _) = super::judged(
            scenario,
            (&runs, false),
            (&bound, &super::Pass::First),
            (&output, &mut rows),
        );
        assert_eq!(judged, came, "{accepted:?}");
        assert!(
            rows.verdicts
                .lines()
                .any(|line| line.starts_with("lobby-cold\tfirst\twall\t")
                    && line.ends_with(&format!("\tundecided\t{word}"))),
            "{accepted:?}: {}",
            rows.verdicts
        );
    }
}

/// The versions as the bench laid them out under `root`'s `into`: the
/// keys made once for both, the settings file written, the seed made
/// without `--locked` and each of the `measured` runs with it, and the
/// seeds and the archive's copy removed when it was done.
fn laid_out_and_seeded_once(root: &Path, measured: usize) {
    let project = root.join("into/before/projects/lobby");
    for key in [
        "secure-boot-db.key",
        "secure-boot-db.crt",
        "kiosk01/pcr-policy.key",
        "kiosk01/pcr-policy-ready.key",
    ] {
        assert!(
            project.join("atomos.project.keys").join(key).is_file(),
            "{key}"
        );
    }
    let commands = std::fs::read_to_string(project.join("asked.log")).expect("its runs");
    let commands: Vec<&str> = commands.lines().collect();
    assert_eq!(commands.len(), 1 + measured, "{commands:?}");
    assert!(
        commands[0].starts_with("build kiosk01.atomos.yaml --settings kiosk01.settings.yaml --yes")
    );
    assert!(
        !commands[0].contains("--locked")
            && commands[1..].iter().all(|line| line.contains(" --locked "))
    );
    assert!(
        root.join("into/candidate/projects/lobby/kiosk01.settings.yaml")
            .is_file()
    );
    for removed in ["into/before/seeds", "into/archive"] {
        assert!(!root.join(removed).exists(), "{removed} removed when done");
    }
}

#[test]
fn a_slowdown_not_seen_again_holds_and_one_accepted_for_this_release_is_said() {
    // Technique: state transition -- a candidate slow in its first six
    // measured runs alone -- and a decision table over the shift the
    // candidate's table of budgets accepts: one beyond the slowdown,
    // one below it, one the release before holds already. Oracle: the
    // rerun's rule (slower only where both are) and C-BUDGETS-2's (a
    // cell accepts up to its bound, the release's step once), and the
    // CI's statuses.
    let root = tempfile::tempdir().expect("a directory");
    // Both versions count their runs the same way, so that their
    // programs differ in the loop's turns alone: a counter in one of
    // them only cost a tick of processor time on a loaded machine and
    // made the rerun slower. Measured again, the candidate does half
    // the turns the version before does -- not slower by a margin the
    // interval cannot miss, not at the edge of the factor.
    let counted = |first: u32, again: u32| {
        format!(
            "n=$(cat runs 2>/dev/null || echo 0); echo $((n + 1)) > runs; \
                 if [ $n -ge 1 ] && [ $n -le 6 ]; then count={first}; else count={again}; fi; \
                 i=0; while [ $i -lt $count ]; do i=$((i + 1)); done"
        )
    };
    let before = Planted::new("0", 0)
        .then(&counted(50_000, 50_000))
        .checkout(&root.path().join("before"));
    let once = Planted::new("0", 0)
        .then(&counted(400_000, 25_000))
        .checkout(&root.path().join("once"));
    let (status, file) = benched(&asked(
        &root.path().join("a"),
        (&before, &once),
        &["lobby-cold"],
    ));
    assert_eq!(status, 0, "{}", file("verdicts.tsv"));
    let verdicts = file("verdicts.tsv");
    assert!(verdicts.contains("\tfirst\tcpu\t") && verdicts.contains("\tagain\tcpu\t"));
    assert!(
        verdicts
            .lines()
            .any(|line| line.contains("\tagain\tcpu\t") && line.ends_with("\theld")),
        "{verdicts}"
    );
    for (name, shift, released, expected) in [
        ("b", "+10000 %", false, 0),
        ("c", "+50 %", false, 1),
        ("d", "+10000 %", true, 1),
    ] {
        // The candidate's table accepts the lobby's cold build `shift`
        // slower, by the owner's grant; the release before's holds the
        // same cell where its step was `released`.
        let slow = Planted::new("0", 0)
            .busy(400_000)
            .checkout(&root.path().join(format!("{name}-slow")));
        accepting(&slow, "lobby-cold", shift);
        let earlier = Planted::new("0", 0)
            .then(&counted(50_000, 50_000))
            .checkout(&root.path().join(format!("{name}-before")));
        if released {
            accepting(&earlier, "lobby-cold", shift);
        }
        let asked = asked(&root.path().join(name), (&earlier, &slow), &["lobby-cold"]);
        let (status, file) = benched(&asked);
        assert_eq!(status, expected, "{name}");
        if name == "b" {
            assert!(
                file("verdicts.tsv")
                    .lines()
                    .any(|line| line.contains("\tfirst\tcpu\t") && line.ends_with("\taccepted")),
                "{}",
                file("verdicts.tsv")
            );
            assert!(
                !file("verdicts.tsv").contains("\tagain\t"),
                "accepted is not measured again"
            );
        }
        if name == "d" {
            assert!(
                file("verdicts.tsv")
                    .lines()
                    .any(|line| line.contains("\tagain\tcpu\t") && line.ends_with("\tslower")),
                "a spent cell accepts nothing: {}",
                file("verdicts.tsv")
            );
        }
    }
    // A candidate no slower than the row's own shift is held by it, and
    // said as held: the acceptance was not needed.
    let even = Planted::new("0", 0)
        .then(&counted(50_000, 50_000))
        .checkout(&root.path().join("e-even"));
    accepting(&even, "lobby-cold", "+10000 %");
    let (status, file) = benched(&asked(
        &root.path().join("e"),
        (&before, &even),
        &["lobby-cold"],
    ));
    assert_eq!(status, 0, "{}", file("verdicts.tsv"));
    assert!(
        file("verdicts.tsv")
            .lines()
            .any(|line| line.contains("\tfirst\tcpu\t") && line.ends_with("\theld")),
        "{}",
        file("verdicts.tsv")
    );
}

/// The table of budgets of the checkout at `checkout` made to accept
/// `scenario` `shift` slower in its row's cell, decided by the owner's
/// grant Q-900 until a month from today, beside its row's own shift, the
/// rest as the repository's: the cell, as written.
fn accepting(checkout: &Path, scenario: &str, shift: &str) -> String {
    let table = checkout.join(atomos_conformance::budgets::LIST);
    let text = std::fs::read_to_string(&table).expect("the table");
    let id = format!("bench-{scenario}\t");
    let cell = format!(
        "accepted: {shift} by Q-900 for M0.1 until {}",
        crate::verdict::today().plus(30)
    );
    let mut found = false;
    let rows: Vec<String> = text
        .lines()
        .map(|line| {
            if !line.starts_with(&id) {
                return line.to_owned();
            }
            found = true;
            let mut columns: Vec<String> = line.split('\t').map(str::to_owned).collect();
            let why = columns.pop().expect("its why");
            columns.extend([cell.clone(), why]);
            columns.join("\t")
        })
        .collect();
    assert!(found, "{id}is a row of the repository's table");
    std::fs::write(&table, rows.join("\n") + "\n").expect("written");
    cell
}

#[test]
fn runs_of_one_version_that_found_the_cache_differently_are_not_judged() {
    // Technique: fault injection, a version whose runs take the cache
    // in turns and not. Oracle: the bench's rule -- runs that did
    // unlike work compare nothing -- said in left-out.tsv by its fixed
    // cause, and the CI's status 4 for a run with a skip.
    let root = tempfile::tempdir().expect("a directory");
    let good = Planted::new("0", 0)
        .timed(CACHED)
        .checkout(&root.path().join("good"));
    let fickle = Planted::new("0", 0)
        .timed(&format!(
            "n=$(cat turns 2>/dev/null || echo 0); echo $((n + 1)) > turns; \
                 if [ $((n % 2)) = 0 ]; then {CACHED}; else {TIMED}; fi"
        ))
        .checkout(&root.path().join("fickle"));
    let (status, file) = benched(&asked(root.path(), (&good, &fickle), &["lobby-warm"]));
    assert_eq!(status, crate::task::INCOMPLETE);
    assert!(!file("verdicts.tsv").contains("lobby-warm\t"));
    assert_eq!(
        file("left-out.tsv"),
        format!("scenario\tcause\nlobby-warm\t{}\n", super::CACHE_DIFFERED)
    );
}

#[test]
fn a_failed_candidate_fails_and_a_failed_before_is_said() {
    // Technique: fault injection, each side's run failing. Oracle: the
    // exit statuses -- 1 for the candidate's failure, 4 for what could
    // not be compared and is not the candidate's -- and left-out.tsv's
    // fixed causes, which the bench stage says as skips.
    let root = tempfile::tempdir().expect("a directory");
    let good = Planted::new("0", 0).checkout(&root.path().join("good"));
    let broken = Planted::new("0", 1).checkout(&root.path().join("broken"));
    let in_runs = Planted::new("0", 0)
        .then(r#"[ -d "$cache/blobs" ] && exit 2; exit 0"#)
        .checkout(&root.path().join("in-runs"));
    for (name, (before, candidate), expected, cause) in [
        ("a", (&good, &broken), 1, None),
        ("b", (&broken, &good), 4, Some(super::BEFORE_FAILED)),
        ("c", (&good, &in_runs), 1, None),
        ("d", (&in_runs, &good), 4, Some(super::BEFORE_FAILED)),
        ("e", (&broken, &broken), 4, Some(super::UNSEEDED)),
    ] {
        let (status, file) = benched(&asked(
            &root.path().join(name),
            (before, candidate),
            &["lobby-cold"],
        ));
        assert_eq!(status, expected, "{name}");
        assert!(!file("verdicts.tsv").contains("lobby-cold\t"), "{name}");
        let left = cause.map_or(String::new(), |cause| format!("lobby-cold\t{cause}\n"));
        assert_eq!(
            file("left-out.tsv"),
            format!("scenario\tcause\n{left}"),
            "{name}"
        );
    }
    let missing = root.path().join("nothing");
    let (status, _) = benched(&asked(&root.path().join("g"), (&missing, &good), &[]));
    assert_eq!(status, 1, "a version with no programs");
}

#[test]
fn a_version_without_the_project_or_a_place_of_the_cache_fails_only_as_the_candidate() {
    // Technique: fault injection, a version that lacks what a scenario
    // needs -- its example, a place of the cache docs/build/cache.md
    // names. Oracle: the exit statuses, as for a failed run.
    let root = tempfile::tempdir().expect("a directory");
    let good = Planted::new("0", 0).checkout(&root.path().join("good"));
    let projectless = Planted::new("0", 0).checkout(&root.path().join("projectless"));
    std::fs::remove_dir_all(projectless.join("examples/lobby")).expect("removed");
    let recipeless = Planted::new("0", 0)
        .made(r#"mkdir -p "$cache/steps" "$cache/packages" "$cache/blobs""#)
        .checkout(&root.path().join("recipeless"));
    for (name, (before, candidate), expected) in [
        ("a", (&projectless, &good), 4),
        ("b", (&good, &projectless), 1),
        ("c", (&recipeless, &good), 4),
        ("d", (&good, &recipeless), 1),
    ] {
        let (status, file) = benched(&asked(
            &root.path().join(name),
            (before, candidate),
            &["lobby-warm"],
        ));
        assert_eq!(status, expected, "{name}");
        assert!(!file("verdicts.tsv").contains("lobby-warm\t"), "{name}");
    }
}

#[test]
fn the_archive_moving_between_the_two_seeds_leaves_the_project_uncompared() {
    // Technique: example, each version's lock list pinning an archive
    // state, the same and another, and two scenarios of one project.
    // Oracle: the scenario's premise -- both versions build the same
    // packages -- the lock list's `archive` line
    // (docs/build/packages.md), and one seed a project.
    let root = tempfile::tempdir().expect("a directory");
    let pinned = |state: &str, at: &str| {
        Planted::new("0", 0)
            .made(&format!(
                "{PLACES}; echo 'archive {state}' > atomos.project.lock"
            ))
            .checkout(&root.path().join(at))
    };
    let (one, same, other) = (
        pinned("a1", "one"),
        pinned("a1", "same"),
        pinned("b2", "other"),
    );
    let (status, file) = benched(&asked(
        &root.path().join("a"),
        (&one, &other),
        &["lobby-cold"],
    ));
    assert_eq!(status, crate::task::INCOMPLETE);
    assert!(!file("verdicts.tsv").contains("lobby-cold\t"));
    assert_eq!(
        file("left-out.tsv"),
        format!("scenario\tcause\nlobby-cold\t{}\n", super::ARCHIVE_MOVED)
    );
    let (status, file) = benched(&asked(
        &root.path().join("b"),
        (&one, &same),
        &["lobby-cold", "lobby-warm"],
    ));
    assert_eq!(status, 0);
    let verdicts = file("verdicts.tsv");
    assert!(
        verdicts.contains("lobby-cold\tfirst\twall\t")
            && verdicts.contains("lobby-warm\tfirst\twall\t"),
        "two scenarios of one project, from its one seed: {verdicts}"
    );
    let seeded =
        std::fs::read_to_string(root.path().join("b/into/before/projects/lobby/asked.log"))
            .expect("its runs");
    assert_eq!(
        seeded
            .lines()
            .filter(|line| !line.contains("--locked"))
            .count(),
        1,
        "seeded once: {seeded}"
    );
}

#[test]
fn a_timeline_that_does_not_read_fails_its_run_and_none_at_all_is_timed_whole() {
    // Technique: fault injection, a timeline cut off inside its first
    // event in the seed's run and in a measured run, on either side,
    // and none written. Oracle: §6a, nothing silent -- such a run
    // failed (the candidate's: 1; the version before's: said, 4) --
    // and the bench's rule for a version that writes no timeline yet:
    // its runs measured whole, no phase of them.
    let root = tempfile::tempdir().expect("a directory");
    let good = Planted::new("0", 0).checkout(&root.path().join("good"));
    let cut = Planted::new("0", 0)
        .timed(UNREADABLE)
        .checkout(&root.path().join("cut"));
    let cut_in_runs = Planted::new("0", 0)
        .timed(&format!(
            r#"if [ -d "$cache/blobs" ]; then {UNREADABLE}; else {TIMED}; fi"#
        ))
        .checkout(&root.path().join("cut-in-runs"));
    let untimed = Planted::new("0", 0)
        .timed("true")
        .checkout(&root.path().join("untimed"));
    for (name, (before, candidate), expected) in [
        ("a", (&good, &cut), 1),
        ("b", (&cut, &good), 4),
        ("c", (&good, &cut_in_runs), 1),
        ("d", (&cut_in_runs, &good), 4),
    ] {
        let (status, file) = benched(&asked(
            &root.path().join(name),
            (before, candidate),
            &["lobby-cold"],
        ));
        assert_eq!(status, expected, "{name}");
        assert!(!file("verdicts.tsv").contains("lobby-cold\t"), "{name}");
    }
    let (status, file) = benched(&asked(
        &root.path().join("e"),
        (&untimed, &untimed),
        &["lobby-cold"],
    ));
    assert_eq!(status, 0);
    assert!(file("verdicts.tsv").contains("lobby-cold\tfirst\twall\t"));
    assert_eq!(file("phases.tsv").lines().count(), 1, "its header alone");
}

#[test]
fn a_run_past_its_deadline_fails_as_its_version_fails() {
    // Technique: fault injection, a run that waits for good, held to a
    // deadline of a third of a second -- the run alone. No other run is
    // held to so short a deadline: a version that ends at once, run
    // beside the hung one under that deadline, passed it now and then
    // on a loaded machine, failing its own version instead (the
    // flakes stage's rounds of 2026-12-27 at load 228 and 318;
    // measured: 6 of 20 runs of the crate's library at four threads a
    // processor beside three `yes` a processor, load up to 347, said
    // "a: left 2, right 1"). Oracle: the deadline's rule -- the run
    // ended there and said failed, as a version's run fails its
    // version, never the bench's own error; that such a run fails the
    // bench by its version (the candidate's: 1, the version before's:
    // 4, decision 0424 point 4) is the rule
    // `a_timeline_that_does_not_read_fails_its_run_and_none_at_all_is_timed_whole`
    // holds -- and its time, the deadline's at least.
    let root = tempfile::tempdir().expect("a directory");
    let hung = Planted::new("infinity", 0).checkout(&root.path().join("hung"));
    let arm = super::arm("candidate", &hung, &root.path().join("into")).expect("its program");
    let scenario = super::scenario::named("lobby-cold").expect("a scenario");
    // Its run in the version's copy of the scenario's project, as the
    // bench lays one out before it runs anything.
    std::fs::create_dir_all(super::project_of(&arm, scenario.project)).expect("made");
    let cache = root.path().join("cache");
    std::fs::create_dir_all(&cache).expect("made");
    let deadline = Duration::from_millis(300);
    let (measured, ended) = super::ran(
        &arm,
        (scenario, super::Lock::Taken),
        (&cache, &root.path().join("run")),
        deadline,
    )
    .expect("ran");
    assert!(
        matches!(
            &ended,
            super::Ended::Failed(why)
                if why.ends_with("ran past its deadline of 0 s and was ended")
        ),
        "{ended:?}"
    );
    assert!(measured.wall >= deadline.as_secs_f64(), "{}", measured.wall);
}

#[test]
fn a_comparison_holds_every_run_to_the_deadline_it_was_asked_for() {
    // Technique: fault injection, both versions waiting for good, the
    // comparison asked for a deadline of a third of a second -- no run
    // that ends by itself races it. Oracle: the deadline's rule through
    // `compare`: each version's seeding run is ended at the deadline
    // asked for (with the default, an hour, this test would not
    // return), so that neither is seeded and the scenario is left out
    // for it -- status 4 (decision 0424 point 4), and its row in
    // `left-out.tsv`.
    let root = tempfile::tempdir().expect("a directory");
    let hung = Planted::new("infinity", 0).checkout(&root.path().join("hung"));
    let mut asked = asked(root.path(), (&hung, &hung), &["lobby-cold"]);
    asked.deadline = Duration::from_millis(300);
    let code = super::compare(
        &asked,
        &atomos_output::Output::kept(false).0,
        Path::new(super::instructions::VALGRIND),
    )
    .expect("compared");
    assert_eq!(status(code), crate::task::INCOMPLETE);
    let left = std::fs::read_to_string(asked.into.join("left-out.tsv")).expect("written");
    assert_eq!(
        left,
        format!("scenario\tcause\nlobby-cold\t{}\n", super::UNSEEDED)
    );
}

#[test]
fn the_bench_writes_into_a_directory_of_its_own_and_stops_where_it_cannot_prepare() {
    // Technique: fault injection -- a directory that holds something
    // already, one that cannot be made, an example that cannot be
    // copied. Oracle: §6a, each an error said, status 1, and nothing
    // mixed into an earlier bench's files.
    let root = tempfile::tempdir().expect("a directory");
    let good = Planted::new("0", 0).checkout(&root.path().join("good"));
    let (status, _) = benched(&asked(
        &root.path().join("a"),
        (&good, &good),
        &["lobby-cold"],
    ));
    assert_eq!(status, 0);
    let (status, file) = benched(&asked(
        &root.path().join("a"),
        (&good, &good),
        &["lobby-cold"],
    ));
    assert_eq!(status, 1, "its directory holds the first bench's");
    assert_eq!(
        file("runs.tsv").lines().count(),
        1 + 12,
        "the first bench's, untouched"
    );
    std::fs::write(root.path().join("b"), "a file").expect("written");
    let (status, _) = benched(&asked(
        &root.path().join("b"),
        (&good, &good),
        &["lobby-cold"],
    ));
    assert_eq!(status, 1, "a directory under a file");
    let unreadable = Planted::new("0", 0).checkout(&root.path().join("unreadable"));
    let secret = unreadable.join("examples/lobby/unreadable.yaml");
    std::fs::write(&secret, "x").expect("written");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test closes the example it just wrote to provoke a refusal"
    )]
    std::fs::set_permissions(&secret, std::os::unix::fs::PermissionsExt::from_mode(0o000))
        .expect("unreadable");
    let (status, _) = benched(&asked(
        &root.path().join("c"),
        (&good, &unreadable),
        &["lobby-cold"],
    ));
    assert_eq!(status, 1, "cp could not copy the example");
}

/// A planted `atomos` whose test keeps the machine under test's
/// console and its daemon's transcript where `ATOMOS_TEST_CONSOLES` names,
/// its daemon saying the machine had spent `processor` nanoseconds as it
/// started, beside a prober's that says nothing; [`Kept`] says what else.
pub(in crate::bench) fn machine(root: &Path, at: &str, processor: &str, kept: Kept) -> PathBuf {
    tested_machine(root, at, (processor, kept), 0)
}

/// [`machine`], its test exiting `status`: 1, a test whose claims did not
/// all hold.
fn tested_machine(root: &Path, at: &str, (processor, kept): (&str, Kept), status: u8) -> PathBuf {
    testing((processor, kept), status).checkout(&root.join(at))
}

/// [`tested_machine`]'s `atomos`, its checkout not laid out yet.
fn testing((processor, kept): (&str, Kept), status: u8) -> Planted {
    let route = r#"printf '[\n{"name":"Test kiosk01.efi","cat":"route","ph":"X","ts":0,"dur":5,"pid":1,"tid":1}' > "$ATOMOS_TIMINGS""#;
    let said = [
        format!("TESTD measured started 5000000000 {processor}"),
        "TESTD measured ready 9000000000 9000000000".to_owned(),
        "TESTD measured units 2".to_owned(),
        "TESTD measured memory a.service 4096".to_owned(),
        "TESTD measured memory init.scope 8192".to_owned(),
    ]
    .into_iter()
    .chain(match kept {
        Kept::Nothing => Some("TESTD measured nothing\t/proc/stat could not be read".to_owned()),
        Kept::Broken => Some("TESTD measured readyy 9000000000 9000000000".to_owned()),
        _ => None,
    })
    .collect::<Vec<_>>();
    // As printf writes it: a line feed and a tab by their escapes.
    let printed = |text: String| text.replace('\n', "\\n").replace('\t', "\\t");
    let mut records: String = said
        .iter()
        .zip(1..)
        .map(|(line, number)| atomos_test_world::transcript::record(number, line))
        .collect();
    if kept == Kept::Cut {
        // QEMU ended in the middle of the last record.
        records.truncate(records.len() - 5);
    }
    let transcript = printed(records);
    let console = match kept {
        Kept::Silent => String::new(),
        Kept::Once | Kept::Twice | Kept::Nothing | Kept::Unreadable | Kept::Broken | Kept::Cut => {
            format!(
                r#"if [ "$verb" = test ]; then for run in 1 {}; do \
                     at="$ATOMOS_TEST_CONSOLES/run-$run"; mkdir -p "$at"; \
                     printf 'TESTD measured nothing\tthe prober measures nothing\n' > "$at/prober.serial.log"; \
                     printf '1 50 TESTD measured nothing\tthe prober measures nothing\n' > "$at/prober.transcript"; \
                     printf '[    1.0] kernel\n%s' '{}' > "$at/image.serial.log"; \
                     printf '{transcript}' > "$at/image.transcript"; {}\
                   done; fi; "#,
                if kept == Kept::Twice { "2" } else { "" },
                said.join("\n"),
                if kept == Kept::Unreadable {
                    r#"chmod 000 "$at/image.transcript"; "#
                } else {
                    ""
                }
            )
        }
    };
    Planted::new("0", 0)
        .timed(&format!(
            r#"if [ "$verb" = test ]; then {route}; else {TIMED}; fi"#
        ))
        .then(&format!(
            r#"{console}[ "$verb" = test ] && exit {status}; exit 0"#
        ))
}

/// Verifies: REQ-CI-802. Technique: decision-table. Oracle: specification.
#[test]
fn a_machine_whose_claims_did_not_all_hold_is_judged_by_its_start() {
    // Technique: decision table, both versions' tests leaving a claim
    // unheld in every run, the candidate's machine slower to start or
    // not, against both versions' claims holding. Oracle: the bench's
    // rule -- the machine's start, read before the first claim, judged
    // though the claims are the effect stage's; the programs' time, of
    // a test that stops early, said and not judged, and judged where
    // every claim held.
    let root = tempfile::tempdir().expect("a directory");
    let at = root.path();
    let before = tested_machine(at, "before", ("1000000000", Kept::Once), 1);
    let slower = tested_machine(at, "slower", ("8000000000", Kept::Once), 1);
    let held = machine(at, "held", "1000000000", Kept::Once);
    let line = |verdicts: &str, measure: &str| {
        verdicts
            .lines()
            .find(|line| line.starts_with(&format!("lobby-test\tfirst\t{measure}\t")))
            .unwrap_or_default()
            .to_owned()
    };
    let (status, file) = benched(&asked(&at.join("a"), (&before, &slower), &["lobby-test"]));
    assert_eq!(status, 1, "{}", file("verdicts.tsv"));
    let verdicts = file("verdicts.tsv");
    assert!(
        line(&verdicts, "machine-start-cpu").ends_with("\t0.10\tslower\tslower"),
        "{verdicts}"
    );
    assert!(
        line(&verdicts, "cpu").contains("\t0.03\t") && line(&verdicts, "cpu").ends_with("\tsaid"),
        "{verdicts}"
    );
    assert!(file("runs.tsv").contains("\tclaims-failed\n"));
    let (status, file) = benched(&asked(&at.join("b"), (&before, &before), &["lobby-test"]));
    assert_eq!(status, 0, "{}", file("left-out.tsv"));
    assert_eq!(file("left-out.tsv"), "scenario\tcause\n");
    assert!(line(&file("verdicts.tsv"), "cpu").ends_with("\tsaid"));
    let (status, file) = benched(&asked(&at.join("c"), (&held, &held), &["lobby-test"]));
    assert_eq!(status, 0, "{}", file("verdicts.tsv"));
    let verdicts = file("verdicts.tsv");
    assert!(line(&verdicts, "cpu").ends_with("\theld"), "{verdicts}");
    assert!(
        line(&verdicts, "machine-start-cpu").ends_with("\tsame\theld"),
        "{verdicts}"
    );
}

/// What a planted machine's test keeps of its console.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::bench) enum Kept {
    /// One run's, as `atomos test` keeps it.
    Once,
    /// Two runs', which no one test keeps.
    Twice,
    /// None.
    Silent,
    /// One run's, its daemon saying at its end why it measured nothing.
    Nothing,
    /// One run's, which cannot be read.
    Unreadable,
    /// One run's, a line of the readings that does not read after its
    /// mark, so that which reading it was is not known.
    Broken,
    /// One run's, its transcript ending inside its last record, as where
    /// QEMU ended in the middle of it.
    Cut,
}

/// Verifies: REQ-CI-802. Technique: fault-injection. Oracle: specification.
#[test]
fn a_line_that_does_not_read_costs_what_it_held_not_the_run() {
    // Technique: fault injection, a line of the candidate's readings that
    // does not read right after its mark, in every run.
    // Oracle: the readings' rule (bench::readings) -- a line whose reading
    // cannot be told spoils readiness and the memory, said alone, not the
    // start -- and the bench's: a measure some run did not say is
    // unjudged, the start still the gate.
    let root = tempfile::tempdir().expect("a directory");
    let at = root.path();
    let before = machine(at, "before", "1000000000", Kept::Once);
    let broken = machine(at, "broken", "1000000000", Kept::Broken);
    let (status, file) = benched(&asked(&at.join("a"), (&before, &broken), &["lobby-test"]));
    assert_eq!(status, 0, "{}", file("verdicts.tsv"));
    let verdicts = file("verdicts.tsv");
    let line = |measure: &str| {
        verdicts
            .lines()
            .find(|line| line.starts_with(&format!("lobby-test\tfirst\t{measure}\t")))
            .unwrap_or_default()
            .to_owned()
    };
    assert!(
        line("machine-start-cpu").ends_with("\tsame\theld"),
        "{verdicts}"
    );
    assert!(
        line("machine-ready").ends_with("\tunjudged\tsaid"),
        "{verdicts}"
    );
    assert!(
        line("machine-memory").ends_with("\tunjudged\tsaid"),
        "{verdicts}"
    );
    let readings = file("readings.tsv");
    assert!(
        readings.contains("lobby-test\tbefore\t0\tpss_bytes\ta.service\t4096\n")
            && readings.contains("lobby-test\tbefore\t0\tready_ns\t-\t9000000000\n")
            && !readings.contains("lobby-test\tcandidate\t1\tpss_bytes\t")
            && !readings.contains("lobby-test\tcandidate\t1\tready_ns\t")
            && readings.contains("lobby-test\tcandidate\t1\tstarted_ns\t-\t5000000000\n"),
        "{readings}"
    );
}

/// Verifies: REQ-CI-802. Technique: decision-table. Oracle: specification.
#[test]
fn a_machine_that_spends_more_processor_time_coming_up_fails_and_its_readings_are_said() {
    // Technique: decision table over the two versions' machines -- one
    // spending eight times the processor time coming up (the breaker of the
    // image's gate), one the same, and on either side one whose console is
    // missing, kept twice, unreadable or says why it measured nothing --
    // against the verdicts and files. Oracle:
    // lobby-test's verdict -- the machine's processor time until its daemon
    // started the gate, its whole interval above 1.10 measured twice; the
    // run's own processor time, its wall time, the machine's moments and
    // memory said -- the CI's statuses for a candidate's failure and a version
    // before's, and docs/boot/testd.md's readings in readings.tsv.
    let root = tempfile::tempdir().expect("a directory");
    let at = root.path();
    let before = machine(at, "before", "1000000000", Kept::Once);
    let slower = machine(at, "slower", "8000000000", Kept::Once);
    let same = machine(at, "same", "1000000000", Kept::Once);
    let silent = machine(at, "silent", "1", Kept::Silent);
    let twice = machine(at, "twice", "1000000000", Kept::Twice);
    let nothing = machine(at, "nothing", "1000000000", Kept::Nothing);
    let unreadable = machine(at, "unreadable", "1000000000", Kept::Unreadable);
    let (status, file) = benched(&asked(&at.join("a"), (&before, &slower), &["lobby-test"]));
    assert_eq!(status, 1, "{}", file("verdicts.tsv"));
    let verdicts = file("verdicts.tsv");
    assert!(
        verdicts.starts_with(
            "scenario\tpass\tmeasure\tunit\tbefore_median\tcandidate_median\tfactor\t"
        )
    );
    for pass in ["first", "again"] {
        let line = |measure: &str| {
            verdicts
                .lines()
                .find(|line| line.starts_with(&format!("lobby-test\t{pass}\t{measure}\t")))
                .unwrap_or_default()
                .to_owned()
        };
        assert!(
            line("machine-start-cpu").starts_with(&format!(
                "lobby-test\t{pass}\tmachine-start-cpu\ts\t1.000\t8.000\t8.0000\t8.0000\t8.0000\t"
            )) && line("machine-start-cpu").ends_with("\t0.10\tslower\tslower"),
            "{verdicts}"
        );
        assert!(
            line("cpu").contains("\ts\t") && line("cpu").ends_with("\theld"),
            "the programs' time, every claim having held: {verdicts}"
        );
        for said in [
            "wall",
            "machine-start",
            "machine-ready",
            "machine-ready-cpu",
        ] {
            assert!(
                line(said).contains("\ts\t") && line(said).ends_with("\tsaid"),
                "{said}"
            );
        }
        assert!(
            line("machine-memory").starts_with(&format!(
                "lobby-test\t{pass}\tmachine-memory\tbytes\t12288.000\t12288.000\t1.0000\t"
            )) && line("machine-memory").ends_with("\tsame\tsaid"),
            "{verdicts}"
        );
    }
    let readings = file("readings.tsv");
    assert!(readings.starts_with("scenario\tversion\tround\tquantity\tof\tvalue\n"));
    for row in [
        "lobby-test\tbefore\t0\tstarted_ns\t-\t5000000000",
        "lobby-test\tbefore\t0\tstarted_processor_ns\t-\t1000000000",
        "lobby-test\tbefore\t0\tready_ns\t-\t9000000000",
        "lobby-test\tbefore\t0\tready_processor_ns\t-\t9000000000",
        "lobby-test\tbefore\t0\tpss_bytes\ta.service\t4096",
        "lobby-test\tbefore\t0\tpss_bytes\tinit.scope\t8192",
        "lobby-test\tcandidate\t11\tstarted_processor_ns\t-\t8000000000",
    ] {
        assert!(
            readings.lines().any(|line| line == row),
            "{row}: {readings}"
        );
    }
    let (status, file) = benched(&asked(&at.join("b"), (&before, &same), &["lobby-test"]));
    assert_eq!(status, 0, "{}", file("verdicts.tsv"));
    assert!(
        file("verdicts.tsv").lines().any(|line| line
            .starts_with("lobby-test\tfirst\tmachine-start-cpu\t")
            && line.ends_with("\tsame\theld")),
        "{}",
        file("verdicts.tsv")
    );
    for (name, (before, candidate), expected, left) in [
        ("c", (&before, &silent), 1, ""),
        ("d", (&before, &twice), 1, ""),
        ("f", (&before, &nothing), 1, ""),
        ("g", (&before, &unreadable), 1, ""),
        ("e", (&silent, &before), 4, super::BEFORE_FAILED),
    ] {
        let (status, file) = benched(&asked(&at.join(name), (before, candidate), &["lobby-test"]));
        assert_eq!(status, expected, "{name}");
        assert!(!file("verdicts.tsv").contains("lobby-test\t"), "{name}");
        let left = if left.is_empty() {
            String::new()
        } else {
            format!("lobby-test\t{left}\n")
        };
        assert_eq!(
            file("left-out.tsv"),
            format!("scenario\tcause\n{left}"),
            "{name}"
        );
    }
}

/// Verifies: REQ-CI-802, REQ-TEST-893. Technique: fault-injection. Oracle:
/// specification.
#[test]
fn a_machine_whose_transcript_was_cut_gives_no_reading_and_fails_its_run() {
    // Technique: fault injection, the candidate's transcript ending inside
    // its last record, as where QEMU ended in the middle of it. Oracle: the
    // transcript's one reader (docs/boot/testd.md, "Its transcript"): a
    // record cut is no reading, never a reading read short, and the run
    // fails as one whose machine said none.
    let root = tempfile::tempdir().expect("a directory");
    let at = root.path();
    let before = machine(at, "before", "1000000000", Kept::Once);
    let cut = machine(at, "cut", "1000000000", Kept::Cut);
    let (status, file) = benched(&asked(&at.join("a"), (&before, &cut), &["lobby-test"]));
    assert_eq!(status, 1, "{}", file("verdicts.tsv"));
    assert!(!file("verdicts.tsv").contains("lobby-test\t"));
    assert_eq!(file("left-out.tsv"), "scenario\tcause\n");
}

/// Verifies: REQ-CI-802. Technique: partition. Oracle: specification.
#[test]
fn a_test_judges_its_programs_and_its_machine_and_a_build_its_programs_alone() {
    // Technique: partition of the scenarios by what they judge. Oracle: the bench's rule
    // -- a test gates the programs' processor time as M15.49 built it
    // and its machine's until its daemon started (decision 0059's
    // images' start time, rule 45), at the least change of each; a
    // build, which boots no machine, the programs' alone.
    let root = tempfile::tempdir().expect("a directory");
    let planted = machine(root.path(), "one", "1000000000", Kept::Once);
    let (status, file) = benched(&asked(
        &root.path().join("a"),
        (&planted, &planted),
        &["lobby-test", "lobby-warm"],
    ));
    assert_eq!(status, 0, "{}", file("verdicts.tsv"));
    let verdicts = file("verdicts.tsv");
    let gated: Vec<(&str, &str, &str)> = verdicts
        .lines()
        .filter(|line| !line.ends_with("\tsaid"))
        .filter_map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            Some((*fields.first()?, *fields.get(2)?, *fields.get(10)?))
        })
        .skip(1)
        .collect();
    assert_eq!(
        gated,
        [
            ("lobby-warm", "cpu", "0.10"),
            ("lobby-test", "cpu", "0.03"),
            ("lobby-test", "machine-start-cpu", "0.10"),
        ],
        "{verdicts}"
    );
    assert!(
        file("readings.tsv")
            .lines()
            .skip(1)
            .all(|line| line.starts_with("lobby-test\t"))
    );
}

/// Verifies: REQ-CI-803. Technique: boundary. Oracle: specification.
#[test]
fn a_cold_build_says_its_images_bytes_and_never_judges_them() {
    // Technique: boundary, a candidate whose image is nearly twice the
    // size, a part only the seed wrote and an image only
    // the seed wrote. Oracle: decision 0279's 12.4 (F4) -- bytes
    // measured and shown, never gated -- the command reference's parts of an
    // image beside its UKI, and the run's own: what it did not write
    // is not its.
    let root = tempfile::tempdir().expect("a directory");
    let built = |efi: usize| {
        format!(
            r#"if [ "$verb" = build ]; then head -c {efi} /dev/zero > kiosk01.efi; \
                   head -c 100 /dev/zero > kiosk01.root.raw; head -c 7 /dev/zero > kiosk01.loader.efi; \
                   case "$(tail -n 1 asked.log)" in *--locked*) ;; *) \
                   head -c 5 /dev/zero > kiosk01.root-verity.raw; head -c 9 /dev/zero > old.efi ;; \
                   esac; fi; exit 0"#
        )
    };
    let small = Planted::new("0", 0)
        .then(&built(1000))
        .checkout(&root.path().join("small"));
    let large = Planted::new("0", 0)
        .then(&built(2000))
        .checkout(&root.path().join("large"));
    let (status, file) = benched(&asked(root.path(), (&small, &large), &["lobby-cold"]));
    assert_eq!(status, 0, "{}", file("verdicts.tsv"));
    let verdicts = file("verdicts.tsv");
    assert!(
        verdicts.lines().any(|line| line
            .starts_with("lobby-cold\tfirst\tbytes:kiosk01\tbytes\t1107.000\t2107.000\t")
            && line.ends_with("\tlarger\tsaid")),
        "{verdicts}"
    );
    assert!(!verdicts.contains("bytes:old"), "{verdicts}");
    assert!(!verdicts.contains("bytes:kiosk01.loader"), "{verdicts}");
    let readings = file("readings.tsv");
    assert!(
        readings
            .lines()
            .any(|line| line == "lobby-cold\tcandidate\t0\timage_bytes\tkiosk01\t2107"),
        "{readings}"
    );
    let (_, file) = benched(&asked(
        &root.path().join("w"),
        (&small, &small),
        &["lobby-warm"],
    ));
    assert!(
        !file("verdicts.tsv").contains("bytes:"),
        "a warm build's are the cold one's"
    );
}

/// Verifies: REQ-CI-804. Technique: scenario. Oracle: specification.
#[test]
fn every_comparison_of_every_scenario_says_the_images_quantities_still_awaited() {
    // Technique: scenario, the bench asked for every scenario on
    // versions that hold the lobby alone. Oracle: Q-322 -- what is not
    // measured is said, by its row, never passed -- outstanding.tsv
    // with each of decision 0059's images' quantities that waits, and
    // nothing else, and the status no waiting changes (4 here: the other
    // projects' scenarios are not compared, as their examples are
    // missing).
    let root = tempfile::tempdir().expect("a directory");
    let planted = machine(root.path(), "one", "1000000000", Kept::Once);
    let (status, file) = benched(&asked(&root.path().join("a"), (&planted, &planted), &[]));
    assert_eq!(status, crate::task::INCOMPLETE, "{}", file("left-out.tsv"));
    let outstanding = file("outstanding.tsv");
    for awaited in &super::scenario::AWAITED {
        assert!(
            outstanding.lines().any(|line| line
                == format!(
                    "{}\t{}\t{}",
                    awaited.name, awaited.outstanding.carrier, awaited.outstanding.why
                )),
            "{}: {outstanding}",
            awaited.name
        );
    }
    assert_eq!(
        outstanding.lines().count(),
        1 + super::scenario::AWAITED.len(),
        "{outstanding}"
    );
    assert!(
        file("left-out.tsv").contains(&format!("office-test\t{}\n", super::UNSEEDED)),
        "a scenario no example of the versions holds is left out, never outstanding: {}",
        file("left-out.tsv")
    );
    assert!(
        file("verdicts.tsv").contains("lobby-test\tfirst\tmachine-start-cpu\t"),
        "{}",
        file("verdicts.tsv")
    );
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-CI-802, REQ-CI-803. Technique: metamorphic. Oracle: relation.
    #[test]
    fn swapping_the_versions_turns_a_verdict_round_and_one_scale_for_both_keeps_it(
        before in proptest::collection::vec(atomos_testkit::floats::within(1.0_f64..1e3), 6),
        candidate in proptest::collection::vec(atomos_testkit::floats::within(1.0_f64..1e3), 6),
        scale in atomos_testkit::floats::within(1e-3_f64..1e3),
        bytes in proptest::bool::ANY,
    ) {
        // Technique: metamorphic, over planted series of six runs a
        // version. Oracle: the shift's definition, candidate over
        // before -- the versions swapped, slower and faster (larger
        // and smaller) change places and the rest stay; every value
        // scaled alike, nothing changes -- in the words of the
        // measure's unit.
        let unit = if bytes { super::Unit::Bytes } else { super::Unit::Seconds };
        let measure = |values: [&Vec<f64>; 2]| super::Measure {
            name: "m".to_owned(),
            unit,
            gates: true,
            least: 0.10,
            criterion: atomos_statistics::Criterion::Interval,
            row: None,
            values: values.map(|values| values.iter().copied().map(Some).collect()),
        };
        let word = |measure: super::Measure| measure.verdict();
        let forth = word(measure([&before, &candidate]));
        let back = word(measure([&candidate, &before]));
        let turned = |word: &'static str| match word {
            "slower" => "faster",
            "faster" => "slower",
            "larger" => "smaller",
            "smaller" => "larger",
            other => other,
        };
        proptest::prop_assert_eq!(turned(forth), back);
        let scaled = |values: &Vec<f64>| values.iter().map(|value| value * scale).collect::<Vec<f64>>();
        let (before_scaled, candidate_scaled) = (scaled(&before), scaled(&candidate));
        proptest::prop_assert_eq!(word(measure([&before_scaled, &candidate_scaled])), forth);
    }
}

/// Verifies: REQ-CI-802, REQ-CI-803. Technique: boundary. Oracle: specification.
#[test]
fn a_measure_some_run_did_not_say_is_said_and_never_compared() {
    // Technique: boundary, one run of six without the value, and a
    // value of nought. Oracle: the bench's rule -- every run's value
    // or none -- and the statistic's refusal of a value that is no
    // time above nought.
    let measure = |before: Vec<Option<f64>>| super::Measure {
        name: "machine-memory".to_owned(),
        unit: super::Unit::Memory,
        gates: false,
        least: 0.1,
        criterion: atomos_statistics::Criterion::Interval,
        row: None,
        values: [before, vec![Some(1.0); 6]],
    };
    let mut missing = vec![Some(1.0); 6];
    missing[3] = None;
    assert_eq!(measure(missing).verdict(), "unjudged");
    assert_eq!(measure(vec![Some(0.0); 6]).verdict(), "unjudged");
    assert_eq!(measure(vec![Some(1.0); 6]).verdict(), "same");
    assert_eq!(measure(vec![Some(0.5); 6]).verdict(), "larger");
    assert_eq!(measure(vec![Some(2.0); 6]).verdict(), "smaller");
    assert_eq!(super::Unit::Bytes.said(3.0 * 1_048_576.0), "3.1\u{a0}MB");
    assert_eq!(super::Unit::Memory.said(3.0 * 1_048_576.0), "3\u{a0}MiB");
    assert_eq!(super::Unit::Seconds.said(2.0), "2.00 s");
}

#[test]
fn a_test_alone_is_seeded_from_its_project_s_build_and_failed_claims_judge_the_start_alone() {
    // Technique: example and fault injection, `atomos test` named
    // alone, its claims holding and not. Oracle: the seed's rule -- a
    // tested seed is made from the project's build, laid out with its
    // settings -- `atomos test`'s
    // status 1 for claims that did not hold (its help), and the
    // bench's rule for such runs: the programs' time said, not judged,
    // the machine's start judged, nothing left out.
    let root = tempfile::tempdir().expect("a directory");
    let tested =
        |status: u8, at: &str| tested_machine(root.path(), at, ("1000000000", Kept::Once), status);
    let (held, unheld) = (tested(0, "held"), tested(1, "unheld"));
    let unbuilt = Planted::new("0", 1).checkout(&root.path().join("unbuilt"));
    let (status, file) = benched(&asked(
        &root.path().join("a"),
        (&held, &held),
        &["lobby-test"],
    ));
    assert_eq!(status, 0);
    assert!(
        file("verdicts.tsv").contains("lobby-test\tfirst\twall\t"),
        "{}",
        file("verdicts.tsv")
    );
    assert!(
        root.path()
            .join("a/into/candidate/projects/lobby/kiosk01.settings.yaml")
            .is_file(),
        "the seed's settings, though its build was not asked for"
    );
    let (status, file) = benched(&asked(
        &root.path().join("b"),
        (&unheld, &unheld),
        &["lobby-test"],
    ));
    assert_eq!(status, 0, "{}", file("verdicts.tsv"));
    assert!(
        file("verdicts.tsv")
            .lines()
            .any(|line| line.starts_with("lobby-test\tfirst\tcpu\t") && line.ends_with("\tsaid")),
        "{}",
        file("verdicts.tsv")
    );
    assert_eq!(file("left-out.tsv"), "scenario\tcause\n");
    assert!(
        file("runs.tsv")
            .lines()
            .skip(1)
            .all(|line| line.ends_with("\tclaims-failed"))
    );
    let (status, _) = benched(&asked(
        &root.path().join("c"),
        (&held, &unbuilt),
        &["lobby-test"],
    ));
    assert_eq!(
        status, 1,
        "the candidate's build, which its test is seeded from, failed"
    );
}

#[test]
fn a_test_that_asked_every_claim_is_measured_whatever_its_claims_say() {
    // Technique: decision table over the exit status, the scenario's
    // kind, the test's route and a failed step. Oracle: `atomos
    // test`'s exit status 1 for claims that did not hold (its help),
    // and the timeline's outcomes.
    use atomos_syscall_process::supervision::Exit;
    let event = |phase: &str, name: &str, outcome: Option<&str>| super::timeline::Timed {
        route: "Test kiosk01.efi".to_owned(),
        name: name.to_owned(),
        phase: phase.to_owned(),
        module: None,
        outcome: outcome.map(str::to_owned),
        began: 0.0,
        took: 1.0,
    };
    let route = event("route", "Test kiosk01.efi", None);
    let asked = event("other", "Wait for its answers", Some("ran"));
    let broke = event("other", "Start the prober on 1 wire", Some("failed"));
    let test = super::scenario::named("lobby-test").expect("named");
    let build = super::scenario::named("lobby-cold").expect("named");
    let whole = [route.clone(), asked.clone()];
    assert!(super::completed(test, Exit::Code(1), &whole));
    assert!(!super::completed(test, Exit::Code(1), &[route, broke]));
    assert!(!super::completed(test, Exit::Code(1), &[asked]));
    assert!(!super::completed(test, Exit::Code(2), &whole));
    assert!(!super::completed(test, Exit::Signal(9), &whole));
    assert!(!super::completed(build, Exit::Code(1), &whole));
}

#[test]
fn a_directory_whose_disk_cannot_hold_the_seeds_is_refused_before_anything_is_laid_out() {
    // Technique: boundary values of the room -- one byte short of each
    // seed and a run's copy, and exactly that -- and fault injection,
    // a directory df cannot answer for. Oracle: the rule the bench
    // keeps since a run filled a build host's system disk: room for
    // every seed it makes and one copy, or nothing written.
    let into = Path::new("/srv/bench");
    let seed = 6_u64 << 30;
    assert!(super::roomy(into, (seed * 5, seed), 4).is_ok());
    assert!(matches!(
        super::roomy(into, (seed * 5 - 1, seed), 4),
        Err(super::Error::Cramped { seeds: 4, need, .. }) if need == seed * 5
    ));
    let said = super::roomy(into, (seed, seed), 4)
        .expect_err("cramped")
        .to_string();
    assert!(
        said.starts_with("/srv/bench has 6 GiB free, and the bench's 4 seed(s)"),
        "{said}"
    );
    assert!(super::roomy(into, (0, 0), 10).is_ok());
    // Each project's build, and a tested build where a scenario tests.
    let named = |names: &[&str]| -> Vec<&'static super::Scenario> {
        names
            .iter()
            .map(|name| super::scenario::named(name).expect("named"))
            .collect()
    };
    assert_eq!(super::seeds(&named(&["office-cold", "office-warm"])), 1);
    assert_eq!(
        super::seeds(&named(&["lobby-cold", "lobby-test", "studio-warm"])),
        3
    );
    assert_eq!(super::seeds(&[]), 0);
    // df answers for a directory there is, and not for one there is not.
    let here = tempfile::tempdir().expect("a directory");
    assert!(super::room(here.path()).expect("df answers") > 0);
    assert!(matches!(
        super::room(&here.path().join("nowhere")),
        Err(super::Error::Roomless { .. })
    ));
    // As a person runs it: a seed of a tebibyte, the most the bench
    // takes, and its copy, into a directory under /dev/shm, tmpfs, whose
    // whole size the check below holds below the two -- not the system's
    // temporary directory, which may lie on a work disk that holds them
    // (the release host's does) -- and the refusal leaves the directory
    // as it found it, empty.
    let seed: u64 = 1024 << 30;
    let memory = tempfile::tempdir_in("/dev/shm").expect("a directory in memory");
    let size = atomos_syscall::fs::statvfs(memory.path()).expect("its size");
    assert!(
        size.f_blocks * size.f_frsize < seed * 2,
        "/dev/shm holds less than a seed of a tebibyte and its copy"
    );
    let version = Planted::new("0", 0).checkout(&here.path().join("version"));
    let mut cramped = asked(
        &memory.path().join("a"),
        (&version, &version),
        &["lobby-cold"],
    );
    cramped.seed_room = seed;
    let (status, _) = benched(&cramped);
    assert_eq!(status, 1, "the bench could not run");
    assert_eq!(
        std::fs::read_dir(memory.path().join("a/into"))
            .expect("made")
            .count(),
        0,
        "nothing laid out"
    );
}

/// Verifies: REQ-CI-802. Technique: partition. Oracle: specification.
#[test]
fn every_place_is_made_whole_against_the_bench_s_own_directory() {
    // Technique: partition, a place relative and one empty. Oracle:
    // the bench's rule -- every run starts in its project's directory,
    // where a relative place would name another, the machine's
    // consoles among them -- and the tree's: a place that is empty names
    // nothing, and is refused before the bench reads it.
    let Ok(Ok(relative)) = measured("--before b --candidate ./c --into i/j") else {
        panic!("a run");
    };
    let here = std::env::current_dir().expect("the test's directory");
    assert_eq!(
        [relative.before, relative.candidate, relative.into],
        [here.join("b"), here.join("c"), here.join("i/j")]
    );
    assert_eq!(
        read("build synthetic --scale 1 --into s"),
        Ok(Ok(Task::Synthetic {
            scale: 1,
            into: here.join("s")
        }))
    );
    assert_eq!(
        read(&format!(
            "budget verify {} --candidate c --into i",
            super::instructions::ROW
        )),
        Ok(Ok(Task::Count {
            checkout: here.join("c"),
            into: here.join("i")
        }))
    );
    assert!(
        matches!(
            measured("--before b --candidate c --into="),
            Err(Refusal::InvalidArgument { ref of, .. }) if of == "--into"
        ),
        "{:?}",
        measured("--before b --candidate c --into=")
    );
}

#[test]
fn the_synthetic_project_is_written_where_asked_and_never_over_a_directory() {
    // Technique: example-based, and a boundary: the directory there
    // already. Oracle: the help of build synthetic -- a directory not
    // there yet -- and the CI's statuses, 0 written, 1 refused.
    let root = tempfile::tempdir().expect("a directory");
    let into = root.path().join("synthetic");
    let asked = [
        "build".to_owned(),
        "synthetic".to_owned(),
        "--scale".to_owned(),
        "1".to_owned(),
        "--into".to_owned(),
        into.display().to_string(),
    ];
    // What the bench says, kept: the test reads what it wrote.
    let (output, _kept) = atomos_output::Output::kept(false);
    assert_eq!(ran(&asked, &output), ExitCode::SUCCESS);
    assert!(into.join("atomos.project.yaml").is_file());
    assert_eq!(ran(&asked, &output), ExitCode::FAILURE, "written over");
}

#[test]
fn a_scenario_measured_without_its_row_of_the_candidate_s_table_is_refused() {
    // Technique: fault injection, each of the candidate's two rows of
    // the scenario taken out in turn. Oracle: C-BUDGETS-1 -- every
    // scenario has a row of each of its times -- and the bench's
    // refusal, naming the time, before anything is laid out; every other
    // scenario planned with its own rows' bounds.
    let root = tempfile::tempdir().expect("a directory");
    let lobby = super::scenario::named("lobby-cold").expect("named");
    let others: Vec<&'static super::Scenario> = super::scenario::ALL
        .iter()
        .filter(|scenario| scenario.name != "lobby-cold")
        .collect();
    let (output, kept) = atomos_output::Output::kept(false);
    for (row, time) in [
        ("bench-lobby-cold\t", "processor time"),
        ("bench-lobby-cold-wall\t", "wall time"),
    ] {
        let version = Planted::new("0", 0).checkout(&root.path().join(time));
        let table = version.join(atomos_conformance::budgets::LIST);
        let text = std::fs::read_to_string(&table).expect("the table");
        let kept: Vec<&str> = text.lines().filter(|line| !line.starts_with(row)).collect();
        std::fs::write(&table, kept.join("\n") + "\n").expect("written");
        let asked = asked(
            &root.path().join(format!("{time} asked")),
            (&version, &version),
            &["lobby-cold"],
        );
        let refused = super::planned(&[lobby], &asked, &output)
            .err()
            .map(|error| atomos_error::said(&error));
        assert!(
            refused.as_deref().is_some_and(
                |said| said.contains(&format!("lobby-cold has no row of its {time}'s shift"))
            ),
            "{refused:?}"
        );
        let planned = super::planned(&others, &asked, &output).expect("every other row is there");
        assert!(
            planned
                .iter()
                .map(|(scenario, _)| scenario.name)
                .eq(others.iter().map(|scenario| scenario.name)),
            "each in its order"
        );
    }
    assert_eq!(kept.status(), "");
    // A cell the release before holds already is said, once, as the
    // scenarios are planned: spent, why, and to take it out.
    let celled = Planted::new("0", 0).checkout(&root.path().join("celled"));
    let cell = accepting(&celled, "lobby-cold", "+10 %");
    let asked = asked(
        &root.path().join("celled asked"),
        (&celled, &celled),
        &["lobby-cold"],
    );
    let planned = super::planned(&[lobby], &asked, &output);
    assert!(
        matches!(planned.as_deref(), Ok([(scenario, _)]) if scenario.name == "lobby-cold"),
        "{:?}",
        planned.err()
    );
    let said = kept.status();
    assert!(
        said.contains(&format!(
            "lobby-cold: its row's cell of ci/budgets.tsv, {cell}, accepts nothing: it is spent: \
             the release before, {}, holds its trade already -- take it out of the row",
            celled.join(atomos_conformance::budgets::LIST).display()
        )),
        "{said}"
    );
    // A release before with no table holds no cell, and that is said.
    let bare = root.path().join("bare");
    std::fs::create_dir_all(&bare).expect("made");
    let asked = Asked {
        before: bare,
        ..asked
    };
    assert!(super::planned(&[lobby], &asked, &output).is_ok());
    let said = kept.status();
    assert!(
        said.contains("the release before holds no ci/budgets.tsv: no cell is spent by it"),
        "{said}"
    );
}

/// Verifies: REQ-ARG-6, the trees of `cargo xtask build synthetic` and
/// `budget verify` (decision 0285). Technique: boundary values of the
/// scale, 0, 1 to 64 and 65, and partition of the rows and the inputs
/// beside them. Oracle: specification -- a scale from 1 to 64, --into
/// beside it; each row measured over its own input, named by its flag,
/// --rounds the synthetic project's alone.
#[test]
fn the_synthetic_project_and_the_count_are_asked_by_their_row_and_their_input() {
    let synthetic = super::synthetic::ROW;
    let count = super::instructions::ROW;
    assert_eq!(
        read("build synthetic --scale 8 --into /s"),
        Ok(Ok(Task::Synthetic {
            scale: 8,
            into: PathBuf::from("/s")
        }))
    );
    for scale in [0, 65] {
        assert_eq!(
            read(&format!("build synthetic --scale {scale} --into /s")),
            Ok(Err(Misused::Scale(scale))),
            "{scale}"
        );
    }
    assert_eq!(
        read("build synthetic --scale 1"),
        Err(Refusal::Missing(vec!["--into".to_owned()]))
    );
    assert!(matches!(
        read("build synthetic --scale 1 --into /s --before /b"),
        Err(Refusal::Scan(_))
    ));
    assert_eq!(
        read(&format!(
            "budget verify {synthetic} --atomos /a --into /m --rounds 8"
        )),
        Ok(Ok(Task::Measure {
            atomos: PathBuf::from("/a"),
            into: PathBuf::from("/m"),
            rounds: 8
        }))
    );
    assert_eq!(
        read(&format!("budget verify {synthetic} --atomos /a --into /m")),
        Ok(Ok(Task::Measure {
            atomos: PathBuf::from("/a"),
            into: PathBuf::from("/m"),
            rounds: 6
        })),
        "six rounds a scale where none are named"
    );
    assert_eq!(
        read(&format!(
            "budget verify {synthetic} --atomos /a --into /m --rounds 7"
        )),
        Ok(Err(Misused::Count {
            option: "--rounds".to_owned(),
            value: 7
        }))
    );
    assert_eq!(
        read(&format!("budget verify {count} --candidate /c --into /i")),
        Ok(Ok(Task::Count {
            checkout: PathBuf::from("/c"),
            into: PathBuf::from("/i")
        }))
    );
}

/// Verifies: REQ-ARG-6, the tree of `budget verify` (decision 0285).
/// Technique: partition of the refusals and of the misuses the tree cannot
/// say -- an input missing, two, one of the other row's, a row of none.
/// Oracle: specification -- each row measured over its own input, named by
/// its flag, --rounds the synthetic project's alone.
#[test]
fn a_budget_row_without_its_input_or_with_another_s_is_refused_or_said() {
    let synthetic = super::synthetic::ROW;
    let count = super::instructions::ROW;
    for (line, refusal) in [
        (
            format!("budget verify {synthetic} --atomos /a"),
            Refusal::Missing(vec!["--into".to_owned()]),
        ),
        (
            format!("budget verify {count} --candidate /c"),
            Refusal::Missing(vec!["--into".to_owned()]),
        ),
        (
            format!("budget verify {count} --into /i"),
            Refusal::Missing(vec!["--candidate".to_owned(), "--atomos".to_owned()]),
        ),
        (
            format!("budget verify {synthetic} --atomos /a --into /m --candidate /c"),
            Refusal::Conflict("--candidate".to_owned(), "--atomos".to_owned()),
        ),
        (
            format!("budget verify {count} --candidate /c --into /i --rounds 8"),
            Refusal::Requires("--rounds".to_owned(), "--atomos".to_owned()),
        ),
        (
            "budget verify --candidate /c --into /i".to_owned(),
            Refusal::MissingOperand("ROW"),
        ),
    ] {
        assert_eq!(read(&line), Err(refusal), "{line}");
    }
    assert!(matches!(
        read("budget verify bench-lobby-cold --candidate /c --into /i"),
        Err(Refusal::InvalidArgument {
            why: Why::Choices { .. },
            ..
        })
    ));
    for (line, row, flag) in [
        (
            format!("budget verify {count} --atomos /a --into /i"),
            count,
            "--candidate",
        ),
        (
            format!("budget verify {synthetic} --candidate /c --into /i"),
            synthetic,
            "--atomos",
        ),
    ] {
        assert!(
            matches!(
                read(&line),
                Ok(Err(Misused::Unfed { row: unfed, flag: ref named, .. }))
                    if unfed == row && named == flag
            ),
            "{line}"
        );
    }
}

/// Verifies: M3.221 (review of 2026-12-27, finding 1). Technique: error
/// guessing -- a directory that is no path, handed past the reader.
/// Oracle: specification (a misreading is the program's fault, handed
/// to the one dispatch that says it).
#[test]
fn a_misread_word_of_the_bench_goes_to_the_one_dispatch() {
    let words: Vec<OsString> = [
        "scenario",
        "verify",
        "--before",
        "/b",
        "--candidate",
        "/c",
        "--into",
        "/i",
    ]
    .iter()
    .map(OsString::from)
    .collect();
    let Ok(Read::Run(mut invocation)) =
        atomos_arguments::read(&PROGRAM, &words, &Environment::default())
    else {
        panic!("{words:?} is a run");
    };
    let into = invocation
        .given
        .iter_mut()
        .find(|given| given.flag.long == Some("into"))
        .expect("--into given");
    // A path is never empty: the reader refuses one.
    into.argument = Some(OsString::new());
    let (output, _kept) = atomos_output::Output::kept(false);
    let ran = super::run(&invocation, &output);
    assert!(
        matches!(ran, Err(crate::task::Misread::Unreadable { .. })),
        "{ran:?}"
    );
}

/// Verifies: REQ-CI-6116. Technique: partition. Oracle: specification.
///
/// The classes of `scenario why`'s grammar -- its checkout named, none
/// named, an operand beside it -- held to the tree: the base of the
/// checkout named, the tree's refusal otherwise.
#[test]
fn scenario_why_reads_the_candidate_s_checkout_and_nothing_beside_it() {
    assert_eq!(
        read("scenario why --candidate /c"),
        Ok(Ok(Task::Base(PathBuf::from("/c"))))
    );
    assert_eq!(
        read("scenario why"),
        Err(Refusal::Missing(vec!["--candidate".to_owned()]))
    );
    assert!(read("scenario why --candidate /c /d").is_err());
}

/// Verifies: REQ-ARG-6, the tree of `cargo xtask scenario verify`
/// (decision 0285). Technique: equivalence classes of the grammar (every
/// flag given, each left to its default), and boundary values of the
/// room. Oracle: specification -- the room in whole gibibytes from 0 to
/// 1024, the defaults its help says.
#[test]
fn the_command_line_reads_as_its_help_says() {
    let named = "--before /b --candidate /c --into /i";
    let Ok(Ok(asked)) = measured(&format!(
        "{named} --rounds 50 --warm-rounds 6 --scenario office-cold --scenario lobby-t"
    )) else {
        panic!("a run");
    };
    assert_eq!((asked.rounds, asked.warm_rounds), (50, 6));
    assert_eq!(
        asked.scenarios,
        ["office-cold", "lobby-test"],
        "a prefix of one name is that name"
    );
    assert_eq!(asked.before, Path::new("/b"));
    assert_eq!(asked.candidate, Path::new("/c"));
    assert_eq!(asked.into, Path::new("/i"));
    assert_eq!(asked.deadline, super::DEADLINE);
    let Ok(Ok(defaults)) = measured(named) else {
        panic!("a run");
    };
    assert_eq!(
        (defaults.rounds, defaults.warm_rounds),
        (6, 12),
        "even counts, each version first as often"
    );
    assert!(defaults.scenarios.is_empty(), "every scenario");
    assert_eq!(
        defaults.seed_room,
        6 << 30,
        "the room four seeds took, a quarter each"
    );

    // The room a seed is counted as: whole gibibytes, 0 to 1024.
    for (given, room) in [("0", 0), ("1024", 1024_u64 << 30)] {
        let Ok(Ok(asked)) = measured(&format!("{named} --seed-room {given}")) else {
            panic!("a run");
        };
        assert_eq!(asked.seed_room, room, "{given}");
    }
    assert_eq!(
        measured(&format!("{named} --seed-room 1025")),
        Ok(Err(Misused::Room(1025)))
    );
    for given in ["-1", "1.5", "six"] {
        assert!(
            matches!(
                measured(&format!("{named} --seed-room {given}")),
                Err(Refusal::InvalidArgument { ref of, .. }) if of == "--seed-room"
            ),
            "{given}"
        );
    }
    assert!(
        matches!(
            measured(&format!("{named} --accepted /l")),
            Err(Refusal::Scan(_))
        ),
        "the table of budgets is the candidate's own: no list is named"
    );
    let listed = super::listed();
    assert_eq!(
        listed.lines().filter(|line| !line.starts_with(' ')).count(),
        super::scenario::ALL.len() + super::scenario::AWAITED.len()
    );
    assert!(
        listed.contains("not measured until M5.9: PostgreSQL runs only by CloudNativePG"),
        "{listed}"
    );
    assert!(
        listed.lines().any(|line| line.starts_with("office-test ")
            && line.ends_with(
                " atomos test gw01 --settings gw01.settings.yaml --settings files.settings.yaml \
                 --leave-out breaking --leave-out disturbing --yes --cache <cache>"
            )),
        "{listed}"
    );
    assert!(
        listed.contains("not measured until M0.682: a machine with a pool is tested now"),
        "{listed}"
    );
    assert!(listed.contains(" --locked "), "{listed}");
}

/// Verifies: REQ-ARG-6, the relations and checks of `cargo xtask
/// scenario verify`'s tree (decision 0285). Technique: partition (a
/// refusal of each kind, the tree's and the bench's), boundary values of
/// the counts, odd and even. Oracle: specification -- the flags required,
/// an even count from 6 to 50, the scenarios by their names.
#[test]
fn a_command_line_the_bench_does_not_take_is_refused() {
    let named = "--before /b --candidate /c --into /i";
    for (line, missing) in [
        ("--candidate /c --into /i", "--before"),
        ("--before /b --into /i", "--candidate"),
        ("--before /b --candidate /c", "--into"),
    ] {
        assert_eq!(
            measured(line),
            Err(Refusal::Missing(vec![missing.to_owned()])),
            "{line}"
        );
    }
    assert!(matches!(measured("--before"), Err(Refusal::Scan(_))));
    assert!(matches!(measured("--fast"), Err(Refusal::Scan(_))));
    assert!(matches!(
        measured(&format!("{named} extra")),
        Err(Refusal::ExtraOperand(_))
    ));
    for count in [4, 5, 7, 49, 51, 52, 0] {
        assert_eq!(
            measured(&format!("{named} --rounds {count}")),
            Ok(Err(Misused::Count {
                option: "--rounds".to_owned(),
                value: count
            })),
            "{count}"
        );
    }
    assert!(matches!(
        measured(&format!("{named} --warm-rounds five")),
        Err(Refusal::InvalidArgument { .. })
    ));
    for scenario in ["nowhere", "office"] {
        assert!(
            matches!(
                measured(&format!("{named} --scenario {scenario}")),
                Err(Refusal::InvalidArgument {
                    why: Why::Choices { .. },
                    ..
                })
            ),
            "{scenario}: none, or more than one by a prefix"
        );
    }
}

/// Verifies: REQ-ARG-4, the tree's words of the scenarios and of the rows
/// the bench measures alone are the bench's own, in their order.
/// Technique: exhaustive. Oracle: [`super::scenario::ALL`]'s names and the
/// instruments' rows.
#[test]
fn the_tree_s_scenarios_and_rows_are_the_benchs_own() {
    let names: Vec<&str> = super::scenario::ALL
        .iter()
        .map(|scenario| scenario.name)
        .collect();
    assert_eq!(names, atomos_task_grammar::bench::SCENARIO_NAMES);
    let [engine_firewall, engine_networkmanager, engine_site_page] =
        super::engine::ROWS.map(|(_, row)| row);
    assert_eq!(
        [
            super::instructions::ROW,
            super::synthetic::ROW,
            engine_firewall,
            engine_networkmanager,
            engine_site_page,
        ],
        atomos_task_grammar::bench::BUDGET_ROWS
    );
    assert_eq!(
        super::engine::ROWS.map(|(template, _)| template),
        atomos_task_grammar::manual::TEMPLATE_NAMES
    );
}

/// Verifies: REQ-ARG-4 (the choice of `--scenario` is the bench's
/// scenarios). Technique: exhaustive. Oracle: specification (the names
/// [`super::scenario::ALL`] holds, each read through the command).
#[test]
fn the_scenarios_named_are_the_benchs() {
    for scenario in super::scenario::ALL {
        let Ok(Ok(asked)) = measured(&format!(
            "--before a --candidate b --into c --scenario {}",
            scenario.name
        )) else {
            panic!("{}: a run", scenario.name);
        };
        assert_eq!(asked.scenarios, [scenario.name], "{}", scenario.name);
    }
    assert!(matches!(
        measured("--before a --candidate b --into c --scenario kiosk-cold"),
        Err(Refusal::InvalidArgument { ref of, .. }) if of == "--scenario"
    ));
}

/// Verifies: REQ-ARG-6. Technique: one case of each command, through the
/// bench's entry. Oracle: the statuses -- 0 for the list and the help,
/// the list answered on what would be standard output, 3 for a usage
/// error, the bench's own said on what would be standard error with the
/// command it refuses.
#[test]
fn the_command_answers_its_list_and_refuses_what_it_does_not_read() {
    let (output, kept) = atomos_output::Output::kept(false);
    let asked = |line: &str| {
        let words: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
        status(ran(&words, &output))
    };
    assert_eq!(asked("scenario list"), 0);
    assert_eq!(kept.answered(), super::listed());
    assert_eq!(asked("scenario verify --help"), 0);
    assert_eq!(asked("budget verify --help"), 0);
    assert_eq!(asked("scenario verify --fast"), 3);
    assert_eq!(
        asked("scenario verify --before /b --candidate /c --into /i --rounds 7"),
        3
    );
    assert!(
        kept.status().starts_with(
            "error: cargo xtask scenario verify: --rounds takes an even count from 6 to 50, \
             not 7\n"
        ),
        "{}",
        kept.status()
    );
    assert_eq!(asked("build synthetic --scale 65 --into /s"), 3);
    assert!(
        kept.status()
            .contains("cargo xtask build synthetic: --scale takes a scale from 1 to 64, not 65"),
        "{}",
        kept.status()
    );
}

/// A planted `atomos` that a project needs an operator for: its
/// administrator made and its vault entries generated as asked,
/// `atomos validate` saying the refusals of the round's file,
/// `refused.<n>`, and every other command run only as the administrator,
/// its passphrase on its standard input.
const OPERATED: &str = r#"case "$verb" in
  admin|vault) printf '%s\n' "$ATOMOS_ADMIN_KEY" >> keys.log; exit 0 ;;
  validate)
    n=$(cat rounds 2>/dev/null || echo 0); echo $((n + 1)) > rounds
    [ -s "refused.$n" ] || exit 0
    cat "refused.$n" >&2; exit 1 ;;
esac
[ -n "$ATOMOS_ADMIN_KEY" ] || exit 8
read -r passphrase && [ ${#passphrase} = 39 ] || exit 9"#;

/// What the studio's `atomos validate` refuses, round by round, the
/// version before's with `more` besides.
fn studio_refusals(more: &str) -> [String; 2] {
    [
        format!(
            "error[choice-not-written]: ./router.atomos.yaml: `updates.reachable_from` is \
                 not written\nerror[choice-not-written]: ./files.atomos.yaml: it is not \
                 written\nerror[choice-not-written]: ./intranet.atomos.yaml: it is not \
                 written\nerror[finding-not-acknowledged]: ./desk.atomos.yaml: \
                 warning[unbuilt-receiver] holds the build\n{more}"
        ),
        "error: ./router.atomos.yaml:33:17: the vault holds no entry called \
             \"uplink-login\"\nerror: ./router.atomos.yaml:85:13: the vault holds no entry \
             called \"dyndns-password\"\n"
            .to_owned(),
    ]
}

/// A planted version in `root` with the repository's studio, operated
/// by [`OPERATED`], its validation refusing as `refused` says.
fn studio(root: &Path, refused: &[String; 2]) -> PathBuf {
    let checkout = Planted::new("0", 0).operated().checkout(root);
    let project = checkout.join("examples/studio");
    let said = crate::process::Program::new("cp")
        .arg("-a")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/studio"))
        .arg(&project)
        .output(atomos_testkit::timeout::Timeout::Start.duration())
        .expect("copied");
    assert!(said.exit.success());
    for (round, refusals) in refused.iter().enumerate() {
        std::fs::write(project.join(format!("refused.{round}")), refusals).expect("written");
    }
    checkout
}

#[test]
fn the_studio_is_operated_as_atomos_asks_and_measured_as_its_administrator() {
    // Technique: example, the studio's refusals as atomos said them on
    // a build host. Oracle: the operator's rules (bench/operator.rs)
    // -- each write where its refusal asks, the administrator's key in
    // the run's own directory and removed when it is done, every
    // command given the run's passphrase -- and the statuses.
    let root = tempfile::tempdir().expect("a directory");
    let version = studio(&root.path().join("version"), &studio_refusals(""));
    let (status, file) = benched(&asked(root.path(), (&version, &version), &["studio-warm"]));
    assert_eq!(status, 0, "{}", file("runs.tsv"));
    assert!(file("verdicts.tsv").contains("studio-warm\tfirst\tcpu\t"));
    let copy = root.path().join("into/candidate/projects/studio");
    let read = |name: &str| std::fs::read_to_string(copy.join(name)).expect("read");
    // The desks bind their network themselves, once.
    assert_eq!(
        read("desk.atomos.yaml")
            .matches("socket: pci-0000:00:03.0\n")
            .count(),
        1
    );
    assert!(
        read("router.atomos.yaml")
            .contains("updates: { reachable_from: [staff, servers, remote] }")
    );
    assert!(read("desk.atomos.yaml").contains("warning: unbuilt-receiver"));
    let keys = read("keys.log");
    assert!(
        keys.lines().count() == 3
            && keys.lines().all(|line| line
                == root
                    .path()
                    .join("into/candidate/operator/studio/id_atomos")
                    .display()
                    .to_string()),
        "{keys}"
    );
    assert!(!root.path().join("into/candidate/operator").exists());
    assert!(!root.path().join("into/before/operator").exists());
}

#[test]
fn a_version_that_asks_beyond_the_operator_s_data_fails_only_as_the_candidate() {
    // Technique: fault injection, a refusal no write of the data
    // answers, on either side. Oracle: the operator's rule -- the
    // candidate's data answers all its `atomos` asks, the version
    // before is operated as far as it reaches -- and the statuses: 1
    // for the candidate, 2 for the version before, whose scenarios of
    // the project are not compared.
    let root = tempfile::tempdir().expect("a directory");
    let good = studio(&root.path().join("good"), &studio_refusals(""));
    let more = studio(
        &root.path().join("more"),
        &studio_refusals("error[choice-not-written]: ./lab.atomos.yaml: it is not written\n"),
    );
    let (status, file) = benched(&asked(
        &root.path().join("a"),
        (&more, &good),
        &["studio-cold"],
    ));
    assert_eq!(status, crate::task::INCOMPLETE);
    assert_eq!(
        file("left-out.tsv"),
        format!("scenario\tcause\nstudio-cold\t{}\n", super::BEFORE_FAILED)
    );
    assert!(!root.path().join("a/into/before/projects/studio").exists());
    let (status, file) = benched(&asked(
        &root.path().join("b"),
        (&good, &more),
        &["studio-cold"],
    ));
    assert_eq!(status, 1);
    assert_eq!(file("runs.tsv"), "", "stopped before any run");
}

/// What the office's `atomos validate` refuses, round by round, as the
/// data of [`atomos_example_operation::OFFICE`] answers it: the two
/// machines' choices and the file server's receiver, then the gateway's
/// vault entry.
const OFFICE_REFUSALS: [&str; 2] = [
    "error[choice-not-written]: ./gw01.atomos.yaml: `updates.reachable_from` is not \
     written\nerror[choice-not-written]: ./files.atomos.yaml: it is not \
     written\nerror[finding-not-acknowledged]: ./files.atomos.yaml: warning[unbuilt-receiver] \
     holds the build\n",
    "error: ./gw01.atomos.yaml:52:16: networks.pppoe.password: the vault holds no entry called \
     \"pppoe-isp\"\n",
];

/// Verifies: REQ-CI-6207, REQ-CI-802. Technique: scenario. Oracle: specification.
#[test]
fn the_office_s_gateway_is_tested_beside_its_file_server_each_bound_by_its_own_file() {
    // Technique: scenario, the office operated and its gateway tested by
    // a planted `atomos` whose test keeps the machine under test's
    // console. Oracle: roadmap M15.145 and the manual's "Each machine
    // its own settings" -- a settings file for each machine written
    // beside the project, by name and text, and `atomos test gw01` given
    // each once, the seed as every measured run; the tested seed made
    // from the office's build, which binds nothing -- and the bench's
    // rules for a test: the gateway's start read and judged.
    let root = tempfile::tempdir().expect("a directory");
    let version = testing(("1000000000", Kept::Once), 0)
        .operated()
        .checkout(&root.path().join("version"));
    let project = version.join("examples/office");
    let said = crate::process::Program::new("cp")
        .arg("-a")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/office"))
        .arg(&project)
        .output(atomos_testkit::timeout::Timeout::Start.duration())
        .expect("copied");
    assert!(said.exit.success());
    for (round, refusals) in OFFICE_REFUSALS.iter().enumerate() {
        std::fs::write(project.join(format!("refused.{round}")), refusals).expect("written");
    }
    let (status, file) = benched(&asked(root.path(), (&version, &version), &["office-test"]));
    assert_eq!(status, 0, "{}{}", file("left-out.tsv"), file("runs.tsv"));
    assert_eq!(
        file("outstanding.tsv"),
        "scenario\tcarrier\twhy\n",
        "a comparison asked for by name says what waits only where every scenario is asked"
    );
    assert!(
        file("verdicts.tsv").contains("office-test\tfirst\tmachine-start-cpu\t"),
        "{}",
        file("verdicts.tsv")
    );
    for word in ["before", "candidate"] {
        let copy = root.path().join("into").join(word).join("projects/office");
        for settings in atomos_example_operation::OFFICE_SETTINGS {
            assert_eq!(
                std::fs::read_to_string(copy.join(settings.file)).expect("written"),
                settings.text,
                "{word}: {}",
                settings.file
            );
        }
        let asked = std::fs::read_to_string(copy.join("asked.log")).expect("its runs");
        let commands: Vec<&str> = asked
            .lines()
            .filter(|line| line.starts_with("build") || line.starts_with("test"))
            .collect();
        let tested = "test gw01 --settings gw01.settings.yaml --settings files.settings.yaml \
                      --leave-out breaking --leave-out disturbing --yes --cache ";
        assert!(
            commands.len() >= 2 + 6,
            "{word}: the seed, the tested seed and six runs: {commands:?}"
        );
        assert!(
            commands[0].starts_with("build --yes --cache "),
            "{word}: the office's seed, as it ships: {commands:?}"
        );
        assert!(
            commands[1..].iter().all(|line| line.starts_with(tested)),
            "{word}: {commands:?}"
        );
        assert!(
            asked
                .lines()
                .any(|line| line.starts_with("admin init . bench ")),
            "{word}: operated"
        );
    }
}

/// Measurement 0403's A/A: the kiosk's image started twenty times by one
/// build as both versions, its readings as the bench keeps them.
const NOISE: &str =
    include_str!("../../../../docs/measurements/0403-the-noise-of-an-image-s-start/readings.tsv");

/// Every way to split twelve runs of measurement 0403's A/A -- its first
/// six rounds, and its last six -- into two versions of six, the rounds
/// lobby-test asks for, the candidate's runs times `factor`: how many
/// splits its gate judges slower, the same and undecided, and the highest
/// lower end of an interval.
fn noise_judged(factor: f64) -> (usize, usize, usize, f64) {
    let started: Vec<f64> = NOISE
        .lines()
        .filter_map(|line| {
            let mut fields = line.split('\t');
            let quantity = fields.nth(3)?;
            let value = fields.nth(1)?;
            (quantity == "started_processor_ns")
                .then(|| value.parse::<f64>().ok())
                .flatten()
        })
        .collect();
    assert_eq!(started.len(), 20, "a run a version a round, ten rounds");
    let least = super::scenario::MACHINE_LEAST;
    let (mut slower, mut same, mut undecided, mut highest) = (0, 0, 0, 0.0_f64);
    for runs in [
        started.iter().take(12).copied().collect::<Vec<f64>>(),
        started.iter().skip(8).copied().collect(),
    ] {
        for split in 0_u16..1 << 12 {
            if split.count_ones() != 6 {
                continue;
            }
            let (mut before, mut candidate) = (Vec::new(), Vec::new());
            for (index, value) in runs.iter().enumerate() {
                if split >> index & 1 == 1 {
                    candidate.push(value * factor);
                } else {
                    before.push(*value);
                }
            }
            let shift =
                atomos_statistics::compared(&before, &candidate, super::CONFIDENCE).expect("times");
            highest = highest.max(shift.low);
            match shift.verdict(least) {
                atomos_statistics::Verdict::Slower => slower += 1,
                atomos_statistics::Verdict::Same => same += 1,
                atomos_statistics::Verdict::Undecided => undecided += 1,
                atomos_statistics::Verdict::Faster => {}
            }
        }
    }
    (slower, same, undecided, highest)
}

/// Verifies: REQ-CI-802. Technique: exhaustive. Oracle: observation.
#[test]
fn the_same_image_twice_is_judged_slower_by_no_split_of_measurement_0403() {
    // Technique: exhaustive over the splits of measurement 0403's runs
    // (noise_judged). Oracle: the measurement -- no split slower (no
    // false alarm of a first pass, so none of two), none the same, every
    // one undecided, and the gate's least change, 10 %, above the highest
    // lower end of an interval, 6.79 %.
    let (slower, same, undecided, highest) = noise_judged(1.0);
    assert_eq!((slower, same, undecided), (0, 0, 1848));
    assert_eq!(format!("{highest:.4}"), "1.0679");
    let least = super::scenario::MACHINE_LEAST;
    assert!(highest < 1.0 + least, "{highest}");
}

/// Verifies: REQ-CI-802. Technique: fault-injection. Oracle: observation.
#[test]
fn a_slower_start_is_told_from_measurement_0403_s_noise_as_its_size_says() {
    // Technique: fault injection, the breaker of the gate on measured
    // noise: the candidate's runs of measurement 0403 made slower by a
    // factor. Oracle: the measurement's table of the gate's power -- how
    // many of the 1848 splits each slowdown -- a quarter, a half, twice
    // and three times the time -- is judged slower in: 46, 216, 1351 and
    // all, the rest undecided.
    let told: Vec<(usize, usize, usize)> = [1.25, 1.5, 2.0, 3.0]
        .into_iter()
        .map(|factor| {
            let (slower, same, undecided, _) = noise_judged(factor);
            (slower, same, undecided)
        })
        .collect();
    assert_eq!(
        told,
        [(46, 0, 1802), (216, 0, 1632), (1351, 0, 497), (1848, 0, 0)]
    );
}
