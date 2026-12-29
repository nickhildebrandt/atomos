// SPDX-License-Identifier: Apache-2.0

//! A command measured against another as the bench compares two versions:
//! the command line read as its tree says, the statistic held to a case computed by
//! hand, and planted commands -- shells that keep a processor busy for as
//! long as they are told -- run end to end: the same command twice judged
//! the same, one sixteen times as busy judged slower, a command that fails
//! failing the comparison, and the record the bench writes for every
//! scenario written for them (roadmap M15.147).

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use atomos_arguments::{Asked as Read, Environment, Refusal};
use atomos_output::Output;

use super::{Asked, bound, compare};
use crate::bench::host::Shared;
use crate::bench::{Came, Measurement, Misused, Pass, Rows, Subject, Task, judged, task_of};
use crate::task::grammar::PROGRAM;

/// The words of `line`, as a shell would split it.
fn words(line: &str) -> Vec<String> {
    line.split_whitespace().map(str::to_owned).collect()
}

/// What `command measure` with `words` after it comes to: the measurement
/// asked, the bench's own refusal, or the tree's.
fn read(words: &[String]) -> Result<Result<Asked, Misused>, Refusal> {
    let words: Vec<OsString> = ["command", "measure"]
        .into_iter()
        .map(OsString::from)
        .chain(words.iter().map(OsString::from))
        .collect();
    match atomos_arguments::read(&PROGRAM, &words, &Environment::default()) {
        Ok(Read::Run(invocation)) => Ok(task_of(&invocation).map(|task| match task {
            Task::Commands(asked) => asked,
            other => panic!("{words:?}: {other:?}"),
        })),
        Ok(other) => panic!("{words:?}: {other:?}"),
        Err(error) => {
            assert_eq!(error.status, 3, "{words:?}");
            Err(error.refusal)
        }
    }
}

/// Verifies: REQ-CI-6145. Technique: equivalence classes of the grammar,
/// and boundary values of the counts, the least change and the name.
/// Oracle: the tree's `command measure` -- every word of a command its
/// own, in its order, whatever it looks like, the reference's by
/// `--against` and the command measured's its operands; an even count from
/// 6 to 50, 6 unless named; a whole percentage from 1 to 99, always named
/// -- and its statuses: 3 for a usage error.
#[test]
fn the_command_line_names_each_word_of_two_commands_and_the_least_change() {
    let Ok(Ok(asked)) = read(&words(
        "--into /i --least 1 --input-file /in --name pcre2-short --rounds 50 \
         --against env --against LD_LIBRARY_PATH=/a --against pcre2grep --against -c \
         --against --b -- fail pcre2grep -c fail",
    )) else {
        panic!("a measurement of a command");
    };
    assert_eq!(
        asked,
        Asked {
            name: "pcre2-short".to_owned(),
            commands: [
                words("env LD_LIBRARY_PATH=/a pcre2grep -c --b"),
                words("fail pcre2grep -c fail"),
            ],
            input: Some(PathBuf::from("/in")),
            into: PathBuf::from("/i"),
            rounds: 50,
            least: 1,
            deadline: crate::bench::DEADLINE,
        },
        "a word that looks like an option is the command's, as --against and -- name it"
    );
    assert!((asked.least() - 0.01).abs() < 1e-12);
    let defaults = read(&words("--into /i --least 3 --against true true"))
        .expect("read")
        .expect("taken");
    assert_eq!(
        (defaults.name.as_str(), defaults.rounds, defaults.input),
        ("command", 6, None)
    );
    for least in ["0", "100", "300"] {
        assert_eq!(
            read(&words(&format!(
                "--into /i --least {least} --against true true"
            ))),
            Ok(Err(Misused::Least(least.parse().expect("a number")))),
            "{least}"
        );
    }
    for least in ["1.5", "-3", "three"] {
        assert!(
            read(&words(&format!(
                "--into /i --least {least} --against true true"
            )))
            .is_err(),
            "{least}: the tree's"
        );
    }
    for name in ["..", ".", "a/b", "a b\u{e9}", "x:y"] {
        let mut line = words("--into /i --least 3 --against true true --name");
        line.push(name.to_owned());
        assert_eq!(
            read(&line),
            Ok(Err(Misused::Name(name.to_owned()))),
            "{name}"
        );
    }
    assert!(matches!(
        read(&words("--name x.y_z-1 --into /i --least 3 --against a b")),
        Ok(Ok(_))
    ));
    let mut tabbed = words("--into /i --least 3 --against");
    tabbed.extend(["a\tb".to_owned(), "b".to_owned()]);
    assert_eq!(
        read(&tabbed),
        Ok(Err(Misused::Word {
            option: "--against".to_owned(),
            word: "a\tb".to_owned()
        }))
    );
    for incomplete in [
        "--least 3 --against a b",
        "--into /i --against a b",
        "--into /i --least 3 b",
        "--into /i --least 3 --against a",
    ] {
        assert!(
            read(&words(incomplete)).is_err(),
            "{incomplete}: the tree's"
        );
    }
    assert!(matches!(
        read(&words("--into /i --least 3 --rounds 7 --against a b")),
        Ok(Err(Misused::Count { .. }))
    ));
    let said = |error: Misused| atomos_error::said(&error);
    assert_eq!(
        said(Misused::Least(0)),
        "--least takes a whole percentage from 1 to 99, not 0"
    );
    let status =
        crate::bench::tests::ran(&words("command measure --into /i"), &Output::kept(false).0);
    assert_eq!(status, std::process::ExitCode::from(3));
}

/// A run that took `cpu` seconds of the processor, and as long on the
/// clock.
fn run(cpu: f64) -> Measurement {
    Measurement {
        wall: cpu,
        host: Shared {
            cpu,
            others: 0.0,
            load: 0.0,
        },
        phases: Vec::new(),
        timed: Vec::new(),
        machine: None,
        images: Vec::new(),
    }
}

/// Verifies: REQ-CI-6145, REQ-CI-630. Technique: a case computed by hand.
/// Oracle: the definitions, worked on paper -- A took 1 s in each of six
/// rounds, B 1.05, 1.10, 1.15, 1.20, 1.25 and 1.30 s, so the 36 ratios
/// B/A are each of B's six times over; their median lies between the
/// 18th and the 19th, 1.15 and 1.20, so the factor is sqrt(1.15 x 1.20) =
/// 1.1747; for six runs a side the Mann-Whitney statistic's four
/// arrangements of U <= 2 of the 924 are 0.43 %, within the tail of
/// 0.5 %, and the seven of U <= 3 are not, so the 99 % interval runs from
/// the third ratio to the third from the top, [1.05, 1.30], attaining
/// 1 - 8/924 = 99.13 %. Against 3 % its low bound is above 1.03: slower;
/// against 10 % it reaches past 1.10 either way: undecided.
#[test]
fn the_statistic_gives_the_verdict_worked_by_hand() {
    let runs = [
        vec![run(1.0); 6],
        [1.05, 1.10, 1.15, 1.20, 1.25, 1.30].map(run).to_vec(),
    ];
    let subject = Subject {
        name: "hand",
        tests: false,
        timed: false,
    };
    let (output, _kept) = Output::kept(false);
    for (least, verdict, came) in [
        (0.03, "slower\tslower", Came::Slower),
        (0.10, "undecided\theld", Came::Held),
    ] {
        let mut rows = Rows::default();
        assert_eq!(
            judged(
                subject,
                (&runs, false),
                (&bound(least), &Pass::First),
                (&output, &mut rows)
            )
            .0,
            came
        );
        assert!(
            rows.verdicts.contains(&format!(
                "hand\tfirst\tcpu\ts\t1.000\t1.175\t1.1747\t1.0500\t1.3000\t0.9913\t{least:.2}\t\
                 {verdict}\n"
            )),
            "{}",
            rows.verdicts
        );
        assert!(
            rows.verdicts
                .contains("hand\tfirst\twall\ts\t1.000\t1.175\t1.1747\t"),
            "the wall time said beside it: {}",
            rows.verdicts
        );
        assert!(
            rows.verdicts.lines().all(|line| !line.contains("machine-")),
            "no machine's start: {}",
            rows.verdicts
        );
    }
    // Two equal commands: B's six times are A's in another order, so the
    // 36 log ratios are symmetric about nought -- the factor exactly 1 --
    // and the widest, 1.005 / 0.995, lies within 3 % either way: the same.
    let times = [1.000, 1.005, 0.995, 1.002, 0.998, 1.000];
    let equal = [
        times.map(run).to_vec(),
        [0.998, 1.000, 1.002, 0.995, 1.000, 1.005].map(run).to_vec(),
    ];
    let mut rows = Rows::default();
    assert_eq!(
        judged(
            subject,
            (&equal, false),
            (&bound(0.03), &Pass::First),
            (&output, &mut rows)
        )
        .0,
        Came::Held
    );
    let cpu = rows
        .verdicts
        .lines()
        .find(|line| line.starts_with("hand\tfirst\tcpu\t"))
        .unwrap_or_default();
    assert!(
        cpu.starts_with("hand\tfirst\tcpu\ts\t1.000\t1.000\t1.0000\t")
            && cpu.ends_with("\t0.03\tsame\theld"),
        "{}",
        rows.verdicts
    );
}

/// A planted command: a shell that counts to `count`, its processor's
/// work, says the bytes of its standard input, and exits `status`.
fn planted(count: u32, status: u8) -> Vec<String> {
    vec![
        "/bin/sh".to_owned(),
        "-c".to_owned(),
        format!("i=0; while [ $i -lt {count} ]; do i=$((i + 1)); done; wc -c; exit {status}"),
    ]
}

/// A measurement of `measured` against `against` asked into `root`'s
/// `into`, six rounds, the least change `least` per cent, the input
/// `input`.
fn asked(root: &Path, [against, measured]: [Vec<String>; 2], least: u8, input: &Path) -> Asked {
    Asked {
        name: "planted".to_owned(),
        commands: [against, measured],
        input: Some(input.to_owned()),
        into: root.join("into"),
        rounds: 6,
        least,
        deadline: crate::bench::DEADLINE,
    }
}

/// The comparison run: its status, and the files it wrote, by name.
fn compared(asked: &Asked) -> (std::process::ExitCode, impl Fn(&str) -> String + use<>) {
    let status = compare(asked, &Output::kept(false).0).expect("compared");
    let into = asked.into.clone();
    (status, move |name: &str| {
        std::fs::read_to_string(into.join(name)).unwrap_or_default()
    })
}

/// Verifies: REQ-CI-6145. Technique: example, the same command twice --
/// an A/A -- and a planted regression sixteen times as busy. Oracle: the
/// verdict's definition -- two equal commands never judged slower or
/// faster beyond a least change of 50 %, and one sixteen times as busy
/// slower, beyond what a busy loop's processor time spreads on a loaded
/// machine (a factor of 1.84 at the A/A's high bound while the crate's
/// 1,320 tests ran beside it on a build VM; the A/A's verdict is
/// `undecided` then, and `same` on a quiet machine, as the test laptop's
/// two A/As of measurement 0449's rerun were, x0.999 and x1.000 within
/// half a per cent) -- the bench's statuses, its record (runs.tsv's header and a run
/// a line, the commands in turn and each first as often, the input on
/// each run's standard input, said in its log, and the record's other
/// files), and the machine named in host.tsv.
#[test]
fn the_same_command_twice_is_never_judged_different_and_one_sixteen_times_as_busy_slower() {
    let root = tempfile::tempdir().expect("a directory of the test's own");
    let input = root.path().join("input");
    std::fs::write(&input, "line\n".repeat(2000)).expect("written");
    let same = asked(
        root.path(),
        [planted(100_000, 0), planted(100_000, 0)],
        50,
        &input,
    );
    let (status, file) = compared(&same);
    assert_eq!(status, std::process::ExitCode::SUCCESS);
    let verdicts = file("verdicts.tsv");
    let cpu = verdicts
        .lines()
        .find(|line| line.starts_with("planted\tfirst\tcpu\t"))
        .unwrap_or_default();
    assert!(
        cpu.ends_with("\t0.50\tsame\theld") || cpu.ends_with("\t0.50\tundecided\theld"),
        "{verdicts}"
    );
    let runs = file("runs.tsv");
    assert!(runs.starts_with(
        "scenario\tversion\tround\twall_s\tcpu_s\tother_threads\tload1_at_start\tsteps\tcached\tended\n"
    ));
    let order: Vec<(&str, &str)> = runs
        .lines()
        .skip(1)
        .map(|line| {
            let mut fields = line.split('\t').skip(1);
            (
                fields.next().unwrap_or_default(),
                fields.next().unwrap_or_default(),
            )
        })
        .collect();
    assert_eq!(order.len(), 12, "six rounds of two: {runs}");
    assert_eq!(
        order[..4],
        [
            ("against", "0"),
            ("measured", "0"),
            ("measured", "1"),
            ("against", "1")
        ],
        "the commands in turn, the first changing every round"
    );
    assert!(
        runs.lines()
            .skip(1)
            .all(|line| line.ends_with("\t0\t0\tdone")),
        "{runs}"
    );
    for run in ["warm-against", "warm-measured", "0-against", "5-measured"] {
        let said =
            std::fs::read_to_string(same.into.join("runs/planted").join(run).join("said.log"))
                .expect("its log");
        assert_eq!(
            said.trim(),
            "10000",
            "{run}: the input on its standard input"
        );
    }
    assert_eq!(
        file("commands.tsv"),
        format!(
            "command\tposition\tword\nagainst\t0\t/bin/sh\nagainst\t1\t-c\nagainst\t2\t{script}\n\
             measured\t0\t/bin/sh\nmeasured\t1\t-c\nmeasured\t2\t{script}\n",
            script = planted(100_000, 0)[2]
        )
    );
    assert_eq!(
        file("input.tsv"),
        format!("path\tbytes\n{}\t10000\n", input.display())
    );
    let host = file("host.tsv");
    assert!(host.starts_with("fact\tvalue\nprocessor\t"), "{host}");
    assert_eq!(host.lines().count(), 5, "{host}");
    for empty in [
        "phases.tsv",
        "readings.tsv",
        "left-out.tsv",
        "outstanding.tsv",
    ] {
        assert_eq!(file(empty).lines().count(), 1, "{empty}: its header alone");
    }

    let slower = asked(
        &root.path().join("slower"),
        [planted(100_000, 0), planted(1_600_000, 0)],
        3,
        &input,
    );
    let (status, file) = compared(&slower);
    assert_eq!(status, std::process::ExitCode::FAILURE);
    assert!(
        file("verdicts.tsv").contains("\tcpu\ts\t")
            && file("verdicts.tsv").contains("\tslower\tslower\n"),
        "{}",
        file("verdicts.tsv")
    );
}

/// Verifies: REQ-CI-6145. Technique: fault injection -- a command that
/// fails before measuring, one that fails in its first measured run, one
/// past its deadline. Oracle: the bench's rule -- a run that ended with
/// any status but 0, or past its deadline, fails the comparison, status 1,
/// the runs before it kept; a comparison without an input names none.
#[test]
fn a_command_that_fails_fails_the_comparison() {
    let root = tempfile::tempdir().expect("a directory of the test's own");
    let input = root.path().join("input");
    std::fs::write(&input, "x\n").expect("written");
    let failing = Asked {
        input: None,
        ..asked(
            &root.path().join("warm"),
            [planted(10, 0), planted(10, 4)],
            3,
            &input,
        )
    };
    let (status, file) = compared(&failing);
    assert_eq!(status, std::process::ExitCode::FAILURE);
    assert_eq!(file("runs.tsv").lines().count(), 1, "nothing measured");
    assert_eq!(file("input.tsv"), "path\tbytes\n", "no input named");
    // A deadline that every run is past as it ends.
    let late = Asked {
        deadline: std::time::Duration::ZERO,
        ..asked(
            &root.path().join("late"),
            [planted(10, 0), planted(10, 0)],
            3,
            &input,
        )
    };
    let (status, file) = compared(&late);
    assert_eq!(status, std::process::ExitCode::FAILURE);
    assert_eq!(file("runs.tsv").lines().count(), 1, "nothing measured");
    // The first run leaves a mark, every later run finds it and fails: the
    // unmeasured run passes, the first measured one fails.
    let mark = root.path().join("mark");
    let once = vec![
        "/bin/sh".to_owned(),
        "-c".to_owned(),
        r#"[ -e "$1" ] && exit 5; : > "$1""#.to_owned(),
        "sh".to_owned(),
        mark.display().to_string(),
    ];
    let measured = asked(
        &root.path().join("measured"),
        [planted(10, 0), once],
        3,
        &input,
    );
    let (status, file) = compared(&measured);
    assert_eq!(status, std::process::ExitCode::FAILURE);
    let runs = file("runs.tsv");
    assert!(runs.ends_with("\tfailed\n"), "the failed run kept: {runs}");
    assert_eq!(runs.lines().count(), 3, "{runs}");
}

/// Verifies: REQ-CI-6145. Technique: fault injection -- an input that is
/// not there, one that is a directory and one that is a FIFO no one
/// writes, a directory not empty -- and the comparison asked whole on the
/// bench's command line. Oracle: what keeps the bench from running is its
/// error, said whole, before anything runs; asked whole, the bench's
/// status.
#[test]
fn what_keeps_the_bench_from_running_is_its_error_said_whole() {
    let root = tempfile::tempdir().expect("a directory of the test's own");
    let input = root.path().join("input");
    std::fs::write(&input, "x\n").expect("written");
    let absent = asked(
        &root.path().join("absent"),
        [planted(10, 0), planted(10, 0)],
        3,
        &root.path().join("nowhere"),
    );
    let refused = compare(&absent, &Output::kept(false).0).expect_err("no input");
    assert_eq!(
        atomos_error::said(&refused),
        format!(
            "{} could not be read: No such file or directory (os error 2)",
            root.path().join("nowhere").display()
        )
    );
    let directory = asked(
        &root.path().join("directory"),
        [planted(10, 0), planted(10, 0)],
        3,
        root.path(),
    );
    let refused = compare(&directory, &Output::kept(false).0).expect_err("no file");
    assert_eq!(
        atomos_error::said(&refused),
        format!(
            "{} is no file: the input is a file each command reads on its standard input",
            root.path().display()
        )
    );
    // A FIFO no one writes: refused by its kind before it is opened, as
    // opening it to read would wait for ever (without the check the test
    // hangs until its runner's deadline ends it).
    let fifo = root.path().join("fifo");
    let made = atomos_testkit::run::Run::new("mkfifo")
        .args([&fifo])
        .timeout(atomos_testkit::timeout::Timeout::Start)
        .output()
        .expect("asked");
    assert!(made.status.success(), "mkfifo: {made:?}");
    let piped = asked(
        &root.path().join("piped"),
        [planted(10, 0), planted(10, 0)],
        3,
        &fifo,
    );
    let refused = compare(&piped, &Output::kept(false).0).expect_err("no file");
    assert_eq!(
        atomos_error::said(&refused),
        format!(
            "{} is no file: the input is a file each command reads on its standard input",
            fifo.display()
        )
    );
    let occupied = asked(root.path(), [planted(10, 0), planted(10, 0)], 3, &input);
    std::fs::create_dir_all(occupied.into.join("before")).expect("made");
    assert!(matches!(
        compare(&occupied, &Output::kept(false).0),
        Err(crate::bench::Error::Occupied(_))
    ));
    let line = |into: &Path| -> Vec<String> {
        let mut line =
            words("command measure --least 3 --rounds 6 --against /bin/true /bin/true --into");
        line.push(into.display().to_string());
        line
    };
    let whole = root.path().join("whole");
    assert_eq!(
        crate::bench::tests::ran(&line(&whole), &Output::kept(false).0),
        std::process::ExitCode::SUCCESS
    );
    assert!(whole.join("verdicts.tsv").is_file());
    assert_eq!(
        crate::bench::tests::ran(&line(&whole), &Output::kept(false).0),
        std::process::ExitCode::FAILURE,
        "its directory not empty any more: the bench's error, said"
    );
}
