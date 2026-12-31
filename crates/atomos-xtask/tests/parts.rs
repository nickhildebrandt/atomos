// SPDX-License-Identifier: Apache-2.0

//! The effect stage's parts: a part's tests of a target selected as the
//! effect stage asks for them (`cargo xtask __parts`), the one verdict over
//! the parts' runs (`cargo xtask run verify`), and the tests' times written
//! from a machine's history (`cargo xtask build part-times`) -- each as a person
//! or the stage types it, and each misuse refused (roadmap M0.306).

mod common;

use std::path::Path;

use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

use common::Said;

const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-xtask");

/// The times of `t/q`'s tests a, b and c, as the file declares them.
const TIMES: &str = "# kind: data\n# columns:\ttarget\ttest\tseconds\trelease\n\
                     t/q\ta\t9\t-\nt/q\tb\t7\t-\nt/q\tc\t5\t-\n";

/// The driver run with `arguments`, `input` on its standard input, and the
/// variable that names where a division goes set to `division`, where one
/// is given.
fn parts(arguments: &[&str], input: &[u8], division: Option<&Path>) -> Said {
    let mut run = Run::new(PROGRAM)
        .args(arguments)
        .env_remove(atomos_ci::partition::DIVISION)
        .stdin(input)
        .timeout(Timeout::Start);
    if let Some(division) = division {
        run = run.env(atomos_ci::partition::DIVISION, division);
    }
    Said::from(run.output().expect("the driver ran"))
}

// Requirement: M0.306, CLI-001: `build part-times`, `run verify` and `__parts
// select|ran` take their words and nothing else. Technique: partition over
// the misused command lines, the former spellings among them. Oracle: the
// usage error's status, 3, GNU's words for each refusal, and the pointer
// to the help of the command reached.
#[test]
fn a_misused_command_of_the_parts_ends_in_three_and_says_why() {
    for (arguments, words, help) in [
        (&["__parts"][..], "missing command", "__parts"),
        (
            &["__parts", "select", "1/2", "t/q"][..],
            "missing times operand",
            "__parts select",
        ),
        (
            &["__parts", "select", "1/2", "t/q", "times", "more"][..],
            "extra operand 'more'",
            "__parts select",
        ),
        (
            &["__parts", "select", "3/2", "t/q", "times"][..],
            "invalid argument '3/2' for 'INDEX/COUNT': a part is <index>/<count>",
            "__parts select",
        ),
        (&["run", "verify"][..], "missing run operand", "run verify"),
        (
            &["__parts", "ran"][..],
            "missing target operand",
            "__parts ran",
        ),
        (
            &["__parts", "ran", "t/q", "more"][..],
            "extra operand 'more'",
            "__parts ran",
        ),
        (
            &[
                "build",
                "part-times",
                "--history",
                "history",
                "--tier",
                "release",
            ][..],
            "missing target operand",
            "build part-times",
        ),
        (
            &[
                "build",
                "part-times",
                "--release-tier",
                "--history",
                "history",
                "--tier",
                "release",
            ][..],
            "missing target operand",
            "build part-times",
        ),
        (
            &["build", "part-times", "--tier", "release", "a/b"][..],
            "missing option '--history'",
            "build part-times",
        ),
        (
            &[
                "build",
                "part-times",
                "--history",
                "h",
                "--tier",
                "nightly",
                "a/b",
            ][..],
            "invalid argument 'nightly' for '--tier'",
            "build part-times",
        ),
        (
            &["__parts", "what"][..],
            "unknown command 'what'",
            "__parts",
        ),
        (&["parts", "verdict"][..], "unknown command 'parts'", ""),
    ] {
        let said = parts(arguments, b"", None);
        assert_eq!(said.code, Some(3), "{arguments:?}: {said:?}");
        let pointer = if help.is_empty() {
            "Try 'cargo xtask --help' for more information.".to_owned()
        } else {
            format!("Try 'cargo xtask {help} --help' for more information.")
        };
        assert!(
            said.errors.contains(words) && said.errors.contains(&pointer),
            "{arguments:?}: {said:?}"
        );
    }
}

// Requirement: M0.306, a part answers its tests and writes the whole
// division where the run named; outside a run, or given what is no
// target, file of times or listing, it refuses with why (a word that is
// no part the tree refuses, above). Technique:
// partition over each input, the passing case first. Oracle: the
// division by the rule (partition's worked example) and each refusal's
// words.
#[test]
fn a_part_s_tests_are_selected_and_its_division_written_for_the_run() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let times = directory.path().join("effect-times.tsv");
    std::fs::write(&times, TIMES).expect("written");
    let times = times.display().to_string();
    let division = directory.path().join("effect-legacy.division");
    let said = parts(
        &["__parts", "select", "2/2", "t/q", &times],
        b"c\nb\na\n",
        Some(&division),
    );
    assert_eq!(
        (said.code, said.output.as_str()),
        (Some(0), "b\nc\n"),
        "{said:?}"
    );
    let said = parts(
        &["__parts", "select", "1/2", "t/q", &times],
        b"a\nb\nc\n\n",
        Some(&division),
    );
    assert_eq!(
        (said.code, said.output.as_str()),
        (Some(0), "a\n"),
        "{said:?}"
    );
    assert_eq!(
        std::fs::read_to_string(&division).expect("the division"),
        "{\"event\":\"divided\",\"part\":2,\"of\":2,\"target\":\"t/q\",\"parts\":[[\"a\"],[\"b\",\"c\"]]}\n\
         {\"event\":\"divided\",\"part\":1,\"of\":2,\"target\":\"t/q\",\"parts\":[[\"a\"],[\"b\",\"c\"]]}\n"
    );
    let refused = |arguments: &[&str], input: &[u8], into: Option<&Path>, words: &str| {
        let said = parts(arguments, input, into);
        assert_eq!(said.code, Some(1), "{arguments:?}: {said:?}");
        assert!(said.all().contains(words), "{words}: {said:?}");
        assert_eq!(said.output, "", "{said:?}");
    };
    refused(
        &["__parts", "select", "1/2", "t/q", &times],
        b"a\n",
        None,
        "a part's tests are selected and said within a run of the part",
    );
    refused(
        &["__parts", "select", "1/2", "tq", &times],
        b"a\n",
        Some(&division),
        "not a target, <crate>/<target>: \"tq\"",
    );
    refused(
        &[
            "__parts",
            "select",
            "1/2",
            "t/q",
            "/nonexistent/atomos-times.tsv",
        ],
        b"a\n",
        Some(&division),
        "/nonexistent/atomos-times.tsv could not be read",
    );
    let malformed = directory.path().join("malformed.tsv");
    std::fs::write(&malformed, "t/q\ta\n").expect("written");
    refused(
        &[
            "__parts",
            "select",
            "1/2",
            "t/q",
            &malformed.display().to_string(),
        ],
        b"a\n",
        Some(&division),
        &format!(
            "{}: a line is not a target, a test and its seconds: line 1 has no column \
             `seconds`: write it, a tab before it",
            malformed.display()
        ),
    );
    refused(
        &["__parts", "select", "1/2", "t/q", &times],
        b"a\n\xff\n",
        Some(&division),
        "the tests could not be read from standard input",
    );
    refused(
        &["__parts", "select", "1/2", "t/q", &times],
        b"a\na\n",
        Some(&division),
        "t/q: the listing names a twice",
    );
    refused(
        &["__parts", "select", "1/2", "t/q", &times],
        b"a\n",
        Some(&directory.path().join("missing/effect-legacy.division")),
        "missing/effect-legacy.division could not be written",
    );
}

// Requirement: M0.306 (review effectparts, 3), a part says the tests it
// ran of a target, beside its division, for the verdict to hold to its
// share; outside a run, or of what is no target, it refuses. Technique:
// partition over the inputs, the passing case first. Oracle: the line as
// the verdict reads it, the tests in the order of their names.
#[test]
fn the_tests_a_part_ran_are_written_beside_its_division() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let division = directory.path().join("effect-legacy.division");
    let said = parts(&["__parts", "ran", "t/q"], b"c\nb\n\n", Some(&division));
    assert_eq!((said.code, said.output.as_str()), (Some(0), ""), "{said:?}");
    let said = parts(&["__parts", "ran", "t/q"], b"", Some(&division));
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(
        std::fs::read_to_string(&division).expect("the division"),
        "{\"event\":\"ran\",\"target\":\"t/q\",\"ran\":[\"b\",\"c\"]}\n\
         {\"event\":\"ran\",\"target\":\"t/q\",\"ran\":[]}\n"
    );
    let said = parts(&["__parts", "ran", "t/q"], b"a\n", None);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors
            .contains("a part's tests are selected and said within a run of the part"),
        "{said:?}"
    );
    let said = parts(&["__parts", "ran", "tq"], b"a\n", Some(&division));
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors
            .contains("not a target, <crate>/<target>: \"tq\""),
        "{said:?}"
    );
}

/// A run's directory under `under`, named `name`, holding `lines` as its
/// events.
fn part_run(under: &Path, name: &str, lines: &[String]) -> String {
    let run = under.join(name).join("1798083241-1");
    std::fs::create_dir_all(&run).expect("made");
    std::fs::write(run.join("events.jsonl"), lines.join("\n") + "\n").expect("written");
    under.join(name).display().to_string()
}

/// The events of a run of part `part` of two of the tree Git names `tree`,
/// on the machine `build3`, that ended `outcome`: why, where it failed,
/// what it skipped, where it skipped, and which tests it classified, where
/// it failed by them alone; and the status the driver exits with for it.
/// Its tests entered no image, so its record of them names none.
fn events(part: usize, tree: &str, outcome: &str) -> Vec<String> {
    let (said, status) = match outcome {
        "passed" => (r#""why":"its words""#, 0),
        "skipped" => (r#""skips":["its words"]"#, 4),
        "quarantined" => (r#""classified":["t/q b: failed 2 of 5 runs"]"#, 2),
        _ => (r#""why":"its words""#, 1),
    };
    vec![
        format!(
            r#"{{"event":"opened","tree":"{tree}","tier":"release","whole":false,"part":{part},"of":2,"revision":"c1","machine":{{"cores":64,"memory":274877906944,"key":"build3"}},"strict":false,"jobs":["effect/legacy"],"planned":["effect/legacy"]}}"#
        ),
        r#"{"event":"started","job":"effect/legacy"}"#.to_owned(),
        format!(
            r#"{{"event":"divided","job":"effect/legacy","part":{part},"of":2,"target":"t/q","parts":[["a"],["b","c"]]}}"#
        ),
        format!(
            r#"{{"event":"ran","job":"effect/legacy","target":"t/q","ran":{}}}"#,
            if part == 1 {
                r#"["a"]"#
            } else {
                r#"["b","c"]"#
            }
        ),
        format!(r#"{{"event":"ended","job":"effect/legacy","outcome":"{outcome}",{said}}}"#),
        r#"{"event":"carried","images":[]}"#.to_owned(),
        format!(r#"{{"event":"closed","tree":"{tree}"}}"#),
        format!(r#"{{"event":"exited","status":{status}}}"#),
    ]
}

/// `run verify` over `runs`, asked in `checkout`.
fn verdict_in(checkout: &Path, runs: &[&str]) -> Said {
    Said::from(
        Run::new(PROGRAM)
            .args(["run", "verify"].iter().chain(runs))
            .current_dir(checkout)
            .timeout(Timeout::Start)
            .output()
            .expect("the driver ran"),
    )
}

/// A checkout of one staged file under `under`, and its tree as `git
/// write-tree` names it.
fn checkout(under: &Path) -> (std::path::PathBuf, String) {
    let root = under.join("checkout");
    std::fs::create_dir_all(&root).expect("made");
    std::fs::write(root.join("file"), "a file\n").expect("written");
    atomos_testkit::repository::made(&root, &[]);
    (root.clone(), written_tree(&root, &[&["add", "file"]]))
}

/// The tree Git names in `root` once `commands` have run there.
fn written_tree(root: &Path, commands: &[&[&str]]) -> String {
    let git = |arguments: &[&str]| {
        let ran = Run::new("git")
            .args(arguments)
            .current_dir(root)
            .timeout(Timeout::Start)
            .output()
            .expect("git ran");
        assert!(ran.status.success(), "{ran:?}");
        ran.stdout
    };
    for command in commands {
        git(command);
    }
    String::from_utf8_lossy(&git(&["write-tree"]))
        .trim()
        .to_owned()
}

// Requirement: M0.306 and decision 0424 point 4, one command reads the
// evidence of every part and gives one exit code, as one run of the whole
// stage would: 0 all passed, 2 every failure classified, 4 with skips, 1
// otherwise, a missing part or unreadable evidence among it. Technique:
// state over the runs handed. Oracle: the CI's exit codes, and the
// verdict's words.
#[test]
fn the_verdict_over_the_parts_is_one_exit_code() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let home = directory.path();
    let (root, tree) = checkout(home);
    let first = part_run(home, "first", &events(1, &tree, "passed"));
    let second = part_run(home, "second", &events(2, &tree, "passed"));
    let said = verdict_in(&root, &[&first, &second]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.output.starts_with("part 1 of 2: ")
            && said.output.ends_with(
                "the images: 0 image(s) of 2 run(s) carry 0 thing(s), each of one build \
                 (decision 0318)\nevery part passed: the stage passed\n"
            ),
        "{said:?}"
    );
    let skipped = part_run(home, "skipped", &events(2, &tree, "skipped"));
    let said = verdict_in(&root, &[&first, &skipped]);
    assert_eq!(said.code, Some(4), "{said:?}");
    assert!(
        said.output.contains("effect/legacy skipped: its words\n"),
        "{said:?}"
    );
    let classified = part_run(home, "classified", &events(2, &tree, "quarantined"));
    let said = verdict_in(&root, &[&first, &classified]);
    assert_eq!(said.code, Some(2), "{said:?}");
    assert!(
        said.output.contains(&format!(
            "classified: {classified}/1798083241-1: effect/legacy: t/q b: failed 2 of 5 runs\n"
        )),
        "{said:?}"
    );
    let said = verdict_in(&root, &[&first]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.output
            .contains("red: part 2 of 2 has no run: a missing part is a red\n"),
        "{said:?}"
    );
    assert!(
        said.errors
            .contains("the parts do not make one passed stage"),
        "{said:?}"
    );
    let said = verdict_in(&root, &[&first, "/nonexistent/atomos-run"]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.output.starts_with("part 1 of 2: "), "{said:?}");
    assert!(
        said.output.contains("red: /nonexistent/atomos-run: "),
        "{said:?}"
    );
    // The checkout moved on: the parts ran another tree than the one that
    // would land.
    std::fs::write(root.join("file"), "another file\n").expect("written");
    let moved = written_tree(&root, &[&["add", "file"]]);
    let said = verdict_in(&root, &[&first, &second]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.output.contains(&format!(
            "red: {first}/1798083241-1: it ran the tree {tree}, where the checkout judged holds \
             {moved}\n"
        )),
        "{said:?}"
    );
    // Asked outside any checkout, it has no tree to hold the parts against.
    let said = verdict_in(home, &[&first, &second]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.output.contains(
            "red: the verdict is asked in the checkout it judges, whose tree it compares the \
             parts' with: "
        ),
        "{said:?}"
    );
}

/// `build part-times` of the histories in `history`, the release tier's
/// runs, run with `arguments` in the checkout `checkout`, whose
/// `ci/effect-times.tsv` holds the column it does not write.
fn times_in(checkout: &Path, history: &str, arguments: &[&str]) -> Said {
    let asked = [
        "build",
        "part-times",
        "--history",
        history,
        "--tier",
        "release",
    ];
    Said::from(
        Run::new(PROGRAM)
            .args(asked.iter().chain(arguments))
            .current_dir(checkout)
            .timeout(Timeout::Start)
            .output()
            .expect("the driver ran"),
    )
}

// Requirement: M0.306 and M0.693, the times' file is written from a
// machine's history of the targets named, the median of each test's last
// passed runs in the tier, into the merge's column or with `--release-tier` the
// release tier's, the tree's file keeping the other. Technique: state, a
// history of two targets, one missing, and a tree's file; misuse. Oracle:
// the file's form and the median by hand.
#[test]
fn the_times_are_written_from_a_machine_s_history() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let history = directory.path().join("history");
    let checkout = directory.path().join("checkout");
    std::fs::create_dir_all(checkout.join("ci")).expect("made");
    std::fs::create_dir(&history).expect("made");
    std::fs::write(
        checkout.join(atomos_ci::partition::TIMES),
        "# kind: data\n# columns:\ttarget\ttest\tseconds\trelease\n\
         atomos-cli/qemu\tslow\t99\t600\natomos-cli/qemu\tgone\t1\t-\n",
    )
    .expect("written");
    std::fs::write(
        history.join("acceptance-atomos-cli-qemu.tsv"),
        format!(
            "{}\n\
             1\trelease\tc1\t10.0\tok\tslow\t-\t-\t-\t-\n\
             2\trelease\tc1\t30.0\tok\tslow\t-\t-\t-\t-\n\
             3\trelease\tc1\t20.0\thigh\tslow\t-\t-\t-\t-\n\
             4\trelease\tc1\t1.0\tfailed\tslow\t-\t-\t-\t-\n\
             5\tcommit\tc1\t2.0\tok\tquick\t-\t-\t-\t-\n\
             6\trelease\tc1\t2.5\tok\tquick\t-\t-\t-\t-\n",
            atomos_ci::history::HEADER
        ),
    )
    .expect("written");
    let place = history.display().to_string();
    let said = times_in(
        &checkout,
        &place,
        &["atomos-cli/qemu", "atomos-testkit/qemu"],
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.output.starts_with("# The measured time of each"),
        "{said:?}"
    );
    // The merge's measured anew, the release tier's as the tree held it.
    assert!(
        said.output.ends_with(
            "# kind: data\n# columns:\ttarget\ttest\tseconds\trelease\n\
             atomos-cli/qemu\tquick\t2.5\t-\natomos-cli/qemu\tslow\t20.0\t600.0\n"
        ),
        "{said:?}"
    );
    // The release tier's measured anew, the merge's as the tree held it.
    let said = times_in(&checkout, &place, &["--release-tier", "atomos-cli/qemu"]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.output.ends_with(
            "atomos-cli/qemu\tgone\t1.0\t-\natomos-cli/qemu\tquick\t-\t2.5\n\
             atomos-cli/qemu\tslow\t99.0\t20.0\n"
        ),
        "{said:?}"
    );
    let said = times_in(&checkout, &place, &["atomos-cli"]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors
            .contains("not a target, <crate>/<target>: \"atomos-cli\""),
        "{said:?}"
    );
    std::fs::create_dir(history.join("acceptance-a-b.tsv")).expect("made");
    let said = times_in(&checkout, &place, &["a/b"]);
    assert_eq!(said.code, Some(1), "{said:?}");
    // A tree's file out of its form keeps nothing of it, and is named.
    let elsewhere = checkout.join("elsewhere");
    std::fs::create_dir_all(elsewhere.join("ci")).expect("made");
    std::fs::write(elsewhere.join("ci/effect-times.tsv"), "no table\n").expect("written");
    let said = times_in(&elsewhere, &place, &["atomos-cli/qemu"]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("ci/effect-times.tsv"), "{said:?}");
    // Asked outside a checkout, it has no other column to keep, and says so.
    let said = times_in(&history, &place, &["atomos-cli/qemu"]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors
            .contains("ci/effect-times.tsv could not be read"),
        "{said:?}"
    );
}
