// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask parts`: a part's tests of a target selected as the effect
//! stage asks for them, the one verdict over the parts' runs, and the
//! tests' times written from a machine's history -- each as a person or the
//! stage types it, and each misuse refused (roadmap M0.306).

mod common;

use std::path::Path;

use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

use common::Said;

const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-xtask");

/// The times of `t/q`'s tests a, b and c, as the file declares them.
const TIMES: &str = "# kind: data\n# columns:\ttarget\ttest\tseconds\n\
                     t/q\ta\t9\nt/q\tb\t7\nt/q\tc\t5\n";

/// `parts` run with `arguments`, `input` on its standard input, and the
/// variable that names where a division goes set to `division`, where one
/// is given.
fn parts(arguments: &[&str], input: &[u8], division: Option<&Path>) -> Said {
    let mut run = Run::new(PROGRAM)
        .args(["parts"].iter().chain(arguments))
        .env_remove(atomos_ci::partition::DIVISION)
        .stdin(input)
        .timeout(Timeout::Start);
    if let Some(division) = division {
        run = run.env(atomos_ci::partition::DIVISION, division);
    }
    Said::from(run.output().expect("the driver ran"))
}

// Requirement: M0.306, `parts` takes its three verbs and nothing else.
// Technique: partition over the misused command lines. Oracle: the usage
// error's status, 3, and its words.
#[test]
fn a_misused_parts_ends_in_three_and_says_what_it_takes() {
    for arguments in [
        &[][..],
        &["select", "1/2", "t/q"],
        &["select", "1/2", "t/q", "times", "more"],
        &["verdict"],
        &["ran"],
        &["ran", "t/q", "more"],
        &["what"],
    ] {
        let said = parts(arguments, b"", None);
        assert_eq!(said.code, Some(3), "{arguments:?}: {said:?}");
        assert!(
            said.errors.contains(
                "parts takes: select <index>/<count> <crate>/<target> <times>, ran \
                 <crate>/<target>, counted <tests> <step>, verdict <run>..., or times \
                 <history> <tier> <programs' history> <programs' tier> [<crate>/<target>...]"
            ),
            "{said:?}"
        );
    }
}

// Requirement: REQ-CI-6165, a part says how many tests its share of a
// step that must find tests found, beside its division; a count that is
// no number, or a part outside a run, is refused. Technique: partition,
// the passing case first. Oracle: the line written, and the refusals'
// words.
#[test]
fn a_part_counts_the_tests_its_share_of_a_step_found() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let division = directory.path().join("affected-legacy.division");
    let said = parts(
        &["counted", "0", "L1-L2 tests of \"a\""],
        b"",
        Some(&division),
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(
        std::fs::read_to_string(&division).expect("the division"),
        "{\"event\":\"counted\",\"step\":\"L1-L2 tests of \\\"a\\\"\",\"found\":0}\n"
    );
    let said = parts(&["counted", "some", "s"], b"", Some(&division));
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors.contains("not a count of tests: \"some\""),
        "{said:?}"
    );
    let said = parts(&["counted", "1", "s"], b"", None);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("(ATOMOS_CI_DIVISION)"), "{said:?}");
}

// Requirement: M0.306, a part answers its tests and writes the whole
// division where the run named; outside a run, or given what is no part,
// target, file of times or listing, it refuses with why. Technique:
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
        &["select", "2/2", "t/q", &times],
        b"c\nb\na\n",
        Some(&division),
    );
    assert_eq!(
        (said.code, said.output.as_str()),
        (Some(0), "b\nc\n"),
        "{said:?}"
    );
    let said = parts(
        &["select", "1/2", "t/q", &times],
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
        &["select", "1/2", "t/q", &times],
        b"a\n",
        None,
        "a part's tests are selected and said within a run of the part",
    );
    refused(
        &["select", "3/2", "t/q", &times],
        b"a\n",
        Some(&division),
        "not \"3/2\"",
    );
    refused(
        &["select", "1/2", "tq", &times],
        b"a\n",
        Some(&division),
        "not a target, <crate>/<target>: \"tq\"",
    );
    refused(
        &["select", "1/2", "t/q", "/nonexistent/atomos-times.tsv"],
        b"a\n",
        Some(&division),
        "/nonexistent/atomos-times.tsv could not be read",
    );
    let malformed = directory.path().join("malformed.tsv");
    std::fs::write(&malformed, "t/q\ta\n").expect("written");
    refused(
        &["select", "1/2", "t/q", &malformed.display().to_string()],
        b"a\n",
        Some(&division),
        &format!(
            "{}: a line is not a target, a test and its seconds: line 1 has no column \
             `seconds`: write it, a tab before it",
            malformed.display()
        ),
    );
    refused(
        &["select", "1/2", "t/q", &times],
        b"a\n\xff\n",
        Some(&division),
        "the tests could not be read from standard input",
    );
    refused(
        &["select", "1/2", "t/q", &times],
        b"a\na\n",
        Some(&division),
        "t/q: the listing names a twice",
    );
    refused(
        &["select", "1/2", "t/q", &times],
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
    let said = parts(&["ran", "t/q"], b"c\nb\n\n", Some(&division));
    assert_eq!((said.code, said.output.as_str()), (Some(0), ""), "{said:?}");
    let said = parts(&["ran", "t/q"], b"", Some(&division));
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(
        std::fs::read_to_string(&division).expect("the division"),
        "{\"event\":\"ran\",\"target\":\"t/q\",\"ran\":[\"b\",\"c\"]}\n\
         {\"event\":\"ran\",\"target\":\"t/q\",\"ran\":[]}\n"
    );
    let said = parts(&["ran", "t/q"], b"a\n", None);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors
            .contains("a part's tests are selected and said within a run of the part"),
        "{said:?}"
    );
    let said = parts(&["ran", "tq"], b"a\n", Some(&division));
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
/// that ended `outcome`: why, where it failed, what it skipped, where it
/// skipped, and which tests it classified, where it failed by them alone;
/// and the status the driver exits with for it.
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
        format!(r#"{{"event":"closed","tree":"{tree}"}}"#),
        format!(r#"{{"event":"exited","status":{status}}}"#),
    ]
}

/// `parts verdict` over `runs`, asked in `checkout`.
fn verdict_in(checkout: &Path, runs: &[&str]) -> Said {
    Said::from(
        Run::new(PROGRAM)
            .args(["parts", "verdict"].iter().chain(runs))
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
            && said
                .output
                .ends_with("every part passed: the stage passed\n"),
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

// Requirement: M0.306 and REQ-CI-6164, the times' file is written from a
// machine's history of the targets named and of the test programs, the
// median of each test's and program's last passed runs in the tier. Technique: state, a history of two targets, one
// missing; misuse. Oracle: the file's form and the median by hand.
#[test]
fn the_times_are_written_from_a_machine_s_history() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let history = directory.path();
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
    let said = parts(
        &[
            "times",
            &place,
            "release",
            &place,
            "feature",
            "atomos-cli/qemu",
            "atomos-testkit/qemu",
        ],
        b"",
        None,
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.output.starts_with("# The measured time of each"),
        "{said:?}"
    );
    assert!(
        said.output
            .ends_with("# kind: data\n# columns:\ttarget\ttest\tseconds\natomos-cli/qemu\tquick\t2.5\natomos-cli/qemu\tslow\t20.0\n"),
        "{said:?}"
    );
    // The test programs' times, from the runner's history of them: the
    // median of the feature tier's passed runs of each, by its key, and no
    // row of a program that never passed there.
    std::fs::write(
        history.join("programs.tsv"),
        "1\tfeature\tc1\t10.0\tok\t1.0\ta target b e3b0c44298fc\n\
         2\tfeature\tc1\t30.0\tok\t1.0\ta target b e3b0c44298fc\n\
         3\tfeature\tc1\t20.0\tok\t1.0\ta target b e3b0c44298fc\n\
         4\trelease\tc1\t90.0\tok\t1.0\ta target b e3b0c44298fc\n\
         5\tfeature\tc1\t5.0\tfailed\t1.0\ta target c e3b0c44298fc\n",
    )
    .expect("written");
    // Both halves from one call, each from its own history and tier: the
    // programs' from the directory and tier named for them, none of the
    // release tier's runs of the programs taken.
    let elsewhere = directory.path().join("programs-machine");
    std::fs::create_dir(&elsewhere).expect("made");
    let kept = std::fs::read(history.join("programs.tsv")).expect("the programs' history");
    std::fs::write(elsewhere.join("programs.tsv"), kept).expect("written");
    std::fs::remove_file(history.join("programs.tsv")).expect("removed");
    let programs_place = elsewhere.display().to_string();
    let said = parts(
        &[
            "times",
            &place,
            "release",
            &programs_place,
            "feature",
            "atomos-cli/qemu",
        ],
        b"",
        None,
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.output
            .ends_with("atomos-cli/qemu\tslow\t20.0\nprograms\ta target b e3b0c44298fc\t20.0\n"),
        "{said:?}"
    );
    let said = parts(
        &["times", &place, "release", &place, "feature", "atomos-cli"],
        b"",
        None,
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors
            .contains("not a target, <crate>/<target>: \"atomos-cli\""),
        "{said:?}"
    );
    std::fs::create_dir(history.join("acceptance-a-b.tsv")).expect("made");
    let said = parts(
        &["times", &place, "release", &place, "feature", "a/b"],
        b"",
        None,
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    // A history of the programs that cannot be read is said.
    std::fs::remove_file(elsewhere.join("programs.tsv")).expect("removed");
    std::fs::create_dir(elsewhere.join("programs.tsv")).expect("made");
    let said = parts(
        &["times", &place, "release", &programs_place, "feature"],
        b"",
        None,
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("programs.tsv"), "{said:?}");
}
