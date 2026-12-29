// SPDX-License-Identifier: Apache-2.0

//! The fuzz stage's runs of AFL, end to end through the driver's own
//! program, `cargo xtask fuzzing` (REQ-CI-6174): the targets the stage
//! fuzzes chosen (`fuzzing targets`), every one or those
//! `ATOMOS_FUZZ_TARGETS` names; and the targets on standard input run
//! (`fuzzing run`), each by a planted `cargo` that says what it was handed
//! -- its arguments and AFL's variables -- as many at once as the
//! processors the run is granted hold, each for its share of the campaign,
//! how each came out written under `fuzz/out`; each misuse refused before
//! anything runs.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// The driver's program, as cargo built it for these tests.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-xtask");

/// What the driver ends with where it was misused (`atomos_ci::task::USAGE`).
const USAGE: i32 = 3;

/// A planted `cargo`: says its arguments and AFL's variables.
const CARGO: &str = "#!/bin/sh\necho \"$@\"\necho \"AFL_SKIP_CPUFREQ=$AFL_SKIP_CPUFREQ \
                     AFL_NO_AFFINITY=$AFL_NO_AFFINITY \
                     AFL_NO_STARTUP_CALIBRATION=$AFL_NO_STARTUP_CALIBRATION \
                     AFL_FORKSRV_INIT_TMOUT=$AFL_FORKSRV_INIT_TMOUT\"\n";

/// A planted `cargo` that writes, for the target it was handed last, its
/// groups under `$FUZZ_SCOPE` as the kernel keeps them at its end -- two
/// mebibytes held in each, a second of the processor spent in each,
/// nothing killed, emptied -- and AFL's count of its executions, 500, or
/// 100 where an earlier run counted them, and says its arguments.
const MEASURED: &str = r#"#!/bin/sh
for last; do :; done
name=${last##*/}
for group in tests builds; do
    at="$FUZZ_SCOPE/$group/$name"
    printf '2097152\n' >"$at/memory.current"
    printf 'anon 2097152\nfile 0\nshmem 0\ninactive_file 0\nactive_file 0\nslab_reclaimable 0\n' >"$at/memory.stat"
    printf 'oom 0\noom_kill 0\n' >"$at/memory.events"
    printf 'populated 0\n' >"$at/cgroup.events"
    printf 'usage_usec 1000000\nuser_usec 1000000\nsystem_usec 0\n' >"$at/cpu.stat"
done
stats="fuzz/out/$name/default/fuzzer_stats"
executions=500
[ -f "$stats" ] && executions=100
mkdir -p "fuzz/out/$name/default"
printf 'execs_done        : %s\n' "$executions" >"$stats"
echo "$@"
"#;

/// How a run of the driver came out: its exit code, what it answered and
/// what it said beside.
struct Came {
    code: i32,
    answered: String,
    said: String,
}

/// The driver run in `root` with `arguments` after `fuzzing`, `input` on
/// standard input, `environment` beside, the planted `cargo` of `bin` first
/// on the path.
fn fuzzing_asked(
    (root, bin): (&Path, &Path),
    arguments: &[&OsStr],
    input: &str,
    environment: &[(&str, &str)],
) -> Came {
    let path = format!("{}:/usr/bin:/bin", bin.display());
    let mut run = Run::new(PROGRAM)
        .args([OsStr::new("fuzzing")])
        .args(arguments)
        .stdin(input.to_owned())
        .current_dir(root)
        .env("PATH", path)
        .env_remove("ATOMOS_CI_RECORDS")
        .env_remove("ATOMOS_CI_JOB_CORES")
        .env_remove("ATOMOS_CI_CORES")
        .env_remove("ATOMOS_FUZZ_TARGETS")
        .timeout(Timeout::Start);
    for (name, value) in environment {
        run = run.env(name, value);
    }
    if let Ok(profile) = std::env::var("LLVM_PROFILE_FILE") {
        run = run.env("LLVM_PROFILE_FILE", profile);
    }
    let said = run.output().expect("the driver ran");
    Came {
        code: said.status.code().unwrap_or(-1),
        answered: String::from_utf8_lossy(&said.stdout).into_owned(),
        said: String::from_utf8_lossy(&said.stderr).into_owned(),
    }
}

/// `fuzzing run` in `root` -- no scope laid, the memory kept in
/// `root/memory.tsv`, the tree `abc` -- for a campaign of `seconds`, `input`
/// on standard input, the run granted `cores` by the driver on a host told
/// it has two processors.
fn fuzzed((root, bin): (&Path, &Path), cores: &str, seconds: &str, input: &str) -> Came {
    fuzzed_in((root, bin), OsStr::new("-"), (cores, "2", seconds), input)
}

/// `fuzzing run` as [`fuzzed`] runs it, in the scope laid at `scope`, which
/// the planted `cargo` is told in `FUZZ_SCOPE`, the run granted `cores` on
/// a host told it has `host` processors.
fn fuzzed_in(
    (root, bin): (&Path, &Path),
    scope: &OsStr,
    (cores, host, seconds): (&str, &str, &str),
    input: &str,
) -> Came {
    let memory = root.join("memory.tsv");
    let told = scope.to_string_lossy();
    fuzzing_asked(
        (root, bin),
        &[
            OsStr::new("run"),
            memory.as_os_str(),
            OsStr::new("feature"),
            OsStr::new("abc"),
            scope,
            root.as_os_str(),
            OsStr::new(seconds),
        ],
        input,
        &[
            ("ATOMOS_CI_JOB_CORES", cores),
            ("ATOMOS_CI_CORES", host),
            ("FUZZ_SCOPE", &told),
        ],
    )
}

/// A repository root of the test's own, with `fuzz/out` and the targets
/// `read_a`, `read_b` and `read_c`, and a directory holding the planted
/// `cargo`.
fn laid() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let directory =
        tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory of the test's own");
    let root = directory.path().join("root");
    std::fs::create_dir_all(root.join("fuzz/out")).expect("made");
    std::fs::create_dir_all(root.join("fuzz/targets")).expect("made");
    for target in ["read_a", "read_b", "read_c"] {
        std::fs::write(root.join(format!("fuzz/targets/{target}.rs")), "").expect("written");
    }
    let bin = directory.path().join("bin");
    std::fs::create_dir_all(&bin).expect("made");
    atomos_testkit::executable::write(bin.join("cargo"), CARGO, 0o755);
    (directory, root, bin)
}

/// Verifies: REQ-CI-6174, REQ-CI-434. Technique: scenario (three targets
/// on the two cores the driver granted, a campaign of three seconds).
/// Oracle: specification: two at once at the most, answered -- fewer where
/// the host has not their memory free beside the reserve; each target AFL
/// on its corpus with its timeout and its share of the campaign, two of
/// its three seconds, AFL's variables set; how each came out written under
/// `fuzz/out`, what the run is said before it starts, and nothing kept of
/// runs their groups did not measure.
#[test]
fn the_targets_run_as_many_at_once_as_the_processors_each_for_its_share() {
    let (_directory, root, bin) = laid();
    let came = fuzzed(
        (&root, &bin),
        "2",
        "3",
        "read_a\t40\nread_b\t60\nread_c\t20\n",
    );
    assert_eq!(came.code, 0, "{}", came.said);
    assert!(
        ["1\n", "2\n"].contains(&came.answered.as_str()),
        "the most at once: {}",
        came.answered
    );
    assert!(
        came.said.contains(
            "fuzzing 3 target(s), each 2 s on a processor of its own -- its share of a 3 s \
             campaign on the host's 2 processor(s) -- 2 at once at most"
        ),
        "{}",
        came.said
    );
    let log = std::fs::read_to_string(root.join("fuzz/out/read_b.log")).expect("said");
    assert_eq!(
        log,
        "afl fuzz -i fuzz/corpus/read_b -o fuzz/out/read_b -t 60 -V 2 fuzz/target-afl/debug/read_b\n\
         AFL_SKIP_CPUFREQ=1 AFL_NO_AFFINITY=1 AFL_NO_STARTUP_CALIBRATION=1 \
         AFL_FORKSRV_INIT_TMOUT=60000\n"
    );
    for target in ["read_a", "read_b", "read_c"] {
        let done = std::fs::read_to_string(root.join(format!("fuzz/out/{target}.done")))
            .expect("its end written");
        assert!(done.starts_with("0 "), "{target}: {done}");
    }
    assert!(
        !root.join("memory.tsv").exists(),
        "no group measured what a run held"
    );
}

/// Verifies: REQ-CI-6174. Technique: scenario (three targets granted one
/// core on a host of two processors, a campaign of three seconds). Oracle:
/// specification: one at once, as the grant holds, each still given the
/// share it had on the host's two processors, two of the three seconds,
/// and said so.
#[test]
fn a_grant_below_the_host_runs_fewer_at_once_each_for_the_host_s_share() {
    let (_directory, root, bin) = laid();
    let came = fuzzed_in(
        (&root, &bin),
        OsStr::new("-"),
        ("1", "2", "3"),
        "read_a\t40\nread_b\t60\nread_c\t20\n",
    );
    assert_eq!(
        (came.code, came.answered.as_str()),
        (0, "1\n"),
        "{}",
        came.said
    );
    assert!(
        came.said.contains(
            "each 2 s on a processor of its own -- its share of a 3 s campaign on the host's 2 \
             processor(s) -- 1 at once at most, as the 1 core(s) granted the stage hold"
        ),
        "{}",
        came.said
    );
    let log = std::fs::read_to_string(root.join("fuzz/out/read_c.log")).expect("said");
    assert!(log.contains("-t 20 -V 2 "), "{log}");
}

/// Verifies: REQ-CI-6174. Technique: fault injection (an earlier run's end
/// of a target a directory that holds a file, which cannot be taken
/// away). Oracle: specification: an earlier end that cannot be taken away
/// is said and nothing runs, so that no earlier run's end is kept as this
/// run's.
#[test]
fn an_earlier_end_that_cannot_be_taken_away_runs_nothing() {
    let (_directory, root, bin) = laid();
    std::fs::create_dir_all(root.join("fuzz/out/read_b.done/held")).expect("made");
    let came = fuzzed((&root, &bin), "2", "3", "read_a\t40\nread_b\t40\n");
    assert_eq!(came.code, 1, "{}", came.said);
    assert!(
        came.said.contains("could not be taken away"),
        "{}",
        came.said
    );
    assert!(!root.join("fuzz/out/read_a.log").exists(), "nothing ran");
}

/// Verifies: REQ-CI-6174, REQ-CI-434. Technique: scenario (two targets in
/// a laid scope whose groups say what each held) and fault injection (the
/// history read, but not written). Oracle: specification: each target born
/// in its groups and the most they held, four mebibytes, kept under the
/// run's tier and tree as it came out, for the next run to admit it by,
/// with its processor time and executions, both said; a run below half the
/// executions kept listed as not fuzzed enough; a history that cannot be
/// written said, and the run failed.
#[test]
fn what_each_run_held_in_its_groups_is_kept_for_the_next_to_be_admitted_by() {
    let (directory, root, bin) = laid();
    atomos_testkit::executable::write(bin.join("cargo"), MEASURED, 0o755);
    let scope = |name: &str| {
        let scope = directory.path().join(name);
        for group in ["tests", "builds"] {
            std::fs::create_dir_all(scope.join(group)).expect("made");
        }
        scope
    };
    let first = scope("scope");
    let came = fuzzed_in(
        (&root, &bin),
        first.as_os_str(),
        ("2", "2", "3"),
        "read_a\t40\nread_c\t20\n",
    );
    assert_eq!(came.code, 0, "{}", came.said);
    assert_eq!(
        std::fs::read_to_string(first.join("tests/read_c/cgroup.procs"))
            .expect("born in its group")
            .lines()
            .count(),
        1
    );
    let memory = root.join("memory.tsv");
    let kept = std::fs::read_to_string(&memory).expect("kept");
    for target in ["read_a", "read_c"] {
        assert!(
            kept.contains(&format!("\tfeature\tabc\t4.0\tok\t{target}\t2.0\t500\t")),
            "{kept}"
        );
        assert!(
            came.said.contains(&format!(
                "fuzz: {target}: 500 execution(s), 2.0 s of the processor, 67 % of a processor \
                 through its 3 s; none recorded before"
            )),
            "{}",
            came.said
        );
    }
    std::fs::set_permissions(&memory, std::os::unix::fs::PermissionsExt::from_mode(0o444))
        .expect("made read-only");
    let second = scope("again");
    let came = fuzzed_in(
        (&root, &bin),
        second.as_os_str(),
        ("2", "2", "3"),
        "read_a\t40\n",
    );
    assert_eq!(came.code, 1, "{}", came.said);
    assert!(came.said.contains("memory.tsv"), "{}", came.said);
    assert!(
        came.said.contains(
            "fuzz: not fuzzed enough, below half the executions of their last runs -- no \
             failure, for the nightly campaigns to take first (1 target(s)): read_a"
        ),
        "{}",
        came.said
    );
    assert_eq!(
        std::fs::read_to_string(&memory).expect("read"),
        kept,
        "nothing written"
    );
}

/// Verifies: REQ-CI-6174. Technique: equivalence partitioning of what
/// `ATOMOS_FUZZ_TARGETS` names (nothing, two targets, one that is no
/// target) and of the targets' directory (read, unreadable). Oracle:
/// specification: every target in order, those named in their order and
/// said, a name of no target refused and said, a directory that cannot be
/// read said.
#[test]
fn the_targets_chosen_are_every_one_or_those_named() {
    let (_directory, root, bin) = laid();
    let targets = |environment: &[(&str, &str)]| {
        fuzzing_asked(
            (&root, &bin),
            &[OsStr::new("targets"), root.as_os_str()],
            "",
            environment,
        )
    };
    let every = targets(&[]);
    assert_eq!(
        (every.code, every.answered.as_str()),
        (0, "read_a\nread_b\nread_c\n"),
        "{}",
        every.said
    );
    let named = targets(&[("ATOMOS_FUZZ_TARGETS", "read_c,read_a")]);
    assert_eq!(
        (named.code, named.answered.as_str()),
        (0, "read_c\nread_a\n")
    );
    assert!(
        named
            .said
            .contains("the targets ATOMOS_FUZZ_TARGETS names alone: read_c read_a"),
        "{}",
        named.said
    );
    let refused = targets(&[("ATOMOS_FUZZ_TARGETS", "read_x")]);
    assert_eq!(refused.code, 1, "{}", refused.said);
    assert!(
        refused
            .said
            .contains("ATOMOS_FUZZ_TARGETS names read_x, which is no fuzz target"),
        "{}",
        refused.said
    );
    std::fs::remove_dir_all(root.join("fuzz/targets")).expect("removed");
    std::fs::write(root.join("fuzz/targets"), "").expect("a file in its place");
    let unread = targets(&[]);
    assert_eq!(unread.code, 1, "{}", unread.said);
    assert!(unread.said.contains("could not be read"), "{}", unread.said);
}

/// Verifies: REQ-CI-6174. Technique: equivalence partitioning of misuse
/// (no command, too few words, a campaign that is no number, a line that is
/// no target, a target on two lines, a grant of cores that is none).
/// Oracle: specification: the usage said and the usage's exit code, or the
/// grant's refusal; nothing run.
#[test]
fn a_misused_run_says_how_to_use_it_and_runs_nothing() {
    let (_directory, root, bin) = laid();
    for arguments in [
        vec![],
        vec![OsStr::new("run"), OsStr::new("memory.tsv")],
        vec![OsStr::new("targets")],
    ] {
        let came = fuzzing_asked((&root, &bin), &arguments, "", &[]);
        assert_eq!(came.code, USAGE, "{arguments:?}: {}", came.said);
        assert!(
            came.said.contains("fuzzing takes targets <root>"),
            "{}",
            came.said
        );
    }
    for (seconds, input) in [
        ("two", "read_a\t40\n"),
        ("3", "read_a\n"),
        ("3", "read_a\t40\nread_a\t40\n"),
    ] {
        let came = fuzzed((&root, &bin), "2", seconds, input);
        assert_eq!(came.code, USAGE, "{seconds} {input:?}: {}", came.said);
        assert!(
            came.said.contains("fuzzing takes targets <root>"),
            "{}",
            came.said
        );
    }
    let came = fuzzed((&root, &bin), "none", "3", "read_a\t40\n");
    assert_eq!(came.code, USAGE, "{}", came.said);
    assert!(
        came.said.contains("ATOMOS_CI_JOB_CORES=none"),
        "{}",
        came.said
    );
    assert!(!root.join("fuzz/out/read_a.done").exists(), "nothing ran");
}

/// Verifies: REQ-CI-6174. Technique: fault injection (the memory's history
/// a directory, which cannot be read). Oracle: specification: a history
/// that cannot be read is said, and nothing runs.
#[test]
fn a_history_that_cannot_be_read_runs_nothing() {
    let (_directory, root, bin) = laid();
    std::fs::create_dir_all(root.join("memory.tsv")).expect("a directory in its place");
    let came = fuzzed((&root, &bin), "2", "3", "read_a\t40\n");
    assert_eq!(came.code, 1, "{}", came.said);
    assert!(!root.join("fuzz/out/read_a.done").exists(), "nothing ran");
}
