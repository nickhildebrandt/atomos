// SPDX-License-Identifier: Apache-2.0

//! The fluidity harness -- `cargo xtask trace`, `animation`, `latency` and
//! `frame` -- as the desktop's QEMU suites and a person run it: its
//! recorder on a tracefs the test stands in for, its judgements on traces
//! written to files, what it says and the exit status it ends with.

use std::path::{Path, PathBuf};

use atomos_compositor_interface::frame_record::{self, Presented, Record};
use atomos_frametrace::scene::{CURSOR, FIRST, PRIMARY, Scene};
use atomos_frametrace::tracefs::{EVENTS, PROBES};
use atomos_json::{Map, Value};
use atomos_testkit::run::Run;

/// The program cargo built for these tests.
const XTASK: &str = env!("CARGO_BIN_EXE_atomos-xtask");

/// A directory of the test's own (§5d rule 31), named after `name`.
fn place(name: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(&format!("atomos-frametrace-{name}-"))
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// What a run of the program ended with and said.
struct Ran {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

/// Run the harness, `cargo xtask` with `arguments`.
fn harness<S: AsRef<std::ffi::OsStr>>(arguments: impl IntoIterator<Item = S>) -> Ran {
    let output = Run::new(XTASK)
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    Ran {
        code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

/// Write `text` into `name` under `directory`; its path.
fn written(directory: &Path, name: &str, text: &str) -> PathBuf {
    let path = directory.join(name);
    std::fs::write(&path, text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    path
}

/// A file's text.
fn text(path: &Path) -> String {
    std::fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)))
}

/// A tracefs as the recorder finds it, with a probe a recording that did
/// not stop left behind and another tool's, and a trace in its buffer.
fn tracefs(directory: &Path) -> PathBuf {
    let root = directory.join("tracing");
    for event in EVENTS {
        std::fs::create_dir_all(root.join("events").join(event)).expect("made");
        written(&root.join("events").join(event), "enable", "0\n");
    }
    for file in [
        "tracing_on",
        "current_tracer",
        "trace_clock",
        "buffer_size_kb",
        "trace_marker",
        "free_buffer",
    ] {
        written(&root, file, "");
    }
    written(
        &root,
        "kprobe_events",
        "p:frametrace/plane_framebuffer drm_atomic_set_fb_for_plane plane=+0(%di):x64\n\
         r16:frametrace/atomic_committed drm_mode_atomic_ioctl result=$retval:s32\n\
         p:other/probe vfs_read\n",
    );
    written(
        &root,
        "trace",
        &Scene::animation(&[true; 3], 4_000, 30).text(),
    );
    root
}

#[test]
fn the_recorder_sets_the_trace_up_marks_it_and_takes_away_what_it_set() {
    let directory = place("recorder");
    let root = tracefs(directory.path());
    let tracefs = root.to_str().expect("UTF-8");
    let start = harness(["trace", "create", "--tracefs", tracefs, "--buffer", "4MiB"]);
    assert_eq!(start.code, Some(0), "{}", start.stderr);
    assert_eq!(text(&root.join("tracing_on")), "1\n");
    assert_eq!(text(&root.join("current_tracer")), "nop\n");
    assert_eq!(text(&root.join("trace_clock")), "mono\n");
    assert_eq!(text(&root.join("buffer_size_kb")), "4096\n");
    assert_eq!(text(&root.join("trace")), "\n");
    assert_eq!(text(&root.join("trace_marker")), "frametrace start\n");
    for event in EVENTS {
        assert_eq!(
            text(&root.join("events").join(event).join("enable")),
            "1\n",
            "{event}"
        );
    }
    // The left-behind probes taken away, the other tool's kept, the
    // harness's set.
    let mut expected = String::from(
        "p:frametrace/plane_framebuffer drm_atomic_set_fb_for_plane plane=+0(%di):x64\n\
         r16:frametrace/atomic_committed drm_mode_atomic_ioctl result=$retval:s32\n\
         p:other/probe vfs_read\n\
         -:frametrace/plane_framebuffer\n\
         -:frametrace/atomic_committed\n",
    );
    for probe in PROBES {
        expected.push_str(probe);
        expected.push('\n');
    }
    assert_eq!(text(&root.join("kprobe_events")), expected);

    let trigger = harness([
        "trace",
        "add",
        "--tracefs",
        tracefs,
        "--trigger",
        "workspace-switch",
    ]);
    assert_eq!(trigger.code, Some(0), "{}", trigger.stderr);
    assert_eq!(
        text(&root.join("trace_marker")),
        "frametrace trigger workspace-switch\n"
    );
    let input = harness(["trace", "add", "--tracefs", tracefs, "--input", "key"]);
    assert_eq!(input.code, Some(0), "{}", input.stderr);
    assert_eq!(text(&root.join("trace_marker")), "frametrace input key\n");

    written(
        &root,
        "trace",
        &Scene::animation(&[true; 3], 4_000, 30).text(),
    );
    let into = directory.path().join("run.trace");
    let stop = harness([
        "trace",
        "write",
        "--tracefs",
        tracefs,
        "--output",
        into.to_str().expect("UTF-8"),
    ]);
    assert_eq!(stop.code, Some(0), "{}", stop.stderr);
    assert_eq!(text(&into), Scene::animation(&[true; 3], 4_000, 30).text());
    assert_eq!(text(&root.join("tracing_on")), "0\n");
    assert_eq!(text(&root.join("trace_marker")), "frametrace stop\n");
    assert_eq!(text(&root.join("free_buffer")), "\n");
    for event in EVENTS {
        assert_eq!(
            text(&root.join("events").join(event).join("enable")),
            "0\n",
            "{event}"
        );
    }
    let removals: Vec<String> = text(&root.join("kprobe_events"))
        .lines()
        .skip(5 + PROBES.len())
        .map(str::to_owned)
        .collect();
    assert_eq!(
        removals,
        [
            "-:frametrace/plane_framebuffer",
            "-:frametrace/atomic_committed",
            "-:frametrace/plane_framebuffer",
            "-:frametrace/atomic_commit",
            "-:frametrace/atomic_committed",
        ]
    );
}

/// `cargo xtask trace <verb>` on the tracefs at `root`, `more` after it.
fn traced(verb: &str, root: &Path, more: &[&str]) -> Ran {
    let mut arguments = vec!["trace", verb, "--tracefs", root.to_str().expect("UTF-8")];
    arguments.extend(more);
    harness(arguments)
}

#[test]
fn a_tracefs_the_recorder_cannot_write_or_read_is_said_with_its_file() {
    let directory = place("unwritable");
    let start = traced("create", &directory.path().join("nowhere"), &[]);
    assert_eq!(start.code, Some(2));
    assert!(
        start
            .stderr
            .contains("nowhere/tracing_on of tracefs could not be written"),
        "{}",
        start.stderr
    );
    let root = tracefs(directory.path());
    std::fs::remove_file(root.join("trace")).expect("removed");
    let stop = traced("write", &root, &["--output", "unused"]);
    assert_eq!(stop.code, Some(2));
    assert!(
        stop.stderr.contains("/trace of tracefs could not be read"),
        "{}",
        stop.stderr
    );
    // The recording is stopped and taken away all the same.
    assert_eq!(text(&root.join("tracing_on")), "0\n");
    assert_eq!(text(&root.join("free_buffer")), "\n");
    std::fs::remove_file(root.join("kprobe_events")).expect("removed");
    let start = traced("create", &root, &[]);
    assert_eq!(start.code, Some(2));
    assert!(
        start
            .stderr
            .contains("/kprobe_events of tracefs could not be read"),
        "{}",
        start.stderr
    );
    // A trace that cannot be written where it is asked to go.
    let root = tracefs(directory.path());
    let nowhere = directory.path().join("no/such/directory");
    let stop = traced("write", &root, &["-o", nowhere.to_str().expect("UTF-8")]);
    assert_eq!(stop.code, Some(2));
    assert!(
        stop.stderr.contains("the trace could not be written into"),
        "{}",
        stop.stderr
    );
    // An enable file that cannot be written is said once the trace is
    // kept, and the buffer is given back all the same.
    let root = tracefs(directory.path());
    let enable = root.join("events/drm/drm_vblank_event/enable");
    std::fs::remove_file(&enable).expect("removed");
    std::fs::create_dir(&enable).expect("made");
    let kept = directory.path().join("kept.trace");
    let stop = traced("write", &root, &["--output", kept.to_str().expect("UTF-8")]);
    assert_eq!(stop.code, Some(2));
    assert!(
        stop.stderr
            .contains("drm_vblank_event/enable of tracefs could not be written"),
        "{}",
        stop.stderr
    );
    assert_eq!(text(&kept), Scene::animation(&[true; 3], 4_000, 30).text());
    assert_eq!(text(&root.join("free_buffer")), "\n");
    let mark = traced(
        "add",
        &directory.path().join("gone"),
        &["--input", "motion"],
    );
    assert_eq!(mark.code, Some(2));
    assert!(
        mark.stderr
            .contains("gone/trace_marker of tracefs could not be written"),
        "{}",
        mark.stderr
    );
}

#[test]
fn a_mark_the_kernel_refuses_leaves_no_recording_on() {
    let directory = place("markless");
    // `trace_marker` refuses writes once tracing is off, or where the
    // `markers` option is off.
    let root = tracefs(directory.path());
    let marker = root.join("trace_marker");
    std::fs::remove_file(&marker).expect("removed");
    std::fs::create_dir(&marker).expect("made");
    let tracefs = root.to_str().expect("UTF-8");
    let start = harness(["trace", "create", "--tracefs", tracefs]);
    assert_eq!(start.code, Some(2));
    assert!(
        start
            .stderr
            .contains("trace_marker of tracefs could not be written"),
        "{}",
        start.stderr
    );
    assert_eq!(text(&root.join("tracing_on")), "0\n");
    for event in EVENTS {
        assert_eq!(
            text(&root.join("events").join(event).join("enable")),
            "0\n",
            "{event}"
        );
    }
    // The stop without its mark keeps the trace, takes the rest away and
    // says what failed.
    let into = directory.path().join("run.trace");
    let stop = harness([
        "trace",
        "write",
        "--tracefs",
        tracefs,
        "--output",
        into.to_str().expect("UTF-8"),
    ]);
    assert_eq!(stop.code, Some(2));
    assert!(
        stop.stderr
            .contains("trace_marker of tracefs could not be written"),
        "{}",
        stop.stderr
    );
    assert_eq!(text(&into), "\n");
    assert_eq!(text(&root.join("tracing_on")), "0\n");
    assert_eq!(text(&root.join("free_buffer")), "\n");
}

#[test]
fn a_stop_where_the_probes_group_is_gone_takes_away_the_rest() {
    // The kernel removes a group's directory with its last probe.
    let directory = place("groupless");
    let root = tracefs(directory.path());
    std::fs::remove_dir_all(root.join("events/frametrace")).expect("removed");
    written(&root, "kprobe_events", "");
    let into = directory.path().join("run.trace");
    let stop = harness([
        "trace",
        "write",
        "--tracefs",
        root.to_str().expect("UTF-8"),
        "--output",
        into.to_str().expect("UTF-8"),
    ]);
    assert_eq!(stop.code, Some(0), "{}", stop.stderr);
    assert_eq!(text(&root.join("kprobe_events")), "");
    assert_eq!(
        text(&root.join("events/drm/drm_vblank_event/enable")),
        "0\n"
    );
}

#[test]
fn a_trigger_s_name_the_trace_cannot_carry_is_refused() {
    let directory = place("name");
    let root = tracefs(directory.path());
    let mark = harness([
        "trace",
        "add",
        "--tracefs",
        root.to_str().expect("UTF-8"),
        "--trigger",
        "Two Words",
    ]);
    // Refused as the command line is read, before tracefs is touched.
    assert_eq!(mark.code, Some(3));
    assert!(
        mark.stderr
            .contains("invalid argument 'Two Words' for '--trigger'"),
        "{}",
        mark.stderr
    );
    assert!(
        mark.stderr
            .contains("the trigger's name \"Two Words\" is not 1 to 64 lower-case letters"),
        "{}",
        mark.stderr
    );
    assert_eq!(text(&root.join("trace_marker")), "");
}

/// Verifies: REQ-ARG-2, REQ-ARG-9 for the harness's nouns (decision 0285;
/// decision 0082, a former spelling refused as any unknown word). Technique: partition (a noun's help, a verb that is none, a
/// former word, a required flag left out). Oracle: specification (GNU's
/// refusals and the usage status 3).
#[test]
fn help_says_every_command_and_a_wrong_command_line_says_what_is_wrong() {
    let help = harness(["trace", "--help"]);
    assert_eq!(help.code, Some(0), "{}", help.stderr);
    for command in ["create", "add", "write", "verify"] {
        assert!(
            help.stdout.contains(&format!("\n  {command} ")),
            "{command}: {}",
            help.stdout
        );
    }
    for noun in ["animation", "latency", "frame"] {
        let help = harness([noun, "--help"]);
        assert_eq!(help.code, Some(0), "{}", help.stderr);
        assert!(
            help.stdout.contains("\n  verify "),
            "{noun}: {}",
            help.stdout
        );
    }
    let unknown = harness(["trace", "record"]);
    assert_eq!(unknown.code, Some(3));
    assert!(
        unknown.stderr.contains("unknown command 'record'"),
        "{}",
        unknown.stderr
    );
    assert!(
        unknown
            .stderr
            .contains("Try 'cargo xtask trace --help' for more information."),
        "{}",
        unknown.stderr
    );
    let former = harness(["frametrace", "judge"]);
    assert_eq!(former.code, Some(3));
    assert!(
        former.stderr.contains("unknown command 'frametrace'")
            && !former.stderr.contains("decision 0082"),
        "{}",
        former.stderr
    );
    let undated = harness(["animation", "verify", "run.trace"]);
    assert_eq!(undated.code, Some(3));
    assert!(
        undated.stderr.contains("missing option '--duration'"),
        "{}",
        undated.stderr
    );
}

/// The duration of the animations of [`batch`], in milliseconds: their
/// twenty frames' blanks, and none after.
const DURATION: &str = "334ms";

/// `animation verify` with the duration of the animations of [`batch`].
fn judging() -> impl Iterator<Item = String> {
    ["animation", "verify", "--duration", DURATION]
        .into_iter()
        .map(str::to_owned)
}

/// Twenty runs of a steady animation written to files, `invalid` of them
/// with late handlers and the last with `dropped` frames dropped.
fn batch(directory: &Path, invalid: usize, dropped: usize) -> Vec<String> {
    (0..20)
        .map(|index| {
            let late = if index < invalid { 600 } else { 30 };
            let mut frames = vec![true; 20];
            if index == 19 {
                for frame in frames.iter_mut().skip(5).take(dropped) {
                    *frame = false;
                }
            }
            let path = written(
                directory,
                &format!("run-{index}.trace"),
                &Scene::animation(&frames, 4_000, late).text(),
            );
            path.to_str().expect("UTF-8").to_owned()
        })
        .collect()
}

#[test]
fn a_clean_batch_passes_and_says_its_frames() {
    let directory = place("clean");
    let traces = batch(directory.path(), 0, 0);
    let judged = harness(
        [
            "animation",
            "verify",
            "--verbose",
            "--duration",
            DURATION,
            "--refresh",
            "59999mHz",
        ]
        .into_iter()
        .map(str::to_owned)
        .chain(traces),
    );
    assert_eq!(judged.code, Some(0), "{}{}", judged.stdout, judged.stderr);
    for line in [
        "20 valid, 0 invalid, 0 failed, of 20",
        "400 new, 0 dropped in 0 runs, 0 marginal",
        "16.667 ms",
        "First frame p95",
        "16.567 ms",
        "4.000 ms",
    ] {
        assert!(judged.stdout.contains(line), "{line}: {}", judged.stdout);
    }
    assert!(
        judged.stderr.contains("20 frames at 20 blanks, 0 dropped"),
        "{}",
        judged.stderr
    );
}

#[test]
fn a_dropped_frame_fails_a_gated_batch_and_is_said_in_a_recorded_one() {
    let directory = place("dropped");
    let traces = batch(directory.path(), 0, 2);
    let gated = harness(judging().chain(traces.clone()));
    assert_eq!(gated.code, Some(1));
    assert!(
        gated.stdout.contains("2 frames were dropped in 1 runs"),
        "{}",
        gated.stdout
    );
    let recorded = harness(
        [
            "animation",
            "verify",
            "--recorded",
            "--slack-baseline",
            "2000us",
            "--duration",
            DURATION,
        ]
        .into_iter()
        .map(str::to_owned)
        .chain(traces),
    );
    assert_eq!(recorded.code, Some(1));
    assert!(
        recorded.stdout.contains("recorded, not gated"),
        "{}",
        recorded.stdout
    );
    assert!(
        recorded.stdout.contains("more than a millisecond above"),
        "{}",
        recorded.stdout
    );
}

#[test]
fn a_run_with_a_mode_set_is_judged_without_the_frame_after_it() {
    let directory = place("retimed");
    // From the sixth blank on, every blank comes 5 ms later than the
    // period says.
    let mut scene = Scene::new();
    scene
        .mark(Scene::blank_us(0) - 500, "frametrace start")
        .mark(Scene::blank_us(0) + 100, "frametrace trigger unlock");
    for index in 0..8 {
        if index < 5 {
            scene.blank(index, 30);
        } else {
            scene.blank_shifted(index, 5_000);
        }
    }
    for index in 1..7 {
        let shift = if index < 5 { 0 } else { 5_000 };
        scene
            .frame(Scene::blank_us(index) + shift - 4_000)
            .flip(index, shift + 40);
    }
    scene.mark(Scene::blank_us(9), "frametrace stop");
    let path = written(directory.path(), "unlock.trace", &scene.text());
    let judged = harness([
        "animation",
        "verify",
        "--recorded",
        "--duration",
        "105ms",
        path.to_str().expect("UTF-8"),
    ]);
    assert!(
        judged
            .stderr
            .contains("5 frames at 5 blanks, 0 dropped, 1 retimed blanks excluded"),
        "{}",
        judged.stderr
    );
}

#[test]
fn a_noisy_batch_asks_to_run_again_and_a_failed_scene_fails() {
    let directory = place("noisy");
    let noisy = harness(judging().chain(batch(directory.path(), 3, 0)));
    assert_eq!(noisy.code, Some(75), "{}", noisy.stdout);
    assert!(
        noisy.stderr.contains("invalid: the vblank handlers ran"),
        "{}",
        noisy.stderr
    );
    let mut untriggered = Scene::new();
    untriggered
        .mark(Scene::blank_us(0), "frametrace start")
        .blank(1, 30)
        .mark(Scene::blank_us(2), "frametrace stop");
    let path = written(directory.path(), "untriggered.trace", &untriggered.text());
    let failed = harness(judging().chain([path.to_str().expect("UTF-8").to_owned()]));
    assert_eq!(failed.code, Some(1));
    assert!(
        failed.stderr.contains(&format!(
            "\u{2717} {}: no trigger is marked in the trace",
            path.display()
        )),
        "{}",
        failed.stderr
    );
}

#[test]
fn a_trace_that_does_not_read_is_said_with_its_line() {
    let directory = place("malformed");
    let path = written(directory.path(), "bad.trace", "no header\n");
    let judged = harness(judging().chain([path.to_str().expect("UTF-8").to_owned()]));
    assert_eq!(judged.code, Some(2));
    assert!(
        judged
            .stderr
            .contains("bad.trace is no trace of the harness"),
        "{}",
        judged.stderr
    );
    assert!(
        judged
            .stderr
            .contains("line 1 of the trace: no task, pid, CPU"),
        "{}",
        judged.stderr
    );
    let missing = harness([
        "trace",
        "verify",
        directory
            .path()
            .join("absent.trace")
            .to_str()
            .expect("UTF-8"),
    ]);
    assert_eq!(missing.code, Some(2));
    assert!(
        missing.stderr.contains("absent.trace could not be read"),
        "{}",
        missing.stderr
    );
}

/// An idle scene whose pointer moves at blanks 4 to 23: each motion is
/// marked `early_us` before its blank, and the cursor's commit 4 ms before
/// it; every blank's handler runs `late_us` after it.
fn moving(early_us: i64, late_us: i64) -> Scene {
    let mut scene = Scene::new();
    scene.mark(Scene::blank_us(0) - 500, "frametrace start");
    for index in 0..30 {
        scene.blank(index, late_us);
    }
    for index in 4..24 {
        scene
            .mark(Scene::blank_us(index) - early_us, "frametrace input motion")
            .commit(
                Scene::blank_us(index) - 4_000,
                0x201,
                &[(CURSOR, 0xc0)],
                Some(0),
            )
            .flip(index, late_us + 10);
    }
    scene.mark(Scene::blank_us(30), "frametrace stop");
    scene
}

/// Verifies: REQ-CI-633. Technique: scenario (a quick, a slow and a noisy
/// trace, a key never marked). Oracle: specification (the budget a
/// refresh and a millisecond; the handlers judged in each trace given).
#[test]
fn input_to_latch_is_held_to_its_budget() {
    let directory = place("latency");
    // The cursor's commits 4 ms before each blank: a motion 5 ms before a
    // blank latches at it, one 3 ms before at the next.
    let quick = written(directory.path(), "quick.trace", &moving(5_000, 30).text());
    let slow = written(directory.path(), "slow.trace", &moving(3_000, 30).text());
    let noisy = written(directory.path(), "noisy.trace", &moving(5_000, 600).text());
    let passed = harness([
        "latency",
        "verify",
        "--input",
        "motion",
        quick.to_str().expect("UTF-8"),
    ]);
    assert_eq!(passed.code, Some(0), "{}", passed.stdout);
    for line in [
        "20 measured, 0 unanswered",
        "5.000 ms [5.000 ms, none]",
        "17.667 ms: within, not decisively",
        "every scene as asked",
        "Always-valid p-values",
    ] {
        assert!(passed.stdout.contains(line), "{line}: {}", passed.stdout);
    }
    let failed = harness([
        "latency",
        "verify",
        "--input",
        "motion",
        slow.to_str().expect("UTF-8"),
    ]);
    assert_eq!(failed.code, Some(1), "{}", failed.stdout);
    assert!(failed.stdout.contains("19.667 ms"), "{}", failed.stdout);
    let again = harness([
        "latency",
        "verify",
        "--input",
        "motion",
        noisy.to_str().expect("UTF-8"),
    ]);
    assert_eq!(again.code, Some(75), "{}", again.stdout);
    // The handlers are judged in each run, as a run of an animation's are.
    assert!(again.stdout.contains("noisy.trace:"), "{}", again.stdout);
    // A trace that lost events is invalid on its own, said by its path.
    let mut lossy = moving(5_000, 30);
    lossy.account(1, 5);
    let lossy = written(directory.path(), "lossy.trace", &lossy.text());
    let lost = harness([
        "latency",
        "verify",
        "--input",
        "motion",
        quick.to_str().expect("UTF-8"),
        lossy.to_str().expect("UTF-8"),
    ]);
    assert_eq!(lost.code, Some(75), "{}", lost.stdout);
    assert!(lost.stdout.contains("lossy.trace:"), "{}", lost.stdout);
    // A trace of no blank knows no refresh: no budget, nothing judged.
    let mut blankless = Scene::new();
    blankless
        .mark(Scene::blank_us(0) - 500, "frametrace start")
        .mark(Scene::blank_us(0), "frametrace input motion")
        .mark(Scene::blank_us(1), "frametrace stop");
    let blankless = written(directory.path(), "blankless.trace", &blankless.text());
    let unjudged = harness([
        "latency",
        "verify",
        "--input",
        "motion",
        blankless.to_str().expect("UTF-8"),
    ]);
    assert_eq!(unjudged.code, Some(1), "{}", unjudged.stdout);
    assert!(
        unjudged
            .stdout
            .lines()
            .any(|line| line.contains("Always-valid p-values") && line.contains("not measured")),
        "{}",
        unjudged.stdout
    );
    // No key was marked: nothing is measured, and nothing passes.
    let none = harness([
        "latency",
        "verify",
        "--input",
        "key",
        quick.to_str().expect("UTF-8"),
    ]);
    assert_eq!(none.code, Some(1), "{}", none.stdout);
    assert!(
        none.stdout.contains("p95, 95 % confidence sequence")
            && none.stdout.contains("not measured")
    );
    // Motions while the scene draws are no measurement: the scene failed.
    let mut animated = Scene::animation(&[true; 30], 4_000, 30);
    for index in 4..24 {
        animated.mark(Scene::blank_us(index) - 5_000, "frametrace input motion");
    }
    let animated = written(directory.path(), "animated.trace", &animated.text());
    let busy = harness([
        "latency",
        "verify",
        "--input",
        "motion",
        animated.to_str().expect("UTF-8"),
    ]);
    assert_eq!(busy.code, Some(1), "{}", busy.stdout);
    assert!(busy.stdout.contains("failed:"), "{}", busy.stdout);
}

/// A trace whose flips are on two CRTCs.
fn two_outputs(directory: &Path) -> PathBuf {
    let mut two = Scene::new();
    two.flip_on(0, 1, 0).flip_on(1, 1, 0);
    written(directory, "two.trace", &two.text())
}

#[test]
fn idle_passes_without_a_flip_and_asks_again_where_events_were_lost() {
    let directory = place("idle");
    let mut quiet = Scene::new();
    quiet
        .mark(Scene::blank_us(0), "frametrace start")
        .blank(1, 30)
        .mark(Scene::blank_us(2), "frametrace stop");
    let mut busy = quiet.clone();
    busy.commit(
        Scene::blank_us(1) - 3_000,
        0x201,
        &[(PRIMARY, 0x9000)],
        Some(0),
    )
    .flip(1, 40);
    let mut lossy = quiet.clone();
    lossy.account(1, 5);
    let quiet = written(directory.path(), "quiet.trace", &quiet.text());
    let busy = written(directory.path(), "busy.trace", &busy.text());
    let lossy = written(directory.path(), "lossy.trace", &lossy.text());
    let passed = harness(["trace", "verify", quiet.to_str().expect("UTF-8")]);
    assert_eq!(passed.code, Some(0));
    assert!(
        passed.stdout.contains("0, 0 of them new frames"),
        "{}",
        passed.stdout
    );
    let failed = harness(["trace", "verify", busy.to_str().expect("UTF-8")]);
    assert_eq!(failed.code, Some(1));
    assert!(
        failed.stdout.contains("1, 0 of them new frames"),
        "{}",
        failed.stdout
    );
    assert_eq!(
        harness(["trace", "verify", lossy.to_str().expect("UTF-8")]).code,
        Some(75)
    );
    let two = two_outputs(directory.path());
    for arguments in [
        vec!["trace", "verify", two.to_str().expect("UTF-8")],
        vec![
            "latency",
            "verify",
            "--input",
            "key",
            two.to_str().expect("UTF-8"),
        ],
        vec![
            "frame",
            "verify",
            "--records",
            "unread",
            two.to_str().expect("UTF-8"),
        ],
    ] {
        let refused = harness(&arguments);
        assert_eq!(refused.code, Some(2), "{arguments:?}");
        assert!(
            refused
                .stderr
                .contains("two.trace holds no one output's frames"),
            "{}",
            refused.stderr
        );
        assert!(
            refused.stderr.contains("CRTCs 0 and 1 both flipped"),
            "{}",
            refused.stderr
        );
    }
}

/// `cargo xtask frame verify` of the records at `records` against `trace`.
fn compared(records: &Path, trace: &Path) -> Ran {
    harness([
        "frame",
        "verify",
        "--records",
        records.to_str().expect("UTF-8"),
        trace.to_str().expect("UTF-8"),
    ])
}

/// The compositor's entry holding `records` as `journalctl
/// --namespace=atomos-record --output=json --all` writes it: the records in
/// its field, a line each (decision 0352).
fn records_entry(records: &str) -> String {
    let mut entry = Map::new();
    entry.insert("MESSAGE".to_owned(), Value::from(frame_record::MESSAGE));
    entry.insert(frame_record::FIELD.to_owned(), Value::from(records));
    Value::Object(entry).to_string() + "\n"
}

/// [`records_entry`] holding `records`, one JSON object a line.
fn holding(records: &[Record]) -> String {
    records_entry(
        &records
            .iter()
            .map(|record| record.json() + "\n")
            .collect::<String>(),
    )
}

/// Verifies: FL-15. Technique: scenario. Oracle: specification -- the
/// trace the scene wrote, which the records are held to.
#[test]
fn the_compositor_s_records_are_held_to_the_trace() {
    let directory = place("records");
    let scene = Scene::animation(&[true; 3], 4_000, 30);
    let trace = written(directory.path(), "run.trace", &scene.text());
    let record = |index: u32, time_us: i64| Record {
        output: 0,
        frame: u64::from(index),
        target_sequence: Some(FIRST + index),
        target_us: Some(time_us),
        deadline_us: None,
        dispatch_us: time_us - 6_000,
        lateness_us: 3,
        cpu_us: 700,
        gpu_us: Some(1_100),
        submit_us: Some(time_us - 4_000),
        drawn_us: None,
        presented: Some(Presented {
            sequence: FIRST + index,
            time_us,
            vsync: true,
            zero_copy: false,
        }),
        missed: Some(false),
        planes: Some(vec![31]),
        rejected: Some(Vec::new()),
        profile: None,
        pointer_alone_us: None,
    };
    let agreeing = written(
        directory.path(),
        "agreeing.jsonl",
        &holding(&[3, 4, 5].map(|index| record(index, Scene::blank_us(index)))),
    );
    let disagreeing = written(
        directory.path(),
        "disagreeing.jsonl",
        &holding(&[record(3, Scene::blank_us(3)), record(5, Scene::blank_us(5))]),
    );
    let malformed = written(
        directory.path(),
        "malformed.jsonl",
        &records_entry("{\"frame\": 1}\n"),
    );
    let agreed = compared(&agreeing, &trace);
    assert_eq!(agreed.code, Some(0), "{}", agreed.stderr);
    assert!(
        agreed.stdout.contains("3, 0 disagreeing with the kernel"),
        "{}",
        agreed.stdout
    );
    let disagreed = compared(&disagreeing, &trace);
    assert_eq!(disagreed.code, Some(1));
    assert!(
        disagreed.stderr.contains(&format!(
            "the new frame at blank {} has no record",
            FIRST + 4
        )),
        "{}",
        disagreed.stderr
    );
    let refused = compared(&malformed, &trace);
    assert_eq!(refused.code, Some(2));
    assert!(
        refused
            .stderr
            .contains("malformed.jsonl holds no frame records"),
        "{}",
        refused.stderr
    );
    assert!(
        refused
            .stderr
            .contains("line 1 of the frame records is no record"),
        "{}",
        refused.stderr
    );
    let absent = compared(Path::new("absent.jsonl"), &trace);
    assert_eq!(absent.code, Some(2));
    assert!(
        absent.stderr.contains("absent.jsonl could not be read"),
        "{}",
        absent.stderr
    );
    // A trace that lost events proves nothing against the records: the
    // host's noise, recorded again, never the compositor's disagreement.
    let mut lossy = scene;
    lossy.account(10, 40);
    let lossy = written(directory.path(), "lossy.trace", &lossy.text());
    let noisy = compared(&disagreeing, &lossy);
    assert_eq!(noisy.code, Some(75), "{}", noisy.stdout);
    assert!(
        noisy.stdout.contains("invalid, recorded again"),
        "{}",
        noisy.stdout
    );
}
