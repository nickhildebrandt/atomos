// SPDX-License-Identifier: Apache-2.0

//! What `atomos-hardware-harness` says to its command line, short of asking
//! a claim -- which would ask the machine the test runs on: to `--version`
//! the one line every atomos program says (decision 0068); to `list` its
//! claims; to `tone`, the judgement of the samples handed on its standard
//! input, handed over to the held wake of a `suspend --tone`; to a command
//! line that does not read, why, with exit code 2.
//! And what it is linked against: the C library's own parts -- libc, its
//! maths library and GCC's unwinder -- and the two decompressors of
//! journald's fields, liblzma and libzstd, which every Debian 13 machine
//! has, dpkg pre-depending on them, so that the one file runs on any of
//! them it is copied to (decision 0263).

use atomos_testkit::run::Run;

const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-hardware-harness");

#[test]
fn the_program_says_its_version_and_the_commit_it_was_built_from() {
    let out = Run::new(PROGRAM)
        .args(["--version"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!(
            "{}\n",
            atomos_version::Identity::of("atomos-hardware-harness")
        )
    );
}

#[test]
fn the_program_lists_every_claim_a_line() {
    let out = Run::new(PROGRAM)
        .args(["list"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "suspend\npower\nthermal\ngpu\nrenderer\npointer-latency\ntouchpad-latency\noverview\nwindow-switcher\nlid\ncamera\nsound\nwifi\nrollback-trial\nrollback\nidle-lit\nidle-blanked\nattack-surface\ncapture firmware\ncapture display\ncapture frames\ncapture input\ncapture power\ntone\n"
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}

#[test]
fn a_command_line_that_does_not_read_ends_with_two_and_says_why() {
    let out = Run::new(PROGRAM)
        .args(["hibernate"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "atomos-hardware-harness: no claim is called \"hibernate\"\n"
    );
}

#[test]
fn the_program_links_the_c_library_s_own_parts_and_journald_s_decompressors() {
    let linked = atomos_testkit::linked::read(PROGRAM).expect("the program");
    assert_eq!(linked.loader.as_deref(), Some("ld-linux-x86-64.so.2"));
    assert_eq!(
        linked.libraries,
        [
            "libc.so.6",
            "libgcc_s.so.1",
            "liblzma.so.5",
            "libm.so.6",
            "libzstd.so.1"
        ]
    );
}

#[test]
fn a_claim_asked_of_a_laid_out_machine_answers_its_record_and_says_the_journal_was_not_there() {
    // A machine with no camera at all: the claim fails, and says why.
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let out = Run::new(PROGRAM)
        .args(["camera", "--root"])
        .args([directory.path()])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let said = String::from_utf8_lossy(&out.stdout);
    let record: serde_json::Value = serde_json::from_str(said.trim_end()).expect("one JSON line");
    assert_eq!(record["claim"], "camera");
    assert_eq!(record["verdict"], "failed");
    assert!(said.ends_with("}\n") && said.lines().count() == 1, "{said}");
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .starts_with("atomos-hardware-harness: the record was not said to the journal: "),
        "{out:?}"
    );
}

#[test]
fn a_capture_asked_of_a_laid_out_machine_answers_its_record() {
    // A machine with no display: the capture has nothing to record, and
    // says so; no archive is written.
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let out = Run::new(PROGRAM)
        .args(["capture", "display", "--root"])
        .args([directory.path()])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let said = String::from_utf8_lossy(&out.stdout);
    let record: serde_json::Value = serde_json::from_str(said.trim_end()).expect("one JSON line");
    assert_eq!(record["claim"], "capture-display");
    assert_eq!(record["verdict"], "unmet");
    assert!(
        !directory
            .path()
            .join("run/atomos-hardware-harness/capture-display.tar")
            .exists()
    );
}

#[test]
fn the_tone_handed_on_standard_input_is_judged_against_the_kernel_s_streams() {
    use std::io::Read as _;

    // The machine's card plays: its first playback stream runs.
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let stream = directory.path().join("proc/asound/card0/pcm0p/sub0");
    std::fs::create_dir_all(&stream).expect("laid out");
    std::fs::write(stream.join("status"), "state: RUNNING\n").expect("written");
    let tone: Vec<u8> = atomos_hardware_harness::claims::tone::samples(1_000, 1)
        .iter()
        .flat_map(|sample| sample.to_le_bytes())
        .collect();
    let asked = |samples: Vec<u8>, volume: &str| {
        Run::new(PROGRAM)
            .args(["tone", "--sink", "speaker", "--volume", volume, "--root"])
            .args([directory.path()])
            .stdin(samples)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    let out = asked(tone.clone(), "Volume: 0.40");
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let record: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim_end()).expect("a line");
    assert_eq!(record["claim"], "tone");
    assert_eq!(record["verdict"], "held");
    assert_eq!(record["measures"][0]["name"], "tone-level");
    assert_eq!(record["measures"][0]["value"], 353);
    // Muted, the same samples fail; silence fails.
    assert_eq!(asked(tone, "Volume: 0.40 [MUTED]").status.code(), Some(1));
    assert_eq!(
        asked(vec![0; 96_000], "Volume: 0.40").status.code(),
        Some(1)
    );
    // Standard input that cannot be read -- a directory -- judges nothing.
    let mut unread = atomos_testkit::run::orphanless(PROGRAM)
        .args([
            "tone",
            "--sink",
            "speaker",
            "--volume",
            "Volume: 0.40",
            "--root",
        ])
        .arg(directory.path())
        .stdin(std::fs::File::open(directory.path()).expect("opened"))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("started");
    let mut errors = unread.stderr.take().expect("its errors");
    // It says why within its time: its errors ready before they are read.
    let within =
        atomos_syscall::time::Timespec::from(atomos_testkit::timeout::Timeout::Start.duration());
    let mut ready = [atomos_syscall::event::PollFd::new(
        &errors,
        atomos_syscall::event::PollFlags::IN,
    )];
    assert_eq!(
        atomos_syscall::event::poll(&mut ready, Some(&within)),
        Ok(1),
        "said within its time"
    );
    let mut said = String::new();
    errors.read_to_string(&mut said).expect("read");
    assert_eq!(unread.wait().expect("it ended").code(), Some(74), "{said}");
    assert!(
        said.starts_with("atomos-hardware-harness: the monitor's samples were not read: "),
        "{said}"
    );
}

/// `tone --wake <n>` hands its record over to the `suspend --tone` that
/// holds wake `n`, in the program's own directory, and says so where it
/// cannot; `--unheard` judges nothing and fails with the controller's why.
#[test]
fn tone_hands_its_record_over_to_the_held_wake() {
    let directory = atomos_testkit::shallow::directory("handed").expect("a directory");
    let root = directory.path().join("machine");
    let asked = |wake: &str| {
        Run::new(PROGRAM)
            .args([
                "tone",
                "--unheard",
                "the player was not running: failed",
                "--wake",
                wake,
                "--root",
            ])
            .args([&root])
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    // No directory of the program's: nothing is handed over, and it says so.
    let out = asked("3");
    assert_eq!(out.status.code(), Some(74), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .starts_with("atomos-hardware-harness: the listening was not handed over: "),
        "{out:?}"
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    std::fs::create_dir_all(root.join("run/atomos-hardware-harness")).expect("laid out");
    let out = asked("3");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let line = String::from_utf8_lossy(&out.stdout).into_owned();
    let record: serde_json::Value = serde_json::from_str(line.trim_end()).expect("a line");
    assert_eq!(record["claim"], "tone");
    assert_eq!(record["verdict"], "failed");
    assert_eq!(
        record["evidence"],
        serde_json::json!(["the player was not running: failed"])
    );
    assert_eq!(
        std::fs::read_to_string(root.join("run/atomos-hardware-harness/tone-3.json"))
            .expect("handed over"),
        line
    );
}

/// `suspend --tone` holds each wake -- the one before the first sleep, then
/// each after one -- until the controller's signal: it says the wake on the
/// service manager's status line, goes on at SIGUSR1, as `systemctl kill`
/// sends it to the unit's main process, and folds the listening `tone
/// --wake` handed over into its own record. The machine is laid out, so
/// nothing sleeps; its clock stands still, so each cycle fails to arm its
/// alarm -- and is held all the same.
#[test]
fn a_held_wake_goes_on_at_the_controller_s_signal() {
    use std::io::Read as _;

    use atomos_syscall_process::process::{Pid, Signal, kill_process};

    let directory = atomos_testkit::shallow::directory("held").expect("a directory");
    let root = directory.path().join("machine");
    laid_out_to_sleep(&root);
    let socket = directory.path().join("notify");
    let manager = std::os::unix::net::UnixDatagram::bind(&socket).expect("bound");
    let mut harness = atomos_testkit::run::orphanless(PROGRAM)
        .args([
            "suspend",
            "--tone",
            "--cycles",
            "2",
            "--seconds",
            "10",
            "--root",
        ])
        .arg(&root)
        .env("NOTIFY_SOCKET", &socket)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("started");
    let pid = Pid::from_child(harness.id()).expect("its ID");
    let mut statuses = Vec::new();
    while statuses.last().map(String::as_str) != Some("STATUS=going on after wake 2 of 2") {
        // Each status within its time: the socket ready before it is read.
        let within = atomos_syscall::time::Timespec::from(
            atomos_testkit::timeout::Timeout::Start.duration(),
        );
        let mut ready = [atomos_syscall::event::PollFd::new(
            &manager,
            atomos_syscall::event::PollFlags::IN,
        )];
        assert_eq!(
            atomos_syscall::event::poll(&mut ready, Some(&within)),
            Ok(1),
            "a status within its time"
        );
        let mut said = vec![0; 256];
        let length = manager.recv(&mut said).expect("a status");
        let status = String::from_utf8_lossy(&said[..length]).into_owned();
        if let Some(wake) = status
            .strip_prefix("STATUS=held for the tone at wake ")
            .and_then(|rest| rest.strip_suffix(" of 2"))
        {
            listened(&root, wake);
            kill_process(pid, Signal::USR1).expect("the word sent");
        }
        statuses.push(status);
    }
    assert_eq!(
        statuses,
        [
            "STATUS=held for the tone at wake 0 of 2",
            "STATUS=going on after wake 0 of 2",
            "STATUS=held for the tone at wake 1 of 2",
            "STATUS=going on after wake 1 of 2",
            "STATUS=held for the tone at wake 2 of 2",
            "STATUS=going on after wake 2 of 2",
        ]
    );
    let mut said = String::new();
    harness
        .stdout
        .take()
        .expect("its output")
        .read_to_string(&mut said)
        .expect("read");
    let ended = harness.wait().expect("it ended");
    // The clock stood still: both cycles failed, and the program ended by
    // itself -- the signals read, never acted on.
    assert_eq!(ended.code(), Some(1), "{said}");
    let record: serde_json::Value = serde_json::from_str(said.trim_end()).expect("one JSON line");
    assert_eq!(record["claim"], "suspend");
    folded_in(&record);
    assert_eq!(
        std::fs::read_dir(root.join("run/atomos-hardware-harness"))
            .expect("its directory")
            .count(),
        0,
        "each listening handed over taken away"
    );
}

/// A machine laid out under `root` to be asked `suspend --tone`: s2idle,
/// its clock standing still, a card's stream running, and a listening an
/// earlier run left of wake 1.
fn laid_out_to_sleep(root: &std::path::Path) {
    for (file, text) in [
        ("sys/power/mem_sleep", "[s2idle] deep\n"),
        ("sys/power/state", ""),
        ("sys/power/suspend_stats/success", "4\n"),
        ("sys/power/suspend_stats/fail", "0\n"),
        ("sys/power/suspend_stats/last_hw_sleep", "0\n"),
        ("sys/class/rtc/rtc0/since_epoch", "1000\n"),
        ("sys/class/rtc/rtc0/wakealarm", ""),
        ("proc/asound/card0/pcm0p/sub0/status", "state: RUNNING\n"),
        (
            "run/atomos-hardware-harness/tone-1.json",
            "left by a run before\n",
        ),
    ] {
        let path = root.join(file);
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("laid out");
        std::fs::write(path, text).expect("written");
    }
}

/// What the controller does at held wake `wake` of the machine under
/// `root`: the tone listened to and handed over -- at wake 1 the player was
/// found not running.
fn listened(root: &std::path::Path, wake: &str) {
    let tone: Vec<u8> = atomos_hardware_harness::claims::tone::samples(1_000, 1)
        .iter()
        .flat_map(|sample| sample.to_le_bytes())
        .collect();
    let words: &[&str] = if wake == "1" {
        &["--unheard", "the player was not running: failed"]
    } else {
        &["--sink", "speaker", "--volume", "Volume: 0.40"]
    };
    let out = Run::new(PROGRAM)
        .args(["tone", "--wake", wake])
        .args(words)
        .args(["--root"])
        .args([root])
        .stdin(tone)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        matches!(out.status.code(), Some(0 | 1)),
        "wake {wake}: {out:?}"
    );
}

/// The listenings [`listened`] handed over, each folded into `record`.
fn folded_in(record: &serde_json::Value) {
    let evidence = record["evidence"].to_string();
    assert!(!evidence.contains("not held"), "{evidence}");
    for line in [
        "before the first sleep: the tone: ",
        "cycle 1: the tone: the player was not running: failed",
        "cycle 2: the tone: ",
    ] {
        assert!(evidence.contains(line), "{line}: {evidence}");
    }
    let measure = |name: &str| {
        record["measures"]
            .as_array()
            .expect("measures")
            .iter()
            .find(|measure| measure["name"] == name)
            .map(|measure| measure["value"].clone())
    };
    assert_eq!(measure("tone-played"), Some(serde_json::json!(1)));
    assert_eq!(
        measure("tone-listenings-failed"),
        Some(serde_json::json!(1))
    );
    assert_eq!(measure("tone-level-least"), Some(serde_json::json!(353)));
    assert!(
        record["requirements"]
            .as_array()
            .expect("requirements")
            .contains(&serde_json::json!("M22.400")),
        "{record}"
    );
}
