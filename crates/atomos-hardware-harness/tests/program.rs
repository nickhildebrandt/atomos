// SPDX-License-Identifier: Apache-2.0

//! What `atomos-hardware-harness` says to its command line, short of asking
//! a claim -- which would ask the machine the test runs on: to `--version`
//! the one line every atomos program says (decision 0068); to `list` its
//! claims; to a command line that does not read, why, with exit code 2.
//! And what it is linked against: the C library's own parts -- libc, its
//! maths library and GCC's unwinder --, OpenSSL's libcrypto and libssl, and
//! the two decompressors of journald's fields, liblzma and libzstd, which
//! every Debian 13 machine has, dpkg pre-depending on the last two, so that
//! the one file runs on any of them it is copied to (decision 0263).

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
        "suspend\npower\nthermal\ngpu\nrenderer\ncursor-plane\npointer-latency\ntouchpad-latency\ngestures\nclicks\npointer-motions\noverview\nwindow-switcher\nfiles-resize\nfiles-resize-reference\ntyped-at-once\nclicked-at-once\napp-motion\nclick-after-drag\nlid\ncamera\ncamera-path\ncamera-record\nsound\nwifi\nidle-memory\nrollback-trial\nrollback\nboot-authority\nunlock-policy\ntpm-parameters\nidle-lit\nidle-blanked\nattack-surface\napp-memory\napp-starts\napp-starts-uncached\napp-searches\nstorm\nseal-opening\nrestore-rate\nundriven-graphics\ncapture firmware\ncapture display\ncapture frames\ncapture input\ncapture power\ncapture kms\ncapture suspend\ncapture gestures\ncapture tpm\ncapture variables\ncapture sound\ncapture camera\ncapture wifi\ncapture bluetooth\ncapture devices\ncapture kdf\n"
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}

#[test]
fn the_program_writes_the_gestures_script_for_the_seconds_it_is_given() {
    let out = Run::new(PROGRAM)
        .args(["script", "--seconds", "60"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(out.status.success(), "{out:?}");
    let script = String::from_utf8_lossy(&out.stdout);
    assert!(
        script.starts_with("For 60 seconds from the moment the recording starts"),
        "{script}"
    );
    assert_eq!(script.lines().count(), 9, "{script}");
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

/// Verifies: M4.222. Technique: partition. Oracle: specification.
#[test]
fn a_bomb_s_word_outside_the_workload_s_slice_starts_nothing_and_says_why() {
    // The test's own group is no workload's: were it, the program asked
    // below would grow a fork bomb there.
    let groups = std::fs::read_to_string("/proc/self/cgroup").expect("this test's group");
    assert!(
        !groups.contains("::/workload.slice"),
        "a test run in the workload's slice: {groups}"
    );
    for word in ["bomb", "bomb-fed"] {
        let out = Run::new(PROGRAM)
            .args([word])
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(out.status.code(), Some(2), "{word}: {out:?}");
        assert_eq!(String::from_utf8_lossy(&out.stdout), "");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("starts only in workload.slice"),
            "{word}: {out:?}"
        );
    }
}

#[test]
fn the_program_links_the_c_library_s_own_parts_journald_s_decompressors_and_openssl() {
    // Debian's liblzma and libzstd for the `renderer` claim's journal
    // files, and OpenSSL for `capture kdf`'s Argon2id, through
    // atomos-cryptography (decision 0263, amended 2026-12-23): libcrypto
    // and the libssl the OpenSSL binding links beside it, one Debian
    // package (`libssl3t64`); nothing else a machine under test would have
    // to carry.
    let linked = atomos_testkit::linked::read(PROGRAM).expect("the program");
    assert_eq!(linked.loader.as_deref(), Some("ld-linux-x86-64.so.2"));
    assert_eq!(
        linked.libraries,
        [
            "libc.so.6",
            "libcrypto.so.3",
            "libgcc_s.so.1",
            "liblzma.so.5",
            "libm.so.6",
            "libssl.so.3",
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
    let record: atomos_json::Value = atomos_json::from_str(said.trim_end()).expect("one JSON line");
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
fn a_sweep_of_a_laid_out_machine_says_what_it_took_away_and_ends_nought() {
    // A machine whose tracefs no run of app-starts left anything in: the
    // sweep takes nothing away, says so on standard error, writes no record.
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let out = Run::new(PROGRAM)
        .args(["sweep", "--root"])
        .args([directory.path()])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "atomos-hardware-harness: what app-starts' gone runs [] left in tracefs is taken away\n"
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
    let record: atomos_json::Value = atomos_json::from_str(said.trim_end()).expect("one JSON line");
    assert_eq!(record["claim"], "capture-display");
    assert_eq!(record["verdict"], "unmet");
    assert!(
        !directory
            .path()
            .join("run/atomos-hardware-harness/capture-display.tar")
            .exists()
    );
}

/// A run stopped while it acts in a session ends as a shell says `SIGTERM`
/// ended it, 143, by the program's own thread for its stopping signals --
/// the one that lets go of what the run pressed and sets back what it
/// changed -- not by the signal's default, which would leave both. Here
/// `overview` waits for a quiet seat on a laid-out machine whose one
/// person's device is a FIFO no one writes: the test's opening of its
/// other end returns once the program watches it, and the stop comes then.
#[test]
fn a_run_stopped_while_it_waits_ends_as_its_signal_s_thread_ends_it() {
    use std::os::fd::AsFd as _;

    use atomos_syscall::fs::{CWD, FileType, Mode, mknodat};
    use atomos_syscall::process::{PidfdFlags, pidfd_open, pidfd_send_signal};
    use atomos_syscall_process::process::{Pid, Signal};
    use atomos_testkit::timeout::Timeout;

    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let root = directory.path();
    let device = root.join("sys/class/input/event7/device");
    std::fs::create_dir_all(device.join("id")).expect("laid out");
    std::fs::write(device.join("id/vendor"), "046d\n").expect("written");
    std::fs::write(device.join("id/bustype"), "0003\n").expect("written");
    std::fs::write(device.join("name"), "a person's keyboard\n").expect("written");
    std::fs::create_dir_all(root.join("dev/input")).expect("laid out");
    let node = root.join("dev/input/event7");
    mknodat(
        CWD,
        node.as_path(),
        FileType::Fifo,
        Mode::from_raw_mode(0o600),
        0,
    )
    .expect("a FIFO");
    let mut child = atomos_testkit::run::command(PROGRAM)
        .args(["overview", "--root"])
        .arg(root)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("the program started");
    // Opening a FIFO to write returns once it is open to read: the program
    // took its signals before, and watches the device now.
    let (opened, watched) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = opened.send(std::fs::OpenOptions::new().write(true).open(&node));
    });
    let writer = watched
        .recv_timeout(Timeout::Start.duration())
        .expect("the program watches the device")
        .expect("the FIFO's other end");
    let pid = i32::try_from(child.id())
        .ok()
        .and_then(Pid::from_raw)
        .expect("its ID");
    let process = pidfd_open(pid, PidfdFlags::empty()).expect("its descriptor");
    pidfd_send_signal(process.as_fd(), Signal::TERM).expect("stopped");
    assert!(
        atomos_testkit::run::ended(&child, Timeout::Answer).expect("waited for"),
        "the program did not end"
    );
    let status = child.wait().expect("its status");
    assert_eq!(status.code(), Some(143), "{status:?}");
    drop(writer);
}
