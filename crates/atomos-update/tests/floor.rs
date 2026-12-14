// SPDX-License-Identifier: Apache-2.0

//! The minimum version held to a software TPM (decision 0078): the commands
//! the units run, as `atomos_image::floor` writes them, against swtpm and
//! `tpm2-tools` -- the counter defined, counted, read and raised to a
//! target, never lowered by its index taken away and defined again, and an
//! index of another kind at its handle refused; a TPM out of reach, or one
//! whose owner hierarchy another system gave a password, named and never
//! counted a day for; and a counter that another counter ran ahead of,
//! ahead and locking no update out.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output};

use atomos_image::floor::{self, COUNT, INDEX, PUBLIC};
use atomos_testkit::timeout::Timeout;
use atomos_update::floor::{Clock, Error, Minimum, held, target};

/// A software TPM of the test's own, on a socket in a directory: stopped
/// when it is dropped.
struct SoftwareTpm {
    emulator: Child,
    /// How `tpm2-tools` is told to reach it.
    device: String,
}

impl SoftwareTpm {
    fn started(directory: &Path) -> Self {
        let state = directory.join("state");
        std::fs::create_dir_all(&state).expect("a directory");
        let socket = directory.join("tpm");
        let emulator = Command::new("/usr/bin/swtpm")
            .args(["socket", "--tpm2", "--flags", "not-need-init,startup-clear"])
            .arg(format!("--tpmstate=dir={}", state.display()))
            .arg(format!("--server=type=unixio,path={}", socket.display()))
            .arg(format!("--ctrl=type=unixio,path={}.ctrl", socket.display()))
            .spawn()
            .expect("swtpm starts");
        let until = std::time::Instant::now() + Timeout::Start.duration();
        while !socket.exists() {
            assert!(std::time::Instant::now() < until, "swtpm did not listen");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        Self {
            emulator,
            device: format!("swtpm:path={}", socket.display()),
        }
    }

    /// `commands` run by `sh`, as the unit runs them, told this TPM.
    fn ran(&self, commands: &str) -> Output {
        Command::new("sh")
            .args(["-c", commands])
            .env("TPM2TOOLS_TCTI", &self.device)
            .output()
            .expect("sh runs")
    }

    /// A tool of `tpm2-tools`, told this TPM.
    fn tool(&self, tool: &str, arguments: &[&str]) -> Output {
        Command::new(tool)
            .args(arguments)
            .env("TPM2TOOLS_TCTI", &self.device)
            .output()
            .expect("the tool runs")
    }
}

impl Drop for SoftwareTpm {
    fn drop(&mut self) {
        let _ = self.emulator.kill();
        let _ = self.emulator.wait();
    }
}

/// The counter as the units left it in `directory`, as the program reads
/// it: the cause the TPM refused for, where it recorded one.
fn read(directory: &Path) -> Result<floor::Floor, floor::Error> {
    if let Ok(failed) = std::fs::read_to_string(directory.join(floor::FAILED)) {
        return Err(floor::refused(&failed));
    }
    let public = std::fs::read_to_string(directory.join(PUBLIC)).expect("the public area");
    let count = std::fs::read(directory.join(COUNT)).expect("the count");
    floor::read(&public, &count)
}

/// A software TPM in a directory of the test's own, and the directory the
/// commands leave what they read in.
fn with_a_software_tpm() -> (tempfile::TempDir, SoftwareTpm, PathBuf) {
    // Under the system's temporary directory, not CARGO_TARGET_TMPDIR:
    // swtpm binds its socket by its path, which deep in a checkout is
    // longer than a socket's address holds.
    let directory = tempfile::Builder::new()
        .prefix("atomos-floor-")
        .tempdir()
        .expect("a directory");
    let tpm = SoftwareTpm::started(directory.path());
    let left = directory.path().join("run");
    std::fs::create_dir_all(&left).expect("made");
    (directory, tpm, left)
}

/// The commands that read the counter, run against `tpm`, leaving what they
/// read in `left`: they end well whatever the TPM said.
fn read_by(tpm: &SoftwareTpm, left: &Path, patience: u32) -> Result<floor::Floor, floor::Error> {
    let out = tpm.ran(&floor::read_commands(&left.display().to_string(), patience));
    assert!(out.status.success(), "{out:?}");
    for scratch in ["said", "listed"] {
        assert!(!left.join(scratch).exists(), "{scratch} left behind");
    }
    read(left)
}

/// The commands that raise the counter to `target`, run against `tpm`.
fn raised_to(tpm: &SoftwareTpm, left: &Path, target: &str) -> Output {
    tpm.ran(&floor::raise_commands(
        &left.display().to_string(),
        target,
        0,
    ))
}

#[test]
#[ignore = "an oracle: needs swtpm, tpm2_nvreadpublic, tpm2_nvdefine, tpm2_nvread, tpm2_nvincrement, tpm2_nvundefine, tpm2_nvwrite, tpm2_clear, sh, grep, od and tr, and the mechanism stage runs it"]
fn the_tpm_s_counter_is_defined_raised_and_never_lowered() {
    let (directory, tpm, left) = with_a_software_tpm();

    // A TPM with no counter: defined and counted once -- the first count a
    // TPM that never had a counter gives, 1, the epoch's day.
    assert_eq!(read_by(&tpm, &left, 0), Ok(floor::Floor { count: 1 }));
    // Read again on the next boot: the same, nothing counted.
    assert_eq!(read_by(&tpm, &left, 0), Ok(floor::Floor { count: 1 }));

    // Raised to 2026-12-13, as `atomos-update floor raise` says for a
    // version of that day marked good: the count 347.
    let out = raised_to(&tpm, &left, "echo 347");
    assert!(out.status.success(), "{out:?}");
    let raised = read(&left).expect("read");
    assert_eq!(raised.count, 347);
    assert_eq!(
        atomos_update::floor::day(raised),
        "2026-12-13".parse().expect("a day")
    );
    // Raised to the same count again, or a lower one: as it was -- the
    // count read before each increment, never a fixed number counted.
    for target in ["echo 347", "echo 12"] {
        let out = raised_to(&tpm, &left, target);
        assert!(out.status.success(), "{out:?}");
        assert_eq!(read(&left), Ok(raised));
    }
    // A target that does not come stops the commands, nothing counted.
    let out = raised_to(&tpm, &left, "false");
    assert!(!out.status.success(), "{out:?}");
    assert_eq!(read_by(&tpm, &left, 0), Ok(raised));

    // Root, which holds the owner's empty authorization, takes the index
    // away: defined again at the next boot, the TPM starts it above every
    // count it ever had. The minimum is never lowered.
    let index = format!("{INDEX:#x}");
    let out = tpm.tool("tpm2_nvundefine", &[&index, "-C", "o"]);
    assert!(out.status.success(), "{out:?}");
    let again = read_by(&tpm, &left, 0).expect("read");
    assert!(again.count > raised.count, "{again:?} after {raised:?}");
    assert!(again.anchored(), "{again:?}");

    // The TPM cleared (`TPM2_Clear`), as its owner or the firmware's setup
    // clears it: every index of the owner's taken away, and the counter
    // defined again at the next boot above every count it had -- the
    // minimum, and its anchor, kept (decision 0078).
    let out = tpm.tool("tpm2_clear", &["-c", "p"]);
    assert!(out.status.success(), "{out:?}");
    let cleared = read_by(&tpm, &left, 0).expect("read");
    assert!(cleared.count > again.count, "{cleared:?} after {again:?}");
    assert!(cleared.anchored(), "{cleared:?}");

    // An ordinary index of the same handle, which its owner writes as low
    // as it likes: read by the commands, and refused as the minimum.
    let out = tpm.tool("tpm2_nvundefine", &[&index, "-C", "o"]);
    assert!(out.status.success(), "{out:?}");
    let out = tpm.tool(
        "tpm2_nvdefine",
        &[
            &index,
            "-C",
            "o",
            "-s",
            "8",
            "-a",
            "ownerwrite|ownerread|authread|authwrite",
        ],
    );
    assert!(out.status.success(), "{out:?}");
    let low = directory.path().join("low");
    std::fs::write(&low, 1u64.to_be_bytes()).expect("written");
    let out = tpm.tool(
        "tpm2_nvwrite",
        &[&index, "-C", "o", "-i", &low.display().to_string()],
    );
    assert!(out.status.success(), "{out:?}");
    let refused = read_by(&tpm, &left, 0).expect_err("not the counter");
    assert!(
        matches!(refused, floor::Error::Foreign { .. }),
        "{}",
        atomos_journal::said(&refused)
    );
}

#[test]
#[ignore = "an oracle: needs swtpm, tpm2_nvreadpublic, tpm2_nvdefine, tpm2_nvread, tpm2_nvincrement, tpm2_changeauth, sh and grep, and the mechanism stage runs it"]
fn a_tpm_that_does_not_answer_or_refuses_is_named_and_never_counts_a_day() {
    let (_directory, tpm, left) = with_a_software_tpm();
    assert_eq!(read_by(&tpm, &left, 0), Ok(floor::Floor { count: 1 }));

    // The TPM out of reach for every try of a second's patience: recorded
    // as not reached, and nothing counted -- the counter, once reachable
    // again, as it was.
    let out = Command::new("sh")
        .args(["-c", &floor::read_commands(&left.display().to_string(), 1)])
        .env("TPM2TOOLS_TCTI", "device:/nonexistent/tpmrm0")
        .output()
        .expect("sh runs");
    assert!(out.status.success(), "{out:?}");
    let unreached = read(&left).expect_err("not reached");
    assert!(
        matches!(
            unreached,
            floor::Error::Refused {
                step: floor::Step::Reached,
                code: None,
                ..
            }
        ),
        "{unreached:?}"
    );
    assert!(
        unreached.to_string().contains("the TPM did not answer"),
        "{}",
        atomos_journal::said(&unreached)
    );
    assert_eq!(read_by(&tpm, &left, 0), Ok(floor::Floor { count: 1 }));

    // An owner authorization another system set: on a TPM without the
    // counter, its definition refused, and the cause named.
    let (_other, fresh, left) = with_a_software_tpm();
    let out = fresh.tool("tpm2_changeauth", &["-c", "o", "another-system-s"]);
    assert!(out.status.success(), "{out:?}");
    let refused = read_by(&fresh, &left, 0).expect_err("refused");
    assert!(
        matches!(
            refused,
            floor::Error::Refused {
                step: floor::Step::Defined,
                code: Some(0x9A2),
                ..
            }
        ),
        "{refused:?}"
    );
    assert!(
        refused
            .to_string()
            .contains("its owner hierarchy has an authorization value"),
        "{}",
        atomos_journal::said(&refused)
    );
    // Set empty again, as the message says: defined, and read.
    let out = fresh.tool("tpm2_changeauth", &["-c", "o", "-p", "another-system-s"]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(read_by(&fresh, &left, 0), Ok(floor::Floor { count: 1 }));
}

#[test]
#[ignore = "an oracle: needs swtpm, tpm2_nvreadpublic, tpm2_nvdefine, tpm2_nvread, tpm2_nvincrement, tpm2_nvundefine, sh and grep, and the mechanism stage runs it"]
fn a_counter_another_counter_ran_ahead_of_is_ahead_and_locks_nothing_out() {
    // Decision 0078, "The residual risk": another counter, defined by a
    // process that may open the TPM, counted forty times and taken away.
    // atomos's counter, defined after it, starts above it: forty days past
    // the epoch, ahead of a machine whose clock says the epoch's thirtieth.
    let (_directory, tpm, left) = with_a_software_tpm();
    let other = "0x1800200";
    let attributes = format!("{:#x}", floor::ATTRIBUTES);
    let out = tpm.tool(
        "tpm2_nvdefine",
        &[other, "-C", "o", "-s", "8", "-a", &attributes],
    );
    assert!(out.status.success(), "{out:?}");
    for _ in 0..40 {
        let out = tpm.tool("tpm2_nvincrement", &["-C", other, other]);
        assert!(out.status.success(), "{out:?}");
    }
    let out = tpm.tool("tpm2_nvundefine", &[other, "-C", "o"]);
    assert!(out.status.success(), "{out:?}");
    let pumped = read_by(&tpm, &left, 0).expect("read");
    assert!(pumped.count > 40, "{pumped:?}");

    let today: atomos_vault::administrator::Day = "2026-01-30".parse().expect("a day");
    let tomorrow = today.days_later(1);
    let day = atomos_update::floor::day(pumped);
    // Held: the version that runs, of today, below it -- ahead, not below,
    // by a clock chrony set: the check of a trial passes, said loudly; and
    // by a clock nobody set, below: closed.
    assert_eq!(
        held(pumped, "20260130T0800Z", Clock::Synchronised(today), None),
        Ok(Minimum::Ahead { day, tomorrow })
    );
    assert!(matches!(
        held(pumped, "20260130T0800Z", Clock::Unsynchronised, None),
        Err(Error::Unsynchronised { .. })
    ));
    // Raised: not, the unit failed on every start, said loudly.
    assert!(matches!(
        target(pumped, "20260130T0800Z", today),
        Err(Error::Ahead(_))
    ));
    // Judged: by the version that runs alone.
    assert_eq!(Minimum::of(pumped, today).enforced(), None);
}

#[test]
fn whether_chrony_set_the_clock_is_left_for_the_program_and_never_fails_the_unit() {
    // The commands the floor's unit runs outside its sandbox (decision
    // 0078), chronyc stood for by a program of the test's own that says
    // what it was asked and answers as chrony would: set, or not within
    // the wait. Either way the commands end well; the mark says which.
    let directory = tempfile::tempdir().expect("a directory");
    let left = directory.path().join("left");
    std::fs::create_dir_all(&left).expect("a directory");
    let asked = directory.path().join("asked");
    for (answer, synchronised) in [(0, true), (1, false)] {
        let chronyc = directory.path().join(format!("chronyc-{answer}"));
        atomos_testkit::executable::write(
            &chronyc,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >{}\nexit {answer}\n",
                asked.display()
            ),
            0o755,
        );
        // A mark left by the start before is no answer for this one.
        std::fs::write(left.join(floor::SYNCHRONISED), b"").expect("a stale mark");
        let commands = floor::clock_commands(&left.display().to_string(), 120, 5)
            .replace("/usr/bin/chronyc", &chronyc.display().to_string());
        let out = Command::new("sh")
            .args(["-c", &commands])
            .output()
            .expect("sh runs");
        assert!(out.status.success(), "{out:?}");
        assert_eq!(
            std::fs::read_to_string(&asked).expect("chronyc asked"),
            "-n waitsync 24 1 0 5\n",
            "twenty-four questions, five seconds apart, a second's correction left at most: two \
             minutes"
        );
        assert_eq!(
            left.join(floor::SYNCHRONISED).is_file(),
            synchronised,
            "chrony answered {answer}"
        );
    }
    // A question at least, however short the wait.
    assert!(floor::clock_commands("/d", 0, 0).contains("waitsync 1 1 0 0 "));
}
