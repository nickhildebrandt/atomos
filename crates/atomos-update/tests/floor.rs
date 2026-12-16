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
use atomos_update::floor::{Clock, Error, Minimum, Proven, held, target};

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
    // counter, its definition refused, and the cause named -- the record of
    // the last version proven is never made by this unit (decision 0094).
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
    // by a clock chrony set: the check of a trial passes, said loudly,
    // held to the record of its own day; and by a clock nobody set, below:
    // closed.
    assert_eq!(
        held(
            pumped,
            "20260130T0800Z",
            Clock::Synchronised(today),
            Proven::Of(today),
            None
        ),
        Ok(Minimum::Ahead { day, tomorrow })
    );
    assert!(matches!(
        held(
            pumped,
            "20260130T0800Z",
            Clock::Unsynchronised,
            Proven::Of(today),
            None
        ),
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

/// The record of the last version proven as the commands left it in
/// `left` (decision 0094), read as the program reads it: none where the
/// TPM holds no index at its handle.
fn recorded(left: &Path) -> Result<Option<floor::proven::Found>, floor::proven::Error> {
    use floor::proven::{ABSENT, Error, FAILED, POLICY, PUBLIC, VALUE, read};
    if let Ok(failed) = std::fs::read_to_string(left.join(FAILED)) {
        return Err(Error::from(floor::refused(&failed)));
    }
    if left.join(ABSENT).exists() {
        return Ok(None);
    }
    let public = std::fs::read_to_string(left.join(PUBLIC)).map_err(|_| Error::Unleft)?;
    let policy = std::fs::read(left.join(POLICY)).unwrap_or_default();
    let value = std::fs::read(left.join(VALUE)).ok();
    read(&public, &policy, value.as_deref()).map(Some)
}

/// The record holding `count`, as [`recorded`] reads it.
fn holding(count: u64) -> floor::proven::Found {
    floor::proven::Found::Record(floor::proven::Record { count })
}

/// The commands that write the record, run against `tpm`, `count` left for
/// them as `atomos-update floor record` leaves it -- and, where `replaced`,
/// the mark that the index there is taken away first.
fn recorded_as(tpm: &SoftwareTpm, left: &Path, count: u64, replaced: bool) -> Output {
    std::fs::write(
        left.join(floor::proven::NEXT),
        floor::proven::written(count),
    )
    .expect("left");
    if replaced {
        std::fs::write(left.join(floor::proven::REPLACE), b"").expect("left");
    }
    tpm.ran(&floor::proven::record_commands(
        &left.display().to_string(),
        0,
    ))
}

#[test]
#[ignore = "an oracle: needs swtpm, tpm2_nvreadpublic, tpm2_nvdefine, tpm2_nvread, tpm2_nvincrement, tpm2_nvundefine, tpm2_nvwrite, tpm2_createpolicy, tpm2_flushcontext, tpm2_pcrextend, sh and grep, and the mechanism stage runs it"]
fn the_record_of_the_last_version_proven_is_written_under_its_secure_boot_state_alone() {
    // Decision 0094: a TPM whose counters ran ahead -- the case the record
    // exists for -- has none made at atomos's counter's first count, as a
    // TPM tells no first start from one after both indices were taken
    // away; it holds what the raise writes across every start; written by
    // PCR 7's policy alone, so that another Secure Boot state cannot write
    // it (the review of 2026-12-16, finding 1); and taken away beside a
    // counted counter, it stays away, never made again.
    use floor::proven::Found;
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
    // Not made where the counter was: no index at its handle.
    assert_eq!(recorded(&left), Ok(None));

    // Written as the raise asks, and read at the next start.
    let day = floor::count(floor::EPOCH_DAY + 29);
    let out = recorded_as(&tpm, &left, day, false);
    assert!(out.status.success(), "{out:?}");
    assert!(!left.join(floor::proven::NEXT).exists());
    assert_eq!(recorded(&left), Ok(Some(holding(day))));
    assert_eq!(read_by(&tpm, &left, 0), Ok(pumped));
    assert_eq!(recorded(&left), Ok(Some(holding(day))));
    // Nothing left to write: nothing written, nothing said.
    let out = tpm.ran(&floor::proven::record_commands(
        &left.display().to_string(),
        0,
    ));
    assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");

    // Never by an authorization value: an empty one writes nothing.
    let record = format!("{:#x}", floor::proven::INDEX);
    let lower = left.join("lower");
    std::fs::write(&lower, floor::proven::written(1)).expect("written");
    let lower = lower.display().to_string();
    let out = tpm.tool("tpm2_nvwrite", &["-C", &record, "-i", &lower, &record]);
    assert!(!out.status.success(), "written by its value: {out:?}");
    // Another Secure Boot state -- PCR 7 extended as a firmware extends it
    // for another authority -- cannot write it: the TPM refuses the policy.
    let out = tpm.tool(
        "tpm2_pcrextend",
        &[&format!("7:sha256={}", "01".repeat(32))],
    );
    assert!(out.status.success(), "{out:?}");
    let out = tpm.tool(
        "tpm2_nvwrite",
        &["-C", &record, "-P", "pcr:sha256:7", "-i", &lower, &record],
    );
    assert!(
        !out.status.success(),
        "written under another state: {out:?}"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("0x99D"),
        "{out:?}"
    );
    // And what it holds is trusted by nothing there: no record, which the
    // raise takes away and defines anew under the policy of this state.
    assert_eq!(read_by(&tpm, &left, 0), Ok(pumped));
    assert_eq!(recorded(&left), Ok(Some(Found::Unbound)));
    let out = recorded_as(&tpm, &left, day, true);
    assert!(out.status.success(), "{out:?}");
    assert!(!left.join(floor::proven::REPLACE).exists());
    assert_eq!(recorded(&left), Ok(Some(holding(day))));
    assert_eq!(read_by(&tpm, &left, 0), Ok(pumped));
    assert_eq!(recorded(&left), Ok(Some(holding(day))));

    gone_unwritten_foreign_and_unread(&tpm, &left, (pumped, day));
}

/// The second half of the record's oracle, on `tpm`, its counter
/// `pumped` and the record `day`: the record taken away, defined and never
/// written, another program's index at its handle, a read and a write the
/// TPM refused -- each told apart, none written over or read as a day.
fn gone_unwritten_foreign_and_unread(
    tpm: &SoftwareTpm,
    left: &Path,
    (pumped, day): (floor::Floor, u64),
) {
    use floor::proven::{Error as Unread, Found};
    let record = format!("{:#x}", floor::proven::INDEX);
    let lower = left.join("lower").display().to_string();
    // Taken away beside the counted counter: no index there, at this start
    // or any after -- never made again.
    let out = tpm.tool("tpm2_nvundefine", &[&record, "-C", "o"]);
    assert!(out.status.success(), "{out:?}");
    for _ in 0..2 {
        assert_eq!(read_by(tpm, left, 0), Ok(pumped));
        assert_eq!(recorded(left), Ok(None));
    }
    // Defined again under the policy and never written, as by hand: no
    // record either -- and written by the next raise as it is.
    let policy = left.join(floor::proven::POLICY).display().to_string();
    let ordinary = format!("{:#x}", floor::proven::ATTRIBUTES);
    let out = tpm.tool(
        "tpm2_nvdefine",
        &[
            &record, "-C", "o", "-s", "8", "-a", &ordinary, "-L", &policy,
        ],
    );
    assert!(out.status.success(), "{out:?}");
    assert_eq!(read_by(tpm, left, 0), Ok(pumped));
    assert_eq!(recorded(left), Ok(Some(Found::Unwritten)));
    let out = recorded_as(tpm, left, day, false);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(recorded(left), Ok(Some(holding(day))));
    // Gone again, and written by the raise: defined where it is not.
    let out = tpm.tool("tpm2_nvundefine", &[&record, "-C", "o"]);
    assert!(out.status.success(), "{out:?}");
    let out = recorded_as(tpm, left, day + 1, false);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(read_by(tpm, left, 0), Ok(pumped));
    assert_eq!(recorded(left), Ok(Some(holding(day + 1))));

    // Another program's index at its handle, written by its value as the
    // record was before the review: never read as a record.
    let out = tpm.tool("tpm2_nvundefine", &[&record, "-C", "o"]);
    assert!(out.status.success(), "{out:?}");
    let open = format!("{:#x}", 0x0204_0004);
    let out = tpm.tool(
        "tpm2_nvdefine",
        &[&record, "-C", "o", "-s", "8", "-a", &open],
    );
    assert!(out.status.success(), "{out:?}");
    let out = tpm.tool("tpm2_nvwrite", &["-C", &record, "-i", &lower, &record]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(read_by(tpm, left, 0), Ok(pumped));
    assert!(
        matches!(recorded(left), Err(Unread::Foreign { .. })),
        "{:?}",
        recorded(left)
    );
    let out = tpm.tool("tpm2_nvundefine", &[&record, "-C", "o"]);
    assert!(out.status.success(), "{out:?}");
    let out = recorded_as(tpm, left, day + 1, false);
    assert!(out.status.success(), "{out:?}");

    // A record the unit could not read, the counter read: a refusal of its
    // own, never taken for a record taken away (finding 3).
    std::fs::remove_file(left.join(floor::proven::POLICY)).expect("left by the last read");
    std::fs::create_dir(left.join(floor::proven::POLICY)).expect("in the policy's place");
    assert_eq!(read_by(tpm, left, 0), Ok(pumped));
    assert!(
        matches!(
            recorded(left),
            Err(Unread::Refused(floor::Error::Refused {
                step: floor::Step::Proven,
                ..
            }))
        ),
        "{:?}",
        recorded(left)
    );
    std::fs::remove_dir(left.join(floor::proven::POLICY)).expect("taken away");

    // A TPM out of reach for the record's write: said as a warning, the
    // commands end well, nothing left to write -- the read back refused --
    // and the record as it was at the next start.
    std::fs::write(
        left.join(floor::proven::NEXT),
        floor::proven::written(day + 2),
    )
    .expect("left");
    let out = Command::new("sh")
        .args([
            "-c",
            &floor::proven::record_commands(&left.display().to_string(), 0),
        ])
        .env("TPM2TOOLS_TCTI", "device:/nonexistent/tpmrm0")
        .output()
        .expect("sh runs");
    assert!(out.status.success(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("<4>atomos-update: the TPM refused to list the record"),
        "{out:?}"
    );
    assert!(!left.join(floor::proven::NEXT).exists());
    assert!(matches!(recorded(left), Err(Unread::Refused(_))));
    assert_eq!(read_by(tpm, left, 0), Ok(pumped));
    assert_eq!(recorded(left), Ok(Some(holding(day + 1))));
}

#[test]
#[ignore = "an oracle: needs swtpm, tpm2_readclock, sh and mv, and the mechanism stage runs it"]
fn the_brake_s_unit_leaves_the_boot_and_the_tpm_s_clock_as_the_writer_reads_them() {
    const BOOT: &str = "5e9a4b0c0d6f4f4e9a554a1c1b0d2e3f";
    // Decision 0097: what the brake's clock unit reads before each writer's
    // pass -- the boot as systemd's %b gives it -- read as the writer reads
    // it, the TPM's clock moving on.
    let (_directory, tpm, left) = with_a_software_tpm();
    let sensed = || {
        let out = tpm.ran(&atomos_brake::clock::sense_commands(
            &left.display().to_string(),
            BOOT,
        ));
        assert!(out.status.success(), "{out:?}");
        assert!(!left.join("sensed.new").exists(), "sensed.new left behind");
        atomos_brake::clock::read(&std::fs::read_to_string(left.join("sensed")).expect("left"))
            .expect("it reads")
    };
    let first = sensed();
    std::thread::sleep(std::time::Duration::from_millis(50));
    let second = sensed();
    assert_eq!(hex::encode(first.boot), BOOT, "the boot as told");
    assert_eq!(first.boot, second.boot, "one boot");
    let (Some(then), Some(now)) = (first.tpm, second.tpm) else {
        panic!("no TPM clock: {first:?} {second:?}");
    };
    assert!(
        now.clock > then.clock,
        "the TPM's clock moved on: {then:?} then {now:?}"
    );
    // The TPM out of reach: the boot alone, and the unit never fails.
    let out = Command::new("sh")
        .args([
            "-c",
            &atomos_brake::clock::sense_commands(&left.display().to_string(), BOOT),
        ])
        .env("TPM2TOOLS_TCTI", "swtpm:path=/nonexistent")
        .output()
        .expect("sh runs");
    assert!(out.status.success(), "{out:?}");
    let alone =
        atomos_brake::clock::read(&std::fs::read_to_string(left.join("sensed")).expect("left"))
            .expect("it reads");
    assert_eq!((alone.boot, alone.tpm), (first.boot, None));
}

#[test]
#[ignore = "an oracle: needs swtpm, tpm2_nvreadpublic, tpm2_nvdefine, tpm2_nvread, tpm2_nvincrement, tpm2_nvundefine, sh, grep, od and tr, and the mechanism stage runs it"]
fn the_ledger_s_anchor_is_read_where_begun_begun_when_asked_and_raised_one_count_a_pass() {
    // Decision 0097: the velocity brake's unit's steps on the ledger's
    // anchor, as atomos_image::floor writes them, against a software TPM --
    // read as the writer reads it (`Machine::anchor`).
    let (_directory, tpm, left) = with_a_software_tpm();
    let at = left.display().to_string();
    let counter = floor::LEDGER_ANCHOR;
    let anchor = |commands: &str| {
        let out = tpm.ran(commands);
        for scratch in ["said", "listed"] {
            assert!(!left.join(scratch).exists(), "{scratch} left behind");
        }
        assert!(!left.join(floor::FAILED).exists(), "{out:?}");
        if left.join(floor::UNDEFINED).is_file() {
            return None;
        }
        let public = std::fs::read_to_string(left.join(PUBLIC)).expect("the public area");
        let count = std::fs::read(left.join(COUNT)).expect("the count");
        Some(floor::counted(counter.index, &public, &count).expect("the anchor"))
    };
    let peek = floor::counter_peek_commands(counter, &at, 0);
    // A TPM that never held it: read as none, and nothing defined.
    assert_eq!(anchor(&peek), None);
    assert_eq!(anchor(&peek), None);
    let listed = tpm.tool("tpm2_nvreadpublic", &[]);
    assert!(
        !String::from_utf8_lossy(&listed.stdout).contains(&format!("{:#x}:", counter.index)),
        "{listed:?}"
    );
    // Begun when the ledger asks: defined and counted once, and marked as
    // begun by this run -- the mark the first pass after the begin is told
    // apart by (the security review, finding 3).
    let marked = || left.join(floor::COUNTED_FIRST).is_file();
    let read = floor::counter_read_commands(counter, &at, 0);
    let begun = anchor(&read).expect("begun");
    assert!(begun >= 1);
    assert!(marked(), "begun and not marked");
    // The next run's: no earlier run's mark, read as it is, nothing
    // counted.
    assert_eq!(anchor(&peek), Some(begun));
    assert!(!marked(), "an earlier run's mark kept by a peek");
    std::fs::write(left.join(floor::COUNTED_FIRST), "").expect("marked");
    assert_eq!(anchor(&read), Some(begun));
    assert!(!marked(), "an earlier run's mark kept by a read");
    // Raised to the one count above, as a pass asks; never lowered.
    let raise = |target: u64| {
        let out = tpm.ran(&floor::counter_raise_commands(
            counter,
            &at,
            &format!("echo {target}"),
            0,
        ));
        assert!(out.status.success(), "{out:?}");
        anchor(&peek)
    };
    assert_eq!(raise(begun + 1), Some(begun + 1));
    assert_eq!(raise(begun), Some(begun + 1));
    // Taken away by root: read as none -- under a ledger anchored, behind
    // it -- and begun again above every count the TPM had.
    let index = format!("{:#x}", counter.index);
    let out = tpm.tool("tpm2_nvundefine", &[&index, "-C", "o"]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(anchor(&peek), None);
    let again = anchor(&read).expect("begun again");
    assert!(again > begun + 1, "{again} after {}", begun + 1);
    assert!(marked(), "begun again and not marked");
    // Defined and never counted: none too.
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
            &format!("{:#x}", floor::ATTRIBUTES),
        ],
    );
    assert!(out.status.success(), "{out:?}");
    assert_eq!(anchor(&peek), None);
}
