// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask machine` as a person runs it against a machine under test
//! (decision 0263): every step it takes over SSH -- the machine's identity,
//! the program's copy, its version, the claim as a transient unit, the
//! reboot and the files written back after it -- against an `ssh` of the
//! test's own, which notes what it was asked and answers as each case has
//! the machine answer; what it keeps in the trend, what it says and the
//! status it ends with.

use std::path::PathBuf;

use atomos_ci::hardware::record;
use atomos_journal::identity;
use atomos_journal::message::compositor::{
    COMPOSITOR_DRAWS_IN_SOFTWARE, COMPOSITOR_DRAWS_ON_THE_GPU, COMPOSITOR_SERVING, NODE, RENDERER,
};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// The program cargo built for these tests.
const XTASK: &str = env!("CARGO_BIN_EXE_atomos-xtask");

/// The boot the machine is in before a reboot, and after it.
const OLD: &str = "11111111-1111-4111-8111-111111111111";
const NEW: &str = "22222222-2222-4222-8222-222222222222";

/// The machine as the tests' `ssh` plays it. What each command answers is
/// set by the case's files in `$FAKE_DIR`: `boots`, the identities the
/// machine answers with in turn -- `old`, `new`, `late` (the new boot,
/// answered two seconds after it was asked), `image` (a new boot of another
/// image), `garbage`, `down` (no connection) or `key` (another host key),
/// the last repeated -- `states`, what the claim's unit is each time
/// it is looked at -- `running`, `exited`, `failed`, `down` or `key`, the
/// last repeated -- `record`, what the claim wrote to its output, `archive`,
/// the archive a capture wrote, `script`, the status the harness's script
/// ends with, `exit`,
/// the status its program ended with, `mark`, the status the look for the
/// test machine's mark ends with (none: marked), and a status file per step that is
/// to fail (`remove`, set, the connection lost as a capture's archive is
/// taken away); `record.<claim>`, where there is one, is what that claim
/// wrote; `said.<claim>`, where there is one, what that claim's program
/// said on its errors -- the compositor started headless, its lines;
/// `journal`, the compositor's entries of the boot asked for, as
/// `journalctl --output=export` writes them, none where there is no such
/// file, and `journal.status` the status that look ends with -- 1 where the
/// boot is named otherwise than by its 32 digits, as `journalctl` ends.
const SSH: &str = r#"#!/bin/sh
for command; do :; done
printf '%s\n' "ssh $*" >> "$FAKE_DIR/log"
status() { cat "$FAKE_DIR/$1" 2>/dev/null || echo 0; }
next() {
  n=$(cat "$FAKE_DIR/$1.count" 2>/dev/null || echo 0)
  echo $((n + 1)) > "$FAKE_DIR/$1.count"
  set -- $(cat "$FAKE_DIR/$1")
  shift $(( n < $# ? n : $# - 1 ))
  echo "$1"
}
unreached() { echo "ssh: connect to host 192.0.2.7 port 22: No route to host" >&2; exit 255; }
refused() { echo "Host key verification failed." >&2; exit 255; }
case "$command" in
  "cat /proc/sys/kernel/random/boot_id /proc/cmdline")
    case "$(next boots)" in
      old) printf '%s\nquiet roothash=aaaa\n' 11111111-1111-4111-8111-111111111111 ;;
      new) printf '%s\nquiet roothash=aaaa\n' 22222222-2222-4222-8222-222222222222 ;;
      late) sleep 2; printf '%s\nquiet roothash=aaaa\n' 22222222-2222-4222-8222-222222222222 ;;
      image) printf '%s\nquiet roothash=bbbb\n' 22222222-2222-4222-8222-222222222222 ;;
      plain) printf '%s\nquiet\n' 11111111-1111-4111-8111-111111111111 ;;
      plainnew) printf '%s\nquiet\n' 22222222-2222-4222-8222-222222222222 ;;
      hang) sleep 60 ;;
      garbage) echo nonsense ;;
      down) unreached ;;
      key) refused ;;
    esac ;;
  "test -e /var/lib/atomos-hardware-harness/test-machine")
    exit "$(status mark)" ;;
  "install -d -m 0700 /run/atomos-hardware-harness")
    echo "install: cannot create directory" >&2; exit "$(status install)" ;;
  "install -m 0700 /dev/stdin /run/atomos-hardware-harness/atomos-hardware-harness")
    cat > "$FAKE_DIR/copied"
    echo "client_loop: send disconnect: Broken pipe" >&2; exit "$(status copy)" ;;
  "/run/atomos-hardware-harness/atomos-hardware-harness --version")
    echo "atomos-hardware-harness 0.1.0 (test)" ;;
  "/run/atomos-hardware-harness/atomos-hardware-harness script"*)
    printf 'For 60 seconds, follow these steps.\n1. one finger, as the harness writes it\n'
    exit "$(status script)" ;;
  "systemctl stop atomos-hardware-harness-"*|"systemctl reset-failed atomos-hardware-harness-"*)
    echo "Unit not loaded." >&2; exit "$(status stop)" ;;
  "systemctl stop atomos-hardware-headless"|"systemctl reset-failed atomos-hardware-headless")
    echo "Unit not loaded." >&2; exit "$(status stop)" ;;
  "rm -f -- /run/atomos-hardware-harness/"*.tar)
    [ "$(status remove)" = 0 ] || unreached ;;
  "rm -f -- /run/atomos-hardware-harness/"*) ;;
  "systemd-run "*)
    echo "systemd-run said this" >&2; exit "$(status start)" ;;
  "systemctl show --property=ActiveState,SubState,ExecMainStatus atomos-hardware-harness-"*)
    case "$(next states)" in
      running) printf 'ActiveState=active\nSubState=running\nExecMainStatus=0\n' ;;
      hang) sleep 60 ;;
      exited) printf 'ActiveState=active\nSubState=exited\nExecMainStatus=%s\n' "$(status exit)" ;;
      failed) printf 'ActiveState=failed\nSubState=failed\nExecMainStatus=%s\n' "$(status exit)" ;;
      down) unreached ;;
      key) refused ;;
    esac ;;
  "cat -- /run/atomos-hardware-harness/"*.out)
    claim=${command##*/}; claim=${claim%.out}
    if [ -f "$FAKE_DIR/record.$claim" ]; then cat "$FAKE_DIR/record.$claim"; else cat "$FAKE_DIR/record" 2>/dev/null; fi
    true ;;
  "cat -- /run/atomos-hardware-harness/"*.err)
    claim=${command##*/}; claim=${claim%.err}
    if [ -f "$FAKE_DIR/said.$claim" ]; then cat "$FAKE_DIR/said.$claim"; else echo "claim said this on its errors"; fi ;;
  "cat -- /run/atomos-hardware-harness/"*.tar) cat "$FAKE_DIR/archive" ;;
  "logger "*) echo "logger: socket /dev/log: No such file or directory" >&2; exit "$(status logger)" ;;
  "cat /run/"*)
    printf 'kept %s\n' "$(echo "$command" | cut -d' ' -f2)"
    exit "$(status cat)" ;;
  "install -D -m 0644 /dev/stdin "*)
    cat >> "$FAKE_DIR/written"
    echo "install: read-only file system" >&2
    exit "$(status write)" ;;
  "systemctl daemon-reload"|"systemctl restart "*) ;;
  "journalctl --quiet --boot="*" --output=export \
--output-fields=MESSAGE_ID,_EXE,_SYSTEMD_SESSION,ATOMOS_COMPOSITOR_RENDERER,\
ATOMOS_COMPOSITOR_NODE _EXE=/usr/lib/atomos/atomos-compositor \
MESSAGE_ID=9b46257fa9d644dcaea644799095ce78 MESSAGE_ID=1b93588ec870468681fcd53150ee436b")
    boot=${command#*--boot=}; boot=${boot%% *}
    case "$boot" in
      *[!0-9a-f]*) echo "Failed to parse boot descriptor '$boot'" >&2; exit 1 ;;
    esac
    cat "$FAKE_DIR/journal" 2>/dev/null
    exit "$(status journal.status)" ;;
  "systemctl reboot")
    echo "Connection to 192.0.2.7 closed by remote host." >&2; exit 255 ;;
  *) echo "unexpected: $command" >&2; exit 99 ;;
esac
"#;

/// A record the harness writes, of `verdict`.
fn record(verdict: &str) -> String {
    format!(
        "{{\"claim\":\"camera\",\"requirements\":[\"R22.22\",\"M22.33\",\"0263\"],\
         \"verdict\":\"{verdict}\",\"measures\":[{{\"name\":\"capture-nodes\",\"value\":1,\
         \"unit\":\"count\"}}],\"evidence\":[\"uvcvideo drives HP HD Camera\"]}}\n"
    )
}

/// A case: the fake programs on its `PATH`, the machine's answers, and
/// the user's state.
struct Case {
    directory: tempfile::TempDir,
}

impl Case {
    fn new(boots: &str) -> Self {
        let directory = tempfile::Builder::new()
            .prefix("atomos-hardware-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let case = Self { directory };
        std::fs::create_dir_all(case.path("bin")).expect("made");
        atomos_testkit::executable::write(case.path("bin/ssh"), SSH, 0o755);
        case.set("boots", boots);
        case.set("states", "exited");
        case.set("program", "the harness");
        case
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }

    /// The machine's answer `name` set to `text`.
    fn set(&self, name: &str, text: &str) {
        std::fs::write(self.path(name), text).expect("written");
    }

    /// What the fake programs were asked, a line each.
    fn log(&self) -> String {
        std::fs::read_to_string(self.path("log")).unwrap_or_default()
    }

    /// The trend's rows, as JSON.
    fn rows(&self) -> Vec<atomos_json::Value> {
        std::fs::read_to_string(self.path("state/atomos-ci/hardware/192.0.2.7/trend.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|line| atomos_json::from_str(line).expect("a row"))
            .collect()
    }

    /// `cargo xtask machine` with `arguments`: its status, what it said on
    /// its output and on its errors.
    fn run(&self, arguments: &[&str]) -> (Option<i32>, String, String) {
        self.of("machine", arguments)
    }

    /// `cargo xtask` with the noun `noun` and `arguments` after it: its
    /// status, what it said on its output and on its errors.
    fn of(&self, noun: &str, arguments: &[&str]) -> (Option<i32>, String, String) {
        let path = format!(
            "{}:{}",
            self.path("bin").display(),
            std::env::var("PATH").unwrap_or_default()
        );
        // A minute: a look that hangs is given its own fifteen seconds.
        let output = Run::new(XTASK)
            .args([noun])
            .args(arguments)
            .timeout(Timeout::Start)
            .current_dir(self.directory.path())
            .env("PATH", path)
            .env("FAKE_DIR", self.directory.path())
            .env("XDG_STATE_HOME", self.path("state"))
            .env("HOME", self.path("home"))
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    }

    /// `machine verify` of the camera claim with the case's program.
    fn camera(&self) -> (Option<i32>, String, String) {
        let program = self.path("program");
        self.run(&[
            "verify",
            "--host",
            "root@192.0.2.7",
            "--harness",
            program.to_str().expect("text"),
            "camera",
        ])
    }
}

#[test]
fn help_says_every_command_and_a_wrong_command_line_says_why() {
    let case = Case::new("old");
    let (status, output, _) = case.run(&["--help"]);
    assert_eq!(status, Some(0));
    for command in ["verify", "restart", "show"] {
        assert!(output.contains(&format!("\n  {command} ")), "{output}");
    }
    let (status, output, _) = case.run(&["restart", "--help"]);
    assert_eq!(status, Some(0));
    assert!(
        output.contains("--host=DESTINATION") && output.contains("--reason=TEXT"),
        "{output}"
    );
    let (status, _, errors) = case.run(&["rollback"]);
    assert_eq!(status, Some(3));
    assert!(errors.contains("unknown command 'rollback'"), "{errors}");
    assert!(
        errors.contains("Try 'cargo xtask machine --help' for more information."),
        "{errors}"
    );
    assert_eq!(case.log(), "", "nothing is asked of a machine");
}

#[test]
fn a_claim_is_asked_as_a_unit_of_the_machine_and_its_record_kept_in_the_trend() {
    let case = Case::new("old");
    case.set("record", &record("held"));
    let known = case.path("known_hosts");
    let program = case.path("program");
    let (status, _, errors) = case.run(&[
        "verify",
        "--host",
        "root@192.0.2.7",
        "--known-hosts",
        known.to_str().expect("text"),
        "--harness",
        program.to_str().expect("text"),
        "suspend",
        "--cycles",
        "2",
        "--seconds",
        "15",
    ]);
    assert_eq!(status, Some(0), "{errors}");
    let log = case.log();
    let asked: Vec<&str> = log
        .lines()
        .map(|line| line.split_once(" -- ").map_or(line, |(_, asked)| asked))
        .collect();
    assert_eq!(
        asked,
        [
            "root@192.0.2.7 cat /proc/sys/kernel/random/boot_id /proc/cmdline",
            "root@192.0.2.7 install -d -m 0700 /run/atomos-hardware-harness",
            "root@192.0.2.7 install -m 0700 /dev/stdin \
             /run/atomos-hardware-harness/atomos-hardware-harness",
            "root@192.0.2.7 /run/atomos-hardware-harness/atomos-hardware-harness --version",
            "root@192.0.2.7 systemctl stop atomos-hardware-harness-suspend",
            "root@192.0.2.7 systemctl reset-failed atomos-hardware-harness-suspend",
            "root@192.0.2.7 rm -f -- /run/atomos-hardware-harness/suspend.out \
             /run/atomos-hardware-harness/suspend.err",
            "root@192.0.2.7 systemd-run --quiet --unit=atomos-hardware-harness-suspend \
             --property=RemainAfterExit=yes \
             '--property=ExecStopPost=/run/atomos-hardware-harness/atomos-hardware-harness sweep' \
             --property=StandardOutput=file:/run/atomos-hardware-harness/suspend.out \
             --property=StandardError=file:/run/atomos-hardware-harness/suspend.err \
             /run/atomos-hardware-harness/atomos-hardware-harness suspend --cycles 2 --seconds 15",
            "root@192.0.2.7 systemctl show --property=ActiveState,SubState,ExecMainStatus \
             atomos-hardware-harness-suspend",
            "root@192.0.2.7 cat -- /run/atomos-hardware-harness/suspend.out",
            "root@192.0.2.7 cat -- /run/atomos-hardware-harness/suspend.err",
            "root@192.0.2.7 systemctl stop atomos-hardware-harness-suspend",
            "root@192.0.2.7 systemctl reset-failed atomos-hardware-harness-suspend",
            "root@192.0.2.7 rm -f -- /run/atomos-hardware-harness/suspend.out \
             /run/atomos-hardware-harness/suspend.err",
            "root@192.0.2.7 journalctl --quiet --boot=11111111111141118111111111111111 \
             --output=export \
             --output-fields=MESSAGE_ID,_EXE,_SYSTEMD_SESSION,ATOMOS_COMPOSITOR_RENDERER,\
             ATOMOS_COMPOSITOR_NODE _EXE=/usr/lib/atomos/atomos-compositor \
             MESSAGE_ID=9b46257fa9d644dcaea644799095ce78 \
             MESSAGE_ID=1b93588ec870468681fcd53150ee436b",
        ]
    );
    assert!(
        log.lines().all(
            |line| line.contains("-o BatchMode=yes -o StrictHostKeyChecking=yes")
                && line.contains(&format!("-o UserKnownHostsFile={}", known.display()))
        ),
        "{log}"
    );
    let rows = case.rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["machine"], "root@192.0.2.7");
    assert_eq!(rows[0]["boot"], OLD);
    assert_eq!(rows[0]["image"], "aaaa");
    assert_eq!(rows[0]["harness"], "atomos-hardware-harness 0.1.0 (test)");
    assert_eq!(rows[0]["record"]["verdict"], "held");
    assert_eq!(rows[0]["status"], 0);
    // The session's journal names no renderer: said so, never guessed.
    assert_eq!(rows[0]["renderer"], "unknown");
    assert_eq!(
        std::fs::read_to_string(case.path("copied")).expect("copied"),
        "the harness"
    );
    assert_eq!(rows[0]["time"].as_str().map(str::len), Some(20));
    assert!(
        errors.contains("\u{2713} camera: capture-nodes 1 count"),
        "{errors}"
    );
    assert!(errors.contains("uvcvideo drives HP HD Camera"), "{errors}");
    assert!(errors.contains("trend.jsonl"), "{errors}");
}

/// A claim that starts the person's apps anew is asked of a marked test
/// machine alone: the mark looked for first, by the machine's own file;
/// where it is not there, the run is refused, unmet (2), said why, and
/// nothing is copied; where it is, the claim is asked as every claim is.
#[test]
fn a_claim_that_starts_the_apps_anew_is_asked_of_a_marked_machine_alone() {
    let unmarked = Case::new("old");
    unmarked.set("mark", "1");
    let program = unmarked.path("program");
    let asked = |case: &Case| {
        case.run(&[
            "verify",
            "--host",
            "root@192.0.2.7",
            "--harness",
            program.to_str().expect("text"),
            "app-motion",
        ])
    };
    let (status, _, errors) = asked(&unmarked);
    assert_eq!(status, Some(2), "{errors}");
    assert!(
        errors.contains(
            "root@192.0.2.7 carries no test machine's mark, \
             /var/lib/atomos-hardware-harness/test-machine: app-motion starts its person's apps anew"
        ),
        "{errors}"
    );
    let log = unmarked.log();
    assert!(
        log.lines().last().is_some_and(
            |line| line.ends_with("test -e /var/lib/atomos-hardware-harness/test-machine")
        ),
        "{log}"
    );
    assert!(!unmarked.path("copied").exists());
    assert_eq!(unmarked.rows().len(), 0);
    let marked = Case::new("old");
    marked.set("record", &record("held"));
    let (status, _, errors) = asked(&marked);
    assert_eq!(status, Some(0), "{errors}");
    let log = marked.log();
    let looked = log
        .lines()
        .position(|line| line.ends_with("test -e /var/lib/atomos-hardware-harness/test-machine"));
    let copied = log
        .lines()
        .position(|line| line.ends_with("install -d -m 0700 /run/atomos-hardware-harness"));
    assert!(looked.is_some() && looked < copied, "{log}");
    // A claim that starts no app is not looked for (the trend test above
    // asks `suspend` and names every command).
}

#[test]
fn each_verdict_ends_the_run_with_its_own_status() {
    // Each verdict is said in the one vocabulary of outcomes, its mark
    // before the claim and its word beside it where the mark alone does
    // not say it (docs/cli/standard.md, "Outcomes").
    for (verdict, expected, said) in [
        ("recorded", 0, "- camera: recorded"),
        ("failed", 1, "\u{2717} camera"),
        ("unmet", 2, "- camera: not applicable"),
        ("invalid", 75, "? camera: invalid"),
    ] {
        let case = Case::new("old");
        case.set("record", &record(verdict));
        // The program ends as its record says: a unit that failed where
        // it ended with anything but 0.
        let exit = match verdict {
            "failed" => "1",
            "invalid" => "75",
            _ => "0",
        };
        case.set("exit", exit);
        case.set("states", if exit == "0" { "exited" } else { "failed" });
        let (status, _, errors) = case.camera();
        assert_eq!(status, Some(expected), "{verdict}: {errors}");
        assert!(errors.contains(said), "{verdict}: {errors}");
        let rows = case.rows();
        assert_eq!(rows[0]["record"]["verdict"], verdict);
        assert_eq!(rows[0]["status"].to_string(), exit);
    }
}

#[test]
fn a_machine_that_cannot_be_asked_ends_the_run_said_why_and_keeps_nothing() {
    for (boots, step, file, expected, said) in [
        (
            "down",
            "",
            "",
            75,
            "could not be reached: ssh: connect to host",
        ),
        (
            "key",
            "",
            "",
            1,
            "answered with a host key other than the one it is known by",
        ),
        (
            "garbage",
            "",
            "",
            1,
            "the machine's boot and command line are not what",
        ),
        (
            "old",
            "install",
            "1",
            1,
            "`install -d -m 0700 /run/atomos-hardware-harness` failed on root@192.0.2.7 with status 1: install: cannot create directory",
        ),
        (
            "old",
            "copy",
            "255",
            75,
            "could not be reached: client_loop: send disconnect: Broken pipe",
        ),
        (
            "old",
            "copy",
            "1",
            1,
            "failed on root@192.0.2.7 with status 1: client_loop: send disconnect",
        ),
        (
            "old",
            "stop",
            "255",
            75,
            "could not be reached: Unit not loaded.",
        ),
        (
            "old",
            "start",
            "255",
            75,
            "could not be reached: systemd-run said this",
        ),
        (
            "old",
            "start",
            "1",
            1,
            "failed on root@192.0.2.7 with status 1: systemd-run said this",
        ),
        (
            "old",
            "record",
            "",
            1,
            "camera said no record (status 0; it said \"claim said this on its errors\"): the harness said no record",
        ),
    ] {
        let case = Case::new(boots);
        if !step.is_empty() {
            case.set(step, file);
        }
        if step != "record" {
            case.set("record", &record("held"));
        }
        let (status, _, errors) = case.camera();
        assert_eq!(status, Some(expected), "{boots} {step}: {errors}");
        assert!(errors.contains(said), "{boots} {step}: {errors}");
        assert_eq!(case.rows(), Vec::<atomos_json::Value>::new());
    }
}

#[test]
fn a_run_names_the_program_built_elsewhere_and_a_number_the_harness_refuses_asks_nothing() {
    // The driver builds nothing: the program is built on a build machine
    // and named; without it, or with a number the program would refuse on
    // the machine, the run is a usage error and no machine is asked.
    let case = Case::new("old");
    case.set("record", &record("held"));
    let program = case.path("program");
    let program = program.to_str().expect("text");
    for (arguments, said) in [
        (
            &["verify", "--host", "root@192.0.2.7", "camera"][..],
            "missing option '--harness'",
        ),
        (
            &[
                "verify",
                "--host",
                "root@192.0.2.7",
                "--harness",
                program,
                "suspend",
                "--cycles",
                "20000",
            ][..],
            "--cycles takes a whole number from 1 to 10000, not 20000",
        ),
        (
            &[
                "verify",
                "--host",
                "root@192.0.2.7",
                "--harness",
                program,
                "suspend",
                "--seconds",
                "2",
            ][..],
            "suspend takes --seconds of at least 10, not 2",
        ),
    ] {
        let (status, _, errors) = case.run(arguments);
        assert_eq!(status, Some(3), "{errors}");
        assert!(errors.contains(said), "{errors}");
    }
    assert_eq!(case.log(), "", "nothing is asked of a machine");
}

#[test]
fn a_trend_that_has_no_place_or_cannot_be_written_fails_the_run() {
    let case = Case::new("old");
    case.set("record", &record("held"));
    let program = case.path("program");
    let blocked = case.path("blocked");
    std::fs::create_dir_all(&blocked).expect("made");
    let (status, _, errors) = case.run(&[
        "verify",
        "--host",
        "root@192.0.2.7",
        "--harness",
        program.to_str().expect("text"),
        "--trend",
        blocked.to_str().expect("text"),
        "camera",
    ]);
    assert_eq!(status, Some(1));
    assert!(errors.contains("could not be written"), "{errors}");
    let output = Run::new(XTASK)
        .args(["machine", "verify", "--host", "root@192.0.2.7", "--harness"])
        .args([program.to_str().expect("text"), "camera"])
        .env(
            "PATH",
            format!(
                "{}:{}",
                case.path("bin").display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .env("FAKE_DIR", case.directory.path())
        .env_remove("XDG_STATE_HOME")
        .env_remove("HOME")
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("no place for the trend"),
        "{output:?}"
    );
}

#[test]
fn a_claim_that_sleeps_the_machine_is_looked_at_again_until_its_unit_ended() {
    let case = Case::new("old");
    case.set("record", &record("held"));
    case.set("states", "running down down running exited");
    // A unit left by a run that never ended is not there to stop: said, and
    // no fault.
    case.set("stop", "5");
    let (status, _, errors) = case.camera();
    assert_eq!(status, Some(0), "{errors}");
    let looks = case
        .log()
        .lines()
        .filter(|line| line.contains("systemctl show"))
        .count();
    assert_eq!(looks, 5);
    assert!(
        case.log()
            .lines()
            .filter(|line| line.contains("systemctl show"))
            .all(|line| line.contains("-o ConnectTimeout=5")),
        "{}",
        case.log()
    );
    assert_eq!(case.rows()[0]["record"]["verdict"], "held");
}

#[test]
fn a_claim_whose_unit_does_not_end_as_it_should_fails_or_is_run_again() {
    // Another host key while it runs: not the machine.
    let case = Case::new("old");
    case.set("record", &record("held"));
    case.set("states", "running key");
    let (status, _, errors) = case.camera();
    assert_eq!(status, Some(1), "{errors}");
    assert!(
        errors.contains("answered with a host key other than"),
        "{errors}"
    );
    // Past its time: stopped, and to be run again.
    let case = Case::new("old");
    case.set("record", &record("held"));
    case.set("states", "running");
    let program = case.path("program");
    let (status, _, errors) = case.run(&[
        "verify",
        "--host",
        "root@192.0.2.7",
        "--harness",
        program.to_str().expect("text"),
        "--within",
        "1",
        "camera",
    ]);
    assert_eq!(status, Some(75), "{errors}");
    assert!(
        errors.contains("atomos-hardware-harness-camera did not end within 1 s"),
        "{errors}"
    );
    assert!(
        case.log().lines().last().is_some_and(|line| line.ends_with(
            "rm -f -- /run/atomos-hardware-harness/camera.out \
                 /run/atomos-hardware-harness/camera.err"
        )),
        "{}",
        case.log()
    );
    assert_eq!(case.rows(), Vec::<atomos_json::Value>::new());
    // A program that ended otherwise than its record says: kept, and failed.
    let case = Case::new("old");
    case.set("record", &record("held"));
    case.set("states", "failed");
    case.set("exit", "1");
    let (status, _, errors) = case.camera();
    assert_eq!(status, Some(1), "{errors}");
    assert!(
        errors.contains("the harness ended with status 1, which a record held does not end with"),
        "{errors}"
    );
    assert_eq!(case.rows()[0]["status"], 1);
}

/// A record the latency claim `claim` writes, of `verdict`.
fn latency_record(claim: &str, verdict: &str) -> String {
    format!(
        "{{\"claim\":\"{claim}\",\"requirements\":[\"FL-8\",\"0289\"],\
         \"verdict\":\"{verdict}\",\"measures\":[{{\"name\":\"p95\",\"value\":17210,\
         \"unit\":\"microseconds\"}}],\"evidence\":[\"300 motions\"]}}\n"
    )
}

/// The session's compositor's entry of the message `identity` names, as
/// `journalctl --output=export` writes it with the fields the driver asks
/// for: `fields` its own beside the identity and the journal's, each
/// `NAME=value`.
fn exported(identity: &str, fields: &[&str]) -> String {
    format!(
        "__CURSOR=s=1\n__REALTIME_TIMESTAMP=1\nMESSAGE_ID={identity}\n\
         _EXE={}\n_SYSTEMD_SESSION=c2\n{}\n\n",
        atomos_ci::hardware::headless::COMPOSITOR,
        fields.join("\n")
    )
}

/// Verifies: decision 0256 §2 (one owner of a message's identity and its
/// fields). Technique: example -- the driver's copies of the compositor's
/// identities and fields, which atomos-ci writes again as it links nothing
/// of the product. Oracle: the catalogue, `atomos_journal::message::compositor`,
/// and the journal's one judge of an entry's identity, which finds the
/// driver's entries as their `MESSAGE_ID` names them: they carry fields,
/// which only the native protocol carries, so the field is the only form
/// they come in.
#[test]
fn the_driver_s_copies_of_the_compositor_s_identities_and_fields_are_the_catalogue_s() {
    assert_eq!(
        record::DRAWS_ON_THE_GPU,
        atomos_journal::message::id(&COMPOSITOR_DRAWS_ON_THE_GPU)
    );
    assert_eq!(
        record::DRAWS_IN_SOFTWARE,
        atomos_journal::message::id(&COMPOSITOR_DRAWS_IN_SOFTWARE)
    );
    for (id, message) in [
        (record::DRAWS_ON_THE_GPU, &COMPOSITOR_DRAWS_ON_THE_GPU),
        (record::DRAWS_IN_SOFTWARE, &COMPOSITOR_DRAWS_IN_SOFTWARE),
    ] {
        let entry = identity::Read {
            id: Some(id),
            identifier: Some("atomos-compositor"),
            text: "",
        };
        assert!(identity::is(&entry, message), "{id}");
    }
    assert_eq!(record::RENDERER_FIELD, RENDERER.word());
    assert_eq!(record::NODE_FIELD, NODE.word());
    assert_eq!(
        record::FIELDS,
        format!(
            "MESSAGE_ID,_EXE,_SYSTEMD_SESSION,{},{}",
            RENDERER.word(),
            NODE.word()
        )
    );
}

/// Verifies: decision 0289's figures are a GPU's. Technique: decision
/// table -- what the session's journal last said of its renderer (a GPU's
/// driver, a software rasteriser, an entry of the message that names no
/// node after one in its words that is of no message, nothing, a journal
/// that cannot be read) against a claim that judges a GPU and one that
/// does not; oracle: the row's renderer, the record's verdict and the run's
/// status, and the harness's own status still held to the verdict it
/// wrote.
#[test]
fn a_latency_claim_is_judged_by_what_drew_the_frames() {
    let (gpu, software, nameless) = renderer_journals();
    for (claim, journal, failing, renderer, verdict, expected) in [
        (
            "pointer-latency",
            Some(format!(
                "{}{gpu}",
                exported(&atomos_journal::message::id(&COMPOSITOR_SERVING), &[])
            )),
            false,
            "Mesa Intel(R) Graphics (ADL GT2) on /dev/dri/card0, on the GPU",
            "held",
            0,
        ),
        (
            "touchpad-latency",
            Some(format!("{gpu}{software}")),
            false,
            "softpipe on /dev/dri/card1, in software",
            "failed",
            1,
        ),
        (
            "pointer-latency",
            Some(nameless.clone()),
            false,
            "unknown",
            "invalid",
            75,
        ),
        ("pointer-latency", None, false, "unknown", "invalid", 75),
        (
            "pointer-latency",
            Some(gpu.clone()),
            true,
            "unknown",
            "invalid",
            75,
        ),
        (
            "camera",
            Some(software.clone()),
            false,
            "softpipe on /dev/dri/card1, in software",
            "held",
            0,
        ),
    ] {
        let case = Case::new("old");
        case.set("record", &latency_record(claim, "held"));
        if let Some(journal) = &journal {
            case.set("journal", journal);
        }
        if failing {
            case.set("journal.status", "1");
        }
        let program = case.path("program");
        let (status, _, errors) = case.run(&[
            "verify",
            "--host",
            "root@192.0.2.7",
            "--harness",
            program.to_str().expect("text"),
            claim,
        ]);
        let what = format!("{claim} with {journal:?}, failing {failing}: {errors}");
        assert_eq!(status, Some(expected), "{what}");
        let rows = case.rows();
        assert_eq!(rows[0]["renderer"], renderer, "{what}");
        assert_eq!(rows[0]["record"]["verdict"], verdict, "{what}");
        assert_eq!(rows[0]["status"], 0, "{what}");
        assert!(
            !errors.contains("the harness ended with status"),
            "the harness's status is held to its own verdict: {what}"
        );
        let evidence = rows[0]["record"]["evidence"].to_string();
        match verdict {
            "failed" => assert!(
                evidence.contains("drawn with softpipe on /dev/dri/card1, in software"),
                "{evidence}"
            ),
            "invalid" => {
                assert!(
                    evidence.contains("no renderer of this boot's session is known"),
                    "{evidence}"
                );
                assert_eq!(
                    evidence.contains("could not be read from the machine's journal"),
                    failing,
                    "{evidence}"
                );
            }
            _ => assert_eq!(evidence, "[\"300 motions\"]"),
        }
    }
}

/// The journals a renderer's claims are judged by: one that drew on a GPU,
/// one that drew in software, and one whose last entry names no node after
/// one in its words that is of no message.
fn renderer_journals() -> (String, String, String) {
    let gpu = exported(
        &atomos_journal::message::id(&COMPOSITOR_DRAWS_ON_THE_GPU),
        &[
            "ATOMOS_COMPOSITOR_RENDERER=Mesa Intel(R) Graphics (ADL GT2)",
            "ATOMOS_COMPOSITOR_NODE=/dev/dri/card0",
        ],
    );
    let software = exported(
        &atomos_journal::message::id(&COMPOSITOR_DRAWS_IN_SOFTWARE),
        &[
            "ATOMOS_COMPOSITOR_RENDERER=softpipe",
            "ATOMOS_COMPOSITOR_NODE=/dev/dri/card1",
        ],
    );
    let nameless = format!(
        "__CURSOR=s=2\nMESSAGE=draws with Mesa Intel(R) Graphics (ADL GT2) on \
         /dev/dri/card0, on the GPU\n\n{}",
        exported(
            &atomos_journal::message::id(&COMPOSITOR_DRAWS_ON_THE_GPU),
            &["ATOMOS_COMPOSITOR_RENDERER=something new"]
        )
    );
    (gpu, software, nameless)
}

/// `machine restart` of the case's machine, given `more`.
fn reboot(case: &Case, more: &[&str]) -> (Option<i32>, String, String) {
    let mut arguments = vec![
        "restart",
        "--host",
        "root@192.0.2.7",
        "--reason",
        "the trial's reboot: it's due",
    ];
    arguments.extend(more);
    case.run(&arguments)
}

/// Verifies: CLI-060 as amended for `cargo xtask` (2026-12-29).
/// Technique: scenario -- a rehearsal of a restart that writes a file back,
/// of one that rolls back, and of one whose machine is not reached.
/// Oracle: specification (every look made, each step said and none taken:
/// nothing written to the journal, no restart, no file written, no record
/// kept; a look that fails ends it with its own status).
#[test]
fn a_rehearsed_restart_looks_at_the_machine_and_says_each_step_without_one_taken() {
    let case = Case::new("old");
    let (status, output, errors) = reboot(&case, &["-n", "--restore", "/run/atomos-note"]);
    assert_eq!(status, Some(0), "{errors}");
    assert_eq!(
        output,
        "root@192.0.2.7 answers in boot 11111111-1111-4111-8111-111111111111, image aaaa\n\
         would write to its journal: reboot: the trial's reboot: it's due\n\
         would restart it and wait 600 seconds for it to answer in another boot\n\
         would write /run/atomos-note back\n\
         would keep the restart's record in its trend\n"
    );
    let log = case.log();
    let asked: Vec<&str> = log
        .lines()
        .map(|line| line.split_once(" -- ").map_or(line, |(_, asked)| asked))
        .collect();
    assert_eq!(
        asked,
        [
            "root@192.0.2.7 cat /proc/sys/kernel/random/boot_id /proc/cmdline",
            "root@192.0.2.7 cat /run/atomos-note",
        ]
    );
    assert!(case.rows().is_empty(), "no record is kept");
    let program = case.path("program");
    let (status, output, errors) = reboot(
        &case,
        &[
            "--dry-run",
            "--rollback",
            "--harness",
            &program.display().to_string(),
        ],
    );
    assert_eq!(status, Some(0), "{errors}");
    assert!(
        output.contains(&format!(
            "would arm a trial of a version that cannot start, by {}\n",
            program.display()
        )) && output.contains("would write to its journal: rollback: ")
            && output.contains("wait 900 seconds")
            && output.contains("would judge the trial by the version it came back on\n"),
        "{output}"
    );
    // A machine not reached: the look's own status, nothing said done.
    let unreached = Case::new("down");
    let (status, output, errors) = reboot(&unreached, &["-n"]);
    assert_eq!(status, Some(75), "{errors}");
    assert_eq!(output, "");
    assert!(errors.contains("No route to host"), "{errors}");
}

#[test]
fn a_reboot_comes_back_with_its_key_and_image_and_its_runtime_files_written_back() {
    let case = Case::new("old old new");
    let drop_in = "/run/systemd/system/atomos-desktop.service.d/50-render-node.conf";
    // A second drop-in of the same unit, not beside the first: the unit is
    // restarted once.
    let second = "/run/systemd/system/atomos-desktop.service.d/60-more.conf";
    let (status, _, errors) = reboot(
        &case,
        &[
            "--restore",
            drop_in,
            "--restore",
            "/run/atomos-note",
            "--restore",
            second,
            "--within",
            "60",
        ],
    );
    assert_eq!(status, Some(0), "{errors}");
    let log = case.log();
    let asked: Vec<&str> = log
        .lines()
        .map(|line| line.split_once(" -- ").map_or(line, |(_, asked)| asked))
        .collect();
    assert_eq!(
        asked,
        [
            "root@192.0.2.7 cat /proc/sys/kernel/random/boot_id /proc/cmdline",
            &format!("root@192.0.2.7 cat {drop_in}"),
            "root@192.0.2.7 cat /run/atomos-note",
            &format!("root@192.0.2.7 cat {second}"),
            "root@192.0.2.7 logger -t atomos-hardware-harness -- 'reboot: the trial'\\''s reboot: it'\\''s due'",
            "root@192.0.2.7 systemctl reboot",
            "root@192.0.2.7 cat /proc/sys/kernel/random/boot_id /proc/cmdline",
            "root@192.0.2.7 cat /proc/sys/kernel/random/boot_id /proc/cmdline",
            &format!("root@192.0.2.7 install -D -m 0644 /dev/stdin {drop_in}"),
            "root@192.0.2.7 install -D -m 0644 /dev/stdin /run/atomos-note",
            &format!("root@192.0.2.7 install -D -m 0644 /dev/stdin {second}"),
            "root@192.0.2.7 systemctl daemon-reload",
            "root@192.0.2.7 systemctl restart atomos-desktop.service",
            "root@192.0.2.7 journalctl --quiet --boot=22222222222242228222222222222222 \
             --output=export \
             --output-fields=MESSAGE_ID,_EXE,_SYSTEMD_SESSION,ATOMOS_COMPOSITOR_RENDERER,\
             ATOMOS_COMPOSITOR_NODE _EXE=/usr/lib/atomos/atomos-compositor \
             MESSAGE_ID=9b46257fa9d644dcaea644799095ce78 \
             MESSAGE_ID=1b93588ec870468681fcd53150ee436b",
        ]
    );
    assert_eq!(
        std::fs::read_to_string(case.path("written")).expect("written"),
        format!("kept {drop_in}\nkept /run/atomos-note\nkept {second}\n")
    );
    let rows = case.rows();
    let row = &rows[0];
    assert_eq!(row["record"]["claim"], "reboot");
    assert_eq!(row["record"]["verdict"], "held");
    assert_eq!(
        row["record"]["requirements"],
        atomos_json::json!(["0033", "0065", "M22.33", "0263"])
    );
    assert_eq!(row["record"]["measures"][0]["name"], "reboot-to-ssh");
    assert_eq!(row["boot"], NEW);
    assert_eq!(row["harness"], atomos_json::Value::Null);
    let evidence = row["record"]["evidence"].to_string();
    assert!(
        evidence.contains("atomos-desktop.service restarted"),
        "{evidence}"
    );
    assert!(
        evidence.contains("with the host key it is known by"),
        "{evidence}"
    );
}

#[test]
fn a_reboot_that_does_not_come_back_as_it_went_fails() {
    for (boots, more, said) in [
        (
            "old down",
            &["--within", "1"][..],
            "did not come back in another boot within 1 s",
        ),
        (
            "old key",
            &[][..],
            "answered with a host key other than the one it is known by",
        ),
        (
            "old image",
            &[][..],
            "it came back with image bbbb, not aaaa",
        ),
        (
            "plain plainnew",
            &[][..],
            "the image is not proven the same: a boot named no verity root hash",
        ),
        (
            "old key",
            &["--restore", "/run/atomos-note"][..],
            "not written back, as the machine was asked nothing more: /run/atomos-note",
        ),
    ] {
        let case = Case::new(boots);
        let (status, _, errors) = reboot(&case, more);
        assert_eq!(status, Some(1), "{boots}: {errors}");
        let rows = case.rows();
        assert_eq!(rows[0]["record"]["verdict"], "failed", "{boots}");
        let evidence = rows[0]["record"]["evidence"].to_string();
        assert!(evidence.contains(said), "{boots}: {evidence}");
    }
    let case = Case::new("old new");
    case.set("write", "1");
    let (status, _, _) = reboot(&case, &["--restore", "/run/atomos-note"]);
    assert_eq!(status, Some(1));
    let evidence = case.rows()[0]["record"]["evidence"].to_string();
    assert!(
        evidence.contains("the runtime files were not restored"),
        "{evidence}"
    );
}

/// Verifies: REQ-CI-785. A machine is back within its time by the
/// moment its answer came, never by when the look that heard it began.
/// Technique: boundary value, the order forced -- the first look after the
/// reboot begins within the bound of a second and its answer, in the new
/// boot, comes two seconds after it was asked. Oracle: the answer's own
/// delay, past the bound.
#[test]
fn a_reboot_answered_only_past_its_time_did_not_come_back_within_it() {
    let case = Case::new("old late");
    let (status, _, errors) = reboot(&case, &["--within", "1"]);
    assert_eq!(status, Some(1), "{errors}");
    let rows = case.rows();
    assert_eq!(rows[0]["record"]["verdict"], "failed");
    let evidence = rows[0]["record"]["evidence"].to_string();
    assert!(
        evidence.contains(
            "it did not come back in another boot within 1 s: it answered in one only after"
        ),
        "{evidence}"
    );
}

#[test]
fn a_look_that_hangs_as_the_machine_sleeps_under_it_is_looked_at_again() {
    let case = Case::new("old");
    case.set("record", &record("held"));
    case.set("states", "hang exited");
    let (status, _, errors) = case.camera();
    assert_eq!(status, Some(0), "{errors}");
    assert_eq!(case.rows()[0]["record"]["verdict"], "held");
    // A reboot's look that hangs is one the machine did not answer, too.
    let case = Case::new("old hang new");
    let (status, _, errors) = reboot(&case, &[]);
    assert_eq!(status, Some(0), "{errors}");
}

#[test]
fn a_program_that_cannot_be_read_is_copied_nowhere() {
    let case = Case::new("old");
    let missing = case.path("missing");
    let (status, _, errors) = case.run(&[
        "verify",
        "--host",
        "root@192.0.2.7",
        "--harness",
        missing.to_str().expect("text"),
        "camera",
    ]);
    assert_eq!(status, Some(1), "{errors}");
    assert!(
        errors.contains(&format!(
            "the harness's program {} could not be read",
            missing.display()
        )),
        "{errors}"
    );
    assert!(!case.log().contains("/dev/stdin"), "{}", case.log());
}

#[test]
fn a_reboot_is_not_asked_of_a_machine_that_cannot_be_asked_first() {
    let case = Case::new("down");
    let (status, _, errors) = reboot(&case, &[]);
    assert_eq!(status, Some(75), "{errors}");
    let case = Case::new("old");
    case.set("cat", "1");
    let (status, _, errors) = reboot(&case, &["--restore", "/run/atomos-note"]);
    assert_eq!(status, Some(1), "{errors}");
    assert!(!case.log().contains("systemctl reboot"), "{}", case.log());
    assert_eq!(case.rows(), Vec::<atomos_json::Value>::new());
}

/// A record the harness writes of a rollback's half `claim`, of `verdict`.
fn rollback_record(claim: &str, verdict: &str, said: &str) -> String {
    let measures = if claim == "rollback" {
        "[{\"name\":\"tries-done\",\"value\":1,\"unit\":\"count\"}]"
    } else {
        "[]"
    };
    format!(
        "{{\"claim\":\"{claim}\",\"requirements\":[\"Q-320\",\"M9.19\",\"0102\",\"M22.33\",\"0263\"],\
         \"verdict\":\"{verdict}\",\"measures\":{measures},\"evidence\":[\"{said}\"]}}\n"
    )
}

/// `machine restart --rollback` of the case's machine, given `more`.
fn rollback(case: &Case, more: &[&str]) -> (Option<i32>, String, String) {
    let program = case.path("program");
    let mut arguments = vec!["--rollback", "--harness", program.to_str().expect("text")];
    arguments.extend(more);
    reboot(case, &arguments)
}

#[test]
fn a_rollback_arms_its_trial_restarts_and_holds_where_the_harness_judged_it_held() {
    let case = Case::new("old old new new");
    case.set(
        "record.rollback-trial",
        &rollback_record("rollback-trial", "held", "armed: the trial"),
    );
    case.set(
        "record.rollback",
        &rollback_record("rollback", "held", "started once and counted off"),
    );
    let (status, _, errors) = rollback(&case, &[]);
    assert_eq!(status, Some(0), "{errors}");
    let log = case.log();
    let asked: Vec<&str> = log
        .lines()
        .map(|line| line.split_once(" -- ").map_or(line, |(_, asked)| asked))
        .filter(|line| {
            line.contains("systemd-run")
                || line.contains("logger")
                || line.contains("systemctl reboot")
        })
        .collect();
    assert_eq!(
        asked,
        [
            "root@192.0.2.7 systemd-run --quiet --unit=atomos-hardware-harness-rollback-trial \
             --property=RemainAfterExit=yes \
             '--property=ExecStopPost=/run/atomos-hardware-harness/atomos-hardware-harness sweep' \
             --property=StandardOutput=file:/run/atomos-hardware-harness/rollback-trial.out \
             --property=StandardError=file:/run/atomos-hardware-harness/rollback-trial.err \
             /run/atomos-hardware-harness/atomos-hardware-harness rollback-trial",
            "root@192.0.2.7 logger -t atomos-hardware-harness -- 'rollback: the trial'\\''s reboot: it'\\''s due'",
            "root@192.0.2.7 systemctl reboot",
            "root@192.0.2.7 systemd-run --quiet --unit=atomos-hardware-harness-rollback \
             --property=RemainAfterExit=yes \
             '--property=ExecStopPost=/run/atomos-hardware-harness/atomos-hardware-harness sweep' \
             --property=StandardOutput=file:/run/atomos-hardware-harness/rollback.out \
             --property=StandardError=file:/run/atomos-hardware-harness/rollback.err \
             /run/atomos-hardware-harness/atomos-hardware-harness rollback",
        ]
    );
    let rows = case.rows();
    assert_eq!(rows.len(), 1, "one row, the rollback's");
    let record = &rows[0]["record"];
    assert_eq!(record["claim"], "rollback");
    assert_eq!(record["verdict"], "held");
    assert_eq!(
        record["requirements"],
        atomos_json::json!(["Q-320", "M9.19", "0102", "M22.33", "0263"])
    );
    assert_eq!(record["measures"][0]["name"], "reboot-to-ssh");
    assert_eq!(record["measures"][1]["name"], "tries-done");
    let evidence = record["evidence"].to_string();
    for said in [
        "armed: the trial",
        "asked to roll back: the trial",
        "with the host key it is known by",
        "started once and counted off",
    ] {
        assert!(evidence.contains(said), "{said}: {evidence}");
    }
    assert_eq!(rows[0]["boot"], NEW);
}

#[test]
fn a_rollback_whose_trial_is_not_armed_or_not_judged_held_does_not_hold() {
    // Not armed: unmet, and nothing restarts.
    let case = Case::new("old old");
    case.set(
        "record.rollback-trial",
        &rollback_record(
            "rollback-trial",
            "unmet",
            "no trial armed: Secure Boot is on",
        ),
    );
    let (status, _, errors) = rollback(&case, &[]);
    assert_eq!(status, Some(2), "{errors}");
    assert!(!case.log().contains("systemctl reboot"), "{}", case.log());
    assert!(!case.log().contains("logger"), "{}", case.log());
    let evidence = case.rows()[0]["record"]["evidence"].to_string();
    assert!(evidence.contains("nothing restarted"), "{evidence}");
    assert!(evidence.contains("Secure Boot is on"), "{evidence}");
    // Judged failed, or invalid: the rollback is.
    for (judged, expected) in [("failed", 1), ("invalid", 75)] {
        let case = Case::new("old old new new");
        case.set(
            "record.rollback-trial",
            &rollback_record("rollback-trial", "held", "armed"),
        );
        case.set(
            "record.rollback",
            &rollback_record("rollback", judged, "never started"),
        );
        let (status, _, errors) = rollback(&case, &[]);
        assert_eq!(status, Some(expected), "{judged}: {errors}");
        assert_eq!(case.rows()[0]["record"]["verdict"], judged);
    }
    // Not back: failed, and the trial said to be taken away by hand.
    let case = Case::new("old old down");
    case.set(
        "record.rollback-trial",
        &rollback_record("rollback-trial", "held", "armed"),
    );
    let (status, _, _) = rollback(&case, &["--within", "1"]);
    assert_eq!(status, Some(1));
    let evidence = case.rows()[0]["record"]["evidence"].to_string();
    assert!(
        evidence.contains("the trial's entry may still be on the machine's ESP"),
        "{evidence}"
    );
    // Back, but the judgement could not be asked: failed, said.
    back_unjudged();
}

/// Back, but the judgement could not be asked: failed, said.
fn back_unjudged() {
    let case = Case::new("old old new key");
    case.set(
        "record.rollback-trial",
        &rollback_record("rollback-trial", "held", "armed"),
    );
    let (status, _, _) = rollback(&case, &[]);
    assert_eq!(status, Some(1));
    let evidence = case.rows()[0]["record"]["evidence"].to_string();
    assert!(
        evidence
            .contains("the trial was not judged, and its entry may still be on the machine's ESP"),
        "{evidence}"
    );
}

#[test]
fn a_rollback_stopped_before_its_restart_takes_its_trial_away_and_is_invalid() {
    // The trial's arming said no record: the judgement takes away what it
    // may have left, and nothing restarts.
    let case = Case::new("old old");
    case.set(
        "record.rollback",
        &rollback_record("rollback", "failed", "never started; taken away"),
    );
    let (status, _, errors) = rollback(&case, &[]);
    assert_eq!(status, Some(75), "{errors}");
    assert!(!case.log().contains("systemctl reboot"), "{}", case.log());
    let record = &case.rows()[0]["record"];
    assert_eq!(record["claim"], "rollback");
    assert_eq!(record["verdict"], "invalid");
    let evidence = record["evidence"].to_string();
    for said in [
        "the rollback stopped before the restart: ",
        "the trial judged, failed, which takes away every trial it finds:",
        "never started; taken away",
    ] {
        assert!(evidence.contains(said), "{said}: {evidence}");
    }
    assert!(!evidence.contains("may still be"), "{evidence}");
    // The restart refused: still in the boot it armed in, the trial is
    // taken away; a judgement that found no ESP says the trial may be left.
    let case = Case::new("old");
    case.set(
        "record.rollback-trial",
        &rollback_record("rollback-trial", "held", "armed"),
    );
    case.set(
        "record.rollback",
        &rollback_record("rollback", "invalid", "the trial cannot be judged"),
    );
    let (status, _, errors) = rollback(&case, &["--within", "1"]);
    assert_eq!(status, Some(75), "{errors}");
    let record = &case.rows()[0]["record"];
    assert_eq!(record["verdict"], "invalid");
    assert_eq!(case.rows()[0]["boot"], OLD);
    let evidence = record["evidence"].to_string();
    for said in [
        "the rollback stopped before the restart: ",
        "it did not come back in another boot within 1 s",
        "the trial judged, invalid, which takes away every trial it finds:",
        "the trial cannot be judged",
        "may still be on the machine's ESP",
    ] {
        assert!(evidence.contains(said), "{said}: {evidence}");
    }
    // Armed, but the reason could not be logged: no restart unlogged, and
    // a judgement that cannot be asked either leaves the trial said.
    let case = Case::new("old old");
    case.set(
        "record.rollback-trial",
        &rollback_record("rollback-trial", "held", "armed"),
    );
    case.set("logger", "1");
    let (status, _, errors) = rollback(&case, &[]);
    assert_eq!(status, Some(75), "{errors}");
    assert!(!case.log().contains("systemctl reboot"), "{}", case.log());
    let evidence = case.rows()[0]["record"]["evidence"].to_string();
    for said in [
        "the rollback stopped before the restart: `logger",
        "socket /dev/log",
        "the trial's entry may still be on the machine's ESP",
    ] {
        assert!(evidence.contains(said), "{said}: {evidence}");
    }
    // A plain reboot whose reason cannot be logged is not made, and keeps
    // nothing.
    let case = Case::new("old old");
    case.set("logger", "1");
    let (status, _, errors) = reboot(&case, &[]);
    assert_ne!(status, Some(0));
    assert!(errors.contains("socket /dev/log"), "{errors}");
    assert!(!case.log().contains("systemctl reboot"), "{}", case.log());
    assert_eq!(case.rows(), Vec::<atomos_json::Value>::new());
}

/// A capture's record of `verdict`, saying its archive is `bytes` long.
fn capture_record(verdict: &str, bytes: usize) -> String {
    format!(
        "{{\"claim\":\"capture-power\",\"requirements\":[\"M22.186\",\"M22.33\",\"0263\"],\
         \"verdict\":\"{verdict}\",\"measures\":[{{\"name\":\"archive-bytes\",\"value\":{bytes},\
         \"unit\":\"bytes\"}}],\"evidence\":[\"1 members, no identifier of the machine in any of them\"]}}\n"
    )
}

/// `machine show power` of the case, with `more` words.
fn capture(case: &Case, more: &[&str]) -> (Option<i32>, String, String) {
    let program = case.path("program");
    let mut words = vec![
        "show",
        "--host",
        "root@192.0.2.7",
        "--harness",
        program.to_str().expect("text"),
        "power",
    ];
    words.extend(more);
    case.run(&words)
}

/// A directory outside every Git repository, where a capture may be kept:
/// the system's temporary directory, as `CARGO_TARGET_TMPDIR` may lie
/// inside the checkout, where the driver refuses to keep one.
fn private() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("atomos-captures-")
        .tempdir()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

#[test]
fn a_capture_of_the_gestures_shows_its_script_and_when_the_recording_starts_and_ends() {
    let case = Case::new("old");
    case.set("archive", "the archive's bytes");
    case.set("record", &capture_record("recorded", 19));
    let kept = private();
    let archive = kept.path().join("laptop");
    let program = case.path("program");
    let gestures = |case: &Case| {
        case.run(&[
            "show",
            "--host",
            "root@192.0.2.7",
            "--harness",
            program.to_str().expect("text"),
            "--archive",
            archive.to_str().expect("text"),
            "gestures",
            "--seconds",
            "60",
        ])
    };
    let (status, output, errors) = gestures(&case);
    assert_eq!(status, Some(0), "{errors}");
    let said = format!("{output}{errors}");
    let at = |text: &str| {
        said.find(text)
            .unwrap_or_else(|| panic!("{text} is not said: {said}"))
    };
    // The script as the harness on the machine writes it, before the
    // recording starts; then its start and its end.
    assert!(
        at("the script the person at the machine follows")
            < at("1. one finger, as the harness writes it")
    );
    assert!(
        at("1. one finger, as the harness writes it")
            < at("the recording started: follow the script now")
    );
    assert!(at("the recording started") < at("the recording ended"));
    let log = case.log();
    let script = log
        .find("root@192.0.2.7 /run/atomos-hardware-harness/atomos-hardware-harness script --seconds 60")
        .unwrap_or_else(|| panic!("no script asked: {log}"));
    assert!(script < log.find("systemd-run").expect("started"), "{log}");
    // A script the machine does not write: nothing is started.
    case.set("script", "1");
    std::fs::remove_file(case.path("log")).expect("removed");
    let (status, _, errors) = gestures(&case);
    assert_ne!(status, Some(0), "{errors}");
    assert!(!case.log().contains("systemd-run"), "{}", case.log());
}

#[test]
fn a_capture_is_pulled_into_the_private_archive_for_its_owner_alone_and_taken_away() {
    use std::os::unix::fs::PermissionsExt as _;

    let case = Case::new("old");
    case.set("archive", "the archive's bytes");
    case.set("record", &capture_record("recorded", 19));
    let kept = private();
    let archive = kept.path().join("laptop");
    let (status, _, errors) = capture(&case, &["--archive", archive.to_str().expect("text")]);
    assert_eq!(status, Some(0), "{errors}");
    let log = case.log();
    let asked: Vec<&str> = log
        .lines()
        .map(|line| line.split_once(" -- ").map_or(line, |(_, asked)| asked))
        .collect();
    assert!(
        asked.contains(
            &"root@192.0.2.7 systemd-run --quiet --unit=atomos-hardware-harness-capture-power \
              --property=RemainAfterExit=yes \
              '--property=ExecStopPost=/run/atomos-hardware-harness/atomos-hardware-harness sweep' \
              --property=StandardOutput=file:/run/atomos-hardware-harness/capture-power.out \
              --property=StandardError=file:/run/atomos-hardware-harness/capture-power.err \
              /run/atomos-hardware-harness/atomos-hardware-harness capture power"
        ),
        "{log}"
    );
    assert_eq!(
        asked[asked.len() - 2..],
        [
            "root@192.0.2.7 cat -- /run/atomos-hardware-harness/capture-power.tar",
            "root@192.0.2.7 rm -f -- /run/atomos-hardware-harness/capture-power.tar",
        ]
    );
    let files: Vec<std::path::PathBuf> = std::fs::read_dir(&archive)
        .expect("the archive's directory")
        .map(|entry| entry.expect("an entry").path())
        .collect();
    assert_eq!(files.len(), 1);
    let name = files[0]
        .file_name()
        .expect("a name")
        .to_string_lossy()
        .into_owned();
    assert!(name.ends_with("Z-power.tar") && name.len() == 26, "{name}");
    assert_eq!(
        std::fs::read(&files[0]).expect("read"),
        b"the archive's bytes"
    );
    let mode = |path: &std::path::Path| {
        std::fs::metadata(path).expect("there").permissions().mode() & 0o777
    };
    assert_eq!(mode(&files[0]), 0o600);
    assert_eq!(mode(&archive), 0o700);
    let rows = case.rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["record"]["verdict"], "recorded");
    let evidence = rows[0]["record"]["evidence"].to_string();
    assert!(
        evidence.contains(&format!("kept in {}", files[0].display())),
        "{evidence}"
    );
    assert!(
        errors.contains("- capture-power: recorded: archive-bytes 19 bytes"),
        "{errors}"
    );
}

#[test]
fn a_capture_whose_archive_is_not_taken_away_on_the_machine_is_kept_and_its_row_says_so() {
    let case = Case::new("old");
    case.set("archive", "the archive's bytes");
    case.set("record", &capture_record("recorded", 19));
    case.set("remove", "255");
    let kept = private();
    let archive = kept.path().join("captures");
    let (status, _, errors) = capture(&case, &["--archive", archive.to_str().expect("text")]);
    assert_eq!(status, Some(0), "{errors}");
    assert_eq!(
        std::fs::read_dir(&archive).expect("there").count(),
        1,
        "the archive kept"
    );
    let rows = case.rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["record"]["verdict"], "recorded");
    let evidence = rows[0]["record"]["evidence"].to_string();
    assert!(
        evidence.contains(
            "/run/atomos-hardware-harness/capture-power.tar was not taken away on the machine: \
             root@192.0.2.7 could not be reached: ssh: connect to host 192.0.2.7 port 22: No \
             route to host"
        ),
        "{evidence}"
    );
    assert!(evidence.contains("kept in "), "{evidence}");
}

#[test]
fn a_capture_that_cannot_be_kept_privately_or_whole_fails_and_is_taken_away_on_the_machine() {
    // Kept by default under the user's state, which the case lays out in
    // its directory, made a repository of its own here: refused, the
    // repository named -- wherever the target directory lies.
    let case = Case::new("old");
    let said = Run::new("git")
        .args(["init", "-q"])
        .current_dir(case.directory.path())
        .output()
        .expect("git ran");
    assert!(said.status.success(), "git init: {said:?}");
    case.set("archive", "the archive's bytes");
    case.set("record", &capture_record("recorded", 19));
    let (status, _, errors) = capture(&case, &[]);
    assert_eq!(status, Some(1), "{errors}");
    let repository = std::fs::canonicalize(case.directory.path()).expect("resolved");
    assert!(
        errors.contains(&format!(
            "inside the Git repository at {}:",
            repository.display()
        )),
        "{errors}"
    );
    assert!(
        case.log()
            .contains("rm -f -- /run/atomos-hardware-harness/capture-power.tar"),
        "{}",
        case.log()
    );
    assert_eq!(case.rows()[0]["record"]["verdict"], "failed");
    // An archive shorter than its record says.
    let case = Case::new("old");
    case.set("archive", "cut short");
    case.set("record", &capture_record("recorded", 19));
    let kept = private();
    let (status, _, errors) = capture(&case, &["--archive", kept.path().to_str().expect("text")]);
    assert_eq!(status, Some(1), "{errors}");
    assert!(
        errors.contains("the archive read is 9 bytes and its record says 19"),
        "{errors}"
    );
    assert_eq!(
        std::fs::read_dir(kept.path()).expect("there").count(),
        0,
        "nothing kept"
    );
}

#[test]
fn a_capture_the_harness_refused_pulls_nothing_and_a_wrong_topic_asks_nothing() {
    let case = Case::new("old");
    case.set("record", &capture_record("failed", 0));
    case.set("exit", "1");
    let (status, _, errors) = capture(&case, &[]);
    assert_eq!(status, Some(1), "{errors}");
    assert!(!case.log().contains(".tar"), "{}", case.log());
    let case = Case::new("old");
    let (status, _, errors) = case.run(&["show", "--host", "m", "--harness", "/p", "weather"]);
    assert_eq!(status, Some(3));
    assert!(
        errors.contains(
            "invalid argument 'weather' for 'TOPIC'\nValid arguments are:\n  - 'firmware'\n  - \
             'display'\n  - 'frames'"
        ),
        "{errors}"
    );
    assert_eq!(case.log(), "", "nothing is asked of a machine");
    // A number of the claims `frames` runs, given another topic.
    let case = Case::new("old");
    let (status, _, errors) = capture(&case, &["--samples", "3"]);
    assert_eq!(status, Some(3));
    assert!(
        errors.contains(
            "cargo xtask machine show: the topic power takes no --samples (frames takes \
             --samples and --cycles"
        ),
        "{errors}"
    );
    assert_eq!(case.log(), "", "nothing is asked of a machine");
    // A machine that cannot be reached: said, and nothing kept.
    let case = Case::new("down");
    let (status, _, errors) = capture(&case, &[]);
    assert_eq!(status, Some(75), "{errors}");
    assert!(
        errors.contains("could not be reached: ssh: connect to host"),
        "{errors}"
    );
    assert_eq!(case.rows(), Vec::<atomos_json::Value>::new());
}

/// What the compositor says headless on the test laptop's Iris Xe, told
/// the render node it draws on.
const ON_THE_GPU: &str = "\
<6>the headless screen is drawn by Mesa Intel(R) Iris(R) Xe Graphics (TGL GT2) on /dev/dri/renderD128, of the card /dev/dri/card1
<6>DMA-BUF buffers are served (zwp_linux_dmabuf_v1 version 5): 61 formats and modifiers, sampled on the DRM device 226:128
<6>serving wayland-1 headless, 1280x800
";

/// `compositor verify` asked of the case's machine.
fn headless(case: &Case, more: &[&str]) -> (Option<i32>, String, String) {
    let mut arguments = vec!["verify", "--host", "root@192.0.2.7"];
    arguments.extend(more);
    case.of("compositor", &arguments)
}

/// Verifies: M22.467, M22.33. Technique: example. Oracle: specification.
///
/// The compositor is started headless as a notify unit of root's, its
/// errors read, the unit and its files taken away, and the record kept:
/// held where it names the GPU's render node and serves version 5 on it.
#[test]
fn the_headless_compositor_is_started_as_a_unit_and_held_where_it_serves_its_node() {
    let case = Case::new("old");
    case.set("said.headless-node", ON_THE_GPU);
    let trend = case.path("trend.jsonl");
    let (status, _, errors) = headless(&case, &["--trend", trend.to_str().expect("text")]);
    assert_eq!(status, Some(0), "{errors}");
    let log = case.log();
    let asked: Vec<&str> = log
        .lines()
        .map(|line| line.split_once(" -- ").map_or(line, |(_, asked)| asked))
        .collect();
    assert_eq!(
        asked,
        [
            "root@192.0.2.7 cat /proc/sys/kernel/random/boot_id /proc/cmdline",
            "root@192.0.2.7 install -d -m 0700 /run/atomos-hardware-harness",
            "root@192.0.2.7 systemctl stop atomos-hardware-headless",
            "root@192.0.2.7 systemctl reset-failed atomos-hardware-headless",
            "root@192.0.2.7 rm -f -- /run/atomos-hardware-harness/headless-node.out \
             /run/atomos-hardware-harness/headless-node.err",
            "root@192.0.2.7 systemd-run --quiet --unit=atomos-hardware-headless \
             --property=Type=notify --property=RuntimeDirectory=atomos-hardware-headless \
             --property=StandardOutput=file:/run/atomos-hardware-harness/headless-node.out \
             --property=StandardError=file:/run/atomos-hardware-harness/headless-node.err \
             /usr/lib/atomos/atomos-compositor --headless",
            "root@192.0.2.7 cat -- /run/atomos-hardware-harness/headless-node.err",
            "root@192.0.2.7 systemctl stop atomos-hardware-headless",
            "root@192.0.2.7 systemctl reset-failed atomos-hardware-headless",
            "root@192.0.2.7 rm -f -- /run/atomos-hardware-harness/headless-node.out \
             /run/atomos-hardware-harness/headless-node.err",
            "root@192.0.2.7 journalctl --quiet --boot=11111111111141118111111111111111 \
             --output=export \
             --output-fields=MESSAGE_ID,_EXE,_SYSTEMD_SESSION,ATOMOS_COMPOSITOR_RENDERER,\
             ATOMOS_COMPOSITOR_NODE _EXE=/usr/lib/atomos/atomos-compositor \
             MESSAGE_ID=9b46257fa9d644dcaea644799095ce78 \
             MESSAGE_ID=1b93588ec870468681fcd53150ee436b",
        ]
    );
    let rows: Vec<atomos_json::Value> = std::fs::read_to_string(&trend)
        .expect("the trend")
        .lines()
        .map(|line| atomos_json::from_str(line).expect("a row"))
        .collect();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["record"]["claim"], "headless-node");
    assert_eq!(rows[0]["record"]["verdict"], "held");
    assert_eq!(rows[0]["harness"], atomos_json::Value::Null);
    assert_eq!(rows[0]["status"], atomos_json::Value::Null);
    assert_eq!(rows[0]["boot"], OLD);
    assert!(
        errors.contains(
            "\u{2713} headless-node: render-node-minor 128 count, dmabuf-version 5 count"
        ),
        "{errors}"
    );
}

/// Verifies: M22.467. Technique: partition. Oracle: specification.
///
/// A compositor that names no node fails; one whose start systemd refused
/// is judged by what it said, the refusal its evidence; a machine that
/// cannot be asked, or is lost as the compositor starts, keeps nothing and
/// is run again.
#[test]
fn a_headless_compositor_that_names_no_node_or_does_not_start_does_not_hold() {
    let software = Case::new("old");
    software.set(
        "said.headless-node",
        "<6>the headless screen is drawn by llvmpipe (LLVM 19.1.7, 256 bits), and names its clients \
         no render node: the display's device names no DRM render node (EGL said 0x3000)\n\
         <6>DMA-BUF buffers are served (zwp_linux_dmabuf_v1 version 3): 61 formats and modifiers, \
         on no DRM device, so clients draw in software\n",
    );
    let (status, _, errors) = headless(&software, &[]);
    assert_eq!(status, Some(1), "{errors}");
    assert!(
        errors.contains("\u{2717} headless-node: dmabuf-version 3 count"),
        "{errors}"
    );
    assert_eq!(software.rows()[0]["record"]["verdict"], "failed");
    let refused = Case::new("old");
    refused.set("start", "1");
    let (status, _, errors) = headless(&refused, &[]);
    assert_eq!(status, Some(75), "{errors}");
    assert!(errors.contains("? headless-node: invalid"), "{errors}");
    assert!(
        errors.contains("failed on root@192.0.2.7 with status 1: systemd-run said this"),
        "{errors}"
    );
    assert_eq!(refused.rows()[0]["record"]["verdict"], "invalid");
    for (boots, step, file, said) in [
        ("down", "", "", "could not be reached: ssh: connect to host"),
        ("old", "install", "1", "install: cannot create directory"),
        (
            "old",
            "stop",
            "255",
            "could not be reached: Unit not loaded.",
        ),
        (
            "old",
            "start",
            "255",
            "could not be reached: systemd-run said this",
        ),
    ] {
        let case = Case::new(boots);
        if !step.is_empty() {
            case.set(step, file);
        }
        let (status, _, errors) = headless(&case, &[]);
        assert!(matches!(status, Some(1 | 75)), "{boots} {step}: {errors}");
        assert!(errors.contains(said), "{boots} {step}: {errors}");
        assert_eq!(case.rows(), Vec::<atomos_json::Value>::new());
    }
    let (status, _, errors) = Case::new("old").of("compositor", &["verify"]);
    assert_eq!(status, Some(3));
    assert!(
        errors.contains("Try 'cargo xtask compositor verify --help' for more information."),
        "{errors}"
    );
}
