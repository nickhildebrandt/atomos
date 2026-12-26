// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask hardware` as a person runs it against a machine under test
//! (decision 0263): every step it takes over SSH -- the machine's identity,
//! the program's copy, its version, the claim as a transient unit, the
//! reboot and the files written back after it -- against an `ssh` of the
//! test's own, which notes what it was asked and answers as each case has
//! the machine answer; what it keeps in the trend, what it says and the
//! status it ends with.

use std::path::PathBuf;

use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// The program cargo built for these tests.
const XTASK: &str = env!("CARGO_BIN_EXE_atomos-xtask");

/// The boot the machine is in before a reboot, and after it.
const OLD: &str = "11111111-1111-4111-8111-111111111111";
const NEW: &str = "22222222-2222-4222-8222-222222222222";

/// The machine as the tests' `ssh` plays it. What each command answers is
/// set by the case's files in `$FAKE_DIR`: `boots`, the identities the
/// machine answers with in turn -- `old`, `new`, `image` (a new boot of
/// another image), `garbage`, `down` (no connection) or `key` (another host
/// key), the last repeated -- `states`, what the claim's unit is each time
/// it is looked at -- `running`, `exited`, `failed`, `down` or `key`, the
/// last repeated -- `record`, what the claim wrote to its output, `archive`,
/// the archive a capture wrote, `exit`,
/// the status its program ended with, and a status file per step that is
/// to fail (`remove`, set, the connection lost as a capture's archive is
/// taken away); `record.<claim>`, where there is one, is what that claim
/// wrote; `journal`, the session unit's lines of the boot asked for, none
/// where there is no such file, and `journal.status` the status that look
/// ends with. The person's session: `person`, what `systemctl show` says
/// of the session's unit (none running where there is no such file);
/// `player.state`, what `systemctl show` says of the tone's player (active
/// where there is no such file), the connection lost at the n-th stop of
/// it where `silence.lost` holds n; `sink`, what `wpctl inspect` says of
/// the default sink (the connection lost at its n-th asking where
/// `sink.lost` holds n, another host key where `sink.key` does),
/// `monitor` the samples its recording says, `monitor.status` its status,
/// `monitor.hang` set where it hangs; `kill`, the status the word to a
/// held wake ends with; `tones`, the
/// verdicts the harness's `tone` judges in turn, the last repeated, each
/// listening's samples kept as `heard.<n>` -- `tone --unheard` judges
/// nothing and fails; `tone.status`, where it is there, the status the
/// harness's `tone` ends with in place of its record's, and `tone.said`
/// what it says in place of its record, ending with `tone.said.status`;
/// `kill.key` set where the word to a held wake meets another host key. A claim's unit may
/// be `awake<n>` at a look: running, its status line holding wake n held.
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
      image) printf '%s\nquiet roothash=bbbb\n' 22222222-2222-4222-8222-222222222222 ;;
      plain) printf '%s\nquiet\n' 11111111-1111-4111-8111-111111111111 ;;
      plainnew) printf '%s\nquiet\n' 22222222-2222-4222-8222-222222222222 ;;
      hang) sleep 60 ;;
      garbage) echo nonsense ;;
      down) unreached ;;
      key) refused ;;
    esac ;;
  "install -d -m 0700 /run/atomos-hardware-harness")
    echo "install: cannot create directory" >&2; exit "$(status install)" ;;
  "install -m 0700 /dev/stdin /run/atomos-hardware-harness/atomos-hardware-harness")
    cat > "$FAKE_DIR/copied"
    echo "client_loop: send disconnect: Broken pipe" >&2; exit "$(status copy)" ;;
  "/run/atomos-hardware-harness/atomos-hardware-harness --version")
    echo "atomos-hardware-harness 0.1.0 (test)" ;;
  "systemctl stop atomos-hardware-harness-tone.service")
    n=$(cat "$FAKE_DIR/silence.count" 2>/dev/null || echo 0); n=$((n + 1)); echo "$n" > "$FAKE_DIR/silence.count"
    [ "$n" = "$(cat "$FAKE_DIR/silence.lost" 2>/dev/null)" ] && unreached
    true ;;
  "systemctl stop atomos-hardware-harness-"*|"systemctl reset-failed atomos-hardware-harness-"*)
    echo "Unit not loaded." >&2; exit "$(status stop)" ;;
  "rm -f -- /run/atomos-hardware-harness/"*.tar)
    [ "$(status remove)" = 0 ] || unreached ;;
  "rm -f -- /run/atomos-hardware-harness/"*) ;;
  "systemctl show --property=User,UID atomos-desktop.service")
    if [ -f "$FAKE_DIR/person" ]; then cat "$FAKE_DIR/person"; else printf 'User=\nUID=[not set]\n'; fi ;;
  "systemd-run --quiet --collect --unit=atomos-hardware-harness-tone "*)
    exit "$(status player)" ;;
  "systemctl show --property=ActiveState,SubState atomos-hardware-harness-tone.service")
    if [ -f "$FAKE_DIR/player.state" ]; then cat "$FAKE_DIR/player.state"; else printf 'ActiveState=active\nSubState=running\n'; fi ;;
  "systemd-run --quiet --pipe --wait --collect "*" wpctl inspect @DEFAULT_AUDIO_SINK@")
    n=$(cat "$FAKE_DIR/inspect.count" 2>/dev/null || echo 0); n=$((n + 1)); echo "$n" > "$FAKE_DIR/inspect.count"
    [ "$n" = "$(cat "$FAKE_DIR/sink.lost" 2>/dev/null)" ] && unreached
    [ "$n" = "$(cat "$FAKE_DIR/sink.key" 2>/dev/null)" ] && refused
    cat "$FAKE_DIR/sink" 2>/dev/null; true ;;
  "systemd-run --quiet --pipe --wait --collect "*" pw-record "*)
    [ -f "$FAKE_DIR/monitor.hang" ] && sleep 60
    cat "$FAKE_DIR/monitor" 2>/dev/null
    echo "pw-record said this" >&2; exit "$(status monitor.status)" ;;
  "systemd-run --quiet --pipe --wait --collect "*" wpctl get-volume @DEFAULT_AUDIO_SINK@")
    echo "Volume: 0.40" ;;
  "/run/atomos-hardware-harness/atomos-hardware-harness tone "*)
    n=$(cat "$FAKE_DIR/heard.count" 2>/dev/null || echo 0); n=$((n + 1)); echo "$n" > "$FAKE_DIR/heard.count"
    cat > "$FAKE_DIR/heard.$n"
    [ -f "$FAKE_DIR/tone.status" ] && { echo "the listening was not handed over" >&2; exit "$(status tone.status)"; }
    [ -f "$FAKE_DIR/tone.said" ] && { cat "$FAKE_DIR/tone.said"; exit "$(status tone.said.status)"; }
    case "$command" in *" --unheard "*) verdict=failed ;; *) verdict=$(next tones) ;; esac
    printf '{"claim":"tone","requirements":["M22.400","D-20261224-0540","0263"],"verdict":"%s","measures":[{"name":"tone-level","value":%s,"unit":"per-mille"},{"name":"tone-deviation","value":0,"unit":"per-mille"}],"evidence":["listening %s %s"]}\n' "$verdict" "$((350 - n))" "$n" "$verdict"
    [ "$verdict" = held ] ;;
  "systemctl kill --kill-whom=main --signal=SIGUSR1 atomos-hardware-harness-suspend")
    [ -f "$FAKE_DIR/kill.key" ] && refused
    echo "Failed to kill unit: No main process to kill" >&2; exit "$(status kill)" ;;
  "systemd-run "*)
    echo "systemd-run said this" >&2; exit "$(status start)" ;;
  "systemctl show --property=ActiveState,SubState,ExecMainStatus,StatusText atomos-hardware-harness-"*)
    state=$(next states)
    case "$state" in
      running) printf 'ActiveState=active\nSubState=running\nExecMainStatus=0\nStatusText=\n' ;;
      awake*) printf 'ActiveState=active\nSubState=running\nExecMainStatus=0\nStatusText=held for the tone at wake %s of 2\n' "${state#awake}" ;;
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
  "cat -- /run/atomos-hardware-harness/"*.err) echo "claim said this on its errors" ;;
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
  "journalctl --quiet --boot="*" --unit=atomos-desktop.service --output=cat")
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
    fn rows(&self) -> Vec<serde_json::Value> {
        std::fs::read_to_string(self.path("state/atomos/hardware/192.0.2.7/trend.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).expect("a row"))
            .collect()
    }

    /// `cargo xtask hardware` with `arguments`: its status, what it said on
    /// its output and on its errors.
    fn run(&self, arguments: &[&str]) -> (Option<i32>, String, String) {
        let path = format!(
            "{}:{}",
            self.path("bin").display(),
            std::env::var("PATH").unwrap_or_default()
        );
        // A minute: a look that hangs is given its own fifteen seconds.
        let output = Run::new(XTASK)
            .args(["hardware"])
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

    /// `run` of the camera claim with the case's program.
    fn camera(&self) -> (Option<i32>, String, String) {
        let program = self.path("program");
        self.run(&[
            "run",
            "--machine",
            "root@192.0.2.7",
            "--program",
            program.to_str().expect("text"),
            "camera",
        ])
    }
}

#[test]
fn help_says_every_command_and_a_wrong_command_line_says_why() {
    let case = Case::new("old");
    let (status, output, _) = case.run(&["help"]);
    assert_eq!(status, Some(0));
    assert!(
        output.contains("reboot --machine <user@host> --reason <text>"),
        "{output}"
    );
    let (status, _, errors) = case.run(&["rollback"]);
    assert_eq!(status, Some(3));
    assert!(
        errors.contains("unknown hardware command: rollback"),
        "{errors}"
    );
    assert!(errors.contains("usage: cargo xtask hardware"), "{errors}");
    assert_eq!(case.log(), "", "nothing is asked of a machine");
}

#[test]
fn a_claim_is_asked_as_a_unit_of_the_machine_and_its_record_kept_in_the_trend() {
    let case = Case::new("old");
    case.set("record", &record("held"));
    let known = case.path("known_hosts");
    let program = case.path("program");
    let (status, _, errors) = case.run(&[
        "run",
        "--machine",
        "root@192.0.2.7",
        "--known-hosts",
        known.to_str().expect("text"),
        "--program",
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
            "root@192.0.2.7 systemctl show --property=User,UID atomos-desktop.service",
            "root@192.0.2.7 systemctl stop atomos-hardware-harness-suspend",
            "root@192.0.2.7 systemctl reset-failed atomos-hardware-harness-suspend",
            "root@192.0.2.7 rm -f -- /run/atomos-hardware-harness/suspend.out \
             /run/atomos-hardware-harness/suspend.err",
            "root@192.0.2.7 systemd-run --quiet --unit=atomos-hardware-harness-suspend \
             --property=RemainAfterExit=yes \
             --property=StandardOutput=file:/run/atomos-hardware-harness/suspend.out \
             --property=StandardError=file:/run/atomos-hardware-harness/suspend.err \
             /run/atomos-hardware-harness/atomos-hardware-harness suspend --cycles 2 --seconds 15",
            "root@192.0.2.7 systemctl show \
             --property=ActiveState,SubState,ExecMainStatus,StatusText \
             atomos-hardware-harness-suspend",
            "root@192.0.2.7 cat -- /run/atomos-hardware-harness/suspend.out",
            "root@192.0.2.7 cat -- /run/atomos-hardware-harness/suspend.err",
            "root@192.0.2.7 systemctl stop atomos-hardware-harness-suspend",
            "root@192.0.2.7 systemctl reset-failed atomos-hardware-harness-suspend",
            "root@192.0.2.7 rm -f -- /run/atomos-hardware-harness/suspend.out \
             /run/atomos-hardware-harness/suspend.err",
            "root@192.0.2.7 journalctl --quiet --boot=11111111-1111-4111-8111-111111111111 \
             --unit=atomos-desktop.service --output=cat",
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
    // No person's session runs: the cycles run without the tone, and the
    // record is the harness's own -- the harness says the check was not
    // made, the driver adds nothing.
    assert_eq!(
        rows[0]["record"]["evidence"],
        serde_json::json!(["uvcvideo drives HP HD Camera"])
    );
    assert_eq!(
        std::fs::read_to_string(case.path("copied")).expect("copied"),
        "the harness"
    );
    assert_eq!(rows[0]["time"].as_str().map(str::len), Some(20));
    assert!(
        errors.contains("camera held: capture-nodes 1 count"),
        "{errors}"
    );
    assert!(errors.contains("uvcvideo drives HP HD Camera"), "{errors}");
    assert!(errors.contains("trend.jsonl"), "{errors}");
}

#[test]
fn each_verdict_ends_the_run_with_its_own_status() {
    for (verdict, expected) in [
        ("recorded", 0),
        ("failed", 1),
        ("unmet", 2),
        ("invalid", 75),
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
        assert!(errors.contains(&format!("camera {verdict}")), "{errors}");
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
        assert_eq!(case.rows(), Vec::<serde_json::Value>::new());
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
            &["run", "--machine", "root@192.0.2.7", "camera"][..],
            "hardware run needs --program, the harness's program built on a build machine",
        ),
        (
            &[
                "run",
                "--machine",
                "root@192.0.2.7",
                "--program",
                program,
                "suspend",
                "--cycles",
                "20000",
            ][..],
            "--cycles takes a whole number from 1 to 10000, not 20000",
        ),
        (
            &[
                "run",
                "--machine",
                "root@192.0.2.7",
                "--program",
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
        "run",
        "--machine",
        "root@192.0.2.7",
        "--program",
        program.to_str().expect("text"),
        "--trend",
        blocked.to_str().expect("text"),
        "camera",
    ]);
    assert_eq!(status, Some(1));
    assert!(errors.contains("could not be written"), "{errors}");
    let output = Run::new(XTASK)
        .args([
            "hardware",
            "run",
            "--machine",
            "root@192.0.2.7",
            "--program",
        ])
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
        "run",
        "--machine",
        "root@192.0.2.7",
        "--program",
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
    assert_eq!(case.rows(), Vec::<serde_json::Value>::new());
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

/// Verifies: decision 0289's figures are a GPU's. Technique: decision
/// table -- what the session's journal last said of its renderer (a GPU's
/// driver, a software rasteriser, a line of another form, nothing, a
/// journal that cannot be read) against a claim that judges a GPU and one
/// that does not; oracle: the row's renderer, the record's verdict and the
/// run's status, and the harness's own status still held to the verdict it
/// wrote.
#[test]
fn a_latency_claim_is_judged_by_what_drew_the_frames() {
    let gpu = "draws with Mesa Intel(R) Graphics (ADL GT2) on /dev/dri/renderD128, on the GPU";
    let software =
        "draws with softpipe on /dev/dri/card1, in software: every frame costs the processor";
    for (claim, journal, failing, renderer, verdict, expected) in [
        (
            "pointer-latency",
            Some(format!("serving wayland-1\n{gpu}\n")),
            false,
            "Mesa Intel(R) Graphics (ADL GT2) on /dev/dri/renderD128, on the GPU",
            "held",
            0,
        ),
        (
            "touchpad-latency",
            Some(format!("{gpu}\n{software}\n")),
            false,
            "softpipe on /dev/dri/card1, in software",
            "failed",
            1,
        ),
        (
            "pointer-latency",
            Some(format!("{gpu}\ndraws with something new\n")),
            false,
            "unknown",
            "invalid",
            75,
        ),
        ("pointer-latency", None, false, "unknown", "invalid", 75),
        (
            "pointer-latency",
            Some(gpu.to_owned()),
            true,
            "unknown",
            "invalid",
            75,
        ),
        (
            "camera",
            Some(format!("{software}\n")),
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
            "run",
            "--machine",
            "root@192.0.2.7",
            "--program",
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
            "invalid" => assert!(evidence.contains("named no renderer"), "{evidence}"),
            _ => assert_eq!(evidence, "[\"300 motions\"]"),
        }
    }
}

/// `reboot` of the case's machine, given `more`.
fn reboot(case: &Case, more: &[&str]) -> (Option<i32>, String, String) {
    let mut arguments = vec![
        "reboot",
        "--machine",
        "root@192.0.2.7",
        "--reason",
        "the trial's reboot: it's due",
    ];
    arguments.extend(more);
    case.run(&arguments)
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
            "root@192.0.2.7 journalctl --quiet --boot=22222222-2222-4222-8222-222222222222 \
             --unit=atomos-desktop.service --output=cat",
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
        serde_json::json!(["0033", "0065", "M22.33", "0263"])
    );
    assert_eq!(row["record"]["measures"][0]["name"], "reboot-to-ssh");
    assert_eq!(row["boot"], NEW);
    assert_eq!(row["harness"], serde_json::Value::Null);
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
        "run",
        "--machine",
        "root@192.0.2.7",
        "--program",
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
    assert_eq!(case.rows(), Vec::<serde_json::Value>::new());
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

/// `reboot --rollback` of the case's machine, given `more`.
fn rollback(case: &Case, more: &[&str]) -> (Option<i32>, String, String) {
    let program = case.path("program");
    let mut arguments = vec!["--rollback", "--program", program.to_str().expect("text")];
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
             --property=StandardOutput=file:/run/atomos-hardware-harness/rollback-trial.out \
             --property=StandardError=file:/run/atomos-hardware-harness/rollback-trial.err \
             /run/atomos-hardware-harness/atomos-hardware-harness rollback-trial",
            "root@192.0.2.7 logger -t atomos-hardware-harness -- 'rollback: the trial'\\''s reboot: it'\\''s due'",
            "root@192.0.2.7 systemctl reboot",
            "root@192.0.2.7 systemd-run --quiet --unit=atomos-hardware-harness-rollback \
             --property=RemainAfterExit=yes \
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
        serde_json::json!(["Q-320", "M9.19", "0102", "M22.33", "0263"])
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
    assert_eq!(case.rows(), Vec::<serde_json::Value>::new());
}

/// A capture's record of `verdict`, saying its archive is `bytes` long.
fn capture_record(verdict: &str, bytes: usize) -> String {
    format!(
        "{{\"claim\":\"capture-power\",\"requirements\":[\"M22.186\",\"M22.33\",\"0263\"],\
         \"verdict\":\"{verdict}\",\"measures\":[{{\"name\":\"archive-bytes\",\"value\":{bytes},\
         \"unit\":\"bytes\"}}],\"evidence\":[\"1 members, no identifier of the machine in any of them\"]}}\n"
    )
}

/// `capture power` of the case, with `more` words.
fn capture(case: &Case, more: &[&str]) -> (Option<i32>, String, String) {
    let program = case.path("program");
    let mut words = vec![
        "capture",
        "--machine",
        "root@192.0.2.7",
        "--program",
        program.to_str().expect("text"),
        "power",
    ];
    words.extend(more);
    case.run(&words)
}

/// A directory outside every Git repository, where a capture may be kept:
/// the system's temporary directory, as `CARGO_TARGET_TMPDIR` is inside
/// the checkout, where the driver refuses to keep one.
fn private() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("atomos-captures-")
        .tempdir()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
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
        errors.contains("capture-power recorded: archive-bytes 19 bytes"),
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
    // its directory inside the checkout: a repository, refused.
    let case = Case::new("old");
    case.set("archive", "the archive's bytes");
    case.set("record", &capture_record("recorded", 19));
    let (status, _, errors) = capture(&case, &[]);
    assert_eq!(status, Some(1), "{errors}");
    assert!(errors.contains("inside the Git repository at"), "{errors}");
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
    let (status, _, errors) = case.run(&["capture", "--machine", "m", "--program", "/p", "camera"]);
    assert_eq!(status, Some(3));
    assert!(
        errors.contains(
            "no capture is called \"camera\" (firmware, display, frames, input or power)"
        ),
        "{errors}"
    );
    assert_eq!(case.log(), "", "nothing is asked of a machine");
    // A number of the claims `frames` runs, given another topic.
    let case = Case::new("old");
    let (status, _, errors) = capture(&case, &["--samples", "3"]);
    assert_eq!(status, Some(3));
    assert!(
        errors.contains("capture power takes no --samples (capture frames alone takes"),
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
    assert_eq!(case.rows(), Vec::<serde_json::Value>::new());
}

/// What `systemctl show` says of the session's unit where ada's runs.
const ADA: &str = "User=ada\nUID=1000\n";

/// What `wpctl inspect` says of the default sink: the laptop's speaker.
const SPEAKER: &str = "id 52, type PipeWire:Interface:Node\n  * node.name = \"speaker\"\n";

/// A case whose machine runs ada's session, the speaker its default sink.
fn toned() -> Case {
    let case = Case::new("old");
    case.set("person", ADA);
    case.set("sink", SPEAKER);
    case.set("monitor", "the monitor's samples");
    case.set("tones", "held");
    case
}

/// `run` of `claim` with the case's program and `more`.
fn claimed(case: &Case, claim: &str, more: &[&str]) -> (Option<i32>, String, String) {
    let program = case.path("program");
    let mut arguments = vec![
        "run",
        "--machine",
        "root@192.0.2.7",
        "--program",
        program.to_str().expect("text"),
        claim,
    ];
    arguments.extend(more);
    case.run(&arguments)
}

/// What the case's machine was asked, each line without ssh's options.
fn asked(case: &Case) -> Vec<String> {
    case.log()
        .lines()
        .map(|line| {
            line.split_once(" -- ")
                .map_or(line, |(_, asked)| asked)
                .to_owned()
        })
        .collect()
}

/// The person's program `words` as the driver runs it, as the machine is
/// asked it.
fn as_ada(words: &str) -> String {
    format!(
        "root@192.0.2.7 systemd-run --quiet --pipe --wait --collect --uid=1000 \
         --slice=user-1000.slice --setenv=XDG_RUNTIME_DIR=/run/user/1000 -- {words}"
    )
}

/// The words that hand the harness's `tone` what a listening at `wake`
/// found, `listening`, as the machine is asked them.
fn handed(wake: Option<u32>, listening: &str) -> String {
    let wake = wake.map_or_else(String::new, |wake| format!(" --wake {wake}"));
    format!(
        "root@192.0.2.7 /run/atomos-hardware-harness/atomos-hardware-harness tone{wake} \
         {listening}"
    )
}

/// One listening's steps at `wake`, as the machine is asked them.
fn listening(wake: Option<u32>) -> [String; 5] {
    [
        "root@192.0.2.7 systemctl show --property=ActiveState,SubState \
         atomos-hardware-harness-tone.service"
            .to_owned(),
        as_ada("wpctl inspect @DEFAULT_AUDIO_SINK@"),
        as_ada(
            "timeout --kill-after=1 --signal=INT --preserve-status 1 pw-record --target speaker \
             --properties '{ stream.capture.sink = true }' --rate 48000 --channels 1 --format \
             s16 --raw -",
        ),
        as_ada("wpctl get-volume @DEFAULT_AUDIO_SINK@"),
        handed(wake, "--sink speaker --volume 'Volume: 0.40'"),
    ]
}

/// The tone's player stopped and forgotten, as the machine is asked it.
fn silenced() -> [&'static str; 2] {
    [
        "root@192.0.2.7 systemctl stop atomos-hardware-harness-tone.service",
        "root@192.0.2.7 systemctl reset-failed atomos-hardware-harness-tone.service",
    ]
}

/// The look at the session's journal a run ends with, as the machine is
/// asked it.
const JOURNAL: &str = "root@192.0.2.7 journalctl --quiet \
                       --boot=11111111-1111-4111-8111-111111111111 \
                       --unit=atomos-desktop.service --output=cat";

/// The one line of the machine's log that `words` begin.
fn the_line<'a>(asked: &'a [String], words: &str) -> &'a str {
    let lines: Vec<&String> = asked
        .iter()
        .filter(|line| line.starts_with(words))
        .collect();
    assert_eq!(lines.len(), 1, "{words}: {asked:?}");
    lines[0]
}

#[test]
fn the_tone_is_played_in_the_person_s_session_its_monitor_judged_by_the_harness_and_stopped() {
    let case = toned();
    let (status, _, errors) = claimed(&case, "tone", &[]);
    assert_eq!(status, Some(0), "{errors}");
    let mut expected: Vec<String> = [
        "root@192.0.2.7 cat /proc/sys/kernel/random/boot_id /proc/cmdline",
        "root@192.0.2.7 install -d -m 0700 /run/atomos-hardware-harness",
        "root@192.0.2.7 install -m 0700 /dev/stdin \
         /run/atomos-hardware-harness/atomos-hardware-harness",
        "root@192.0.2.7 /run/atomos-hardware-harness/atomos-hardware-harness --version",
        "root@192.0.2.7 systemctl show --property=User,UID atomos-desktop.service",
    ]
    .map(str::to_owned)
    .to_vec();
    expected.extend(silenced().map(str::to_owned));
    expected.push(
        "root@192.0.2.7 systemd-run --quiet --collect --unit=atomos-hardware-harness-tone \
         --property=Type=exec --property=RuntimeMaxSec=220 --uid=1000 --slice=user-1000.slice \
         --setenv=XDG_RUNTIME_DIR=/run/user/1000 -- speaker-test --device=pipewire --channels=1 \
         --rate=48000 --format=S16_LE --test=sine --frequency=1000 --scale=50 --nloops=0"
            .to_owned(),
    );
    expected.extend(listening(None));
    expected.extend(silenced().map(str::to_owned));
    expected.push(JOURNAL.to_owned());
    assert_eq!(asked(&case), expected);
    // The monitor's samples went to the harness on the connection, and
    // nowhere else.
    assert_eq!(
        std::fs::read_to_string(case.path("heard.1")).expect("heard"),
        "the monitor's samples"
    );
    let rows = case.rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["record"]["claim"], "tone");
    assert_eq!(rows[0]["record"]["verdict"], "held");
    assert_eq!(rows[0]["status"], 0);
    // The record is the harness's, as the machine's journal holds it.
    assert_eq!(
        rows[0]["record"]["evidence"],
        serde_json::json!(["listening 1 held"])
    );
    assert!(errors.contains("tone held: tone-level 349"), "{errors}");
}

#[test]
fn a_tone_that_did_not_play_or_could_not_be_listened_to_fails_and_without_a_session_is_unmet() {
    // The harness heard no tone: failed, as it judged.
    let case = toned();
    case.set("tones", "failed");
    let (status, _, errors) = claimed(&case, "tone", &[]);
    assert_eq!(status, Some(1), "{errors}");
    assert_eq!(case.rows()[0]["record"]["verdict"], "failed");
    assert_eq!(case.rows()[0]["status"], 1);
    // The session has no default sink: nothing recorded, and the harness
    // told why -- its record fails with it.
    let case = toned();
    case.set("sink", "Translate ID error: '@DEFAULT_AUDIO_SINK@'\n");
    let (status, _, errors) = claimed(&case, "tone", &[]);
    assert_eq!(status, Some(1), "{errors}");
    assert_eq!(case.rows()[0]["record"]["verdict"], "failed");
    assert_eq!(case.rows()[0]["status"], 1);
    the_line(
        &asked(&case),
        &handed(
            None,
            "--unheard 'the session has no default sink: wpctl said \"Translate ID error: \
             '\\''@DEFAULT_AUDIO_SINK@'\\''\"'",
        ),
    );
    assert!(!case.log().contains("pw-record"), "{}", case.log());
    // The recorder refused: the harness told its words, the player
    // stopped.
    let case = toned();
    case.set("monitor.status", "1");
    let (status, _, errors) = claimed(&case, "tone", &[]);
    assert_eq!(status, Some(1), "{errors}");
    let asked_of = asked(&case);
    let unheard = the_line(&asked_of, &handed(None, "--unheard "));
    assert!(unheard.contains("pw-record said this"), "{unheard}");
    assert!(
        asked_of.ends_with(&[
            silenced()[0].to_owned(),
            silenced()[1].to_owned(),
            JOURNAL.to_owned()
        ]),
        "{}",
        case.log()
    );
    // The player did not start: the fault, said.
    let case = toned();
    case.set("player", "1");
    let (status, _, errors) = claimed(&case, "tone", &[]);
    assert_eq!(status, Some(1), "{errors}");
    assert!(errors.contains("atomos-hardware-harness-tone"), "{errors}");
    assert_eq!(case.rows(), Vec::<serde_json::Value>::new());
    // No person's session: unmet, nothing played.
    let case = toned();
    std::fs::remove_file(case.path("person")).expect("removed");
    let (status, _, errors) = claimed(&case, "tone", &[]);
    assert_eq!(status, Some(2), "{errors}");
    assert_eq!(case.rows()[0]["record"]["verdict"], "unmet");
    assert!(!case.log().contains("speaker-test"), "{}", case.log());
    // No harness judged it: the row says no status of one.
    assert_eq!(case.rows()[0]["status"], serde_json::Value::Null);
}

#[test]
fn a_player_that_ended_or_a_step_that_hangs_is_said_by_name_and_the_tone_is_stopped() {
    // The player ended: the harness told so by name, not only as silence;
    // nothing recorded.
    let case = toned();
    case.set("player.state", "ActiveState=inactive\nSubState=dead\n");
    let (status, _, errors) = claimed(&case, "tone", &[]);
    assert_eq!(status, Some(1), "{errors}");
    the_line(
        &asked(&case),
        &handed(
            None,
            "--unheard 'the tone'\\''s player is not running: ActiveState=inactive, \
             SubState=dead'",
        ),
    );
    assert!(!case.log().contains("pw-record"), "{}", case.log());
    // The recorder hangs, as a sound stack that hangs does: the listening
    // fails past its step's time, the harness told, and is not asked
    // again.
    let case = toned();
    case.set("monitor.hang", "");
    let (status, _, errors) = claimed(&case, "tone", &[]);
    assert_eq!(status, Some(1), "{errors}");
    let asked_of = asked(&case);
    let unheard = the_line(&asked_of, &handed(None, "--unheard "));
    assert!(
        unheard.contains("ran past its deadline of 20 s"),
        "{unheard}"
    );
    // Recorded once: the one other line naming it is the reason the
    // harness was told.
    assert_eq!(
        asked_of
            .iter()
            .filter(|line| line.contains("pw-record") && !line.contains(" --unheard "))
            .count(),
        1
    );
    assert!(
        asked_of.ends_with(&[
            silenced()[0].to_owned(),
            silenced()[1].to_owned(),
            JOURNAL.to_owned()
        ]),
        "{}",
        case.log()
    );
    // The harness's `tone` ended with another status than its record's --
    // it could not hand its listening over: the run's fault, no row.
    let case = toned();
    case.set("tone.status", "74");
    let (status, _, errors) = claimed(&case, "tone", &[]);
    assert_eq!(status, Some(1), "{errors}");
    assert!(
        errors.contains("the listening was not handed over"),
        "{errors}"
    );
    assert_eq!(case.rows(), Vec::<serde_json::Value>::new());
    // The machine lost as the tone is stopped: the run's fault, no row.
    let case = toned();
    case.set("silence.lost", "2");
    let (status, _, errors) = claimed(&case, "tone", &[]);
    assert_eq!(status, Some(75), "{errors}");
    assert!(errors.contains("could not be reached"), "{errors}");
    assert_eq!(case.rows(), Vec::<serde_json::Value>::new());
}

/// The suspend claim's record of `cycles` cycles, `verdict`, as the
/// harness writes it after each wake's listening was folded in.
fn suspend_record(verdict: &str, cycles: u32) -> String {
    format!(
        "{{\"claim\":\"suspend\",\"requirements\":[\"R22.55\",\"0263\",\"M22.400\",\
         \"D-20261224-0540\"],\"verdict\":\"{verdict}\",\"measures\":[{{\"name\":\"cycles\",\
         \"value\":{cycles},\"unit\":\"count\"}},{{\"name\":\"tone-played\",\"value\":1,\
         \"unit\":\"count\"}}],\"evidence\":[\"cycle 1: asleep 10000 ms\",\"cycle 1: the tone: \
         listening 2 held\"]}}\n"
    )
}

/// The word that lets a held wake go on, as the machine is asked it.
const LET_GO: &str = "root@192.0.2.7 systemctl kill --kill-whom=main --signal=SIGUSR1 atomos-hardware-harness-suspend";

#[test]
fn each_wake_the_harness_holds_is_listened_to_handed_over_and_let_go_once() {
    let case = toned();
    case.set("record", &suspend_record("held", 2));
    // The wake after the first cycle is seen held twice: listened to and
    // let go once.
    case.set("states", "awake0 awake1 awake1 awake2 exited");
    let (status, _, errors) = claimed(&case, "suspend", &["--cycles", "2"]);
    assert_eq!(status, Some(0), "{errors}");
    let asked = asked(&case);
    the_line(
        &asked,
        "root@192.0.2.7 systemd-run --quiet --unit=atomos-hardware-harness-suspend \
         --property=RemainAfterExit=yes \
         --property=StandardOutput=file:/run/atomos-hardware-harness/suspend.out \
         --property=StandardError=file:/run/atomos-hardware-harness/suspend.err \
         --property=NotifyAccess=main /run/atomos-hardware-harness/atomos-hardware-harness \
         suspend --tone --cycles 2",
    );
    assert_eq!(asked.iter().filter(|line| *line == LET_GO).count(), 3);
    // Before the first sleep and after each wake: three listenings, each
    // handed over to its wake before that wake is let go.
    let let_go: Vec<usize> = asked
        .iter()
        .enumerate()
        .filter(|(_, line)| *line == LET_GO)
        .map(|(at, _)| at)
        .collect();
    for wake in 0..3_u32 {
        let words = &listening(Some(wake))[4];
        let at = asked.iter().position(|line| line == words);
        assert!(at.is_some(), "{words}: {asked:?}");
        assert_eq!(asked.iter().filter(|line| *line == words).count(), 1);
        let previous = wake.checked_sub(1).map(|wake| let_go[wake as usize]);
        assert!(
            at > previous && at < Some(let_go[wake as usize]),
            "{wake}: {asked:?}"
        );
    }
    // The tone stopped once the claim's unit ended.
    assert!(
        asked.ends_with(&[
            silenced()[0].to_owned(),
            silenced()[1].to_owned(),
            JOURNAL.to_owned()
        ]),
        "{asked:?}"
    );
    // The record is the harness's, the listenings folded in by it: the
    // driver adds nothing, so the machine's journal and the trend hold
    // the same.
    let rows = case.rows();
    let written: serde_json::Value =
        serde_json::from_str(suspend_record("held", 2).trim_end()).expect("a record");
    assert_eq!(rows[0]["record"], written);
    assert_eq!(rows[0]["status"], 0);
}

/// The breakers: a suspend the harness failed is the run's failure; a wake
/// with nothing to record is told to the harness; a wake not let go
/// because the harness went on by itself, lost or another host key are
/// each the run's as the driver's own runs have them.
#[test]
fn a_wake_with_nothing_heard_is_handed_over_as_such_and_the_harness_s_failure_kept() {
    let case = toned();
    case.set("record", &suspend_record("failed", 2));
    case.set("states", "awake0 awake1 awake2 exited");
    case.set("exit", "1");
    let (status, _, errors) = claimed(&case, "suspend", &["--cycles", "2"]);
    assert_eq!(status, Some(1), "{errors}");
    let row = &case.rows()[0];
    assert_eq!(row["record"]["verdict"], "failed");
    assert_eq!(row["status"], 1);
    // No default sink: each wake's harness told why, at that wake, and
    // let go.
    let case = toned();
    case.set("record", &suspend_record("held", 1));
    case.set("states", "awake0 awake1 exited");
    case.set("sink", "Translate ID error\n");
    let (status, _, errors) = claimed(&case, "suspend", &["--cycles", "1"]);
    assert_eq!(status, Some(0), "{errors}");
    let asked_of = asked(&case);
    for wake in [0, 1] {
        the_line(
            &asked_of,
            &handed(
                Some(wake),
                "--unheard 'the session has no default sink: wpctl said \"Translate ID \
                 error\"'",
            ),
        );
    }
    assert_eq!(asked_of.iter().filter(|line| *line == LET_GO).count(), 2);
    // A word refused -- the harness went on by itself and ended -- is no
    // fault.
    let case = toned();
    case.set("record", &suspend_record("held", 1));
    case.set("states", "awake0 awake1 exited");
    case.set("kill", "1");
    let (status, _, errors) = claimed(&case, "suspend", &["--cycles", "1"]);
    assert_eq!(status, Some(0), "{errors}");
    assert_eq!(case.rows()[0]["record"]["verdict"], "held");
    // Another host key as a wake is listened to: not the machine; the tone
    // is stopped all the same, and nothing is kept.
    let case = toned();
    case.set("record", &suspend_record("held", 1));
    case.set("states", "awake0 exited");
    case.set("sink.key", "1");
    let (status, _, errors) = claimed(&case, "suspend", &["--cycles", "1"]);
    assert_eq!(status, Some(1), "{errors}");
    assert!(
        errors.contains("answered with a host key other than"),
        "{errors}"
    );
    assert!(
        asked(&case).contains(&silenced()[1].to_owned()),
        "{}",
        case.log()
    );
    assert_eq!(case.rows(), Vec::<serde_json::Value>::new());
    // The machine lost as the tone is stopped after the run: its fault.
    let case = toned();
    case.set("record", &suspend_record("held", 1));
    case.set("states", "awake0 exited");
    case.set("silence.lost", "2");
    let (status, _, errors) = claimed(&case, "suspend", &["--cycles", "1"]);
    assert_eq!(status, Some(75), "{errors}");
    assert_eq!(case.rows(), Vec::<serde_json::Value>::new());
    // A machine lost as a wake is listened to: listened to, handed over
    // and let go at the next look.
    let case = toned();
    case.set("record", &suspend_record("held", 1));
    case.set("states", "awake0 awake0 exited");
    case.set("sink.lost", "1");
    let (status, _, errors) = claimed(&case, "suspend", &["--cycles", "1"]);
    assert_eq!(status, Some(0), "{errors}");
    let asked_of = asked(&case);
    assert_eq!(asked_of.iter().filter(|line| *line == LET_GO).count(), 1);
    the_line(&asked_of, &listening(Some(0))[4]);
    // The harness could not hand a listening over: the run's fault, its
    // unit stopped, the tone stopped, nothing kept.
    let case = toned();
    case.set("record", &suspend_record("held", 1));
    case.set("states", "awake0 exited");
    case.set("tone.status", "74");
    let (status, _, errors) = claimed(&case, "suspend", &["--cycles", "1"]);
    assert_eq!(status, Some(1), "{errors}");
    assert!(
        errors.contains("the listening was not handed over"),
        "{errors}"
    );
    assert!(
        asked(&case).contains(&silenced()[1].to_owned()),
        "{}",
        case.log()
    );
    assert_eq!(case.rows(), Vec::<serde_json::Value>::new());
}

/// The let-go word lost is sent again at the next look, a look that holds
/// no wake is passed over, and a word that meets another host key is the
/// run's fault; the harness's `tone` that answers no record, or another
/// status than its record's, is refused, nothing kept.
#[test]
fn a_lost_let_go_is_sent_again_and_the_harness_s_answer_is_held_to_its_record() {
    let case = toned();
    case.set("record", &suspend_record("held", 1));
    case.set("states", "running awake0 awake0 exited");
    case.set("kill", "255");
    let (status, _, errors) = claimed(&case, "suspend", &["--cycles", "1"]);
    assert_eq!(status, Some(0), "{errors}");
    let asked_of = asked(&case);
    assert_eq!(asked_of.iter().filter(|line| *line == LET_GO).count(), 2);
    the_line(&asked_of, &listening(Some(0))[4]);
    let case = toned();
    case.set("record", &suspend_record("held", 1));
    case.set("states", "awake0 exited");
    case.set("kill.key", "");
    let (status, _, errors) = claimed(&case, "suspend", &["--cycles", "1"]);
    assert_eq!(status, Some(1), "{errors}");
    assert!(
        errors.contains("answered with a host key other than"),
        "{errors}"
    );
    assert_eq!(case.rows(), Vec::<serde_json::Value>::new());
    // No record: said with what the harness said.
    let case = toned();
    case.set("tone.said", "nonsense\n");
    let (status, _, errors) = claimed(&case, "tone", &[]);
    assert_eq!(status, Some(1), "{errors}");
    assert!(errors.contains("tone said no record (status 0"), "{errors}");
    assert_eq!(case.rows(), Vec::<serde_json::Value>::new());
    // A held record that ended 1: the harness's status is held to it.
    let case = toned();
    case.set(
        "tone.said",
        "{\"claim\":\"tone\",\"requirements\":[\"M22.400\"],\"verdict\":\"held\",\
         \"measures\":[],\"evidence\":[\"heard\"]}\n",
    );
    case.set("tone.said.status", "1");
    let (status, _, errors) = claimed(&case, "tone", &[]);
    assert_eq!(status, Some(1), "{errors}");
    assert!(errors.contains("with status 1"), "{errors}");
    assert_eq!(case.rows(), Vec::<serde_json::Value>::new());
}
