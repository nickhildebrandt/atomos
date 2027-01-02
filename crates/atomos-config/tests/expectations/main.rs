// SPDX-License-Identifier: Apache-2.0

//! The expectations a configuration implies.
//!
//! Derivation is a pure function of the parsed model, so all of this runs in
//! microseconds and belongs in the ordinary test run rather than behind a VM.

// The crate's shared helpers (section 5d rule 30), one directory up from
// this target's own.
#[path = "../common/mod.rs"]
mod common;

mod blocklist;
mod checks;
mod consoles;
mod delivery;
mod desktop;
mod dns;
mod dyndns;
mod egress;
mod engines;
mod exhaustion;
mod files;
mod filtering;
mod firewall;
mod hardening;
mod hardware;
mod health;
mod ingress;
mod kill_order;
mod kiosk;
mod layers;
mod manuals;
mod media;
mod networks;
mod operator_tests;
mod origins;
mod packages;
mod pids;
mod power;
mod pressed;
mod reflect;
mod resolver_front;
mod services;
mod sockets;
mod ssh;
mod state;
mod storage;
mod system;
mod time;
mod upkeep;
mod users;
mod vault;
mod wireguard;
mod write_xor_execute;

use atomos_config::expectations::{Argv, Check};
use indoc::indoc;

/// The machine `gw`, built from its file `source` alone.
fn built(source: &str) -> atomos_config::schema::Config {
    common::projects::alone(source)
        .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)))
}

/// The project blocks [`COHERENT`] is on: a network it provides and one
/// the internet reaches into, which it dials.
const HOME: &str = indoc! {"
    domain: home.arpa
    networks:
      - name: private
        vlan: 10
        range: 192.168.10.0/24
      - name: external
        internet: exposed
"};

/// A router of [`HOME`]: its file.
const COHERENT: &str = indoc! {"
    users:
      - name: nick
        service: false
      - name: archivist
        service: false
    networks:
      - network: private
        role: provider
      - network: external
        pppoe:
          username: ISP-user
          password: vault:pppoe-isp
    ssh:
      reachable_from: [private]
      users:
        - user: nick
          keys:
            - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse nick@ws
    dns:
      upstream: [9.9.9.9, 149.112.112.112]
    vault:
      unlock: passphrase
"};

/// The claim inside `check`, asked once the start of each of `units` is
/// over, one around the next, each waited for the boot's wait for the
/// clock at most ([`atomos_config::schema::time::WAITER_AT_MOST`]).
fn once_started<'a>(check: &'a Check, units: &[&str]) -> &'a Check {
    units.iter().fold(check, |inside, unit| {
        let Check::OnceStarted {
            unit: waited,
            within,
            claim,
        } = inside
        else {
            panic!("asked once the start of {unit} is over: {inside:?}");
        };
        assert_eq!(
            (waited.as_str(), *within),
            (*unit, atomos_config::schema::time::WAITER_AT_MOST)
        );
        claim
    })
}

fn check_of(expectations: &[atomos_config::expectations::Expectation], id: &str) -> Check {
    expectations
        .iter()
        .find(|expectation| expectation.id == id)
        .unwrap_or_else(|| panic!("no claim {id}"))
        .check
        .clone()
}

fn argv(words: &[&str]) -> Argv {
    Argv::new(words.iter().copied())
}

/// What a claim asks, where it is about what is not built yet too: an
/// installation's pool, which the installer makes, says so of each claim.
fn inside(check: &Check) -> &Check {
    match check {
        Check::Unbuilt { claim, .. } => claim,
        other => other,
    }
}

/// What a claim decides on a machine where `tool` prints `answer`: its script
/// run by `sh`, with `tool` on the `PATH` a stand-in that prints just that.
/// The claim's behaviour, rather than its text.
fn decides(check: &Check, tool: &str, answer: &str) -> bool {
    decides_reading(check, tool, answer, &[])
}

/// [`decides`], on a machine whose files at the paths of `files` hold what
/// each names: each written in the call's directory, and the claim's script
/// pointed at it there, after its own path was found in the script.
fn decides_reading(check: &Check, tool: &str, answer: &str, files: &[(&str, &str)]) -> bool {
    let Check::CommandSucceeds { argv } = check else {
        panic!("a yes or no: {check:?}");
    };
    words_decide(argv, tool, answer, files)
}

/// Whether the command `argv` -- a claim's words -- ends well where `tool`
/// answers `answer` and nothing more, as [`decides`] asks of a check.
fn words_decide(argv: &[String], tool: &str, answer: &str, files: &[(&str, &str)]) -> bool {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-claim-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the call's own");
    let directory = temporary.path();
    atomos_testkit::executable::write(
        directory.join(tool),
        "#!/bin/sh\nprintf '%s\\n' \"$ANSWER\"\n",
        0o755,
    );
    let mut arguments = argv[1..].to_vec();
    for (index, (path, holds)) in files.iter().enumerate() {
        let standing = directory.join(format!("file-{index}"));
        std::fs::write(&standing, holds).expect("written");
        let script = arguments.last_mut().expect("a script");
        assert!(script.contains(path), "the claim reads no {path}: {script}");
        *script = script.replace(path, &standing.display().to_string());
    }
    let status = atomos_testkit::run::command(&argv[0])
        .args(&arguments)
        .env("PATH", format!("{}:/usr/bin:/bin", directory.display()))
        .env("ANSWER", answer)
        .status()
        .expect("sh runs");
    status.success()
}

/// Whether `check` -- a claim's command -- holds where the processes are
/// those of a process namespace of the test's own: `held`, a program that
/// answers a line with a line once it runs, started there and answered
/// before the check is asked, and the check's own. A claim about the
/// machine's processes reads every process `/proc` lists, and a test asks
/// it of its own alone (CONTRIBUTING.md §5d rule 43): a
/// build machine's thousands of processes, of the account that runs the
/// tests, made a kiosk's scan of each process's owner and command line
/// take more than a minute at a load of 263 (the flakes job's third row,
/// 2026-12-28), and another run's process may be taken for the test's.
/// The namespace ends with its first process, and every process in it with
/// it. Oracle: `pid_namespaces(7)`, `user_namespaces(7)` -- the person's own
/// id mapped to itself, so that a process is the account's as outside.
fn held_apart(held: &[&str], check: &Check) -> bool {
    let Check::CommandSucceeds { argv } = check else {
        panic!("a command: {check:?}");
    };
    let count = argv.len().to_string();
    let output = atomos_testkit::run::Run::new("unshare")
        .args([
            "--user",
            "--map-current-user",
            "--mount",
            "--pid",
            "--fork",
            "--mount-proc",
            "--kill-child",
            "bash",
            "-c",
            "count=$1; shift; check=(\"${@:1:count}\"); shift \"$count\"; \
             coproc held { exec \"$@\"; }; echo >&\"${held[1]}\" && read -r _ <&\"${held[0]}\" \
             || exit 3; \"${check[@]}\" >&2; echo \"$?\"",
            "apart",
            &count,
        ])
        .args(argv.iter())
        .args(held)
        .timeout(atomos_testkit::timeout::Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{}: {said}{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    match said.trim_end() {
        "0" => true,
        status if status.parse::<u8>().is_ok() => false,
        _ => panic!("no status: {said}"),
    }
}
