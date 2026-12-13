// SPDX-License-Identifier: Apache-2.0

//! The expectations a configuration implies.
//!
//! Derivation is a pure function of the parsed model, so all of this runs in
//! microseconds and belongs in the ordinary test run rather than behind a VM.

mod checks;
mod delivery;
mod dns;
mod drivers;
mod files;
mod firewall;
mod hardening;
mod health;
mod kiosk;
mod mounts;
mod networks;
mod operator_tests;
mod packages;
mod postgres;
mod services;
mod ssh;
mod storage;
mod system;
mod time;
mod users;
mod vault;
mod wireguard;

use atomos_config::expectations::Check;
use atomos_config::read;
use indoc::indoc;

fn config(source: &str) -> atomos_config::schema::Config {
    read("test.yaml", source).expect("fixture must parse")
}

const COHERENT: &str = indoc! {"
    name: gw
    domain: home.arpa
    users:
      - name: nick
      - name: archivist
    networks:
      - name: private
        role: provider
        vlan: 10
        address: 192.168.10.1/24
      - name: external
        role: consumer
        address: pppoe
        pppoe:
          username: ISP-user
          password: vault:pppoe-isp
        internet: exposed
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

fn check_of(expectations: &[atomos_config::expectations::Expectation], id: &str) -> Check {
    expectations
        .iter()
        .find(|expectation| expectation.id == id)
        .unwrap_or_else(|| panic!("no claim {id}"))
        .check
        .clone()
}

fn argv(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| (*word).to_owned()).collect()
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
    let Check::CommandSucceeds { argv } = check else {
        panic!("a yes or no: {check:?}");
    };
    let temporary = tempfile::Builder::new()
        .prefix("atomos-claim-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the call's own");
    let directory = temporary.path();
    let stand_in = directory.join(tool);
    // Written by a process of its own, never through a descriptor of this
    // one: a test on another thread that forks meanwhile carries such a
    // descriptor into its child until that child execs, and `sh`, starting
    // the stand-in then, finds it busy (ETXTBSY) -- a no that would be the
    // harness's, not the check's.
    let written = std::process::Command::new("/bin/sh")
        .args([
            "-c",
            "printf '%s\\n' \"$BODY\" >\"$1\" && chmod 0755 \"$1\"",
            "sh",
        ])
        .arg(&stand_in)
        .env("BODY", "#!/bin/sh\nprintf '%s\\n' \"$ANSWER\"")
        .status()
        .expect("sh runs");
    assert!(written.success(), "the stand-in for {tool} is written");
    let status = std::process::Command::new(&argv[0])
        .args(&argv[1..])
        .env("PATH", format!("{}:/usr/bin:/bin", directory.display()))
        .env("ANSWER", answer)
        .status()
        .expect("sh runs");
    status.success()
}
