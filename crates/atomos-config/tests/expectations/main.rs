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
mod delivery;
mod desktop;
mod dns;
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
mod mounts;
mod networks;
mod operator_tests;
mod packages;
mod power;
mod pressed;
mod reflect;
mod services;
mod sockets;
mod ssh;
mod state;
mod storage;
mod system;
mod time;
mod users;
mod vault;
mod wireguard;

use atomos_config::expectations::Check;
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
    atomos_testkit::executable::write(
        directory.join(tool),
        "#!/bin/sh\nprintf '%s\\n' \"$ANSWER\"\n",
        0o755,
    );
    let status = atomos_testkit::run::command(&argv[0])
        .args(&argv[1..])
        .env("PATH", format!("{}:/usr/bin:/bin", directory.display()))
        .env("ANSWER", answer)
        .status()
        .expect("sh runs");
    status.success()
}
