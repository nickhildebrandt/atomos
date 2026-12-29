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
mod kiosk;
mod layers;
mod manuals;
mod media;
mod mounts;
mod networks;
mod operator_tests;
mod packages;
mod power;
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

/// The machine `gw`, built from its file `source` alone.
fn built(source: &str) -> atomos_config::schema::Config {
    common::projects::alone(source)
        .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)))
}

/// The project blocks [`COHERENT`] is on: a network it provides and one
/// the internet reaches into, which it dials.
const HOME: &str = concat!(
    "domain: home.arpa\n",
    "networks:\n",
    "  - name: private\n",
    "    vlan: 10\n",
    "    range: 192.168.10.0/24\n",
    "  - name: external\n",
    "    internet: exposed\n",
);

/// A router of [`HOME`]: its file.
const COHERENT: &str = concat!(
    "users:\n",
    "  - name: nick\n",
    "    service: false\n",
    "  - name: archivist\n",
    "    service: false\n",
    "networks:\n",
    "  - network: private\n",
    "    role: provider\n",
    "  - network: external\n",
    "    pppoe:\n",
    "      username: ISP-user\n",
    "      password: vault:pppoe-isp\n",
    "ssh:\n",
    "  reachable_from: [private]\n",
    "  users:\n",
    "    - user: nick\n",
    "      keys:\n",
    "        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse nick@ws\n",
    "dns:\n",
    "  upstream: [9.9.9.9, 149.112.112.112]\n",
    "vault:\n",
    "  unlock: passphrase\n",
);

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
    let temporary = atomos_testkit::directory!();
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
