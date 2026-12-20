// SPDX-License-Identifier: Apache-2.0

//! Level two: files that are valid line by line and wrong as a whole.
//!
//! Every case here parses cleanly and passes level one. That is the point —
//! these are the errors that do not announce themselves, and each one must be
//! reported naming every line involved.

// The crate's shared helpers (section 5d rule 30), one directory up from
// this target's own.
#[path = "../common/mod.rs"]
mod common;

mod delivery;
mod desktop;
mod dns;
mod dyndns;
mod files;
mod firewall;
mod kiosk;
mod mounts;
mod networks;
mod operator_tests;
mod ssh;
mod storage;
mod system;
mod users;
mod vault;
mod vm;
mod wireguard;

use atomos_config::schema::Config;

use crate::common::projects::{alone, on};

/// The machine `gw`'s file `source`, read alone, accepted.
fn accepts(source: &str) -> Config {
    alone(source)
        .unwrap_or_else(|error| panic!("should be accepted:\n{}", atomos_journal::said(&error)))
}

/// The machine `gw`'s file `source`, in a project of `blocks`, accepted.
fn accepts_on(blocks: &str, source: &str) -> Config {
    on(blocks, source)
        .unwrap_or_else(|error| panic!("should be accepted:\n{}", atomos_journal::said(&error)))
}

/// A project under `home.arpa` with a network `private` its machine may
/// provide on VLAN `vlan`, and the internet's, `wan`.
fn gateway(vlan: u16) -> String {
    format!(
        "domain: home.arpa\nnetworks:\n  - name: private\n    range: 192.168.10.0/24\n    \
         vlan: {vlan}\n  - name: wan\n    internet: exposed\n"
    )
}

/// The machine that provides `private` and is on `wan`, its vault opened by
/// a passphrase, and `rest` after it.
fn providing(rest: &str) -> String {
    format!(
        "vault:\n  unlock: passphrase\nnetworks:\n  - network: private\n    role: provider\n  \
         - network: wan\n{rest}"
    )
}

/// A list of pools under `pools`. The body is written unindented --
/// `indoc!` strips the common prefix anyway -- and the indentation the YAML
/// needs is added here.
fn pool(body: &str) -> String {
    let mut indented = String::new();
    for line in body.lines().filter(|l| !l.trim().is_empty()) {
        indented.push_str("  ");
        indented.push_str(line);
        indented.push('\n');
    }
    format!("pools:\n{indented}")
}

/// A virtual machine with one pool, sized at the level of the image (Q-070).
const VM: &str = "\
target: vm
outputs: [qcow2]
pools:
  - name: data
    capacity: 8GiB
    disks: 1
    mirrored: false
    datasets:
      - name: work
        path: /srv/work
";
