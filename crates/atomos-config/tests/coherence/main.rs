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
mod dns;
mod dyndns;
mod files;
mod firewall;
mod kiosk;
mod mounts;
mod networks;
mod operator_tests;
mod postgres;
mod ssh;
mod storage;
mod system;
mod users;
mod vault;
mod vm;
mod wireguard;

use atomos_config::read;

fn accepts(source: &str) {
    read("gw.yaml", source)
        .unwrap_or_else(|error| panic!("should be accepted:\n{}", atomos_journal::said(&error)));
}

/// Wraps a list of pools in the surrounding block. The body is written
/// unindented -- `indoc!` strips the common prefix anyway -- and the
/// indentation the YAML needs is added here.
fn pool(body: &str) -> String {
    let mut indented = String::new();
    for line in body.lines().filter(|l| !l.trim().is_empty()) {
        indented.push_str("    ");
        indented.push_str(line);
        indented.push('\n');
    }
    format!("name: gw\nstorage:\n  pools:\n{indented}")
}

/// A virtual machine with one pool, sized at the level of the image (Q-070).
const VM: &str = "\
name: runner
target: vm
storage:
  pools:
    - name: data
      disks: 1
      mirrored: false
      subvolumes:
        - name: work
          path: /srv/work
vm:
  pools:
    - pool: data
      size: 8GiB
";
