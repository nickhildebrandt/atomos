// SPDX-License-Identifier: Apache-2.0

//! Parsing and validation, including every way a file can be wrong.
//!
//! §7 makes bad input mandatory rather than optional: missing fields, wrong
//! types, contradictory settings and boundary values. A validator is only as
//! good as the cases it rejects.

// The crate's shared helpers (section 5d rule 30), one directory up from
// this target's own.
#[path = "../common/mod.rs"]
mod common;

mod bonds;
mod dns;
mod drivers;
mod dyndns;
mod files;
mod firewall;
mod kiosk;
mod mounts;
mod networks;
mod operator_tests;
mod packages;
mod postgres;
mod reading;
mod ssh;
mod storage;
mod system;
mod time;
mod users;
mod variables;
mod vault;
mod vault_ref;
mod wireguard;

use atomos_config::error::Error;
use atomos_config::read;

use common::refusals::expect_invalid;

/// Every test file needs a name, and repeating it obscures the case under
/// test.
fn with_preamble(body: &str) -> String {
    format!("name: testbuild\n{body}")
}

/// `body`, under the preamble, refused for one field it has.
fn expect_invalid_body(body: &str) -> atomos_config::error::Invalid {
    expect_invalid(&with_preamble(body))
}

/// What the reader says of a value that is not of its field's kind: a size,
/// a duration, a rate -- refused where it is read, by its line and column.
fn expect_unreadable(body: &str) -> String {
    let source = with_preamble(body);
    match read("test.yaml", &source) {
        Err(Error::Parse {
            message,
            location: Some(_),
            ..
        }) => message,
        Err(other) => panic!(
            "expected the value to be unreadable, got: {}",
            atomos_journal::said(&other)
        ),
        Ok(_) => panic!("expected {body:?} to be rejected, but it parsed"),
    }
}

/// A network this machine runs, which a resolver is for -- with the domain
/// a machine serving a network needs (Q-278), and the vault its CA is in.
const SERVING: &str = "domain: home.arpa\nvault:\n  unlock: passphrase\n\
                       networks:\n  - name: lan\n    role: provider\n    vlan: 10\n    \
                       address: 192.168.10.1/24\n  - name: wan\n    role: consumer\n    \
                       address: dhcp\n    internet: exposed\n";

/// The field a configuration is refused for, if it is refused at level one.
fn invalid_field(source: &str) -> Option<String> {
    match read("test.yaml", source) {
        Err(Error::Invalid(invalid)) => Some(invalid.field),
        _ => None,
    }
}
