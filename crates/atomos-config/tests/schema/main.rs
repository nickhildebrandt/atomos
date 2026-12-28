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

mod authorities;
mod bonds;
mod desktop;
mod dns;
mod dyndns;
mod files;
mod firewall;
mod fonts;
mod hardware;
mod kiosk;
mod mounts;
mod networks;
mod operator_tests;
mod packages;
mod reading;
mod ssh;
mod storage;
mod system;
mod telemetry;
mod test_files;
mod text;
mod time;
mod users;
mod variables;
mod vault;
mod vault_ref;
mod weekly_time;
mod wireguard;

use atomos_config::error::Error;
use atomos_config::schema::Config;

use common::projects::{alone, on};

/// What the reader says of a value in the machine `gw`'s file that is not
/// of its field's kind: a size, a duration, a rate -- refused where it is
/// read, by its line and column.
fn expect_unreadable(source: &str) -> String {
    refused_unread(alone(source), source)
}

fn refused_unread(read: Result<Config, Error>, source: &str) -> String {
    match read {
        Err(Error::Parse {
            message,
            location: Some(_),
            ..
        }) => message,
        // Several refusals, a field missing beside the value: each of them
        // read where it is written.
        Err(Error::Refusals(said))
            if said.iter().all(|one| {
                matches!(
                    one,
                    Error::Parse {
                        location: Some(_),
                        ..
                    }
                )
            }) =>
        {
            said.iter()
                .map(|one| match one {
                    Error::Parse { message, .. } => message.as_str(),
                    _ => "",
                })
                .collect::<Vec<_>>()
                .join("\n")
        }
        Err(other) => panic!(
            "expected the value to be unreadable, got: {}",
            atomos_error::said(&other)
        ),
        Ok(_) => panic!("expected {source:?} to be rejected, but it parsed"),
    }
}

/// The project of a machine serving a network, which a resolver is for: the
/// network it runs, with the domain a machine serving a network needs
/// (Q-278), and the one it is reached on.
const SERVED: &str = "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    \
                      vlan: 10\n  - name: wan\n    internet: exposed\n";

/// The machine's own lines of [`SERVED`]: the network it runs, the one it
/// joins, and the vault its CA is in.
const SERVING: &str = "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    \
                       role: provider\n  - network: wan\n";

/// The machine `gw` serving [`SERVED`]'s network, with `more` of its file.
fn on_served(more: &str) -> Result<Config, Error> {
    on(SERVED, &format!("{SERVING}{more}"))
}

/// The field a machine is refused for, if it is refused at level one.
fn invalid_field(read: Result<Config, Error>) -> Option<String> {
    match read {
        Err(Error::Invalid(invalid)) => Some(invalid.field),
        _ => None,
    }
}
