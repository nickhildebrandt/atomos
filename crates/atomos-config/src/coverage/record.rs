// SPDX-License-Identifier: Apache-2.0

//! What a run of `atomos test` saw of the surface, which only the run can
//! see: each declared port that took a connection while one of the
//! project's tests was asked, by the test. `atomos test --report
//! coverage=<file>` writes it as JSON; `atomos coverage show --record
//! <file>` reads it beside the configuration.
//!
//! ```json
//! {"connections": [{"machine": "sensor01", "test": "tests:readings-are-current",
//!                   "network": "plant", "port": "tcp/8080"}]}
//! ```
//!
//! The file is the run's evidence, not a configuration: no version member
//! (decision 0082), every member required, no other member taken.

use serde::{Deserialize, Serialize, Serializer};

use crate::schema::firewall::{Port, parse_port};

/// A port that took a connection while a test was asked.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Connection {
    /// The machine whose port it is, by its host name.
    pub machine: String,
    /// The test that was asked, by its claim's id: `tests:<name>`.
    pub test: String,
    /// The network it was reached on.
    pub network: String,
    /// The port, as the configuration writes it.
    #[serde(serialize_with = "written")]
    pub port: Port,
}

/// Every connection a run saw.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct Record {
    /// Each, once, in order.
    pub connections: Vec<Connection>,
}

/// Why a record could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// It is not the record's JSON.
    #[error("not a record of a run of atomos test: {why}")]
    Malformed {
        /// What `serde_json` says, at which line and column.
        why: String,
    },
    /// A member's value is not of its kind.
    #[error("the record's connection {index} has {found:?} as its {member}, which is {expected}")]
    Unfit {
        /// Which connection, counted from 1.
        index: usize,
        /// Its member.
        member: &'static str,
        /// What it holds.
        found: String,
        /// What it is to be.
        expected: &'static str,
    },
}

/// A connection as the file holds it, before its values are read.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Written {
    machine: String,
    test: String,
    network: String,
    port: String,
}

/// The file as it holds the connections.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Whole {
    connections: Vec<Written>,
}

/// A record, from the JSON `atomos test` wrote: each machine and network a
/// name, each test a claim of the project's, each port `tcp/<n>` or
/// `udp/<n>` -- put in order, each once.
///
/// # Errors
///
/// [`Error::Malformed`] for what is not the record's JSON;
/// [`Error::Unfit`] for a value that is not of its kind.
pub fn read(input: &[u8]) -> Result<Record, Error> {
    let whole: Whole = serde_json::from_slice(input).map_err(|error| Error::Malformed {
        why: atomos_error::said(&error),
    })?;
    let mut connections = Vec::with_capacity(whole.connections.len());
    for (index, written) in (1..).zip(whole.connections) {
        let unfit = |member: &'static str, found: &str, expected: &'static str| Error::Unfit {
            index,
            member,
            found: found.to_owned(),
            expected,
        };
        if !named(&written.machine) {
            return Err(unfit("machine", &written.machine, "a machine's name"));
        }
        if !written
            .test
            .strip_prefix(crate::expectations::OPERATORS_TEST)
            .is_some_and(named)
        {
            return Err(unfit("test", &written.test, "a test's claim, tests:<name>"));
        }
        if !named(&written.network) {
            return Err(unfit("network", &written.network, "a network's name"));
        }
        let Some(port) = parse_port(&written.port) else {
            return Err(unfit("port", &written.port, "a port, tcp/<n> or udp/<n>"));
        };
        connections.push(Connection {
            machine: written.machine,
            test: written.test,
            network: written.network,
            port,
        });
    }
    connections.sort();
    connections.dedup();
    Ok(Record { connections })
}

impl Record {
    /// The record as `atomos test` writes it: JSON, as its serialisation
    /// writes it -- each port as the configuration writes it -- indented,
    /// and a line's end after it.
    #[must_use]
    pub fn json(&self) -> String {
        // Strings, and a list of what holds only strings: nothing here can
        // fail to serialise.
        let mut text = serde_json::to_string_pretty(self).unwrap_or_default();
        text.push('\n');
        text
    }

    /// The record with `connections` added: what a command that tests
    /// several machines writes as each machine's run ends, into the record
    /// it began empty.
    #[must_use]
    pub fn joined(mut self, connections: Vec<Connection>) -> Self {
        self.connections.extend(connections);
        self.connections.sort();
        self.connections.dedup();
        self
    }
}

/// Whether `value` is a name by the configuration's grammar (rules.md,
/// "Names").
fn named(value: &str) -> bool {
    crate::schema::units::is_name(value, crate::schema::units::NAME)
}

/// A port, serialised as the configuration writes it: `tcp/8080`.
#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's `serialize_with` hands the field by reference"
)]
pub(super) fn written<S: Serializer>(port: &Port, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&port.written())
}
