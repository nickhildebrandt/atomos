// SPDX-License-Identifier: Apache-2.0

//! What a run of `atomos test` saw, which only the run can see: each
//! declared port that took a connection while one of the project's tests
//! was asked, by the test; and, in a coverage run (`--coverage`), how much
//! of each service's own code ran, or why no coverage was recorded of it
//! (decision 0277 §9, roadmap M3.155). `atomos test --report
//! coverage=<file>` writes it as JSON; `atomos coverage show --record
//! <file>` reads it beside the configuration.
//!
//! ```json
//! {"connections": [{"machine": "sensor01", "test": "tests:readings-are-current",
//!                   "network": "plant", "port": "tcp/8080"}],
//!  "services": [{"machine": "sensor01", "service": "readings",
//!                "recorded": {"lines": {"covered": 7, "of": 9},
//!                             "functions": {"covered": 2, "of": 3}}},
//!               {"machine": "sensor01", "service": "export",
//!                "unrecorded": "the service does not exit on SIGTERM"}]}
//! ```
//!
//! A service's coverage counts the lines and functions of the project's own
//! files that it ran -- those its machine's `files:` entries copy from the
//! project -- and a service no coverage was recorded of says why, never 0 %.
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

/// A service of a machine's own, as a coverage run measured it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Measured {
    /// The machine, by its host name.
    pub machine: String,
    /// The service, by its name.
    pub service: String,
    /// What was recorded of its code, or why nothing was.
    #[serde(flatten)]
    pub outcome: Outcome,
}

/// What a coverage run recorded of a service's code.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Of the project's own files it ran: its lines that ran, of those that
    /// hold code, and its functions called, of those it has.
    Recorded {
        /// Lines.
        lines: Share,
        /// Functions.
        functions: Share,
    },
    /// Why no coverage was recorded of it: the sentence a person reads
    /// after "no coverage recorded: ".
    Unrecorded(String),
}

/// How many of a kind of thing ran, of how many there are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Share {
    /// How many ran.
    pub covered: u64,
    /// Of how many.
    pub of: u64,
}

/// Every connection a run saw, and each service it measured.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct Record {
    /// Each, once, in order.
    pub connections: Vec<Connection>,
    /// Each, once, in order: none but in a coverage run.
    pub services: Vec<Measured>,
}

atomos_error::error! {
    /// Why a record could not be read.
    #[derive(Debug)]
    pub enum Error {
        /// It is not the record's JSON.
        #[error("not a record of a run of atomos test: {why}")]
        Malformed {
            /// What `atomos-json` says, at which line and column.
            why: String,
        },
        /// A member's value is not of its kind.
        #[error("the record's {list} {index} has {found:?} as its {member}, which is {expected}")]
        Unfit {
            /// Whose: `connection` or `service`.
            list: &'static str,
            /// Which of them, counted from 1.
            index: usize,
            /// Its member.
            member: &'static str,
            /// What it holds.
            found: String,
            /// What it is to be.
            expected: &'static str,
        },
    }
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

/// A service measured, as the file holds it: exactly one of what was
/// recorded and why nothing was.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WrittenMeasured {
    machine: String,
    service: String,
    #[serde(default)]
    recorded: Option<WrittenRecorded>,
    #[serde(default)]
    unrecorded: Option<String>,
}

/// What was recorded of a service's code, as the file holds it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WrittenRecorded {
    lines: Share,
    functions: Share,
}

/// The file as it holds the connections and the services.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Whole {
    connections: Vec<Written>,
    services: Vec<WrittenMeasured>,
}

/// A record, from the JSON `atomos test` wrote: each machine and network a
/// name, each test a claim of the project's, each port `tcp/<n>` or
/// `udp/<n>`; each service a name, with its shares -- none more covered
/// than there are -- or why none was recorded, said -- put in order, each
/// once.
///
/// # Errors
///
/// [`Error::Malformed`] for what is not the record's JSON;
/// [`Error::Unfit`] for a value that is not of its kind.
pub fn read(input: &[u8]) -> Result<Record, Error> {
    let whole: Whole = atomos_json::from_slice(input).map_err(|error| Error::Malformed {
        why: atomos_error::said(&error),
    })?;
    let mut connections = Vec::with_capacity(whole.connections.len());
    for (index, written) in (1..).zip(whole.connections) {
        let unfit = |member: &'static str, found: &str, expected: &'static str| Error::Unfit {
            list: "connection",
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
    let mut services = Vec::with_capacity(whole.services.len());
    for (index, written) in (1..).zip(whole.services) {
        services.push(measured(index, written)?);
    }
    services.sort();
    services.dedup();
    Ok(Record {
        connections,
        services,
    })
}

/// The `index`th service of a record, read from what the file holds.
fn measured(index: usize, written: WrittenMeasured) -> Result<Measured, Error> {
    let unfit = |member: &'static str, found: &str, expected: &'static str| Error::Unfit {
        list: "service",
        index,
        member,
        found: found.to_owned(),
        expected,
    };
    if !named(&written.machine) {
        return Err(unfit("machine", &written.machine, "a machine's name"));
    }
    if !named(&written.service) {
        return Err(unfit("service", &written.service, "a service's name"));
    }
    let outcome = match (written.recorded, written.unrecorded) {
        (Some(WrittenRecorded { lines, functions }), None) => {
            for (member, share) in [("lines", lines), ("functions", functions)] {
                if share.covered > share.of {
                    return Err(unfit(
                        member,
                        &format!("{} of {}", share.covered, share.of),
                        "no more covered than there are",
                    ));
                }
            }
            Outcome::Recorded { lines, functions }
        }
        (None, Some(why)) if !why.trim().is_empty() && !why.contains(['\n', '\r']) => {
            Outcome::Unrecorded(why)
        }
        (None, Some(why)) => {
            return Err(unfit(
                "unrecorded",
                &why,
                "a sentence that says why, on one line",
            ));
        }
        (recorded, _) => {
            return Err(unfit(
                if recorded.is_some() {
                    "unrecorded"
                } else {
                    "recorded"
                },
                "",
                "exactly one of recorded and unrecorded",
            ));
        }
    };
    Ok(Measured {
        machine: written.machine,
        service: written.service,
        outcome,
    })
}

impl Record {
    /// The record as `atomos test` writes it: JSON, as its serialisation
    /// writes it -- each port as the configuration writes it -- indented,
    /// and a line's end after it.
    #[must_use]
    pub fn json(&self) -> String {
        // Strings, and a list of what holds only strings: nothing here can
        // fail to serialise.
        let mut text = atomos_json::to_string_pretty(self).unwrap_or_default();
        text.push('\n');
        text
    }

    /// The record with `connections` added: what a run that tests several
    /// machines takes in as each machine's test sees them.
    #[must_use]
    pub fn joined(mut self, connections: Vec<Connection>) -> Self {
        self.connections.extend(connections);
        self.connections.sort();
        self.connections.dedup();
        self
    }

    /// The record with `services` added: what a coverage run that tests
    /// several machines takes in as each machine's services are measured.
    #[must_use]
    pub fn measured(mut self, services: Vec<Measured>) -> Self {
        self.services.extend(services);
        self.services.sort();
        self.services.dedup();
        self
    }

    /// What the run measured of `machine`'s service `service`, where it
    /// measured it.
    #[must_use]
    pub fn of_service(&self, machine: &str, service: &str) -> Option<&Outcome> {
        self.services
            .iter()
            .find(|measured| measured.machine == machine && measured.service == service)
            .map(|measured| &measured.outcome)
    }
}

/// Whether `value` is a name by the configuration's grammar (rules.md,
/// "Names").
fn named(value: &str) -> bool {
    atomos_brake::kept::is_name(value, atomos_brake::kept::NAME)
}

/// A port, serialised as the configuration writes it: `tcp/8080`.
#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's `serialize_with` hands the field by reference"
)]
pub(super) fn written<S: Serializer>(port: &Port, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&port.written())
}
