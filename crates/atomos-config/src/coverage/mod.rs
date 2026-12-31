// SPDX-License-Identifier: Apache-2.0

//! The surface a configuration declares for people's own software, and how
//! much of it the project's own tests reach (decision 0277 §9, roadmap
//! M3.154): the part of Q-333's one report of what a claim asks that is about
//! what people declared, beside the claims atomos derives for the same item
//! (M0.30).
//!
//! The surface is a function of the configuration alone ([`surface`]): each
//! `services` entry's ports, each by every network its `reachable_from`
//! names; its unit; the paths it `reads`; and the datasets of the machine's
//! pools that hold what it reads -- the deepest that holds a path -- or that
//! lie below it. A workload's exposures join it with the workload core
//! (M5.87), which declares none yet.
//!
//! Each item is named, statically, by the claims and the tests whose check
//! asks it ([`covered`]) -- a port asked from its network, a unit's name, a
//! path at or below the declared one -- and, from a run, by the tests in
//! whose window the port took a connection ([`record::Record`], written by `atomos
//! test --report coverage=<file>`). Where no test of the project's reaches an
//! item, a test to copy is proposed ([`Proposal`]), every part derivation
//! knows filled and the one part only its author knows left open, which
//! `validate` refuses until it is written -- or, where no kind of test asks
//! it yet, why not.
//!
//! A test of the project's that asks exactly what a derived claim asks
//! repeats it (Q-566: every property tested once): said as information
//! naming the claim ([`findings`]), never a finding held until acknowledged
//! (decision 0154), since a repetition has no bearing on security,
//! reliability or correctness -- and it reaches nothing: what it asks, the
//! claim asks already. The share of the surface the project's tests
//! reach is reported and holds nothing back (F1 (b)). A service none of
//! whose parts any test of the machine's reaches, on a machine the risk
//! analysis rates elevated or above, is a finding held until acknowledged,
//! one for each service (`application-without-tests`, [`findings`]; the
//! owner's F5 (a), roadmap M3.162) -- never a gate of its own, and on a
//! machine of low risk nothing at all.

mod asking;
mod proposals;
pub mod record;

use serde::Serialize;

use crate::expectations::{Expectation, OPERATORS_TEST, Origin};
use crate::schema::Config;
use crate::schema::firewall::Port;
use crate::warnings::{self, Warning};

pub use proposals::{Proposal, Unproposed};

/// One thing of the surface people declared.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Item {
    /// A port of a service, reached from a network its `reachable_from`
    /// names.
    Port {
        /// The service's name.
        service: String,
        /// The network it is reached from.
        network: String,
        /// The port, as the configuration writes it.
        #[serde(serialize_with = "record::written")]
        port: Port,
    },
    /// A service's unit, `<name>.service`.
    Unit {
        /// The service's name.
        service: String,
        /// The unit's name.
        unit: String,
    },
    /// A path a service reads.
    Path {
        /// The service's name.
        service: String,
        /// The path, as `reads` writes it.
        path: String,
    },
    /// A dataset of one of the machine's pools that holds a path a service
    /// reads.
    Dataset {
        /// The service's name.
        service: String,
        /// The pool's name.
        pool: String,
        /// The dataset's name in the pool.
        dataset: String,
        /// Where it is mounted.
        path: String,
    },
}

impl Item {
    /// The service it is of.
    #[must_use]
    pub fn service(&self) -> &str {
        match self {
            Self::Port { service, .. }
            | Self::Unit { service, .. }
            | Self::Path { service, .. }
            | Self::Dataset { service, .. } => service,
        }
    }

    /// What it is, as the facts a finding about it is acknowledged for
    /// ([`crate::warnings::Warning::held`]): its kind and its values alone,
    /// apart from how a person reads it, so that a rewording lapses no
    /// acknowledgement -- `port tcp/8080 plant`, `unit readings.service`,
    /// `path /srv/readings`, `dataset tank/measurements /srv/readings`.
    #[must_use]
    fn fact(&self) -> String {
        match self {
            Self::Port { network, port, .. } => format!("port {} {network}", port.written()),
            Self::Unit { unit, .. } => format!("unit {unit}"),
            Self::Path { path, .. } => format!("path {path}"),
            Self::Dataset {
                pool,
                dataset,
                path,
                ..
            } => format!("dataset {pool}/{dataset} {path}"),
        }
    }
}

/// An item, as a person reads it: `tcp/8080 from plant`, `the unit
/// readings.service`, `the path /srv/readings`, `the dataset tank/measurements
/// at /srv/readings`.
impl std::fmt::Display for Item {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Port { network, port, .. } => {
                write!(formatter, "{} from {network}", port.written())
            }
            Self::Unit { unit, .. } => write!(formatter, "the unit {unit}"),
            Self::Path { path, .. } => write!(formatter, "the path {path}"),
            Self::Dataset {
                pool,
                dataset,
                path,
                ..
            } => write!(formatter, "the dataset {pool}/{dataset} at {path}"),
        }
    }
}

/// An item, and the field and line it is declared at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declared {
    /// What is declared.
    pub item: Item,
    /// Where.
    pub origin: Origin,
}

/// The surface `config` declares, in the order its file writes it: for
/// each service, every port by every network that reaches it, its unit,
/// each path it reads, and each dataset that holds one of those paths.
/// Nothing for a machine without a service.
#[must_use]
pub fn surface(config: &Config) -> Vec<Declared> {
    let mut out = Vec::new();
    for service in &config.services {
        let name = &service.name.value;
        for (port, _) in service.ports() {
            for network in &service.reachable_from {
                out.push(Declared {
                    item: Item::Port {
                        service: name.clone(),
                        network: network.value.clone(),
                        port,
                    },
                    origin: Origin::placed("services.reachable_from", network),
                });
            }
        }
        out.push(Declared {
            item: Item::Unit {
                service: name.clone(),
                unit: service.unit(),
            },
            origin: Origin::placed("services.name", &service.name),
        });
        for read in &service.reads {
            out.push(Declared {
                item: Item::Path {
                    service: name.clone(),
                    path: read.value.clone(),
                },
                origin: Origin::placed("services.reads", read),
            });
        }
        for pool in &config.pools {
            for dataset in &pool.datasets {
                let path = dataset.path.value.as_str();
                if service.reads.iter().any(|read| {
                    holding(config, &read.value) == Some(path)
                        || asking::at_or_below(path, &read.value)
                }) {
                    out.push(Declared {
                        item: Item::Dataset {
                            service: name.clone(),
                            pool: pool.name.value.clone(),
                            dataset: dataset.name.value.clone(),
                            path: dataset.path.value.clone(),
                        },
                        origin: Origin::placed(crate::schema::storage::DATASET_PATH, &dataset.path),
                    });
                }
            }
        }
    }
    out
}

/// The mount of the dataset of `config`'s pools that holds `path`: the
/// deepest at or above it, as the kernel resolves a path to a mount.
fn holding<'a>(config: &'a Config, path: &str) -> Option<&'a str> {
    config
        .pools
        .iter()
        .flat_map(|pool| &pool.datasets)
        .map(|dataset| dataset.path.value.as_str())
        .filter(|mount| asking::at_or_below(path, mount))
        .max_by_key(|mount| mount.len())
}

/// One item of the surface, and what asks it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Covered {
    /// The item.
    pub item: Item,
    /// The field it is declared at.
    pub field: String,
    /// The line it is declared at, where somebody wrote it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u64>,
    /// The claims atomos derives that ask it, by their ids.
    pub claims: Vec<String>,
    /// The project's tests whose check asks it, by their claims' ids: every
    /// one but those that repeat a derived claim, which reach nothing the
    /// claim does not.
    pub tests: Vec<String>,
    /// The project's tests in whose window, in a run, it took a connection:
    /// empty without a run's record, and for an item no capture can show.
    pub connected: Vec<String>,
    /// The test to copy, where no test of the project's reaches it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proposal: Option<Proposal>,
    /// Why no test is proposed, where none reaches it and no kind of test
    /// asks it yet.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unproposed: Option<Unproposed>,
}

impl Covered {
    /// Whether a test of the project's reaches it: by what it asks, or by
    /// what a run saw while it was asked.
    #[must_use]
    pub fn reached(&self) -> bool {
        !self.tests.is_empty() || !self.connected.is_empty()
    }
}

/// A test of the project's that asks exactly what a claim atomos derives
/// asks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Repeated {
    /// The test, by its claim's id.
    pub test: String,
    /// The claim it repeats.
    pub claim: String,
}

/// A machine's surface, item by item, and the tests of the project's that
/// repeat a derived claim: what `atomos coverage show` says of it -- the
/// result its `--json` will give (roadmap M3.19).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Coverage {
    /// The machine, by its name in the project.
    pub machine: String,
    /// Its host name, which its image claims to have written: what a run's
    /// record names it by.
    pub host: String,
    /// The project's tests of it that count, by their claims' ids: every one
    /// but those that repeat a derived claim. A run's record counts for
    /// these alone.
    pub tests: Vec<String>,
    /// Each item, in [`surface`]'s order.
    pub items: Vec<Covered>,
    /// The tests that repeat a derived claim.
    pub repeated: Vec<Repeated>,
}

impl Coverage {
    /// How many items a test of the project's reaches, of how many.
    #[must_use]
    pub fn reached(&self) -> (usize, usize) {
        (
            self.items.iter().filter(|item| item.reached()).count(),
            self.items.len(),
        )
    }

    /// The same, with what `record` saw of this machine: each port a test
    /// of the project's that counts took a connection on, while it was
    /// asked, among its tests -- and the proposal of an item that is reached
    /// now taken away.
    #[must_use]
    pub fn with(mut self, record: &record::Record) -> Self {
        let counted = self.counted(record);
        for covered in &mut self.items {
            let Item::Port { network, port, .. } = &covered.item else {
                continue;
            };
            for connection in counted
                .iter()
                .filter(|connection| connection.network == *network && connection.port == *port)
            {
                if !covered.connected.contains(&connection.test) {
                    covered.connected.push(connection.test.clone());
                }
            }
            covered.connected.sort();
            if covered.reached() {
                covered.proposal = None;
                covered.unproposed = None;
            }
        }
        self
    }

    /// The connections of `record` that are this machine's, by its host
    /// name, and of a test of its that counts.
    fn counted<'a>(&self, record: &'a record::Record) -> Vec<&'a record::Connection> {
        record
            .connections
            .iter()
            .filter(|connection| {
                connection.machine == self.host && self.tests.contains(&connection.test)
            })
            .collect()
    }

    /// The connections of `record` that are this machine's but of no test
    /// of its that counts: of a test taken out or renamed since the run, or
    /// of one that repeats a derived claim -- said, never counted.
    #[must_use]
    pub fn uncounted<'a>(&self, record: &'a record::Record) -> Vec<&'a record::Connection> {
        record
            .connections
            .iter()
            .filter(|connection| {
                connection.machine == self.host && !self.tests.contains(&connection.test)
            })
            .collect()
    }
}

/// What asks each item of `config`'s surface, of its claims `claims` --
/// every claim its image carries, its tests among them -- with a test to
/// copy for each item no test of the project's reaches, and the tests that
/// repeat a derived claim.
#[must_use]
pub fn covered(config: &Config, claims: &[Expectation]) -> Coverage {
    let repeated = repeats(claims);
    // A test that repeats a derived claim reaches nothing the claim does
    // not: it is said, and counts for nothing.
    let (tests, derived): (Vec<&Expectation>, Vec<&Expectation>) = claims
        .iter()
        .filter(|claim| !repeated.iter().any(|repeated| repeated.test == claim.id))
        .partition(|claim| claim.id.starts_with(OPERATORS_TEST));
    let ids = |of: &[&Expectation], item: &Item| -> Vec<String> {
        of.iter()
            .filter(|claim| asking::asks(&claim.check, item))
            .map(|claim| claim.id.to_string())
            .collect()
    };
    let mut proposing = proposals::Proposing::new(config);
    let declared = surface(config);
    let paths: Vec<(String, String)> = declared
        .iter()
        .filter_map(|declared| match &declared.item {
            Item::Path { service, path } => Some((service.clone(), path.clone())),
            _ => None,
        })
        .collect();
    let items = declared
        .into_iter()
        .map(|declared| {
            let tests = ids(&tests, &declared.item);
            let (proposal, unproposed) = if tests.is_empty() {
                match proposing.proposed(&declared.item, &paths) {
                    Ok(proposal) => (Some(proposal), None),
                    Err(unproposed) => (None, Some(unproposed)),
                }
            } else {
                (None, None)
            };
            Covered {
                claims: ids(&derived, &declared.item),
                tests,
                connected: Vec::new(),
                proposal,
                unproposed,
                field: declared.origin.field().to_owned(),
                line: declared.origin.line(),
                item: declared.item,
            }
        })
        .collect();
    Coverage {
        machine: config.name.value.to_string(),
        host: config.host_name().to_owned(),
        tests: tests.iter().map(|test| test.id.to_string()).collect(),
        items,
        repeated,
    }
}

/// The tests among `claims` that ask exactly what a derived claim among them
/// asks -- the same check, asked the same way -- each with the first such
/// claim.
#[must_use]
pub fn repeats(claims: &[Expectation]) -> Vec<Repeated> {
    claims
        .iter()
        .filter(|test| test.id.starts_with(OPERATORS_TEST))
        .filter_map(|test| {
            claims
                .iter()
                .find(|claim| !claim.id.starts_with(OPERATORS_TEST) && claim.check == test.check)
                .map(|claim| Repeated {
                    test: test.id.to_string(),
                    claim: claim.id.to_string(),
                })
        })
        .collect()
}

/// What `config`'s own tests leave, read off its one derivation of its
/// claims: what `validate` and `build` say among the findings of the
/// configuration -- the information that a test repeats a derived claim
/// (`test-repeats-a-claim`), and each application of the project's own no
/// test of the machine's asks, where the risk analysis rates the machine
/// elevated or above (`application-without-tests`).
///
/// Nothing, and no claim derived, for a machine with no test of its own
/// and no service: a claim repeated is a test's, written in `tests:` or
/// `asks:`, and an application untested is a service's.
#[must_use]
pub fn findings(config: &crate::expectations::Claimed) -> Vec<Warning> {
    if config.tests.is_empty() && config.asks.is_empty() && config.services.is_empty() {
        return Vec::new();
    }
    let coverage = covered(config, config.claims());
    let mut found = repeated(config, &coverage.repeated);
    found.extend(untested(config, &coverage, &crate::risk::assess(config)));
    found
}

/// The information that a test of `config`'s repeats a derived claim, one
/// note for each of `repeats`, at the test's name.
fn repeated(config: &Config, repeats: &[Repeated]) -> Vec<Warning> {
    repeats
        .iter()
        .filter_map(|repeated| {
            let name = repeated.test.strip_prefix(OPERATORS_TEST)?;
            let test = config.tests.iter().find(|test| test.name.value == name)?;
            Some(
                Warning::new(
                    &warnings::TEST_REPEATS_A_CLAIM,
                    format!(
                        "the test {name:?} asks exactly what {} asks, which atomos derives from \
                         the configuration and asks of every image of it: each property is \
                         tested once (Q-566), so the test may go",
                        repeated.claim
                    ),
                )
                .at("tests.name", crate::schema::at(&test.name)),
            )
        })
        .collect()
}

/// Each service of `config` none of whose parts a test of the project's
/// reaches by `coverage`'s static map -- every test that counts, those that
/// repeat a derived claim not among them -- a finding held until
/// acknowledged, at its name and of it as its subject, where `assessment`
/// rates the machine elevated or above (decision 0277 §9: the owner's F5
/// (a), roadmap M3.162); none where its risk is low, not even a note. What
/// atomos derives shows that the service runs, is confined and is reached
/// where it is declared and nowhere else; what it answers, only a test of
/// its author's shows. Its facts are the service's surface, so that a part
/// declared since lapses its acknowledgement; its way forward is the test
/// `atomos coverage show` proposes for each part, or why none is.
fn untested(
    config: &Config,
    coverage: &Coverage,
    assessment: &crate::risk::Assessment,
) -> Vec<Warning> {
    if !assessment.elevated() {
        return Vec::new();
    }
    config
        .services
        .iter()
        .filter_map(|service| {
            let name = &service.name.value;
            let parts: Vec<&Covered> = coverage
                .items
                .iter()
                .filter(|covered| covered.item.service() == name)
                .collect();
            if parts.iter().any(|covered| !covered.tests.is_empty()) {
                return None;
            }
            let surface = parts
                .iter()
                .map(|covered| covered.item.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            let facts = parts
                .iter()
                .map(|covered| covered.item.fact())
                .collect::<Vec<_>>()
                .join("; ");
            let proposed: Vec<String> = parts
                .iter()
                .filter_map(|covered| covered.proposal.as_ref())
                .map(|proposal| {
                    format!("{}, its {} {}", proposal.name, proposal.open, proposal.asks)
                })
                .collect();
            // A part no test reaches is proposed a test or says why none
            // is, and every service has its unit: where nothing is
            // proposed, there is a reason.
            let forward = if proposed.is_empty() {
                let mut why: Vec<&str> = Vec::new();
                for reason in parts
                    .iter()
                    .filter_map(|covered| covered.unproposed.map(Unproposed::why))
                {
                    if !why.contains(&reason) {
                        why.push(reason);
                    }
                }
                format!("nothing is proposed for it: {}", why.join("; "))
            } else {
                format!(
                    "`atomos coverage show -m {}` proposes the tests to copy into its `tests` -- \
                     {}",
                    coverage.machine,
                    proposed.join("; ")
                )
            };
            Some(
                Warning::held(
                    &warnings::APPLICATION_WITHOUT_TESTS,
                    format!("services.{name}: {facts}"),
                    format!(
                        "no test of the machine's asks anything of the service {name} -- \
                         {surface} -- beyond what atomos derives, which shows that it runs, is \
                         confined and is reached where it is declared and nowhere else, never \
                         what it answers; {}, and on such a machine an application of the \
                         project's own is held to a test of its behaviour (decision 0277 §9): \
                         {forward}",
                        assessment.said()
                    ),
                )
                .at("services.name", crate::schema::at(&service.name))
                .of(name.clone()),
            )
        })
        .collect()
}
