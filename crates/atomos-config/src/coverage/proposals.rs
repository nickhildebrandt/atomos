// SPDX-License-Identifier: Apache-2.0

//! A test to copy for an item of the surface no test of the project's
//! reaches: of a kind that asks the item's behaviour, every part
//! derivation knows filled -- the URL from the machine's name, its domain
//! and the port, the network it is asked from, the path -- and the one part
//! only its author knows left open, written `<page>`, `<name>` or
//! `<file>`, which `validate` refuses until it is written
//! ([`crate::schema::operator_tests::open_part`]).
//!
//! Some have none, and say why ([`Unproposed`]): a port over UDP but a
//! resolver's, whose answer no other kind asks from a network; a unit,
//! whose behaviour no kind asks yet; and a dataset that holds a path the
//! service reads, which the path's test reaches as well.
//!
//! Nothing atomos derives is proposed: that a service runs, is confined and
//! is reached where it is declared and nowhere else, atomos asks already
//! (Q-566, every property tested once). What is proposed is what only the
//! person knows: the page that shows the service works, the name it
//! answers, the file it reads.

use atomos_brake::kept;
use serde::Serialize;

use super::Item;
use crate::schema::Config;
use crate::schema::firewall::Protocol;

/// The part a test proposed for a port over TCP leaves open: the page's
/// path, which shows the service answers as it should.
pub(crate) const PAGE: &str = "<page>";

/// The part a test proposed for a resolver leaves open: a name it answers.
pub(crate) const NAME: &str = "<name>";

/// The part a test proposed for a path or a dataset leaves open: a file
/// the service reads there.
pub(crate) const FILE: &str = "<file>";

/// Every part a proposed test leaves open, each what only the test's author
/// knows (decision 0277 §9): what this writer writes, and what `validate`
/// refuses until it is written
/// ([`crate::schema::operator_tests::open_part`]).
pub(crate) const OPEN_PARTS: [&str; 3] = [PAGE, NAME, FILE];

/// Why no test is proposed for an item: no kind of test asks it yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Unproposed {
    /// A port over UDP but a resolver's: no kind of test asks its answer
    /// from a network.
    Udp,
    /// A unit: no kind of test asks what a unit does yet.
    Unit,
    /// A dataset that holds a path the service reads: the test proposed
    /// for the path reaches it as well.
    ByItsPath,
}

impl Unproposed {
    /// Why, in a sentence.
    #[must_use]
    pub fn why(self) -> &'static str {
        match self {
            Self::Udp => {
                "no kind of test asks this UDP port's answer from a network: `resolves` asks a \
                 resolver's, on udp/53, and `ntp` a clock's, on udp/123"
            }
            Self::Unit => {
                "no kind of test asks what a unit does yet: its behaviour shows at its ports and \
                 in its files, and what it logs with `journal` (roadmap M3.150)"
            }
            Self::ByItsPath => {
                "the test proposed for the path the service reads on it reaches it as well"
            }
        }
    }
}

/// A test to copy into a machine's `tests:`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Proposal {
    /// Its name.
    pub name: String,
    /// The part left open, as it is written: `<page>`.
    pub open: String,
    /// What that part is to say.
    pub asks: String,
    /// The entry, as lines of YAML under `tests:`, each indented by two
    /// spaces, a comment saying what to write first.
    pub entry: String,
}

/// What the proposals of one machine are made with: its name as a page's
/// host, and the names its tests and the proposals made so far take.
pub(super) struct Proposing {
    /// The host a page of the machine's is asked by: its host name, under
    /// the instance's domain where there is one -- a class's name for one of
    /// its devices, each of which makes its own name at boot (Q-273).
    host: String,
    /// Every name a test has or a proposal took.
    taken: Vec<String>,
}

impl Proposing {
    /// For the machine `config` describes.
    pub(super) fn new(config: &Config) -> Self {
        let named = match config.device_of() {
            Some(class) => class,
            None => config.host_name(),
        };
        let host = match &config.domain {
            Some(domain) => format!("{named}.{}", domain.value),
            None => named.to_owned(),
        };
        Self {
            host,
            taken: config
                .tests
                .iter()
                .map(|test| test.name.value.clone())
                .collect(),
        }
    }

    /// The test proposed for `item`, of the surface whose paths -- each
    /// with its service -- are `paths`, or why none is.
    ///
    /// # Errors
    ///
    /// Why no test is proposed ([`Unproposed`]).
    pub(super) fn proposed(
        &mut self,
        item: &Item,
        paths: &[(String, String)],
    ) -> Result<Proposal, Unproposed> {
        let service = item.service();
        let (name, open, asks, kind) = match item {
            Item::Port { network, port, .. } if port.protocol == Protocol::Tcp => {
                // The scheme whose port it is, else HTTP at the port -- a
                // guess the comment says.
                let (scheme, authority, serves) = match port.number {
                    443 => ("https", self.host.clone(), ""),
                    80 => ("http", self.host.clone(), ""),
                    number => (
                        "http",
                        format!("{}:{number}", self.host),
                        ", where it serves HTTP",
                    ),
                };
                (
                    format!("{service}-{network}-tcp-{}", port.number),
                    PAGE,
                    format!(
                        "the page that shows {service} answers as it should on {} from \
                         {network}{serves}",
                        port.written()
                    ),
                    format!("http: {scheme}://{authority}/{PAGE}\n    from: {network}"),
                )
            }
            Item::Port { network, port, .. } if port.number == atomos_dns::PORT => (
                format!("{service}-{network}-udp-{}", atomos_dns::PORT),
                NAME,
                format!(
                    "a name {service} answers on udp/{} from {network}",
                    atomos_dns::PORT
                ),
                format!("resolves: {NAME}\n    from: {network}"),
            ),
            Item::Port { .. } => return Err(Unproposed::Udp),
            Item::Unit { .. } => return Err(Unproposed::Unit),
            Item::Dataset { path, .. }
                if paths
                    .iter()
                    .any(|(of, read)| of == service && super::asking::at_or_below(read, path)) =>
            {
                return Err(Unproposed::ByItsPath);
            }
            Item::Path { path, .. } => (
                format!("{service}-reads"),
                FILE,
                format!("a file {service} reads under {path}"),
                format!("file: {}/{FILE}", path.trim_end_matches('/')),
            ),
            Item::Dataset {
                pool,
                dataset,
                path,
                ..
            } => (
                format!("{service}-keeps"),
                FILE,
                format!("a file of {service}'s on the dataset {pool}/{dataset}"),
                format!("file: {}/{FILE}", path.trim_end_matches('/')),
            ),
        };
        let name = self.unique(&name);
        Ok(Proposal {
            entry: format!("  # {open}: {asks}\n  - name: {name}\n    {kind}\n"),
            name,
            open: open.to_owned(),
            asks,
        })
    }

    /// `wanted`, within a test name's length ([`kept::NAME`]), and made unique
    /// among the names taken by a number after it -- then taken.
    fn unique(&mut self, wanted: &str) -> String {
        let fitted = |name: &str, room: usize| -> String {
            name.get(..room.min(name.len()))
                .unwrap_or(name)
                .trim_end_matches('-')
                .to_owned()
        };
        let mut name = fitted(wanted, kept::NAME);
        let mut number = 1;
        while self.taken.contains(&name) {
            number += 1;
            let suffix = format!("-{number}");
            name = format!("{}{suffix}", fitted(wanted, kept::NAME - suffix.len()));
        }
        self.taken.push(name.clone());
        name
    }
}
