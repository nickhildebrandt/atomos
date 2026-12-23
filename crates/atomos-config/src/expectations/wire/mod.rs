// SPDX-License-Identifier: Apache-2.0

//! The files a test image is handed, as the daemons that read them read
//! them: the claims, the networks, the breakers and the world.
//!
//! One line per claim, tab-separated, escaped so that a parser needs no state
//! beyond "the last character was a backslash". The format is written down in
//! [`docs/boot/testd.md`](../../../../../docs/boot/testd.md), the
//! specification, and a claim's line is written and read by one definition,
//! [`atomos_test_world::claim`], which the daemon in the image reads it by
//! too: a leaf of the test world's, of nothing on the build side (§5d rule
//! 28). The tests here hold what the build derives to the specification's
//! lines.

use atomos_test_answer::{escape, unescape};

use super::{Breaker, Expectation, Guarded, Outcome, Stop, Stopped, Takes};
use crate::schema::Config;
use crate::schema::networks::{Internet, Role};

pub use world::{
    Fed, Fixture, Floor, Keeper, METERED, Members, Page, Partition, Provider, Pulling, Radio,
    Resolver, Tunnel, World, world, world_read,
};

mod world;

/// Every claim, as the file the daemon reads: a line each, as
/// [`atomos_test_world::claim::written`] writes it.
#[must_use]
pub fn write(claims: &[Expectation]) -> String {
    let mut out = String::with_capacity(claims.len() * 96);
    for claim in claims {
        out.push_str(&atomos_test_world::claim::written(
            &claim.id,
            claim.level,
            &claim.origin.to_string(),
            &claim.check,
        ));
    }
    out
}

/// The networks a configuration declares, as the prober reads them: one line
/// each -- its name, `provider` or `consumer`, its address as written
/// (`dhcp`, `pppoe` or an address with its prefix), its VLAN id or `-`, what
/// the internet is to it -- `exposed`, `outbound` or `-` (Q-330) -- the range
/// it hands out or `-`, the socket it is bound to as the settings name it or
/// `-`, `tagged`, `untagged` or `-`, and its own `range` where somebody else
/// hands it an address out of one, or `-`, and its place among several ways
/// out, its `priority` (Q-272), or `-` -- tab-separated and escaped as the
/// claims are.
///
/// What a claim cannot say: which networks there are, and what this machine
/// is on each, which a machine standing on the other end of every wire needs
/// before it can ask anything. A `WireGuard` network of its own is on no
/// wire, and so not among them: a peer reaches it over the network the
/// internet reaches into.
///
/// Each line a row of [`NETWORKS`], which every reader reads it by.
///
/// # Errors
///
/// [`atomos_tsv::Unwritable`]: a field that is empty, which no row of the
/// file holds.
pub fn networks(config: &Config) -> Result<String, atomos_tsv::Unwritable> {
    let mut out = String::new();
    for network in config
        .networks
        .iter()
        .filter(|network| !config.is_tunnel(network))
    {
        let name = network.name.value.as_str();
        // The machine's binding, where the build was given one; the
        // configuration's own, where it names the socket itself (Q-119).
        let socket = config
            .machine
            .as_ref()
            .and_then(|machine| machine.sockets.iter().find(|(bound, _)| bound == name))
            .map(|(_, socket)| socket.clone())
            .or_else(|| network.socket.as_ref().map(|port| port.value.clone()));
        let tagged = config.machine.as_ref().map_or_else(
            || network.tagged.as_ref().is_some_and(|tagged| tagged.value),
            |machine| machine.tagged.iter().any(|tagged| tagged == name),
        );
        let fields = [
            network.name.value.clone(),
            match network.role.value {
                Role::Provider => "provider",
                Role::Consumer => "consumer",
            }
            .to_owned(),
            network.address.value.to_string(),
            network
                .vlan
                .as_ref()
                .map_or_else(|| "-".to_owned(), |vlan| vlan.value.to_string()),
            match network.internet() {
                Internet::None => "-",
                said => said.word(),
            }
            .to_owned(),
            network
                .dhcp
                .as_ref()
                .map_or_else(|| "-".to_owned(), |dhcp| dhcp.range.value.clone()),
            socket.clone().unwrap_or_else(|| "-".to_owned()),
            match (&socket, tagged) {
                (None, _) => "-",
                (Some(_), true) => "tagged",
                (Some(_), false) => "untagged",
            }
            .to_owned(),
            network
                .range
                .as_ref()
                .map_or_else(|| "-".to_owned(), |range| range.value.clone()),
            network
                .priority
                .as_ref()
                .filter(|_| network.is_way_out())
                .map_or_else(|| "-".to_owned(), |priority| priority.value.to_string()),
        ];
        let escaped = fields.map(|field| escape(&field));
        out.push_str(&NETWORKS.write(escaped.each_ref().map(String::as_str))?);
        out.push('\n');
    }
    Ok(out)
}

/// The networks file's columns, in their order (docs/boot/testd.md, "The
/// networks beside it"): the one form [`networks`] writes it by and every
/// reader -- [`Network::all`], `atomos test` -- reads it by. Every column
/// is written, `-` where a network has none of it.
pub const NETWORKS: atomos_tsv::Form<10> = atomos_tsv::Form::new([
    "name",
    "role",
    "address",
    "vlan",
    "internet",
    "range",
    "socket",
    "tagging",
    "own range",
    "priority",
]);

/// A network, a row of the networks file ([`NETWORKS`]): its line and its
/// columns, each as written -- escaped, as the claims' fields are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Network<'t> {
    /// Its line, counting from one.
    pub line: usize,
    /// Its name.
    pub name: &'t str,
    /// `provider` or `consumer`.
    pub role: &'t str,
    /// `dhcp`, `pppoe`, or an address with its prefix.
    pub address: &'t str,
    /// Its VLAN id, or `-`.
    pub vlan: &'t str,
    /// What the internet is to it: `exposed`, `outbound` or `-` (Q-330).
    pub internet: &'t str,
    /// The range it hands out, or `-`.
    pub range: &'t str,
    /// The socket it is bound to, or `-`.
    pub socket: &'t str,
    /// `tagged`, `untagged` or `-`.
    pub tagging: &'t str,
    /// Its own range, where somebody else hands it an address out of one,
    /// or `-`.
    pub own_range: &'t str,
    /// Its place among several ways out (Q-272), or `-`.
    pub priority: &'t str,
}

impl<'t> Network<'t> {
    /// Its columns, in [`NETWORKS`]' order, each as written: what
    /// [`NETWORKS`] writes its line from again.
    #[must_use]
    pub fn columns(&self) -> [&'t str; 10] {
        [
            self.name,
            self.role,
            self.address,
            self.vlan,
            self.internet,
            self.range,
            self.socket,
            self.tagging,
            self.own_range,
            self.priority,
        ]
    }

    /// Every network of the networks file `text`, in its order.
    ///
    /// # Errors
    ///
    /// [`Error::Network`], for the first line that is no row of
    /// [`NETWORKS`], by its number.
    pub fn all(text: &'t str) -> Result<Vec<Self>, Error> {
        NETWORKS
            .rows(text)
            .map(|row| -> Result<Self, Error> {
                let row = row?;
                let [
                    name,
                    role,
                    address,
                    vlan,
                    internet,
                    range,
                    socket,
                    tagging,
                    own_range,
                    priority,
                ] = row.values;
                Ok(Self {
                    line: row.line,
                    name,
                    role,
                    address,
                    vlan,
                    internet,
                    range,
                    socket,
                    tagging,
                    own_range,
                    priority,
                })
            })
            .collect()
    }
}

/// A network as an image's networks file says it is bound: what `atomos
/// test` reads back out of an image it is handed, to give the machine the
/// cards its bindings look for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    /// The network's name.
    pub network: String,
    /// The socket it is bound to, as the settings name it, where the image
    /// says.
    pub socket: Option<String>,
    /// Whether it arrives on that socket tagged with its VLAN id.
    pub tagged: bool,
}

/// Why a file the image carries does not read back: the line, counted from
/// one, and what is wrong with it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A networks line that is no row of [`NETWORKS`]: a column missing,
    /// empty or one too many.
    #[error(transparent)]
    Network(#[from] atomos_tsv::Refused),
    /// A networks line whose eighth field says neither way.
    #[error("line {line}: {said:?} is neither tagged, untagged nor -")]
    Tagging {
        /// The line.
        line: usize,
        /// What the field says.
        said: String,
    },
    /// A field that is no number of the kind it is.
    #[error("line {line}: {field:?} is no {what}")]
    Unnumbered {
        /// The line.
        line: usize,
        /// The field.
        field: String,
        /// What it would be: a port, a status, a partition's size or a
        /// count of nanoseconds.
        what: &'static str,
    },
    /// A domain's keeper of no protocol there is.
    #[error("line {line}: {protocol:?} is no protocol a domain is kept by")]
    Protocol {
        /// The line.
        line: usize,
        /// What it says.
        protocol: String,
    },
    /// A DNS threat feed there is none of.
    #[error("line {line}: {word:?} is no DNS threat feed")]
    Feed {
        /// The line.
        line: usize,
        /// What it says.
        word: String,
    },
    /// A `telemetry` line whose second field is neither `metrics` nor `-`.
    #[error("line {line}: a receiver shipped {word:?}, neither `metrics` nor `-`")]
    Metered {
        /// The line.
        line: usize,
        /// What it says.
        word: String,
    },
    /// A place that is no origin as the claims say one (docs/boot/testd.md,
    /// "origin"): what a refusal of the line would name.
    #[error("line {line}: {said:?} is no place a configuration names, {why}")]
    Unplaced {
        /// The line.
        line: usize,
        /// What it says.
        said: String,
        /// Why `Origin`'s reader refuses it.
        why: super::Unsaid,
    },
    /// A vault that opens in no way a test can hand it.
    #[error("line {line}: a vault that opens by {way:?}, which no test hands it")]
    Vault {
        /// The line.
        line: usize,
        /// How it says it opens.
        way: String,
    },
    /// A world line of no kind there is, or with another number of fields
    /// than its kind has.
    #[error(transparent)]
    World(#[from] atomos_test_world::Error),
    /// A mount found by neither a label nor a UUID.
    #[error("line {line}: a mount found by neither `label` nor `uuid`")]
    FoundBy {
        /// The line.
        line: usize,
    },
    /// A second line of a kind a world has once at most.
    #[error("line {line}: a second `{kind}` line, and a world has one at most")]
    Again {
        /// The line.
        line: usize,
        /// The kind's word.
        kind: &'static str,
    },
}

/// The networks file, as [`networks`] writes it, read back for each
/// network's binding.
///
/// # Errors
///
/// [`Error`] for a line that is no row of [`NETWORKS`], or whose tagging
/// says neither `tagged`, `untagged` nor `-`.
pub fn bindings(text: &str) -> Result<Vec<Binding>, Error> {
    Network::all(text)?
        .into_iter()
        .map(|network| {
            let tagged = match unescape(network.tagging).as_str() {
                "tagged" => true,
                "untagged" | "-" => false,
                other => {
                    return Err(Error::Tagging {
                        line: network.line,
                        said: other.to_owned(),
                    });
                }
            };
            let socket = unescape(network.socket);
            Ok(Binding {
                network: unescape(network.name),
                socket: (socket != "-").then_some(socket),
                tagged,
            })
        })
        .collect()
}

/// The breakers of these claims, as a test image carries them for the
/// daemon's breaking run (Q-230): a line for each claim whose breaker is its
/// module's -- its id, `commands`, the script that breaks it and the one that
/// mends it; whose breaker stops units -- its id, `stopped` or, the units
/// that require them left running, `stopped-alone`, the units a space apart,
/// and the script run once they are held and stopped and the one run before
/// they are started again, each empty where there is none; or
/// `wireguard-peer-removed` or `wireguard-preshared-changed`, the device and
/// the peer's key; or `refusing`, the module's scripts -- each with the
/// outcome its fault makes of the claim after that (M3.226), and, where its
/// breaking takes this server's voter of its cluster, `voter` after it
/// (decision 0148, amended 2026-12-26) -- or the outcome, then the refusal of
/// `AppArmor`'s the break provokes, its profile, operation and name or `-`
/// (roadmap M4.97); or, for a claim that has none, its id, `unbreakable`, and
/// why. A claim broken as its kind is broken is on no line: the daemon knows
/// how.
#[must_use]
pub fn breakers(expectations: &[Expectation]) -> String {
    let mut out = String::new();
    for expectation in expectations {
        let id = expectation.id.as_str();
        let fields = match &expectation.breaker {
            Breaker::OfItsKind => continue,
            Breaker::Commands {
                breaks,
                mends,
                outcome,
            } => commands(id, breaks, mends, *outcome),
            Breaker::Stopped(stopped) => units_stopped(id, stopped),
            Breaker::WireguardPeerRemoved {
                device,
                key,
                outcome,
            } => [
                id,
                "wireguard-peer-removed",
                device.as_str(),
                key.as_str(),
                outcome.word(),
            ]
            .map(str::to_owned)
            .to_vec(),
            Breaker::WireguardPresharedChanged {
                device,
                key,
                outcome,
            } => [
                id,
                "wireguard-preshared-changed",
                device.as_str(),
                key.as_str(),
                outcome.word(),
            ]
            .map(str::to_owned)
            .to_vec(),
            Breaker::TakesAVoter(guarded) => {
                let mut fields = match guarded {
                    Guarded::Commands {
                        breaks,
                        mends,
                        outcome,
                    } => commands(id, breaks, mends, *outcome),
                    Guarded::Stopped(stopped) => units_stopped(id, stopped),
                };
                fields.push(Takes::Voter.word().to_owned());
                fields
            }
            Breaker::Refusing {
                breaks,
                mends,
                outcome,
                provoked,
            } => {
                let [enforcer, wall, object] = provoked.fields();
                [
                    id,
                    "refusing",
                    breaks,
                    mends,
                    outcome.word(),
                    enforcer,
                    wall,
                    object,
                ]
                .map(str::to_owned)
                .to_vec()
            }
            Breaker::Unbreakable(_, why) => {
                vec![id.to_owned(), "unbreakable".to_owned(), (*why).to_owned()]
            }
        };
        out.push_str(
            &fields
                .iter()
                .map(|field| escape(field))
                .collect::<Vec<_>>()
                .join("\t"),
        );
        out.push('\n');
    }
    out
}

/// A breakers line's fields of a claim `id` its module's scripts break and
/// mend, the fault they plant making `outcome` of it.
fn commands(id: &str, breaks: &str, mends: &str, outcome: Outcome) -> Vec<String> {
    [id, "commands", breaks, mends, outcome.word()]
        .map(str::to_owned)
        .to_vec()
}

/// A breakers line's fields of a claim `id` untrue while the units of
/// `stopped` are held stopped.
fn units_stopped(id: &str, stopped: &Stopped) -> Vec<String> {
    vec![
        id.to_owned(),
        match stopped.stop {
            Stop::WithWhatRequiresThem => "stopped",
            Stop::Alone => "stopped-alone",
        }
        .to_owned(),
        stopped.units.join(" "),
        stopped.breaks.clone().unwrap_or_default(),
        stopped.mends.clone().unwrap_or_default(),
        stopped.outcome.word().to_owned(),
    ]
}

/// One line of a file the daemon reads: its fields, each escaped, apart by
/// tabs.
fn line(out: &mut String, fields: &[&str]) {
    out.push_str(
        &fields
            .iter()
            .map(|field| escape(field))
            .collect::<Vec<_>>()
            .join("\t"),
    );
    out.push('\n');
}

#[cfg(test)]
mod tests;
