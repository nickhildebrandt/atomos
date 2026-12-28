// SPDX-License-Identifier: Apache-2.0

//! The claims, as the daemon that answers them reads them.
//!
//! One line per claim, tab-separated, escaped so that a parser needs no state
//! beyond "the last character was a backslash". The format is written down in
//! [`docs/boot/testd.md`](../../../../../docs/boot/testd.md) and **that document
//! is the specification**: the daemon has its own parser, because §5 says the
//! programs that run on the target depend on nothing from the build side, so
//! the two halves cannot share a type.
//!
//! Which means the two halves are tested against the document rather than
//! against each other. A round trip between them would prove only that this
//! agrees with itself.

use std::num::NonZeroU8;

use atomos_test_world::breakers;
use atomos_test_world::networks as declared;
use atomos_tsv::escape;

use super::{Breaker, Check, Expectation, Guarded, LeaseAside, Level, Outcome, Stop, Stopped};
use crate::schema::Config;
use crate::schema::firewall::Port;
use crate::schema::networks::{Addressing, Internet, Role, parse_cidr, parse_range};

pub use world::{
    Fed, Fixture, Floor, Keeper, METERED, Members, Page, Partition, Provider, Pulling, Radio,
    Resolver, Tunnel, World, world, world_read,
};

mod world;

/// Every claim, as the file the daemon reads.
#[must_use]
pub fn write(claims: &[Expectation]) -> String {
    let mut out = String::with_capacity(claims.len() * 96);
    for claim in claims {
        let mut fields = vec![
            claim.id.clone(),
            level(claim.level).to_owned(),
            claim.origin.to_string(),
        ];
        fields.extend(check(&claim.check));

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
/// Written from each network's values by the file's one form,
/// [`atomos_test_world::networks`], which every reader reads it by.
///
/// # Errors
///
/// [`Unwritten`]: a value of a network's that no row of the file holds --
/// which the configuration's own rules refuse before -- or a name no row
/// can be written with.
pub fn networks(config: &Config) -> Result<String, Unwritten> {
    let mut rows = Vec::new();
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
        rows.push(declared::Network {
            name: name.to_owned(),
            role: match network.role.value {
                Role::Provider => declared::Role::Provider,
                Role::Consumer => declared::Role::Consumer,
            },
            address: match network.address.value {
                Addressing::Dhcp => declared::Address::Dhcp,
                Addressing::Pppoe => declared::Address::Pppoe,
                Addressing::Fixed(fixed) => declared::Address::Fixed(held(
                    declared::Prefixed::new(fixed.host(), fixed.prefix()),
                    (name, "address"),
                    &fixed,
                )?),
            },
            vlan: network
                .vlan
                .as_ref()
                .map(|vlan| held(declared::Vlan::new(vlan.value), (name, "vlan"), &vlan.value))
                .transpose()?,
            internet: match network.internet() {
                Internet::None => declared::Internet::None,
                Internet::Outbound => declared::Internet::Outbound,
                Internet::Exposed => declared::Internet::Exposed,
            },
            range: network
                .dhcp
                .as_ref()
                .map(|dhcp| {
                    let range = parse_range(&dhcp.range.value)
                        .and_then(|(first, last)| declared::Pool::new(first.into(), last.into()));
                    held(range, (name, "dhcp.range"), &dhcp.range.value)
                })
                .transpose()?,
            socket: socket
                .map(|socket| {
                    let bound = declared::Socket::new(socket.clone(), tagged);
                    held(bound, (name, "socket"), &socket)
                })
                .transpose()?,
            own_range: network
                .range
                .as_ref()
                .map(|range| {
                    let subnet = parse_cidr(&range.value)
                        .and_then(|range| declared::Subnet::new(range.host(), range.prefix()));
                    held(subnet, (name, "range"), &range.value)
                })
                .transpose()?,
            priority: network
                .priority
                .as_ref()
                .filter(|_| network.is_way_out())
                .map(|priority| {
                    let place = NonZeroU8::new(priority.value);
                    held(place, (name, "priority"), &priority.value)
                })
                .transpose()?,
        });
    }
    declared::written(&rows).map_err(Unwritten::Row)
}

/// `value`, the network's field `at` -- the network's name and the field's
/// -- as the networks file holds it; or, where it holds none, the refusal
/// of what the configuration says there, `said`.
fn held<T>(
    value: Option<T>,
    (network, field): (&str, &'static str),
    said: &dyn std::fmt::Display,
) -> Result<T, Unwritten> {
    value.ok_or_else(|| Unwritten::Value {
        network: network.to_owned(),
        field,
        said: said.to_string(),
    })
}

/// Why a configuration's networks are no networks file.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unwritten {
    /// A value of a network's that no row of the file holds.
    #[error(
        "the network {network:?} says {said:?} in `networks.{field}`, which no networks file \
         holds"
    )]
    Value {
        /// The network's name.
        network: String,
        /// The field, below `networks`.
        field: &'static str,
        /// What it says.
        said: String,
    },
    /// A network whose row cannot be written: a name empty, or beginning
    /// with `#`.
    #[error(transparent)]
    Row(#[from] atomos_tsv::Unwritable),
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
    /// A networks line that is no network ([`declared::Network::read`]):
    /// a column missing, empty or one too many, or one that says no value
    /// of its kind.
    #[error(transparent)]
    Network(#[from] declared::Error),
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
/// [`Error`] for a line that is no network ([`declared::Network::read`]).
pub fn bindings(text: &str) -> Result<Vec<Binding>, Error> {
    Ok(declared::Network::read(text)?
        .into_iter()
        .map(|network| Binding {
            socket: network
                .socket
                .as_ref()
                .map(|socket| socket.name().to_owned()),
            tagged: network.socket.is_some_and(|socket| socket.tagged()),
            network: network.name,
        })
        .collect())
}

/// The breakers of these claims, as a test image carries them for the
/// daemon's breaking run (Q-230): a line for each claim whose breaker is its
/// module's -- its id, `commands`, the script that breaks it and the one
/// that mends it; whose breaker stops units -- its id, `stopped` or, the
/// units that require them left running, `stopped-alone`, the units a space
/// apart, and the script run once they are held and stopped and the one run
/// before they are started again, each empty where there is none; or
/// `wireguard-peer-removed`, the device and the peer's key; or `refusing`,
/// the module's scripts -- each with the outcome its fault makes of the
/// claim after that (M3.226), and, where its breaking takes this server's
/// voter of its cluster, `voter` after it (decision 0148, amended
/// 2026-12-26) -- or the outcome, then the refusal of `AppArmor`'s the break
/// provokes, its profile, operation and name or `-` (roadmap M4.97); or, for
/// a claim that has none, its id, `unbreakable`, and why. A claim broken as
/// its kind is broken is on no line: the daemon knows how. Written by the
/// file's one form, [`atomos_test_world::breakers`], which the daemon reads
/// it by.
#[must_use]
pub fn breakers(expectations: &[Expectation]) -> String {
    let lines: Vec<breakers::Line> = expectations
        .iter()
        .filter_map(|expectation| {
            let breaker = match &expectation.breaker {
                Breaker::OfItsKind => return None,
                Breaker::Commands {
                    breaks,
                    mends,
                    outcome,
                } => module(commands(breaks, mends), *outcome, false),
                Breaker::Stopped(stopped) => module(units_stopped(stopped), stopped.outcome, false),
                Breaker::WireguardPeerRemoved {
                    device,
                    key,
                    outcome,
                } => module(
                    breakers::Module::WireguardPeer {
                        device: device.clone(),
                        key: key.clone(),
                    },
                    *outcome,
                    false,
                ),
                Breaker::TakesAVoter(Guarded::Commands {
                    breaks,
                    mends,
                    outcome,
                }) => module(commands(breaks, mends), *outcome, true),
                Breaker::TakesAVoter(Guarded::Stopped(stopped)) => {
                    module(units_stopped(stopped), stopped.outcome, true)
                }
                Breaker::Refusing {
                    breaks,
                    mends,
                    outcome,
                    provoked,
                } => breakers::Breaker::Refusing {
                    breaks: breaks.clone(),
                    mends: mends.clone(),
                    outcome: *outcome,
                    provoked: provoked.clone(),
                },
                Breaker::Unbreakable(_, why) => breakers::Breaker::Unbreakable((*why).to_owned()),
            };
            Some(breakers::Line {
                id: expectation.id.clone(),
                breaker,
            })
        })
        .collect();
    breakers::written(&lines)
}

/// A breaker of a module's, its fault making `outcome` of the claim, taking
/// this server's voter where `voter`.
fn module(module: breakers::Module, outcome: Outcome, voter: bool) -> breakers::Breaker {
    breakers::Breaker::Module {
        module,
        outcome,
        voter,
    }
}

/// The breaker of a claim its module's scripts break and mend.
fn commands(breaks: &str, mends: &str) -> breakers::Module {
    breakers::Module::Commands {
        breaks: breaks.to_owned(),
        mends: mends.to_owned(),
    }
}

/// The breaker of a claim untrue while the units of `stopped` are held
/// stopped.
fn units_stopped(stopped: &Stopped) -> breakers::Module {
    breakers::Module::Stopped {
        stop: match stopped.stop {
            Stop::WithWhatRequiresThem => breakers::Stop::WithWhatRequiresThem,
            Stop::Alone => breakers::Stop::Alone,
        },
        units: stopped.units.clone(),
        breaks: stopped.breaks.clone(),
        mends: stopped.mends.clone(),
    }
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

/// How much passing it proves, as one digit.
fn level(level: Level) -> &'static str {
    match level {
        Level::One => "1",
        Level::Two => "2",
        Level::Three => "3",
        Level::Four => "4",
    }
}

/// The word a claim about room says its bound by: `at-least` the bytes, or
/// `less-than` them.
fn bound(at_least: bool) -> &'static str {
    if at_least { "at-least" } else { "less-than" }
}

/// Names joined by commas, as one field says them; `-` for none.
fn joined_or_none(names: &[String]) -> String {
    if names.is_empty() {
        "-".to_owned()
    } else {
        names.join(",")
    }
}

/// A claim's kind and its fields, as the file the daemon reads writes them
/// (unescaped): what the surface's coverage reads a check's words from.
pub(crate) fn fields(of: &Check) -> Vec<String> {
    check(of)
}

/// The kind and its fields.
///
/// Exhaustive on purpose: a check added to the enumeration and not here is a
/// compile error rather than a claim that quietly stops being written.
#[expect(
    clippy::too_many_lines,
    reason = "the format's writer: one arm per kind, exhaustive, so that a kind added and not written here is a compile error"
)]
fn check(check: &Check) -> Vec<String> {
    let two = |kind: &str, first: &str, second: &str| {
        vec![kind.to_owned(), first.to_owned(), second.to_owned()]
    };
    let three = |kind: &str, first: &str, second: &str, third: &str| {
        [kind, first, second, third].map(str::to_owned).to_vec()
    };

    match check {
        Check::FileEquals { path, content } => two("file-equals", path, content),
        Check::FileContains { path, needle } => two("file-contains", path, needle),
        Check::KernelSetting { name, value, held } => two(
            &either(*held, "kernel-setting", "kernel-setting-not"),
            name,
            value,
        ),
        Check::MountOption {
            point,
            kind,
            option,
        } => three("mount-option", point, kind, option),
        // Four fields a row: its place, its reach, its type or `-` for
        // any, and its options apart by commas or `-` for none.
        Check::MountsHeld { rows } => std::iter::once("mounts-held".to_owned())
            .chain(rows.iter().flat_map(|row| {
                [
                    row.place.to_owned(),
                    row.reach.word().to_owned(),
                    row.kind.unwrap_or("-").to_owned(),
                    if row.options.is_empty() {
                        "-".to_owned()
                    } else {
                        row.options.join(",")
                    },
                ]
            }))
            .collect(),
        Check::NothingRaised { place } => vec!["nothing-raised".to_owned(), place.clone()],
        Check::MemoryAvailable { bytes, at_least } => {
            two("memory-available", &bytes.to_string(), bound(*at_least))
        }
        Check::SpaceAvailable {
            path,
            bytes,
            at_least,
        } => three(
            "space-available",
            path,
            &bytes.to_string(),
            bound(*at_least),
        ),
        Check::ArcLimits { share } => vec!["arc-limits".to_owned(), share.to_string()],
        Check::SymlinkTargetEndsWith { path, suffix } => two("symlink-ends-with", path, suffix),
        Check::PathIs { path, kind } => two("path-is", path, kind.word()),
        Check::FileMode { path, bits } => two("file-mode", path, &format!("{bits:o}")),
        Check::FileOwner { path, owner } => two("file-owner", path, owner),
        Check::FileAcl { path, entry } => two("file-acl", path, entry),
        Check::FileGroup { path, group } => two("file-group", path, group),
        Check::PasswordLocked { account } => vec!["password-locked".to_owned(), account.clone()],
        Check::NoPrivateKeyMaterial { root, own } => listed("no-private-keys", Some(root), own),
        Check::Unbuilt { why, claim } => {
            let mut fields = vec!["unbuilt".to_owned(), why.clone()];
            fields.extend(self::check(claim));
            fields
        }
        Check::Provoking { provoked, claim } => {
            let mut fields = vec!["provoking".to_owned()];
            fields.extend(provoked.fields().map(str::to_owned));
            fields.extend(self::check(claim));
            fields
        }
        Check::OnceStarted {
            unit,
            within,
            claim,
        } => {
            let mut fields = vec![
                atomos_test_world::patience::ONCE_STARTED.to_owned(),
                unit.clone(),
                within.to_string(),
            ];
            fields.extend(self::check(claim));
            fields
        }
        Check::NoLogFiles { root, excused } => listed("no-log-files", Some(root), excused),
        Check::WritesDeclared { declared } => listed("writes-declared", None, declared),
        Check::TimeZoneIs { zone } => vec!["timezone".to_owned(), zone.clone()],
        Check::ConsoleKeymapIs { layout } => vec!["keymap".to_owned(), layout.clone()],
        Check::MachineIdKept => vec!["machine-id-kept".to_owned()],
        Check::DevicesTranslated => vec!["devices-translated".to_owned()],
        Check::SocketsAttributed { tunnels } => std::iter::once("sockets-attributed".to_owned())
            .chain(
                tunnels
                    .iter()
                    .flat_map(|(tunnel, port)| [tunnel.clone(), port.to_string()]),
            )
            .collect(),
        Check::ListenersDeclared { networks } => std::iter::once("listeners-declared".to_owned())
            .chain(networks.iter().flat_map(|(network, role, ports)| {
                let ports = if ports.is_empty() {
                    "-".to_owned()
                } else {
                    ports
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                };
                let role = match role {
                    Role::Provider => "provider",
                    Role::Consumer => "consumer",
                };
                [network.clone(), role.to_owned(), ports]
            }))
            .collect(),
        Check::UnitActive { unit } => vec!["unit-active".to_owned(), unit.clone()],
        Check::UnitInactive { unit } => vec!["unit-inactive".to_owned(), unit.clone()],
        Check::UnitSteady { unit } => vec!["unit-steady".to_owned(), unit.clone()],
        Check::UnitListens {
            unit,
            port,
            declared,
        } => three("unit-listens", unit, &port.written(), declared),
        Check::UdfMountedReadOnly { directory } => {
            vec!["udf-read-only".to_owned(), directory.clone()]
        }
        Check::Apart { network } => vec!["apart".to_owned(), network.clone()],
        Check::NeighbourTold {
            link,
            network,
            told,
        } => two(
            &either(*told, "neighbour-told", "neighbour-untold"),
            link,
            network,
        ),
        // From the prober's own hardware addresses: the last asks, the
        // first holds the name before it where it is to be held.
        Check::NameRefused {
            network,
            name,
            asking,
            holder: Some(holder),
        } => vec![
            "name-held".to_owned(),
            network.clone(),
            name.clone(),
            holder.clone(),
            asking.clone(),
        ],
        Check::NameRefused {
            network,
            name,
            asking,
            holder: None,
        } => three("name-refused", network, name, asking),
        Check::NamesReloaded {
            network,
            name,
            asking,
        } => three(super::NAMES_RELOADED, network, name, asking),
        Check::WiresEncrypted(declared) => {
            vec!["wires-encrypted".to_owned(), declared.written()]
        }
        Check::CommandOutputContains { argv, needle } => {
            listed("command-contains", Some(needle), argv)
        }
        Check::CommandOutputExcludes { argv, needle } => {
            listed("command-excludes", Some(needle), argv)
        }
        Check::CommandSucceeds { argv } => listed("command-succeeds", None, argv),
        // What it takes first, then its command.
        Check::Attack { takes, argv } => listed(
            atomos_test_world::answer::ATTACK,
            Some(&takes.word().to_owned()),
            argv,
        ),
        Check::CommandRefused { argv, needle } => listed("command-refused", Some(needle), argv),
        Check::NothingRefused => vec!["nothing-refused".to_owned()],
        Check::ProfileEnforced { profile } => {
            vec!["profile-enforced".to_owned(), profile.clone()]
        }
        Check::PortReachableFrom { network, on, port } => {
            three("port-open", network, &port.written(), on)
        }
        Check::PortNotReachableFrom { network, on, port } => {
            three("port-closed", network, &port.written(), on)
        }
        Check::RoutesFrom { from, to } => across("routes", from, to, None),
        Check::ForwardsPort { from, to, port } => across("forwards-port", from, to, Some(*port)),
        Check::DoesNotRouteFrom { from, to, port } => across("no-route", from, to, *port),
        Check::Echoed { from, to, answered } => {
            two(&either(*answered, "echoed", "not-echoed"), from, to)
        }
        Check::EchoAnswered { network, answered } => {
            vec![
                either(*answered, "echo-answered", "echo-unanswered"),
                network.clone(),
            ]
        }
        Check::Synproxied {
            network,
            port,
            scale,
        } => three("synproxied", network, &port.written(), &scale.to_string()),
        Check::WindowScaled {
            network,
            port,
            scale,
        } => three(
            "window-scaled",
            network,
            &port.written(),
            &scale.to_string(),
        ),
        Check::Unspoofed {
            network,
            forged,
            port,
        } => three("unspoofed", network, forged, &port.written()),
        Check::BogonRefused { network, port } => two("bogon-refused", network, &port.written()),
        Check::Proven { network, port } => two("proven", network, &port.written()),
        Check::IngressVerdicts => vec!["xdp-verdicts".to_owned()],
        Check::IngressAttached { interface } => vec!["xdp-attached".to_owned(), interface.clone()],
        Check::IngressJudged {
            interface,
            number,
            vlan,
        } => three(
            "xdp-judged",
            interface,
            &number.to_string(),
            &vlan.to_string(),
        ),
        Check::IngressUncarried { interface, vlan } => {
            two("xdp-uncarried", interface, &vlan.to_string())
        }
        Check::IngressServed { interface } => vec!["xdp-served".to_owned(), interface.clone()],
        Check::DhcpRestarted {
            interface,
            taking_down,
            bringing_up,
            stopping,
            starting,
            beside,
        } => [
            "dhcp-restarted",
            interface,
            taking_down,
            bringing_up,
            stopping,
            starting,
            &beside.network,
            &beside.address,
            &beside.stopping,
            &beside.starting,
        ]
        .map(str::to_owned)
        .to_vec(),
        Check::IngressLatePort {
            interface,
            networks,
        } => listed("xdp-late-port", Some(interface), networks),
        Check::IngressVlanRemade {
            interface,
            remaking,
        } => two("xdp-vlan-remade", interface, remaking),
        Check::IngressPrivilegeUnheld => vec!["bpf-unheld".to_owned()],
        Check::PoolServiceRuns { pool, service } => two("pool-service-runs", pool, service),
        Check::HardwareSeen { unit, record } => two("hardware-seen", unit, record),
        Check::MemoryPeak {
            unit,
            subgroup,
            most,
        } => match subgroup {
            Some(subgroup) => three("memory-peak", unit, &most.to_string(), subgroup),
            None => two("memory-peak", unit, &most.to_string()),
        },
        Check::RunWatched { unit, micros } => two("run-watched", unit, &micros.to_string()),
        Check::PodsTasks {
            member,
            group,
            pod_parts,
            k3s_parts,
            k3s_alone,
            k3s_per_pod,
            most_pods,
            task_bytes,
        } => ["pods-tasks".to_owned(), member.clone(), group.clone()]
            .into_iter()
            .chain(
                [
                    pod_parts,
                    k3s_parts,
                    k3s_alone,
                    k3s_per_pod,
                    most_pods,
                    task_bytes,
                ]
                .map(u64::to_string),
            )
            .collect(),
        Check::DhcpFloodWithstood { network, flood } => {
            two("dhcp-flood-withstood", network, flood.written())
        }
        Check::DhcpAlone { from, served } => two("dhcp-alone", from, served),
        // What is announced, `-` where nothing is: never a port, so that
        // no announcement is read as none.
        Check::Reflected {
            protocol,
            announcer,
            listener,
            seen,
            unseen,
        } => {
            let written = |announced: &Option<super::Announced>| {
                announced
                    .as_ref()
                    .map_or_else(|| "-".to_owned(), super::Announced::written)
            };
            vec![
                "reflected".to_owned(),
                protocol.written().to_owned(),
                announcer.clone(),
                listener.clone(),
                written(seen),
                written(unseen),
            ]
        }
        Check::ReflectedUnderFlood {
            announcer,
            listener,
            announced,
        } => three(
            "reflected-under-flood",
            announcer,
            listener,
            &announced.written(),
        ),
        Check::AnsweredAfar { network, port } => two("answered-afar", network, &port.written()),
        Check::ReachedApart { network, port } => two("reached-apart", network, &port.written()),
        Check::IsolationLeakSaid { network, provider } => {
            two("isolation-leak-said", network, provider)
        }
        Check::Resolves(asked) => resolving(asked),
        Check::ResolvedHere(asked) => looked_up(asked),
        Check::Page(asked) => paged(asked),
        Check::Certified(asked) => certifying(asked),
        Check::Logged(asked) => logged(asked),
        Check::Steps(roles) => std::iter::once(atomos_test_world::steps::STEPS)
            .chain(roles.iter().map(|role| role.word()))
            .map(str::to_owned)
            .collect(),
        Check::Act(super::Action::Restart(unit)) => {
            vec![atomos_test_world::steps::RESTART.to_owned(), unit.clone()]
        }
        Check::Act(super::Action::Disturb(word)) => {
            vec![atomos_test_world::steps::DISTURB.to_owned(), word.clone()]
        }
        Check::Act(super::Action::Upgrade(machine)) => {
            vec![
                atomos_test_world::steps::UPGRADE.to_owned(),
                machine.clone(),
            ]
        }
        Check::Clocked {
            network,
            on,
            answered,
        } => two(&either(*answered, "clocked", "not-clocked"), network, on),
        Check::Leased {
            network,
            within,
            answered,
        } => two(&either(*answered, "leased", "not-leased"), network, within),
        Check::Exposed {
            network,
            on,
            ports,
            answered,
        } => {
            let ports: Vec<String> = ports.iter().map(|port| port.written()).collect();
            let ports = if ports.is_empty() {
                "-".to_owned()
            } else {
                ports.join(",")
            };
            three(
                &either(*answered, "exposed", "exposed-not"),
                network,
                on,
                &ports,
            )
        }
        Check::Encrypted {
            network,
            on,
            port,
            answered,
        } => three(
            &either(*answered, "encrypted", "encrypted-not"),
            network,
            on,
            &port.written(),
        ),
        Check::Audited {
            network,
            on,
            target,
            answered,
        } => three(
            &either(*answered, "audited", "audited-not"),
            network,
            on,
            target,
        ),
        Check::SshAudited { network, on } => two("ssh-audited", network, on),
        Check::SshIdentified { network, on } => two("ssh-identified", network, on),
        Check::Latency {
            network,
            on,
            port,
            within,
            answered,
        } => vec![
            either(*answered, "latency", "latency-not"),
            network.clone(),
            on.clone(),
            port.written(),
            within.to_string(),
        ],
        Check::JoinedAs { network, peer, out } => {
            two(if *out { "joined-out" } else { "joined" }, network, peer)
        }
        Check::TlsAudited(server) => vec![
            "tls-audited".to_owned(),
            server.network.clone(),
            server.name.clone(),
            server.on.clone(),
            server.port.to_string(),
            server.speaks.written().to_owned(),
            either(server.excepted, "excepted", "strict"),
        ],
        Check::Kept { domain } => vec!["kept".to_owned(), domain.clone()],
        Check::LogsIn { network, account } => two("logs-in", network, account),
        Check::Greets {
            network,
            account,
            greeting,
        } => vec![
            "greets".to_owned(),
            network.clone(),
            account.clone(),
            greeting.clone(),
        ],
        Check::AnswersFor {
            network,
            address,
            answered,
        } => two(
            &either(*answered, "answers-for", "answers-not-for"),
            network,
            address,
        ),
        Check::WireguardListens {
            device,
            port,
            another,
        } => two("wireguard-listens", device, &port.to_string())
            .into_iter()
            .chain([another.to_string()])
            .collect(),
        Check::WireguardKeyed { device } => vec!["wireguard-keyed".to_owned(), device.clone()],
        Check::Routed { asked } => std::iter::once("routed".to_owned())
            .chain(asked.iter().flat_map(route_asked))
            .collect(),
        Check::SentRefused { link, destination } => vec![
            "sent-refused".to_owned(),
            link.clone(),
            destination.to_string(),
        ],
        Check::LeaseAside(LeaseAside {
            network,
            way_out,
            away,
            range,
            beside,
            served,
        }) => vec![
            "lease-aside".to_owned(),
            network.clone(),
            way_out.clone().unwrap_or_else(|| "-".to_owned()),
            away.to_string(),
            range.map_or_else(|| "-".to_owned(), |range| range.to_string()),
            joined_or_none(beside),
            joined_or_none(served),
        ],
        Check::WireguardPeer {
            device,
            key,
            exactly,
            allowed,
        } => {
            let mut fields = two("wireguard-peer", device, key.as_deref().unwrap_or("-"));
            fields.push(either(*exactly, "exactly", "among"));
            fields.extend(allowed.iter().cloned());
            fields
        }
        Check::FileMatchesSource { path, source } => two("file-matches-source", path, source),
        Check::FileModeFromSource { path, source } => two("mode-from-source", path, source),
        Check::TreeMatchesSource {
            path,
            source,
            dot_files,
        } => {
            let mut fields = two("tree-matches-source", path, source);
            fields.push(either(*dot_files, "dotfiles", "no-dotfiles"));
            fields
        }
        Check::ArtefactExists { kind } => vec!["artefact".to_owned(), kind.clone()],
        Check::ClockAnswers { address } => vec!["ntp-answers".to_owned(), address.clone()],
        Check::AnswersAnew { name, answer } => two("answers-anew", name, answer),
        Check::NtsServed {
            network,
            name,
            port,
        } => vec![
            "nts-time".to_owned(),
            network.clone(),
            name.clone(),
            port.to_string(),
        ],
        Check::DefaultApplication { media_type, entry } => two(
            "default-application",
            media_type,
            entry.as_deref().unwrap_or("-"),
        ),
        Check::ManualPage { path } => vec!["manual-page".to_owned(), path.clone()],
        Check::FontScripts { directory } => vec!["font-scripts".to_owned(), directory.clone()],
        Check::Translated {
            domain,
            release,
            locale,
            messages,
        } => {
            let mut fields = vec![
                "translated".to_owned(),
                domain.clone(),
                release.clone(),
                locale.clone(),
            ];
            for message in messages {
                fields.push(
                    message
                        .context
                        .clone()
                        .unwrap_or_else(|| super::toolkit::NO_CONTEXT.to_owned()),
                );
                fields.push(message.identifier.clone());
                fields.push(message.sha256.clone());
            }
            fields
        }
    }
}

/// A name asked for from a network: the kind, the network, the network
/// whose address is asked, the name, the address or `-`, and whether the
/// answer is to be authenticated.
fn resolving(asked: &super::NameFrom) -> Vec<String> {
    vec![
        either(asked.answered, "resolves", "resolves-not"),
        asked.network.clone(),
        asked.on.clone(),
        asked.name.clone(),
        asked.address.clone().unwrap_or_else(|| "-".to_owned()),
        either(asked.dnssec, "dnssec", "plain"),
    ]
}

/// A name asked as a program of this machine asks it: `resolved-here`, the
/// name and the addresses one of which is to answer it, comma-separated --
/// or `resolved-over-tls`, the resolver's address and the name its
/// certificate is to prove before them.
fn looked_up(asked: &super::Lookup) -> Vec<String> {
    let mut fields = match &asked.of {
        super::Resolver::Told => vec!["resolved-here".to_owned()],
        super::Resolver::OverTls { address, name } => {
            vec![
                "resolved-over-tls".to_owned(),
                address.clone(),
                name.clone(),
            ]
        }
    };
    fields.push(asked.name.clone());
    fields.push(asked.among.join(","));
    fields
}

/// A route lookup's eight fields: the destination, the link it arrives on
/// and its source, its mark, the link it must leave by, its router, and
/// the table and the metric of the route that must answer -- each `-`
/// where the lookup says none.
fn route_asked(asked: &super::RouteAsked) -> [String; 8] {
    let none = || "-".to_owned();
    let (arriving, source) = asked.arriving.as_ref().map_or_else(
        || (none(), none()),
        |(link, source)| (link.clone(), source.to_string()),
    );
    let (table, metric) = asked.found.map_or_else(
        || (none(), none()),
        |(table, metric)| {
            (
                table.to_string(),
                metric.map_or_else(none, |metric| metric.to_string()),
            )
        },
    );
    [
        asked.destination.to_string(),
        arriving,
        source,
        asked.mark.map_or_else(none, |mark| mark.to_string()),
        asked.leaves.clone(),
        asked.via.map_or_else(none, |via| via.to_string()),
        table,
        metric,
    ]
}

/// A kind, a first field where it has one, and a list after them: a
/// command's words, the paths excused.
fn listed(kind: &str, first: Option<&String>, rest: &[String]) -> Vec<String> {
    let mut fields = vec![kind.to_owned()];
    fields.extend(first.cloned());
    fields.extend(rest.iter().cloned());
    fields
}

/// A certificate asked for from a network: the kind, the network, the
/// network whose address is asked, the name and the port -- and the
/// horizon in seconds, where it is held to one.
fn certifying(asked: &super::CertFrom) -> Vec<String> {
    let mut fields = vec![
        either(asked.answered, "tls", "tls-not"),
        asked.network.clone(),
        asked.on.clone(),
        asked.name.clone(),
        asked.port.to_string(),
    ];
    fields.extend(asked.valid_for.map(|seconds| seconds.to_string()));
    fields
}

/// A page asked for from a network: the kind -- `http`, or `http-node`
/// where a node of its answer is asked of -- the network, the network
/// whose address is asked, the URL, the status, the seconds it is given,
/// the method, the media type of its request and the file its content is
/// read from, each `-` where it carries none -- a word neither ever is --
/// and the content itself, always `-` here: `atomos test` fills it in, in
/// base64 (RFC 4648, section 4), for the prober alone ([`Body`]). Then what
/// it holds: the text, or the query and the value a node is, each where it
/// says one, last, so that none is mistaken for an empty one.
///
/// [`Body`]: super::Body
fn paged(asked: &super::PageFrom) -> Vec<String> {
    let (kind, held) = match &asked.holds {
        super::Holding::Status => ("http", Vec::new()),
        super::Holding::Text(text) => ("http", vec![text.clone()]),
        super::Holding::Node { path, value } => (
            "http-node",
            std::iter::once(path.clone()).chain(value.clone()).collect(),
        ),
    };
    let (media_type, from) = asked.body.as_ref().map_or_else(
        || ("-".to_owned(), "-".to_owned()),
        |body| (body.media_type.to_owned(), body.from.clone()),
    );
    let mut fields = vec![
        either(asked.answered, kind, &format!("{kind}-not")),
        asked.network.clone(),
        asked.on.clone(),
        asked.url.clone(),
        asked.status.to_string(),
        asked.seconds.to_string(),
        asked.method.clone(),
        media_type,
        from,
        "-".to_owned(),
    ];
    fields.extend(held);
    fields
}

/// A unit's lines asked of: the kind -- `journal`, or `journal-not` where
/// no such line is to be there -- the unit, the severity by its name and
/// the message's identifier, each `-` where the test names none, and the
/// text the line holds, where it says one, last.
fn logged(asked: &super::LoggedBy) -> Vec<String> {
    let mut fields = vec![
        either(asked.logged, "journal", "journal-not"),
        asked.unit.clone(),
        asked
            .severity
            .map_or_else(|| "-".to_owned(), |severity| severity.word().to_owned()),
        asked.message_id.clone().unwrap_or_else(|| "-".to_owned()),
    ];
    fields.extend(asked.contains.clone());
    fields
}

/// A flag, as the one of its two words it is written as.
fn either(flag: bool, yes: &str, no: &str) -> String {
    if flag { yes } else { no }.to_owned()
}

/// What crosses between two networks, and how: the two networks, and the
/// port where there is one.
fn across(kind: &str, from: &str, to: &str, port: Option<Port>) -> Vec<String> {
    let mut fields = vec![kind.to_owned(), from.to_owned(), to.to_owned()];
    fields.extend(port.map(Port::written));
    fields
}

#[cfg(test)]
mod tests;
