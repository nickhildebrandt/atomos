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

use atomos_test_world::{Kind, escape, unescape};

use super::{Breaker, Expectation, Takes};
use crate::schema::Config;
use crate::schema::networks::{Internet, Role};

pub use world::{
    Fed, Fixture, Floor, Keeper, Members, Page, Partition, Provider, Pulling, Radio, Resolver,
    Shown, StandIn, Tunnel, World, world_read,
};

mod world;

/// Every claim, as the file the daemon reads: a line each, as
/// [`atomos_test_world::claim::written`] writes it.
#[must_use]
pub fn write(claims: &[Expectation]) -> String {
    let mut out = String::with_capacity(claims.len() * 96);
    for claim in claims {
        let origin = match (claim.origin.line, claim.origin.column) {
            (Some(line), Some(column)) => format!(
                "{}{}:{line}:{column}",
                claim.origin.file(),
                claim.origin.field
            ),
            (Some(line), None) => format!("{}{}:{line}", claim.origin.file(), claim.origin.field),
            (None, _) => format!("{}:-", claim.origin.field),
        };
        out.push_str(&atomos_test_world::claim::written(
            &claim.id,
            claim.level,
            &origin,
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
#[must_use]
pub fn networks(config: &Config) -> String {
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
    /// A networks line of another number of fields than ten.
    #[error("line {line}: {count} fields, and a network is ten")]
    Fields {
        /// The line.
        line: usize,
        /// How many fields it has.
        count: usize,
    },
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
    /// A screen that shows nothing a module holds it for.
    #[error("line {line}: {word:?} is nothing a screen shows -- `kiosk` or `desktop`")]
    Screen {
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
/// [`Error`] for a line that is not ten fields, or whose eighth says
/// neither `tagged`, `untagged` nor `-`.
pub fn bindings(text: &str) -> Result<Vec<Binding>, Error> {
    text.lines()
        .enumerate()
        .map(|(index, line)| {
            let fields: Vec<String> = line.split('\t').map(unescape).collect();
            let [network, _, _, _, _, _, socket, tagged, _, _] = &fields[..] else {
                return Err(Error::Fields {
                    line: index + 1,
                    count: fields.len(),
                });
            };
            let tagged = match tagged.as_str() {
                "tagged" => true,
                "untagged" | "-" => false,
                other => {
                    return Err(Error::Tagging {
                        line: index + 1,
                        said: other.to_owned(),
                    });
                }
            };
            Ok(Binding {
                network: network.clone(),
                socket: (socket != "-").then(|| socket.clone()),
                tagged,
            })
        })
        .collect()
}

/// The breakers of these claims, as a test image carries them for the
/// daemon's breaking run (Q-230): a line for each claim whose breaker is its
/// module's -- its id, `commands`, the script that breaks it and the one that
/// mends it, and, where its breaking takes this server's voter of its
/// cluster, `voter` after them (decision 0148, amended 2026-12-26) -- or
/// that has none -- its id, `unbreakable`, and why. A claim broken as its
/// kind is broken is on no line: the daemon knows how.
#[must_use]
pub fn breakers(expectations: &[Expectation]) -> String {
    let mut out = String::new();
    for expectation in expectations {
        let fields = match &expectation.breaker {
            Breaker::OfItsKind => continue,
            Breaker::Commands { breaks, mends } => {
                vec![expectation.id.as_str(), "commands", breaks, mends]
            }
            Breaker::TakesAVoter { breaks, mends } => vec![
                expectation.id.as_str(),
                "commands",
                breaks,
                mends,
                Takes::Voter.word(),
            ],
            Breaker::Unbreakable(_, why) => vec![expectation.id.as_str(), "unbreakable", why],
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

/// What a configuration expects of the world beyond it: a line for each
/// resolver it forwards to, `resolver`, the address and the name it proves
/// over TLS or `-` where it is asked in the clear, which the prober stands
/// for beyond its way out; a line for each provider it dials,
/// `provider`, the network, the account and the vault entry its password is
/// in -- never the password -- which a test stands in front of the network
/// (Q-157); a line for each time server it keeps its clock from, where it has
/// a way to one, `clock` and its name or address, which the prober stands
/// for (Q-150); a line for each network of its own `WireGuard` makes, `tunnel`, its name, the
/// machine's address on it, the port it listens on, the address set aside
/// there for a device of the test's own or `-`, and -- where one is set
/// aside -- the tunnel's profile as the build bound the machine with it, or
/// `-`, which the world joins through
/// the tunnel and the prober stands on as a device does (Q-159), and which a
/// test image lets the test's own device in by (Q-251); for a domain kept by
/// `dyndns`, `dyndns`, the protocol, the server, the domain, the account or
/// the key's name, the vault entry the secret is in, and `address_from` or
/// `-`, which the prober stands for the provider of (Q-135) -- where the
/// program is built, which needs a vault opened at boot; for each DNS
/// threat feed it fetches, `feed`, its word and the vault entry abuse.ch's
/// key is in or `-`, which the world serves (decision 0089); for a machine a
/// backup hub pulls, `hub`, the hub's name and the machine's own, which a
/// test boots the hub beside (Q-454); for a machine that ships its journal, `telemetry`, the
/// receiver's address, which a test's own receiver stands at (roadmap
/// M7.5); for each name
/// an operator's test asks its resolver for, `name`, the name and the
/// address the test names or `-`, which the world has (Q-186); for each
/// page a test of the project asks it for over HTTPS, `page`, the host, the
/// port, the path, the status and the text the body holds or nothing, which
/// the prober serves so (M1.7) -- not one turned round, which nothing is to
/// answer so; for each file system it mounts, `mount`, `label` or `uuid` --
/// what it is found by -- the name, the subvolume or `-`, and the path,
/// which a test stands a blank disk in for (M3.24); for each pool of a
/// machine that is not virtual, `pool`, its name, how many disks it is and
/// the least bytes each member's partition is ([`Config::least_member`]),
/// which a test stands a marked disk of that size in for each of (Q-370,
/// Q-287); for a machine held to more than every machine is, `floor`, its
/// memory in bytes and the least bytes its `NVMe` disk holds or `0`
/// ([`crate::requirements::floor`], Q-513), which a test boots it on; for
/// each WLAN it joins, `radio`, the network, the name it is broadcast under and
/// the vault entry its passphrase is in -- never the passphrase -- which a
/// test stands for the access point of; for each module that holds a screen,
/// `screen` and what it shows, `kiosk` or `desktop`, which a test starts the
/// machine with a display adapter for; and, for a vault opened at boot, `vault` and how,
/// `hypervisor` or `passphrase`: what its hypervisor or a person at its
/// console hands it, which a test hands it instead (Q-170).
#[must_use]
pub fn world(config: &Config) -> String {
    let mut out = String::new();
    if let Some(dns) = config.forwards_to() {
        let proven = dns.value.proven_name();
        let proven = proven.as_ref().map_or("-", |name| name.value.as_str());
        for upstream in &dns.value.upstream {
            world_line(&mut out, Kind::Resolver, &[&upstream.value, proven]);
        }
    }
    for network in &config.networks {
        in_front(&mut out, network);
    }
    for server in crate::schema::time::reached(config).unwrap_or_default() {
        world_line(&mut out, Kind::Clock, &[server]);
    }
    for network in config
        .networks
        .iter()
        .filter(|network| config.is_tunnel(network))
    {
        let access = config
            .wireguard
            .iter()
            .find(|access| access.network.value == network.name.value);
        let port = access
            .map_or(
                crate::schema::wireguard::DEFAULT_PORT,
                crate::schema::wireguard::WireGuard::port_or_default,
            )
            .to_string();
        // The test's own device, as its claim has it: the world is a
        // section of every image, shipped ones too, so a shipped image
        // carries the profile here as well -- its peers' public keys and
        // addresses, which its claims carry already, and no key (decision
        // 0032).
        let device = access.and_then(|access| super::wireguard::the_tests_device(config, access));
        world_line(
            &mut out,
            Kind::Tunnel,
            &[
                &network.name.value,
                &network.address.value.to_string(),
                &port,
                device.as_ref().map_or("-", |device| device.aside.as_str()),
                device
                    .as_ref()
                    .and_then(|device| device.profile)
                    .unwrap_or("-"),
            ],
        );
    }
    kept_with(&mut out, config);
    fetched_by(&mut out, config);
    pulled_by(&mut out, config);
    shipped_to(&mut out, config);
    // The other members of its cluster (decision 0148).
    if let Some(cluster) = &config.cluster {
        for member in cluster.others(config.name.value.as_reference()) {
            world_line(&mut out, Kind::Member, &[&member.name]);
        }
    }
    for test in &config.tests {
        if let Some(name) = &test.resolves {
            let address = test
                .address
                .as_ref()
                .map_or("-", |address| address.value.as_str());
            world_line(&mut out, Kind::Name, &[&name.value, address]);
        }
    }
    placed_by_tests(&mut out, config);
    for (mount, found) in config
        .mounts
        .iter()
        .filter_map(|mount| Some((mount, mount.found()?)))
    {
        let (by, name) = match found {
            crate::schema::mounts::Found::Uuid(uuid) => ("uuid", uuid),
            crate::schema::mounts::Found::Label(label) => ("label", label),
        };
        let subvolume = mount
            .subvolume
            .as_ref()
            .map_or("-", |subvolume| subvolume.value.as_str());
        world_line(
            &mut out,
            Kind::Mount,
            &[by, name, subvolume, &mount.path.value],
        );
    }
    pools_on_disks(&mut out, config);
    held_to(&mut out, &crate::requirements::floor(config));
    pages_asked(&mut out, config);
    for shown in Shown::by(config) {
        world_line(&mut out, Kind::Screen, &[shown.word()]);
    }
    if let Some(way) = config.vault.as_ref().map(|vault| vault.value.unlock.value) {
        world_line(&mut out, Kind::Vault, &[way.word()]);
    }
    out
}

/// A `pool` line for each pool of a machine that is not virtual (Q-370),
/// disks of their own, which a test stands in, each with room for what the
/// pool reserves (Q-287) -- a pool no partition holds is none a test stands
/// a disk in for: the least `u64` says it; and a `partition` line for each
/// of a virtual machine's, a partition of its own disk of the capacity the
/// pool gives it, or the least a pool is, which a test lays on the disk it
/// starts the machine from as the installer lays it (§14a, decision 0141).
fn pools_on_disks(out: &mut String, config: &Config) {
    if config.target.value == crate::schema::Target::Vm {
        for partition in config.virtual_partitions() {
            world_line(
                out,
                Kind::Partition,
                &[&partition.pool, &partition.bytes.to_string()],
            );
        }
        return;
    }
    for pool in &config.pools {
        let least = config.least_member(&pool.name.value);
        world_line(
            out,
            Kind::Pool,
            &[
                &pool.name.value,
                &pool.disks.value.to_string(),
                &least.to_string(),
            ],
        );
    }
}

/// What a machine is held to at least, `floor`
/// ([`crate::requirements::floor`], Q-513), a `floor` line: its memory and
/// its `NVMe` disk's least bytes, which a test boots it on -- where either
/// is asked, and no line where neither is: on every machine but the
/// Management Plane's (decision 0099).
fn held_to(out: &mut String, floor: &atomos_hardware::requirements::Level) {
    if floor.memory > 0 || floor.nvme > 0 {
        world_line(
            out,
            Kind::Floor,
            &[&floor.memory.to_string(), &floor.nvme.to_string()],
        );
    }
}

/// The line for the provider a domain kept by `dyndns` is kept with.
fn kept_with(out: &mut String, config: &Config) {
    if let (Some(dyndns), Some(domain)) = (&config.dyndns, &config.domain) {
        let (account, secret) = match dyndns.protocol.value {
            crate::schema::dyndns::Protocol::Dyndns2 => (&dyndns.username, &dyndns.password),
            crate::schema::dyndns::Protocol::Rfc2136 => (&dyndns.key_name, &dyndns.key),
        };
        if let (Some(account), Some(secret)) = (account, secret) {
            world_line(
                out,
                Kind::Dyndns,
                &[
                    dyndns.protocol.value.word(),
                    &dyndns.server.value,
                    &domain.value,
                    &account.value,
                    secret.value.entry(),
                    dyndns
                        .address_from
                        .as_ref()
                        .map_or("-", |from| from.value.as_str()),
                ],
            );
        }
    }
}

/// The pages the project's tests ask the machine for over HTTPS, not turned
/// round, a `page` line each, which the world serves as they are to be
/// answered (M1.7).
fn pages_asked(out: &mut String, config: &Config) {
    for test in config.asks.iter().filter(|test| !test.negated()) {
        let Some(crate::schema::operator_tests::Kind::Http(url, contains)) = test.kind() else {
            continue;
        };
        if let Some((host, port, path)) = super::asks::page(&url.value) {
            world_line(
                out,
                Kind::Page,
                &[
                    host,
                    port,
                    &path,
                    &test.status_or_default().to_string(),
                    contains.map_or("", |text| text.value.as_str()),
                ],
            );
        }
    }
}

/// The threat feeds `config` fetches, for its resolver and its firewall, a
/// `feed` line each, which the world serves where the feeds are (decisions
/// 0089 and 0092).
fn fetched_by(out: &mut String, config: &Config) {
    let Some(fetched) = crate::threats::fetched(config) else {
        return;
    };
    for feed in fetched.feeds {
        let entry = crate::threats::key_of(config, feed).map_or("-", |key| key.value.entry());
        let collection = match (&fetched.collection, feed) {
            (Some(collection), atomos_feeds::feed::Feed::Collection) => collection.url(),
            _ => "-",
        };
        world_line(out, Kind::Feed, &[feed.word(), entry, collection]);
    }
}

/// The backup hub that pulls `config` (Q-454), a `hub` line: the hub's name
/// and the machine's own, which a test boots the hub beside.
fn pulled_by(out: &mut String, config: &Config) {
    if let Some(hub) = config.backup.as_ref().and_then(|backup| backup.to.as_ref()) {
        world_line(out, Kind::Hub, &[&hub.name, config.name.value.host_name()]);
    }
}

/// The files `config`'s tests place (roadmap M3.151), a `fixture` line
/// each: its test's claim, where it goes, its mode in four octal digits or
/// `-` where it declares none, and its owner -- never its source or its
/// contents, which are no part of what ships (Q-146).
fn placed_by_tests(out: &mut String, config: &Config) {
    for test in &config.tests {
        let claim = format!("tests:{}", test.name.value);
        for file in &test.files {
            let mode = file
                .declared_mode()
                .map_or_else(|| "-".to_owned(), |bits| format!("{bits:04o}"));
            world_line(
                out,
                Kind::Fixture,
                &[&claim, &file.to.value, &mode, file.owner_or_default()],
            );
        }
    }
}

/// The receiver `config` ships its journal to (roadmap M7.5), a `telemetry`
/// line: where the machine ships it, which a vault opened at boot needs --
/// nowhere else is the shipper built -- and whether it ships its metrics
/// there too (roadmap M7.2), as it does where a provider is installed.
fn shipped_to(out: &mut String, config: &Config) {
    if let Some(telemetry) = config
        .telemetry
        .as_ref()
        .filter(|_| config.ships_its_journal())
    {
        let metered = if crate::schema::telemetry::providers(config).is_empty() {
            "-"
        } else {
            METERED
        };
        world_line(out, Kind::Telemetry, &[&telemetry.value.to.value, metered]);
    }
}

/// The second field of a `telemetry` line where the machine ships its
/// metrics too.
pub const METERED: &str = "metrics";

/// A `feed` line's fields, at `line`: the feed its word names, the vault
/// entry or `-`, and the project's collection's URL or `-`.
fn fed_read(line: usize, word: &str, entry: &str, collection: &str) -> Result<Fed, Error> {
    Ok(Fed {
        feed: word.parse().map_err(|_| Error::Feed {
            line,
            word: word.to_owned(),
        })?,
        entry: (entry != "-").then(|| entry.to_owned()),
        collection: (collection != "-").then(|| collection.to_owned()),
    })
}

/// What of the world is in front of `network`: the router its fixed
/// address leaves through, the provider it dials, or the access point of the
/// WLAN it joins -- each with the vault entry the secret is in, never the
/// secret.
fn in_front(out: &mut String, network: &crate::schema::networks::Network) {
    let name = network.name.value.as_str();
    // The provider's router beside a fixed public address (Q-275), which the
    // world stands as on the network.
    if let Some(gateway) = &network.gateway {
        world_line(out, Kind::Gateway, &[name, &gateway.value]);
    }
    if let Some(pppoe) = &network.pppoe {
        world_line(
            out,
            Kind::Provider,
            &[name, &pppoe.username.value, pppoe.password.value.entry()],
        );
    }
    if let Some(wifi) = &network.wifi {
        world_line(
            out,
            Kind::Radio,
            &[name, &wifi.ssid.value, wifi.passphrase.value.entry()],
        );
    }
}

/// A line of the world, of `kind` with `fields`, as [`atomos_test_world`] writes
/// it.
fn world_line(out: &mut String, kind: Kind, fields: &[&str]) {
    out.push_str(&atomos_test_world::written(kind, fields));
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
