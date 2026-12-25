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

use atomos_test_world::{Kind, escape, unescape};

use super::{Breaker, Check, Expectation, Guarded, Level, Stop, Stopped, Takes};
use crate::schema::Config;
use crate::schema::firewall::Port;
use crate::schema::networks::{Internet, Role};

pub use world::{
    Fed, Fixture, Floor, Keeper, Members, Page, Partition, Provider, Pulling, Radio, Resolver,
    Shown, StandIn, Tunnel, World, world_read,
};

mod world;

/// Every claim, as the file the daemon reads.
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
        let mut fields = vec![claim.id.clone(), level(claim.level).to_owned(), origin];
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
/// that require them left running, `stopped-alone`, or, stopped by the
/// module's script, `stopped-by-script`, the units a space apart, and the
/// script run once they are held (and stopped) and the one run before
/// they are started again, each empty where there is none; and either,
/// where its breaking takes this server's voter of its cluster, with
/// `voter` after it (decision 0148, amended 2026-12-26) -- or that has
/// none -- its id, `unbreakable`, and why. A claim broken as its kind is
/// broken is on no line: the daemon knows how.
#[must_use]
pub fn breakers(expectations: &[Expectation]) -> String {
    let mut out = String::new();
    for expectation in expectations {
        let id = expectation.id.as_str();
        let fields = match &expectation.breaker {
            Breaker::OfItsKind => continue,
            Breaker::Commands { breaks, mends } => commands(id, breaks, mends),
            Breaker::Stopped(stopped) => units_stopped(id, stopped),
            Breaker::TakesAVoter(guarded) => {
                let mut fields = match guarded {
                    Guarded::Commands { breaks, mends } => commands(id, breaks, mends),
                    Guarded::Stopped(stopped) => units_stopped(id, stopped),
                };
                fields.push(Takes::Voter.word().to_owned());
                fields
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
/// mend.
fn commands(id: &str, breaks: &str, mends: &str) -> Vec<String> {
    [id, "commands", breaks, mends].map(str::to_owned).to_vec()
}

/// A breakers line's fields of a claim `id` untrue while the units of
/// `stopped` are held stopped.
fn units_stopped(id: &str, stopped: &Stopped) -> Vec<String> {
    vec![
        id.to_owned(),
        match stopped.stop {
            Stop::WithWhatRequiresThem => "stopped",
            Stop::Alone => "stopped-alone",
            Stop::ByTheScript => "stopped-by-script",
        }
        .to_owned(),
        stopped.units.join(" "),
        stopped.breaks.clone().unwrap_or_default(),
        stopped.mends.clone().unwrap_or_default(),
    ]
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
    for test in config
        .tests
        .iter()
        .flat_map(crate::schema::operator_tests::Test::checks)
    {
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
    if let Some(way) = config
        .vault_opened_at_boot()
        .map(|vault| vault.value.unlock.value)
    {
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

/// The files `config`'s tests place (roadmap M3.151), and the checks among
/// their steps, a `fixture` line each: its test's or its step's claim, where it goes, its mode in four octal digits or
/// `-` where it declares none, and its owner -- never its source or its
/// contents, which are no part of what ships (Q-146).
fn placed_by_tests(out: &mut String, config: &Config) {
    for test in config
        .tests
        .iter()
        .flat_map(crate::schema::operator_tests::Test::checks)
    {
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
        Check::NoLogFiles { root, excused } => listed("no-log-files", Some(root), excused),
        Check::WritesDeclared { declared } => listed("writes-declared", None, declared),
        Check::TimeZoneIs { zone } => vec!["timezone".to_owned(), zone.clone()],
        Check::ConsoleKeymapIs { layout } => vec!["keymap".to_owned(), layout.clone()],
        Check::MachineIdKept => vec!["machine-id-kept".to_owned()],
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
        Check::IngressBondCard { interface } => {
            vec!["xdp-bond-card".to_owned(), interface.clone()]
        }
        Check::IngressPrivilegeUnheld => vec!["bpf-unheld".to_owned()],
        Check::HardwareSeen { unit, record } => two("hardware-seen", unit, record),
        Check::MemoryPeak {
            unit,
            subgroup,
            most,
        } => match subgroup {
            Some(subgroup) => three("memory-peak", unit, &most.to_string(), subgroup),
            None => two("memory-peak", unit, &most.to_string()),
        },
        Check::DhcpFloodWithstood { network, flood } => {
            two("dhcp-flood-withstood", network, flood.written())
        }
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
        Check::Resolves(asked) => resolving(asked),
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
        ],
        Check::Kept { domain } => vec!["kept".to_owned(), domain.clone()],
        Check::LogsIn { network, account } => two("logs-in", network, account),
        Check::AnswersFor {
            network,
            address,
            answered,
        } => two(
            &either(*answered, "answers-for", "answers-not-for"),
            network,
            address,
        ),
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
