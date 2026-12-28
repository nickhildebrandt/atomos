// SPDX-License-Identifier: Apache-2.0

//! The world section: what a configuration expects of the world beyond it
//! ([`world`]), and the same section as a test reads it back -- what the
//! image dials, asks and is handed, which a test stands in for
//! ([`world_read`]).

use atomos_test_world::Kind;

use super::{Error, line};
use crate::schema::Config;
use crate::schema::secret_floor::SecretField;

/// What a world section says that a test stands in for: the providers the
/// image dials and how its vault opens -- read back by `atomos test`, which
/// hands both what the world would.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct World {
    /// The resolvers it forwards to, which the prober stands for beyond its
    /// way out: over TLS, too, where each proves a name, which the world's
    /// certificate is for.
    pub resolvers: Vec<Resolver>,
    /// The providers it dials.
    pub providers: Vec<Provider>,
    /// How its vault opens at boot, where it opens one there.
    pub vault: Option<crate::schema::vault::Unlock>,
    /// The time servers it keeps its clock from, by name or address, which
    /// the world's clock is certified for.
    pub clocks: Vec<String>,
    /// How many nanoseconds the world's time is ahead of the true clock, a
    /// test's own line that [`world`] never writes; nought where none is.
    pub offset: i64,
    /// The provider it keeps its domain with, which the prober stands for
    /// (Q-135, Q-170).
    pub keeper: Option<Keeper>,
    /// The networks of its own `WireGuard` makes, which the prober stands on
    /// as a device does (Q-159, Q-251).
    pub tunnels: Vec<Tunnel>,
    /// The names the operator's tests ask its resolver for, and the address
    /// each is to be answered with where a test names one: the world has
    /// each, so that what the machine answers is the machine's doing
    /// (Q-186).
    pub names: Vec<(String, Option<String>)>,
    /// The pages the project's tests ask it for over HTTPS, which the world
    /// serves as they are to be answered, so that what is asked is the way
    /// to them: the machine's resolver, its route out and its client's TLS.
    pub pages: Vec<Page>,
    /// The file systems it mounts by label or UUID, which a test stands a
    /// blank disk in for (M3.24).
    pub mounts: Vec<StandIn>,
    /// The pools of a machine that is not virtual: a test stands a disk in
    /// for each of their members, marked as the installer marks it, which
    /// the machine creates the pool on (Q-370). None for a virtual
    /// machine, whose pools are its own disk's.
    pub pools: Vec<Members>,
    /// The pools of a virtual machine, each a partition of its own disk: a
    /// test lays each on the disk it starts the machine from, as the
    /// installer lays it (decision 0141). None for a machine that is not
    /// virtual.
    pub partitions: Vec<Partition>,
    /// What it is held to at least (Q-513), where it is held to more than
    /// every machine is: the hardware a test boots it on, so that it meets
    /// what its running version needs (`updates:hardware`).
    pub floor: Option<Floor>,
    /// The WLANs it joins, whose access points a test stands for on radios
    /// of its own.
    pub radios: Vec<Radio>,
    /// Each way out the machine is on at a fixed address, with the
    /// router it leaves through (Q-275): where the world stands
    /// on it.
    pub gateways: Vec<(String, String)>,
    /// The DNS threat feeds it fetches (decision 0089), each with the vault
    /// entry abuse.ch's key is in where the feed needs it: the world serves
    /// each at its address, its list naming [`crate::expectations::world::LISTED`].
    pub feeds: Vec<Fed>,
    /// The backup hub that pulls it and that it fetches its backups back
    /// from (Q-454), a machine of its project, which a test boots beside it.
    pub hub: Option<Pulling>,
    /// The receiver it ships its journal to (roadmap M7.5), by the address
    /// the project names: a test's own receiver stands there, at the
    /// receiver's name, certified by the one authority the shipper takes it
    /// by -- one the world's authority certifies it refuses.
    pub telemetry: Option<String>,
    /// Whether it ships its metrics to that receiver too (roadmap M7.2):
    /// the metrics' shipper is given the same view of the receiver.
    pub metered: bool,
    /// The security receiver it sends its security events to (roadmap
    /// M7.55), by the address the project names, where it names one: the
    /// `siem` line, a test's own receiver standing there as at the
    /// journal's.
    pub security: Option<String>,
    /// The files its operator's tests place (roadmap M3.151), which `atomos
    /// test` reads from the project and lays in the test's layer.
    pub fixtures: Vec<Fixture>,
    /// What shows on the machine's screen, where something does: a test
    /// starts it with a display adapter, as the machine has one.
    pub screens: Vec<Shown>,
    /// The other members of its cluster (decision 0148), by name: a test
    /// that boots them beside it takes one away a while.
    pub members: Vec<String>,
}

/// A file an operator's test places on the machine just before it is asked
/// (roadmap M3.151): what the world says of it -- which test, where, with
/// which mode and for whom -- and never its source or its contents: both
/// are the project's, which `atomos test` reads from the configuration it
/// has just read, so that nothing of them ships (Q-146).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fixture {
    /// The test's claim, `tests:<name>`.
    pub claim: String,
    /// The path on the machine it is placed at.
    pub to: String,
    /// Its mode, where the test declares one: Git's otherwise, which the
    /// source's executable bit decides.
    pub mode: Option<u32>,
    /// Its owner, by name.
    pub owner: String,
}

/// What a machine shows on its screen: each a module that holds the screen,
/// and whose claims about it hold only where the machine has one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shown {
    /// The kiosk's page, in its compositor.
    Kiosk,
    /// The desktop's sessions.
    Desktop,
}

impl Shown {
    /// Each, in the order the world writes them.
    pub const ALL: [Self; 2] = [Self::Kiosk, Self::Desktop];

    /// The word a `screen` line says it by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Kiosk => "kiosk",
            Self::Desktop => "desktop",
        }
    }

    /// What a `screen` line at `line` says, by its word.
    ///
    /// # Errors
    ///
    /// [`Error::Screen`] for a word that names nothing a screen shows.
    pub fn read(line: usize, word: &str) -> Result<Self, Error> {
        Self::ALL
            .into_iter()
            .find(|shown| shown.word() == word)
            .ok_or_else(|| Error::Screen {
                line,
                word: word.to_owned(),
            })
    }

    /// What `config` shows on its screen, each once, in [`Self::ALL`]'s
    /// order.
    #[must_use]
    pub fn by(config: &Config) -> Vec<Self> {
        Self::ALL
            .into_iter()
            .filter(|shown| match shown {
                Self::Kiosk => config.kiosk.is_some(),
                Self::Desktop => config.desktop.is_some(),
            })
            .collect()
    }
}

/// The backup hub a machine is pulled by: the hub's name, the machine of
/// its project a test boots beside it, and the machine's own name, which
/// the hub's claim of pulling it is named for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pulling {
    /// The hub, by its name.
    pub name: String,
    /// The machine, by its name.
    pub pulled: String,
}

/// A DNS threat feed the machine fetches, as the world serves it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fed {
    /// The feed.
    pub feed: atomos_feeds::feed::Feed,
    /// The vault entry its key is in, where it needs one -- never the key.
    pub entry: Option<String>,
    /// The project's collection's URL, where the feed is the collection
    /// ([`atomos_feeds::collection`]): the world serves its first page there.
    pub collection: Option<String>,
}

impl Fed {
    /// The host the world serves it at: the feed's, or the collection's
    /// URL's.
    #[must_use]
    pub fn host(&self) -> String {
        self.feed.host().map_or_else(
            || {
                self.collection
                    .as_deref()
                    .and_then(|url| atomos_feeds::collection::read(url).ok())
                    .map_or_default(|collection| collection.host().to_owned())
            },
            str::to_owned,
        )
    }

    /// Its page as the world serves it, a `page` line: at the feed's host
    /// and path -- `key` in it where the feed needs one -- answering the
    /// world's list in the feed's format ([`crate::expectations::world::listed`]). DB-IP's
    /// database is packed with gzip, and a page of the world is text
    /// (decision 0092): its host answers that there is nothing there, 404,
    /// at every month's address. The fetcher reached it, and does not ask
    /// it again within minutes, as a host that never answered would be
    /// (decision 0089); the sets of countries hold by the image's floor.
    ///
    /// The project's collection is served at its URL's host and port, its
    /// first page of indicators ([`atomos_feeds::collection::Collection::objects`])
    /// one envelope of the world's list; the world asks no credentials.
    #[must_use]
    pub fn page(&self, key: &str) -> String {
        if let Some(collection) = self
            .collection
            .as_deref()
            .and_then(|url| atomos_feeds::collection::read(url).ok())
        {
            let objects = collection.objects(None);
            let rest = objects.strip_prefix("https://").unwrap_or(&objects);
            let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
            let port = authority.rsplit_once(':').map_or("443", |(_, port)| port);
            let mut out = String::new();
            line(
                &mut out,
                &[
                    "page",
                    collection.host(),
                    port,
                    path,
                    "200",
                    &super::super::world::listed(self.feed),
                ],
            );
            return out;
        }
        let host = self.feed.host().unwrap_or_default();
        // Every feed of the catalogue has an address
        // ([`atomos_feeds::feed::Feed::urls`]); DB-IP's first is a month's.
        let url = self
            .feed
            .urls(key, 0)
            .into_iter()
            .next()
            .unwrap_or_default();
        let path = url.strip_prefix(&format!("https://{host}")).unwrap_or(&url);
        let (status, listed) = if self.feed.format() == atomos_feeds::feed::Format::Countries {
            ("404", String::new())
        } else {
            ("200", super::super::world::listed(self.feed))
        };
        let mut out = String::new();
        line(&mut out, &["page", host, "443", path, status, &listed]);
        out
    }
}

/// The members of a pool of a machine that is not virtual, as the world
/// says them (Q-370): a test stands a disk in for each.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Members {
    /// The pool, by its name.
    pub pool: String,
    /// How many disks it is.
    pub disks: u32,
    /// The least each member's partition is, in bytes:
    /// [`Config::least_member`], so that the machine can keep there what it
    /// reserves (Q-287).
    pub least: u64,
}

/// A virtual machine's pool, as the world says it: a partition of the
/// machine's own disk, of the bytes the configuration gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Partition {
    /// The pool, by its name.
    pub pool: String,
    /// How large its partition is, in bytes.
    pub bytes: u64,
}

/// What a machine is held to at least, as the world says it
/// ([`crate::requirements::floor`]): the memory and the `NVMe` disk a test
/// boots it with, so that the hardware it runs on meets them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Floor {
    /// Its memory, in bytes.
    pub memory: u64,
    /// The least bytes its `NVMe` disk holds; `0` where it needs none.
    pub nvme: u64,
}

/// A WLAN the machine joins: what an access point of the test's own
/// broadcasts, and the vault entry the passphrase is in -- never the
/// passphrase.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Radio {
    /// The network, by its name: its radio's interface's too.
    pub network: String,
    /// The name the network is broadcast under.
    pub ssid: String,
    /// The vault entry the passphrase is in.
    pub entry: String,
    /// Where the configuration refers to the passphrase, as a refusal of it
    /// names the place ([`crate::schema::Config::place_of`]), read by
    /// `Origin`'s one reader: `atomos.project.yaml:
    /// networks.wifi.passphrase:9:19`.
    pub place: crate::expectations::Origin,
}

/// A network of the machine's own that `WireGuard` makes: what a device of
/// the test's own joins it with (Q-251).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tunnel {
    /// The network, by its name: its tunnel's interface's too.
    pub network: String,
    /// The machine's address on it, with its prefix.
    pub address: String,
    /// The port the machine listens on for it.
    pub port: u16,
    /// The address the build sets aside on it for a device of the test's
    /// own, where it has room for one.
    pub aside: Option<String>,
    /// The tunnel's profile as the build bound the machine with it, its
    /// keyfile's text: what a test image lays over the image's, the test's
    /// own device let in beside the peers it names (Q-251). None where no
    /// address is set aside, or the build bound no machine, whose installer
    /// writes it.
    pub profile: Option<String>,
}

/// The provider a machine keeps its domain with: by which protocol, at
/// which server, the domain, the account or the key's name, the vault entry
/// the secret is in, and where the machine asks for its address, where it
/// asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keeper {
    /// How the record is kept.
    pub protocol: crate::schema::dyndns::Protocol,
    /// The update URL, or the zone's primary server, as the block writes it.
    pub server: String,
    /// The name kept: the instance's domain.
    pub domain: String,
    /// The account, for dyndns2, or the key's name, for RFC 2136.
    pub account: String,
    /// The vault entry the password or the key is in -- never the secret.
    pub entry: String,
    /// What the machine asks for its address, behind somebody else's NAT.
    pub address_from: Option<String>,
}

/// A file system a machine mounts, as a test stands a blank disk in for it:
/// what it is found by, the subvolume mounted where it names one, where it
/// is mounted -- which its claims name -- and whose home it holds, where it
/// holds a person's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandIn {
    /// Found by its UUID rather than its label.
    pub by_uuid: bool,
    /// The UUID or the label.
    pub name: String,
    /// The subvolume mounted instead of its top, where one is.
    pub subvolume: Option<String>,
    /// The path it is mounted at.
    pub path: String,
    /// Whose home it is, where what is mounted is a person's home: the test
    /// makes it theirs, as its maker makes it, once (D-20261226-1659).
    pub home: Option<HomeOwner>,
}

/// The person whose home a mount holds, by the ids the image's account
/// database gives them: their own and their group's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HomeOwner {
    /// The person's id.
    pub uid: u32,
    /// Their group's id.
    pub gid: u32,
}

/// A page a test asks the machine for over HTTPS, as the prober stands for
/// its server: where it is, and what it is answered with -- the status the
/// test asks for and the text it holds, where the test names one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    /// Its host, by name or address, as the URL has it.
    pub host: String,
    /// Its port.
    pub port: u16,
    /// What is asked of it: the path and the query, as a request line has
    /// them.
    pub path: String,
    /// The status it is answered with.
    pub status: u16,
    /// What its body holds, where the test names something.
    pub contains: Option<String>,
}

/// A resolver a machine forwards to, as the prober stands for it: its
/// address, and the name it proves over TLS (RFC 7858) where the machine
/// asks it so -- `dns.tls_name`, or following from resolvers atomos knows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolver {
    /// Its address.
    pub address: String,
    /// The name it proves on port 853; none where it is asked in the clear.
    pub proven: Option<String>,
}

/// A provider a network dials: the account it lets in, and the vault entry
/// the password is in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provider {
    /// The network that dials it.
    pub network: String,
    /// The account it lets in.
    pub account: String,
    /// The vault entry the password is in -- never the password.
    pub entry: String,
}

/// Whether a `telemetry` line's second field, at `line`, says the
/// machine ships its metrics too: `metrics`, or `-` for not.
///
/// # Errors
///
/// [`Error::Metered`] for any other word.
fn metered_read(line: usize, word: &str) -> Result<bool, Error> {
    match word {
        super::METERED => Ok(true),
        "-" => Ok(false),
        other => Err(Error::Metered {
            line,
            word: other.to_owned(),
        }),
    }
}

/// The world file, as [`super::world`] writes it, read back for what a test stands
/// in for -- among it the names the resolvers prove, which the world's
/// certificate is for and a test image trusts its authority for; where each
/// resolver stands is the prober's to read.
///
/// # Errors
///
/// [`Error`] for a line of no kind there is, or with another number of
/// fields than its kind has, a field that is not what its kind says -- a
/// radio's place that is no origin among them ([`Error::Unplaced`]) -- or a
/// vault that opens in no way a test can hand it.
pub fn world_read(text: &str) -> Result<World, Error> {
    let mut read = World::default();
    for (index, line) in atomos_test_world::read(text)?.into_iter().enumerate() {
        match (line.kind, &line.fields[..]) {
            (Kind::Resolver, [address, proven]) => read.resolvers.push(Resolver {
                address: address.clone(),
                proven: (proven != "-").then(|| proven.clone()),
            }),
            (Kind::Clock, [server]) => read.clocks.push(server.clone()),
            (Kind::Offset, [ahead]) => {
                read.offset =
                    atomos_test_world::offset(ahead).ok_or_else(|| Error::Unnumbered {
                        line: index + 1,
                        field: ahead.clone(),
                        what: "count of nanoseconds",
                    })?;
            }
            (Kind::Name, [name, address]) => read
                .names
                .push((name.clone(), (address != "-").then(|| address.clone()))),
            (Kind::Mount, [by, name, subvolume, path, home])
                if matches!(by.as_str(), "label" | "uuid") =>
            {
                read.mounts
                    .push(mount_read(index + 1, (by, name, subvolume), path, home)?);
            }
            (Kind::Pool, [name, disks, least]) => {
                read.pools.push(pool_read(index + 1, name, disks, least)?);
            }
            (Kind::Partition, [name, bytes]) => {
                read.partitions
                    .push(partition_read(index + 1, name, bytes)?);
            }
            (Kind::Floor, [memory, nvme]) => {
                read.floor = Some(floor_read(index + 1, read.floor.is_some(), memory, nvme)?);
            }
            (Kind::Page, [host, port, path, status, contains]) => {
                read.pages
                    .push(page_read(index + 1, host, (port, path), status, contains)?);
            }
            // The prober's to stand where, as a device (Q-159, Q-251).
            (Kind::Tunnel, [network, address, port, aside, profile]) => {
                read.tunnels.push(tunnel_read(
                    index + 1,
                    [network, address, port, aside, profile],
                )?);
            }
            (Kind::Provider, [network, account, entry]) => {
                read.providers.push(Provider {
                    network: network.clone(),
                    account: account.clone(),
                    entry: entry.clone(),
                });
            }
            (Kind::Radio, [network, ssid, entry, place]) => {
                read.radios
                    .push(radio_read(index + 1, [network, ssid, entry, place])?);
            }
            (Kind::Gateway, [network, address]) => {
                read.gateways.push((network.clone(), address.clone()));
            }
            (Kind::Dyndns, [protocol, server, domain, account, entry, from]) => {
                read.keeper = Some(kept_read(
                    index + 1,
                    [protocol, server, domain, account, entry, from],
                )?);
            }
            (Kind::Feed, [word, entry, collection]) => {
                read.feeds
                    .push(fed_read(index + 1, word, entry, collection)?);
            }
            (Kind::Hub, [name, pulled]) => {
                read.hub = Some(Pulling {
                    name: name.clone(),
                    pulled: pulled.clone(),
                });
            }
            (Kind::Telemetry, [to, metered]) => {
                read.telemetry = Some(to.clone());
                read.metered = metered_read(index + 1, metered)?;
            }
            (Kind::Siem, [to]) => read.security = Some(to.clone()),
            (Kind::Fixture, [claim, to, mode, owner]) => {
                read.fixtures
                    .push(fixture_read(index + 1, [claim, to, mode, owner])?);
            }
            (Kind::Screen, [word]) => read.screens.push(Shown::read(index + 1, word)?),
            (Kind::Member, [name]) => read.members.push(name.clone()),
            (Kind::Vault, [way]) => read.vault = Some(vault_read(index + 1, way)?),
            // A mount found by neither a label nor a UUID.
            _ => {
                return Err(Error::FoundBy { line: index + 1 });
            }
        }
    }
    Ok(read)
}

/// A `vault` line of the world, the `line`th, read: how the vault opens at
/// boot, `hypervisor`, `passphrase` or `tpm` -- the test stands in for atomos
/// Setup for the TPM (decision 0258).
fn vault_read(line: usize, way: &str) -> Result<crate::schema::vault::Unlock, Error> {
    use crate::schema::vault::Unlock;
    match way {
        "hypervisor" => Ok(Unlock::Hypervisor),
        "passphrase" => Ok(Unlock::Passphrase),
        "tpm" => Ok(Unlock::Tpm),
        other => Err(Error::Vault {
            line,
            way: other.to_owned(),
        }),
    }
}

/// A `tunnel` line of the world, the `line`th, read: the network `WireGuard`
/// makes, the machine's address on it, the port it listens on, the address
/// set aside for a device of the test's own, `-` for none, and the tunnel's
/// profile as the build bound it, `-` for none.
fn tunnel_read(
    line: usize,
    [network, address, port, aside, profile]: [&String; 5],
) -> Result<Tunnel, Error> {
    Ok(Tunnel {
        network: network.clone(),
        address: address.clone(),
        port: port.parse().map_err(|_| Error::Unnumbered {
            line,
            field: port.clone(),
            what: "port",
        })?,
        aside: (aside != "-").then(|| aside.clone()),
        profile: (profile != "-").then(|| profile.clone()),
    })
}

/// A `radio` line of the world, the `line`th, read: its place an origin
/// as `Origin`'s one reader reads it.
fn radio_read(line: usize, [network, ssid, entry, place]: [&String; 4]) -> Result<Radio, Error> {
    Ok(Radio {
        network: network.clone(),
        ssid: ssid.clone(),
        entry: entry.clone(),
        place: place.parse().map_err(|why| Error::Unplaced {
            line,
            said: place.clone(),
            why,
        })?,
    })
}

/// A `fixture` line of the world, the `line`th, read: the test that places
/// a file, where, with which mode -- `-` for Git's -- and its owner
/// (roadmap M3.151).
fn fixture_read(line: usize, [claim, to, mode, owner]: [&String; 4]) -> Result<Fixture, Error> {
    Ok(Fixture {
        claim: claim.clone(),
        to: to.clone(),
        mode: match mode.as_str() {
            "-" => None,
            written => Some(crate::schema::files::parse_mode(written).ok_or_else(|| {
                Error::Unnumbered {
                    line,
                    field: written.to_owned(),
                    what: "mode",
                }
            })?),
        },
        owner: owner.clone(),
    })
}

/// A `partition` line of the world, the `line`th, read: the pool `name`
/// and its partition's `bytes` (decision 0141).
fn partition_read(line: usize, name: &str, bytes: &str) -> Result<Partition, Error> {
    Ok(Partition {
        pool: name.to_owned(),
        bytes: bytes.parse().map_err(|_| Error::Unnumbered {
            line,
            field: bytes.to_owned(),
            what: "size of a partition",
        })?,
    })
}

/// A `floor` line of the world, the `line`th, read: the machine's
/// `memory` and its `NVMe` disk's least bytes, `0` for none (Q-513) --
/// refused where it comes `again`, as a world has one floor at most.
fn floor_read(line: usize, again: bool, memory: &str, nvme: &str) -> Result<Floor, Error> {
    if again {
        return Err(Error::Again {
            line,
            kind: Kind::Floor.word(),
        });
    }
    let number = |field: &str, what: &'static str| {
        field.parse::<u64>().map_err(|_| Error::Unnumbered {
            line,
            field: field.to_owned(),
            what,
        })
    };
    Ok(Floor {
        memory: number(memory, "size of a machine's memory")?,
        nvme: number(nvme, "size of an NVMe disk")?,
    })
}

/// A `dyndns` line of the world, the `line`th, read: the protocol, the
/// server, the domain, the account or key's name, the vault entry and where
/// the address is taken from, or `-`.
fn kept_read(
    line: usize,
    [protocol, server, domain, account, entry, from]: [&String; 6],
) -> Result<Keeper, Error> {
    Ok(Keeper {
        protocol: crate::schema::dyndns::Protocol::named(protocol).ok_or_else(|| {
            Error::Protocol {
                line,
                protocol: protocol.clone(),
            }
        })?,
        server: server.clone(),
        domain: domain.clone(),
        account: account.clone(),
        entry: entry.clone(),
        address_from: (from != "-").then(|| from.clone()),
    })
}

/// A `mount` line of the world, the `line`th, read: what it is found by --
/// `label` or `uuid` -- and its name, the subvolume or `-`, the path, and
/// the ids of the person whose home it is, `<uid>:<gid>`, or `-`.
fn mount_read(
    line: usize,
    (by, name, subvolume): (&str, &str, &str),
    path: &str,
    home: &str,
) -> Result<StandIn, Error> {
    Ok(StandIn {
        by_uuid: by == "uuid",
        name: name.to_owned(),
        subvolume: (subvolume != "-").then(|| subvolume.to_owned()),
        path: path.to_owned(),
        home: match home {
            "-" => None,
            ids => Some(
                ids.split_once(':')
                    .and_then(|(uid, gid)| {
                        Some(HomeOwner {
                            uid: uid.parse().ok()?,
                            gid: gid.parse().ok()?,
                        })
                    })
                    .ok_or_else(|| Error::Unnumbered {
                        line,
                        field: home.to_owned(),
                        what: "person's ids, <uid>:<gid>",
                    })?,
            ),
        },
    })
}

/// A `pool` line of the world, the `line`th, read: the pool's name, how
/// many disks it is and the least bytes each member's partition is. A line
/// without that size -- an image built before it -- is refused, not read
/// as the least a pool is: every test reads the world of the image it
/// built itself.
fn pool_read(line: usize, name: &str, disks: &str, least: &str) -> Result<Members, Error> {
    let number = |field: &str, what: &'static str| Error::Unnumbered {
        line,
        field: field.to_owned(),
        what,
    };
    Ok(Members {
        pool: name.to_owned(),
        disks: disks
            .parse()
            .map_err(|_| number(disks, "number of disks"))?,
        least: least
            .parse()
            .map_err(|_| number(least, "size of a member"))?,
    })
}

/// A `page` line of the world, the `line`th, read.
fn page_read(
    line: usize,
    host: &str,
    (port, path): (&str, &str),
    status: &str,
    contains: &str,
) -> Result<Page, Error> {
    let number = |field: &str, what: &'static str| {
        field.parse::<u16>().map_err(|_| Error::Unnumbered {
            line,
            field: field.to_owned(),
            what,
        })
    };
    Ok(Page {
        host: host.to_owned(),
        port: number(port, "port")?,
        path: path.to_owned(),
        status: number(status, "status")?,
        contains: (!contains.is_empty()).then(|| contains.to_owned()),
    })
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
/// what it is found by -- the name, the subvolume or `-`, the path, and,
/// where its top is a person's home, the person's id and their group's as
/// `accounts` -- the image's `/etc/passwd` -- gives them, `<uid>:<gid>`, or
/// `-`, which a test stands a blank disk in for, that home made the
/// person's (M3.24, D-20261226-1659); for each pool of a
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
pub fn world(config: &Config, accounts: &str) -> String {
    let mut out = String::new();
    if let Some(dns) = config.forwards_to() {
        let proven = dns.value.proven_name();
        let proven = proven.as_ref().map_or("-", |name| name.value.as_str());
        for upstream in &dns.value.upstream {
            world_line(&mut out, Kind::Resolver, &[&upstream.value, proven]);
        }
    }
    for network in &config.networks {
        in_front(&mut out, config, network);
    }
    for server in crate::schema::time::reached(config).unwrap_or_default() {
        world_line(&mut out, Kind::Clock, &[server]);
    }
    tunnels(&mut out, config);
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
    mounts_found(&mut out, config, accounts);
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

/// A `mount` line for each filesystem the machine mounts by what it is
/// (M3.24), and for one whose top is a person's home, the ids the image's
/// account database, `accounts`, gives the person and their group: the disk
/// a test stands in is made theirs, as its maker makes it -- by those ids,
/// which a maker reads too.
fn mounts_found(out: &mut String, config: &Config, accounts: &str) {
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
        let home = config
            .person_at(&mount.path.value)
            .and_then(|user| {
                atomos_accounts::passwd::entries(accounts)
                    .find(|entry| entry.name == user.name.value)
            })
            .map_or_else(
                || "-".to_owned(),
                |entry| format!("{}:{}", entry.uid, entry.gid),
            );
        world_line(
            out,
            Kind::Mount,
            &[by, name, subvolume, &mount.path.value, &home],
        );
    }
}

/// A `pool` line for each pool of a machine that is not virtual (Q-370),
/// disks of their own, which a test stands in, each with room for what the
/// pool reserves (Q-287) -- a pool no partition holds is none a test stands
/// a disk in for: the least `u64` says it; and a `partition` line for each
/// of a virtual machine's, a partition of its own disk of the capacity the
/// pool gives it, or the least a pool is, which a test lays on the disk it
/// starts the machine from as the installer lays it (§14a, decision 0141).
fn pools_on_disks(out: &mut String, config: &Config) {
    if config.target.value.virtual_machine() {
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
pub(super) fn held_to(out: &mut String, floor: &atomos_hardware::requirements::Level) {
    if floor.memory > 0 || floor.nvme > 0 {
        world_line(
            out,
            Kind::Floor,
            &[&floor.memory.to_string(), &floor.nvme.to_string()],
        );
    }
}

/// A `tunnel` line for each `WireGuard` network the machine serves: its
/// name, address and port, and the test's own device of it -- the
/// address it takes aside and its profile -- where its claim has one.
fn tunnels(out: &mut String, config: &Config) {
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
        let device =
            access.and_then(|access| super::super::wireguard::the_tests_device(config, access));
        world_line(
            out,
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
}

/// The line for the provider a domain kept by `dyndns` is kept with.
fn kept_with(out: &mut String, config: &Config) {
    if let (Some(dyndns), Some(domain)) = (&config.dyndns, &config.domain) {
        world_line(
            out,
            Kind::Dyndns,
            &[
                dyndns.protocol.value.word(),
                &dyndns.server.value,
                &domain.value,
                &dyndns.account.value,
                dyndns.secret.value.entry(),
                dyndns
                    .address_from
                    .as_ref()
                    .map_or("-", |from| from.value.as_str()),
            ],
        );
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
        if let Some((host, port, path)) = super::super::asks::page(&url.value) {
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
/// there too (roadmap M7.2), as it does where a provider is installed; and a
/// `siem` line, the security receiver, where the project names one (roadmap
/// M7.55).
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
        if let Some(security) = telemetry.value.security() {
            world_line(out, Kind::Siem, &[&security.to.value]);
        }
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
fn in_front(out: &mut String, config: &Config, network: &crate::schema::networks::Network) {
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
        let place = config.place_of(
            SecretField::WifiPassphrase,
            crate::schema::at(&wifi.passphrase),
        );
        world_line(
            out,
            Kind::Radio,
            &[
                name,
                &wifi.ssid.value,
                wifi.passphrase.value.entry(),
                &place.to_string(),
            ],
        );
    }
}

/// A line of the world, of `kind` with `fields`, as [`atomos_test_world`] writes
/// it.
fn world_line(out: &mut String, kind: Kind, fields: &[&str]) {
    out.push_str(&atomos_test_world::written(kind, fields));
}
