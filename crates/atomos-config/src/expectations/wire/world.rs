// SPDX-License-Identifier: Apache-2.0

//! The world section as a test reads it back: what the image dials, asks
//! and is handed, which a test stands in for ([`world_read`]), as
//! [`super::world`] writes it.

use atomos_test_world::Kind;

use super::{Error, fed_read, line};
use crate::schema::Config;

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
    /// test's own line that [`world`](super::world) never writes; nought where none is.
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
/// fields than its kind has, a field that is not what its kind says, or a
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
            (Kind::Radio, [network, ssid, entry]) => {
                read.radios.push(Radio {
                    network: network.clone(),
                    ssid: ssid.clone(),
                    entry: entry.clone(),
                });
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
