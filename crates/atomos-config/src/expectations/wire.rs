// SPDX-License-Identifier: Apache-2.0

//! The claims, as the daemon that answers them reads them.
//!
//! One line per claim, tab-separated, escaped so that a parser needs no state
//! beyond "the last character was a backslash". The format is written down in
//! [`docs/boot/testd.md`](../../../../docs/boot/testd.md) and **that document
//! is the specification**: the daemon has its own parser, because §5 says the
//! programs that run on the target depend on nothing from the build side, so
//! the two halves cannot share a type.
//!
//! Which means the two halves are tested against the document rather than
//! against each other. A round trip between them would prove only that this
//! agrees with itself.

use atomos_test_world::{Kind, escape, unescape};

use super::{Breaker, Check, Expectation, Level};
use crate::schema::Config;
use crate::schema::firewall::Port;
use crate::schema::networks::{Internet, Role};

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
        /// What it would be: `port` or `status`.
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
/// mends it -- or that has none -- its id, `unbreakable`, and why. A claim
/// broken as its kind is broken is on no line: the daemon knows how.
#[must_use]
pub fn breakers(expectations: &[Expectation]) -> String {
    let mut out = String::new();
    for expectation in expectations {
        let fields = match &expectation.breaker {
            Breaker::OfItsKind => continue,
            Breaker::Commands { breaks, mends } => {
                vec![expectation.id.as_str(), "commands", breaks, mends]
            }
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
    /// The WLANs it joins, whose access points a test stands for on radios
    /// of its own.
    pub radios: Vec<Radio>,
    /// Each way out the machine is on at a fixed address, with the
    /// router it leaves through (Q-275): where the world stands
    /// on it.
    pub gateways: Vec<(String, String)>,
    /// The DNS threat feeds it fetches (decision 0089), each with the vault
    /// entry abuse.ch's key is in where the feed needs it: the world serves
    /// each at its address, its list naming [`super::world::LISTED`].
    pub feeds: Vec<Fed>,
    /// The backup hub that pulls it and that it fetches its backups back
    /// from (Q-454), a machine of its project, which a test boots beside it.
    pub hub: Option<Pulling>,
    /// The receiver it ships its journal to (roadmap M7.5), by the address
    /// the project names: a test's own receiver stands there, and the
    /// shipper is told the authority the world certifies it by.
    pub telemetry: Option<String>,
    /// The files its operator's tests place (roadmap M3.151), which `atomos
    /// test` reads from the project and lays in the test's layer.
    pub fixtures: Vec<Fixture>,
    /// What shows on the machine's screen, where something does: a test
    /// starts it with a display adapter, as the machine has one.
    pub screens: Vec<Shown>,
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
}

impl Fed {
    /// Its page as the world serves it, a `page` line: at the feed's host
    /// and path -- `key` in it where the feed needs one -- answering the
    /// world's list in the feed's format ([`super::world::listed`]). DB-IP's
    /// database is packed with gzip, and a page of the world is text
    /// (decision 0092): its host answers that there is nothing there, 404,
    /// at every month's address. The fetcher reached it, and does not ask
    /// it again within minutes, as a host that never answered would be
    /// (decision 0089); the sets of countries hold by the image's floor.
    #[must_use]
    pub fn page(&self, key: &str) -> String {
        let host = self.feed.host();
        // Every feed has an address ([`atomos_feeds::feed::Feed::urls`]);
        // DB-IP's first is a month's.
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
            ("200", super::world::listed(self.feed))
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
/// what it is found by, the subvolume mounted where it names one, and where
/// it is mounted -- which its claims name.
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

/// The world file, as [`world`] writes it, read back for what a test stands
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
    use crate::schema::vault::Unlock;
    let mut read = World::default();
    for (index, line) in atomos_test_world::read(text)?.into_iter().enumerate() {
        match (line.kind, &line.fields[..]) {
            (Kind::Resolver, [address, proven]) => read.resolvers.push(Resolver {
                address: address.clone(),
                proven: (proven != "-").then(|| proven.clone()),
            }),
            (Kind::Clock, [server]) => read.clocks.push(server.clone()),
            (Kind::Name, [name, address]) => read
                .names
                .push((name.clone(), (address != "-").then(|| address.clone()))),
            (Kind::Mount, [by, name, subvolume, path])
                if matches!(by.as_str(), "label" | "uuid") =>
            {
                read.mounts.push(StandIn {
                    by_uuid: by == "uuid",
                    name: name.clone(),
                    subvolume: (subvolume != "-").then(|| subvolume.clone()),
                    path: path.clone(),
                });
            }
            (Kind::Pool, [name, disks, least]) => {
                read.pools.push(pool_read(index + 1, name, disks, least)?);
            }
            (Kind::Partition, [name, bytes]) => {
                read.partitions
                    .push(partition_read(index + 1, name, bytes)?);
            }
            (Kind::Page, [host, port, path, status, contains]) => {
                read.pages
                    .push(page_read(index + 1, host, (port, path), status, contains)?);
            }
            // The prober's to stand where, as a device (Q-159, Q-251).
            (Kind::Tunnel, [network, address, port, aside]) => {
                read.tunnels
                    .push(tunnel_read(index + 1, [network, address, port, aside])?);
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
            (Kind::Feed, [word, entry]) => {
                read.feeds.push(fed_read(index + 1, word, entry)?);
            }
            (Kind::Hub, [name, pulled]) => {
                read.hub = Some(Pulling {
                    name: name.clone(),
                    pulled: pulled.clone(),
                });
            }
            (Kind::Telemetry, [to]) => read.telemetry = Some(to.clone()),
            (Kind::Fixture, [claim, to, mode, owner]) => {
                read.fixtures
                    .push(fixture_read(index + 1, [claim, to, mode, owner])?);
            }
            (Kind::Screen, [word]) => read.screens.push(Shown::read(index + 1, word)?),
            (Kind::Vault, [way]) => {
                read.vault = Some(match way.as_str() {
                    "hypervisor" => Unlock::Hypervisor,
                    "passphrase" => Unlock::Passphrase,
                    // The test stands in for atomos Setup (decision 0258).
                    "tpm" => Unlock::Tpm,
                    other => {
                        return Err(Error::Vault {
                            line: index + 1,
                            way: other.to_owned(),
                        });
                    }
                });
            }
            // A mount found by neither a label nor a UUID.
            _ => {
                return Err(Error::FoundBy { line: index + 1 });
            }
        }
    }
    Ok(read)
}

/// A `tunnel` line of the world, the `line`th, read: the network `WireGuard`
/// makes, the machine's address on it, the port it listens on, and the
/// address set aside for a device of the test's own, `-` for none.
fn tunnel_read(
    line: usize,
    [network, address, port, aside]: [&String; 4],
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
/// for (Q-150); a line for each network of its own `WireGuard` makes, `tunnel`, its name and the
/// machine's address on it, which the world joins through the tunnel and
/// the prober stands on as a device does (Q-159); for a domain kept by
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
/// Q-287); for each WLAN it joins, `radio`, the network, the name it is broadcast under and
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
        let aside = access.and_then(|access| super::wireguard::set_aside(config, access));
        world_line(
            &mut out,
            Kind::Tunnel,
            &[
                &network.name.value,
                &network.address.value.to_string(),
                &port,
                aside.as_deref().unwrap_or("-"),
            ],
        );
    }
    kept_with(&mut out, config);
    fetched_by(&mut out, config);
    pulled_by(&mut out, config);
    shipped_to(&mut out, config);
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
        world_line(out, Kind::Feed, &[feed.word(), entry]);
    }
}

/// The backup hub that pulls `config` (Q-454), a `hub` line: the hub's name
/// and the machine's own, which a test boots the hub beside.
fn pulled_by(out: &mut String, config: &Config) {
    if let Some(hub) = config.backup.as_ref().and_then(|backup| backup.to.as_ref()) {
        world_line(out, Kind::Hub, &[&hub.name, &config.name.value]);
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
/// nowhere else is the shipper built.
fn shipped_to(out: &mut String, config: &Config) {
    if let Some(telemetry) = config
        .telemetry
        .as_ref()
        .filter(|_| config.ships_its_journal())
    {
        world_line(out, Kind::Telemetry, &[&telemetry.value.to.value]);
    }
}

/// A `feed` line's fields, at `line`: the feed its word names, and the vault
/// entry or `-`.
fn fed_read(line: usize, word: &str, entry: &str) -> Result<Fed, Error> {
    Ok(Fed {
        feed: word.parse().map_err(|_| Error::Feed {
            line,
            word: word.to_owned(),
        })?,
        entry: (entry != "-").then(|| entry.to_owned()),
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
        Check::SymlinkTargetEndsWith { path, suffix } => two("symlink-ends-with", path, suffix),
        Check::PathIs { path, kind } => two("path-is", path, kind.word()),
        Check::FileMode { path, bits } => two("file-mode", path, &format!("{bits:o}")),
        Check::FileOwner { path, owner } => two("file-owner", path, owner),
        Check::FileAcl { path, entry } => two("file-acl", path, entry),
        Check::FileGroup { path, group } => two("file-group", path, group),
        Check::NoPrivateKeyMaterial { root } => vec!["no-private-keys".to_owned(), root.clone()],
        Check::Unbuilt { why, claim } => {
            let mut fields = vec!["unbuilt".to_owned(), why.clone()];
            fields.extend(self::check(claim));
            fields
        }
        Check::NoLogFiles { root, excused } => listed("no-log-files", Some(root), excused),
        Check::TimeZoneIs { zone } => vec!["timezone".to_owned(), zone.clone()],
        Check::ConsoleKeymapIs { layout } => vec!["keymap".to_owned(), layout.clone()],
        Check::MachineIdKept => vec!["machine-id-kept".to_owned()],
        Check::UdfMountedReadOnly { directory } => {
            vec!["udf-read-only".to_owned(), directory.clone()]
        }
        Check::Apart { network } => vec!["apart".to_owned(), network.clone()],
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
        Check::DhcpHeldBack {
            interface,
            holding,
            releasing,
        } => three("dhcp-held-back", interface, holding, releasing),
        Check::IngressLatePort {
            interface,
            networks,
        } => listed("xdp-late-port", Some(interface), networks),
        Check::IngressVlanRemade {
            interface,
            remaking,
        } => two("xdp-vlan-remade", interface, remaking),
        Check::IngressPrivilegeUnheld => vec!["bpf-unheld".to_owned()],
        Check::HardwareSeen { unit, record } => two("hardware-seen", unit, record),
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
        Check::DefaultApplication { media_type, entry } => two(
            "default-application",
            media_type,
            entry.as_deref().unwrap_or("-"),
        ),
        Check::ManualPage { path } => vec!["manual-page".to_owned(), path.clone()],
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
mod tests {
    use super::super::{Breaker, Check, Expectation, Flood, Level, Origin, PathKind};
    use super::write;
    use crate::error::Error;
    use crate::recommended::on;
    use crate::schema::Config;

    /// The machine `gw`'s file `source`, as the one machine of a project
    /// that declares nothing else.
    fn alone(source: &str) -> Result<Config, Error> {
        crate::recommended::alone("gw.atomos.yaml", "gw", source)
    }

    fn claim(check: Check) -> Expectation {
        Expectation {
            breaker: Breaker::OfItsKind,
            id: "area:facet".to_owned(),
            level: Level::Two,
            origin: Origin::declared("hostname", 17),
            check,
        }
    }

    /// Requirement M3.150, the line format of docs/boot/testd.md as the
    /// oracle: a request with its method, its media type and the file its
    /// content is read from -- the content itself `-`, which `atomos test`
    /// fills in -- a node with its value and one without, a certificate's
    /// horizon in seconds, and a journal's line by each of its three.
    #[test]
    fn the_new_lines_are_written_as_the_specification_says() {
        use crate::expectations::{Body, CertFrom, Holding, LoggedBy, PageFrom};

        let page = PageFrom {
            network: "lan".to_owned(),
            on: "lan".to_owned(),
            url: "http://x/readings".to_owned(),
            method: "PUT".to_owned(),
            body: Some(Body {
                from: "tests/a reading.json".to_owned(),
                media_type: "application/json",
            }),
            status: 201,
            holds: Holding::Status,
            seconds: 10,
            answered: true,
        };
        let node = PageFrom {
            method: "GET".to_owned(),
            body: None,
            status: 200,
            holds: Holding::Node {
                path: "$.state".to_owned(),
                value: Some("up".to_owned()),
            },
            answered: false,
            ..page.clone()
        };
        let lines = [
            Check::Page(page),
            Check::Page(PageFrom {
                holds: Holding::Node {
                    path: "$[?@.a == 'b\tc']".to_owned(),
                    value: None,
                },
                ..node.clone()
            }),
            Check::Page(node),
            Check::Certified(CertFrom {
                network: "lan".to_owned(),
                on: "lan".to_owned(),
                name: "x.example".to_owned(),
                port: 4460,
                valid_for: Some(86_400),
                answered: true,
            }),
            Check::Logged(LoggedBy {
                unit: "a.service".to_owned(),
                contains: Some("Started".to_owned()),
                message_id: Some("39f53479d3a045ac8e11786248231fbf".to_owned()),
                severity: Some(atomos_journal::Priority::Error),
                logged: false,
            }),
        ]
        .map(|check| write(&[claim(check)]));
        let head = "area:facet\t2\thostname:17\t";
        assert_eq!(
            lines,
            [
                "http\tlan\tlan\thttp://x/readings\t201\t10\tPUT\tapplication/json\t\
                 tests/a reading.json\t-",
                "http-node-not\tlan\tlan\thttp://x/readings\t200\t10\tGET\t-\t-\t-\t\
                 $[?@.a == 'b\\tc']",
                "http-node-not\tlan\tlan\thttp://x/readings\t200\t10\tGET\t-\t-\t-\t$.state\t\
                 up",
                "tls\tlan\tlan\tx.example\t4460\t86400",
                "journal-not\ta.service\terr\t39f53479d3a045ac8e11786248231fbf\tStarted",
            ]
            .map(|line| format!("{head}{line}\n"))
        );
    }

    #[test]
    fn a_port_is_written_with_its_protocol() {
        // A resolver and a clock answer on UDP; a TCP connection to either
        // says nothing about them, so the harness has to be told which.
        let written = write(&[claim(Check::PortNotReachableFrom {
            network: "guests".to_owned(),
            on: "private".to_owned(),
            port: crate::schema::firewall::Port::udp(123),
        })]);
        assert!(
            written.contains("\tport-closed\tguests\tudp/123\tprivate"),
            "{written}"
        );
    }

    #[test]
    fn a_claim_about_room_is_written_with_its_bytes_and_its_bound() {
        // Technique: partition -- memory and a file system, each bound.
        // Oracle: docs/boot/testd.md's kinds, as the daemon reads them.
        for (check, line) in [
            (
                Check::MemoryAvailable {
                    bytes: 1_073_741_824,
                    at_least: true,
                },
                "\tmemory-available\t1073741824\tat-least",
            ),
            (
                Check::MemoryAvailable {
                    bytes: 1,
                    at_least: false,
                },
                "\tmemory-available\t1\tless-than",
            ),
            (
                Check::SpaceAvailable {
                    path: "/var".to_owned(),
                    bytes: 4096,
                    at_least: true,
                },
                "\tspace-available\t/var\t4096\tat-least",
            ),
            (
                Check::SpaceAvailable {
                    path: "/srv".to_owned(),
                    bytes: 0,
                    at_least: false,
                },
                "\tspace-available\t/srv\t0\tless-than",
            ),
        ] {
            let written = write(&[claim(check)]);
            assert!(written.contains(line), "{written}");
        }
    }

    #[test]
    fn a_claim_is_its_id_its_level_where_it_came_from_and_what_to_do() {
        let written = write(&[claim(Check::FileContains {
            path: "/etc/hostname".to_owned(),
            needle: "gw01".to_owned(),
        })]);
        // The line the specification shows, read from it rather than copied:
        // the daemon's reader is tested against the same line.
        let documented = include_str!("../../../../docs/boot/testd.md")
            .lines()
            .find(|line| line.starts_with("area:facet\t"))
            .expect("the specification shows an example line");
        assert_eq!(written, format!("{documented}\n"));
    }

    #[test]
    fn a_path_claim_says_which_kind_of_thing_it_asks_for() {
        for (kind, word) in [
            (PathKind::Anything, "anything"),
            (PathKind::File, "file"),
            (PathKind::Directory, "directory"),
        ] {
            let written = write(&[claim(Check::PathIs {
                path: "/srv/site".to_owned(),
                kind,
            })]);
            assert_eq!(
                written,
                format!("area:facet\t2\thostname:17\tpath-is\t/srv/site\t{word}\n")
            );
        }
    }

    #[test]
    fn a_claim_from_a_default_says_so_rather_than_naming_a_line() {
        let written = write(&[Expectation {
            breaker: Breaker::OfItsKind,
            origin: Origin::defaulted("ssh"),
            ..claim(Check::ArtefactExists {
                kind: "uki".to_owned(),
            })
        }]);
        assert_eq!(written, "area:facet\t2\tssh:-\tartefact\tuki\n");
    }

    #[test]
    fn a_command_is_the_needle_and_then_the_argument_vector() {
        // The vector is however long it is, so it goes last and nothing after
        // it needs counting.
        let written = write(&[claim(Check::CommandOutputContains {
            argv: vec!["hostname".to_owned(), "--fqdn".to_owned()],
            needle: "gw01.example".to_owned(),
        })]);
        assert_eq!(
            written,
            "area:facet\t2\thostname:17\tcommand-contains\tgw01.example\thostname\t--fqdn\n"
        );
    }

    #[test]
    fn the_networks_are_a_line_each_as_the_document_shows() {
        let config = on(
            "domain: home.arpa\nnetworks:\n  - name: uplink\n    internet: exposed\n  - name: \
             private\n    range: 192.168.10.0/24\n    vlan: 10\n    dhcp: \
             192.168.10.100-192.168.10.200\n",
            "vault:\n  unlock: passphrase\nnetworks:\n  - network: uplink\n  - network: private\n    \
             role: provider\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
        )
        .expect("parses");
        // The example in the document, which is the specification.
        let documented: Vec<&str> = include_str!("../../../../docs/boot/testd.md")
            .lines()
            .skip_while(|line| !line.starts_with("uplink\t"))
            .take_while(|line| !line.starts_with("```"))
            .collect();
        assert_eq!(super::networks(&config), documented.join("\n") + "\n");
    }

    #[test]
    fn a_network_that_names_its_socket_carries_it_and_how_it_arrives() {
        let config = on(
            "networks:\n  - name: uplink\n    internet: exposed\n",
            "target: vm\nnetworks:\n  - network: uplink\n    socket: pci-0000:00:10.0\n    \
             tagged: false\n",
        )
        .expect("parses");
        assert_eq!(
            super::networks(&config),
            "uplink\tconsumer\tdhcp\t-\texposed\t-\tpci-0000:00:10.0\tuntagged\t-\t-\n"
        );
        // Behind somebody else's router, with the range it hands out of.
        let behind = on(
            "networks:\n  - name: home\n    internet: outbound\n    range: 192.168.1.0/24\n",
            "networks:\n  - network: home\n",
        )
        .expect("parses");
        assert_eq!(
            super::networks(&behind),
            "home\tconsumer\tdhcp\t-\toutbound\t-\t-\t-\t192.168.1.0/24\t-\n"
        );
        // Each of several ways out with its place (Q-272).
        let ordered = on(
            "networks:\n  - name: home\n    internet: outbound\n  - name: lte\n    internet: \
             outbound\n",
            "networks:\n  - network: home\n    priority: 1\n  - network: lte\n    priority: 2\n",
        )
        .expect("parses");
        assert_eq!(
            super::networks(&ordered),
            "home\tconsumer\tdhcp\t-\toutbound\t-\t-\t-\t-\t1\n\
             lte\tconsumer\tdhcp\t-\toutbound\t-\t-\t-\t-\t2\n"
        );
    }

    #[test]
    fn the_bindings_are_read_back_out_of_the_lines_the_document_shows() {
        let documented: Vec<&str> = include_str!("../../../../docs/boot/testd.md")
            .lines()
            .skip_while(|line| !line.starts_with("uplink\t"))
            .take_while(|line| !line.starts_with("```"))
            .collect();
        let read = super::bindings(&(documented.join("\n") + "\n")).expect("read");
        assert_eq!(
            read,
            [
                super::Binding {
                    network: "uplink".to_owned(),
                    socket: None,
                    tagged: false,
                },
                super::Binding {
                    network: "private".to_owned(),
                    socket: None,
                    tagged: false,
                },
            ]
        );
        let bound = super::bindings(
            "uplink\tconsumer\tdhcp\t-\texposed\t-\tpci-0000:00:10.0\tuntagged\t-\t-\n\
             lan\tprovider\t10.0.0.1/24\t10\t-\t-\t52:54:00:00:30:02\ttagged\t-\t-\n",
        )
        .expect("read");
        assert_eq!(bound[0].socket.as_deref(), Some("pci-0000:00:10.0"));
        assert!(!bound[0].tagged);
        assert_eq!(bound[1].socket.as_deref(), Some("52:54:00:00:30:02"));
        assert!(bound[1].tagged);
    }

    #[test]
    fn a_networks_line_that_is_not_one_is_refused_by_its_number() {
        assert_eq!(
            super::bindings("uplink\tconsumer\n").map_err(|error| error.to_string()),
            Err("line 1: 2 fields, and a network is ten".to_owned())
        );
        assert_eq!(
            super::bindings("a\tb\tc\td\te\tf\tg\tsometimes\t-\t-\n")
                .map_err(|error| error.to_string()),
            Err("line 1: \"sometimes\" is neither tagged, untagged nor -".to_owned())
        );
        assert_eq!(super::bindings(""), Ok(Vec::new()));
    }

    #[test]
    fn a_field_reads_back_as_it_was_before_it_was_escaped() {
        for field in ["plain", "a\tb", "two\nlines", "back\\slash", "\\t"] {
            assert_eq!(super::unescape(&super::escape(field)), field);
        }
    }

    #[test]
    fn a_network_of_its_own_wireguard_makes_is_a_tunnel_line_of_the_world() {
        // Q-159: the world joins it through the tunnel, and the prober stands
        // on it as a device does, at the machine's address there.
        let tunnelled = |range: &str| {
            on(
                &format!(
                    "domain: home.arpa\nnetworks:\n  - name: uplink\n    internet: exposed\n  - \
                     name: vpn\n    range: {range}\n    wireguard:\n      peers:\n        - name: \
                     sensor-hall\n          address: 10.99.0.2\n          key: \
                     AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n"
                ),
                "networks:\n  - network: uplink\n  - network: vpn\n    role: provider\ndns:\n  \
                 upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n",
            )
            .expect("parses")
        };
        let config = tunnelled("10.99.0.0/24");
        let world = super::world(&config);
        // With its port and the address set aside for a device of the
        // test's own (Q-251): the highest nobody holds, the lowest being the
        // one the claims ask nobody answers for.
        assert!(
            world.contains("\ntunnel\tvpn\t10.99.0.1/24\t51820\t10.99.0.254\n"),
            "{world}"
        );
        assert_eq!(
            super::world_read(&world).map(|read| read.tunnels),
            Ok(vec![super::Tunnel {
                network: "vpn".to_owned(),
                address: "10.99.0.1/24".to_owned(),
                port: 51820,
                aside: Some("10.99.0.254".to_owned()),
            }])
        );
        // A network with room for nobody but the machine and its peer sets
        // nothing aside.
        let full = tunnelled("10.99.0.0/30");
        assert!(
            super::world(&full).contains("\ntunnel\tvpn\t10.99.0.1/30\t51820\t-\n"),
            "{}",
            super::world(&full)
        );
        assert!(super::world_read("tunnel\tvpn\t10.99.0.1/24\tport\t-").is_err());
    }

    #[test]
    fn a_wlan_is_a_radio_line_of_the_world_without_its_passphrase() {
        // The access point a test stands for: the name it broadcasts, and
        // where its passphrase is -- the vault's entry, never the secret.
        let config = on(
            "sites:\n  - name: here\n    timezone: UTC\n    country: AT\nnetworks:\n  - name: \
             shop\n    internet: outbound\n    wifi:\n      ssid: \
             'Cafe\\Guest'\n      passphrase: vault:wifi\n",
            "target: vm\nnetworks:\n  - network: shop\nhardware: [wifi]\nvault:\n  unlock: \
             hypervisor\n",
        )
        .expect("parses");
        let world = super::world(&config);
        // Escaped as every field is: the backslash twice.
        assert!(
            world.starts_with("radio\tshop\tCafe\\\\Guest\twifi\n"),
            "{world}"
        );
        assert_eq!(
            super::world_read(&world).map(|read| read.radios),
            Ok(vec![super::Radio {
                network: "shop".to_owned(),
                ssid: "Cafe\\Guest".to_owned(),
                entry: "wifi".to_owned(),
            }])
        );
        assert!(super::world_read("radio\tshop\tShop").is_err());
    }

    #[test]
    fn a_name_a_test_resolves_is_a_name_line_of_the_world() {
        // Q-186: the world has it, at the test's address or at its own.
        let config = on(
            "domain: home.arpa\nnetworks:\n  - name: uplink\n    internet: exposed\n  - name: \
             lan\n    range: 192.168.10.0/24\n    vlan: 10\n",
            "vault:\n  unlock: passphrase\nnetworks:\n  - network: uplink\n  - network: lan\n    \
             role: provider\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\ntests:\n  - name: \
             wiki\n    resolves: wiki.example.org\n    from: lan\n  - name: shop\n    resolves: \
             shop.example.net\n    address: 203.0.113.7\n    from: lan\n",
        )
        .expect("parses");
        let world = super::world(&config);
        assert!(
            world.contains("\nname\twiki.example.org\t-\nname\tshop.example.net\t203.0.113.7\n"),
            "{world}"
        );
        assert_eq!(
            super::world_read(&world).map(|read| read.names),
            Ok(vec![
                ("wiki.example.org".to_owned(), None),
                (
                    "shop.example.net".to_owned(),
                    Some("203.0.113.7".to_owned())
                ),
            ])
        );
    }

    #[test]
    fn each_module_that_holds_the_screen_is_a_screen_line_of_the_world() {
        // Technique: equivalence partitioning -- no module that holds the
        // screen, a kiosk, a desktop. Oracle: docs/boot/testd.md's world,
        // a `screen` line for each, which a test starts the machine with a
        // display adapter for.
        let none = alone("users:\n  - name: ada\n    service: false\n    shell: /bin/bash\n")
            .expect("parses");
        assert_eq!(super::world(&none), "");
        let kiosk = alone(
            "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  command: \
             [/usr/bin/app]\n  display: graphical\n",
        )
        .expect("parses");
        let desktop = alone(
            "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\n\
             desktop:\n  users: [ada]\n",
        )
        .expect("parses");
        for (config, shown) in [
            (&kiosk, super::Shown::Kiosk),
            (&desktop, super::Shown::Desktop),
        ] {
            let world = super::world(config);
            assert_eq!(world, format!("screen\t{}\n", shown.word()));
            assert_eq!(
                super::world_read(&world).map(|read| read.screens),
                Ok(vec![shown])
            );
        }
        assert_eq!(
            super::world_read("screen\tprojector"),
            Err(super::Error::Screen {
                line: 1,
                word: "projector".to_owned(),
            })
        );
    }

    #[test]
    fn a_mount_by_its_label_or_its_uuid_is_a_mount_line_of_the_world() {
        // M3.24: a test stands a blank disk in for each, found as the mount
        // finds it, with the subvolume it mounts.
        let config = alone(
            "mounts:\n  - path: /srv/work\n    label: atomos-work\n  - path: /srv/data\n    \
             uuid: 0b1d6e8a-3c1f-4c0e-9d62-1f2e3a4b5c6d\n    subvolume: data\n",
        )
        .expect("parses");
        let world = super::world(&config);
        assert_eq!(
            world,
            "mount\tlabel\tatomos-work\t-\t/srv/work\n\
             mount\tuuid\t0b1d6e8a-3c1f-4c0e-9d62-1f2e3a4b5c6d\tdata\t/srv/data\n"
        );
        assert_eq!(
            super::world_read(&world).map(|read| read.mounts),
            Ok(vec![
                super::StandIn {
                    by_uuid: false,
                    name: "atomos-work".to_owned(),
                    subvolume: None,
                    path: "/srv/work".to_owned(),
                },
                super::StandIn {
                    by_uuid: true,
                    name: "0b1d6e8a-3c1f-4c0e-9d62-1f2e3a4b5c6d".to_owned(),
                    subvolume: Some("data".to_owned()),
                    path: "/srv/data".to_owned(),
                },
            ])
        );
        assert!(super::world_read("mount\tpath\t/srv\t-\t/srv").is_err());
        assert!(
            super::world_read("mount\tlabel\twork\t-").is_err(),
            "no path"
        );
    }

    #[test]
    fn a_pool_of_a_machine_that_is_not_virtual_is_a_pool_line_of_the_world() {
        // Q-370: a test stands in a marked disk for each of its disks; a
        // virtual machine's pools are partitions of its own disk, which a
        // test lays on it as the installer does (decision 0141).
        let pools = "pools:\n  - name: data\n    disks: 2\n    datasets:\n      \
                     - name: srv\n        path: /srv\n  - name: logs\n    disks: 1\n    \
                     mirrored: false\n    datasets:\n      - name: logs\n        \
                     path: /var/logs\n";
        let installed = alone(pools).expect("parses");
        let world = super::world(&installed);
        assert_eq!(
            world,
            "pool\tdata\t2\t536870912\npool\tlogs\t1\t536870912\n"
        );
        let members = |pool: &str, disks, least| super::Members {
            pool: pool.to_owned(),
            disks,
            least,
        };
        assert_eq!(
            super::world_read(&world).map(|read| read.pools),
            Ok(vec![
                members("data", 2, 512 << 20),
                members("logs", 1, 512 << 20)
            ])
        );
        let vm = alone(&format!(
            "target: vm\n{}",
            pools
                .replace("disks: 2\n", "disks: 1\n    mirrored: false\n")
                .replace("disks: 1\n", "disks: 1\n    capacity: 1GiB\n")
        ))
        .expect("parses");
        let world = super::world(&vm);
        assert_eq!(
            world,
            "partition\tdata\t1073741824\npartition\tlogs\t1073741824\n"
        );
        let read = super::world_read(&world).expect("read");
        assert_eq!(
            read.partitions,
            [
                super::Partition {
                    pool: "data".to_owned(),
                    bytes: 1 << 30
                },
                super::Partition {
                    pool: "logs".to_owned(),
                    bytes: 1 << 30
                }
            ]
        );
        assert_eq!(read.pools, []);
        assert!(super::world_read("partition\tdata\tlarge").is_err());
        assert!(super::world_read("pool\tdata\ttwo\t536870912").is_err());
        assert!(super::world_read("pool\tdata\t2\tlarge").is_err());
        assert!(super::world_read("pool\tdata\t2").is_err());
    }

    #[test]
    fn a_page_the_project_asks_of_the_machine_is_a_page_line_of_the_world() {
        // M1.7: the world serves it as it is to be answered -- not one
        // turned round, nor one in the clear, which no machine asks, nor
        // another kind; and nothing the prober asks from a network.
        let mut config = on(
            "networks:\n  - name: lan\n    internet: none\n",
            "networks:\n  - network: lan\ntests:\n  - name: status\n    http: https://status.example.net/health?full=1#top\n    \
             contains: all well\n    from: lan\n  - name: wiki\n    http: \
             https://wiki.example.org:8443\n    status: 302\n    from: lan\n  - name: gone\n    \
             http: https://gone.example.org/\n    holds: false\n    from: lan\n  - name: ssh\n    \
             port: tcp/22\n    from: lan\n  - name: plain\n    http: http://plain.example.org/\n    \
             from: lan\n",
        )
        .expect("parses");
        assert!(
            !super::world(&config).contains("page\t"),
            "the prober's own"
        );
        config.asks = std::mem::take(&mut config.tests);
        let world = super::world(&config);
        assert_eq!(
            world,
            "page\tstatus.example.net\t443\t/health?full=1\t200\tall well\n\
             page\twiki.example.org\t8443\t/\t302\t\n"
        );
        assert_eq!(
            super::world_read(&world).map(|read| read.pages),
            Ok(vec![
                super::Page {
                    host: "status.example.net".to_owned(),
                    port: 443,
                    path: "/health?full=1".to_owned(),
                    status: 200,
                    contains: Some("all well".to_owned()),
                },
                super::Page {
                    host: "wiki.example.org".to_owned(),
                    port: 8443,
                    path: "/".to_owned(),
                    status: 302,
                    contains: None,
                },
            ])
        );
        assert!(super::world_read("page\twiki\t443\t/\tok\t").is_err());
        assert!(super::world_read("page\twiki\tport\t/\t200\t").is_err());
    }

    #[test]
    fn a_resolver_is_written_with_the_name_it_proves_or_a_dash_in_the_clear() {
        // A name written, which the world's certificate is for; and in the
        // clear, a dash, which the prober serves on port 53 alone.
        for (written, proven) in [("dns.example.net", Some("dns.example.net")), ("none", None)] {
            let config = on(
                "domain: home.arpa\nnetworks:\n  - name: uplink\n    internet: exposed\n  \
                 - name: private\n    range: 192.168.10.0/24\n    vlan: 10\n",
                &format!(
                    "target: vm\nnetworks:\n  - network: uplink\n  - \
                     network: private\n    role: provider\ndns:\n  upstream: [192.0.2.53, \
                     192.0.2.54]\n  tls_name: {written}\nvault:\n  unlock: hypervisor\n"
                ),
            )
            .unwrap_or_else(|error| panic!("{written}: {}", atomos_error::said(&error)));
            let world = super::world(&config);
            let field = proven.unwrap_or("-");
            let lines = format!("resolver\t192.0.2.53\t{field}\nresolver\t192.0.2.54\t{field}\n");
            assert!(world.starts_with(&lines), "{world}");
            assert_eq!(
                super::world_read(&lines).map(|read| read.resolvers),
                Ok(["192.0.2.53", "192.0.2.54"]
                    .map(|address| super::Resolver {
                        address: address.to_owned(),
                        proven: proven.map(str::to_owned),
                    })
                    .to_vec())
            );
        }
        assert!(super::world_read("resolver\t192.0.2.53\n").is_err());
    }

    #[test]
    fn the_world_s_vault_line_reads_back_the_tpm_s_way() {
        // The test stands in for atomos Setup where the TPM opens the vault
        // (decision 0258).
        assert_eq!(
            super::world_read("vault\ttpm").map(|read| read.vault),
            Ok(Some(crate::schema::vault::Unlock::Tpm))
        );
    }

    #[test]
    fn the_world_is_a_line_for_each_resolver_and_the_vault_as_the_document_shows() {
        let vaulted = |target: &str, unlock: &str| {
            on(
                "domain: home.arpa\nnetworks:\n  - name: uplink\n    internet: exposed\n  - name: \
                 private\n    range: 192.168.10.0/24\n    vlan: 10\n",
                &format!(
                    "target: {target}\nnetworks:\n  - network: uplink\n    pppoe:\n      \
                     username: office@isp.example\n      password: vault:isp\n  - network: \
                     private\n    role: provider\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n\
                     vault:\n  unlock: {unlock}\n"
                ),
            )
            .unwrap_or_else(|error| panic!("{unlock}: {}", atomos_error::said(&error)))
        };
        let documented: Vec<&str> = include_str!("../../../../docs/boot/testd.md")
            .lines()
            .skip_while(|line| !line.starts_with("resolver\t"))
            .take_while(|line| !line.starts_with("```"))
            .collect();
        assert_eq!(
            super::world(&vaulted("vm", "hypervisor")),
            documented.join("\n") + "\n"
        );
        let nothing = alone("").expect("parses");
        assert_eq!(super::world(&nothing), "");
        // A person at its console, or the TPM, whose staged seal the test
        // stands in for atomos Setup with (decision 0258).
        assert!(super::world(&vaulted("vm", "passphrase")).ends_with("\nvault\tpassphrase\n"));
        assert!(super::world(&vaulted("installation", "tpm")).ends_with("\nvault\ttpm\n"));

        // And read back as a test reads it: what it stands in for.
        assert_eq!(
            super::world_read(&documented.join("\n")),
            Ok(super::World {
                resolvers: ["9.9.9.9", "149.112.112.112"]
                    .map(|address| super::Resolver {
                        address: address.to_owned(),
                        proven: Some("dns.quad9.net".to_owned()),
                    })
                    .to_vec(),
                providers: vec![super::Provider {
                    network: "uplink".to_owned(),
                    account: "office@isp.example".to_owned(),
                    entry: "isp".to_owned(),
                }],
                vault: Some(crate::schema::vault::Unlock::Hypervisor),
                clocks: crate::choices::TIME_SERVERS
                    .iter()
                    .map(|server| (*server).to_owned())
                    .collect(),
                keeper: None,
                tunnels: Vec::new(),
                names: Vec::new(),
                pages: Vec::new(),
                mounts: Vec::new(),
                pools: Vec::new(),
                partitions: Vec::new(),
                radios: Vec::new(),
                gateways: Vec::new(),
                feeds: vec![super::Fed {
                    feed: atomos_feeds::feed::Feed::Feodo,
                    entry: None,
                }],
                hub: None,
                telemetry: None,
                fixtures: Vec::new(),
                screens: Vec::new(),
            })
        );
        // A fixed public address's router, where the world stands on its
        // network (Q-275); and read back.
        let fixed = on(
            "networks:\n  - name: uplink\n    internet: exposed\n",
            "networks:\n  - network: uplink\n    address: 198.51.100.20/24\n    gateway: \
             198.51.100.1\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
        )
        .expect("parses");
        assert!(
            super::world(&fixed)
                .lines()
                .any(|line| line == "gateway\tuplink\t198.51.100.1"),
            "{}",
            super::world(&fixed)
        );
        assert_eq!(
            super::world_read(&super::world(&fixed)).map(|read| read.gateways),
            Ok(vec![("uplink".to_owned(), "198.51.100.1".to_owned())])
        );
        assert_eq!(super::world_read(""), Ok(super::World::default()));
        assert!(super::world_read("dyndns\tddclient\ta\tb\tc\td\t-").is_err());
        assert!(super::world_read("vault\tpin").is_err());
        assert!(super::world_read("clock").is_err());
        assert!(super::world_read("time\tnow").is_err());
        assert_eq!(
            super::world_read("feed\turlhaus\tabuse-ch").map(|read| read.feeds),
            Ok(vec![super::Fed {
                feed: atomos_feeds::feed::Feed::Urlhaus,
                entry: Some("abuse-ch".to_owned()),
            }])
        );
        assert_eq!(
            super::world_read("feed\tspamhaus\t-"),
            Err(super::Error::Feed {
                line: 1,
                word: "spamhaus".to_owned(),
            })
        );
    }

    #[test]
    fn the_world_serves_spamhaus_s_list_as_a_page_and_db_ip_s_packed_database_as_nothing_there() {
        let page = |feed| super::Fed { feed, entry: None }.page("");
        let drop = page(atomos_feeds::feed::Feed::Drop);
        assert!(drop.contains("www.spamhaus.org"), "{drop}");
        assert!(drop.contains("/drop/drop.txt\t200\t"), "{drop}");
        // Gzip is no text a page of the world's holds: its host answers 404,
        // so that the fetcher reached it and does not retry it.
        let countries = page(atomos_feeds::feed::Feed::Countries);
        assert!(
            countries.starts_with("page\tdownload.db-ip.com\t443\t/free/dbip-country-lite-")
                && countries.ends_with("\t404\t\n"),
            "{countries}"
        );
    }

    #[test]
    fn a_kept_domain_is_a_line_naming_its_provider_and_where_its_secret_is() {
        // Q-135, Q-170: the prober stands for the provider, with the secret
        // the test's copy of the vault holds -- never in the line itself.
        let kept = |block: &str| {
            on(
                "domain: office.example.com\nnetworks:\n  - name: uplink\n    internet: exposed\n",
                &format!(
                    "networks:\n  - network: uplink\nvault:\n  unlock: passphrase\ndyndns:\n{block}"
                ),
            )
            .expect("parses")
        };
        let rfc2136 = super::world(&kept(
            "  rfc2136: ns1.example.net\n  key_name: \
             office-update.example.net\n  key: vault:tsig\n",
        ));
        assert!(
            rfc2136.contains(
                "\ndyndns\trfc2136\tns1.example.net\toffice.example.com\t\
                 office-update.example.net\ttsig\t-\n"
            ),
            "{rfc2136}"
        );
        let dyndns2 = super::world(&kept(
            "  dyndns2: https://dyndns.example.net/nic/update\n  username: \
             office\n  password: vault:dyndns\n  address_from: https://checkip.example.net\n",
        ));
        assert_eq!(
            super::world_read(&dyndns2).map(|read| read.keeper),
            Ok(Some(super::Keeper {
                protocol: crate::schema::dyndns::Protocol::Dyndns2,
                server: "https://dyndns.example.net/nic/update".to_owned(),
                domain: "office.example.com".to_owned(),
                account: "office".to_owned(),
                entry: "dyndns".to_owned(),
                address_from: Some("https://checkip.example.net".to_owned()),
            }))
        );
        assert_eq!(
            super::world_read(&rfc2136)
                .ok()
                .and_then(|read| read.keeper)
                .and_then(|keeper| keeper.address_from),
            None
        );
    }

    #[test]
    fn a_shipped_journal_is_a_line_naming_its_receiver_where_the_shipper_is_built() {
        // Roadmap M7.5: a test's own receiver stands at the address, and the
        // shipper is told the world's authority -- where it is built at all,
        // which a vault opened at boot needs.
        let shipping = |vault: &str| {
            on(
                "domain: office.example.com\nnetworks:\n  - name: lan\n    internet: none\n\
                 telemetry:\n  to: https://10.0.2.2:4318\n",
                &format!("networks:\n  - network: lan\n{vault}"),
            )
            .expect("parses")
        };
        let shipped = super::world(&shipping("vault:\n  unlock: passphrase\n"));
        assert!(
            shipped
                .lines()
                .any(|line| line == "telemetry\thttps://10.0.2.2:4318"),
            "{shipped}"
        );
        assert_eq!(
            super::world_read(&shipped).map(|read| read.telemetry),
            Ok(Some("https://10.0.2.2:4318".to_owned()))
        );
        let unshipped = super::world(&shipping(""));
        assert!(!unshipped.contains("telemetry"), "{unshipped}");
        assert_eq!(
            super::world_read(&unshipped).map(|read| read.telemetry),
            Ok(None)
        );
    }

    #[test]
    fn the_breakers_are_a_line_for_each_claim_its_module_breaks_as_the_document_shows() {
        let config = crate::recommended::alone("gw01.atomos.yaml", "gw01", "").expect("parses");
        let derived: Vec<_> = crate::expectations::derive(&config)
            .into_iter()
            .filter(|claim| {
                matches!(
                    claim.id.as_str(),
                    "system:hostname/live" | "system:locale/live"
                )
            })
            .collect();
        let documented: Vec<&str> = include_str!("../../../../docs/boot/testd.md")
            .lines()
            .skip_while(|line| !line.starts_with("system:hostname/live\tcommands\t"))
            .take_while(|line| !line.starts_with("```"))
            .collect();
        assert_eq!(super::breakers(&derived), documented.join("\n") + "\n");
        // A claim broken as its kind is: on no line.
        let file = crate::expectations::derive(&config)
            .into_iter()
            .filter(|claim| claim.id == "system:hostname/file")
            .collect::<Vec<_>>();
        assert_eq!(file[0].breaker, Breaker::OfItsKind);
        assert_eq!(super::breakers(&file), "");
    }

    #[test]
    fn the_hardware_seen_is_its_reader_s_unit_and_record() {
        assert!(
            write(&[claim(Check::HardwareSeen {
                unit: "atomos-update-hardware.service".to_owned(),
                record: "/run/atomos-update-hardware/inventory".to_owned(),
            })])
            .ends_with(
                "\thardware-seen\tatomos-update-hardware.service\t\
                 /run/atomos-update-hardware/inventory\n"
            )
        );
    }

    #[test]
    fn a_client_kept_apart_reaching_the_machine_is_its_network_and_then_the_port() {
        assert!(
            write(&[claim(Check::ReachedApart {
                network: "lan".to_owned(),
                port: crate::schema::firewall::Port::tcp(22),
            })])
            .ends_with("\treached-apart\tlan\ttcp/22\n")
        );
    }

    #[test]
    fn a_flood_a_forger_and_a_bogon_are_their_networks_and_then_the_port() {
        let port = crate::schema::firewall::Port::tcp(443);
        let line = |check: Check| write(&[claim(check)]);
        assert!(
            line(Check::Synproxied {
                network: "uplink".to_owned(),
                port,
                scale: 7,
            })
            .ends_with("\tsynproxied\tuplink\ttcp/443\t7\n")
        );
        assert!(
            line(Check::WindowScaled {
                network: "uplink".to_owned(),
                port,
                scale: 7,
            })
            .ends_with("\twindow-scaled\tuplink\ttcp/443\t7\n")
        );
        assert!(
            line(Check::Unspoofed {
                network: "private".to_owned(),
                forged: "uplink".to_owned(),
                port,
            })
            .ends_with("\tunspoofed\tprivate\tuplink\ttcp/443\n")
        );
        assert!(
            line(Check::BogonRefused {
                network: "uplink".to_owned(),
                port,
            })
            .ends_with("\tbogon-refused\tuplink\ttcp/443\n")
        );
        assert!(line(Check::IngressVerdicts).ends_with("\txdp-verdicts\n"));
        assert!(
            line(Check::IngressAttached {
                interface: "lan".to_owned(),
            })
            .ends_with("\txdp-attached\tlan\n")
        );
        assert!(
            line(Check::IngressServed {
                interface: "lan".to_owned(),
            })
            .ends_with("\txdp-served\tlan\n")
        );
        assert!(
            line(Check::IngressLatePort {
                interface: "lan".to_owned(),
                networks: vec!["lan".to_owned(), "voice".to_owned()],
            })
            .ends_with("\txdp-late-port\tlan\tlan\tvoice\n")
        );
        assert!(
            line(Check::IngressVlanRemade {
                interface: "voice".to_owned(),
                remaking: "nmcli".to_owned(),
            })
            .ends_with("\txdp-vlan-remade\tvoice\tnmcli\n")
        );
        assert!(
            line(Check::IngressJudged {
                interface: "guests".to_owned(),
                number: 3,
                vlan: 20,
            })
            .ends_with("\txdp-judged\tguests\t3\t20\n")
        );
        assert!(line(Check::IngressPrivilegeUnheld).ends_with("\tbpf-unheld\n"));
        assert!(
            line(Check::DhcpHeldBack {
                interface: "guests".to_owned(),
                holding: "hold\nback".to_owned(),
                releasing: "release".to_owned(),
            })
            .ends_with("\tdhcp-held-back\tguests\thold\\nback\trelease\n")
        );
        for (flood, written) in [
            (Flood::MadeUp, "made-up"),
            (Flood::SpoofedSource, "spoofed-source"),
            (Flood::DoubleTagged, "double-tagged"),
        ] {
            assert!(
                line(Check::DhcpFloodWithstood {
                    network: "lan".to_owned(),
                    flood,
                })
                .ends_with(&format!("\tdhcp-flood-withstood\tlan\t{written}\n"))
            );
        }
        assert!(
            line(Check::AnsweredAfar {
                network: "lte".to_owned(),
                port,
            })
            .ends_with("\tanswered-afar\tlte\ttcp/443\n")
        );
    }

    #[test]
    fn a_reflection_is_its_protocol_its_two_networks_and_what_is_announced_or_a_dash() {
        // Technique: equivalence partitioning over what a reflection claim
        // announces -- a port at the announcer's own address, one at a
        // machine's, and nothing. Oracle: the table of kinds in
        // docs/boot/testd.md (`reflected`, `reflected-under-flood`): the
        // protocol, the announcing and the listening network, then each
        // announcement as `<port>` or `<port>@<address>`, `-` for none.
        use super::super::{Announced, Discovery};
        let at = |port, host: Option<&str>| Announced {
            port,
            host: host.map(str::to_owned),
        };
        let tcp = crate::schema::firewall::Port::tcp;
        let written = write(&[claim(Check::Reflected {
            protocol: Discovery::Mdns,
            announcer: "dmz".to_owned(),
            listener: "private".to_owned(),
            seen: Some(at(tcp(22), None)),
            unseen: Some(at(tcp(23), None)),
        })]);
        assert!(
            written.ends_with("\treflected\tmdns\tdmz\tprivate\ttcp/22\ttcp/23\n"),
            "{written}"
        );
        let written = write(&[claim(Check::Reflected {
            protocol: Discovery::Mdns,
            announcer: "a".to_owned(),
            listener: "a".to_owned(),
            seen: Some(at(tcp(22), Some("10.0.1.20"))),
            unseen: None,
        })]);
        assert!(
            written.ends_with("\treflected\tmdns\ta\ta\ttcp/22@10.0.1.20\t-\n"),
            "{written}"
        );
        let written = write(&[claim(Check::Reflected {
            protocol: Discovery::Ssdp,
            announcer: "private".to_owned(),
            listener: "dmz".to_owned(),
            seen: None,
            unseen: Some(at(crate::schema::firewall::Port::udp(5060), None)),
        })]);
        assert!(
            written.ends_with("\treflected\tssdp\tprivate\tdmz\t-\tudp/5060\n"),
            "{written}"
        );
        let written = write(&[claim(Check::ReflectedUnderFlood {
            announcer: "dmz".to_owned(),
            listener: "private".to_owned(),
            announced: at(tcp(22), None),
        })]);
        assert!(
            written.ends_with("\treflected-under-flood\tdmz\tprivate\ttcp/22\n"),
            "{written}"
        );
    }

    #[test]
    fn a_disc_claim_names_the_directory_it_is_written_under() {
        assert!(
            write(&[claim(Check::UdfMountedReadOnly {
                directory: "/run".to_owned()
            })])
            .ends_with("\tudf-read-only\t/run\n")
        );
    }

    #[test]
    fn a_forwarded_port_is_its_two_networks_and_then_the_port() {
        let written = write(&[claim(Check::ForwardsPort {
            from: "private".to_owned(),
            to: "external".to_owned(),
            port: crate::schema::firewall::Port::tcp(443),
        })]);
        assert!(
            written.ends_with("\tforwards-port\tprivate\texternal\ttcp/443\n"),
            "{written}"
        );
    }

    #[test]
    fn a_tls_server_audited_is_its_network_its_name_where_its_port_and_what_it_speaks() {
        let written = write(&[claim(Check::TlsAudited(crate::expectations::TlsFrom {
            network: "office".to_owned(),
            on: "office".to_owned(),
            name: "gw.office.example.com".to_owned(),
            port: 4460,
            speaks: crate::expectations::Speaks::Nts,
        }))]);
        assert!(
            written.ends_with("\ttls-audited\toffice\tgw.office.example.com\toffice\t4460\tnts\n"),
            "{written}"
        );
    }

    #[test]
    fn a_crossing_is_its_two_networks_and_then_the_port_where_it_names_one() {
        let written = write(&[
            claim(Check::RoutesFrom {
                from: "private".to_owned(),
                to: "external".to_owned(),
            }),
            claim(Check::DoesNotRouteFrom {
                from: "private".to_owned(),
                to: "external".to_owned(),
                port: Some(crate::schema::firewall::Port::tcp(443)),
            }),
        ]);
        let lines: Vec<&str> = written.lines().collect();
        assert!(
            lines[0].ends_with("\troutes\tprivate\texternal"),
            "{written}"
        );
        assert!(
            lines[1].ends_with("\tno-route\tprivate\texternal\ttcp/443"),
            "{written}"
        );
    }

    #[test]
    fn a_log_claim_is_its_directory_and_then_what_it_excuses() {
        let written = write(&[claim(Check::NoLogFiles {
            root: "/var/log".to_owned(),
            excused: vec!["/var/log/journal".to_owned(), "/var/log/wtmp".to_owned()],
        })]);
        assert!(
            written.ends_with("\tno-log-files\t/var/log\t/var/log/journal\t/var/log/wtmp\n"),
            "{written}"
        );
    }

    #[test]
    fn the_three_characters_that_would_break_a_line_are_escaped() {
        let written = write(&[claim(Check::FileEquals {
            path: "/etc/x".to_owned(),
            content: "a\tb\nc\\d".to_owned(),
        })]);
        assert!(
            written.ends_with("file-equals\t/etc/x\ta\\tb\\nc\\\\d\n"),
            "{written}"
        );
        assert_eq!(written.matches('\n').count(), 1, "still one line");
        assert_eq!(written.matches('\t').count(), 5, "still five separators");
    }

    #[test]
    fn a_mode_is_written_the_way_it_is_read() {
        let written = write(&[claim(Check::FileMode {
            path: "/etc/shadow".to_owned(),
            bits: 0o640,
        })]);
        assert!(
            written.ends_with("file-mode\t/etc/shadow\t640\n"),
            "{written}"
        );
    }

    /// A declaration of a machine that answers on no port, asks names over
    /// TLS and provides no link.
    fn declaring_nothing() -> crate::expectations::traffic::Declared {
        crate::expectations::traffic::Declared {
            answers: Vec::new(),
            names: crate::expectations::traffic::NamesAsked::OverTls,
            provides: Vec::new(),
        }
    }

    /// One of every kind that is about the machine itself.
    fn of_the_machine() -> Vec<Check> {
        vec![
            Check::FileEquals {
                path: String::new(),
                content: String::new(),
            },
            Check::FileContains {
                path: String::new(),
                needle: String::new(),
            },
            Check::SymlinkTargetEndsWith {
                path: String::new(),
                suffix: String::new(),
            },
            Check::FileMode {
                path: String::new(),
                bits: 0,
            },
            Check::FileOwner {
                path: String::new(),
                owner: String::new(),
            },
            Check::FileGroup {
                path: String::new(),
                group: String::new(),
            },
            Check::NoPrivateKeyMaterial {
                root: String::new(),
            },
            Check::NoLogFiles {
                root: String::new(),
                excused: Vec::new(),
            },
            Check::MachineIdKept,
            Check::UdfMountedReadOnly {
                directory: String::new(),
            },
            Check::IngressVerdicts,
            Check::IngressAttached {
                interface: String::new(),
            },
            Check::IngressServed {
                interface: String::new(),
            },
            Check::DhcpHeldBack {
                interface: String::new(),
                holding: String::new(),
                releasing: String::new(),
            },
            Check::IngressLatePort {
                interface: String::new(),
                networks: Vec::new(),
            },
            Check::IngressVlanRemade {
                interface: String::new(),
                remaking: String::new(),
            },
            Check::IngressJudged {
                interface: String::new(),
                number: 0,
                vlan: 0,
            },
            Check::IngressPrivilegeUnheld,
            Check::HardwareSeen {
                unit: String::new(),
                record: String::new(),
            },
            Check::WiresEncrypted(declaring_nothing()),
            Check::Apart {
                network: String::new(),
            },
            Check::Unbuilt {
                why: String::new(),
                claim: Box::new(Check::PathIs {
                    path: String::new(),
                    kind: PathKind::Anything,
                }),
            },
            Check::CommandOutputContains {
                argv: Vec::new(),
                needle: String::new(),
            },
            Check::CommandOutputExcludes {
                argv: Vec::new(),
                needle: String::new(),
            },
            Check::PathIs {
                path: String::new(),
                kind: PathKind::Anything,
            },
            Check::CommandSucceeds { argv: Vec::new() },
            Check::TimeZoneIs {
                zone: String::new(),
            },
            Check::ConsoleKeymapIs {
                layout: String::new(),
            },
        ]
    }

    /// One of every kind that is about a desktop session's machine.
    fn of_the_desktop() -> Vec<Check> {
        vec![
            Check::DefaultApplication {
                media_type: String::new(),
                entry: None,
            },
            Check::ManualPage {
                path: String::new(),
            },
        ]
    }

    /// One of every kind that meets a server of its from outside, as a
    /// client does.
    fn met_from_outside() -> Vec<Check> {
        vec![
            Check::TlsAudited(crate::expectations::TlsFrom {
                network: String::new(),
                on: String::new(),
                name: String::new(),
                port: 4460,
                speaks: crate::expectations::Speaks::Nts,
            }),
            Check::Latency {
                network: String::new(),
                on: String::new(),
                port: crate::schema::firewall::Port::tcp(22),
                within: 5,
                answered: true,
            },
            Check::Latency {
                network: String::new(),
                on: String::new(),
                port: crate::schema::firewall::Port::tcp(22),
                within: 5,
                answered: false,
            },
            Check::Synproxied {
                network: String::new(),
                port: crate::schema::firewall::Port::tcp(443),
                scale: 7,
            },
            Check::WindowScaled {
                network: String::new(),
                port: crate::schema::firewall::Port::tcp(443),
                scale: 7,
            },
            Check::Unspoofed {
                network: String::new(),
                forged: String::new(),
                port: crate::schema::firewall::Port::tcp(53),
            },
            Check::DhcpFloodWithstood {
                network: String::new(),
                flood: Flood::MadeUp,
            },
            Check::BogonRefused {
                network: String::new(),
                port: crate::schema::firewall::Port::tcp(443),
            },
            Check::AnsweredAfar {
                network: String::new(),
                port: crate::schema::firewall::Port::tcp(22),
            },
            Check::Reflected {
                protocol: crate::expectations::Discovery::Mdns,
                announcer: String::new(),
                listener: String::new(),
                seen: None,
                unseen: None,
            },
            Check::ReflectedUnderFlood {
                announcer: String::new(),
                listener: String::new(),
                announced: crate::expectations::Announced {
                    port: crate::schema::firewall::Port::tcp(22),
                    host: None,
                },
            },
        ]
    }

    /// One of every kind that is about the networks around it, or about what
    /// is beside it.
    fn around_it() -> Vec<Check> {
        vec![
            Check::PortReachableFrom {
                network: String::new(),
                on: String::new(),
                port: crate::schema::firewall::Port::tcp(0),
            },
            Check::PortNotReachableFrom {
                network: String::new(),
                on: String::new(),
                port: crate::schema::firewall::Port::tcp(0),
            },
            Check::EchoAnswered {
                network: String::new(),
                answered: true,
            },
            Check::EchoAnswered {
                network: String::new(),
                answered: false,
            },
            Check::RoutesFrom {
                from: String::new(),
                to: String::new(),
            },
            Check::ForwardsPort {
                from: String::new(),
                to: String::new(),
                port: crate::schema::firewall::Port::tcp(0),
            },
            Check::DoesNotRouteFrom {
                from: String::new(),
                to: String::new(),
                port: None,
            },
            Check::SshAudited {
                network: String::new(),
                on: String::new(),
            },
            Check::JoinedAs {
                network: String::new(),
                peer: String::new(),
                out: false,
            },
            Check::JoinedAs {
                network: String::new(),
                peer: String::new(),
                out: true,
            },
            Check::Kept {
                domain: String::new(),
            },
            Check::LogsIn {
                network: String::new(),
                account: String::new(),
            },
            Check::AnswersFor {
                network: String::new(),
                address: String::new(),
                answered: true,
            },
            Check::AnswersFor {
                network: String::new(),
                address: String::new(),
                answered: false,
            },
            Check::ReachedApart {
                network: String::new(),
                port: crate::schema::firewall::Port::tcp(0),
            },
            Check::FileMatchesSource {
                path: String::new(),
                source: String::new(),
            },
            Check::FileModeFromSource {
                path: String::new(),
                source: String::new(),
            },
            Check::TreeMatchesSource {
                path: String::new(),
                source: String::new(),
                dot_files: true,
            },
            Check::ArtefactExists {
                kind: String::new(),
            },
            Check::ClockAnswers {
                address: String::new(),
            },
        ]
    }

    /// One of every kind only the operator's tests ask (Q-186).
    fn asked_by_the_operator() -> Vec<Check> {
        let asked = |answered: bool| crate::expectations::NameFrom {
            network: String::new(),
            on: String::new(),
            name: String::new(),
            address: None,
            dnssec: false,
            answered,
        };
        let page = |answered: bool| crate::expectations::PageFrom {
            network: String::new(),
            on: String::new(),
            url: String::new(),
            method: "GET".to_owned(),
            body: None,
            status: 200,
            holds: crate::expectations::Holding::Status,
            seconds: 10,
            answered,
        };
        [true, false]
            .into_iter()
            .flat_map(|answered| {
                [
                    Check::Echoed {
                        from: String::new(),
                        to: String::new(),
                        answered,
                    },
                    Check::Resolves(asked(answered)),
                    Check::Page(page(answered)),
                    Check::Page(crate::expectations::PageFrom {
                        holds: crate::expectations::Holding::Node {
                            path: "$".to_owned(),
                            value: None,
                        },
                        ..page(answered)
                    }),
                    Check::Logged(crate::expectations::LoggedBy {
                        unit: String::new(),
                        contains: None,
                        message_id: None,
                        severity: None,
                        logged: answered,
                    }),
                    Check::Certified(crate::expectations::CertFrom {
                        network: String::new(),
                        on: String::new(),
                        name: String::new(),
                        port: 443,
                        valid_for: None,
                        answered,
                    }),
                    Check::Clocked {
                        network: String::new(),
                        on: String::new(),
                        answered,
                    },
                    Check::Leased {
                        network: String::new(),
                        within: String::new(),
                        answered,
                    },
                    Check::NameRefused {
                        network: String::new(),
                        name: String::new(),
                        asking: String::new(),
                        holder: answered.then(String::new),
                    },
                    Check::Exposed {
                        network: String::new(),
                        on: String::new(),
                        ports: Vec::new(),
                        answered,
                    },
                    Check::Encrypted {
                        network: String::new(),
                        on: String::new(),
                        port: crate::schema::firewall::Port::tcp(443),
                        answered,
                    },
                    Check::Audited {
                        network: String::new(),
                        on: String::new(),
                        target: String::new(),
                        answered,
                    },
                ]
            })
            .collect()
    }

    #[test]
    fn every_kind_has_a_name_and_they_are_all_different() {
        // The enumeration is exhaustive in `check`, so what is left to check
        // is that two kinds did not end up with one name -- which would make
        // the daemon read one claim as another.
        let kinds: Vec<Check> = of_the_machine()
            .into_iter()
            .chain(of_the_desktop())
            .chain(around_it())
            .chain(met_from_outside())
            .chain(asked_by_the_operator())
            .collect();
        let mut names: Vec<String> = kinds
            .iter()
            .map(|check| super::check(check)[0].clone())
            .collect();
        let seen = names.len();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), seen, "two kinds share a name: {names:?}");
    }
}
