// SPDX-License-Identifier: Apache-2.0

//! Logical networks: what this machine is on each of them.
//!
//! Names are logical — `private`, `external`, `guest` — never `eth0`. The file
//! describes networks; which socket each one is gets decided by the installer
//! against the machine in front of it — or written here, as `socket:`, when it is
//! the same on every machine the file builds (Q-119).
//!
//! A network can be a VLAN, and ideally is: then a switch can simply be
//! plugged in and several networks share one physical interface without the
//! configuration changing shape.
//!
//! IPv4 only. IPv6 is not partially supported; it is off.

use atomos_yaml::Spanned;
use serde::Deserialize;

use super::at;
use super::firewall::{Connections, Rated};
use super::units::Rate;
use super::vault_ref::VaultRef;
use crate::error::Error;
use crate::schema::registry::{Absence, Block, Described, Field, Kind, Shape, Shaped, Value, Word};

/// One network, as the machine is on it: the project's network and the
/// machine's attachment to it, assembled ([`crate::project::assemble_every`]) --
/// never read from text.
#[derive(Debug)]
pub struct Network {
    /// Logical name, used everywhere else in the file to refer to this network.
    pub name: Spanned<String>,

    /// What this machine is on this network.
    pub role: Spanned<Role>,

    /// An address with its prefix length; `dhcp` where the network hands it
    /// one; `pppoe` where the machine's `pppoe` block dials a session for it.
    pub address: Spanned<String>,

    /// The VLAN id this network is carried under.
    ///
    /// **Required for a network this machine runs**, and optional for one it
    /// joins ([§11c]). The id belongs to the *network*, not to this machine's
    /// wiring: two machines on it have to agree about the number, because that
    /// is what the switch between them is configured with, and this file is
    /// where they agree.
    ///
    /// Whether this machine's socket carries it tagged or untagged is a
    /// different question and a hardware one — the installer records it
    /// against the machine in front of it. "Untagged here" is not the absence
    /// of an id.
    ///
    /// [§11c]: ../../../../CONTRIBUTING.md
    pub vlan: Option<Spanned<u16>>,

    /// The provider's router, beside a fixed address on a network the
    /// internet is behind (Q-275, Q-330): the machine's way out, which a
    /// provider handing out a fixed address names with it, and nothing else
    /// can say.
    pub gateway: Option<Spanned<String>>,

    /// Its place among the machine's ways out, where it has several
    /// (Q-272, multi-WAN): `1` the one it goes out by while it can, `2` the
    /// next, and so on -- fibre before DSL before LTE. Written on each of
    /// several, and on no way out that is the machine's only one.
    pub priority: Option<Spanned<u8>>,

    /// What the internet is to this network (Q-330): not behind it, the
    /// default; behind it without reaching in; or reaching in.
    ///
    /// Kept with where it was written, so that a refusal or a claim about it
    /// can point at that line; read it through [`Network::internet`],
    /// [`Network::reaches_internet`] and [`Network::marked_exposed`].
    pub internet: Option<Spanned<Internet>>,

    /// Its addresses, `192.168.1.0/24`, on a network somebody else runs and
    /// hands this machine an address on: what the firewall accepts an inward
    /// service from where the internet is behind the network (Q-330). A
    /// fixed address says it with its prefix length.
    pub range: Option<Spanned<String>>,

    /// The subdomain this network answers under, below the instance's domain.
    /// Only a network we serve has one, because only there do we run the DNS;
    /// one that hands addresses out and declares none answers under its name
    /// ([`Network::own_subdomain`]).
    pub subdomain: Option<Spanned<String>>,

    /// The range handed out on this network. Only for a network we serve.
    pub dhcp: Option<Dhcp>,

    /// A wireless network to join. Only for a network somebody else runs.
    pub wifi: Option<Wifi>,

    /// What a `PPPoE` session needs to log in: written in the machine's
    /// file, it is where the address comes from.
    pub pppoe: Option<Pppoe>,

    /// The socket this network is on, when it is the same on every machine
    /// this file builds: a hardware address, the PCI slot as udev writes it
    /// (`pci-0000:03:00.0`), or a bond under `bonds` (Q-119). Left out, the
    /// machine's settings say it -- the installer's, or `--settings` -- and a
    /// network bound here is bound there no more.
    pub socket: Option<Spanned<String>>,

    /// Whether the network arrives on that socket with its VLAN tag. Only, and
    /// always, beside `socket`: exactly one network arrives untagged on a socket,
    /// and which one is not guessed.
    pub tagged: Option<Spanned<bool>>,

    /// What a network this machine runs keeps apart (Q-199): `none`, the
    /// default, its clients reaching each other through it, or `clients`,
    /// none of them. A property of the network, whatever joins it:
    /// `WireGuard`'s peers are its clients like any other. What passes
    /// through this machine is all it can keep apart -- clients on one wire
    /// reach each other through the switch, unless the switch keeps them
    /// apart.
    pub isolation: Option<Spanned<Isolation>>,

    /// A limit on what its clients start through this machine, every route
    /// from it taken together, each way alike (Q-124's successor, roadmap
    /// M5.64): its provider's alone, as `isolation` is.
    pub rate: Option<Spanned<Rate>>,

    /// What its clients may send through the routes from it, held apart.
    pub upload: Option<Spanned<Rate>>,

    /// What may come back to them through those routes, held apart.
    pub download: Option<Spanned<Rate>>,

    /// What each of its clients may have forwarded through this machine,
    /// where it is not what every client may (Q-156's successor, roadmap
    /// M5.64): its provider's alone.
    pub connections: Option<Spanned<Connections>>,

    /// The other machines of its project on it, where this machine runs it:
    /// never in a file, told as the project's machines are assembled
    /// ([`crate::project::assemble_every`]), and answered by its resolver.
    pub neighbours: Vec<crate::project::Neighbour>,

    /// Where a machine of a project said this network is its way out
    /// (Q-272): never in a whole configuration's file, which says
    /// `internet`.
    pub way_out: Option<crate::error::Location>,

    /// The machine of its project that runs it, and answers this machine's
    /// name on it: never in a file, told as the project's machines are
    /// assembled.
    pub named_by: Option<crate::project::NamedBy>,

    /// Where its address is derived from its machine's name, on a network
    /// its project provides (projects.md, Addresses): never in a file, told
    /// as the project's machines are assembled, and said among its
    /// decisions.
    pub from_the_name: Option<crate::project::AddressFromName>,

    /// Whether nothing wrote its address: derived where atomos knows it --
    /// a provider's, from the range; a session's, from its `pppoe` block --
    /// or asked of the network's DHCP, and said among its decisions (D8).
    pub address_derived: bool,
}

/// How far apart two ways out's default routes are for one place between
/// their priorities (Q-272): a round hundred, NetworkManager's own for a
/// wired network.
pub const METRIC_PER_PLACE: u32 = 100;

/// Where the routing tables of several ways out begin (Q-272): each way out
/// of several keeps its routes in a table of its own, this and its
/// `priority` -- the firewall's mark for it is the same number, as
/// `WireGuard`'s own rule-based routing has it. Above the 255 a table id
/// was once limited to, and so clear of `main`, `local` and `default`.
pub const ROUTE_TABLES: u32 = 1_000;

/// The routing rules of a way out of several, each at this and its
/// `priority`, all after `main` (32,766), which then holds no default route:
/// its neighbours on its own network, the subnets of its table without its
/// default (`suppress_prefixlength 0`), before any way out's default --
pub const RULE_NEIGHBOURS: u32 = 33_000;

/// -- what the firewall marked as its own, by the mark that is its table: a
/// packet that arrived by it, asked about by the firewall's reverse-path
/// check, and one this machine sends from its address there, so that it
/// leaves by the way out it is an answer through --
pub const RULE_MARKED: u32 = 34_000;

/// -- and its table whole, in the order the priorities say: the first's
/// default while its link is up, the next's when it is not.
pub const RULE_IN_ITS_PLACE: u32 = 35_000;

/// What the internet is to a network (Q-330).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Internet {
    /// It is not behind the network. The default.
    None,
    /// It is behind the network and does not reach in: a router of
    /// somebody else's translates the addresses. The machine takes its
    /// default route there, and the network is an inward one, whose
    /// inward services are accepted from its own subnet alone.
    Outbound,
    /// It reaches in: a public address, a `PPPoE` session. A network the
    /// internet reaches into reaches the services named for it, and nothing
    /// else (Q-336).
    Exposed,
}

impl Shaped for Internet {
    const SHAPE: Shape = {
        let (Some(Self::None | Self::Outbound | Self::Exposed) | None) = None::<Self>;
        Shape::Value(Value::Word(&[
            Word {
                word: Self::None.word(),
                help: "It is not behind the network. The default.",
            },
            Word {
                word: Self::Outbound.word(),
                help: "It is behind the network and does not reach in: a router of somebody else's \
                    translates the addresses. The machine takes its default route there, and the \
                    network is an inward one, whose inward services are accepted from its own \
                    subnet alone.",
            },
            Word {
                word: Self::Exposed.word(),
                help: "It reaches in: a public address, a `PPPoE` session. A network the internet \
                    reaches into reaches the services named for it, and nothing else (Q-336).",
            },
        ]))
    };
}

impl Internet {
    /// Its name, as a file writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Outbound => "outbound",
            Self::Exposed => "exposed",
        }
    }
}

/// What a network keeps apart: whether its clients reach each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Isolation {
    /// Nothing: they reach each other, as the hosts on one wire do. The
    /// default.
    None,
    /// Its clients: nothing passes this machine from one of them to
    /// another.
    Clients,
}

impl Shaped for Isolation {
    const SHAPE: Shape = {
        let (Some(Self::None | Self::Clients) | None) = None::<Self>;
        Shape::Value(Value::Word(&[
            Word {
                word: "none",
                help: "Nothing: they reach each other, as the hosts on one wire do. The default.",
            },
            Word {
                word: "clients",
                help: "Its clients: nothing passes this machine from one of them to another.",
            },
        ]))
    };
}

impl Network {
    /// The rates what its clients start through this machine is held to,
    /// each way; `None` where it is held to none.
    #[must_use]
    pub fn rated(&self) -> Option<Rated<'_>> {
        Rated::of(
            self.rate.as_ref(),
            self.upload.as_ref(),
            self.download.as_ref(),
        )
    }

    /// What it keeps apart, written or defaulted.
    #[must_use]
    pub fn isolation_or_default(&self) -> Isolation {
        self.isolation
            .as_ref()
            .map_or(Isolation::None, |isolation| isolation.value)
    }

    /// The subdomain its own names are under, and where it has none: the one
    /// it declares, or, where it hands addresses out and declares none, its
    /// name (decision 0076). A client names itself, so its name is never
    /// directly under the instance's domain, where it could be a public one.
    #[must_use]
    pub fn own_subdomain(&self) -> Option<&Spanned<String>> {
        self.subdomain
            .as_ref()
            .or_else(|| self.dhcp.as_ref().map(|_| &self.name))
    }

    /// The domain the names on it live under (decision 0076): its own
    /// subdomain ([`Network::own_subdomain`]) under the instance's domain,
    /// `instance` -- what its clients are told, and what a lease's name is
    /// qualified with. None where it has no subdomain of its own.
    #[must_use]
    pub fn names_domain(&self, instance: &str) -> Option<String> {
        self.own_subdomain()
            .map(|own| format!("{}.{instance}", own.value))
    }

    /// Whether this network is a `PPPoE` session, whose own device is the
    /// session's and runs over a port of a derived name (Q-112).
    #[must_use]
    pub fn dials(&self) -> bool {
        self.address.value == "pppoe"
    }

    /// The hardware address its socket is named by, where `socket` names it
    /// so (Q-119): what the machine is on it as, and what a server of the
    /// network recognises its lease by.
    #[must_use]
    pub fn hardware_address(&self) -> Option<&str> {
        self.socket
            .as_ref()
            .map(|socket| socket.value.as_str())
            .filter(|socket| super::bonds::is_hardware_address(socket))
    }

    /// Whether its address is written here, rather than handed to it by DHCP
    /// or a `PPPoE` session.
    #[must_use]
    pub fn written_address(&self) -> bool {
        !matches!(self.address.value.as_str(), "dhcp" | "pppoe")
    }

    /// What the internet is to it, written or defaulted (Q-330).
    #[must_use]
    pub fn internet(&self) -> Internet {
        self.internet
            .as_ref()
            .map_or(Internet::None, |internet| internet.value)
    }

    /// Where it says the internet reaches into it, when it does: the
    /// network the public address comes from.
    #[must_use]
    pub fn marked_exposed(&self) -> Option<&Spanned<Internet>> {
        self.internet
            .as_ref()
            .filter(|internet| internet.value == Internet::Exposed)
    }

    /// Where it says the internet is behind it, reaching in or not, when it
    /// does: a way out, which the machine's default route leaves by.
    #[must_use]
    pub fn reaches_internet(&self) -> Option<&Spanned<Internet>> {
        self.internet
            .as_ref()
            .filter(|internet| internet.value != Internet::None)
    }

    /// Whether it is a way out: the internet behind it, reaching in or not
    /// -- a network of somebody else's, as no network this machine runs has
    /// the internet behind it (Q-330).
    #[must_use]
    pub fn is_way_out(&self) -> bool {
        self.reaches_internet().is_some()
    }

    /// The metric of its default route, which its `priority` says (Q-272):
    /// a hundred for each place, the first's 100, the next's 200 -- the
    /// kernel takes the lowest of the routes it has, so that the next is
    /// taken when the first is gone, and the first again when it is back.
    /// None where it says no priority: NetworkManager's own, for a machine's
    /// one way out.
    #[must_use]
    pub fn route_metric(&self) -> Option<u32> {
        self.priority
            .as_ref()
            .filter(|_| self.is_way_out())
            .map(|priority| u32::from(priority.value) * METRIC_PER_PLACE)
    }

    /// The routing table of its own, and the firewall's mark for it, where
    /// it is one of several ways out: [`ROUTE_TABLES`] and its `priority`
    /// (Q-272). None for a machine's one way out, whose routes are `main`'s.
    #[must_use]
    pub fn route_table(&self) -> Option<u32> {
        self.priority
            .as_ref()
            .filter(|_| self.is_way_out())
            .map(|priority| ROUTE_TABLES + u32::from(priority.value))
    }

    /// The subnet an inward service on it is accepted from where the
    /// internet is behind it (Q-330): its `range`, or a fixed address's
    /// network. `None` where it is handed an address and says no range.
    #[must_use]
    pub fn inward_subnet(&self) -> Option<String> {
        match &self.range {
            Some(range) => subnet(&range.value),
            None => subnet(&self.address.value),
        }
    }
}

/// Whether `value` is a network's range: its first address and prefix
/// length, no host bit set, a /30 at the most -- so that it has a host
/// beside this machine's address.
#[must_use]
pub fn a_range(value: &str) -> bool {
    parse_cidr(value).is_some_and(|(octets, prefix)| {
        u32::from_be_bytes(octets) & !mask(prefix) == 0 && prefix <= 30
    })
}

/// What a `PPPoE` session logs in with.
///
/// A block rather than two fields on the network, like `dhcp` and `wifi`: the
/// two only mean anything together, and one of them is a secret — which is the
/// same shape `wifi` already has for its passphrase.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pppoe {
    /// The account name the provider issued. Often an address-shaped thing.
    pub username: Spanned<String>,

    /// The password, as a vault reference. Never the password itself.
    pub password: Spanned<VaultRef>,

    /// How the two ends agree on how to prove it.
    ///
    /// Left out means **negotiate** among the three methods there are: try
    /// the stronger method first and fall back the way the other end asks. A
    /// method is written down only where a provider insists on one, and
    /// writing one down is therefore a statement that somebody found out
    /// rather than a default nobody chose. MS-CHAPv1 and EAP are refused
    /// either way, and cannot be written (the cryptography standard of
    /// 2026-12-13).
    #[serde(default)]
    pub authentication: Option<Spanned<Authentication>>,
}

impl Described for Pppoe {
    const BLOCK: &'static Block = {
        let (username, password, authentication) = match None::<&Self> {
            Some(Self {
                username,
                password,
                authentication,
            }) => (Some(username), Some(password), Some(authentication)),
            None => (None, None, None),
        };
        &Block {
            name: "Pppoe",
            help: "What a `PPPoE` session logs in with. A block rather than two fields on the \
                network, like `dhcp` and `wifi`: the two only mean anything together, and one of \
                them is a secret \u{2014} which is the same shape `wifi` already has for its \
                passphrase.",
            closed: true,
            fields: &[
                Field::of(
                    username,
                    "username",
                    Kind::Fact,
                    Absence::Refused("the account the provider issued; atomos cannot know it"),
                    "The account name the provider issued. Often an address-shaped thing.",
                ),
                Field::of(
                    password,
                    "password",
                    Kind::Fact,
                    Absence::Refused("the account's password, in the vault; atomos cannot know it"),
                    "The password, as a vault reference. Never the password itself.",
                ),
                Field::of(
                    authentication,
                    "authentication",
                    Kind::Fact,
                    Absence::Nothing(
                        "none: negotiated with the other end among the methods the cryptography \
                            standard keeps",
                    ),
                    "How the two ends agree on how to prove it. Left out means **negotiate** among \
                        the three methods there are: try the stronger method first and fall back \
                        the way the other end asks. A method is written down only where a provider \
                        insists on one, and writing one down is therefore a statement that \
                        somebody found out rather than a default nobody chose. MS-CHAPv1 and EAP \
                        are refused either way, and cannot be written (the cryptography standard \
                        of 2026-12-13).",
                ),
            ],
        }
    };
}

/// How a `PPPoE` session proves who it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Authentication {
    /// The password in the clear, on a link somebody else owns. Only where a
    /// provider allows nothing else.
    Pap,
    /// A challenge and a hash of it.
    Chap,
    /// Microsoft's second version of the same idea, which is what most
    /// providers that ask for anything ask for.
    MsChapV2,
}

impl Shaped for Authentication {
    const SHAPE: Shape = {
        let (Some(Self::Pap | Self::Chap | Self::MsChapV2) | None) = None::<Self>;
        Shape::Value(Value::Word(&[
            Word {
                word: Self::Pap.word(),
                help: "The password in the clear, on a link somebody else owns. Only where a \
                    provider allows nothing else.",
            },
            Word {
                word: Self::Chap.word(),
                help: "A challenge and a hash of it.",
            },
            Word {
                word: Self::MsChapV2.word(),
                help: "Microsoft's second version of the same idea, which is what most providers \
                    that ask for anything ask for.",
            },
        ]))
    };
}

/// What a method the cryptography standard never admits is refused with,
/// by the words a provider's documentation writes it in: refused, not
/// translated, as no method of the three stands in for it.
const NEVER_ADMITTED: &str = "is never offered: MS-CHAPv1's response falls to single DES \
     keys, and EAP-MD5 authenticates nobody to the machine and hands an eavesdropper what an \
     offline dictionary attack needs, so every session refuses both (the cryptography \
     standard of 2026-12-13). Leave `authentication` out to negotiate among `pap`, `chap` and \
     `ms_chap_v2`, or write the one the provider takes";

impl Authentication {
    /// Every method a file may name.
    const ALL: [Self; 3] = [Self::Pap, Self::Chap, Self::MsChapV2];

    /// The word a file writes it with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Pap => "pap",
            Self::Chap => "chap",
            Self::MsChapV2 => "ms_chap_v2",
        }
    }
}

impl<'de> Deserialize<'de> for Authentication {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let word = String::deserialize(deserializer)?;
        if let Some(method) = Self::ALL.into_iter().find(|method| method.word() == word) {
            return Ok(method);
        }
        match word.as_str() {
            "ms_chap" | "ms_chap_v1" | "eap" | "eap_md5" => {
                Err(serde::de::Error::custom(format!("{word} {NEVER_ADMITTED}")))
            }
            _ => Err(serde::de::Error::unknown_variant(
                &word,
                &["pap", "chap", "ms_chap_v2"],
            )),
        }
    }
}

/// The name of the port a `PPPoE` network's session runs over (Q-112): the
/// network's name and `_port`, the name shortened rather than the suffix so
/// that the whole fits the kernel's fifteen characters.
///
/// The settings crate writes the same rule for the profiles it makes, and a
/// test where both are read keeps them one rule.
#[must_use]
pub fn pppoe_port(network: &str) -> String {
    derived(network, "_port")
}

/// The name of the VLAN device a tagged `PPPoE` network's session runs over
/// (Q-121).
#[must_use]
pub fn pppoe_vlan(network: &str) -> String {
    derived(network, "_vlan")
}

/// The name of the `WireGuard` interface beside a network with a wire, which
/// an access's peers are on (Q-132): the network's name and `-wg`, shortened
/// as the kernel's fifteen characters require. No network's name ends in
/// it, so that it is never another network's; two networks whose names
/// shorten alike are refused by the check.
#[must_use]
pub fn beside_the_wire(network: &str) -> String {
    derived(network, "-wg")
}

fn derived(network: &str, suffix: &str) -> String {
    let room = 15 - suffix.len();
    let cut = network
        .char_indices()
        .nth(room)
        .map_or(network, |(at, _)| &network[..at]);
    format!("{cut}{suffix}")
}

/// What this machine is on a network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Somebody else runs this network and we are on it.
    Consumer,
    /// We run this network: we address it, serve DHCP and answer DNS.
    Provider,
}

impl Shaped for Role {
    const SHAPE: Shape = {
        let (Some(Self::Consumer | Self::Provider) | None) = None::<Self>;
        Shape::Value(Value::Word(&[
            Word {
                word: "consumer",
                help: "Somebody else runs this network and we are on it.",
            },
            Word {
                word: "provider",
                help: "We run this network: we address it, serve DHCP and answer DNS.",
            },
        ]))
    };
}

/// The addresses handed out on a network we serve.
#[derive(Debug)]
pub struct Dhcp {
    /// First and last address, inclusive: `192.168.10.100-192.168.10.200`.
    pub range: Spanned<String>,
}

/// A wireless network to join.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Wifi {
    /// The network name as it is broadcast.
    pub ssid: Spanned<String>,

    /// The passphrase, as a vault reference. Never the passphrase itself.
    pub passphrase: Spanned<VaultRef>,
}

impl Described for Wifi {
    const BLOCK: &'static Block = {
        let (ssid, passphrase) = match None::<&Self> {
            Some(Self { ssid, passphrase }) => (Some(ssid), Some(passphrase)),
            None => (None, None),
        };
        &Block {
            name: "Wifi",
            help: "A wireless network to join.",
            closed: true,
            fields: &[
                Field::of(
                    ssid,
                    "ssid",
                    Kind::Fact,
                    Absence::Refused("the radio network's name; atomos cannot know it"),
                    "The network name as it is broadcast.",
                ),
                Field::of(
                    passphrase,
                    "passphrase",
                    Kind::Fact,
                    Absence::Refused(
                        "the radio network's key, in the vault; atomos cannot know it",
                    ),
                    "The passphrase, as a vault reference. Never the passphrase itself.",
                ),
            ],
        }
    };
}

/// That every secret a network needs is a vault reference and not the secret
/// itself.
///
/// Asked before anything else in the file is: a passphrase typed where its
/// reference belongs is the one mistake whose error must not wait behind
/// another, which would leave it in the file -- and in whatever the file is
/// committed to -- while the other is fixed.
///
/// # Errors
///
/// The first [`Error::Invalid`], naming the field and never the value.
pub(super) fn secrets(path: &str, networks: &[Network]) -> Result<(), Error> {
    for network in networks {
        if let Some(wifi) = &network.wifi {
            super::vault_ref::validate(path, "networks.wifi.passphrase", &wifi.passphrase)?;
        }
        if let Some(pppoe) = &network.pppoe {
            super::vault_ref::validate(path, "networks.pppoe.password", &pppoe.password)?;
        }
    }
    Ok(())
}

/// Check every declared network on its own terms.
///
/// # Errors
///
/// Returns the first [`Error::Invalid`] found.
pub(super) fn validate(
    path: &str,
    networks: &[Network],
    bonds: &[super::bonds::Bond],
    tunnels: &[&str],
) -> Result<(), Error> {
    for network in networks {
        validate_name(path, &network.name)?;
        validate_socket(path, network, bonds)?;
        validate_address(path, network)?;
        validate_gateway(path, network)?;
        match &network.vlan {
            Some(vlan) => validate_vlan(path, vlan)?,
            // A WireGuard network of its own is carried by no wire, so by no
            // VLAN either (Q-132).
            None if tunnels.contains(&network.name.value.as_str()) => {}
            None => validate_vlan_is_declared(path, network)?,
        }
        if let Some(subdomain) = &network.subdomain {
            validate_label(path, subdomain, "networks.subdomain")?;
        }
        if let Some(dhcp) = &network.dhcp {
            validate_range(path, &dhcp.range)?;
        }
        if let Some(wifi) = &network.wifi {
            validate_ssid(path, &wifi.ssid)?;
        }
        if let Some(pppoe) = &network.pppoe {
            validate_pppoe_username(path, &pppoe.username)?;
        }
    }
    Ok(())
}

/// A name by the one grammar, at most fifteen characters: it becomes an
/// interface's alias, which the kernel holds to fifteen. Not one ending in
/// `-wg`, which is the name another network's `WireGuard` interface takes
/// ([`beside_the_wire`]).
fn validate_name(path: &str, name: &Spanned<String>) -> Result<(), Error> {
    super::units::named(
        path,
        "networks.name",
        name,
        super::units::NETWORK_NAME,
        "becomes an interface's name; name the network by what it is -- private, \
         external, guests -- not by the socket it will end up on",
    )?;
    if !name.value.ends_with("-wg") {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(name),
        field: "networks.name".to_owned(),
        problem: "the name a network's WireGuard interface takes".to_owned(),
        expected: "a name that does not end in -wg".to_owned(),
        found: format!("{:?}", name.value),
        remedy: "the WireGuard devices beside a network's wire are on an interface of the \
                 network's name and -wg; name this network without it"
            .to_owned(),
    }
    .at())
}

/// A socket, and whether the network is tagged on it: the two together or
/// neither, and a socket written as a hardware address, a slot or the name
/// of a declared bond. A WLAN's socket is its radio, which carries the one network and no tag, so
/// it says nothing about tagging and is no bond.
fn validate_socket(
    path: &str,
    network: &Network,
    bonds: &[super::bonds::Bond],
) -> Result<(), Error> {
    let refused =
        |location, field: &str, problem: &str, expected: &str, found: String, remedy: &str| {
            crate::error::Invalid {
                path: path.to_owned(),
                location,
                field: field.to_owned(),
                problem: problem.to_owned(),
                expected: expected.to_owned(),
                found,
                remedy: remedy.to_owned(),
            }
            .at()
        };
    if network.wifi.is_some() {
        if let Some(tagged) = network.tagged.as_ref().filter(|tagged| tagged.value) {
            return Err(refused(
                at(tagged),
                "networks.tagged",
                "a WLAN tagged",
                "no `tagged` on a WLAN",
                "true".to_owned(),
                "a radio joins one network and carries it untagged: leave `tagged` out",
            ));
        }
        return match &network.socket {
            Some(socket)
                if !super::bonds::is_hardware_address(&socket.value)
                    && !super::bonds::is_pci_path(&socket.value) =>
            {
                Err(refused(
                    at(socket),
                    "networks.socket",
                    "a WLAN on what is not a radio's socket",
                    super::bonds::A_SOCKET,
                    format!("{:?}", socket.value),
                    "a WLAN's socket is its radio: the card's hardware address, or its slot as \
                     ID_PATH -- a bond carries wires, not radios",
                ))
            }
            _ => Ok(()),
        };
    }
    match (&network.socket, &network.tagged) {
        (None, None) => Ok(()),
        (None, Some(tagged)) => Err(refused(
            at(tagged),
            "networks.tagged",
            "tagged on no socket",
            "`tagged` beside a `socket`",
            tagged.value.to_string(),
            "`tagged` says how a socket carries the network: name the socket with `socket`, or \
             leave both to the machine's settings",
        )),
        (Some(socket), None) => Err(refused(
            at(socket),
            "networks.socket",
            "a socket without saying whether the network is tagged on it",
            "`tagged: false` for the one network that arrives untagged, `tagged: true` for \
             the others",
            format!("{:?}", socket.value),
            "exactly one network arrives untagged on a socket, and which one is written rather \
             than guessed",
        )),
        (Some(_), Some(tagged)) if tagged.value && network.vlan.is_none() => Err(refused(
            at(tagged),
            "networks.tagged",
            "tagged, and with no VLAN id to be tagged with",
            "`vlan:` beside `tagged: true`",
            "true".to_owned(),
            "a tagged network arrives under its id: write the id, or bind it untagged",
        )),
        (Some(socket), Some(_)) => {
            let value = &socket.value;
            if super::bonds::is_hardware_address(value)
                || super::bonds::is_pci_path(value)
                || bonds.iter().any(|bond| &bond.name.value == value)
            {
                return Ok(());
            }
            Err(refused(
                at(socket),
                "networks.socket",
                "not a socket, and no bond of that name",
                &format!(
                    "{}, or the name of a bond under `bonds`",
                    super::bonds::A_SOCKET
                ),
                format!("{value:?}"),
                "name the socket by what does not change with the order the kernel found it in \
                 -- not `enp3s0`; `ip link` shows the address, `udevadm info` the slot as ID_PATH",
            ))
        }
    }
}

/// `dhcp`, `pppoe`, or an address with a prefix length -- and one a host can
/// hold, whatever the role: which addresses those are is a fact about the
/// address alone.
fn validate_address(path: &str, network: &Network) -> Result<(), Error> {
    if !network.written_address() {
        return Ok(());
    }
    let value = &network.address.value;
    let (problem, remedy) = match parse_cidr(value) {
        None => (
            "not an address or a way of getting one".to_owned(),
            "an address without a prefix length does not say how large the network is",
        ),
        Some((octets, prefix)) => match not_a_host(octets, prefix) {
            None => return Ok(()),
            Some(why) => (
                format!("not an address an interface can hold: {why}"),
                "write the address this machine has on the network, conventionally the first \
                 one inside it, with the network's prefix length",
            ),
        },
    };
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(&network.address),
        field: "networks.address".to_owned(),
        problem,
        expected: "dhcp, pppoe, or an IPv4 address with a prefix length such as 192.168.10.1/24"
            .to_owned(),
        found: format!("{value:?}"),
        remedy: remedy.to_owned(),
    }
    .at())
}

/// A gateway beside a fixed address on a way out -- a network the internet
/// is behind, reaching in or not -- and nowhere else (Q-275, Q-330): an
/// address of the network's that a host may hold, not this machine's own. A
/// provider that hands the address out by DHCP or over its session hands its
/// router with it.
fn validate_gateway(path: &str, network: &Network) -> Result<(), Error> {
    // A consumer's: a network this machine runs is never its way out, which
    // coherence refuses with its own reason.
    let fixed = network.reaches_internet().is_some()
        && network.role.value == Role::Consumer
        && network.written_address()
        && parse_cidr(&network.address.value).is_some();
    let refused = |location, problem: String, expected: &str, found: String, remedy: &str| {
        Err(crate::error::Invalid {
            path: path.to_owned(),
            location,
            field: "networks.gateway".to_owned(),
            problem,
            expected: expected.to_owned(),
            found,
            remedy: remedy.to_owned(),
        }
        .at())
    };
    let Some(gateway) = &network.gateway else {
        if !fixed {
            return Ok(());
        }
        return refused(
            at(&network.address),
            format!(
                "a fixed address on {:?}, which the internet is behind, and no way out",
                network.name.value
            ),
            "gateway: the router the internet is behind, an address of the network's",
            "nothing".to_owned(),
            "a provider that hands out a fixed address names its router with it: write it \
             as `gateway:`, or take the address by DHCP",
        );
    };
    if !fixed {
        return refused(
            at(gateway),
            "a gateway where no fixed address is on a network the internet is behind".to_owned(),
            "no gateway: one is written beside a fixed address on a network whose `internet` \
             is outbound or exposed alone",
            format!("{:?}", gateway.value),
            "take it out: an address taken by DHCP, or a session dialled, comes with its \
             router, and a network that is not the way out has none",
        );
    }
    let (own, prefix) = parse_cidr(&network.address.value).unwrap_or_default();
    let fits = parse_octets(&gateway.value).is_some_and(|octets| {
        let (address, mine) = (u32::from_be_bytes(octets), u32::from_be_bytes(own));
        address != mine
            && (address ^ mine) & mask(prefix) == 0
            && not_a_host(octets, prefix).is_none()
    });
    if fits {
        return Ok(());
    }
    refused(
        at(gateway),
        "not a router of the network the address is on".to_owned(),
        "an address of the network's, a host's, and not this machine's own",
        format!("{:?} beside {}", gateway.value, network.address.value),
        "write the router the provider named with the address",
    )
}

/// Why an address is nobody's, or `None` for one a host may have.
///
/// A /31 is the exception that has no network or broadcast address: both of
/// its addresses are the two ends of one link (RFC 3021), and a /32 is the one
/// address alone.
fn not_a_host(octets: [u8; 4], prefix: u8) -> Option<&'static str> {
    let address = u32::from_be_bytes(octets);
    let mask = mask(prefix);
    match octets {
        _ if prefix == 0 => Some("a /0 is every address there is, not a network to be on"),
        [0, ..] => Some("0.0.0.0/8 means this network as a source, never an address of its own"),
        [127, ..] => Some("127.0.0.0/8 is the loopback, which never leaves the machine"),
        [224..=239, ..] => Some("224.0.0.0/4 is multicast: a group of listeners, not a host"),
        [240..=255, ..] => {
            Some("240.0.0.0/4 is reserved, and 255.255.255.255 is every network's broadcast")
        }
        _ if prefix > 30 => None,
        _ if address == address & mask => Some("the network's own address, which no host holds"),
        _ if address == address | !mask => {
            Some("the network's broadcast address, which no host holds")
        }
        _ => None,
    }
}

/// A network this machine runs says which VLAN it is.
///
/// Not guessed, not derived, not left for the installer to invent: the number
/// is what a switch is configured with, and a network whose id lives only in
/// somebody's head is a network that stops working when a second machine joins
/// it (§11c).
///
/// A network this machine merely *joins* may leave it out. That id is somebody
/// else's to decide, and sometimes there is nothing to write down.
fn validate_vlan_is_declared(path: &str, network: &Network) -> Result<(), Error> {
    if network.role.value != Role::Provider {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(&network.name),
        field: "networks.vlan".to_owned(),
        problem: format!(
            "the {:?} network is one this machine runs and does not say which VLAN it is",
            network.name.value
        ),
        expected: "a vlan id, 1 to 4094".to_owned(),
        found: "nothing".to_owned(),
        remedy: "the id belongs to the network rather than to this machine's wiring: the switch \
                 on the other side is configured with it, and a second machine joining this \
                 network has to agree. Whether this machine's socket carries it tagged or \
                 untagged is the installer's business and not this file's"
            .to_owned(),
    }
    .at())
}

/// A `PPPoE` account name.
///
/// Whatever the provider issued, which is often shaped like an address and
/// sometimes like nothing at all — so what is checked is that it can be put on
/// a line in a configuration file: something, not too much of it, and no
/// whitespace or control characters to be lost at either end.
fn validate_pppoe_username(path: &str, username: &Spanned<String>) -> Result<(), Error> {
    let value = &username.value;
    let ok = !value.is_empty()
        && value.len() <= 255
        && value
            .chars()
            .all(|c| c.is_ascii_graphic() && c != '"' && c != '\\' && c != '\'');
    if ok {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(username),
        field: "networks.pppoe.username".to_owned(),
        problem: "not a usable PPPoE account name".to_owned(),
        expected: "1 to 255 printable characters, without spaces, quotation marks of either \
                   kind or backslashes"
            .to_owned(),
        found: format!("{value:?}"),
        remedy: "it goes on a line of its own in a connection profile; a name with a space in \
                 it is a name that arrives as two"
            .to_owned(),
    }
    .at())
}

/// 802.1Q: 1 to 4094. Zero and 4095 are reserved.
pub(crate) fn validate_vlan(path: &str, vlan: &Spanned<u16>) -> Result<(), Error> {
    if (1..=4094).contains(&vlan.value) {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(vlan),
        field: "networks.vlan".to_owned(),
        problem: "not a usable VLAN id".to_owned(),
        expected: "1 to 4094".to_owned(),
        found: vlan.value.to_string(),
        remedy: "0 and 4095 are reserved by 802.1Q. A network this machine only joins may \
                 leave the field out; one it runs may not"
            .to_owned(),
    }
    .at())
}

/// A single DNS label: letters, digits and hyphens, not at the ends.
pub(crate) fn validate_label(
    path: &str,
    label: &Spanned<String>,
    field: &str,
) -> Result<(), Error> {
    let value = &label.value;
    let ok = !value.is_empty()
        && value.len() <= 63
        && !value.starts_with('-')
        && !value.ends_with('-')
        && value
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if ok {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(label),
        field: field.to_owned(),
        problem: "not a usable DNS label".to_owned(),
        expected: "one label of a-z, 0-9 and hyphen, at most 63 characters".to_owned(),
        found: format!("{value:?}"),
        remedy: "write the label alone; it is placed under the instance's domain, so a dot \
                 here would make a name nobody declared"
            .to_owned(),
    }
    .at())
}

/// `first-last`, both IPv4 addresses without a prefix length.
pub(crate) fn validate_range(path: &str, range: &Spanned<String>) -> Result<(), Error> {
    if parse_range(&range.value).is_some() {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(range),
        field: "networks.dhcp.range".to_owned(),
        problem: "not a usable address range".to_owned(),
        expected: "first and last address: 192.168.10.100-192.168.10.200".to_owned(),
        found: format!("{:?}", range.value),
        remedy: "both ends are plain addresses, and the first must not be above the last"
            .to_owned(),
    }
    .at())
}

/// 1 to 32 octets, and printable: an SSID with a control character in it is
/// not something anybody typed on purpose.
pub(crate) fn validate_ssid(path: &str, ssid: &Spanned<String>) -> Result<(), Error> {
    let value = &ssid.value;
    let ok = !value.is_empty() && value.len() <= 32 && !value.chars().any(char::is_control);
    if ok {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(ssid),
        field: "networks.wifi.ssid".to_owned(),
        problem: "not a usable SSID".to_owned(),
        expected: "1 to 32 bytes, printable".to_owned(),
        found: format!("{value:?}"),
        remedy: "the SSID is what the access point broadcasts; copy it exactly".to_owned(),
    }
    .at())
}

/// An IPv4 address and prefix length, as the four octets and the length.
///
/// Written out rather than taken from a crate because the question is not
/// "does this parse" but "is this a sane thing to put on an interface", and
/// the rejections below are the whole reason it exists.
#[must_use]
pub fn parse_cidr(value: &str) -> Option<([u8; 4], u8)> {
    let (address, prefix) = value.split_once('/')?;
    // A leading zero refused here as in an octet: `/024` is `/24` to the
    // kernel, and an address is written the one way it writes it back.
    if prefix.len() > 1 && prefix.starts_with('0') {
        return None;
    }
    let prefix: u8 = decimal(prefix)?;
    if prefix > 32 {
        return None;
    }
    Some((parse_octets(address)?, prefix))
}

/// The mask a prefix length stands for: `/24` is `255.255.255.0`, and `/0` is
/// nothing at all rather than a shift past the width of the number.
#[must_use]
#[expect(
    clippy::disallowed_methods,
    reason = "a prefix's mask: no field of the schema"
)]
pub fn mask(prefix: u8) -> u32 {
    u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0)
}

/// The network an address is on, as configuration files write one:
/// `192.168.10.1/24` is on `192.168.10.0/24`. The host part is cleared rather
/// than trusted to be zero; `None` for what is not an address.
#[must_use]
pub fn subnet(address: &str) -> Option<String> {
    let (octets, prefix) = parse_cidr(address)?;
    let [a, b, c, d] = (u32::from_be_bytes(octets) & mask(prefix)).to_be_bytes();
    Some(format!("{a}.{b}.{c}.{d}/{prefix}"))
}

/// A number written in decimal digits and nothing else. Rust's own reading
/// takes `+24` as 24, and what goes into the files an image is made of is the
/// text as written, not the number it was read as.
pub(crate) fn decimal<T: std::str::FromStr>(text: &str) -> Option<T> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// Four dotted octets, rejecting a leading zero — which some parsers read as
/// octal and others as decimal, and an address that means two things is worse
/// than one that means nothing.
#[must_use]
pub fn parse_octets(value: &str) -> Option<[u8; 4]> {
    let mut octets = [0u8; 4];
    let mut parts = value.split('.');
    for octet in &mut octets {
        let part = parts.next()?;
        if part.len() > 1 && part.starts_with('0') {
            return None;
        }
        *octet = decimal(part)?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(octets)
}

/// `first-last`, as two addresses in host order, first not above last.
#[must_use]
pub fn parse_range(value: &str) -> Option<(u32, u32)> {
    let (first, last) = value.split_once('-')?;
    let first = u32::from_be_bytes(parse_octets(first)?);
    let last = u32::from_be_bytes(parse_octets(last)?);
    (first <= last).then_some((first, last))
}
