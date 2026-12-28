// SPDX-License-Identifier: Apache-2.0

//! What a machine's networks become once it is known which socket each one is
//! on (Q-052, Q-060).
//!
//! The image declares **what** each network is -- its address, its VLAN id,
//! its wireless network -- and the settings say **where** it is. A profile
//! needs both: whether a network is the socket itself, renamed, or a VLAN device
//! on top of it decides its type as well as its parent, so the image cannot
//! hold a finished one. This is the one function that puts the two together,
//! pure, so that the installer runs it on the machine and the build runs it for
//! a machine whose wiring it is given -- and the tests run it with neither.
//!
//! What comes out is two kinds of file, and a table. A `.link` file per socket,
//! which `systemd-udevd` reads at every boot to give the socket with that
//! hardware address, or in that PCI slot, the name of the network that arrives
//! on it untagged; and a NetworkManager keyfile per network, hanging off that
//! name. A **bond** (Q-116) is the same socket by other means: the network that
//! arrives on it untagged is the bond's device, of that name, and each of its
//! sockets is a keyfile of its own that makes it a port of the bond, found by
//! its hardware address or its slot and given no address of its own. Four
//! decisions in every keyfile, none of them syntax:
//!
//! - **The uuid is derived**, from the machine's name and the network's: a
//!   keyfile without one is rewritten by NetworkManager with one it invents,
//!   which on a RAM overlay is a new identity at every boot (§13).
//! - **No secret is in it.** A PPPoE password and a wireless passphrase are
//!   an agent's -- `password-flags=1`, `psk-flags=1` -- the vault's, which
//!   answers NetworkManager with them (decision 0032). A PPPoE session's
//!   profile does not dial by itself (`autoconnect=false`): NetworkManager
//!   asks for its password only while the provider waits for it, so the
//!   keyring lets it dial once the password is there.
//! - **IPv6 is disabled** in every profile, not only by the kernel's switches:
//!   a half-disabled stack is one where something still listens.
//! - **Only a way out routes by default**, a network the internet is behind
//!   (Q-330). Every other one says `never-default`, so that a DHCP server on
//!   a network somebody else runs cannot become this machine's way out.
//!
//! **A `PPPoE` network** (Q-112, Q-121) is a session over a socket, and the
//! device with the network's name is the session's: the one with the public
//! address, which every rule names. What it runs over gets a name derived from
//! it -- the socket `external_port`, and over a VLAN the VLAN device
//! `external_vlan` -- and a profile with no address at all, so that it is up
//! for the session and nothing else. A socket that carries only `PPPoE`
//! networks, each tagged, is named after the first of them.
//!
//! **Beside the profiles, a table** of which vault entry each secret they
//! leave to an agent is (decision 0032): the profile's uuid, the setting and
//! key NetworkManager asks by, and the entry's name -- which the keyring
//! reads to know what it may answer, and to whom.

use atomos_desktop_entry::keyfile::{self, KeyFile, Line};
use atomos_network_plan::{Authentication, Renewal};

use crate::{Bond, Mode, Settings};

/// A network as the image declares it: what it is, without where it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declared {
    /// Its name, which becomes its device's.
    pub name: String,
    /// How it is addressed.
    pub address: Address,
    /// The VLAN id it is carried under, which a tagged network needs.
    pub vlan: Option<u16>,
    /// Whether it is a way out: the machine's default route leaves through it,
    /// on a network the internet is behind (Q-330).
    pub way_out: bool,
    /// Its place, where it is one of several ways out (Q-272). None for a
    /// machine's one way out, whose routes are `main`'s at NetworkManager's
    /// own metric.
    pub place: Option<Place>,
    /// The router it leaves through, beside a fixed address on a way out
    /// (Q-275).
    pub gateway: Option<String>,
    /// The resolvers it is told to ask beside a fixed address, which no
    /// DHCP server tells it: the provider's, where the project runs the
    /// network, or the configuration's `dns.upstream` where nobody does.
    pub resolvers: Vec<String>,
    /// The wireless network it is, when it is one.
    pub wlan: Option<Wlan>,
    /// The `WireGuard` tunnel beside it, when an access joins a network with
    /// a wire (Q-132): the peers' interface, beside the wire's.
    pub joined: Option<Tunnel>,
}

/// The place of one of several ways out (Q-272): its routes in a table of
/// their own, and the rules that ask the table -- so that what arrived by
/// it, and what this machine answers from its address there, is routed by
/// it, whichever way out is first (the firewall marks both with
/// [`Place::table`]); and the order the ways out are taken in, the first's
/// default while its link is up, the next's when it is not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    /// The metric of its default route in its table.
    pub metric: u32,
    /// Its routing table, which is also the firewall's mark for it.
    pub table: u32,
    /// The priority of the rule that asks its table for its neighbours,
    /// before any way out's default (`suppress_prefixlength 0`).
    pub neighbours: u32,
    /// The priority of the rule that asks its table for what the firewall
    /// marked as its own.
    pub marked: u32,
    /// The priority of the rule that asks its table whole, in its place.
    pub in_its_place: u32,
}

/// A wireless network, as the image declares it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wlan {
    /// Its SSID.
    pub ssid: String,
    /// The vault entry its passphrase is: the profile leaves the passphrase
    /// to the keyring, which answers with that entry.
    pub entry: String,
}

/// How a network is addressed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Address {
    /// An address of its own, with its prefix length: `192.168.10.1/24`.
    Manual(String),
    /// Whatever the network's DHCP server hands out.
    Dhcp,
    /// A `WireGuard` network of its own (Q-132): no socket carries it, and
    /// its interface is the tunnel's.
    Tunnel(Tunnel),
    /// A PPPoE session, logged in as this account.
    Pppoe {
        /// The account.
        username: String,
        /// The methods it proves who it is by (A-7, Q-547's answer).
        authentication: Authentication,
        /// The vault entry its password is: the profile leaves the password
        /// to the keyring, which answers with that entry.
        entry: String,
        /// When it is renewed before its provider's deadline (roadmap
        /// M21.33): the plan's alone, as NetworkManager's profile has no
        /// word for it.
        renewal: Renewal,
    },
}

/// A `WireGuard` access, as the image declares it: to a network of its own,
/// whose interface the tunnel is, or beside a network with a wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tunnel {
    /// The tunnel's interface: the network's name, for a network of its own;
    /// one beside the wire's for a network with one, which the image names.
    pub interface: String,
    /// The machine's address on it, with its prefix length: the network's,
    /// for a network of its own, and the machine's alone -- `/32` -- beside a
    /// wire, whose interface has the network's.
    pub address: String,
    /// The UDP port it answers on, from the exposed network.
    pub port: u16,
    /// The vault entry its private key is: the profile leaves the key to the
    /// keyring, which answers with that entry.
    pub entry: String,
    /// Who may join: each a device, or the other end of a link between
    /// sites.
    pub peers: Vec<Peer>,
    /// For a link between sites (Q-274), the machine at its other end.
    pub to: Option<String>,
}

/// One peer of a tunnel, as its profile names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    /// Its public key, as `wg pubkey` prints it.
    pub public: String,
    /// What it may send from: a device's one address as a `/32`, a link's
    /// other end every network it provides.
    pub allowed: Vec<String>,
    /// Where it is reached, `<host>:<port>`, where this machine is the one
    /// that dials it.
    pub endpoint: Option<String>,
    /// Whether this machine keeps the way to it open, every 25 seconds:
    /// where nothing reaches this machine but what it sends.
    pub keepalive: bool,
}

impl Peer {
    /// A device: its key, and the one address it sends from.
    #[must_use]
    pub fn device(public: &str, address: &str) -> Self {
        Self {
            public: public.to_owned(),
            allowed: vec![format!("{address}/32")],
            endpoint: None,
            keepalive: false,
        }
    }

    /// Its group of a `WireGuard` profile, after the blank line that sets
    /// it apart: its key in the group's name, what it may send from, and
    /// where it is reached and kept open, where it is.
    ///
    /// # Errors
    ///
    /// [`keyfile::Unwritable`] where a part holds what no keyfile holds as
    /// it is.
    fn section(&self) -> Result<Vec<Line>, keyfile::Unwritable> {
        let mut lines = vec![
            Line::Blank,
            group(&format!("wireguard-peer.{}", self.public)),
            listed("allowed-ips", &self.allowed)?,
        ];
        if let Some(endpoint) = &self.endpoint {
            lines.push(pair("endpoint", endpoint)?);
        }
        if self.keepalive {
            lines.push(pair("persistent-keepalive", &KEEPALIVE.to_string())?);
        }
        Ok(lines)
    }
}

/// The name of the port a `PPPoE` network's session runs over: the network's
/// name and `_port`, the name shortened rather than the suffix so that the
/// whole fits the kernel's fifteen characters and still says what it is.
#[must_use]
pub fn port_of(network: &str) -> String {
    derived(network, "_port")
}

/// The name of the VLAN device a tagged `PPPoE` network's session runs over.
#[must_use]
pub fn vlan_of(network: &str) -> String {
    derived(network, "_vlan")
}

/// `network`'s name with `suffix` after it, the name shortened rather than
/// the suffix so that the whole fits the kernel's fifteen characters.
pub(crate) fn derived(network: &str, suffix: &str) -> String {
    let room = 15 - suffix.len();
    let cut = network
        .char_indices()
        .nth(room)
        .map_or(network, |(at, _)| &network[..at]);
    format!("{cut}{suffix}")
}

/// One file of a profile, and where in the image it goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    /// Where it goes, without a leading slash.
    pub path: String,
    /// Its mode: NetworkManager refuses a keyfile anybody else can read.
    pub mode: u32,
    /// What is in it.
    pub contents: String,
}

/// Why the networks cannot be bound as the settings say.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unbound {
    /// The image declares a network the settings do not put anywhere.
    #[error(
        "the network {0} is declared and the settings do not say which socket it is on: every \
         network has to be bound, or the machine comes up without it"
    )]
    NotBound(String),
    /// The settings bind a network the image does not declare.
    #[error("the settings bind {0}, and this image declares no network of that name")]
    NotDeclared(String),
    /// A network that arrives tagged, with no id to be tagged with.
    #[error(
        "{0} arrives tagged on its socket, and declares no VLAN id: add `vlan:` to it, or bind it \
         untagged"
    )]
    TaggedWithoutId(String),
    /// A wireless network bound as if it were a VLAN.
    #[error("{0} is a wireless network, which no socket carries tagged: bind it untagged")]
    TaggedWireless(String),
    /// A wireless network bound to a bond.
    #[error("{0} is a wireless network, which no bond of sockets carries: bind it to its card")]
    BondedWireless(String),
    /// A PPPoE network on a wireless card, which carries no session.
    #[error("{0} is a PPPoE network, which runs over a socket or a bond, not a wireless card")]
    WirelessPppoe(String),
    /// A `WireGuard` network of its own bound to a socket.
    #[error(
        "{0} is a WireGuard network of its own, which no socket carries: leave it out of the \
         settings"
    )]
    TunnelBound(String),
    /// Settings that name no machine, bound: the profiles are written for a
    /// machine by its name, which for a class's device its image gives.
    #[error(
        "the settings name no machine, and a network is bound for one by its name: name it, or \
         give a class's device its image's name before binding it"
    )]
    Unnamed,
    /// A value of a network's that is not of the shape its network plan
    /// holds it in: an address without its prefix length, a link's name the
    /// kernel would refuse, a vault entry's name the vault would.
    #[error("the network {network} gives {value:?} where its network plan needs {expected}")]
    Unplannable {
        /// The network.
        network: String,
        /// The value, as the configuration gives it.
        value: String,
        /// What the plan needs there.
        expected: &'static str,
    },
    /// The networks make a plan that does not hold together: two of them
    /// that come to one link's name, as one network named as another's
    /// port.
    #[error("the networks make a network plan the Network Manager would refuse: {why}")]
    Unheld {
        /// Why it would refuse it, in its reader's words.
        why: String,
    },
    /// A value of a network's that no keyfile holds so that NetworkManager
    /// reads it back: a control character no escape writes, a peer's key
    /// that would close its group's name.
    #[error("the profile of {network} cannot be written so that NetworkManager reads it back")]
    Unwritable {
        /// The network, or the tunnel's interface.
        network: String,
        /// What cannot be written.
        #[source]
        why: keyfile::Unwritable,
    },
}

/// Where the keyfiles go.
const KEYFILES: &str = "etc/NetworkManager/system-connections";

/// Where the table of which secret is which vault entry goes: where the
/// keyring reads it (`atomos-keyring`'s `secrets::TABLE`).
const SECRETS: &str = "etc/atomos/secrets";

/// Where the `.link` files go: read by `systemd-udevd` at every boot, before
/// anything looks for a network by name.
const LINKS: &str = "etc/systemd/network";

/// Every file that binds these networks to this machine, in the order of
/// their paths.
///
/// # Errors
///
/// [`Unbound`], naming the network: one the settings leave out or invent, one
/// tagged without an id, one whose profile is not built yet, or one with a
/// value no keyfile holds as it is.
pub fn profiles(declared: &[Declared], settings: &Settings) -> Result<Vec<File>, Unbound> {
    let machine = named(declared, settings)?;
    let mut files = Vec::new();
    for network in declared {
        let dialled = dialled(&network.address);
        let kind = match bound(declared, settings, network)? {
            Bound::Tunnel(tunnel) => {
                files.push(profile_of(
                    &network.name,
                    tunnelled(machine, &network.name, tunnel),
                )?);
                continue;
            }
            Bound::Tagged { id, parent } => {
                if let Some((username, authentication)) = dialled {
                    let device = vlan_of(&network.name);
                    let carrier = Carrier::Vlan {
                        id,
                        parent: &parent,
                    };
                    files.push(profile_of(
                        &network.name,
                        quiet(machine, &device, &carrier),
                    )?);
                    Kind::Pppoe {
                        over: device,
                        username,
                        authentication,
                    }
                } else {
                    Kind::Vlan { id, parent }
                }
            }
            Bound::Bonded { bond, device } => {
                for socket in &bond.sockets {
                    files.push(profile_of(
                        &network.name,
                        bonded(machine, &device, bond, socket),
                    )?);
                }
                if let Some((username, authentication)) = dialled {
                    let carrier = Carrier::Bond(bond);
                    files.push(profile_of(
                        &network.name,
                        quiet(machine, &device, &carrier),
                    )?);
                    Kind::Pppoe {
                        over: device,
                        username,
                        authentication,
                    }
                } else {
                    Kind::Bond(bond)
                }
            }
            Bound::Socket { socket, device } => {
                files.push(link(&device, socket));
                if let Some((username, authentication)) = dialled {
                    let carrier = Carrier::Socket;
                    files.push(profile_of(
                        &network.name,
                        quiet(machine, &device, &carrier),
                    )?);
                    Kind::Pppoe {
                        over: device,
                        username,
                        authentication,
                    }
                } else {
                    match &network.wlan {
                        Some(wlan) => Kind::Wireless { ssid: &wlan.ssid },
                        None => Kind::Ethernet,
                    }
                }
            }
        };
        files.push(profile_of(
            &network.name,
            network_profile(machine, network, &kind),
        )?);
        if let Some(tunnel) = &network.joined {
            files.push(profile_of(
                &network.name,
                tunnelled(machine, &network.name, tunnel),
            )?);
        }
    }
    files.extend(secrets(machine, declared));
    files.extend(sessions_only_profiles(declared, settings, machine)?);
    files.sort_by(|one, other| one.path.cmp(&other.path));
    Ok(files)
}

/// The machine the settings bind these networks for, by its name -- once
/// every network they bind is one the image declares.
///
/// # Errors
///
/// [`Unbound::NotDeclared`] for the first binding of a network the image
/// does not declare, and [`Unbound::Unnamed`] for settings that name no
/// machine.
pub(crate) fn named<'a>(declared: &[Declared], settings: &'a Settings) -> Result<&'a str, Unbound> {
    if let Some(stranger) = settings.networks.iter().find(|wiring| {
        !declared
            .iter()
            .any(|network| network.name == wiring.network)
    }) {
        return Err(Unbound::NotDeclared(stranger.network.clone()));
    }
    // Each profile is written for the machine by its name: a class's
    // device's, its image's, given before it is bound.
    settings.hostname.as_deref().ok_or(Unbound::Unnamed)
}

/// Where a declared network is on this machine, once the settings bind it.
#[derive(Debug)]
pub(crate) enum Bound<'a> {
    /// A `WireGuard` network of its own, which no socket carries.
    Tunnel(&'a Tunnel),
    /// Tagged with `id` on a socket or bond, whose device is `parent`.
    Tagged {
        /// The VLAN id.
        id: u16,
        /// The device of the socket or bond it is tagged on.
        parent: String,
    },
    /// Untagged on a bond, whose device is `device`.
    Bonded {
        /// The bond.
        bond: &'a Bond,
        /// The bond's device: the network's name, or its port's.
        device: String,
    },
    /// Untagged on a socket -- a card, wired or wireless -- which is
    /// `device`.
    Socket {
        /// The socket, by its hardware address or its PCI slot.
        socket: &'a str,
        /// The socket's device: the network's name, or its port's.
        device: String,
    },
}

/// Where `network` is, as the settings bind it: the one reading of the
/// wiring that the profiles and the network plan are both made from.
///
/// # Errors
///
/// [`Unbound`], naming the network: a tunnel the settings bind, a network
/// they do not, one tagged without an id, and a wireless network tagged, on
/// a bond or dialled.
pub(crate) fn bound<'a>(
    declared: &[Declared],
    settings: &'a Settings,
    network: &'a Declared,
) -> Result<Bound<'a>, Unbound> {
    if let Address::Tunnel(tunnel) = &network.address {
        if settings
            .networks
            .iter()
            .any(|wiring| wiring.network == network.name)
        {
            return Err(Unbound::TunnelBound(network.name.clone()));
        }
        return Ok(Bound::Tunnel(tunnel));
    }
    let wiring = settings
        .networks
        .iter()
        .find(|wiring| wiring.network == network.name)
        .ok_or_else(|| Unbound::NotBound(network.name.clone()))?;
    let dialled = dialled(&network.address);
    if dialled.is_some() && network.wlan.is_some() {
        return Err(Unbound::WirelessPppoe(network.name.clone()));
    }
    if wiring.tagged {
        if network.wlan.is_some() {
            return Err(Unbound::TaggedWireless(network.name.clone()));
        }
        let id = network
            .vlan
            .ok_or_else(|| Unbound::TaggedWithoutId(network.name.clone()))?;
        // The settings check has made sure the socket has an untagged
        // network, whose name the socket answers to -- or carries only
        // PPPoE sessions, and is named after the first.
        let parent = device_of(declared, settings, &wiring.socket);
        return Ok(Bound::Tagged { id, parent });
    }
    if let Some(bond) = settings.bond(&wiring.socket) {
        if network.wlan.is_some() {
            return Err(Unbound::BondedWireless(network.name.clone()));
        }
        let device = device_of(declared, settings, &wiring.socket);
        return Ok(Bound::Bonded { bond, device });
    }
    let device = device_of(declared, settings, &wiring.socket);
    Ok(Bound::Socket {
        socket: &wiring.socket,
        device,
    })
}

/// The account a PPPoE session logs in as, and how it proves it: none for
/// an address of another kind.
pub(crate) fn dialled(address: &Address) -> Option<(&str, Authentication)> {
    match address {
        Address::Pppoe {
            username,
            authentication,
            ..
        } => Some((username.as_str(), *authentication)),
        _ => None,
    }
}

/// The sockets that carry only PPPoE sessions, each tagged (Q-121), in the
/// order the settings first bind each: each named after the first session
/// on it, and up for the VLAN devices on it, with no address of its own.
pub(crate) fn sessions_only(settings: &Settings) -> Vec<&str> {
    let mut sockets: Vec<&str> = Vec::new();
    for wiring in &settings.networks {
        if wiring.tagged
            && settings.socket_is_called(&wiring.socket).is_none()
            && !sockets.contains(&wiring.socket.as_str())
        {
            sockets.push(&wiring.socket);
        }
    }
    sockets
}

/// The profiles of the [`sessions_only`] sockets: the socket's `.link` file
/// and a quiet profile, or a bond's ports and its quiet profile.
///
/// # Errors
///
/// [`Unbound::Unwritable`], naming the socket's device, where a value no
/// keyfile holds as it is.
fn sessions_only_profiles(
    declared: &[Declared],
    settings: &Settings,
    machine: &str,
) -> Result<Vec<File>, Unbound> {
    let mut files = Vec::new();
    for socket in sessions_only(settings) {
        let device = device_of(declared, settings, socket);
        let carrier = if let Some(bond) = settings.bond(socket) {
            for port in &bond.sockets {
                files.push(profile_of(&device, bonded(machine, &device, bond, port))?);
            }
            Carrier::Bond(bond)
        } else {
            files.push(link(&device, socket));
            Carrier::Socket
        };
        files.push(profile_of(&device, quiet(machine, &device, &carrier))?);
    }
    Ok(files)
}

/// The device a network's `socket` is on this machine: the socket or bond,
/// named after the network that arrives on it untagged -- `_port` after it,
/// when that network is a PPPoE session, whose own name is the session's --
/// or, on a socket that carries only PPPoE sessions, after the first of them
/// the image declares.
pub(crate) fn device_of(declared: &[Declared], settings: &Settings, socket: &str) -> String {
    match settings.socket_is_called(socket) {
        Some(native) => {
            let session = declared.iter().any(|network| {
                network.name == native && matches!(network.address, Address::Pppoe { .. })
            });
            if session {
                port_of(native)
            } else {
                native.to_owned()
            }
        }
        None => first_on(declared, settings, socket).map_or_default(|first| port_of(&first.name)),
    }
}

/// The first network the image declares that the settings put on `socket`:
/// the one a socket that carries only PPPoE sessions is named after.
pub(crate) fn first_on<'a>(
    declared: &'a [Declared],
    settings: &Settings,
    socket: &str,
) -> Option<&'a Declared> {
    declared.iter().find(|network| {
        settings
            .networks
            .iter()
            .any(|wiring| wiring.socket == socket && wiring.network == network.name)
    })
}

/// What a network's device is.
enum Kind<'a> {
    /// The socket itself, renamed.
    Ethernet,
    /// A VLAN device on the socket's untagged network.
    Vlan { id: u16, parent: String },
    /// A wireless card, renamed.
    Wireless { ssid: &'a str },
    /// A bond of sockets, of the network's name.
    Bond(&'a Bond),
    /// A PPPoE session, over a device of its own: the account it logs in
    /// as, and the methods it proves who it is by.
    Pppoe {
        over: String,
        username: &'a str,
        authentication: Authentication,
    },
}

/// How often a bond checks that each of its sockets has a link, in
/// milliseconds: what Q-116 settled, for every mode.
const LINK_CHECKED_EVERY: u32 = 100;

/// The keyfile that makes one socket a port of a bond: found by its hardware
/// address, under the bond's device -- which has the name of the network on
/// it, or its port's -- and with no address of its own, which NetworkManager
/// does not give a port.
fn bonded(
    machine: &str,
    network: &str,
    bond: &Bond,
    socket: &str,
) -> Result<File, keyfile::Unwritable> {
    let id = format!("{network}-port-{}", socket.replace([':', '.'], ""));
    let mut lines = vec![
        comment(&format!(
            "Written by atomos: a socket of the bond {}, which carries the network",
            bond.name
        )),
        comment(&format!("{network} of {machine}.")),
        group("connection"),
        pair("id", &id)?,
        pair("uuid", &uuid(&[machine, "port", socket]))?,
        pair("type", "ethernet")?,
        pair("controller", network)?,
        pair("port-type", "bond")?,
        Line::Blank,
    ];
    // Found by its hardware address, or by the slot it is in, which udev
    // calls the device's path -- a list to NetworkManager, written the way it
    // writes one back.
    if crate::check::pci_path(socket) {
        lines.extend([group("match"), listed("path", &[socket])?]);
    } else {
        lines.extend([
            group("ethernet"),
            pair("mac-address", &socket.to_ascii_uppercase())?,
        ]);
    }
    profile(&id, lines)
}

/// How a bond's sockets share the traffic, as its keyfile says it.
///
/// # Errors
///
/// [`keyfile::Unwritable`] where a value cannot be written as it is.
fn bonding(bond: &Bond) -> Result<Vec<Line>, keyfile::Unwritable> {
    let mut section = vec![
        group("bond"),
        pair("mode", bond.mode.kernel())?,
        pair("miimon", &LINK_CHECKED_EVERY.to_string())?,
    ];
    // LACP's own messages every second rather than every thirty: a bond whose
    // partner answers late -- a switch that boots after it -- carries traffic
    // within seconds rather than half a minute, and one whose partner is gone
    // stops sending to it after three seconds rather than ninety.
    if bond.mode == Mode::Lacp {
        section.push(pair("lacp_rate", "fast")?);
    }
    Ok(section)
}

/// What a PPPoE session runs over, and the group that says so in its quiet
/// profile.
enum Carrier<'a> {
    /// The socket itself: no group of its own.
    Socket,
    /// A VLAN device tagged `id` on `parent`.
    Vlan {
        /// The VLAN id.
        id: u16,
        /// The device it is tagged on.
        parent: &'a str,
    },
    /// A bond of sockets.
    Bond(&'a Bond),
}

/// A VLAN device's group, tagged `id` on `parent`, its headers reordered:
/// what every other VLAN device looks like to the programs above it.
///
/// # Errors
///
/// [`keyfile::Unwritable`] where a value cannot be written as it is.
fn tagging(id: u16, parent: &str) -> Result<Vec<Line>, keyfile::Unwritable> {
    Ok(vec![
        group("vlan"),
        pair("id", &id.to_string())?,
        pair("parent", parent)?,
        pair("flags", "1")?,
    ])
}

/// The keyfile of a device a PPPoE session runs over -- its socket, its bond,
/// its VLAN device: up, and with no address of either family, so that it
/// carries the session's frames and nothing that could be spoken to.
fn quiet(machine: &str, device: &str, carrier: &Carrier<'_>) -> Result<File, keyfile::Unwritable> {
    let (kind, section) = match carrier {
        Carrier::Socket => ("ethernet", Vec::new()),
        Carrier::Vlan { id, parent } => ("vlan", tagging(*id, parent)?),
        Carrier::Bond(bond) => ("bond", bonding(bond)?),
    };
    let mut lines = vec![
        comment(&format!(
            "Written by atomos for {machine}: what a PPPoE session runs over, and"
        )),
        comment("nothing else -- no address of its own."),
        group("connection"),
        pair("id", device)?,
        pair("uuid", &uuid(&[machine, "device", device]))?,
        pair("type", kind)?,
        pair("interface-name", device)?,
    ];
    if !section.is_empty() {
        lines.push(Line::Blank);
        lines.extend(section);
    }
    lines.extend([
        Line::Blank,
        group("ipv4"),
        pair("method", "disabled")?,
        Line::Blank,
        group("ipv6"),
        pair("method", "disabled")?,
    ]);
    profile(device, lines)
}

/// The `.link` file that gives a socket its network's name. A socket named
/// by its hardware address is matched by its permanent one, which the card
/// reports and nothing changes: a bond member wears its bond's address, and
/// a match on the current one would leave it nameless at the next udev
/// `add` event (systemd.link(5), `PermanentMACAddress=`).
fn link(name: &str, socket: &str) -> File {
    let (which, matched) = if crate::check::pci_path(socket) {
        ("in this PCI slot", format!("Path={socket}"))
    } else {
        (
            "with this permanent hardware address",
            format!("PermanentMACAddress={socket}"),
        )
    };
    File {
        path: format!("{LINKS}/10-atomos-{name}.link"),
        mode: 0o644,
        contents: format!(
            "# Written by atomos: the socket {which} is the network\n\
             # {name}, which every rule and every service names it by.\n\
             [Match]\n\
             {matched}\n\
             \n\
             [Link]\n\
             Name={name}\n"
        ),
    }
}

/// How often a session asks whether its line is there, in seconds, and how
/// many unanswered questions mean it is gone: what the `networks` claims ask
/// of NetworkManager (`networks:pppoe_keepalive`).
const KEEPALIVE_INTERVAL: u32 = 10;
const KEEPALIVE_FAILURES: u32 = 3;

/// A session's PPP: a line that answers nothing is a line gone -- asked
/// every ten seconds whether it is there, and given up after three
/// unanswered, so that it is dialled again within half a minute. Without it
/// pppd asks nothing, and a provider whose line dies without a word leaves
/// the machine on a session that carries nothing, for good (found by the
/// provider's ugly cases, Q-157).
///
/// And how it proves who it is, in the negative: NetworkManager's pppd
/// agrees to every method it is not told to refuse, so every method the
/// set does not admit is refused here, and the set is a type that admits
/// no other ([`Authentication`]). EAP, MS-CHAPv1 and MS-CHAPv2 are refused
/// always: MS-CHAPv1's response falls to single DES keys (RFC 2433), and
/// EAP-MD5, the method a provider asks for over EAP, authenticates nobody
/// to the machine and hands an eavesdropper what an offline dictionary
/// attack needs (RFC 3748, 5.4) -- EAP refused whole, as NetworkManager has
/// no setting for one of its methods (M4.29, the cryptography standard of
/// 2026-12-13); MS-CHAPv2's response rests on DES keys of 56 bits, and no
/// provider atomos knows of requires it (Q-547's answer). PAP is refused
/// unless the set admits it (A-7), and CHAP never. In the order
/// NetworkManager writes the keys.
fn ppp(authentication: Authentication) -> Result<Vec<Line>, keyfile::Unwritable> {
    let mut section = vec![
        Line::Blank,
        group("ppp"),
        pair("lcp-echo-interval", &KEEPALIVE_INTERVAL.to_string())?,
        pair("lcp-echo-failure", &KEEPALIVE_FAILURES.to_string())?,
    ];
    // Only what is refused: the rest is NetworkManager's default, which it
    // would not write back.
    section.push(pair("refuse-eap", "true")?);
    if !authentication.admits_pap() {
        section.push(pair("refuse-pap", "true")?);
    }
    section.extend([
        pair("refuse-mschap", "true")?,
        pair("refuse-mschapv2", "true")?,
    ]);
    Ok(section)
}

/// The keyfile of one network.
fn network_profile(
    machine: &str,
    network: &Declared,
    kind: &Kind<'_>,
) -> Result<File, keyfile::Unwritable> {
    let name = &network.name;
    let device = match kind {
        Kind::Ethernet => "ethernet",
        Kind::Vlan { .. } => "vlan",
        Kind::Wireless { .. } => "wifi",
        Kind::Bond(_) => "bond",
        Kind::Pppoe { .. } => "pppoe",
    };
    let mut lines = vec![
        comment(&format!(
            "Written by atomos for the network {name} of {machine}."
        )),
        group("connection"),
        pair("id", name)?,
        pair("uuid", &network_uuid(machine, name))?,
        pair("type", device)?,
        pair("interface-name", name)?,
    ];
    // A session dialled again however long its line is gone, and a wired
    // network's address asked for again however long its DHCP server is:
    // NetworkManager gives up after four tries otherwise, of 45 seconds
    // each, and waits five minutes -- a router whose provider's server was
    // gone for four was offline for three more once it was back
    // (measurement 0059). A WLAN is left as it is.
    let asks = matches!(network.address, Address::Dhcp) && !matches!(kind, Kind::Wireless { .. });
    // A session not dialled until its password is there: the keyring lets
    // it dial once it is (decision 0032). NetworkManager asks an agent for
    // the password only once the provider waits for it, and dials again at
    // once where none gives it -- refused by the provider, twenty times in
    // a second and a half, before the vault was open (2026-12-25).
    if matches!(kind, Kind::Pppoe { .. }) {
        lines.push(pair("autoconnect", "false")?);
    }
    if matches!(kind, Kind::Pppoe { .. }) || asks {
        lines.push(pair("autoconnect-retries", "0")?);
    }
    match kind {
        Kind::Ethernet => {}
        Kind::Bond(bond) => {
            lines.push(Line::Blank);
            lines.extend(bonding(bond)?);
        }
        Kind::Pppoe {
            over,
            username,
            authentication,
        } => {
            // The password is an agent's (Q-115), never the profile's.
            lines.extend([
                Line::Blank,
                group("pppoe"),
                pair("parent", over)?,
                pair("username", username)?,
                pair("password-flags", "1")?,
            ]);
            lines.extend(ppp(*authentication)?);
        }
        Kind::Vlan { id, parent } => {
            lines.push(Line::Blank);
            lines.extend(tagging(*id, parent)?);
        }
        Kind::Wireless { ssid } => {
            // WPA3-Personal alone (the cryptography standard of
            // 2026-12-13): SAE, which an eavesdropper cannot attack offline
            // as WPA2's handshake, and management frames protected, required
            // -- `3`, which NetworkManager also holds SAE to. No transition
            // mode: an access point that offers WPA2 alone is not joined.
            // Hash-to-element is used wherever the access point offers it;
            // NetworkManager tells wpa_supplicant `SaePwe=2` and has no
            // setting that requires it (docs/modules/networks.md).
            lines.extend([
                Line::Blank,
                group("wifi"),
                pair("mode", "infrastructure")?,
                ssid_line(ssid)?,
                Line::Blank,
                group("wifi-security"),
                pair("key-mgmt", "sae")?,
                pair("pmf", "3")?,
                pair("psk-flags", "1")?,
            ]);
        }
    }
    lines.extend(addressing(network)?);
    lines.extend([Line::Blank, group("ipv6"), pair("method", "disabled")?]);
    profile(name, lines)
}

/// A network's `[ipv4]` group, after the blank line that sets it apart:
/// its address, fixed or asked for, its router and resolvers beside a fixed
/// one, and whether -- and where among several -- it is a way out.
///
/// # Errors
///
/// [`keyfile::Unwritable`] where a value cannot be written as it is.
fn addressing(network: &Declared) -> Result<Vec<Line>, keyfile::Unwritable> {
    let mut lines = vec![Line::Blank, group("ipv4")];
    match &network.address {
        Address::Manual(address) | Address::Tunnel(Tunnel { address, .. }) => {
            lines.extend([pair("method", "manual")?, pair("address1", address)?]);
            if let Some(gateway) = &network.gateway {
                lines.push(pair("gateway", gateway)?);
            }
            if !network.resolvers.is_empty() {
                lines.push(listed("dns", &network.resolvers)?);
            }
        }
        Address::Dhcp | Address::Pppoe { .. } => lines.push(pair("method", "auto")?),
    }
    if !network.way_out {
        lines.push(pair("never-default", "true")?);
    } else if let Some(place) = &network.place {
        // Its place among several ways out (Q-272): its routes in its own
        // table, `main` holding no default; the first's taken while its link
        // is up, the next's while it is not; and what the firewall marked as
        // this one's routed by this one, whichever is first.
        let Place {
            metric,
            table,
            neighbours,
            marked,
            in_its_place,
        } = place;
        let neighbours = format!("priority {neighbours} table {table} suppress_prefixlength 0");
        let marked = format!("priority {marked} fwmark {table} table {table}");
        let in_its_place = format!("priority {in_its_place} table {table}");
        lines.extend([
            pair("route-metric", &metric.to_string())?,
            pair("route-table", &table.to_string())?,
            pair("routing-rule1", &neighbours)?,
            pair("routing-rule2", &marked)?,
            pair("routing-rule3", &in_its_place)?,
        ]);
    }
    Ok(lines)
}

/// Which of the profiles' secrets are which vault entries, for the vault's
/// agent to answer NetworkManager with (decision 0032): a line for each, the
/// profile's uuid, the network, the setting and key NetworkManager asks by,
/// and the entry, apart by tabs. Names, never a secret -- and root's alone all
/// the same, as the profiles are. Nothing where no profile leaves a secret to
/// an agent.
fn secrets(machine: &str, declared: &[Declared]) -> Option<File> {
    let line = |profile: &str, setting: &str, key: &str, entry: &str| {
        format!(
            "{}\t{profile}\t{setting}\t{key}\t{entry}\n",
            network_uuid(machine, profile)
        )
    };
    let lines: String = declared
        .iter()
        .flat_map(|network| {
            let own = match (&network.address, &network.wlan) {
                (Address::Pppoe { entry, .. }, _) => {
                    Some(line(&network.name, "pppoe", "password", entry))
                }
                (Address::Tunnel(tunnel), _) => Some(line(
                    &tunnel.interface,
                    "wireguard",
                    "private-key",
                    &tunnel.entry,
                )),
                (_, Some(wlan)) => Some(line(
                    &network.name,
                    "802-11-wireless-security",
                    "psk",
                    &wlan.entry,
                )),
                _ => None,
            };
            let beside = network
                .joined
                .as_ref()
                .map(|tunnel| line(&tunnel.interface, "wireguard", "private-key", &tunnel.entry));
            own.into_iter().chain(beside)
        })
        .collect();
    (!lines.is_empty()).then(|| File {
        path: SECRETS.to_owned(),
        mode: 0o600,
        contents: format!(
            "# Written by atomos for {machine}: which vault entry each secret its\n\
             # profiles leave to an agent is.\n{lines}"
        ),
    })
}

/// The keyfile of a `WireGuard` access: the tunnel's interface, with the
/// machine's address on it -- a network of its own, or beside the wire of the
/// network `name` -- its private key an agent's, the vault's (decision 0032),
/// and each peer let in with its own address alone.
fn tunnelled(machine: &str, name: &str, tunnel: &Tunnel) -> Result<File, keyfile::Unwritable> {
    let interface = &tunnel.interface;
    let what = match &tunnel.to {
        Some(other) => vec![format!("link between sites, to {other} (Q-274).")],
        None if *interface == name => vec!["network of its own (Q-132).".to_owned()],
        None => vec![
            "tunnel beside the wire, which its peers".to_owned(),
            "join as its clients (Q-132).".to_owned(),
        ],
    };
    let mut lines = vec![comment(&format!(
        "Written by atomos for the network {name} of {machine}: a WireGuard"
    ))];
    lines.extend(what.iter().map(|line| comment(line)));
    lines.extend([
        group("connection"),
        pair("id", interface)?,
        pair("uuid", &network_uuid(machine, interface))?,
        pair("type", "wireguard")?,
        pair("interface-name", interface)?,
        Line::Blank,
        group("wireguard"),
        pair("listen-port", &tunnel.port.to_string())?,
        pair("private-key-flags", "1")?,
    ]);
    for peer in &tunnel.peers {
        lines.extend(peer.section()?);
    }
    lines.extend([
        Line::Blank,
        group("ipv4"),
        pair("method", "manual")?,
        pair("address1", &tunnel.address)?,
        Line::Blank,
        group("ipv6"),
        pair("method", "disabled")?,
    ]);
    profile(interface, lines)
}

/// The profile of the tunnel `interface`, `written` as [`profiles`] wrote it,
/// with `peer` let in beside the peers it names: `written` whole, and the
/// peer's group after it, as every peer's is written -- a keyfile's groups
/// are read in any order, and NetworkManager sets a `WireGuard` profile's
/// peers, at every start of it, from the groups it holds. Where it goes and
/// its mode are those of every keyfile.
///
/// What a test image lets the test's own device in by (Q-251): a profile of
/// the image's, the same byte for byte but for the device's group, which
/// every start of the profile keeps in the tunnel.
///
/// # Errors
///
/// [`Unbound::Unwritable`], naming the interface, where the peer's key or
/// a value of its holds what no keyfile holds as it is.
pub fn with_peer(interface: &str, written: &str, peer: &Peer) -> Result<File, Unbound> {
    let made = peer
        .section()
        .and_then(|section| profile(interface, section))
        .map(|group| File {
            contents: format!("{written}{}", group.contents),
            ..group
        });
    profile_of(interface, made)
}

/// How often a peer that nothing else reaches keeps the way to its other
/// end open, in seconds: what `WireGuard` itself suggests behind a NAT.
pub(crate) const KEEPALIVE: u16 = 25;

/// The uuid of a network's profile.
fn network_uuid(machine: &str, network: &str) -> String {
    uuid(&[machine, "network", network])
}

/// A wireless network's SSID as NetworkManager's keyfile writer puts it
/// (`ssid_writer`, `libnm-core-impl/nm-keyfile.c`): printable ASCII as a
/// string, each `;` given a backslash before it -- NetworkManager's own
/// escape, so that `1;2;` is not read as the bytes 1 and 2 -- and then
/// escaped as GLib escapes a string; anything else as NetworkManager's list
/// of its bytes.
///
/// # Errors
///
/// None that a value of these characters meets: [`keyfile::Unwritable`] as
/// [`pair`] and [`listed`] say.
fn ssid_line(ssid: &str) -> Result<Line, keyfile::Unwritable> {
    if ssid.bytes().all(|byte| (b' '..=b'~').contains(&byte)) {
        pair("ssid", &ssid.replace(';', "\\;"))
    } else {
        let bytes: Vec<String> = ssid.bytes().map(|byte| byte.to_string()).collect();
        listed("ssid", &bytes)
    }
}

/// A comment's line: `#`, a space and `text`.
fn comment(text: &str) -> Line {
    Line::Comment(format!(" {text}"))
}

/// A group's header.
fn group(name: &str) -> Line {
    Line::Group(name.to_owned())
}

/// The key `key` holding the string `value`, escaped as GLib, which
/// NetworkManager reads and writes its keyfiles by, escapes one.
///
/// # Errors
///
/// [`keyfile::Unwritable`] where the key or the value cannot be written so
/// that it reads back: a control character no escape writes.
fn pair(key: &str, value: &str) -> Result<Line, keyfile::Unwritable> {
    let value = keyfile::Value::from_glib_string(value)?;
    Ok(Line::Pair(keyfile::Pair::new(key, None, value)?))
}

/// The key `key` holding the list `elements`, as GLib writes one.
///
/// # Errors
///
/// As [`pair`].
fn listed<S: AsRef<str>>(key: &str, elements: &[S]) -> Result<Line, keyfile::Unwritable> {
    let value = keyfile::Value::from_glib_list(elements)?;
    Ok(Line::Pair(keyfile::Pair::new(key, None, value)?))
}

/// The keyfile `lines` of the device or tunnel `name`: written by the one
/// writer of the format, where NetworkManager reads it, root's alone.
///
/// # Errors
///
/// [`keyfile::Unwritable`] where a line would not read back as itself: a
/// group's name or a comment of what no line holds.
fn profile(name: &str, lines: Vec<Line>) -> Result<File, keyfile::Unwritable> {
    let mut file = KeyFile::default();
    for line in lines {
        file.push(line)?;
    }
    Ok(File {
        path: format!("{KEYFILES}/{name}.nmconnection"),
        mode: 0o600,
        contents: file.to_string(),
    })
}

/// `made`, a profile of `network`'s, or why it cannot be written, said of
/// the network.
///
/// # Errors
///
/// [`Unbound::Unwritable`] where `made` is a refusal.
fn profile_of(network: &str, made: Result<File, keyfile::Unwritable>) -> Result<File, Unbound> {
    made.map_err(|why| Unbound::Unwritable {
        network: network.to_owned(),
        why,
    })
}

/// A uuid that is the same for the same thing of the same machine, and
/// another for any other: derived from what it is -- the framed digest of
/// its parts (§13) -- version 8 as RFC 9562 has it for one.
fn uuid(what: &[&str]) -> String {
    let fields: Vec<&[u8]> = what.iter().map(|part| part.as_bytes()).collect();
    let digest = atomos_cryptography::digest::framed("atomos profile identifier", &fields);
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = hex::encode(bytes);
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

#[cfg(test)]
mod tests {
    use super::uuid;

    #[test]
    fn a_profile_s_uuid_is_framed_so_no_two_lists_of_parts_meet() {
        // Technique: boundary case (a machine's name that ends in what a
        // part begins with); oracle: §13's framing, each part a field.
        assert_ne!(uuid(&["gw:network", "lan"]), uuid(&["gw", "network:lan"]));
        // Still RFC 9562's version 8 and its variant, written as one.
        let made = uuid(&["gw", "network", "lan"]);
        assert_eq!(made.len(), 36);
        assert_eq!(&made[14..15], "8");
        assert!(matches!(&made[19..20], "8" | "9" | "a" | "b"), "{made}");
    }
}
