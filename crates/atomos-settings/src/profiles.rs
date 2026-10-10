// SPDX-License-Identifier: Apache-2.0

//! What a machine's networks become once it is known which socket each one is
//! on (Q-052, Q-060).
//!
//! The image declares **what** each network is -- its address, its VLAN id,
//! its wireless network -- and the settings say **where** it is. A profile
//! needs both: whether a network is the port itself, renamed, or a VLAN device
//! on top of it decides its type as well as its parent, so the image cannot
//! hold a finished one. This is the one function that puts the two together,
//! pure, so that the installer runs it on the machine and the build runs it for
//! a machine whose wiring it is given -- and the tests run it with neither.
//!
//! What comes out is two kinds of file. A `.link` file per socket, which
//! `systemd-udevd` reads at every boot to give the socket with that hardware
//! address, or in that PCI slot, the name of the network that arrives on it
//! untagged; and a
//! NetworkManager keyfile per network, hanging off that name. A **bond**
//! (Q-116) is the same port by other means: the network that arrives on it
//! untagged is the bond's device, of that name, and each of its sockets is a
//! keyfile of its own that makes it a port of the bond, found by its hardware
//! address or its slot and given no address of its own. Four decisions in every keyfile,
//! none of them syntax:
//!
//! - **The uuid is derived**, from the machine's name and the network's: a
//!   keyfile without one is rewritten by NetworkManager with one it invents,
//!   which on a RAM overlay is a new identity at every boot (§13).
//! - **No secret is in it.** A wireless passphrase is held by an agent --
//!   `psk-flags=1` -- which the runtime vault is (Q-038).
//! - **IPv6 is disabled** in every profile, not only by the kernel's switches:
//!   a half-disabled stack is one where something still listens.
//! - **Only the public network routes by default.** Every other one says
//!   `never-default`, so that a DHCP server on a network somebody else runs
//!   cannot become this machine's way out.

use std::fmt::Write as _;

use sha2::{Digest as _, Sha256};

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
    /// Whether the machine's default route leaves through it.
    pub public: bool,
    /// The wireless network it is, by its SSID, when it is one.
    pub wlan: Option<String>,
}

/// How a network is addressed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Address {
    /// An address of its own, with its prefix length: `192.168.10.1/24`.
    Manual(String),
    /// Whatever the network's DHCP server hands out.
    Dhcp,
    /// A PPPoE session, logged in as this account.
    Pppoe {
        /// The account.
        username: String,
    },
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
    /// A PPPoE network, whose two devices are not named yet (Q-112).
    #[error(
        "{0} is a PPPoE network, whose profile is not built yet: which of its two devices has the \
         network's name is Q-112"
    )]
    Pppoe(String),
}

/// Where the keyfiles go.
const KEYFILES: &str = "etc/NetworkManager/system-connections";

/// Where the `.link` files go: read by `systemd-udevd` at every boot, before
/// anything looks for a network by name.
const LINKS: &str = "etc/systemd/network";

/// Every file that binds these networks to this machine, in the order of
/// their paths.
///
/// # Errors
///
/// [`Unbound`], naming the network: one the settings leave out or invent, one
/// tagged without an id, or one whose profile is not built yet.
pub fn profiles(declared: &[Declared], settings: &Settings) -> Result<Vec<File>, Unbound> {
    if let Some(stranger) = settings
        .networks
        .iter()
        .find(|wiring| !declared.iter().any(|network| network.name == wiring.name))
    {
        return Err(Unbound::NotDeclared(stranger.name.clone()));
    }
    let mut files = Vec::new();
    for network in declared {
        let wiring = settings
            .networks
            .iter()
            .find(|wiring| wiring.name == network.name)
            .ok_or_else(|| Unbound::NotBound(network.name.clone()))?;
        if matches!(network.address, Address::Pppoe { .. }) {
            return Err(Unbound::Pppoe(network.name.clone()));
        }
        let kind = if wiring.tagged {
            if network.wlan.is_some() {
                return Err(Unbound::TaggedWireless(network.name.clone()));
            }
            let id = network
                .vlan
                .ok_or_else(|| Unbound::TaggedWithoutId(network.name.clone()))?;
            // The settings check has made sure the socket has an untagged
            // network, whose name the socket answers to.
            let parent = settings.port_is_called(&wiring.port).unwrap_or_default();
            Kind::Vlan { id, parent }
        } else if let Some(bond) = settings.bond(&wiring.port) {
            if network.wlan.is_some() {
                return Err(Unbound::BondedWireless(network.name.clone()));
            }
            files.extend(
                bond.ports
                    .iter()
                    .map(|port| bonded(&settings.hostname, &network.name, bond, port)),
            );
            Kind::Bond(bond)
        } else {
            files.push(link(&network.name, &wiring.port));
            match &network.wlan {
                Some(ssid) => Kind::Wireless { ssid },
                None => Kind::Ethernet,
            }
        };
        files.push(keyfile(&settings.hostname, network, &kind));
    }
    files.sort_by(|one, other| one.path.cmp(&other.path));
    Ok(files)
}

/// What a network's device is.
enum Kind<'a> {
    /// The socket itself, renamed.
    Ethernet,
    /// A VLAN device on the socket's untagged network.
    Vlan { id: u16, parent: &'a str },
    /// A wireless card, renamed.
    Wireless { ssid: &'a str },
    /// A bond of sockets, of the network's name.
    Bond(&'a Bond),
}

/// How often a bond checks that each of its sockets has a link, in
/// milliseconds: what Q-116 settled, for every mode.
const LINK_CHECKED_EVERY: u32 = 100;

/// The keyfile that makes one socket a port of a bond: found by its hardware
/// address, under the bond's device -- which has the name of the network on
/// it -- and with no address of its own, which NetworkManager does not give a
/// port.
fn bonded(machine: &str, network: &str, bond: &Bond, port: &str) -> File {
    let id = format!("{network}-port-{}", port.replace([':', '.'], ""));
    // Found by its hardware address, or by the slot it is in, which udev
    // calls the device's path -- a list to NetworkManager, written the way it
    // writes one back.
    let found = if crate::check::pci_path(port) {
        format!("[match]\npath={port};\n")
    } else {
        format!("[ethernet]\nmac-address={}\n", port.to_ascii_uppercase())
    };
    File {
        path: format!("{KEYFILES}/{id}.nmconnection"),
        mode: 0o600,
        contents: format!(
            "# Written by atomos: a socket of the bond {bond}, which carries the network\n\
             # {network} of {machine}.\n\
             [connection]\n\
             id={id}\n\
             uuid={}\n\
             type=ethernet\n\
             controller={network}\n\
             port-type=bond\n\
             \n\
             {found}",
            uuid(&format!("atomos:{machine}:port:{port}")),
            bond = bond.name,
        ),
    }
}

/// The `.link` file that gives a socket its network's name.
fn link(name: &str, port: &str) -> File {
    let (which, matched) = if crate::check::pci_path(port) {
        ("in this PCI slot", format!("Path={port}"))
    } else {
        ("with this hardware address", format!("MACAddress={port}"))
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

/// The keyfile of one network.
fn keyfile(machine: &str, network: &Declared, kind: &Kind<'_>) -> File {
    let name = &network.name;
    let mut contents = format!(
        "# Written by atomos for the network {name} of {machine}.\n\
         [connection]\n\
         id={name}\n\
         uuid={}\n\
         type={}\n\
         interface-name={name}\n",
        uuid(&format!("atomos:{machine}:network:{name}")),
        match kind {
            Kind::Ethernet => "ethernet",
            Kind::Vlan { .. } => "vlan",
            Kind::Wireless { .. } => "wifi",
            Kind::Bond(_) => "bond",
        }
    );
    match kind {
        Kind::Ethernet => {}
        Kind::Bond(bond) => {
            let _ = write!(
                contents,
                "\n[bond]\nmode={}\nmiimon={LINK_CHECKED_EVERY}\n",
                bond.mode.kernel()
            );
            // LACP's own messages every second rather than every thirty: a
            // bond whose partner answers late -- a switch that boots after
            // it -- carries traffic within seconds rather than half a
            // minute, and one whose partner is gone stops sending to it after
            // three seconds rather than ninety.
            if bond.mode == Mode::Lacp {
                contents.push_str("lacp_rate=fast\n");
            }
        }
        Kind::Vlan { id, parent } => {
            // Reordered headers: what every other VLAN device looks like to
            // the programs above it.
            let _ = write!(contents, "\n[vlan]\nid={id}\nparent={parent}\nflags=1\n");
        }
        Kind::Wireless { ssid } => {
            let _ = write!(
                contents,
                "\n[wifi]\nmode=infrastructure\nssid={ssid}\n\n\
                 [wifi-security]\nkey-mgmt=wpa-psk\npsk-flags=1\n"
            );
        }
    }
    contents.push_str("\n[ipv4]\n");
    match &network.address {
        Address::Manual(address) => {
            let _ = write!(contents, "method=manual\naddress1={address}\n");
        }
        Address::Dhcp | Address::Pppoe { .. } => contents.push_str("method=auto\n"),
    }
    if !network.public {
        contents.push_str("never-default=true\n");
    }
    contents.push_str("\n[ipv6]\nmethod=disabled\n");
    File {
        path: format!("{KEYFILES}/{name}.nmconnection"),
        mode: 0o600,
        contents,
    }
}

/// A uuid that is the same for the same thing of the same machine, and
/// another for any other: derived from what it is, version 8 as RFC 9562 has it
/// for one.
fn uuid(what: &str) -> String {
    let digest = Sha256::digest(what.as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    });
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}
