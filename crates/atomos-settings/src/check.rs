// SPDX-License-Identifier: Apache-2.0

//! What a settings file cannot say.
//!
//! The rules here are the ones that cost a machine its next boot. A name the
//! kernel will not take, two networks arriving untagged on one socket, a disk
//! claimed by two pools: each is a file that reads perfectly and describes a
//! machine that cannot come up, and each is cheap to refuse while somebody is
//! still standing in front of it (§7).
//!
//! Nothing here is about *whether the hardware is there* — that is the
//! installer's live confirmation, and it needs the machine. These are the
//! contradictions a file can hold on its own.

use std::collections::{BTreeMap, BTreeSet};

use crate::{Address, Declared, Naming, Settings};

/// Why a settings file is not settings.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// It is not this file at all.
    #[error("this is not a settings file: {why}")]
    Unreadable {
        /// What the parser said.
        why: String,
        /// Where, as a line and a column, when the parser knew.
        at: Option<(u64, u64)>,
    },

    /// A field another file says now.
    #[error("{field} is not this file's any more: {now}")]
    Moved {
        /// Which field.
        field: &'static str,
        /// Where it is said now, and what to do.
        now: &'static str,
    },

    /// A single machine's settings that do not name it.
    #[error(
        "hostname is not written, and this is a single machine's: its settings name it, one \
         label of a-z, 0-9 and hyphen"
    )]
    Unnamed,

    /// A class's device's settings that name it.
    #[error(
        "hostname is {name:?}, and this machine is a device of a class, which its image names at \
         boot by the class's name and its machine ID (Q-273): a name written here would be one \
         device's in the image every device boots. Leave `hostname` out"
    )]
    NamedInAClass {
        /// The name written.
        name: String,
    },

    /// A value nothing can be made of.
    #[error("{field} is {value:?}, and has to be {expected}")]
    Unusable {
        /// Which field.
        field: &'static str,
        /// What it said.
        value: String,
        /// What it has to be.
        expected: &'static str,
    },

    /// One thing said twice.
    #[error(
        "{what} {name:?} appears twice. Two entries for one thing are the same thing only by \
         coincidence, so this is refused rather than merged"
    )]
    Twice {
        /// What kind of thing.
        what: Named,
        /// Its name.
        name: String,
    },

    /// A socket with no network of its own.
    #[error(
        "the socket {port} carries {tagged} tagged network(s) and none untagged. Every port \
         carries exactly one untagged network -- that is what gives the socket a name for the \
         tagged ones to sit on (§11c) -- unless it carries only PPPoE sessions, each tagged, \
         and is named after the first (Q-121)"
    )]
    NoNativeNetwork {
        /// The port.
        port: String,
        /// How many tagged networks are on it.
        tagged: usize,
    },

    /// A socket with two networks claiming to be its own.
    #[error(
        "the socket {port} carries {first:?} and {second:?}, both untagged. Untagged traffic has \
         no tag to tell it apart, so one socket cannot be two networks (§11c)"
    )]
    TwoNativeNetworks {
        /// The port.
        port: String,
        /// The first untagged network on it.
        first: String,
        /// And the second.
        second: String,
    },

    /// One disk in two pools.
    #[error(
        "the disk {disk:?} is in the pool {first:?} and in {second:?}. A disk belongs to one pool; \
         two pools writing to one disk is the data of both gone"
    )]
    DiskTwice {
        /// The serial number.
        disk: String,
        /// The first pool claiming it.
        first: String,
        /// And the second.
        second: String,
    },

    /// A pool with nothing in it.
    #[error("the pool {pool:?} is made of no disks, which is not a pool")]
    NoDisks {
        /// The pool.
        pool: String,
    },

    /// A bond with the name of a network.
    #[error(
        "the bond {name:?} has the name of a network. A network's `port` names a bond or a \
         socket, so a bond's name and a network's are kept apart"
    )]
    BondLikeANetwork {
        /// The name both have.
        name: String,
    },

    /// A bond of one socket, or of none.
    #[error(
        "the bond {bond:?} bundles {ports} socket(s), and a bond is two or more: one socket is a \
         port of its own, named by its hardware address or its PCI slot"
    )]
    TooFewPorts {
        /// The bond.
        bond: String,
        /// How many sockets it names.
        ports: usize,
    },

    /// One socket in two places.
    #[error(
        "the socket {port} is in {first:?} and in {second:?}. A socket in a bond carries the bond \
         and nothing else, and belongs to one bond"
    )]
    PortTwice {
        /// The socket, by hardware address or PCI slot.
        port: String,
        /// The bond that names it first.
        first: String,
        /// The bond, or the network, that names it again.
        second: String,
    },

    /// A bond no network is on.
    #[error(
        "the bond {bond:?} carries no network: nothing would use the sockets it bundles. Bind a \
         network to it with `port: {bond}`, or leave it out"
    )]
    IdleBond {
        /// The bond.
        bond: String,
    },
}

/// What a settings file names, and so may name twice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Named {
    /// A network's wiring.
    Network,
    /// A pool's disks.
    Pool,
    /// A bond's sockets.
    Bond,
}

impl std::fmt::Display for Named {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Network => "the network",
            Self::Pool => "the pool",
            Self::Bond => "the bond",
        })
    }
}

/// Check everything a file can contradict on its own.
///
/// # Errors
///
/// [`Error`], the first one found, naming the thing: a person reading it wants
/// to know which socket. Where in the file that thing is, the line and column,
/// [`crate::Settings::read`] adds — a file written by hand, for a machine
/// whose wiring is known when it is built, is found by its line like any
/// other (§6).
pub(crate) fn everything(settings: &Settings) -> Result<(), Error> {
    if let Some(name) = &settings.hostname {
        hostname(name)?;
    }
    bindings(settings)
}

/// A name where the machine is named by its settings, and none where its
/// image names it: a class's device (Q-273).
pub(crate) fn named(settings: &Settings, naming: Naming) -> Result<(), Error> {
    match (naming, &settings.hostname) {
        (Naming::Itself, None) => Err(Error::Unnamed),
        (Naming::ByItsImage, Some(name)) => Err(Error::NamedInAClass { name: name.clone() }),
        _ => Ok(()),
    }
}

/// Everything but the name: what holds of bindings wherever they were
/// written -- a file, or a configuration that names its own sockets, whose
/// name its own schema has already held to its rules.
pub(crate) fn bindings(settings: &Settings) -> Result<(), Error> {
    bonds(settings)?;
    networks(settings)?;
    storage(settings)?;
    if let Some(layout) = &settings.layout
        && (layout.is_empty() || !printable(layout))
    {
        return Err(Error::Unusable {
            field: "layout",
            value: layout.clone(),
            expected: "the checksum of the layout the machine was installed against, or no \
                       `layout` at all before there is any storage",
        });
    }
    Ok(())
}

/// A name the image could have given, by the rule the image's own schema
/// holds its names to.
///
/// The settings only *bind* names; the image declared them. So a name that
/// rule refuses is a binding to nothing in any image, and it is cheaper to say
/// that now than when the installer looks for it. The two rules are written
/// twice because this crate depends on nothing (Q-054), and
/// `the_names_settings_take_are_the_names_an_image_gives` keeps them one rule.
fn named_by_an_image(value: &str, longest: usize) -> bool {
    value.len() <= longest
        && value.starts_with(|first: char| first.is_ascii_lowercase())
        && !value.ends_with('-')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// Free text the machine reports and a terminal can show.
///
/// A serial number comes from the disk's own firmware through udev, which
/// replaces anything unprintable before it gets that far, so a control
/// character here is no disk there is. Refusing it also means that what
/// `settings check` prints back is only ever what was written.
fn printable(value: &str) -> bool {
    !value.chars().any(char::is_control)
}

/// A name the kernel and DNS will both take.
///
/// One label, not a fully qualified name: the domain is the image's business and
/// the same for a fleet, while this is the one word that differs per machine.
fn hostname(name: &str) -> Result<(), Error> {
    let usable = |name: &str| {
        !name.is_empty()
            && name.len() <= 63
            && name
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            && !name.starts_with('-')
            && !name.ends_with('-')
    };
    if usable(name) {
        return Ok(());
    }
    Err(Error::Unusable {
        field: "hostname",
        value: name.to_owned(),
        expected: "1 to 63 characters of a-z, 0-9 and hyphen, not starting or ending with one, \
                   and one label rather than a fully qualified name",
    })
}

/// A hardware address, written the way every tool on a Linux machine writes one.
pub(crate) fn hardware(address: &str) -> bool {
    let pairs: Vec<&str> = address.split(':').collect();
    pairs.len() == 6 && pairs.iter().all(|pair| lower_hex(pair, 2))
}

/// A socket by the PCI slot it is in, as udev writes its `ID_PATH`:
/// `pci-0000:03:00.0` -- domain, bus, device and function. The same slot on
/// every machine of one build, which a hardware address is not (Q-119).
pub(crate) fn pci_path(path: &str) -> bool {
    let Some(address) = path.strip_prefix("pci-") else {
        return false;
    };
    let Some((slot, function)) = address.split_once('.') else {
        return false;
    };
    let parts: Vec<&str> = slot.split(':').collect();
    let [domain, bus, device] = parts[..] else {
        return false;
    };
    lower_hex(domain, 4)
        && lower_hex(bus, 2)
        && lower_hex(device, 2)
        // Thirty-two devices on a bus, and eight functions on a device.
        && u8::from_str_radix(device, 16).is_ok_and(|device| device < 32)
        && matches!(function, "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7")
}

/// Exactly this many hex digits, in lower case, as the kernel writes them.
fn lower_hex(text: &str, digits: usize) -> bool {
    text.len() == digits
        && text
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

/// A socket, by either of the two things that name one.
pub(crate) fn socket(port: &str) -> bool {
    hardware(port) || pci_path(port)
}

/// What a socket is written as, for a refusal.
const A_SOCKET: &str = "a hardware address as six lowercase hex pairs, a4:bb:6d:00:1f:01, or the \
                        PCI slot as udev writes it, pci-0000:03:00.0";

/// The bonds: one per name, none named like a network, two sockets or more
/// each, and a socket in one bond at most.
fn bonds(settings: &Settings) -> Result<(), Error> {
    let mut names: BTreeSet<&str> = BTreeSet::new();
    let mut sockets: BTreeMap<&str, &str> = BTreeMap::new();
    for bond in &settings.bonds {
        if !named_by_an_image(&bond.name, 15) {
            return Err(Error::Unusable {
                field: "bonds.name",
                value: bond.name.clone(),
                expected: "a name: lowercase letters, digits and hyphens, a letter first and no \
                           hyphen last, 15 characters at most",
            });
        }
        if !names.insert(bond.name.as_str()) {
            return Err(Error::Twice {
                what: Named::Bond,
                name: bond.name.clone(),
            });
        }
        if settings
            .networks
            .iter()
            .any(|wiring| wiring.name == bond.name)
        {
            return Err(Error::BondLikeANetwork {
                name: bond.name.clone(),
            });
        }
        if bond.ports.len() < 2 {
            return Err(Error::TooFewPorts {
                bond: bond.name.clone(),
                ports: bond.ports.len(),
            });
        }
        for port in &bond.ports {
            if !socket(port) {
                return Err(Error::Unusable {
                    field: "bonds.ports",
                    value: port.clone(),
                    expected: A_SOCKET,
                });
            }
            if let Some(first) = sockets.insert(port.as_str(), bond.name.as_str()) {
                return Err(Error::PortTwice {
                    port: port.clone(),
                    first: first.to_owned(),
                    second: bond.name.clone(),
                });
            }
        }
    }
    Ok(())
}

/// The wiring: one name per network, each on a socket or a bond, and the port
/// rule -- for a bond as for a socket.
fn networks(settings: &Settings) -> Result<(), Error> {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    // Per port: the untagged network if there is one. Whether a port with
    // none is one only PPPoE sessions use is the image's to say, and `ports`
    // asks.
    let mut ports: BTreeMap<&str, Option<&str>> = BTreeMap::new();

    for wiring in &settings.networks {
        // Fifteen: the name becomes an interface's, and the kernel holds those
        // to fifteen bytes.
        if !named_by_an_image(&wiring.name, 15) {
            return Err(Error::Unusable {
                field: "networks.name",
                value: wiring.name.clone(),
                expected: "the name the image gave the network: lowercase letters, digits and \
                           hyphens, a letter first and no hyphen last, 15 characters at most",
            });
        }
        if settings.bond(&wiring.port).is_none() {
            if !socket(&wiring.port) {
                return Err(Error::Unusable {
                    field: "networks.port",
                    value: wiring.port.clone(),
                    expected: "a hardware address as six lowercase hex pairs, \
                               a4:bb:6d:00:1f:01, the PCI slot as udev writes it, \
                               pci-0000:03:00.0, or the name of a bond under `bonds`",
                });
            }
            if let Some(bond) = settings
                .bonds
                .iter()
                .find(|bond| bond.ports.contains(&wiring.port))
            {
                return Err(Error::PortTwice {
                    port: wiring.port.clone(),
                    first: bond.name.clone(),
                    second: wiring.name.clone(),
                });
            }
        }
        if !seen.insert(wiring.name.as_str()) {
            return Err(Error::Twice {
                what: Named::Network,
                name: wiring.name.clone(),
            });
        }

        let native = ports.entry(wiring.port.as_str()).or_insert(None);
        if wiring.tagged {
            continue;
        }
        if let Some(first) = native {
            return Err(Error::TwoNativeNetworks {
                port: wiring.port.clone(),
                first: (*first).to_owned(),
                second: wiring.name.clone(),
            });
        }
        *native = Some(wiring.name.as_str());
    }

    if let Some(idle) = settings
        .bonds
        .iter()
        .find(|bond| !ports.contains_key(bond.name.as_str()))
    {
        return Err(Error::IdleBond {
            bond: idle.name.clone(),
        });
    }
    Ok(())
}

/// The port rule, with the image's declarations: a port that carries no
/// network untagged carries only `PPPoE` sessions (Q-121).
pub(crate) fn ports(settings: &Settings, declared: &[Declared]) -> Result<(), Error> {
    let mut tagged: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for wiring in &settings.networks {
        if wiring.tagged {
            tagged.entry(&wiring.port).or_default().push(&wiring.name);
        }
    }
    let session = |name: &&str| {
        declared.iter().any(|network| {
            network.name == *name && matches!(network.address, Address::Pppoe { .. })
        })
    };
    for (port, networks) in &tagged {
        if settings.port_is_called(port).is_none() && !networks.iter().all(session) {
            return Err(Error::NoNativeNetwork {
                port: (*port).to_owned(),
                tagged: networks.len(),
            });
        }
    }
    Ok(())
}

/// The disks: one pool per name, one pool per disk, and no empty pools.
fn storage(settings: &Settings) -> Result<(), Error> {
    let mut pools: BTreeSet<&str> = BTreeSet::new();
    let mut disks: BTreeMap<&str, &str> = BTreeMap::new();

    for pool in &settings.storage {
        // 32 at most, as the image's: each disk's partition is named for the
        // pool, and a GPT entry holds 36 characters (Q-370).
        if !named_by_an_image(&pool.pool, 32) {
            return Err(Error::Unusable {
                field: "storage.pool",
                value: pool.pool.clone(),
                expected: "the name the image gave the pool: lowercase letters, digits and \
                           hyphens, a letter first and no hyphen last, 32 characters at most",
            });
        }
        if !pools.insert(pool.pool.as_str()) {
            return Err(Error::Twice {
                what: Named::Pool,
                name: pool.pool.clone(),
            });
        }
        if pool.disks.is_empty() {
            return Err(Error::NoDisks {
                pool: pool.pool.clone(),
            });
        }
        for disk in &pool.disks {
            if disk.is_empty() || !printable(disk) {
                return Err(Error::Unusable {
                    field: "storage.disks",
                    value: disk.clone(),
                    expected: "a disk's serial number, which has no control characters in it",
                });
            }
            if let Some(first) = disks.insert(disk.as_str(), pool.pool.as_str()) {
                return Err(Error::DiskTwice {
                    disk: disk.clone(),
                    first: first.to_owned(),
                    second: pool.pool.clone(),
                });
            }
        }
    }
    Ok(())
}
