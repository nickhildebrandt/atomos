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
//!
//! A name the settings bind -- the machine's, a network's, a bond's, a
//! pool's -- is one the image could have given: the project's one name rule
//! ([`atomos_dns::name::is_name`]), which the image's configuration holds
//! every name it gives to. The settings only *bind* names; the image
//! declared them. So a name that rule refuses is a binding to nothing in any
//! image, and it is cheaper to say that now than when the installer looks
//! for it. The rule is DNS's leaf, no crate of the configuration's, of which
//! this crate depends on none (Q-054).

use std::collections::{BTreeMap, BTreeSet};

use atomos_dns::name::{LONGEST_LABEL, is_name};

use crate::{Naming, Settings};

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
        "the socket {socket} carries {tagged} tagged network(s) and none untagged. Every socket \
         carries exactly one untagged network -- that is what gives the socket a name for the \
         tagged ones to sit on (§11c) -- unless it carries only PPPoE sessions, each tagged, \
         and is named after the first (Q-121)"
    )]
    NoNativeNetwork {
        /// The socket, or the bond.
        socket: String,
        /// How many tagged networks are on it.
        tagged: usize,
    },

    /// A socket with two networks claiming to be its own.
    #[error(
        "the socket {socket} carries {first:?} and {second:?}, both untagged. Untagged traffic has \
         no tag to tell it apart, so one socket cannot be two networks (§11c)"
    )]
    TwoNativeNetworks {
        /// The socket, or the bond.
        socket: String,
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
        "the bond {name:?} has the name of a network. A network's `socket` names a bond or a \
         hardware socket, so a bond's name and a network's are kept apart"
    )]
    BondLikeANetwork {
        /// The name both have.
        name: String,
    },

    /// A bond of one socket, or of none.
    #[error(
        "the bond {bond:?} bundles {sockets} socket(s), and a bond is two or more: one socket is \
         written on its own, by its hardware address or its PCI slot"
    )]
    TooFewSockets {
        /// The bond.
        bond: String,
        /// How many sockets it names.
        sockets: usize,
    },

    /// One socket in two places.
    #[error(
        "the socket {socket} is in {first:?} and in {second:?}. A socket in a bond carries the \
         bond and nothing else, and belongs to one bond"
    )]
    SocketTwice {
        /// The socket, by hardware address or PCI slot.
        socket: String,
        /// The bond that names it first.
        first: String,
        /// The bond, or the network, that names it again.
        second: String,
    },

    /// A bond no network is on.
    #[error(
        "the bond {bond:?} carries no network: nothing would use the sockets it bundles. Bind a \
         network to it with `socket: {bond}`, or leave it out"
    )]
    IdleBond {
        /// The bond.
        bond: String,
    },

    /// A socket named by a hardware address no adapter of `adapters` is.
    #[error(
        "the socket {socket} is a hardware address, and no entry of `adapters` says where that \
         adapter was found: an address alone is any adapter's that says it, a USB adapter's \
         among them (attack-r13). Write `- adapter: {socket}` under `adapters`, with `bus: pci`, \
         or `bus: usb` and its `vendor`, `product` and `serial` as udev records them"
    )]
    Unrecorded {
        /// The socket, by its hardware address.
        socket: String,
    },

    /// An adapter no socket names.
    #[error(
        "the adapter {adapter} is named by no socket: nothing would be matched by what is \
         recorded of it. Bind a network or a bond to it, or leave it out"
    )]
    IdleAdapter {
        /// The adapter, by its hardware address.
        adapter: String,
    },

    /// An adapter whose bus and the keys beside it do not agree.
    #[error(
        "the adapter {adapter} is on {bus}, and {why}: an adapter on PCI is told by its address \
         and that it is in a PCI slot, one on USB by its address and the device's `vendor` and \
         `product`, and its `serial` where it reports one, as udev records them"
    )]
    AdapterBus {
        /// The adapter, by its hardware address.
        adapter: String,
        /// Its bus, as written.
        bus: String,
        /// What disagrees.
        why: &'static str,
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
    /// Where an adapter was found.
    Adapter,
}

impl std::fmt::Display for Named {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Network => "the network",
            Self::Pool => "the pool",
            Self::Bond => "the bond",
            Self::Adapter => "the adapter",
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
    adapters(settings)?;
    pools(settings)?;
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

/// Free text the machine reports and a terminal can show.
///
/// A serial number comes from the disk's own firmware through udev, which
/// replaces anything unprintable before it gets that far, so a control
/// character here is no disk there is. Refusing it also means that what
/// `atomos validate --settings` prints back is only ever what was written.
fn printable(value: &str) -> bool {
    !value.chars().any(char::is_control)
}

/// A name a machine's configuration could give it: the image is built for
/// the machine its settings name, and refuses one whose configuration names
/// it otherwise, so a name no configuration gives is a binding to no image.
///
/// One label, not a fully qualified name -- one the kernel and DNS both take:
/// the domain is the image's business and the same for a fleet, while this
/// is the one word that differs per machine.
pub(crate) fn hostname(name: &str) -> Result<(), Error> {
    if is_name(name, LONGEST_LABEL) {
        return Ok(());
    }
    Err(Error::Unusable {
        field: "hostname",
        value: name.to_owned(),
        expected: "1 to 63 characters of a-z, 0-9 and hyphen, starting with a letter and not \
                   ending with a hyphen: one label, a machine's name as its configuration gives \
                   it, rather than a fully qualified name",
    })
}

/// The bonds: one per name, none named like a network, two sockets or more
/// each, and a socket in one bond at most.
fn bonds(settings: &Settings) -> Result<(), Error> {
    let mut names: BTreeSet<&str> = BTreeSet::new();
    let mut sockets: BTreeMap<&str, &str> = BTreeMap::new();
    for bond in &settings.bonds {
        if !is_name(&bond.name, 15) {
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
            .any(|wiring| wiring.network == bond.name)
        {
            return Err(Error::BondLikeANetwork {
                name: bond.name.clone(),
            });
        }
        if bond.sockets.len() < 2 {
            return Err(Error::TooFewSockets {
                bond: bond.name.clone(),
                sockets: bond.sockets.len(),
            });
        }
        for bundled in &bond.sockets {
            if !atomos_network_plan::is_socket(bundled) {
                return Err(Error::Unusable {
                    field: "bonds.sockets",
                    value: bundled.clone(),
                    expected: atomos_network_plan::A_SOCKET,
                });
            }
            if let Some(first) = sockets.insert(bundled.as_str(), bond.name.as_str()) {
                return Err(Error::SocketTwice {
                    socket: bundled.clone(),
                    first: first.to_owned(),
                    second: bond.name.clone(),
                });
            }
        }
    }
    Ok(())
}

/// The wiring: one entry per network, each on a socket or a bond, and the
/// socket rule -- for a bond as for a socket.
fn networks(settings: &Settings) -> Result<(), Error> {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    // Per socket: the untagged network if there is one. Whether a socket with
    // none is one only PPPoE sessions use is the image's to say, and
    // `sockets` asks.
    let mut sockets: BTreeMap<&str, Option<&str>> = BTreeMap::new();

    for wiring in &settings.networks {
        // Fifteen: the name becomes an interface's, and the kernel holds those
        // to fifteen bytes.
        if !is_name(&wiring.network, 15) {
            return Err(Error::Unusable {
                field: "networks.network",
                value: wiring.network.clone(),
                expected: "the name the image gave the network: lowercase letters, digits and \
                           hyphens, a letter first and no hyphen last, 15 characters at most",
            });
        }
        if settings.bond(&wiring.socket).is_none() {
            if !atomos_network_plan::is_socket(&wiring.socket) {
                return Err(Error::Unusable {
                    field: "networks.socket",
                    value: wiring.socket.clone(),
                    expected: "a hardware address as six lowercase hex pairs, \
                               a4:bb:6d:00:1f:01, the PCI slot as udev writes it, \
                               pci-0000:03:00.0, or the name of a bond under `bonds`",
                });
            }
            if let Some(bond) = settings
                .bonds
                .iter()
                .find(|bond| bond.sockets.contains(&wiring.socket))
            {
                return Err(Error::SocketTwice {
                    socket: wiring.socket.clone(),
                    first: bond.name.clone(),
                    second: wiring.network.clone(),
                });
            }
        }
        if !seen.insert(wiring.network.as_str()) {
            return Err(Error::Twice {
                what: Named::Network,
                name: wiring.network.clone(),
            });
        }

        let native = sockets.entry(wiring.socket.as_str()).or_insert(None);
        if wiring.tagged {
            continue;
        }
        if let Some(first) = native {
            return Err(Error::TwoNativeNetworks {
                socket: wiring.socket.clone(),
                first: (*first).to_owned(),
                second: wiring.network.clone(),
            });
        }
        *native = Some(wiring.network.as_str());
    }

    if let Some(idle) = settings
        .bonds
        .iter()
        .find(|bond| !sockets.contains_key(bond.name.as_str()))
    {
        return Err(Error::IdleBond {
            bond: idle.name.clone(),
        });
    }
    Ok(())
}

/// The adapters: each once, each named by a socket -- a network's or a
/// bond's -- and every socket named by a hardware address one of them
/// (attack-r13-2).
fn adapters(settings: &Settings) -> Result<(), Error> {
    let mut recorded: BTreeSet<String> = BTreeSet::new();
    for adapter in &settings.adapters {
        let address = adapter.adapter.to_string();
        if !recorded.insert(address.clone()) {
            return Err(Error::Twice {
                what: Named::Adapter,
                name: address,
            });
        }
    }
    let sockets: Vec<&str> = settings
        .networks
        .iter()
        .map(|wiring| wiring.socket.as_str())
        .chain(
            settings
                .bonds
                .iter()
                .flat_map(|bond| bond.sockets.iter().map(String::as_str)),
        )
        .collect();
    if let Some(socket) = sockets.iter().find(|socket| {
        atomos_network_plan::is_hardware_address(socket) && !recorded.contains(**socket)
    }) {
        return Err(Error::Unrecorded {
            socket: (*socket).to_owned(),
        });
    }
    if let Some(idle) = recorded
        .into_iter()
        .find(|address| !sockets.contains(&address.as_str()))
    {
        return Err(Error::IdleAdapter { adapter: idle });
    }
    Ok(())
}

/// The socket rule, with the image's declarations: a socket that carries no
/// network untagged carries only `PPPoE` sessions (Q-121) -- the networks
/// `session` says are addressed so.
pub(crate) fn sockets(settings: &Settings, session: &dyn Fn(&str) -> bool) -> Result<(), Error> {
    let mut tagged: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for wiring in &settings.networks {
        if wiring.tagged {
            tagged
                .entry(&wiring.socket)
                .or_default()
                .push(&wiring.network);
        }
    }
    for (socket, networks) in &tagged {
        if settings.socket_is_called(socket).is_none()
            && !networks.iter().all(|network| session(network))
        {
            return Err(Error::NoNativeNetwork {
                socket: (*socket).to_owned(),
                tagged: networks.len(),
            });
        }
    }
    Ok(())
}

/// The disks: one pool per name, one pool per disk, and no empty pools.
fn pools(settings: &Settings) -> Result<(), Error> {
    let mut pools: BTreeSet<&str> = BTreeSet::new();
    let mut disks: BTreeMap<&str, &str> = BTreeMap::new();

    for pool in &settings.pools {
        // 32 at most, as the image's: each disk's partition is named for the
        // pool, and a GPT entry holds 36 characters (Q-370).
        if !is_name(&pool.pool, 32) {
            return Err(Error::Unusable {
                field: "pools.pool",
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
                    field: "pools.disks",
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
