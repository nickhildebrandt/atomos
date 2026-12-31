// SPDX-License-Identifier: Apache-2.0

//! Cables between two of the project's machines (roadmap M5.123, Q-560):
//! a wire that joins one socket of each of two single machines, declared
//! once in the project with the two machines and the networks it carries,
//! with a key of its own for MACsec (IEEE 802.1AE; MKA, IEEE 802.1X-2020
//! clause 9). MACsec on the wire -- MKA and the networks laid on the
//! secured device -- is the second part of roadmap M5.123, not built yet:
//! until it is, a cable's networks cross it in the clear.
//!
//! The key is one pre-shared connectivity association key (CAK) and its
//! name (CKN) per cable, an entry of the project's vault the build makes
//! where the vault lacks it (`macsec_<cable>`), and the vault each of the
//! two machines carries holds it, as no other machine's does: a machine
//! taken away knows the keys of its own cables alone. Each end's half is
//! derived as the project is assembled -- the cable's name, its entry, the
//! networks it carries and the other end -- as a link's is
//! ([`super::LinkEnd`]); nothing of it is written in a machine's file.
//!
//! MACsec secures a whole socket, so a socket a cable's networks are on
//! carries those networks alone: one more there would cross the cable to
//! the other end. What the configuration and the settings say of the
//! sockets is held to that ([`Project::check_cables`], and the settings'
//! sockets as `Config::bind` binds them), and so is a bond, which is
//! several wires. A cable nobody declares has no key here: the project
//! knows of no wire it is not told of.

use atomos_yaml::Spanned;
use serde::Deserialize;

use super::{Entry, Instances, Project, refused};
use crate::error::{Anchor, Contradiction, Error, Location};
use crate::machine::{Machine, Unbindable};
use crate::schema::registry::{Absence, Block, Described, Field, Kind};
use crate::schema::units::{self, NETWORK_NAME};
use crate::schema::{Config, at};

/// The length of a cable's connectivity association key (CAK), in octets:
/// 256 bits, the longer of the two lengths IEEE 802.1X-2020 (9.3.1) gives a
/// pre-shared key, drawn from the randomness for what stays secret.
///
/// ```
/// assert_eq!(atomos_config::project::CAK_OCTETS * 8, 256);
/// ```
pub const CAK_OCTETS: usize = 32;

/// The length of the name of a cable's key (CKN), in octets: IEEE
/// 802.1X-2020 (9.3.1) allows 1 to 32, and 16 random octets name one key
/// apart from every other. Sent in the clear in every MKA frame, so drawn
/// from the randomness for what is seen.
///
/// ```
/// assert!((1..=32).contains(&atomos_config::project::CKN_OCTETS));
/// ```
pub const CKN_OCTETS: usize = 16;

/// One cable, as the project declares it.
///
/// ```
/// let project = atomos_config::project::read(
///     atomos_config::project::FILE,
///     "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nnetworks:\n  - \
///      name: lan\n    range: 192.168.10.0/24\n    vlan: 10\nmachines:\n  - name: gw\n    \
///      instances: one\n  - name: files\n    instances: one\ncables:\n  - name: gw-files\n    \
///      between: [gw, files]\n    networks: [lan]\n",
/// )?;
/// let cable = &project.cables[0];
/// assert_eq!(cable.name.value, "gw-files");
/// assert_eq!(cable.between.value.len(), 2);
/// # Ok::<(), atomos_config::error::Error>(())
/// ```
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cable {
    /// Its name: what its key in the vault and the claims name it by.
    pub name: Spanned<String>,
    /// The two machines it joins.
    pub between: Spanned<Vec<Spanned<String>>>,
    /// The networks it carries, each one both machines are on.
    pub networks: Spanned<Vec<Spanned<String>>>,
}

impl Described for Cable {
    const BLOCK: &'static Block = {
        let (name, between, networks) = match None::<&Self> {
            Some(Self {
                name,
                between,
                networks,
            }) => (Some(name), Some(between), Some(networks)),
            None => (None, None, None),
        };
        &Block {
            name: "Cable",
            help: "One cable, as the project declares it.",
            closed: true,
            fields: &[
                Field::of(
                    name,
                    "name",
                    Kind::Identity,
                    Absence::Refused("the cable's own name, its key's"),
                    "Its name: what its key in the vault and the claims name it by.",
                ),
                Field::of(
                    between,
                    "between",
                    Kind::Fact,
                    Absence::Refused("the two machines it joins"),
                    "The two machines it joins.",
                ),
                Field::of(
                    networks,
                    "networks",
                    Kind::Fact,
                    Absence::Refused("the networks it carries"),
                    "The networks it carries, each one both machines are on.",
                ),
            ],
        }
    };
}

/// One end's half of a cable, as the machine carries it: never written in
/// a file, derived as the project is assembled.
///
/// ```
/// let machines = atomos_config::recommended::by_name(
///     "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
///      Europe/Berlin\nnetworks:\n  - name: uplink\n    internet: exposed\n  - name: lan\n    \
///      range: 192.168.10.0/24\n    vlan: 10\nmachines:\n  - name: gw\n    instances: one\n  - \
///      name: files\n    instances: one\ncables:\n  - name: gw-files\n    between: [gw, \
///      files]\n    networks: [lan]\n",
///     &[
///         (
///             "gw",
///             "networks:\n  - network: uplink\n    role: consumer\n  - network: lan\n    role: \
///              provider\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: \
///              passphrase\n",
///         ),
///         (
///             "files",
///             "networks:\n  - network: lan\n    role: consumer\nvault:\n  unlock: passphrase\n",
///         ),
///     ],
/// )?;
/// let end = &machines[1].cables[0];
/// assert_eq!(end.entry, "macsec_gw-files");
/// assert_eq!(end.networks, ["lan"]);
/// // The router's end names the same entry: one key, both ends.
/// assert_eq!(machines[0].cables[0].entry, end.entry);
/// # Ok::<(), atomos_config::error::Error>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CableEnd {
    /// The cable's name.
    pub name: String,
    /// Where the cable was declared: its name's line in the project file.
    pub entered: Location,
    /// The vault entry the cable's key is, the same at both ends:
    /// `macsec_<cable>`, its name ([`CKN_OCTETS`]) and then the key itself
    /// ([`CAK_OCTETS`]).
    pub entry: String,
    /// The networks it carries, by name, in the order the project writes
    /// them: on this end's socket of the cable, and on no other.
    pub networks: Vec<String>,
    /// Where the project file writes them: the line a refusal of where the
    /// settings put them names.
    pub carried: Location,
    /// The other end.
    pub peer: CablePeer,
}

/// The other end of a cable, as this end knows it.
///
/// ```
/// # let machines = atomos_config::recommended::by_name(
/// #     "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
/// #      Europe/Berlin\nnetworks:\n  - name: uplink\n    internet: exposed\n  - name: lan\n    \
/// #      range: 192.168.10.0/24\n    vlan: 10\nmachines:\n  - name: gw\n    instances: one\n  - \
/// #      name: files\n    instances: one\ncables:\n  - name: gw-files\n    between: [gw, \
/// #      files]\n    networks: [lan]\n",
/// #     &[
/// #         (
/// #             "gw",
/// #             "networks:\n  - network: uplink\n    role: consumer\n  - network: lan\n    role: \
/// #              provider\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: \
/// #              passphrase\n",
/// #         ),
/// #         (
/// #             "files",
/// #             "networks:\n  - network: lan\n    role: consumer\nvault:\n  unlock: passphrase\n",
/// #         ),
/// #     ],
/// # )?;
/// let (router, server) = (&machines[0].cables[0].peer, &machines[1].cables[0].peer);
/// assert_eq!((router.name.as_str(), server.name.as_str()), ("files", "gw"));
/// # Ok::<(), atomos_config::error::Error>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CablePeer {
    /// Its machine's name.
    pub name: String,
    /// Where the cable's `between` names it, in the project file.
    pub named: Location,
}

impl CableEnd {
    /// The vault entry the key of `cable` is: one for both ends.
    ///
    /// ```
    /// use atomos_config::project::CableEnd;
    ///
    /// assert_eq!(CableEnd::entry_of("gw-files"), "macsec_gw-files");
    /// ```
    #[must_use]
    pub fn entry_of(cable: &str) -> String {
        format!("macsec_{cable}")
    }

    /// The file the name of `cable`'s key (its CKN, in hexadecimal) is kept
    /// in, beside the project's keys: what MKA sends in the clear, and what
    /// a person matches a frame on the wire with.
    ///
    /// ```
    /// use atomos_config::project::CableEnd;
    ///
    /// assert_eq!(CableEnd::public_file("gw-files"), "macsec-gw-files.ckn");
    /// ```
    #[must_use]
    pub fn public_file(cable: &str) -> String {
        format!("macsec-{cable}.ckn")
    }
}

impl Project {
    /// Its cables on their own terms: each named as a network is and once
    /// among the networks, the links and the cables, between two single
    /// machines of the project, carrying networks of the project that are on
    /// a wire, each once -- and none of a machine's networks on two of its
    /// cables, which would be two cables on one socket.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] at the line that breaks one of them, and a
    /// [`Contradiction`] naming both cables where a machine's network is on
    /// two.
    pub(super) fn check_cables(&self, path: &str) -> Result<(), Error> {
        // Run after the links' check, which refused a name twice among the
        // networks and the links: a repeat found here is a cable's.
        let names: Vec<Spanned<String>> = self
            .networks
            .iter()
            .map(|network| network.name.clone())
            .chain(self.links.iter().map(|link| link.name.clone()))
            .chain(self.cables.iter().map(|cable| cable.name.clone()))
            .collect();
        crate::schema::once(path, &names, "cables.name", "network, link or cable name")?;
        let mut carried: Vec<(&str, &Spanned<String>, &Cable)> = Vec::new();
        for cable in &self.cables {
            units::named(
                path,
                "cables.name",
                &cable.name,
                NETWORK_NAME,
                "names the cable among the project's networks and links, and its key in the vault",
            )?;
            let ends = self.cable_ends(path, cable)?;
            self.cable_networks(path, cable)?;
            for end in ends {
                for network in &cable.networks.value {
                    if let Some((_, known, earlier)) = carried.iter().find(|(machine, known, _)| {
                        *machine == end.name.value.as_reference() && known.value == network.value
                    }) {
                        return Err(two_cables(path, ((earlier, known), (cable, network)), end));
                    }
                    carried.push((end.name.value.as_reference(), network, cable));
                }
            }
        }
        Ok(())
    }

    /// The two machines a cable joins: two, each a single machine of the
    /// project, not the same one.
    fn cable_ends(&self, path: &str, cable: &Cable) -> Result<[&Entry; 2], Error> {
        let named = &cable.between.value;
        let [first, second] = &named[..] else {
            return Err(refused(
                path,
                at(&cable.between),
                "cables.between",
                (
                    "a cable that is not between two",
                    "two machines: [gw, files]",
                ),
                format!("{} machines", named.len()),
                "a cable has two ends: name both, and a cable of its own for every further pair",
            ));
        };
        let entry = |written: &Spanned<String>| {
            let Some(entry) = self
                .machines
                .iter()
                .find(|entry| entry.name.value == written.value)
            else {
                return Err(refused(
                    path,
                    at(written),
                    "cables.between",
                    ("a machine the project does not have", "one of its machines"),
                    format!("{:?}", written.value),
                    "name a machine of the project's `machines`: a cable to a machine atomos \
                     does not build has nobody at its other end to hold the key",
                ));
            };
            if entry.instances.value != Instances::One {
                return Err(refused(
                    path,
                    at(written),
                    "cables.between",
                    (
                        "a class or a router pair at the end of a cable",
                        "a single machine, `instances: one`",
                    ),
                    format!(
                        "{:?}, {}",
                        written.value,
                        if entry.instances.value == Instances::Many {
                            "a class, `instances: many`"
                        } else {
                            "a router pair, `instances: pair`"
                        }
                    ),
                    "a cable joins one socket of one machine to one of another: a class's \
                     devices are any number, and a pair is two machines, each with sockets \
                     of its own",
                ));
            }
            Ok(entry)
        };
        let ends = [entry(first)?, entry(second)?];
        if ends[0].name.value == ends[1].name.value {
            return Err(refused(
                path,
                at(second),
                "cables.between",
                ("a machine cabled to itself", "two machines"),
                format!("{:?} twice", second.value),
                "a cable joins two machines: a socket wired to another of the same machine \
                 secures nothing",
            ));
        }
        Ok(ends)
    }

    /// The networks a cable carries: at least one, each a network of the
    /// project that is on a wire, each once.
    fn cable_networks(&self, path: &str, cable: &Cable) -> Result<(), Error> {
        if cable.networks.value.is_empty() {
            return Err(refused(
                path,
                at(&cable.networks),
                "cables.networks",
                (
                    "a cable that carries no network",
                    "the networks both machines are on that the cable carries",
                ),
                "none".to_owned(),
                "name the networks on the sockets the cable joins",
            ));
        }
        crate::schema::once(path, &cable.networks.value, "cables.networks", "network")?;
        for named in &cable.networks.value {
            let Some(network) = self
                .networks
                .iter()
                .find(|network| network.name.value == named.value)
            else {
                return Err(refused(
                    path,
                    at(named),
                    "cables.networks",
                    ("a network the project does not have", "one of its networks"),
                    format!("{:?}", named.value),
                    "name a network of the project's `networks`",
                ));
            };
            let unwired = if network.wireguard.is_some() {
                Some("a network of a WireGuard tunnel")
            } else if network.wifi.is_some() {
                Some("a wireless network")
            } else {
                None
            };
            if let Some(unwired) = unwired {
                return Err(refused(
                    path,
                    at(named),
                    "cables.networks",
                    (
                        "a network on no wire",
                        "a network the cable's sockets carry",
                    ),
                    format!("{:?}, {unwired}", named.value),
                    "a cable carries what is on a wire: take the network off the cable",
                ));
            }
        }
        Ok(())
    }
}

/// A cable, and the line of one network it carries.
type Carrying<'c> = (&'c Cable, &'c Spanned<String>);

/// The second of two cables that carry one network at the machine `end`,
/// each with its line of that network: a machine has a network on one
/// socket, and a socket on one cable.
fn two_cables(
    path: &str,
    ((earlier, carried), (cable, network)): (Carrying<'_>, Carrying<'_>),
    end: &Entry,
) -> Error {
    let anchor = |at_network: &Spanned<String>, note: String| cable_line(at(at_network), note);
    Contradiction {
        path: path.to_owned(),
        problem: format!(
            "the cables {} and {} both carry {} at {}",
            earlier.name.value, cable.name.value, network.value, end.name.value
        ),
        primary: anchor(
            network,
            format!("the cable {} carries it", cable.name.value),
        ),
        related: vec![anchor(
            carried,
            format!("the cable {} carries it already", earlier.name.value),
        )],
        remedy: format!(
            "a network is on one socket of {}, and a socket on one cable: take {} off one of \
             them",
            end.name.value, network.value
        ),
    }
    .at()
}

/// The cables the machine `entry` is an end of, each its half: the cable,
/// its key's entry, the networks it carries and the other end -- all of it
/// the project file's, so that nothing of another machine's file is needed.
pub(super) fn of(project: &Project, entry: &Entry) -> Vec<CableEnd> {
    project
        .cables
        .iter()
        .filter(|cable| {
            cable
                .between
                .value
                .iter()
                .any(|named| named.value == entry.name.value)
        })
        .filter_map(|cable| {
            // Checked as the project was read: two machines, not the same.
            let other = cable
                .between
                .value
                .iter()
                .find(|named| named.value != entry.name.value)?;
            Some(CableEnd {
                name: cable.name.value.clone(),
                entered: at(&cable.name),
                entry: CableEnd::entry_of(&cable.name.value),
                networks: cable
                    .networks
                    .value
                    .iter()
                    .map(|network| network.value.clone())
                    .collect(),
                carried: at(&cable.networks),
                peer: CablePeer {
                    name: other.value.clone(),
                    named: at(other),
                },
            })
        })
        .collect()
}

/// The machine `config`, assembled from the file at `path`, at the end of
/// its cables as the project file at `project_path` declares them: on each
/// network a cable of it carries, none of them on a bond, with no other
/// network on a socket its file names for one of them, and with them all
/// on one.
///
/// # Errors
///
/// [`Error::Invalid`] at the cable's network the machine is not on, in the
/// project file; [`Error::Invalid`] at the `socket:` line of the machine's
/// file that puts one of the cable's networks on a bond; a
/// [`Contradiction`] naming the cable's network and the other network's
/// socket where the file puts the two on one, and naming both sockets
/// where it puts two of the cable's networks on two.
pub(super) fn ends_its_cables(
    project: &Project,
    project_path: &str,
    (path, config): (&str, &Config),
) -> Result<(), Error> {
    let written: Vec<(&str, &str, Location)> = config
        .networks
        .iter()
        .filter_map(|network| {
            let socket = network.socket.as_ref()?;
            Some((
                network.name.value.as_str(),
                socket.value.as_str(),
                at(socket),
            ))
        })
        .collect();
    for cable in &project.cables {
        if !cable
            .between
            .value
            .iter()
            .any(|named| named.value == config.name.value.as_reference())
        {
            continue;
        }
        on_its_networks(cable, project_path, config)?;
        on_no_bond(cable, path, config)?;
        let carried: Vec<&str> = cable
            .networks
            .value
            .iter()
            .map(|named| named.value.as_str())
            .collect();
        let machine = &config.name.value;
        for named in &cable.networks.value {
            let Some((socket, on, other, beside_it)) = beside(&named.value, &carried, &written)
            else {
                continue;
            };
            return Err(Contradiction {
                path: project_path.to_owned(),
                problem: format!(
                    "{machine}'s socket {socket} carries {}, which the cable {} carries, and \
                     {other}, which it does not",
                    named.value, cable.name.value
                ),
                primary: cable_line(
                    at(named),
                    format!("the cable {} carries {}", cable.name.value, named.value),
                ),
                related: vec![
                    socket_line(path, *on, format!("{} is on {socket}", named.value)),
                    socket_line(path, *beside_it, format!("{other} is on {socket} as well")),
                ],
                remedy: format!(
                    "MACsec secures the whole socket, so everything on it crosses the cable: \
                     put {other} on another socket, or add it to the cable's networks"
                ),
            }
            .at());
        }
        if let Some([(first, socket, on), (second, other, apart_from_it)]) =
            apart(&carried, &written)
        {
            return Err(Contradiction {
                path: project_path.to_owned(),
                problem: format!(
                    "{machine} puts {first} on the socket {socket} and {second} on {other}, and \
                     the cable {} carries both",
                    cable.name.value
                ),
                primary: cable_line(
                    at(&cable.networks),
                    format!(
                        "the cable {} carries {first} and {second}",
                        cable.name.value
                    ),
                ),
                related: vec![
                    socket_line(path, *on, format!("{first} is on {socket}")),
                    socket_line(path, *apart_from_it, format!("{second} is on {other}")),
                ],
                remedy: format!(
                    "a cable joins one socket at each end, the one MACsec secures: put {first} \
                     and {second} on one socket, or {second} on a cable of its own"
                ),
            }
            .at());
        }
    }
    Ok(())
}

/// The machine `config` on every network `cable` carries.
///
/// # Errors
///
/// [`Error::Invalid`] at the first network of the cable it is not on, in
/// the project file at `project_path`.
fn on_its_networks(cable: &Cable, project_path: &str, config: &Config) -> Result<(), Error> {
    for named in &cable.networks.value {
        if !config
            .networks
            .iter()
            .any(|network| network.name.value == named.value)
        {
            return Err(refused(
                project_path,
                at(named),
                "cables.networks",
                (
                    "a network a cable carries that one of its ends is not on",
                    "a network both machines are on",
                ),
                format!("{:?}, which {} is not on", named.value, config.name.value),
                &format!(
                    "put {} on {} in its file, or take the network off the cable",
                    config.name.value, named.value
                ),
            ));
        }
    }
    Ok(())
}

/// None of the networks `cable` carries on a bond at the machine `config`,
/// whose file is at `path`: a bond is several wires, and a cable one.
///
/// # Errors
///
/// [`Error::Invalid`] at the `socket:` line that puts one of them on a
/// bond of the machine's file.
fn on_no_bond(cable: &Cable, path: &str, config: &Config) -> Result<(), Error> {
    for network in &config.networks {
        let Some(socket) = &network.socket else {
            continue;
        };
        let carried = cable
            .networks
            .value
            .iter()
            .any(|named| named.value == network.name.value);
        let Some(bond) = config
            .bonds
            .iter()
            .find(|bond| carried && bond.name.value == socket.value)
        else {
            continue;
        };
        return Err(refused(
            path,
            at(socket),
            "networks.socket",
            (
                "a network a cable carries on a bond",
                "one socket, the cable's",
            ),
            format!(
                "{:?}, a bond of {} sockets, and the cable {} carries {}",
                socket.value,
                bond.sockets.len(),
                cable.name.value,
                network.name.value
            ),
            &format!(
                "a cable joins one socket of each machine, the one MACsec secures with the \
                 cable's key, and a bond is several wires: put {} on one socket, or take it off \
                 the cable",
                network.name.value
            ),
        ));
    }
    Ok(())
}

/// A line of a cable's `networks` in the project file, said with `note`.
fn cable_line(location: Location, note: String) -> Anchor {
    Anchor {
        file: None,
        location,
        field: "cables.networks".to_owned(),
        note,
    }
}

/// A `socket:` line of the machine's file at `path`, said with `note`.
fn socket_line(path: &str, location: Location, note: String) -> Anchor {
    Anchor {
        file: Some(path.to_owned()),
        location,
        field: "networks.socket".to_owned(),
        note,
    }
}

/// Of `sockets` -- each network with the socket it is on, and what is
/// known of where that is said -- the socket `network` is on and what is
/// known of it, with the first other network on it that is not among
/// `carried` and what is known of that: none where `network` is on no
/// socket `sockets` names, or nothing beside it is.
fn beside<'s, T>(
    network: &str,
    carried: &[&str],
    sockets: &'s [(&'s str, &'s str, T)],
) -> Option<(&'s str, &'s T, &'s str, &'s T)> {
    let (_, socket, on) = sockets.iter().find(|(named, ..)| *named == network)?;
    let (other, _, beside_it) = sockets
        .iter()
        .find(|(named, each, _)| each == socket && !carried.contains(named))?;
    Some((socket, on, other, beside_it))
}

/// Of `sockets` -- each network with the socket it is on, and what is
/// known of where that is said -- the first of `carried` on a socket and
/// the first other of them on another: none where they are on one, or on
/// no socket `sockets` names.
fn apart<'s, T>(
    carried: &[&str],
    sockets: &'s [(&'s str, &'s str, T)],
) -> Option<[(&'s str, &'s str, &'s T); 2]> {
    let mut on = sockets.iter().filter(|(named, ..)| carried.contains(named));
    let first = on.next()?;
    let second = on.find(|each| each.1 != first.1)?;
    Some([
        (first.0, first.1, &first.2),
        (second.0, second.1, &second.2),
    ])
}

/// A socket the settings put a cable's network and another on.
///
/// ```
/// let shared = atomos_config::project::SharedSocket {
///     cable: "gw-files".to_owned(),
///     declared: atomos_config::error::Location { line: 40, column: 15 },
///     peer: "files".to_owned(),
///     socket: "eno1".to_owned(),
///     carried: "lan".to_owned(),
///     beside: "guests".to_owned(),
/// };
/// let said = atomos_error::said(&shared);
/// assert!(said.contains("everything on it crosses the cable to files"));
/// assert!(said.contains("atomos.project.yaml, line 40"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "the settings put {carried} and {beside} on the socket {socket}, and the cable {cable} \
     carries {carried} and not {beside} ({}, line {}): MACsec secures the whole socket, so \
     everything on it crosses the cable to {peer} -- put {beside} on another socket, or add it \
     to the cable's networks in the project file",
    crate::project::FILE,
    .declared.line
)]
pub struct SharedSocket {
    /// The cable.
    pub cable: String,
    /// Where the project file writes the cable's networks.
    pub declared: Location,
    /// The machine at its other end.
    pub peer: String,
    /// The socket, as the settings name it.
    pub socket: String,
    /// The network of the cable's on it.
    pub carried: String,
    /// The network beside it that the cable does not carry.
    pub beside: String,
}

/// Two sockets the settings put a cable's networks on.
///
/// ```
/// let split = atomos_config::project::SplitCable {
///     cable: "gw-files".to_owned(),
///     declared: atomos_config::error::Location { line: 40, column: 15 },
///     first: "lan".to_owned(),
///     socket: "eno1".to_owned(),
///     second: "guests".to_owned(),
///     other: "eno2".to_owned(),
/// };
/// assert!(atomos_error::said(&split).starts_with(
///     "the settings put lan on the socket eno1 and guests on eno2, and the cable gw-files \
///      carries both"
/// ));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "the settings put {first} on the socket {socket} and {second} on {other}, and the cable \
     {cable} carries both ({}, line {}): a cable joins one socket at each end, the one MACsec \
     secures -- put {first} and {second} on one socket, or {second} on a cable of its own in \
     the project file",
    crate::project::FILE,
    .declared.line
)]
pub struct SplitCable {
    /// The cable.
    pub cable: String,
    /// Where the project file writes the cable's networks.
    pub declared: Location,
    /// One of its networks.
    pub first: String,
    /// The socket the settings put it on.
    pub socket: String,
    /// Another of its networks.
    pub second: String,
    /// The other socket the settings put that on.
    pub other: String,
}

/// A bond the settings put a cable's network on.
///
/// ```
/// let bonded = atomos_config::project::BondedCable {
///     cable: "gw-files".to_owned(),
///     declared: atomos_config::error::Location { line: 40, column: 15 },
///     network: "lan".to_owned(),
///     sockets: vec!["eno1".to_owned(), "eno2".to_owned()],
/// };
/// let said = atomos_error::said(&bonded);
/// assert!(said.contains("on a bond of eno1, eno2"));
/// assert!(said.contains("atomos.project.yaml, line 40"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "the settings put {network} on a bond of {}, and the cable {cable} carries it ({}, line {}): \
     a cable joins one socket at each end, the one MACsec secures, and a bond is several wires \
     -- put {network} on one socket, or take it off the cable in the project file",
    .sockets.join(", "),
    crate::project::FILE,
    .declared.line
)]
pub struct BondedCable {
    /// The cable.
    pub cable: String,
    /// Where the project file writes the cable's networks.
    pub declared: Location,
    /// The network of the cable's on the bond.
    pub network: String,
    /// The bond's sockets.
    pub sockets: Vec<String>,
}

/// Of the cables `config`'s machine is an end of, the first whose socket
/// the settings `machine` -- each bound network with the socket they put it
/// on -- put another network on, whose networks they put on two, or one of
/// whose networks they put on a bond.
///
/// # Errors
///
/// [`Unbindable::SharedSocket`], naming the cable, the socket and both
/// networks; [`Unbindable::SplitCable`], naming the cable, both networks
/// and both sockets; [`Unbindable::BondedCable`], naming the cable, the
/// network and the bond's sockets -- each with the project file's line of
/// the cable's networks.
pub(crate) fn cable_sockets(config: &Config, machine: &Machine) -> Result<(), Unbindable> {
    let bound: Vec<(&str, &str, ())> = machine
        .sockets
        .iter()
        .map(|(network, socket)| (network.as_str(), socket.as_str(), ()))
        .collect();
    for cable in &config.cables {
        let carried: Vec<&str> = cable.networks.iter().map(String::as_str).collect();
        for network in &cable.networks {
            if let Some((socket, (), other, ())) = beside(network, &carried, &bound) {
                return Err(Unbindable::SharedSocket(Box::new(SharedSocket {
                    cable: cable.name.clone(),
                    declared: cable.carried,
                    peer: cable.peer.name.clone(),
                    socket: socket.to_owned(),
                    carried: network.clone(),
                    beside: other.to_owned(),
                })));
            }
        }
        if let Some([(first, socket, ()), (second, other, ())]) = apart(&carried, &bound) {
            return Err(Unbindable::SplitCable(Box::new(SplitCable {
                cable: cable.name.clone(),
                declared: cable.carried,
                first: first.to_owned(),
                socket: socket.to_owned(),
                second: second.to_owned(),
                other: other.to_owned(),
            })));
        }
        if let Some(bonded) = machine
            .bonds
            .iter()
            .find(|bonded| carried.contains(&bonded.network.as_str()))
        {
            return Err(Unbindable::BondedCable(Box::new(BondedCable {
                cable: cable.name.clone(),
                declared: cable.carried,
                network: bonded.network.clone(),
                sockets: bonded.sockets.clone(),
            })));
        }
    }
    Ok(())
}
