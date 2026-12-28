// SPDX-License-Identifier: Apache-2.0

//! A router pair (Q-378, [decision 0128]): one entry of the project,
//! `instances: pair`, built as two machines, its members `<name>-a` and
//! `<name>-b`, from one file.
//!
//! What is decided here:
//!
//! - **The project reads a pair as its two members.** [`expanded`] puts each
//!   member in the place of the entry as the project is read, a machine of
//!   its own with its own name, image and vault; what a member is of the
//!   pair is its entry's [`Entry::pair`]. Every rule that holds for a single
//!   machine holds for a member.
//! - **A pair runs networks.** On each network it provides, the address the
//!   project gives the provider -- written, or the range's first host -- is
//!   the pair's **virtual** address, which its clients are told is their
//!   router, resolver and clock, and which one member holds at a time
//!   (VRRP); each member has an address of its own there, derived from its
//!   name as a single machine's is, which the members reach each other at.
//!   A pair that provides nothing is no pair: there is nothing to share.
//! - **A pair waits for what holds its address.** The VRRP engine of
//!   atomos's network subsystem is not built yet (roadmap M21.11): a member
//!   is read, assembled and tested, and refused where it would be built
//!   ([`awaiting_vrrp`]).
//! - **Nothing of one machine's is the pair's.** Where a fact can only be one
//!   machine's -- a `PPPoE` session, a fixed address on a network another
//!   runs, an end of a link between sites, a `WireGuard` access, a dynamic
//!   name -- it is refused on a pair, until what follows the active member
//!   is built (roadmap M5.5), never silently put on both.
//!
//! [decision 0128]: ../../../../docs/decisions/0128-a-router-pair-shares-its-leases-through-kea.md

use atomos_brake::kept::NAME;
use atomos_yaml::Spanned;

use super::{Entry, ImageFile, Instances, Project, refused};
use crate::error::{Error, Location};
use crate::schema::{Config, at};

/// The TCP port each member's DHCP server takes its partner's lease updates
/// and heartbeats on, on each network the pair provides, from the partner's
/// address alone: Kea's High Availability listener, over TLS with both
/// members' certificates (decision 0128). The port ISC's own examples give
/// it; nothing else of atomos's answers there.
pub const FAILOVER_PORT: u16 = 8001;

/// What a member's name adds to its pair's: a dash, and its letter.
pub(super) const SUFFIX: usize = "-a".len();

/// The longest name a pair may have: room left for its members' suffix.
pub(super) const LONGEST: usize = NAME - SUFFIX;

/// One of the two members of a pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
pub enum Member {
    /// The first: the one whose DHCP server serves while both run, and whose
    /// claim to the virtual addresses is the higher.
    A,
    /// The second: the standby.
    B,
}

impl Member {
    /// Both, in their order.
    pub const BOTH: [Self; 2] = [Self::A, Self::B];

    /// The letter its name ends in.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::A => "a",
            Self::B => "b",
        }
    }

    /// Whether it is the standby (decision 0128): its DHCP servers answer
    /// no client while its partner's serve, in hot standby. One answer,
    /// which the networks module configures Kea's failover by and the
    /// claims and openings judge the machine by.
    #[must_use]
    pub const fn stands_by(self) -> bool {
        matches!(self, Self::B)
    }

    /// The other member.
    #[must_use]
    pub fn partner(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }

    /// Its name in the pair called `pair`.
    #[must_use]
    pub fn of(self, pair: impl std::fmt::Display) -> String {
        format!("{pair}-{}", self.word())
    }
}

/// What a member's entry knows of its pair: never written, made as the
/// project is read (`expanded`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Membership {
    /// The pair's name, as its entry writes it: what the project and the
    /// networks' clients know the pair by.
    pub pair: Spanned<String>,
    /// Which member the entry is.
    pub member: Member,
}

/// What a member of a pair is told of it, as the project is assembled.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Pair {
    /// The pair's name.
    pub name: String,
    /// Which member this machine is.
    pub member: Member,
    /// The other member's name.
    pub partner: String,
    /// Where the pair is entered in the project file: `instances: pair`,
    /// what everything of it is derived from.
    pub entered: Location,
    /// Each network the pair provides, in the order the file names them.
    pub networks: Vec<Shared>,
}

/// A network a pair provides, as one member is on it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Shared {
    /// The network's name.
    pub network: String,
    /// The pair's virtual address there, without its prefix length: what
    /// the network's clients are told their router, resolver and clock are.
    pub address: String,
    /// This member's own address there, without its prefix length.
    pub own: String,
    /// The other member's address there, without its prefix length: the
    /// one this member's VRRP and DHCP failover speak to, and accept alone.
    pub partner: String,
    /// Where the virtual address is said: the line of the pair's file that
    /// writes it, or the project's range, whose first host it is.
    pub at: Location,
    /// Whether the pair's file writes it, rather than the range giving it.
    pub written: bool,
}

impl Pair {
    /// What it shares on `network`, where it provides it.
    #[must_use]
    pub fn on(&self, network: &str) -> Option<&Shared> {
        self.networks
            .iter()
            .find(|shared| shared.network == network)
    }
}

/// The project's machines with every pair put as its two members, each an
/// entry of its own (`<name>-a`, `<name>-b`) with the pair's file, site and
/// `instances: pair` -- after the project's own check, which knows the pair
/// by its name.
///
/// # Errors
///
/// [`Error::Invalid`] at the pair's name where a member's name is another
/// machine's or a network's (Q-331: a name is one thing's).
pub(super) fn expanded(
    path: &str,
    machines: Vec<Entry>,
    networks: &[String],
) -> Result<Vec<Entry>, Error> {
    let names: Vec<String> = machines
        .iter()
        .map(|entry| entry.name.value.to_string())
        .chain(networks.iter().cloned())
        .collect();
    let mut out = Vec::with_capacity(machines.len());
    for entry in machines {
        if entry.instances.value != Instances::Pair {
            out.push(entry);
            continue;
        }
        for member in Member::BOTH {
            let name = member.of(&entry.name.value);
            if names.contains(&name) {
                return Err(refused(
                    path,
                    at(&entry.name),
                    "machines.name",
                    (
                        "a pair whose member is named as another machine or a network",
                        "a name no member of a pair takes",
                    ),
                    format!(
                        "{:?}, whose member {name} is another machine's or a network's name",
                        entry.name.value
                    ),
                    "a pair's members are its name with `-a` and `-b`, and a name is one \
                     thing's: rename the pair, or the other machine or network",
                ));
            }
            out.push(Entry {
                name: Spanned::new(crate::name::MachineName::new(name), entry.name.defined),
                file: Some(Spanned::new(
                    entry.file(),
                    entry
                        .file
                        .as_ref()
                        .map_or(entry.name.defined, |file| file.defined),
                )),
                site: entry.site.clone(),
                room: entry.room.clone(),
                power_supplies: entry.power_supplies.clone(),
                instances: entry.instances.clone(),
                physical_access: entry.physical_access,
                pair: Some(Membership {
                    pair: entry.name.clone().map(|name| name.to_string()),
                    member,
                }),
            });
        }
    }
    Ok(out)
}

/// A member of a pair, refused where it would be built (decision 0128): the
/// pair's virtual addresses, which its clients are told are their router,
/// resolver and clock, are held by the VRRP engine of atomos's network
/// subsystem, and that engine is not built yet (roadmap M21.11); nor is
/// Kea's failover gated on which member holds them (roadmap M5.5), without
/// which a pair whose members start apart hands one pool out twice
/// (measurement 0114). The refusal is lifted once both are, not the engine
/// alone. Everything else of the pair is read, assembled and tested -- its
/// DHCP failover among it -- so that the engine finds it there; an image of
/// a member that holds no address would hand its clients a router nobody
/// is.
///
/// # Errors
///
/// [`Error::Invalid`] at the pair's entry in the project file `path`.
pub fn awaiting_vrrp(path: &str, config: &Config) -> Result<(), Error> {
    let Some(pair) = &config.pair else {
        return Ok(());
    };
    Err(refused(
        path,
        pair.entered,
        "machines.instances",
        (
            "a router pair, which nothing holds the virtual addresses of yet",
            "`instances: one` until the VRRP engine is built and gates the failover",
        ),
        format!("{:?}, `instances: pair`", pair.name),
        "a pair's clients are told its virtual address is their router, resolver and clock, \
         and the engine that holds it on one member at a time -- VRRP version 3 in atomos's \
         network subsystem -- is not built yet (roadmap M21.11), nor DHCP's failover gated \
         on it (roadmap M5.5), without which two members started apart hand one pool out \
         twice: until both are, build the router as `instances: one`",
    ))
}

/// A member's file, held to what a pair can be: a router, of networks it
/// provides, and nothing only one machine can be.
///
/// # Errors
///
/// [`Error::Invalid`] at what is refused.
pub(super) fn held(
    project: &Project,
    path: &str,
    entry: &Entry,
    machine: &ImageFile,
) -> Result<(), Error> {
    let Some(membership) = &entry.pair else {
        return Ok(());
    };
    let pair = &membership.pair.value;
    if !machine.networks.iter().any(super::Attachment::provides) {
        return Err(refused(
            path,
            at(&entry.instances),
            "machines.instances",
            (
                "a pair that provides no network",
                "`role: provider` on a network of the pair's file",
            ),
            format!("{pair:?}, `instances: pair`, providing nothing"),
            "a pair is two routers that share what they serve: the networks they provide, \
             their addresses handed out and their virtual address. A machine that serves no \
             network is `instances: one`",
        ));
    }
    identified(project, path, entry, machine, pair)?;
    nothing_of_one_machine(project, path, entry, machine, pair)
}

/// What a member proves itself to its partner with: a certificate of the
/// pair's authority, which names it under the instance's domain and which
/// its keyring issues at every start from the vault.
///
/// # Errors
///
/// [`Error::Invalid`] where the project has no domain, or the vault does
/// not open at boot.
fn identified(
    project: &Project,
    path: &str,
    entry: &Entry,
    machine: &ImageFile,
    pair: &str,
) -> Result<(), Error> {
    if project.domain.is_none() {
        return Err(refused(
            path,
            at(&entry.instances),
            "machines.instances",
            (
                "a pair in a project without a domain",
                "`domain:` in the project file",
            ),
            format!("{pair:?}, `instances: pair`, and no domain"),
            "the members' DHCP servers prove themselves to each other with certificates of the \
             pair's own authority, for names under the instance's domain: give the project its \
             domain",
        ));
    }
    if !machine
        .vault
        .as_ref()
        .is_some_and(|block| block.value.opens_at_boot())
    {
        return Err(refused(
            path,
            at(&entry.instances),
            "vault.unlock",
            (
                "a pair without a vault",
                "a vault, which the keyring opens at every boot: `vault: { unlock: tpm }`",
            ),
            format!("{pair:?}, `instances: pair`"),
            "the keyring issues each member's certificate for its DHCP failover from the pair's \
             authority in the vault, at every start. Without it the pair would never fail \
             over: the primary would serve alone and the standby nothing",
        ));
    }
    Ok(())
}

/// Nothing only one machine can hold, on a member: what follows the active
/// member is not built yet (roadmap M5.5).
///
/// # Errors
///
/// [`Error::Invalid`] at what is refused.
fn nothing_of_one_machine(
    project: &Project,
    path: &str,
    entry: &Entry,
    machine: &ImageFile,
    pair: &str,
) -> Result<(), Error> {
    let unbuilt = |location: Location, field: &str, what: &str| {
        refused(
            path,
            location,
            field,
            (
                &format!("{what} on a router pair"),
                "a pair's networks, provided, or taken by DHCP or by the members' names",
            ),
            format!("{what} on {pair:?}, `instances: pair`"),
            "only one member can hold it at a time, and following the active member is not \
             built yet (roadmap M5.5): give the pair what both members can have, or make the \
             router `instances: one`",
        )
    };
    for attachment in &machine.networks {
        if let Some(session) = &attachment.pppoe {
            return Err(unbuilt(
                at(&session.username),
                "networks.pppoe",
                "a PPPoE session",
            ));
        }
        if let Some(written) = attachment
            .address
            .as_ref()
            .filter(|written| !attachment.provides() && written.value != "dhcp")
        {
            return Err(refused(
                path,
                at(written),
                "networks.address",
                (
                    "a fixed address on a network a pair does not provide",
                    "dhcp, or none: each member's is derived from its name",
                ),
                format!("{:?}", written.value),
                "both members are built from this file, and one address cannot be both's: \
                 leave it out where the project provides the network, and each member takes \
                 its own from its name, or write `address: dhcp`",
            ));
        }
        if attachment.provides()
            && project
                .network(&attachment.network.value)
                .and_then(|network| network.wireguard.as_ref())
                .is_some()
        {
            return Err(unbuilt(
                at(&attachment.network),
                "networks.network",
                "a WireGuard access",
            ));
        }
    }
    if let Some(dyndns) = &machine.dyndns {
        let location = dyndns
            .dyndns2
            .as_ref()
            .map(at)
            .or(dyndns.rfc2136.as_ref().map(at))
            .unwrap_or(at(&entry.instances));
        return Err(unbuilt(location, "dyndns", "a dynamic name"));
    }
    Ok(())
}

/// The virtual address of each network a member's file provides: the
/// provider's, as the project gives it -- written, or the range's first host
/// -- with where it is said, and whether the file writes it. Nothing for a
/// machine of no pair. `declared` is the project's network each attachment
/// names, in their order, as every one was found before any machine is
/// assembled.
///
/// # Errors
///
/// As the provider's address is refused ([`super::assemble::address`]); and
/// [`Error::Invalid`] at a provided network without a range, which each
/// member's own address is derived from.
pub(super) fn virtual_addresses(
    path: &str,
    entry: &Entry,
    attachments: &[super::Attachment],
    declared: &[&super::ProjectNetwork],
) -> Result<Vec<(String, String, Location, bool)>, Error> {
    let Some(membership) = &entry.pair else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for (attachment, declared) in attachments
        .iter()
        .zip(declared)
        .filter(|(attachment, _)| attachment.provides())
    {
        if declared.range.is_none() {
            return Err(refused(
                path,
                at(&attachment.network),
                "networks.network",
                (
                    "a network without a range, provided by a router pair",
                    "a network the project gives a `range`",
                ),
                format!(
                    "{:?}, provided by {:?}",
                    attachment.network.value, membership.pair.value
                ),
                "each member's own address on a network it provides is derived from its name \
                 within the network's range, beside the pair's virtual one: give the network \
                 its range in the project file",
            ));
        }
        let address = super::assemble::address(declared, path, attachment, false)?;
        out.push((
            attachment.network.value.clone(),
            address
                .value
                .fixed()
                .map_or_default(|fixed| fixed.host().to_string()),
            at(&address),
            attachment.address.is_some(),
        ));
    }
    Ok(out)
}

/// What a member shares with its partner, as far as it alone says: on each
/// network it provides, the virtual address and its own, derived from its
/// name, as `networks` holds it. Its partner's address there is told once
/// every member is assembled ([`partnered`]).
pub(super) fn shared(
    entry: &Entry,
    virtual_addresses: Vec<(String, String, Location, bool)>,
    networks: &[crate::schema::networks::Network],
) -> Option<Pair> {
    let membership = entry.pair.as_ref()?;
    let shared = virtual_addresses
        .into_iter()
        .map(|(network, address, at, written)| {
            // Every network it provides is among its networks, at the
            // address derived from its name.
            let own = networks
                .iter()
                .find(|there| there.name.value == network)
                .and_then(crate::schema::networks::Network::own_address)
                .unwrap_or_default();
            Shared {
                network,
                address,
                own,
                partner: String::new(),
                at,
                written,
            }
        })
        .collect();
    Some(Pair {
        name: membership.pair.value.clone(),
        member: membership.member,
        partner: membership.member.partner().of(&membership.pair.value),
        entered: at(&entry.instances),
        networks: shared,
    })
}

/// Each member of a pair told its partner's address on each network the
/// pair provides, once every member is assembled, as each is the other's.
pub(super) fn partnered(machines: &mut [(&Entry, String, Config)]) {
    let addresses: Vec<(String, Vec<(String, String)>)> = machines
        .iter()
        .filter_map(|(_, _, config)| {
            let pair = config.pair.as_ref()?;
            Some((
                config.name.value.to_string(),
                pair.networks
                    .iter()
                    .map(|shared| (shared.network.clone(), shared.own.clone()))
                    .collect(),
            ))
        })
        .collect();
    // Both members are assembled together, each providing every network the
    // other does: each finds its partner, and its partner's address there.
    for pair in machines
        .iter_mut()
        .filter_map(|(_, _, config)| config.pair.as_mut())
    {
        let partner = addresses
            .iter()
            .find(|(name, _)| *name == pair.partner)
            .map_or_default(|(_, addresses)| addresses.as_slice());
        for shared in &mut pair.networks {
            shared.partner = partner
                .iter()
                .find(|(network, _)| *network == shared.network)
                .map_or_default(|(_, address)| address.clone());
        }
    }
}
