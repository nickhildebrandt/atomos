// SPDX-License-Identifier: Apache-2.0

//! IEC 62443's system side: the 51 system requirements of IEC 62443-3-3:2013
//! ([`SYSTEM_ROWS`]) and the seven zone and conduit requirements of
//! IEC 62443-3-2:2020 ([`ZONE_ROWS`]), and the security level a zone is
//! capable of ([`capability`]).
//!
//! A requirement is named by its number and its title as the standards'
//! published tables of contents give them; IEC's texts are paid, so what a
//! row says is atomos's own wording, never the requirement's (decision
//! 0088's consequence), and both frameworks say they were read by their
//! titles alone ([`crate::Reading::TitleOnly`]). A requirement enhancement
//! is named by its number alone: its title is in the paid text, not in the
//! table of contents.
//!
//! **The security levels.** IEC 62443-3-3 states, for each system
//! requirement and each of its enhancements, the lowest security level
//! (SL 1 to 4) at which it is required: a requirement's base from one level,
//! each enhancement from the same or a higher one. These levels are written
//! here as the standard's structure is known, not re-read from a licensed
//! copy, as the framework's reading tells the release document's reader
//! ([`crate::Reading::TitleOnly`]). A system is
//! capable of a level for a requirement (its SL-C) where everything required
//! up to that level is met; it is capable of a level for one of the seven
//! foundational requirements where it is for every system requirement of
//! it. Where a zone meets nothing a level asks, its capability is
//! [`SecurityLevel::Zero`], the standard's "no particular requirement". The
//! capability is that of the project's machines on the zone and of its
//! boundary: a device of another maker on it is no machine of the project,
//! and nothing of its own is counted, for or against.
//!
//! **Met by mechanisms.** Whether atomos meets a requirement's base or an
//! enhancement in a zone is said here once, as the mechanisms the zone must
//! have ([`Met`]): never, by a set of mechanisms all present, or not
//! applicable to what atomos is. The mechanisms of a zone are derived from
//! its project by the release document's collector; the capability is a pure
//! function of them, and a mechanism added never lowers it, as every
//! condition is a set of mechanisms all present (a monotone function by
//! construction).
//!
//! [`SYSTEM_ROWS`] is an array of exactly 51 rows, and it compiles only with
//! its requirements in the published order -- FR 1's thirteen from SR 1.1,
//! then FR 2's twelve, FR 3's nine, FR 4's three, FR 5's four, FR 6's two
//! and FR 7's eight -- each enhancement numbered on from 1 and required from
//! a level no lower than its requirement's; [`ZONE_ROWS`] of exactly seven,
//! ZCR 1 to ZCR 7.

mod system;
mod zone;

use std::fmt;

use crate::Claim;

pub use system::SYSTEM_ROWS;
pub use zone::ZONE_ROWS;

/// A security level of IEC 62443-3-3, in its order: the capability to
/// withstand a violation by ever stronger means.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SecurityLevel {
    /// No particular requirement met: SL 0.
    Zero,
    /// SL 1: against casual or coincidental violation.
    One,
    /// SL 2: against intentional violation by simple means.
    Two,
    /// SL 3: against intentional violation by sophisticated means.
    Three,
    /// SL 4: against intentional violation by sophisticated means with
    /// extended resources.
    Four,
}

impl SecurityLevel {
    /// Every level, the lowest first.
    pub const ALL: [Self; 5] = [Self::Zero, Self::One, Self::Two, Self::Three, Self::Four];

    /// Its number, 0 to 4.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::Zero => 0,
            Self::One => 1,
            Self::Two => 2,
            Self::Three => 3,
            Self::Four => 4,
        }
    }

    /// The level whose number is `number`; none past 4.
    #[must_use]
    pub const fn of(number: u8) -> Option<Self> {
        match number {
            0 => Some(Self::Zero),
            1 => Some(Self::One),
            2 => Some(Self::Two),
            3 => Some(Self::Three),
            4 => Some(Self::Four),
            _ => None,
        }
    }

    /// The level below, the highest a system is capable of where it misses
    /// something this level asks; none below [`SecurityLevel::Zero`].
    #[must_use]
    pub const fn below(self) -> Self {
        match self {
            Self::Zero | Self::One => Self::Zero,
            Self::Two => Self::One,
            Self::Three => Self::Two,
            Self::Four => Self::Three,
        }
    }
}

impl fmt::Display for SecurityLevel {
    /// As the standard writes it: `SL 2`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "SL {}", self.number())
    }
}

/// A foundational requirement of IEC 62443-3-3: the seven its system
/// requirements are grouped under.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Foundational {
    /// FR 1.
    IdentificationAndAuthenticationControl,
    /// FR 2.
    UseControl,
    /// FR 3.
    SystemIntegrity,
    /// FR 4.
    DataConfidentiality,
    /// FR 5.
    RestrictedDataFlow,
    /// FR 6.
    TimelyResponseToEvents,
    /// FR 7.
    ResourceAvailability,
}

impl Foundational {
    /// Every foundational requirement, in the standard's order.
    pub const ALL: [Self; 7] = [
        Self::IdentificationAndAuthenticationControl,
        Self::UseControl,
        Self::SystemIntegrity,
        Self::DataConfidentiality,
        Self::RestrictedDataFlow,
        Self::TimelyResponseToEvents,
        Self::ResourceAvailability,
    ];

    /// Its number, 1 to 7.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::IdentificationAndAuthenticationControl => 1,
            Self::UseControl => 2,
            Self::SystemIntegrity => 3,
            Self::DataConfidentiality => 4,
            Self::RestrictedDataFlow => 5,
            Self::TimelyResponseToEvents => 6,
            Self::ResourceAvailability => 7,
        }
    }

    /// Its title, as the standard's table of contents gives it.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::IdentificationAndAuthenticationControl => {
                "Identification and authentication control"
            }
            Self::UseControl => "Use control",
            Self::SystemIntegrity => "System integrity",
            Self::DataConfidentiality => "Data confidentiality",
            Self::RestrictedDataFlow => "Restricted data flow",
            Self::TimelyResponseToEvents => "Timely response to events",
            Self::ResourceAvailability => "Resource availability",
        }
    }

    /// How many system requirements the standard groups under it.
    #[must_use]
    pub const fn requirements(self) -> u8 {
        match self {
            Self::IdentificationAndAuthenticationControl => 13,
            Self::UseControl => 12,
            Self::SystemIntegrity => 9,
            Self::DataConfidentiality => 3,
            Self::RestrictedDataFlow => 4,
            Self::TimelyResponseToEvents => 2,
            Self::ResourceAvailability => 8,
        }
    }
}

impl fmt::Display for Foundational {
    /// As the standard writes it: `FR 5`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "FR {}", self.number())
    }
}

/// What a zone can have that meets a requirement: each derived from the
/// project by the release document's collector, from the machines on the
/// zone and the claims each is held to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Mechanism {
    /// The zone is a network of its own that a machine of the project
    /// provides: whatever reaches it from another network passes that
    /// machine.
    Segmentation,
    /// The providing machine's firewall refuses at the zone's boundary
    /// everything it is not configured to let through, its ruleset proved
    /// to say so (decision 0309).
    BoundaryProtection,
    /// A machine of the project on the zone: each boots its signed image,
    /// held by dm-verity, that holds only what the configuration names and
    /// takes nothing installed beside it.
    VerifiedImages,
    /// Every process of each machine on the zone runs confined by its
    /// profile.
    Confinement,
    /// Every program of the machines on the zone uses the one cryptography
    /// policy (decision 0074).
    CryptographicPolicy,
    /// A bill of materials beside every image (decision 0046).
    SoftwareInventory,
    /// A machine keeps the image before as a slot it returns to, and is
    /// installed again from its image.
    ImageRecovery,
    /// Every pool of each machine on the zone is backed up on a schedule.
    ScheduledBackup,
    /// Every pool's backups are restored in a test.
    VerifiedBackup,
    /// The machines keep their clocks synchronised.
    TimeSynchronisation,
    /// The machines keep their journals.
    AuditTrail,
    /// A machine admits over SSH exactly the accounts its configuration
    /// declares.
    DeclaredAccess,
    /// A machine's SSH server admits by public key alone, never by a
    /// password.
    KeyAuthentication,
    /// The machines carry certificates of the project's SSH host
    /// authority, by which they are told apart.
    HostCertificates,
    /// Every pool of each machine on the zone is encrypted, its key never
    /// on the disk -- which a pool is only where the project writes
    /// `encrypted: true` on it (roadmap M8.4 makes it the default).
    EncryptedStorage,
    /// The machines' traffic is encrypted and its integrity protected.
    EncryptedTransport,
    /// The zone has no wireless network, or the project's machines join it
    /// by WPA3-SAE alone.
    WirelessControlled,
    /// Every machine's claims proved, each with its breaker, in its test
    /// image.
    ClaimsTested,
    /// The machines hold their services to memory limits.
    ResourceLimits,
    /// The project's security settings reported in a machine-readable
    /// document: the release document's model (decision 0314).
    ConfigurationReported,
}

impl Mechanism {
    /// Every mechanism.
    pub const ALL: [Self; 20] = [
        Self::Segmentation,
        Self::BoundaryProtection,
        Self::VerifiedImages,
        Self::Confinement,
        Self::CryptographicPolicy,
        Self::SoftwareInventory,
        Self::ImageRecovery,
        Self::ScheduledBackup,
        Self::VerifiedBackup,
        Self::TimeSynchronisation,
        Self::AuditTrail,
        Self::DeclaredAccess,
        Self::KeyAuthentication,
        Self::HostCertificates,
        Self::EncryptedStorage,
        Self::EncryptedTransport,
        Self::WirelessControlled,
        Self::ClaimsTested,
        Self::ResourceLimits,
        Self::ConfigurationReported,
    ];

    /// What shows it present in a zone.
    #[must_use]
    pub const fn evidence(self) -> Evidence {
        match self {
            Self::Segmentation | Self::BoundaryProtection => Evidence::Provided,
            Self::VerifiedImages
            | Self::CryptographicPolicy
            | Self::SoftwareInventory
            | Self::ImageRecovery
            | Self::ClaimsTested
            | Self::ConfigurationReported => Evidence::Attached,
            Self::Confinement => {
                Evidence::Claimed(Claim("hardening:apparmor/every_process_profiled"))
            }
            Self::ScheduledBackup => Evidence::EveryPool(Claim("backup:scheduled/")),
            Self::VerifiedBackup => Evidence::EveryPool(Claim("backup:restorable/")),
            Self::TimeSynchronisation => Evidence::Claimed(Claim("time:synchronised")),
            Self::AuditTrail => Evidence::Claimed(Claim("journal:keep")),
            Self::DeclaredAccess => Evidence::Claimed(Claim("ssh:allowed/")),
            Self::KeyAuthentication => Evidence::Claimed(Claim("ssh:policy")),
            Self::HostCertificates => Evidence::Claimed(Claim("ssh:host_certified")),
            Self::EncryptedStorage => Evidence::EveryPool(Claim("storage:key_not_on_disk/")),
            Self::EncryptedTransport => Evidence::Claimed(Claim("traffic:encrypted")),
            Self::ResourceLimits => Evidence::Claimed(Claim("memory:upper")),
            Self::WirelessControlled => Evidence::UnlessWireless(Claim("networks:wifi_sae/")),
        }
    }
}

/// What shows a mechanism present in a zone: the zone's provider, its
/// machines, and the claims each is held to -- each claim proved on the
/// machine with its breaker, so that a mechanism counts only where a test
/// holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Evidence {
    /// A machine of the project provides the zone.
    Provided,
    /// A machine of the project is on the zone.
    Attached,
    /// A machine of the project is on the zone, and every one there is
    /// asked the claim: each a claim of the whole machine, or of a part
    /// that is there only where the mechanism is.
    Claimed(Claim),
    /// A machine of the project is on the zone, every one there has a pool,
    /// and each pool of each is asked the claim: the stem, then the pool's
    /// name. A pool is a machine's by its claim [`POOL`]; a claim of one
    /// pool says nothing of another, so one pool encrypted or backed up
    /// beside one that is not shows no mechanism.
    EveryPool(Claim),
    /// The zone has no wireless network, or a machine of the project is on
    /// it and every one there is asked the claim of the zone: the stem,
    /// then the zone's name.
    UnlessWireless(Claim),
}

/// The claim each pool of a machine is asked, the stem of its name: every
/// pool's disks (`storage:disks/<pool>`), whatever else it is.
pub const POOL: Claim = Claim("storage:disks/");

/// A zone of a project as its collector finds it: a network, whether a
/// machine of the project provides it, whether it is a wireless network,
/// and the identifiers of the claims each machine of the project on it is
/// asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Zone<'a> {
    /// The network's name.
    pub network: &'a str,
    /// Whether a machine of the project provides it.
    pub provided: bool,
    /// Whether it is a wireless network.
    pub wireless: bool,
    /// The claims each machine of the project on it is asked, a list each.
    pub machines: &'a [Vec<String>],
}

/// The mechanisms present in `zone`, in [`Mechanism::ALL`]'s order.
#[must_use]
pub fn mechanisms(zone: &Zone) -> Vec<Mechanism> {
    let attached = !zone.machines.is_empty();
    Mechanism::ALL
        .into_iter()
        .filter(|mechanism| match mechanism.evidence() {
            Evidence::Provided => zone.provided,
            Evidence::Attached => attached,
            Evidence::Claimed(claim) => {
                attached
                    && zone
                        .machines
                        .iter()
                        .all(|asked| asked.iter().any(|id| claim.names(id)))
            }
            Evidence::EveryPool(claim) => {
                attached
                    && zone.machines.iter().all(|asked| {
                        let pools: Vec<&str> = asked
                            .iter()
                            .filter_map(|id| id.strip_prefix(POOL.0))
                            .collect();
                        !pools.is_empty()
                            && pools
                                .iter()
                                .all(|pool| asked.contains(&format!("{}{pool}", claim.0)))
                    })
            }
            Evidence::UnlessWireless(claim) => {
                let of_the_zone = format!("{}{}", claim.0, zone.network);
                !zone.wireless
                    || attached
                        && zone
                            .machines
                            .iter()
                            .all(|asked| asked.contains(&of_the_zone))
            }
        })
        .collect()
}

/// Whether, and by what, atomos meets a requirement's base or one of its
/// enhancements in a zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Met {
    /// atomos carries nothing that meets it: a zone is never capable of the
    /// level that asks it.
    Never,
    /// Where every one of these mechanisms is present in the zone.
    By(&'static [Mechanism]),
    /// It does not apply to what atomos is, and asks a zone nothing.
    NotApplicable,
}

impl Met {
    /// Whether a zone with the mechanisms `present` meets it.
    #[must_use]
    pub fn by(self, present: &[Mechanism]) -> bool {
        match self {
            Self::Never => false,
            Self::By(needed) => needed.iter().all(|mechanism| present.contains(mechanism)),
            Self::NotApplicable => true,
        }
    }
}

/// A requirement enhancement of a system requirement: its number, from 1,
/// and the lowest level that requires it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Enhancement {
    /// Its number within its requirement, from 1.
    pub number: u8,
    /// The lowest security level that requires it.
    pub from: SecurityLevel,
    /// Whether atomos meets it in a zone, and by what.
    pub met: Met,
}

/// A system requirement of IEC 62443-3-3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemRequirement {
    /// The foundational requirement it is grouped under.
    pub foundational: Foundational,
    /// Its number within it, from 1.
    pub number: u8,
    /// Its title, as the standard's table of contents gives it.
    pub title: &'static str,
    /// The lowest security level that requires its base.
    pub from: SecurityLevel,
    /// Whether atomos meets its base in a zone, and by what.
    pub met: Met,
    /// Its enhancements, in their order.
    pub enhancements: &'static [Enhancement],
}

impl fmt::Display for SystemRequirement {
    /// As the standard writes it: `SR 5.1`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "SR {}.{}",
            self.foundational.number(),
            self.number
        )
    }
}

impl SystemRequirement {
    /// The highest level a zone with the mechanisms `present` is capable
    /// of for this requirement: the level below the lowest that asks
    /// something not met, [`SecurityLevel::Four`] where all is met.
    #[must_use]
    pub fn achieved(&self, present: &[Mechanism]) -> SecurityLevel {
        let base = (self.from, self.met);
        let enhancements = self
            .enhancements
            .iter()
            .map(|enhancement| (enhancement.from, enhancement.met));
        std::iter::once(base)
            .chain(enhancements)
            .filter(|(_, met)| !met.by(present))
            .map(|(from, _)| from.below())
            .min()
            .unwrap_or(SecurityLevel::Four)
    }
}

/// A zone and conduit requirement of IEC 62443-3-2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZoneRequirement {
    /// Its number, 1 to 7.
    pub number: u8,
    /// Its title, as the standard's table of contents gives it.
    pub title: &'static str,
}

impl fmt::Display for ZoneRequirement {
    /// As the standard writes it: `ZCR 6`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "ZCR {}", self.number)
    }
}

/// The system requirement of the row `row`; none for a row of another
/// framework.
#[must_use]
pub const fn system_requirement(row: &crate::Row) -> Option<&SystemRequirement> {
    match &row.requirement {
        crate::Requirement::System(requirement) => Some(requirement),
        _ => None,
    }
}

/// The security level a zone is capable of for each foundational
/// requirement, in [`Foundational::ALL`]'s order: its SL-C vector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capability(pub [SecurityLevel; 7]);

impl Capability {
    /// The level for `foundational`.
    #[must_use]
    pub const fn of(&self, foundational: Foundational) -> SecurityLevel {
        self.0[foundational.number() as usize - 1]
    }

    /// The foundational requirements whose level is below `target`, each
    /// with its level: what a zone lacks of the level its asset owner set
    /// for it (IEC 62443-3-2's SL-T), none where it reaches it everywhere.
    #[must_use]
    pub fn short_of(&self, target: SecurityLevel) -> Vec<(Foundational, SecurityLevel)> {
        Foundational::ALL
            .into_iter()
            .map(|foundational| (foundational, self.of(foundational)))
            .filter(|(_, level)| *level < target)
            .collect()
    }
}

/// The security level a zone with the mechanisms `present` is capable of,
/// for each foundational requirement: the lowest of its system
/// requirements' (IEC 62443-3-3's SL-C).
#[must_use]
pub fn capability(present: &[Mechanism]) -> Capability {
    let mut levels = [SecurityLevel::Four; 7];
    for requirement in SYSTEM_ROWS.iter().filter_map(system_requirement) {
        let at = &mut levels[requirement.foundational.number() as usize - 1];
        *at = (*at).min(requirement.achieved(present));
    }
    Capability(levels)
}

/// The system requirements of `foundational` a zone with the mechanisms
/// `present` is capable of less than `target` for, in their order: what
/// holds the foundational requirement below the target.
#[must_use]
pub fn holding(
    foundational: Foundational,
    present: &[Mechanism],
    target: SecurityLevel,
) -> Vec<&'static SystemRequirement> {
    SYSTEM_ROWS
        .iter()
        .filter_map(system_requirement)
        .filter(|requirement| {
            requirement.foundational == foundational && requirement.achieved(present) < target
        })
        .collect()
}

/// Whether `rows` are IEC 62443-3-3's system requirements in the published
/// order -- each foundational requirement's from SR n.1, numbered on
/// without a gap, as many as the standard groups under it, FR 1 to FR 7 --
/// each enhancement numbered on from 1, required from a level no lower than
/// its requirement's and no lower than the enhancement before, and every
/// base required from SL 1 at least.
///
/// Class: C.
#[must_use]
pub const fn in_published_order(rows: &[crate::Row]) -> bool {
    let mut index = 0;
    let mut foundational = 0;
    while foundational < Foundational::ALL.len() {
        let group = Foundational::ALL[foundational];
        let mut number = 1;
        while number <= group.requirements() {
            if index >= rows.len() {
                return false;
            }
            let crate::Requirement::System(requirement) = rows[index].requirement else {
                return false;
            };
            if requirement.foundational.number() != group.number()
                || requirement.number != number
                || requirement.from.number() == 0
                || !enhancements_in_order(&requirement)
            {
                return false;
            }
            number += 1;
            index += 1;
        }
        foundational += 1;
    }
    index == rows.len()
}

/// Whether `requirement`'s enhancements are numbered on from 1, each
/// required from a level no lower than the requirement's base and the
/// enhancement before.
const fn enhancements_in_order(requirement: &SystemRequirement) -> bool {
    let mut index = 0;
    let mut floor = requirement.from.number();
    while index < requirement.enhancements.len() {
        let enhancement = requirement.enhancements[index];
        if enhancement.number as usize != index + 1 || enhancement.from.number() < floor {
            return false;
        }
        floor = enhancement.from.number();
        index += 1;
    }
    true
}

/// Whether `rows` are IEC 62443-3-2's zone and conduit requirements in the
/// published order, ZCR 1 to ZCR 7.
///
/// Class: C.
#[must_use]
pub const fn zones_in_published_order(rows: &[crate::Row]) -> bool {
    let mut index = 0;
    while index < rows.len() {
        let crate::Requirement::Zone(requirement) = rows[index].requirement else {
            return false;
        };
        if requirement.number as usize != index + 1 {
            return false;
        }
        index += 1;
    }
    index == 7
}
