// SPDX-License-Identifier: Apache-2.0

//! IEC 62443-3-3's system requirements: a row each, in the published order,
//! each with the levels its base and its enhancements are required from and
//! the mechanisms that meet them in a zone.
//!
//! The levels are the standard's structure; the mechanisms and every
//! sentence are atomos's. A base or an enhancement atomos meets by nothing
//! it carries today is [`Met::Never`], and its row says the gap: the
//! capability a zone is given is never more than what a mechanism of the
//! zone carries.

use super::Foundational::{
    DataConfidentiality, IdentificationAndAuthenticationControl, ResourceAvailability,
    RestrictedDataFlow, SystemIntegrity, TimelyResponseToEvents, UseControl,
};
use super::Mechanism as M;
use super::SecurityLevel::{Four, One, Three, Two};
use super::{Enhancement, Foundational, Met, SecurityLevel, SystemRequirement, in_published_order};
use crate::{Carrying, Claim, Crate, Decision, Requirement, RoadmapRow, Row, Rule, Standing, Test};

/// The system requirement `number` of `foundational`, titled `title`, its
/// base required from `from` and met as `met`, with `enhancements`, and how
/// atomos stands to it.
const fn row(
    foundational: Foundational,
    number: u8,
    title: &'static str,
    (from, met): (SecurityLevel, Met),
    enhancements: &'static [Enhancement],
    standing: Standing,
) -> Row {
    Row {
        requirement: Requirement::System(SystemRequirement {
            foundational,
            number,
            title,
            from,
            met,
            enhancements,
        }),
        standing,
    }
}

/// The enhancement `number`, required from `from` and met as `met`.
const fn re(number: u8, from: SecurityLevel, met: Met) -> Enhancement {
    Enhancement { number, from, met }
}

/// What atomos carries, `how`, by the decisions and claims named, and by
/// no rule, crate or test of its own naming.
const fn carried(
    how: &'static str,
    decisions: &'static [Decision],
    claims: &'static [Claim],
) -> Carrying {
    Carrying {
        how,
        decisions,
        claims,
        rules: &[],
        code: &[],
        tests: &[],
    }
}

/// Every system requirement of IEC 62443-3-3, a row each, in the published
/// order.
pub const SYSTEM_ROWS: [Row; 51] = [
    // FR 1, identification and authentication control.
    row(
        IdentificationAndAuthenticationControl,
        1,
        "Human user identification and authentication",
        (One, Met::By(&[M::KeyAuthentication])),
        &[
            re(1, Two, Met::By(&[M::KeyAuthentication])),
            re(2, Three, Met::Never),
            re(3, Four, Met::Never),
        ],
        Standing::Partial {
            carrying: carried(
                "Every administrator is identified by keys of their own, declared in the signed \
                 administrator list, and a machine admits root by such a key alone.",
                &[Decision(57), Decision(60), Decision(229)],
                &[Claim("ssh:root_by_key_only"), Claim("ssh:key/")],
            ),
            gap: "A second factor is not asked of a person who logs in, over an untrusted \
                  network or any other.",
            closed_by: &[RoadmapRow("M4.288")],
        },
    ),
    row(
        IdentificationAndAuthenticationControl,
        2,
        "Software process and device identification and authentication",
        (Two, Met::By(&[M::HostCertificates])),
        &[re(1, Three, Met::By(&[M::HostCertificates]))],
        Standing::Implemented(carried(
            "Every machine proves itself by a host certificate the project's SSH host authority \
             issues it, and every WireGuard peer by a key of its own.",
            &[Decision(268)],
            &[Claim("ssh:host_certified"), Claim("wireguard:keyed/")],
        )),
    ),
    row(
        IdentificationAndAuthenticationControl,
        3,
        "Account management",
        (One, Met::By(&[M::DeclaredAccess])),
        &[re(1, Three, Met::Never)],
        Standing::Partial {
            carrying: carried(
                "Accounts exist only as a machine's configuration declares them, and its SSH \
                 server admits exactly those it names.",
                &[Decision(57), Decision(229)],
                &[Claim("users:exists/"), Claim("ssh:allowed/")],
            ),
            gap: "The accounts of a project's machines are not managed as one, from one place.",
            closed_by: &[RoadmapRow("M4.288")],
        },
    ),
    row(
        IdentificationAndAuthenticationControl,
        4,
        "Identifier management",
        (One, Met::By(&[M::DeclaredAccess])),
        &[],
        Standing::Implemented(carried(
            "Each administrator is one entry with a name of their own in the signed list, and a \
             team that shares a key is one identity, never several.",
            &[Decision(57), Decision(96)],
            &[],
        )),
    ),
    row(
        IdentificationAndAuthenticationControl,
        5,
        "Authenticator management",
        (One, Met::By(&[M::KeyAuthentication])),
        &[re(1, Three, Met::Never)],
        Standing::Partial {
            carrying: carried(
                "Administrator keys are declared outside the home and revoked by the signed list; \
                 host keys are issued and revoked by the project's host authority.",
                &[Decision(60), Decision(229), Decision(268)],
                &[Claim("ssh:hosts_revoked")],
            ),
            gap: "The keys of a machine's own services are not held in a hardware module that \
                  signs with them.",
            closed_by: &[RoadmapRow("M4.288")],
        },
    ),
    row(
        IdentificationAndAuthenticationControl,
        6,
        "Wireless access management",
        (One, Met::By(&[M::WirelessControlled])),
        &[re(1, Two, Met::Never)],
        Standing::Partial {
            carrying: carried(
                "A wireless network admits by WPA3-SAE alone, its passphrase taken from the vault \
                 and never written into an image.",
                &[],
                &[
                    Claim("networks:wifi_sae/"),
                    Claim("networks:wifi_secret_not_in_image/"),
                ],
            ),
            gap: "A wireless network admits by one passphrase shared by its devices, not by an \
                  identity of each.",
            closed_by: &[RoadmapRow("M4.288")],
        },
    ),
    row(
        IdentificationAndAuthenticationControl,
        7,
        "Strength of password-based authentication",
        (One, Met::Never),
        &[re(1, Three, Met::Never), re(2, Four, Met::Never)],
        Standing::Partial {
            carrying: carried(
                "One password policy per project is decided, judged by the login daemon for every \
                 password typed at a machine.",
                &[Decision(270)],
                &[],
            ),
            gap: "The login daemon that judges passwords by the policy is not built yet.",
            closed_by: &[RoadmapRow("M22.16")],
        },
    ),
    row(
        IdentificationAndAuthenticationControl,
        8,
        "Public key infrastructure certificates",
        (Two, Met::By(&[M::HostCertificates])),
        &[],
        Standing::Implemented(carried(
            "The project's SSH host authority, its key in the project's vault, certifies every \
             machine, and a revoked host is refused.",
            &[Decision(268)],
            &[Claim("ssh:host_certified"), Claim("ssh:hosts_revoked")],
        )),
    ),
    row(
        IdentificationAndAuthenticationControl,
        9,
        "Strength of public key authentication",
        (Two, Met::By(&[M::KeyAuthentication])),
        &[re(1, Three, Met::Never)],
        Standing::Partial {
            carrying: carried(
                "Public keys are held to the cryptography policy's kinds, and an administrator's \
                 key may be a hardware security key that signs only with a touch.",
                &[Decision(60), Decision(74)],
                &[Claim("ssh:security_key/"), Claim("ssh:audited/")],
            ),
            gap: "A key is not required to be held in hardware.",
            closed_by: &[RoadmapRow("M4.288")],
        },
    ),
    row(
        IdentificationAndAuthenticationControl,
        10,
        "Authenticator feedback",
        (One, Met::Never),
        &[],
        Standing::Partial {
            carrying: carried(
                "Administrators authenticate by keys, which show nothing a bystander could read.",
                &[Decision(229)],
                &[],
            ),
            gap: "No claim yet holds a machine's login prompts to showing nothing of a password \
                  typed.",
            closed_by: &[RoadmapRow("M22.16")],
        },
    ),
    row(
        IdentificationAndAuthenticationControl,
        11,
        "Unsuccessful login attempts",
        (One, Met::Never),
        &[],
        Standing::Partial {
            carrying: carried(
                "SSH admits keys alone, so no password can be guessed over the network.",
                &[Decision(229)],
                &[Claim("ssh:root_by_key_only")],
            ),
            gap: "Failed logins at a machine are not yet limited in number.",
            closed_by: &[RoadmapRow("M22.16")],
        },
    ),
    row(
        IdentificationAndAuthenticationControl,
        12,
        "System use notification",
        (One, Met::Never),
        &[],
        Standing::Partial {
            carrying: carried(
                "Every machine greets a login with what it is -- its name, its purpose and \
                 the system's version -- from the configuration.",
                &[],
                &[
                    Claim("identity:greeting"),
                    Claim("identity:greeting_version"),
                ],
            ),
            gap: "A notice of the operator's own about the use of the system cannot yet be \
                  configured.",
            closed_by: &[RoadmapRow("M4.288")],
        },
    ),
    row(
        IdentificationAndAuthenticationControl,
        13,
        "Access via untrusted networks",
        (One, Met::By(&[M::BoundaryProtection])),
        &[re(1, Two, Met::Never)],
        Standing::Partial {
            carrying: carried(
                "The internet reaches a network only where the configuration says so, and \
                 administrators come in by WireGuard or by keys alone.",
                &[Decision(309), Decision(229)],
                &[Claim("ssh:closed/"), Claim("wireguard:keyed/")],
            ),
            gap: "An access from an untrusted network is not approved case by case.",
            closed_by: &[RoadmapRow("M4.288")],
        },
    ),
    // FR 2, use control.
    row(
        UseControl,
        1,
        "Authorization enforcement",
        (One, Met::By(&[M::DeclaredAccess])),
        &[
            re(1, Two, Met::Never),
            re(2, Two, Met::Never),
            re(3, Three, Met::Never),
            re(4, Four, Met::Never),
        ],
        Standing::Partial {
            carrying: carried(
                "A machine admits over SSH exactly the accounts its configuration declares, root \
                 by key alone, and the velocity brake asks a second administrator past its limit \
                 for what it counts.",
                &[Decision(229), Decision(97)],
                &[Claim("ssh:allowed/"), Claim("updates:brake_")],
            ),
            gap: "Rights are not yet enforced by role on the machines nor on every user and \
                  process, no supervisor override is offered, and a second administrator \
                  approves only what the brake counts on the updater.",
            closed_by: &[RoadmapRow("M4.288"), RoadmapRow("M4.56")],
        },
    ),
    row(
        UseControl,
        2,
        "Wireless use control",
        (One, Met::By(&[M::WirelessControlled])),
        &[re(1, Three, Met::Never)],
        Standing::Partial {
            carrying: carried(
                "A wireless network's devices reach what its provider lets them, each kept apart \
                 from the others by default.",
                &[Decision(309)],
                &[Claim("networks:isolation/")],
            ),
            gap: "Wireless devices that are not admitted are not looked for or reported.",
            closed_by: &[RoadmapRow("M4.288")],
        },
    ),
    row(
        UseControl,
        3,
        "Use control for portable and mobile devices",
        (One, Met::Never),
        &[re(1, Three, Met::Never)],
        Standing::Partial {
            carrying: carried(
                "Kernel modules for storage a machine needs are the only ones it loads, and \
                 optical media are read only.",
                &[Decision(310)],
                &[
                    Claim("hardening:modules/blocked"),
                    Claim("hardening:filesystems/udf_read_only"),
                ],
            ),
            gap: "Removable devices are not yet admitted one by one.",
            closed_by: &[RoadmapRow("M4.98")],
        },
    ),
    row(
        UseControl,
        4,
        "Mobile code",
        (One, Met::Never),
        &[re(1, Three, Met::Never)],
        Standing::Partial {
            carrying: carried(
                "atomos's own programs take no plugins and run no WebAssembly.",
                &[Decision(311)],
                &[],
            ),
            gap: "Code a browser on a workplace fetches is not restricted by atomos.",
            closed_by: &[RoadmapRow("M4.288")],
        },
    ),
    row(
        UseControl,
        5,
        "Session lock",
        (One, Met::Never),
        &[],
        Standing::Partial {
            carrying: carried(
                "A kiosk blanks after the time its configuration sets, and a desktop session \
                 empties its selections when it locks.",
                &[Decision(303)],
                &[Claim("kiosk:blank-after")],
            ),
            gap: "The lock screen and its guarantees are not built yet.",
            closed_by: &[RoadmapRow("M22.11")],
        },
    ),
    row(
        UseControl,
        6,
        "Remote session termination",
        (Two, Met::Never),
        &[],
        Standing::Partial {
            carrying: carried(
                "SSH sessions run under the server's audited policy.",
                &[Decision(229)],
                &[Claim("ssh:policy")],
            ),
            gap: "A remote session is not ended after a time without input.",
            closed_by: &[RoadmapRow("M4.288")],
        },
    ),
    row(
        UseControl,
        7,
        "Concurrent session control",
        (Three, Met::Never),
        &[],
        Standing::Partial {
            carrying: carried(
                "Every session is recorded in the machine's journal.",
                &[Decision(256)],
                &[Claim("journal:keep")],
            ),
            gap: "The number of sessions at once is not limited per account.",
            closed_by: &[RoadmapRow("M4.288")],
        },
    ),
    row(
        UseControl,
        8,
        "Auditable events",
        (One, Met::By(&[M::AuditTrail])),
        &[re(1, Three, Met::Never)],
        Standing::Partial {
            carrying: carried(
                "Every machine keeps its journal on a dataset of its own, by one standard of \
                 logging, and reads crash evidence into it.",
                &[Decision(256), Decision(295), Decision(250)],
                &[
                    Claim("journal:keep"),
                    Claim("journal:dataset"),
                    Claim("health:crash_records_journalled"),
                ],
            ),
            gap: "The journals are not yet gathered into one audit trail of the whole system.",
            closed_by: &[RoadmapRow("M4.123")],
        },
    ),
    row(
        UseControl,
        9,
        "Audit storage capacity",
        (One, Met::By(&[M::AuditTrail])),
        &[re(1, Three, Met::Never)],
        Standing::Partial {
            carrying: carried(
                "The journal has a dataset of its own and bounds of its files.",
                &[Decision(295), Decision(160)],
                &[Claim("journal:dataset"), Claim("journal:files_at_most")],
            ),
            gap: "Nobody is warned when the journal's storage nears its bound.",
            closed_by: &[RoadmapRow("M7.7")],
        },
    ),
    row(
        UseControl,
        10,
        "Response to audit processing failures",
        (One, Met::Never),
        &[],
        Standing::Partial {
            carrying: carried(
                "The journal is kept by the clock as set, on its own dataset.",
                &[Decision(295)],
                &[Claim("journal:keep")],
            ),
            gap: "A failure to keep the journal raises no alarm and no reaction is configured.",
            closed_by: &[RoadmapRow("M7.7")],
        },
    ),
    row(
        UseControl,
        11,
        "Timestamps",
        (Two, Met::By(&[M::TimeSynchronisation])),
        &[
            re(1, Three, Met::By(&[M::TimeSynchronisation])),
            re(2, Four, Met::Never),
        ],
        Standing::Partial {
            carrying: carried(
                "Every machine synchronises its clock with atomos's time service and stamps its \
                 journal by it, and a machine that serves time serves it by NTS.",
                &[Decision(207), Decision(153)],
                &[
                    Claim("time:synchronised"),
                    Claim("time:steerer_alone"),
                    Claim("time:nts/"),
                ],
            ),
            gap: "No claim of a machine yet shows the sources its own clock follows \
                  authenticated.",
            closed_by: &[RoadmapRow("M4.288")],
        },
    ),
    row(
        UseControl,
        12,
        "Non-repudiation",
        (Three, Met::Never),
        &[re(1, Four, Met::Never)],
        Standing::Partial {
            carrying: carried(
                "Every published version is signed by the administrator who published it, and the \
                 updater records what it installs.",
                &[Decision(67), Decision(98)],
                &[Claim("updates:recorded")],
            ),
            gap: "Not every act of a person is signed and kept where they could not deny it.",
            closed_by: &[RoadmapRow("M4.288")],
        },
    ),
    // FR 3, system integrity.
    row(
        SystemIntegrity,
        1,
        "Communication integrity",
        (One, Met::By(&[M::EncryptedTransport])),
        &[re(1, Three, Met::By(&[M::EncryptedTransport]))],
        Standing::Implemented(carried(
            "atomos's traffic between machines is encrypted and authenticated, by TLS 1.3 with a \
             post-quantum key exchange, SSH or WireGuard.",
            &[Decision(66), Decision(74), Decision(261)],
            &[Claim("traffic:encrypted"), Claim("wireguard:keyed/")],
        )),
    ),
    row(
        SystemIntegrity,
        2,
        "Malicious code protection",
        (One, Met::By(&[M::VerifiedImages])),
        &[re(1, Two, Met::Never), re(2, Three, Met::Never)],
        Standing::Partial {
            carrying: carried(
                "A machine runs only its signed image, loads only signed kernel modules, and \
                 confines every process by its profile.",
                &[Decision(61), Decision(65), Decision(311)],
                &[
                    Claim("hardening:modules/signed_only"),
                    Claim("hardening:apparmor/every_process_profiled"),
                ],
            ),
            gap: "Nothing scans what crosses a zone's boundary for malicious code.",
            closed_by: &[RoadmapRow("M5.58")],
        },
    ),
    row(
        SystemIntegrity,
        3,
        "Security functionality verification",
        (One, Met::By(&[M::ClaimsTested])),
        &[
            re(1, Three, Met::By(&[M::ClaimsTested])),
            re(2, Four, Met::Never),
        ],
        Standing::Partial {
            carrying: carried(
                "Every claim the configuration makes of a machine is proved in its test image, \
                 and broken by its breaker to see it fail.",
                &[Decision(59), Decision(259)],
                &[],
            ),
            gap: "The claims are not yet evaluated on the machines in operation.",
            closed_by: &[RoadmapRow("M17.30")],
        },
    ),
    row(
        SystemIntegrity,
        4,
        "Software and information integrity",
        (Two, Met::By(&[M::VerifiedImages])),
        &[re(1, Three, Met::Never)],
        Standing::Partial {
            carrying: carried(
                "The system is a signed, verity-held image that Secure Boot and the signed PCR \
                 policy hold, and updates are signed.",
                &[Decision(61), Decision(65), Decision(67)],
                &[
                    Claim("updates:hardware_secure_boot"),
                    Claim("identity:image_id"),
                ],
            ),
            gap: "A violation of integrity on a running machine is not reported to anyone.",
            closed_by: &[RoadmapRow("M17.30")],
        },
    ),
    row(
        SystemIntegrity,
        5,
        "Input validation",
        (One, Met::Never),
        &[],
        Standing::Partial {
            carrying: carried(
                "atomos's own programs read every input by a parser that refuses what is not of \
                 its form, each parser with its fuzz target.",
                &[Decision(59), Decision(125)],
                &[],
            ),
            gap: "Programs atomos adopts are brought to the same rule one by one, and no claim \
                  holds a machine's programs to it.",
            closed_by: &[RoadmapRow("M4.288")],
        },
    ),
    row(
        SystemIntegrity,
        6,
        "Deterministic output",
        (One, Met::NotApplicable),
        &[],
        Standing::NotApplicable {
            reason: "atomos drives no actuator of a process, whose outputs would need a state to \
                     fall to.",
        },
    ),
    row(
        SystemIntegrity,
        7,
        "Error handling",
        (Two, Met::Never),
        &[],
        Standing::Partial {
            carrying: carried(
                "atomos's programs say every refusal by one standard of diagnosis, naming the \
                 place and the cause.",
                &[Decision(256)],
                &[],
            ),
            gap: "No rule yet holds a message to saying nothing an attacker could use.",
            closed_by: &[RoadmapRow("M4.288")],
        },
    ),
    row(
        SystemIntegrity,
        8,
        "Session integrity",
        (Two, Met::By(&[M::EncryptedTransport])),
        &[
            re(1, Three, Met::Never),
            re(2, Three, Met::Never),
            re(3, Four, Met::Never),
        ],
        Standing::Partial {
            carrying: carried(
                "Every session of atomos's is a TLS 1.3, SSH or WireGuard session, and TLS \
                 sessions are never resumed.",
                &[Decision(66), Decision(98), Decision(261)],
                &[Claim("traffic:encrypted")],
            ),
            gap: "The identifiers of sessions above the transport are not held to rules of \
                  their own.",
            closed_by: &[RoadmapRow("M4.288")],
        },
    ),
    row(
        SystemIntegrity,
        9,
        "Protection of audit information",
        (Two, Met::By(&[M::AuditTrail])),
        &[re(1, Four, Met::Never)],
        Standing::Partial {
            carrying: carried(
                "The journal is readable by the administrators alone, on its own dataset.",
                &[Decision(295), Decision(160)],
                &[Claim("journal:readable_by_adm"), Claim("journal:dataset")],
            ),
            gap: "The journal is not written to media that cannot be written again.",
            closed_by: &[RoadmapRow("M4.123")],
        },
    ),
    // FR 4, data confidentiality.
    row(
        DataConfidentiality,
        1,
        "Information confidentiality",
        (One, Met::By(&[M::EncryptedStorage])),
        &[
            re(
                1,
                Two,
                Met::By(&[M::EncryptedStorage, M::EncryptedTransport]),
            ),
            re(2, Four, Met::Never),
        ],
        Standing::Partial {
            carrying: carried(
                "A pool the project encrypts has its key from the machine's TPM-sealed vault, never \
                 on the disk, and atomos's traffic is encrypted wherever it goes.",
                &[Decision(54), Decision(258), Decision(66)],
                &[
                    Claim("storage:key_not_on_disk/"),
                    Claim("traffic:encrypted"),
                ],
            ),
            gap: "A pool is encrypted only where the project writes `encrypted: true` on it, which \
                  is not the default, and what crosses from one zone to another is not held \
                  apart by zone.",
            closed_by: &[RoadmapRow("M8.4"), RoadmapRow("M4.288")],
        },
    ),
    row(
        DataConfidentiality,
        2,
        "Information persistence",
        (Two, Met::By(&[M::EncryptedStorage])),
        &[re(1, Three, Met::Never)],
        Standing::Partial {
            carrying: carried(
                "A disk of a pool the project encrypts loses its data with its key, which is \
                 never on the disk, so such a disk taken out of use holds nothing readable.",
                &[Decision(54), Decision(258)],
                &[Claim("storage:key_not_on_disk/")],
            ),
            gap: "A pool is encrypted only where the project writes `encrypted: true` on it, which \
                  is not the default, and memory shared between processes is not purged before \
                  it is used again.",
            closed_by: &[RoadmapRow("M8.4"), RoadmapRow("M4.288")],
        },
    ),
    row(
        DataConfidentiality,
        3,
        "Use of cryptography",
        (One, Met::By(&[M::CryptographicPolicy])),
        &[],
        Standing::Implemented(carried(
            "Every program of atomos uses cryptography through one crate that holds the policy as \
             data, through one boundary to OpenSSL.",
            &[Decision(74), Decision(40), Decision(261)],
            &[Claim("ssh:audited/")],
        )),
    ),
    // FR 5, restricted data flow.
    row(
        RestrictedDataFlow,
        1,
        "Network segmentation",
        (One, Met::By(&[M::Segmentation])),
        &[
            re(1, Two, Met::Never),
            re(2, Three, Met::Never),
            re(3, Four, Met::Never),
        ],
        Standing::Partial {
            carrying: Carrying {
                how: "Each network a machine of the project provides is a segment of its own, \
                      carried by its VLAN, and reaches another only through the provider's \
                      firewall.",
                decisions: &[Decision(309)],
                claims: &[
                    Claim("networks:vlan/"),
                    Claim("firewall:within/"),
                    Claim("firewall:not_beyond/"),
                ],
                rules: &[Rule("REQ-FIREWALL-3")],
                code: &[Crate("atomos-ruleset"), Crate("atomos-modules")],
                tests: &[Test(
                    "atomos-modules/lib/atomos_modules/firewall::proof::tests::a_mutant_that_opens_a_network_to_another_is_refused",
                )],
            },
            gap: "Segments are logical, VLANs on shared wires, and atomos does not show that a \
                  network is physically apart or independent of others.",
            closed_by: &[RoadmapRow("M4.288")],
        },
    ),
    row(
        RestrictedDataFlow,
        2,
        "Zone boundary protection",
        (One, Met::By(&[M::BoundaryProtection])),
        &[
            re(1, Two, Met::By(&[M::BoundaryProtection])),
            re(2, Three, Met::Never),
            re(3, Three, Met::Never),
        ],
        Standing::Partial {
            carrying: Carrying {
                how: "The provider's firewall refuses at a network's boundary all it is not \
                      configured to let through, and its ruleset is proved from its text to say \
                      what the configuration means.",
                decisions: &[Decision(309), Decision(92)],
                claims: &[
                    Claim("firewall:port/"),
                    Claim("firewall:before_the_network"),
                    Claim("firewall:unspoofed/"),
                ],
                rules: &[Rule("REQ-FIREWALL-3"), Rule("REQ-FIREWALL-4")],
                code: &[Crate("atomos-ruleset"), Crate("atomos-modules")],
                tests: &[Test(
                    "atomos-ruleset/test/proof/the_router_as_written_is_proved",
                )],
            },
            gap: "A zone cannot be cut off from all others at once, and a failed firewall is not \
                  shown to close every way.",
            closed_by: &[RoadmapRow("M4.288")],
        },
    ),
    row(
        RestrictedDataFlow,
        3,
        "General purpose person-to-person communication restrictions",
        (One, Met::By(&[M::BoundaryProtection])),
        &[re(1, Three, Met::Never)],
        Standing::Partial {
            carrying: carried(
                "Nothing from outside a network reaches a machine on it unless the configuration \
                 opens it, messaging included.",
                &[Decision(309)],
                &[Claim("firewall:port/")],
            ),
            gap: "Messaging from inside a network out is not refused as a class.",
            closed_by: &[RoadmapRow("M4.288")],
        },
    ),
    row(
        RestrictedDataFlow,
        4,
        "Application partitioning",
        (One, Met::By(&[M::Confinement])),
        &[],
        Standing::Implemented(carried(
            "Every service runs in a unit of its own, confined by its profile and held to what \
             its exposure allows.",
            &[Decision(139), Decision(318)],
            &[
                Claim("hardening:apparmor/every_process_profiled"),
                Claim("hardening:exposure/every_unit_held"),
            ],
        )),
    ),
    // FR 6, timely response to events.
    row(
        TimelyResponseToEvents,
        1,
        "Audit log accessibility",
        (One, Met::By(&[M::AuditTrail])),
        &[re(1, Three, Met::Never)],
        Standing::Partial {
            carrying: carried(
                "The administrators read every machine's journal whole.",
                &[Decision(256), Decision(122)],
                &[
                    Claim("journal:read_whole"),
                    Claim("journal:readable_by_adm"),
                ],
            ),
            gap: "The journals cannot yet be read by a program across the machines of a \
                  project.",
            closed_by: &[RoadmapRow("M4.123")],
        },
    ),
    row(
        TimelyResponseToEvents,
        2,
        "Continuous monitoring",
        (Two, Met::Never),
        &[],
        Standing::Partial {
            carrying: carried(
                "Every machine watches its sensors, disks, memory and watchdog.",
                &[Decision(250)],
                &[
                    Claim("health:sensors_watched"),
                    Claim("health:disks_watched"),
                    Claim("health:watchdog"),
                ],
            ),
            gap: "Nothing watches the traffic of a zone for attacks.",
            closed_by: &[RoadmapRow("M5.58")],
        },
    ),
    // FR 7, resource availability.
    row(
        ResourceAvailability,
        1,
        "Denial of service protection",
        (One, Met::Never),
        &[re(1, Two, Met::Never), re(2, Three, Met::Never)],
        Standing::Partial {
            carrying: carried(
                "An opening to the internet is answered by a SYN proxy, and each client's \
                 forwarded connections are limited.",
                &[Decision(309)],
                &[Claim("firewall:synproxy/")],
            ),
            gap: "A machine is not shown to keep its essential functions while it is flooded.",
            closed_by: &[RoadmapRow("M4.288")],
        },
    ),
    row(
        ResourceAvailability,
        2,
        "Resource management",
        (One, Met::By(&[M::ResourceLimits])),
        &[],
        Standing::Implemented(carried(
            "Every service is held to an upper limit of memory, those that must run have memory \
             guaranteed, and storage is reserved for the system.",
            &[Decision(99)],
            &[
                Claim("memory:upper"),
                Claim("memory:services/guaranteed"),
                Claim("storage:reserved/"),
            ],
        )),
    ),
    row(
        ResourceAvailability,
        3,
        "Control system backup",
        (One, Met::By(&[M::ScheduledBackup])),
        &[
            re(1, Two, Met::By(&[M::VerifiedBackup])),
            re(2, Three, Met::By(&[M::ScheduledBackup])),
        ],
        Standing::Implemented(carried(
            "A machine that backs up does so on a schedule, append-only to its hub, and its \
             backups are restored in a test.",
            &[Decision(58)],
            &[
                Claim("backup:scheduled/"),
                Claim("backup:append_only/"),
                Claim("backup:restorable/"),
            ],
        )),
    ),
    row(
        ResourceAvailability,
        4,
        "Control system recovery and reconstitution",
        (One, Met::By(&[M::ImageRecovery])),
        &[],
        Standing::Implemented(carried(
            "A machine keeps its image before as a slot to return to, and is built again from its \
             configuration and image, its state restored from its backup.",
            &[Decision(61), Decision(94), Decision(84)],
            &[Claim("state:outlived")],
        )),
    ),
    row(
        ResourceAvailability,
        5,
        "Emergency power",
        (One, Met::Never),
        &[],
        Standing::Partial {
            carrying: carried(
                "Emergency power is the operator's: a zone is capable of SL 1 or more for FR 7 \
                 only where the site's supply and its UPS keep the machines running, which \
                 atomos does not show.",
                &[Decision(202)],
                &[],
            ),
            gap: "A declared UPS does not yet shut its machines down cleanly before its battery \
                  runs out, and no claim shows a machine's emergency power.",
            closed_by: &[RoadmapRow("M12.52")],
        },
    ),
    row(
        ResourceAvailability,
        6,
        "Network and security configuration settings",
        (One, Met::By(&[M::ConfigurationReported])),
        &[re(1, Three, Met::By(&[M::ConfigurationReported]))],
        Standing::Implemented(carried(
            "The configuration is the one source of every setting, and the release document \
             reports a project's settings as a signed, machine-readable model.",
            &[Decision(100), Decision(314)],
            &[Claim("hardening:kernel/command_line")],
        )),
    ),
    row(
        ResourceAvailability,
        7,
        "Least functionality",
        (One, Met::By(&[M::VerifiedImages])),
        &[],
        Standing::Implemented(carried(
            "An image holds only what its configuration names, with no tools to install or \
             change software.",
            &[Decision(64), Decision(300)],
            &[
                Claim("packages:tooling_absent"),
                Claim("hardening:not_shipped/"),
            ],
        )),
    ),
    row(
        ResourceAvailability,
        8,
        "Control system component inventory",
        (Two, Met::By(&[M::SoftwareInventory])),
        &[],
        Standing::Implemented(carried(
            "Every image has its bill of materials, each package and file with version, package \
             URL and digest, and every machine says which image it runs.",
            &[Decision(46), Decision(119)],
            &[Claim("packages:installed/"), Claim("identity:image_id")],
        )),
    ),
];

/// The rows stand in the published order.
const _: () = assert!(in_published_order(&SYSTEM_ROWS));

#[cfg(test)]
mod tests {
    use super::{SYSTEM_ROWS, carried, re, row};
    use crate::iec62443::system_requirement;

    /// Verifies: REQ-COMPLIANCE-20. Technique: exhaustive (every row, built
    /// again at run time). Oracle: specification -- a row is its system
    /// requirement, the levels its base and each enhancement are required
    /// from and how each is met, and its standing.
    ///
    /// Class: C.
    #[test]
    fn each_row_is_its_requirement_its_levels_and_its_standing() {
        for each in SYSTEM_ROWS {
            let rebuilt = system_requirement(&each).map(|requirement| {
                let enhancements: Vec<_> = requirement
                    .enhancements
                    .iter()
                    .map(|enhancement| re(enhancement.number, enhancement.from, enhancement.met))
                    .collect();
                assert_eq!(enhancements, requirement.enhancements, "{requirement}");
                row(
                    requirement.foundational,
                    requirement.number,
                    requirement.title,
                    (requirement.from, requirement.met),
                    requirement.enhancements,
                    each.standing,
                )
            });
            assert_eq!(rebuilt, Some(each));
            // A row that names no rule, crate or test is what `carried`
            // makes of its words, decisions and claims.
            let plain = each
                .standing
                .carrying()
                .filter(|named| named.rules.is_empty() && named.tests.is_empty());
            let again = plain.map(|named| carried(named.how, named.decisions, named.claims));
            assert_eq!(again.as_ref(), plain);
        }
    }
}
