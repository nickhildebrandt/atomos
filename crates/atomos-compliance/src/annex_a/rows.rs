// SPDX-License-Identifier: Apache-2.0

//! Annex A's rows: a control each, in the published order.

use super::Theme::{Organisational, People, Physical, Technological};
use super::{Control, Theme, in_published_order};
use crate::{Carrying, Claim, Decision, Requirement, RoadmapRow, Row, Standing};

/// The control `number` of `theme`, titled `title`, and how atomos stands
/// to it.
const fn row(theme: Theme, number: u8, title: &'static str, standing: Standing) -> Row {
    Row {
        requirement: Requirement::AnnexA(Control {
            theme,
            number,
            title,
        }),
        standing,
    }
}

/// Every control of Annex A, a row each, in the published order: a static,
/// as an array this large is not copied wherever it is named.
pub static ROWS: [Row; 93] = [
    row(
        Organisational,
        1,
        "Policies for information security",
        Standing::Organisational(Carrying {
            how: "atomos turns the technical half of a policy into configuration it enforces: the \
                cryptography standard held as data in one crate, three retention classes, the \
                signed administrator list, and no field left to an implicit default.",
            decisions: &[Decision(74), Decision(160), Decision(96), Decision(100)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Organisational,
        2,
        "Information security roles and responsibilities",
        Standing::Organisational(Carrying {
            how: "atomos defines five fixed administrator rights (full, rollout, enrol, \
                diagnostics, lock), scoped per project, machine or site, in one signed list that \
                every enforcement point reads.",
            decisions: &[Decision(96), Decision(57)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Organisational,
        3,
        "Segregation of duties",
        Standing::Partial {
            carrying: Carrying {
                how: "Rights separate publishing, admitting and the vault (an owner's) from \
                    rollout, enrolment, diagnostics and lock, and each act takes effect on the \
                    permission of the one administrator who signs it; an owner's acts are not \
                    segregated by design (decision 0418), their control the signed record and the \
                    alarm to every other administrator; the velocity brake counts \
                    security-critical acts per administrator in a signed ledger, blocks past its \
                    limit an administrator without full, and records and alarms an owner's burst.",
                decisions: &[Decision(96), Decision(97), Decision(418)],
                claims: &[Claim("updates:brake_")],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "The alarm reaches the other administrators only at their next atomos run until \
                alerts are delivered. The brake runs on the device's updater as its first \
                executor, which still blocks an owner past a limit and asks a second \
                administrator's consent until decision 0418's removal is built; the other \
                executors are not built yet.",
            closed_by: &[RoadmapRow("M4.56"), RoadmapRow("M9.29")],
        },
    ),
    row(
        Organisational,
        4,
        "Management responsibilities",
        Standing::Organisational(Carrying {
            how: "Every held finding stops validate and build until it is acknowledged in the \
                configuration with a written reason, so a risk accepted is a signed, \
                attributable choice.",
            decisions: &[Decision(154)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Organisational,
        5,
        "Contact with authorities",
        Standing::Organisational(Carrying {
            how: "",
            decisions: &[],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Organisational,
        6,
        "Contact with special interest groups",
        Standing::Organisational(Carrying {
            how: "",
            decisions: &[],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Organisational,
        7,
        "Threat intelligence",
        Standing::Partial {
            carrying: Carrying {
                how: "atomos scan matches an image's inventory against Debian's security tracker, \
                    OSV and KEV, each feed dated by its own content; DNS threat feeds refuse \
                    listed names by RPZ and the firewall drops addresses on Feodo Tracker and \
                    Spamhaus DROP.",
                decisions: &[
                    Decision(162),
                    Decision(147),
                    Decision(287),
                    Decision(89),
                    Decision(92),
                ],
                claims: &[Claim("dns:threats/"), Claim("firewall:blocked/")],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "The one advisory step over every ecosystem of the finished image (pip, npm, Go, \
                loose binaries) is not built; the scan covers Debian packages and crates.io.",
            closed_by: &[RoadmapRow("M4.82")],
        },
    ),
    row(
        Organisational,
        8,
        "Information security in project management",
        Standing::Organisational(Carrying {
            how: "validate runs the risk analysis on every project change and refuses a missing \
                choice, so security questions are raised inside the operator's own project work.",
            decisions: &[Decision(154), Decision(100)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Organisational,
        9,
        "Inventory of information and other associated assets",
        Standing::Partial {
            carrying: Carrying {
                how: "Every image carries a CycloneDX bill of materials checked against its \
                    schema, the list of its packages, and a hardware parts record read from the \
                    kernel beside each machine's derived hardware requirements.",
                decisions: &[Decision(46), Decision(119), Decision(308), Decision(99)],
                claims: &[Claim("packages:installed/"), Claim("identity:image_id")],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "The fleet-wide inventory collected from every device, with changes reported \
                centrally, is built only as the reader.",
            closed_by: &[RoadmapRow("M17.3")],
        },
    ),
    row(
        Organisational,
        10,
        "Acceptable use of information and other associated assets",
        Standing::Organisational(Carrying {
            how: "",
            decisions: &[],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Organisational,
        11,
        "Return of assets",
        Standing::Organisational(Carrying {
            how: "When a person or device leaves, an administrator is removed with the recovery \
                key rotated and a host key revoked so that no client trusts it.",
            decisions: &[Decision(96), Decision(268)],
            claims: &[Claim("ssh:hosts_revoked")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Organisational,
        12,
        "Classification of information",
        Standing::Organisational(Carrying {
            how: "atomos sorts the data it keeps itself into three retention classes (personal \
                detail, security evidence, anonymous aggregates) and refuses a consumer that \
                outlives its class; classifying the operator's information is the operator's.",
            decisions: &[Decision(160)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Organisational,
        13,
        "Labelling of information",
        Standing::Organisational(Carrying {
            how: "",
            decisions: &[],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Organisational,
        14,
        "Information transfer",
        Standing::Partial {
            carrying: Carrying {
                how: "Everything a machine sends is classified frame by frame in the tests and \
                    must be TLS, SSH, WireGuard or NTS unless a row says why; key exchange \
                    offers hybrid post-quantum groups; updates travel by mutual TLS and the \
                    journal ships over mutual TLS.",
                decisions: &[
                    Decision(66),
                    Decision(74),
                    Decision(261),
                    Decision(98),
                    Decision(122),
                ],
                claims: &[
                    Claim("traffic:encrypted"),
                    Claim("wireguard:keyed/"),
                    Claim("dns:over_tls"),
                ],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "TLS 1.3 alone on every endpoint atomos provides, by direction, is not complete.",
            closed_by: &[RoadmapRow("M4.23")],
        },
    ),
    row(
        Organisational,
        15,
        "Access control",
        Standing::Implemented(Carrying {
            how: "Every opening is declared: the firewall answers only declared ports per network, \
                its ruleset proved from its text, and SSH takes keys only from the declared \
                ssh.users file outside the home.",
            decisions: &[Decision(309), Decision(229), Decision(96), Decision(57)],
            claims: &[
                Claim("firewall:port/"),
                Claim("services:unreachable/"),
                Claim("ssh:allowed/"),
                Claim("ssh:denied/"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Organisational,
        16,
        "Identity management",
        Standing::Partial {
            carrying: Carrying {
                how: "Administrators are identified by their listed public keys, each machine by \
                    its host key certified by the project's SSH host authority, and system \
                    accounts are written from fixed tables.",
                decisions: &[Decision(57), Decision(60), Decision(268), Decision(26)],
                claims: &[Claim("users:exists/"), Claim("ssh:host_certified")],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "Persons, groups and devices as directory objects (atomos Identity) are not \
                built.",
            closed_by: &[RoadmapRow("M6.10")],
        },
    ),
    row(
        Organisational,
        17,
        "Authentication information",
        Standing::Partial {
            carrying: Carrying {
                how: "Administrators' keys are Ed25519 under a passphrase and expire after a year; \
                    every account's password is locked and root logs in by key alone; the \
                    password policy crate judges by NIST SP 800-63B-4.",
                decisions: &[Decision(60), Decision(270), Decision(229)],
                claims: &[
                    Claim("ssh:root_by_key_only"),
                    Claim("system:root/no_password"),
                    Claim("users:no_password/"),
                ],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "The password policy is not held on the machine, as no image lays the login \
                daemon yet.",
            closed_by: &[RoadmapRow("M6.29")],
        },
    ),
    row(
        Organisational,
        18,
        "Access rights",
        Standing::Partial {
            carrying: Carrying {
                how: "Rights are granted by an owner's signed admission, scoped per machine or \
                    site, narrowed or removed by command, and administrator keys expire unless \
                    renewed.",
                decisions: &[Decision(96), Decision(57)],
                claims: &[Claim("ssh:key/"), Claim("ssh:allowed/")],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "Periodic access reviews and delegated administration per site are not built.",
            closed_by: &[RoadmapRow("M6.17")],
        },
    ),
    row(
        Organisational,
        19,
        "Information security in supplier relationships",
        Standing::Organisational(Carrying {
            how: "atomos verifies every source it builds from and names each component in the bill \
                of materials; choosing and managing suppliers is the operator's.",
            decisions: &[Decision(24), Decision(46)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Organisational,
        20,
        "Addressing information security within supplier agreements",
        Standing::Organisational(Carrying {
            how: "atomos is supplied as is, without warranty; the deployer carries the \
                manufacturer's duties under the CRA, which an agreement with atomos's supplier \
                must reflect.",
            decisions: &[Decision(88)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Organisational,
        21,
        "Managing information security in the ICT supply chain",
        Standing::Partial {
            carrying: Carrying {
                how: "Sources are held to pinned hashes and their publishers' signatures by \
                    atomos's own verifier, built in a sandbox with no network and no keys, and a \
                    release is signed only where two independent builders made the same bytes.",
                decisions: &[Decision(24), Decision(56), Decision(115), Decision(46)],
                claims: &[],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "The supply-chain policy (quarantine of new upstream versions, trust roots in \
                code) and signed provenance are not complete.",
            closed_by: &[RoadmapRow("M4.1")],
        },
    ),
    row(
        Organisational,
        22,
        "Monitoring, review and change management of supplier services",
        Standing::Organisational(Carrying {
            how: "The advisory scan and the lock list show when a component has an advisory or a \
                new upstream version; reviewing supplier services is the operator's.",
            decisions: &[Decision(162)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Organisational,
        23,
        "Information security for use of cloud services",
        Standing::Organisational(Carrying {
            how: "A virtual machine is the same PC as hardware, with a vTPM and Secure Boot under \
                the project's keys, written as one raw image for every hypervisor; the choice \
                and contract of a cloud provider are the operator's.",
            decisions: &[Decision(63), Decision(141)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Organisational,
        24,
        "Information security incident management planning and preparation",
        Standing::Partial {
            carrying: Carrying {
                how: "atomos keeps the evidence an incident needs (the journal for the security \
                    evidence's days, crash records) and has decided an incident assistant \
                    following ISO/IEC 27035's phases.",
                decisions: &[Decision(83), Decision(160), Decision(295)],
                claims: &[Claim("journal:keep")],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "The incident assistant and its incidents block with contacts and readiness \
                checks are not built.",
            closed_by: &[RoadmapRow("M4.43")],
        },
    ),
    row(
        Organisational,
        25,
        "Assessment and decision on information security events",
        Standing::Partial {
            carrying: Carrying {
                how: "Findings come in one taxonomy (held, operational, information, refused) and \
                    every program logs structured entries with a catalogued MESSAGE_ID, which an \
                    operator can triage.",
                decisions: &[Decision(154), Decision(256), Decision(83)],
                claims: &[],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "No incident record opens from an assessed event; the signed incident record is \
                not built.",
            closed_by: &[RoadmapRow("M4.42")],
        },
    ),
    row(
        Organisational,
        26,
        "Response to information security incidents",
        Standing::Partial {
            carrying: Carrying {
                how: "The velocity brake stops a run of security-critical acts, host keys can be \
                    revoked and derived keys rotated; graded containment and a guided rebuild \
                    are decided.",
                decisions: &[Decision(97), Decision(161), Decision(83), Decision(268)],
                claims: &[Claim("updates:brake_"), Claim("ssh:hosts_revoked")],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "Containment while an incident is open and the guided rebuild after a break-in \
                are not built.",
            closed_by: &[RoadmapRow("M4.47")],
        },
    ),
    row(
        Organisational,
        27,
        "Learning from information security incidents",
        Standing::Organisational(Carrying {
            how: "atomos keeps no incident record yet; the journal kept for its days is what a \
                review reads.",
            decisions: &[Decision(295)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Organisational,
        28,
        "Collection of evidence",
        Standing::Partial {
            carrying: Carrying {
                how: "The journal is kept for the security evidence's days on a dataset of its own \
                    with reserved room, a kernel panic's record is read from the firmware's \
                    store into the journal, and the brake's ledger is hash-chained and anchored \
                    in the TPM.",
                decisions: &[Decision(295), Decision(160), Decision(250), Decision(307)],
                claims: &[
                    Claim("journal:keep"),
                    Claim("journal:kept"),
                    Claim("journal:dataset"),
                    Claim("health:crash_records_journalled"),
                ],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "The journal is not sealed, so it is not tamper-evident on the machine.",
            closed_by: &[RoadmapRow("M4.123")],
        },
    ),
    row(
        Organisational,
        29,
        "Information security during disruption",
        Standing::Partial {
            carrying: Carrying {
                how: "The firewall is up before any network, a vault that does not open leaves the \
                    verified image running without secrets, and each state directory is kept, \
                    rebuilt or anchored by one state model.",
                decisions: &[Decision(94), Decision(63)],
                claims: &[
                    Claim("firewall:before_the_network"),
                    Claim("state:outlived"),
                ],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "Degraded modes are not yet tested as a catalogue, each with its disturbance and \
                claim.",
            closed_by: &[RoadmapRow("M7.45")],
        },
    ),
    row(
        Organisational,
        30,
        "ICT readiness for business continuity",
        Standing::Partial {
            carrying: Carrying {
                how: "Each boot disk carries an ESP and A/B system slots, pools can be mirrored, a \
                    site's hub pulls backups, and a continuity model with MTPD, RTO and RPO per \
                    workload is decided.",
                decisions: &[Decision(3), Decision(61), Decision(58), Decision(84)],
                claims: &[Claim("storage:integrity/"), Claim("backup:restorable/")],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "The continuity model is not in the configuration and no standby site is \
                replicated.",
            closed_by: &[RoadmapRow("M10.22")],
        },
    ),
    row(
        Organisational,
        31,
        "Legal, statutory, regulatory and contractual requirements",
        Standing::Organisational(Carrying {
            how: "atomos names the norms it follows (ISO/IEC 27001, 27035, IEC 62443, NIS2, the \
                CRA), sources its retention defaults from BSI, ISO/IEC 27002 and the GDPR, and \
                holds its own crates' dependencies to a checked licence policy.",
            decisions: &[Decision(88), Decision(160), Decision(103)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Organisational,
        32,
        "Intellectual property rights",
        Standing::Organisational(Carrying {
            how: "Every image carries the proprietary firmware, microcode and patent-pool codecs \
                its hardware support needs, building an image agrees to their terms, and the \
                manual's page on what is not free names each; atomos's own crates keep a checked \
                licence boundary and its package carries a DEP-5 copyright file.",
            decisions: &[Decision(118), Decision(103), Decision(69)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Organisational,
        33,
        "Protection of records",
        Standing::Partial {
            carrying: Carrying {
                how: "The journal is kept by the clock as the time service set it, removed only \
                    past its days and never early, on a dataset with reserved room; the brake's \
                    ledger is chained and anchored in the TPM.",
                decisions: &[Decision(295), Decision(160), Decision(307)],
                claims: &[
                    Claim("journal:keep"),
                    Claim("journal:dataset"),
                    Claim("journal:readable_by_adm"),
                ],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "The journal is not sealed.",
            closed_by: &[RoadmapRow("M4.123")],
        },
    ),
    row(
        Organisational,
        34,
        "Privacy and protection of PII",
        Standing::Partial {
            carrying: Carrying {
                how: "Personal detail is a retention class of its own (about seven days by \
                    default), a person's journal entries ship only from a warning up, and DNS \
                    refusal lines count as personal detail.",
                decisions: &[Decision(160), Decision(122), Decision(89)],
                claims: &[Claim("journal:read_by_whom")],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "Personal detail is not yet kept apart from the journal.",
            closed_by: &[RoadmapRow("M7.69")],
        },
    ),
    row(
        Organisational,
        35,
        "Independent review of information security",
        Standing::Organisational(Carrying {
            how: "A reviewer can rebuild a release from its commit and compare its bytes, and \
                every test run leaves one result record of every claim with its evidence.",
            decisions: &[Decision(115), Decision(277)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Organisational,
        36,
        "Compliance with policies, rules and standards for information security",
        Standing::Partial {
            carrying: Carrying {
                how: "atomos test checks every claim a configuration derives on the built machine, \
                    each with a breaker that proves the check can fail, and validate refuses \
                    configurations that break atomos's standards.",
                decisions: &[Decision(259), Decision(277), Decision(154)],
                claims: &[],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "Compliance claims across a running fleet against named catalogues are not built.",
            closed_by: &[RoadmapRow("M17.30")],
        },
    ),
    row(
        Organisational,
        37,
        "Documented operating procedures",
        Standing::Implemented(Carrying {
            how: "The manual explains every feature with its principles, every command's `--help` \
                and its page of the command reference are generated from the grammar, and the \
                manual's transcripts are run as tests.",
            decisions: &[Decision(70), Decision(71), Decision(87), Decision(285)],
            claims: &[Claim("manuals:readable")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        People,
        1,
        "Screening",
        Standing::Organisational(Carrying {
            how: "",
            decisions: &[],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        People,
        2,
        "Terms and conditions of employment",
        Standing::Organisational(Carrying {
            how: "",
            decisions: &[],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        People,
        3,
        "Information security awareness, education and training",
        Standing::Organisational(Carrying {
            how: "The manual explains the principles, standards and protocols beneath each feature \
                with their caveats, usable as training material.",
            decisions: &[Decision(87)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        People,
        4,
        "Disciplinary process",
        Standing::Organisational(Carrying {
            how: "Every publication and admission is signed by a named administrator's key and the \
                brake's ledger counts acts per administrator, which makes acts attributable.",
            decisions: &[Decision(57), Decision(97)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        People,
        5,
        "Responsibilities after termination or change of employment",
        Standing::Organisational(Carrying {
            how: "An administrator is removed or narrowed by command with the recovery key \
                rotated, and keys expire after a year unless renewed.",
            decisions: &[Decision(96), Decision(57), Decision(60)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        People,
        6,
        "Confidentiality or non-disclosure agreements",
        Standing::Organisational(Carrying {
            how: "",
            decisions: &[],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        People,
        7,
        "Remote working",
        Standing::Organisational(Carrying {
            how: "A remote machine reaches its project over WireGuard, and its pools, where the \
                project encrypts them, are encrypted under a key from its TPM-sealed vault; the \
                remote-working rules, and the choice to encrypt, are the operator's.",
            decisions: &[Decision(54), Decision(63)],
            claims: &[Claim("storage:encrypted/"), Claim("wireguard:keyed/")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        People,
        8,
        "Information security event reporting",
        Standing::Organisational(Carrying {
            how: "Each machine's journal is shipped over mutual TLS to the project's receivers, \
                where people's reports can be checked against it.",
            decisions: &[Decision(122), Decision(256)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Physical,
        1,
        "Physical security perimeters",
        Standing::Organisational(Carrying {
            how: "A project may name its sites and rooms and the room each machine stands in; the \
                physical perimeter is the operator's.",
            decisions: &[],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Physical,
        2,
        "Physical entry",
        Standing::Organisational(Carrying {
            how: "",
            decisions: &[],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Physical,
        3,
        "Securing offices, rooms and facilities",
        Standing::Organisational(Carrying {
            how: "A project may record rooms (server rooms, floors, buildings) as parts of its \
                sites.",
            decisions: &[],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Physical,
        4,
        "Physical security monitoring",
        Standing::Organisational(Carrying {
            how: "",
            decisions: &[],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Physical,
        5,
        "Protecting against physical and environmental threats",
        Standing::Organisational(Carrying {
            how: "Machines watch their temperature sensors and report readings out of limits.",
            decisions: &[],
            claims: &[
                Claim("health:sensors_watched"),
                Claim("health:sensors_within_limits"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Physical,
        6,
        "Working in secure areas",
        Standing::Organisational(Carrying {
            how: "",
            decisions: &[],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Physical,
        7,
        "Clear desk and clear screen",
        Standing::Partial {
            carrying: Carrying {
                how: "The settings daemon dims, locks and blanks an idle session by logind, a \
                    kiosk blanks after its set time, and the selections are emptied when the \
                    session locks.",
                decisions: &[Decision(215), Decision(303)],
                claims: &[Claim("kiosk:blank-after")],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "The lock screen's guarantees (lock frame on every output before the session \
                counts as locked) are built only in part.",
            closed_by: &[RoadmapRow("M22.11")],
        },
    ),
    row(
        Physical,
        8,
        "Equipment siting and protection",
        Standing::Organisational(Carrying {
            how: "Each image states the hardware it needs at a minimum and recommended level, and \
                each machine names its room.",
            decisions: &[Decision(99)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Physical,
        9,
        "Security of assets off-premises",
        Standing::Partial {
            carrying: Carrying {
                how: "A pool the project encrypts has a key that never lies on the disk, and the \
                    vault is sealed to the TPM against the signed image, so a machine taken away \
                    does not open elsewhere.",
                decisions: &[Decision(54), Decision(258), Decision(63)],
                claims: &[
                    Claim("storage:encrypted/"),
                    Claim("storage:key_not_on_disk/"),
                    Claim("vault:sealed/tpm"),
                ],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "Lost mode, locking a device reported lost, is not built, and pool encryption \
                is off unless the configuration asks for it.",
            closed_by: &[RoadmapRow("M17.34"), RoadmapRow("M8.4")],
        },
    ),
    row(
        Physical,
        10,
        "Storage media",
        Standing::Partial {
            carrying: Carrying {
                how: "Pools the project encrypts are encrypted, UDF media mount read-only, unused \
                    filesystem and protocol modules are not shipped or are blocked, and the \
                    decision on new USB devices at a locked machine is written.",
                decisions: &[Decision(54), Decision(203), Decision(310)],
                claims: &[
                    Claim("storage:encrypted/"),
                    Claim("hardening:filesystems/udf_read_only"),
                    Claim("hardening:not_shipped/"),
                    Claim("hardening:modules/blocked"),
                ],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "The admission service for new devices is switched on in no shipped image yet, \
                and pool encryption is off unless the configuration asks for it.",
            closed_by: &[RoadmapRow("M4.98"), RoadmapRow("M8.4")],
        },
    ),
    row(
        Physical,
        11,
        "Supporting utilities",
        Standing::Organisational(Carrying {
            how: "The power service holds power-saver on low battery and powers the machine off \
                cleanly when the battery is empty; mains, UPS and cooling are the operator's.",
            decisions: &[Decision(202)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Physical,
        12,
        "Cabling security",
        Standing::Organisational(Carrying {
            how: "",
            decisions: &[],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Physical,
        13,
        "Equipment maintenance",
        Standing::Organisational(Carrying {
            how: "Machines watch disks, memory errors and sensors, and read their parts and \
                firmware versions from the kernel.",
            decisions: &[Decision(308), Decision(250)],
            claims: &[
                Claim("health:disks_watched"),
                Claim("health:memory_errors_watched"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Physical,
        14,
        "Secure disposal or re-use of equipment",
        Standing::Partial {
            carrying: Carrying {
                how: "Data on a pool the project encrypts is ciphertext under a key held by the \
                    TPM-sealed vault, so destroying the key leaves nothing readable.",
                decisions: &[Decision(54), Decision(258)],
                claims: &[
                    Claim("storage:encrypted/"),
                    Claim("storage:key_not_on_disk/"),
                ],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "The wipe at the console and from the fleet is not built, and pool encryption \
                is off unless the configuration asks for it.",
            closed_by: &[RoadmapRow("M8.25"), RoadmapRow("M8.4")],
        },
    ),
    row(
        Technological,
        1,
        "User end point devices",
        Standing::Partial {
            carrying: Carrying {
                how: "A desktop is the same signed, verity-checked image as any machine, with \
                    pools encrypted where the project asks, Secure Boot and a TPM-sealed vault; no \
                    person is granted a graphics card's primary node.",
                decisions: &[Decision(63), Decision(54), Decision(258), Decision(293)],
                claims: &[
                    Claim("storage:encrypted/"),
                    Claim("updates:hardware_secure_boot"),
                    Claim("hardening:graphics_device/cards_for_no_person"),
                ],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "No agent manages endpoints as a fleet, and pool encryption is off unless the \
                configuration asks for it.",
            closed_by: &[RoadmapRow("M17.2"), RoadmapRow("M8.4")],
        },
    ),
    row(
        Technological,
        2,
        "Privileged access rights",
        Standing::Implemented(Carrying {
            how: "Root logs in over SSH by key alone or not at all, no account has a password, \
                privileged administrator rights are fixed and signed, and security-critical acts \
                are counted by the brake.",
            decisions: &[Decision(96), Decision(229), Decision(97), Decision(57)],
            claims: &[
                Claim("ssh:root_by_key_only"),
                Claim("ssh:root_refused"),
                Claim("system:root/no_password"),
                Claim("updates:brake_"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Technological,
        3,
        "Information access restriction",
        Standing::Implemented(Carrying {
            how: "Every unit runs confined with an exposure ceiling, files carry the modes and \
                owners the configuration states, services answer only on the networks declared, \
                and the journal is readable by root and adm alone.",
            decisions: &[Decision(139), Decision(309), Decision(229)],
            claims: &[
                Claim("hardening:confined/"),
                Claim("hardening:exposure/every_unit_held"),
                Claim("files:mode"),
                Claim("services:unreachable/"),
                Claim("journal:readable_by_adm"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Technological,
        4,
        "Access to source code",
        Standing::Organisational(Carrying {
            how: "atomos's own source is public and reproducible; the project's configuration \
                lives in the operator's repository and publishing from it is an owner's signed \
                act.",
            decisions: &[Decision(57), Decision(115)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Technological,
        5,
        "Secure authentication",
        Standing::Partial {
            carrying: Carrying {
                how: "SSH takes declared keys only, FIDO2 security keys where declared, host keys \
                    certified by the project's authority with revoked keys refused, and hybrid \
                    post-quantum key exchange.",
                decisions: &[Decision(229), Decision(268), Decision(60), Decision(66)],
                claims: &[
                    Claim("ssh:key/"),
                    Claim("ssh:security_key/"),
                    Claim("ssh:host_certified"),
                    Claim("ssh:hosts_revoked"),
                ],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "Password logins at the console, greeter and polkit through the login daemon are \
                not laid in any image.",
            closed_by: &[RoadmapRow("M6.29")],
        },
    ),
    row(
        Technological,
        6,
        "Capacity management",
        Standing::Partial {
            carrying: Carrying {
                how: "Each image's memory, processor, disk and port needs are derived and held at \
                    install and before an update; memory is bounded per service and the journal \
                    has reserved room.",
                decisions: &[Decision(99)],
                claims: &[
                    Claim("memory:upper"),
                    Claim("memory:services/guaranteed"),
                    Claim("storage:reserved/"),
                    Claim("updates:hardware"),
                ],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "Baselines and exhaustion forecasts are not built.",
            closed_by: &[RoadmapRow("M7.20")],
        },
    ),
    row(
        Technological,
        7,
        "Protection against malware",
        Standing::Partial {
            carrying: Carrying {
                how: "The system is a signed UKI with a dm-verity root under Secure Boot, kernel \
                    modules must be signed, no plugin or foreign program runs, and every process \
                    is checked for an AppArmor profile.",
                decisions: &[Decision(61), Decision(63), Decision(65), Decision(311)],
                claims: &[
                    Claim("hardening:modules/signed_only"),
                    Claim("hardening:modules/lockdown"),
                    Claim("hardening:apparmor/every_process_profiled"),
                    Claim("updates:hardware_secure_boot"),
                ],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "AppArmor is not enforcing on every image and some processes are debt rows \
                without a profile.",
            closed_by: &[RoadmapRow("M4.9")],
        },
    ),
    row(
        Technological,
        8,
        "Management of technical vulnerabilities",
        Standing::Partial {
            carrying: Carrying {
                how: "atomos scan matches an image's inventory against advisory feeds and exits \
                    non-zero on critical or exploited findings, and signed updates are written \
                    to the free slot and rolled back if not proven good.",
                decisions: &[
                    Decision(162),
                    Decision(147),
                    Decision(287),
                    Decision(67),
                    Decision(98),
                ],
                claims: &[Claim("updates:writer"), Claim("updates:blessed")],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "The one advisory step over every ecosystem in the image is not built.",
            closed_by: &[RoadmapRow("M4.82")],
        },
    ),
    row(
        Technological,
        9,
        "Configuration management",
        Standing::Partial {
            carrying: Carrying {
                how: "A machine is built from declared YAML with no implicit choice, read by \
                    atomos's own strict reader, every change a typed declaration, and its kernel \
                    command line held in the signed UKI.",
                decisions: &[Decision(100), Decision(126), Decision(275), Decision(102)],
                claims: &[
                    Claim("hardening:kernel/command_line"),
                    Claim("files:mode"),
                    Claim("identity:image_id"),
                ],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "Deviation of a running device from its planned state is not reported.",
            closed_by: &[RoadmapRow("M17.6")],
        },
    ),
    row(
        Technological,
        10,
        "Information deletion",
        Standing::Partial {
            carrying: Carrying {
                how: "The journal and other kept data are removed past their retention class's \
                    days, and the build cache drops what no root reaches.",
                decisions: &[Decision(160), Decision(295), Decision(91)],
                claims: &[Claim("journal:keep")],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "Personal detail is not yet kept apart from the journal for its shorter period.",
            closed_by: &[RoadmapRow("M7.69")],
        },
    ),
    row(
        Technological,
        11,
        "Data masking",
        Standing::Partial {
            carrying: Carrying {
                how: "A person's journal entries ship only from a warning up and personal detail \
                    has its own short retention; masking an application's data is the \
                    operator's.",
                decisions: &[Decision(122), Decision(160)],
                claims: &[],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "Personal detail is not separated from the journal.",
            closed_by: &[RoadmapRow("M7.69")],
        },
    ),
    row(
        Technological,
        12,
        "Data leakage prevention",
        Standing::Partial {
            carrying: Carrying {
                how: "Services reach nothing beyond the declared networks and ports, the machine \
                    asks no resolver but its own, everything leaving it is encrypted, and \
                    selections empty at lock.",
                decisions: &[Decision(309), Decision(303)],
                claims: &[
                    Claim("firewall:not_beyond/"),
                    Claim("dns:asks_nowhere_else"),
                    Claim("traffic:encrypted"),
                ],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "Egress rules per control group for outbound services are not built.",
            closed_by: &[RoadmapRow("M17.16")],
        },
    ),
    row(
        Technological,
        13,
        "Information backup",
        Standing::Partial {
            carrying: Carrying {
                how: "Each pool is snapshotted on its interval and a site's hub pulls raw \
                    (ciphertext) sends it can only append to, thins them and proves the newest \
                    restorable with the pool's key.",
                decisions: &[Decision(58), Decision(54)],
                claims: &[
                    Claim("backup:scheduled/"),
                    Claim("backup:raw_only/"),
                    Claim("backup:append_only/"),
                    Claim("backup:restorable/"),
                ],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "The hub's own service over mutual TLS, copies across sites and the external copy \
                are not built; pulls go over a forced-command SSH endpoint.",
            closed_by: &[RoadmapRow("M10.8")],
        },
    ),
    row(
        Technological,
        14,
        "Redundancy of information processing facilities",
        Standing::Partial {
            carrying: Carrying {
                how: "Every boot disk carries its own ESP and A/B slots, pools can be mirrored and \
                    are checked to be, and a router pair's DHCP failover is designed.",
                decisions: &[Decision(3), Decision(61), Decision(54)],
                claims: &[Claim("storage:integrity/")],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "A router pair is refused until atomos's own VRRP holds its addresses.",
            closed_by: &[RoadmapRow("M21.11")],
        },
    ),
    row(
        Technological,
        15,
        "Logging",
        Standing::Partial {
            carrying: Carrying {
                how: "Every program logs structured entries through one crate, the journal is kept \
                    for the security evidence's days on its own dataset, shipped over mutual \
                    TLS, and crash records are read into it.",
                decisions: &[
                    Decision(256),
                    Decision(295),
                    Decision(160),
                    Decision(122),
                    Decision(250),
                ],
                claims: &[
                    Claim("journal:keep"),
                    Claim("journal:kept"),
                    Claim("journal:dataset"),
                    Claim("health:crash_records_journalled"),
                ],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "The journal is not sealed.",
            closed_by: &[RoadmapRow("M4.123")],
        },
    ),
    row(
        Technological,
        16,
        "Monitoring activities",
        Standing::Partial {
            carrying: Carrying {
                how: "Machines watch sensors, disks, memory errors and the hardware watchdog, and \
                    ship their journal to the project's receivers.",
                decisions: &[Decision(122), Decision(250)],
                claims: &[
                    Claim("health:sensors_watched"),
                    Claim("health:disks_watched"),
                    Claim("health:memory_errors_watched"),
                    Claim("health:watchdog"),
                ],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "Alerts with thresholds derived from the configuration are not built.",
            closed_by: &[RoadmapRow("M7.7")],
        },
    ),
    row(
        Technological,
        17,
        "Clock synchronization",
        Standing::Implemented(Carrying {
            how: "atomos's own time service synchronises over NTS from several operators by \
                agreement, one unprivileged process steering the clock and never before the \
                build's epoch.",
            decisions: &[Decision(207), Decision(153)],
            claims: &[
                Claim("time:synchronised"),
                Claim("time:nts/"),
                Claim("time:steerer_alone"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Technological,
        18,
        "Use of privileged utility programs",
        Standing::Partial {
            carrying: Carrying {
                how: "Images carry no package tooling, unneeded kernel modules are not shipped, \
                    and helpers confine themselves with seccomp and Landlock at start.",
                decisions: &[Decision(139), Decision(64)],
                claims: &[
                    Claim("packages:tooling_absent"),
                    Claim("hardening:not_shipped/"),
                    Claim("hardening:confined/"),
                ],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "The one elevation path through atomos's authority is not built.",
            closed_by: &[RoadmapRow("M4.126")],
        },
    ),
    row(
        Technological,
        19,
        "Installation of software on operational systems",
        Standing::Implemented(Carrying {
            how: "Software reaches a machine only as a signed image written to the free slot by a \
                confined writer, with no package tooling, no plugins and no foreign programs in \
                the system.",
            decisions: &[Decision(67), Decision(98), Decision(311), Decision(61)],
            claims: &[
                Claim("packages:tooling_absent"),
                Claim("updates:writer"),
                Claim("updates:floor"),
                Claim("hardening:modules/signed_only"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Technological,
        20,
        "Networks security",
        Standing::Implemented(Carrying {
            how: "The firewall is written from the configuration and proved from its text, is up \
                before any network, drops forged and reputation-listed sources, and guards \
                exposed TCP with a SYN proxy and limits.",
            decisions: &[Decision(309), Decision(92), Decision(86)],
            claims: &[
                Claim("firewall:port/"),
                Claim("firewall:reverse_path/"),
                Claim("firewall:synproxy/"),
                Claim("firewall:unspoofed/"),
                Claim("firewall:before_the_network"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Technological,
        21,
        "Security of network services",
        Standing::Implemented(Carrying {
            how: "SSH offers only the standard's algorithms and is audited as a client sees it, \
                DNS validates and asks upstream over TLS, time uses NTS, and the firewall opens \
                only the ports its declared services derive.",
            decisions: &[Decision(66), Decision(207), Decision(268), Decision(89)],
            claims: &[
                Claim("ssh:policy"),
                Claim("ssh:audited/"),
                Claim("dns:validates"),
                Claim("dns:over_tls"),
                Claim("time:nts/"),
                Claim("firewall:port/"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Technological,
        22,
        "Segregation of networks",
        Standing::Implemented(Carrying {
            how: "Networks are isolated by the firewall's isolation matrix, proved before a \
                version exists, and VLAN-tagged where declared; services are reachable only \
                within the networks named.",
            decisions: &[Decision(309)],
            claims: &[
                Claim("networks:isolation/"),
                Claim("networks:vlan/"),
                Claim("firewall:within/"),
                Claim("firewall:not_beyond/"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Technological,
        23,
        "Web filtering",
        Standing::Implemented(Carrying {
            how: "The resolver refuses names on chosen DNS threat feeds by RPZ and the firewall \
                drops traffic to addresses on reputation lists, both ways, with every refusal \
                logged.",
            decisions: &[Decision(89), Decision(92)],
            claims: &[
                Claim("dns:threats/"),
                Claim("firewall:blocked/"),
                Claim("firewall:countries/"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Technological,
        24,
        "Use of cryptography",
        Standing::Partial {
            carrying: Carrying {
                how: "One crate holds the cryptography standard and every primitive on OpenSSL \
                    behind one boundary: hybrid post-quantum key exchange, pools encrypted where the \
                    project asks, the \
                    vault sealed to the TPM, and SSH held to the standard's lists.",
                decisions: &[
                    Decision(40),
                    Decision(74),
                    Decision(261),
                    Decision(66),
                    Decision(54),
                ],
                claims: &[
                    Claim("traffic:encrypted"),
                    Claim("storage:encrypted/"),
                    Claim("ssh:audited/"),
                    Claim("vault:sealed/tpm"),
                ],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "The composite post-quantum signature the standard requires is not built; \
                signatures are Ed25519 today.",
            closed_by: &[RoadmapRow("M4.16")],
        },
    ),
    row(
        Technological,
        25,
        "Secure development life cycle",
        Standing::Implemented(Carrying {
            how: "atomos is built in three test stages with full coverage at feature end, fuzzing \
                and mutation, requirements traced to tests, and a release signed only where two \
                independent builders agree.",
            decisions: &[
                Decision(59),
                Decision(259),
                Decision(279),
                Decision(115),
                Decision(200),
            ],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Technological,
        26,
        "Application security requirements",
        Standing::Implemented(Carrying {
            how: "Every test verifies a written requirement by identifier, and a project's own \
                tests state its applications' requirements as claims checked on the built \
                machine.",
            decisions: &[Decision(259), Decision(277)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Technological,
        27,
        "Secure system architecture and engineering principles",
        Standing::Implemented(Carrying {
            how: "One job and least privilege per program, every kernel call through one audited \
                crate, helpers that confine themselves, one build for every image, and no \
                plugins.",
            decisions: &[
                Decision(125),
                Decision(139),
                Decision(261),
                Decision(311),
                Decision(318),
            ],
            claims: &[
                Claim("hardening:confined/"),
                Claim("hardening:root_in_its_own_pids"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Technological,
        28,
        "Secure coding",
        Standing::Implemented(Carrying {
            how: "Unsafe code is forbidden except in named raw modules whose every SAFETY comment \
                names tested preconditions, parsers are fuzzed, and the standards run as hard \
                checks in the CI.",
            decisions: &[Decision(125), Decision(113), Decision(261), Decision(279)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Technological,
        29,
        "Security testing in development and acceptance",
        Standing::Partial {
            carrying: Carrying {
                how: "Each security claim carries a breaker proving its check fails when the \
                    property is broken, run on QEMU machines before release, beside fuzzing and \
                    mutation testing.",
                decisions: &[Decision(259), Decision(279), Decision(59)],
                claims: &[],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "The derived penetration test in atomos test is not built.",
            closed_by: &[RoadmapRow("M4.81")],
        },
    ),
    row(
        Technological,
        30,
        "Outsourced development",
        Standing::Organisational(Carrying {
            how: "Others' code enters atomos as a published dependency or as adopted code under \
                crates/ held to atomos's standards, never as a fork.",
            decisions: &[Decision(149), Decision(115)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Technological,
        31,
        "Separation of development, test and production environments",
        Standing::Implemented(Carrying {
            how: "Builds run in a sandbox with no network and no keys, test machines are signed \
                with a key of the run's own and never the db key, and tests run in a simulated \
                world, never on live machines.",
            decisions: &[Decision(56), Decision(62), Decision(59)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Technological,
        32,
        "Change management",
        Standing::Implemented(Carrying {
            how: "A change is a new image published by an owner's signature, staged to the free \
                slot, tried and marked good or rolled back, never below the minimum version \
                anchored in the TPM, under the velocity brake.",
            decisions: &[
                Decision(57),
                Decision(67),
                Decision(98),
                Decision(94),
                Decision(97),
            ],
            claims: &[
                Claim("updates:blessed"),
                Claim("updates:floor"),
                Claim("updates:recorded"),
                Claim("updates:brake_"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Technological,
        33,
        "Test information",
        Standing::Implemented(Carrying {
            how: "Tests run on synthetic test worlds with fixtures and keys of their own, so no \
                production data or production key enters a test.",
            decisions: &[Decision(59), Decision(62)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        Technological,
        34,
        "Protection of information systems during audit testing",
        Standing::Partial {
            carrying: Carrying {
                how: "Claims are checked in the simulation, and the hardware harness runs from \
                    /run for one run as a transient unit, never in an image; the diagnostics \
                    right gives a forced read-only report.",
                decisions: &[Decision(263), Decision(96)],
                claims: &[],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "An attested report read from devices in operation is not built.",
            closed_by: &[RoadmapRow("M17.17")],
        },
    ),
];

// Class: C.
const _: () = assert!(
    in_published_order(&ROWS),
    "Annex A's rows are not its controls in the published order"
);

#[cfg(test)]
mod tests {
    use super::{ROWS, row};
    use crate::Requirement;

    /// Verifies: REQ-COMPLIANCE-1. Technique: exhaustive (every row, built
    /// again at run time). Oracle: specification -- a row is its control,
    /// by theme, number and title, and its standing.
    ///
    /// Class: C.
    #[test]
    fn each_row_is_its_control_and_its_standing() {
        for each in ROWS {
            let Requirement::AnnexA(control) = each.requirement else {
                panic!("{each:?} among Annex A's rows");
            };
            assert_eq!(
                row(control.theme, control.number, control.title, each.standing),
                each
            );
        }
    }
}
