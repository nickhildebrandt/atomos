// SPDX-License-Identifier: Apache-2.0

//! The requirements of Grundschutz++ atomos carries, a row each, in the
//! catalogue's order, which `cargo xtask validate compliance` holds the rows
//! to (`super::held`): the technical requirements of its practices of
//! configuration (KONF), authorisation (BER), changes and tests (TEST),
//! detection (DET), architecture (ARCH), development (DEV), emergency
//! planning (NOT) and assets (ASST). A requirement of the catalogue with no
//! row here is one this part of the mapping has not taken up -- the
//! catalogue's organisational practices among them -- never one atomos
//! is said to carry.

use super::{each_once, requirement};
use crate::{Carrying, Claim, Decision, Requirement, RoadmapRow, Row, Standing};

/// The catalogue's requirement `requirement`, and how atomos stands to it.
const fn row(requirement: super::Requirement, standing: Standing) -> Row {
    Row {
        requirement: Requirement::Grundschutz(requirement),
        standing,
    }
}

/// The rows, in the catalogue's order.
pub const ROWS: &[Row] = &[
    row(
        requirement("ASST.2.3", "d55d7e49-436e-4783-9ad0-5f92619da743"),
        Standing::Partial {
            carrying: Carrying {
                how: "Every image has a CycloneDX bill listing each package and file with version, \
                    package URL, SHA-256 and origin, and atomos's programs with the crates they \
                    are built from.",
                decisions: &[Decision(46), Decision(119)],
                claims: &[],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "Licences are not yet recorded per component.",
            closed_by: &[RoadmapRow("M4.75")],
        },
    ),
    row(
        requirement("ASST.2.4", "ddd9f433-8d27-4ed5-9061-e77fc9564dbc"),
        Standing::Implemented(Carrying {
            how: "A CycloneDX 1.7 bill of materials is written beside every image from the build's \
                own record, the same for the same image, and held to the schema by atomos's own \
                checker.",
            decisions: &[Decision(46), Decision(119)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("ASST.7.1", "dd5c811a-37c3-450f-b391-029bbe503afa"),
        Standing::Implemented(Carrying {
            how: "An image holds only what its configuration names, so a service taken out of the \
                configuration is gone from the next version, and nothing can be installed beside \
                it.",
            decisions: &[Decision(64), Decision(300)],
            claims: &[Claim("packages:tooling_absent")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("ASST.7.2", "2574ffa3-fa96-4eed-8a9a-e67216d499d9"),
        Standing::Implemented(Carrying {
            how: "The project's retention block sets how long security evidence (the journal) is \
                kept, with sourced recommendations, and the backup block how long backups are \
                kept.",
            decisions: &[Decision(160), Decision(295)],
            claims: &[Claim("journal:keep")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("ASST.7.3", "7dc77e01-b62b-4e7f-bb4c-d9c67551d8fa"),
        Standing::Implemented(Carrying {
            how: "Journal archives past the security evidence's days are removed by atomos-time's \
                retention role, judged by the set clock, and backups past their keeping are \
                thinned on the hub.",
            decisions: &[Decision(160), Decision(295)],
            claims: &[Claim("journal:keep"), Claim("backup:thinned/")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("TEST.1.3", "85d5939d-b2e4-419f-9205-ad1e2a61cb7c"),
        Standing::Implemented(Carrying {
            how: "A machine changes only by a new version signed by an administrator holding full; \
                its image has no package tooling and SSH lets in only the named accounts.",
            decisions: &[Decision(67), Decision(96), Decision(98)],
            claims: &[Claim("updates:writer"), Claim("packages:tooling_absent")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("TEST.2.1", "4fb97f16-4d41-49cb-99fe-ff623b2a2874"),
        Standing::Implemented(Carrying {
            how: "Every image names its version, each publication is recorded per machine in the \
                project's ledger with signer, approvals and time, and the versions published are \
                kept beside the machine's keys.",
            decisions: &[Decision(97), Decision(98)],
            claims: &[Claim("identity:image_id")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("TEST.3.1", "2edf4a68-0d86-4da9-ada4-9939c2508f2c"),
        Standing::Organisational(Carrying {
            how: "Testing a new version before it is published is the operator's step; atomos \
                supplies the test that boots the image and asks every security claim.",
            decisions: &[Decision(59), Decision(277)],
            claims: &[Claim("tests:")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("TEST.3.1.1", "b7a747d3-cb11-46ce-8d0c-c57cc31d5ad5"),
        Standing::Implemented(Carrying {
            how: "Every run of atomos test keeps one record of each claim (id, machine, outcome, \
                reason, expected, found, evidence) and writes it as CTRF, JUnit or TAP, passed \
                or not.",
            decisions: &[Decision(277)],
            claims: &[Claim("tests:")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("TEST.3.1.2", "62e5ccc6-411b-45e0-8cd8-5a1d38f5ee7b"),
        Standing::Implemented(Carrying {
            how: "A build takes packages only from Debian's signed archive through the pinned lock \
                list, recipe sources only from verified releases, crates only from crates.io \
                under the dependency policy, and atomos loads no plugin or foreign module.",
            decisions: &[Decision(24), Decision(25), Decision(56), Decision(311)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("TEST.3.1.7", "32a4ff7c-ee41-4d31-8a1e-f15ea1373181"),
        Standing::Implemented(Carrying {
            how: "Once every claim holds, atomos test disturbs the machine (cables pulled, DHCP \
                and DNS gone, delay and loss, full disks, reset, reboot) and asks every claim \
                again; a second boot breaks each claim to show it can fail.",
            decisions: &[Decision(59)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("TEST.3.1.9", "5bd70855-3756-4f70-b5d5-98e5211cd1ed"),
        Standing::Partial {
            carrying: Carrying {
                how: "atomos's readers of untrusted input are fuzzed with committed corpora, \
                    around the clock on a server, and every seed is held to a time budget.",
                decisions: &[Decision(59), Decision(259)],
                claims: &[],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "Not every public reader has its fuzz target yet.",
            closed_by: &[RoadmapRow("M3.89")],
        },
    ),
    row(
        requirement("TEST.3.2", "15a34e7f-067f-4f27-92a8-4d32cce4dee6"),
        Standing::Implemented(Carrying {
            how: "atomos coverage show reports which declared ports a project's own tests reached; \
                atomos's own changes are held to full coverage at their feature stage.",
            decisions: &[Decision(59), Decision(259), Decision(277)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("TEST.4.1", "1aa8319f-93fb-4236-991a-d799ab69e0c2"),
        Standing::Implemented(Carrying {
            how: "A version is admitted to a machine only signed by an administrator holding full, \
                and validate and build stop at every held finding until it is acknowledged with \
                a reason.",
            decisions: &[Decision(67), Decision(96), Decision(154)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("TEST.4.1.1", "a0cd7536-0e8f-4658-99d4-c04f93dad878"),
        Standing::Partial {
            carrying: Carrying {
                how: "Each publication takes effect on the signature of one administrator who \
                    holds full, with no second administrator's approval by design (decision \
                    0418); the velocity brake counts every critical act in a signed ledger, \
                    blocks past its limits an administrator without full, and records and \
                    alarms an owner's burst to every other administrator.",
                decisions: &[Decision(97), Decision(418)],
                claims: &[Claim("updates:brake_")],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "The alarm reaches the other administrators only at their next atomos run until \
                alerts are delivered, and the updater still blocks an owner past a limit and \
                asks a second administrator's consent until decision 0418's removal is built.",
            closed_by: &[RoadmapRow("M4.56"), RoadmapRow("M9.29")],
        },
    ),
    row(
        requirement("TEST.4.1.2", "27cb8300-6019-432f-a688-82544667aca0"),
        Standing::Implemented(Carrying {
            how: "The very image that is published, the same UKI byte for byte, is booted by \
                atomos test on an emulated machine of the one machine type, with Secure Boot and \
                a TPM.",
            decisions: &[Decision(62), Decision(63), Decision(141)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("TEST.4.3", "aacff36a-50db-4403-9a46-34fa044a8a4d"),
        Standing::Implemented(Carrying {
            how: "The previous version stays in the other slot and starts by itself when the new \
                one fails its trial.",
            decisions: &[Decision(61), Decision(67), Decision(78)],
            claims: &[Claim("updates:blessed"), Claim("updates:checks_fall_back")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("TEST.5.2", "1a332c02-bbc6-49f5-a123-ad41532409ac"),
        Standing::Implemented(Carrying {
            how: "Versions are delivered over atomos's own mutual TLS 1.3 with hybrid ML-KEM key \
                agreement and no session resumption.",
            decisions: &[Decision(66), Decision(98)],
            claims: &[Claim("updates:receiver")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("TEST.5.4", "09606d16-376b-44be-b12e-35829f10d4e4"),
        Standing::Implemented(Carrying {
            how: "Every place a service keeps state has a claim that what it held is there after \
                the next boot, and atomos test resets and reboots the machine and asks every \
                claim again.",
            decisions: &[Decision(94)],
            claims: &[Claim("state:outlived")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("TEST.5.5", "3e647e0e-ec8e-4ca5-8474-c511b25e53af"),
        Standing::Implemented(Carrying {
            how: "atomos publish waits, hop by hop, until the machine runs the version proven and \
                marked good, and says when it fell back instead.",
            decisions: &[Decision(78), Decision(98)],
            claims: &[Claim("updates:blessed"), Claim("updates:floor")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("ARCH.2.1", "ec31da4c-f5bd-43f5-b94f-f0fb7a5e1a18"),
        Standing::Implemented(Carrying {
            how: "A router's networks are named segments, each its own interface or VLAN, closed \
                to one another unless the configuration opens a way, and clients within a \
                network are kept apart by default.",
            decisions: &[Decision(309)],
            claims: &[
                Claim("networks:vlan/"),
                Claim("networks:isolation/"),
                Claim("networks:served/"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("ARCH.2.2", "6ff2de76-4a01-42cc-a794-1a6ec9313f46"),
        Standing::Implemented(Carrying {
            how: "Traffic between segments passes only where the configuration opens a route or \
                port; every ordered pair of networks is proved from the ruleset's text and asked \
                on the running router.",
            decisions: &[Decision(309)],
            claims: &[
                Claim("firewall:within/"),
                Claim("firewall:not_beyond/"),
                Claim("firewall:port/"),
                Claim("networks:reached_apart/"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("ARCH.2.2.1", "56a54bba-30a4-478f-8464-bc5194cae49f"),
        Standing::Implemented(Carrying {
            how: "The internet reaches only the openings written for it, each limited per source \
                and optionally narrowed to countries, and every forwarding machine drops sources \
                on the Feodo Tracker and Spamhaus DROP lists both ways.",
            decisions: &[Decision(92), Decision(309)],
            claims: &[
                Claim("firewall:answers/"),
                Claim("firewall:countries/"),
                Claim("firewall:blocked/"),
                Claim("services:narrowed/"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("ARCH.2.4", "7b2381fe-9617-4b2a-a8da-7972b81a3909"),
        Standing::Organisational(Carrying {
            how: "The project's networks block declares every segment and uplink a machine runs or \
                joins; atomos validates, builds and claims from it.",
            decisions: &[Decision(100)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("ARCH.2.6", "f97736f7-f2c7-4366-a996-7e28512972de"),
        Standing::Implemented(Carrying {
            how: "The firewall's ruleset is proved from its text in validate, check and build (the \
                isolation matrix and the administrators' way in), and atomos test asks every \
                pair of networks on the booted router.",
            decisions: &[Decision(309)],
            claims: &[
                Claim("networks:reached_apart/"),
                Claim("firewall:not_beyond/"),
                Claim("firewall:within/"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("ARCH.4.1", "9ec9762e-c115-4e56-8b45-b88a872f47ce"),
        Standing::Partial {
            carrying: Carrying {
                how: "atomos's machines join a WLAN by WPA3-SAE with protected management frames \
                    and the passphrase from the vault, never from the image.",
                decisions: &[],
                claims: &[
                    Claim("networks:wifi_sae/"),
                    Claim("networks:wifi_secret_not_in_image/"),
                ],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "A router does not yet authenticate the systems on the segments it provides; \
                admission by 802.1X identity on its ports is not built.",
            closed_by: &[RoadmapRow("M5.72")],
        },
    ),
    row(
        requirement("ARCH.5.1.1", "b4977fc1-727c-41c8-a397-f84ba68fc11a"),
        Standing::Implemented(Carrying {
            how: "Vulnerable protocols are off: source routing and ICMP redirects are refused on \
                every interface, and protocol modules such as DCCP are not shipped.",
            decisions: &[],
            claims: &[
                Claim("hardening:redirects/"),
                Claim("hardening:not_shipped/"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("ARCH.5.1.2", "09d37d0c-fda7-4f38-9aa6-f8cbae7d878d"),
        Standing::Implemented(Carrying {
            how: "Spoofed and bogon sources are dropped before connection tracking on every \
                network and tunnel, martians are logged, and an XDP program judges DHCP in front \
                of the network stack.",
            decisions: &[Decision(86)],
            claims: &[
                Claim("firewall:unspoofed/"),
                Claim("firewall:reverse_path/"),
                Claim("firewall:bogons/"),
                Claim("ingress:verdicts"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("ARCH.5.1.3", "cc1cf52d-6be3-4e7d-a5c0-6ecce6c282b1"),
        Standing::Implemented(Carrying {
            how: "TCP floods are met by a SYN proxy on exposed ports, syncookies, handshake \
                thresholds derived from the connection table and per-source connection ceilings.",
            decisions: &[Decision(86)],
            claims: &[
                Claim("firewall:synproxy/"),
                Claim("firewall:handshake_thresholds"),
                Claim("firewall:ceiling/concurrent"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("ARCH.5.1.9", "4938a7c4-fdbb-4ca8-a33c-87d177d25f8b"),
        Standing::Implemented(Carrying {
            how: "The resolver refuses names that security threat feeds list, by response policy \
                zones that atomos-feeds fetches, bounds and keeps; every refusal is logged and \
                explained by atomos dns why.",
            decisions: &[Decision(89)],
            claims: &[Claim("dns:threats/")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("ARCH.5.1.10.1", "3eb3dc59-6fdb-41d2-80da-65490c0156d7"),
        Standing::Implemented(Carrying {
            how: "Known malicious destinations are blocked twice: by the resolver's threat-feed \
                zones and by firewall sets from Feodo Tracker and Spamhaus DROP on every \
                forwarding machine.",
            decisions: &[Decision(89), Decision(92)],
            claims: &[Claim("dns:threats/"), Claim("firewall:blocked/")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("ARCH.6.2", "1999335e-7d66-4dc5-8960-8115234e8e23"),
        Standing::Implemented(Carrying {
            how: "Links between sites run over WireGuard tunnels whose keys the build makes in the \
                vault, so nothing crosses the wide-area network in the clear.",
            decisions: &[Decision(40)],
            claims: &[
                Claim("wireguard:keyed/"),
                Claim("wireguard:up/"),
                Claim("traffic:encrypted"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("ARCH.8.1", "37f932b2-e132-4bf0-b8c3-eed73eadc680"),
        Standing::Partial {
            carrying: Carrying {
                how: "A router pair shares its DHCP leases through Kea's High Availability hook \
                    over mutual TLS, in hot standby.",
                decisions: &[Decision(128)],
                claims: &[],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "A pair is refused at build until atomos's own VRRP engine holds the shared \
                addresses, so no redundant router is delivered yet.",
            closed_by: &[RoadmapRow("M21.11"), RoadmapRow("M5.5")],
        },
    ),
    row(
        requirement("BER.2.2", "e83e80c1-6725-4812-82be-f86dce11d07e"),
        Standing::Implemented(Carrying {
            how: "Administrators are admitted only by an owner holding full, whose signature \
                covers the new key and appointment; the vault keeps an anchor of the list, so an \
                admission edited or put back by hand is refused.",
            decisions: &[Decision(57), Decision(96)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("BER.3.3", "6b065020-06dc-4be4-86f7-12371499a6c0"),
        Standing::Implemented(Carrying {
            how: "A machine's accounts are declared in the project and built into its signed \
                image, which carries no tool to add one, so only an administrator who publishes \
                a version changes them.",
            decisions: &[Decision(57), Decision(229)],
            claims: &[Claim("users:exists/"), Claim("packages:tooling_absent")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("BER.3.10", "c37f30d1-8fd7-4497-b3f1-07d8f54b717c"),
        Standing::Implemented(Carrying {
            how: "SSH allows three tries per connection, limits connections that have not logged \
                in and penalises sources that keep failing; no account takes a password.",
            decisions: &[],
            claims: &[Claim("ssh:policy")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("BER.3.18", "abdd8f32-ec02-491a-a39b-7b0b25a597ca"),
        Standing::Implemented(Carrying {
            how: "A recovery key, printed once and kept apart, is a recipient of the vault and can \
                give any approval of the velocity brake alone, for the case where no \
                administrator can act.",
            decisions: &[Decision(57), Decision(97)],
            claims: &[Claim("updates:recovery")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("BER.4.1", "0e1f4190-44ad-48f0-9504-781aef585ba0"),
        Standing::Partial {
            carrying: Carrying {
                how: "Five fixed rights, each scoped to the project, sites or machines, bound what \
                    an administrator may do, and every service runs under its own account with \
                    the least it needs.",
                decisions: &[Decision(96)],
                claims: &[Claim("hardening:exposure/every_unit_held")],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "The scoped rights rollout, enrol and lock are signed into the list but enforced \
                only once the Management Server's rollouts, enrolment and lock command exist.",
            closed_by: &[RoadmapRow("M18.43")],
        },
    ),
    row(
        requirement("BER.4.4.1", "4e815b01-7a59-4e8c-bbcc-e4998f342e68"),
        Standing::Implemented(Carrying {
            how: "Who may log in is compared with the configuration on the running machine: each \
                named account logs in with its key, every other account is refused, and each \
                account's groups are as declared.",
            decisions: &[],
            claims: &[
                Claim("ssh:allowed/"),
                Claim("ssh:denied/"),
                Claim("ssh:logs_in/"),
                Claim("users:group/"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("BER.5.3.1", "7dbede94-beea-430f-b058-3ff2f9f6b90c"),
        Standing::Implemented(Carrying {
            how: "A compromised host key is revoked with atomos ssh revoke into every image's \
                OpenSSH revocation list, and removing an administrator seals the vault under a \
                new key.",
            decisions: &[Decision(57), Decision(268)],
            claims: &[Claim("ssh:hosts_revoked")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("BER.5.4", "88946245-3ccb-4e9f-88f3-0b8c60e417e5"),
        Standing::Implemented(Carrying {
            how: "Authentication keys follow the cryptography standard: administrators' keys are \
                Ed25519 in encrypted PKCS#8, host keys Ed25519 with Ed25519 certificates, RSA \
                user keys below 3072 bits are refused, and push certificates are P-384.",
            decisions: &[Decision(60), Decision(74), Decision(268)],
            claims: &[Claim("ssh:policy"), Claim("ssh:host_key_ed25519")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("BER.5.6", "7e0edf55-22d6-42d8-973f-d3f8635a0913"),
        Standing::Implemented(Carrying {
            how: "No preconfigured means of authentication ships: no password, no snakeoil pair \
                and no private key in any image; host keys are made on each machine and every \
                other key per project.",
            decisions: &[Decision(229), Decision(268)],
            claims: &[
                Claim("hardening:no_snakeoil"),
                Claim("hardening:no_private_keys"),
                Claim("system:root/no_password"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("BER.5.9", "55b70084-f446-42af-908b-0f514a72f380"),
        Standing::Organisational(Carrying {
            how: "Administrators sign with a personal key under a passphrase, and SSH accepts \
                FIDO2 security keys with touch required; whether a hardware token is mandatory \
                is the operator's decision.",
            decisions: &[Decision(57), Decision(60)],
            claims: &[Claim("ssh:security_key/")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("BER.5.10", "8acf96e8-7266-4378-abd0-f718b2f641a6"),
        Standing::Implemented(Carrying {
            how: "Authorised SSH keys live in root's file per account, never in a home; sshd signs \
                through a host key held by a separate agent, and secrets reach units only as \
                credentials from the TPM-opened vault.",
            decisions: &[Decision(229), Decision(258)],
            claims: &[
                Claim("ssh:key/"),
                Claim("ssh:host_key_agent"),
                Claim("vault:sealed/tpm"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("BER.6.4", "af5ba77a-8d77-4a4f-8842-23ba9dedb829"),
        Standing::Partial {
            carrying: Carrying {
                how: "One password policy after NIST SP 800-63B-4 (15 characters, a list of \
                    compromised passwords, no composition rules or expiry) is built and judges \
                    administrators' key passphrases.",
                decisions: &[Decision(270)],
                claims: &[],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "No machine enforces the policy at login yet; machines take no passwords at all \
                today.",
            closed_by: &[RoadmapRow("M6.29")],
        },
    ),
    row(
        requirement("BER.7.1", "d9e08db0-484e-4cce-89de-2f29f1a52e4e"),
        Standing::Implemented(Carrying {
            how: "Keys are generated through atomos-cryptography over OpenSSL, with the algorithms \
                and lengths the policy fixes (Ed25519, P-384, X25519 with ML-KEM, RSA-4096 for \
                Secure Boot), from OpenSSL's random generator.",
            decisions: &[Decision(40), Decision(66), Decision(74)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("BER.7.10", "f9429a00-a0c2-434c-89d5-cb768d87a192"),
        Standing::Implemented(Carrying {
            how: "An administrator's key signs only until the day before it expires and is renewed \
                with atomos admin renew; host certificates last 365 days and push certificates \
                fifteen minutes.",
            decisions: &[Decision(57), Decision(98), Decision(268)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("BER.7.12", "4e4a2385-0cb0-4bb4-938f-a47b96b6f819"),
        Standing::Implemented(Carrying {
            how: "Public keys are trusted only through a chain atomos checks: the receiver's key \
                is pinned, admissions are signed by an owner, host keys certified by the \
                project's SSH authority, and Debian's release files verified against pinned \
                keys.",
            decisions: &[Decision(24), Decision(57), Decision(98), Decision(268)],
            claims: &[Claim("ssh:host_certified")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("BER.7.16", "38cae0e5-8758-426c-b02f-07e7d585c475"),
        Standing::Implemented(Carrying {
            how: "The project's SSH host authority certifies a machine's host key only after an \
                administrator vouched for its fingerprint (atomos ssh admit), for the machine's \
                names and 365 days, reissued in the last 30.",
            decisions: &[Decision(268)],
            claims: &[
                Claim("ssh:host_certified"),
                Claim("ssh:host_uncertified_refused"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("NOT.4.2", "a77c3a5e-44fc-482c-974a-e4d9dc7cd255"),
        Standing::Implemented(Carrying {
            how: "Every machine of a site with a hub snapshots each pool on the project's interval \
                and the hub pulls the snapshots as encrypted raw ZFS streams; the project's \
                backup block sets how often and how long.",
            decisions: &[Decision(54), Decision(58)],
            claims: &[
                Claim("backup:scheduled/"),
                Claim("backup:snapshotted/"),
                Claim("backup:endpoint"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("NOT.4.6", "ac46110b-7f7f-4111-b7e8-5abf648563b9"),
        Standing::Implemented(Carrying {
            how: "Backups lie on the site's hub, another machine, which holds no key and receives \
                under an account that can append but never roll back or destroy; the machine's \
                endpoint can send raw encrypted streams and nothing else.",
            decisions: &[Decision(58)],
            claims: &[Claim("backup:append_only/"), Claim("backup:raw_only/")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("NOT.4.7", "7c3570d6-8230-42ca-a79e-d198cc7e7744"),
        Standing::Implemented(Carrying {
            how: "Each backup is a snapshot named by its moment; the hub keeps them for the \
                project's keep period (90 days recommended) and thins by that policy, and the \
                machine keeps its own for two weeks.",
            decisions: &[Decision(58)],
            claims: &[Claim("backup:thinned/"), Claim("backup:moment/")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("NOT.4.8", "b443fd60-5e58-454b-8d57-baec8a876d22"),
        Standing::Implemented(Carrying {
            how: "Only raw sends of datasets encrypted with their own aes-256-gcm keys leave the \
                machine, so the hub and the wire see ciphertext alone.",
            decisions: &[Decision(54), Decision(58)],
            claims: &[Claim("backup:raw_only/")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("NOT.4.14", "895e5e39-01ca-4da0-86aa-d7c2594f7270"),
        Standing::Implemented(Carrying {
            how: "The restore is a documented command, atomos restore, which orders a pool's \
                backups of a moment into the machine's next image; the machine fetches, checks \
                and swaps them in and keeps what they replace until the restore is confirmed.",
            decisions: &[Decision(58)],
            claims: &[Claim("backup:restorable/")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("NOT.4.15", "09fe99af-64b5-478f-80c0-c4ea6f6d4561"),
        Standing::Implemented(Carrying {
            how: "Claims hold that the hub's newest backup of every dataset a machine sends, as \
                its last pull read its list, is no older than the interval and a day, and that \
                each pull ran to its end.",
            decisions: &[Decision(58)],
            claims: &[Claim("backup:current/")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("NOT.4.15.1", "77286239-41b4-49e0-86f7-1b64364d9759"),
        Standing::Partial {
            carrying: Carrying {
                how: "atomos test fetches each pool's newest backups back from the hub and reads \
                    every file with the pool's key, without touching what the machine runs on.",
                decisions: &[Decision(58)],
                claims: &[Claim("backup:restorable/"), Claim("backup:moment/")],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "The restore test of the real backups before every publish is not built.",
            closed_by: &[RoadmapRow("M10.23")],
        },
    ),
    row(
        requirement("DET.3.2", "f6a544f6-6e82-4b64-b8a0-f95999372673"),
        Standing::Implemented(Carrying {
            how: "Everything logs to the journal and nothing to loose files: firewall drops of \
                listed sources, DNS refusals, martian packets, SSH logins and update decisions \
                are journalled; administrators read all, a person only their own entries.",
            decisions: &[Decision(89), Decision(92), Decision(256)],
            claims: &[
                Claim("journal:no_log_files"),
                Claim("journal:kept"),
                Claim("journal:read_by_whom"),
                Claim("firewall:blocked/"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("DET.3.2.1", "c25354d3-ed8f-4bac-ad0c-f0641d1b7f84"),
        Standing::Implemented(Carrying {
            how: "sshd logs every login attempt, successful or not, at VERBOSE with the key's \
                fingerprint, and the update receiver journals each refused handshake with its \
                cause.",
            decisions: &[Decision(98)],
            claims: &[Claim("ssh:policy")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("DET.3.2.4", "f04839ae-7df6-4518-a726-994a329e910a"),
        Standing::Implemented(Carrying {
            how: "System errors reach the journal: a kernel panic is kept in the firmware's store \
                and read into the journal at the next start, ZFS events by zed, failing disks \
                and memory errors by the health checks.",
            decisions: &[Decision(250)],
            claims: &[
                Claim("health:crash_records_journalled"),
                Claim("storage:zed_said"),
                Claim("health:disks_healthy"),
                Claim("health:memory_errors_watched"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("DET.3.6", "a5c394cb-2eb8-4b5d-b842-cb5ee9314cf1"),
        Standing::Implemented(Carrying {
            how: "On a machine with a pool the journal is a dataset of its own on the first pool, \
                mounted noexec, with room reserved so that the rest of the pool filling up \
                cannot take it.",
            decisions: &[Decision(94)],
            claims: &[
                Claim("journal:dataset"),
                Claim("journal:noexec"),
                Claim("storage:reserved/"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("DET.3.7", "1cd947a7-70a2-41c9-b3fd-90f3ef75838c"),
        Standing::Partial {
            carrying: Carrying {
                how: "The journal can be shipped off the machine as it is written, over mutual TLS \
                    to the project's receiver, and atomos journal verify reports that it cannot \
                    give a verdict.",
                decisions: &[Decision(122)],
                claims: &[Claim("telemetry:given")],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "Journal files are neither sealed nor chained, so changes made on the machine are \
                not evident.",
            closed_by: &[RoadmapRow("M4.123")],
        },
    ),
    row(
        requirement("DET.3.9", "558dc6ab-ba8e-47bb-ba24-ddf09be49ec0"),
        Standing::Implemented(Carrying {
            how: "The journal is kept for the security evidence's days, judged by the clock as the \
                time service set it, and bounded by its reserved share of the pool; a retention \
                it cannot judge is warned about and fails a claim.",
            decisions: &[Decision(160), Decision(295)],
            claims: &[Claim("journal:keep"), Claim("storage:reserved/")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("DET.4.2", "d1691e68-55a6-4b71-8d55-08a10eaeb4a5"),
        Standing::Partial {
            carrying: Carrying {
                how: "Routers drop, log and count traffic from listed botnet and abuse sources, \
                    and the resolver refuses and logs listed names, each counted per list.",
                decisions: &[Decision(89), Decision(92)],
                claims: &[Claim("firewall:blocked/"), Claim("dns:threats/")],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "No intrusion detection watches traffic or hosts for signs of attack yet.",
            closed_by: &[RoadmapRow("M5.58")],
        },
    ),
    row(
        requirement("DET.4.4", "a71bbf22-4b3a-41d0-8ec8-6de7a9790040"),
        Standing::Partial {
            carrying: Carrying {
                how: "The velocity brake counts security-critical acts (publications, grants, \
                    removals, weakenings) per administrator and for the project in a chained \
                    ledger, alerts at half a limit and blocks at the limit, and every weakening \
                    of a standard must be acknowledged with a reason in the configuration.",
                decisions: &[Decision(97), Decision(154)],
                claims: &[Claim("updates:brake_")],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "The brake's ledger anchor and its executors beyond the machine's updater are \
                still being built.",
            closed_by: &[RoadmapRow("M4.56")],
        },
    ),
    row(
        requirement("DET.4.5", "b62a6065-5cb0-4697-805d-69cae061ae4c"),
        Standing::Implemented(Carrying {
            how: "ZFS checksums every block and each pool is scrubbed on a timer, repairing from a \
                mirror where there is one; the system partitions are checked block by block by \
                dm-verity, and backups are held to ZFS's MACs.",
            decisions: &[Decision(54), Decision(61)],
            claims: &[Claim("storage:integrity/"), Claim("backup:moment/")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("DET.4.10", "77b66ddb-2066-47f6-b6f7-b5b447287b59"),
        Standing::Implemented(Carrying {
            how: "A manipulated boot chain is caught: Secure Boot under the project's keys, a \
                signed PCR policy so that a changed chain cannot unseal the vault, atomos-init \
                refusing a changed command line, and dm-verity on every read.",
            decisions: &[Decision(61), Decision(65), Decision(102)],
            claims: &[
                Claim("vault:sealed/tpm"),
                Claim("hardening:kernel/command_line"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("DET.4.16", "7cfa26e7-7fe5-4a6a-999b-489c9785821e"),
        Standing::Partial {
            carrying: Carrying {
                how: "Every machine watches its disks by SMART, its memory controllers' error \
                    counters daily, temperatures and fans against their limits and each pool's \
                    room, and keeps a hardware watchdog.",
                decisions: &[],
                claims: &[
                    Claim("health:disks_watched"),
                    Claim("health:sensors_within_limits"),
                    Claim("health:memory_errors_watched"),
                    Claim("health:watchdog"),
                ],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "Utilisation is not yet collected, stored or alerted on centrally.",
            closed_by: &[RoadmapRow("M7.6")],
        },
    ),
    row(
        requirement("DET.5.2", "f7550d0a-cf51-4586-a4e8-0c3831a10a79"),
        Standing::Implemented(Carrying {
            how: "atomos scan records each finding with its package, source package, severity \
                (Debian's, else CVSS), KEV and EPSS marks, as a table or JSON, and exits 4 on a \
                critical or exploited finding and 3 where something was not assessed.",
            decisions: &[Decision(147), Decision(162), Decision(287)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("DET.5.3", "7f84ed26-e585-402f-bc0e-40904319cfc8"),
        Standing::Organisational(Carrying {
            how: "Scanning images and acting on the findings is the operator's procedure; atomos \
                supplies the scan and its verdicts.",
            decisions: &[Decision(147), Decision(162)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("DET.5.10.1", "681afb8d-1864-4d86-9e69-3ecd9c14fbb8"),
        Standing::Implemented(Carrying {
            how: "Machines take versions only from manifests signed by a listed administrator \
                holding full and pushed over mutual TLS; builds take packages only from signed \
                archive indexes pinned in the lock list.",
            decisions: &[Decision(24), Decision(25), Decision(67), Decision(98)],
            claims: &[Claim("updates:receiver")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("DET.5.10.2", "8eb6cebe-6ea5-4f78-a9b3-ce5a29f3bcc7"),
        Standing::Implemented(Carrying {
            how: "Before a byte is written, the writer checks the manifest's signature, its \
                machine, its version against the TPM's minimum and its 30 days of validity, then \
                holds each part to its SHA-256; dm-verity checks the slot at every read.",
            decisions: &[Decision(61), Decision(67), Decision(78)],
            claims: &[Claim("updates:writer"), Claim("updates:floor")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("KONF.1.5", "195fff6c-f5c2-466c-8a28-81b3167dad8d"),
        Standing::Implemented(Carrying {
            how: "The configuration holds no secret, only references into the project's vault, \
                which is encrypted to every administrator holding full and to the recovery key; \
                each machine carries its own vault encrypted and opened at boot by its TPM, and \
                claims hold that no secret or private key stands in the image.",
            decisions: &[Decision(33), Decision(57), Decision(60), Decision(258)],
            claims: &[
                Claim("networks:secret_from_vault/"),
                Claim("networks:wifi_secret_not_in_image/"),
                Claim("networks:pppoe_secret_not_in_image/"),
                Claim("hardening:no_private_keys"),
                Claim("vault:holds/"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("KONF.2.1", "8bd05aba-b395-43cf-a38e-f4e8656df7c4"),
        Standing::Implemented(Carrying {
            how: "Each machine's base configuration is written down in the project's YAML files, \
                which validate reads with atomos's own strict reader and refuses where a choice \
                is missing; the build writes the image from them alone and a reference project \
                documents every field.",
            decisions: &[Decision(100), Decision(126), Decision(154)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("KONF.2.2", "e4570c64-4790-4a5c-95e4-4c168d447566"),
        Standing::Implemented(Carrying {
            how: "One crate holds the cryptography standard as data (TLS 1.3, hybrid ML-KEM key \
                agreement, Ed25519, P-384 and ML-DSA-87 signatures, AES-GCM) and every component \
                atomos configures takes its parameters from it; SSH, DNS over TLS and NTS are \
                held to it on the running machine.",
            decisions: &[Decision(40), Decision(66), Decision(74), Decision(261)],
            claims: &[
                Claim("ssh:policy"),
                Claim("ssh:audited/"),
                Claim("system:openssl-policy"),
                Claim("time:nts_audited/"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("KONF.2.3", "14a61781-67a3-41c7-9f73-89d5809ea2b0"),
        Standing::Implemented(Carrying {
            how: "No image ships a default credential: accounts log in by key only and have no \
                password, root has none, keys and certificates are generated per project or per \
                machine (SSH host keys at the machine's first boot), and no snakeoil pair or \
                private key is in the image.",
            decisions: &[Decision(229), Decision(268)],
            claims: &[
                Claim("system:root/no_password"),
                Claim("users:no_password/"),
                Claim("hardening:no_snakeoil"),
                Claim("hardening:no_private_keys"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("KONF.2.4", "24c072af-d71b-4d57-8b8f-119194e5cb8a"),
        Standing::Implemented(Carrying {
            how: "An image carries only what its configuration names: the package tooling is taken \
                out, Debian's periodic jobs are off, kernel modules nothing needs are neither \
                shipped nor loadable, and every unit a package enabled stays disabled unless a \
                module runs it.",
            decisions: &[Decision(64), Decision(300)],
            claims: &[
                Claim("packages:tooling_absent"),
                Claim("hardening:not_periodic/"),
                Claim("hardening:modules/blocked"),
                Claim("hardening:not_shipped/"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("KONF.2.4.2", "35875b35-0c23-473e-b1d6-1741c315dc88"),
        Standing::Implemented(Carrying {
            how: "A machine reaches only services its configuration or atomos's stated standard \
                names (no implicit choices): the journal is shipped only where telemetry names a \
                receiver, the machine asks only its declared resolvers, and a capture of every \
                frame in atomos test fails on any flow that is not declared or listed as exempt.",
            decisions: &[Decision(100), Decision(122)],
            claims: &[
                Claim("dns:asks_nowhere_else"),
                Claim("traffic:encrypted"),
                Claim("telemetry:given"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("KONF.2.5", "a37d5c17-d296-4810-ac13-4a15e7b40e97"),
        Standing::Implemented(Carrying {
            how: "Every declaration yields claims that atomos test asks of the booted image from \
                inside and from every network, and breaks once each to prove it can fail; on the \
                running machine dm-verity holds every block of the system to the root hash on \
                the signed command line.",
            decisions: &[Decision(59), Decision(61), Decision(277)],
            claims: &[
                Claim("updates:slot"),
                Claim("identity:image_id"),
                Claim("hardening:kernel/command_line"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("KONF.2.9", "8d460d82-f7db-42c5-b213-625df4381ff3"),
        Standing::Implemented(Carrying {
            how: "Every machine boots by UEFI with Secure Boot under the project's own keys: \
                atomos signs the UKI, which carries the kernel command line and a signed PCR \
                policy, atomos-init stops a boot whose command line differs, and the root is \
                read through dm-verity.",
            decisions: &[
                Decision(37),
                Decision(61),
                Decision(63),
                Decision(65),
                Decision(102),
            ],
            claims: &[
                Claim("hardening:kernel/command_line"),
                Claim("vault:sealed/tpm"),
                Claim("updates:slot"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("KONF.3.1", "5c63c101-f2d6-479c-963c-0280bd2fb8a7"),
        Standing::Implemented(Carrying {
            how: "TPM 2.0 is required on every machine (a vTPM for a virtual one): the vault's \
                passphrase is sealed to the signed PCR policy and to PCR 7 and 12, the SSH host \
                key is sealed, and an NV counter holds the minimum version.",
            decisions: &[Decision(63), Decision(65), Decision(78), Decision(258)],
            claims: &[
                Claim("vault:sealed/tpm"),
                Claim("ssh:host_key_sealed"),
                Claim("updates:floor"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("KONF.3.2", "e760f62d-1c68-4665-b07b-5b2846550d59"),
        Standing::Partial {
            carrying: Carrying {
                how: "A pool can be encrypted with ZFS's aes-256-gcm under a key derived from the \
                    vault, loaded as a credential and written nowhere, and the backup only ever \
                    sends encrypted datasets.",
                decisions: &[Decision(54)],
                claims: &[
                    Claim("storage:encrypted/"),
                    Claim("storage:key_not_on_disk/"),
                    Claim("storage:early_encrypted/"),
                ],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "Pool encryption is off unless the configuration asks for it; encryption by \
                default once the vault opens by itself at boot is still open.",
            closed_by: &[RoadmapRow("M8.4")],
        },
    ),
    row(
        requirement("KONF.3.7", "e699dfd7-ecc7-4ca6-bce8-3cd1ba44804d"),
        Standing::Partial {
            carrying: Carrying {
                how: "No person is granted a graphics card's primary node, FireWire and other \
                    unneeded bus and filesystem drivers are not shipped, and the hold of new USB \
                    devices and interfaces at a locked machine is decided and partly built.",
                decisions: &[Decision(293), Decision(310)],
                claims: &[
                    Claim("hardening:graphics_device/cards_for_no_person"),
                    Claim("hardening:not_shipped/"),
                ],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "The hold of new USB devices is switched on in no shipped image yet, so newly \
                attached devices are not restricted.",
            closed_by: &[RoadmapRow("M4.98")],
        },
    ),
    row(
        requirement("KONF.3.8", "54314ee4-e904-4ae2-b348-7460f6ebb338"),
        Standing::Implemented(Carrying {
            how: "No image ships an automounter; a UDF medium is mounted read-only and only by a \
                person's act in an unlocked session, and exotic filesystems such as HFS and HFS+ \
                stay blocked.",
            decisions: &[Decision(203)],
            claims: &[
                Claim("hardening:filesystems/udf_read_only"),
                Claim("hardening:filesystems/udisks_udf_read_only"),
                Claim("hardening:modules/blocked"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("KONF.4.1.1", "6089e247-2518-4c90-b991-df8cbb24585f"),
        Standing::Implemented(Carrying {
            how: "SSH forwards nothing: agent, TCP, stream-local and X11 forwarding, tunnels and \
                the client's environment are refused, held by sshd's own reading of its policy \
                on the running machine.",
            decisions: &[],
            claims: &[Claim("ssh:policy")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("KONF.4.2", "490400dc-4769-4127-9869-720a3ce1585c"),
        Standing::Implemented(Carrying {
            how: "A machine asks only the resolvers its configuration names, or its own resolver, \
                never one a network hands out unasked, and its resolver forwards only to the \
                declared upstreams.",
            decisions: &[Decision(100)],
            claims: &[
                Claim("dns:asks_nowhere_else"),
                Claim("dns:upstream/"),
                Claim("dns:the_machine_asks_itself"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("KONF.4.2.1", "ccb6bfb1-1b49-4d03-9705-2d05bca018b5"),
        Standing::Partial {
            carrying: Carrying {
                how: "A resolver atomos runs asks its upstreams over DNS over TLS 1.3 alone, under \
                    a name it proves.",
                decisions: &[],
                claims: &[
                    Claim("dns:over_tls"),
                    Claim("system:openssl-policy"),
                    Claim("traffic:encrypted"),
                ],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "A machine without a resolver of its own still asks the project router's or a \
                joined network's resolver in plain DNS, each a dated debt.",
            closed_by: &[RoadmapRow("M5.132"), RoadmapRow("M3.196")],
        },
    ),
    row(
        requirement("KONF.4.3", "6fa4659a-8472-4d26-9f3b-a3edfa412a8c"),
        Standing::Implemented(Carrying {
            how: "Remote administration is authenticated by keys alone: SSH accepts public keys \
                (FIDO2 keys with touch) for the named accounts and presents a host certificate \
                of the project's SSH authority, and an update push is admitted only with a \
                short-lived certificate issued by a listed administrator's key.",
            decisions: &[Decision(98), Decision(229), Decision(268)],
            claims: &[
                Claim("ssh:policy"),
                Claim("ssh:root_by_key_only"),
                Claim("ssh:host_certified"),
                Claim("updates:receiver"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("KONF.4.4", "2e782e35-d708-49c3-b022-76616ae204be"),
        Standing::Implemented(Carrying {
            how: "SSH answers only on the networks the configuration names and lets in only the \
                named accounts, forwarding nothing; the update receiver answers only on the \
                networks updates.reachable_from names, never by default on one the internet \
                reaches into or one for guests.",
            decisions: &[Decision(98), Decision(229)],
            claims: &[
                Claim("ssh:reachable/"),
                Claim("ssh:unreachable/"),
                Claim("ssh:allowed/"),
                Claim("ssh:denied/"),
                Claim("updates:by_stick_alone"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("KONF.4.5", "92eee157-2b9b-4a80-8f17-4b124590d72f"),
        Standing::Implemented(Carrying {
            how: "The clock is set only from authenticated sources: atomos-time speaks NTPv4 over \
                NTS to the routers of its networks and to PTB, Netnod and TimeNL by default (or \
                time.servers), counts agreement per operator, and only the steerer holds \
                CAP_SYS_TIME.",
            decisions: &[Decision(153), Decision(207)],
            claims: &[
                Claim("time:nts/"),
                Claim("time:nts_audited/"),
                Claim("time:steerer_alone"),
                Claim("time:synchronised"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("KONF.4.6", "21b26dd1-6d7a-4187-be8c-cac4bf2412c2"),
        Standing::Implemented(Carrying {
            how: "An update is written into the free slot and started on trial; boot counting \
                marks it good only when the boot completes, otherwise the machine starts the \
                previous version by itself, and the TPM-held minimum version refuses older \
                images.",
            decisions: &[Decision(61), Decision(67), Decision(78), Decision(94)],
            claims: &[
                Claim("updates:blessed"),
                Claim("updates:checks_fall_back"),
                Claim("updates:floor"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("KONF.5.1", "cc0d5002-8ef3-434c-b19f-15f0f226a6cb"),
        Standing::Implemented(Carrying {
            how: "No account can be entered by password: SSH takes keys alone for the named \
                accounts with PAM's account checks, root has no password, and sources that fail \
                are penalised.",
            decisions: &[Decision(229)],
            claims: &[
                Claim("ssh:policy"),
                Claim("system:root/no_password"),
                Claim("users:no_password/"),
                Claim("ssh:logs_in/"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("KONF.6.1", "cc6a9a9d-cb65-4e22-aad5-d93f73e522b8"),
        Standing::Partial {
            carrying: Carrying {
                how: "Every service runs under a systemd confinement with an exposure ceiling \
                    derived for it (its own or a dynamic account, namespaces, capabilities, \
                    system call filters), claimed on the running machine together with \
                    AppArmor's labels.",
                decisions: &[Decision(139)],
                claims: &[
                    Claim("hardening:confined/"),
                    Claim("services:confined/"),
                    Claim("hardening:exposure/every_unit_held"),
                    Claim("hardening:apparmor/every_process_profiled"),
                ],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "Some of atomos's own units still run under the baseline without a measured \
                ceiling, and most services have no AppArmor profile yet (named debt rows).",
            closed_by: &[RoadmapRow("M4.116"), RoadmapRow("M4.9")],
        },
    ),
    row(
        requirement("KONF.6.4", "f129ae20-1423-4df0-a735-db8365592cd1"),
        Standing::Implemented(Carrying {
            how: "Privileged kernel functions are closed on every image: integrity lockdown, \
                signed modules only, kexec, unprivileged BPF and userfaultfd off, ptrace \
                restricted, SysRq off, kernel pointers and the kernel log hidden, perf events \
                paranoid.",
            decisions: &[Decision(102)],
            claims: &[
                Claim("hardening:modules/lockdown"),
                Claim("hardening:modules/signed_only"),
                Claim("hardening:kernel/command_line"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("KONF.7.9", "6bb8fed8-6745-4b58-81cb-ddff66da28d9"),
        Standing::Implemented(Carrying {
            how: "Nothing can be installed on a running machine: the system is a read-only image \
                checked by dm-verity, apt, dpkg and debconf are taken out, and atomos runs no \
                foreign installer or plugin; software changes only by a new signed image.",
            decisions: &[Decision(61), Decision(311)],
            claims: &[Claim("packages:tooling_absent"), Claim("updates:slot")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("KONF.7.10", "02df7412-74de-45a2-abfd-aa8cf94ff93d"),
        Standing::Partial {
            carrying: Carrying {
                how: "The system's programs come only from the signed, read-only image, and the \
                    journal's, the runtime vault's and the kept state's datasets are mounted \
                    noexec.",
                decisions: &[Decision(61), Decision(94)],
                claims: &[Claim("journal:noexec")],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "Other writable places (homes, a service's own datasets, the writable layer) can \
                still hold and run programs, and no allow-list decides what may execute.",
            closed_by: &[RoadmapRow("M4.203")],
        },
    ),
    row(
        requirement("KONF.7.13", "0d1bb274-a8e2-4fdb-a94e-25dd0565fab1"),
        Standing::Implemented(Carrying {
            how: "Each unit carries a system call filter in its confinement, and the desktop's \
                helpers install a seccomp list of their own traced from their use; the layers \
                are claimed on the running machine.",
            decisions: &[Decision(139)],
            claims: &[
                Claim("hardening:confinement/"),
                Claim("hardening:confined/"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("KONF.7.14", "276b2d5d-5317-4cc6-b106-c65c764da6f6"),
        Standing::Implemented(Carrying {
            how: "The kernel loads only signed modules (module.sig_enforce=1 under integrity \
                lockdown); atomos builds the ZFS module and signs it with each release's \
                ephemeral key, and blocked modules are refused by name.",
            decisions: &[Decision(54), Decision(300)],
            claims: &[
                Claim("hardening:modules/signed_only"),
                Claim("hardening:modules/lockdown"),
                Claim("hardening:modules/blocked"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("KONF.7.15", "73cfb678-122c-4bca-a8b0-70673e70d285"),
        Standing::Implemented(Carrying {
            how: "Every machine runs an nftables ruleset closed by default and opened only at \
                named points per network and port; the ruleset is proved from its text against \
                the isolation matrix before a version exists and claimed on the running machine.",
            decisions: &[Decision(86), Decision(92), Decision(309)],
            claims: &[
                Claim("firewall:before_the_network"),
                Claim("firewall:answers/"),
                Claim("firewall:port/"),
                Claim("firewall:not_beyond/"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("KONF.7.16", "6056a588-6f3c-402e-a0ac-f1f169030659"),
        Standing::Implemented(Carrying {
            how: "About thirty kernel settings and command-line words harden every image (address \
                randomisation, no redirects or source routes, protected links and FIFOs, no \
                32-bit programs, memory wiped on allocation and free, unmerged slab caches, a \
                strict IOMMU), each read back from the running kernel.",
            decisions: &[Decision(102)],
            claims: &[Claim("hardening:kernel/"), Claim("hardening:redirects/")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("KONF.8.1", "b26ab0d5-9daf-41e8-9b93-b8cfc58a2c4c"),
        Standing::Partial {
            carrying: Carrying {
                how: "Each build compares the lock list with the archive and records the finding \
                    lock-behind-archive when security updates were published since, and atomos \
                    scan matches an image's bill of materials against Debian's tracker, OSV and \
                    KEV.",
                decisions: &[Decision(147), Decision(162), Decision(287)],
                claims: &[],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "The daily job that checks the archive and raises the lock list by itself is not \
                built.",
            closed_by: &[RoadmapRow("M15.22")],
        },
    ),
    row(
        requirement("KONF.8.1.1", "9a9b1174-5e40-49a5-8c4b-599c394a8de7"),
        Standing::Partial {
            carrying: Carrying {
                how: "A pushed version is written by the machine itself into its free slot, \
                    started on trial and kept only if healthy, so installing an update needs \
                    nobody at the machine.",
                decisions: &[Decision(67), Decision(98)],
                claims: &[Claim("updates:writer"), Claim("updates:blessed")],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "Raising and publishing security updates automatically (the daily raise and the \
                scoped machine key) is not built; an administrator publishes each version.",
            closed_by: &[RoadmapRow("M15.22"), RoadmapRow("M18.30")],
        },
    ),
    row(
        requirement("KONF.11.1.2", "7bf1392f-5c43-43da-bb36-498b8a678e28"),
        Standing::Implemented(Carrying {
            how: "atomos authenticates the far end before data flows: publish pins each receiver's \
                key, the receiver admits only certificates its administrators issued, SSH \
                clients check host certificates and the revocation list, and DNS over TLS and \
                NTS check their servers' certificates.",
            decisions: &[Decision(98), Decision(207), Decision(268)],
            claims: &[
                Claim("ssh:host_uncertified_refused"),
                Claim("ssh:hosts_revoked"),
                Claim("dns:over_tls"),
                Claim("time:nts/"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("KONF.11.7", "e9c7f783-cc8f-499c-b556-8748f9420459"),
        Standing::Implemented(Carrying {
            how: "A declared service answers only on its ports from the networks it names and from \
                no other, and every other port is closed by the firewall.",
            decisions: &[Decision(309)],
            claims: &[
                Claim("services:reachable/"),
                Claim("services:unreachable/"),
                Claim("firewall:port/"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("KONF.12.14", "d3856d40-5869-4b06-812b-4cc966f96d80"),
        Standing::Implemented(Carrying {
            how: "The resolver validates DNSSEC and refuses forged answers and answers that rebind \
                a name to a private address; turning validation off is a written choice that the \
                build warns about.",
            decisions: &[Decision(100)],
            claims: &[
                Claim("dns:validates"),
                Claim("dns:refuses_forgeries"),
                Claim("dns:refuses_rebinding"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("KONF.14.1", "99806244-514d-43e2-be34-4ac7ab0517ad"),
        Standing::Implemented(Carrying {
            how: "What a machine sends leaves encrypted or authenticated (TLS 1.3 with hybrid \
                ML-KEM, SSH, WireGuard, NTS); a capture of every frame in atomos test fails on \
                any flow that is neither encrypted nor a listed link-layer or exempt protocol.",
            decisions: &[Decision(66), Decision(74), Decision(261)],
            claims: &[Claim("traffic:encrypted")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("KONF.14.1.1", "b73c400e-b4f8-494c-ac02-619258f77a2d"),
        Standing::Partial {
            carrying: Carrying {
                how: "Weak methods are refused: SSH offers only AEAD ciphers and hybrid key \
                    exchange, PPPoE refuses MS-CHAP and EAP and PAP unless acknowledged, and \
                    every TLS client takes TLS 1.3 or ECDHE in TLS 1.2 alone.",
                decisions: &[Decision(66), Decision(145)],
                claims: &[
                    Claim("ssh:policy"),
                    Claim("networks:pppoe_weak_methods_refused/"),
                    Claim("traffic:encrypted"),
                ],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "Plain DNS to the project router's or a joined network's resolver remains as \
                dated debts.",
            closed_by: &[RoadmapRow("M5.132"), RoadmapRow("M3.196")],
        },
    ),
    row(
        requirement("KONF.15.3", "51947077-3600-48fc-83b0-5d5ff343d706"),
        Standing::Implemented(Carrying {
            how: "Every opening carries a per-source limit and connection ceilings, counted on \
                what the source's address proved -- a TCP connection once its handshake \
                completed, a WireGuard handshake on WireGuard's answers once it has answered the \
                address -- so that nobody spends another's ceiling in its name; exposed TCP \
                services sit behind a SYN proxy, the connection table is sized to the machine, \
                XDP holds DHCP to budgets per port and MAC, and sshd limits connections that \
                have not logged in.",
            decisions: &[Decision(86), Decision(92)],
            claims: &[
                Claim("firewall:limit/"),
                Claim("firewall:proven/"),
                Claim("firewall:ceiling/concurrent"),
                Claim("firewall:synproxy/"),
                Claim("firewall:connection_table"),
                Claim("ingress:verdicts"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("DEV.2.3", "88b87ec7-be5f-4740-a226-6b23994f86b4"),
        Standing::Implemented(Carrying {
            how: "Each program atomos ships runs under its own account with the least it needs: \
                the update receiver with no capability and no network beyond its connection, the \
                writer with no network, the time steerer with CAP_SYS_TIME alone.",
            decisions: &[Decision(98), Decision(139), Decision(207)],
            claims: &[
                Claim("updates:receiver"),
                Claim("time:steerer_alone"),
                Claim("hardening:exposure/every_unit_held"),
            ],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("DEV.2.6", "65ec8cf9-f2aa-4eb5-85a6-914c3da3e148"),
        Standing::Implemented(Carrying {
            how: "atomos is written in Rust with unsafe code confined to named raw modules whose \
                preconditions are tested, and every reader of untrusted input is bounded and \
                fuzzed.",
            decisions: &[Decision(125), Decision(259)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("DEV.3.1", "2eeb41fa-2354-4ea3-a641-c7e5a33a3087"),
        Standing::Implemented(Carrying {
            how: "Updates resist replay: a manifest must be newer than the running version and the \
                TPM's minimum, valid for 30 days and for this machine, and push certificates \
                live fifteen minutes for one use over TLS without resumption.",
            decisions: &[Decision(67), Decision(78), Decision(98)],
            claims: &[Claim("updates:floor")],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("DEV.3.3", "2b3f6962-b23f-4698-984e-f5b942ab2fdd"),
        Standing::Implemented(Carrying {
            how: "Errors name the file, line and missing name but never the file's text, and no \
                secret is ever printed.",
            decisions: &[Decision(18), Decision(156)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("DEV.4.2", "54b5a504-5b17-4fea-8514-079d99eb0102"),
        Standing::Implemented(Carrying {
            how: "Crates come only from crates.io, unknown registries and Git sources are refused \
                by cargo-deny, adopted code lives under crates/ and is watched upstream, and \
                packages come only from verified archives.",
            decisions: &[Decision(24), Decision(125), Decision(149)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("DEV.4.4", "62b75210-9470-456f-a191-9bbe48da5313"),
        Standing::Implemented(Carrying {
            how: "External artefacts are checked before use: Debian's signed release files by \
                atomos's own verifier, each package by the signed index's SHA-256, recipe \
                sources by their releases' signatures, crates by the lock file's checksums.",
            decisions: &[Decision(24), Decision(25)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("DEV.4.5", "3d451248-af76-44a4-87b9-8a86cdff4c28"),
        Standing::Implemented(Carrying {
            how: "Known vulnerabilities in dependencies fail the pipeline: cargo-deny's \
                advisories, an advisory against an adopted crate's upstream, and atomos scan for \
                what an image contains.",
            decisions: &[Decision(125), Decision(162)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("DEV.4.6", "615f77e2-9734-4778-ba5a-95a6b80a92d9"),
        Standing::Implemented(Carrying {
            how: "atomos's programs are built with overflow checks in release and no unsafe code \
                outside raw modules; components atomos compiles take the OpenSSF hardening flags \
                (FORTIFY_SOURCE=3, stack protector, CET, full RELRO, BIND_NOW), read back from \
                each ELF.",
            decisions: &[Decision(300)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("DEV.4.7", "973bc793-3acb-4d77-9b7e-9599090c3779"),
        Standing::Partial {
            carrying: Carrying {
                how: "A release is built by two independent builders from the same commit and lock \
                    list and signed only where both made the same bytes, each with an in-toto \
                    provenance statement.",
                decisions: &[Decision(115)],
                claims: &[],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "The release lane is built but not yet deployed, and no release has been signed \
                this way.",
            closed_by: &[RoadmapRow("M2.14")],
        },
    ),
    row(
        requirement("DEV.4.9", "fa1f8609-00d9-4d70-84cb-b3616efea279"),
        Standing::Implemented(Carrying {
            how: "Every default is the safest setting: hardening is not switchable, the \
                configuration has no implicit choices, and a weaker setting must be written and \
                acknowledged with a reason.",
            decisions: &[Decision(100), Decision(154)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("DEV.4.11", "080fdbcd-0a91-4374-9d1a-c7a1eb078e97"),
        Standing::Implemented(Carrying {
            how: "Every change passes three test stages (commit checks, the block's tests at full \
                coverage, the release tier on virtual machines), each test traced to a written \
                requirement.",
            decisions: &[Decision(59), Decision(259), Decision(279)],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    ),
    row(
        requirement("DEV.5.3", "878e31fd-614f-4034-8d96-2604e4ed6b92"),
        Standing::Partial {
            carrying: Carrying {
                how: "The release documentation says how to check a release: SHA256SUMS signed by \
                    an Ed25519 and an ML-DSA-87 release key whose public halves are in the \
                    repository, with INSTALL.txt giving each command.",
                decisions: &[Decision(115)],
                claims: &[],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "No signed release is published yet.",
            closed_by: &[RoadmapRow("M2.14")],
        },
    ),
    row(
        requirement("DEV.6.1", "f89b3d65-b38d-4269-80a1-2d5c6b8a9ad9"),
        Standing::Partial {
            carrying: Carrying {
                how: "A release is signed only after every stage of the release tier passed and \
                    the independent rebuild agreed.",
                decisions: &[Decision(59), Decision(115)],
                claims: &[],
                rules: &[],
                code: &[],
                tests: &[],
            },
            gap: "The release lane is not yet deployed, so no release has been authorised this \
                way.",
            closed_by: &[RoadmapRow("M2.14")],
        },
    ),
];

// Class: C.
const _: () = assert!(
    each_once(ROWS),
    "a requirement of Grundschutz++ is in two rows"
);

#[cfg(test)]
mod tests {
    use super::{ROWS, row};
    use crate::Requirement;

    /// Verifies: REQ-COMPLIANCE-3. Technique: exhaustive (every row, built
    /// again at run time). Oracle: specification -- a row is its
    /// requirement of the pinned catalogue and its standing.
    ///
    /// Class: C.
    #[test]
    fn each_row_is_its_requirement_and_its_standing() {
        for each in ROWS {
            let Requirement::Grundschutz(requirement) = each.requirement else {
                panic!("{each:?} among Grundschutz++'s rows");
            };
            assert_eq!(row(requirement, each.standing), *each);
        }
    }
}
