// SPDX-License-Identifier: Apache-2.0

//! Each kind of claim on its line: the word it is named by, and its fields,
//! written and read side by side.
//!
//! [`Check::word`] and [`written`] are exhaustive: a kind added to [`Check`]
//! and not written here is a compile error. [`read`] holds an arm for each
//! word; the round trip of every kind (the tests of the claims file) fails
//! for a kind written and not read, or read otherwise than written, and
//! those tests hold the words to the table of kinds in `docs/boot/testd.md`.
//!
//! A field a kind may leave out is written `-` where it is none -- a word
//! no such field ever is -- or, where it stands last, left off: never an
//! empty field, which a text it might be is.

use atomos_journal::Priority;
use atomos_port::Port;
use atomos_test_answer::{ATTACK, Takes};

use super::argv::Argv;
use super::check::{
    Action, Addressed, Bare, Beside, LeaseAside, LinkLayer, Lookup, MachineName, MountHeld,
    NetworkRole, Resolver, RouteAsked, Shared, Translated, WindowScale,
};
use super::wires::Declared;
use super::{
    Announced, Body, CertFrom, Check, Discovery, Error, Flood, Holding, LoggedBy, NameFrom,
    PageFrom, PathKind, SliceUnits, Speaks, StandIn, TlsFrom, UNBUILT, media_type,
};
use crate::refusal::{Enforcer, Provoked};
use crate::steps::{DISTURB, RESTART, Role, STEPS, UPGRADE};

/// The kind of a claim whose probe an enforcer refuses on purpose, said
/// before the claim inside it (`docs/boot/testd.md`).
pub const PROVOKING: &str = "provoking";

impl Check {
    /// The word its line names its kind by.
    #[must_use]
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per kind and per word, exhaustive, so that a kind added and not named \
                  here is a compile error"
    )]
    pub fn word(&self) -> &'static str {
        match self {
            Self::FileEquals { .. } => "file-equals",
            Self::FileContains { .. } => "file-contains",
            Self::MountOption { .. } => "mount-option",
            Self::KernelSetting { held: true, .. } => "kernel-setting",
            Self::KernelSetting { held: false, .. } => "kernel-setting-not",
            Self::MemoryAvailable { .. } => "memory-available",
            Self::SpaceAvailable { .. } => "space-available",
            Self::ArcLimits { .. } => "arc-limits",
            Self::MemoryShare { .. } => "memory-share",
            Self::UnitCapabilities { .. } => "capabilities",
            Self::FullyNamed { .. } => "fully-named",
            Self::SshdReads { .. } => "sshd-reads",
            Self::TimeSourceAnswers { .. } => "time-source-answers",
            Self::KeaServesNot { .. } => "kea-serves-not",
            Self::PathIs { .. } => "path-is",
            Self::PathAbsent { .. } => "path-absent",
            Self::AddressFamilyUnsupported { .. } => "address-family-unsupported",
            Self::SymlinkTargetEndsWith { .. } => "symlink-ends-with",
            Self::CommandOutputContains { .. } => "command-contains",
            Self::CommandOutputExcludes { .. } => "command-excludes",
            Self::CommandSucceeds { .. } => "command-succeeds",
            Self::Attack { .. } => ATTACK,
            Self::CommandRefused { .. } => "command-refused",
            Self::NothingRefused => "nothing-refused",
            Self::DevicesTranslated => "devices-translated",
            Self::ProfileEnforced { .. } => "profile-enforced",
            Self::WriteXorExecuteHeld(_) => "write-xor-execute-held",
            Self::PortReachableFrom { .. } => "port-open",
            Self::PortNotReachableFrom { .. } => "port-closed",
            Self::FileMode { .. } => "file-mode",
            Self::FileAcl { .. } => "file-acl",
            Self::FileModeFromSource { .. } => "mode-from-source",
            Self::FileOwner { .. } => "file-owner",
            Self::FileGroup { .. } => "file-group",
            Self::PasswordLocked { .. } => "password-locked",
            Self::MemoryOverwriteRequested => "memory-overwrite-requested",
            Self::TreeMatchesSource { .. } => "tree-matches-source",
            Self::FileMatchesSource { .. } => "file-matches-source",
            Self::ClockAnswers { .. } => "ntp-answers",
            Self::AnswersAnew { .. } => "answers-anew",
            Self::NtsServed { .. } => "nts-time",
            Self::RoutesFrom { .. } => "routes",
            Self::ForwardsPort { .. } => "forwards-port",
            Self::EchoAnswered { answered: true, .. } => "echo-answered",
            Self::EchoAnswered {
                answered: false, ..
            } => "echo-unanswered",
            Self::Echoed { answered: true, .. } => "echoed",
            Self::Echoed {
                answered: false, ..
            } => "not-echoed",
            Self::Synproxied { .. } => "synproxied",
            Self::WindowScaled { .. } => "window-scaled",
            Self::Unspoofed { .. } => "unspoofed",
            Self::BogonRefused { .. } => "bogon-refused",
            Self::IngressVerdicts => "xdp-verdicts",
            Self::IngressAttached { .. } => "xdp-attached",
            Self::IngressJudged { .. } => "xdp-judged",
            Self::IngressUncarried { .. } => "xdp-uncarried",
            Self::IngressServed { .. } => "xdp-served",
            Self::DhcpRestarted { .. } => "dhcp-restarted",
            Self::IngressLatePort { .. } => "xdp-late-port",
            Self::IngressVlanRemade { .. } => "xdp-vlan-remade",
            Self::IngressPrivilegeUnheld => "bpf-unheld",
            Self::LinkHeld { .. } => "link-held",
            Self::Routed { .. } => "routed",
            Self::SentRefused { .. } => "sent-refused",
            Self::PoolServiceRuns { .. } => "pool-service-runs",
            Self::HardwareSeen { .. } => "hardware-seen",
            Self::MemoryPeak { .. } => "memory-peak",
            Self::RunWatched { .. } => "run-watched",
            Self::DhcpFloodWithstood { .. } => "dhcp-flood-withstood",
            Self::DhcpAlone { .. } => "dhcp-alone",
            Self::Reflected { .. } => "reflected",
            Self::ReflectedUnderFlood { .. } => "reflected-under-flood",
            Self::AnsweredAfar { .. } => "answered-afar",
            Self::Resolves(NameFrom { answered: true, .. }) => "resolves",
            Self::Resolves(NameFrom {
                answered: false, ..
            }) => "resolves-not",
            Self::Page(asked) => match (&asked.holds, asked.answered) {
                (Holding::Node { .. }, true) => "http-node",
                (Holding::Node { .. }, false) => "http-node-not",
                (_, true) => "http",
                (_, false) => "http-not",
            },
            Self::Certified(CertFrom { answered: true, .. }) => "tls",
            Self::Certified(CertFrom {
                answered: false, ..
            }) => "tls-not",
            Self::Logged(LoggedBy { logged: true, .. }) => "journal",
            Self::Logged(LoggedBy { logged: false, .. }) => "journal-not",
            Self::Steps(_) => STEPS,
            Self::Act(Action::Restart(_)) => RESTART,
            Self::Act(Action::Disturb(_)) => DISTURB,
            Self::Act(Action::Upgrade(_)) => UPGRADE,
            Self::Clocked { answered: true, .. } => "clocked",
            Self::Clocked {
                answered: false, ..
            } => "not-clocked",
            Self::Apart { .. } => "apart",
            Self::ProxyUntold { .. } => "proxy-untold",
            Self::NeighbourTold { told: true, .. } => "neighbour-told",
            Self::NeighbourTold { told: false, .. } => "neighbour-untold",
            Self::NameRefused {
                holder: Some(_), ..
            } => "name-held",
            Self::NameRefused { holder: None, .. } => "name-refused",
            Self::NamesReloaded { .. } => "names-reloaded",
            Self::Leased { answered: true, .. } => "leased",
            Self::Leased {
                answered: false, ..
            } => "not-leased",
            Self::Exposed { answered: true, .. } => "exposed",
            Self::Exposed {
                answered: false, ..
            } => "exposed-not",
            Self::Encrypted { answered: true, .. } => "encrypted",
            Self::Encrypted {
                answered: false, ..
            } => "encrypted-not",
            Self::Audited { answered: true, .. } => "audited",
            Self::Audited {
                answered: false, ..
            } => "audited-not",
            Self::SshAudited { .. } => "ssh-audited",
            Self::SshIdentified { .. } => "ssh-identified",
            Self::TlsAudited(_) => "tls-audited",
            Self::Latency { answered: true, .. } => "latency",
            Self::Latency {
                answered: false, ..
            } => "latency-not",
            Self::JoinedAs { out: false, .. } => "joined",
            Self::JoinedAs { out: true, .. } => "joined-out",
            Self::LogsIn { .. } => "logs-in",
            Self::Greets { .. } => "greets",
            Self::Kept { .. } => "kept",
            Self::AnswersFor { answered: true, .. } => "answers-for",
            Self::AnswersFor {
                answered: false, ..
            } => "answers-not-for",
            Self::WireguardListens { .. } => "wireguard-listens",
            Self::WireguardKeyed { .. } => "wireguard-keyed",
            Self::WireguardPeer { .. } => "wireguard-peer",
            Self::ReachedApart { .. } => "reached-apart",
            Self::IsolationLeakSaid { .. } => "isolation-leak-said",
            Self::DoesNotRouteFrom { .. } => "no-route",
            Self::ArtefactExists { .. } => "artefact",
            Self::TimeZoneIs { .. } => "timezone",
            Self::ConsoleKeymapIs { .. } => "keymap",
            Self::MachineIdKept => "machine-id-kept",
            Self::SocketsAttributed { .. } => "sockets-attributed",
            Self::ListenersDeclared { .. } => "listeners-declared",
            Self::UnitActive { .. } => "unit-active",
            Self::UnitInactive { .. } => "unit-inactive",
            Self::UnitSteady { .. } => "unit-steady",
            Self::UnitListens { .. } => "unit-listens",
            Self::UdfMountedReadOnly { .. } => "udf-read-only",
            Self::WiresEncrypted(_) => "wires-encrypted",
            Self::NoPrivateKeyMaterial { .. } => "no-private-keys",
            Self::MountsHeld { .. } => "mounts-held",
            Self::NothingRaised { .. } => "nothing-raised",
            Self::Proven { .. } => "proven",
            Self::PodsTasks { .. } => "pods-tasks",
            Self::SliceUnitsHold(_) => "slice-units-hold",
            Self::ResolvedHere(Lookup {
                of: Resolver::Told, ..
            }) => "resolved-here",
            Self::ResolvedHere(Lookup {
                of: Resolver::OverTls { .. },
                ..
            }) => "resolved-over-tls",
            Self::LeaseAside(_) => "lease-aside",
            Self::OnceStarted { .. } => crate::patience::ONCE_STARTED,
            Self::Unbuilt { .. } => "unbuilt",
            Self::Provoking { .. } => PROVOKING,
            Self::WritesDeclared { .. } => "writes-declared",
            Self::NoLogFiles { .. } => "no-log-files",
            Self::DefaultApplication { .. } => "default-application",
            Self::ManualPage { .. } => "manual-page",
            Self::FontScripts { .. } => "font-scripts",
            Self::Translated { .. } => "translated",
        }
    }
}

/// `check`'s word and fields, in the order its line holds them, after
/// `out`'s.
#[expect(
    clippy::too_many_lines,
    reason = "the format's writer: one arm per kind, exhaustive, so that a kind added and not \
              written here is a compile error"
)]
pub(super) fn written(check: &Check, out: &mut Vec<String>) {
    out.push(check.word().to_owned());
    match check {
        Check::FileEquals {
            path,
            content: second,
        }
        | Check::FileContains {
            path,
            needle: second,
        }
        | Check::SymlinkTargetEndsWith {
            path,
            suffix: second,
        }
        | Check::FileOwner {
            path,
            owner: second,
        }
        | Check::FileGroup {
            path,
            group: second,
        }
        | Check::FileAcl {
            path,
            entry: second,
        }
        | Check::FileMatchesSource {
            path,
            source: second,
        }
        | Check::FileModeFromSource {
            path,
            source: second,
        } => put(out, &[path, second]),
        Check::MemoryAvailable { bytes, at_least } => {
            put(out, &[&bytes.to_string(), either(*at_least, BOUND)]);
        }
        Check::SpaceAvailable {
            path,
            bytes,
            at_least,
        } => put(out, &[path, &bytes.to_string(), either(*at_least, BOUND)]),
        Check::ArcLimits { share } => put(out, &[&share.to_string()]),
        Check::MemoryShare { of, least, most } => {
            put(out, &[of.word(), &least.to_string(), &most.to_string()]);
        }
        Check::UnitCapabilities { unit, held } => put(out, &[unit, &format!("{held:016x}")]),
        Check::FullyNamed { name, domain } => {
            let [whose, named] = name.words();
            put(out, &[whose, named, domain]);
        }
        Check::SshdReads { read } => {
            for (keyword, value) in read {
                put(out, &[keyword, value]);
            }
        }
        Check::LinkHeld {
            interface,
            layer,
            address,
        } => put(out, &[interface, layer.word(), address.word()]),
        // Eight fields each: the destination, the link it arrives on and its
        // source, its mark, the link it leaves by, its router, and the table
        // and the metric of the route that answers -- each `-` for none.
        Check::Routed { asked } => {
            for each in asked {
                let none = || NONE.to_owned();
                let (link, source) = each.arriving.as_ref().map_or_else(
                    || (none(), none()),
                    |(link, source)| (link.clone(), source.to_string()),
                );
                let (table, metric) = each.found.map_or_else(
                    || (none(), none()),
                    |(table, metric)| {
                        (
                            table.to_string(),
                            metric.map_or_else(none, |metric| metric.to_string()),
                        )
                    },
                );
                out.extend([
                    each.destination.to_string(),
                    link,
                    source,
                    each.mark.map_or_else(none, |mark| mark.to_string()),
                    each.leaves.clone(),
                    each.via.map_or_else(none, |via| via.to_string()),
                    table,
                    metric,
                ]);
            }
        }
        Check::SentRefused { link, destination } => put(out, &[link, &destination.to_string()]),
        Check::PathIs { path, kind } => put(out, &[path, kind.word()]),
        Check::PathAbsent { path } => put(out, &[path]),
        Check::AddressFamilyUnsupported { family } => out.push(family.to_string()),
        Check::FileMode { path, bits } => put(out, &[path, &format!("{bits:o}")]),
        Check::TreeMatchesSource {
            path,
            source,
            dot_files,
        } => put(out, &[path, source, either(*dot_files, DOT_FILES)]),
        Check::CommandOutputContains { argv, needle }
        | Check::CommandOutputExcludes { argv, needle }
        | Check::CommandRefused { argv, needle } => {
            put(out, &[needle]);
            out.extend(argv.iter().cloned());
        }
        Check::CommandSucceeds { argv } => out.extend(argv.iter().cloned()),
        // What it takes first, then its command.
        Check::Attack { takes, argv } => {
            put(out, &[takes.word()]);
            out.extend(argv.iter().cloned());
        }
        Check::PortReachableFrom { network, on, port }
        | Check::PortNotReachableFrom { network, on, port } => {
            put(out, &[network, &port.written(), on]);
        }
        Check::ForwardsPort { from, to, port } => put(out, &[from, to, &port.written()]),
        Check::DoesNotRouteFrom { from, to, port } => {
            put(out, &[from, to]);
            out.extend(port.map(Port::written));
        }
        Check::RoutesFrom { from, to } | Check::Echoed { from, to, .. } => put(out, &[from, to]),
        Check::EchoAnswered { network, .. }
        | Check::Apart { network }
        | Check::ProxyUntold { network }
        | Check::PasswordLocked { account: network }
        | Check::IngressAttached { interface: network }
        | Check::IngressServed { interface: network }
        | Check::Kept { domain: network }
        | Check::ArtefactExists { kind: network }
        | Check::ClockAnswers { address: network }
        | Check::TimeZoneIs { zone: network }
        | Check::ConsoleKeymapIs { layout: network }
        | Check::UdfMountedReadOnly { directory: network }
        | Check::UnitActive { unit: network }
        | Check::UnitInactive { unit: network }
        | Check::UnitSteady { unit: network }
        | Check::ManualPage { path: network }
        | Check::FontScripts { directory: network }
        | Check::TimeSourceAnswers { name: network }
        | Check::KeaServesNot { interface: network }
        | Check::ProfileEnforced { profile: network } => put(out, &[network]),
        Check::IngressVerdicts
        | Check::IngressPrivilegeUnheld
        | Check::MachineIdKept
        | Check::MemoryOverwriteRequested
        | Check::NothingRefused
        | Check::DevicesTranslated => {}
        Check::MountOption {
            point,
            kind,
            option,
        } => put(out, &[point, kind, option]),
        Check::PoolServiceRuns { pool, service } => put(out, &[pool, service]),
        Check::UnitListens {
            unit,
            port,
            declared,
        } => put(out, &[unit, &port.written(), declared]),
        Check::IsolationLeakSaid { network, provider } => put(out, &[network, provider]),
        // Each role by its word, in the steps' order.
        Check::Steps(roles) => out.extend(roles.iter().map(|role| role.word().to_owned())),
        Check::Act(Action::Restart(what) | Action::Disturb(what) | Action::Upgrade(what)) => {
            put(out, &[what]);
        }
        Check::NeighbourTold { link, network, .. } => put(out, &[link, network]),
        Check::WireguardListens {
            device,
            port,
            another,
        } => put(out, &[device, &port.to_string(), &another.to_string()]),
        Check::WireguardKeyed { device } => put(out, &[device]),
        Check::WriteXorExecuteHeld(units) => out.extend(units.iter().cloned()),
        // Any peer `-`, then how its prefixes are held, then the prefixes.
        Check::WireguardPeer {
            device,
            key,
            exactly,
            allowed,
        } => {
            put(
                out,
                &[
                    device,
                    key.as_deref().unwrap_or(NONE),
                    either(*exactly, EXACTLY),
                ],
            );
            out.extend(allowed.iter().cloned());
        }
        // A tunnel and its port, two fields each.
        Check::SocketsAttributed { tunnels } => {
            for (tunnel, port) in tunnels {
                put(out, &[tunnel, &port.to_string()]);
            }
        }
        // A network, its role and its ports joined by commas -- `-` for
        // none -- three fields each.
        Check::ListenersDeclared { networks } => {
            for (network, role, ports) in networks {
                let ports = if ports.is_empty() {
                    NONE.to_owned()
                } else {
                    ports
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                };
                put(out, &[network, role.word(), &ports]);
            }
        }
        Check::WritesDeclared { declared } => out.extend(declared.iter().cloned()),
        // A message's context -- `-` for none -- its identifier and its
        // translation's digest, three fields each, after the catalogue.
        Check::Translated {
            domain,
            release,
            locale,
            messages,
        } => {
            put(out, &[domain, release, locale]);
            for message in messages {
                put(
                    out,
                    &[
                        message.context.as_deref().unwrap_or(NONE),
                        &message.identifier,
                        &message.sha256,
                    ],
                );
            }
        }
        Check::WiresEncrypted(declared) => put(out, &[&declared.written()]),
        Check::Synproxied {
            network,
            port,
            scale,
            crowd,
        } => put(
            out,
            &[
                network,
                &port.written(),
                &scale.get().to_string(),
                &crowd.to_string(),
            ],
        ),
        Check::WindowScaled {
            network,
            port,
            scale,
        } => put(out, &[network, &port.written(), &scale.get().to_string()]),
        Check::Unspoofed {
            network,
            forged,
            port,
        } => put(out, &[network, forged, &port.written()]),
        Check::BogonRefused { network, port }
        | Check::Proven { network, port }
        | Check::AnsweredAfar { network, port }
        | Check::ReachedApart { network, port } => {
            put(out, &[network, &port.written()]);
        }
        Check::IngressJudged {
            interface,
            number,
            vlan,
        } => put(out, &[interface, &number.to_string(), &vlan.to_string()]),
        Check::IngressUncarried { interface, vlan } => put(out, &[interface, &vlan.to_string()]),
        Check::DhcpRestarted {
            interface,
            taking_down,
            bringing_up,
            stopping,
            starting,
            beside,
        } => put(
            out,
            &[
                interface,
                taking_down,
                bringing_up,
                stopping,
                starting,
                &beside.network,
                &beside.address,
                &beside.stopping,
                &beside.starting,
            ],
        ),
        Check::IngressLatePort {
            interface,
            networks,
        } => {
            put(out, &[interface]);
            out.extend(networks.iter().cloned());
        }
        Check::IngressVlanRemade {
            interface,
            remaking,
        } => put(out, &[interface, remaking]),
        Check::HardwareSeen { unit, record } => put(out, &[unit, record]),
        // The subgroup last, absent where the whole group is asked.
        Check::MemoryPeak {
            unit,
            subgroup,
            most,
        } => {
            put(out, &[unit, &most.to_string()]);
            out.extend(subgroup.clone());
        }
        Check::DhcpFloodWithstood { network, flood } => put(out, &[network, flood.written()]),
        Check::DhcpAlone { from, served } => put(out, &[from, served]),
        // What is announced, `-` where nothing is: never a port, so that
        // no announcement is read as none.
        Check::Reflected {
            protocol,
            announcer,
            listener,
            seen,
            unseen,
        } => {
            let announced = |announced: &Option<Announced>| {
                announced
                    .as_ref()
                    .map_or_else(|| NONE.to_owned(), Announced::written)
            };
            put(
                out,
                &[
                    protocol.written(),
                    announcer,
                    listener,
                    &announced(seen),
                    &announced(unseen),
                ],
            );
        }
        Check::ReflectedUnderFlood {
            announcer,
            listener,
            announced,
        } => put(out, &[announcer, listener, &announced.written()]),
        // The resolver beyond the machine last, absent where it is the
        // machine's own.
        Check::Resolves(asked) => {
            put(
                out,
                &[
                    &asked.network,
                    &asked.on,
                    &asked.name,
                    asked.address.as_deref().unwrap_or(NONE),
                    either(asked.dnssec, DNSSEC),
                ],
            );
            out.extend(asked.at.clone());
        }
        Check::Page(asked) => paged(asked, out),
        // The horizon last, absent where the test names none.
        Check::Certified(asked) => {
            put(
                out,
                &[
                    &asked.network,
                    &asked.on,
                    &asked.name,
                    &asked.port.to_string(),
                ],
            );
            out.extend(asked.valid_for.map(|seconds| seconds.to_string()));
        }
        // The text the line holds last, absent where the test names none.
        Check::Logged(asked) => {
            put(
                out,
                &[
                    &asked.unit,
                    asked.severity.map_or(NONE, Priority::word),
                    asked.message_id.as_deref().unwrap_or(NONE),
                ],
            );
            out.extend(asked.contains.clone());
        }
        Check::Clocked { network, on, .. }
        | Check::SshAudited { network, on }
        | Check::SshIdentified { network, on } => {
            put(out, &[network, on]);
        }
        // The holder, where there is one, before the client that asks
        // after it.
        Check::NameRefused {
            network,
            name,
            asking,
            holder,
        } => {
            put(out, &[network, name]);
            out.extend(holder.clone());
            put(out, &[asking]);
        }
        Check::Leased {
            network, within, ..
        } => put(out, &[network, within]),
        Check::Exposed {
            network, on, ports, ..
        } => {
            let ports = if ports.is_empty() {
                NONE.to_owned()
            } else {
                ports
                    .iter()
                    .map(|port| port.written())
                    .collect::<Vec<_>>()
                    .join(",")
            };
            put(out, &[network, on, &ports]);
        }
        Check::Encrypted {
            network, on, port, ..
        } => put(out, &[network, on, &port.written()]),
        Check::Audited {
            network,
            on,
            target,
            ..
        } => put(out, &[network, on, target]),
        Check::TlsAudited(server) => put(
            out,
            &[
                &server.network,
                &server.name,
                &server.on,
                &server.port.to_string(),
                server.speaks.written(),
                server.exception(),
            ],
        ),
        Check::NtsServed {
            network,
            name,
            port,
        } => put(out, &[network, name, &port.to_string()]),
        Check::Latency {
            network,
            on,
            port,
            within,
            ..
        } => put(out, &[network, on, &port.written(), &within.to_string()]),
        Check::JoinedAs { network, peer, .. } => put(out, &[network, peer]),
        Check::LogsIn { network, account } => put(out, &[network, account]),
        Check::Greets {
            network,
            account,
            greeting,
        } => put(out, &[network, account, greeting]),
        Check::AnswersFor {
            network, address, ..
        } => put(out, &[network, address]),
        Check::Unbuilt { why, claim } => {
            put(out, &[why]);
            written(claim, out);
        }
        Check::OnceStarted {
            unit,
            within,
            claim,
        } => {
            put(out, &[unit, &within.to_string()]);
            written(claim, out);
        }
        // Four fields a row: its place, its reach, its type or `-` for any,
        // and its options apart by commas or `-` for none.
        Check::MountsHeld { rows } => {
            for row in rows {
                put(
                    out,
                    &[
                        &row.place,
                        row.reach.word(),
                        row.kind.as_deref().unwrap_or(NONE),
                        &joined_or_none(&row.options),
                    ],
                );
            }
        }
        Check::NothingRaised { place } => put(out, &[place]),
        Check::PodsTasks {
            member,
            group,
            pod_parts,
            k3s_parts,
            k3s_alone,
            k3s_per_pod,
            most_pods,
            task_bytes,
        } => {
            put(out, &[member, group]);
            out.extend(
                [
                    pod_parts,
                    k3s_parts,
                    k3s_alone,
                    k3s_per_pod,
                    most_pods,
                    task_bytes,
                ]
                .map(u64::to_string),
            );
        }
        // The stand-in's name, `-` where there is none -- never a service's
        // name --, then each directive it is placed by, `<name>=<value>`.
        Check::SliceUnitsHold(SliceUnits {
            slice,
            controller,
            property,
            value,
            file,
            stand_in,
        }) => {
            let (unit, placement) = stand_in.as_ref().map_or((NONE, &[][..]), |stand_in| {
                (stand_in.unit.as_str(), stand_in.placement.as_slice())
            });
            put(
                out,
                &[slice, controller, property, &value.to_string(), file, unit],
            );
            out.extend(
                placement
                    .iter()
                    .map(|(directive, value)| format!("{directive}={value}")),
            );
        }
        // The resolver over TLS, its address and the name its certificate
        // proves, before the name asked and the addresses, comma-separated.
        Check::ResolvedHere(Lookup { name, of, among }) => {
            if let Resolver::OverTls {
                address,
                name: proven,
            } = of
            {
                put(out, &[address, proven]);
            }
            put(out, &[name, &among.join(",")]);
        }
        Check::LeaseAside(LeaseAside {
            network,
            way_out,
            away,
            range,
            beside,
            served,
        }) => put(
            out,
            &[
                network,
                way_out.as_deref().unwrap_or(NONE),
                &away.to_string(),
                &range.map_or_else(|| NONE.to_owned(), |range| range.to_string()),
                &joined_or_none(beside),
                &joined_or_none(served),
            ],
        ),
        Check::Provoking { provoked, claim } => {
            put(out, &provoked.fields());
            written(claim, out);
        }
        Check::KernelSetting { name, value, .. }
        | Check::AnswersAnew {
            name,
            answer: value,
        } => {
            put(out, &[name, value]);
        }
        Check::RunWatched { unit, micros } => put(out, &[unit, &micros.to_string()]),
        Check::NamesReloaded {
            network,
            name,
            asking,
        } => put(out, &[network, name, asking]),
        Check::NoPrivateKeyMaterial { root, own: rest }
        | Check::NoLogFiles {
            root,
            excused: rest,
        } => {
            put(out, &[root]);
            out.extend(rest.iter().cloned());
        }
        Check::DefaultApplication { media_type, entry } => {
            put(out, &[media_type, entry.as_deref().unwrap_or(NONE)]);
        }
    }
}

/// A page asked for from a network: the network, the network whose address
/// is asked, the URL, the status, the seconds it is given, the method, the
/// media type of its request, the file its content is read from and the
/// content itself in base64 (RFC 4648, section 4), each of the last three
/// `-` where it carries none -- a word none of them ever is. Then what it
/// holds: the text, or the query and the value a node is, each where it
/// says one, last, so that none is mistaken for an empty one.
fn paged(asked: &PageFrom, out: &mut Vec<String>) {
    let (media_type, from, content) = asked.body.as_ref().map_or((NONE, NONE, NONE), |body| {
        (
            body.media_type,
            body.from.as_str(),
            body.content.as_deref().unwrap_or(NONE),
        )
    });
    put(
        out,
        &[
            &asked.network,
            &asked.on,
            &asked.url,
            &asked.status.to_string(),
            &asked.seconds.to_string(),
            &asked.method,
            media_type,
            from,
            content,
        ],
    );
    match &asked.holds {
        Holding::Status => {}
        Holding::Text(text) => put(out, &[text]),
        Holding::Node { path, value } => {
            put(out, &[path]);
            out.extend(value.clone());
        }
    }
}

/// `fields` after `out`'s.
fn put(out: &mut Vec<String>, fields: &[&str]) {
    out.extend(fields.iter().map(|field| (*field).to_owned()));
}

/// What a field a kind may leave out is written as where it is none.
const NONE: &str = "-";

/// Names joined by commas, as one field says them; `-` for none.
fn joined_or_none(names: &[String]) -> String {
    if names.is_empty() {
        NONE.to_owned()
    } else {
        names.join(",")
    }
}

/// A field [`joined_or_none`] wrote: its names, none where it is `-`.
fn names_or_none(field: &str) -> Vec<String> {
    if field == NONE {
        Vec::new()
    } else {
        field.split(',').map(str::to_owned).collect()
    }
}

/// A reader of a field that may be none: none where it is [`NONE`], else
/// what `parse` reads it as.
fn or_none<T>(parse: impl Fn(&str) -> Option<T>) -> impl FnOnce(&str) -> Option<Option<T>> {
    move |field| {
        if field == NONE {
            Some(None)
        } else {
            parse(field).map(Some)
        }
    }
}

/// The two words of whether names beginning with a dot were copied.
const DOT_FILES: (&str, &str) = ("dotfiles", "no-dotfiles");

/// The two words of whether the project declares an exception for a TLS
/// server's name ([`TlsFrom::excepted`]).
const EXCEPTED: (&str, &str) = ("excepted", "strict");

/// The two words of whether a name's answer is to be authenticated.
const DNSSEC: (&str, &str) = ("dnssec", "plain");

/// The two words a claim about room says its bound by: `at-least` the
/// bytes, or `less-than` them.
const BOUND: (&str, &str) = ("at-least", "less-than");

/// The words a `WireGuard` peer's prefixes are held by: these and no other,
/// or each among its own.
const EXACTLY: (&str, &str) = ("exactly", "among");

/// A flag, as the first of its two words where it is set.
fn either(flag: bool, (yes, no): (&'static str, &'static str)) -> &'static str {
    if flag { yes } else { no }
}

/// What a port's field has: its protocol's word, a slash and its number.
const A_PORT: &str = "a port, `tcp/<number>` or `udp/<number>`";

/// The most claims around one claim a line holds: one that provokes for
/// each refusal its probe provokes, one asked once a start is over for each
/// start it waits for, one not built -- each no more than twice deep on any
/// line the build writes.
const AROUND_AT_MOST: usize = 8;

/// What an announcement's field has.
const AN_ANNOUNCEMENT: &str = "a port, and `@` and a host where it names one, or `-`";

/// The fields of one claim after its origin, read one at a time: its kind,
/// and what the kind has.
pub(super) struct Reading<'a> {
    /// The line, counted from one.
    line: usize,
    /// Where on the line `fields[0]` is, counted from one.
    first: usize,
    /// The fields, unescaped.
    fields: &'a [String],
    /// How many of them are read.
    taken: usize,
    /// The word of the kind being read, once it is.
    kind: &'a str,
    /// How many claims around the one being read hold it: one that
    /// provokes, one asked once a start is over, one not built.
    around: usize,
}

impl<'a> Reading<'a> {
    /// The `fields` of line `line`, the first of them at `first` on it.
    pub(super) fn new(line: usize, first: usize, fields: &'a [String]) -> Self {
        Self {
            line,
            first,
            fields,
            taken: 0,
            kind: "",
            around: 0,
        }
    }

    /// The claim inside the one being read, `word`'s: read here, at most
    /// [`AROUND_AT_MOST`] deep, so that a line of them is never read as
    /// deep as it is long.
    fn inside(&mut self, word: &'a str) -> Result<Check, Error> {
        if self.around == AROUND_AT_MOST {
            return Err(Error::Field {
                line: self.line,
                field: self.at(),
                kind: word.to_owned(),
                wanted: "a claim held by no more claims around it",
                written: self.fields.get(self.taken).cloned().unwrap_or_default(),
            });
        }
        self.around += 1;
        let inside = read(self);
        self.around -= 1;
        inside
    }

    /// Where on the line the next field is.
    fn at(&self) -> usize {
        self.first + self.taken
    }

    /// The next field, which the kind has as `wanted`.
    fn next(&mut self, wanted: &'static str) -> Result<&'a str, Error> {
        let Some(field) = self.fields.get(self.taken) else {
            return Err(Error::Missing {
                line: self.line,
                field: self.at(),
                kind: self.kind.to_owned(),
                wanted,
            });
        };
        self.taken += 1;
        Ok(field)
    }

    /// The next field, any text.
    fn text(&mut self, wanted: &'static str) -> Result<String, Error> {
        self.next(wanted).map(str::to_owned)
    }

    /// The next field, any text, or none where it is `-`.
    fn optional(&mut self, wanted: &'static str) -> Result<Option<String>, Error> {
        let field = self.next(wanted)?;
        Ok((field != NONE).then(|| field.to_owned()))
    }

    /// The next field, as `parse` reads it.
    fn parsed<T>(
        &mut self,
        wanted: &'static str,
        parse: impl FnOnce(&str) -> Option<T>,
    ) -> Result<T, Error> {
        let field = self.next(wanted)?;
        parse(field).ok_or_else(|| self.wrong(wanted, field))
    }

    /// That the field just read, `written`, is not `wanted`.
    fn wrong(&self, wanted: &'static str, written: &str) -> Error {
        Error::Field {
            line: self.line,
            field: self.at() - 1,
            kind: self.kind.to_owned(),
            wanted,
            written: written.to_owned(),
        }
    }

    /// The next field, a number in decimal digits alone.
    fn number<T: std::str::FromStr>(&mut self, wanted: &'static str) -> Result<T, Error> {
        self.parsed(wanted, crate::decimal)
    }

    /// The next field, a window scale: 0 to 14 (RFC 7323, section 2.3).
    fn scale(&mut self) -> Result<WindowScale, Error> {
        self.parsed("a window scale, 0 to 14", |field| {
            crate::decimal::<u8>(field).and_then(WindowScale::new)
        })
    }

    /// The fields left, an argument vector: a program and its arguments,
    /// never none.
    fn command(&mut self) -> Result<Argv, Error> {
        let program = self.next("a program")?.to_owned();
        Ok(Argv::read([vec![program], self.rest()].concat()))
    }

    /// The next field, a port with its protocol.
    fn port(&mut self) -> Result<Port, Error> {
        self.parsed(A_PORT, Port::read)
    }

    /// The next field, an announcement, or none where it is `-`.
    fn announced(&mut self) -> Result<Option<Announced>, Error> {
        self.parsed(AN_ANNOUNCEMENT, |field| {
            if field == NONE {
                Some(None)
            } else {
                Announced::read(field).map(Some)
            }
        })
    }

    /// The next field, one of a flag's two words.
    fn flag(
        &mut self,
        (yes, no): (&'static str, &'static str),
        wanted: &'static str,
    ) -> Result<bool, Error> {
        self.parsed(wanted, |field| match field {
            _ if field == yes => Some(true),
            _ if field == no => Some(false),
            _ => None,
        })
    }

    /// Every field left: the list a kind ends in.
    fn rest(&mut self) -> Vec<String> {
        let rest = self.fields[self.taken..].to_vec();
        self.taken = self.fields.len();
        rest
    }

    /// The last field, where there is one more: what a kind may leave out.
    fn last(&mut self) -> Option<String> {
        let field = self.fields.get(self.taken)?;
        self.taken += 1;
        Some(field.clone())
    }

    /// The last field as `parse` reads it, where there is one more: what a
    /// kind may leave out, held to what it is where it is there.
    fn last_parsed<T>(
        &mut self,
        wanted: &'static str,
        parse: impl FnOnce(&str) -> Option<T>,
    ) -> Result<Option<T>, Error> {
        if self.fields.get(self.taken).is_none() {
            return Ok(None);
        }
        self.parsed(wanted, parse).map(Some)
    }

    /// The next eight fields, one lookup of a `routed` claim: a link it
    /// arrives on with its source or neither, and a metric with its table
    /// or none.
    fn route_asked(&mut self) -> Result<RouteAsked, Error> {
        const ADDRESS: &str = "an address";
        let address = |field: &str| field.parse().ok();
        let destination = self.parsed(ADDRESS, address)?;
        let arriving = if let Some(link) = self.optional("the link it arrives on, or `-`")? {
            Some((link, self.parsed("the source it arrives from", address)?))
        } else {
            self.parsed("`-`, as it arrives on no link", |field| {
                (field == NONE).then_some(())
            })?;
            None
        };
        let mark = self.parsed("a mark, or `-`", or_none(crate::decimal))?;
        let leaves = self.text("the link it leaves by")?;
        let via = self.parsed("a router, or `-`", or_none(address))?;
        let found = if let Some(table) = self.parsed("a table, or `-`", or_none(crate::decimal))? {
            Some((
                table,
                self.parsed("a metric, or `-`", or_none(crate::decimal))?,
            ))
        } else {
            self.parsed("`-`, as no table is named", |field| {
                (field == NONE).then_some(())
            })?;
            None
        };
        Ok(RouteAsked {
            destination,
            arriving,
            mark,
            leaves,
            via,
            found,
        })
    }

    /// Nothing more on the line than the kind has.
    pub(super) fn end(&self) -> Result<(), Error> {
        match self.fields.get(self.taken) {
            None => Ok(()),
            Some(written) => Err(Error::Surplus {
                line: self.line,
                field: self.at(),
                kind: self.kind.to_owned(),
                written: written.clone(),
            }),
        }
    }
}

/// The claim `fields` hold from its kind on.
///
/// # Errors
///
/// [`Error::Unknown`] for a kind there is none of, and [`Error::Missing`]
/// or [`Error::Field`] for a field the kind has that is not there or not
/// what it has there. What follows the kind's last field is the caller's to
/// refuse ([`Reading::end`]): a claim not built holds a claim inside it.
#[expect(
    clippy::too_many_lines,
    reason = "the format's reader: one arm per word, beside the writer, so that a kind is read \
              where it is written"
)]
pub(super) fn read(fields: &mut Reading<'_>) -> Result<Check, Error> {
    const PATH: &str = "a path";
    const NETWORK: &str = "a network";
    const ON: &str = "the network whose address is asked";
    const FROM: &str = "the network it is sent from";
    const TO: &str = "the network it is sent to";
    const INTERFACE: &str = "an interface";
    const BYTES: &str = "a number of bytes";
    const BOUNDED: &str = "`at-least` or `less-than`";
    const DEVICE: &str = "a device";
    const UNIT: &str = "a unit, by its whole name";
    let at = fields.at();
    let word = fields.next("a kind")?;
    fields.kind = word;
    let answered = !matches!(
        word,
        "echo-unanswered"
            | "not-echoed"
            | "resolves-not"
            | "http-not"
            | "http-node-not"
            | "tls-not"
            | "journal-not"
            | "not-clocked"
            | "not-leased"
            | "exposed-not"
            | "encrypted-not"
            | "audited-not"
            | "latency-not"
            | "answers-not-for"
    );
    Ok(match word {
        "file-equals" => Check::FileEquals {
            path: fields.text(PATH)?,
            content: fields.text("its contents")?,
        },
        "file-contains" => Check::FileContains {
            path: fields.text(PATH)?,
            needle: fields.text("the text it holds")?,
        },
        "mount-option" => Check::MountOption {
            point: fields.text("where it is mounted")?,
            kind: fields.text("a file system's type")?,
            option: fields.text("an option")?,
        },
        "nothing-refused" => Check::NothingRefused,
        "kernel-setting" | "kernel-setting-not" => Check::KernelSetting {
            name: fields.text("a kernel setting's name")?,
            value: fields.text("its value")?,
            held: word == "kernel-setting",
        },
        "answers-anew" => Check::AnswersAnew {
            name: fields.text("a name")?,
            answer: fields.text("what its answer holds")?,
        },
        "run-watched" => Check::RunWatched {
            unit: fields.text(UNIT)?,
            micros: fields.number("a number of microseconds")?,
        },
        "names-reloaded" => Check::NamesReloaded {
            network: fields.text(NETWORK)?,
            name: fields.text("a name")?,
            asking: fields.text("the hardware address that keeps it")?,
        },
        // A claim whose probe an enforcer refuses on purpose holds the
        // refusal it declares and the claim it is about: read here, and the
        // line's end is that claim's.
        PROVOKING => {
            let enforcer = fields.parsed("an enforcer", Enforcer::of)?;
            let provoked = Provoked {
                enforcer,
                wall: fields.text("the wall that refuses")?,
                object: fields.text("what it refuses")?,
            };
            // A claim of any other kind, or another that provokes, one for
            // each refusal its probe provokes (docs/boot/testd.md): one not
            // built inside says nothing the outer does not.
            if let Some(inner) = fields.fields.get(fields.taken)
                && inner == UNBUILT
            {
                return Err(Error::Field {
                    line: fields.line,
                    field: fields.at(),
                    kind: word.to_owned(),
                    wanted: "a claim of any kind but one not built",
                    written: inner.clone(),
                });
            }
            Check::Provoking {
                provoked,
                claim: Box::new(fields.inside(word)?),
            }
        }
        "devices-translated" => Check::DevicesTranslated,
        "profile-enforced" => Check::ProfileEnforced {
            profile: fields.text("a profile's name")?,
        },
        "write-xor-execute-held" => Check::WriteXorExecuteHeld(fields.rest()),
        "pool-service-runs" => Check::PoolServiceRuns {
            pool: fields.text("a pool")?,
            service: fields.text("a unit")?,
        },
        "isolation-leak-said" => Check::IsolationLeakSaid {
            network: fields.text(NETWORK)?,
            provider: fields.text("the provider's address")?,
        },
        STEPS => {
            let mut roles = Vec::new();
            while fields.fields.get(fields.taken).is_some() {
                roles.push(fields.parsed("a step's role", Role::of_word)?);
            }
            Check::Steps(roles)
        }
        RESTART => Check::Act(Action::Restart(fields.text("a unit")?)),
        DISTURB => Check::Act(Action::Disturb(fields.text("a disturbance's word")?)),
        UPGRADE => Check::Act(Action::Upgrade(fields.text("a machine")?)),
        "neighbour-told" | "neighbour-untold" => Check::NeighbourTold {
            link: fields.text("a link")?,
            network: fields.text(NETWORK)?,
            told: word == "neighbour-told",
        },
        "wireguard-listens" => Check::WireguardListens {
            device: fields.text(DEVICE)?,
            port: fields.number("a UDP port")?,
            another: fields.number("another UDP port")?,
        },
        "wireguard-keyed" => Check::WireguardKeyed {
            device: fields.text(DEVICE)?,
        },
        "wireguard-peer" => Check::WireguardPeer {
            device: fields.text(DEVICE)?,
            key: fields.optional("a public key, or `-`")?,
            exactly: fields.flag(EXACTLY, "`exactly` or `among`")?,
            allowed: fields.rest(),
        },
        "sockets-attributed" => {
            let mut tunnels = Vec::new();
            while fields.fields.get(fields.taken).is_some() {
                let tunnel = fields.text("a tunnel")?;
                tunnels.push((tunnel, fields.number("its UDP port")?));
            }
            Check::SocketsAttributed { tunnels }
        }
        "listeners-declared" => {
            let mut networks = Vec::new();
            while fields.fields.get(fields.taken).is_some() {
                let network = fields.text(NETWORK)?;
                let role = fields.parsed("`provider` or `consumer`", NetworkRole::read)?;
                let ports = fields.parsed("TCP ports joined by commas, or `-`", |field| {
                    if field == NONE {
                        Some(Vec::new())
                    } else {
                        field.split(',').map(crate::decimal::<u16>).collect()
                    }
                })?;
                networks.push((network, role, ports));
            }
            Check::ListenersDeclared { networks }
        }
        "unit-active" => Check::UnitActive {
            unit: fields.text(UNIT)?,
        },
        "unit-inactive" => Check::UnitInactive {
            unit: fields.text(UNIT)?,
        },
        "unit-steady" => Check::UnitSteady {
            unit: fields.text(UNIT)?,
        },
        "unit-listens" => Check::UnitListens {
            unit: fields.text(UNIT)?,
            port: fields.port()?,
            declared: fields.text("the entry of `speaks` it follows from")?,
        },
        "writes-declared" => Check::WritesDeclared {
            declared: fields.rest(),
        },
        "translated" => {
            let domain = fields.text("a gettext domain")?;
            let release = fields.text("a release")?;
            let locale = fields.text("a locale")?;
            let mut messages = Vec::new();
            while fields.fields.get(fields.taken).is_some() {
                messages.push(Translated {
                    context: fields.optional("a message's context, or `-`")?,
                    identifier: fields.text("a message")?,
                    sha256: fields.text("its translation's SHA-256")?,
                });
            }
            Check::Translated {
                domain,
                release,
                locale,
                messages,
            }
        }
        "memory-available" => Check::MemoryAvailable {
            bytes: fields.number(BYTES)?,
            at_least: fields.flag(BOUND, BOUNDED)?,
        },
        "space-available" => Check::SpaceAvailable {
            path: fields.text(PATH)?,
            bytes: fields.number(BYTES)?,
            at_least: fields.flag(BOUND, BOUNDED)?,
        },
        "arc-limits" => Check::ArcLimits {
            share: fields.number("a share of the memory, in hundredths")?,
        },
        "memory-share" => Check::MemoryShare {
            of: fields.parsed("`upper` or an absolute path", Shared::read)?,
            least: fields.number("the least share, in percent")?,
            most: fields.number("the most share, in percent")?,
        },
        "capabilities" => Check::UnitCapabilities {
            unit: fields.text("a unit")?,
            held: fields.parsed("a capability set, 16 hexadecimal digits", |field| {
                (field.len() == 16 && field.bytes().all(|byte| byte.is_ascii_hexdigit()))
                    .then(|| u64::from_str_radix(field, 16).ok())
                    .flatten()
            })?,
        },
        "fully-named" => {
            let named = fields.parsed("`host` or `device`", MachineName::read)?;
            Check::FullyNamed {
                name: named(fields.text("a name")?),
                domain: fields.text("a domain")?,
            }
        }
        "sshd-reads" => {
            let mut read = vec![(fields.text("a keyword")?, fields.text("its value")?)];
            while let Some(keyword) = fields.last() {
                read.push((keyword, fields.text("its value")?));
            }
            Check::SshdReads { read }
        }
        "time-source-answers" => Check::TimeSourceAnswers {
            name: fields.text("a source")?,
        },
        "kea-serves-not" => Check::KeaServesNot {
            interface: fields.text(INTERFACE)?,
        },
        "path-is" => Check::PathIs {
            path: fields.text(PATH)?,
            kind: fields.parsed(
                "`anything`, `file`, `directory` or `character-device`",
                PathKind::read,
            )?,
        },
        "path-absent" => Check::PathAbsent {
            path: fields.text(PATH)?,
        },
        "address-family-unsupported" => Check::AddressFamilyUnsupported {
            family: fields.number("an address family's number")?,
        },
        "symlink-ends-with" => Check::SymlinkTargetEndsWith {
            path: fields.text(PATH)?,
            suffix: fields.text("the end of its target")?,
        },
        "file-mode" => Check::FileMode {
            path: fields.text(PATH)?,
            bits: fields.parsed("permission bits in octal", octal)?,
        },
        "file-owner" => Check::FileOwner {
            path: fields.text(PATH)?,
            owner: fields.text("a user")?,
        },
        "file-acl" => Check::FileAcl {
            path: fields.text(PATH)?,
            entry: fields.text("an entry of its access control list")?,
        },
        "file-group" => Check::FileGroup {
            path: fields.text(PATH)?,
            group: fields.text("a group")?,
        },
        "password-locked" => Check::PasswordLocked {
            account: fields.text("an account")?,
        },
        "file-matches-source" => Check::FileMatchesSource {
            path: fields.text(PATH)?,
            source: fields.text("its source")?,
        },
        "mode-from-source" => Check::FileModeFromSource {
            path: fields.text(PATH)?,
            source: fields.text("its source")?,
        },
        "tree-matches-source" => Check::TreeMatchesSource {
            path: fields.text(PATH)?,
            source: fields.text("its source")?,
            dot_files: fields.flag(DOT_FILES, "`dotfiles` or `no-dotfiles`")?,
        },
        "command-contains" => {
            let needle = fields.text("the text its output holds")?;
            Check::CommandOutputContains {
                needle,
                argv: fields.command()?,
            }
        }
        "command-excludes" => {
            let needle = fields.text("the text its output lacks")?;
            Check::CommandOutputExcludes {
                needle,
                argv: fields.command()?,
            }
        }
        "command-refused" => {
            let needle = fields.text("the text its refusal holds")?;
            Check::CommandRefused {
                needle,
                argv: fields.command()?,
            }
        }
        "command-succeeds" => Check::CommandSucceeds {
            argv: fields.command()?,
        },
        ATTACK => {
            let takes = fields.parsed("`workload` or `voter`", Takes::read)?;
            Check::Attack {
                takes,
                argv: fields.command()?,
            }
        }
        "port-open" | "port-closed" => {
            let network = fields.text(NETWORK)?;
            let port = fields.port()?;
            let on = fields.text(ON)?;
            if word == "port-open" {
                Check::PortReachableFrom { network, on, port }
            } else {
                Check::PortNotReachableFrom { network, on, port }
            }
        }
        "routes" => Check::RoutesFrom {
            from: fields.text(FROM)?,
            to: fields.text(TO)?,
        },
        "forwards-port" => Check::ForwardsPort {
            from: fields.text(FROM)?,
            to: fields.text(TO)?,
            port: fields.port()?,
        },
        "no-route" => Check::DoesNotRouteFrom {
            from: fields.text(FROM)?,
            to: fields.text(TO)?,
            port: fields.last_parsed(A_PORT, Port::read)?,
        },
        "echoed" | "not-echoed" => Check::Echoed {
            from: fields.text(FROM)?,
            to: fields.text(TO)?,
            answered,
        },
        "echo-answered" | "echo-unanswered" => Check::EchoAnswered {
            network: fields.text(NETWORK)?,
            answered,
        },
        "synproxied" => Check::Synproxied {
            network: fields.text(NETWORK)?,
            port: fields.port()?,
            scale: fields.scale()?,
            crowd: fields.number("a crowd")?,
        },
        "window-scaled" => Check::WindowScaled {
            network: fields.text(NETWORK)?,
            port: fields.port()?,
            scale: fields.scale()?,
        },
        "unspoofed" => Check::Unspoofed {
            network: fields.text(NETWORK)?,
            forged: fields.text("the network it is forged as")?,
            port: fields.port()?,
        },
        "bogon-refused" => Check::BogonRefused {
            network: fields.text(NETWORK)?,
            port: fields.port()?,
        },
        "answered-afar" => Check::AnsweredAfar {
            network: fields.text(NETWORK)?,
            port: fields.port()?,
        },
        "reached-apart" => Check::ReachedApart {
            network: fields.text(NETWORK)?,
            port: fields.port()?,
        },
        "xdp-verdicts" => Check::IngressVerdicts,
        "xdp-attached" => Check::IngressAttached {
            interface: fields.text(INTERFACE)?,
        },
        "xdp-judged" => Check::IngressJudged {
            interface: fields.text(INTERFACE)?,
            number: fields.number("a network's number")?,
            vlan: fields.number("a VLAN")?,
        },
        "xdp-uncarried" => Check::IngressUncarried {
            interface: fields.text(INTERFACE)?,
            vlan: fields.number("a VLAN")?,
        },
        "xdp-served" => Check::IngressServed {
            interface: fields.text(INTERFACE)?,
        },
        "dhcp-restarted" => Check::DhcpRestarted {
            interface: fields.text(INTERFACE)?,
            taking_down: fields.text("what takes it down")?,
            bringing_up: fields.text("what brings it up")?,
            stopping: fields.text("what stops its Kea")?,
            starting: fields.text("what starts it")?,
            beside: Beside {
                network: fields.text("the network beside it")?,
                address: fields.text("the machine's address there")?,
                stopping: fields.text("what stops its Kea")?,
                starting: fields.text("what starts it")?,
            },
        },
        "xdp-late-port" => {
            let interface = fields.text(INTERFACE)?;
            Check::IngressLatePort {
                interface,
                networks: fields.rest(),
            }
        }
        "xdp-vlan-remade" => Check::IngressVlanRemade {
            interface: fields.text(INTERFACE)?,
            remaking: fields.text("what makes it again")?,
        },
        "bpf-unheld" => Check::IngressPrivilegeUnheld,
        "link-held" => Check::LinkHeld {
            interface: fields.text(INTERFACE)?,
            layer: fields.parsed("`carrier` or `session`", LinkLayer::read)?,
            address: Addressed::read(&fields.text("`global`, `none` or an address")?),
        },
        "routed" => {
            let mut asked = vec![fields.route_asked()?];
            while fields.fields.get(fields.taken).is_some() {
                asked.push(fields.route_asked()?);
            }
            Check::Routed { asked }
        }
        "sent-refused" => Check::SentRefused {
            link: fields.text("a link")?,
            destination: fields.parsed("an IPv4 address", |field| field.parse().ok())?,
        },
        "hardware-seen" => Check::HardwareSeen {
            unit: fields.text("a unit")?,
            record: fields.text("where it records")?,
        },
        "memory-peak" => Check::MemoryPeak {
            unit: fields.text("a unit")?,
            most: fields.number(BYTES)?,
            subgroup: fields.last(),
        },
        "dhcp-alone" => Check::DhcpAlone {
            from: fields.text("the VLAN it is sent on")?,
            served: fields.text("the network arriving untagged beside it")?,
        },
        "dhcp-flood-withstood" => Check::DhcpFloodWithstood {
            network: fields.text(NETWORK)?,
            flood: fields.parsed(
                "`made-up`, `spoofed-source` or `double-tagged`",
                Flood::read,
            )?,
        },
        "reflected" => Check::Reflected {
            protocol: fields.parsed("`mdns` or `ssdp`", Discovery::read)?,
            announcer: fields.text("the network it is announced on")?,
            listener: fields.text("the network it is heard on")?,
            seen: fields.announced()?,
            unseen: fields.announced()?,
        },
        "reflected-under-flood" => Check::ReflectedUnderFlood {
            announcer: fields.text("the network it is announced on")?,
            listener: fields.text("the network it is heard on")?,
            announced: fields.parsed(AN_ANNOUNCEMENT, Announced::read)?,
        },
        "resolves" | "resolves-not" => Check::Resolves(NameFrom {
            network: fields.text(NETWORK)?,
            on: fields.text(ON)?,
            name: fields.text("a name")?,
            address: fields.optional("an address, or `-`")?,
            dnssec: fields.flag(DNSSEC, "`dnssec` or `plain`")?,
            answered,
            // The resolver beyond the machine it is asked of, last, where
            // it is.
            at: fields.last(),
        }),
        "http" | "http-not" | "http-node" | "http-node-not" => Check::Page(page(fields, answered)?),
        "tls" | "tls-not" => Check::Certified(CertFrom {
            network: fields.text(NETWORK)?,
            on: fields.text(ON)?,
            name: fields.text("a name")?,
            port: fields.number("a TCP port")?,
            valid_for: fields.last_parsed("seconds", crate::decimal)?,
            answered,
        }),
        "journal" | "journal-not" => Check::Logged(LoggedBy {
            unit: fields.text("a unit")?,
            severity: fields.parsed("a severity by its name, or `-`", |field| {
                if field == NONE {
                    Some(None)
                } else {
                    Priority::of_word(field).map(Some)
                }
            })?,
            message_id: fields.optional("a message's identifier, or `-`")?,
            contains: fields.last(),
            logged: answered,
        }),
        "clocked" | "not-clocked" => Check::Clocked {
            network: fields.text(NETWORK)?,
            on: fields.text(ON)?,
            answered,
        },
        "apart" => Check::Apart {
            network: fields.text(NETWORK)?,
        },
        "proxy-untold" => Check::ProxyUntold {
            network: fields.text(NETWORK)?,
        },
        "name-refused" => Check::NameRefused {
            network: fields.text(NETWORK)?,
            name: fields.text("a name")?,
            holder: None,
            asking: fields.text("the hardware address that asks")?,
        },
        "name-held" => Check::NameRefused {
            network: fields.text(NETWORK)?,
            name: fields.text("a name")?,
            holder: Some(fields.text("the hardware address that holds it")?),
            asking: fields.text("the hardware address that asks")?,
        },
        "leased" | "not-leased" => Check::Leased {
            network: fields.text(NETWORK)?,
            within: fields.text("`any`, or a run of addresses")?,
            answered,
        },
        "exposed" | "exposed-not" => Check::Exposed {
            network: fields.text(NETWORK)?,
            on: fields.text(ON)?,
            ports: fields.parsed("ports apart by commas, or `-`", ports)?,
            answered,
        },
        "encrypted" | "encrypted-not" => Check::Encrypted {
            network: fields.text(NETWORK)?,
            on: fields.text(ON)?,
            port: fields.port()?,
            answered,
        },
        "audited" | "audited-not" => Check::Audited {
            network: fields.text(NETWORK)?,
            on: fields.text(ON)?,
            target: fields.text("`ssh`, or a server's name")?,
            answered,
        },
        "ssh-audited" => Check::SshAudited {
            network: fields.text(NETWORK)?,
            on: fields.text(ON)?,
        },
        "ssh-identified" => Check::SshIdentified {
            network: fields.text(NETWORK)?,
            on: fields.text(ON)?,
        },
        "tls-audited" => Check::TlsAudited(TlsFrom {
            network: fields.text(NETWORK)?,
            name: fields.text("a name")?,
            on: fields.text(ON)?,
            port: fields.number("a TCP port")?,
            speaks: fields.parsed("`nts`", Speaks::read)?,
            excepted: fields.flag(EXCEPTED, "`excepted` or `strict`")?,
        }),
        "nts-time" => Check::NtsServed {
            network: fields.text(NETWORK)?,
            name: fields.text("a name")?,
            port: fields.number("a TCP port")?,
        },
        "latency" | "latency-not" => Check::Latency {
            network: fields.text(NETWORK)?,
            on: fields.text(ON)?,
            port: fields.port()?,
            within: fields.number("milliseconds")?,
            answered,
        },
        "joined" | "joined-out" => Check::JoinedAs {
            network: fields.text(NETWORK)?,
            peer: fields.text("a device")?,
            out: word == "joined-out",
        },
        "logs-in" => Check::LogsIn {
            network: fields.text(NETWORK)?,
            account: fields.text("an account")?,
        },
        "greets" => Check::Greets {
            network: fields.text(NETWORK)?,
            account: fields.text("an account")?,
            greeting: fields.text("the text a login shows")?,
        },
        "kept" => Check::Kept {
            domain: fields.text("a domain")?,
        },
        "answers-for" | "answers-not-for" => Check::AnswersFor {
            network: fields.text(NETWORK)?,
            address: fields.text("an address")?,
            answered,
        },
        "artefact" => Check::ArtefactExists {
            kind: fields.text("an artefact")?,
        },
        "ntp-answers" => Check::ClockAnswers {
            address: fields.text("an address")?,
        },
        "timezone" => Check::TimeZoneIs {
            zone: fields.text("a zone")?,
        },
        "keymap" => Check::ConsoleKeymapIs {
            layout: fields.text("a layout")?,
        },
        "machine-id-kept" => Check::MachineIdKept,
        "memory-overwrite-requested" => Check::MemoryOverwriteRequested,
        "udf-read-only" => Check::UdfMountedReadOnly {
            directory: fields.text("a directory")?,
        },
        "wires-encrypted" => Check::WiresEncrypted(fields.parsed(
            "a declaration of the machine's traffic, `<answers>;<names>;<links>`",
            Declared::read,
        )?),
        "no-private-keys" => {
            let root = fields.text("a directory")?;
            Check::NoPrivateKeyMaterial {
                root,
                own: fields.rest(),
            }
        }
        "no-log-files" => {
            let root = fields.text("a directory")?;
            Check::NoLogFiles {
                root,
                excused: fields.rest(),
            }
        }
        "default-application" => Check::DefaultApplication {
            media_type: fields.text("a media type")?,
            entry: fields.optional("a desktop entry, or `-`")?,
        },
        "manual-page" => Check::ManualPage {
            path: fields.text(PATH)?,
        },
        "font-scripts" => Check::FontScripts {
            directory: fields.text("a directory")?,
        },
        // What is not built holds the claim it is about: read here, and
        // the line's end is that claim's.
        "mounts-held" => {
            let mut rows = Vec::new();
            while fields.fields.get(fields.taken).is_some() {
                rows.push(MountHeld {
                    place: fields.text(PATH)?,
                    reach: fields.parsed("`at` or `beneath`", atomos_mounts::Reach::read)?,
                    kind: fields.optional("a file system's type, or `-` for any")?,
                    options: fields.parsed("options apart by commas, or `-`", |field| {
                        Some(names_or_none(field))
                    })?,
                });
            }
            Check::MountsHeld { rows }
        }
        "nothing-raised" => Check::NothingRaised {
            place: fields.text(PATH)?,
        },
        "proven" => Check::Proven {
            network: fields.text(NETWORK)?,
            port: fields.port()?,
        },
        "pods-tasks" => Check::PodsTasks {
            member: fields.text("a member, as its node is named")?,
            group: fields.text("the pods' group")?,
            pod_parts: fields.number("the parts a pod is bounded at")?,
            k3s_parts: fields.number("the parts k3s keeps")?,
            k3s_alone: fields.number("the tasks k3s holds alone")?,
            k3s_per_pod: fields.number("the tasks k3s holds for a pod")?,
            most_pods: fields.number("the most pods")?,
            task_bytes: fields.number("the bytes of a task")?,
        },
        "slice-units-hold" => {
            let slice = fields.text("a slice")?;
            let controller = fields.text("a controller")?;
            let property = fields.text("a property")?;
            let value = fields.number("its value")?;
            let file = fields.text("a control group's file")?;
            let unit = fields.optional("a stand-in's unit, or `-`")?;
            let mut placement = Vec::new();
            while let Some(directive) = fields.last() {
                if unit.is_none() {
                    return Err(
                        fields.wrong("no directive, where no stand-in is placed", &directive)
                    );
                }
                let Some((name, value)) = directive.split_once('=') else {
                    return Err(fields.wrong("a directive, `<name>=<value>`", &directive));
                };
                placement.push((name.to_owned(), value.to_owned()));
            }
            Check::SliceUnitsHold(SliceUnits {
                slice,
                controller,
                property,
                value,
                file,
                stand_in: unit.map(|unit| StandIn { unit, placement }),
            })
        }
        "resolved-here" | "resolved-over-tls" => {
            let of = if word == "resolved-here" {
                Resolver::Told
            } else {
                Resolver::OverTls {
                    address: fields.text("the resolver's address")?,
                    name: fields.text("the name its certificate proves")?,
                }
            };
            Check::ResolvedHere(Lookup {
                name: fields.text("a name")?,
                of,
                among: fields.parsed("addresses apart by commas", |field| {
                    Some(
                        field
                            .split(',')
                            .filter(|address| !address.is_empty())
                            .map(str::to_owned)
                            .collect(),
                    )
                })?,
            })
        }
        "lease-aside" => Check::LeaseAside(LeaseAside {
            network: fields.text(NETWORK)?,
            way_out: fields.optional("the way out, or `-` for none")?,
            away: fields.parsed("an address", |field| field.parse().ok())?,
            range: fields.parsed("a range, or `-` for none", |field| {
                if field == NONE {
                    Some(None)
                } else {
                    field.parse().ok().map(Some)
                }
            })?,
            beside: fields.parsed("links apart by commas, or `-`", |field| {
                Some(names_or_none(field))
            })?,
            served: fields.parsed("links apart by commas, or `-`", |field| {
                Some(names_or_none(field))
            })?,
        }),
        // Asked once a unit's start is over, the claim inside it: read here,
        // and the line's end is that claim's.
        crate::patience::ONCE_STARTED => {
            let unit = fields.text(UNIT)?;
            let within = fields.number("seconds")?;
            // A claim of any kind, another asked once a start is over among
            // them, where the claim waits for two starts one after the
            // other (docs/boot/testd.md).
            Check::OnceStarted {
                unit,
                within,
                claim: Box::new(fields.inside(word)?),
            }
        }
        "unbuilt" => {
            let why = fields.text("why it is not built")?;
            // A claim of any other kind (docs/boot/testd.md): one not built
            // inside one not built says nothing the outer does not, and a
            // line of them, one inside the next, would be read as deep as it
            // is long.
            if let Some(inner) = fields.fields.get(fields.taken)
                && inner == "unbuilt"
            {
                return Err(Error::Field {
                    line: fields.line,
                    field: fields.at(),
                    kind: word.to_owned(),
                    wanted: "a claim of any other kind",
                    written: inner.clone(),
                });
            }
            Check::Unbuilt {
                why,
                claim: Bare(Box::new(fields.inside(word)?)),
            }
        }
        _ => {
            return Err(Error::Unknown {
                line: fields.line,
                field: at,
                word: word.to_owned(),
            });
        }
    })
}

/// A page's fields, as [`paged`] writes them, after its kind: `http` and
/// `http-not` hold a text where they end in one more field, `http-node`
/// and `http-node-not` a query and, after it, a value where they name one.
fn page(fields: &mut Reading<'_>, answered: bool) -> Result<PageFrom, Error> {
    let node = fields.kind.starts_with("http-node");
    let network = fields.text("a network")?;
    let on = fields.text("the network whose address is asked")?;
    let url = fields.text("a URL")?;
    let status = fields.number("a status")?;
    let seconds = fields.number("the seconds it is given")?;
    let method = fields.text("a method")?;
    let media = fields.optional("a media type, or `-`")?;
    let from = fields.optional("the file its content is read from, or `-`")?;
    let content = fields.optional("its content in base64, or `-`")?;
    let body = match (media, from) {
        (None, None) if content.is_none() => None,
        (Some(media), Some(from)) if media == media_type(&from) => Some(Body {
            media_type: media_type(&from),
            from,
            content,
        }),
        (media, _) => {
            // The media type stands three fields before where the reading
            // is: the field the three contradict each other at.
            return Err(Error::Field {
                line: fields.line,
                field: fields.at() - 3,
                kind: fields.kind.to_owned(),
                wanted: "the media type the file's name says, with the file and its content, or \
                         `-` with neither",
                written: media.unwrap_or_else(|| NONE.to_owned()),
            });
        }
    };
    let holds = if node {
        Holding::Node {
            path: fields.text("a JSONPath query")?,
            value: fields.last(),
        }
    } else {
        fields.last().map_or(Holding::Status, Holding::Text)
    };
    Ok(PageFrom {
        network,
        on,
        url,
        method,
        body,
        status,
        holds,
        seconds,
        answered,
    })
}

/// Permission bits written in octal digits alone.
fn octal(field: &str) -> Option<u32> {
    if field.is_empty() || !field.bytes().all(|byte| matches!(byte, b'0'..=b'7')) {
        return None;
    }
    u32::from_str_radix(field, 8).ok()
}

/// Ports written apart by commas, or `-` for none.
fn ports(field: &str) -> Option<Vec<Port>> {
    if field == NONE {
        return Some(Vec::new());
    }
    field.split(',').map(Port::read).collect()
}
