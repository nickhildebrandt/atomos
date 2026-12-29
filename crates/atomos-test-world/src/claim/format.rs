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
//! no such field ever is -- or, for a few that stand last (a page's or a
//! journal line's text, a page node's value, a certificate's seconds,
//! `no-route`'s port, a memory peak's subgroup), left off: never an empty
//! field, which a text it might be is.

use atomos_port::Port;

use super::check::{Argv, Bare, WindowScale};
use super::wires::Declared;
use super::{
    Action, Addressed, Announced, Beside, Body, CertFrom, Check, Discovery, Error, Flood, Holding,
    LinkLayer, LoggedBy, MachineName, NameFrom, NetworkRole, PageFrom, PathKind, PeerKey, Severity,
    Shared, Speaks, TlsFrom, media_type,
};
use crate::answer::{ATTACK, Takes};
use crate::steps::{DISTURB, RESTART, Role, STEPS, UPGRADE};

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
            Self::MemoryAvailable { .. } => "memory-available",
            Self::SpaceAvailable { .. } => "space-available",
            Self::ArcLimits { .. } => "arc-limits",
            Self::MemoryShare { .. } => "memory-share",
            Self::UnitCapabilities { .. } => "capabilities",
            Self::FullyNamed { .. } => "fully-named",
            Self::SshdReads { .. } => "sshd-reads",
            Self::TimeSourceAnswers { .. } => "time-source-answers",
            Self::KeaServesNot { .. } => "kea-serves-not",
            Self::KernelSetting { held: true, .. } => "kernel-setting",
            Self::KernelSetting { held: false, .. } => "kernel-setting-not",
            Self::PathIs { .. } => "path-is",
            Self::SymlinkTargetEndsWith { .. } => "symlink-ends-with",
            Self::CommandOutputContains { .. } => "command-contains",
            Self::CommandOutputExcludes { .. } => "command-excludes",
            Self::CommandSucceeds { .. } => "command-succeeds",
            Self::Attack { .. } => ATTACK,
            Self::CommandRefused { .. } => "command-refused",
            Self::CommandReports { .. } => "command-reports",
            Self::NothingDenied => "nothing-denied",
            Self::PortReachableFrom { .. } => "port-open",
            Self::PortNotReachableFrom { .. } => "port-closed",
            Self::FileMode { .. } => "file-mode",
            Self::FileAcl { .. } => "file-acl",
            Self::FileModeFromSource { .. } => "mode-from-source",
            Self::FileOwner { .. } => "file-owner",
            Self::FileGroup { .. } => "file-group",
            Self::PasswordLocked { .. } => "password-locked",
            Self::TreeMatchesSource { .. } => "tree-matches-source",
            Self::FileMatchesSource { .. } => "file-matches-source",
            Self::ClockAnswers { .. } => "ntp-answers",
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
            Self::IngressServed { .. } => "xdp-served",
            Self::DhcpRestarted { .. } => "dhcp-restarted",
            Self::IngressLatePort { .. } => "xdp-late-port",
            Self::IngressVlanRemade { .. } => "xdp-vlan-remade",
            Self::IngressPrivilegeUnheld => "bpf-unheld",
            Self::LinkHeld { .. } => "link-held",
            Self::RouteTaken { .. } => "route-taken",
            Self::HardwareSeen { .. } => "hardware-seen",
            Self::MemoryPeak { .. } => "memory-peak",
            Self::DhcpFloodWithstood { .. } => "dhcp-flood-withstood",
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
            Self::NeighbourTold { told: true, .. } => "neighbour-told",
            Self::NeighbourTold { told: false, .. } => "neighbour-untold",
            Self::NamesReloaded { .. } => NAMES_RELOADED,
            Self::Clocked { answered: true, .. } => "clocked",
            Self::Clocked {
                answered: false, ..
            } => "not-clocked",
            Self::Apart { .. } => "apart",
            Self::NameRefused {
                holder: Some(_), ..
            } => "name-held",
            Self::NameRefused { holder: None, .. } => "name-refused",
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
            Self::TlsAudited(_) => "tls-audited",
            Self::Latency { answered: true, .. } => "latency",
            Self::Latency {
                answered: false, ..
            } => "latency-not",
            Self::JoinedAs { out: false, .. } => "joined",
            Self::JoinedAs { out: true, .. } => "joined-out",
            Self::LogsIn { .. } => "logs-in",
            Self::Kept { .. } => "kept",
            Self::WireguardListens { .. } => "wireguard-listens",
            Self::WireguardKeyed { .. } => "wireguard-keyed",
            Self::WireguardPeer { .. } => "wireguard-peer",
            Self::AnswersFor { answered: true, .. } => "answers-for",
            Self::AnswersFor {
                answered: false, ..
            } => "answers-not-for",
            Self::ReachedApart { .. } => "reached-apart",
            Self::DoesNotRouteFrom { .. } => "no-route",
            Self::ArtefactExists { .. } => "artefact",
            Self::TimeZoneIs { .. } => "timezone",
            Self::ConsoleKeymapIs { .. } => "keymap",
            Self::MachineIdKept => "machine-id-kept",
            Self::SocketsAttributed { .. } => "sockets-attributed",
            Self::ListenersDeclared { .. } => "listeners-declared",
            Self::WritesDeclared { .. } => "writes-declared",
            Self::UdfMountedReadOnly { .. } => "udf-read-only",
            Self::WiresEncrypted(_) => "wires-encrypted",
            Self::NoPrivateKeyMaterial { .. } => "no-private-keys",
            Self::Unbuilt { .. } => "unbuilt",
            Self::NoLogFiles { .. } => "no-log-files",
            Self::DefaultApplication { .. } => "default-application",
            Self::ManualPage { .. } => "manual-page",
            Self::FontScripts { .. } => "font-scripts",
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
            let [kind, named] = name.words();
            put(out, &[kind, named, domain]);
        }
        Check::SshdReads { read } => {
            out.extend(
                read.iter()
                    .flat_map(|(keyword, value)| [keyword.clone(), value.clone()]),
            );
        }
        Check::KernelSetting { name, value, .. } => put(out, &[name, value]),
        Check::NeighbourTold { link, network, .. } => put(out, &[link, network]),
        Check::NamesReloaded {
            network,
            name,
            asking,
        } => put(out, &[network, name, asking]),
        Check::RouteTaken {
            destination,
            interface,
            gateway,
        } => put(
            out,
            &[destination, interface, gateway.as_deref().unwrap_or(NONE)],
        ),
        Check::LinkHeld {
            interface,
            layer,
            address,
        } => put(out, &[interface, layer.word(), &address.word()]),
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
        Check::Steps(roles) => out.extend(roles.iter().map(|role| role.word().to_owned())),
        Check::Act(Action::Restart(said) | Action::Disturb(said) | Action::Upgrade(said)) => {
            put(out, &[said]);
        }
        // Each tunnel's name and its port.
        Check::SocketsAttributed { tunnels } => {
            for (tunnel, port) in tunnels {
                put(out, &[tunnel, &port.written()]);
            }
        }
        // Each network's name, the machine's role there and its ports, one
        // field apart by commas, `-` for none.
        Check::ListenersDeclared { networks } => {
            for (network, role, ports) in networks {
                put(out, &[network, role.word(), &listed(ports)]);
            }
        }
        Check::CommandReports { argv, report } => {
            put(out, &[report]);
            out.extend(argv.iter().cloned());
        }
        Check::PathIs { path, kind } => put(out, &[path, kind.word()]),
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
        | Check::TimeSourceAnswers { name: network }
        | Check::KeaServesNot { interface: network }
        | Check::PasswordLocked { account: network }
        | Check::IngressAttached { interface: network }
        | Check::IngressServed { interface: network }
        | Check::Kept { domain: network }
        | Check::ArtefactExists { kind: network }
        | Check::ClockAnswers { address: network }
        | Check::TimeZoneIs { zone: network }
        | Check::ConsoleKeymapIs { layout: network }
        | Check::UdfMountedReadOnly { directory: network }
        | Check::ManualPage { path: network }
        | Check::FontScripts { directory: network } => put(out, &[network]),
        Check::IngressVerdicts
        | Check::IngressPrivilegeUnheld
        | Check::MachineIdKept
        | Check::NothingDenied => {}
        Check::WiresEncrypted(declared) => put(out, &[&declared.written()]),
        Check::Synproxied {
            network,
            port,
            scale,
        }
        | Check::WindowScaled {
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
        | Check::AnsweredAfar { network, port }
        | Check::ReachedApart { network, port } => {
            put(out, &[network, &port.written()]);
        }
        Check::IngressJudged {
            interface,
            number,
            vlan,
        } => put(out, &[interface, &number.to_string(), &vlan.to_string()]),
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
        Check::Resolves(asked) => put(
            out,
            &[
                &asked.network,
                &asked.on,
                &asked.name,
                asked.address.as_deref().unwrap_or(NONE),
                either(asked.dnssec, DNSSEC),
            ],
        ),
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
                    asked.severity.map_or(NONE, Severity::word),
                    asked.message_id.as_deref().unwrap_or(NONE),
                ],
            );
            out.extend(asked.contains.clone());
        }
        Check::Clocked { network, on, .. } | Check::SshAudited { network, on } => {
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
        } => put(out, &[network, on, &listed(ports)]),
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
        Check::AnswersFor {
            network, address, ..
        } => put(out, &[network, address]),
        Check::WireguardListens {
            device,
            port,
            another,
        } => put(out, &[device, &port.to_string(), &another.to_string()]),
        Check::WireguardKeyed { device } => put(out, &[device]),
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
                    key.as_ref().map_or(NONE, PeerKey::as_str),
                    either(*exactly, MATCHED),
                ],
            );
            out.extend(allowed.iter().map(ToString::to_string));
        }
        Check::Unbuilt { why, claim } => {
            put(out, &[why]);
            written(claim, out);
        }
        Check::WritesDeclared { declared } => out.extend(declared.iter().cloned()),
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

/// Ports in one field, apart by commas, or `-` for none: what [`ports`]
/// reads.
fn listed(ports: &[Port]) -> String {
    if ports.is_empty() {
        return NONE.to_owned();
    }
    ports
        .iter()
        .map(|port| port.written())
        .collect::<Vec<_>>()
        .join(",")
}

/// `fields` after `out`'s.
fn put(out: &mut Vec<String>, fields: &[&str]) {
    out.extend(fields.iter().map(|field| (*field).to_owned()));
}

/// The word of [`Check::NamesReloaded`], which `atomos test` tells the
/// machine the name of once the prober has held the lease.
const NAMES_RELOADED: &str = "names-reloaded";

/// What a field a kind may leave out is written as where it is none.
const NONE: &str = "-";

/// The two words of whether a peer's prefixes are these and no other, or
/// each of them among its own.
const MATCHED: (&str, &str) = ("exactly", "among");

/// The two words of whether names beginning with a dot were copied.
const DOT_FILES: (&str, &str) = ("dotfiles", "no-dotfiles");

/// The two words of whether a name's answer is to be authenticated.
const DNSSEC: (&str, &str) = ("dnssec", "plain");

/// The two words a claim about room says its bound by: `at-least` the
/// bytes, or `less-than` them.
const BOUND: (&str, &str) = ("at-least", "less-than");

/// A flag, as the first of its two words where it is set.
fn either(flag: bool, (yes, no): (&'static str, &'static str)) -> &'static str {
    if flag { yes } else { no }
}

/// What a port's field has: its protocol's word, a slash and its number.
pub(super) const A_PORT: &str = "a port, `tcp/<number>` or `udp/<number>`";

/// What a TCP port's field has: its number, never 0.
const A_TCP_PORT: &str = "a TCP port, 1 to 65535";

/// What a UDP port's field has: its number, never 0.
const A_UDP_PORT: &str = "a UDP port, 1 to 65535";

/// What a `WireGuard` device's field has.
const A_DEVICE: &str = "a WireGuard device";

/// What a prefix's field has.
const A_PREFIX: &str = "an address and its prefix length, `<address>/<length>`";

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
        }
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

    /// That the field `back` fields before where the reading is, `written`,
    /// is not `wanted`: a field only the one after it says the meaning of.
    fn wrong_at(&self, back: usize, wanted: &'static str, written: &str) -> Error {
        Error::Field {
            line: self.line,
            field: self.at() - back,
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
        Ok(Argv::new(program, self.rest()))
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

    /// Whether a field is left.
    fn left(&self) -> bool {
        self.taken < self.fields.len()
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
            | "kernel-setting-not"
            | "neighbour-untold"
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
            of: fields.parsed("`upper`, or a file's path from the root", Shared::read)?,
            least: fields.number("the least share, in percent")?,
            most: fields.number("the most share, in percent")?,
        },
        "capabilities" => Check::UnitCapabilities {
            unit: fields.text("a unit")?,
            held: fields.parsed("capabilities, sixteen hexadecimal digits", capabilities)?,
        },
        "fully-named" => {
            let kind = fields.next("`host` or `device`")?;
            let named = fields.next("a name, or a class")?;
            Check::FullyNamed {
                name: MachineName::read(kind, named)
                    .ok_or_else(|| fields.wrong_at(2, "`host` or `device`", kind))?,
                domain: fields.text("a domain")?,
            }
        }
        "sshd-reads" => {
            // One pair at least: a claim of no keyword asks nothing.
            let mut read = vec![(
                fields.text("a keyword")?,
                fields.text("the keyword's value")?,
            )];
            while let Some(keyword) = fields.last() {
                read.push((keyword, fields.text("the keyword's value")?));
            }
            Check::SshdReads { read }
        }
        "time-source-answers" => Check::TimeSourceAnswers {
            name: fields.text("a time source's name")?,
        },
        "kea-serves-not" => Check::KeaServesNot {
            interface: fields.text(INTERFACE)?,
        },
        "kernel-setting" | "kernel-setting-not" => Check::KernelSetting {
            name: fields.text("a kernel setting")?,
            value: fields.text("its value")?,
            held: answered,
        },
        "path-is" => Check::PathIs {
            path: fields.text(PATH)?,
            kind: fields.parsed("`anything`, `file` or `directory`", PathKind::read)?,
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
        "command-reports" => {
            let report = fields.text("the path of its report")?;
            Check::CommandReports {
                report,
                argv: fields.command()?,
            }
        }
        "nothing-denied" => Check::NothingDenied,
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
        "xdp-served" => Check::IngressServed {
            interface: fields.text(INTERFACE)?,
        },
        "dhcp-restarted" => Check::DhcpRestarted {
            interface: fields.text(INTERFACE)?,
            taking_down: fields.text("what takes it down")?,
            bringing_up: fields.text("what brings it up again")?,
            stopping: fields.text("what stops its Kea")?,
            starting: fields.text("what starts it again")?,
            beside: Beside {
                network: fields.text("the network beside it")?,
                address: fields.text("the machine's address there")?,
                stopping: fields.text("what stops that network's Kea")?,
                starting: fields.text("what starts it again")?,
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
            address: fields.parsed(
                "`global`, `none`, or an address with its prefix",
                Addressed::read,
            )?,
        },
        "route-taken" => Check::RouteTaken {
            destination: fields.text("an address")?,
            interface: fields.text(INTERFACE)?,
            gateway: fields.optional("a router's address, or `-`")?,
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
        }),
        "http" | "http-not" | "http-node" | "http-node-not" => Check::Page(page(fields, answered)?),
        "tls" | "tls-not" => Check::Certified(CertFrom {
            network: fields.text(NETWORK)?,
            on: fields.text(ON)?,
            name: fields.text("a name")?,
            port: fields.number(A_TCP_PORT)?,
            valid_for: fields.last_parsed("seconds", crate::decimal)?,
            answered,
        }),
        "journal" | "journal-not" => Check::Logged(LoggedBy {
            unit: fields.text("a unit")?,
            severity: fields.parsed("a severity by its name, or `-`", |field| {
                if field == NONE {
                    Some(None)
                } else {
                    Severity::read(field).map(Some)
                }
            })?,
            message_id: fields.optional("a message's identifier, or `-`")?,
            contains: fields.last(),
            logged: answered,
        }),
        STEPS => Check::Steps(
            std::iter::from_fn(|| {
                fields.last_parsed("`check`, `checked-act` or `act`", Role::of_word)
                    .transpose()
            })
            .collect::<Result<_, _>>()?,
        ),
        RESTART => Check::Act(Action::Restart(fields.text("a unit")?)),
        DISTURB => Check::Act(Action::Disturb(fields.text("a disturbance's word")?)),
        UPGRADE => Check::Act(Action::Upgrade(fields.text("a machine")?)),
        "neighbour-told" | "neighbour-untold" => Check::NeighbourTold {
            link: fields.text("a link")?,
            network: fields.text(NETWORK)?,
            told: answered,
        },
        NAMES_RELOADED => Check::NamesReloaded {
            network: fields.text(NETWORK)?,
            name: fields.text("a name")?,
            asking: fields.text("the hardware address that asks")?,
        },
        "clocked" | "not-clocked" => Check::Clocked {
            network: fields.text(NETWORK)?,
            on: fields.text(ON)?,
            answered,
        },
        "apart" => Check::Apart {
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
        "tls-audited" => Check::TlsAudited(TlsFrom {
            network: fields.text(NETWORK)?,
            name: fields.text("a name")?,
            on: fields.text(ON)?,
            port: fields.number(A_TCP_PORT)?,
            speaks: fields.parsed("`nts`", Speaks::read)?,
        }),
        "nts-time" => Check::NtsServed {
            network: fields.text(NETWORK)?,
            name: fields.text("a name")?,
            port: fields.number(A_TCP_PORT)?,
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
        "kept" => Check::Kept {
            domain: fields.text("a domain")?,
        },
        "wireguard-listens" => Check::WireguardListens {
            device: fields.text(A_DEVICE)?,
            port: fields.number(A_UDP_PORT)?,
            another: fields.number(A_UDP_PORT)?,
        },
        "wireguard-keyed" => Check::WireguardKeyed {
            device: fields.text(A_DEVICE)?,
        },
        "wireguard-peer" => {
            let device = fields.text(A_DEVICE)?;
            let key = fields.parsed("a peer's public key in base64, or `-`", |field| {
                if field == NONE {
                    Some(None)
                } else {
                    PeerKey::new(field).map(Some)
                }
            })?;
            let exactly = fields.flag(MATCHED, "`exactly` or `among`")?;
            // One prefix at least: a claim of none lets nobody in.
            let mut allowed = vec![fields.parsed(A_PREFIX, |field| field.parse().ok())?];
            while fields.left() {
                allowed.push(fields.parsed(A_PREFIX, |field| field.parse().ok())?);
            }
            Check::WireguardPeer {
                device,
                key,
                exactly,
                allowed,
            }
        }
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
        "sockets-attributed" => {
            let mut tunnels = Vec::new();
            while let Some(tunnel) = fields.last() {
                tunnels.push((tunnel, fields.port()?));
            }
            Check::SocketsAttributed { tunnels }
        }
        "listeners-declared" => {
            let mut networks = Vec::new();
            while let Some(network) = fields.last() {
                let role = fields.parsed("`provider` or `consumer`", NetworkRole::read)?;
                let ports = fields.parsed("ports apart by commas, or `-`", ports)?;
                networks.push((network, role, ports));
            }
            Check::ListenersDeclared { networks }
        }
        "writes-declared" => Check::WritesDeclared {
            declared: fields.rest(),
        },
        "udf-read-only" => Check::UdfMountedReadOnly {
            directory: fields.text("a directory")?,
        },
        "wires-encrypted" => Check::WiresEncrypted(fields.parsed(
            "a declaration of the machine's traffic, `<answers>;<names>;<links>;<resolvers>;<zones>`",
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
                claim: Bare(Box::new(read(fields)?)),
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

/// A capability set as `capabilities` writes it: sixteen hexadecimal
/// digits in lower case, as the kernel shows one in `/proc/<pid>/status`.
fn capabilities(field: &str) -> Option<u64> {
    if field.len() != 16
        || !field
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    u64::from_str_radix(field, 16).ok()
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
