// SPDX-License-Identifier: Apache-2.0

//! Each kind of claim on its line: the word it is named by, and its fields,
//! written and read side by side.
//!
//! [`Check::word`] and [`written`] are exhaustive: a kind added to [`Check`]
//! and not written here is a compile error. [`read`] holds an arm for each
//! word; the round trip of every kind (the tests of the claims file) fails
//! for a kind written and not read, or read otherwise than written, and
//! those tests hold the words to the table of kinds in `docs/boot/testd.md`.

use atomos_port::Port;

use super::check::{Argv, Bare, WindowScale};
use super::{CertFrom, Check, Error, Flood, NameFrom, PageFrom, PathKind, Speaks, TlsFrom};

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
            Self::PathIs { .. } => "path-is",
            Self::SymlinkTargetEndsWith { .. } => "symlink-ends-with",
            Self::CommandOutputContains { .. } => "command-contains",
            Self::CommandOutputExcludes { .. } => "command-excludes",
            Self::CommandSucceeds { .. } => "command-succeeds",
            Self::PortReachableFrom { .. } => "port-open",
            Self::PortNotReachableFrom { .. } => "port-closed",
            Self::FileMode { .. } => "file-mode",
            Self::FileAcl { .. } => "file-acl",
            Self::FileModeFromSource { .. } => "mode-from-source",
            Self::FileOwner { .. } => "file-owner",
            Self::FileGroup { .. } => "file-group",
            Self::TreeMatchesSource { .. } => "tree-matches-source",
            Self::FileMatchesSource { .. } => "file-matches-source",
            Self::ClockAnswers { .. } => "ntp-answers",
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
            Self::DhcpHeldBack { .. } => "dhcp-held-back",
            Self::IngressLatePort { .. } => "xdp-late-port",
            Self::IngressVlanRemade { .. } => "xdp-vlan-remade",
            Self::IngressPrivilegeUnheld => "bpf-unheld",
            Self::HardwareSeen { .. } => "hardware-seen",
            Self::DhcpFloodWithstood { .. } => "dhcp-flood-withstood",
            Self::AnsweredAfar { .. } => "answered-afar",
            Self::Resolves(NameFrom { answered: true, .. }) => "resolves",
            Self::Resolves(NameFrom {
                answered: false, ..
            }) => "resolves-not",
            Self::Page(PageFrom { answered: true, .. }) => "http",
            Self::Page(PageFrom {
                answered: false, ..
            }) => "http-not",
            Self::Certified(CertFrom { answered: true, .. }) => "tls",
            Self::Certified(CertFrom {
                answered: false, ..
            }) => "tls-not",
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
            Self::AnswersFor { answered: true, .. } => "answers-for",
            Self::AnswersFor {
                answered: false, ..
            } => "answers-not-for",
            Self::DoesNotRouteFrom { .. } => "no-route",
            Self::ArtefactExists { .. } => "artefact",
            Self::TimeZoneIs { .. } => "timezone",
            Self::ConsoleKeymapIs { .. } => "keymap",
            Self::MachineIdKept => "machine-id-kept",
            Self::UdfMountedReadOnly { .. } => "udf-read-only",
            Self::WiresEncrypted => "wires-encrypted",
            Self::NoPrivateKeyMaterial { .. } => "no-private-keys",
            Self::Unbuilt { .. } => "unbuilt",
            Self::NoLogFiles { .. } => "no-log-files",
            Self::DefaultApplication { .. } => "default-application",
            Self::ManualPage { .. } => "manual-page",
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
        Check::PathIs { path, kind } => put(out, &[path, kind.word()]),
        Check::FileMode { path, bits } => put(out, &[path, &format!("{bits:o}")]),
        Check::TreeMatchesSource {
            path,
            source,
            dot_files,
        } => put(out, &[path, source, either(*dot_files, DOT_FILES)]),
        Check::CommandOutputContains { argv, needle }
        | Check::CommandOutputExcludes { argv, needle } => {
            put(out, &[needle]);
            out.extend(argv.iter().cloned());
        }
        Check::CommandSucceeds { argv } => out.extend(argv.iter().cloned()),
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
        | Check::IngressAttached { interface: network }
        | Check::IngressServed { interface: network }
        | Check::Kept { domain: network }
        | Check::ArtefactExists { kind: network }
        | Check::ClockAnswers { address: network }
        | Check::TimeZoneIs { zone: network }
        | Check::ConsoleKeymapIs { layout: network }
        | Check::UdfMountedReadOnly { directory: network }
        | Check::NoPrivateKeyMaterial { root: network }
        | Check::ManualPage { path: network } => put(out, &[network]),
        Check::IngressVerdicts
        | Check::IngressPrivilegeUnheld
        | Check::MachineIdKept
        | Check::WiresEncrypted => {}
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
        Check::BogonRefused { network, port } | Check::AnsweredAfar { network, port } => {
            put(out, &[network, &port.written()]);
        }
        Check::IngressJudged {
            interface,
            number,
            vlan,
        } => put(out, &[interface, &number.to_string(), &vlan.to_string()]),
        Check::DhcpHeldBack {
            interface,
            holding,
            releasing,
        } => put(out, &[interface, holding, releasing]),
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
        Check::DhcpFloodWithstood { network, flood } => put(out, &[network, flood.word()]),
        // The address it is to be answered with last, absent where none
        // is: no name or address it might be is mistaken for none.
        Check::Resolves(asked) => {
            put(
                out,
                &[
                    &asked.network,
                    &asked.on,
                    &asked.name,
                    either(asked.dnssec, DNSSEC),
                ],
            );
            out.extend(asked.address.clone());
        }
        // The text it is to hold last, absent where none is: no text is
        // mistaken for none.
        Check::Page(asked) => {
            put(
                out,
                &[
                    &asked.network,
                    &asked.on,
                    &asked.url,
                    &asked.status.to_string(),
                    &asked.seconds.to_string(),
                ],
            );
            out.extend(asked.contains.clone());
        }
        Check::Certified(asked) => put(
            out,
            &[
                &asked.network,
                &asked.on,
                &asked.name,
                &asked.port.to_string(),
            ],
        ),
        Check::Clocked { network, on, .. } | Check::SshAudited { network, on } => {
            put(out, &[network, on]);
        }
        Check::NameRefused {
            network,
            name,
            asking,
            holder,
        } => {
            // The holder, where there is one, before the client that asks
            // after it.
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
                NO_PORTS.to_owned()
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
                server.speaks.word(),
            ],
        ),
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
        Check::Unbuilt { why, claim } => {
            put(out, &[why]);
            written(claim, out);
        }
        Check::NoLogFiles { root, excused } => {
            put(out, &[root]);
            out.extend(excused.iter().cloned());
        }
        Check::DefaultApplication { media_type, entry } => {
            put(out, &[media_type]);
            out.extend(entry.clone());
        }
    }
}

/// `fields` after `out`'s.
fn put(out: &mut Vec<String>, fields: &[&str]) {
    out.extend(fields.iter().map(|field| (*field).to_owned()));
}

/// The two words of whether names beginning with a dot were copied.
const DOT_FILES: (&str, &str) = ("dotfiles", "no-dotfiles");

/// The two words of whether a name's answer is to be authenticated.
const DNSSEC: (&str, &str) = ("dnssec", "plain");

/// The ports of an [`Check::Exposed`] that names none.
const NO_PORTS: &str = "-";

/// A flag, as the first of its two words where it is set.
fn either(flag: bool, (yes, no): (&'static str, &'static str)) -> &'static str {
    if flag { yes } else { no }
}

/// What a port's field has: its protocol's word, a slash and its number.
const A_PORT: &str = "a port, `tcp/<number>` or `udp/<number>`";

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

    /// The next field, as `parse` reads it.
    fn parsed<T>(
        &mut self,
        wanted: &'static str,
        parse: impl FnOnce(&str) -> Option<T>,
    ) -> Result<T, Error> {
        let field = self.next(wanted)?;
        parse(field).ok_or_else(|| Error::Field {
            line: self.line,
            field: self.at() - 1,
            kind: self.kind.to_owned(),
            wanted,
            written: field.to_owned(),
        })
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
    let at = fields.at();
    let word = fields.next("a kind")?;
    fields.kind = word;
    let answered = !matches!(
        word,
        "echo-unanswered"
            | "not-echoed"
            | "resolves-not"
            | "http-not"
            | "tls-not"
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
        "command-succeeds" => Check::CommandSucceeds {
            argv: fields.command()?,
        },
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
        "dhcp-held-back" => Check::DhcpHeldBack {
            interface: fields.text(INTERFACE)?,
            holding: fields.text("the script that holds it back")?,
            releasing: fields.text("the script that releases it")?,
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
            remaking: fields.text("the script that makes it again")?,
        },
        "bpf-unheld" => Check::IngressPrivilegeUnheld,
        "hardware-seen" => Check::HardwareSeen {
            unit: fields.text("a unit")?,
            record: fields.text("where it records")?,
        },
        "dhcp-flood-withstood" => Check::DhcpFloodWithstood {
            network: fields.text(NETWORK)?,
            flood: fields.parsed(
                "`made-up`, `spoofed-source` or `double-tagged`",
                Flood::read,
            )?,
        },
        "resolves" | "resolves-not" => Check::Resolves(NameFrom {
            network: fields.text(NETWORK)?,
            on: fields.text(ON)?,
            name: fields.text("a name")?,
            dnssec: fields.flag(DNSSEC, "`dnssec` or `plain`")?,
            address: fields.last(),
            answered,
        }),
        "http" | "http-not" => Check::Page(PageFrom {
            network: fields.text(NETWORK)?,
            on: fields.text(ON)?,
            url: fields.text("a URL")?,
            status: fields.number("a status")?,
            seconds: fields.number("the seconds it is given")?,
            contains: fields.last(),
            answered,
        }),
        "tls" | "tls-not" => Check::Certified(CertFrom {
            network: fields.text(NETWORK)?,
            on: fields.text(ON)?,
            name: fields.text("a name")?,
            port: fields.number("a TCP port")?,
            answered,
        }),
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
            port: fields.number("a TCP port")?,
            speaks: fields.parsed("`nts`", Speaks::read)?,
        }),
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
        "udf-read-only" => Check::UdfMountedReadOnly {
            directory: fields.text("a directory")?,
        },
        "wires-encrypted" => Check::WiresEncrypted,
        "no-private-keys" => Check::NoPrivateKeyMaterial {
            root: fields.text("a directory")?,
        },
        "no-log-files" => {
            let root = fields.text("a directory")?;
            Check::NoLogFiles {
                root,
                excused: fields.rest(),
            }
        }
        "default-application" => Check::DefaultApplication {
            media_type: fields.text("a media type")?,
            entry: fields.last(),
        },
        "manual-page" => Check::ManualPage {
            path: fields.text(PATH)?,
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

/// Permission bits written in octal digits alone.
fn octal(field: &str) -> Option<u32> {
    if field.is_empty() || !field.bytes().all(|byte| matches!(byte, b'0'..=b'7')) {
        return None;
    }
    u32::from_str_radix(field, 8).ok()
}

/// Ports written apart by commas, or `-` for none.
fn ports(field: &str) -> Option<Vec<Port>> {
    if field == NO_PORTS {
        return Some(Vec::new());
    }
    field.split(',').map(Port::read).collect()
}
