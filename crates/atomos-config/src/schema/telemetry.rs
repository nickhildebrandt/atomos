// SPDX-License-Identifier: Apache-2.0

//! Where the project's telemetry is received (roadmap M7.5): the address
//! of a receiver of OpenTelemetry's protocol over HTTP (OTLP/HTTP), which
//! every machine of the project ships its journal to.
//!
//! ```yaml
//! telemetry:
//!   to: https://telemetry.office.example.com:4318
//! ```
//!
//! A receiver outside the project's domain names the authority that
//! certifies it, whose certificate the project writes:
//!
//! ```yaml
//! telemetry:
//!   to: https://logs.example.net:4318
//!   authority: |
//!     -----BEGIN CERTIFICATE-----
//!     ...
//!     -----END CERTIFICATE-----
//! ```
//!
//! A project that sends its security events to a security information and
//! event management system (SIEM) as well names that receiver too, in the
//! same words, and it is sent those events alone (decision 0356;
//! roadmap M7.55):
//!
//! ```yaml
//! telemetry:
//!   to: https://telemetry.office.example.com:4318
//!   security:
//!     to: https://siem.office.example.com:4318
//! ```
//!
//! Those events are the entries `atomos_node::security` classes as the Open
//! Cybersecurity Schema Framework does -- logons and their failures today
//! -- each carried with its OCSF class over the same OTLP/HTTP, with the same
//! machine's certificate and the same mutual TLS; a person's own lines keep
//! the floor the journal's receiver keeps them to. The security receiver
//! keeps what it is sent by its own rules, beyond the reach of the
//! project's `retention`: the held finding `receiver-outside-retention`
//! says so, naming the class those events are of, until the project
//! acknowledges it with why.
//!
//! A fact of the project's, written once in its file: where its receiver
//! is. Without the block nothing leaves a machine, and each keeps its own
//! journal for the security evidence's period, which the project's
//! `retention` writes (decision 0160). With it, every machine keeps its
//! journal as before and ships it too, read from journald's own files by
//! `atomos-node`, so that the journal is the buffer while the receiver is
//! away.
//!
//! The machine proves who it is with a certificate of the internal CA's
//! (§12f): a client's, for its name under the project's domain, issued by
//! the CA's clients' intermediate and kept in the project's vault, a
//! certificate and key for each machine ([`entry`]); the build makes it
//! where the vault lacks it, and again in its last thirty days
//! (`atomos_node::settings::RENEWED_WITHIN`), and the keyring gives it to
//! the shipper's unit
//! alone. The receiver is taken by one authority alone, and by no other
//! the machine's store holds (decision 0122, item 7): a receiver under the
//! project's domain by the project's root -- the one the `trust` module
//! puts on every machine of the project -- as the project's own service,
//! certified by the project's CA; one outside it by the authority the
//! project names for it, `authority`, for its host alone. A receiver named
//! by an address is refused: no certificate the shipper takes names one
//! (the CA excludes every address, Q-365). What a person's
//! own session says
//! leaves the machine only where it is a warning or worse
//! (`atomos_node::selection`).
//!
//! Where the machine runs programs of atomos's own that report their
//! metrics -- the velocity brake's where versions are pushed, the
//! firewall's sets where they are filled -- it ships those too, by a
//! second unit of the same program ([`METRICS_UNIT`]), which reads each
//! provider ([`providers`]) every minute by `io.systemd.Metrics`, systemd's
//! interface for a program's metrics, at the provider's socket in
//! `/run/systemd/report/`, and keeps what the receiver does not take on
//! disk (roadmap M7.2). Each provider is declared once ([`Provider`]): its
//! socket, its service and the shipper's settings are all written from it.
//!
//! What it does not do yet, and where that is: the receiving side --
//! atomos's own stores, `VictoriaLogs` and `VictoriaMetrics`, their retention
//! from the YAML and the front that asks every machine for its
//! certificate -- is the Management Server's (roadmap M7.6, M9.23, M9.30);
//! a class's devices, which would share one certificate, wait for the
//! device key each TPM makes for itself (M18.10).

use atomos_yaml::Spanned;
use serde::Deserialize;

use super::{Config, at};
use crate::error::Error;
use crate::schema::registry::{Absence, Block, Described, Field, Kind};

/// The program that ships the journal.
pub const PROGRAM: &str = atomos_programs::NODE.path;

/// Its unit.
pub const UNIT: &str = "atomos-node-journal.service";

/// The unit that ships the machine's metrics, where it has a provider
/// ([`providers`]).
pub const METRICS_UNIT: &str = "atomos-node-metrics.service";

/// Its state directory under `/var/lib`, which keeps the readings the
/// receiver has not taken: on the pool where the journal is, as the
/// cursor is.
pub const METRICS_STATE: &str = "atomos-node-metrics";

/// Its state directory under `/var/lib`, which keeps the cursor: how far
/// each of journald's files was shipped. It shares the journal's fate --
/// kept on the pool where the journal is, in memory where it is -- so that
/// a start neither ships a kept journal again nor skips a fresh one.
pub const STATE: &str = "atomos-node";

/// Where the build puts the authority a receiver outside the project's
/// domain is certified by, as the project names it (`authority`), in PEM:
/// the one the shipper takes that receiver by, which its settings name.
pub const AUTHORITY: &str = "/etc/atomos/telemetry-authority.pem";

/// The unit that ships the security events to the project's security
/// receiver (`security`): the same program and account as [`UNIT`], its
/// cursor beside the journal's in the one state directory, [`STATE`].
pub const SECURITY_UNIT: &str = "atomos-node-security.service";

/// Where the build puts the authority a security receiver outside the
/// project's domain is certified by (`security.authority`), in PEM.
pub const SECURITY_AUTHORITY: &str = "/etc/atomos/telemetry-security-authority.pem";

/// Where the project's telemetry is received: a receiver of OTLP/HTTP every
/// machine of the project ships its journal to (roadmap M7.5).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Telemetry {
    /// The receiver's address: `https://`, its host -- a name, never an
    /// address -- its port where it is not 443, and a path where it is
    /// under one: the base of OTLP/HTTP's paths, `/v1/logs` after it.
    pub to: Spanned<String>,
    /// The certificate of the authority that certifies a receiver outside
    /// the project's domain, PEM: the one the shipper takes it by. None
    /// where the receiver is under the domain, which the project's CA
    /// certifies.
    #[serde(default)]
    pub authority: Option<Spanned<String>>,
    /// The project's security receiver, where it names one: sent the
    /// security events alone, said as [`Telemetry`] says its own.
    #[serde(default)]
    pub security: Option<Spanned<Receiver>>,
}

/// A receiver of the project's other than the journal's, in the words the
/// journal's is named in.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receiver {
    /// Its address, as [`Telemetry::to`].
    pub to: Spanned<String>,
    /// The authority that certifies it outside the project's domain, as
    /// [`Telemetry::authority`].
    #[serde(default)]
    pub authority: Option<Spanned<String>>,
}

/// A receiver as the checks read it: the field it is written at, its
/// address and its authority.
#[derive(Debug, Clone, Copy)]
pub struct Named<'a> {
    /// The field its keys are under: `telemetry`, `telemetry.security`.
    pub field: &'static str,
    /// Its address.
    pub to: &'a Spanned<String>,
    /// Its authority, where one is written.
    pub authority: Option<&'a Spanned<String>>,
}

impl Named<'_> {
    /// Its host, as its address names it ([`host_of`]).
    #[must_use]
    pub fn host(&self) -> &str {
        host_of(&self.to.value)
    }

    /// Whether it is under `domain`, which the project's CA certifies: the
    /// domain's own name or one below it.
    #[must_use]
    pub fn under(&self, domain: &str) -> bool {
        let host = self.host().to_ascii_lowercase();
        let domain = domain.to_ascii_lowercase();
        host == domain || host.ends_with(&format!(".{domain}"))
    }
}

/// The host of a receiver's address `to`: between `https://` and its port
/// or path -- an IPv6 literal in its brackets whole.
#[must_use]
pub fn host_of(to: &str) -> &str {
    let host = to
        .strip_prefix("https://")
        .unwrap_or(to)
        .split(['/', '?'])
        .next()
        .unwrap_or_default();
    if host.starts_with('[') {
        return host.split_inclusive(']').next().unwrap_or(host);
    }
    host.rsplit_once(':').map_or(host, |(host, _)| host)
}

/// Whether `host` is an address, however it is written: an IPv6 literal
/// in brackets, or an IPv4 address in any form a resolver reads as one --
/// a host whose last label is a number, decimal or `0x` hexadecimal, as
/// the URL standard and `inet_aton` read `10.2`, `167772674` and `0xa.0.2.2`
/// (WHATWG URL, "ends in a number").
fn an_address(host: &str) -> bool {
    let last = host
        .trim_end_matches('.')
        .rsplit('.')
        .next()
        .unwrap_or_default();
    let number = !last.is_empty() && last.bytes().all(|byte| byte.is_ascii_digit());
    let hexadecimal = last
        .strip_prefix("0x")
        .or_else(|| last.strip_prefix("0X"))
        .is_some_and(|digits| digits.bytes().all(|byte| byte.is_ascii_hexdigit()));
    host.starts_with('[') || number || hexadecimal
}

impl Telemetry {
    /// The journal's receiver.
    #[must_use]
    pub fn journal(&self) -> Named<'_> {
        Named {
            field: "telemetry",
            to: &self.to,
            authority: self.authority.as_ref(),
        }
    }

    /// The security receiver, where the project names one.
    #[must_use]
    pub fn security(&self) -> Option<Named<'_>> {
        self.security.as_ref().map(|security| Named {
            field: "telemetry.security",
            to: &security.value.to,
            authority: security.value.authority.as_ref(),
        })
    }

    /// Every receiver the project names, the journal's first.
    #[must_use]
    pub fn receivers(&self) -> Vec<Named<'_>> {
        std::iter::once(self.journal())
            .chain(self.security())
            .collect()
    }
}

impl Described for Telemetry {
    const BLOCK: &'static Block = {
        let (to, authority, security) = match None::<&Self> {
            Some(Self {
                to,
                authority,
                security,
            }) => (Some(to), Some(authority), Some(security)),
            None => (None, None, None),
        };
        &Block {
            name: "Telemetry",
            help: "Where the project's telemetry is received: a receiver of OTLP/HTTP every \
                   machine of the project ships its journal to (roadmap M7.5).",
            closed: true,
            fields: &[
                Field::of(
                    to,
                    "to",
                    Kind::Fact,
                    Absence::Refused(
                        "the receiver every machine of the project ships its journal to, \
                            `https://` with a domain and the receiver's name, never an address \
                            (decision 0122); atomos cannot know where it is",
                    ),
                    "The receiver's address: `https://`, its host -- a name, never an address -- \
                        its port where it is not 443, and a path where it is under one: the base \
                        of OTLP/HTTP's paths, `/v1/logs` after it.",
                ),
                Field::of(
                    authority,
                    "authority",
                    Kind::Fact,
                    Absence::Nothing(
                        "none: the receiver is under the project's domain, which the project's CA \
                            certifies; refused for a receiver outside it, whose authority atomos \
                            cannot know (decision 0122, item 7)",
                    ),
                    "The certificate of the authority that certifies a receiver outside the \
                        project's domain, PEM: the one the shipper takes it by. None where the \
                        receiver is under the domain, which the project's CA certifies.",
                ),
                Field::of(
                    security,
                    "security",
                    Kind::Feature,
                    Absence::Nothing(
                        "none: no receiver but the journal's, which is sent every security \
                            event already, with its OCSF class",
                    ),
                    "A security information and event management system (SIEM) that the \
                        project's security events, and only those, are sent to as well.",
                ),
            ],
        }
    };
}

impl Described for Receiver {
    const BLOCK: &'static Block = {
        let (to, authority) = match None::<&Self> {
            Some(Self { to, authority }) => (Some(to), Some(authority)),
            None => (None, None),
        };
        &Block {
            name: "Receiver",
            help: "A receiver the project sends events to besides the journal's, named as the \
                   journal's receiver is.",
            closed: true,
            fields: &[
                Field::of(
                    to,
                    "to",
                    Kind::Fact,
                    Absence::Refused(
                        "the receiver the security events are sent to, `https://` with a domain \
                            and the receiver's name, never an address (decision 0122); atomos \
                            cannot know where it is",
                    ),
                    "The receiver's address, as the journal's `to` is written: `https://`, its \
                        host -- a name, never an address -- its port where it is not 443, and a \
                        path where it is under one.",
                ),
                Field::of(
                    authority,
                    "authority",
                    Kind::Fact,
                    Absence::Nothing(
                        "none: the receiver is under the project's domain, which the project's CA \
                            certifies; refused for a receiver outside it, whose authority atomos \
                            cannot know (decision 0122, item 7)",
                    ),
                    "The certificate of the authority that certifies the receiver outside the \
                        project's domain, PEM.",
                ),
            ],
        }
    };
}

/// The vault's entry that holds the certificate `machine` shows the
/// receiver, the chain above it and its key: its own, as each machine's
/// receiver key is (decision 0098).
#[must_use]
pub fn entry(machine: impl std::fmt::Display) -> String {
    format!("telemetry_{machine}")
}

/// The file beside the project's keys that holds `machine`'s certificate
/// and the chain above it -- public, and read by the build for when it
/// ends.
#[must_use]
pub fn public_file(machine: &str) -> String {
    format!("telemetry-{machine}.crt")
}

/// Whose a provider's service is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Account {
    /// The updater's root: the velocity brake's ledger is on the ESP, and
    /// root's.
    Updater,
    /// The named account of the service whose runtime directory keeps
    /// what it answers.
    Named(&'static str),
}

/// A provider of metrics of atomos's own: the one declaration its socket,
/// its service -- an instance a connection, as systemd's own providers
/// are -- and the shipper's settings are written from, so that the name
/// the shipper connects to is the name the socket listens at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Provider {
    /// Its interface: the families' names begin with it, and its socket
    /// is `/run/systemd/report/<interface>`.
    pub interface: &'static str,
    /// Its service's template, `<unit>@.service`, and its socket's,
    /// `<unit>.socket`.
    pub unit: &'static str,
    /// What its service does.
    pub description: &'static str,
    /// The command that answers a connection, its standard input and
    /// output.
    pub command: &'static [&'static str],
    /// Whose its service is.
    pub account: Account,
    /// What of the machine's `/run` it reads, alone of `/run`: a directory
    /// another service makes, which may not be there yet.
    pub reads: &'static [&'static str],
    /// The sockets of other services of the machine it asks, shown in its
    /// `/run` beside what it reads and reached over local sockets alone:
    /// none, and it reaches no socket at all but the connection it answers.
    pub asks: &'static [&'static str],
}

/// The velocity brake's families (decision 0097), read from its ledger
/// and the clocks it counts by, as `atomos-update brake` reads them: those
/// its clock unit leaves in `/run/atomos-brake`, and whether the clock is
/// set, as the time service says it over its interface
/// ([`super::time::INTERFACE`]; D-20261224-1329-4, D-20261225-0926-5) --
/// without which every act would count in every window.
pub const BRAKE: Provider = Provider {
    interface: atomos_brake::metrics::INTERFACE,
    unit: "atomos-brake-metrics",
    description: "Answer the velocity brake's metrics for the machine's telemetry",
    command: &[super::update::PROGRAM, "brake", "metrics"],
    account: Account::Updater,
    reads: &[atomos_brake::clock::DIRECTORY],
    asks: &[super::time::INTERFACE],
};

/// What the firewall's sets hold (decision 0092), read from the record the
/// settling put in the sets' runtime directory.
pub const SETS: Provider = Provider {
    interface: atomos_feeds::program::INTERFACE,
    unit: "atomos-feeds-metrics",
    description: "Answer what the firewall's sets hold for the machine's telemetry",
    command: &[crate::threats::PROGRAM, "metrics"],
    account: Account::Named(crate::threats::SETS),
    reads: &["/run/atomos-feeds-sets"],
    asks: &[],
};

/// Every provider atomos declares.
pub const PROVIDERS: [Provider; 2] = [BRAKE, SETS];

/// The provider declared with `interface`, if any.
#[must_use]
pub fn provider(interface: &str) -> Option<Provider> {
    PROVIDERS
        .into_iter()
        .find(|provider| provider.interface == interface)
}

/// The providers this machine runs, whose metrics it reads and ships, as
/// the modules that install the programs decide: the velocity brake's
/// where versions are pushed to it (decision 0097), the firewall's sets'
/// where they are filled (decision 0092).
#[must_use]
pub fn providers(config: &Config) -> Vec<Provider> {
    let mut providers = Vec::new();
    if config.receives_pushes() {
        providers.push(BRAKE);
    }
    if crate::threats::fills_sets(config) {
        providers.push(SETS);
    }
    providers
}

/// Check the block on its own terms: each receiver's address, and a
/// security receiver that is another than the journal's.
///
/// # Errors
///
/// [`Error::Invalid`] at a receiver's `to`, where it names the receiver by
/// an address, however written ([`an_address`]), or is no `https://`
/// address of a receiver; at `telemetry.security.to` where it is the
/// journal's receiver, which takes every security event already.
pub(crate) fn validate(path: &str, block: &Spanned<Telemetry>) -> Result<(), Error> {
    for receiver in block.value.receivers() {
        addressed(path, receiver)?;
    }
    let Some(security) = block.value.security() else {
        return Ok(());
    };
    if endpoint(&security.to.value) != endpoint(&block.value.to.value) {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(security.to),
        field: "telemetry.security.to".to_owned(),
        problem: "the journal's receiver named again as the security receiver".to_owned(),
        expected: "another receiver than telemetry.to, or no security block".to_owned(),
        found: format!("{:?}", security.to.value),
        remedy: "take the security block out: the journal's receiver is sent every security \
                 event already, with its OCSF class -- a security receiver is for a system of its \
                 own, a SIEM, that is sent those events alone"
            .to_owned(),
    }
    .at())
}

/// The receiver an address `to` names, however it is written: its host in
/// lower case, its port -- HTTPS's own, 443, where it names none -- and its
/// path without a closing `/`.
fn endpoint(to: &str) -> (String, &str, &str) {
    let rest = to.strip_prefix("https://").unwrap_or(to);
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let host = host_of(to);
    let port = authority
        .get(host.len()..)
        .and_then(|after| after.strip_prefix(':'))
        .unwrap_or("443");
    (host.to_ascii_lowercase(), port, path.trim_end_matches('/'))
}

/// Check `receiver`'s address: an `https://` address of a receiver, by its
/// name.
fn addressed(path: &str, receiver: Named<'_>) -> Result<(), Error> {
    let to = receiver.to;
    let field = format!("{}.to", receiver.field);
    if an_address(receiver.host()) {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(to),
            field,
            problem: "a receiver named by an address".to_owned(),
            expected: "the receiver's name: https://telemetry.office.example.com:4318".to_owned(),
            found: format!("{:?}", to.value),
            remedy: "name the receiver: no certificate the shipper takes names an address -- \
                     the project's CA certifies names under the domain alone, and another \
                     authority is taken for the receiver's name"
                .to_owned(),
        }
        .at());
    }
    if super::https_url(&to.value, false) {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(to),
        field,
        problem: "not the address of a receiver over HTTPS".to_owned(),
        expected: "https://, a host, a port where it is not 443, and a path where the receiver \
                   is under one: https://telemetry.office.example.com:4318"
            .to_owned(),
        found: format!("{:?}", to.value),
        remedy: "write where the receiver of OTLP/HTTP is: the journal leaves a machine \
                 encrypted, to an address whose certificate the machine checks, with no account \
                 or password in it -- the machine proves who it is with its certificate"
            .to_owned(),
    }
    .at())
}

/// Check each receiver against the project's `domain`: one under the
/// domain is the project's CA's, and names no authority of its own; one
/// outside it names the authority it is certified by, a root the shipper
/// can take it by alone (`atomos_pki::authority::a_root_alone`). An
/// address is refused before, by [`validate`].
///
/// # Errors
///
/// [`Error::Invalid`] at a receiver's `to` where it is outside the domain
/// and names no authority; at its `authority` for one beside a receiver
/// under the domain, or one that is no such root.
pub(crate) fn validate_receiver(
    path: &str,
    block: &Spanned<Telemetry>,
    domain: &str,
) -> Result<(), Error> {
    for receiver in block.value.receivers() {
        certified(path, receiver, domain)?;
    }
    Ok(())
}

/// Check `receiver` against the project's `domain`, as [`validate_receiver`]
/// says.
fn certified(path: &str, receiver: Named<'_>, domain: &str) -> Result<(), Error> {
    let to = receiver.to;
    let invalid = |location: crate::error::Location,
                   field: String,
                   (problem, found): (String, String),
                   (expected, remedy): (&str, &str)| {
        crate::error::Invalid {
            path: path.to_owned(),
            location,
            field,
            problem,
            expected: expected.to_owned(),
            found,
            remedy: remedy.to_owned(),
        }
        .at()
    };
    let host = receiver.host();
    let named = receiver.field;
    match (receiver.under(domain), receiver.authority) {
        (true, None) => Ok(()),
        (true, Some(authority)) => Err(invalid(
            at(authority),
            format!("{named}.authority"),
            (
                format!("an authority for {host}, which the project's CA certifies"),
                "a certificate".to_owned(),
            ),
            (
                "none: the receiver is under the project's domain",
                "take it out: a receiver under the project's domain is taken by the project's \
             root alone, and by no other authority",
            ),
        )),
        (false, None) => Err(invalid(
            at(to),
            format!("{named}.to"),
            (
                format!(
                    "a receiver outside the project's domain {domain}, with no authority named"
                ),
                format!("{:?}", to.value),
            ),
            (
                &format!(
                    "a receiver under {domain}, or `authority:` beside it, the certificate of the \
                 authority that certifies {host}"
                ),
                "name the authority that certifies the receiver, its certificate in PEM, which the \
             shipper then takes it by for its host alone -- or move the receiver under the \
             project's domain, where the project's CA certifies it",
            ),
        )),
        (false, Some(authority)) => {
            let pem = &authority.value;
            atomos_pki::authority::a_root_alone(pem, std::time::SystemTime::now()).map_err(
                |error| {
                    invalid(
                        at(authority),
                        format!("{named}.authority"),
                        (
                            format!(
                                "not a root the shipper can take the receiver by alone: {}",
                                atomos_error::said(&error)
                            ),
                            format!("{} PEM block(s)", pem.matches("-----BEGIN ").count()),
                        ),
                        (
                            "the root certificate, PEM, that signed itself and has not ended: \
                             -----BEGIN CERTIFICATE----- ... -----END CERTIFICATE-----",
                            "write the certificate of the root authority above the receiver's, \
                             and nothing else: no key, no intermediate -- the shipper trusts \
                             it alone, and finds no root above an intermediate",
                        ),
                    )
                },
            )
        }
    }
}
