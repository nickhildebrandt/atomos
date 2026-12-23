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
//! What it does not do yet, and where that is: the receiving side --
//! atomos's own stores, `VictoriaLogs` and `VictoriaMetrics`, their retention
//! from the YAML and the front that asks every machine for its
//! certificate -- is the Management Server's (roadmap M7.6, M9.23, M9.30);
//! a class's devices, which would share one certificate, wait for the
//! device key each TPM makes for itself (M18.10).

use atomos_yaml::Spanned;
use serde::Deserialize;

use super::at;
use crate::error::Error;
use crate::schema::registry::{Absence, Block, Described, Field, Kind};

/// The program that ships the journal.
pub const PROGRAM: &str = atomos_programs::NODE.path;

/// Its unit.
pub const UNIT: &str = "atomos-node-journal.service";

/// Its state directory under `/var/lib`, which keeps the cursor: how far
/// each of journald's files was shipped. It shares the journal's fate --
/// kept on the pool where the journal is, in memory where it is -- so that
/// a start neither ships a kept journal again nor skips a fresh one.
pub const STATE: &str = "atomos-node";

/// Where the build puts the authority a receiver outside the project's
/// domain is certified by, as the project names it (`authority`), in PEM:
/// the one the shipper takes that receiver by, which its settings name.
pub const AUTHORITY: &str = "/etc/atomos/telemetry-authority.pem";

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
    /// The receiver's host, as `to` names it ([`host_of`]).
    #[must_use]
    pub fn host(&self) -> &str {
        host_of(&self.to.value)
    }

    /// Whether the receiver is under `domain`, which the project's CA
    /// certifies: the domain's own name or one below it.
    #[must_use]
    pub fn under(&self, domain: &str) -> bool {
        let host = self.host().to_ascii_lowercase();
        let domain = domain.to_ascii_lowercase();
        host == domain || host.ends_with(&format!(".{domain}"))
    }
}

impl Described for Telemetry {
    const BLOCK: &'static Block = {
        let (to, authority) = match None::<&Self> {
            Some(Self { to, authority }) => (Some(to), Some(authority)),
            None => (None, None),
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
            ],
        }
    };
}

/// The vault's entry that holds the certificate `machine` shows the
/// receiver, the chain above it and its key: its own, as each machine's
/// receiver key is (decision 0098).
#[must_use]
pub fn entry(machine: &str) -> String {
    format!("telemetry_{machine}")
}

/// The file beside the project's keys that holds `machine`'s certificate
/// and the chain above it -- public, and read by the build for when it
/// ends.
#[must_use]
pub fn public_file(machine: &str) -> String {
    format!("telemetry-{machine}.crt")
}

/// Check the block on its own terms.
///
/// # Errors
///
/// [`Error::Invalid`] at `to`, where it names the receiver by an address,
/// however written ([`an_address`]), or is no `https://` address of a
/// receiver.
pub(crate) fn validate(path: &str, block: &Spanned<Telemetry>) -> Result<(), Error> {
    let to = &block.value.to;
    if an_address(block.value.host()) {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(to),
            field: "telemetry.to".to_owned(),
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
        field: "telemetry.to".to_owned(),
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

/// Check the receiver against the project's `domain`: one under the domain
/// is the project's CA's, and names no authority of its own; one outside it
/// names the authority it is certified by, a root the shipper can take it
/// by alone (`atomos_vault::authority::a_root_alone`). An address is
/// refused before, by [`validate`].
///
/// # Errors
///
/// [`Error::Invalid`] at `to` for a receiver outside the domain that names
/// no authority; at `authority` for one beside a receiver under the
/// domain, or one that is no such root.
pub(crate) fn validate_receiver(
    path: &str,
    block: &Spanned<Telemetry>,
    domain: &str,
) -> Result<(), Error> {
    let telemetry = &block.value;
    let to = &telemetry.to;
    let invalid = |location: crate::error::Location,
                   field: &str,
                   (problem, found): (String, String),
                   (expected, remedy): (&str, &str)| {
        crate::error::Invalid {
            path: path.to_owned(),
            location,
            field: field.to_owned(),
            problem,
            expected: expected.to_owned(),
            found,
            remedy: remedy.to_owned(),
        }
        .at()
    };
    let host = telemetry.host();
    match (telemetry.under(domain), &telemetry.authority) {
        (true, None) => Ok(()),
        (true, Some(authority)) => Err(invalid(
            at(authority),
            "telemetry.authority",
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
            "telemetry.to",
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
            atomos_vault::authority::a_root_alone(pem, std::time::SystemTime::now()).map_err(
                |error| {
                    invalid(
                        at(authority),
                        "telemetry.authority",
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
