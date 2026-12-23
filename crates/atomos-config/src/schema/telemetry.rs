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
//! A fact of the project's, written once in its file: where its receiver
//! is. Without the block nothing leaves a machine, and each keeps its own
//! journal as `journal.keep` says. With it, every machine keeps its journal
//! as before -- sealed where it is kept on a pool -- and ships it too,
//! read from journald's own files by `atomos-node`, so that the journal is
//! the buffer while the receiver is away.
//!
//! The machine proves who it is with a certificate of the internal CA's
//! (§12f): a client's, for its name under the project's domain, issued by
//! the CA's clients' intermediate and kept in the project's vault, a
//! certificate and key for each machine ([`entry`]); the build makes it
//! where the vault lacks it, and again in its last thirty days
//! (`atomos_node::settings::RENEWED_WITHIN`), and the keyring gives it to
//! the shipper's unit
//! alone. The receiver is checked against the machine's trust store, which
//! holds the project's root wherever the project has one (the `trust`
//! module), and Debian's authorities. What a person's own session says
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
pub const PROGRAM: &str = "/usr/lib/atomos/atomos-node";

/// Its unit.
pub const UNIT: &str = "atomos-node-journal.service";

/// Its state directory under `/var/lib`, which keeps the cursor: how far
/// each of journald's files was shipped. It shares the journal's fate --
/// kept on the pool where the journal is, in memory where it is -- so that
/// a start neither ships a kept journal again nor skips a fresh one.
pub const STATE: &str = "atomos-node";

/// The block itself.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Telemetry {
    /// The receiver's address: `https://`, its host, its port where it is
    /// not 443, and a path where it is under one -- the base of OTLP/HTTP's
    /// paths, `/v1/logs` after it.
    pub to: Spanned<String>,
}

impl Described for Telemetry {
    const BLOCK: &'static Block = {
        let (to,) = match None::<&Self> {
            Some(Self { to }) => (Some(to),),
            None => (None,),
        };
        &Block {
            name: "Telemetry",
            help: "The block itself.",
            closed: true,
            fields: &[Field::of(
                to,
                "to",
                Kind::Fact,
                Absence::Refused(
                    "the receiver every machine of the project ships its journal to, `https://` \
                        with a domain (decision 0122); atomos cannot know where it is",
                ),
                "The receiver's address: `https://`, its host, its port where it is not 443, and a \
                    path where it is under one -- the base of OTLP/HTTP's paths, `/v1/logs` after \
                    it.",
            )],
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
/// [`Error::Invalid`] at `to`, where it is no `https://` address of a
/// receiver.
pub(crate) fn validate(path: &str, block: &Spanned<Telemetry>) -> Result<(), Error> {
    let to = &block.value.to;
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
