// SPDX-License-Identifier: Apache-2.0

//! `dyndns` -- the instance's domain kept pointing at this machine's public
//! address (Q-135), by `atomos-dyndns`, a program of atomos's own
//! ([decision 0038](../../../docs/decisions/0038-the-dyndns-program.md)).
//!
//! What the build writes for it:
//!
//! - **Its settings**, `/etc/atomos/dyndns`, written by the type the program
//!   reads them as ([`atomos_dyndns::settings::Settings`], decision 0367):
//!   the protocol, the server, the account or the key's name, the domain,
//!   and where the address comes from -- the exposed network's interface,
//!   which carries the network's name, or `address_from` and how often to
//!   ask it. Names only, never a secret.
//! - **Its unit**, through the unit module and so under the baseline every unit
//!   carries: a user systemd makes up for it, the internet to reach the
//!   provider, netlink where it watches the interface, and the secret as the
//!   credential the keyring gives it as it starts (decision 0033) --
//!   read into the unit's own credential directory, in memory.
//! - **The keyring's table** for it: the unit's credential is the vault's entry
//!   the block names, and nothing else is given it.
//! - **Debian's certificates**, which the program checks every server
//!   against: it speaks TLS alone -- HTTPS to a dyndns2 provider and to
//!   `address_from`, DNS over TLS (RFC 7858) to a zone's primary.
//!
//! The program itself is not written here: it is one of the programs atomos
//! ships for the target, beside the keyring, and the build puts it into
//! the image with the vault it needs.

use std::time::Duration;

use atomos_config::layers::Layer;
use atomos_config::schema::dyndns::{EVERY, Protocol, UNIT};
use atomos_config::schema::vault::GIVE;
use atomos_config::schema::{Config, at};
use atomos_dyndns::CREDENTIAL;
use atomos_dyndns::settings::{FILE as SETTINGS, Keeping, Settings, Source};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId, Runs};
use atomos_modulekit::step::Step;
use atomos_program_manifest::{Kind, Network, ProgramManifest};
use atomos_yaml::Spanned;

use crate::apt::{self, Request};
use crate::systemd::{self, Service, Stage};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("dyndns");

/// The most atomos-dyndns held in the acceptance runs, in bytes
/// (measurement 0570): what its unit is throttled above, with a quarter to
/// spare (decision 0411 item 8).
const HELD: u64 = 4_771_840;

/// Its tasks: its loop and its resolver's threads, and room.
const TASKS: u32 = 8;

/// Debian's certificate store, which every server the program asks over TLS
/// is checked against.
const CERTIFICATES: &str = "ca-certificates";

/// Debian's OpenSSL, which the program is linked against for its HMAC, its
/// randomness and its base64 (decisions 0039 and 0040).
const OPENSSL: &str = "libssl3t64";

/// The program's part of the keyring's table.
fn table() -> String {
    format!("{}/dyndns", atomos_vault::CREDENTIAL_TABLES)
}

/// The module.
#[derive(Debug)]
pub struct Dyndns;

/// What keeps the domain of `config`, and the domain: where it has one and
/// a vault, which opens at boot and gives the program its secret.
fn kept(config: &Config) -> Option<(&atomos_config::schema::dyndns::Dyndns, &Spanned<String>)> {
    config
        .dyndns
        .as_ref()
        .zip(config.domain.as_ref())
        .filter(|_| config.vault_opened_at_boot().is_some())
}

impl Module for Dyndns {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        &[systemfile::ID, systemd::ID, apt::ID]
    }

    /// `atomos-dyndns`, everyone's to run.
    fn programs(&self) -> &'static [Runs] {
        &[Runs {
            program: &atomos_programs::DYNDNS,
            mode: 0o755,
        }]
    }

    /// Where the domain is kept -- a domain, a dyndns block and a vault:
    /// the condition its units are written on.
    fn runs(&self, config: &Config, _: &atomos_programs::Program) -> bool {
        kept(config).is_some()
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Dyndns {
    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let Some((dyndns, domain)) = kept(config) else {
            return Ok(Vec::new());
        };
        let protocol = dyndns.protocol.value;
        let (account, secret) = match protocol {
            Protocol::Dyndns2 => (&dyndns.username, &dyndns.password),
            Protocol::Rfc2136 => (&dyndns.key_name, &dyndns.key),
        };
        let (Some(account), Some(secret)) = (account, secret) else {
            return Ok(Vec::new());
        };
        let source = if let Some(from) = &dyndns.address_from {
            Source::Asked {
                url: from.value.as_written().to_owned(),
                every: Duration::from_secs(u64::from(EVERY)),
            }
        } else if let Some(public) = config.exposed_network() {
            // Of several ways out the internet reaches into, the first's
            // (Q-272): the address the machine is reached at while it is up.
            Source::Interface(public.name.value.clone())
        } else {
            return Ok(Vec::new());
        };
        let server = dyndns.server.value.as_written().to_owned();
        let settings = Settings {
            domain: domain.value.clone(),
            keeping: match protocol {
                Protocol::Dyndns2 => Keeping::Dyndns2 {
                    server,
                    username: account.value.clone(),
                },
                Protocol::Rfc2136 => Keeping::Rfc2136 {
                    server,
                    key_name: account.value.clone(),
                },
            },
            source,
        }
        .written()
        .map_err(systemfile::unwritable(ID))?;
        let unit = format!("{}/{UNIT}", systemd::DIRECTORY);
        let step = systemd::presets::deciding(Step::new(
            ID,
            format!(
                "Keep {} pointing at this machine by {}",
                domain.value,
                protocol.word()
            ),
            crate::limits::WRITES,
        ))
        .reads(Place::path(format!("{}/{UNIT}", systemd::PACKAGED)))
        .writes(Place::path(SETTINGS))
        .writes(Place::path(table()))
        .writes(Place::path(&unit))
        .writes(systemd::profile_beside(UNIT))
        .writes(Place::path(format!(
            "{}/multi-user.target.wants/{UNIT}",
            systemd::DIRECTORY
        )))
        .declared("dyndns.protocol", at(&dyndns.protocol))
        .with("settings", settings)
        .with("entry", secret.value.entry());
        // The packages in a step of their own, which the plan can put first:
        // a provider changed is not a package installed again (Q-106). The
        // library the program is linked against, and the certificates every
        // server it asks over TLS is checked against.
        let packages = [OPENSSL, CERTIFICATES];
        Ok(vec![
            apt::installing(
                Step::new(
                    ID,
                    "Install the OpenSSL atomos-dyndns links, and the certificates TLS is checked \
                     against",
                    crate::limits::INSTALLS,
                ),
                packages,
            )
            .declared("dyndns.protocol", at(&dyndns.protocol)),
            step,
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let input = |name: &str| {
            step.inputs
                .get(name)
                .map(String::as_str)
                .ok_or_else(|| Error::Unsupported {
                    module: ID,
                    problem: format!(
                        "a step with no {name} in it, which the planner does not produce"
                    ),
                })
        };
        if !step.installs.is_empty() {
            return apt::install(build, &Request::declared(step)?);
        }
        let settings = input("settings")?;
        // The kernel says when the interface's address changes; with
        // `address_from` there is nothing of the kernel's to ask.
        let netlink = match atomos_dyndns::settings::read(settings.as_bytes()) {
            Ok(read) => matches!(read.source, Source::Interface(_)),
            Err(error) => {
                return Err(Error::Unsupported {
                    module: ID,
                    problem: format!(
                        "a step whose settings do not read, which the planner does not \
                         produce: {}",
                        atomos_error::said(&error)
                    ),
                });
            }
        };
        systemfile::install(
            build.image,
            &SystemFile {
                path: SETTINGS.to_owned(),
                contents: settings.to_owned(),
                because: "what atomos-dyndns keeps, where and how (dyndns)".to_owned(),
            },
        )?;
        // Root's alone, as every part of the table is: the names are nobody
        // else's business.
        build
            .image
            .write(
                &table(),
                format!(
                    "# Written by atomos: atomos-dyndns is given the account's secret, the\n\
                     # vault's entry the dyndns block names (Q-135).\n\
                     give\t{UNIT}\t{CREDENTIAL}\t{}\n",
                    input("entry")?
                )
                .as_bytes(),
                0o600,
            )
            .map_err(|error| Error::tree(ID, "its part of the keyring's table", error))?;
        systemd::install(build.image, ID, &unit(netlink))
    }
}

/// atomos-dyndns's unit: its program ([`manifest`]), started once the
/// provider's name can be asked -- the machine's resolver is up before
/// `nss-lookup.target` -- the vault that gives the secret waited for as its
/// credential says (Q-499); never after the network
/// (`network-online.target`), which `multi-user.target`, waiting for it,
/// would wait for too, and a network that never answers would hold the
/// boot. The program waits for the way out itself: an interface's address
/// as the kernel announces it, or a provider that could not be reached
/// asked again a minute later.
fn unit(netlink: bool) -> Service {
    let mut service = Service::declared(manifest(netlink)).in_layer(Layer::Agent);
    service.after = vec!["nss-lookup.target".to_owned()];
    service.at_boot(
        Stage::MultiUser,
        "the provider is told the machine's address as it changes, which nothing asks for",
    )
}

/// atomos-dyndns, as the build knows it (decision 0323): a user of the
/// moment that reaches the network, asks the kernel over netlink where it
/// follows an interface -- `netlink` -- and is handed the account's secret
/// by the keyring.
fn manifest(netlink: bool) -> ProgramManifest {
    ProgramManifest {
        kind: Kind::Exec,
        network: Network::Internet,
        netlink,
        credentials: vec![(CREDENTIAL.to_owned(), GIVE.to_owned())],
        // The most it held in the acceptance runs (measurement 0570), with
        // a quarter to spare; its threads, its resolver's among them.
        limits: atomos_program_manifest::Limits::throttled(HELD, TASKS),
        ..ProgramManifest::new(
            UNIT.trim_end_matches(".service"),
            "Keep the instance's domain pointing at this machine's public address",
        )
        .program(&atomos_programs::DYNDNS, &[])
    }
}
