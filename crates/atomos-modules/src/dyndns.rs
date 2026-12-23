// SPDX-License-Identifier: Apache-2.0

//! `dyndns` -- the instance's domain kept pointing at this machine's public
//! address (Q-135), by `atomos-dyndns`, a program of atomos's own
//! ([decision 0038](../../../docs/decisions/0038-the-dyndns-program.md)).
//!
//! What the build writes for it:
//!
//! - **Its settings**, `/etc/atomos/dyndns`: the protocol, the server, the
//!   account or the key's name, the domain, and where the address comes from
//!   -- the exposed network's interface, which carries the network's name, or
//!   `address_from` and how often to ask it. Names only, never a secret.
//! - **Its unit**, through the unit module and so under the baseline every unit
//!   carries: a user systemd makes up for it, the internet to reach the
//!   provider, netlink where it watches the interface, and the secret as the
//!   credential the keyring gives it as it starts (decision 0033) --
//!   read into the unit's own credential directory, in memory.
//! - **The keyring's table** for it: the unit's credential is the vault's entry
//!   the block names, and nothing else is given it.
//! - **Debian's certificates**, where it speaks HTTPS -- to a dyndns2 provider,
//!   or to `address_from` -- which the program checks every server against.
//!
//! The program itself is not written here: it is one of the programs atomos
//! ships for the target, beside the keyring, and the build puts it into
//! the image with the vault it needs.

use atomos_config::schema::dyndns::{CREDENTIAL, PROGRAM, Protocol, SETTINGS, UNIT};
use atomos_config::schema::vault::{CREDENTIAL_TABLES, GIVE};
use atomos_config::schema::{Config, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module, ModuleId, Runs};
use atomos_modulekit::step::Step;
use atomos_yaml::Spanned;

use crate::apt::{self, Request};
use crate::systemd::{self, Kind, Network, Service};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("dyndns");

/// Debian's certificate store, which HTTPS is checked against.
const CERTIFICATES: &str = "ca-certificates";

/// Debian's OpenSSL, which the program is linked against for its HMAC, its
/// randomness and its base64 (decisions 0039 and 0040).
const OPENSSL: &str = "libssl3t64";

/// The program's part of the keyring's table.
fn table() -> String {
    format!("{CREDENTIAL_TABLES}/dyndns")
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
        .filter(|_| config.vault.is_some())
}

impl Module for Dyndns {
    fn id(&self) -> ModuleId {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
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
        let unit = format!("{}/{UNIT}", systemd::DIRECTORY);
        let mut step = Step::new(
            ID,
            format!(
                "Keep {} pointing at this machine by {}",
                domain.value,
                protocol.word()
            ),
            crate::limits::WRITES,
        )
        .reads(Place::path(format!("{}/{UNIT}", systemd::PACKAGED)))
        .writes(Place::path(SETTINGS))
        .writes(Place::path(table()))
        .writes(Place::path(&unit))
        .writes(Place::path(format!(
            "{}/multi-user.target.wants/{UNIT}",
            systemd::DIRECTORY
        )))
        .declared("dyndns.protocol", at(&dyndns.protocol))
        .with("protocol", protocol.word())
        .with("server", dyndns.server.value.as_str())
        .with("account", account.value.as_str())
        .with("entry", secret.value.entry())
        .with("domain", domain.value.as_str());
        if let Some(from) = &dyndns.address_from {
            step = step
                .with("address_from", from.value.as_str())
                .with("every", atomos_config::schema::dyndns::EVERY.to_string());
        } else if let Some(public) = config.exposed_network() {
            // Of several ways out the internet reaches into, the first's
            // (Q-272): the address the machine is reached at while it is up.
            step = step.with("interface", public.name.value.as_str());
        } else {
            return Ok(Vec::new());
        }
        // The packages in a step of their own, which the plan can put first:
        // a provider changed is not a package installed again (Q-106). The
        // library the program is linked against always; the certificates
        // where it speaks HTTPS.
        let https = protocol == Protocol::Dyndns2 || dyndns.address_from.is_some();
        let packages: Vec<&str> = if https {
            vec![OPENSSL, CERTIFICATES]
        } else {
            vec![OPENSSL]
        };
        Ok(vec![
            apt::installing(
                Step::new(
                    ID,
                    if https {
                        "Install the OpenSSL atomos-dyndns links, and certificates HTTPS is \
                         checked against"
                    } else {
                        "Install the OpenSSL atomos-dyndns links"
                    },
                    crate::limits::INSTALLS,
                ),
                packages.iter().copied(),
            )
            .declared("dyndns.protocol", at(&dyndns.protocol))
            // Into the key, as whether it speaks HTTPS is no input of its
            // own: the run installs what the step declared.
            .with("installs", packages.join(" ")),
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
        let protocol = input("protocol")?;
        let account = match protocol {
            "dyndns2" => "username",
            "rfc2136" => "key_name",
            other => {
                return Err(Error::Unsupported {
                    module: ID,
                    problem: format!("{other:?} is no protocol the program speaks"),
                });
            }
        };
        let source = match (
            step.inputs.get("address_from"),
            step.inputs.get("interface"),
        ) {
            (Some(from), _) => format!("address_from {from}\nevery {}\n", input("every")?),
            (None, Some(interface)) => format!("interface {interface}\n"),
            (None, None) => {
                return Err(Error::Unsupported {
                    module: ID,
                    problem: "a step that says nowhere the address comes from, which the \
                              planner does not produce"
                        .to_owned(),
                });
            }
        };

        systemfile::install(
            build.image,
            &SystemFile {
                path: SETTINGS.to_owned(),
                contents: format!(
                    "protocol {protocol}\nserver {}\n{account} {}\ndomain {}\n{source}",
                    input("server")?,
                    input("account")?,
                    input("domain")?
                ),
                because: "what atomos-dyndns keeps, where and how (dyndns)".to_owned(),
            },
        )?;
        let unit = UNIT.trim_end_matches(".service");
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
        systemd::install(
            build.image,
            &Service {
                kind: Kind::Exec,
                // The kernel says when the interface's address changes; with
                // `address_from` there is nothing of the kernel's to ask.
                netlink: step.inputs.contains_key("interface"),
                credentials: vec![(CREDENTIAL.to_owned(), GIVE.to_owned())],
                // Asked once there is a way out, once the provider's name
                // can be asked -- the machine's resolver is up before
                // `nss-lookup.target`, and a first update asked before it
                // waits a minute for its second -- and once the keyring that
                // gives the secret answers.
                after: vec![
                    "network-online.target".to_owned(),
                    "nss-lookup.target".to_owned(),
                    atomos_config::schema::vault::KEYRING_UNIT.to_owned(),
                ],
                wants: vec!["network-online.target".to_owned()],
                ..Service::new(
                    unit,
                    "Keep the instance's domain pointing at this machine's public address",
                )
                .running(&[PROGRAM])
                .reaching(Network::Internet)
                .wanted_by("multi-user.target")
            },
        )
    }
}
