// SPDX-License-Identifier: Apache-2.0

//! `printing` -- atomos's print service on a machine whose people print
//! (roadmap M12.72;
//! [decision 0249](../../../docs/decisions/0249-ipp-one-codec-for-the-print-service-and-its-client-printers-by-a-confirmed-key.md)),
//! by `atomos-printd`, a program of atomos's own.
//!
//! Where it runs, [`atomos_config::printing`] decides, and nothing else:
//! today a machine with a desktop session. Nothing of it is written in the
//! configuration yet -- a desktop that prints is atomos's standard, and the
//! printers, which the configuration is to name (the owner,
//! D-20261224-1340-2: "The configuration says where each is"), are not
//! named there until the study 00-printserver writes their schema -- so
//! its step is declared by the `desktop` block that brings it.
//!
//! What the build writes for it:
//!
//! - **Its account**, [`ACCOUNT`]: no home and no login, the owner of its
//!   state directory, its alone to enter -- where each job's document
//!   waits until the job is over. An account of its own and not a user of
//!   the moment: what it keeps between its runs is its own, and no later
//!   service is given its uid.
//! - **Root's directory for it**, `/etc/atomos-printd`
//!   ([`atomos_printd_interface::DIRECTORY`], its unit's
//!   `ConfigurationDirectory=`): where the printers and the print rights
//!   are handed to it as two files it reads and never writes, root's and
//!   not the service's, so that a service that owned the directory could
//!   not put a link where root later writes.
//! - **Its socket**, everyone's to connect to (`0666`): the one way a
//!   program of the machine prints, IPP over HTTP (RFC 8010 section 4). The
//!   service judges each caller itself, by the kernel's word (`SO_PEERCRED`,
//!   decision 0216) and the print rights.
//! - **Its unit**, through the unit module and so under the baseline every
//!   unit carries: started by its socket's first connection and handed the
//!   socket, ready once it says so, with no capability and no device, its
//!   threads bounded by the program's own count
//!   ([`atomos_printd_interface::MOST_THREADS`]), reaching over IP the
//!   local networks alone ([`NETWORKS`], `IPAddressAllow=`, held by the
//!   kernel), which a printer's address is one of. Nothing wants it: it
//!   ends a minute after the last connection once no job is left.
//!
//! **What stands in for what is not built yet.** The printers come from a
//! file written by hand into root's directory, each by its `ipps` address
//! and the key confirmed for it; the configuration will name them (the
//! owner, 2026-12-24: printers are not searched for), and the unit's reach
//! and the firewall then hold the service to exactly those addresses --
//! until then its reach is the local networks' (the study 00-printserver
//! carries the schema).
//!
//! The program itself is not written here: it is one of the programs atomos
//! ships for the target, and the build puts it into the image where this
//! module writes its units.

use std::sync::LazyLock;

use atomos_config::printing::{PRINTD_ACCOUNT, PRINTD_SOCKET, prints};
use atomos_config::schema::{Config, at};
use atomos_ip_address::{Family, LOCAL_NETWORK, Prefix, Scope};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId, Runs};
use atomos_modulekit::step::Step;
use atomos_program_manifest::{Kind, Limits, Network, ProgramManifest, User};

use crate::account::{self, Account};
use crate::apt::{self, Request};
use crate::systemd::{self, Framing, Listening, Service};
use crate::systemfile;

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("printing");

/// The service's account, which owns its state directory: its unit's name
/// too, without `.service`.
pub const ACCOUNT: &str = PRINTD_ACCOUNT;

/// The packages the print service needs: OpenSSL, which it links -- the
/// TLS a printer is spoken to over, held to the key confirmed for it
/// (decision 0249).
pub const PACKAGES: [&str; 1] = ["libssl3t64"];

/// The module.
#[derive(Debug)]
pub struct Printing;

impl Module for Printing {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        // The unit module it writes through, and the account module, whose
        // databases its account joins.
        &[systemfile::ID, systemd::ID, apt::ID, account::ID]
    }

    /// `atomos-printd`, run by its units as its own account.
    fn programs(&self) -> &'static [Runs] {
        &[Runs {
            program: &atomos_programs::PRINTD,
            mode: 0o755,
        }]
    }

    /// Where a person's programs print: the condition its units are
    /// written on.
    fn runs(&self, config: &Config, _: &atomos_programs::Program) -> bool {
        prints(config).is_some()
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Printing {
    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let Some(desktop) = prints(config) else {
            return Ok(Vec::new());
        };
        let step = apt::installing(
            Step::new(
                ID,
                "Install the print service, its socket and its account",
                crate::limits::INSTALLS,
            ),
            PACKAGES.iter().copied(),
        )
        .with("packages", PACKAGES.join(" "));
        // The four account files it reads to choose the account's ids and
        // writes its line into.
        let step = account::DATABASES.iter().fold(step, |step, file| {
            step.reads(Place::path(file)).writes(Place::path(file))
        });
        Ok(vec![
            systemd::written_by(&service())
                .into_iter()
                .fold(step, Step::writes)
                .declared("desktop", at(desktop)),
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        apt::install(build, &Request::declared(step)?)?;
        account::install(
            build.image,
            &Account::service(&atomos_config::accounts::PRINTD),
        )?;
        systemd::install(build.image, ID, &service())
    }
}

/// The local networks the service's unit reaches (`IPAddressAllow=`): the
/// blocks of the scopes the service's own admission takes as the local
/// network's ([`atomos_ip_address::LOCAL_NETWORK`], as
/// [`atomos_mdns::admission::is_local`] reads them) -- private (RFC 1918),
/// shared (RFC 6598) and link-local (RFC 3927) IPv4, and unique local IPv6
/// (RFC 4193). Not IPv6's link-local network: no printer is reached at it
/// (an address of it needs its card named, which an `ipps` URI cannot
/// carry, [`atomos_mdns::admission::reachable`]).
pub static NETWORKS: LazyLock<Vec<Prefix>> = LazyLock::new(|| {
    [Family::Ipv4, Family::Ipv6]
        .into_iter()
        .flat_map(|family| {
            atomos_ip_address::blocks(family, move |scope, _| {
                LOCAL_NETWORK.contains(&scope)
                    && !(family == Family::Ipv6 && scope == Scope::LinkLocal)
            })
        })
        .collect()
});

/// The print service's unit (decision 0249): its own account, with no
/// capability; started by its socket's first connection and handed the
/// socket -- a stream, HTTP framing what it carries -- everyone's to
/// connect to, as it judges each caller by the kernel's word itself; its
/// state directory its own; reaching over IP the local networks alone, where
/// a printer's address is, and no device: a `/dev` of its own. Its unit's
/// name, its socket's and its account's are one, [`ACCOUNT`].
#[must_use]
pub fn service() -> Service {
    let mut program = ProgramManifest::new(ACCOUNT, "Print to the printers the directory names")
        .program(&atomos_programs::PRINTD, &[])
        .reaching(Network::Local {
            networks: NETWORKS.as_slice(),
            groups: &[],
        });
    program.kind = Kind::Notify;
    program.user = User::Fixed(ACCOUNT.to_owned());
    program.private_devices = true;
    program.directories.state = vec![ACCOUNT.to_owned()];
    // Its spool is nobody else's to list or read.
    program.directories.alone.state = true;
    // The directory root hands it the printers and the rights in: root's,
    // and read-only to the unit, as everything under `/etc` is.
    program.directories.configuration = vec![ACCOUNT.to_owned()];
    program.limits = Limits {
        tasks: u32::try_from(atomos_printd_interface::MOST_THREADS).ok(),
        ..Limits::default()
    };
    let mut service = Service::declared(program);
    // The socket's path from the configuration, which names it for the
    // expectations of the finished image, and which the module's test holds
    // equal to the program's own (`atomos_printd_interface::SOCKET`).
    service.listening = Some(Listening {
        path: PRINTD_SOCKET.to_owned(),
        mode: 0o666,
        owner: None,
        framing: Framing::Stream,
    });
    service
}
