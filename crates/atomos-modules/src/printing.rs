// SPDX-License-Identifier: Apache-2.0

//! `printing` -- atomos's print service on a machine whose people print
//! (roadmap M12.72;
//! [decision 0249](../../../docs/decisions/0249-ipp-one-codec-for-the-print-service-and-its-client-printers-by-a-confirmed-key.md)),
//! by `atomos-printd`, a program of atomos's own.
//!
//! Where it runs, [`atomos_config::printing`] decides, and nothing else: a
//! machine with a desktop session, and the machine that provides its
//! site's print service, whose `hardcopy_devices` name the printers,
//! scanners and multifunction devices it serves (the owner,
//! D-20261224-1340-2: "The configuration says where each is"); its step is
//! declared by the field that brings it.
//!
//! What the build writes for it:
//!
//! - **Its account**, [`ACCOUNT`]: no home and no login, the owner of its
//!   state directory, its alone to enter -- where each job's document
//!   waits until the job is over. An account of its own and not a user of
//!   the moment: what it keeps between its runs is its own, and no later
//!   service is given its uid.
//! - **Root's directory for it**, `/etc/atomos-printd`
//!   ([`atomos_config::printing::PRINTD_DIRECTORY`], its unit's
//!   `ConfigurationDirectory=`): where the printers and the print rights
//!   are handed to it as two files it reads and never writes, root's and
//!   not the service's, so that a service that owned the directory could
//!   not put a link where root later writes.
//! - **Its socket**, everyone's to connect to (`0666`): the one way a
//!   program of the machine prints, IPP over HTTP (RFC 8010 section 4). The
//!   service judges each caller itself, by the kernel's word (`SO_PEERCRED`,
//!   decision 0216) and the print rights.
//! - **Its devices**, where the machine provides the print service
//!   (`hardcopy_devices`), rendered into root's directory
//!   ([`atomos_config::printing::PRINTERS`], by
//!   [`atomos_config::printing::written`], the one format the service
//!   reads): each device's name, its place, and the key confirmed for it,
//!   in the configuration's order.
//! - **Its unit**, through the unit module and so under the baseline every
//!   unit carries: started by its socket's first connection and handed the
//!   socket, ready once it says so, with no capability and no device, its
//!   threads bounded by the program's own count for the devices the
//!   machine names ([`atomos_config::printing::threads`]), reaching over IP exactly
//!   its devices ([`atomos_config::printing::reach`]): each device's
//!   address, a name's network's range, and the machine's own resolver on
//!   the loopback where a device is written by its name (`IPAddressAllow=`, held by the
//!   kernel; the firewall's output chain holds the same, counted, on IPP's
//!   port). On a machine that provides no print service it reaches no
//!   network at all: there is nothing to reach until the service its site
//!   prints through is its next hop (roadmap M12.72). Nothing wants it: it
//!   ends a minute after the last connection once no job is left.
//!
//! The program itself is not written here: it is one of the programs atomos
//! ships for the target, and the build puts it into the image where this
//! module writes its units.

use core::net::{IpAddr, Ipv4Addr};

use atomos_config::printing::{self, PRINTD_ACCOUNT, PRINTD_SOCKET, prints};
use atomos_config::schema::Config;
use atomos_ip_address::Prefix;
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId, Runs};
use atomos_modulekit::step::Step;
use atomos_program_manifest::{Enforcement, Kind, Limits, Network, ProgramManifest, User};

use crate::account::{self, Account};
use crate::apt::{self, Request};
use crate::systemd::{self, Framing, Listening, Service};
use crate::systemfile::{self, SystemFile};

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
        let Some((field, at)) = prints(config) else {
            return Ok(Vec::new());
        };
        let reach = reached(&printing::reach(config));
        let step = apt::installing(
            Step::new(
                ID,
                "Install the print service, its socket and its account",
                crate::limits::INSTALLS,
            ),
            PACKAGES.iter().copied(),
        )
        .with("packages", PACKAGES.join(" "))
        .with("reach", written_reach(&reach))
        .with("printers", printing::rendered(config));
        // The four account files it reads to choose the account's ids and
        // writes its line into.
        let step = account::DATABASES.iter().fold(step, |step, file| {
            step.reads(Place::path(file)).writes(Place::path(file))
        });
        let step = if config.hardcopy_devices.is_empty() {
            step
        } else {
            step.writes(Place::path(printing::PRINTERS))
        };
        Ok(vec![
            systemd::written_by(&service(reach, config.hardcopy_devices.len()))
                .into_iter()
                .fold(step, Step::writes)
                .declared(field, at),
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
        let reach = read_reach(input("reach")?);
        apt::install(build, &Request::declared(step)?)?;
        account::install(
            build.image,
            &Account::service(&atomos_config::accounts::PRINTD),
        )?;
        let printers = input("printers")?;
        if !printers.is_empty() {
            systemfile::install_value(
                build.image,
                &SystemFile {
                    path: printing::PRINTERS.to_owned(),
                    contents: printers.to_owned(),
                    because: "the devices the print service serves, each where it is and by \
                              the key confirmed for it (hardcopy_devices)"
                        .to_owned(),
                },
            )?;
        }
        let devices = printers
            .lines()
            .filter(|line| !line.trim().is_empty())
            .count();
        systemd::install(build.image, ID, &service(reach, devices))
    }
}

/// What the print service's unit reaches of `reach`: each prefix it
/// names, the machine's own resolver among them where it asks one.
fn reached(reach: &printing::Reach) -> Vec<Prefix> {
    reach
        .devices
        .iter()
        .chain(&reach.resolvers)
        .filter_map(|(address, length)| prefix(IpAddr::V4(*address), *length))
        .collect()
}

/// The prefix of `length` bits at `address`, where it is one a unit may
/// be held to: never one of no bits, which is every address, one longer
/// than its address, or an address that sets a bit past it, which systemd
/// would read as another network (RFC 4632 section 3.1).
fn prefix(address: IpAddr, length: u8) -> Option<Prefix> {
    Prefix::new(address, length)
        .ok()
        .filter(|prefix| prefix.length() > 0 && prefix.network() == *prefix)
}

/// `reach` as a step carries it: each prefix as systemd writes it, joined
/// by spaces; nothing for none.
fn written_reach(reach: &[Prefix]) -> String {
    reach
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(" ")
}

/// The prefixes `written` names, as [`written_reach`] writes them: each
/// that reads as one.
fn read_reach(written: &str) -> Vec<Prefix> {
    written
        .split_whitespace()
        .filter_map(|word| {
            let (address, length) = word.split_once('/')?;
            let address: Ipv4Addr = address.parse().ok()?;
            prefix(IpAddr::V4(address), length.parse().ok()?)
        })
        .collect()
}

/// The print service's unit (decision 0249): its own account, with no
/// capability; started by its socket's first connection and handed the
/// socket -- a stream, HTTP framing what it carries -- everyone's to
/// connect to, as it judges each caller by the kernel's word itself; its
/// state directory its own; its own `AppArmor` profile enforced; reaching
/// over IP `reach` alone -- its devices,
/// and the machine's own resolver where it asks one -- or, with none,
/// no network at all; its threads bounded by the program's count for the
/// `devices` it is handed ([`printing::threads`]); and no device: a `/dev`
/// of its own. Its unit's name, its socket's and its account's are one,
/// [`ACCOUNT`].
#[must_use]
pub fn service(reach: Vec<Prefix>, devices: usize) -> Service {
    let network = if reach.is_empty() {
        Network::Unix
    } else {
        Network::Addresses(reach)
    };
    let mut program = ProgramManifest::new(ACCOUNT, "Print to the devices the configuration names")
        .program(&atomos_programs::PRINTD, &[])
        .reaching(network);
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
        tasks: u32::try_from(printing::threads(devices)).ok(),
        ..Limits::default()
    };
    // Its own AppArmor profile, enforced: compiled from this manifest and
    // the trace of a real print job to the test printer (roadmap M12.103;
    // the coordinator's ruling of 2026-12-31 on coretech-r116 B116-2).
    program.apparmor = Enforcement::Enforced;
    let mut service = Service::declared(program);
    // The socket's path from the configuration, which names it for the
    // expectations of the finished image, and which the program's own
    // (`atomos_printd::serving::SOCKET`) is.
    service.listening = Some(Listening {
        path: PRINTD_SOCKET.to_owned(),
        mode: 0o666,
        owner: None,
        framing: Framing::Stream,
    });
    service
}

#[cfg(test)]
mod tests {
    use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use atomos_ip_address::Prefix;

    use super::{prefix, read_reach};

    /// Verifies: D-20261224-1340-2 (the unit held to each prefix the build
    /// derived, as systemd reads it). Technique: boundary values of the
    /// length and of the host bits. Oracle: RFC 4632 section 3.1 (a
    /// prefix's address sets no bit past its length).
    #[test]
    fn a_derived_prefix_is_made_where_it_is_one_alone() {
        let address = |a, b, c, d| IpAddr::V4(Ipv4Addr::new(a, b, c, d));
        assert_eq!(
            prefix(address(10, 231, 0, 20), 32),
            Some(Prefix::host(address(10, 231, 0, 20)))
        );
        assert_eq!(
            prefix(address(10, 231, 0, 0), 24),
            Some(Prefix::block(address(10, 231, 0, 0), 24))
        );
        assert_eq!(prefix(address(10, 231, 0, 20), 24), None);
        assert_eq!(prefix(address(10, 231, 0, 20), 33), None);
        assert_eq!(prefix(address(0, 0, 0, 0), 0), None);
        assert_eq!(
            prefix(IpAddr::V6(Ipv6Addr::LOCALHOST), 128),
            Some(Prefix::host(IpAddr::V6(Ipv6Addr::LOCALHOST)))
        );
        assert_eq!(
            read_reach("10.231.0.20/32 10.231.0.20/24 nothing 10.232.0.0/24"),
            [
                Prefix::host(address(10, 231, 0, 20)),
                Prefix::block(address(10, 232, 0, 0), 24)
            ]
        );
    }
}
