// SPDX-License-Identifier: Apache-2.0

//! `time` — the clock, which nobody should have to configure.
//!
//! Every machine keeps time, and a machine that serves a network serves time
//! on it. Neither is a field: the master prompt says time is configured
//! without the user having to do anything for it, and a network told where its
//! clock comes from by DHCP ([`crate::dnsmasq`]) has to find something there.
//!
//! ## Why it matters more than it sounds
//!
//! A network of machines that disagree about the time is a network where every
//! certificate is arguable, every log is unorderable and every token expires
//! at a time nobody agrees on. It is the kind of fault that produces a dozen
//! symptoms and no obvious cause.
//!
//! ## What this module decides, and no caller can
//!
//! - **The clock comes from the distribution's pool.** chrony ships with one
//!   and it is not this project's business to pick somebody else's servers —
//!   the same argument that makes the DNS resolvers a field makes *not*
//!   choosing here the right default, because nothing in the configuration
//!   asked for a time source.
//! - **A machine serves time on every network it runs**, as it serves names
//!   there. Where it hands out addresses, the DHCP option says "the clock is
//!   here", so here is where the clock has to be; where it does not, a client
//!   with an address of its own is told the same thing by whoever configured
//!   it. `allow` is per served network and names no interface, so it needs
//!   nothing the hardware has not told us yet
//!   ([Q-034](../../../docs/QUESTIONS.md)).
//! - **Nothing else may ask.** A machine that serves no network answers no
//!   query about the time, because `allow` is what opens it and it is written
//!   once per served network and nowhere else.

use std::fmt::Write as _;

use atomos_config::Config;
use atomos_config::schema::{Role, networks::parse_cidr};
use atomos_modulekit::{Build, Error, Generated, Module, Step};

use crate::apt::{self, Request};
use crate::systemd;
use crate::systemfile::{self, SystemFile};
use crate::{dnsmasq, packages};

/// The name the configuration and the build log use.
pub const ID: &str = "time";

/// What keeps the clock, and serves it.
const PACKAGE: &str = "chrony";

/// The unit that comes with the package.
const UNIT: &str = "chrony.service";

/// Where what this project decides goes. chrony reads the directory, so the
/// distribution's own file stays the distribution's.
const CONFIGURATION: &str = "/etc/chrony/conf.d/atomos.conf";

/// The module.
#[derive(Debug)]
pub struct Time;

impl Module for Time {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
    }

    fn after(&self) -> &'static [&'static str] {
        &[
            systemfile::ID,
            systemd::ID,
            apt::ID,
            packages::ID,
            dnsmasq::ID,
        ]
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        // The networks this machine serves, as the subnets they are: what a
        // time server opens is a range of addresses, not an interface.
        let served: Vec<String> = config
            .networks
            .iter()
            .filter(|network| network.role.value == Role::Provider)
            .filter_map(|network| subnet(&network.address.value))
            .collect();

        let summary = if served.is_empty() {
            "keep the clock".to_owned()
        } else {
            format!("keep the clock, and serve it on {}", served.join(" and "))
        };
        Ok(vec![
            Step::new(ID, summary).with("served", served.join(" ")),
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let Some(served) = step.inputs.get("served") else {
            return Err(Error::Unsupported {
                module: ID,
                problem: "a step with no served networks in it -- not even none of them, which \
                          is what the planner produces for a machine that serves nothing"
                    .to_owned(),
            });
        };

        apt::install(
            build,
            &Request {
                packages: vec![PACKAGE.to_owned()],
            },
        )?;
        systemd::enable(build.image, UNIT, "multi-user.target")?;

        let mut contents = String::new();
        // A machine that serves nothing still gets a file, and it says so:
        // "this machine answers nothing about the time" is worth reading, and
        // an absent file is a question about whether anything was decided.
        if served.trim().is_empty() {
            contents.push_str("# This machine keeps its own clock and answers nobody about it.\n");
        }
        for subnet in served.split(' ').filter(|subnet| !subnet.is_empty()) {
            let _ = writeln!(contents, "allow {subnet}");
        }

        systemfile::install(
            build.image,
            &SystemFile {
                path: CONFIGURATION.to_owned(),
                contents,
                because: "networks.role, which says which networks are told the clock is here"
                    .to_owned(),
            },
        )
    }
}

/// The network an address is on, as chrony writes it: `192.168.10.0/24`.
///
/// The address in the configuration is this machine's, with the prefix length
/// beside it; what is opened is the network around it, and the host part is
/// cleared rather than trusted to be zero.
fn subnet(address: &str) -> Option<String> {
    let (octets, prefix) = parse_cidr(address)?;
    let bits = u32::from_be_bytes(octets);
    // `checked_shl` rather than a branch: a prefix of zero would shift by
    // thirty-two, which is not a shift, and the answer for it is the same as
    // for a shift that does not fit.
    let mask = u32::MAX
        .checked_shl(32 - u32::from(prefix))
        .unwrap_or_default();
    let network = (bits & mask).to_be_bytes();

    Some(format!(
        "{}.{}.{}.{}/{prefix}",
        network[0], network[1], network[2], network[3]
    ))
}
