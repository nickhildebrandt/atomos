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
//! - **Cut to atomos** (§12e, the module's page): chronyd opens no command
//!   port -- `chronyc` reaches it over its Unix socket, which root and
//!   `_chrony` alone can open -- and where it serves, it answers each address
//!   at chrony's own rate limit.

use std::fmt::Write as _;

use atomos_config::Config;
use atomos_config::schema::{Role, networks::subnet};
use atomos_modulekit::{Build, Error, Generated, Module, Step};

use crate::apt::{self, Request};
use crate::systemd;
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "time";

/// What keeps the clock, and serves it.
const PACKAGE: &str = "chrony";

/// The unit that comes with the package.
const UNIT: &str = "chrony.service";

/// What chrony can live with (Q-091). Debian's unit confines it already --
/// `systemd-analyze security` scores it 3.5 -- and the drop-in takes it the
/// rest of the way to the baseline: what it keeps is setting the clock and
/// answering for it.
pub(crate) const HARDENED: systemd::Daemon<'static> = systemd::Daemon {
    unit: UNIT,
    because: &[
        "chrony keeps the clock, and answers for it on the networks this machine serves.",
        "It starts as root, binds port 123, then becomes _chrony and keeps CAP_SYS_TIME,",
        "which setting the clock is; the real-time clock is the one device it opens. As",
        "root it writes its pid file into /run/chrony, which belongs to _chrony: a boot",
        "test found that takes CAP_DAC_OVERRIDE. Debian's unit lets it open netlink",
        "sockets for sendmail, which this unit does not let it start.",
    ],
    families: &["AF_UNIX", "AF_INET", "AF_INET6"],
    capabilities: &[
        systemd::Capability::SetClock,
        systemd::Capability::BindPrivilegedPort,
        systemd::Capability::SwitchUser,
        systemd::Capability::ChangeOwner,
        systemd::Capability::OverridePermissions,
    ],
    writes: &[],
    runtime: None,
    devices: &["char-rtc rw"],
    system_calls: &["@clock"],
    lifted: &[("ProtectClock", "setting the clock is what chrony is for")],
};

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
        // The conventions it writes through have to be registered, or the
        // declaration that this module calls them is only a comment. Where its
        // steps run is worked out from what they read and write (Q-106).
        &[systemfile::ID, systemd::ID, apt::ID]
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
            "Configure time synchronisation (chrony)".to_owned()
        } else {
            format!(
                "Configure time synchronisation (chrony), serving {}",
                served.join(", ")
            )
        };
        Ok(vec![
            apt::installing(Step::new(ID, summary), [PACKAGE]).with("served", served.join(" ")),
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
        systemd::harden(build.image, &HARDENED)?;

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
        if !served.trim().is_empty() {
            // Per address: on average one answer every eight seconds, bursts
            // of eight, which a client that keeps time needs nowhere near; a
            // broken or hostile one is answered less.
            contents
                .push_str("\n# Each client is answered at chrony's own rate limit.\nratelimit\n");
        }
        // The UDP command port on the loopback lets every account on the
        // machine drive chronyd; `chronyc` as root goes through the Unix
        // socket, which nothing else can open, and needs no port.
        contents.push_str(
            "\n# chronyc reaches chronyd over its Unix socket, as root; no UDP command port.\n\
             cmdport 0\n",
        );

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
