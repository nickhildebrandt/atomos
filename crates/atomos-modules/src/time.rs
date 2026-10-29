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
//! - **The clock comes from servers that prove who they are** (Q-150): over
//!   NTS (RFC 8915), from two servers each of PTB's and Netnod's, which keep
//!   Germany's and Sweden's legal time, or from those `time.servers` names;
//!   over plain NTP only where `time.nts: false` says so, which warns. And
//!   **nothing that has not proven who it is sets the clock**, whoever adds
//!   it: `authselectmode require` makes chrony refuse to select such a source.
//! - **The whole of `chrony.conf` is this module's.** Debian's names its pool
//!   over plain NTP, and the servers each network names by DHCP, over plain NTP
//!   too, from the directory its NetworkManager script fills: a fragment beside
//!   it could only add servers, never take those away, and §12a makes a
//!   configuration file ours to rewrite where that makes the machine smaller
//!   and more closed. The script still runs, and fills a directory nothing
//!   reads. The server a network names is asked over NTS once something does
//!   that at every change of network ([Q-243](../../../docs/QUESTIONS.md)).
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
//! - **What a test adds is read last**, from `/etc/chrony/conf.d`, empty on a
//!   machine that ships: the authority the test's world signs its clock with,
//!   which a test image alone trusts.

use std::fmt::Write as _;

use atomos_config::Config;
use atomos_config::schema::time::SERVERS;
use atomos_config::schema::{Role, networks::subnet};
use atomos_modulekit::{Build, Error, Generated, Module, Step};

use crate::apt::{self, Request};
use crate::systemd;
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "time";

/// What keeps the clock, and serves it.
const PACKAGE: &str = "chrony";

/// The authorities a server's certificate is checked against, which NTS's
/// handshake needs and chrony does not depend on.
const AUTHORITIES: &str = "ca-certificates";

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
    state: None,
    devices: &["char-rtc rw"],
    system_calls: &["@clock"],
    lifted: &[("ProtectClock", "setting the clock is what chrony is for")],
};

/// Where what this project decides goes: the whole of it (the module's
/// documentation says why).
const CONFIGURATION: &str = "/etc/chrony/chrony.conf";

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

        let time = config.time.as_ref().map(|time| &time.value);
        let servers: Vec<&str> = time.map_or_else(
            || SERVERS.to_vec(),
            |time| {
                time.servers
                    .iter()
                    .map(|server| server.value.as_str())
                    .collect()
            },
        );
        let nts = time.is_none_or(atomos_config::schema::time::Time::authenticated);
        let how = if nts { "NTS" } else { "plain NTP" };
        let summary = if served.is_empty() {
            format!("Configure time synchronisation over {how} (chrony)")
        } else {
            format!(
                "Configure time synchronisation over {how} (chrony), serving {}",
                served.join(", ")
            )
        };
        Ok(vec![
            apt::installing(Step::new(ID, summary), [PACKAGE, AUTHORITIES])
                .with("served", served.join(" "))
                .with("servers", servers.join(" "))
                .with("nts", if nts { "yes" } else { "no" }),
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let (Some(served), Some(servers), Some(nts)) = (
            step.inputs.get("served"),
            step.inputs.get("servers"),
            step.inputs.get("nts"),
        ) else {
            return Err(Error::Unsupported {
                module: ID,
                problem: "a step without its served networks, its servers or how they are asked \
                          -- not even no served network, which is what the planner produces for \
                          a machine that serves nothing"
                    .to_owned(),
            });
        };

        apt::install(
            build,
            &Request {
                packages: vec![PACKAGE.to_owned(), AUTHORITIES.to_owned()],
            },
        )?;
        systemd::enable(build.image, UNIT, "multi-user.target")?;
        systemd::harden(build.image, &HARDENED)?;

        let mut contents = sources(servers, nts == "yes");
        // A machine that serves nothing says so: "this machine answers
        // nothing about the time" is worth reading, and no line at all is a
        // question about whether anything was decided.
        contents.push('\n');
        if served.trim().is_empty() {
            contents.push_str("# This machine keeps its own clock and answers nobody about it.\n");
        } else {
            contents.push_str("# The networks this machine runs are told the clock is here.\n");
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
        contents.push_str(
            "\n# Read last, and empty on a machine that ships: where a test image adds the\n\
             # authority its world's clock is signed by.\n\
             confdir /etc/chrony/conf.d\n",
        );

        systemfile::install(
            build.image,
            &SystemFile {
                path: CONFIGURATION.to_owned(),
                contents,
                because: "the clock, from servers that prove who they are (time, Q-150), and \
                          served where networks.role says this machine runs a network"
                    .to_owned(),
            },
        )
    }
}

/// Where the clock comes from and how, and what chrony keeps of it.
fn sources(servers: &str, nts: bool) -> String {
    let mut out = if servers == SERVERS.join(" ") {
        String::from(
            "# PTB keeps Germany's legal time and Netnod Sweden's: two servers of each, so that\n\
             # one that lies is outvoted, and an operator whose servers both lie finds no\n\
             # majority. Each proves who it is with NTS.\n",
        )
    } else if nts {
        String::from("# The servers time.servers names, each proving who it is with NTS.\n")
    } else {
        String::from(
            "# The servers time.servers names, over plain NTP, as time.nts says: anybody on\n\
             # the path can answer for them, which every build warns of.\n",
        )
    };
    for server in servers.split(' ').filter(|server| !server.is_empty()) {
        let _ = writeln!(
            out,
            "server {server} iburst{}",
            if nts { " nts" } else { "" }
        );
    }
    out.push_str(if nts {
        "\n# Nothing that has not proven who it is sets the clock, whoever adds it.\n\
         authselectmode require\n\
         # The first update checks each server's certificate in full but its dates: a\n\
         # clock far behind at boot finds every certificate not valid yet, and would\n\
         # never be set. Every update after it is checked whole (Q-244).\n\
         nocerttimecheck 1\n"
    } else {
        "\n# chrony's own rule: where a source proves who it is, one that does not is\n\
         # followed only while it agrees with it.\n\
         authselectmode mix\n"
    });
    out.push_str(
        "\n# Kept from one start to the next: the cookies NTS agreed on, so that a restart\n\
         # asks for none again, and how fast this machine's clock runs.\n\
         ntsdumpdir /var/lib/chrony\n\
         driftfile /var/lib/chrony/chrony.drift\n\
         # A measurement of the drift this uncertain, in parts per million, is not used.\n\
         maxupdateskew 100.0\n\
         # A clock more than a second off is set at once in the first three updates, and\n\
         # slewed after that.\n\
         makestep 1 3\n\
         # The real-time clock follows every eleven minutes, so that the next boot starts\n\
         # close to the time.\n\
         rtcsync\n\
         leapseclist /usr/share/zoneinfo/leap-seconds.list\n",
    );
    out
}
