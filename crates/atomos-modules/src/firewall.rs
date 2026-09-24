// SPDX-License-Identifier: Apache-2.0

//! `firewall` — closed, and then opened in single places.
//!
//! The firewall is **always on**. There is no global switch and no field that
//! turns it off, because a switch is a thing somebody sets once at three in
//! the morning and nobody sees again. What this module writes is the state
//! every atomos machine starts from: nothing comes in, replies to what this
//! machine started do, and nothing crosses between networks.
//!
//! Openings are the other half and they are **single, named and per network**
//! — a service, a port, and the network it may be reached from. None of that
//! is here yet: an opening names an interface, and which socket a logical
//! network is comes from outside the configuration
//! ([Q-034](../../../docs/QUESTIONS.md)). What is here is the part that is the
//! same on every machine and true before anything else runs.
//!
//! ## What the baseline says, and why each line is in it
//!
//! | | |
//! | --- | --- |
//! | `policy drop` on input and forward | §12: the default is closed, and opening something is an explicit act |
//! | `ct state established,related accept` | A reply to something this machine asked for. nftables needs this said; systems that do it invisibly are systems where nobody knows it is happening |
//! | `ct state invalid drop` | A packet that belongs to no conversation and claims to belong to one |
//! | `iif lo accept` | The machine talking to itself, which is most of what a service does |
//! | *no ICMP rule* | ICMP from outside is not accepted. What an existing conversation needs — a fragmentation notice — is already covered by `related`, which is why this is an absence rather than a rule |
//!
//! ## It installs what it needs
//!
//! `nftables` is not in anybody's `packages` list and the firewall does not
//! work without it, so this module asks for it (§5a, through
//! [`crate::apt`]). A configuration that never mentions a firewall still gets
//! one, which is what "always on" means.

use atomos_config::Config;
use atomos_modulekit::{Build, Error, Module, Step};

use crate::apt::{self, Request};
use crate::systemd;
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "firewall";

/// The one file the ruleset lives in.
const RULES: &str = "/etc/nftables.conf";

/// What reads it at boot, which comes with the package.
const UNIT: &str = "nftables.service";

/// What the package is called.
const PACKAGE: &str = "nftables";

/// The state every machine starts from.
///
/// One table, three chains, and nothing in them that names an address: a rule
/// that named a public IP would be stale the moment the address moved, and
/// there would be a window in which it was wrong (master prompt section 12).
const BASELINE: &str = "\
flush ruleset

table inet atomos {
\tchain input {
\t\ttype filter hook input priority filter; policy drop;

\t\t# A reply to something this machine asked for. nftables has to be
\t\t# told this; systems that do it invisibly are systems where nobody
\t\t# knows it is happening.
\t\tct state established,related accept

\t\t# A packet that belongs to no conversation and says it does.
\t\tct state invalid drop

\t\t# The machine talking to itself, which is most of what a service does.
\t\tiif lo accept

\t\t# Nothing else. ICMP from outside is not accepted, and what an
\t\t# existing conversation needs is already covered above.
\t}

\tchain forward {
\t\ttype filter hook forward priority filter; policy drop;

\t\tct state established,related accept
\t\tct state invalid drop

\t\t# Between networks, nothing -- until a route in the configuration
\t\t# says otherwise, and then only that route.
\t}

\tchain output {
\t\t# Outbound is allowed. What this machine says is its own business;
\t\t# what reaches it is not.
\t\ttype filter hook output priority filter; policy accept;
\t}
}
";

/// The module.
#[derive(Debug)]
pub struct Firewall;

impl Module for Firewall {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u32 {
        1
    }

    fn after(&self) -> &'static [&'static str] {
        // After the packages the configuration asked for, because this module
        // asks for one of its own and two apt runs in one build should be in
        // an order somebody can predict.
        &[apt::ID, systemd::ID, crate::packages::ID]
    }

    fn steps(&self, _: &Config) -> Result<Vec<Step>, Error> {
        // One step, always, whatever the configuration says. There is no
        // field here and no way to ask for no firewall: a machine without one
        // is not a machine this project builds.
        Ok(vec![Step::new(ID, "close everything that was not opened")])
    }

    fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        apt::install(
            build,
            &Request {
                packages: vec![PACKAGE.to_owned()],
            },
        )?;

        systemfile::install(
            build.image,
            &SystemFile {
                path: RULES.to_owned(),
                contents: BASELINE.to_owned(),
                because: "§12: the firewall is always on".to_owned(),
            },
        )?;

        // The unit is the package's; whether it starts is ours.
        systemd::enable(build.image, UNIT, "multi-user.target")
    }
}
