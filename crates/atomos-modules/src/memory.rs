// SPDX-License-Identifier: Apache-2.0

//! `memory` -- what an image does with its memory, on every image: swap to
//! compressed memory, zRAM, and a bound on what a login may hold (Q-229).
//!
//! Everything an image writes without a pool lands in memory: `atomos-init`
//! lays a RAM overlay over the read-only root, and the journal, the runtime
//! vault, `/tmp` and every login's files are there too. Those are the pages
//! zRAM compresses well -- configuration, logs, text -- so half the memory is
//! a compressed swap device that the kernel moves what is not used to, and a
//! machine runs on with more written than it has memory for (round 14, the
//! system's defaults).
//!
//! systemd's own generator makes the device at boot from one file: half the
//! memory, zstd, and preferred to any other swap. zstd because it compresses
//! text best of what the kernel offers at a speed nothing on these machines
//! notices.
//!
//! **A login holds a fifth of the memory at most, and all of them a
//! quarter.** One that wrote what does not compress to `/tmp` and `/dev/shm`
//! -- each within the half of the memory Debian bounds them to -- took a
//! machine of 1 GiB down: the kernel, out of memory, killed NetworkManager,
//! the clock and the console, and the files that caused it stayed
//! (measurement 0052). So every login is a session logind knows, in a cgroup
//! of its own under `user.slice`, and the kernel counts what each holds
//! there, the files it wrote in memory with it: each login a fifth of the
//! memory and `user.slice` a quarter of it together, none of it in swap,
//! which in memory is memory as well. And each login has a `/tmp`, a
//! `/var/tmp` and a `/dev/shm` of its own, a tenth of the memory each, gone
//! with the login: what fills one is told the disk is full, and nobody else
//! is.
//!
//! **Where a desktop session makes the person's session the machine's
//! work**, a quarter starved it -- the compositor, the session's services
//! and every app run as logins do, in `user.slice` -- so there every login
//! together holds all but the services' floor: three fifths in memory and
//! three twentieths more in swap, a quarter left for the kernel and the
//! services, which are guaranteed what they run in, while the logins are
//! protected against the machine's own background work. Each login still
//! holds a fifth, none of it in swap, and each account a quarter -- its
//! logins and its own service manager together -- but the desktop session's
//! person, whose account holds what every login together may, protected as
//! they are -- which the desktop module lays, once the person's account is
//! made, as its id names its slice (`desktop::held`). The services that
//! must survive -- logind, the journal, the network, the clock and the
//! consoles -- are each guaranteed what they run in
//! ([`atomos_config::memory`], measurement 0193).

use std::fmt::Write as _;

use atomos_config::machine::{NETWORK_MANAGER_UNIT, Subsystem};
use atomos_config::memory::{Shares, survivors};
use atomos_config::schema::{Config, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::step::Step;

use crate::apt::{self, Request};
use crate::systemd::{self, Amount, Bounded, Protection};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "memory";

/// What makes the device at boot: systemd's generator, Debian's package.
const PACKAGE: &str = "systemd-zram-generator";

/// What the generator reads.
const CONFIGURATION: &str = "/etc/systemd/zram-generator.conf";

/// What makes each login a session logind knows: a cgroup of its own under
/// `user.slice`, which is what the kernel counts what it holds in. Its
/// package's script is what puts [`PROFILE`] into every login's session.
const SESSIONS: &str = "libpam-systemd";

/// Where `pam-auth-update` reads the session's parts from; every package that
/// brings one runs it, [`SESSIONS`] among them, and Debian's sessions include
/// what it writes.
const PROFILE: &str = "/usr/share/pam-configs/atomos-logins";

/// A `/tmp`, a `/var/tmp` and a `/dev/shm` of each login's own:
/// `pam_namespace`.
const PROFILE_TEXT: &str = "\
Name: A /tmp, a /var/tmp and a /dev/shm of each login's own, in memory and bounded (atomos)
Default: yes
Priority: 0
Session-Type: Additional
Session:
\trequired\tpam_namespace.so
";

/// What `pam_namespace` reads.
const NAMESPACES: &str = "/etc/security/namespace.conf";

/// The step's input that carries the shares the machine is held to
/// ([`Shares::of`]), as they print.
pub(crate) const SHARES: &str = "shares";

/// The step's input that names the service owning the links, the network
/// that must survive, where it is the atomos Network Manager's preview
/// (decision 0338); without it, NetworkManager's, and the step is
/// today's.
pub(crate) const NETWORK: &str = "network";

/// The device: half the memory, zstd, before any other swap.
const SETTINGS: &str = "\
[zram0]
# Half the memory: what the root, the journal and every service without a
# pool write is text, which compresses well.
zram-size = ram / 2
compression-algorithm = zstd
# Before any other swap: memory that is compressed is still memory.
swap-priority = 100
";

/// Swap to compressed memory, and every login bounded to `shares`: what the
/// generator and `pam_namespace` read, the slices' bounds, and then the
/// packages -- whose scripts read the profile, so it is there first.
fn compressed(build: &mut Build<'_>, shares: Shares, subsystem: Subsystem) -> Result<(), Error> {
    // A profile has no comments: `pam-auth-update` reads a line that is no
    // field as more of the one before, and of no field at all, under Perl's
    // warnings, in every package's script after it.
    systemfile::install_value(
        build.image,
        &SystemFile {
            path: PROFILE.to_owned(),
            contents: PROFILE_TEXT.to_owned(),
            because: "a /tmp, a /var/tmp and a /dev/shm of each login's own (Q-229)".to_owned(),
        },
    )?;
    for (path, contents, because) in [
        (
            CONFIGURATION,
            SETTINGS.to_owned(),
            "half the memory as compressed swap, zstd (round 14)".to_owned(),
        ),
        (
            NAMESPACES,
            namespaces(shares.directory),
            format!(
                "each login's /tmp, /var/tmp and /dev/shm, {}% of the memory each (Q-229)",
                shares.directory
            ),
        ),
    ] {
        systemfile::install(
            build.image,
            &SystemFile {
                path: path.to_owned(),
                contents,
                because,
            },
        )?;
    }
    bound(build, shares, subsystem)?;
    apt::install(build, &Request::of([PACKAGE, SESSIONS])?)
}

/// What `pam_namespace` reads: a tmpfs on each of a login's `/tmp`,
/// `/var/tmp` and `/dev/shm`, mounted in the login's own namespace and gone
/// with it -- killed or not, which a file it left in the machine's own
/// would not be: `share` of the memory, nothing run from it, no device or
/// set-user-ID file read from it. `/dev/shm` too, the memory processes
/// share, which is a file system in memory as `/tmp` is. Not for root, who
/// sees the machine's own -- the one account that cleans up after the rest.
fn namespaces(share: u8) -> String {
    let mut out = String::new();
    for directory in ["/tmp", "/var/tmp", "/dev/shm"] {
        let _ = writeln!(
            out,
            "{directory}\t{directory}/\ttmpfs:mntopts=size={share}%,nosuid,nodev,noexec:noinit\troot"
        );
    }
    out
}

/// The drop-ins that hold the logins to `shares`: every login together,
/// each login, and -- where anything is kept -- the services, the network
/// among them the service that owns the links, `subsystem`'s. Each says
/// why in the shares it lays.
fn bound(build: &mut Build<'_>, shares: Shares, subsystem: Subsystem) -> Result<(), Error> {
    let together = if shares.logins_swapped == 0 {
        vec![
            format!(
                "Every login together holds {}% of the memory at most, none of it in swap:",
                shares.logins
            ),
            "one that held more took the machine down (Q-229, measurement 0052).".to_owned(),
        ]
    } else {
        vec![
            format!(
                "Every login together, a desktop session's person among them, holds {}% of",
                shares.logins
            ),
            format!(
                "the memory and {}% more in swap -- all but the services' floor -- {}% of",
                shares.logins_swapped, shares.logins_protected
            ),
            "it protected from the machine's own work (Q-229, measurement 0193).".to_owned(),
        ]
    };
    let each = [
        format!(
            "Each login holds {}% of the memory at most, none of it in swap: less than",
            shares.login
        ),
        "all of them together, so one that fills it is the one killed (Q-229).".to_owned(),
    ];
    let account = [
        format!(
            "Each account -- its logins and its own service manager -- holds {}% of the",
            shares.account
        ),
        "memory at most, none of it in swap: above what one login holds (Q-229).".to_owned(),
    ];
    let services = [
        format!(
            "The services are guaranteed {}% of the memory, out of the floor no login",
            shares.services_guaranteed
        ),
        "may take: not reclaimed from them for a login (Q-229, measurement 0193).".to_owned(),
    ];
    systemd::bound(
        build.image,
        &Bounded {
            unit: "user.slice",
            name: "20-atomos-logins",
            because: &lines(&together),
            limit: Some(shares.logins),
            swap_limit: Some(shares.logins_swapped),
            protection: (shares.logins_protected > 0).then_some(Protection::BestEffort(
                Amount::Share(shares.logins_protected),
            )),
        },
    )?;
    // Each login's session, which logind makes a scope of its own.
    systemd::bound(
        build.image,
        &Bounded {
            unit: "session-.scope",
            name: "20-atomos-login",
            because: &lines(&each),
            limit: Some(shares.login),
            swap_limit: Some(0),
            protection: None,
        },
    )?;
    // Each account's slice, which logind makes of every account with a
    // login: its logins and its service manager.
    systemd::bound(
        build.image,
        &Bounded {
            unit: "user-.slice",
            name: "20-atomos-account",
            because: &lines(&account),
            limit: Some(shares.account),
            swap_limit: Some(0),
            protection: None,
        },
    )?;
    if shares.services_guaranteed == 0 {
        return Ok(());
    }
    systemd::bound(
        build.image,
        &Bounded {
            unit: "system.slice",
            name: "20-atomos-services",
            because: &lines(&services),
            limit: None,
            swap_limit: None,
            protection: Some(Protection::Hard(Amount::Share(shares.services_guaranteed))),
        },
    )?;
    survive(build, subsystem)
}

/// Each service that must survive kept what it runs in, and the slice its
/// instances are in, where it has one, as much for each that runs at once:
/// a unit's protection is bounded by its slice's. Kept before anything else of the services' share
/// is handed out by use, so that a service's cache -- an update's, a
/// backup's -- does not take it.
fn survive(build: &mut Build<'_>, subsystem: Subsystem) -> Result<(), Error> {
    for survivor in survivors(subsystem) {
        let rule = "what it held at most, a quarter more, to a power of two (measurement 0193).";
        let unit = [
            format!(
                "{} is guaranteed {} MiB, a service the machine must not lose:",
                survivor.what, survivor.mebibytes
            ),
            rule.to_owned(),
        ];
        let total = survivor.mebibytes * survivor.instances;
        let slice = if survivor.instances == 1 {
            unit.to_vec()
        } else {
            vec![
                format!(
                    "{} is guaranteed {total} MiB, {} MiB for each of {} at once, a service",
                    survivor.what, survivor.mebibytes, survivor.instances
                ),
                "the machine must not lose: for each, what it held at most, a quarter more,"
                    .to_owned(),
                "to a power of two (measurement 0193).".to_owned(),
            ]
        };
        let kept = std::iter::once((survivor.unit, survivor.mebibytes, &unit[..])).chain(
            survivor
                .slice
                .map(|slice_unit| (slice_unit, total, &slice[..])),
        );
        for (name, mebibytes, because) in kept {
            systemd::bound(
                build.image,
                &Bounded {
                    unit: name,
                    name: "20-atomos-survives",
                    because: &lines(because),
                    limit: None,
                    swap_limit: None,
                    protection: Some(Protection::Hard(Amount::Mebibytes(mebibytes))),
                },
            )?;
        }
    }
    Ok(())
}

/// `said`, a line each, as a drop-in's reasons are given.
fn lines(said: &[String]) -> Vec<&str> {
    said.iter().map(String::as_str).collect()
}

/// The module.
#[derive(Debug)]
pub struct Memory;

impl Module for Memory {
    fn id(&self) -> &'static str {
        ID
    }

    fn after(&self) -> &'static [&'static str] {
        &[systemfile::ID, systemd::ID, apt::ID]
    }

    fn steps(&self, config: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        // Not a field: a machine whose memory fills with what it wrote and
        // stops is not one this project builds (§11b). What its logins may
        // hold follows from whether it has a desktop session.
        let step = apt::installing(
            Step::new(
                ID,
                "Swap to compressed memory (zRAM, zstd), and bound every login",
                crate::limits::INSTALLS,
            ),
            [PACKAGE, SESSIONS],
        )
        .with(SHARES, Shares::of(config).to_string());
        let step = match Subsystem::of(config) {
            Subsystem::NetworkManager => step,
            Subsystem::AtomosNetworkManager => step.with(NETWORK, NETWORK_MANAGER_UNIT),
        };
        Ok(vec![match &config.desktop {
            Some(desktop) => step.declared("desktop", at(desktop)),
            None => step,
        }])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let shares = step
            .inputs
            .get(SHARES)
            .and_then(|said| Shares::said(said))
            .ok_or_else(|| Error::Unsupported {
                module: ID,
                problem: "a step with no shares in it a machine is held to, which the planner \
                          does not produce"
                    .to_owned(),
            })?;
        let subsystem = match step.inputs.get(NETWORK).map(String::as_str) {
            None => Subsystem::NetworkManager,
            Some(NETWORK_MANAGER_UNIT) => Subsystem::AtomosNetworkManager,
            Some(other) => {
                return Err(Error::Unsupported {
                    module: ID,
                    problem: format!(
                        "a step whose network that must survive is {other}, which the planner \
                         does not produce"
                    ),
                });
            }
        };
        compressed(build, shares, subsystem)
    }
}
