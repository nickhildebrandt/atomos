// SPDX-License-Identifier: Apache-2.0

//! `memory` -- what an image does with its memory, on every image: swap to
//! compressed memory, zRAM, and a bound on what a login may hold (Q-229).
//!
//! Everything an image writes without a pool lands in memory: `atomos-init`
//! lays a RAM overlay over the read-only root, and the journal, the device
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
//! **Where a seat session is configured** -- a desktop session or a kiosk
//! ([`SeatSession`]) -- a quarter starved it:
//! the compositor, the session's services and every app run as logins do, in
//! `user.slice`, and a kiosk's page or program in its account's slice there.
//! So there every login together holds all but the services' floor: three
//! fifths in memory and three twentieths more in swap, a quarter left for
//! the kernel and the services, which are guaranteed what they run in, while
//! the logins are protected against the machine's own background work. Each
//! login still holds a fifth, none of it in swap, and each account a quarter
//! -- its logins and its own service manager together -- but each account the
//! seat session runs its programs as, which holds what every login together
//! may, protected as they are: laid, once the account is made, as its id
//! names its slice, by the module of the session's block (`held_step`,
//! `held`). The services that must survive -- logind, the journal, the
//! network, the clock and the consoles -- are each guaranteed what they run
//! in ([`atomos_config::memory`], measurement 0193).
//!
//! **Every image's own PAM files are this module's**, laid in its one step,
//! before the packages whose scripts read the profile: the profile above,
//! root's login into an account (`/etc/pam.d/runuser-l`), and PAM's
//! fallback service, `other`, which refuses every service without a stack
//! of its own and says so ([`atomos_config::expectations::PAM_FALLBACK`];
//! roadmap M4.353); a session's own stack is its module's (the desktop's,
//! the kiosk's). Debian's `other` included Debian's common stacks, and so
//! authenticated every such service by the account's password. dpkg never
//! unpacks Debian's ([`crate::apt`]'s `path-exclude`), so no package step
//! puts it back.

use std::fmt::Write as _;

use atomos_config::expectations::{PAM_FALLBACK, PAM_FALLBACK_BECAUSE, PAM_FALLBACK_STACK};
use atomos_config::machine::{NETWORK_MANAGER_UNIT, Subsystem};
use atomos_config::memory::{self, Described, Shares, survivors};
use atomos_config::schema::Config;
use atomos_config::seat::SeatSession;
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
use atomos_modulekit::step::Step;

use crate::apt::{self, Request};
use crate::systemd::{self, Amount, Bounded, Protection};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("memory");

/// What makes the device at boot: systemd's generator, Debian's package.
const PACKAGE: &str = "systemd-zram-generator";

/// What the generator reads.
const CONFIGURATION: &str = "/etc/systemd/zram-generator.conf";

/// Where udev is told to leave the device alone ([`UNPROBED_TEXT`]): before
/// `60-block.rules` and `60-persistent-storage.rules`, which read what it
/// sets.
const UNPROBED: &str = "/etc/udev/rules.d/59-atomos-zram.rules";

/// No probe of the compressed device by udev, and no link by what a probe
/// reads.
///
/// systemd's `60-block.rules` watches every zram device: as a program that
/// wrote to one closes it, udev probes it again. `swapoff` closes the device
/// so, and the generator's setup resets it some milliseconds later, as its
/// unit stops. The kernel resets no device that anyone holds open, so where
/// the probe held it, the unit failed ("Device or resource busy") and the
/// device kept its size: the swap did not start again on a running machine,
/// and a power-off ended with a failed unit (ESC-113).
///
/// - **No watch**, said for good (`:=`): `60-block.rules`' own `+=` after it
///   is ignored.
/// - **No probe and no link at any event**: the links of
///   `60-persistent-storage.rules` by the swap's UUID and its label would
///   name a signature the device no longer holds once it is made anew, as
///   nothing reads it again. The generator names the device itself,
///   `/dev/zram0`, and nothing reads a link of it.
const UNPROBED_TEXT: &str = "\
# The compressed swap's device is never probed: a probe that holds it open as
# its swap ends keeps the kernel from resetting it, and its unit fails.
SUBSYSTEM==\"block\", KERNEL==\"zram*\", OPTIONS:=\"nowatch\", \
ENV{UDEV_DISABLE_PERSISTENT_STORAGE_RULES_FLAG}=\"1\"
";

/// What makes each login a session logind knows: a cgroup of its own under
/// `user.slice`, which is what the kernel counts what it holds in. Its
/// package's script is what puts [`PROFILE`] into every login's session,
/// and every other profile atomos lays: a person's mask, the users
/// module's ([`crate::users::MASK_PROFILE`]).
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

/// The PAM stack of `runuser -l`: root's way into a login of another
/// account, since no image carries `su` (decision 0325).
const ROOT_S_LOGIN: &str = "/etc/pam.d/runuser-l";

/// [`ROOT_S_LOGIN`]'s stack, a login's: Debian's `runuser-l` opens its
/// session through `pam_systemd` alone, and so without what every login has
/// (Q-229) -- [`PROFILE`] is in Debian's sessions, which `su`'s stack
/// included. Root authenticates as Debian's `runuser` lets it, and the
/// session is every login's.
const ROOT_S_LOGIN_STACK: &str = "\
auth\tinclude\trunuser
session\toptional\tpam_keyinit.so force revoke
session\trequired\tpam_limits.so
@include common-session
";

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
            UNPROBED,
            UNPROBED_TEXT.to_owned(),
            "udev leaves the compressed swap's device alone, so that its stop can reset it"
                .to_owned(),
        ),
        (
            NAMESPACES,
            namespaces(shares.directory),
            format!(
                "each login's /tmp, /var/tmp and /dev/shm, {}% of the memory each (Q-229)",
                shares.directory
            ),
        ),
        (
            ROOT_S_LOGIN,
            ROOT_S_LOGIN_STACK.to_owned(),
            "a login root opens for an account is every login's: through Debian's sessions \
             (Q-229; decision 0325)"
                .to_owned(),
        ),
        // PAM's fallback, before any package of this step configures: no
        // service without a stack of its own authenticates through Debian's
        // common stacks. It leaves with PAM (D-20261226-1701; pamexit1 to
        // pamexit3).
        (
            PAM_FALLBACK,
            PAM_FALLBACK_STACK.to_owned(),
            PAM_FALLBACK_BECAUSE.to_owned(),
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
    // The users module's profile, which [`SESSIONS`]'s script puts into
    // Debian's sessions as it puts this one: laid here, as no step that only
    // writes files comes before a program's (Q-106).
    crate::users::lay_mask(build.image)?;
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
                "Every login together, a seat session's account among them, holds {}% of",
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

/// Each service that must survive kept what it runs in. Kept before
/// anything else of the services' share is handed out by use, so that a
/// service's cache -- an update's, a backup's -- does not take it.
fn survive(build: &mut Build<'_>, subsystem: Subsystem) -> Result<(), Error> {
    for survivor in survivors(subsystem) {
        let because = [
            format!(
                "{} is guaranteed {} MiB, a service the machine must not lose:",
                survivor.what, survivor.mebibytes
            ),
            "what it held at most, a quarter more, to a power of two (measurement 0193)."
                .to_owned(),
        ];
        systemd::bound(
            build.image,
            &Bounded {
                unit: survivor.unit,
                name: "20-atomos-survives",
                because: &lines(&because),
                limit: None,
                swap_limit: None,
                protection: Some(Protection::Hard(Amount::Mebibytes(survivor.mebibytes))),
            },
        )?;
    }
    Ok(())
}

/// `said`, a line each, as a drop-in's reasons are given.
fn lines(said: &[String]) -> Vec<&str> {
    said.iter().map(String::as_str).collect()
}

/// The input that marks a seat session's account's step among its module's
/// ([`holds`]), and what it says there.
const PART: (&str, &str) = ("part", "seat account");

/// The input of a seat session's account's step that names the account.
const ACCOUNT: &str = "account";

/// The input of the same step carrying the id the plan gives the account
/// (Q-125), which its drop-in is declared by.
const UID: &str = "uid";

/// The input of the same step that marks a desktop session's, whose
/// person's session slice is held with the account ([`session_drop_in`]).
const SESSION: (&str, &str) = ("session slice", "held");

/// The drop-in over the slice of the account of id `uid`.
fn held_drop_in(uid: u32) -> String {
    format!("/etc/systemd/system/user-{uid}.slice.d/30-atomos-seat-account.conf")
}

/// The drop-in over the session slice of the account of id `uid`, where a
/// desktop session's shell's parts run (`atomos_peer::unit::session_slice`).
fn session_drop_in(uid: u32) -> String {
    format!(
        "/etc/systemd/system/{}.d/30-atomos-seat-account.conf",
        atomos_peer::unit::session_slice(uid)
    )
}

/// The step of `module`, the module of the seat session `seat`'s block,
/// that holds `account` -- an account the session runs its programs as, of
/// the id `uid` the plan gives it -- to what every login together may hold,
/// `shares` ([`held`]).
///
/// A step of its own, and the session's module's, not this module's: the
/// account's slice is named by its id, which the image has once the account
/// is made, and this module's step comes before the packages that come
/// before every account.
pub(crate) fn held_step(
    module: ModuleId,
    (account, uid): (&str, u32),
    seat: SeatSession<'_>,
    shares: Shares,
) -> Step {
    let step = Step::new(
        module,
        format!("Hold {account}'s account to what the logins of a seat session may hold"),
        crate::limits::WRITES,
    )
    .reads(Place::path(crate::account::PASSWD))
    .writes(Place::path(held_drop_in(uid)))
    .declared(seat.block(), seat.declared())
    .with(PART.0, PART.1)
    .with(ACCOUNT, account.to_owned())
    .with(UID, uid.to_string())
    .with(SHARES, shares.to_string());
    // A desktop session's person runs the shell's parts in their session
    // slice, which is held with the account.
    match seat {
        SeatSession::Desktop(_) => step
            .writes(Place::path(session_drop_in(uid)))
            .with(SESSION.0, SESSION.1),
        SeatSession::Kiosk(_) => step,
    }
}

/// Whether `step` is a [`held_step`].
pub(crate) fn holds(step: &Step) -> bool {
    step.inputs.get(PART.0).map(String::as_str) == Some(PART.1)
}

/// The account a [`held_step`] of `module` names held to what every login
/// together may, as the step says: by its id as the image has it, which
/// must be the one the plan declared the drop-in -- and the units that run
/// in its slice -- by.
pub(crate) fn held(build: &mut Build<'_>, module: ModuleId, step: &Step) -> Result<(), Error> {
    let account = step.inputs.get(ACCOUNT);
    let shares = step.inputs.get(SHARES).and_then(|said| Shares::said(said));
    let planned = step.inputs.get(UID).and_then(|uid| uid.parse::<u32>().ok());
    let (Some(account), Some(shares), Some(planned)) = (account, shares, planned) else {
        return Err(Error::Unsupported {
            module,
            problem: "a seat session's account's step without the account, the shares and its \
                      id, which the planner does not produce"
                .to_owned(),
        });
    };
    let uid = crate::account::uid(build.image, account).ok_or_else(|| Error::Unsupported {
        module,
        problem: format!(
            "a seat session for {account:?}, and the image has no such account: the account \
             is made before its bound"
        ),
    })?;
    if uid != planned {
        return Err(Error::Unsupported {
            module,
            problem: format!(
                "{account:?} has the id {uid} in the image, and the plan bound the slice of \
                 {planned}: an account the image already had holds the id the name leads to. \
                 Give the account another name"
            ),
        });
    }
    let because = [
        format!(
            "{account}, an account the seat session runs its programs as, holds {}% of the",
            shares.logins
        ),
        format!(
            "memory and {}% more in swap, {}% of it protected, as every login together",
            shares.logins_swapped, shares.logins_protected
        ),
        "may, rather than an account's own (Q-229, measurement 0193).".to_owned(),
    ];
    let mut bound = |unit: &str, because: &[&str]| {
        systemd::bound(
            build.image,
            &Bounded {
                unit,
                name: "30-atomos-seat-account",
                because,
                limit: Some(shares.logins),
                swap_limit: Some(shares.logins_swapped),
                protection: Some(Protection::BestEffort(Amount::Share(
                    shares.logins_protected,
                ))),
            },
        )
    };
    bound(&format!("user-{uid}.slice"), &lines(&because))?;
    if step.inputs.get(SESSION.0).map(String::as_str) != Some(SESSION.1) {
        return Ok(());
    }
    // The session slice, the shell's parts', is a slice of the account by
    // its name too, `user-<uid>-session.slice`, which an account's own
    // bound over `user-.slice` reaches by its prefix: held as the account,
    // within it, the parts share the person's budget with the apps rather
    // than a quarter of their own, none of it in swap (measurement 0193,
    // amendment of 2026-12-24).
    let session = [
        format!(
            "{account}'s session slice, the desktop shell's parts': held as their account, within"
        ),
        "it, rather than to an account's own share, which reaches it by the".to_owned(),
        "prefix of its name (Q-229, measurement 0193).".to_owned(),
    ];
    bound(&atomos_peer::unit::session_slice(uid), &lines(&session))
}

/// The module.
#[derive(Debug)]
pub struct Memory;

impl Module for Memory {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        &[systemfile::ID, systemd::ID, apt::ID]
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Memory {
    fn steps(&self, config: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        // Not a field: a machine whose memory fills with what it wrote and
        // stops is not one this project builds (§11b). What its logins may
        // hold follows from whether it has a seat session.
        let step = apt::installing(
            Step::new(
                ID,
                "Swap to compressed memory (zRAM, zstd), and bound every login",
                crate::limits::INSTALLS,
            ),
            [PACKAGE, SESSIONS],
        )
        .with(SHARES, Shares::of(config).to_string())
        .with(PROTECTED, packaged(config).join(" "));
        let step = match Subsystem::of(config) {
            Subsystem::NetworkManager => step,
            Subsystem::AtomosNetworkManager => step.with(NETWORK, NETWORK_MANAGER_UNIT),
        };
        Ok(vec![match SeatSession::of(config) {
            Some(seat) => step.declared(seat.block(), seat.declared()),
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
        let protected = step
            .inputs
            .get(PROTECTED)
            .ok_or_else(|| Error::Unsupported {
                module: ID,
                problem: "a step that names no services a package ships of the protected \
                          list, which the planner does not produce"
                    .to_owned(),
            })?;
        compressed(build, shares, subsystem)?;
        protect(build, protected.split_whitespace())
    }
}

/// The step's input that names the services of the protected list a
/// package ships, which a machine configured so runs ([`packaged`]).
const PROTECTED: &str = "protected";

/// The units of the protected list a machine configured as `config` runs
/// whose package ships them ([`Described::ByItsPackage`]): the memory
/// module lays their weight, as no module writes their units.
fn packaged(config: &Config) -> Vec<String> {
    memory::protected(config)
        .into_iter()
        .filter(|protected| protected.described == Described::ByItsPackage)
        .map(|protected| protected.unit)
        .collect()
}

/// Each of `units`, of the protected list, out of the kernel's
/// out-of-memory killer's reach (decision 0354), in a drop-in read after
/// every other of the unit's ([`systemd::WEIGHED`]): a unit the list does
/// not name is refused, as nothing else is weighed so.
fn protect<'a>(build: &mut Build<'_>, units: impl Iterator<Item = &'a str>) -> Result<(), Error> {
    for unit in units {
        let (Some(listed), Some(weight)) = (memory::listed(unit), memory::weight_of(unit)) else {
            return Err(Error::Unsupported {
                module: ID,
                problem: format!(
                    "{unit} is weighed out of the out-of-memory killer's reach, and the \
                     protected list does not name it (decision 0354)"
                ),
            });
        };
        // What it is for on a line of its own, the reason wrapped below it,
        // as every drop-in's comment is: none past 72 columns.
        let because = [
            format!("{}:", listed.what),
            "on the protected list (decision 0354), the kernel's out-of-memory".to_owned(),
            "killer never ends its processes, nor a child they start.".to_owned(),
        ];
        systemd::change(
            build.image,
            &systemd::Changed {
                unit,
                name: systemd::WEIGHED,
                slice: None,
                because: &lines(&because),
                description: None,
                requires: &[],
                after: &[],
                bound_to: &[],
                wants: &[],
                part_of: &[],
                start_before: &[],
                start: &[],
                then: &[],
                stop: &[],
                credentials: &[],
                environment: &[],
                groups: &[],
                reloaded: &[],
                reload_cleared: false,
                logs: None,
                out_of_memory: Some(systemd::OutOfMemory {
                    weight,
                    outlives_a_killed_process: false,
                }),
            },
        )?;
    }
    Ok(())
}
