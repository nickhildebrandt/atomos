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

use atomos_config::schema::Config;
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::step::Step;

use crate::apt::{self, Request};
use crate::systemd::{self, Bounded};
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

/// A tmpfs on each, mounted in the login's own namespace and gone with it --
/// killed or not, which a file it left in the machine's own would not be: a
/// tenth of the memory, nothing run from it, no device or set-user-ID file
/// read from it. `/dev/shm` too, the memory processes share, which is a file
/// system in memory as `/tmp` is. Not for root, who sees the machine's own --
/// the one account that cleans up after the rest.
const NAMESPACES_TEXT: &str = "\
/tmp\t/tmp/\ttmpfs:mntopts=size=10%,nosuid,nodev,noexec:noinit\troot
/var/tmp\t/var/tmp/\ttmpfs:mntopts=size=10%,nosuid,nodev,noexec:noinit\troot
/dev/shm\t/dev/shm/\ttmpfs:mntopts=size=10%,nosuid,nodev,noexec:noinit\troot
";

/// Every login together, as a share of the memory.
pub const LOGINS: u8 = 25;

/// Each login, as a share of the memory: less than all of them together, so
/// that one which fills what it may hold meets its own bound first, and the
/// kernel picks what to kill among its processes alone -- a file in memory
/// is no process's, and the biggest process in a bound that is shared may be
/// another login's.
pub const LOGIN: u8 = 20;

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

/// Swap to compressed memory, and every login bounded: what the generator
/// and `pam_namespace` read, the slice's bounds, and then the packages --
/// whose scripts read the profile, so it is there first.
fn compressed(build: &mut Build<'_>) -> Result<(), Error> {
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
            SETTINGS,
            "half the memory as compressed swap, zstd (round 14)",
        ),
        (
            NAMESPACES,
            NAMESPACES_TEXT,
            "each login's /tmp, /var/tmp and /dev/shm, a tenth of the memory each (Q-229)",
        ),
    ] {
        systemfile::install(
            build.image,
            &SystemFile {
                path: path.to_owned(),
                contents: contents.to_owned(),
                because: because.to_owned(),
            },
        )?;
    }
    systemd::bound(
        build.image,
        &Bounded {
            unit: "user.slice",
            name: "20-atomos-logins",
            because: &[
                "Every login together holds a quarter of the memory at most, none of it",
                "in swap: one that held more took the machine down (Q-229, measurement 0052).",
            ],
            memory: LOGINS,
            swaps: false,
        },
    )?;
    // Each login's session, which logind makes a scope of its own.
    systemd::bound(
        build.image,
        &Bounded {
            unit: "session-.scope",
            name: "20-atomos-login",
            because: &[
                "Each login holds a fifth of the memory at most, none of it in swap: less",
                "than all of them together, so one that fills it is the one killed (Q-229).",
            ],
            memory: LOGIN,
            swaps: false,
        },
    )?;
    apt::install(
        build,
        &Request {
            packages: vec![PACKAGE.to_owned(), SESSIONS.to_owned()],
        },
    )
}

/// The module.
#[derive(Debug)]
pub struct Memory;

impl Module for Memory {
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
        &[systemfile::ID, systemd::ID, apt::ID]
    }

    fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        // Not a field: a machine whose memory fills with what it wrote and
        // stops is not one this project builds (§11b).
        Ok(vec![apt::installing(
            Step::new(
                ID,
                "Swap to compressed memory (zRAM, zstd), and bound every login",
                crate::limits::INSTALLS,
            ),
            [PACKAGE, SESSIONS],
        )])
    }

    fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        compressed(build)
    }
}
