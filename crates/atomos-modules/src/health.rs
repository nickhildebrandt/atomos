// SPDX-License-Identifier: Apache-2.0

//! `health` — the machine watches its own hardware ([V5]).
//!
//! A disk says long before it fails that it is failing: the sectors it moved
//! aside, the reads it retried, the self-test it did not pass. Nobody asks it
//! on a machine nobody sits at, so this module does, on every image:
//! **`smartd` watches every disk that answers SMART**, runs a short self-test
//! on each every week and a long one every month, and says in the journal
//! what it found -- a disk whose health fails, at the journal's critical
//! level.
//!
//! ## What this module decides, and no configuration can
//!
//! - **Real hardware alone** (round 15): Debian's unit skips a virtual
//!   machine, whose disks are the host's to watch, and that stays. The image
//!   is the same either way; where it runs decides.
//! - **A machine with no disk to watch keeps `smartd` waiting**, rather than
//!   failing its unit: a machine of network-attached storage alone is not
//!   broken.
//! - **A sleeping disk is left asleep**: a check that would wake one is put
//!   off, and a self-test is run when it is awake.
//! - **The long self-test is in the middle of the month**, away from the
//!   pools' scrub at its turn ([`storage`](crate::storage)): each reads a
//!   whole disk, and two at once would each take twice as long.
//! - **Nothing is mailed**: there is no mail on the machine, and the journal
//!   is where everything it says goes.
//! - **The memory controllers' error counters are checked every day**, by a
//!   oneshot of atomos's own: every corrected and uncorrected error EDAC
//!   counted, each a reason its unit fails, naming the controller. The
//!   kernel reports each error itself, decodes a machine check, and takes a
//!   page that keeps failing out (Q-294); what is left is that somebody hears
//!   of it.
//! - **A hung machine is reset** by its hardware watchdog, where it has one:
//!   systemd asks it for a minute and pings it while systemd itself runs. A
//!   machine with none -- most virtual ones -- goes on as it would.
//! - **`smartd` runs under the baseline**, in a drop-in over Debian's unit,
//!   keeping of root's power what asking a disk takes -- ATA and SCSI
//!   commands passed through, `NVMe`'s administrative ones -- and reaching the
//!   disks alone, to read.
//!
//! [V5]: ../../../docs/planning/health.md

use atomos_config::Config;
use atomos_modulekit::{Build, Error, Generated, Module, Step};

use crate::apt::{self, Request};
use crate::systemd::{self, Capability, Daemon, Kind, Restart, Service, Timer};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "health";

/// What watches the disks.
const PACKAGE: &str = "smartmontools";

/// Its unit, as Debian names it; `smartd.service` is an alias of it.
pub const UNIT: &str = "smartmontools.service";

/// What `smartd` watches, and how: every disk it finds, all of SMART asked
/// (`-a`), the disk's own collection of its figures and their keeping on
/// (`-o on -S on`), a sleeping disk not woken and that not said (`-n
/// standby,q`), and a short self-test every Sunday at three, a long one on
/// the fifteenth at four (`-s`). No `-m`: nothing is mailed.
const WATCHED: &str = "DEVICESCAN -a -o on -S on -n standby,q -s (S/../../7/03|L/../15/./04)\n";

/// Where `smartd` reads what it is started with.
const OPTIONS: &str = "/etc/default/smartmontools";

/// Kept running where it finds no disk to watch (`-q never`), rather than
/// failing its unit: a machine with none is not broken.
const STARTED_WITH: &str = "smartd_opts=\"-q never\"\n";

/// What `smartd` reaches, to read: SCSI and SATA disks, `NVMe`'s controllers.
const DISKS: &[&str] = &["block-sd r", "char-nvme r"];

/// The check of the memory controllers' error counters, and its timer.
pub const MEMORY_ERRORS: &str = "atomos-memory-errors";

/// What the check runs: every count EDAC keeps, each controller's corrected
/// and uncorrected errors, said where it is not nought -- and the check
/// failed. A machine with no memory controller EDAC knows has nothing to
/// count, and passes.
const COUNTED: &str = "found=0; \
     for count in /sys/devices/system/edac/mc/mc*/ce_count /sys/devices/system/edac/mc/mc*/ue_count; do \
     [ -e \"$count\" ] || continue; errors=$(cat \"$count\"); \
     [ \"$errors\" = 0 ] || { echo \"$count: $errors\"; found=1; }; done; exit $found";

/// Where systemd is told to keep the hardware watchdog.
const WATCHDOG: &str = "/etc/systemd/system.conf.d/90-atomos-watchdog.conf";

/// A minute: long enough that a machine busy for a moment is not reset, short
/// enough that a hung one is back within two. Within what every watchdog's
/// hardware takes -- Intel's chipsets' and AMD's count to several minutes.
const WATCHDOG_SECONDS: &str = "[Manager]\nRuntimeWatchdogSec=1min\n";

/// The module.
#[derive(Debug)]
pub struct Health;

impl Module for Health {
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
        // Not a field, and not conditional (§11b): a machine that does not
        // say its disk is failing is one nobody hears from until it has.
        Ok(vec![apt::installing(
            Step::new(ID, "Watch the hardware's health (smartmontools)"),
            [PACKAGE],
        )])
    }

    fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        watched(build)
    }
}

/// Install `smartd`, say what it watches, and confine and enable it -- as
/// Debian's unit has it, for real hardware alone.
fn watched(build: &mut Build<'_>) -> Result<(), Error> {
    apt::install(
        build,
        &Request {
            packages: vec![PACKAGE.to_owned()],
        },
    )?;
    systemfile::install(
        build.image,
        &SystemFile {
            path: "/etc/smartd.conf".to_owned(),
            contents: WATCHED.to_owned(),
            because: "what smartd watches, and when each disk tests itself".to_owned(),
        },
    )?;
    systemfile::install(
        build.image,
        &SystemFile {
            path: OPTIONS.to_owned(),
            contents: STARTED_WITH.to_owned(),
            because: "what smartd is started with".to_owned(),
        },
    )?;
    systemd::harden(
        build.image,
        &Daemon {
            unit: UNIT,
            because: &[
                "smartd asks every disk for its health and its self-tests' results.",
                "It keeps CAP_SYS_RAWIO, which an ATA or SCSI command passed through takes, and",
                "CAP_SYS_ADMIN, which NVMe's administrative commands take; it reads the disks",
                "and writes nothing, and opens only the local sockets the journal and systemd",
                "are told over.",
            ],
            families: &["AF_UNIX"],
            capabilities: &[Capability::ReachHardware, Capability::Administer],
            writes: &[],
            runtime: None,
            state: None,
            devices: DISKS,
            system_calls: &[],
            lifted: &[],
        },
    )?;
    systemd::enable(build.image, UNIT, "multi-user.target")?;
    systemfile::install(
        build.image,
        &SystemFile {
            path: WATCHDOG.to_owned(),
            contents: WATCHDOG_SECONDS.to_owned(),
            because: "the hardware watchdog systemd keeps, which resets a hung machine".to_owned(),
        },
    )?;
    memory_errors_counted(build)
}

/// The memory controllers' error counters checked every day, by a oneshot
/// under the baseline that reads what anybody may and is granted nothing.
fn memory_errors_counted(build: &mut Build<'_>) -> Result<(), Error> {
    let mut service = Service::new(
        MEMORY_ERRORS,
        "Check the memory controllers' error counters",
    )
    .running(&["/bin/sh", "-c", COUNTED]);
    service.kind = Kind::Oneshot;
    service.restart = Restart::Never;
    systemd::install(build.image, &service)?;
    systemd::timer(
        build.image,
        &Timer {
            service: MEMORY_ERRORS,
            description: "Check the memory controllers' error counters every day",
            calendar: "daily",
            spread: "1h",
        },
    )
}
