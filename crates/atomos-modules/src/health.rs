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
//! - **The temperatures and the fans are watched against their limits**, by a
//!   service of atomos's that reads the kernel's sensors once a minute and
//!   says in the journal, at its critical level, every sensor whose driver
//!   raised its alarm and every temperature at its critical mark -- once as
//!   it gets there, and once as every sensor is back. Quiet otherwise: a
//!   timer every few minutes would say twice each time that it ran.
//! - **A hung machine is reset** by its hardware watchdog, where it has one:
//!   systemd asks it for a minute and pings it while systemd itself runs. A
//!   virtual machine whose hypervisor gives it none -- most -- loads the
//!   kernel's software watchdog, `softdog`, at boot, which systemd keeps
//!   alike (`modprobe@softdog.service`, asked where the machine is virtual
//!   and no watchdog is there): node hygiene, not fencing, which a kernel
//!   hung hard enough may not fire (stateless-ha §2.4; Proxmox's own
//!   caveat). A physical machine is never given it: its chipset's watchdog
//!   may come up after the boot looked, and the first watchdog is the one
//!   systemd keeps. One place decides the watchdog: this module, the one
//!   writer of its file.
//! - **A kernel that panics leaves its record** (decision 0250): the
//!   kernel writes the end of its log to the firmware's variable store as
//!   it panics -- `efi_pstore`, the one backend the kernel command line
//!   names -- and at the next start systemd's own `systemd-pstore` writes
//!   each record into the journal, which the machine keeps on its pool, and
//!   takes it out of the store, which has room for the next
//!   (`/etc/systemd/pstore.conf.d/atomos.conf`). Nothing is kept beside the
//!   journal: what `systemd-pstore` would keep under
//!   `/var/lib/systemd/pstore` is in memory on atomos, lost at the start
//!   after.
//! - **`smartd` runs under the baseline**, in a drop-in over Debian's unit,
//!   keeping of root's power what asking a disk takes -- ATA and SCSI
//!   commands passed through, `NVMe`'s administrative ones -- and reaching the
//!   disks alone, to read.
//!
//! [V5]: ../../../docs/planning/health.md

use atomos_config::layers::Layer;
use atomos_config::schema::Config;
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module, ModuleId};
use atomos_modulekit::step::Step;

use crate::apt::{self, Request};
use crate::systemd::{
    self, Capability, Changed, Conditions, Daemon, First, Kind, Restart, Service, Timer,
};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("health");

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

/// The service that watches the sensors.
pub const SENSORS: &str = "atomos-sensors";

/// What it runs: once a minute, every alarm a sensor's driver raised and
/// every temperature at or past its critical mark, under the kernel's
/// `hwmon`, each named by its device, said when what is past changes -- a
/// critical mark, a fan's or a temperature's own alarm at the journal's
/// critical level; a high or a low mark, a voltage's, at its warning level;
/// and once at its notice level when nothing is any more. A driver that
/// latches an alarm until it is read is read once a minute, and says it once.
/// The shell's own `read`, so that a minute costs one program started, the
/// `sleep`.
pub const SENSORS_WATCHED: &str = "said='|'; while :; do critical=''; high=''; \
     for alarm in /sys/class/hwmon/hwmon*/*_alarm; do \
     [ -r \"$alarm\" ] || continue; read -r raised < \"$alarm\" || continue; \
     [ \"$raised\" = 1 ] || continue; read -r device < \"${alarm%/*}/name\" || device=''; \
     case \"${alarm##*/}\" in \
     *_crit_alarm|*_lcrit_alarm|*_emergency_alarm|fan*_alarm|temp[0-9]_alarm|temp[0-9][0-9]_alarm) \
     critical=\"$critical $device:${alarm##*/}\" ;; \
     *) high=\"$high $device:${alarm##*/}\" ;; esac; done; \
     for input in /sys/class/hwmon/hwmon*/temp*_input; do limited=\"${input%_input}_crit\"; \
     [ -r \"$input\" ] && [ -r \"$limited\" ] || continue; \
     read -r reading < \"$input\" && read -r limit < \"$limited\" || continue; \
     [ \"$reading\" -ge \"$limit\" ] 2>/dev/null || continue; \
     read -r device < \"${input%/*}/name\" || device=''; \
     critical=\"$critical $device:${input##*/}=$reading/$limit\"; done; \
     now=\"$critical|$high\"; if [ \"$now\" != \"$said\" ]; then \
     [ -z \"$critical\" ] || echo \"<2>past its critical limit:$critical\"; \
     [ -z \"$high\" ] || echo \"<4>past its limit:$high\"; \
     [ -n \"$critical$high\" ] || echo '<5>every sensor back within its limits'; \
     said=$now; fi; sleep 60; done";

/// Where systemd is told to keep the hardware watchdog.
const WATCHDOG: &str = "/etc/systemd/system.conf.d/90-atomos-watchdog.conf";

/// A minute: long enough that a machine busy for a moment is not reset, short
/// enough that a hung one is back within two. Within what every watchdog's
/// hardware takes -- Intel's chipsets' and AMD's count to several minutes.
const WATCHDOG_SECONDS: &str = "[Manager]\nRuntimeWatchdogSec=1min\n";

/// The kernel's software watchdog, loaded by systemd's own template.
pub const SOFTDOG: &str = "modprobe@softdog.service";

/// Where it is asked for: where the module may be loaded at all, the
/// machine is virtual, and no watchdog is there by the time it starts --
/// before `sysinit.target`, as the template is ordered.
const SOFTDOG_ASKED: &[(&str, &str)] = &[
    ("ConditionCapability", "CAP_SYS_MODULE"),
    ("ConditionVirtualization", "vm"),
    ("ConditionPathExistsGlob", "!/dev/watchdog*"),
];

/// Where `systemd-pstore` is told what to do with a crash's record.
const CRASH_RECORDS: &str = "/etc/systemd/pstore.conf.d/atomos.conf";

/// What it is told: each record written into the journal and nowhere else
/// (`Storage=journal`), and taken out of the firmware's store once it is
/// (`Unlink=yes`, systemd's own default, said rather than inherited).
const CRASH_RECORDS_KEPT: &str = "[PStore]\n\
     # A panic's record into the journal, kept where the journal is; nothing \
     beside it in memory.\n\
     Storage=journal\n\
     # And out of the firmware's store, which keeps room for the next.\n\
     Unlink=yes\n";

/// The module.
#[derive(Debug)]
pub struct Health;

impl Module for Health {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        &[systemfile::ID, systemd::ID, apt::ID]
    }

    /// smartmontools' unit, which this module enables itself.
    fn package_units(&self) -> &'static [&'static str] {
        &[UNIT]
    }

    fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        // Not a field, and not conditional (§11b): a machine that does not
        // say its disk is failing is one nobody hears from until it has.
        Ok(vec![apt::installing(
            Step::new(
                ID,
                "Watch the hardware's health (smartmontools)",
                crate::limits::INSTALLS,
            ),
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
    apt::install(build, &Request::of([PACKAGE])?)?;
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
            layer: Layer::Agent,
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
            configuration_mode: None,
            devices: DISKS,
            system_calls: &[],
            lifted: &[],
        },
    )?;
    systemd::presets::enable(build.image, ID, UNIT)?;
    systemfile::install(
        build.image,
        &SystemFile {
            path: WATCHDOG.to_owned(),
            contents: WATCHDOG_SECONDS.to_owned(),
            because: "the hardware watchdog systemd keeps, which resets a hung machine".to_owned(),
        },
    )?;
    softdog_where_none(build.image)?;
    systemfile::install(
        build.image,
        &SystemFile {
            path: CRASH_RECORDS.to_owned(),
            contents: CRASH_RECORDS_KEPT.to_owned(),
            because: "a panic's record read into the journal, and the firmware's store kept clear"
                .to_owned(),
        },
    )?;
    memory_errors_counted(build)?;
    sensors_watched(build)
}

/// The kernel's software watchdog, loaded at boot on a virtual machine that
/// has no watchdog: asked for by `sysinit.target`, and skipped wherever its
/// conditions do not hold.
fn softdog_where_none(image: &mut atomos_modulekit::rootfs::Rootfs) -> Result<(), Error> {
    systemd::condition(
        image,
        &Conditions {
            unit: SOFTDOG,
            because: &[
                "The kernel's software watchdog, which systemd keeps as it keeps a hardware",
                "one (health): loaded on a virtual machine that has no watchdog, never on a",
                "physical one, whose chipset's watchdog may come up after this looked.",
            ],
            asked: SOFTDOG_ASKED,
        },
    )?;
    systemd::change(
        image,
        &Changed {
            unit: "sysinit.target",
            slice: None,
            name: "20-atomos-softdog",
            because: &[
                "The kernel's software watchdog asked for as the system starts (health),",
                "loaded where its conditions hold.",
            ],
            description: None,
            requires: &[],
            after: &[],
            start: &[],
            then: &[],
            credentials: &[],
            environment: &[],
            groups: &[],
            bound_to: &[],
            wants: &[SOFTDOG],
            part_of: &[],
            start_before: &[],
            reloaded: &[],
        },
    )
}

/// The temperatures and fans watched against their limits, by a service under
/// the baseline that reads what anybody may and is granted nothing.
fn sensors_watched(build: &mut Build<'_>) -> Result<(), Error> {
    let service = Service::new(
        SENSORS,
        "Watch the temperatures and fans against their limits",
    )
    .in_layer(Layer::Agent)
    .running(&["/bin/sh", "-c", SENSORS_WATCHED])
    .wanted_by("multi-user.target");
    systemd::install(build.image, ID, &service)
}

/// The memory controllers' error counters checked every day, by a oneshot
/// under the baseline that reads what anybody may and is granted nothing.
fn memory_errors_counted(build: &mut Build<'_>) -> Result<(), Error> {
    let mut service = Service::new(
        MEMORY_ERRORS,
        "Check the memory controllers' error counters",
    )
    .in_layer(Layer::Agent)
    .running(&["/bin/sh", "-c", COUNTED]);
    service.kind = Kind::Oneshot;
    service.restart = Restart::Never;
    systemd::timer(
        build.image,
        ID,
        &Timer {
            service: &service,
            description: "Check the memory controllers' error counters every day",
            calendar: "daily",
            spread: "1h",
            first: First::AtItsDate,
        },
    )
}
