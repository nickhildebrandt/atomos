// SPDX-License-Identifier: Apache-2.0

//! `health` — the machine watches its own hardware ([V5]).
//!
//! A disk says long before it fails that it is failing: the sectors it moved
//! aside, the reads it retried, the self-test it did not pass. Nobody asks it
//! on a machine nobody sits at, so this module does, on every image:
//! **`smartd` watches every disk that answers SMART** and says in the
//! journal what it found -- a disk whose health fails, at the journal's
//! critical level -- and **each of the disks atomos holds whole is given a short
//! self-test every week and an extended one every month**, by a program of
//! atomos's own (roadmap M7.92).
//!
//! ## What this module decides, and no configuration can
//!
//! - **Real hardware alone** (round 15): Debian's unit skips a virtual
//!   machine, whose disks are the host's to watch, and that stays. The image
//!   is the same either way; where it runs decides.
//! - **A machine with no disk to watch keeps `smartd` waiting**, rather than
//!   failing its unit: a machine of network-attached storage alone is not
//!   broken.
//! - **A disk atomos does not hold whole is only read** (the brief
//!   smartownonly, found on the test laptop, where the one disk `smartd`
//!   found was another system's `NVMe` disk: the line before scheduled a
//!   self-test for it every Sunday, smartmontools 7.4 left `NVMe` disks
//!   untested, and 7.5 would have run it): `smartd` watches every disk and
//!   is given no directive that starts a self-test or changes a setting --
//!   its directives a closed list ([`Directive`]) of what reads; `smartd`
//!   7.4 itself still enables SMART on each ATA disk it takes in, which no
//!   directive turns off (`docs/modules/health.md`, pitfalls) -- and the
//!   self-tests are `atomos-disk-self-test`'s, of the disk the machine
//!   started from and its pools' members' disks alone, each found by its
//!   partitions' GUIDs where every partition on it is one the installer
//!   recorded laying out (`atomos_pools::held`). In doubt, and without the
//!   record, no test.
//! - **A sleeping disk is left asleep**: a check that would wake one is put
//!   off, and a self-test is not started on a disk in standby; its test
//!   waits for the next turn -- and a disk asleep at every turn is never
//!   tested, which roadmap M7.105 carries.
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
//!   machine with none -- most virtual ones -- goes on as it would.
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
//! - **The self-tests run on their schedule, the machine on or off**: a
//!   short one every Sunday at three, an extended one on the fifteenth at
//!   four, each a timer that catches up on a start it missed while the
//!   machine was off, at once -- a self-test burdens its held disk alone,
//!   so no fleet is spread out for it -- as root of the case
//!   [`Root::DiskSelfTest`] with the two capabilities passing a command
//!   through takes, and the disks to read.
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
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId, Runs};
use atomos_modulekit::step::Step;
use atomos_program_manifest::{
    AddressFamily, Capability, Device, Kind, ProgramManifest, Restart, Root, User,
};

use crate::apt::{self, Request};
use crate::systemd::{self, Daemon, First, Service, Stage, Timer};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("health");

/// What watches the disks.
const PACKAGE: &str = "smartmontools";

/// Its unit, as Debian names it; `smartd.service` is an alias of it.
pub const UNIT: &str = "smartmontools.service";

/// What `smartd` is told of every disk it finds (smartd.conf(5)): a
/// closed list of what reads a disk and changes nothing on it. A
/// self-test (`-s`), the disk's off-line data collection and its
/// attributes' saving (`-o`, `-S`) and its settings (`-e`) change a disk's
/// state, and none is among them, so no configuration can tell `smartd` to
/// change a disk -- which may be another system's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Directive {
    /// `-a`: all of SMART asked -- its health, its attributes, its error
    /// and self-test logs.
    All,
    /// `-n standby,q`: a disk in standby is not woken to be asked, and
    /// that is not said each time.
    NotWhenAsleep,
}

impl Directive {
    /// Every directive `smartd` may be told.
    pub const ALL: [Self; 2] = [Self::All, Self::NotWhenAsleep];

    /// How smartd.conf(5) writes it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::All => "-a",
            Self::NotWhenAsleep => "-n standby,q",
        }
    }
}

/// What `smartd` watches, and how: every disk it finds, all of SMART asked,
/// a sleeping disk not woken. No `-m`: nothing is mailed.
pub const WATCHED: [Directive; 2] = [Directive::All, Directive::NotWhenAsleep];

/// smartd.conf's one line: `DEVICESCAN` and [`WATCHED`].
#[must_use]
pub fn watched_line() -> String {
    WATCHED
        .iter()
        .fold("DEVICESCAN".to_owned(), |line, directive| {
            format!("{line} {}", directive.word())
        })
        + "\n"
}

/// The self-tests' timers: each kind of test, the service and timer named
/// for it, when it runs, and what it is for.
const SELF_TESTS: [(&str, &str, &str); 2] = [
    (
        "short",
        "Sun *-*-* 03:00:00",
        "Give the disks atomos holds whole their short self-test every Sunday",
    ),
    (
        "extended",
        "*-*-15 04:00:00",
        "Give the disks atomos holds whole their extended self-test every month",
    ),
];

/// The self-test `kind`'s service, named as the claims name it
/// ([`atomos_config::expectations::self_test_unit`]), without its suffix.
fn self_test_unit(kind: &str) -> String {
    let unit = atomos_config::expectations::self_test_unit(kind);
    unit.strip_suffix(".service").unwrap_or(&unit).to_owned()
}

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

    /// `atomos-disk-self-test`, root's alone to run.
    fn programs(&self) -> &'static [Runs] {
        &[Runs {
            program: &atomos_programs::DISK_SELF_TEST,
            mode: 0o700,
        }]
    }

    /// On every machine, as the module is.
    fn runs(&self, _: &Config, _: &atomos_programs::Program) -> bool {
        true
    }

    /// smartmontools' unit, which this module enables itself.
    fn package_units(&self) -> &'static [&'static str] {
        &[UNIT]
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Health {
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
            contents: watched_line(),
            because: "what smartd watches: every disk, read alone".to_owned(),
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
            tasks: None,
            because: &[
                "smartd asks every disk for its health and its self-tests' results.",
                "It keeps CAP_SYS_RAWIO, which an ATA or SCSI command passed through takes, and",
                "CAP_SYS_ADMIN, which NVMe's administrative commands take; it reads the disks",
                "and writes nothing, and opens only the local sockets the journal and systemd",
                "are told over.",
            ],
            families: &[AddressFamily::Unix],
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
    systemd::presets::enable(
        build.image,
        ID,
        UNIT,
        "every disk's health is watched from the start, and a disk about to fail is said",
    )?;
    systemfile::install(
        build.image,
        &SystemFile {
            path: WATCHDOG.to_owned(),
            contents: WATCHDOG_SECONDS.to_owned(),
            because: "the hardware watchdog systemd keeps, which resets a hung machine".to_owned(),
        },
    )?;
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
    self_tested(build)?;
    sensors_watched(build)
}

/// Each of the disks atomos holds whole given its self-test, short every week
/// and extended every month, by `atomos-disk-self-test`: root of the case
/// [`Root::DiskSelfTest`], which reads the list of the pools' members and the
/// record of the partitions laid out on the ESP and opens the disks' nodes, with `CAP_SYS_RAWIO` -- an ATA command
/// passed through -- and `CAP_SYS_ADMIN` -- `NVMe`'s administrative ones --
/// and the disks to read; on real hardware alone, as `smartd` is (round 15:
/// a virtual machine's disks are the host's).
fn self_tested(build: &mut Build<'_>) -> Result<(), Error> {
    for (kind, calendar, description) in SELF_TESTS {
        let mut program = ProgramManifest::new(self_test_unit(kind), description)
            .program(&atomos_programs::DISK_SELF_TEST, &[kind]);
        program.kind = Kind::Oneshot;
        program.restart = Restart::Never;
        program.user = User::Root(Root::DiskSelfTest);
        program.capabilities = vec![Capability::ReachHardware, Capability::Administer];
        program.devices = vec![Device::DiskCommands];
        let mut service = Service::declared(program).in_layer(Layer::Agent);
        service.conditions = vec![("ConditionVirtualization".to_owned(), "no".to_owned())];
        // Both due at once -- caught up at a start after the machine was
        // off at both times -- the extended test starts first, and the
        // short one finds it running and leaves it: a test started on a
        // disk that runs one cuts it short (ACS-4 7.48.5.2), and a week's
        // short test is the smaller loss than a month's extended one.
        if kind == SELF_TESTS[0].0 {
            service.after = vec![format!("{}.service", self_test_unit(SELF_TESTS[1].0))];
        }
        systemd::timer(
            build.image,
            ID,
            &Timer {
                service: &service,
                description,
                calendar,
                // A self-test burdens its held disk alone: nothing a fleet
                // shares is asked at once.
                spread: "0",
                first: First::AtItsDate,
            },
        )?;
    }
    Ok(())
}

/// The temperatures and fans watched against their limits, by a service under
/// the baseline that reads what anybody may and is granted nothing.
fn sensors_watched(build: &mut Build<'_>) -> Result<(), Error> {
    let service = Service::declared(
        ProgramManifest::new(
            SENSORS,
            "Watch the temperatures and fans against their limits",
        )
        .running(&["/bin/sh", "-c", SENSORS_WATCHED]),
    )
    .in_layer(Layer::Agent)
    .at_boot(
        Stage::MultiUser,
        "a temperature or a fan past its limit is said as it happens, which nothing asks for",
    );
    systemd::install(build.image, ID, &service)
}

/// The memory controllers' error counters checked every day, by a oneshot
/// under the baseline that reads what anybody may and is granted nothing.
fn memory_errors_counted(build: &mut Build<'_>) -> Result<(), Error> {
    let mut program = ProgramManifest::new(
        MEMORY_ERRORS,
        "Check the memory controllers' error counters",
    )
    .running(&["/bin/sh", "-c", COUNTED]);
    program.kind = Kind::Oneshot;
    program.restart = Restart::Never;
    systemd::timer(
        build.image,
        ID,
        &Timer {
            service: &Service::declared(program).in_layer(Layer::Agent),
            description: "Check the memory controllers' error counters every day",
            calendar: "daily",
            spread: "1h",
            first: First::AtItsDate,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::{Directive, SELF_TESTS, WATCHED, self_test_unit, watched_line};

    // Requirement: no configuration gives `smartd` a directive that changes
    // a disk (roadmap M7.92): `-s` (a self-test), `-o` (off-line data
    // collection), `-S` (attribute autosave), `-e` (a setting). Technique:
    // exhaustive over the closed list of directives. Oracle: smartd.conf(5),
    // which names the directives that send a disk more than a read.
    #[test]
    fn no_directive_changes_a_disk() {
        for directive in Directive::ALL {
            let word = directive.word();
            for changes in ["-s", "-o", "-S", "-e"] {
                assert!(
                    !word.split_whitespace().any(|part| part == changes),
                    "{directive:?} is {word}"
                );
            }
        }
        assert_eq!(watched_line(), "DEVICESCAN -a -n standby,q\n");
        assert_eq!(WATCHED, Directive::ALL);
    }

    // Requirement: the line the module writes is the one the image's claim
    // holds `/etc/smartd.conf` to, and the self-tests' kinds the ones whose
    // timers the claims ask. Technique: equality with the claims' own
    // constants. Oracle: atomos-config's claims.
    #[test]
    fn the_module_writes_what_its_claims_ask() {
        assert_eq!(
            watched_line(),
            format!("{}\n", atomos_config::expectations::SMARTD_WATCHES)
        );
        assert_eq!(
            SELF_TESTS.map(|(kind, _, _)| kind),
            atomos_config::expectations::SELF_TESTS
        );
        for (kind, _, _) in SELF_TESTS {
            assert!(
                atomos_hardware::self_test::Kind::from_word(kind).is_some(),
                "{kind}"
            );
            assert_eq!(
                self_test_unit(kind),
                format!("{}-{kind}", atomos_programs::DISK_SELF_TEST.name)
            );
        }
    }
}
