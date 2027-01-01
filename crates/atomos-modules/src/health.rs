// SPDX-License-Identifier: Apache-2.0

//! `health` — the machine watches its own hardware ([V5]).
//!
//! A disk says long before it fails that it is failing: the sectors it moved
//! aside, the reads it retried, the self-test it did not pass. Nobody asks it
//! on a machine nobody sits at, so this module does, on every image:
//! **`smartd` watches every disk that answers SMART** and says in the
//! journal what it found -- a disk whose health fails, at the journal's
//! critical level. It reads alone: no disk is given a self-test until the
//! disks atomos holds whole are given theirs by a program of atomos's own
//! (roadmap M7.92, open).
//!
//! ## What this module decides, and no configuration can
//!
//! - **Real hardware alone** (round 15): Debian's unit skips a virtual
//!   machine, whose disks are the host's to watch, and that stays. The image
//!   is the same either way; where it runs decides.
//! - **A machine with no disk to watch keeps `smartd` waiting**, rather than
//!   failing its unit: a machine of network-attached storage alone is not
//!   broken.
//! - **A disk is only read** (the brief smartownonly, found on the test
//!   laptop, where the one disk `smartd` found was another system's `NVMe`
//!   disk: the line before scheduled a self-test for it every Sunday,
//!   smartmontools 7.4 left `NVMe` disks untested, and 7.5 would have run
//!   it): `smartd` watches every disk and is given no directive that starts
//!   a self-test or changes a setting -- its directives a closed list
//!   ([`Directive`]) of what reads; `smartd` 7.4 itself still enables SMART
//!   on each ATA disk it takes in, which no directive turns off
//!   (`docs/modules/health.md`, pitfalls). No disk is given a self-test
//!   meanwhile: the self-tests of the disks atomos holds whole are roadmap
//!   M7.92's open part.
//! - **A sleeping disk is left asleep**: a check that would wake one is put
//!   off.
//! - **Nothing is mailed**: there is no mail on the machine, and the journal
//!   is where everything it says goes.
//! - **The temperatures, the fans and the memory's errors are watched** by
//!   a program of atomos's, `atomos-node-health` (roadmap M7.16): every
//!   alarm a hardware monitor's driver raises and every temperature at a
//!   critical mark its driver gives it, and every rise of a memory
//!   controller's count of corrected and uncorrected errors, each said in
//!   the journal once as it happens, as a message of the catalogue -- a
//!   critical mark, a fan's alarm or an uncorrected error at the journal's
//!   critical level, a high or a low mark or a corrected error at its
//!   warning level -- and once as every sensor is back. Woken by the
//!   kernel: an alarm's notification and a monitor's announcement; read
//!   again each minute for what raises no event. The limits are the
//!   drivers' own. The kernel reports each memory error itself, decodes a
//!   machine check, and takes a page that keeps failing out (Q-294); what
//!   is left is that somebody hears of it.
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
//! - **`smartd` runs under the baseline**, in a drop-in over Debian's unit,
//!   keeping of root's power what asking a disk takes -- ATA and SCSI
//!   commands passed through, `NVMe`'s administrative ones -- and reaching the
//!   disks alone, to read. Its reload is cleared: what it watches is the
//!   image's and never changes while it runs, and Debian's reload signals
//!   it by `/bin/kill`, which an image without procps does not carry.
//!
//! [V5]: ../../../docs/planning/health.md

use atomos_config::layers::Layer;
use atomos_config::schema::Config;
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId, Runs};
use atomos_modulekit::step::Step;
use atomos_program_manifest::{
    AddressFamily, Capability, Directories, Kind, Network, Preserved, ProgramManifest, Root,
};

use crate::apt::{self, Request};
use crate::systemd::{self, Changed, Daemon, DaemonUser, Service, Stage};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("health");

/// The most the hardware's watcher held in the acceptance runs, in bytes
/// (measurement 0570): what its unit is throttled above, with a quarter to
/// spare (decision 0411 item 8).
const HELD: u64 = 2_785_280;

/// Its tasks: one thread, and room.
const TASKS: u32 = 4;

/// The most tasks `smartd`'s unit holds (decision 0411 item 8): `smartd`
/// itself, one thread that starts nothing -- [`WATCHED`] has no `-m`, so
/// it runs no script on a warning --, the `kill` Debian's unit runs beside
/// it for a reload, and room.
const SMARTD_TASKS: u32 = 4;

/// What `smartd`'s memory is throttled above (decision 0411 item 8): its
/// program and libraries, and the last answers of each disk it watches, a
/// few kilobytes a disk -- a few mebibytes together. From what it does:
/// measurement 0079 left its memory unread, and no virtual machine starts
/// it (`ConditionVirtualization=no`, Debian's unit), so the claim
/// `memory:within-bounds` reads its peak on real hardware alone.
const SMARTD_THROTTLE: u64 = 16 << 20;

/// `smartd`'s unit's bounds, [`SMARTD_TASKS`] and [`SMARTD_THROTTLE`], and
/// why, in the drop-in beside them.
const SMARTD_BOUNDS: systemd::Bounds<'static> = systemd::Bounds {
    tasks: SMARTD_TASKS,
    throttle: SMARTD_THROTTLE,
    because: &[
        "Its tasks: itself, one thread that starts nothing -- no -m, so no script on a",
        "warning --, the kill its package's unit runs beside it for a reload, and room.",
        "Its memory: its program, and each disk's last answers, a few kilobytes each.",
    ],
};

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

/// Where `smartd` reads what it is started with.
const OPTIONS: &str = "/etc/default/smartmontools";

/// Kept running where it finds no disk to watch (`-q never`), rather than
/// failing its unit: a machine with none is not broken.
const STARTED_WITH: &str = "smartd_opts=\"-q never\"\n";

/// What `smartd` reaches, to read: SCSI and SATA disks, `NVMe`'s controllers.
const DISKS: &[&str] = &["block-sd r", "char-nvme r"];

/// How long the watch may go without saying it is alive before systemd
/// takes it for hung and starts it again: it says so each round, a minute
/// apart at the most, and each half of this while it waits.
const WATCH_ALIVE: &str = "3min";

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

    /// `atomos-node-health`, the watch of the temperatures, the fans and
    /// the memory's errors.
    fn programs(&self) -> &'static [Runs] {
        &[Runs {
            program: &atomos_programs::NODE_HEALTH,
            mode: 0o755,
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
            bounds: Some(SMARTD_BOUNDS),
            because: &[
                "smartd asks every disk for its health and its self-tests' results.",
                "It keeps CAP_SYS_RAWIO, which an ATA or SCSI command passed through takes, and",
                "CAP_SYS_ADMIN, which NVMe's administrative commands take; it reads the disks",
                "and writes nothing, and opens only the local sockets the journal and systemd",
                "are told over.",
            ],
            families: &[AddressFamily::Unix],
            capabilities: &[Capability::ReachHardware, Capability::Administer],
            given: &[],
            user: DaemonUser::Root(Root::DiskHealth),
            writes: &[],
            runtime: None,
            alone: atomos_program_manifest::Alone {
                runtime: false,
                state: false,
            },
            state: None,
            configuration_mode: None,
            devices: DISKS,
            system_calls: &[],
            lifted: &[],
        },
    )?;
    systemd::change(
        build.image,
        &Changed {
            unit: UNIT,
            slice: None,
            name: "20-atomos-no-reload",
            because: &[
                "What smartd watches is the image's and never changes while it runs, and",
                "nothing asks a reload: Debian's reload signals it by /bin/kill, which the",
                "image does not carry, and is cleared.",
            ],
            description: None,
            requires: &[],
            after: &[],
            start: &[],
            then: &[],
            stop: &[],
            credentials: &[],
            environment: &[],
            groups: &[],
            bound_to: &[],
            wants: &[],
            part_of: &[],
            start_before: &[],
            reloaded: &[],
            reload_cleared: true,
            logs: None,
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
    hardware_watched(build)
}

/// The temperatures, the fans and the memory's errors watched, by
/// `atomos-node-health` under the baseline: a user of the moment granted
/// nothing, which reads `/sys` as anybody may, in a network namespace of
/// its own -- local sockets to tell the journal and systemd, and netlink,
/// over which the kernel announces a monitor to every namespace of the
/// first user namespace -- ready once it has read the machine, and started
/// again where it hangs. Its last moment is kept in its runtime directory
/// over a restart, and gone when it stops, so that a restart says nothing
/// again and a boot starts clean.
fn hardware_watched(build: &mut Build<'_>) -> Result<(), Error> {
    let program = &atomos_programs::NODE_HEALTH;
    let service = Service::declared(ProgramManifest {
        kind: Kind::Notify,
        watchdog: Some(WATCH_ALIVE.to_owned()),
        netlink: true,
        // The most it held in the acceptance runs (measurement 0570), with
        // a quarter to spare; one thread, and room.
        limits: atomos_program_manifest::Limits::throttled(HELD, TASKS),
        directories: Directories {
            runtime: vec![program.name.to_owned()],
            runtime_preserved: Preserved::Restart,
            ..Directories::default()
        },
        ..ProgramManifest::new(
            program.name,
            "Watch the temperatures, the fans and the memory's errors",
        )
        .program(program, &[])
        .reaching(Network::Unix)
    })
    .in_layer(Layer::Agent)
    .at_boot(
        Stage::MultiUser,
        "a temperature, a fan or a memory controller past its limit is said as it happens, \
         which nothing asks for",
    );
    systemd::install(build.image, ID, &service)
}

#[cfg(test)]
mod tests {
    use super::{Directive, WATCHED, watched_line};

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
    // holds `/etc/smartd.conf` to. Technique: equality with the claims' own
    // constant. Oracle: atomos-config's claims.
    #[test]
    fn the_module_writes_what_its_claims_ask() {
        assert_eq!(
            watched_line(),
            format!("{}\n", atomos_config::expectations::SMARTD_WATCHES)
        );
    }
}
