// SPDX-License-Identifier: MIT OR Apache-2.0

//! The runtime entries of the one catalogue: each a check a running
//! machine judges itself by, of decision 0154's operational kind -- what a
//! machine met while it ran, shown and never acknowledged by a
//! configuration (decision 0256 §2) -- and first known by that operation.
//! Each is raised by one function of [`evaluate`](super::evaluate), whose
//! name it carries, and has its page under `docs/warnings/runtime/`,
//! written from it.

use super::rows;
use super::{Action, Check, Exact, Marked, Marks, Measure, Rule, State, States, Worse};
use crate::journal::MessageId;
use crate::status::Verdict::{Fault, Fine, Unknown, Warning};
use crate::{Category, Entry, Kind, Known};

/// What shows ZFS's event daemon's lines, which name a pool's disks and say
/// its state as ZFS does.
const ZFS_EVENTS: &str = "journalctl -u zfs-zed.service";

/// What to do where a pool's state could not be read.
const POOL_UNREAD: Action = Action::said(
    "The pool's state could not be read: see whether it is imported -- the journal of its import's \
     unit says how its import ended -- and the machine's messages say why its state was not read.",
);

/// A pool whose datasets take much of the room they may fill.
pub static POOL_ROOM: Entry = Entry {
    id: "pool-room",
    category: Category::Reliability,
    kind: Kind::Operational,
    known: Known::Operation,
    subject: Some("pool"),
    title: "A pool is filling up",
    impact: None,
    check: Some(&Check {
        item: "storage.pool.<pool>",
        evaluator: "pool_room",
        inputs: &[
            "what the pool's datasets hold: its root dataset's `used` less the headroom's \
             reservation and what every dataset's reservations keep unwritten, its \
             `usedbyrefreservation` and its `reservation` beyond its `used`, in bytes",
            "what every dataset's reservations keep unwritten, the headroom's left out, in \
             bytes",
            "its root dataset's `available`, in bytes",
        ],
        rule: Rule::Bounds(&rows::POOL_ROOM_USED),
        explanation: "A pool's datasets hold a large share of what they hold and may still \
                      write, or its reservations keep a large share of its room unwritten, \
                      whichever is larger: the part of each reservation its dataset has not \
                      written is free for that dataset alone, so a pool too small for what \
                      its services reserve is as short of room as a full one, and only more \
                      disk gives it room. ZFS keeps a reserve of \
                      its own beyond this room, so a pool whose blocks are far from all \
                      written may still be full. On a full pool nothing more can be written \
                      but into a dataset's own reservation; ZFS keeps its reserve for what \
                      frees room, such as a snapshot's removal.",
        unreadable: POOL_UNREAD,
    }),
    message_id: None,
    logged: None,
};

/// A pool not wholly healthy.
pub static POOL_HEALTH: Entry = Entry {
    id: "pool-health",
    category: Category::Reliability,
    kind: Kind::Operational,
    known: Known::Operation,
    subject: Some("pool"),
    title: "A pool is not healthy",
    impact: None,
    check: Some(&Check {
        item: "storage.pool.<pool>",
        evaluator: "pool_health",
        inputs: &["the pool's state, as ZFS says it"],
        rule: Rule::States(&States {
            source: "ZFS",
            because: "ZFS says a pool's health itself, in its own words: a disk lost to a \
                      redundant pool leaves it degraded, and lost beyond its redundancy, faulted",
            states: &[
                State {
                    word: "ONLINE",
                    meaning: "online, every device of it working",
                    verdict: Fine,
                    remedy: None,
                },
                State {
                    word: "DEGRADED",
                    meaning: "running without its full redundancy: a device of it is missing or \
                              failing, and enough copies remain to go on",
                    verdict: Warning,
                    remedy: Some(Action::run(
                        "The pool runs without its full redundancy: one more failure may \
                         lose data. ZFS's event daemon names the disk that is missing or \
                         failing in the journal, and this shows it; \
                         where it is only disconnected, connect it again. How a failed disk \
                         is replaced on atomos is not decided yet (study diskreplace): until \
                         it is, keep the backup current and change nothing on the pool.",
                        ZFS_EVENTS,
                    )),
                },
                State {
                    word: "FAULTED",
                    meaning: "stopped: devices of it are missing or failing beyond its \
                              redundancy, or what they hold does not match what it should, and \
                              too few copies remain to go on",
                    verdict: Fault,
                    remedy: Some(Action::run(
                        "The pool has lost more disks than its redundancy holds, and what it \
                         holds cannot be read. Bring back the disks ZFS's event daemon \
                         names as missing in the journal, which this shows; where they are \
                         lost, the data comes back from its backup.",
                        ZFS_EVENTS,
                    )),
                },
                State {
                    word: "UNAVAIL",
                    meaning: "its devices could not be opened",
                    verdict: Fault,
                    remedy: Some(Action::run(
                        "The pool's disks cannot be opened: see whether they are connected \
                         and powered, as ZFS's event daemon names them in the journal, which \
                         this shows.",
                        ZFS_EVENTS,
                    )),
                },
                State {
                    word: "OFFLINE",
                    meaning: "taken offline on purpose, by `zpool offline`",
                    verdict: Fault,
                    remedy: Some(Action::said(
                        "The pool was taken offline: nothing on it can be read or written. \
                         Restart the machine, which imports it again; atomos has no command yet \
                         that brings a pool online while the machine runs, and one changed by \
                         hand is a departure its status warns of.",
                    )),
                },
                State {
                    word: "REMOVED",
                    meaning: "its device was removed while the machine ran",
                    verdict: Fault,
                    remedy: Some(Action::said(
                        "The pool's device was removed while the machine ran: connect it \
                         again.",
                    )),
                },
                State {
                    word: "SUSPENDED",
                    meaning: "its input and output stopped after a failure it could not get past \
                              -- most often its disks lost: it waits until they answer again and \
                              its errors are cleared",
                    verdict: Fault,
                    remedy: Some(Action::said(
                        "ZFS stopped the pool's input and output after errors it could not \
                         get past: see whether its disks are connected and answer, then \
                         restart the machine, which imports the pool again. atomos has no \
                         command yet that lets ZFS go on while the machine runs, and one \
                         changed by hand is a departure its status warns of.",
                    )),
                },
            ],
            unlisted: Action::run(
                "ZFS said a state of the pool this check does not know: its event daemon says it \
                 as ZFS does, which this shows, and the pool is judged unknown until atomos knows \
                 the word.",
                ZFS_EVENTS,
            ),
            vectors: &[
                ("ONLINE", Fine),
                ("DEGRADED", Warning),
                ("FAULTED", Fault),
                ("UNAVAIL", Fault),
                ("OFFLINE", Fault),
                ("REMOVED", Fault),
                ("SUSPENDED", Fault),
                ("online", Unknown),
                ("", Unknown),
            ],
        }),
        explanation: "A pool's health, as ZFS says it: online, or degraded where it runs on \
                      less redundancy than it was made with, or faulted, unavailable, offline, \
                      removed or suspended where what it holds cannot be read or written.",
        unreadable: POOL_UNREAD,
    }),
    message_id: None,
    logged: None,
};

/// A file system of the machine's own state filling up.
pub static FILE_SYSTEM_ROOM: Entry = Entry {
    id: "file-system-room",
    category: Category::Reliability,
    kind: Kind::Operational,
    known: Known::Operation,
    subject: Some("file system, by where it is mounted"),
    title: "The machine's state is running out of room",
    impact: None,
    check: Some(&Check {
        item: "storage.state",
        evaluator: "file_system_room",
        inputs: &["node_filesystem_avail_bytes", "node_filesystem_size_bytes"],
        rule: Rule::Bounds(&rows::FILE_SYSTEM_AVAILABLE),
        explanation: "Little of a file system that holds the machine's own state is still \
                      available. Programs that cannot write their files fail, and the \
                      journal keeps less of what it is told.",
        unreadable: Action::said(
            "See whether the file system is mounted where the machine keeps its state; \
                     the machine's messages say why its room was not read.",
        ),
    }),
    message_id: None,
    logged: None,
};

/// A certificate a service shows ending soon.
pub static CERTIFICATE_EXPIRING: Entry = Entry {
    id: "certificate-expiring",
    category: Category::Security,
    kind: Kind::Operational,
    known: Known::Operation,
    subject: Some("certificate, by the name it is issued for"),
    title: "A certificate ends soon",
    impact: None,
    check: Some(&Check {
        item: "security.certificates.<certificate>",
        evaluator: "certificate_expiring",
        inputs: &["the certificate's notAfter", "the time now"],
        rule: Rule::Bounds(&rows::CERTIFICATE_LEFT),
        explanation: "A certificate a service of the machine shows ends soon, or has ended. \
                      Its renewal should have replaced it a month before its end: that it has \
                      not means the renewal fails. Past its end every client that checks it \
                      refuses the service.",
        unreadable: Action::said(
            "The certificate could not be read: see whether the service that shows it \
                     has it where its configuration says, and what its messages say.",
        ),
    }),
    message_id: None,
    logged: None,
};

/// A backup whose last good copy is late.
pub static BACKUP_LATE: Entry = Entry {
    id: "backup-late",
    category: Category::Reliability,
    kind: Kind::Operational,
    known: Known::Operation,
    subject: Some("backup"),
    title: "A backup's last good copy is late",
    impact: None,
    check: Some(&Check {
        item: "backup.copies.<backup>",
        evaluator: "backup_late",
        inputs: &[
            "the time of the backup's last good copy",
            "the time now",
            "how often the project asks for a copy (its `every`)",
        ],
        rule: Rule::Bounds(&rows::BACKUP_AGE),
        explanation: "A backup's last good copy is older than the project asks: a copy was \
                      missed. What changed since the last good copy is not backed up.",
        unreadable: Action::said(
            "The backup's record could not be read: the backup's messages say what \
                     its last attempt did.",
        ),
    }),
    message_id: None,
    logged: None,
};

/// A clock off its time sources.
pub static CLOCK_OFFSET: Entry = Entry {
    id: "clock-offset",
    category: Category::Reliability,
    kind: Kind::Operational,
    known: Known::Operation,
    subject: None,
    title: "The clock is off its time sources",
    impact: None,
    check: Some(&Check {
        item: "time",
        evaluator: "clock_offset",
        inputs: &["the clock's offset from its time sources, as the time service says it"],
        rule: Rule::Bounds(&rows::CLOCK_OFFSET_MAGNITUDE),
        explanation: "The system clock is further from its time sources than it should be. \
                      The machine's records then disagree with every other machine's, and \
                      far off it refuses certificates that are valid or takes ones that have \
                      ended.",
        unreadable: Action::said(
            "The time service's state could not be read: see whether it runs; the \
                     machine's messages say why.",
        ),
    }),
    message_id: None,
    logged: None,
};

/// Memory short enough to stall the machine.
pub static MEMORY_PRESSURE: Entry = Entry {
    id: "memory-pressure",
    category: Category::Reliability,
    kind: Kind::Operational,
    known: Known::Operation,
    subject: None,
    title: "The machine stalls for memory",
    impact: None,
    check: Some(&Check {
        item: "health.pressure",
        evaluator: "memory_pressure",
        inputs: &["node_pressure_memory_stalled_seconds_total"],
        rule: Rule::Bounds(&rows::MEMORY_STALL_SHARE),
        explanation: "For part of the time every task that had work to do waited for memory: \
                      the machine runs short of it and reclaims more than it works. It is the \
                      kernel's own measure of the shortage, not how much memory is in use.",
        unreadable: Action::said(
            "The kernel's pressure stall information could not be read: the kernel \
                     the machine runs may not provide it.",
        ),
    }),
    message_id: None,
    logged: None,
};

/// Disks slow enough to stall the machine.
pub static IO_PRESSURE: Entry = Entry {
    id: "io-pressure",
    category: Category::Reliability,
    kind: Kind::Operational,
    known: Known::Operation,
    subject: None,
    title: "The machine stalls for its disks",
    impact: None,
    check: Some(&Check {
        item: "health.pressure",
        evaluator: "io_pressure",
        inputs: &["node_pressure_io_stalled_seconds_total"],
        rule: Rule::Bounds(&rows::IO_STALL_SHARE),
        explanation: "For part of the time every task that had work to do waited for input \
                      or output: the disks do not keep up with what the machine asks of them.",
        unreadable: Action::said(
            "The kernel's pressure stall information could not be read: the kernel \
                     the machine runs may not provide it.",
        ),
    }),
    message_id: None,
    logged: None,
};

/// A battery running low while the machine runs on it.
pub static BATTERY_LOW: Entry = Entry {
    id: "battery-low",
    category: Category::Reliability,
    kind: Kind::Operational,
    known: Known::Operation,
    subject: None,
    title: "The battery is low",
    impact: None,
    check: Some(&Check {
        item: "health.power",
        evaluator: "battery_low",
        inputs: &[
            "node_power_supply_capacity",
            "whether the machine runs on its batteries, as the power service says it",
        ],
        rule: Rule::Bounds(&rows::BATTERY_CHARGE),
        explanation: "The machine runs on its batteries and little charge is left. It is \
                      judged only while the machine runs on them: on mains nothing is at risk.",
        unreadable: Action::said(
            "The batteries' charge could not be read: the power service's messages say \
                     why.",
        ),
    }),
    message_id: None,
    logged: None,
};

/// A sensor at or past its own marks.
pub static TEMPERATURE_HIGH: Entry = Entry {
    id: "temperature-high",
    category: Category::Reliability,
    kind: Kind::Operational,
    known: Known::Operation,
    subject: Some("sensor, by its chip and its label"),
    title: "A part of the machine is too hot",
    impact: None,
    check: Some(&Check {
        item: "hardware",
        evaluator: "temperature_high",
        inputs: &[
            "node_hwmon_temp_celsius",
            "node_hwmon_temp_max_celsius",
            "node_hwmon_temp_crit_celsius",
            "node_hwmon_temp_crit_alarm_celsius",
        ],
        rule: Rule::Marks(&Marks {
            because: "each sensor's chip states its own marks -- the temperature it is made to \
                      run below and the one it is harmed at -- which no table of atomos's \
                      could know better",
            unmarked: "its chip states no mark of its own and raised no alarm, so nothing says \
                       what is too hot for it: its reading is shown as a figure, never judged \
                       fine",
            measure: Measure::Celsius,
            worse: Worse::Higher,
            least: Exact::whole(1),
            warning: "See that the machine's air can flow: vents free, fans turning, dust \
                      gone. The part slows itself to cool down until then.",
            fault: "The part is at the temperature its maker says harms it, and the machine \
                    may switch itself off: give it air now, and look at its fans and its \
                    cooling.",
            vectors: &[
                (
                    Marked {
                        value: Exact::whole(70),
                        warning: Some(Exact::whole(80)),
                        critical: Some(Exact::whole(100)),
                        alarm: false,
                    },
                    Fine,
                ),
                (
                    Marked {
                        value: Exact::whole(80),
                        warning: Some(Exact::whole(80)),
                        critical: Some(Exact::whole(100)),
                        alarm: false,
                    },
                    Warning,
                ),
                (
                    Marked {
                        value: Exact::decimal(999, 1),
                        warning: Some(Exact::whole(80)),
                        critical: Some(Exact::whole(100)),
                        alarm: false,
                    },
                    Warning,
                ),
                (
                    Marked {
                        value: Exact::whole(100),
                        warning: Some(Exact::whole(80)),
                        critical: Some(Exact::whole(100)),
                        alarm: false,
                    },
                    Fault,
                ),
                (
                    Marked {
                        value: Exact::whole(50),
                        warning: Some(Exact::whole(80)),
                        critical: Some(Exact::whole(100)),
                        alarm: true,
                    },
                    Fault,
                ),
                (
                    Marked {
                        value: Exact::whole(90),
                        warning: None,
                        critical: None,
                        alarm: false,
                    },
                    Unknown,
                ),
                (
                    Marked {
                        value: Exact::whole(90),
                        warning: Some(Exact::whole(0)),
                        critical: Some(Exact::whole(0)),
                        alarm: false,
                    },
                    Unknown,
                ),
            ],
        }),
        explanation: "A sensor reads a temperature at or past a mark its chip states: its \
                      high mark, past which the part should not run for long, or its \
                      critical mark or alarm, at which it is harmed. A mark below 1 degree \
                      Celsius is none: a chip that states nought states no mark, and a \
                      sensor without a mark is absent, never judged fine. In the journal, \
                      the health watch's line names the sensor by its chip and its label, else by its \
                      chip, its type and its channel, and gives the reading and the mark in \
                      degrees Celsius; ATOMOS_DEVICE names the monitor, ATOMOS_CHIP its chip, \
                      ATOMOS_ATTRIBUTE the input, ATOMOS_LABEL the sensor's label where it has \
                      one, ATOMOS_MARK the mark, and ATOMOS_READING and ATOMOS_LIMIT hold the \
                      reading and the mark in millidegrees Celsius.",
        unreadable: Action::said("The sensor could not be read: its driver's messages say why."),
    }),
    message_id: Some(MessageId::new(0x6963_7b4b_91d0_343b_e9ef_8a16_a79c_8626)),
    logged: None,
};

/// A system unit that failed.
pub static UNIT_FAILED: Entry = Entry {
    id: "unit-failed",
    category: Category::Reliability,
    kind: Kind::Operational,
    known: Known::Operation,
    subject: Some("unit"),
    title: "A system unit failed",
    impact: None,
    check: Some(&Check {
        item: "health.units.<unit>",
        evaluator: "unit_failed",
        inputs: &["the unit's active state, as systemd says it"],
        rule: Rule::States(&States {
            source: "systemd",
            because: "systemd says each unit's state itself, in its own words",
            states: &[
                State {
                    word: "active",
                    meaning: "running: started, bound or plugged in, as the unit's kind has it",
                    verdict: Fine,
                    remedy: None,
                },
                State {
                    word: "reloading",
                    meaning: "running, and reloading its configuration",
                    verdict: Fine,
                    remedy: None,
                },
                State {
                    word: "inactive",
                    meaning: "stopped: not started, unbound or unplugged, as the unit's kind has \
                              it",
                    verdict: Fine,
                    remedy: None,
                },
                State {
                    word: "activating",
                    meaning: "being started",
                    verdict: Fine,
                    remedy: None,
                },
                State {
                    word: "deactivating",
                    meaning: "being stopped",
                    verdict: Fine,
                    remedy: None,
                },
                State {
                    word: "maintenance",
                    meaning: "stopped while a maintenance operation is in progress",
                    verdict: Fine,
                    remedy: None,
                },
                State {
                    word: "refreshing",
                    meaning: "running, while a new mount is activated in its namespace",
                    verdict: Fine,
                    remedy: None,
                },
                State {
                    word: "failed",
                    meaning: "stopped with an error: its process exited with an error code or \
                              crashed, an operation timed out, or it was restarted too often",
                    verdict: Fault,
                    remedy: Some(Action::said(
                        "The unit's messages in the journal say why it ended. What depends on \
                         it stopped with it.",
                    )),
                },
            ],
            unlisted: Action::said(
                "systemd said a state of the unit this check does not know: the unit's messages \
                 in the journal say what systemd said of it, and the unit is judged unknown until \
                 atomos knows the word.",
            ),
            vectors: &[
                ("active", Fine),
                ("reloading", Fine),
                ("inactive", Fine),
                ("activating", Fine),
                ("deactivating", Fine),
                ("maintenance", Fine),
                ("refreshing", Fine),
                ("failed", Fault),
                ("Failed", Unknown),
                ("dead", Unknown),
            ],
        }),
        explanation: "A system unit ended in failure, and its service manager does not start \
                      it again. What it does for the machine is not done.",
        unreadable: Action::said(
            "systemd's state of its units could not be read: the agent's messages say \
                     why.",
        ),
    }),
    message_id: None,
    logged: None,
};

/// A system unit restarted in a loop.
pub static UNIT_RESTARTING: Entry = Entry {
    id: "unit-restarting",
    category: Category::Reliability,
    kind: Kind::Operational,
    known: Known::Operation,
    subject: Some("unit"),
    title: "A system unit restarts in a loop",
    impact: None,
    check: Some(&Check {
        item: "health.units.<unit>",
        evaluator: "unit_restarting",
        inputs: &["node_systemd_service_restart_total"],
        rule: Rule::Bounds(&rows::UNIT_RESTARTS),
        explanation: "A system unit was restarted by its service manager several times within \
                      minutes: it fails, and is started again, in a loop.",
        unreadable: Action::said(
            "systemd's count of the unit's restarts could not be read: the agent's \
                     messages say why.",
        ),
    }),
    message_id: None,
    logged: None,
};

/// A sensor at or below its own low marks.
pub static TEMPERATURE_LOW: Entry = Entry {
    id: "temperature-low",
    category: Category::Reliability,
    kind: Kind::Operational,
    known: Known::Operation,
    subject: Some("sensor, by its chip and its label"),
    title: "A part of the machine is too cold",
    impact: None,
    check: Some(&Check {
        item: "hardware",
        evaluator: "temperature_low",
        inputs: &[
            "node_hwmon_temp_celsius",
            "node_hwmon_temp_min_celsius",
            "node_hwmon_temp_lcrit_celsius",
        ],
        rule: Rule::Marks(&Marks {
            because: "each sensor's chip states its own low marks -- the coldest it is made to \
                      run at and the one it stops working or is harmed at -- which no table of \
                      atomos's could know better",
            unmarked: "its chip states no low mark of its own and raised no alarm, so nothing \
                       says what is too cold for it: its reading is shown as a figure, never \
                       judged fine",
            measure: Measure::Celsius,
            worse: Worse::Lower,
            least: Exact::whole(-273),
            warning: "Warm the machine's room, or move the machine where it is warmer: below \
                      its low mark the part runs outside what its maker promises.",
            fault: "The part is at a temperature its maker says it stops working or is harmed \
                    at: switch the machine off until it is warmer, and see that it does not \
                    stand where it freezes.",
            vectors: &[
                (
                    Marked {
                        value: Exact::whole(20),
                        warning: Some(Exact::whole(5)),
                        critical: Some(Exact::whole(0)),
                        alarm: false,
                    },
                    Fine,
                ),
                (
                    Marked {
                        value: Exact::whole(5),
                        warning: Some(Exact::whole(5)),
                        critical: Some(Exact::whole(0)),
                        alarm: false,
                    },
                    Warning,
                ),
                (
                    Marked {
                        value: Exact::whole(0),
                        warning: Some(Exact::whole(5)),
                        critical: Some(Exact::whole(0)),
                        alarm: false,
                    },
                    Fault,
                ),
                (
                    Marked {
                        value: Exact::whole(-10),
                        warning: None,
                        critical: Some(Exact::whole(-5)),
                        alarm: false,
                    },
                    Fault,
                ),
                (
                    Marked {
                        value: Exact::whole(20),
                        warning: None,
                        critical: None,
                        alarm: false,
                    },
                    Unknown,
                ),
                (
                    Marked {
                        value: Exact::whole(-300),
                        warning: None,
                        critical: Some(Exact::whole(-274)),
                        alarm: false,
                    },
                    Unknown,
                ),
            ],
        }),
        explanation: "A sensor reads a temperature at or below a low mark its chip states: its \
                      low mark, below which the part should not run, or its lower critical \
                      mark, at which it stops working or is harmed. A mark below -273 degrees \
                      Celsius is none, and a sensor without a low mark is absent, never judged \
                      fine. In the journal, the health \
                      watch's line names the sensor by its chip and its label, else by its \
                      chip, its type and its channel, and gives the reading and the mark in \
                      degrees Celsius; ATOMOS_DEVICE names the monitor, ATOMOS_CHIP its chip, \
                      ATOMOS_ATTRIBUTE the input, ATOMOS_LABEL the sensor's label where it has \
                      one, ATOMOS_MARK the mark, and ATOMOS_READING and ATOMOS_LIMIT hold the \
                      reading and the mark in millidegrees Celsius.",
        unreadable: Action::said("The sensor could not be read: its driver's messages say why."),
    }),
    message_id: Some(MessageId::new(0xcadc_fc96_d291_899e_c71f_e54f_b6d7_2519)),
    logged: None,
};

/// Why an alarm of a hardware monitor is judged by its name: the one
/// reason every alarm's entry gives.
const ALARM_NAMED: &str = "a hardware monitor's alarm is its chip's own judgement, and the \
                           kernel's interface says by the alarm's name how much it matters -- \
                           a critical, lower critical or emergency mark's, a fan's own and a \
                           temperature's own critical, any other a limit's \
                           (`Documentation/hwmon/sysfs-interface.rst`, read by \
                           `atomos_hardware::hwmon::Severity`)";

/// Who says an alarm's word: the kernel's hardware monitoring interface,
/// as `atomos_hardware::hwmon::Severity` reads its names.
const ALARM_SOURCE: &str = "hwmon";

/// What a raised alarm the kernel's interface names critical means.
const ALARM_CRITICAL: &str = "raised, and named critical: a critical, lower critical or emergency \
                              mark's alarm, a fan's own or a temperature's own critical one";

/// What a raised alarm of a limit means.
const ALARM_LIMIT: &str = "raised, past a limit its chip states";

/// An alarm that is down: `0` in its attribute, as a reader of every alarm
/// sees it (the alarm's metric at 0); the health watch
/// says the raised ones alone.
const ALARM_CLEAR: State = State {
    word: "clear",
    meaning: "down: the chip raised no alarm",
    verdict: Fine,
    remedy: None,
};

/// What to do where an alarm's name says neither: unknown, though raised.
const ALARM_UNNAMED: Action = Action::run(
    "The alarm's name says neither a critical mark nor a limit, which the kernel's interface \
     does not write: the health watch's entry, which this shows, names it as its driver does, \
     and it is judged unknown until atomos knows the name.",
    "journalctl -u atomos-node-health.service",
);

/// What to do where a monitor's alarm could not be read.
const ALARM_UNREAD: Action =
    Action::said("The monitor's alarm could not be read: its driver's messages say why.");

/// A fan's alarm, raised by its driver.
pub static FAN_ALARM: Entry = Entry {
    id: "fan-alarm",
    category: Category::Reliability,
    kind: Kind::Operational,
    known: Known::Operation,
    subject: Some("fan, by its chip and its label"),
    title: "A fan of the machine raised its alarm",
    impact: None,
    check: Some(&Check {
        item: "hardware",
        evaluator: "fan_alarm",
        inputs: &["node_hwmon_fan_alarm"],
        rule: Rule::States(&States {
            source: ALARM_SOURCE,
            because: ALARM_NAMED,
            states: &[
                ALARM_CLEAR,
                State {
                    word: "critical",
                    meaning: ALARM_CRITICAL,
                    verdict: Fault,
                    remedy: Some(Action::said(
                        "A fan turns too slowly or stopped, and the heat it carries away \
                         stays: see that it turns, that nothing blocks it and that its cable \
                         is seated, and replace a fan that does not turn. Until then the parts \
                         it cools slow themselves, and the machine may switch itself off.",
                    )),
                },
                State {
                    word: "limit",
                    meaning: ALARM_LIMIT,
                    verdict: Warning,
                    remedy: Some(Action::said(
                        "A fan runs outside the speed its chip expects: see that it turns \
                         freely and that dust does not slow it.",
                    )),
                },
            ],
            unlisted: ALARM_UNNAMED,
            vectors: &[
                ("clear", Fine),
                ("critical", Fault),
                ("limit", Warning),
                ("Critical", Unknown),
                ("", Unknown),
            ],
        }),
        explanation: "A hardware monitor's chip raised the alarm of a fan: it turns too slowly, \
                      or stopped. A fan's alarm is critical by the kernel's interface, as a fan \
                      that stops is heat to come. In the journal, the health watch's \
                      line names the fan by its chip and its label, else by its chip, \
                      its type and its channel, and the limit its alarm is of; ATOMOS_DEVICE \
                      names the monitor, ATOMOS_CHIP its chip, ATOMOS_ATTRIBUTE the alarm and \
                      ATOMOS_LABEL the sensor's label, where it has one.",
        unreadable: ALARM_UNREAD,
    }),
    message_id: Some(MessageId::new(0x0108_f64b_9db3_3cdd_5ab1_72f1_b6d4_6dcf)),
    logged: None,
};

/// A supply voltage's alarm, raised by its driver.
pub static VOLTAGE_ALARM: Entry = Entry {
    id: "voltage-alarm",
    category: Category::Reliability,
    kind: Kind::Operational,
    known: Known::Operation,
    subject: Some("voltage, by its chip and its label"),
    title: "A supply voltage of the machine is out of its limits",
    impact: None,
    check: Some(&Check {
        item: "hardware",
        evaluator: "voltage_alarm",
        inputs: &["node_hwmon_in_alarm"],
        rule: Rule::States(&States {
            source: ALARM_SOURCE,
            because: ALARM_NAMED,
            states: &[
                ALARM_CLEAR,
                State {
                    word: "critical",
                    meaning: ALARM_CRITICAL,
                    verdict: Fault,
                    remedy: Some(Action::said(
                        "A voltage the machine's parts run on is past its critical mark, where \
                         they may stop or be harmed: see to the power supply and its cables, \
                         and replace a supply whose voltages stray.",
                    )),
                },
                State {
                    word: "limit",
                    meaning: ALARM_LIMIT,
                    verdict: Warning,
                    remedy: Some(Action::said(
                        "A voltage the machine's parts run on is outside its limits: see that \
                         the power supply is not overloaded and its cables are seated.",
                    )),
                },
            ],
            unlisted: ALARM_UNNAMED,
            vectors: &[
                ("clear", Fine),
                ("critical", Fault),
                ("limit", Warning),
                ("Critical", Unknown),
                ("", Unknown),
            ],
        }),
        explanation: "A hardware monitor's chip raised the alarm of a voltage it measures: the \
                      voltage is past a limit its chip states, or past its critical mark. \
                      In the journal, the health watch's \
                      line names the voltage by its chip and its label, else by its chip, \
                      its type and its channel, and the limit its alarm is of; ATOMOS_DEVICE \
                      names the monitor, ATOMOS_CHIP its chip, ATOMOS_ATTRIBUTE the alarm and \
                      ATOMOS_LABEL the sensor's label, where it has one.",
        unreadable: ALARM_UNREAD,
    }),
    message_id: Some(MessageId::new(0x6f8d_5a00_a1d0_7dc7_9f94_901f_fa8c_3d2d)),
    logged: None,
};

/// A supply current's alarm, raised by its driver.
pub static CURRENT_ALARM: Entry = Entry {
    id: "current-alarm",
    category: Category::Reliability,
    kind: Kind::Operational,
    known: Known::Operation,
    subject: Some("current, by its chip and its label"),
    title: "A current in the machine is out of its limits",
    impact: None,
    check: Some(&Check {
        item: "hardware",
        evaluator: "current_alarm",
        inputs: &["node_hwmon_curr_alarm"],
        rule: Rule::States(&States {
            source: ALARM_SOURCE,
            because: ALARM_NAMED,
            states: &[
                ALARM_CLEAR,
                State {
                    word: "critical",
                    meaning: ALARM_CRITICAL,
                    verdict: Fault,
                    remedy: Some(Action::said(
                        "A current is past its critical mark, where what carries it may be \
                         harmed: see what draws it -- a device added, a short -- and the power \
                         supply that gives it.",
                    )),
                },
                State {
                    word: "limit",
                    meaning: ALARM_LIMIT,
                    verdict: Warning,
                    remedy: Some(Action::said(
                        "A current is outside its limits: see what the part that draws it \
                         does, and whether a device added draws more than its supply gives.",
                    )),
                },
            ],
            unlisted: ALARM_UNNAMED,
            vectors: &[
                ("clear", Fine),
                ("critical", Fault),
                ("limit", Warning),
                ("Critical", Unknown),
                ("", Unknown),
            ],
        }),
        explanation: "A hardware monitor's chip raised the alarm of a current it measures: the \
                      current is past a limit its chip states, or past its critical mark. \
                      In the journal, the health watch's \
                      line names the current by its chip and its label, else by its chip, \
                      its type and its channel, and the limit its alarm is of; ATOMOS_DEVICE \
                      names the monitor, ATOMOS_CHIP its chip, ATOMOS_ATTRIBUTE the alarm and \
                      ATOMOS_LABEL the sensor's label, where it has one.",
        unreadable: ALARM_UNREAD,
    }),
    message_id: Some(MessageId::new(0xf002_1c03_891e_1ddf_c897_987e_f46e_1d2a)),
    logged: None,
};

/// A chassis opened, as its intrusion switch says.
pub static INTRUSION_DETECTED: Entry = Entry {
    id: "intrusion-detected",
    category: Category::Security,
    kind: Kind::Operational,
    known: Known::Operation,
    subject: Some("intrusion switch, by its chip"),
    title: "The machine's case was opened",
    impact: None,
    check: Some(&Check {
        item: "hardware",
        evaluator: "intrusion_detected",
        inputs: &["node_hwmon_intrusion_alarm"],
        rule: Rule::States(&States {
            source: ALARM_SOURCE,
            because: ALARM_NAMED,
            states: &[
                ALARM_CLEAR,
                State {
                    word: "critical",
                    meaning: ALARM_CRITICAL,
                    verdict: Fault,
                    remedy: Some(Action::said(
                        "The case was opened and its switch says it as critical: find out who \
                         opened it and what was done inside -- a part taken out or one added \
                         -- before the machine is trusted again.",
                    )),
                },
                State {
                    word: "limit",
                    meaning: ALARM_LIMIT,
                    verdict: Warning,
                    remedy: Some(Action::said(
                        "The case was opened: find out who opened it and why. Where it was \
                         opened for a repair, nothing more is to be done; else see what was \
                         taken out or added inside.",
                    )),
                },
            ],
            unlisted: ALARM_UNNAMED,
            vectors: &[
                ("clear", Fine),
                ("critical", Fault),
                ("limit", Warning),
                ("Critical", Unknown),
                ("", Unknown),
            ],
        }),
        explanation: "A hardware monitor's chip raised the alarm of its case's intrusion switch: \
                      the machine's case was opened since the alarm was last cleared. \
                      In the journal, the health watch's \
                      line names the switch by its chip and its label, else by its chip, \
                      its type and its channel, and the limit its alarm is of; ATOMOS_DEVICE \
                      names the monitor, ATOMOS_CHIP its chip, ATOMOS_ATTRIBUTE the alarm and \
                      ATOMOS_LABEL the sensor's label, where it has one.",
        unreadable: ALARM_UNREAD,
    }),
    message_id: Some(MessageId::new(0x932d_1d72_f1ea_36a4_045b_c4aa_5c7d_9d6a)),
    logged: None,
};

/// Any other alarm of a hardware monitor: a temperature's own, a power's,
/// a humidity's.
pub static SENSOR_ALARM: Entry = Entry {
    id: "sensor-alarm",
    category: Category::Reliability,
    kind: Kind::Operational,
    known: Known::Operation,
    subject: Some("sensor, by its chip and its label"),
    title: "A hardware monitor raised an alarm",
    impact: None,
    check: Some(&Check {
        item: "hardware",
        evaluator: "sensor_alarm",
        inputs: &[
            "node_hwmon_temp_alarm",
            "node_hwmon_temp_crit_alarm_celsius",
            "node_hwmon_power_alarm",
        ],
        rule: Rule::States(&States {
            source: ALARM_SOURCE,
            because: ALARM_NAMED,
            states: &[
                ALARM_CLEAR,
                State {
                    word: "critical",
                    meaning: ALARM_CRITICAL,
                    verdict: Fault,
                    remedy: Some(Action::said(
                        "A part is past a mark its maker says harms it, or a temperature's own \
                         alarm says it is: give the machine air, see its fans and its supply, \
                         and read its driver's messages for which part it is.",
                    )),
                },
                State {
                    word: "limit",
                    meaning: ALARM_LIMIT,
                    verdict: Warning,
                    remedy: Some(Action::said(
                        "A part runs past a limit its chip states: see the machine's air and \
                         its load, and read its driver's messages for which part it is.",
                    )),
                },
            ],
            unlisted: ALARM_UNNAMED,
            vectors: &[
                ("clear", Fine),
                ("critical", Fault),
                ("limit", Warning),
                ("Critical", Unknown),
                ("", Unknown),
            ],
        }),
        explanation: "A hardware monitor's chip raised an alarm of a sensor no other entry of \
                      the catalogue names -- a temperature's own alarm or one of its marks, a \
                      power's, a humidity's: the reading is past a limit its chip states, or \
                      past its critical mark. In the journal, the health watch's \
                      line names the sensor by its chip and its label, else by its chip, \
                      its type and its channel, and the limit its alarm is of; ATOMOS_DEVICE \
                      names the monitor, ATOMOS_CHIP its chip, ATOMOS_ATTRIBUTE the alarm and \
                      ATOMOS_LABEL the sensor's label, where it has one.",
        unreadable: ALARM_UNREAD,
    }),
    message_id: Some(MessageId::new(0x9094_6161_902e_a1e1_fc7c_4e4c_8280_89b1)),
    logged: None,
};

/// A memory controller that corrected errors.
pub static MEMORY_ERRORS_CORRECTED: Entry = Entry {
    id: "memory-errors-corrected",
    category: Category::Reliability,
    kind: Kind::Operational,
    known: Known::Operation,
    subject: Some("memory controller"),
    title: "A memory controller corrected errors",
    impact: None,
    check: Some(&Check {
        item: "hardware",
        evaluator: "memory_errors_corrected",
        inputs: &["node_edac_correctable_errors_total"],
        rule: Rule::Bounds(&rows::MEMORY_ERRORS_CORRECTED),
        explanation: "The kernel's EDAC counted errors that a memory controller's error \
                      correction corrected: no data was lost, but memory that keeps needing \
                      correction is failing. The kernel takes a page that keeps failing out of \
                      use itself. In the journal, ATOMOS_CONTROLLER names the controller, \
                      ATOMOS_CORRECTED its count now and ATOMOS_ADDED the rise; each \
                      ATOMOS_MODULE names a module with errors, by its label and its place, \
                      and its counts.",
        unreadable: Action::said(
            "The memory controller's counts could not be read: the health watch's messages say \
             why.",
        ),
    }),
    message_id: Some(MessageId::new(0x12aa_bfc6_ec7d_4f5e_6ae6_b6a8_c9e3_df13)),
    logged: None,
};

/// A memory controller that met errors it could not correct.
pub static MEMORY_ERRORS_UNCORRECTED: Entry = Entry {
    id: "memory-errors-uncorrected",
    category: Category::Reliability,
    kind: Kind::Operational,
    known: Known::Operation,
    subject: Some("memory controller"),
    title: "A memory controller met errors it could not correct",
    impact: None,
    check: Some(&Check {
        item: "hardware",
        evaluator: "memory_errors_uncorrected",
        inputs: &["node_edac_uncorrectable_errors_total"],
        rule: Rule::Bounds(&rows::MEMORY_ERRORS_UNCORRECTED),
        explanation: "The kernel's EDAC counted errors that a memory controller could not \
                      correct: data in memory was wrong, and what held it may have failed or \
                      stopped the machine. In the journal, ATOMOS_CONTROLLER names the \
                      controller, ATOMOS_UNCORRECTED its count now and ATOMOS_ADDED the rise; \
                      each ATOMOS_MODULE names a module with errors, by its label and its \
                      place, and its counts.",
        unreadable: Action::said(
            "The memory controller's counts could not be read: the health watch's messages say \
             why.",
        ),
    }),
    message_id: Some(MessageId::new(0x061a_e484_8683_d264_1a8e_a597_6d17_0079)),
    logged: None,
};

/// A partition on another disk carrying the GUID of the machine's ESP.
pub static ESP_CARRIED_TWICE: Entry = Entry {
    id: "esp-carried-twice",
    category: Category::Security,
    kind: Kind::Operational,
    known: Known::Operation,
    subject: None,
    title: "Another disk carries the GUID of the machine's ESP",
    impact: None,
    check: Some(&Check {
        item: "image.root",
        evaluator: "esp_carried_twice",
        inputs: &[
            "the partitions atomos-init named at this start as carrying the GUID of the \
             machine's ESP on another disk: the journal's `esp-guid-on-another-disk` of the boot",
        ],
        rule: Rule::Bounds(&rows::ESP_OTHER_CARRIERS),
        explanation: "At this start a partition on another disk than the one the machine \
                      started from carried the GUID of its ESP, which the firmware names and \
                      anyone may read. The machine ran with the ESP of the disk its verified \
                      system is on, and never mounted, read or wrote the other (decision \
                      0067, amended 2026-12-31): the other is a copy of the machine's disk, \
                      or a disk made to pass for it.",
        unreadable: Action::said(
            "The journal of this boot could not be read: its own messages say why.",
        ),
    }),
    message_id: None,
    logged: None,
};

/// A pod of the cluster refused a task at its bound.
pub static POD_TASKS_AT_BOUND: Entry = Entry {
    id: "pod-tasks-at-bound",
    category: Category::Reliability,
    kind: Kind::Operational,
    known: Known::Operation,
    subject: Some("pod"),
    title: "A pod reached its bound of tasks",
    impact: None,
    check: Some(&Check {
        item: "applications.workloads",
        evaluator: "pod_tasks_at_bound",
        inputs: &["the max count of the pod's group's pids.events"],
        rule: Rule::Bounds(&rows::POD_TASKS_REFUSED),
        explanation: "A pod of the cluster asked for a further process or thread beyond the \
                      most its member lets one pod hold -- a quarter of what the pods' group holds \
                      -- and the kernel refused it. The program that asked saw its fork or \
                      its thread fail; the other pods and k3s ran on.",
        unreadable: Action::said(
            "The pod's group could not be read: the member's messages say why, and \
             `atomos-pod-tasks.service` says whether the pods are watched.",
        ),
    }),
    message_id: None,
    logged: None,
};

/// The project's resolver, which the machine asks over TLS alone, not
/// reached (roadmap M5.132).
pub static PROJECT_RESOLVER_UNREACHED: Entry = Entry {
    id: "project-resolver-unreached",
    category: Category::Reliability,
    kind: Kind::Operational,
    known: Known::Operation,
    subject: Some("resolver, by its address"),
    title: "The project's resolver cannot be reached over TLS",
    impact: None,
    check: Some(&Check {
        item: "network.resolver.<resolver>",
        evaluator: "project_resolver_unreached",
        inputs: &[
            "the tries of the resolver that failed since it last answered, as `unbound-control \
             dump_infra` says them of its address on port 853",
        ],
        rule: Rule::Bounds(&rows::PROJECT_RESOLVER_FAILURES),
        explanation: "The machine asks the project's resolver over TLS alone, under its name, \
                      and nobody else in its stead (D-20261224-0545): where the resolver does \
                      not answer over TLS -- the handshake failed, the certificate is for \
                      another name or of an authority the machine does not trust, or nothing \
                      answers on port 853 -- every name it was to answer fails (SERVFAIL), and \
                      none is asked in the clear instead.",
        unreadable: Action::said(
            "Unbound's account of the resolver could not be read: see whether \
             unbound.service runs; its messages say why.",
        ),
    }),
    message_id: None,
    logged: None,
};

/// Every runtime entry, in the order of their pages.
pub static ENTRIES: &[&Entry] = &[
    &POOL_ROOM,
    &POOL_HEALTH,
    &FILE_SYSTEM_ROOM,
    &CERTIFICATE_EXPIRING,
    &BACKUP_LATE,
    &CLOCK_OFFSET,
    &MEMORY_PRESSURE,
    &IO_PRESSURE,
    &BATTERY_LOW,
    &TEMPERATURE_HIGH,
    &UNIT_FAILED,
    &UNIT_RESTARTING,
    &ESP_CARRIED_TWICE,
    &POD_TASKS_AT_BOUND,
    &PROJECT_RESOLVER_UNREACHED,
    &TEMPERATURE_LOW,
    &FAN_ALARM,
    &VOLTAGE_ALARM,
    &CURRENT_ALARM,
    &INTRUSION_DETECTED,
    &SENSOR_ALARM,
    &MEMORY_ERRORS_CORRECTED,
    &MEMORY_ERRORS_UNCORRECTED,
];

/// The runtime entry `id`.
#[must_use]
pub fn entry(id: &str) -> Option<&'static Entry> {
    ENTRIES.iter().copied().find(|entry| entry.id == id)
}
