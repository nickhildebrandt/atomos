// SPDX-License-Identifier: MIT OR Apache-2.0

//! The runtime entries of the one catalogue: each a check a running
//! machine judges itself by, of decision 0154's operational kind -- what a
//! machine met while it ran, shown and never acknowledged by a
//! configuration (decision 0256 §2) -- and first known by that operation.
//! Each is raised by one function of [`evaluate`](super::evaluate), whose
//! name it carries, and has its page under `docs/warnings/runtime/`,
//! written from it.

use super::rows;
use super::{Action, Check, Exact, Marked, Marks, Measure, Rule, State, States};
use crate::status::Verdict::{Fault, Fine, Unknown, Warning};
use crate::{Category, Entry, Kind, Known};

/// What to do where a pool's state could not be read.
const POOL_UNREAD: Action = Action::said(
    "The pool's state could not be read: see whether it is imported, and the machine's messages \
     say why its state was not read.",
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
            "the pool's root dataset's `used`, in bytes",
            "its `available`, in bytes",
        ],
        rule: Rule::Bounds(&rows::POOL_ROOM_USED),
        explanation: "A pool's datasets take a large share of the room they may fill: what \
                      they hold, each reservation counted whole, against what they could \
                      hold. ZFS keeps a reserve of its own beyond this room, so a pool whose \
                      blocks are far from all written may still be full. On a full pool \
                      nothing more can be written but into a dataset's own reservation; ZFS \
                      keeps its reserve for what frees room, such as a snapshot's removal.",
        unreadable: POOL_UNREAD,
    }),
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
                    remedy: Some(Action::said(
                        "The pool runs without its full redundancy: one more failure may \
                         lose data. Find the disk that is missing or failing; \
                         where it is only disconnected, connect it again. How a failed disk \
                         is replaced on atomos is not decided yet (study diskreplace): until \
                         it is, keep the backup current and change nothing on the pool.",
                    )),
                },
                State {
                    word: "FAULTED",
                    meaning: "stopped: devices of it are missing or failing beyond its \
                              redundancy, or what they hold does not match what it should, and \
                              too few copies remain to go on",
                    verdict: Fault,
                    remedy: Some(Action::said(
                        "The pool has lost more disks than its redundancy holds, and what it \
                         holds cannot be read. Bring back the disks that are missing; where \
                         they are lost, the data comes back from its backup.",
                    )),
                },
                State {
                    word: "UNAVAIL",
                    meaning: "its devices could not be opened",
                    verdict: Fault,
                    remedy: Some(Action::said(
                        "The pool's disks cannot be opened: see whether they are connected \
                         and powered.",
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
            unlisted: Action::said(
                "ZFS said a state of the pool this check does not know, and the pool is judged \
                 unknown until atomos knows the word.",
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
                        high: Some(Exact::whole(80)),
                        critical: Some(Exact::whole(100)),
                        alarm: false,
                    },
                    Fine,
                ),
                (
                    Marked {
                        value: Exact::whole(80),
                        high: Some(Exact::whole(80)),
                        critical: Some(Exact::whole(100)),
                        alarm: false,
                    },
                    Warning,
                ),
                (
                    Marked {
                        value: Exact::decimal(999, 1),
                        high: Some(Exact::whole(80)),
                        critical: Some(Exact::whole(100)),
                        alarm: false,
                    },
                    Warning,
                ),
                (
                    Marked {
                        value: Exact::whole(100),
                        high: Some(Exact::whole(80)),
                        critical: Some(Exact::whole(100)),
                        alarm: false,
                    },
                    Fault,
                ),
                (
                    Marked {
                        value: Exact::whole(50),
                        high: Some(Exact::whole(80)),
                        critical: Some(Exact::whole(100)),
                        alarm: true,
                    },
                    Fault,
                ),
                (
                    Marked {
                        value: Exact::whole(90),
                        high: None,
                        critical: None,
                        alarm: false,
                    },
                    Unknown,
                ),
                (
                    Marked {
                        value: Exact::whole(90),
                        high: Some(Exact::whole(0)),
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
                      sensor without a mark is absent, never judged fine.",
        unreadable: Action::said("The sensor could not be read: its driver's messages say why."),
    }),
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
                        "The unit's messages say why it ended. What depends on it stopped \
                         with it.",
                    )),
                },
            ],
            unlisted: Action::said(
                "systemd said a state of the unit this check does not know, and the unit is \
                 judged unknown until atomos knows the word.",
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
];

/// The runtime entry `id`.
#[must_use]
pub fn entry(id: &str) -> Option<&'static Entry> {
    ENTRIES.iter().copied().find(|entry| entry.id == id)
}
