// SPDX-License-Identifier: Apache-2.0

//! The one table of thresholds (roadmap M7.18, M7.57): each row the one
//! place its numbers are written, in the quantity's base unit, with where
//! they come from. A check judges `atomos status`'s item by its row, the
//! Resource Monitor and `resmon` colour their figures by the same row, and
//! the fleet's rules are generated from it; a row no check uses colours a
//! figure alone.
//!
//! The starting rows are the study statusview's: the items of `atomos
//! status` with a threshold (its report §1, §5.1) and the shared thresholds
//! of its monitor strand (§5.4), which takes most of its numbers from the
//! node-exporter rules of awesome-prometheus-alerts (CC BY 4.0). A number
//! the strand marked as its own estimate is said so in its row's source.

use super::{Action, Bound, Exact, Measure, Threshold, Worse};
use crate::status::Verdict::{Fault, Fine, Warning};

/// How much of a pool's capacity is allocated.
pub static POOL_ALLOCATED: Threshold = Threshold {
    name: "pool-allocated",
    quantity: "the share of a pool's capacity that its blocks take",
    measure: Measure::Ratio,
    worse: Worse::Higher,
    notice: None,
    warning: Some(Bound {
        at: Exact::decimal(8, 1),
        remedy: Action::said(
            "Make room before the pool fills: delete what is no longer needed, older \
                 snapshots first, or give the pool more or larger disks in the project's \
                 configuration. A fuller pool writes more slowly, as its free space \
                 fragments.",
        ),
    }),
    fault: Some(Bound {
        at: Exact::decimal(9, 1),
        remedy: Action::said(
            "Make room now: delete what is no longer needed, older snapshots first, or give \
                 the pool more or larger disks in the project's configuration. Past nine \
                 tenths a pool writes slowly, and once full nothing on it can be written, a \
                 snapshot's removal among the last things that still can.",
        ),
    }),
    window: "now",
    source: "the study statusview's pool room (report §1.10): a warning at 80 %, a fault at 90 %, \
             the nine tenths a pool's watch has said since Q-296",
    vectors: &[
        (Exact::decimal(79, 2), Fine),
        (Exact::decimal(8, 1), Warning),
        (Exact::decimal(899, 3), Warning),
        (Exact::decimal(9, 1), Fault),
        (Exact::whole(1), Fault),
    ],
};

/// How much of the room a pool's datasets may fill they take, as the
/// pool's room watch reads it of its root dataset.
pub static POOL_ROOM_USED: Threshold = Threshold {
    name: "pool-room-used",
    quantity: "the share of the room a pool's datasets may fill that they take: its root \
               dataset's `used` against `used` and `available`",
    measure: Measure::Ratio,
    worse: Worse::Higher,
    notice: None,
    warning: None,
    fault: Some(Bound {
        at: Exact::decimal(9, 1),
        remedy: Action::said(
            "Make room now: delete what is no longer needed, older snapshots first, or give \
                 the pool more or larger disks in the project's configuration. The rest of this \
                 room is all the pool's datasets can still write: what ZFS keeps for itself and \
                 the datasets' reservations are not in it.",
        ),
    }),
    window: "now",
    source: "the nine tenths a pool's room watch, `atomos-pool-room-<pool>`, says at since \
             Q-296; of the root dataset, not of the pool's blocks (`pool-allocated`), whose \
             share stays below nine tenths on a full pool of a few gibibytes (measurement 0203)",
    vectors: &[
        (Exact::decimal(899, 3), Fine),
        (Exact::decimal(9, 1), Fault),
        (Exact::whole(1), Fault),
    ],
};

/// How much of a file system is still available.
pub static FILE_SYSTEM_AVAILABLE: Threshold = Threshold {
    name: "file-system-available",
    quantity: "the share of a file system's size still available to write",
    measure: Measure::Ratio,
    worse: Worse::Lower,
    notice: None,
    warning: Some(Bound {
        at: Exact::decimal(1, 1),
        remedy: Action::said(
            "Find what grows on the machine's state and remove what is no longer needed; \
                 where the state is too small for what the machine keeps, give it more room \
                 in the project's configuration.",
        ),
    }),
    fault: Some(Bound {
        at: Exact::decimal(5, 2),
        remedy: Action::said(
            "Remove what is no longer needed from the machine's state now: a program that \
                 cannot write its files fails, and the journal stops keeping what it is told.",
        ),
    }),
    window: "now",
    source: "the study statusview's monitor strand §5.4, after HostOutOfDiskSpace (10 %); the \
             fault at 5 % is the strand's own estimate",
    vectors: &[
        (Exact::decimal(11, 2), Fine),
        (Exact::decimal(1, 1), Warning),
        (Exact::decimal(51, 3), Warning),
        (Exact::decimal(5, 2), Fault),
        (Exact::whole(0), Fault),
    ],
};

/// How long a certificate is still valid.
pub static CERTIFICATE_LEFT: Threshold = Threshold {
    name: "certificate-left",
    quantity: "the time until a certificate a service shows ends",
    measure: Measure::Seconds,
    worse: Worse::Lower,
    notice: None,
    warning: Some(Bound {
        at: Exact::whole(30 * 86_400),
        remedy: Action::said(
            "Find why its renewal has not happened: the service's messages say what it \
                 asked and what it was answered. A certificate the project's own authority \
                 issues is renewed by the machine itself; one a person was given is renewed \
                 by giving the project the new one.",
        ),
    }),
    fault: Some(Bound {
        at: Exact::whole(7 * 86_400),
        remedy: Action::said(
            "Renew it now: within a week, or past its end, every client that checks it \
                 refuses the service. The service's messages say why the renewal failed.",
        ),
    }),
    window: "now",
    source: "the study statusview's certificates (report §1.9): a renewal that failed has a \
             month to be noticed and a week to be mended",
    vectors: &[
        (Exact::whole(30 * 86_400 + 1), Fine),
        (Exact::whole(30 * 86_400), Warning),
        (Exact::whole(7 * 86_400 + 1), Warning),
        (Exact::whole(7 * 86_400), Fault),
        (Exact::whole(-1), Fault),
    ],
};

/// How old a backup's last good copy is, in its periods.
pub static BACKUP_AGE: Threshold = Threshold {
    name: "backup-age",
    quantity: "the age of a backup's last good copy, as a multiple of how often the project \
               asks for one (its `every`)",
    measure: Measure::Ratio,
    worse: Worse::Higher,
    notice: None,
    warning: Some(Bound {
        at: Exact::decimal(15, 1),
        remedy: Action::said(
            "Find why the last copy did not come: whether the backup's target answers, and \
                 what the backup's messages say about its last attempt.",
        ),
    }),
    fault: Some(Bound {
        at: Exact::whole(2),
        remedy: Action::said(
            "Two copies are missing: what changed since the last good one is lost if the \
                 machine is lost now. Mend what keeps the copy from its target -- the target's \
                 room, its reachability, the backup's key -- then let a copy run.",
        ),
    }),
    window: "now",
    source: "the study statusview's backup (report §1.11): one copy missed warns, two are a \
             fault",
    vectors: &[
        (Exact::decimal(149, 2), Fine),
        (Exact::decimal(15, 1), Warning),
        (Exact::decimal(199, 2), Warning),
        (Exact::whole(2), Fault),
        (Exact::whole(10), Fault),
    ],
};

/// How far the clock is from the time it keeps to.
pub static CLOCK_OFFSET_MAGNITUDE: Threshold = Threshold {
    name: "clock-offset-magnitude",
    quantity: "how far the system clock is from its time sources, either way",
    measure: Measure::Seconds,
    worse: Worse::Higher,
    notice: None,
    warning: Some(Bound {
        at: Exact::decimal(1, 1),
        remedy: Action::run(
            "See whether the machine reaches its time servers and whether they \
                 authenticate: this names each and how it answers.",
            "atomos status time",
        ),
    }),
    fault: Some(Bound {
        at: Exact::whole(1),
        remedy: Action::said(
            "Mend the way to the time servers now: a clock a second or more off makes \
                 the machine's records disagree with every other machine's, and further off it \
                 refuses certificates that are valid.",
        ),
    }),
    window: "now",
    source: "the study statusview's time (report §1.8): logs compared across machines want \
             milliseconds, and TLS tolerates seconds",
    vectors: &[
        (Exact::decimal(99, 3), Fine),
        (Exact::decimal(1, 1), Warning),
        (Exact::decimal(999, 3), Warning),
        (Exact::whole(1), Fault),
        (Exact::whole(60), Fault),
    ],
};

/// How long every task stalled on memory.
pub static MEMORY_STALL_SHARE: Threshold = Threshold {
    name: "memory-stall-share",
    quantity: "the share of time in which every task that was not idle stalled waiting for \
               memory (the kernel's pressure stall information, `full`)",
    measure: Measure::Ratio,
    worse: Worse::Higher,
    notice: None,
    warning: Some(Bound {
        at: Exact::decimal(5, 2),
        remedy: Action::said(
            "The machine waits for memory: the Resource Monitor shows which apps and \
                 services hold it. Where the machine's work needs more than it has, give it \
                 more memory or less work.",
        ),
    }),
    fault: Some(Bound {
        at: Exact::decimal(2, 1),
        remedy: Action::said(
            "The machine spends a fifth of its time waiting for memory and barely makes \
                 progress: end or move what holds the most, as the Resource Monitor shows it.",
        ),
    }),
    window: "the average over 60 s",
    source: "the study statusview's health (report §1.5, its prototype's rows): 5 % and 20 % of \
             `full` stall; the monitor strand's row of `some` (§5.4) is another quantity, \
             `memory-some-stall-share`",
    vectors: &[
        (Exact::decimal(49, 3), Fine),
        (Exact::decimal(5, 2), Warning),
        (Exact::decimal(199, 3), Warning),
        (Exact::decimal(2, 1), Fault),
        (Exact::whole(1), Fault),
    ],
};

/// How long some task stalled on memory: a figure's colour alone.
pub static MEMORY_SOME_STALL_SHARE: Threshold = Threshold {
    name: "memory-some-stall-share",
    quantity: "the share of time in which at least one task that was not idle stalled waiting \
               for memory (the kernel's pressure stall information, `some`)",
    measure: Measure::Ratio,
    worse: Worse::Higher,
    notice: None,
    warning: Some(Bound {
        at: Exact::decimal(1, 1),
        remedy: Action::said(
            "Some of the machine's work waits for memory: the Resource Monitor shows which \
                 apps and services hold it.",
        ),
    }),
    fault: Some(Bound {
        at: Exact::decimal(6, 1),
        remedy: Action::said(
            "Some of the machine's work waits for memory most of the time: end or move \
                 what holds the most, as the Resource Monitor shows it.",
        ),
    }),
    window: "the average over 10 s",
    source: "the study statusview's monitor strand §5.4: 10 % its proposal, 60 % its critical \
             mark after systemd-oomd's default limit (oomd.conf), which oomd holds `full` stall \
             to, not `some`; a figure's colour alone",
    vectors: &[
        (Exact::decimal(99, 3), Fine),
        (Exact::decimal(1, 1), Warning),
        (Exact::decimal(599, 3), Warning),
        (Exact::decimal(6, 1), Fault),
        (Exact::whole(1), Fault),
    ],
};

/// How long every task stalled on input and output.
pub static IO_STALL_SHARE: Threshold = Threshold {
    name: "io-stall-share",
    quantity: "the share of time in which every task that was not idle stalled waiting for \
               input and output (the kernel's pressure stall information, `full`)",
    measure: Measure::Ratio,
    worse: Worse::Higher,
    notice: None,
    warning: Some(Bound {
        at: Exact::decimal(1, 1),
        remedy: Action::said(
            "The machine waits for its disks: the Resource Monitor shows which disk is \
                 busy and which apps and services read and write most.",
        ),
    }),
    fault: None,
    window: "the average over 10 s",
    source: "the study statusview's monitor strand §5.4: its own estimate",
    vectors: &[
        (Exact::decimal(99, 3), Fine),
        (Exact::decimal(1, 1), Warning),
        (Exact::whole(1), Warning),
    ],
};

/// How much charge a battery the machine runs on has left.
pub static BATTERY_CHARGE: Threshold = Threshold {
    name: "battery-charge",
    quantity: "the charge left in the batteries a machine runs on, as a share of their \
               capacity",
    measure: Measure::Ratio,
    worse: Worse::Lower,
    notice: None,
    warning: Some(Bound {
        at: Exact::decimal(2, 1),
        remedy: Action::said(
            "Connect the machine to mains soon. The power service saves power from here \
                 on until it is connected.",
        ),
    }),
    fault: Some(Bound {
        at: Exact::decimal(5, 2),
        remedy: Action::said(
            "Connect the machine to mains now: it powers itself off when the battery is \
                 empty, and what is not saved is lost.",
        ),
    }),
    window: "now",
    source: "the owner's power saver at 20 % (Q-631, P-5) and the desktop's critically low \
             battery at 5 %, until then two crates' constants each (study statusview, \
             readers-inventory §8)",
    vectors: &[
        (Exact::decimal(21, 2), Fine),
        (Exact::decimal(2, 1), Warning),
        (Exact::decimal(6, 2), Warning),
        (Exact::decimal(5, 2), Fault),
        (Exact::whole(0), Fault),
    ],
};

/// How often a unit restarted in five minutes.
pub static UNIT_RESTARTS: Threshold = Threshold {
    name: "unit-restarts",
    quantity: "how often a system unit was restarted by its service manager",
    measure: Measure::Count,
    worse: Worse::Higher,
    notice: None,
    warning: Some(Bound {
        at: Exact::whole(3),
        remedy: Action::run(
            "The unit fails and is started again in a loop: its messages say why it \
                 ends, and this shows them.",
            "atomos logs",
        ),
    }),
    fault: None,
    window: "the count over 5 min",
    source: "the study statusview's monitor strand §5.4, after HostSystemdServiceCrashLooping \
             (more than two in five minutes)",
    vectors: &[
        (Exact::whole(2), Fine),
        (Exact::whole(3), Warning),
        (Exact::whole(30), Warning),
    ],
};

/// How often the project's resolver failed this machine over TLS.
pub static PROJECT_RESOLVER_FAILURES: Threshold = Threshold {
    name: "project-resolver-failures",
    quantity: "the tries of the project's resolver over TLS that failed since it last \
               answered, as Unbound's infrastructure cache counts them",
    measure: Measure::Count,
    worse: Worse::Higher,
    notice: None,
    warning: Some(Bound {
        at: Exact::whole(1),
        remedy: Action::run(
            "A question of the project's resolver failed, and was answered SERVFAIL: \
             Unbound's messages say why its handshake failed, and this shows them. It asks \
             again by itself, at most two minutes later.",
            "atomos logs",
        ),
    }),
    fault: Some(Bound {
        at: Exact::whole(3),
        remedy: Action::run(
            "The project's resolver does not answer this machine over TLS, and every name \
             it was to answer fails: see whether the router runs and is reached on the \
             network the two share, and whether its resolver serves port 853 there -- \
             which it does only once its vault is open -- as the router's own status says. \
             Unbound's messages say why each handshake failed, and this shows them: another \
             name than the router's there, no answer on port 853, or a certificate of an \
             authority this machine does not hold, which an image built before the \
             project's root was made does not.",
            "atomos logs",
        ),
    }),
    window: "since its last answer",
    source: "Unbound's own count of a server's failed tries, kept for each zone it asks the \
             server for and each kind of question -- A, AAAA and every other, each at most \
             three -- the kinds summed and the zone that failed least read, as one it answered \
             for since is the resolver reached (measured on Unbound 1.26.3, 2026-12-28: three \
             once every handshake of a breaker failed, and nought again at the next answer for \
             the zone asked, Unbound asking again by itself 14 s after port 853 answered, \
             while the root's zone, not asked since, still counted three); one is a question \
             failed, three as many as Unbound counts of one kind \
             of question, as nothing falls back (D-20261224-0545)",
    vectors: &[
        (Exact::whole(0), Fine),
        (Exact::whole(1), Warning),
        (Exact::whole(2), Warning),
        (Exact::whole(3), Fault),
        (Exact::whole(9), Fault),
    ],
};

/// How busy the processors are.
pub static PROCESSOR_BUSY: Threshold = Threshold {
    name: "processor-busy",
    quantity: "the share of the processors' time not idle",
    measure: Measure::Ratio,
    worse: Worse::Higher,
    notice: None,
    warning: Some(Bound {
        at: Exact::decimal(8, 1),
        remedy: Action::said("The Resource Monitor's apps and processes show what takes the time."),
    }),
    fault: None,
    window: "the average over 10 s",
    source: "the study statusview's monitor strand §5.4, after HostHighCpuLoad; a figure's \
             colour alone, as status judges pressure, not load (report §1.5)",
    vectors: &[
        (Exact::decimal(79, 2), Fine),
        (Exact::decimal(8, 1), Warning),
        (Exact::whole(1), Warning),
    ],
};

/// How long the processors waited for input and output.
pub static PROCESSOR_IOWAIT: Threshold = Threshold {
    name: "processor-iowait",
    quantity: "the share of the processors' time idle while input and output was pending",
    measure: Measure::Ratio,
    worse: Worse::Higher,
    notice: None,
    warning: Some(Bound {
        at: Exact::decimal(1, 1),
        remedy: Action::said("The Resource Monitor's disks show which one is slow or busy."),
    }),
    fault: None,
    window: "the average over 10 s",
    source: "the study statusview's monitor strand §5.4, after HostCpuHighIowait; a figure's \
             colour alone",
    vectors: &[
        (Exact::decimal(99, 3), Fine),
        (Exact::decimal(1, 1), Warning),
        (Exact::decimal(5, 1), Warning),
    ],
};

/// How much of the processors' time the hypervisor took.
pub static PROCESSOR_STEAL: Threshold = Threshold {
    name: "processor-steal",
    quantity: "the share of a virtual machine's processor time its hypervisor gave to others",
    measure: Measure::Ratio,
    worse: Worse::Higher,
    notice: None,
    warning: Some(Bound {
        at: Exact::decimal(1, 1),
        remedy: Action::said(
            "The host this machine runs on is too busy: give it fewer guests or more \
                 processors.",
        ),
    }),
    fault: None,
    window: "the average over 10 s",
    source: "the study statusview's monitor strand §5.4, after HostCpuStealNoisyNeighbor; a \
             figure's colour alone",
    vectors: &[
        (Exact::decimal(99, 3), Fine),
        (Exact::decimal(1, 1), Warning),
        (Exact::decimal(5, 1), Warning),
    ],
};

/// How much memory is still available.
pub static MEMORY_AVAILABLE: Threshold = Threshold {
    name: "memory-available",
    quantity: "the share of memory available to programs without swapping, the file cache's \
               shrinkable part counted available",
    measure: Measure::Ratio,
    worse: Worse::Lower,
    notice: None,
    warning: Some(Bound {
        at: Exact::decimal(1, 1),
        remedy: Action::said("The Resource Monitor's apps and processes show what holds memory."),
    }),
    fault: None,
    window: "now",
    source: "the study statusview's monitor strand §5.4, after HostOutOfMemory; a figure's \
             colour alone, as status judges memory pressure",
    vectors: &[
        (Exact::decimal(11, 2), Fine),
        (Exact::decimal(1, 1), Warning),
        (Exact::whole(0), Warning),
    ],
};

/// How much swap is used.
pub static SWAP_USED: Threshold = Threshold {
    name: "swap-used",
    quantity: "the share of swap space in use",
    measure: Measure::Ratio,
    worse: Worse::Higher,
    notice: None,
    warning: Some(Bound {
        at: Exact::decimal(8, 1),
        remedy: Action::said("Memory runs short: the Resource Monitor shows what holds it."),
    }),
    fault: None,
    window: "now",
    source: "the study statusview's monitor strand §5.4, after HostSwapIsFillingUp; a figure's \
             colour alone",
    vectors: &[
        (Exact::decimal(79, 2), Fine),
        (Exact::decimal(8, 1), Warning),
        (Exact::whole(1), Warning),
    ],
};

/// How long a disk takes to answer.
pub static DISK_LATENCY: Threshold = Threshold {
    name: "disk-latency",
    quantity: "the time a disk takes for one read or write, on average",
    measure: Measure::Seconds,
    worse: Worse::Higher,
    notice: None,
    warning: Some(Bound {
        at: Exact::decimal(1, 1),
        remedy: Action::run(
            "The disk is slow or overloaded: this says its health, and the \
                 Resource Monitor which apps and services read and write most.",
            "lshardware disks",
        ),
    }),
    fault: None,
    window: "the average over 10 s",
    source: "the study statusview's monitor strand §5.4, after HostUnusualDiskReadLatency and \
             HostUnusualDiskWriteLatency; a figure's colour alone",
    vectors: &[
        (Exact::decimal(99, 3), Fine),
        (Exact::decimal(1, 1), Warning),
        (Exact::whole(1), Warning),
    ],
};

/// How busy a disk is.
pub static DISK_BUSY: Threshold = Threshold {
    name: "disk-busy",
    quantity: "the share of time a disk had input or output in progress",
    measure: Measure::Ratio,
    worse: Worse::Higher,
    notice: None,
    warning: Some(Bound {
        at: Exact::decimal(8, 1),
        remedy: Action::said(
            "The Resource Monitor shows which apps and services read and write most.",
        ),
    }),
    fault: None,
    window: "the average over 10 s",
    source: "the study statusview's monitor strand §5.4, after HostUnusualDiskIo; a figure's \
             colour alone",
    vectors: &[
        (Exact::decimal(79, 2), Fine),
        (Exact::decimal(8, 1), Warning),
        (Exact::whole(1), Warning),
    ],
};

/// How much of a network link's speed is used.
pub static NETWORK_UTILISATION: Threshold = Threshold {
    name: "network-utilisation",
    quantity: "the share of a link's speed used, either way, against the speed the network \
               declares where it declares one, else the link's own",
    measure: Measure::Ratio,
    worse: Worse::Higher,
    notice: None,
    warning: Some(Bound {
        at: Exact::decimal(8, 1),
        remedy: Action::said(
            "The link is nearly full: the Resource Monitor shows which apps and services \
                 send and receive most.",
        ),
    }),
    fault: None,
    window: "the average over 10 s",
    source: "the study statusview's monitor strand §5.4, after HostUnusualNetworkThroughputIn \
             and -Out; a figure's colour alone",
    vectors: &[
        (Exact::decimal(79, 2), Fine),
        (Exact::decimal(8, 1), Warning),
        (Exact::whole(1), Warning),
    ],
};

/// How many of a link's packets fail.
pub static NETWORK_ERRORS: Threshold = Threshold {
    name: "network-errors",
    quantity: "the share of a link's packets received or sent with an error",
    measure: Measure::Ratio,
    worse: Worse::Higher,
    notice: None,
    warning: Some(Bound {
        at: Exact::decimal(1, 2),
        remedy: Action::run(
            "Look at the cable, the port and the link's speed and duplex at both ends: \
                 this shows the link's counters.",
            "lsnetwork",
        ),
    }),
    fault: None,
    window: "the average over 10 s",
    source: "the study statusview's monitor strand §5.4, after HostNetworkReceiveErrors and \
             HostNetworkTransmitErrors; a figure's colour alone",
    vectors: &[
        (Exact::decimal(99, 4), Fine),
        (Exact::decimal(1, 2), Warning),
        (Exact::whole(1), Warning),
    ],
};

/// Every row, in the order of their page.
pub static THRESHOLDS: &[&Threshold] = &[
    &POOL_ALLOCATED,
    &POOL_ROOM_USED,
    &FILE_SYSTEM_AVAILABLE,
    &CERTIFICATE_LEFT,
    &BACKUP_AGE,
    &CLOCK_OFFSET_MAGNITUDE,
    &MEMORY_STALL_SHARE,
    &MEMORY_SOME_STALL_SHARE,
    &IO_STALL_SHARE,
    &BATTERY_CHARGE,
    &UNIT_RESTARTS,
    &PROJECT_RESOLVER_FAILURES,
    &PROCESSOR_BUSY,
    &PROCESSOR_IOWAIT,
    &PROCESSOR_STEAL,
    &MEMORY_AVAILABLE,
    &SWAP_USED,
    &DISK_LATENCY,
    &DISK_BUSY,
    &NETWORK_UTILISATION,
    &NETWORK_ERRORS,
];

/// The row named `name`.
#[must_use]
pub fn row(name: &str) -> Option<&'static Threshold> {
    THRESHOLDS.iter().copied().find(|row| row.name == name)
}
