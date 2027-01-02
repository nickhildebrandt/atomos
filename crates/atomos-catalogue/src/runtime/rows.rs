// SPDX-License-Identifier: MIT OR Apache-2.0

//! The one table of thresholds (roadmap M7.18, M7.57): each row the one
//! place its numbers are written, in the quantity's base unit, with where
//! they come from and who reads it. A check judges `atomos status`'s item
//! by its row, and a crate that reads a row itself -- the storage module's
//! room watch -- is named in it; a row neither a check nor a crate reads
//! is not kept (REQ-OBSERVE-390): a figure's colour, a fleet's rule, takes
//! its row in with the block that reads it.
//!
//! The starting rows are the study statusview's: the items of `atomos
//! status` with a threshold (its report §1, §5.1) and the shared thresholds
//! of its monitor strand (§5.4), which takes most of its numbers from the
//! node-exporter rules of awesome-prometheus-alerts (CC BY 4.0). A number
//! the strand marked as its own estimate is said so in its row's source.

use super::{Action, Bound, Exact, Measure, Reader, Threshold, Worse};
use crate::status::Verdict::{Fault, Fine, Warning};

/// How much of what a pool's datasets hold and may still write they hold,
/// the part of each reservation its dataset has not written counted in
/// neither: what `atomos status` judges a pool's room by, and the pool's
/// room watch says a full pool at -- and, of what the reservations keep
/// unwritten, a pool too small for them.
pub static POOL_ROOM_USED: Threshold = Threshold {
    name: "pool-room-used",
    quantity: "the share of what a pool's datasets hold and may still write that they hold: \
               the root dataset's `used` less the headroom's reservation and less the part of \
               each reservation its dataset has not written, what no dataset lists counted \
               held, against that and the root dataset's `available`, the part of each \
               reservation its dataset has not written, and the headroom, in neither; or, where \
               larger, the share of all three that the reservations keep unwritten",
    measure: Measure::Ratio,
    worse: Worse::Higher,
    notice: None,
    warning: Some(Bound {
        at: Exact::decimal(8, 1),
        remedy: Action::said(
            "Make room before the pool fills: delete what is no longer needed, older \
                 snapshots first, or give the pool more or larger disks in the project's \
                 configuration. Its datasets have a fifth of their room left, or less.",
        ),
    }),
    fault: Some(Bound {
        at: Exact::decimal(9, 1),
        remedy: Action::said(
            "Make room now: delete what is no longer needed, older snapshots first, or give \
                 the pool more or larger disks in the project's configuration. What is left is \
                 all a dataset can still write beyond a reservation of its own: what ZFS keeps \
                 for itself is not in it, nor what a reservation keeps unwritten for its own \
                 dataset.",
        ),
    }),
    window: "now",
    source: "the nine tenths a pool's room watch, `atomos-pool-room-<pool>`, says at since \
             Q-296; the warning at eight tenths the study statusview's for a pool's written \
             blocks, kept for this room as the share at which a person is to make room before \
             it is full; of the datasets, not of the pool's written blocks (`zpool list`'s \
             `capacity`), whose share stays below nine tenths on a full pool of a few \
             gibibytes (measurement 0203), and not of the root dataset's `used` whole, which \
             counts each reservation whole and said a pool made a minute before 92 % full \
             (M19.83, row 3021f61746)",
    vectors: &[
        (Exact::decimal(799, 3), Fine),
        (Exact::decimal(8, 1), Warning),
        (Exact::decimal(899, 3), Warning),
        (Exact::decimal(9, 1), Fault),
        (Exact::whole(1), Fault),
    ],
    readers: &[
        Reader {
            name: "atomos-modules",
            reads: "the storage module's room watch, `atomos-pool-room-<pool>`, fails at its \
                    fault, said at the journal's warning priority, as it does where what the \
                    reservations keep unwritten reaches it",
        },
        Reader {
            name: "atomos-config",
            reads: "the least disk of a state pool, which the build and atomos Setup hold its \
                    disks to: what its reservations keep stays below the warning's share of its \
                    room, so that no pool starts warned of",
        },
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
    readers: &[],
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
    readers: &[],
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
    readers: &[],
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
            "See whether the machine reaches its time servers and whether they authenticate: the \
             time service's messages, which this shows, name each and how it answers.",
            "journalctl -u atomos-time.service",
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
    readers: &[],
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
             `full` stall; the monitor strand's `some` stall (§5.4) is another quantity",
    vectors: &[
        (Exact::decimal(49, 3), Fine),
        (Exact::decimal(5, 2), Warning),
        (Exact::decimal(199, 3), Warning),
        (Exact::decimal(2, 1), Fault),
        (Exact::whole(1), Fault),
    ],
    readers: &[],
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
    readers: &[],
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
    readers: &[],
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
        remedy: Action::said(
            "The unit fails and is started again in a loop: its messages in the journal say why \
             it ends.",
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
    readers: &[],
};

/// How many partitions on other disks than the machine's own carried the
/// GUID of its ESP at this start.
pub static ESP_OTHER_CARRIERS: Threshold = Threshold {
    name: "esp-other-carriers",
    quantity: "the partitions on other disks than the one the machine started from that carry \
               the GUID of its ESP, as atomos-init names them at the start (the journal's \
               `esp-guid-on-another-disk`)",
    measure: Measure::Count,
    worse: Worse::Higher,
    notice: None,
    warning: Some(Bound {
        at: Exact::whole(1),
        remedy: Action::said(
            "Find the disk the journal's entry names and take it away, or find out who put it \
             there: a copy of the machine's disk left at its ports, or a disk made to be taken \
             for its own. The machine ran with its own ESP, and never mounted, read or wrote \
             the other.",
        ),
    }),
    fault: None,
    window: "the count at this start",
    source: "decision 0067 as amended 2026-12-31 (attack-r42-1): the GUID is no secret, and a \
             machine has one ESP, so one other carrier is a disk to be looked at",
    vectors: &[
        (Exact::whole(0), Fine),
        (Exact::whole(1), Warning),
        (Exact::whole(3), Warning),
    ],
    readers: &[],
};

/// How often a pod was refused a task at its bound.
pub static POD_TASKS_REFUSED: Threshold = Threshold {
    name: "pod-tasks-refused",
    quantity: "how often a pod of the cluster was refused a task at its bound",
    measure: Measure::Count,
    worse: Worse::Higher,
    notice: None,
    warning: Some(Bound {
        at: Exact::whole(1),
        remedy: Action::said(
            "A program in the pod starts processes or threads beyond its bound, and each one \
             past it fails: the pod's own logs say which, and its program is bounded in the \
             application or given more memory.",
        ),
    }),
    fault: None,
    window: "the count since the pod's group was made",
    source: "decision 0152 as amended 2026-12-28: a pod holds at most a quarter of the pods' \
             tasks, and one refusal is already a program that does not do what it asked for",
    vectors: &[
        (Exact::whole(0), Fine),
        (Exact::whole(1), Warning),
        (Exact::whole(100_000), Warning),
    ],
    readers: &[],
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
        remedy: Action::said(
            "A question of the project's resolver failed, and was answered SERVFAIL: \
             Unbound's messages say why its handshake failed. It asks again by itself, at \
             most two minutes later.",
        ),
    }),
    fault: Some(Bound {
        at: Exact::whole(3),
        remedy: Action::said(
            "The project's resolver does not answer this machine over TLS, and every name \
             it was to answer fails: see whether the router runs and is reached on the \
             network the two share, and whether its resolver serves port 853 there -- \
             which it does only once its vault is open -- as the router's own status says. \
             Unbound's messages say why each handshake failed: another name than the \
             router's there, no answer on port 853, a certificate of an authority this \
             machine does not hold, which an image built before the project's root was \
             made does not, or a certificate out of its time -- the router's, or the \
             issuing intermediate above it, which ends ninety days after the router's last \
             image (decision 0392) -- whose front then closes before its handshake: this \
             machine's time service says that every day as \
             `project-resolver-certificate-ended`, and from thirty days before as \
             `project-resolver-certificate-ending`. Update the router then.",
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
    readers: &[],
};

/// How many errors a memory controller corrected.
pub static MEMORY_ERRORS_CORRECTED: Threshold = Threshold {
    name: "memory-errors-corrected",
    quantity: "the errors a memory controller corrected, as the kernel's EDAC counts them",
    measure: Measure::Count,
    worse: Worse::Higher,
    notice: None,
    warning: Some(Bound {
        at: Exact::whole(1),
        remedy: Action::said(
            "Watch the count. Where it keeps rising, or one module holds most of it, replace \
             that module at the next opportunity.",
        ),
    }),
    fault: None,
    window: "since the controller's counts were last reset, by an administrator or at boot",
    source: "the kernel's EDAC count of corrected errors (`ce_count`): any error at all is a \
             warning, as a memory without faults corrects none (roadmap M7.16, the health \
             watch's rule since hardwarewatch)",
    vectors: &[
        (Exact::whole(0), Fine),
        (Exact::whole(1), Warning),
        (Exact::whole(1_000), Warning),
    ],
    readers: &[],
};

/// How many errors a memory controller could not correct.
pub static MEMORY_ERRORS_UNCORRECTED: Threshold = Threshold {
    name: "memory-errors-uncorrected",
    quantity: "the errors a memory controller could not correct, as the kernel's EDAC counts \
               them",
    measure: Measure::Count,
    worse: Worse::Higher,
    notice: None,
    warning: None,
    fault: Some(Bound {
        at: Exact::whole(1),
        remedy: Action::said(
            "Replace the module the counts name as soon as possible, and read the kernel's \
             machine-check lines of the controller for what was affected.",
        ),
    }),
    window: "since the controller's counts were last reset, by an administrator or at boot",
    source: "the kernel's EDAC count of uncorrected errors (`ue_count`): any error at all is a \
             fault, as each lost data (roadmap M7.16, the health watch's rule since \
             hardwarewatch)",
    vectors: &[
        (Exact::whole(0), Fine),
        (Exact::whole(1), Fault),
        (Exact::whole(7), Fault),
    ],
    readers: &[],
};

/// Every row, in the order of their page.
pub static THRESHOLDS: &[&Threshold] = &[
    &POOL_ROOM_USED,
    &FILE_SYSTEM_AVAILABLE,
    &CERTIFICATE_LEFT,
    &BACKUP_AGE,
    &CLOCK_OFFSET_MAGNITUDE,
    &MEMORY_STALL_SHARE,
    &IO_STALL_SHARE,
    &BATTERY_CHARGE,
    &UNIT_RESTARTS,
    &ESP_OTHER_CARRIERS,
    &POD_TASKS_REFUSED,
    &PROJECT_RESOLVER_FAILURES,
    &MEMORY_ERRORS_CORRECTED,
    &MEMORY_ERRORS_UNCORRECTED,
];

/// The row named `name`.
#[must_use]
pub fn row(name: &str) -> Option<&'static Threshold> {
    THRESHOLDS.iter().copied().find(|row| row.name == name)
}
