// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-OBSERVE-383. Technique: fuzz. Oracle: invariant.
//! What the machine's readers of waiting take of the kernel's text
//! (`atomos_hardware`'s `pressure`, `processes`, `usage`, `cgroups`,
//! `network` and `storage`; roadmap M7.93): a pressure file -- by the one
//! reader of its text, atomos-syscall-process's
//! (`atomos_syscall_process::control_group::pressure`), which
//! `atomos_hardware`'s `pressure` and `cgroups` read by --, a thread's
//! `stat`, `/proc/loadavg`, `/proc/stat`'s scheduler counts, `/proc/vmstat`'s
//! reclaim, a group's `cgroup.events`, `pids.events` and `io.stat`,
//! `/proc/net/netstat` and `snmp`, `/proc/net/softnet_stat`, a block
//! device's `stat` and `inflight`. The input's first byte chooses the
//! reader, the rest is its text. Whatever it is, each reader refuses it or
//! reads what it says, and never ends the program. What the pressure,
//! load, scheduler, reclaim, group events, `io.stat` and `inflight`
//! readers read is written again and read as the same; the others are held
//! to invariants alone: a thread's `stat` to the command and state the text
//! says, the counters to every name the text gives, `softnet_stat` to its
//! counts twice over for the text twice over, a block device's `stat` to
//! the fields its count of words gives.
//!
//! Checksums: none.

use atomos_hardware::{cgroups, network, processes, storage, usage};
use atomos_syscall_process::control_group::pressure;

/// One run: read the text with the reader the first byte chooses, and hold
/// what is read to what a text written of it again says.
fn exercise(data: &[u8]) {
    let Some((choice, rest)) = data.split_first() else {
        return;
    };
    let text = String::from_utf8_lossy(rest);
    match choice % 12 {
        0 => {
            if let Ok(read) = pressure::read(&text) {
                let line = |kind: &str, stalls: pressure::Stalls| {
                    format!(
                        "{kind} avg10={} avg60={} avg300={} total={}\n",
                        stalls.avg10,
                        stalls.avg60,
                        stalls.avg300,
                        stalls.total.as_micros()
                    )
                };
                let mut again = String::new();
                if let Some(some) = read.some {
                    again.push_str(&line("some", some));
                }
                if let Some(full) = read.full {
                    again.push_str(&line("full", full));
                }
                assert_eq!(pressure::read(&again), Ok(read), "read again as written");
            }
        }
        1 => {
            if let Ok(stat) = processes::stat(&text) {
                assert!(text.contains(&format!(" ({}) {} ", stat.command, stat.state.letter())));
            }
        }
        2 => {
            if let Ok(load) = usage::read_load(&text) {
                let written =
                    |hundredths: u64| format!("{}.{:02}", hundredths / 100, hundredths % 100);
                let again = format!(
                    "{} {} {} 0/{} 1\n",
                    written(load.one),
                    written(load.five),
                    written(load.fifteen),
                    load.entities
                );
                assert_eq!(usage::read_load(&again), Ok(load), "read again as written");
            }
        }
        3 => {
            if let Ok(counts) = usage::read_scheduler(&text) {
                let again = format!(
                    "procs_running {}\nprocs_blocked {}\n",
                    counts.running, counts.blocked
                );
                assert_eq!(usage::read_scheduler(&again), Ok(counts));
            }
        }
        4 => {
            if let Ok(reclaim) = usage::read_reclaim(&text) {
                let mut again = format!(
                    "allocstall_normal {}\npgscan_direct {}\npgscan_kswapd {}\n\
                     workingset_refault_anon {}\nworkingset_refault_file {}\npswpin {}\npswpout {}\n",
                    reclaim.stalls,
                    reclaim.scanned_waiting,
                    reclaim.scanned_in_background,
                    reclaim.refaulted_anonymous,
                    reclaim.refaulted_file,
                    reclaim.swapped_in,
                    reclaim.swapped_out
                );
                if let Some(stalls) = reclaim.compaction_stalls {
                    again.push_str(&format!("compact_stall {stalls}\n"));
                }
                // The zones' stalls are summed, saturating: their sum read
                // again is the sum.
                assert_eq!(usage::read_reclaim(&again), Ok(reclaim));
            }
        }
        5 => {
            if let Ok(events) = cgroups::read_group_events(&text) {
                let again = format!(
                    "populated {}\nfrozen {}\n",
                    u8::from(events.populated),
                    u8::from(events.frozen)
                );
                assert_eq!(cgroups::read_group_events(&again), Ok(events));
            }
            if let Ok(hits) = cgroups::read_task_limit_hits(&text) {
                assert_eq!(
                    cgroups::read_task_limit_hits(&format!("max {hits}\n")),
                    Ok(hits)
                );
            }
        }
        6 => {
            if let Ok(devices) = cgroups::read_io(&text) {
                let again: String = devices
                    .iter()
                    .map(|device| {
                        format!(
                            "{}:{} rbytes={} wbytes={} rios={} wios={} dbytes={} dios={}\n",
                            device.device.0,
                            device.device.1,
                            device.read_bytes,
                            device.written_bytes,
                            device.reads,
                            device.writes,
                            device.discarded_bytes,
                            device.discards
                        )
                    })
                    .collect();
                assert_eq!(
                    cgroups::read_io(&again),
                    Ok(devices),
                    "read again as written"
                );
            }
        }
        7 | 8 => {
            if let Ok(counters) = network::read_counters(&text) {
                // Every section's every name is said, as the text says it.
                for line in text.lines().step_by(2) {
                    if let Some((section, names)) = line.split_once(": ") {
                        for name in names.split(' ') {
                            assert!(counters.value(section, name).is_some(), "{section}: {name}");
                        }
                    }
                }
            }
        }
        9 => {
            if let Ok(softnet) = network::read_softnet(&text) {
                // Each processor's line counted once: the text twice over
                // is every count twice, wrapping as the kernel's own; and
                // the second reading since the first is the first.
                let between = if text.ends_with('\n') { "" } else { "\n" };
                let twice = network::read_softnet(&format!("{text}{between}{text}"));
                if !text.is_empty() {
                    assert_eq!(
                        twice.map(|twice| (twice.dropped, twice.since(softnet))),
                        Ok((softnet.dropped.wrapping_mul(2), softnet))
                    );
                }
            }
        }
        10 => {
            if let Ok(stat) = storage::read_block_stat(&text) {
                let counts = text.split_whitespace().count();
                assert_eq!(stat.discards.is_some(), counts >= 15);
                assert_eq!(stat.flushes.is_some(), counts == 17);
            }
        }
        _ => {
            if let Ok(in_flight) = storage::read_in_flight(&text) {
                let again = format!("{} {}\n", in_flight.reads, in_flight.writes);
                assert_eq!(storage::read_in_flight(&again), Ok(in_flight));
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
