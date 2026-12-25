// SPDX-License-Identifier: GPL-3.0-or-later

//! The kernel's files the System Monitor reads -- a process's `stat`,
//! `statm`, `status`, `io`, command line, memory maps (`smaps`), control
//! groups and descriptors' links, its namespace's socket tables
//! (`net/tcp` and its kin, `net/unix`), and `/proc/stat`, `/proc/meminfo`,
//! `/proc/uptime`, `/proc/net/dev`, `/proc/diskstats` and `/etc/passwd` --
//! read by `atomos-system-monitor-model` (§7: every parser boundary) -- a
//! process's status by the one reader of its users, `atomos_peer::status`,
//! and `/proc/meminfo` through the one reader of it, which
//! `read_proc_status` and `read_meminfo` feed alone besides. A process's
//! name and command line are written by whoever runs it, so every parser
//! is held to any bytes: the first byte chooses
//! the parser, the rest is its input, and the reading ends in a value or a
//! refusal, never in a panic.

use atomos_system_monitor_model::{accounts, open_files, proc};

/// One run: the parser the first byte chooses, fed the rest, and what it
/// read held to what its file can say.
fn exercise(data: &[u8]) {
    let Some((choice, input)) = data.split_first() else {
        return;
    };
    match choice % 16 {
        0 => {
            if let Ok(stat) = proc::stat::read(input) {
                assert!(stat.name.len() <= input.len() * 3, "a name is of the line");
            }
        }
        1 => {
            let _ = proc::statm::read(input);
        }
        2 => {
            let _ = atomos_peer::status::read(input);
        }
        3 => {
            let _ = proc::io::read(input);
        }
        4 => {
            let arguments = proc::cmdline::arguments(input);
            assert!(arguments.len() <= input.len() + 1);
        }
        5 => {
            if let Ok(cpus) = proc::cpu::read(input) {
                assert!(cpus.each.len() <= input.len());
            }
        }
        6 => {
            let _ = proc::meminfo::read(input);
        }
        7 => {
            let _ = proc::uptime::read(input);
        }
        8 => {
            if let Ok(interfaces) = proc::net_dev::read(input) {
                assert!(
                    interfaces
                        .windows(2)
                        .all(|pair| pair[0].name <= pair[1].name)
                );
            }
        }
        9 => {
            if let Ok(disks) = proc::diskstats::read(input) {
                assert!(disks.windows(2).all(|pair| pair[0].name <= pair[1].name));
            }
        }
        10 => {
            let _ = accounts::read(input);
        }
        11 => {
            if let Ok(maps) = proc::maps::read(input) {
                assert!(maps.iter().all(|map| map.start <= map.end));
            }
        }
        12 => {
            if let Ok(sockets) = proc::inet::read(input) {
                assert!(sockets.len() <= input.len());
            }
        }
        13 => {
            let _ = proc::unix::read(input);
        }
        14 => {
            let name = proc::cgroup::name(input);
            assert!(name.len() <= input.len() * 7);
        }
        _ => {
            let _ = open_files::target(input);
        }
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_proc: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
