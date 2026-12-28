// SPDX-License-Identifier: Apache-2.0

//! What the readers of waiting cost the thread that reads them
//! (measurement 0464, roadmap M7.93): the collector reads the machine-wide
//! set at its clock, and the threads and the groups only while something
//! waits, so each set's time decides what may be read at rest and what
//! only during an episode. Timed on this machine's own `/proc`, `/sys` and
//! control groups, unprivileged, as the study's probe timed its reads
//! (whyslow §2.4): each set's median and its spread over its passes, and
//! the cost per thread and per group.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_hardware::{cgroups, network, pressure, processes, storage, usage};
use atomos_syscall_process::control_group::Group;
use atomos_syscall_process::control_group::pressure::Resource;

/// Passes of the machine-wide set.
const MACHINE_PASSES: usize = 60;

/// Passes of the walk of the threads, and of the groups.
const WALK_PASSES: usize = 20;

/// The fastest, the median and the slowest of `passes` runs of `pass`.
fn passes_timed(passes: usize, mut pass: impl FnMut()) -> [Duration; 3] {
    let mut runs: Vec<Duration> = (0..passes)
        .map(|_| {
            let started = Instant::now();
            pass();
            started.elapsed()
        })
        .collect();
    runs.sort_unstable();
    [runs[0], runs[passes / 2], runs[passes - 1]]
}

/// A set's line: its times in microseconds, and per item where it has
/// `items`.
fn set_line(set: &str, [fastest, median, slowest]: [Duration; 3], items: u32) -> String {
    let micros = |duration: Duration| duration.as_secs_f64() * 1e6;
    let each = if items == 0 {
        String::new()
    } else {
        format!(
            "\t{items} items\t{:.2} us each",
            micros(median) / f64::from(items)
        )
    };
    format!(
        "{set}\t{:.1}\t{:.1}\t{:.1}{each}",
        micros(fastest),
        micros(median),
        micros(slowest)
    )
}

/// The machine-wide set, read once: every reader of waiting that reads
/// the machine as a whole, each answer passed over -- a file this machine
/// lacks costs its refusal.
fn machine_wide(root: &Path) {
    for resource in Resource::ALL {
        let _ = std::hint::black_box(pressure::machine(root, resource));
    }
    let _ = std::hint::black_box(usage::load(root));
    let _ = std::hint::black_box(usage::scheduler(root));
    let _ = std::hint::black_box(usage::reclaim(root));
    let _ = std::hint::black_box(usage::frequencies(root));
    let _ = std::hint::black_box(network::tcp(root));
    let _ = std::hint::black_box(network::softnet(root));
    let _ = std::hint::black_box(network::conntrack(root));
    let _ = std::hint::black_box(storage::devices(root));
    let _ = std::hint::black_box(storage::room(root));
}

/// Every control group beneath `group`, it among them.
fn groups(group: &Path, found: &mut Vec<PathBuf>) {
    found.push(group.to_path_buf());
    if let Ok(entries) = std::fs::read_dir(group) {
        for entry in entries.flatten() {
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                groups(&entry.path(), found);
            }
        }
    }
}

/// What reading waiting costs on this machine (measurement 0464).
#[test]
#[ignore = "a measurement: run it with --ignored when measurement 0464 is taken again, alone, in a release build"]
fn the_readers_of_waiting_on_this_machine() {
    let root = Path::new("/");
    println!("set\tfastest us\tmedian us\tslowest us\titems\tper item");
    println!(
        "{}",
        set_line(
            "machine-wide",
            passes_timed(MACHINE_PASSES, || machine_wide(root)),
            0
        )
    );
    for resource in Resource::ALL {
        println!(
            "{}",
            set_line(
                &format!("pressure {}", resource.word()),
                passes_timed(MACHINE_PASSES, || {
                    let _ = std::hint::black_box(pressure::machine(root, resource));
                }),
                1
            )
        );
    }
    let mut walker = processes::Walker::new(root);
    let threads = walker.walk().map_or(0, |tasks| {
        println!(
            "walk: {} threads of processes, {} of the kernel, {} in D, {} groups, {} refused, \
             {} threads of processes left out, {} entries unlisted",
            tasks.threads.total(),
            tasks.kernel.total(),
            tasks.threads.of(processes::State::Waiting),
            tasks.groups.len(),
            tasks.refused,
            tasks.left_out,
            tasks.unlisted
        );
        tasks.threads.total() + tasks.kernel.total()
    });
    println!(
        "{}",
        set_line(
            "threads, walked again",
            passes_timed(WALK_PASSES, || {
                let _ = std::hint::black_box(walker.walk());
            }),
            threads
        )
    );
    println!(
        "{}",
        set_line(
            "threads, walked anew",
            passes_timed(WALK_PASSES, || {
                let _ = std::hint::black_box(processes::Walker::new(root).walk());
            }),
            threads
        )
    );
    let mut found = Vec::new();
    groups(Path::new("/sys/fs/cgroup"), &mut found);
    let found: Vec<Group> = found.into_iter().map(Group::at).collect();
    println!(
        "{}",
        set_line(
            "groups, every figure",
            passes_timed(WALK_PASSES, || {
                for group in &found {
                    let _ = std::hint::black_box(cgroups::figures(group));
                }
            }),
            u32::try_from(found.len()).unwrap_or(u32::MAX)
        )
    );
    println!(
        "{}",
        set_line(
            "groups, three pressures",
            passes_timed(WALK_PASSES, || {
                for group in &found {
                    for resource in [Resource::Processor, Resource::Memory, Resource::Disk] {
                        let _ = std::hint::black_box(cgroups::pressure(group, resource));
                    }
                }
            }),
            u32::try_from(found.len()).unwrap_or(u32::MAX)
        )
    );
}
