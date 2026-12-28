// SPDX-License-Identifier: Apache-2.0

//! What one reading of the hardware's throttling costs the thread that
//! asks it (measurement 0411, roadmap M7.83): the compositor reads it on
//! its own thread as a frame-rate drop begins, so its cost lengthens the
//! drop it explains. Timed on the machine's own `/sys` and on a laptop of
//! 32 processors and an i915 GPU of two tiles laid out as the kernel shows
//! them.

use std::path::Path;
use std::time::{Duration, Instant};

use atomos_hardware::throttling::{Gpus, Throttling};
use atomos_statistics::{Level, Sample};

/// Readings timed of each tree, after the first, which is timed alone.
const RUNS: usize = 1_000;

/// The processors of the laid-out laptop: sixteen cores of two threads.
const PROCESSORS: usize = 32;

/// The counts `therm_throt.c` writes for a processor with every feature.
const COUNTS: [&str; 8] = [
    "core_throttle_count",
    "core_throttle_max_time_ms",
    "core_throttle_total_time_ms",
    "core_power_limit_count",
    "package_throttle_count",
    "package_throttle_max_time_ms",
    "package_throttle_total_time_ms",
    "package_power_limit_count",
];

/// The reasons i915 writes for each tile, and its status.
const REASONS: [&str; 9] = [
    "status",
    "pl1",
    "pl2",
    "pl4",
    "thermal",
    "prochot",
    "ratl",
    "vr_thermalert",
    "vr_tdc",
];

/// Writes `contents` at `path` under `root`, its directories made.
fn put(root: &Path, path: &str, contents: &str) {
    let at = root.join(path);
    std::fs::create_dir_all(at.parent().expect("a parent")).expect("directories");
    std::fs::write(at, contents).expect("written");
}

/// Lays out under `root` the laptop the measurement reads: [`PROCESSORS`]
/// threads, two a core, one package, each with every count; and an i915
/// GPU, `card0`, awake, of two tiles with every reason, beside its
/// connector.
fn laptop(root: &Path) {
    for cpu in 0..PROCESSORS {
        let at = format!("sys/devices/system/cpu/cpu{cpu}");
        let core = cpu / 2 * 2;
        put(
            root,
            &format!("{at}/topology/core_cpus_list"),
            &format!("{core}-{}\n", core + 1),
        );
        put(
            root,
            &format!("{at}/topology/package_cpus_list"),
            &format!("0-{}\n", PROCESSORS - 1),
        );
        for count in COUNTS {
            put(root, &format!("{at}/thermal_throttle/{count}"), "167\n");
        }
    }
    put(
        root,
        "sys/class/drm/card0/device/power/runtime_status",
        "active\n",
    );
    for gt in ["gt0", "gt1"] {
        for reason in REASONS {
            put(
                root,
                &format!("sys/class/drm/card0/gt/{gt}/throttle_reason_{reason}"),
                "0\n",
            );
        }
    }
    put(root, "sys/class/drm/card0-eDP-1/status", "connected\n");
}

/// The first reading's time, then the fastest, the median, the 99th
/// percentile -- each by the one definition of a quantile
/// ([`Sample::quantile`], Hyndman and Fan's eighth) -- and the slowest of
/// [`RUNS`] more, and what one said.
fn timed(root: &Path, gpus: Gpus<'_>) -> (Duration, [Duration; 4], Throttling) {
    let started = Instant::now();
    let reading = Throttling::of(root, gpus);
    let first = started.elapsed();
    let runs: Vec<i64> = (0..RUNS)
        .map(|_| {
            let started = Instant::now();
            let _ = std::hint::black_box(Throttling::of(root, gpus));
            i64::try_from(started.elapsed().as_nanos()).expect("nanoseconds within i64")
        })
        .collect();
    let runs = Sample::of_integers(&runs).expect("runs");
    let summary = [
        runs.least_rounded(),
        runs.median_rounded(),
        runs.quantile_rounded(Level::percent::<99>()),
        runs.most_rounded(),
    ]
    .map(|nanoseconds| {
        Duration::from_nanos(u64::try_from(nanoseconds).expect("a time no less than nought"))
    });
    (first, summary, reading)
}

/// One tree's line: its times, in microseconds, and what its reading held.
fn said(tree: &str, (first, summary, reading): (Duration, [Duration; 4], Throttling)) -> String {
    let micros = |duration: Duration| format!("{:.1}", duration.as_secs_f64() * 1e6);
    format!(
        "{tree}\t{}\t{}\t{}\t{}\t{}\t{} held, {} counts, {} unsaid",
        micros(first),
        micros(summary[0]),
        micros(summary[1]),
        micros(summary[2]),
        micros(summary[3]),
        reading.held.len(),
        reading.counts.len(),
        reading.unsaid.len(),
    )
}

/// What a reading costs on this machine's `/sys` and on the laid-out
/// laptop, the GPU drawn on asked as the compositor asks it (measurement
/// 0411).
#[test]
#[ignore = "a measurement: run it with --ignored when measurement 0411 is taken again, alone, in a release build"]
fn a_reading_of_the_hardware_s_throttling() {
    println!("tree\tfirst us\tfastest us\tmedian us\tp99 us\tslowest us\tsaid");
    println!(
        "{}",
        said(
            "this machine, every GPU",
            timed(Path::new("/"), Gpus::Every)
        )
    );
    let root = tempfile::tempdir().expect("a directory");
    laptop(root.path());
    println!(
        "{}",
        said(
            "laid-out laptop, card0",
            timed(root.path(), Gpus::Card("card0"))
        )
    );
}
