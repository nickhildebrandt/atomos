# 0169 -- The System Monitor's look at the kernel

**Date:** 2026-12-21
**Question:** What does the System Monitor's look at the kernel cost with
the processes and without them, and what does reading the processes only
for a table -- every third look -- save against reading them every second?
**Answer:** **With about 1,400 processes, a look with the processes takes
53.6 to 61.5 ms of processor time (a median of 52.5 to 58.2 ms of wall
time); a look without them 0.167 ms (a median of 0.19 ms).** Reading the
processes and the accounts every second cost about 55 ms of processor time
a second, 5.5 % of one core; reading them for the table alone, one look in
three, costs about (55 + 2 x 0.17) / 3 = 18.5 ms a second, 1.8 % -- a third
of before, and the graphs' looks in between are nearly free.

---

## Input and hardware

The workstation the change was made on: an AMD Ryzen 7 PRO 8700G (8 cores,
16 threads), 60 GiB, NVMe, Debian 13, Linux 6.12.121, Rust 1.100.1. The
machine's own `/proc`, 1,372 to 1,426 processes during the runs (a
development workstation with build and test lanes running, load average
about 15.39). Other work ran on the host, so the
wall times vary more than the processor time.

The model is `atomos-system-monitor-model` of the monitor1 lane after the
change: `Source::sample(processes)`, which reads each process's `stat`,
`statm`, `status`, `io` and `cmdline` and `/etc/passwd` only where
`processes` asks, and `/proc/uptime`, `/proc/stat`, `/proc/meminfo`,
`/proc/net/dev` and `/proc/diskstats` with each existence check of
`/sys` every time. "Before" is a look with the processes every second,
what the program did before the change; "after" is one in three.

## Method

A program of its own beside the workspace, built in release with the
workspace's toolchain (`rust-toolchain.toml` copied beside it):

```toml
[package]
name = "look-cost"
version = "0.0.0"
edition = "2024"
publish = false

[dependencies]
atomos-system-monitor-model = { path = "<checkout>/crates/atomos-system-monitor-model" }

[workspace]
```

```rust
//! Times the System Monitor's look at the kernel on this machine, with the
//! processes (`sample(true)`) and without (`sample(false)`): each mode
//! 300 looks after 20 unmeasured, the wall time of each look and the
//! process's own CPU time over the run (`/proc/self/stat` utime + stime).
use std::path::Path;
use std::time::Instant;

use atomos_system_monitor_model::reader::Reader;
use atomos_system_monitor_model::sample::Source;

fn cpu_ticks() -> u64 {
    let stat = std::fs::read_to_string("/proc/self/stat").expect("stat");
    let after = &stat[stat.rfind(')').expect(")") + 2..];
    let fields: Vec<&str> = after.split(' ').collect();
    fields[11].parse::<u64>().expect("utime") + fields[12].parse::<u64>().expect("stime")
}

fn main() {
    let mut reader = Reader::open(Path::new("/")).expect("a reader");
    for processes in [true, false] {
        for _ in 0..20 {
            reader.sample(processes).expect("a look");
        }
        let mut each: Vec<f64> = Vec::new();
        let ticks = cpu_ticks();
        let mut listed = 0;
        for _ in 0..300 {
            let start = Instant::now();
            let sample = reader.sample(processes).expect("a look");
            each.push(start.elapsed().as_secs_f64() * 1e3);
            listed = sample.processes.len();
        }
        let cpu = (cpu_ticks() - ticks) as f64 * 10.0 / 300.0;
        each.sort_by(f64::total_cmp);
        let mean = each.iter().sum::<f64>() / each.len() as f64;
        println!(
            "processes={processes} listed={listed} wall_ms: min={:.3} median={:.3} mean={:.3} p95={:.3} max={:.3} cpu_ms_per_look={cpu:.3}",
            each[0], each[150], mean, each[284], each[299]
        );
    }
}
```

```sh
cargo build --release
for run in 1 2 3; do ./target/release/look-cost; done
```

## Results

Three runs, 300 looks a mode after 20 unmeasured, wall times in
milliseconds, processor time per look from the process's own `utime` and
`stime` (ticks of 10 ms) over the 300:

| Run | Mode | Processes | Min | Median | Mean | p95 | Max | Processor ms a look |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | with | 1,426 | 52.422 | 58.230 | 61.682 | 77.662 | 92.727 | 61.533 |
| 1 | without | 0 | 0.184 | 0.192 | 0.202 | 0.246 | 0.311 | 0.167 |
| 2 | with | 1,392 | 52.084 | 55.006 | 56.864 | 68.979 | 74.873 | 57.167 |
| 2 | without | 0 | 0.184 | 0.194 | 0.197 | 0.211 | 0.353 | 0.167 |
| 3 | with | 1,372 | 50.791 | 52.526 | 53.331 | 58.505 | 68.563 | 53.600 |
| 3 | without | 0 | 0.181 | 0.192 | 0.196 | 0.238 | 0.351 | 0.167 |

## What it means

- The processes are the whole cost of a look: about 39 µs of processor
  time a process, five files each and the accounts; the machine's own
  files and the `/sys` checks are about 0.2 ms together.
- Reading them only for the table, every third second, takes the
  monitor's own processor time from about 5.5 % of a core to about 1.8 %
  on this machine, and the share the monitor shows of itself with it.
- A look for a table on a machine of many processes stays the heaviest
  thing the monitor does; a further saving -- a process's `stat` alone for
  the Active view, its other files only for processes shown -- would be a
  measured change of its own.

## How to rerun

Lay out the program above beside any checkout of the model, copy the
checkout's `rust-toolchain.toml` beside it, and run the commands of the
method. The number of processes is the machine's own; say it with the
results.

## Caveats

- The workstation ran other work; the processor time per look is the
  steadier number, the wall time's tail is the host's.
- `utime` and `stime` count in ticks of 10 ms, so a run's processor time
  is good to 10 ms over 300 looks, 0.03 ms a look.
