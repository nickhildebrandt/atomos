# 0455 -- atomos-node's OTLP requests coded: gzip against Zstandard

**Date:** 2026-12-27
**Question:** In which content coding, and at which level, does
atomos-node send its OTLP/HTTP requests -- the journal's logs and the
metrics -- so that they are small and cheap to make (D-20261227-0125-2,
roadmap M7.72)? How many bytes does each request come to raw, with gzip
-1 and -6 and with Zstandard -1, -3 and -6, and how much processor time
does each take per MiB?
**Answer:** **Zstandard at level 3.** It is smaller than gzip -6 on every
source -- 2 to 29 % smaller on the journal, 11 to 20 % on the metrics --
in an eighth to two thirds of gzip -6's processor time, under a third on
the journal: 0.59 to 1.92 ms a MiB against 4.77 to 6.98 ms. Zstandard -1
saves 13 to 40 % of -3's time for 0.9 to 3 % more bytes; -6 costs 2.7 to
3.9 times -3's time for 2.8 to 5.7 % fewer bytes, and none on the
smaller metrics. A catch-up request of a test gateway's journal (1 MiB of OTLP)
comes to about 20 KB (median ratio 52.8), a live one of a second's
entries to about a seventh of its size. The receivers atomos runs decode
`zstd` -- VictoriaMetrics v1.158.0, the floor decision 0278 pins, and
VictoriaLogs v1.40.0, the release decision 0371 names, read in their
source on 2026-12-27 (`lib/protoparser/protoparserutil/compress_reader.go`:
`zstd`, `snappy`, `gzip`, `deflate` and identity; VictoriaLogs v1.56.0 and
VictoriaMetrics v1.159.0 read before take the same), whereas Debian's
`victoria-metrics` 1.112.0, which decision 0122 named before decision
0278 and D-20261223-0206 left Debian's packages, takes gzip alone
(`app/vminsert/opentelemetry/request_handler.go`: `isGzipped`) -- so it
is what the project's own stores are sent, and the build refuses a
store's release that does not decode it (the `telemetry` module's
`STORES`);
a receiver outside the project's domain, which may be any receiver of
OTLP's, is sent gzip, the one coding the specification asks every
receiver to take.

**Not reproducible:** the two journals measured, exported from QA's gate
captures and packed into the program's `inputs/`, were kept neither in the
block's tree, which is gone, nor in the gates' captures, which hold no journal
export; the program is quoted whole below.

---

## Input and hardware

- **Journals:** no day of a real gateway's or workstation's journal was
  at hand -- the home router and the test laptop are not this block's,
  and a build VM's system journal is not readable by its users -- so two
  journals of atomos's own QEMU tests stand in, each exported by the
  harness as a test's evidence (systemd's Journal Export Format):
  - **gateway:** the machine `gateway` of QA's stage 2 gate
    `atomos-qa-7-gate-20261226T195605-1138926` (its captures'
    `consoles/7/3162832/broken/image.journal.export`), 43 minutes, 27 730
    entries shipped;
  - **files:** the machine `files` of QA's stage 2 gate
    `atomos-qa-10-gate-20261227T064712-360182` (its captures'
    `consoles/2/1904989-3/broken/image.journal.export`), 9 minutes, 8 557
    entries shipped.
  Each export was packed by `zstd -3` into the program's `inputs/`
  directory, beside its package, as the command names it; the block's
  copy of both is not kept in the repository.
  From each the harness's own lines (`SYSLOG_IDENTIFIER` `bash` and
  `atomos-testd`, 86 500 and 96 076) are left out, as no machine a person
  runs has them, and the rest is held to atomos-node's own selection
  (`atomos_node::selection::shipped`), which kept every one. A test
  machine's journal is denser in starts and checks than a day of one in
  use; what is compared here is the codings on the same requests, not a
  day's total.
- **Requests:** made by atomos-node's own code (`records::request`), as
  the shipper makes them, in two ways: **catch-up**, a shipper long
  behind, `MOST` (1000) entries a request, halved while one is larger
  than `LARGEST_REQUEST` (8 MiB); and **live**, a shipper that keeps up,
  each request the entries within `LINGER` (1 s) of its first.
- **Metrics:** a model of an hour of readings, one a minute, of a
  machine of 20 and of 150 units, four families of `io.systemd.Metrics`'
  each (processor time, memory, bytes read, restarts), each reading one
  request, made by atomos-node's `otlp::metrics` types.
- **Hardware:** the Azure build VM `atomos-build18`, 64 processors (the
  run's `vm:` line), Debian 13, Linux 6.12, Rust 1.101, release profile.
  Not quiet: a load of 85 on its 64 processors as the program began (its
  `MACHINE` line). Processor time is the process's own
  (`CLOCK_PROCESS_CPUTIME_ID`), the least of three codings of each
  request, so another process's load reaches it only through the shared
  caches and the clock's frequency; the ratios between codings are the
  figure to hold, not the milliseconds.
- **Coder:** atomos-archive-encoder, as atomos-http's table codes a body
  (`coding::encoded`): one encoder made, written and finished per
  request, over Debian's zlib and libzstd.

## The command

From the root of a checkout of the block's tree (the program's package
beside `crates/`, outside the workspace, its lock the workspace's), on the
build VM:

```text
nice -n 19 cargo run --release -q --manifest-path measure-otlpcompress/Cargo.toml -- \
  gateway=measure-otlpcompress/inputs/gateway.export.zst \
  files=measure-otlpcompress/inputs/files.export.zst
```

## The program

`measure-otlpcompress/Cargo.toml`:

```toml
[package]
name = "measure-otlpcompress"
version = "0.0.0"
edition = "2024"
publish = false

# A package of its own: outside the main workspace.
[workspace]

[dependencies]
atomos-archive-decoder = { path = "../crates/atomos-archive-decoder" }
atomos-archive-encoder = { path = "../crates/atomos-archive-encoder" }
atomos-node = { path = "../crates/atomos-node" }
atomos-syscall = { path = "../crates/atomos-syscall" }
atomos-syscall-process = { path = "../crates/atomos-syscall-process" }

[profile.release]
debug = false
```

`measure-otlpcompress/src/main.rs`:

```rust
//! Measurement: the size and the processor time of atomos-node's OTLP
//! requests -- its journal's logs and its metrics -- raw, and coded with
//! gzip -1 and -6 and Zstandard -1, -3 and -6, each by atomos-archive-encoder
//! as the shipper would code it: one encoder made, written and finished per
//! request.
//!
//! Usage: measure-otlpcompress <name>=<journal export, zstd-packed>...

use std::io::Write as _;

use atomos_archive_encoder::{Encoder, Encoding};
use atomos_node::journal::file::Entry;
use atomos_node::otlp::metrics::{Data, DataPoint, Metric, Number, Request, Resource};
use atomos_node::otlp::{Scope, Value};
use atomos_node::program::{LARGEST_REQUEST, LINGER, MOST};
use atomos_node::records::{self, Machine};
use atomos_syscall::time::{ClockId, clock_gettime};
use atomos_syscall_process::process::Pid;

/// The codings compared.
const CODINGS: [(&str, Encoding); 6] = [
    ("raw", Encoding::Plain),
    ("gzip-1", Encoding::Gzip(1)),
    ("gzip-6", Encoding::Gzip(6)),
    ("zstd-1", Encoding::Zstd(1)),
    ("zstd-3", Encoding::Zstd(3)),
    ("zstd-6", Encoding::Zstd(6)),
];

/// How often each request is coded; the least processor time counts.
const REPEATS: usize = 3;

/// The harness's own lines in a test machine's journal: none of a machine
/// a person runs.
const HARNESS: [&str; 2] = ["bash", "atomos-testd"];

fn main() {
    let cpu = |pid| clock_gettime(ClockId::ProcessCpuTime(pid)).expect("the clock");
    let own = atomos_syscall::process::getpid().expect("its ID");
    let _ = cpu(own);
    println!(
        "MACHINE {}",
        std::fs::read_to_string("/proc/loadavg").unwrap_or_default().trim()
    );
    for argument in std::env::args().skip(1) {
        let (name, path) = argument.split_once('=').expect("<name>=<path>");
        let packed = std::fs::read(path).expect("the input");
        let export = atomos_archive_decoder::decode(
            atomos_archive_decoder::Zstd,
            &packed,
            atomos_archive_decoder::Bounds {
                expanded_bytes: 1 << 30,
                memory_bytes: atomos_archive_decoder::PRESET_MEMORY,
            },
        )
        .expect("an export");
        let (entries, harness, kept_out) = read_export(&export);
        let span = entries
            .last()
            .zip(entries.first())
            .map_or(0, |(last, first)| (last.realtime - first.realtime) / 1_000_000);
        println!(
            "SOURCE {name}: {} entries shipped over {span} s ({harness} harness lines and \
             {kept_out} a person's left out)",
            entries.len()
        );
        let machine = Machine {
            name: name.to_owned(),
            id: "0123456789abcdef0123456789abcdef".to_owned(),
        };
        let caught_up = catch_up(&machine, &entries);
        report(name, "catch-up", &caught_up, own);
        let live = live(&machine, &entries);
        report(name, "live", &live, own);
    }
    for (units, name) in [(20, "metrics-20-units"), (150, "metrics-150-units")] {
        let readings = metrics(units, 60);
        report(name, "per-minute", &readings, own);
    }
}

/// The entries of a journal export (systemd's Journal Export Format), the
/// harness's and those the selection keeps on the machine left out: the
/// entries, and how many of each were left out.
fn read_export(export: &[u8]) -> (Vec<Entry>, usize, usize) {
    let mut entries = Vec::new();
    let (mut harness, mut kept_out) = (0, 0);
    let mut at = 0;
    let mut entry = blank();
    while at < export.len() {
        let end = export[at..]
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(export.len(), |end| at + end);
        let line = &export[at..end];
        at = end + 1;
        if line.is_empty() {
            let done = std::mem::replace(&mut entry, blank());
            if done.fields.is_empty() {
                continue;
            }
            let identifier = done.field("SYSLOG_IDENTIFIER").unwrap_or_default();
            if HARNESS.iter().any(|name| name.as_bytes() == identifier) {
                harness += 1;
            } else if atomos_node::selection::shipped(&done) {
                entries.push(done);
            } else {
                kept_out += 1;
            }
            continue;
        }
        let (name, value) = if let Some(equals) = line.iter().position(|byte| *byte == b'=') {
            (&line[..equals], line[equals + 1..].to_vec())
        } else {
            let length = u64::from_le_bytes(export[at..at + 8].try_into().expect("a length"));
            let length = usize::try_from(length).expect("a length");
            let value = export[at + 8..at + 8 + length].to_vec();
            at += 8 + length + 1;
            (line, value)
        };
        let name = String::from_utf8_lossy(name).into_owned();
        let number = || {
            String::from_utf8_lossy(&value)
                .parse::<u64>()
                .unwrap_or_default()
        };
        match name.as_str() {
            "__REALTIME_TIMESTAMP" => entry.realtime = number(),
            "__MONOTONIC_TIMESTAMP" => entry.monotonic = number(),
            "__SEQNUM" => entry.seqnum = number(),
            other if other.starts_with("__") => {}
            _ => entry.fields.push((name, value)),
        }
    }
    (entries, harness, kept_out)
}

fn blank() -> Entry {
    Entry {
        sequence: [7; 16],
        seqnum: 0,
        realtime: 0,
        monotonic: 0,
        boot_id: [9; 16],
        fields: Vec::new(),
        unread: Vec::new(),
    }
}

/// The requests of a shipper long behind: [`MOST`] entries each, halved
/// while the request is larger than [`LARGEST_REQUEST`].
fn catch_up(machine: &Machine, entries: &[Entry]) -> Vec<Vec<u8>> {
    let mut requests = Vec::new();
    let mut at = 0;
    while at < entries.len() {
        let mut most = MOST.min(entries.len() - at);
        loop {
            let request = records::request(machine, &entries[at..at + most]);
            if request.written_len() <= LARGEST_REQUEST || most == 1 {
                requests.push(request.written());
                break;
            }
            most /= 2;
        }
        at += most;
    }
    requests
}

/// The requests of a shipper that keeps up: a round begins at the first
/// new entry and takes what came within [`LINGER`] of it, [`MOST`] at most.
fn live(machine: &Machine, entries: &[Entry]) -> Vec<Vec<u8>> {
    let linger = u64::try_from(LINGER.as_micros()).expect("micros");
    let mut requests = Vec::new();
    let mut at = 0;
    while at < entries.len() {
        let until = entries[at].realtime + linger;
        let mut end = at + 1;
        while end < entries.len() && end - at < MOST && entries[end].realtime <= until {
            end += 1;
        }
        requests.push(records::request(machine, &entries[at..end]).written());
        at = end;
    }
    requests
}

/// An hour of readings, one a minute, of a machine with `units` units: a
/// model of what a provider of `io.systemd.Metrics` says of each unit --
/// its processor time, memory, bytes read and written, and restarts -- and
/// atomos-node's own family, each reading one request.
fn metrics(units: usize, readings: usize) -> Vec<Vec<u8>> {
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let names: Vec<String> = (0..units)
        .map(|unit| format!("unit-number-{unit:03}.service"))
        .collect();
    let mut counters = vec![[0_i64; 4]; units];
    let start = 1_798_312_550_000_000_000_u64;
    (0..readings)
        .map(|reading| {
            let now = start + reading as u64 * 60_000_000_000;
            for counter in &mut counters {
                counter[0] += i64::try_from(next() % 3_000_000_000).expect("small");
                counter[1] = 20_000_000 + i64::try_from(next() % 4_000_000).expect("small");
                counter[2] += i64::try_from(next() % 100_000).expect("small");
                counter[3] += i64::from(next() % 1000 == 0);
            }
            let family = |name: &str, unit: &str, which: usize, sum: bool| Metric {
                name: format!("io.systemd.unit.{name}"),
                description: format!("The unit's {name}."),
                unit: unit.to_owned(),
                data: {
                    let points = names
                        .iter()
                        .zip(&counters)
                        .map(|(object, counter)| DataPoint {
                            attributes: vec![(
                                "object".to_owned(),
                                Value::String(object.clone()),
                            )],
                            time_unix_nano: now,
                            value: Number::Int(counter[which]),
                        })
                        .collect();
                    if sum {
                        Data::Sum {
                            monotonic: true,
                            data_points: points,
                        }
                    } else {
                        Data::Gauge(points)
                    }
                },
                metadata: vec![(
                    "io.systemd.metrics.type".to_owned(),
                    Value::String(if sum { "counter" } else { "gauge" }.to_owned()),
                )],
            };
            Request {
                resources: vec![Resource {
                    attributes: vec![(
                        "service.name".to_owned(),
                        Value::String("io.systemd.Manager".to_owned()),
                    )],
                    scope: Scope {
                        name: "atomos-node".to_owned(),
                        version: "0.1.0".to_owned(),
                    },
                    metrics: vec![
                        family("cpu_usage", "ns", 0, true),
                        family("memory_current", "By", 1, false),
                        family("io_read_bytes", "By", 2, true),
                        family("restarts", "1", 3, true),
                    ],
                }],
            }
            .written()
        })
        .collect()
}

/// The figures of `requests` for each coding.
fn report(source: &str, mode: &str, requests: &[Vec<u8>], own: Pid) {
    let raw: usize = requests.iter().map(Vec::len).sum();
    let mut sizes: Vec<usize> = requests.iter().map(Vec::len).collect();
    sizes.sort_unstable();
    let median = sizes.get(sizes.len() / 2).copied().unwrap_or(0);
    println!(
        "{source} {mode}: {} requests, {raw} bytes raw, median request {median} bytes, \
         largest {}",
        requests.len(),
        sizes.last().copied().unwrap_or(0)
    );
    for (name, encoding) in CODINGS {
        let mut coded = 0;
        let mut nanos = 0_u128;
        let mut ratios = Vec::new();
        for request in requests {
            let mut best = u128::MAX;
            let mut size = 0;
            for _ in 0..REPEATS {
                let before = clock_gettime(ClockId::ProcessCpuTime(own)).expect("the clock");
                let mut encoder = Encoder::new(encoding, Vec::new()).expect("an encoder");
                encoder.write_all(request).expect("written");
                let out = encoder.finish().expect("finished");
                let after = clock_gettime(ClockId::ProcessCpuTime(own)).expect("the clock");
                best = best.min(span(before, after));
                size = out.len();
            }
            coded += size;
            nanos += best;
            ratios.push(request.len() as f64 / size.max(1) as f64);
        }
        ratios.sort_by(f64::total_cmp);
        let mib = raw as f64 / f64::from(1 << 20);
        println!(
            "  {name:7} {coded:>11} bytes  ratio {:6.2}  median ratio {:6.2}  cpu {:9.3} ms  \
             {:8.3} ms/MiB",
            raw as f64 / coded.max(1) as f64,
            ratios.get(ratios.len() / 2).copied().unwrap_or(0.0),
            nanos as f64 / 1e6,
            nanos as f64 / 1e6 / mib
        );
    }
}

fn span(before: atomos_syscall::time::Timespec, after: atomos_syscall::time::Timespec) -> u128 {
    let nanos = |time: atomos_syscall::time::Timespec| {
        u128::try_from(time.tv_sec).unwrap_or(0) * 1_000_000_000
            + u128::try_from(time.tv_nsec).unwrap_or(0)
    };
    nanos(after).saturating_sub(nanos(before))
}
```

## The raw numbers

Each row: the bytes of every request together, raw over coded (`ratio`),
the median of each request's own ratio, the processor time of every
request's coding together, and that per MiB of raw requests. `raw` is
the copy through the encoder's plain stream.

```text
MACHINE 84.91 76.60 82.12 67/11923 6247
SOURCE gateway: 27730 entries shipped over 2561 s (86500 harness lines and 0 a person's left out)
gateway catch-up: 28 requests, 27529927 bytes raw, median request 1050979 bytes, largest 1072637
  raw        27529927 bytes  ratio   1.00  median ratio   1.00  cpu     0.591 ms     0.023 ms/MiB
  gzip-1      1550210 bytes  ratio  17.76  median ratio  22.85  cpu    63.643 ms     2.424 ms/MiB
  gzip-6      1061845 bytes  ratio  25.93  median ratio  35.35  cpu   132.005 ms     5.028 ms/MiB
  zstd-1       771483 bytes  ratio  35.68  median ratio  51.36  cpu    13.373 ms     0.509 ms/MiB
  zstd-3       749042 bytes  ratio  36.75  median ratio  52.80  cpu    15.398 ms     0.586 ms/MiB
  zstd-6       707946 bytes  ratio  38.89  median ratio  55.37  cpu    57.336 ms     2.184 ms/MiB
gateway live: 652 requests, 27599701 bytes raw, median request 13944 bytes, largest 305468
  raw        27599701 bytes  ratio   1.00  median ratio   1.00  cpu     0.994 ms     0.038 ms/MiB
  gzip-1      2133165 bytes  ratio  12.94  median ratio   6.31  cpu    60.244 ms     2.289 ms/MiB
  gzip-6      1758523 bytes  ratio  15.69  median ratio   6.79  cpu   125.545 ms     4.770 ms/MiB
  zstd-1      1621912 bytes  ratio  17.02  median ratio   6.57  cpu    17.324 ms     0.658 ms/MiB
  zstd-3      1577099 bytes  ratio  17.50  median ratio   6.73  cpu    26.954 ms     1.024 ms/MiB
  zstd-6      1529831 bytes  ratio  18.04  median ratio   6.94  cpu    84.619 ms     3.215 ms/MiB
SOURCE files: 8557 entries shipped over 536 s (96076 harness lines and 0 a person's left out)
files catch-up: 9 requests, 6268710 bytes raw, median request 686979 bytes, largest 971301
  raw         6268710 bytes  ratio   1.00  median ratio   1.00  cpu     0.140 ms     0.023 ms/MiB
  gzip-1       561667 bytes  ratio  11.16  median ratio  11.37  cpu    19.447 ms     3.253 ms/MiB
  gzip-6       442012 bytes  ratio  14.18  median ratio  15.24  cpu    41.738 ms     6.982 ms/MiB
  zstd-1       363164 bytes  ratio  17.26  median ratio  17.43  cpu     4.710 ms     0.788 ms/MiB
  zstd-3       359939 bytes  ratio  17.42  median ratio  17.67  cpu     5.472 ms     0.915 ms/MiB
  zstd-6       339501 bytes  ratio  18.46  median ratio  18.82  cpu    21.325 ms     3.567 ms/MiB
files live: 297 requests, 6300311 bytes raw, median request 12677 bytes, largest 513543
  raw         6300311 bytes  ratio   1.00  median ratio   1.00  cpu     0.400 ms     0.067 ms/MiB
  gzip-1       857429 bytes  ratio   7.35  median ratio   6.48  cpu    19.014 ms     3.165 ms/MiB
  gzip-6       785607 bytes  ratio   8.02  median ratio   6.97  cpu    39.159 ms     6.517 ms/MiB
  zstd-1       784080 bytes  ratio   8.04  median ratio   6.75  cpu     7.056 ms     1.174 ms/MiB
  zstd-3       767121 bytes  ratio   8.21  median ratio   6.89  cpu    11.512 ms     1.916 ms/MiB
  zstd-6       743624 bytes  ratio   8.47  median ratio   7.12  cpu    37.322 ms     6.212 ms/MiB
metrics-20-units per-minute: 60 requests, 302700 bytes raw, median request 5045 bytes, largest 5045
  raw          302700 bytes  ratio   1.00  median ratio   1.00  cpu     0.065 ms     0.225 ms/MiB
  gzip-1        53860 bytes  ratio   5.62  median ratio   5.62  cpu     1.315 ms     4.554 ms/MiB
  gzip-6        51767 bytes  ratio   5.85  median ratio   5.85  cpu     2.129 ms     7.374 ms/MiB
  zstd-1        46879 bytes  ratio   6.46  median ratio   6.44  cpu     0.814 ms     2.818 ms/MiB
  zstd-3        46076 bytes  ratio   6.57  median ratio   6.56  cpu     1.353 ms     4.687 ms/MiB
  zstd-6        46113 bytes  ratio   6.56  median ratio   6.55  cpu     3.675 ms    12.731 ms/MiB
metrics-150-units per-minute: 60 requests, 2081220 bytes raw, median request 34687 bytes, largest 34687
  raw         2081220 bytes  ratio   1.00  median ratio   1.00  cpu     0.093 ms     0.047 ms/MiB
  gzip-1       262694 bytes  ratio   7.92  median ratio   7.92  cpu     4.578 ms     2.307 ms/MiB
  gzip-6       250951 bytes  ratio   8.29  median ratio   8.27  cpu    12.888 ms     6.493 ms/MiB
  zstd-1       203438 bytes  ratio  10.23  median ratio  10.19  cpu     2.322 ms     1.170 ms/MiB
  zstd-3       200629 bytes  ratio  10.37  median ratio  10.36  cpu     3.185 ms     1.605 ms/MiB
  zstd-6       195080 bytes  ratio  10.67  median ratio  10.64  cpu    10.826 ms     5.455 ms/MiB
```

## The conclusion

- **Zstandard -3 is sent** to the project's own stores
  (`atomos_node::settings::Settings::coding`, coded by
  `atomos_http::coding`'s codec `Zstd`, level 3): against gzip -6, the
  catch-up requests of the gateway come to 749 042 bytes against
  1 061 845 (29 % fewer) in 15.4 ms against 132.0 ms; the live ones to
  1 577 099 against 1 758 523 (10 % fewer) in 27.0 ms against 125.5 ms;
  the metrics of 150 units to 200 629 against 250 951 (20 % fewer) in
  3.2 ms against 12.9 ms. A receiver outside the project's domain is
  sent gzip, at level 6 (`Settings::coding`).
- **Level 3, not 1 or 6:** -1 saves 13 to 40 % of -3's time for 0.9 to
  3 % more bytes; -6 costs 2.7 to 3.9 times -3's time for 2.8 to 5.7 %
  fewer bytes, and on the metrics of 20 units none (37 bytes more).
- **What it costs the machine:** the gateway's 43 minutes of journal, sent
  live, took 27 ms of processor time to code; a request's encoder holds
  libzstd's context of level 3 (a window of 2 MiB at most, within RFC
  9659's 8 MB) and its output -- the request's size at most where it
  compresses, a few bytes a block more where it does not, in a buffer
  sized once to the most any method writes
  (`atomos_archive_encoder::longest`) -- beside the 8 MiB request the
  shipper's memory budget already holds. Measured again (2026-12-27, the
  review's finding 3, on atomos-build3): a request of noise at the 8 MiB
  bound, coded through the shipper's HTTPS receiver in a process of its
  own, holds 12.0 MiB beside it in Zstandard and 8.6 MiB in gzip, which
  `atomos_node::program::CODED`, 16 MiB, now counts in the budget
  (`MEMORY`, 352 MiB); the largest rounds peaked at 183 to 274 MiB in the
  same run. The program here codes through `Encoder::new` into an empty
  buffer, which writes the same stream as the shipped path
  (`atomos_archive_encoder::compressed`, whose test holds the two equal).
- **Not measured:** a day of a real gateway's and workstation's journal.
  A test machine's journal is what was at hand; the codings' order and
  their ratios to each other are what this measurement settles, and a
  day of the test laptop and of a gateway is roadmap M7.100.

## Appendix: the send path's budget and the shipping test's bytes (2026-12-30)

**The question** (the coordinator's condition for the coded requests'
cost): coding raised the instructions of the whole test program
`atomos-node --test shipped the_journal_reaches_the_receiver_and_nothing_is_lost_while_it_is_away`,
counted by callgrind, from 351.45 M to 357.79 M (+1.8 %). What bytes
does that test's coding save, and what does the send path cost on one
batch, held by a budget from here on?

**The bytes.** Every request body the test's receiver answered, printed
by a line added for the measurement alone (never committed), each raw
as the shipper wrote it and as the settings' coding for the project's
own receiver sends it, Zstandard at level 3 (gzip at level 6 beside it):

| Request | Answered | Records | Raw | Zstandard -3 | gzip -6 |
|---|---|---|---|---|---|
| the archived file | 200 | 8 | 9 303 | 1 384 | 1 360 |
| the unsealed and the wide file | 503 | 8 | 6 037 | 1 288 | 1 267 |
| the same again | 200 | 8 | 6 037 | 1 288 | 1 267 |
| **total** | | 24 | 21 377 | 3 960 | 3 894 |
| **median** | | | 6 037 | 1 288 | 1 267 |

The two rounds while the receiver was away coded their request too
-- the coding comes before the connection -- and reached no receiver.
Each request is 79 to 85 % smaller coded: no small saving, even at a
third of a live batch's median (13 944 bytes, above). At these sizes
gzip -6 is 1.6 % smaller than Zstandard -3, the reverse of the larger
requests above; the bytes are a few dozen a request.

**The budget.** `atomos-node`'s test
`a_batch_is_made_a_request_and_coded_within_its_budget`
(`tests/shipped.rs`, row `absolute-node-send-path` of `ci/budgets.tsv`)
counts the processor time of the send path's own work on a batch, the
network left out: the entries made a request (`records::request`), its
size held to `LARGEST_REQUEST`, written in protocol buffers, and coded
by `atomos_http::coding::encoded` at `shipping::ZSTANDARD` -- what
`Shipper::round` and `Https::sent` do before the connection. The batch
is the test journal's three files, 16 entries, a request of 15 232
bytes coded to 1 730 (gzip -6: 1 751), near a live batch's median. A
run first took the median of 60 batches; the table's bounds are written
in thousandths of a second, so a run is now 100 batches one after
another on one thread, and the least of nine runs alone on their core
is the figure. Each line a run of the test, on a shared build VM of 64
processors:

| Build | Each run counted | VM, load | The least, each test |
|---|---|---|---|
| test, as the budgets stage builds it | the median of 60 batches | atomos-build17, 103 to 130 | 142.0, 143.3, 143.6, 146.3, 148.6 µs a batch |
| release | the median of 60 batches | atomos-build17, 103 to 130 | 49.9, 50.2, 50.5, 51.5, 52.1 µs a batch |
| test | 100 batches | atomos-build12, 64 to 82 | 16.92, 16.71 ms alone; 17.26, 17.62, 19.33 ms of every run, too few alone; 24.16 ms of every run, not judged |
| release | 100 batches | atomos-build12, 64 to 82 | 5.53, 5.57, 5.51 ms |

Two of the release runs on atomos-build17 had fewer than nine runs
alone and were judged on every run. The two ways read a seventh apart
in a test build, one batch's median 0.145 ms against a hundred's 0.168
ms a batch: a hundred batches count every batch, not their middle, and
the two VMs' processors were not asked; which of the two it is, is not
told apart here. The bound is 18 ms: the next whole millisecond but one
above atomos-build12's runs alone, so that the machine reserved for the
budgets, whose processor was not measured here, judges a rise of the
send path rather than its own speed. A shipped build makes and codes such a batch in about 55 µs of
processor time; the about 12 KB it saves at a live batch's ratio
(6.73, above) are about a millisecond of a 100 Mbit/s link.
