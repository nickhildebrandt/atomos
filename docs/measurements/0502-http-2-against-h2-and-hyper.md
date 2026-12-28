# 0502 -- HTTP/2: atomos-http against h2 and hyper

**Date:** 2026-12-28
**Question:** Is the HTTP/2 that `atomos-http` adopted from h2 0.4.21
(decision 0436) at least as good as that original, unchanged, and as
hyper 1.13.1's HTTP/2 (which runs on the same h2), in each of the four
figures the owner named: throughput, the processor's time per request,
memory per connection, and allocations -- as the brief 03-http2 asks,
"not slower in any of them"?
**Answer:** **Ahead of both on every figure of every case, in both
runs.** A whole exchange (both sides, one process, one thread) takes 2.7
to 16.0 microseconds against h2's 6.5 to 37.4 and hyper's 9.0 to 40.3:
1.6 to 2.4 times h2's speed, 1.9 to 3.3 times hyper's. The 256 KiB
response streams at 16.4 and 17.1 GB/s against h2's 7.0 and hyper's 6.5
to 6.6. An idle connection holds 1,675 bytes on a server and 1,645 on a
client, against h2's 31,928 and 31,960 and hyper's 32,440 and 40,072. A
message allocates 26 times (15 for the upload) against h2's 23 to 83 and
hyper's 28 to 87; the handshake 8 against 28 and 37. The first build
allocated more than h2 on three cases (50 against 35 on the small
`GET`); what made it fewer is in decision 0436.

---

## Input and hardware

- **Exchanges:** four, each request and response written by the program
  and read back whole by all three implementations and by the four cross
  pairs (an atomos server with an h2 or hyper client and the reverse)
  before a figure is taken: the same method, path, authority, status,
  fields and content out of each.
  - `a.get-1k`: a browser's `GET` of ten fields; a `200` of four fields
    and 1 KiB;
  - `b.post-16k`: a `POST` of three fields and 16 KiB; a `204`;
  - `c.get-256k`: a `GET`; a `200` of 256 KiB, the throughput case;
  - `d.get-1k-x16`: sixteen of `a` at once on the connection.
- **Settings, alike for all three:** a field table of 4,096 bytes, frames
  of 16,384, a stream's window 256 KiB, the connection's 1 MiB, 100
  streams, field lists of 64 KiB.
- **Hardware:** the Azure build VMs `atomos-build8` (run 1) and
  `atomos-build18` (run 2): AMD EPYC 9V45, 64 processors, Debian 13, Linux
  6.12, Rust 1.101; neither quiet (loads 54 and 167 to 223 on 64
  processors, each run's `MACHINE` line). The comparison holds at both
  loads; the nanoseconds are a loaded machine's and no reference. Counts
  of allocations and bytes are exact and the same in both runs.
- **Before:** h2 0.4.21 from crates.io, unchanged, driven as its
  documentation drives it; hyper 1.13.1's `http2` client and server. Both
  run on Tokio 1.55's current-thread runtime over an in-memory
  `tokio::io::duplex`, whose cost their figures include, as in 0443.
  **After:** `atomos-http`'s `http2::Client` and `http2::Server` as the
  block http2 adopted them, two machines whose transmitted bytes are
  handed to the other's `receive`, a copy as the duplex copies.

## The method

0443's, for HTTP/2. A whole-exchange row is one message's whole
exchange: the client's request built and sent with its content, the
server's reading of both, the response built and sent, the client's
reading of it and its content -- both sides of one implementation in one
thread, on one connection kept for every round of the case. Every
received byte of content is compared with the content expected, alike
for all three; the program copies nothing out. All of it runs on one
thread, so the time per message is the processor's time per request.
Each implementation's round size `n` is calibrated to about 60 ms and
warmed up; then fifteen rounds of each, interleaved, so that a drift of
the machine's load falls on all alike. Time: the median of the fifteen
rounds' times per message. Allocations: a counting `GlobalAlloc` around
the system's allocator, the count and bytes per message (medians).
Throughput: the response's content over the median time (case `c`).
Memory per connection: the bytes held, on the heap and inline in the
connection's own value, by one side after its handshake, its peer
scripted, with nothing open. The handshake row: a client and a server
made and their prefaces and settings exchanged. Release profile, `debug
= false`. The program's diagnostic mode (`MEASURE_SITES=1`, off in both
runs) counts each allocation to the phase it falls in; it found where
the first build allocated.

## The program

A package of its own, outside the workspace, for 0443's reasons: an
allocator that counts is `unsafe`, and h2 and hyper need Tokio, which
`deny.toml` keeps out of atomos's graph. To run it again, lay it beside
the tree's `crates/`:

```text
measure-http2/Cargo.toml
measure-http2/src/main.rs
```

and run it on a build VM (it is a measurement: never on the
workstation):

```text
~/tcc/atomos-coordination/vm-run.sh <worktree> -- cargo run --release --manifest-path measure-http2/Cargo.toml
```

Delete the directory after: it is no file of the tree. The lock both
runs resolved holds h2 0.4.21, hyper 1.13.1, Tokio 1.55.0, `bytes`
1.12.2, `http` 1.6.0 and `http-body-util` 0.1.5.

```toml
[package]
name = "measure-http2"
version = "0.0.0"
edition = "2024"
publish = false

# A package of its own: outside the main workspace. Run from a copy at
# the repository's root (measure-http2/), so that ../crates/atomos-http is
# the tree under measurement.
[workspace]

[dependencies]
atomos-http = { path = "../crates/atomos-http" }
# As published: the original atomos-http's HTTP/2 was adopted from. hyper's
# own HTTP/2 runs on this same h2 (the pin holds it to 0.4.21 there too).
h2 = "=0.4.21"
hyper = { version = "=1.13.1", features = ["server", "client", "http2"] }
tokio = { version = "=1.55.0", features = ["rt", "io-util", "macros"] }
http-body-util = "=0.1.5"
bytes = "=1.12.2"
http = "1"

[profile.release]
debug = false
```

```rust
//! Measurement 0502: time, allocations and memory of
//! HTTP/2 for atomos-http's connection without input or output (adopted
//! from h2 0.4.21, decision 0436), h2 0.4.21 as published, and hyper
//! 1.13.1's HTTP/2 (which runs on that same h2).
//!
//! Model: docs/measurements/0443 (HTTP/1.1 against ureq-proto and hyper):
//! a counting allocator, calibrated rounds, 15 rounds interleaved, medians.
//!
//! A whole-exchange row is one message's whole exchange: the client's
//! request built and sent (its content too), the server's reading it and
//! its content, the response built and sent, the client's reading it and
//! its content -- both sides of one implementation in one process, on one
//! connection kept for every round of the case. h2 and hyper run on
//! Tokio's current-thread runtime over tokio::io::duplex (its cost
//! included, as 0443 says); atomos-http's two machines are shuttled in
//! memory, each side's transmit given to the other's receive, which copies
//! as a duplex copies. Every received byte of content is held to the
//! expected content by a memcmp, alike for all three; nothing is copied
//! out by the harness.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::convert::Infallible;
use std::future::Future;
use std::hint::black_box;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use atomos_http::http2::{
    Client, Content as Sending, Event, Limits as H2Limits, Server, StreamId,
};
use atomos_http::{Request, RequestLine, Response, Scheme, StatusLine};
use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, SizeHint};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, ReadHalf, WriteHalf,
};
use tokio::task::{JoinHandle, LocalSet};

// ------------------------------------------------------------------ counting

struct Counting;

static ALLOCS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);
/// Bytes held now: allocated less freed (a reallocation counts its
/// difference).
static LIVE: AtomicI64 = AtomicI64::new(0);
/// Blocks held now.
static LIVE_BLOCKS: AtomicI64 = AtomicI64::new(0);

// The diagnostic mode (MEASURE_SITES=1): each allocation counted to the
// phase the thread is in, and, within a window, its backtrace kept. The
// backtrace's own allocations, and the keeping's, are not noted: a
// thread-local flag says the thread is inside the hook.

/// Whether phases are entered at all (the mode); off, a phase guard is one
/// relaxed load.
static INSTRUMENT: AtomicBool = AtomicBool::new(false);
/// Whether allocations are counted to phases now (a window).
static COUNTING: AtomicBool = AtomicBool::new(false);
/// Whether backtraces are taken now (a window).
static SITES_ON: AtomicBool = AtomicBool::new(false);

const PHASES: usize = 17;
static PHASE_ALLOCS: [AtomicU64; PHASES] = [const { AtomicU64::new(0) }; PHASES];
static PHASE_BYTES: [AtomicU64; PHASES] = [const { AtomicU64::new(0) }; PHASES];

const P_OTHER: u8 = 0;
const P_CLIENT_BUILD: u8 = 1;
const P_CLIENT_REQUEST: u8 = 2;
const P_SERVER_RECEIVE: u8 = 3;
const P_SERVER_BUILD: u8 = 4;
const P_SERVER_RESPOND: u8 = 5;
const P_CLIENT_RECEIVE: u8 = 6;
const P_TRANSMIT: u8 = 7;
const P_H2_CLIENT_BUILD: u8 = 8;
const P_H2_CLIENT_SEND: u8 = 9;
const P_H2_CLIENT_AWAIT: u8 = 10;
const P_H2_CLIENT_CONN: u8 = 11;
const P_H2_SERVER_CONN: u8 = 12;
const P_H2_SERVER_BUILD: u8 = 13;
const P_H2_SERVER_RESPOND: u8 = 14;
const P_H2_SPAWN: u8 = 15;
const P_H2_SERVER_BODY: u8 = 16;

const PHASE_NAMES: [&str; PHASES] = [
    "other (harness, runtime)",
    "client builds Request (harness)",
    "client.request()+send()",
    "server receive+event+consume",
    "server builds Response (harness)",
    "server respond()+send()",
    "client receive+event+consume",
    "transmit + shuttle",
    "h2 client builds http::Request",
    "h2 send_request()+send_data()",
    "h2 client future: awaits response, body",
    "h2 client connection task",
    "h2 server accept loop (connection)",
    "h2 server builds http::Response",
    "h2 send_response()+send_data()",
    "h2 spawn of a request-body task",
    "h2 server request-body task",
];

struct Site {
    phase: u8,
    size: usize,
    realloc: bool,
    trace: std::backtrace::Backtrace,
}

thread_local! {
    static CURRENT_PHASE: Cell<u8> = const { Cell::new(0) };
    static IN_HOOK: Cell<bool> = const { Cell::new(false) };
    static SITES: RefCell<Vec<Site>> = const { RefCell::new(Vec::new()) };
}

/// An allocation of `size` noted, in the diagnostic mode's windows only.
#[inline]
fn noted(size: usize, realloc: bool) {
    if !COUNTING.load(Ordering::Relaxed) {
        return;
    }
    if IN_HOOK.try_with(Cell::get).unwrap_or(true) {
        return;
    }
    let phase = CURRENT_PHASE.try_with(Cell::get).unwrap_or(P_OTHER);
    PHASE_ALLOCS[phase as usize].fetch_add(1, Ordering::Relaxed);
    PHASE_BYTES[phase as usize].fetch_add(size as u64, Ordering::Relaxed);
    if SITES_ON.load(Ordering::Relaxed) {
        IN_HOOK.with(|inside| inside.set(true));
        let trace = std::backtrace::Backtrace::force_capture();
        let _ = SITES.try_with(|sites| {
            sites.borrow_mut().push(Site {
                phase,
                size,
                realloc,
                trace,
            })
        });
        IN_HOOK.with(|inside| inside.set(false));
    }
}

/// The thread in `phase` until dropped, the phase before restored.
struct PhaseGuard(Option<u8>);

impl PhaseGuard {
    #[inline]
    fn enter(phase: u8) -> Self {
        if INSTRUMENT.load(Ordering::Relaxed) {
            PhaseGuard(Some(CURRENT_PHASE.with(|current| current.replace(phase))))
        } else {
            PhaseGuard(None)
        }
    }
}

impl Drop for PhaseGuard {
    #[inline]
    fn drop(&mut self) {
        if let Some(before) = self.0 {
            CURRENT_PHASE.with(|current| current.set(before));
        }
    }
}

fn instrumented() -> bool {
    INSTRUMENT.load(Ordering::Relaxed)
}

/// A future polled in `phase`: a task's allocations counted to it.
struct Phased<F> {
    phase: u8,
    inner: F,
}

impl<F: Future> Future for Phased<F> {
    type Output = F::Output;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        // SAFETY: `inner` is never moved out of the pinned wrapper.
        let this = unsafe { self.get_unchecked_mut() };
        let _phase = PhaseGuard::enter(this.phase);
        unsafe { Pin::new_unchecked(&mut this.inner) }.poll(cx)
    }
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        LIVE.fetch_add(layout.size() as i64, Ordering::Relaxed);
        LIVE_BLOCKS.fetch_add(1, Ordering::Relaxed);
        noted(layout.size(), false);
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        LIVE.fetch_add(layout.size() as i64, Ordering::Relaxed);
        LIVE_BLOCKS.fetch_add(1, Ordering::Relaxed);
        noted(layout.size(), false);
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size() as i64, Ordering::Relaxed);
        LIVE_BLOCKS.fetch_sub(1, Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(new_size as u64, Ordering::Relaxed);
        noted(new_size, true);
        let moved = unsafe { System.realloc(ptr, layout, new_size) };
        if !moved.is_null() {
            LIVE.fetch_add(new_size as i64 - layout.size() as i64, Ordering::Relaxed);
        }
        moved
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn counters() -> (u64, u64) {
    (ALLOCS.load(Ordering::Relaxed), BYTES.load(Ordering::Relaxed))
}

fn live() -> (i64, i64) {
    (LIVE.load(Ordering::Relaxed), LIVE_BLOCKS.load(Ordering::Relaxed))
}

// ------------------------------------------------------------------ watchdog

/// Every wait has a deadline: a current-thread runtime with nothing to
/// wake it parks for ever, so a thread ends the run where no round or step
/// has finished for two minutes.
static PROGRESS: AtomicU64 = AtomicU64::new(0);
static PHASE: Mutex<&'static str> = Mutex::new("start");

fn progress() {
    PROGRESS.fetch_add(1, Ordering::Relaxed);
}

fn phase(name: &'static str) {
    *PHASE.lock().expect("phase") = name;
    progress();
}

fn watchdog() {
    std::thread::spawn(|| {
        let mut last = u64::MAX;
        loop {
            std::thread::sleep(Duration::from_secs(120));
            let now = PROGRESS.load(Ordering::Relaxed);
            if now == last {
                let phase = *PHASE.lock().expect("phase");
                println!("STALL | no progress in 120 s | phase {phase}");
                eprintln!("STALL | no progress in 120 s | phase {phase}");
                std::process::exit(3);
            }
            last = now;
        }
    });
}

// ------------------------------------------------------------------ harness

const ROUNDS: usize = 15;
const ROUND_TARGET: Duration = Duration::from_millis(60);

#[derive(Clone, Copy)]
struct Figure {
    ns: f64,
    ns_min: f64,
    ns_max: f64,
    allocs: f64,
    bytes: f64,
    per_round: usize,
}

fn median(values: &mut [f64]) -> f64 {
    values.sort_by(|a, b| a.partial_cmp(b).expect("no NaN"));
    values[values.len() / 2]
}

/// Units per round for `round`, so that a round lasts ~ROUND_TARGET; the
/// calibration warms it up.
fn calibrate(round: &mut dyn FnMut(usize)) -> usize {
    let mut n = 16;
    loop {
        let start = Instant::now();
        round(n);
        let took = start.elapsed();
        progress();
        if took >= ROUND_TARGET / 8 || n >= 4_000_000 {
            let per = took.as_nanos() as f64 / n as f64;
            return ((ROUND_TARGET.as_nanos() as f64 / per.max(1.0)) as usize).clamp(20, 4_000_000);
        }
        n *= 4;
    }
}

/// Each `round(n)` performs n units. Calibrated and warmed up, then ROUNDS
/// rounds with the competitors' rounds interleaved (A B C A B C ...), so
/// that the VM's load drift falls on each alike; median ns and allocations
/// per unit.
fn measure_many(rounds: &mut [&mut dyn FnMut(usize)]) -> Vec<Figure> {
    let sizes: Vec<usize> = rounds.iter_mut().map(|round| calibrate(*round)).collect();
    for (round, &n) in rounds.iter_mut().zip(&sizes) {
        round(n);
    }
    let k = rounds.len();
    let mut ns = vec![Vec::with_capacity(ROUNDS); k];
    let mut allocs = vec![Vec::with_capacity(ROUNDS); k];
    let mut bytes = vec![Vec::with_capacity(ROUNDS); k];
    for _ in 0..ROUNDS {
        for (index, round) in rounds.iter_mut().enumerate() {
            let n = sizes[index];
            let (a0, b0) = counters();
            let start = Instant::now();
            round(n);
            let took = start.elapsed();
            let (a1, b1) = counters();
            ns[index].push(took.as_nanos() as f64 / n as f64);
            allocs[index].push((a1 - a0) as f64 / n as f64);
            bytes[index].push((b1 - b0) as f64 / n as f64);
            progress();
        }
    }
    (0..k)
        .map(|index| {
            let ns_min = ns[index].iter().copied().fold(f64::MAX, f64::min);
            let ns_max = ns[index].iter().copied().fold(0.0, f64::max);
            Figure {
                ns: median(&mut ns[index]),
                ns_min,
                ns_max,
                allocs: median(&mut allocs[index]),
                bytes: median(&mut bytes[index]),
                per_round: sizes[index],
            }
        })
        .collect()
}

fn measure(mut round: impl FnMut(usize)) -> Figure {
    measure_many(&mut [&mut round])[0]
}

/// One row: the figures per unit divided by `per` (the messages a unit
/// holds), `wire` the bytes both ways per message.
fn report(case: &str, side: &str, implementation: &str, wire: f64, figure: Figure, per: usize, extra: &str) {
    let per = per as f64;
    println!(
        "ROW | {case:<12} | {side:<10} | {implementation:<6} | {:>10.1} ns | {:>7.2} allocs | {:>9.0} B alloc | wire {:>7.0} B | spread {:.1}..{:.1} | n={}{extra}",
        figure.ns / per,
        figure.allocs / per,
        figure.bytes / per,
        wire,
        figure.ns_min / per,
        figure.ns_max / per,
        figure.per_round
    );
}

// ------------------------------------------------------------------ settings

// The settings every implementation announces: atomos-http's
// Limits::STANDARD, and h2's and hyper's builders set to them.
//
//                   atomos STANDARD   h2 0.4.21 default   hyper 1.13.1 default
// header table      4096              4096                (h2's)
// max frame         16384             16384               16384
// stream window     256 KiB           65,535              1 MiB srv / 2 MiB cli
// connection win.   1 MiB             65,535              1 MiB srv / 5 MiB cli
// streams at once   100               none                200 srv / none cli
// field list        64 KiB            16 MiB              16 KiB
//
// Left as they are, apart: Limits::STANDARD's `requests` (1,000 streams a
// connection's life, nginx's keepalive_requests) is lifted here, since
// neither h2 nor hyper has it and the kept connection carries every round;
// the counted limits a span (resets, PING, SETTINGS, frames that carry
// nothing) are never approached here. h2's own of its kind (reset streams
// remembered, the pending-accept resets, max_send_buffer_size 400 KiB, the
// DATA frame budget) stay at its defaults, which the cases do not reach
// either. hyper: no adaptive window, no keep-alive PING, no automatic Date
// (each response carries its own Date).
const TABLE: u32 = 4 << 10;
const FRAME: u32 = 16 << 10;
const STREAM_WINDOW: u32 = 256 << 10;
const CONNECTION_WINDOW: u32 = 1 << 20;
const STREAMS: u32 = 100;
const FIELD_LIST: u32 = 64 << 10;

fn limits() -> H2Limits {
    let limits = H2Limits {
        requests: u64::MAX,
        ..H2Limits::STANDARD
    };
    assert_eq!(limits.field_table, TABLE);
    assert_eq!(limits.frame, FRAME);
    assert_eq!(limits.stream_window, STREAM_WINDOW);
    assert_eq!(limits.connection_window, CONNECTION_WINDOW);
    assert_eq!(limits.streams, STREAMS);
    assert_eq!(limits.field_list, FIELD_LIST);
    limits
}

/// The duplex's buffer each way: 1 MiB, so that no writer of the 256 KiB
/// response waits for its reader (atomos-http's shuttle never makes one
/// wait either).
const DUPLEX: usize = 1 << 20;

/// The streams case d opens at once.
const CONCURRENT: usize = 16;

// ------------------------------------------------------------------ cases

type FieldList = &'static [(&'static str, &'static str)];

struct Case {
    name: &'static str,
    method: &'static str,
    target: &'static str,
    host: &'static str,
    /// The target with scheme and authority, as h2's and hyper's clients
    /// take it (`:scheme`, `:authority` and `:path` from it).
    absolute_uri: &'static str,
    /// The caller's fields: no Host, no framing.
    request_fields: FieldList,
    request: &'static [u8],
    /// `content-length`'s value, as h2's caller writes it.
    request_length: &'static str,
    status: u16,
    response_fields: FieldList,
    response: &'static [u8],
    response_length: &'static str,
    /// The requests opened at once, each its own stream.
    concurrent: usize,
}

const BROWSER: FieldList = &[
    (
        "User-Agent",
        "Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0",
    ),
    (
        "Accept",
        "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    ),
    ("Accept-Language", "en-GB,en;q=0.5"),
    ("Accept-Encoding", "gzip, deflate, br, zstd"),
    ("Upgrade-Insecure-Requests", "1"),
    ("Sec-Fetch-Dest", "document"),
    ("Sec-Fetch-Mode", "navigate"),
    ("Sec-Fetch-Site", "none"),
    ("Sec-Fetch-User", "?1"),
    ("Priority", "u=0, i"),
];

const UPLOAD: FieldList = &[
    ("User-Agent", "curl/8.17.0"),
    ("Accept", "*/*"),
    ("Content-Type", "application/octet-stream"),
];

const PAGE: FieldList = &[
    ("Date", "Sat, 26 Dec 2026 12:00:00 GMT"),
    ("Server", "measure"),
    ("Content-Type", "text/html; charset=utf-8"),
    ("Cache-Control", "max-age=60"),
];

const DOWNLOAD: FieldList = &[
    ("Date", "Sat, 26 Dec 2026 12:00:00 GMT"),
    ("Server", "measure"),
    ("Content-Type", "application/octet-stream"),
    ("Cache-Control", "max-age=60"),
];

const NO_CONTENT: FieldList = &[
    ("Date", "Sat, 26 Dec 2026 12:00:00 GMT"),
    ("Server", "measure"),
];

fn pattern(length: usize, seed: u8) -> &'static [u8] {
    let bytes: Vec<u8> = (0..length)
        .map(|at| b'a' + ((at * 7 + seed as usize) % 26) as u8)
        .collect();
    Box::leak(bytes.into_boxed_slice())
}

fn leak(text: String) -> &'static str {
    Box::leak(text.into_boxed_str())
}

#[allow(clippy::too_many_arguments)]
fn case(
    name: &'static str,
    method: &'static str,
    target: &'static str,
    host: &'static str,
    request_fields: FieldList,
    request: &'static [u8],
    status: u16,
    response_fields: FieldList,
    response: &'static [u8],
    concurrent: usize,
) -> &'static Case {
    Box::leak(Box::new(Case {
        name,
        method,
        target,
        host,
        absolute_uri: leak(format!("http://{host}{target}")),
        request_fields,
        request,
        request_length: leak(request.len().to_string()),
        status,
        response_fields,
        response,
        response_length: leak(response.len().to_string()),
        concurrent,
    }))
}

fn cases() -> Vec<&'static Case> {
    let page = pattern(1024, 1);
    let upload = pattern(16 << 10, 2);
    let large = pattern(256 << 10, 3);
    const ARTICLE: &str = "/articles/2026/12/http-messages.html?ref=home";
    vec![
        case("a.get-1k", "GET", ARTICLE, "www.example.test", BROWSER, &[], 200, PAGE, page, 1),
        case("b.post-16k", "POST", "/v1/uploads", "api.example.test", UPLOAD, upload, 204, NO_CONTENT, &[], 1),
        case("c.get-256k", "GET", "/files/archive.bin", "www.example.test", BROWSER, &[], 200, DOWNLOAD, large, 1),
        case("d.get-1k-x16", "GET", ARTICLE, "www.example.test", BROWSER, &[], 200, PAGE, page, CONCURRENT),
    ]
}

// ------------------------------------------------------------------ what was seen

/// A head as its receiver read it: a request's method, path and authority,
/// or a response's status; its regular fields, names in lower case, sorted.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    start: String,
    fields: Vec<(String, Vec<u8>)>,
}

#[derive(Default)]
struct Records {
    requests: Vec<Seen>,
    responses: Vec<Seen>,
    request_lengths: Vec<usize>,
    response_lengths: Vec<usize>,
}

thread_local! {
    static RECORDING: Cell<bool> = const { Cell::new(false) };
    static RECORDS: RefCell<Records> = const {
        RefCell::new(Records {
            requests: Vec::new(),
            responses: Vec::new(),
            request_lengths: Vec::new(),
            response_lengths: Vec::new(),
        })
    };
}

/// Records what `write` writes while verifying; the same one read of a
/// thread-local for every implementation while measuring.
#[inline]
fn record(write: impl FnOnce(&mut Records)) {
    if RECORDING.with(Cell::get) {
        RECORDS.with_borrow_mut(write);
    }
}

fn start_recording() {
    RECORDS.with_borrow_mut(|records| *records = Records::default());
    RECORDING.with(|recording| recording.set(true));
}

fn stop_recording() -> Records {
    RECORDING.with(|recording| recording.set(false));
    RECORDS.with_borrow_mut(std::mem::take)
}

fn sorted(mut fields: Vec<(String, Vec<u8>)>) -> Vec<(String, Vec<u8>)> {
    fields.sort();
    fields
}

fn expected_fields(fields: FieldList, content: &[u8], length: &str) -> Vec<(String, Vec<u8>)> {
    let mut list: Vec<(String, Vec<u8>)> = fields
        .iter()
        .map(|(name, value)| (name.to_ascii_lowercase(), value.as_bytes().to_vec()))
        .collect();
    if !content.is_empty() {
        list.push(("content-length".to_owned(), length.as_bytes().to_vec()));
    }
    sorted(list)
}

fn expected_request(case: &Case) -> Seen {
    Seen {
        start: format!("{} {} @{}", case.method, case.target, case.host),
        fields: expected_fields(case.request_fields, case.request, case.request_length),
    }
}

fn expected_response(case: &Case) -> Seen {
    Seen {
        start: case.status.to_string(),
        fields: expected_fields(case.response_fields, case.response, case.response_length),
    }
}

fn http_fields(headers: &http::HeaderMap) -> Vec<(String, Vec<u8>)> {
    sorted(
        headers
            .iter()
            .map(|(name, value)| (name.as_str().to_owned(), value.as_bytes().to_vec()))
            .collect(),
    )
}

fn http_seen_request(head: &http::request::Parts) -> Seen {
    Seen {
        start: format!(
            "{} {} @{}",
            head.method,
            head.uri.path_and_query().map_or("", |path| path.as_str()),
            head.uri.authority().map_or("", |authority| authority.as_str())
        ),
        fields: http_fields(&head.headers),
    }
}

fn http_seen_response(head: &http::response::Parts) -> Seen {
    Seen {
        start: head.status.as_u16().to_string(),
        fields: http_fields(&head.headers),
    }
}

fn atomos_fields(fields: &atomos_http::Fields) -> Vec<(String, Vec<u8>)> {
    sorted(
        fields
            .iter()
            .map(|field| (field.name().to_owned(), field.value().to_vec()))
            .collect(),
    )
}

/// Holds `data` to `expected` from `at`, and moves `at` past it: a memcmp,
/// the same for every implementation.
#[inline]
fn check(expected: &[u8], at: &mut usize, data: &[u8]) {
    let end = *at + data.len();
    assert!(
        end <= expected.len() && expected[*at..end] == *data,
        "content differs at {}",
        *at
    );
    *at = end;
}

/// Whether what `records` holds is the case's, `messages` times: method,
/// path, authority, status and content asserted, a difference of fields
/// said in VERIFY-DIFF lines and answered false.
fn judge(case: &Case, who: &str, records: Records, messages: usize) -> bool {
    assert_eq!(records.requests.len(), messages, "{who}: requests read");
    assert_eq!(records.responses.len(), messages, "{who}: responses read");
    assert_eq!(records.request_lengths.len(), messages, "{who}: request contents");
    assert_eq!(records.response_lengths.len(), messages, "{who}: response contents");
    assert!(
        records.request_lengths.iter().all(|&length| length == case.request.len()),
        "{who}: request content lengths {:?}",
        records.request_lengths
    );
    assert!(
        records.response_lengths.iter().all(|&length| length == case.response.len()),
        "{who}: response content lengths {:?}",
        records.response_lengths
    );
    let mut same = true;
    for (role, seen, expected) in records
        .requests
        .iter()
        .map(|seen| ("request", seen, expected_request(case)))
        .chain(records.responses.iter().map(|seen| ("response", seen, expected_response(case))))
    {
        assert_eq!(seen.start, expected.start, "{who}: {role}");
        if seen.fields != expected.fields {
            let show = |fields: &[(String, Vec<u8>)]| {
                fields
                    .iter()
                    .map(|(name, value)| format!("{name}: {}", String::from_utf8_lossy(value)))
                    .collect::<Vec<_>>()
                    .join(" / ")
            };
            println!(
                "VERIFY-DIFF | {} | {who} | {role} fields | got [{}] | expected [{}]",
                case.name,
                show(&seen.fields),
                show(&expected.fields)
            );
            same = false;
        }
    }
    same
}

// ------------------------------------------------------------------ atomos-http

fn atomos_request(case: &Case) -> Request {
    let mut request = Request::new(RequestLine::new(case.method, case.target).expect("a line"))
        .with("Host", case.host)
        .expect("host");
    for (name, value) in case.request_fields {
        request = request.with(name, value).expect("a field");
    }
    request
}

fn atomos_response(case: &Case) -> Response {
    let mut response = Response::new(StatusLine::new(case.status).expect("a status"));
    for (name, value) in case.response_fields {
        response = response.with(name, value).expect("a field");
    }
    response
}

fn atomos_content(content: &[u8]) -> Sending {
    if content.is_empty() {
        Sending::Empty
    } else {
        Sending::Length(content.len() as u64)
    }
}

/// What an event asks of the side once the event's borrow has ended.
enum Act {
    Nothing,
    Ended(StreamId),
    Consumed {
        stream: StreamId,
        amount: usize,
        end: bool,
    },
    Resume,
}

/// A request the server holds: its content read so far, and how far its
/// response's content has gone where it waits for a window.
struct Serving {
    stream: StreamId,
    got: usize,
    sending: Option<usize>,
}

struct AtomosServer {
    server: Server,
    case: &'static Case,
    serving: Vec<Serving>,
    gone: bool,
}

impl AtomosServer {
    fn new(case: &'static Case) -> Self {
        Self {
            server: Server::new(Scheme::Http, limits()),
            case,
            serving: Vec::new(),
            gone: false,
        }
    }

    /// Takes all of `bytes`, as much as the machine takes at once, the
    /// events handled after each.
    fn feed(&mut self, mut bytes: &[u8]) {
        let _phase = PhaseGuard::enter(P_SERVER_RECEIVE);
        let mut idle = 0;
        loop {
            let taken = self.server.receive(bytes);
            bytes = &bytes[taken..];
            self.events();
            if bytes.is_empty() || self.server.ended() {
                return;
            }
            idle = if taken == 0 { idle + 1 } else { 0 };
            assert!(idle < 2, "atomos server: receive takes nothing");
        }
    }

    fn events(&mut self) {
        let case = self.case;
        loop {
            let act = match self.server.event() {
                None => return,
                Some(Event::Head { stream, head, end }) => {
                    black_box(&head);
                    record(|records| {
                        records.requests.push(Seen {
                            start: format!(
                                "{} {} @{}",
                                head.head().method(),
                                head.head().target(),
                                head.authority()
                            ),
                            fields: atomos_fields(head.head().fields()),
                        });
                    });
                    self.serving.push(Serving {
                        stream,
                        got: 0,
                        sending: None,
                    });
                    if end { Act::Ended(stream) } else { Act::Nothing }
                }
                Some(Event::Data { stream, data, end }) => {
                    let serving = self
                        .serving
                        .iter_mut()
                        .find(|serving| serving.stream == stream)
                        .expect("a request held");
                    check(case.request, &mut serving.got, data);
                    Act::Consumed {
                        stream,
                        amount: data.len(),
                        end,
                    }
                }
                Some(Event::Window { .. }) => Act::Resume,
                Some(Event::GoAway { .. } | Event::Ended(_)) => {
                    self.gone = true;
                    Act::Nothing
                }
                Some(other) => panic!("atomos server: unexpected {other:?}"),
            };
            match act {
                Act::Nothing => {}
                Act::Ended(stream) => self.answer(stream),
                Act::Consumed { stream, amount, end } => {
                    self.server.consume(stream, amount);
                    if end {
                        self.answer(stream);
                    }
                }
                Act::Resume => self.resume(),
            }
        }
    }

    fn answer(&mut self, stream: StreamId) {
        let case = self.case;
        let index = self
            .serving
            .iter()
            .position(|serving| serving.stream == stream)
            .expect("a request held");
        let got = self.serving[index].got;
        assert_eq!(got, case.request.len(), "request content whole");
        record(|records| records.request_lengths.push(got));
        let response = {
            let _phase = PhaseGuard::enter(P_SERVER_BUILD);
            atomos_response(case)
        };
        let _phase = PhaseGuard::enter(P_SERVER_RESPOND);
        self.server
            .respond(stream, &response, atomos_content(case.response))
            .expect("responds");
        if case.response.is_empty() {
            self.serving.swap_remove(index);
            return;
        }
        self.serving[index].sending = Some(0);
        self.push(index);
    }

    /// Sends what the windows let go of `index`'s response content.
    fn push(&mut self, index: usize) {
        let _phase = PhaseGuard::enter(P_SERVER_RESPOND);
        let case = self.case;
        let serving = &mut self.serving[index];
        let at = serving.sending.expect("sending");
        let taken = self
            .server
            .send(serving.stream, &case.response[at..], true)
            .expect("sends");
        if at + taken == case.response.len() {
            self.serving.swap_remove(index);
        } else {
            serving.sending = Some(at + taken);
        }
    }

    fn resume(&mut self) {
        let mut index = self.serving.len();
        while index > 0 {
            index -= 1;
            if self.serving[index].sending.is_some() {
                self.push(index);
            }
        }
    }
}

/// A request the client asked: its response's content read so far, and how
/// far its own content has gone where it waits for a window.
struct Asking {
    stream: StreamId,
    got: usize,
    uploading: Option<usize>,
}

struct AtomosClient {
    client: Client,
    case: &'static Case,
    asking: Vec<Asking>,
    done: usize,
    gone: bool,
}

impl AtomosClient {
    fn new(case: &'static Case) -> Self {
        Self {
            client: Client::new(Scheme::Http, limits()),
            case,
            asking: Vec::new(),
            done: 0,
            gone: false,
        }
    }

    /// Opens a stream with the case's request, and sends its content as
    /// far as the windows let it.
    fn ask(&mut self) {
        let case = self.case;
        let request = {
            let _phase = PhaseGuard::enter(P_CLIENT_BUILD);
            atomos_request(case)
        };
        let _phase = PhaseGuard::enter(P_CLIENT_REQUEST);
        let stream = self
            .client
            .request(&request, atomos_content(case.request))
            .expect("a request");
        let mut asking = Asking {
            stream,
            got: 0,
            uploading: None,
        };
        if !case.request.is_empty() {
            let taken = self.client.send(stream, case.request, true).expect("sends");
            if taken < case.request.len() {
                asking.uploading = Some(taken);
            }
        }
        self.asking.push(asking);
    }

    fn feed(&mut self, mut bytes: &[u8]) {
        let _phase = PhaseGuard::enter(P_CLIENT_RECEIVE);
        let mut idle = 0;
        loop {
            let taken = self.client.receive(bytes);
            bytes = &bytes[taken..];
            self.events();
            if bytes.is_empty() || self.client.ended() {
                return;
            }
            idle = if taken == 0 { idle + 1 } else { 0 };
            assert!(idle < 2, "atomos client: receive takes nothing");
        }
    }

    fn events(&mut self) {
        let case = self.case;
        loop {
            let act = match self.client.event() {
                None => return,
                Some(Event::Head { stream, head, end }) => {
                    assert_eq!(head.status(), case.status, "status");
                    black_box(&head);
                    record(|records| {
                        records.responses.push(Seen {
                            start: head.status().to_string(),
                            fields: atomos_fields(head.fields()),
                        });
                    });
                    if end { Act::Ended(stream) } else { Act::Nothing }
                }
                Some(Event::Data { stream, data, end }) => {
                    let asking = self
                        .asking
                        .iter_mut()
                        .find(|asking| asking.stream == stream)
                        .expect("a request asked");
                    check(case.response, &mut asking.got, data);
                    Act::Consumed {
                        stream,
                        amount: data.len(),
                        end,
                    }
                }
                Some(Event::Window { .. }) => Act::Resume,
                Some(Event::GoAway { .. } | Event::Ended(_)) => {
                    self.gone = true;
                    Act::Nothing
                }
                Some(other) => panic!("atomos client: unexpected {other:?}"),
            };
            match act {
                Act::Nothing => {}
                Act::Ended(stream) => self.answered(stream),
                Act::Consumed { stream, amount, end } => {
                    self.client.consume(stream, amount);
                    if end {
                        self.answered(stream);
                    }
                }
                Act::Resume => self.resume(),
            }
        }
    }

    fn answered(&mut self, stream: StreamId) {
        let index = self
            .asking
            .iter()
            .position(|asking| asking.stream == stream)
            .expect("a request asked");
        let got = self.asking[index].got;
        assert_eq!(got, self.case.response.len(), "response content whole");
        record(|records| records.response_lengths.push(got));
        self.asking.swap_remove(index);
        self.done += 1;
    }

    fn resume(&mut self) {
        let _phase = PhaseGuard::enter(P_CLIENT_REQUEST);
        let case = self.case;
        for asking in &mut self.asking {
            if let Some(at) = asking.uploading {
                let taken = self
                    .client
                    .send(asking.stream, &case.request[at..], true)
                    .expect("sends");
                asking.uploading = (at + taken < case.request.len()).then_some(at + taken);
            }
        }
    }
}

/// A client and a server of atomos-http's, each one's output shuttled to
/// the other's input in memory.
struct AtomosPair {
    client: AtomosClient,
    server: AtomosServer,
    to_server: Vec<u8>,
    to_client: Vec<u8>,
    c2s: u64,
    s2c: u64,
}

impl AtomosPair {
    /// The two machines, their prefaces and SETTINGS written, nothing
    /// exchanged yet.
    fn new(case: &'static Case) -> Self {
        Self {
            client: AtomosClient::new(case),
            server: AtomosServer::new(case),
            to_server: Vec::new(),
            to_client: Vec::new(),
            c2s: 0,
            s2c: 0,
        }
    }

    fn wire(&self) -> u64 {
        self.c2s + self.s2c
    }

    /// One shuttle each way; whether anything moved.
    fn shuttle(&mut self) -> bool {
        let _phase = PhaseGuard::enter(P_TRANSMIT);
        let mut moved = false;
        self.client.client.transmit(&mut self.to_server);
        if !self.to_server.is_empty() {
            self.c2s += self.to_server.len() as u64;
            self.server.feed(&self.to_server);
            self.to_server.clear();
            moved = true;
        }
        self.server.server.transmit(&mut self.to_client);
        if !self.to_client.is_empty() {
            self.s2c += self.to_client.len() as u64;
            self.client.feed(&self.to_client);
            self.to_client.clear();
            moved = true;
        }
        moved
    }

    /// Preface and SETTINGS each way, each acknowledged, nothing left to
    /// send.
    fn handshake(&mut self) {
        loop {
            let moved = self.shuttle();
            if !moved && !self.client.client.wants_transmit() && !self.server.server.wants_transmit() {
                return;
            }
        }
    }

    /// The case's requests, all at once, answered whole; what is left to
    /// send afterwards (window updates) sent.
    fn exchange(&mut self) {
        let k = self.client.case.concurrent;
        self.client.done = 0;
        for _ in 0..k {
            self.client.ask();
        }
        while self.client.done < k {
            assert!(self.shuttle(), "atomos pair: stalled");
        }
        while self.client.client.wants_transmit() || self.server.server.wants_transmit() {
            self.shuttle();
        }
    }
}

// ------------------------------------------------------------------ transports

/// Counts the bytes its reader took, and wakes a waiter once they reach a
/// target: how a handshake's end is known without polling for it.
struct Watch {
    count: Cell<u64>,
    target: Cell<u64>,
    waker: Cell<Option<Waker>>,
}

impl Watch {
    fn new() -> Rc<Self> {
        Rc::new(Self {
            count: Cell::new(0),
            target: Cell::new(u64::MAX),
            waker: Cell::new(None),
        })
    }

    fn reset(&self, target: u64) {
        self.count.set(0);
        self.target.set(target);
        self.waker.set(None);
    }

    fn add(&self, amount: u64) {
        let count = self.count.get() + amount;
        self.count.set(count);
        if count >= self.target.get()
            && let Some(waker) = self.waker.take()
        {
            waker.wake();
        }
    }

    fn reached(&self, context: &mut Context<'_>) -> bool {
        if self.count.get() >= self.target.get() {
            return true;
        }
        self.waker.set(Some(context.waker().clone()));
        false
    }
}

/// A transport whose reads are counted.
struct Counted<T> {
    inner: T,
    read: Rc<Watch>,
}

type Wire = Counted<DuplexStream>;

impl<T: AsyncRead + Unpin> AsyncRead for Counted<T> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let polled = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = polled {
            this.read.add((buf.filled().len() - before) as u64);
        }
        polled
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Counted<T> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// One direction of a scripted pipe: its buffer allocated before a memory
/// measurement begins, so that only the connection's own memory counts.
struct Channel {
    data: VecDeque<u8>,
    waker: Option<Waker>,
}

impl Channel {
    fn new(script: &[u8]) -> Rc<RefCell<Self>> {
        let mut data = VecDeque::with_capacity(64 << 10);
        data.extend(script.iter().copied());
        Rc::new(RefCell::new(Self { data, waker: None }))
    }
}

/// The side under measurement's end of a scripted pipe: it reads the
/// script, and what it writes is kept unread.
struct PipeEnd {
    inbound: Rc<RefCell<Channel>>,
    outbound: Rc<RefCell<Channel>>,
}

impl AsyncRead for PipeEnd {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let mut channel = self.inbound.borrow_mut();
        if channel.data.is_empty() {
            channel.waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let amount = buf.remaining().min(channel.data.len());
        let (front, back) = channel.data.as_slices();
        let from_front = amount.min(front.len());
        buf.put_slice(&front[..from_front]);
        buf.put_slice(&back[..amount - from_front]);
        channel.data.drain(..amount);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for PipeEnd {
    fn poll_write(self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        let mut channel = self.outbound.borrow_mut();
        assert!(channel.data.len() + buf.len() <= channel.data.capacity(), "the pipe would grow");
        channel.data.extend(buf.iter().copied());
        if let Some(waker) = channel.waker.take() {
            waker.wake();
        }
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// tokio's AsyncRead/AsyncWrite as hyper's Read/Write (as hyper-util's
/// TokioIo).
struct Io<T>(T);

impl<T: AsyncRead + Unpin> hyper::rt::Read for Io<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        // SAFETY: tokio's ReadBuf writes initialised bytes into the cursor's
        // unfilled part only, and the cursor is advanced by what it filled.
        let filled = unsafe {
            let mut read = ReadBuf::uninit(buf.as_mut());
            match AsyncRead::poll_read(Pin::new(&mut this.0), cx, &mut read) {
                Poll::Ready(Ok(())) => read.filled().len(),
                other => return other,
            }
        };
        unsafe { buf.advance(filled) };
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncWrite + Unpin> hyper::rt::Write for Io<T> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.get_mut().0), cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.get_mut().0), cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.get_mut().0), cx)
    }
    fn is_write_vectored(&self) -> bool {
        AsyncWrite::is_write_vectored(&self.0)
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        AsyncWrite::poll_write_vectored(Pin::new(&mut self.get_mut().0), cx, bufs)
    }
}

/// hyper's executor on the current thread's LocalSet: hyper spawns each
/// stream of its server, and its client's connection task, through it.
#[derive(Clone, Copy)]
struct LocalExec;

impl<F> hyper::rt::Executor<F> for LocalExec
where
    F: Future + 'static,
    F::Output: 'static,
{
    fn execute(&self, future: F) {
        drop(tokio::task::spawn_local(future));
    }
}

// ------------------------------------------------------------------ h2 and hyper

/// The builders, made once, set to atomos-http's Limits::STANDARD.
struct Builders {
    h2_server: h2::server::Builder,
    h2_client: h2::client::Builder,
    hyper_server: hyper::server::conn::http2::Builder<LocalExec>,
    hyper_client: hyper::client::conn::http2::Builder<LocalExec>,
}

impl Builders {
    fn new() -> Self {
        let mut h2_server = h2::server::Builder::new();
        h2_server
            .header_table_size(TABLE)
            .max_frame_size(FRAME)
            .initial_window_size(STREAM_WINDOW)
            .initial_connection_window_size(CONNECTION_WINDOW)
            .max_concurrent_streams(STREAMS)
            .max_header_list_size(FIELD_LIST);
        let mut h2_client = h2::client::Builder::new();
        h2_client
            .header_table_size(TABLE)
            .max_frame_size(FRAME)
            .initial_window_size(STREAM_WINDOW)
            .initial_connection_window_size(CONNECTION_WINDOW)
            .max_concurrent_streams(STREAMS)
            .max_header_list_size(FIELD_LIST)
            .enable_push(false);
        let mut hyper_server = hyper::server::conn::http2::Builder::new(LocalExec);
        hyper_server
            .header_table_size(TABLE)
            .max_frame_size(FRAME)
            .initial_stream_window_size(STREAM_WINDOW)
            .initial_connection_window_size(CONNECTION_WINDOW)
            .max_concurrent_streams(STREAMS)
            .max_header_list_size(FIELD_LIST)
            .adaptive_window(false)
            .auto_date_header(false);
        let mut hyper_client = hyper::client::conn::http2::Builder::new(LocalExec);
        hyper_client
            .header_table_size(TABLE)
            .max_frame_size(FRAME)
            .initial_stream_window_size(STREAM_WINDOW)
            .initial_connection_window_size(CONNECTION_WINDOW)
            .max_concurrent_streams(STREAMS)
            .max_header_list_size(FIELD_LIST)
            .adaptive_window(false);
        Self {
            h2_server,
            h2_client,
            hyper_server,
            hyper_client,
        }
    }
}

fn h2_request(case: &Case) -> http::Request<()> {
    let mut builder = http::Request::builder()
        .method(case.method)
        .uri(case.absolute_uri);
    for (name, value) in case.request_fields {
        builder = builder.header(*name, *value);
    }
    // h2 writes no content-length of its own: its caller does.
    if !case.request.is_empty() {
        builder = builder.header(http::header::CONTENT_LENGTH, case.request_length);
    }
    builder.body(()).expect("a request")
}

fn h2_response(case: &Case) -> http::Response<()> {
    let mut builder = http::Response::builder().status(case.status);
    for (name, value) in case.response_fields {
        builder = builder.header(*name, *value);
    }
    if !case.response.is_empty() {
        builder = builder.header(http::header::CONTENT_LENGTH, case.response_length);
    }
    builder.body(()).expect("a response")
}

fn h2_respond(mut respond: h2::server::SendResponse<Bytes>, case: &'static Case) {
    let end = case.response.is_empty();
    let response = {
        let _phase = PhaseGuard::enter(P_H2_SERVER_BUILD);
        h2_response(case)
    };
    let _phase = PhaseGuard::enter(P_H2_SERVER_RESPOND);
    let mut send = respond.send_response(response, end).expect("h2 responds");
    if !end {
        // The whole content at once: h2 buffers it and sends it as the
        // windows open.
        send.send_data(Bytes::from_static(case.response), true)
            .expect("h2 sends");
    }
}

/// h2's server: the accept loop of its examples. A request whose stream
/// ended with its head is answered at once in the loop (no task: h2 at its
/// leanest); one with content is answered from a task of its own that
/// reads it, since the connection is driven only while the loop polls it.
async fn h2_serve<T: AsyncRead + AsyncWrite + Unpin + 'static>(
    handshake: h2::server::Handshake<T, Bytes>,
    case: &'static Case,
) {
    let Ok(mut connection) = handshake.await else {
        return;
    };
    while let Some(Ok((request, respond))) = connection.accept().await {
        let (head, mut body) = request.into_parts();
        black_box(&head);
        record(|records| records.requests.push(http_seen_request(&head)));
        if body.is_end_stream() {
            assert!(case.request.is_empty(), "h2 server: content expected");
            record(|records| records.request_lengths.push(0));
            h2_respond(respond, case);
        } else {
            let task = async move {
                let mut at = 0;
                while let Some(data) = body.data().await {
                    let data = data.expect("h2 request content");
                    check(case.request, &mut at, &data);
                    body.flow_control()
                        .release_capacity(data.len())
                        .expect("h2 releases");
                }
                assert_eq!(at, case.request.len(), "h2 server: request content whole");
                record(|records| records.request_lengths.push(at));
                h2_respond(respond, case);
            };
            let _phase = PhaseGuard::enter(P_H2_SPAWN);
            if instrumented() {
                tokio::task::spawn_local(Phased {
                    phase: P_H2_SERVER_BODY,
                    inner: task,
                });
            } else {
                tokio::task::spawn_local(task);
            }
        }
    }
}

/// A body: none, or one piece of known length.
enum Payload {
    Empty,
    Full(Option<Bytes>),
}

impl Payload {
    fn of(content: &'static [u8]) -> Self {
        if content.is_empty() {
            Payload::Empty
        } else {
            Payload::Full(Some(Bytes::from_static(content)))
        }
    }
}

impl Body for Payload {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        Poll::Ready(match self.get_mut() {
            Payload::Empty => None,
            Payload::Full(bytes) => bytes.take().map(|bytes| Ok(Frame::data(bytes))),
        })
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Payload::Empty => true,
            Payload::Full(bytes) => bytes.is_none(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Payload::Empty | Payload::Full(None) => SizeHint::with_exact(0),
            Payload::Full(Some(bytes)) => SizeHint::with_exact(bytes.len() as u64),
        }
    }
}

/// Reads a body whole, each frame held to the expected content; its length.
async fn drain(mut body: hyper::body::Incoming, expected: &[u8]) -> usize {
    let mut at = 0;
    while let Some(frame) = body.frame().await {
        let frame = frame.expect("a frame");
        if let Some(data) = frame.data_ref() {
            check(expected, &mut at, data);
        }
    }
    assert_eq!(at, expected.len(), "hyper: content whole");
    at
}

/// hyper adds content-length itself from the body's exact size.
fn hyper_request(case: &Case) -> http::Request<Payload> {
    let mut builder = http::Request::builder()
        .method(case.method)
        .uri(case.absolute_uri);
    for (name, value) in case.request_fields {
        builder = builder.header(*name, *value);
    }
    builder.body(Payload::of(case.request)).expect("a request")
}

fn hyper_response(case: &Case) -> http::Response<Payload> {
    let mut builder = http::Response::builder().status(case.status);
    for (name, value) in case.response_fields {
        builder = builder.header(*name, *value);
    }
    builder.body(Payload::of(case.response)).expect("a response")
}

/// atomos-http's server over a tokio transport, for the cross checks.
async fn atomos_serve<T: AsyncRead + AsyncWrite + Unpin>(io: T, case: &'static Case) {
    let (mut reading, mut writing) = tokio::io::split(io);
    let mut side = AtomosServer::new(case);
    let mut out = Vec::new();
    let mut buffer = vec![0u8; 64 << 10];
    loop {
        side.server.transmit(&mut out);
        if !out.is_empty() {
            if writing.write_all(&out).await.is_err() {
                return;
            }
            out.clear();
        }
        if side.server.ended() {
            return;
        }
        match reading.read(&mut buffer).await {
            Ok(0) | Err(_) => return,
            Ok(got) => side.feed(&buffer[..got]),
        }
    }
}

/// The server of `kind` on `io`, as a task.
fn spawn_server<T>(builders: &'static Builders, kind: Kind, io: T, case: &'static Case) -> JoinHandle<()>
where
    T: AsyncRead + AsyncWrite + Unpin + 'static,
{
    match kind {
        Kind::H2 => {
            let serve = h2_serve(builders.h2_server.handshake::<T, Bytes>(io), case);
            if instrumented() {
                tokio::task::spawn_local(Phased {
                    phase: P_H2_SERVER_CONN,
                    inner: serve,
                })
            } else {
                tokio::task::spawn_local(serve)
            }
        }
        Kind::Hyper => {
            let service = hyper::service::service_fn(move |request: http::Request<hyper::body::Incoming>| async move {
                let (head, body) = request.into_parts();
                black_box(&head);
                record(|records| records.requests.push(http_seen_request(&head)));
                let at = drain(body, case.request).await;
                record(|records| records.request_lengths.push(at));
                Ok::<_, Infallible>(hyper_response(case))
            });
            let connection = builders.hyper_server.serve_connection(Io(io), service);
            tokio::task::spawn_local(async move {
                let _ = connection.await;
            })
        }
        Kind::Atomos => tokio::task::spawn_local(atomos_serve(io, case)),
    }
}

async fn open_h2_client<T>(builders: &'static Builders, io: T) -> (h2::client::SendRequest<Bytes>, JoinHandle<()>)
where
    T: AsyncRead + AsyncWrite + Unpin + 'static,
{
    let (sender, connection) = builders
        .h2_client
        .handshake::<T, Bytes>(io)
        .await
        .expect("h2 handshake");
    let drive = async move {
        let _ = connection.await;
    };
    let task = if instrumented() {
        tokio::task::spawn_local(Phased {
            phase: P_H2_CLIENT_CONN,
            inner: drive,
        })
    } else {
        tokio::task::spawn_local(drive)
    };
    (sender, task)
}

async fn open_hyper_client<T>(
    builders: &'static Builders,
    io: T,
) -> (hyper::client::conn::http2::SendRequest<Payload>, JoinHandle<()>)
where
    T: AsyncRead + AsyncWrite + Unpin + 'static,
{
    let (sender, connection) = builders
        .hyper_client
        .handshake::<Io<T>, Payload>(Io(io))
        .await
        .expect("hyper handshake");
    let task = tokio::task::spawn_local(async move {
        let _ = connection.await;
    });
    (sender, task)
}

async fn h2_exchange(
    sender: &mut h2::client::SendRequest<Bytes>,
    pending: &mut Vec<h2::client::ResponseFuture>,
    case: &'static Case,
) {
    for _ in 0..case.concurrent {
        std::future::poll_fn(|cx| sender.poll_ready(cx))
            .await
            .expect("h2 ready");
        let end = case.request.is_empty();
        let request = {
            let _phase = PhaseGuard::enter(P_H2_CLIENT_BUILD);
            h2_request(case)
        };
        let _phase = PhaseGuard::enter(P_H2_CLIENT_SEND);
        let (response, mut send) = sender.send_request(request, end).expect("h2 asks");
        if !end {
            send.send_data(Bytes::from_static(case.request), true)
                .expect("h2 sends");
        }
        pending.push(response);
    }
    for response in pending.drain(..) {
        let response = response.await.expect("an h2 response");
        assert_eq!(response.status().as_u16(), case.status, "h2 status");
        let (head, mut body) = response.into_parts();
        black_box(&head);
        record(|records| records.responses.push(http_seen_response(&head)));
        let mut at = 0;
        while let Some(data) = body.data().await {
            let data = data.expect("h2 response content");
            check(case.response, &mut at, &data);
            body.flow_control()
                .release_capacity(data.len())
                .expect("h2 releases");
        }
        assert_eq!(at, case.response.len(), "h2 client: response content whole");
        record(|records| records.response_lengths.push(at));
    }
}

async fn hyper_received(response: http::Response<hyper::body::Incoming>, case: &'static Case) {
    assert_eq!(response.status().as_u16(), case.status, "hyper status");
    let (head, body) = response.into_parts();
    black_box(&head);
    record(|records| records.responses.push(http_seen_response(&head)));
    let at = drain(body, case.response).await;
    record(|records| records.response_lengths.push(at));
}

async fn hyper_exchange(sender: &mut hyper::client::conn::http2::SendRequest<Payload>, case: &'static Case) {
    sender.ready().await.expect("hyper ready");
    if case.concurrent == 1 {
        let response = sender
            .send_request(hyper_request(case))
            .await
            .expect("a hyper response");
        hyper_received(response, case).await;
    } else {
        assert_eq!(case.concurrent, CONCURRENT);
        // Each request is handed to the connection as send_request is
        // called: all are open before the first answer is awaited.
        let pending: [_; CONCURRENT] = std::array::from_fn(|_| sender.send_request(hyper_request(case)));
        for response in pending {
            hyper_received(response.await.expect("a hyper response"), case).await;
        }
    }
}

/// atomos-http's client over a tokio transport, for the cross checks.
struct AtomosOver {
    side: AtomosClient,
    reading: ReadHalf<Wire>,
    writing: WriteHalf<Wire>,
    out: Vec<u8>,
    buffer: Vec<u8>,
}

impl AtomosOver {
    fn new(io: Wire, case: &'static Case) -> Self {
        let (reading, writing) = tokio::io::split(io);
        Self {
            side: AtomosClient::new(case),
            reading,
            writing,
            out: Vec::new(),
            buffer: vec![0u8; 64 << 10],
        }
    }

    async fn exchange(&mut self) {
        let k = self.side.case.concurrent;
        self.side.done = 0;
        for _ in 0..k {
            self.side.ask();
        }
        loop {
            self.side.client.transmit(&mut self.out);
            if !self.out.is_empty() {
                self.writing.write_all(&self.out).await.expect("written");
                self.out.clear();
            }
            if self.side.done == k {
                return;
            }
            let got = self.reading.read(&mut self.buffer).await.expect("read");
            assert!(got > 0, "atomos client over tokio: the peer closed");
            self.side.feed(&self.buffer[..got]);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Atomos,
    H2,
    Hyper,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Atomos => "atomos",
            Kind::H2 => "h2",
            Kind::Hyper => "hyper",
        }
    }
}

enum TokioClient {
    H2 {
        sender: h2::client::SendRequest<Bytes>,
        pending: Vec<h2::client::ResponseFuture>,
    },
    Hyper {
        sender: hyper::client::conn::http2::SendRequest<Payload>,
    },
    Atomos(Box<AtomosOver>),
}

impl TokioClient {
    async fn exchange(&mut self, case: &'static Case) {
        match self {
            TokioClient::H2 { sender, pending } => h2_exchange(sender, pending, case).await,
            TokioClient::Hyper { sender } => hyper_exchange(sender, case).await,
            TokioClient::Atomos(over) => over.exchange().await,
        }
    }
}

/// A duplex, the server of `server` on one end as a task, the client of
/// `client` on the other, its handshake begun; the tasks to end it by.
async fn open(
    builders: &'static Builders,
    case: &'static Case,
    server: Kind,
    client: Kind,
    c2s: &Rc<Watch>,
    s2c: &Rc<Watch>,
) -> (TokioClient, [Option<JoinHandle<()>>; 2]) {
    let (client_io, server_io) = tokio::io::duplex(DUPLEX);
    let server_task = spawn_server(
        builders,
        server,
        Counted {
            inner: server_io,
            read: c2s.clone(),
        },
        case,
    );
    let client_io = Counted {
        inner: client_io,
        read: s2c.clone(),
    };
    let (client, task) = match client {
        Kind::H2 => {
            let (sender, task) = open_h2_client(builders, client_io).await;
            (
                TokioClient::H2 {
                    sender,
                    pending: Vec::new(),
                },
                Some(task),
            )
        }
        Kind::Hyper => {
            let (sender, task) = open_hyper_client(builders, client_io).await;
            (TokioClient::Hyper { sender }, Some(task))
        }
        Kind::Atomos => (TokioClient::Atomos(Box::new(AtomosOver::new(client_io, case))), None),
    };
    (client, [Some(server_task), task])
}

async fn shut(client: TokioClient, tasks: [Option<JoinHandle<()>>; 2]) {
    for task in tasks.iter().flatten() {
        task.abort();
    }
    drop(client);
    for task in tasks.into_iter().flatten() {
        let _ = task.await;
    }
}

/// A connection on Tokio's current-thread runtime, kept for every round:
/// its tasks live in its LocalSet between rounds.
struct TokioPair {
    local: LocalSet,
    client: Option<TokioClient>,
    tasks: [Option<JoinHandle<()>>; 2],
    c2s: Rc<Watch>,
    s2c: Rc<Watch>,
    case: &'static Case,
}

impl TokioPair {
    fn connect(
        rt: &tokio::runtime::Runtime,
        builders: &'static Builders,
        case: &'static Case,
        server: Kind,
        client: Kind,
    ) -> Self {
        let local = LocalSet::new();
        let c2s = Watch::new();
        let s2c = Watch::new();
        let (client, tasks) = local.block_on(rt, open(builders, case, server, client, &c2s, &s2c));
        let pair = Self {
            local,
            client: Some(client),
            tasks,
            c2s,
            s2c,
            case,
        };
        pair.settle(rt);
        pair
    }

    /// Lets every task run until none has anything left to do.
    fn settle(&self, rt: &tokio::runtime::Runtime) {
        self.local.block_on(rt, async {
            for _ in 0..256 {
                tokio::task::yield_now().await;
            }
        });
    }

    fn wire(&self) -> u64 {
        self.c2s.count.get() + self.s2c.count.get()
    }

    fn round(&mut self, rt: &tokio::runtime::Runtime, n: usize) {
        let case = self.case;
        let client = self.client.as_mut().expect("open");
        let rounds = async {
            for _ in 0..n {
                client.exchange(case).await;
            }
        };
        if instrumented() {
            self.local.block_on(
                rt,
                Phased {
                    phase: P_H2_CLIENT_AWAIT,
                    inner: rounds,
                },
            );
        } else {
            self.local.block_on(rt, rounds);
        }
    }

    fn close(mut self, rt: &tokio::runtime::Runtime) {
        let client = self.client.take().expect("open");
        let tasks = std::mem::take(&mut self.tasks);
        self.local.block_on(rt, shut(client, tasks));
    }
}

/// n connections of `kind` opened, their prefaces and SETTINGS exchanged
/// and acknowledged -- known by the bytes each side read reaching what a
/// settled handshake reads -- and closed.
#[allow(clippy::too_many_arguments)]
fn tokio_handshakes(
    rt: &tokio::runtime::Runtime,
    local: &LocalSet,
    builders: &'static Builders,
    case: &'static Case,
    kind: Kind,
    n: usize,
    totals: (u64, u64),
    watches: &(Rc<Watch>, Rc<Watch>),
) {
    let (c2s, s2c) = watches;
    local.block_on(rt, async {
        for _ in 0..n {
            c2s.reset(totals.0);
            s2c.reset(totals.1);
            let (client, tasks) = open(builders, case, kind, kind, c2s, s2c).await;
            std::future::poll_fn(|cx| {
                let server_read = c2s.reached(cx);
                let client_read = s2c.reached(cx);
                if server_read && client_read {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
            shut(client, tasks).await;
        }
    });
}

// ------------------------------------------------------------------ memory

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

fn frame(out: &mut Vec<u8>, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
    let length = payload.len();
    out.extend_from_slice(&[(length >> 16) as u8, (length >> 8) as u8, length as u8, kind, flags]);
    out.extend_from_slice(&stream.to_be_bytes());
    out.extend_from_slice(payload);
}

fn settings(out: &mut Vec<u8>, entries: &[(u16, u32)]) {
    let mut payload = Vec::new();
    for (identifier, value) in entries {
        payload.extend_from_slice(&identifier.to_be_bytes());
        payload.extend_from_slice(&value.to_be_bytes());
    }
    frame(out, 0x4, 0, 0, &payload);
}

/// What a client of these settings sends a server it connects to: the
/// preface, its SETTINGS, the connection's window opened, and the
/// acknowledgement of the server's SETTINGS.
fn client_script() -> Vec<u8> {
    let mut out = PREFACE.to_vec();
    settings(
        &mut out,
        &[(1, TABLE), (2, 0), (3, STREAMS), (4, STREAM_WINDOW), (5, FRAME), (6, FIELD_LIST)],
    );
    frame(&mut out, 0x8, 0, 0, &(CONNECTION_WINDOW - 65_535).to_be_bytes());
    frame(&mut out, 0x4, 0x1, 0, &[]);
    out
}

/// What a server of these settings sends a client: its SETTINGS, the
/// connection's window opened, the acknowledgement of the client's.
fn server_script() -> Vec<u8> {
    let mut out = Vec::new();
    settings(
        &mut out,
        &[(1, TABLE), (3, STREAMS), (4, STREAM_WINDOW), (5, FRAME), (6, FIELD_LIST)],
    );
    frame(&mut out, 0x8, 0, 0, &(CONNECTION_WINDOW - 65_535).to_be_bytes());
    frame(&mut out, 0x4, 0x1, 0, &[]);
    out
}

#[derive(Clone, Copy)]
struct Memory {
    heap: i64,
    blocks: i64,
    inline: usize,
    wrote: usize,
}

impl Memory {
    fn total(self) -> i64 {
        self.heap + self.inline as i64
    }
}

/// An idle connection of atomos-http's after the handshake, one side, its
/// peer a script: the heap it holds and its own size. The bytes it wrote
/// are left in the buffer its transmit swapped out, which the driver
/// keeps: counted as the connection's.
fn memory_atomos(server_side: bool) -> Memory {
    let script = if server_side { client_script() } else { server_script() };
    let (l0, b0) = live();
    macro_rules! idle {
        ($side:expr) => {{
            let mut side = $side;
            let mut rest: &[u8] = &script;
            while !rest.is_empty() {
                let taken = side.receive(rest);
                rest = &rest[taken..];
                while let Some(event) = side.event() {
                    assert!(matches!(event, Event::Window { .. }), "idle: {event:?}");
                }
                assert!(taken > 0, "idle: receive takes nothing");
            }
            let mut out = Vec::new();
            side.transmit(&mut out);
            let (l1, b1) = live();
            let memory = Memory {
                heap: l1 - l0,
                blocks: b1 - b0,
                inline: std::mem::size_of_val(&side),
                wrote: out.len(),
            };
            black_box(&side);
            black_box(&out);
            memory
        }};
    }
    if server_side {
        idle!(Server::new(Scheme::Http, limits()))
    } else {
        idle!(Client::new(Scheme::Http, limits()))
    }
}

enum Held {
    Nothing,
    H2(h2::client::SendRequest<Bytes>),
    Hyper(hyper::client::conn::http2::SendRequest<Payload>),
}

/// An idle connection of h2's or hyper's after the handshake, one side, its
/// peer a script over a pipe whose buffers were allocated before: what its
/// tasks hold, and the handle its caller holds where it is a client.
fn memory_tokio(
    rt: &tokio::runtime::Runtime,
    local: &LocalSet,
    builders: &'static Builders,
    case: &'static Case,
    kind: Kind,
    server_side: bool,
) -> Memory {
    let script = if server_side { client_script() } else { server_script() };
    let inbound = Channel::new(&script);
    let outbound = Channel::new(&[]);
    let end = PipeEnd {
        inbound: inbound.clone(),
        outbound: outbound.clone(),
    };
    let (l0, b0) = live();
    let (held, tasks) = local.block_on(rt, async move {
        let (held, tasks) = match (kind, server_side) {
            (_, true) => (Held::Nothing, [Some(spawn_server(builders, kind, end, case)), None]),
            (Kind::H2, false) => {
                let (sender, task) = open_h2_client(builders, end).await;
                (Held::H2(sender), [Some(task), None])
            }
            (Kind::Hyper, false) => {
                let (sender, task) = open_hyper_client(builders, end).await;
                (Held::Hyper(sender), [Some(task), None])
            }
            (Kind::Atomos, false) => unreachable!("atomos-http is measured without tokio"),
        };
        for _ in 0..256 {
            tokio::task::yield_now().await;
        }
        (held, tasks)
    });
    let (l1, b1) = live();
    let inline = match &held {
        Held::Nothing => 0,
        Held::H2(sender) => std::mem::size_of_val(sender),
        Held::Hyper(sender) => std::mem::size_of_val(sender),
    };
    assert!(inbound.borrow().data.is_empty(), "the script was read whole");
    let wrote = outbound.borrow().data.len();
    local.block_on(rt, async move {
        for task in tasks.iter().flatten() {
            task.abort();
        }
        drop(held);
        for task in tasks.into_iter().flatten() {
            let _ = task.await;
        }
        // hyper's client spawned a task of its own, which ends once it
        // sees its handle dropped: let it, before the next measurement.
        for _ in 0..256 {
            tokio::task::yield_now().await;
        }
    });
    Memory {
        heap: l1 - l0,
        blocks: b1 - b0,
        inline,
        wrote,
    }
}

/// Five measurements, the median by total; the first warms what the
/// runtime grows once.
fn memory_row(side: &str, implementation: &str, mut measure: impl FnMut() -> Memory) {
    let mut all: Vec<Memory> = (0..6).map(|_| measure()).skip(1).collect();
    progress();
    all.sort_by_key(|memory| memory.total());
    let middle = all[all.len() / 2];
    println!(
        "ROW | mem.idle     | {side:<10} | {implementation:<6} | live {:>7} B (heap {} + inline {}) | blocks {} | wrote {} B | spread {}..{}",
        middle.total(),
        middle.heap,
        middle.inline,
        middle.blocks,
        middle.wrote,
        all[0].total(),
        all[all.len() - 1].total()
    );
}

// ------------------------------------------------------------------ main

fn machine() -> String {
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    let cpu = std::fs::read_to_string("/proc/cpuinfo")
        .unwrap_or_default()
        .lines()
        .find(|line| line.starts_with("model name"))
        .map(|line| line.split(':').nth(1).unwrap_or("").trim().to_owned())
        .unwrap_or_default();
    let cpus = std::thread::available_parallelism().map_or(0, |n| n.get());
    let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    format!("host {} | cpu {cpu} | {cpus} cpus | loadavg {}", host.trim(), load.trim())
}

/// Three exchanges by `exchange`, which answers the wire counter after
/// each (`before` it, before the first), recorded and judged; the wire
/// bytes per message of the first and of the third (HPACK's table filled).
fn verify3(case: &'static Case, who: &str, before: u64, mut exchange: impl FnMut() -> u64) -> (f64, f64, bool) {
    start_recording();
    let first = exchange();
    let second = exchange();
    let third = exchange();
    let same = judge(case, who, stop_recording(), 3 * case.concurrent);
    let per = case.concurrent as f64;
    progress();
    ((first - before) as f64 / per, (third - second) as f64 / per, same)
}

// ------------------------------------------------------------------ sites

/// A backtrace's frames, innermost first: each symbol (without its hash)
/// and where it is, `crate-dir/src/file.rs:line` (inlined frames each
/// their own).
fn frames_of(trace: &std::backtrace::Backtrace) -> Vec<(String, String)> {
    let text = format!("{trace}");
    let mut frames: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(location) = line.strip_prefix("at ") {
            if let Some(last) = frames.last_mut() {
                last.1 = short_location(location);
            }
            continue;
        }
        let symbol = match line.split_once(": ") {
            Some((index, rest)) if index.bytes().all(|byte| byte.is_ascii_digit()) => rest,
            _ => line,
        };
        frames.push((strip_hash(symbol), String::new()));
    }
    frames
}

fn strip_hash(symbol: &str) -> String {
    match symbol.rfind("::h") {
        Some(at)
            if symbol.len() - at == 19
                && symbol[at + 3..].bytes().all(|byte| byte.is_ascii_hexdigit()) =>
        {
            symbol[..at].to_owned()
        }
        _ => symbol.to_owned(),
    }
}

/// `/.../crates/atomos-http/src/http2/fields.rs:200:17` as
/// `atomos-http/src/http2/fields.rs:200`.
fn short_location(location: &str) -> String {
    let without_column = match location.rsplit_once(':') {
        Some((rest, column)) if column.bytes().all(|byte| byte.is_ascii_digit()) => rest,
        _ => location,
    };
    let parts: Vec<&str> = without_column.split('/').collect();
    match parts.iter().rposition(|part| *part == "src") {
        Some(at) if at > 0 => parts[at - 1..].join("/"),
        _ => without_column.to_owned(),
    }
}

/// The crate directory a frame is in, by its location.
fn crate_of(location: &str) -> &str {
    location.split('/').next().unwrap_or("")
}

fn is_ours(location: &str) -> bool {
    crate_of(location) == "atomos-http"
}

fn is_harness(location: &str) -> bool {
    crate_of(location) == "measure-http2"
}

fn is_foreign(location: &str) -> bool {
    let name = crate_of(location);
    ["h2-", "http-1", "hyper-", "tokio-", "bytes-", "http-body"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

fn short_symbol(symbol: &str) -> String {
    let mut short = String::new();
    let mut depth = 0;
    // Generic arguments dropped: what remains names the function.
    for character in symbol.chars() {
        match character {
            '<' if depth > 0 || !short.is_empty() => depth += 1,
            '>' if depth > 0 => depth -= 1,
            _ if depth > 0 => {}
            _ => short.push(character),
        }
    }
    let short = if short.is_empty() { symbol.to_owned() } else { short };
    if short.chars().count() > 110 {
        format!("{}...", short.chars().take(110).collect::<String>())
    } else {
        short
    }
}

/// The site of one allocation: what allocated (the last library frame
/// before the first frame of a crate of interest), the innermost frame of
/// interest, and -- for atomos-http -- its outermost frame before the
/// harness and the harness frame that called it.
fn site_of(site: &Site, foreign: bool) -> String {
    let frames = frames_of(&site.trace);
    let interesting = |location: &str| {
        if foreign {
            is_foreign(location) || is_harness(location)
        } else {
            is_ours(location) || is_harness(location)
        }
    };
    // Past the hook: the counting allocator's and the backtrace's frames
    // come first, then the allocation's own.
    let hook_end = frames
        .iter()
        .rposition(|(symbol, location)| {
            (is_harness(location) && (symbol.contains("noted") || symbol.contains("Counting")))
                || symbol.contains("__rust_alloc")
                || symbol.contains("__rust_realloc")
                || symbol.contains("__rdl_")
        })
        .map_or(0, |at| at + 1);
    let frames = &frames[hook_end..];
    let Some(first) = frames.iter().position(|(_, location)| interesting(location.as_str())) else {
        return format!(
            "(no frame of interest) {}",
            frames
                .iter()
                .take(4)
                .map(|(symbol, location)| format!("{} @ {location}", short_symbol(symbol)))
                .collect::<Vec<_>>()
                .join(" <- ")
        );
    };
    let what = if first > 0 {
        short_symbol(&frames[first - 1].0)
    } else {
        "-".to_owned()
    };
    let (symbol, location) = &frames[first];
    let kind = if site.realloc { "realloc" } else { "alloc" };
    if foreign || is_harness(location) {
        let next: Vec<String> = frames[first + 1..]
            .iter()
            .filter(|(_, location)| interesting(location.as_str()))
            .take(2)
            .map(|(symbol, location)| format!("{} @ {location}", short_symbol(symbol)))
            .collect();
        return format!(
            "{kind} {} | {what} | {} @ {location} | <- {}",
            PHASE_NAMES[site.phase as usize],
            short_symbol(symbol),
            next.join(" <- ")
        );
    }
    let caller = frames[first..].iter().position(|(_, location)| is_harness(location));
    let entry = match caller {
        Some(at) => frames[first..first + at]
            .iter()
            .rev()
            .find(|(_, location)| is_ours(location))
            .map_or_else(String::new, |(symbol, location)| {
                format!("{} @ {location}", short_symbol(symbol))
            }),
        None => String::new(),
    };
    let from = caller.map_or_else(
        || "(no harness frame)".to_owned(),
        |at| {
            let (symbol, location) = &frames[first + at];
            format!("{} @ {location}", short_symbol(symbol))
        },
    );
    format!(
        "{kind} {} | {what} | {} @ {location} | entry {entry} | from {from}",
        PHASE_NAMES[site.phase as usize],
        short_symbol(symbol)
    )
}

/// Per phase, allocations and bytes over `run`, divided by `messages`.
fn phase_window(case: &Case, who: &str, messages: usize, run: impl FnOnce()) {
    for phase in 0..PHASES {
        PHASE_ALLOCS[phase].store(0, Ordering::Relaxed);
        PHASE_BYTES[phase].store(0, Ordering::Relaxed);
    }
    let (a0, _) = counters();
    COUNTING.store(true, Ordering::Relaxed);
    run();
    COUNTING.store(false, Ordering::Relaxed);
    let (a1, _) = counters();
    let per = messages as f64;
    let mut sum = 0;
    for phase in 0..PHASES {
        let allocs = PHASE_ALLOCS[phase].load(Ordering::Relaxed);
        let bytes = PHASE_BYTES[phase].load(Ordering::Relaxed);
        sum += allocs;
        if allocs > 0 {
            println!(
                "PHASE | {:<12} | {who:<6} | {:<42} | {:>6.2} allocs | {:>8.0} B",
                case.name,
                PHASE_NAMES[phase],
                allocs as f64 / per,
                bytes as f64 / per
            );
        }
    }
    println!(
        "PHASE-TOTAL | {:<12} | {who:<6} | {:.2} allocs a message by phases, {:.2} by the counter, over {messages} messages",
        case.name,
        sum as f64 / per,
        (a1 - a0) as f64 / per
    );
    progress();
}

/// Each allocation of `run` with its site, grouped and counted.
fn sites_window(case: &Case, who: &str, foreign: bool, run: impl FnOnce()) {
    SITES.with_borrow_mut(|sites| {
        sites.clear();
        sites.reserve(8192);
    });
    let (a0, _) = counters();
    COUNTING.store(true, Ordering::Relaxed);
    SITES_ON.store(true, Ordering::Relaxed);
    run();
    SITES_ON.store(false, Ordering::Relaxed);
    COUNTING.store(false, Ordering::Relaxed);
    let (a1, _) = counters();
    let sites = SITES.with_borrow_mut(std::mem::take);
    let mut grouped: Vec<(String, usize, usize)> = Vec::new();
    for site in &sites {
        let key = site_of(site, foreign);
        match grouped.iter_mut().find(|(known, _, _)| *known == key) {
            Some(entry) => {
                entry.1 += 1;
                entry.2 += site.size;
            }
            None => grouped.push((key, 1, site.size)),
        }
    }
    grouped.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    println!(
        "SITES | {} | {who} | {} allocations noted (counter {}, backtraces' own included there) in one exchange",
        case.name,
        sites.len(),
        a1 - a0
    );
    for (key, count, bytes) in &grouped {
        println!("SITE | {} | {who} | {count:>3} | {bytes:>6} B | {key}", case.name);
    }
    // One whole trace, to show what the grouping read.
    if let Some(first) = sites.first() {
        println!("TRACE-SAMPLE | {} | {who} |\n{}", case.name, first.trace);
    }
    progress();
}

/// The diagnostic mode: for a steady exchange of cases a and b, the
/// allocations by phase (over 200 exchanges) and by site (one exchange),
/// atomos-http's and h2's.
fn sites_mode() {
    INSTRUMENT.store(true, Ordering::Relaxed);
    phase("sites");
    println!("MACHINE | {}", machine());
    println!(
        "MODE | MEASURE_SITES: phases over 200 steady exchanges, sites of one, after 500 to warm up"
    );
    let cases = cases();
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime");
    let builders: &'static Builders = Box::leak(Box::new(Builders::new()));
    for &case in &cases[..2] {
        let mut ours = AtomosPair::new(case);
        ours.handshake();
        for _ in 0..500 {
            ours.exchange();
        }
        phase_window(case, "atomos", 200, || {
            for _ in 0..200 {
                ours.exchange();
            }
        });
        sites_window(case, "atomos", false, || ours.exchange());

        let mut pair = TokioPair::connect(&rt, builders, case, Kind::H2, Kind::H2);
        pair.round(&rt, 500);
        phase_window(case, "h2", 200, || pair.round(&rt, 200));
        sites_window(case, "h2", true, || pair.round(&rt, 1));
        pair.close(&rt);
    }
    println!("DONE");
}

fn main() {
    watchdog();
    if std::env::var_os("MEASURE_SITES").is_some_and(|value| value == "1") {
        sites_mode();
        return;
    }
    println!("MACHINE | {}", machine());
    let cases = cases();
    for case in &cases {
        println!(
            "CASE | {} | {} {} | {} request fields, request content {} B | {} | {} response fields, response content {} B | {} at once",
            case.name,
            case.method,
            case.target,
            case.request_fields.len(),
            case.request.len(),
            case.status,
            case.response_fields.len(),
            case.response.len(),
            case.concurrent
        );
    }
    println!(
        "SETTINGS | all three | header table {TABLE} | max frame {FRAME} | stream window {STREAM_WINDOW} | connection window {CONNECTION_WINDOW} | streams {STREAMS} | field list {FIELD_LIST} | atomos requests a connection: unbounded (STANDARD 1000)"
    );
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime");
    let builders: &'static Builders = Box::leak(Box::new(Builders::new()));

    // Verification, then measurement, a case at a time, each on its own
    // kept connections.
    println!("== whole exchange per message, both sides (kept connection) ==");
    for &case in &cases {
        phase("verify");
        let mut ours = AtomosPair::new(case);
        ours.handshake();
        let mut pair_h2 = TokioPair::connect(&rt, builders, case, Kind::H2, Kind::H2);
        let mut pair_hyper = TokioPair::connect(&rt, builders, case, Kind::Hyper, Kind::Hyper);

        let mut wires = Vec::new();
        let mut all_same = true;
        {
            let before = ours.wire();
            let (first, steady, same) = verify3(case, "atomos", before, || {
                ours.exchange();
                ours.wire()
            });
            wires.push(("atomos", first, steady));
            all_same &= same;
        }
        for (pair, name) in [(&mut pair_h2, "h2"), (&mut pair_hyper, "hyper")] {
            let before = pair.wire();
            let (first, steady, same) = verify3(case, name, before, || {
                pair.round(&rt, 1);
                pair.wire()
            });
            wires.push((name, first, steady));
            all_same &= same;
        }
        // The cross checks: each foreign side against atomos-http's.
        for (server, client) in [
            (Kind::H2, Kind::Atomos),
            (Kind::Atomos, Kind::H2),
            (Kind::Hyper, Kind::Atomos),
            (Kind::Atomos, Kind::Hyper),
        ] {
            let who = leak(format!("{} server / {} client", server.name(), client.name()));
            let mut pair = TokioPair::connect(&rt, builders, case, server, client);
            let before = pair.wire();
            let (first, steady, same) = verify3(case, who, before, || {
                pair.round(&rt, 1);
                pair.wire()
            });
            wires.push((who, first, steady));
            all_same &= same;
            pair.close(&rt);
        }
        println!(
            "VERIFIED | {} | atomos, h2, hyper and the four cross pairs: method, path, authority, status, content whole and equal, {} messages each | fields identical: {} | wire per message first/steady: {}",
            case.name,
            3 * case.concurrent,
            if all_same { "yes" } else { "NO (VERIFY-DIFF above)" },
            wires
                .iter()
                .map(|(who, first, steady)| format!("{who} {first:.0}/{steady:.0} B"))
                .collect::<Vec<_>>()
                .join(", ")
        );
        let steady = |name: &str| {
            wires
                .iter()
                .find(|(who, _, _)| *who == name)
                .map_or(0.0, |(_, _, steady)| *steady)
        };

        phase("measure exchange");
        let figures = measure_many(&mut [
            &mut |n: usize| (0..n).for_each(|_| ours.exchange()),
            &mut |n: usize| pair_h2.round(&rt, n),
            &mut |n: usize| pair_hyper.round(&rt, n),
        ]);
        let per = case.concurrent;
        for (index, name) in ["atomos", "h2", "hyper"].into_iter().enumerate() {
            let figure = figures[index];
            let extra = if case.response.len() >= 64 << 10 {
                // Response content per second, 10^6 bytes a MB.
                let mb_per_s = case.response.len() as f64 / (figure.ns / per as f64) * 1e3;
                format!(" | {mb_per_s:.0} MB/s response content")
            } else {
                String::new()
            };
            report(case.name, "both", name, steady(name), figure, per, &extra);
        }
        pair_h2.close(&rt);
        pair_hyper.close(&rt);
        drop(ours);
    }

    println!("== memory per connection: idle after the handshake, peer scripted ==");
    phase("memory");
    let case_a = cases[0];
    let local = LocalSet::new();
    for server_side in [true, false] {
        let side = if server_side { "server" } else { "client" };
        memory_row(side, "atomos", || memory_atomos(server_side));
        for kind in [Kind::H2, Kind::Hyper] {
            memory_row(side, kind.name(), || memory_tokio(&rt, &local, builders, case_a, kind, server_side));
        }
    }

    println!("== handshake: preface and SETTINGS each way, acknowledged; connection made and dropped ==");
    phase("handshake totals");
    let mut totals = Vec::new();
    {
        let mut pair = AtomosPair::new(case_a);
        pair.handshake();
        println!("HANDSHAKE | atomos | client to server {} B | server to client {} B", pair.c2s, pair.s2c);
    }
    for kind in [Kind::H2, Kind::Hyper] {
        // The least of three settled handshakes: what each side surely
        // reads.
        let mut least = (u64::MAX, u64::MAX);
        for _ in 0..3 {
            let pair = TokioPair::connect(&rt, builders, case_a, kind, kind);
            least = (least.0.min(pair.c2s.count.get()), least.1.min(pair.s2c.count.get()));
            pair.close(&rt);
        }
        println!(
            "HANDSHAKE | {} | client to server {} B | server to client {} B",
            kind.name(),
            least.0,
            least.1
        );
        totals.push(least);
    }
    phase("measure handshake");
    let watches = (Watch::new(), Watch::new());
    let figures = measure_many(&mut [
        &mut |n: usize| {
            (0..n).for_each(|_| {
                let mut pair = AtomosPair::new(case_a);
                pair.handshake();
                black_box(&pair);
            })
        },
        &mut |n: usize| tokio_handshakes(&rt, &local, builders, case_a, Kind::H2, n, totals[0], &watches),
        &mut |n: usize| tokio_handshakes(&rt, &local, builders, case_a, Kind::Hyper, n, totals[1], &watches),
    ]);
    for (index, name) in ["atomos", "h2", "hyper"].into_iter().enumerate() {
        report("handshake", "both", name, 0.0, figures[index], 1, "");
    }

    // What one allocation and its free cost here, counter included.
    println!("== allocation alone ==");
    phase("allocation");
    let figure = measure(|n| {
        (0..n).for_each(|_| {
            black_box(Vec::<u8>::with_capacity(black_box(24)));
        })
    });
    report("-", "alloc+free", "std", 0.0, figure, 1, "");
    println!("DONE");
}
```

## The raw numbers

Each `ROW`: the case, the side, the implementation, the median time per
message, allocations and bytes allocated per message (medians), the bytes
on the wire per message in the steady state, the fastest and the slowest
of the fifteen rounds' times per message, and the messages in each round;
for case `c`, the response's content per second. A `mem.idle` row: the
bytes one side holds idle after its handshake, the blocks of them, and
what it wrote. `VERIFIED` names what was read back before the case's
figures; `alloc+free` is the allocator's own cost, for scale.

Run 1 (2026-12-28):

```text
MACHINE | host atomos-build8 | cpu AMD EPYC 9V45 96-Core Processor | 64 cpus | loadavg 54.26 48.03 47.29 46/9703 3576016
CASE | a.get-1k | GET /articles/2026/12/http-messages.html?ref=home | 10 request fields, request content 0 B | 200 | 4 response fields, response content 1024 B | 1 at once
CASE | b.post-16k | POST /v1/uploads | 3 request fields, request content 16384 B | 204 | 2 response fields, response content 0 B | 1 at once
CASE | c.get-256k | GET /files/archive.bin | 10 request fields, request content 0 B | 200 | 4 response fields, response content 262144 B | 1 at once
CASE | d.get-1k-x16 | GET /articles/2026/12/http-messages.html?ref=home | 10 request fields, request content 0 B | 200 | 4 response fields, response content 1024 B | 16 at once
SETTINGS | all three | header table 4096 | max frame 16384 | stream window 262144 | connection window 1048576 | streams 100 | field list 65536 | atomos requests a connection: unbounded (STANDARD 1000)
== whole exchange per message, both sides (kept connection) ==
VERIFIED | a.get-1k | atomos, h2, hyper and the four cross pairs: method, path, authority, status, content whole and equal, 3 messages each | fields identical: yes | wire per message first/steady: atomos 1412/1109 B, h2 1412/1109 B, hyper 1412/1109 B, h2 server / atomos client 1564/1109 B, atomos server / h2 client 1412/1109 B, hyper server / atomos client 1564/1109 B, atomos server / hyper client 1412/1109 B
ROW | a.get-1k     | both       | atomos |     5877.5 ns |   26.00 allocs |      3298 B alloc | wire    1109 B | spread 4235.9..6232.6 | n=14531
ROW | a.get-1k     | both       | h2     |    10117.5 ns |   35.00 allocs |      5086 B alloc | wire    1109 B | spread 8262.7..10486.0 | n=7353
ROW | a.get-1k     | both       | hyper  |    12165.3 ns |   39.00 allocs |      7622 B alloc | wire    1109 B | spread 9752.2..12727.6 | n=6476
VERIFIED | b.post-16k | atomos, h2, hyper and the four cross pairs: method, path, authority, status, content whole and equal, 3 messages each | fields identical: yes | wire per message first/steady: atomos 16508/16437 B, h2 16508/16437 B, hyper 16508/16437 B, h2 server / atomos client 16660/16437 B, atomos server / h2 client 16508/16437 B, hyper server / atomos client 16660/16437 B, atomos server / hyper client 16508/16437 B
ROW | b.post-16k   | both       | atomos |     3958.7 ns |   15.00 allocs |      1062 B alloc | wire   16437 B | spread 2988.0..4110.8 | n=14849
ROW | b.post-16k   | both       | h2     |     8389.1 ns |   23.01 allocs |     27287 B alloc | wire   16437 B | spread 6809.8..8728.7 | n=7061
ROW | b.post-16k   | both       | hyper  |    11388.2 ns |   28.01 allocs |     31151 B alloc | wire   16437 B | spread 9978.5..12053.9 | n=4980
VERIFIED | c.get-256k | atomos, h2, hyper and the four cross pairs: method, path, authority, status, content whole and equal, 3 messages each | fields identical: yes | wire per message first/steady: atomos 262648/262347 B, h2 262648/262360 B, hyper 262648/262360 B, h2 server / atomos client 262800/262373 B, atomos server / h2 client 262648/262360 B, hyper server / atomos client 262800/262373 B, atomos server / hyper client 262648/262360 B
ROW | c.get-256k   | both       | atomos |    15992.5 ns |   26.00 allocs |      3212 B alloc | wire  262347 B | spread 13208.8..18666.5 | n=3414 | 16392 MB/s response content
ROW | c.get-256k   | both       | h2     |    37306.4 ns |   83.00 allocs |    399058 B alloc | wire  262360 B | spread 32433.0..44386.0 | n=1591 | 7027 MB/s response content
ROW | c.get-256k   | both       | hyper  |    40272.0 ns |   87.00 allocs |    401594 B alloc | wire  262360 B | spread 33721.7..62078.7 | n=1421 | 6509 MB/s response content
VERIFIED | d.get-1k-x16 | atomos, h2, hyper and the four cross pairs: method, path, authority, status, content whole and equal, 48 messages each | fields identical: yes | wire per message first/steady: atomos 1128/1109 B, h2 1128/1109 B, hyper 1128/1109 B, h2 server / atomos client 1137/1109 B, atomos server / h2 client 1128/1109 B, hyper server / atomos client 1137/1109 B, atomos server / hyper client 1128/1109 B
ROW | d.get-1k-x16 | both       | atomos |     5890.1 ns |   26.00 allocs |      3298 B alloc | wire    1109 B | spread 4022.0..6209.5 | n=600
ROW | d.get-1k-x16 | both       | h2     |     9311.7 ns |   35.29 allocs |      6228 B alloc | wire    1109 B | spread 7318.1..9708.1 | n=387
ROW | d.get-1k-x16 | both       | hyper  |    11211.7 ns |   39.29 allocs |      8764 B alloc | wire    1109 B | spread 8798.8..11911.6 | n=318
== memory per connection: idle after the handshake, peer scripted ==
ROW | mem.idle     | server     | atomos | live    1675 B (heap 923 + inline 752) | blocks 3 | wrote 61 B | spread 1675..1675
ROW | mem.idle     | server     | h2     | live   31928 B (heap 31928 + inline 0) | blocks 7 | wrote 61 B | spread 31928..31928
ROW | mem.idle     | server     | hyper  | live   32440 B (heap 32440 + inline 0) | blocks 7 | wrote 61 B | spread 32440..32440
ROW | mem.idle     | client     | atomos | live    1645 B (heap 893 + inline 752) | blocks 3 | wrote 91 B | spread 1645..1645
ROW | mem.idle     | client     | h2     | live   31960 B (heap 31928 + inline 32) | blocks 7 | wrote 91 B | spread 31960..31960
ROW | mem.idle     | client     | hyper  | live   40072 B (heap 40056 + inline 16) | blocks 16 | wrote 91 B | spread 40072..40072
== handshake: preface and SETTINGS each way, acknowledged; connection made and dropped ==
HANDSHAKE | atomos | client to server 91 B | server to client 61 B
HANDSHAKE | h2 | client to server 91 B | server to client 61 B
HANDSHAKE | hyper | client to server 91 B | server to client 61 B
ROW | handshake    | both       | atomos |      543.9 ns |    8.00 allocs |      1831 B alloc | wire       0 B | spread 524.9..799.3 | n=108388
ROW | handshake    | both       | h2     |     5129.1 ns |   28.00 allocs |     64720 B alloc | wire       0 B | spread 5076.4..8983.4 | n=11642
ROW | handshake    | both       | hyper  |     6558.5 ns |   37.00 allocs |     73232 B alloc | wire       0 B | spread 6263.6..8928.4 | n=9451
== allocation alone ==
ROW | -            | alloc+free | std    |       47.3 ns |    1.00 allocs |        24 B alloc | wire       0 B | spread 35.3..75.2 | n=1648669
DONE
```

Run 2 (2026-12-28):

```text
MACHINE | host atomos-build18 | cpu AMD EPYC 9V45 96-Core Processor | 64 cpus | loadavg 167.47 222.94 157.57 112/5602 665325
CASE | a.get-1k | GET /articles/2026/12/http-messages.html?ref=home | 10 request fields, request content 0 B | 200 | 4 response fields, response content 1024 B | 1 at once
CASE | b.post-16k | POST /v1/uploads | 3 request fields, request content 16384 B | 204 | 2 response fields, response content 0 B | 1 at once
CASE | c.get-256k | GET /files/archive.bin | 10 request fields, request content 0 B | 200 | 4 response fields, response content 262144 B | 1 at once
CASE | d.get-1k-x16 | GET /articles/2026/12/http-messages.html?ref=home | 10 request fields, request content 0 B | 200 | 4 response fields, response content 1024 B | 16 at once
SETTINGS | all three | header table 4096 | max frame 16384 | stream window 262144 | connection window 1048576 | streams 100 | field list 65536 | atomos requests a connection: unbounded (STANDARD 1000)
== whole exchange per message, both sides (kept connection) ==
VERIFIED | a.get-1k | atomos, h2, hyper and the four cross pairs: method, path, authority, status, content whole and equal, 3 messages each | fields identical: yes | wire per message first/steady: atomos 1412/1109 B, h2 1412/1109 B, hyper 1412/1109 B, h2 server / atomos client 1564/1109 B, atomos server / h2 client 1412/1109 B, hyper server / atomos client 1564/1109 B, atomos server / hyper client 1412/1109 B
ROW | a.get-1k     | both       | atomos |     4138.2 ns |   26.00 allocs |      3298 B alloc | wire    1109 B | spread 4002.3..5027.1 | n=9553
ROW | a.get-1k     | both       | h2     |     8033.6 ns |   35.00 allocs |      5086 B alloc | wire    1109 B | spread 7596.1..9141.5 | n=5630
ROW | a.get-1k     | both       | hyper  |     9392.8 ns |   39.00 allocs |      7622 B alloc | wire    1109 B | spread 9230.3..11768.3 | n=4731
VERIFIED | b.post-16k | atomos, h2, hyper and the four cross pairs: method, path, authority, status, content whole and equal, 3 messages each | fields identical: yes | wire per message first/steady: atomos 16508/16437 B, h2 16508/16437 B, hyper 16508/16437 B, h2 server / atomos client 16660/16437 B, atomos server / h2 client 16508/16437 B, hyper server / atomos client 16660/16437 B, atomos server / hyper client 16508/16437 B
ROW | b.post-16k   | both       | atomos |     2717.8 ns |   15.00 allocs |      1062 B alloc | wire   16437 B | spread 2679.9..3257.1 | n=17702
ROW | b.post-16k   | both       | h2     |     6460.1 ns |   23.01 allocs |     27287 B alloc | wire   16437 B | spread 6365.0..7059.6 | n=7903
ROW | b.post-16k   | both       | hyper  |     8993.7 ns |   28.01 allocs |     31150 B alloc | wire   16437 B | spread 8855.7..9843.1 | n=5877
VERIFIED | c.get-256k | atomos, h2, hyper and the four cross pairs: method, path, authority, status, content whole and equal, 3 messages each | fields identical: yes | wire per message first/steady: atomos 262648/262347 B, h2 262648/262360 B, hyper 262648/262360 B, h2 server / atomos client 262800/262373 B, atomos server / h2 client 262648/262360 B, hyper server / atomos client 262800/262373 B, atomos server / hyper client 262648/262360 B
ROW | c.get-256k   | both       | atomos |    15344.3 ns |   26.00 allocs |      3212 B alloc | wire  262347 B | spread 12590.4..20367.4 | n=4597 | 17084 MB/s response content
ROW | c.get-256k   | both       | h2     |    37412.3 ns |   83.00 allocs |    399058 B alloc | wire  262360 B | spread 28565.1..49073.6 | n=2076 | 7007 MB/s response content
ROW | c.get-256k   | both       | hyper  |    39498.3 ns |   87.00 allocs |    401594 B alloc | wire  262360 B | spread 31870.4..52783.4 | n=1897 | 6637 MB/s response content
VERIFIED | d.get-1k-x16 | atomos, h2, hyper and the four cross pairs: method, path, authority, status, content whole and equal, 48 messages each | fields identical: yes | wire per message first/steady: atomos 1128/1109 B, h2 1128/1109 B, hyper 1128/1109 B, h2 server / atomos client 1137/1109 B, atomos server / h2 client 1128/1109 B, hyper server / atomos client 1137/1109 B, atomos server / hyper client 1128/1109 B
ROW | d.get-1k-x16 | both       | atomos |     4906.6 ns |   26.00 allocs |      3298 B alloc | wire    1109 B | spread 4462.8..6285.1 | n=588
ROW | d.get-1k-x16 | both       | h2     |     8376.2 ns |   35.29 allocs |      6228 B alloc | wire    1109 B | spread 7778.7..9683.0 | n=366
ROW | d.get-1k-x16 | both       | hyper  |    10212.3 ns |   39.29 allocs |      8765 B alloc | wire    1109 B | spread 9483.2..12291.8 | n=278
== memory per connection: idle after the handshake, peer scripted ==
ROW | mem.idle     | server     | atomos | live    1675 B (heap 923 + inline 752) | blocks 3 | wrote 61 B | spread 1675..1675
ROW | mem.idle     | server     | h2     | live   31928 B (heap 31928 + inline 0) | blocks 7 | wrote 61 B | spread 31928..31928
ROW | mem.idle     | server     | hyper  | live   32440 B (heap 32440 + inline 0) | blocks 7 | wrote 61 B | spread 32440..32440
ROW | mem.idle     | client     | atomos | live    1645 B (heap 893 + inline 752) | blocks 3 | wrote 91 B | spread 1645..1645
ROW | mem.idle     | client     | h2     | live   31960 B (heap 31928 + inline 32) | blocks 7 | wrote 91 B | spread 31960..31960
ROW | mem.idle     | client     | hyper  | live   40072 B (heap 40056 + inline 16) | blocks 16 | wrote 91 B | spread 40072..40072
== handshake: preface and SETTINGS each way, acknowledged; connection made and dropped ==
HANDSHAKE | atomos | client to server 91 B | server to client 61 B
HANDSHAKE | h2 | client to server 91 B | server to client 61 B
HANDSHAKE | hyper | client to server 91 B | server to client 61 B
ROW | handshake    | both       | atomos |      528.9 ns |    8.00 allocs |      1831 B alloc | wire       0 B | spread 499.2..629.0 | n=102744
ROW | handshake    | both       | h2     |     5044.1 ns |   28.00 allocs |     64720 B alloc | wire       0 B | spread 4855.5..5441.6 | n=11610
ROW | handshake    | both       | hyper  |     6392.3 ns |   37.00 allocs |     73232 B alloc | wire       0 B | spread 6149.6..6697.2 | n=8839
== allocation alone ==
ROW | -            | alloc+free | std    |       35.4 ns |    1.00 allocs |        24 B alloc | wire       0 B | spread 35.1..35.8 | n=1709274
DONE
```

## The conclusion

The owner's condition holds on every figure, in both runs: the adopted
code is faster than h2 0.4.21 as published, and than hyper on it, in
every case's time per request and in throughput; it holds about a
nineteenth of their memory per idle connection; and it allocates fewer
times and fewer bytes per message, per connection's handshake and per
content byte (h2 and hyper allocate the buffers a response's content is
read into, about one and a half times the content a message; atomos-http
hands its caller the received bytes where they lie).
Decision 0436's Measurement gives run 1's figures. The first build
allocated more than h2 on three of the four cases, two allocations a
field read, and copied `:path` and `:authority` out of the decoded block;
a block's fields now share one buffer, and the pseudo-fields are read in
place. Wire bytes are the same for all three but case `c`, where atomos-http's
exchange is 13 bytes shorter.
