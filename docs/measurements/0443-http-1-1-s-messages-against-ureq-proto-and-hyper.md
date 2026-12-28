# 0443 -- HTTP/1.1's messages: atomos-http against ureq-proto and hyper

**Date:** 2026-12-26; run H 2026-12-28
**Question:** Is the adopted code of `atomos-http` (decision 0395) at
least as fast as the original it was adopted from, ureq-proto 0.7.2, on
every measured case, as the owner's D-20261226-1648 asks -- and where does
it stand against hyper 1.13.1, in time and in allocations per message?
**Answer:** **Faster than ureq-proto on all eight cases, by 1.7 to 2.7
times, with fewer allocations on all eight; faster than hyper on all
eight too, which allocates fewer times on the four servers and on one
client.** On a
kept-alive connection, a server takes 638 to 1121 ns a message against
ureq-proto's 1120 to 2235 ns and hyper's 1214 to 2315 ns, a client 516 to
1859 ns against 1384 to 3307 ns and 1622 to 3851 ns. hyper's servers
allocate fewer times (6 to 14 against 11 to 20), and its client of the
chunked `POST` (11 against 12). The heads alone are where
time is left: a browser's request takes 554 ns against `httparse`'s 126
ns, which scans with SIMD.

---

## Input and hardware

- **Messages:** four exchanges, each written by the program itself and
  read back by all three implementations before a figure is taken -- the
  same bytes out of all three, but for ureq-proto's and hyper's field
  names in lower case:
  - `a.get-len`: a browser's `GET` of 484 bytes; a `200` of 1 KiB by
    length;
  - `b.post-len`: a `POST` of 4 KiB by length; a `204`;
  - `c.post-chk`: a `POST` of four chunks of 1 KiB; a `200` of 16 bytes;
  - `d.get-chk`: the same `GET`; a `200` of four chunks of 1 KiB.
- **Hardware:** the Azure build VMs `atomos-build12` (run F),
  `atomos-build21` (run E) and `atomos-build10` (run G): AMD EPYC 9V45,
  64 processors, Debian 13, Linux 6.12, Rust 1.101; none quiet (loads 32,
  186 and 80 to 140 on 64 processors, each run's `MACHINE` line). The
  comparison holds across the three loads; the nanoseconds are a loaded
  machine's and no reference.
- **Before:** ureq-proto 0.7.2 from crates.io, unchanged, driven as its
  documentation drives it, its `http` request and response built per
  message; hyper 1.13.1 on Tokio's current-thread runtime over an
  in-memory duplex, whose cost its figures include. **After:**
  `atomos-http` as the block httpmessages adopted it (runs E and F: the
  tree the block's first stage 1 passed on; run G: after its review's
  mends).

## The method

Each side of each exchange is driven over bytes in memory, the machine
kept from one message to the next (a kept-alive connection) for the
whole-exchange rows and made afresh per message for the phases. Each
implementation's round size `n` is calibrated and warmed up first; then
fifteen rounds of each, interleaved (one of each in turn), so that a
drift of the machine's load falls on all alike. Time: the median of the
fifteen rounds' times per message. Allocations: a
counting `GlobalAlloc` around the system's allocator, the count and the
bytes per message. Release profile, `debug = false`.

## The program

A package of its own, outside the workspace: an allocator that counts is
`unsafe` (CONTRIBUTING.md section 3 allows it in none of this crate's
code), and hyper needs Tokio, which `deny.toml` keeps out of atomos's
graph (section 14), so the program is kept here, whole, rather than as a
target of the tree. To run it again -- for HTTP/2 on the same model, or
after any change to the crate -- lay it beside the tree's `crates/`:

```text
measure-httpmessages/Cargo.toml
measure-httpmessages/src/main.rs
```

and run it on a build VM (it is a measurement: never on the workstation):

```text
~/tcc/atomos-coordination/vm-run.sh <worktree> -- cargo run --release --manifest-path measure-httpmessages/Cargo.toml
```

Delete the directory after: it is no file of the tree.

```toml
[package]
name = "measure-httpmessages"
version = "0.0.0"
edition = "2024"
publish = false

# A package of its own: outside the main workspace.
[workspace]

[dependencies]
atomos-http = { path = "../crates/atomos-http" }
ureq-proto = "=0.7.2"
hyper = { version = "=1.13.1", features = ["server", "client", "http1"] }
tokio = { version = "=1.55.0", features = ["rt", "io-util", "macros"] }
http-body-util = "=0.1.5"
bytes = "=1.12.2"
http = "=1.6.0"
httparse = "=1.10.1"

[profile.release]
debug = false
```

```rust
//! Measurement 0443: allocations and time per HTTP/1.1 message for
//! atomos-http, ureq-proto 0.7.2 and hyper 1.13.1.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::RefCell;
use std::convert::Infallible;
use std::hint::black_box;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use atomos_http::{
    Fields, Framing, Head, Limits, MessageLimits, Request, RequestLine, Response, Scheme,
    StatusLine, client, server,
};
use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, SizeHint};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// ------------------------------------------------------------------ counting

struct Counting;

static ALLOCS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(new_size as u64, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn counters() -> (u64, u64) {
    (ALLOCS.load(Ordering::Relaxed), BYTES.load(Ordering::Relaxed))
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

/// Messages per round for `round`, so that a round lasts ~ROUND_TARGET;
/// the calibration warms it up.
fn calibrate(round: &mut dyn FnMut(usize)) -> usize {
    let mut n = 64;
    loop {
        let start = Instant::now();
        round(n);
        let took = start.elapsed();
        if took >= ROUND_TARGET / 8 || n >= 4_000_000 {
            let per = took.as_nanos() as f64 / n as f64;
            return ((ROUND_TARGET.as_nanos() as f64 / per.max(1.0)) as usize)
                .clamp(200, 4_000_000);
        }
        n *= 4;
    }
}

/// Each `round(n)` performs n messages. Calibrated and warmed up, then
/// ROUNDS rounds with the competitors' rounds interleaved (A B C A B C ...),
/// so that the VM's load drift falls on each alike; median ns and
/// allocations per message.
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

fn report(case: &str, side: &str, implementation: &str, out_bytes: usize, figure: Figure) {
    println!(
        "ROW | {case:<10} | {side:<26} | {implementation:<11} | {:>9.1} ns | {:>7.2} allocs | {:>8.0} B alloc | out {:>5} B | spread {:.1}..{:.1} | n={}",
        figure.ns,
        figure.allocs,
        figure.bytes,
        out_bytes,
        figure.ns_min,
        figure.ns_max,
        figure.per_round
    );
}

// ------------------------------------------------------------------ cases

const LIMITS: MessageLimits = MessageLimits {
    head: Limits::STANDARD,
    length: 1 << 20,
    extension: 64,
    trailers: 256,
    interim: 4,
};

const CHUNK: usize = 1024;

#[derive(Clone, Copy)]
enum Content {
    None,
    Length(&'static [u8]),
    Chunked(&'static [u8]),
}

impl Content {
    fn bytes(self) -> &'static [u8] {
        match self {
            Content::None => &[],
            Content::Length(bytes) | Content::Chunked(bytes) => bytes,
        }
    }

    /// The writes a sender makes: the whole for a length, 1 KiB chunks.
    fn pieces(self) -> std::slice::Chunks<'static, u8> {
        match self {
            Content::None => {
                const NONE: &[u8] = &[];
                NONE.chunks(1)
            }
            Content::Length(bytes) => bytes.chunks(bytes.len()),
            Content::Chunked(bytes) => bytes.chunks(CHUNK),
        }
    }

    fn framing(self) -> Framing {
        match self {
            Content::None => Framing::Empty,
            Content::Length(bytes) => Framing::Length(bytes.len() as u64),
            Content::Chunked(_) => Framing::Chunked,
        }
    }

    /// The framing field and empty line, then the content, as sent.
    fn wire_tail(self, out: &mut Vec<u8>) {
        match self {
            Content::None => out.extend_from_slice(b"\r\n"),
            Content::Length(bytes) => {
                out.extend_from_slice(format!("Content-Length: {}\r\n\r\n", bytes.len()).as_bytes());
                out.extend_from_slice(bytes);
            }
            Content::Chunked(bytes) => {
                out.extend_from_slice(b"Transfer-Encoding: chunked\r\n\r\n");
                for chunk in bytes.chunks(CHUNK) {
                    out.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
                    out.extend_from_slice(chunk);
                    out.extend_from_slice(b"\r\n");
                }
                out.extend_from_slice(b"0\r\n\r\n");
            }
        }
    }
}

type FieldList = &'static [(&'static str, &'static str)];

struct Case {
    name: &'static str,
    method: &'static str,
    target: &'static str,
    host: &'static str,
    /// The caller's fields beside Host, Connection and framing.
    request_fields: FieldList,
    request: Content,
    status: u16,
    response_fields: FieldList,
    response: Content,
    /// Pre-built: what a server reads, what a client reads.
    request_wire: Vec<u8>,
    response_wire: Vec<u8>,
    absolute_uri: String,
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

const SMALL: FieldList = &[
    ("Date", "Sat, 26 Dec 2026 12:00:00 GMT"),
    ("Server", "measure"),
    ("Content-Type", "application/json"),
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

fn phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        _ => unreachable!(),
    }
}

#[allow(clippy::too_many_arguments)]
fn case(
    name: &'static str,
    method: &'static str,
    target: &'static str,
    host: &'static str,
    request_fields: FieldList,
    keep_alive_field: bool,
    request: Content,
    status: u16,
    response_fields: FieldList,
    response: Content,
) -> &'static Case {
    let mut request_wire = format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\n").into_bytes();
    for (name, value) in request_fields {
        request_wire.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    if keep_alive_field {
        request_wire.extend_from_slice(b"Connection: keep-alive\r\n");
    }
    request.wire_tail(&mut request_wire);
    let mut response_wire = format!("HTTP/1.1 {status} {}\r\n", phrase(status)).into_bytes();
    for (name, value) in response_fields {
        response_wire.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    response.wire_tail(&mut response_wire);
    Box::leak(Box::new(Case {
        name,
        method,
        target,
        host,
        request_fields,
        request,
        status,
        response_fields,
        response,
        request_wire,
        response_wire,
        absolute_uri: format!("http://{host}{target}"),
    }))
}

fn cases() -> Vec<&'static Case> {
    let page = pattern(1024, 1);
    let upload = pattern(4096, 2);
    let small: &'static [u8] = b"{\"stored\":true}\n";
    let chunks = pattern(4096, 3);
    vec![
        case(
            "a.get-len",
            "GET",
            "/articles/2026/12/http-messages.html?ref=home",
            "www.example.test",
            BROWSER,
            true,
            Content::None,
            200,
            PAGE,
            Content::Length(page),
        ),
        case(
            "b.post-len",
            "POST",
            "/v1/uploads",
            "api.example.test",
            UPLOAD,
            false,
            Content::Length(upload),
            204,
            NO_CONTENT,
            Content::None,
        ),
        case(
            "c.post-chk",
            "POST",
            "/v1/uploads",
            "api.example.test",
            UPLOAD,
            false,
            Content::Chunked(upload),
            200,
            SMALL,
            Content::Length(small),
        ),
        case(
            "d.get-chk",
            "GET",
            "/articles/2026/12/http-messages.html?ref=home",
            "www.example.test",
            BROWSER,
            true,
            Content::None,
            200,
            PAGE,
            Content::Chunked(chunks),
        ),
    ]
}

// ------------------------------------------------------------------ verification

/// One message read by httparse and a plain framing reader; none where it
/// has not come whole.
#[derive(Debug)]
struct Wire {
    start: String,
    fields: Vec<(String, Vec<u8>)>,
    content: Vec<u8>,
    total: usize,
    chunked: bool,
}

impl Wire {
    fn field(&self, name: &str) -> Option<&[u8]> {
        self.fields
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_slice())
    }
}

fn read_wire(bytes: &[u8], request: bool) -> Option<Wire> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let (head, start, status) = if request {
        let mut parsed = httparse::Request::new(&mut headers);
        let httparse::Status::Complete(head) = parsed.parse(bytes).expect("a request") else {
            return None;
        };
        assert_eq!(parsed.version, Some(1));
        let start = format!("{} {}", parsed.method.unwrap(), parsed.path.unwrap());
        let fields = parsed
            .headers
            .iter()
            .map(|h| (h.name.to_owned(), h.value.to_vec()))
            .collect::<Vec<_>>();
        (head, start, (0, fields))
    } else {
        let mut parsed = httparse::Response::new(&mut headers);
        let httparse::Status::Complete(head) = parsed.parse(bytes).expect("a response") else {
            return None;
        };
        assert_eq!(parsed.version, Some(1));
        let code = parsed.code.unwrap();
        let fields = parsed
            .headers
            .iter()
            .map(|h| (h.name.to_owned(), h.value.to_vec()))
            .collect::<Vec<_>>();
        (head, code.to_string(), (code, fields))
    };
    let (code, fields) = status;
    let mut wire = Wire {
        start,
        fields,
        content: Vec::new(),
        total: head,
        chunked: false,
    };
    let rest = &bytes[head..];
    if let Some(coding) = wire.field("transfer-encoding") {
        assert!(coding.eq_ignore_ascii_case(b"chunked"));
        assert!(wire.field("content-length").is_none());
        wire.chunked = true;
        let mut at = 0;
        loop {
            let line_end = rest[at..].windows(2).position(|w| w == b"\r\n")? + at;
            let size = usize::from_str_radix(std::str::from_utf8(&rest[at..line_end]).unwrap(), 16)
                .expect("hex size");
            at = line_end + 2;
            if size == 0 {
                if rest.len() < at + 2 {
                    return None;
                }
                assert_eq!(&rest[at..at + 2], b"\r\n", "no trailers");
                at += 2;
                break;
            }
            if rest.len() < at + size + 2 {
                return None;
            }
            wire.content.extend_from_slice(&rest[at..at + size]);
            assert_eq!(&rest[at + size..at + size + 2], b"\r\n");
            at += size + 2;
        }
        wire.total += at;
    } else if let Some(length) = wire.field("content-length") {
        let length: usize = std::str::from_utf8(length).unwrap().parse().unwrap();
        if rest.len() < length {
            return None;
        }
        wire.content.extend_from_slice(&rest[..length]);
        wire.total += length;
    } else {
        assert!(request || code == 204, "a response without framing");
    }
    Some(wire)
}

/// A server's output: one response, the case's, nothing after it.
fn check_response(case: &Case, out: &[u8], who: &str) {
    let wire = read_wire(out, false).unwrap_or_else(|| panic!("{who}: a whole response"));
    assert_eq!(wire.total, out.len(), "{who}: one response, nothing after");
    assert_eq!(wire.start, case.status.to_string(), "{who}");
    assert_eq!(wire.content, case.response.bytes(), "{who}: response content");
    assert_eq!(
        wire.chunked,
        matches!(case.response, Content::Chunked(_)),
        "{who}: framing"
    );
    assert!(
        wire.field("connection")
            .is_none_or(|v| !v.eq_ignore_ascii_case(b"close")),
        "{who}: kept"
    );
    for (name, value) in case.response_fields {
        assert_eq!(wire.field(name), Some(value.as_bytes()), "{who}: {name}");
    }
}

/// A client's output: one request, the case's, nothing after it.
fn check_request(case: &Case, out: &[u8], who: &str) {
    let wire = read_wire(out, true).unwrap_or_else(|| panic!("{who}: a whole request"));
    assert_eq!(wire.total, out.len(), "{who}: one request, nothing after");
    assert_eq!(wire.start, format!("{} {}", case.method, case.target), "{who}");
    assert_eq!(wire.content, case.request.bytes(), "{who}: request content");
    assert_eq!(
        wire.chunked,
        matches!(case.request, Content::Chunked(_)),
        "{who}: framing"
    );
    assert_eq!(wire.field("host"), Some(case.host.as_bytes()), "{who}: host");
    for (name, value) in case.request_fields {
        assert_eq!(wire.field(name), Some(value.as_bytes()), "{who}: {name}");
    }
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

/// Phases, cumulative: 1 head read, 2 + content read, 3 + response built,
/// 4 + response head written, 5 the whole exchange on a kept connection.
struct AtomosServer {
    case: &'static Case,
    receiving: Option<server::Receiving>,
    out: Vec<u8>,
    content: Vec<u8>,
    none: Fields,
    at: usize,
}

impl AtomosServer {
    fn new(case: &'static Case) -> Self {
        Self {
            case,
            receiving: Some(server::Receiving::new(LIMITS, Scheme::Http)),
            out: Vec::with_capacity(64 << 10),
            content: Vec::with_capacity(64 << 10),
            none: Fields::default(),
            at: 0,
        }
    }

    fn message(&mut self, upto: u8) {
        let case: &'static Case = self.case;
        let wire: &'static [u8] = &case.request_wire[..];
        let receiving = if upto >= 5 {
            self.receiving.take().expect("kept")
        } else {
            server::Receiving::new(LIMITS, Scheme::Http)
        };
        let server::Heard::Arrived(server::Arrival {
            request,
            taken,
            next,
        }) = receiving.read(wire).expect("reads")
        else {
            panic!("whole");
        };
        black_box(&request);
        if upto == 1 {
            return;
        }
        let mut at = taken;
        self.content.clear();
        let answer = match next {
            server::Next::Answer(answer) => answer,
            server::Next::Content(mut content) => {
                loop {
                    let piece = content.read(&wire[at..]).expect("content reads");
                    self.content
                        .extend_from_slice(&wire[at..][piece.content.clone()]);
                    at += piece.taken;
                    if content.ended() {
                        break;
                    }
                    assert!(piece.taken > 0, "stalled");
                }
                content.answer()
            }
            server::Next::Expecting(_) => unreachable!(),
        };
        self.at = at;
        if upto == 2 {
            return;
        }
        let response = atomos_response(self.case);
        if upto == 3 {
            black_box(&response);
            return;
        }
        self.out.clear();
        let responded = answer
            .respond(&response, self.case.response.framing(), &mut self.out)
            .expect("responds");
        if upto == 4 {
            black_box(&self.out);
            return;
        }
        let done = match responded {
            server::Responded::Done(done) => done,
            server::Responded::Sending(mut sending) => {
                for piece in self.case.response.pieces() {
                    sending.write(piece, &mut self.out).expect("written");
                }
                sending.finish(&self.none, &mut self.out).expect("finished")
            }
        };
        match done.next() {
            server::After::Next(receiving) => self.receiving = Some(receiving),
            other => panic!("not kept: {other:?}"),
        }
        black_box(&self.out);
    }
}

/// Phases, cumulative: 1 request built, 2 + head written, 3 + content
/// written, 4 + response head read, 5 the whole exchange, kept.
struct AtomosClient {
    case: &'static Case,
    idle: Option<client::Idle>,
    out: Vec<u8>,
    content: Vec<u8>,
    none: Fields,
    at: usize,
}

impl AtomosClient {
    fn new(case: &'static Case) -> Self {
        Self {
            case,
            idle: Some(client::Idle::new(LIMITS)),
            out: Vec::with_capacity(64 << 10),
            content: Vec::with_capacity(64 << 10),
            none: Fields::default(),
            at: 0,
        }
    }

    fn message(&mut self, upto: u8) {
        let case: &'static Case = self.case;
        let wire: &'static [u8] = &case.response_wire[..];
        let request = atomos_request(self.case);
        if upto == 1 {
            black_box(&request);
            return;
        }
        let idle = if upto >= 5 {
            self.idle.take().expect("kept")
        } else {
            client::Idle::new(LIMITS)
        };
        self.out.clear();
        let requesting = idle
            .request(request, self.case.request.framing())
            .expect("a request");
        let sent = requesting.send(&mut self.out);
        if upto == 2 {
            black_box(&self.out);
            return;
        }
        let receiving = match sent {
            client::Sent::Receiving(receiving) => receiving,
            client::Sent::Uploading(mut uploading) => {
                for piece in self.case.request.pieces() {
                    uploading.write(piece, &mut self.out).expect("written");
                }
                uploading.finish(&self.none, &mut self.out).expect("finished")
            }
            client::Sent::Awaiting(_) => unreachable!(),
        };
        if upto == 3 {
            black_box(&self.out);
            return;
        }
        let client::Heard::Final {
            response,
            taken,
            next,
        } = receiving.read(wire).expect("reads")
        else {
            panic!("final");
        };
        black_box(&response);
        if upto == 4 {
            return;
        }
        let mut at = taken;
        self.content.clear();
        let done = match next {
            client::Downloaded::Done(done) => done,
            client::Downloaded::Content(mut downloading) => {
                loop {
                    let piece = downloading.read(&wire[at..]).expect("content reads");
                    self.content
                        .extend_from_slice(&wire[at..][piece.content.clone()]);
                    at += piece.taken;
                    if downloading.ended() {
                        break;
                    }
                    assert!(piece.taken > 0, "stalled");
                }
                downloading.finish().expect("finished")
            }
        };
        self.at = at;
        self.idle = Some(done.next(wire.len() - at).expect("kept"));
    }
}

// ------------------------------------------------------------------ ureq-proto

use ureq_proto::client as uclient;
use ureq_proto::server as userver;

fn ureq_response(case: &Case) -> http::Response<()> {
    let mut builder = http::Response::builder().status(case.status);
    for (name, value) in case.response_fields {
        builder = builder.header(*name, *value);
    }
    if let Content::Length(bytes) = case.response {
        builder = builder.header(http::header::CONTENT_LENGTH, bytes.len() as u64);
    }
    builder.body(()).expect("a response")
}

fn ureq_request(case: &Case) -> http::Request<()> {
    let mut builder = http::Request::builder()
        .method(case.method)
        .uri(case.absolute_uri.as_str());
    for (name, value) in case.request_fields {
        builder = builder.header(*name, *value);
    }
    if let Content::Length(bytes) = case.request {
        builder = builder.header(http::header::CONTENT_LENGTH, bytes.len() as u64);
    }
    builder.body(()).expect("a request")
}

struct UreqServer {
    case: &'static Case,
    out: Vec<u8>,
    written: usize,
    content: Vec<u8>,
    content_length: usize,
    at: usize,
}

impl UreqServer {
    fn new(case: &'static Case) -> Self {
        Self {
            case,
            out: vec![0; 64 << 10],
            written: 0,
            content: vec![0; 64 << 10],
            content_length: 0,
            at: 0,
        }
    }

    fn message(&mut self, upto: u8) {
        let case: &'static Case = self.case;
        let wire: &'static [u8] = &case.request_wire[..];
        let mut reply = userver::Reply::new().expect("a reply");
        let (taken, request) = reply.try_request(wire).expect("reads");
        black_box(request.expect("whole"));
        let next = reply.proceed().expect("proceeds");
        if upto == 1 {
            black_box(&next);
            return;
        }
        let mut at = taken;
        self.content_length = 0;
        let provide = match next {
            userver::RecvRequestResult::ProvideResponse(provide) => provide,
            userver::RecvRequestResult::RecvBody(mut body) => {
                loop {
                    let (used, given) = body
                        .read(&wire[at..], &mut self.content[self.content_length..])
                        .expect("content reads");
                    at += used;
                    self.content_length += given;
                    if body.is_ended() {
                        break;
                    }
                    assert!(used > 0 || given > 0, "stalled");
                }
                body.proceed().expect("proceeds")
            }
            userver::RecvRequestResult::Send100(_) => unreachable!(),
        };
        self.at = at;
        if upto == 2 {
            return;
        }
        let response = ureq_response(self.case);
        if upto == 3 {
            black_box(&response);
            return;
        }
        let mut send = provide.provide(response).expect("provided");
        let mut written = send.write(&mut self.out).expect("written");
        assert!(send.is_finished());
        if upto == 4 {
            black_box(&self.out[..written]);
            return;
        }
        let cleanup = match send.proceed() {
            userver::SendResponseResult::Cleanup(cleanup) => cleanup,
            userver::SendResponseResult::SendBody(mut body) => {
                for piece in self.case.response.pieces() {
                    let (used, given) = body
                        .write(piece, &mut self.out[written..])
                        .expect("written");
                    assert_eq!(used, piece.len());
                    written += given;
                }
                if !body.is_finished() {
                    let (_, given) = body.write(&[], &mut self.out[written..]).expect("ended");
                    written += given;
                }
                body.proceed()
            }
        };
        assert!(!cleanup.must_close_connection());
        self.written = written;
        black_box(&self.out[..written]);
    }
}

struct UreqClient {
    case: &'static Case,
    out: Vec<u8>,
    written: usize,
    content: Vec<u8>,
    content_length: usize,
    at: usize,
}

impl UreqClient {
    fn new(case: &'static Case) -> Self {
        Self {
            case,
            out: vec![0; 64 << 10],
            written: 0,
            content: vec![0; 64 << 10],
            content_length: 0,
            at: 0,
        }
    }

    fn message(&mut self, upto: u8) {
        let case: &'static Case = self.case;
        let wire: &'static [u8] = &case.response_wire[..];
        let request = ureq_request(self.case);
        if upto == 1 {
            black_box(&request);
            return;
        }
        let call = uclient::Call::new(request).expect("a call");
        let mut send = call.proceed();
        let mut written = send.write(&mut self.out).expect("written");
        assert!(send.can_proceed());
        let next = send.proceed().expect("proceeds").expect("sent");
        self.written = written;
        if upto == 2 {
            black_box(&self.out[..written]);
            return;
        }
        let mut receive = match next {
            uclient::SendRequestResult::RecvResponse(receive) => receive,
            uclient::SendRequestResult::SendBody(mut body) => {
                for piece in self.case.request.pieces() {
                    let (used, given) = body
                        .write(piece, &mut self.out[written..])
                        .expect("written");
                    assert_eq!(used, piece.len());
                    written += given;
                }
                if !body.can_proceed() {
                    let (_, given) = body.write(&[], &mut self.out[written..]).expect("ended");
                    written += given;
                }
                body.proceed().expect("proceeds")
            }
            uclient::SendRequestResult::Await100(_) => unreachable!(),
        };
        self.written = written;
        if upto == 3 {
            black_box(&self.out[..written]);
            return;
        }
        let (taken, response) = receive.try_response(wire, false).expect("reads");
        black_box(response.expect("final"));
        let next = receive.proceed().expect("proceeds");
        if upto == 4 {
            black_box(&next);
            return;
        }
        let mut at = taken;
        self.content_length = 0;
        let cleanup = match next {
            uclient::RecvResponseResult::Cleanup(cleanup) => cleanup,
            uclient::RecvResponseResult::RecvBody(mut body) => {
                loop {
                    let (used, given) = body
                        .read(&wire[at..], &mut self.content[self.content_length..])
                        .expect("content reads");
                    at += used;
                    self.content_length += given;
                    if body.can_proceed() {
                        break;
                    }
                    assert!(used > 0 || given > 0, "stalled");
                }
                match body.proceed().expect("proceeds") {
                    uclient::RecvBodyResult::Cleanup(cleanup) => cleanup,
                    uclient::RecvBodyResult::Redirect(_) => unreachable!(),
                }
            }
            uclient::RecvResponseResult::Redirect(_) => unreachable!(),
        };
        assert!(!cleanup.must_close_connection());
        self.at = at;
    }
}

// ------------------------------------------------------------------ hyper

/// tokio's AsyncRead/AsyncWrite as hyper's Read/Write (as hyper-util's TokioIo).
struct Io<T>(T);

impl<T: tokio::io::AsyncRead + Unpin> hyper::rt::Read for Io<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        // SAFETY: tokio's ReadBuf writes initialised bytes into the cursor's
        // unfilled part only, and the cursor is advanced by what it filled.
        let filled = unsafe {
            let mut read = tokio::io::ReadBuf::uninit(buf.as_mut());
            match tokio::io::AsyncRead::poll_read(Pin::new(&mut this.0), cx, &mut read) {
                Poll::Ready(Ok(())) => read.filled().len(),
                other => return other,
            }
        };
        unsafe { buf.advance(filled) };
        Poll::Ready(Ok(()))
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> hyper::rt::Write for Io<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        tokio::io::AsyncWrite::poll_write(Pin::new(&mut self.get_mut().0), cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        tokio::io::AsyncWrite::poll_flush(Pin::new(&mut self.get_mut().0), cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        tokio::io::AsyncWrite::poll_shutdown(Pin::new(&mut self.get_mut().0), cx)
    }
    fn is_write_vectored(&self) -> bool {
        tokio::io::AsyncWrite::is_write_vectored(&self.0)
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        tokio::io::AsyncWrite::poll_write_vectored(Pin::new(&mut self.get_mut().0), cx, bufs)
    }
}

/// A body: none, one piece of known length, or 1 KiB chunks of unknown
/// length (which hyper frames as chunks).
enum Payload {
    Empty,
    Full(Option<Bytes>),
    Chunks { data: &'static [u8], at: usize },
}

impl Payload {
    fn of(content: Content) -> Self {
        match content {
            Content::None => Payload::Empty,
            Content::Length(bytes) => Payload::Full(Some(Bytes::from_static(bytes))),
            Content::Chunked(bytes) => Payload::Chunks { data: bytes, at: 0 },
        }
    }
}

impl Body for Payload {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let this = self.get_mut();
        Poll::Ready(match this {
            Payload::Empty => None,
            Payload::Full(bytes) => bytes.take().map(|bytes| Ok(Frame::data(bytes))),
            Payload::Chunks { data, at } => {
                let data: &'static [u8] = *data;
                if *at >= data.len() {
                    None
                } else {
                    let end = (*at + CHUNK).min(data.len());
                    let piece = Bytes::from_static(&data[*at..end]);
                    *at = end;
                    Some(Ok(Frame::data(piece)))
                }
            }
        })
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Payload::Empty => true,
            Payload::Full(bytes) => bytes.is_none(),
            Payload::Chunks { data, at } => *at >= data.len(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Payload::Empty => SizeHint::with_exact(0),
            Payload::Full(Some(bytes)) => SizeHint::with_exact(bytes.len() as u64),
            Payload::Full(None) => SizeHint::with_exact(0),
            Payload::Chunks { .. } => SizeHint::default(),
        }
    }
}

/// Reads a body, holding each frame to the expected content (a memcmp, in
/// place of the copy the sans-IO drivers make).
async fn drain(mut body: hyper::body::Incoming, expected: &[u8]) {
    let mut at = 0;
    while let Some(frame) = body.frame().await {
        let frame = frame.expect("a frame");
        if let Some(data) = frame.data_ref() {
            assert_eq!(&expected[at..at + data.len()], &data[..]);
            at += data.len();
        }
    }
    assert_eq!(at, expected.len());
}

fn hyper_response(case: &Case) -> http::Response<Payload> {
    let mut builder = http::Response::builder().status(case.status);
    for (name, value) in case.response_fields {
        builder = builder.header(*name, *value);
    }
    builder.body(Payload::of(case.response)).expect("a response")
}

fn hyper_request(case: &Case) -> http::Request<Payload> {
    let mut builder = http::Request::builder()
        .method(case.method)
        .uri(case.target)
        .header(http::header::HOST, case.host);
    for (name, value) in case.request_fields {
        builder = builder.header(*name, *value);
    }
    builder.body(Payload::of(case.request)).expect("a request")
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime")
}

/// A server connection over a duplex, n pipelined requests written by hand,
/// the responses read by count (`response_length` each); with none, one
/// request and its response captured whole.
fn hyper_server_round(
    rt: &tokio::runtime::Runtime,
    case: &'static Case,
    n: usize,
    response_length: Option<usize>,
) -> Vec<u8> {
    let local = tokio::task::LocalSet::new();
    local.block_on(rt, async move {
        let (peer, server_io) = tokio::io::duplex(64 << 10);
        let service = hyper::service::service_fn(move |request: http::Request<hyper::body::Incoming>| async move {
            drain(request.into_body(), case.request.bytes()).await;
            Ok::<_, Infallible>(hyper_response(case))
        });
        let connection = hyper::server::conn::http1::Builder::new()
            .serve_connection(Io(server_io), service);
        let server = tokio::task::spawn_local(connection);
        let (mut reading, mut writing) = tokio::io::split(peer);
        let wire = &case.request_wire[..];
        let writer = async move {
            for _ in 0..n {
                writing.write_all(wire).await.expect("written");
            }
            writing
        };
        let reader = async move {
            let mut buffer = vec![0u8; 64 << 10];
            let mut captured = Vec::new();
            match response_length {
                Some(length) => {
                    let mut left = n * length;
                    while left > 0 {
                        let got = reading.read(&mut buffer).await.expect("read");
                        assert!(got > 0, "closed early");
                        assert!(got <= left, "more than expected");
                        left -= got;
                    }
                }
                None => loop {
                    let got = reading.read(&mut buffer).await.expect("read");
                    assert!(got > 0, "closed early");
                    captured.extend_from_slice(&buffer[..got]);
                    if read_wire(&captured, false).is_some() {
                        break;
                    }
                },
            }
            (reading, captured)
        };
        let (writing, (reading, captured)) = tokio::join!(writer, reader);
        drop(reading.unsplit(writing));
        server.await.expect("joined").expect("served");
        captured
    })
}

/// A client connection over a duplex, n requests one after another, the
/// peer answering each `request_length` bytes with the pre-built response;
/// with none, one request captured whole.
fn hyper_client_round(
    rt: &tokio::runtime::Runtime,
    case: &'static Case,
    n: usize,
    request_length: Option<usize>,
) -> Vec<u8> {
    let local = tokio::task::LocalSet::new();
    local.block_on(rt, async move {
        let (client_io, mut peer) = tokio::io::duplex(64 << 10);
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake::<_, Payload>(Io(client_io))
                .await
                .expect("a handshake");
        let connection = tokio::task::spawn_local(connection);
        let captured = Rc::new(RefCell::new(Vec::new()));
        let peer_captured = captured.clone();
        let response = &case.response_wire[..];
        let peer = tokio::task::spawn_local(async move {
            let mut buffer = vec![0u8; 64 << 10];
            let mut pending = 0usize;
            let mut seen = Vec::new();
            loop {
                let got = peer.read(&mut buffer).await.expect("read");
                if got == 0 {
                    break;
                }
                match request_length {
                    Some(length) => {
                        pending += got;
                        while pending >= length {
                            pending -= length;
                            peer.write_all(response).await.expect("written");
                        }
                    }
                    None => {
                        seen.extend_from_slice(&buffer[..got]);
                        if let Some(wire) = read_wire(&seen, true) {
                            assert_eq!(wire.total, seen.len());
                            *peer_captured.borrow_mut() = std::mem::take(&mut seen);
                            peer.write_all(response).await.expect("written");
                        }
                    }
                }
            }
            assert_eq!(pending, 0);
        });
        for _ in 0..n {
            sender.ready().await.expect("ready");
            let answer = sender
                .send_request(hyper_request(case))
                .await
                .expect("an answer");
            assert_eq!(answer.status().as_u16(), case.status);
            drain(answer.into_body(), case.response.bytes()).await;
        }
        drop(sender);
        connection.await.expect("joined").expect("closed");
        peer.await.expect("joined");
        captured.take()
    })
}

// ------------------------------------------------------------------ heads alone

fn httparse_request(wire: &[u8]) -> usize {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut request = httparse::Request::new(&mut headers);
    match request.parse(wire).expect("parses") {
        httparse::Status::Complete(length) => {
            black_box(&request);
            length
        }
        httparse::Status::Partial => panic!("whole"),
    }
}

fn httparse_response(wire: &[u8]) -> usize {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut response = httparse::Response::new(&mut headers);
    match response.parse(wire).expect("parses") {
        httparse::Status::Complete(length) => {
            black_box(&response);
            length
        }
        httparse::Status::Partial => panic!("whole"),
    }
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

fn main() {
    println!("MACHINE | {}", machine());
    let cases = cases();
    for case in &cases {
        println!(
            "CASE | {} | request wire {} B | response wire {} B",
            case.name,
            case.request_wire.len(),
            case.response_wire.len()
        );
    }
    let rt = runtime();

    // Verification, once, before any timing.
    let mut hyper_lengths = Vec::new();
    for &case in &cases {
        let mut atomos = AtomosServer::new(case);
        atomos.message(5);
        assert_eq!(atomos.at, case.request_wire.len());
        assert_eq!(atomos.content, case.request.bytes());
        check_response(case, &atomos.out, "atomos server");
        atomos.message(5);
        check_response(case, &atomos.out, "atomos server, second");
        let atomos_server_out = atomos.out.len();

        let mut ureq = UreqServer::new(case);
        ureq.message(5);
        assert_eq!(ureq.at, case.request_wire.len());
        assert_eq!(&ureq.content[..ureq.content_length], case.request.bytes());
        check_response(case, &ureq.out[..ureq.written], "ureq server");
        let ureq_server_out = ureq.written;

        let mut atomos = AtomosClient::new(case);
        atomos.message(5);
        assert_eq!(atomos.at, case.response_wire.len());
        assert_eq!(atomos.content, case.response.bytes());
        check_request(case, &atomos.out, "atomos client");
        atomos.message(5);
        check_request(case, &atomos.out, "atomos client, second");

        let mut ureq = UreqClient::new(case);
        ureq.message(5);
        assert_eq!(ureq.at, case.response_wire.len());
        assert_eq!(&ureq.content[..ureq.content_length], case.response.bytes());
        check_request(case, &ureq.out[..ureq.written], "ureq client");

        let response = hyper_server_round(&rt, case, 1, None);
        check_response(case, &response, "hyper server");
        let request = hyper_client_round(&rt, case, 1, None);
        check_request(case, &request, "hyper client");
        // Many, by count, once.
        hyper_server_round(&rt, case, 50, Some(response.len()));
        hyper_client_round(&rt, case, 50, Some(request.len()));
        println!(
            "VERIFIED | {} | out bytes: atomos server {} ureq server {} hyper server {} | atomos client {} ureq client {} hyper client {}",
            case.name,
            atomos_server_out,
            ureq_server_out,
            response.len(),
            atomos.out.len(),
            ureq.written,
            request.len()
        );
        hyper_lengths.push((response.len(), request.len()));
    }

    println!("== whole exchange per message (keep-alive) ==");
    for (index, &case) in cases.iter().enumerate() {
        let (response_length, request_length) = hyper_lengths[index];

        let mut atomos = AtomosServer::new(case);
        let mut ureq = UreqServer::new(case);
        let figures = measure_many(&mut [
            &mut |n: usize| (0..n).for_each(|_| atomos.message(5)),
            &mut |n: usize| (0..n).for_each(|_| ureq.message(5)),
            &mut |n: usize| {
                hyper_server_round(&rt, case, n, Some(response_length));
            },
        ]);
        report(case.name, "server", "atomos-http", atomos.out.len(), figures[0]);
        report(case.name, "server", "ureq-proto", ureq.written, figures[1]);
        report(case.name, "server", "hyper+tokio", response_length, figures[2]);

        let mut atomos = AtomosClient::new(case);
        let mut ureq = UreqClient::new(case);
        let figures = measure_many(&mut [
            &mut |n: usize| (0..n).for_each(|_| atomos.message(5)),
            &mut |n: usize| (0..n).for_each(|_| ureq.message(5)),
            &mut |n: usize| {
                hyper_client_round(&rt, case, n, Some(request_length));
            },
        ]);
        report(case.name, "client", "atomos-http", atomos.out.len(), figures[0]);
        report(case.name, "client", "ureq-proto", ureq.written, figures[1]);
        report(case.name, "client", "hyper+tokio", request_length, figures[2]);
    }

    println!("== phases, cumulative (fresh machine per message below phase 5) ==");
    const SERVER_PHASES: [&str; 4] = [
        "server p1 head read",
        "server p2 +content read",
        "server p3 +response built",
        "server p4 +response head",
    ];
    const CLIENT_PHASES: [&str; 4] = [
        "client p1 request built",
        "client p2 +head written",
        "client p3 +content written",
        "client p4 +response head",
    ];
    for &case in &cases {
        for (phase, name) in SERVER_PHASES.iter().enumerate() {
            let upto = phase as u8 + 1;
            let mut atomos = AtomosServer::new(case);
            let mut ureq = UreqServer::new(case);
            let figures = measure_many(&mut [
                &mut |n: usize| (0..n).for_each(|_| atomos.message(upto)),
                &mut |n: usize| (0..n).for_each(|_| ureq.message(upto)),
            ]);
            report(case.name, name, "atomos-http", 0, figures[0]);
            report(case.name, name, "ureq-proto", 0, figures[1]);
        }
        for (phase, name) in CLIENT_PHASES.iter().enumerate() {
            let upto = phase as u8 + 1;
            let mut atomos = AtomosClient::new(case);
            let mut ureq = UreqClient::new(case);
            let figures = measure_many(&mut [
                &mut |n: usize| (0..n).for_each(|_| atomos.message(upto)),
                &mut |n: usize| (0..n).for_each(|_| ureq.message(upto)),
            ]);
            report(case.name, name, "atomos-http", 0, figures[0]);
            report(case.name, name, "ureq-proto", 0, figures[1]);
        }
    }

    println!("== heads alone ==");
    for &case in &cases {
        let request_wire = &case.request_wire[..];
        let response_wire = &case.response_wire[..];
        let figures = measure_many(&mut [
            &mut |n: usize| {
                (0..n).for_each(|_| {
                    black_box(
                        <Request as Head>::read(black_box(request_wire), &Limits::STANDARD)
                            .expect("reads")
                            .expect("whole"),
                    );
                })
            },
            &mut |n: usize| {
                (0..n).for_each(|_| {
                    black_box(
                        ureq_proto::parser::try_parse_request::<{ userver::MAX_REQUEST_HEADERS }>(
                            black_box(request_wire),
                        )
                        .expect("reads")
                        .expect("whole"),
                    );
                })
            },
            &mut |n: usize| {
                (0..n).for_each(|_| {
                    black_box(httparse_request(black_box(request_wire)));
                })
            },
        ]);
        report(case.name, "request head", "atomos-http", 0, figures[0]);
        report(case.name, "request head", "ureq-proto", 0, figures[1]);
        report(case.name, "request head", "httparse", 0, figures[2]);
        let figures = measure_many(&mut [
            &mut |n: usize| {
                (0..n).for_each(|_| {
                    black_box(
                        <Response as Head>::read(black_box(response_wire), &Limits::STANDARD)
                            .expect("reads")
                            .expect("whole"),
                    );
                })
            },
            &mut |n: usize| {
                (0..n).for_each(|_| {
                    black_box(
                        ureq_proto::parser::try_parse_response::<{ uclient::MAX_RESPONSE_HEADERS }>(
                            black_box(response_wire),
                        )
                        .expect("reads")
                        .expect("whole"),
                    );
                })
            },
            &mut |n: usize| {
                (0..n).for_each(|_| {
                    black_box(httparse_response(black_box(response_wire)));
                })
            },
        ]);
        report(case.name, "response head", "atomos-http", 0, figures[0]);
        report(case.name, "response head", "ureq-proto", 0, figures[1]);
        report(case.name, "response head", "httparse", 0, figures[2]);
    }

    // What one allocation and its free cost here, counter included.
    println!("== allocation alone ==");
    let figure = measure(|n| {
        (0..n).for_each(|_| {
            black_box(Vec::<u8>::with_capacity(black_box(24)));
        })
    });
    report("-", "alloc+free 24 B", "std System", 0, figure);

    // Small pieces atomos-http makes per message, alone.
    println!("== pieces alone ==");
    let figure = measure(|n| {
        (0..n).for_each(|_| {
            black_box(StatusLine::new(black_box(200)).expect("a status"));
        })
    });
    report("-", "StatusLine::new(200)", "atomos-http", 0, figure);
    let figure = measure(|n| {
        (0..n).for_each(|_| {
            black_box(
                atomos_http::Field::new(black_box("Content-Type"), black_box("text/html"))
                    .expect("a field"),
            );
        })
    });
    report("-", "Field::new", "atomos-http", 0, figure);
    let figure = measure(|n| {
        (0..n).for_each(|_| {
            black_box(
                atomos_http::Authority::read(black_box(b"www.example.test"), Scheme::Http)
                    .expect("an authority"),
            );
        })
    });
    report("-", "Authority::read", "atomos-http", 0, figure);
    let mut out = Vec::with_capacity(256);
    let figure = measure(|n| {
        (0..n).for_each(|_| {
            out.clear();
            black_box(
                client::Idle::new(LIMITS)
                    .request(
                        Request::new(RequestLine::new("GET", "/").expect("a line"))
                            .with("Host", "a")
                            .expect("host"),
                        black_box(Framing::Length(4096)),
                    )
                    .expect("a request")
                    .send(&mut out),
            );
        })
    });
    report("-", "minimal request sent (Length)", "atomos-http", 0, figure);
    println!("DONE");
}
```

## The raw numbers

Each row: the exchange, the side, the implementation, the median time per
message, allocations and bytes allocated per message (medians), the
bytes written, the fastest and the slowest of the fifteen rounds' times
per message, and the messages in each round.

Run F (2026-12-26, before the review's mends):

```text
MACHINE | host atomos-build12 | cpu AMD EPYC 9V45 96-Core Processor | 64 cpus | loadavg 32.10 24.11 33.37 47/9554 353958
ROW | a.get-len  | server                     | atomos-http |    1121.3 ns |   20.00 allocs |     1020 B alloc | out  1186 B | spread 1105.0..1934.9 | n=30075
ROW | a.get-len  | server                     | ureq-proto  |    2235.4 ns |   29.00 allocs |     3032 B alloc | out  1186 B | spread 2208.5..3050.3 | n=19115
ROW | a.get-len  | server                     | hyper+tokio |    1545.4 ns |   14.00 allocs |     2183 B alloc | out  1186 B | spread 1525.4..2031.4 | n=28946
ROW | a.get-len  | client                     | atomos-http |    1859.4 ns |   22.00 allocs |     1594 B alloc | out   460 B | spread 1162.3..1926.7 | n=48075
ROW | a.get-len  | client                     | ureq-proto  |    3307.1 ns |   30.00 allocs |     3357 B alloc | out   460 B | spread 2483.2..3435.4 | n=23645
ROW | a.get-len  | client                     | hyper+tokio |    3518.0 ns |   25.00 allocs |    10849 B alloc | out   460 B | spread 2734.3..3610.1 | n=21814
ROW | b.post-len | server                     | atomos-http |     638.2 ns |   11.00 allocs |      657 B alloc | out    81 B | spread 615.6..1061.6 | n=56393
ROW | b.post-len | server                     | ureq-proto  |    1120.3 ns |   12.00 allocs |     1417 B alloc | out    81 B | spread 1035.4..1483.2 | n=39397
ROW | b.post-len | server                     | hyper+tokio |    1214.2 ns |    6.00 allocs |      933 B alloc | out    81 B | spread 1182.1..1509.3 | n=38671
ROW | b.post-len | client                     | atomos-http |     515.8 ns |   10.00 allocs |      639 B alloc | out  4249 B | spread 504.2..524.3 | n=116579
ROW | b.post-len | client                     | ureq-proto  |    1384.1 ns |   14.00 allocs |     1752 B alloc | out  4249 B | spread 1375.5..1408.2 | n=43131
ROW | b.post-len | client                     | hyper+tokio |    1621.7 ns |   11.00 allocs |     9104 B alloc | out  4249 B | spread 1604.8..1638.8 | n=37131
ROW | c.post-chk | server                     | atomos-http |     783.8 ns |   12.00 allocs |      691 B alloc | out   141 B | spread 768.4..833.3 | n=76561
ROW | c.post-chk | server                     | ureq-proto  |    1535.6 ns |   14.00 allocs |     1438 B alloc | out   141 B | spread 1492.8..1569.1 | n=36796
ROW | c.post-chk | server                     | hyper+tokio |    2314.7 ns |    7.00 allocs |      958 B alloc | out   141 B | spread 2249.4..2401.8 | n=25662
ROW | c.post-chk | client                     | atomos-http |     645.6 ns |   12.00 allocs |      683 B alloc | out  4288 B | spread 616.9..674.8 | n=92158
ROW | c.post-chk | client                     | ureq-proto  |    1532.4 ns |   15.00 allocs |     1766 B alloc | out  4288 B | spread 1476.9..1583.4 | n=38207
ROW | c.post-chk | client                     | hyper+tokio |    2075.9 ns |   11.00 allocs |     9277 B alloc | out  4288 B | spread 2015.5..2140.5 | n=27742
ROW | d.get-chk  | server                     | atomos-http |    1081.5 ns |   20.00 allocs |     1020 B alloc | out  4297 B | spread 1055.9..1188.2 | n=53977
ROW | d.get-chk  | server                     | ureq-proto  |    2104.7 ns |   29.00 allocs |     3316 B alloc | out  4297 B | spread 2070.4..2237.9 | n=26336
ROW | d.get-chk  | server                     | hyper+tokio |    1644.6 ns |   14.00 allocs |     2187 B alloc | out  4297 B | spread 1636.9..1787.5 | n=35903
ROW | d.get-chk  | client                     | atomos-http |    1129.5 ns |   22.00 allocs |     1600 B alloc | out   460 B | spread 1117.6..1198.5 | n=53837
ROW | d.get-chk  | client                     | ureq-proto  |    2460.5 ns |   30.00 allocs |     3360 B alloc | out   460 B | spread 2429.9..2633.4 | n=23692
ROW | d.get-chk  | client                     | hyper+tokio |    3850.7 ns |   23.00 allocs |     2619 B alloc | out   460 B | spread 3833.9..4102.0 | n=15480
```

Run E (2026-12-26, before the review's mends, under load):

```text
MACHINE | host atomos-build21 | cpu AMD EPYC 9V45 96-Core Processor | 64 cpus | loadavg 186.28 127.78 105.37 159/8740 1367996
ROW | a.get-len  | server                     | atomos-http |    1820.6 ns |   20.00 allocs |     1020 B alloc | out  1186 B | spread 1550.6..2060.2 | n=35553
ROW | a.get-len  | server                     | ureq-proto  |    3177.1 ns |   29.00 allocs |     3032 B alloc | out  1186 B | spread 2910.5..4088.2 | n=20298
ROW | a.get-len  | server                     | hyper+tokio |    2020.7 ns |   14.00 allocs |     2181 B alloc | out  1186 B | spread 1859.8..2122.2 | n=30583
ROW | a.get-len  | client                     | atomos-http |    1665.5 ns |   22.00 allocs |     1594 B alloc | out   460 B | spread 1631.1..1961.0 | n=35536
ROW | a.get-len  | client                     | ureq-proto  |    3141.9 ns |   30.00 allocs |     3357 B alloc | out   460 B | spread 2923.4..3607.5 | n=17749
ROW | a.get-len  | client                     | hyper+tokio |    3372.5 ns |   25.00 allocs |    10850 B alloc | out   460 B | spread 2968.6..3762.9 | n=15824
ROW | b.post-len | server                     | atomos-http |    1067.4 ns |   11.00 allocs |      657 B alloc | out    81 B | spread 913.8..1155.1 | n=58282
ROW | b.post-len | server                     | ureq-proto  |    1457.3 ns |   12.00 allocs |     1417 B alloc | out    81 B | spread 1354.1..1559.8 | n=40133
ROW | b.post-len | server                     | hyper+tokio |    1489.1 ns |    6.00 allocs |      934 B alloc | out    81 B | spread 1397.5..1628.6 | n=37836
ROW | b.post-len | client                     | atomos-http |     796.2 ns |   10.00 allocs |      639 B alloc | out  4249 B | spread 700.3..849.7 | n=72323
ROW | b.post-len | client                     | ureq-proto  |    1722.8 ns |   14.00 allocs |     1752 B alloc | out  4249 B | spread 1606.2..4100.6 | n=34295
ROW | b.post-len | client                     | hyper+tokio |    2177.4 ns |   11.00 allocs |     9105 B alloc | out  4249 B | spread 2018.9..2355.3 | n=26927
ROW | c.post-chk | server                     | atomos-http |    1305.2 ns |   12.00 allocs |      691 B alloc | out   141 B | spread 1142.5..1388.4 | n=52580
ROW | c.post-chk | server                     | ureq-proto  |    2171.5 ns |   14.00 allocs |     1438 B alloc | out   141 B | spread 1975.0..2299.3 | n=29856
ROW | c.post-chk | server                     | hyper+tokio |    2912.7 ns |    7.00 allocs |      963 B alloc | out   141 B | spread 2701.4..3091.9 | n=21966
ROW | c.post-chk | client                     | atomos-http |    1055.0 ns |   12.00 allocs |      683 B alloc | out  4288 B | spread 970.7..1145.5 | n=56675
ROW | c.post-chk | client                     | ureq-proto  |    2187.9 ns |   15.00 allocs |     1766 B alloc | out  4288 B | spread 1865.2..2309.2 | n=28113
ROW | c.post-chk | client                     | hyper+tokio |    2938.0 ns |   11.00 allocs |     9278 B alloc | out  4288 B | spread 2753.3..3139.3 | n=20032
ROW | d.get-chk  | server                     | atomos-http |    1871.1 ns |   20.00 allocs |     1020 B alloc | out  4297 B | spread 1693.8..2023.5 | n=29582
ROW | d.get-chk  | server                     | ureq-proto  |    3260.2 ns |   29.00 allocs |     3316 B alloc | out  4297 B | spread 3058.9..3442.8 | n=18566
ROW | d.get-chk  | server                     | hyper+tokio |    2386.2 ns |   14.00 allocs |     2188 B alloc | out  4297 B | spread 2285.8..2526.2 | n=24791
ROW | d.get-chk  | client                     | atomos-http |    1923.5 ns |   22.00 allocs |     1600 B alloc | out   460 B | spread 1810.7..2386.4 | n=30963
ROW | d.get-chk  | client                     | ureq-proto  |    3609.3 ns |   30.00 allocs |     3360 B alloc | out   460 B | spread 3377.3..4209.5 | n=16389
ROW | d.get-chk  | client                     | hyper+tokio |    5141.4 ns |   23.00 allocs |     2621 B alloc | out   460 B | spread 5039.6..5729.7 | n=11176
```

Run G (2026-12-26, after the review's mends):

```text
MACHINE | host atomos-build10 | cpu AMD EPYC 9V45 96-Core Processor | 64 cpus | loadavg 79.74 132.67 142.33 33/5584 1193854
ROW | a.get-len  | server                     | atomos-http |    1306.1 ns |   20.00 allocs |     1020 B alloc | out  1186 B | spread 1153.9..2014.5 | n=50063
ROW | a.get-len  | server                     | ureq-proto  |    2335.9 ns |   29.00 allocs |     3032 B alloc | out  1186 B | spread 2099.1..3027.9 | n=27101
ROW | a.get-len  | server                     | hyper+tokio |    1555.5 ns |   14.00 allocs |     2184 B alloc | out  1186 B | spread 1452.3..2107.3 | n=39134
ROW | a.get-len  | client                     | atomos-http |    1401.3 ns |   22.00 allocs |     1594 B alloc | out   460 B | spread 1200.5..1929.6 | n=49499
ROW | a.get-len  | client                     | ureq-proto  |    2753.6 ns |   30.00 allocs |     3357 B alloc | out   460 B | spread 2375.5..3414.9 | n=25351
ROW | a.get-len  | client                     | hyper+tokio |    2998.5 ns |   25.00 allocs |    10849 B alloc | out   460 B | spread 2740.1..3686.1 | n=21291
ROW | b.post-len | server                     | atomos-http |     847.7 ns |   11.00 allocs |      657 B alloc | out    81 B | spread 711.3..1110.2 | n=53709
ROW | b.post-len | server                     | ureq-proto  |    1231.7 ns |   12.00 allocs |     1417 B alloc | out    81 B | spread 1085.5..1507.0 | n=40466
ROW | b.post-len | server                     | hyper+tokio |    1316.6 ns |    6.00 allocs |      933 B alloc | out    81 B | spread 1192.8..1568.8 | n=38991
ROW | b.post-len | client                     | atomos-http |     651.4 ns |   10.00 allocs |      639 B alloc | out  4249 B | spread 565.2..889.6 | n=67834
ROW | b.post-len | client                     | ureq-proto  |    1544.3 ns |   14.00 allocs |     1752 B alloc | out  4249 B | spread 1369.2..1778.0 | n=33126
ROW | b.post-len | client                     | hyper+tokio |    1845.8 ns |   11.00 allocs |     9105 B alloc | out  4249 B | spread 1667.2..2223.9 | n=26678
ROW | c.post-chk | server                     | atomos-http |     876.6 ns |   12.00 allocs |      691 B alloc | out   141 B | spread 854.3..1412.1 | n=48746
ROW | c.post-chk | server                     | ureq-proto  |    1567.5 ns |   14.00 allocs |     1438 B alloc | out   141 B | spread 1496.8..2136.8 | n=29973
ROW | c.post-chk | server                     | hyper+tokio |    2477.4 ns |    7.00 allocs |      963 B alloc | out   141 B | spread 2385.1..2791.3 | n=22122
ROW | c.post-chk | client                     | atomos-http |     793.5 ns |   12.00 allocs |      683 B alloc | out  4288 B | spread 729.7..1238.9 | n=64152
ROW | c.post-chk | client                     | ureq-proto  |    1609.1 ns |   15.00 allocs |     1766 B alloc | out  4288 B | spread 1499.2..2213.7 | n=29949
ROW | c.post-chk | client                     | hyper+tokio |    2284.0 ns |   11.00 allocs |     9277 B alloc | out  4288 B | spread 2171.8..2947.2 | n=26718
ROW | d.get-chk  | server                     | atomos-http |    1297.4 ns |   20.00 allocs |     1020 B alloc | out  4297 B | spread 1229.4..1769.5 | n=47352
ROW | d.get-chk  | server                     | ureq-proto  |    2202.2 ns |   29.00 allocs |     3316 B alloc | out  4297 B | spread 2082.8..3259.9 | n=27175
ROW | d.get-chk  | server                     | hyper+tokio |    1672.1 ns |   14.00 allocs |     2189 B alloc | out  4297 B | spread 1592.0..2460.8 | n=34671
ROW | d.get-chk  | client                     | atomos-http |    1247.4 ns |   22.00 allocs |     1600 B alloc | out   460 B | spread 1172.4..1871.7 | n=50620
ROW | d.get-chk  | client                     | ureq-proto  |    2586.8 ns |   30.00 allocs |     3360 B alloc | out   460 B | spread 2435.1..2984.1 | n=25109
ROW | d.get-chk  | client                     | hyper+tokio |    4095.3 ns |   23.00 allocs |     2619 B alloc | out   460 B | spread 3928.6..5442.1 | n=15413
```

Run F's phases, heads alone, an allocation alone and pieces alone:

```text
== phases, cumulative (fresh machine per message below phase 5) ==
ROW | a.get-len  | server p1 head read        | atomos-http |     729.0 ns |   15.00 allocs |      819 B alloc | out     0 B | spread 727.5..771.2 | n=81777
ROW | a.get-len  | server p1 head read        | ureq-proto  |    1341.0 ns |   22.00 allocs |     2302 B alloc | out     0 B | spread 1334.3..1433.7 | n=42603
ROW | a.get-len  | server p2 +content read    | atomos-http |     753.1 ns |   15.00 allocs |      819 B alloc | out     0 B | spread 741.9..824.4 | n=80492
ROW | a.get-len  | server p2 +content read    | ureq-proto  |    1404.8 ns |   22.00 allocs |     2302 B alloc | out     0 B | spread 1364.2..1496.7 | n=42668
ROW | a.get-len  | server p3 +response built  | atomos-http |     923.3 ns |   20.00 allocs |     1020 B alloc | out     0 B | spread 913.4..952.0 | n=64098
ROW | a.get-len  | server p3 +response built  | ureq-proto  |    1723.6 ns |   29.00 allocs |     3032 B alloc | out     0 B | spread 1705.2..1861.7 | n=32609
ROW | a.get-len  | server p4 +response head   | atomos-http |    1031.8 ns |   20.00 allocs |     1020 B alloc | out     0 B | spread 986.9..1066.9 | n=58907
ROW | a.get-len  | server p4 +response head   | ureq-proto  |    2011.2 ns |   29.00 allocs |     3032 B alloc | out     0 B | spread 1983.8..2132.8 | n=29246
ROW | a.get-len  | client p1 request built    | atomos-http |     507.9 ns |   15.00 allocs |     1071 B alloc | out     0 B | spread 501.5..525.5 | n=88509
ROW | a.get-len  | client p1 request built    | ureq-proto  |    1092.1 ns |   21.00 allocs |     2323 B alloc | out     0 B | spread 1080.5..1120.2 | n=51393
ROW | a.get-len  | client p2 +head written    | atomos-http |     756.6 ns |   16.00 allocs |     1087 B alloc | out     0 B | spread 736.9..815.4 | n=80674
ROW | a.get-len  | client p2 +head written    | ureq-proto  |    1670.1 ns |   23.00 allocs |     2627 B alloc | out     0 B | spread 1657.5..1764.0 | n=34877
ROW | a.get-len  | client p3 +content written | atomos-http |     746.2 ns |   16.00 allocs |     1087 B alloc | out     0 B | spread 740.0..759.7 | n=79604
ROW | a.get-len  | client p3 +content written | ureq-proto  |    1639.9 ns |   23.00 allocs |     2627 B alloc | out     0 B | spread 1627.0..1736.0 | n=30401
ROW | a.get-len  | client p4 +response head   | atomos-http |    1062.8 ns |   22.00 allocs |     1594 B alloc | out     0 B | spread 1056.5..1093.2 | n=56676
ROW | a.get-len  | client p4 +response head   | ureq-proto  |    2273.6 ns |   30.00 allocs |     3357 B alloc | out     0 B | spread 2261.0..2295.5 | n=25849
ROW | b.post-len | server p1 head read        | atomos-http |     410.6 ns |    8.00 allocs |      515 B alloc | out     0 B | spread 407.9..414.1 | n=146329
ROW | b.post-len | server p1 head read        | ureq-proto  |     600.4 ns |    8.00 allocs |      725 B alloc | out     0 B | spread 598.5..633.9 | n=95302
ROW | b.post-len | server p2 +content read    | atomos-http |     452.5 ns |    8.00 allocs |      515 B alloc | out     0 B | spread 448.9..455.6 | n=132970
ROW | b.post-len | server p2 +content read    | ureq-proto  |     651.0 ns |    8.00 allocs |      725 B alloc | out     0 B | spread 645.5..661.0 | n=88455
ROW | b.post-len | server p3 +response built  | atomos-http |     547.2 ns |   11.00 allocs |      657 B alloc | out     0 B | spread 527.5..557.5 | n=108276
ROW | b.post-len | server p3 +response built  | ureq-proto  |     801.2 ns |   12.00 allocs |     1417 B alloc | out     0 B | spread 775.4..816.2 | n=67447
ROW | b.post-len | server p4 +response head   | atomos-http |     576.3 ns |   11.00 allocs |      657 B alloc | out     0 B | spread 573.0..586.5 | n=104632
ROW | b.post-len | server p4 +response head   | ureq-proto  |     934.7 ns |   12.00 allocs |     1417 B alloc | out     0 B | spread 933.5..939.2 | n=62308
ROW | b.post-len | client p1 request built    | atomos-http |     160.4 ns |    6.00 allocs |      193 B alloc | out     0 B | spread 159.8..160.9 | n=376947
ROW | b.post-len | client p1 request built    | ureq-proto  |     398.1 ns |    8.00 allocs |      756 B alloc | out     0 B | spread 397.7..406.0 | n=141934
ROW | b.post-len | client p2 +head written    | atomos-http |     288.5 ns |    7.00 allocs |      209 B alloc | out     0 B | spread 287.6..289.6 | n=208893
ROW | b.post-len | client p2 +head written    | ureq-proto  |     765.8 ns |   10.00 allocs |     1060 B alloc | out     0 B | spread 764.7..770.1 | n=76581
ROW | b.post-len | client p3 +content written | atomos-http |     317.5 ns |    7.00 allocs |      209 B alloc | out     0 B | spread 315.0..318.3 | n=189595
ROW | b.post-len | client p3 +content written | ureq-proto  |     838.5 ns |   10.00 allocs |     1060 B alloc | out     0 B | spread 836.4..845.0 | n=69345
ROW | b.post-len | client p4 +response head   | atomos-http |     459.6 ns |   10.00 allocs |      639 B alloc | out     0 B | spread 457.9..463.9 | n=129069
ROW | b.post-len | client p4 +response head   | ureq-proto  |    1239.0 ns |   14.00 allocs |     1752 B alloc | out     0 B | spread 1231.9..1250.6 | n=48697
ROW | c.post-chk | server p1 head read        | atomos-http |     366.3 ns |    8.00 allocs |      521 B alloc | out     0 B | spread 365.8..366.9 | n=162682
ROW | c.post-chk | server p1 head read        | ureq-proto  |     589.3 ns |    8.00 allocs |      728 B alloc | out     0 B | spread 588.5..590.8 | n=99088
ROW | c.post-chk | server p2 +content read    | atomos-http |     492.8 ns |    8.00 allocs |      521 B alloc | out     0 B | spread 492.5..494.0 | n=122362
ROW | c.post-chk | server p2 +content read    | ureq-proto  |     855.5 ns |    8.00 allocs |      728 B alloc | out     0 B | spread 851.0..859.0 | n=68976
ROW | c.post-chk | server p3 +response built  | atomos-http |     633.9 ns |   12.00 allocs |      691 B alloc | out     0 B | spread 633.1..635.3 | n=95056
ROW | c.post-chk | server p3 +response built  | ureq-proto  |    1135.7 ns |   14.00 allocs |     1438 B alloc | out     0 B | spread 1133.3..1142.8 | n=51605
ROW | c.post-chk | server p4 +response head   | atomos-http |     687.0 ns |   12.00 allocs |      691 B alloc | out     0 B | spread 685.5..690.9 | n=87044
ROW | c.post-chk | server p4 +response head   | ureq-proto  |    1370.5 ns |   14.00 allocs |     1438 B alloc | out     0 B | spread 1368.9..1375.2 | n=43092
ROW | c.post-chk | client p1 request built    | atomos-http |     173.7 ns |    6.00 allocs |      193 B alloc | out     0 B | spread 164.9..237.5 | n=377164
ROW | c.post-chk | client p1 request built    | ureq-proto  |     382.7 ns |    7.00 allocs |      752 B alloc | out     0 B | spread 364.9..450.9 | n=159962
ROW | c.post-chk | client p2 +head written    | atomos-http |     318.7 ns |    7.00 allocs |      209 B alloc | out     0 B | spread 286.3..342.4 | n=119338
ROW | c.post-chk | client p2 +head written    | ureq-proto  |     759.5 ns |    9.00 allocs |     1056 B alloc | out     0 B | spread 699.6..814.9 | n=52108
ROW | c.post-chk | client p3 +content written | atomos-http |     342.7 ns |    7.00 allocs |      209 B alloc | out     0 B | spread 340.6..362.7 | n=173631
ROW | c.post-chk | client p3 +content written | ureq-proto  |     871.6 ns |    9.00 allocs |     1056 B alloc | out     0 B | spread 869.2..883.1 | n=66939
ROW | c.post-chk | client p4 +response head   | atomos-http |     584.4 ns |   12.00 allocs |      683 B alloc | out     0 B | spread 582.5..687.2 | n=101616
ROW | c.post-chk | client p4 +response head   | ureq-proto  |    1382.2 ns |   15.00 allocs |     1766 B alloc | out     0 B | spread 1378.8..1441.2 | n=42955
ROW | d.get-chk  | server p1 head read        | atomos-http |     741.6 ns |   15.00 allocs |      819 B alloc | out     0 B | spread 739.9..885.9 | n=82061
ROW | d.get-chk  | server p1 head read        | ureq-proto  |    1371.1 ns |   22.00 allocs |     2302 B alloc | out     0 B | spread 1335.9..1451.2 | n=42209
ROW | d.get-chk  | server p2 +content read    | atomos-http |     746.9 ns |   15.00 allocs |      819 B alloc | out     0 B | spread 730.0..794.4 | n=76373
ROW | d.get-chk  | server p2 +content read    | ureq-proto  |    1355.8 ns |   22.00 allocs |     2302 B alloc | out     0 B | spread 1341.3..1441.8 | n=39563
ROW | d.get-chk  | server p3 +response built  | atomos-http |     931.1 ns |   20.00 allocs |     1020 B alloc | out     0 B | spread 902.3..1789.2 | n=66674
ROW | d.get-chk  | server p3 +response built  | ureq-proto  |    1694.1 ns |   28.00 allocs |     3028 B alloc | out     0 B | spread 1630.2..2518.8 | n=35050
ROW | d.get-chk  | server p4 +response head   | atomos-http |    1032.8 ns |   20.00 allocs |     1020 B alloc | out     0 B | spread 979.3..1757.5 | n=58268
ROW | d.get-chk  | server p4 +response head   | ureq-proto  |    2025.0 ns |   29.00 allocs |     3316 B alloc | out     0 B | spread 1909.9..2348.0 | n=28682
ROW | d.get-chk  | client p1 request built    | atomos-http |     464.6 ns |   15.00 allocs |     1071 B alloc | out     0 B | spread 463.4..470.7 | n=121061
ROW | d.get-chk  | client p1 request built    | ureq-proto  |    1015.4 ns |   21.00 allocs |     2323 B alloc | out     0 B | spread 1013.3..1023.8 | n=52021
ROW | d.get-chk  | client p2 +head written    | atomos-http |     694.7 ns |   16.00 allocs |     1087 B alloc | out     0 B | spread 689.1..697.1 | n=86361
ROW | d.get-chk  | client p2 +head written    | ureq-proto  |    1567.7 ns |   23.00 allocs |     2627 B alloc | out     0 B | spread 1565.8..1572.8 | n=37086
ROW | d.get-chk  | client p3 +content written | atomos-http |     695.7 ns |   16.00 allocs |     1087 B alloc | out     0 B | spread 693.6..697.8 | n=86448
ROW | d.get-chk  | client p3 +content written | ureq-proto  |    1560.7 ns |   23.00 allocs |     2627 B alloc | out     0 B | spread 1555.1..1563.6 | n=36492
ROW | d.get-chk  | client p4 +response head   | atomos-http |     972.1 ns |   22.00 allocs |     1600 B alloc | out     0 B | spread 955.0..987.6 | n=61790
ROW | d.get-chk  | client p4 +response head   | ureq-proto  |    2151.5 ns |   30.00 allocs |     3360 B alloc | out     0 B | spread 2142.8..2160.0 | n=27283
== heads alone ==
ROW | a.get-len  | request head               | atomos-http |     553.6 ns |   14.00 allocs |      803 B alloc | out     0 B | spread 551.1..668.4 | n=108809
ROW | a.get-len  | request head               | ureq-proto  |    1218.7 ns |   22.00 allocs |     2302 B alloc | out     0 B | spread 1209.1..1268.2 | n=49784
ROW | a.get-len  | request head               | httparse    |     125.8 ns |    0.00 allocs |        0 B alloc | out     0 B | spread 125.6..135.8 | n=484247
ROW | a.get-len  | response head              | atomos-http |     227.5 ns |    6.00 allocs |      507 B alloc | out     0 B | spread 227.2..230.4 | n=265004
ROW | a.get-len  | response head              | ureq-proto  |     383.0 ns |    7.00 allocs |      730 B alloc | out     0 B | spread 371.5..384.3 | n=159154
ROW | a.get-len  | response head              | httparse    |      53.3 ns |    0.00 allocs |        0 B alloc | out     0 B | spread 53.1..53.4 | n=1008316
ROW | b.post-len | request head               | atomos-http |     245.5 ns |    7.00 allocs |      499 B alloc | out     0 B | spread 244.9..246.1 | n=242964
ROW | b.post-len | request head               | ureq-proto  |     477.6 ns |    8.00 allocs |      725 B alloc | out     0 B | spread 477.1..478.9 | n=128183
ROW | b.post-len | request head               | httparse    |      53.9 ns |    0.00 allocs |        0 B alloc | out     0 B | spread 53.8..54.0 | n=1109622
ROW | b.post-len | response head              | atomos-http |     120.5 ns |    3.00 allocs |      430 B alloc | out     0 B | spread 120.3..120.7 | n=490946
ROW | b.post-len | response head              | ureq-proto  |     217.9 ns |    4.00 allocs |      692 B alloc | out     0 B | spread 217.1..228.2 | n=280649
ROW | b.post-len | response head              | httparse    |      38.0 ns |    0.00 allocs |        0 B alloc | out     0 B | spread 37.9..38.2 | n=1578536
ROW | c.post-chk | request head               | atomos-http |     249.0 ns |    7.00 allocs |      505 B alloc | out     0 B | spread 247.2..293.4 | n=241407
ROW | c.post-chk | request head               | ureq-proto  |     477.5 ns |    8.00 allocs |      728 B alloc | out     0 B | spread 474.7..544.6 | n=127581
ROW | c.post-chk | request head               | httparse    |      54.4 ns |    0.00 allocs |        0 B alloc | out     0 B | spread 54.1..61.6 | n=1109451
ROW | c.post-chk | response head              | atomos-http |     225.1 ns |    5.00 allocs |      474 B alloc | out     0 B | spread 205.0..320.5 | n=292385
ROW | c.post-chk | response head              | ureq-proto  |     366.2 ns |    6.00 allocs |      710 B alloc | out     0 B | spread 340.1..442.0 | n=172950
ROW | c.post-chk | response head              | httparse    |      53.9 ns |    0.00 allocs |        0 B alloc | out     0 B | spread 48.7..65.7 | n=1260910
ROW | d.get-chk  | request head               | atomos-http |     895.8 ns |   14.00 allocs |      803 B alloc | out     0 B | spread 589.8..1007.9 | n=72464
ROW | d.get-chk  | request head               | ureq-proto  |    1594.2 ns |   22.00 allocs |     2302 B alloc | out     0 B | spread 1280.1..1860.2 | n=37213
ROW | d.get-chk  | request head               | httparse    |     160.6 ns |    0.00 allocs |        0 B alloc | out     0 B | spread 129.6..201.5 | n=302713
ROW | d.get-chk  | response head              | atomos-http |     332.9 ns |    6.00 allocs |      513 B alloc | out     0 B | spread 249.3..403.1 | n=251259
ROW | d.get-chk  | response head              | ureq-proto  |     486.4 ns |    7.00 allocs |      733 B alloc | out     0 B | spread 416.4..538.1 | n=150194
ROW | d.get-chk  | response head              | httparse    |      82.9 ns |    0.00 allocs |        0 B alloc | out     0 B | spread 60.0..95.4 | n=1060383
== allocation alone ==
ROW | -          | alloc+free 24 B            | std System  |      13.8 ns |    1.00 allocs |       24 B alloc | out     0 B | spread 13.0..15.1 | n=3892200
== pieces alone ==
ROW | -          | StatusLine::new(200)       | atomos-http |       6.7 ns |    0.00 allocs |        0 B alloc | out     0 B | spread 6.4..6.8 | n=4000000
ROW | -          | Field::new                 | atomos-http |      34.6 ns |    1.00 allocs |       21 B alloc | out     0 B | spread 32.9..40.7 | n=1759114
ROW | -          | Authority::read            | atomos-http |      48.2 ns |    1.00 allocs |       16 B alloc | out     0 B | spread 45.8..77.1 | n=1304960
ROW | -          | minimal request sent (Length) | atomos-http |     138.6 ns |    4.00 allocs |      103 B alloc | out     0 B | spread 134.3..189.3 | n=446409
```

Run H (2026-12-28, block http2, after HTTP/2 made `Field` one shared
allocation a message read from HTTP/2 and its own `Arc` for every other;
decision 0436), the same program on the tree that changed it:

```text
MACHINE | host atomos-build18 | cpu AMD EPYC 9V45 96-Core Processor | 64 cpus | loadavg 142.11 129.09 115.38 10/11134 4164421
CASE | a.get-len | request wire 484 B | response wire 1186 B
CASE | b.post-len | request wire 4249 B | response wire 81 B
CASE | c.post-chk | request wire 4288 B | response wire 141 B
CASE | d.get-chk | request wire 484 B | response wire 4297 B
VERIFIED | a.get-len | out bytes: atomos server 1186 ureq server 1186 hyper server 1186 | atomos client 460 ureq client 460 hyper client 460
VERIFIED | b.post-len | out bytes: atomos server 81 ureq server 81 hyper server 81 | atomos client 4249 ureq client 4249 hyper client 4249
VERIFIED | c.post-chk | out bytes: atomos server 141 ureq server 141 hyper server 141 | atomos client 4288 ureq client 4288 hyper client 4288
VERIFIED | d.get-chk | out bytes: atomos server 4297 ureq server 4297 hyper server 4297 | atomos client 460 ureq client 460 hyper client 460
== whole exchange per message (keep-alive) ==
ROW | a.get-len  | server                     | atomos-http |    1356.7 ns |   20.00 allocs |     1645 B alloc | out  1186 B | spread 1310.4..1435.2 | n=43649
ROW | a.get-len  | server                     | ureq-proto  |    2029.4 ns |   29.00 allocs |     3032 B alloc | out  1186 B | spread 2022.0..2149.5 | n=29594
ROW | a.get-len  | server                     | hyper+tokio |    1378.7 ns |   14.00 allocs |     2181 B alloc | out  1186 B | spread 1367.8..1449.5 | n=42878
ROW | a.get-len  | client                     | atomos-http |    1346.2 ns |   22.00 allocs |     2605 B alloc | out   460 B | spread 1310.3..1516.2 | n=45291
ROW | a.get-len  | client                     | ureq-proto  |    2165.3 ns |   30.00 allocs |     3357 B alloc | out   460 B | spread 2150.9..2331.7 | n=27879
ROW | a.get-len  | client                     | hyper+tokio |    2518.8 ns |   25.00 allocs |    10848 B alloc | out   460 B | spread 2499.3..2760.8 | n=24204
ROW | b.post-len | server                     | atomos-http |     721.2 ns |   11.00 allocs |     1123 B alloc | out    81 B | spread 708.4..733.5 | n=82563
ROW | b.post-len | server                     | ureq-proto  |     939.5 ns |   12.00 allocs |     1417 B alloc | out    81 B | spread 927.8..950.7 | n=62835
ROW | b.post-len | server                     | hyper+tokio |    1083.1 ns |    6.00 allocs |      928 B alloc | out    81 B | spread 1074.4..1091.1 | n=54735
ROW | b.post-len | client                     | atomos-http |     571.1 ns |   10.00 allocs |     1083 B alloc | out  4249 B | spread 567.7..1032.9 | n=104936
ROW | b.post-len | client                     | ureq-proto  |    1210.1 ns |   14.00 allocs |     1752 B alloc | out  4249 B | spread 1205.7..2010.7 | n=51156
ROW | b.post-len | client                     | hyper+tokio |    1516.8 ns |   11.00 allocs |     9104 B alloc | out  4249 B | spread 1509.1..2418.4 | n=39867
ROW | c.post-chk | server                     | atomos-http |     878.4 ns |   12.00 allocs |     1171 B alloc | out   141 B | spread 857.0..884.9 | n=65522
ROW | c.post-chk | server                     | ureq-proto  |    1385.7 ns |   14.00 allocs |     1438 B alloc | out   141 B | spread 1376.3..1399.2 | n=42058
ROW | c.post-chk | server                     | hyper+tokio |    2184.8 ns |    7.00 allocs |      957 B alloc | out   141 B | spread 2181.9..2199.5 | n=26789
ROW | c.post-chk | client                     | atomos-http |     801.3 ns |   12.00 allocs |     1163 B alloc | out  4288 B | spread 796.9..810.2 | n=74505
ROW | c.post-chk | client                     | ureq-proto  |    1415.1 ns |   15.00 allocs |     1766 B alloc | out  4288 B | spread 1409.2..1461.7 | n=43160
ROW | c.post-chk | client                     | hyper+tokio |    2054.0 ns |   11.00 allocs |     9277 B alloc | out  4288 B | spread 2050.6..2472.1 | n=29080
ROW | d.get-chk  | server                     | atomos-http |    1411.1 ns |   20.00 allocs |     1645 B alloc | out  4297 B | spread 1399.8..1550.0 | n=42965
ROW | d.get-chk  | server                     | ureq-proto  |    2087.5 ns |   29.00 allocs |     3316 B alloc | out  4297 B | spread 2068.9..2095.8 | n=28646
ROW | d.get-chk  | server                     | hyper+tokio |    1619.2 ns |   14.00 allocs |     2187 B alloc | out  4297 B | spread 1605.9..1672.5 | n=36392
ROW | d.get-chk  | client                     | atomos-http |    1413.7 ns |   22.00 allocs |     2605 B alloc | out   460 B | spread 1402.6..1463.0 | n=41975
ROW | d.get-chk  | client                     | ureq-proto  |    2410.1 ns |   30.00 allocs |     3360 B alloc | out   460 B | spread 2389.3..2488.2 | n=25148
ROW | d.get-chk  | client                     | hyper+tokio |    3920.9 ns |   23.00 allocs |     2619 B alloc | out   460 B | spread 3898.1..3994.0 | n=15269
== phases, cumulative (fresh machine per message below phase 5) ==
ROW | a.get-len  | server p1 head read        | atomos-http |     956.3 ns |   15.00 allocs |     1301 B alloc | out     0 B | spread 953.4..989.3 | n=63368
ROW | a.get-len  | server p1 head read        | ureq-proto  |    1330.0 ns |   22.00 allocs |     2302 B alloc | out     0 B | spread 1324.3..1350.7 | n=45468
ROW | a.get-len  | server p2 +content read    | atomos-http |    1081.1 ns |   15.00 allocs |     1301 B alloc | out     0 B | spread 958.8..1678.5 | n=62760
ROW | a.get-len  | server p2 +content read    | ureq-proto  |    1543.9 ns |   22.00 allocs |     2302 B alloc | out     0 B | spread 1345.1..2048.3 | n=45105
ROW | a.get-len  | server p3 +response built  | atomos-http |    1306.2 ns |   20.00 allocs |     1645 B alloc | out     0 B | spread 1232.3..1461.0 | n=32439
ROW | a.get-len  | server p3 +response built  | ureq-proto  |    1835.8 ns |   29.00 allocs |     3032 B alloc | out     0 B | spread 1684.0..2231.4 | n=29523
ROW | a.get-len  | server p4 +response head   | atomos-http |    2138.2 ns |   20.00 allocs |     1645 B alloc | out     0 B | spread 1483.8..2232.9 | n=40981
ROW | a.get-len  | server p4 +response head   | ureq-proto  |    2940.5 ns |   29.00 allocs |     3032 B alloc | out     0 B | spread 2220.0..3082.3 | n=28199
ROW | a.get-len  | client p1 request built    | atomos-http |     932.3 ns |   15.00 allocs |     1725 B alloc | out     0 B | spread 723.8..1028.8 | n=69558
ROW | a.get-len  | client p1 request built    | ureq-proto  |    1334.8 ns |   21.00 allocs |     2323 B alloc | out     0 B | spread 1076.1..1427.1 | n=43509
ROW | a.get-len  | client p2 +head written    | atomos-http |    1003.6 ns |   16.00 allocs |     1741 B alloc | out     0 B | spread 930.4..1456.2 | n=41099
ROW | a.get-len  | client p2 +head written    | ureq-proto  |    1664.9 ns |   23.00 allocs |     2627 B alloc | out     0 B | spread 1554.6..2401.6 | n=25634
ROW | a.get-len  | client p3 +content written | atomos-http |     943.5 ns |   16.00 allocs |     1741 B alloc | out     0 B | spread 884.2..1411.8 | n=64718
ROW | a.get-len  | client p3 +content written | ureq-proto  |    1622.5 ns |   23.00 allocs |     2627 B alloc | out     0 B | spread 1508.0..2171.4 | n=36072
ROW | a.get-len  | client p4 +response head   | atomos-http |    1316.4 ns |   22.00 allocs |     2605 B alloc | out     0 B | spread 1289.1..1701.2 | n=45667
ROW | a.get-len  | client p4 +response head   | ureq-proto  |    2070.2 ns |   30.00 allocs |     3357 B alloc | out     0 B | spread 2056.0..2200.0 | n=29074
ROW | b.post-len | server p1 head read        | atomos-http |     499.2 ns |    8.00 allocs |      875 B alloc | out     0 B | spread 490.6..527.6 | n=116067
ROW | b.post-len | server p1 head read        | ureq-proto  |     564.8 ns |    8.00 allocs |      725 B alloc | out     0 B | spread 562.8..594.1 | n=104039
ROW | b.post-len | server p2 +content read    | atomos-http |     533.3 ns |    8.00 allocs |      875 B alloc | out     0 B | spread 532.0..539.1 | n=109457
ROW | b.post-len | server p2 +content read    | ureq-proto  |     614.3 ns |    8.00 allocs |      725 B alloc | out     0 B | spread 612.8..633.3 | n=93642
ROW | b.post-len | server p3 +response built  | atomos-http |     673.6 ns |   11.00 allocs |     1123 B alloc | out     0 B | spread 658.0..694.0 | n=90643
ROW | b.post-len | server p3 +response built  | ureq-proto  |     767.6 ns |   12.00 allocs |     1417 B alloc | out     0 B | spread 766.2..789.7 | n=76231
ROW | b.post-len | server p4 +response head   | atomos-http |     711.6 ns |   11.00 allocs |     1123 B alloc | out     0 B | spread 695.7..735.4 | n=84523
ROW | b.post-len | server p4 +response head   | ureq-proto  |     935.0 ns |   12.00 allocs |     1417 B alloc | out     0 B | spread 923.8..974.4 | n=63981
ROW | b.post-len | client p1 request built    | atomos-http |     229.9 ns |    6.00 allocs |      339 B alloc | out     0 B | spread 227.9..243.1 | n=265443
ROW | b.post-len | client p1 request built    | ureq-proto  |     388.6 ns |    8.00 allocs |      756 B alloc | out     0 B | spread 386.7..413.2 | n=155749
ROW | b.post-len | client p2 +head written    | atomos-http |     587.0 ns |    7.00 allocs |      355 B alloc | out     0 B | spread 376.5..606.4 | n=168343
ROW | b.post-len | client p2 +head written    | ureq-proto  |    1172.9 ns |   10.00 allocs |     1060 B alloc | out     0 B | spread 771.5..1194.8 | n=56397
ROW | b.post-len | client p3 +content written | atomos-http |     391.9 ns |    7.00 allocs |      355 B alloc | out     0 B | spread 389.8..405.1 | n=149650
ROW | b.post-len | client p3 +content written | ureq-proto  |     813.5 ns |   10.00 allocs |     1060 B alloc | out     0 B | spread 809.8..843.3 | n=73385
ROW | b.post-len | client p4 +response head   | atomos-http |     576.9 ns |   10.00 allocs |     1083 B alloc | out     0 B | spread 573.8..604.3 | n=104712
ROW | b.post-len | client p4 +response head   | ureq-proto  |    1185.1 ns |   14.00 allocs |     1752 B alloc | out     0 B | spread 1179.6..1247.9 | n=51752
ROW | c.post-chk | server p1 head read        | atomos-http |     487.9 ns |    8.00 allocs |      875 B alloc | out     0 B | spread 467.7..495.6 | n=123327
ROW | c.post-chk | server p1 head read        | ureq-proto  |     599.9 ns |    8.00 allocs |      728 B alloc | out     0 B | spread 577.0..624.7 | n=95976
ROW | c.post-chk | server p2 +content read    | atomos-http |     710.3 ns |    8.00 allocs |      875 B alloc | out     0 B | spread 601.6..1075.0 | n=99370
ROW | c.post-chk | server p2 +content read    | ureq-proto  |    1021.0 ns |    8.00 allocs |      728 B alloc | out     0 B | spread 838.3..1356.4 | n=69818
ROW | c.post-chk | server p3 +response built  | atomos-http |     782.4 ns |   12.00 allocs |     1171 B alloc | out     0 B | spread 778.8..838.1 | n=42934
ROW | c.post-chk | server p3 +response built  | ureq-proto  |    1121.2 ns |   14.00 allocs |     1438 B alloc | out     0 B | spread 1108.5..1259.5 | n=37731
ROW | c.post-chk | server p4 +response head   | atomos-http |     849.0 ns |   12.00 allocs |     1171 B alloc | out     0 B | spread 838.8..1000.6 | n=64796
ROW | c.post-chk | server p4 +response head   | ureq-proto  |    1358.8 ns |   14.00 allocs |     1438 B alloc | out     0 B | spread 1355.0..1377.3 | n=41032
ROW | c.post-chk | client p1 request built    | atomos-http |     227.9 ns |    6.00 allocs |      339 B alloc | out     0 B | spread 227.8..244.0 | n=265270
ROW | c.post-chk | client p1 request built    | ureq-proto  |     336.9 ns |    7.00 allocs |      752 B alloc | out     0 B | spread 336.6..364.0 | n=178134
ROW | c.post-chk | client p2 +head written    | atomos-http |     359.8 ns |    7.00 allocs |      355 B alloc | out     0 B | spread 355.6..443.2 | n=159923
ROW | c.post-chk | client p2 +head written    | ureq-proto  |     667.7 ns |    9.00 allocs |     1056 B alloc | out     0 B | spread 661.6..772.5 | n=83945
ROW | c.post-chk | client p3 +content written | atomos-http |     433.7 ns |    7.00 allocs |      355 B alloc | out     0 B | spread 430.0..455.8 | n=122732
ROW | c.post-chk | client p3 +content written | ureq-proto  |     840.9 ns |    9.00 allocs |     1056 B alloc | out     0 B | spread 837.8..1047.8 | n=71040
ROW | c.post-chk | client p4 +response head   | atomos-http |     768.2 ns |   12.00 allocs |     1163 B alloc | out     0 B | spread 758.9..777.4 | n=78079
ROW | c.post-chk | client p4 +response head   | ureq-proto  |    1333.5 ns |   15.00 allocs |     1766 B alloc | out     0 B | spread 1330.5..1340.7 | n=45404
ROW | d.get-chk  | server p1 head read        | atomos-http |     962.3 ns |   15.00 allocs |     1301 B alloc | out     0 B | spread 953.4..1381.0 | n=63414
ROW | d.get-chk  | server p1 head read        | ureq-proto  |    1374.3 ns |   22.00 allocs |     2302 B alloc | out     0 B | spread 1361.2..1851.5 | n=43699
ROW | d.get-chk  | server p2 +content read    | atomos-http |     964.2 ns |   15.00 allocs |     1301 B alloc | out     0 B | spread 960.0..972.9 | n=62886
ROW | d.get-chk  | server p2 +content read    | ureq-proto  |    1371.6 ns |   22.00 allocs |     2302 B alloc | out     0 B | spread 1367.2..1380.5 | n=43928
ROW | d.get-chk  | server p3 +response built  | atomos-http |    1216.1 ns |   20.00 allocs |     1645 B alloc | out     0 B | spread 1198.8..1223.0 | n=49820
ROW | d.get-chk  | server p3 +response built  | ureq-proto  |    1655.8 ns |   28.00 allocs |     3028 B alloc | out     0 B | spread 1647.9..1676.0 | n=36607
ROW | d.get-chk  | server p4 +response head   | atomos-http |    1321.3 ns |   20.00 allocs |     1645 B alloc | out     0 B | spread 1287.9..1724.5 | n=45644
ROW | d.get-chk  | server p4 +response head   | ureq-proto  |    1936.1 ns |   29.00 allocs |     3316 B alloc | out     0 B | spread 1931.5..1954.2 | n=31077
ROW | d.get-chk  | client p1 request built    | atomos-http |     646.2 ns |   15.00 allocs |     1725 B alloc | out     0 B | spread 644.3..652.9 | n=94006
ROW | d.get-chk  | client p1 request built    | ureq-proto  |     958.3 ns |   21.00 allocs |     2323 B alloc | out     0 B | spread 954.8..962.5 | n=61720
ROW | d.get-chk  | client p2 +head written    | atomos-http |     884.5 ns |   16.00 allocs |     1741 B alloc | out     0 B | spread 871.6..906.9 | n=68742
ROW | d.get-chk  | client p2 +head written    | ureq-proto  |    1477.7 ns |   23.00 allocs |     2627 B alloc | out     0 B | spread 1471.7..1525.4 | n=39842
ROW | d.get-chk  | client p3 +content written | atomos-http |     880.8 ns |   16.00 allocs |     1741 B alloc | out     0 B | spread 876.7..890.7 | n=68871
ROW | d.get-chk  | client p3 +content written | ureq-proto  |    1515.2 ns |   23.00 allocs |     2627 B alloc | out     0 B | spread 1512.8..1520.5 | n=38663
ROW | d.get-chk  | client p4 +response head   | atomos-http |    1254.5 ns |   22.00 allocs |     2605 B alloc | out     0 B | spread 1239.7..1270.3 | n=47205
ROW | d.get-chk  | client p4 +response head   | ureq-proto  |    2079.6 ns |   30.00 allocs |     3360 B alloc | out     0 B | spread 2073.0..2094.7 | n=28909
== heads alone ==
ROW | a.get-len  | request head               | atomos-http |     768.1 ns |   14.00 allocs |     1285 B alloc | out     0 B | spread 760.0..1404.4 | n=78125
ROW | a.get-len  | request head               | ureq-proto  |    1226.5 ns |   22.00 allocs |     2302 B alloc | out     0 B | spread 1209.4..1958.1 | n=49082
ROW | a.get-len  | request head               | httparse    |     127.9 ns |    0.00 allocs |        0 B alloc | out     0 B | spread 127.6..220.2 | n=482013
ROW | a.get-len  | response head              | atomos-http |     346.8 ns |    6.00 allocs |      864 B alloc | out     0 B | spread 330.5..493.0 | n=113108
ROW | a.get-len  | response head              | ureq-proto  |     436.4 ns |    7.00 allocs |      730 B alloc | out     0 B | spread 411.7..495.9 | n=110394
ROW | a.get-len  | response head              | httparse    |      69.0 ns |    0.00 allocs |        0 B alloc | out     0 B | spread 62.4..97.2 | n=625674
ROW | b.post-len | request head               | atomos-http |     499.2 ns |    7.00 allocs |      859 B alloc | out     0 B | spread 412.1..549.7 | n=156388
ROW | b.post-len | request head               | ureq-proto  |     667.9 ns |    8.00 allocs |      725 B alloc | out     0 B | spread 567.6..692.3 | n=106879
ROW | b.post-len | request head               | httparse    |     105.6 ns |    0.00 allocs |        0 B alloc | out     0 B | spread 75.6..107.5 | n=598997
ROW | b.post-len | response head              | atomos-http |     237.3 ns |    3.00 allocs |      728 B alloc | out     0 B | spread 193.5..245.4 | n=257864
ROW | b.post-len | response head              | ureq-proto  |     300.9 ns |    4.00 allocs |      692 B alloc | out     0 B | spread 279.5..312.0 | n=237152
ROW | b.post-len | response head              | httparse    |      77.5 ns |    0.00 allocs |        0 B alloc | out     0 B | spread 64.8..81.8 | n=1273942
ROW | c.post-chk | request head               | atomos-http |     499.6 ns |    7.00 allocs |      859 B alloc | out     0 B | spread 430.7..596.4 | n=115396
ROW | c.post-chk | request head               | ureq-proto  |     656.0 ns |    8.00 allocs |      728 B alloc | out     0 B | spread 605.6..728.3 | n=91336
ROW | c.post-chk | request head               | httparse    |      99.9 ns |    0.00 allocs |        0 B alloc | out     0 B | spread 68.0..113.2 | n=635423
ROW | c.post-chk | response head              | atomos-http |     396.4 ns |    5.00 allocs |      808 B alloc | out     0 B | spread 368.3..409.1 | n=189737
ROW | c.post-chk | response head              | ureq-proto  |     449.4 ns |    6.00 allocs |      710 B alloc | out     0 B | spread 414.8..462.1 | n=149500
ROW | c.post-chk | response head              | httparse    |      86.8 ns |    0.00 allocs |        0 B alloc | out     0 B | spread 66.3..90.7 | n=826693
ROW | d.get-chk  | request head               | atomos-http |    1236.5 ns |   14.00 allocs |     1285 B alloc | out     0 B | spread 946.1..1315.9 | n=46876
ROW | d.get-chk  | request head               | ureq-proto  |    1806.0 ns |   22.00 allocs |     2302 B alloc | out     0 B | spread 1646.7..1930.8 | n=32309
ROW | d.get-chk  | request head               | httparse    |     201.9 ns |    0.00 allocs |        0 B alloc | out     0 B | spread 155.6..216.4 | n=287917
ROW | d.get-chk  | response head              | atomos-http |     488.7 ns |    6.00 allocs |      864 B alloc | out     0 B | spread 435.9..502.7 | n=117436
ROW | d.get-chk  | response head              | ureq-proto  |     526.6 ns |    7.00 allocs |      733 B alloc | out     0 B | spread 483.6..571.4 | n=113834
ROW | d.get-chk  | response head              | httparse    |      94.3 ns |    0.00 allocs |        0 B alloc | out     0 B | spread 81.1..106.3 | n=570733
== allocation alone ==
ROW | -          | alloc+free 24 B            | std System  |      15.9 ns |    1.00 allocs |       24 B alloc | out     0 B | spread 14.8..16.9 | n=3760407
== pieces alone ==
ROW | -          | StatusLine::new(200)       | atomos-http |       7.9 ns |    0.00 allocs |        0 B alloc | out     0 B | spread 7.7..8.0 | n=4000000
ROW | -          | Field::new                 | atomos-http |      55.5 ns |    1.00 allocs |       40 B alloc | out     0 B | spread 51.3..56.7 | n=1222694
ROW | -          | Authority::read            | atomos-http |      91.8 ns |    1.00 allocs |       16 B alloc | out     0 B | spread 68.2..98.9 | n=734965
ROW | -          | minimal request sent (Length) | atomos-http |     211.7 ns |    4.00 allocs |      186 B alloc | out     0 B | spread 180.8..232.7 | n=266030
DONE
```

A first run on that tree (atomos-build8, load 38 to 101) found the change
had cost the head reader: `b.post-len`'s server took 717 ns to read its
head against ureq-proto's 701 (run F: 411 against 600), and 941 against
889 with its content -- a field's bytes were collected into its `Arc` one
by one through an iterator. Copied as two slices into an allocation made
at its length, run H's reader is ahead again: 499 against 565 ns, 533
against 614.

## The conclusion

The owner's condition holds on every measured case: the adopted code is
faster than the original it came from, and allocates less, in all three
runs. Decision 0395's Measurement gives run F's figures. The first build
of the adopted code was slower than ureq-proto on one case (`b.post-len`'s
server, by 3 %) and allocated more on all eight, two allocations a field;
what made it faster is in decision 0395. The head reader is the next place
to win time back: five times `httparse`'s on a browser's request.

Run H holds the condition after HTTP/2's change of `Field` (decision
0436): faster than ureq-proto on all eight cases, by 1.3 to 2.1 times,
with fewer allocations and fewer bytes allocated on all eight. A field
now takes 40 bytes in its list and its allocation a reference count's 16
more, so reading a head allocates more bytes than before (875 against
515 on `b.post-len`'s server, ureq-proto's 725), the count of allocations
unchanged.
