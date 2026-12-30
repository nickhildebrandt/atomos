// SPDX-License-Identifier: Apache-2.0

//! Research pppoe-experience section 5.2's R5: the scheduled renewal's
//! media-flow classifier (`renewal::activity`, roadmap M21.33) against
//! recorded call traffic -- its false negatives on calls and its false
//! positives on what is no call.
//!
//! The recordings are captures in the classic pcap format, named by the
//! directory `ATOMOS_CAPTURES`; the measurement's record says which and
//! where from. Each capture's UDP flows -- a flow both directions of one
//! pair of ends and ports -- are replayed into the sampler as the
//! connection tracker would count them: one tracked entry each, its
//! packets and its bytes at the IP layer each way, its start the first
//! packet's, sampled every minute from its start and at the capture's
//! end. A flow is a call's media where at least nine tenths of its packets
//! are RTP's or RTCP's (RFC 3550: version 2; RFC 5761: RTCP's packet types
//! apart), at least half of them RTP's, from at most [`STREAMS`] sources
//! each way -- one for a voice call, a few where
//! a browser bundles its tone, its picture and their repairs on one
//! transport (RFC 9143) -- the oracle, read from the packets and not from
//! their rates -- and is found where any sample counts it a media flow.
//!
//! Besides the recordings, R5 measures calls this test makes itself: a
//! WebRTC call between two Chromiums, each in a network namespace of its
//! own joined by a pair of virtual Ethernet links, captured on the
//! caller's link (`r5_generated_webrtc_calls_between_two_namespaces`).
//!
//! No address is printed: a flow is named by its capture and its place.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use atomos_netlink::conntrack::{Counted, Counters};
use atomos_network_manager::renewal::activity::{Flow, Sampler, Transport};
use atomos_testkit::run::{Kept, Run};
use atomos_testkit::timeout::Timeout;

/// The most sources of RTP a call's flow carries each way: a tone, a
/// picture, and a repair stream of each (RFC 4588), as a browser bundles
/// them.
const STREAMS: usize = 4;

/// A UDP packet of a capture: when, between which ends, how long at the
/// IP layer, and its payload's first bytes.
struct Packet {
    nanoseconds: u64,
    ends: ([u8; 4], u16, [u8; 4], u16),
    length: u64,
    payload: Vec<u8>,
}

/// The UDP packets over IPv4 of a classic pcap file; none for another
/// format.
fn packets(bytes: &[u8]) -> Vec<Packet> {
    let Some(header) = bytes.get(..24) else {
        return Vec::new();
    };
    let magic = u32::from_le_bytes(header[..4].try_into().expect("four"));
    let (little, nano) = match magic {
        0xa1b2_c3d4 => (true, false),
        0xa1b2_3c4d => (true, true),
        0xd4c3_b2a1 => (false, false),
        0x4d3c_b2a1 => (false, true),
        _ => return Vec::new(),
    };
    let word = |at: &[u8]| {
        let four: [u8; 4] = at[..4].try_into().expect("four");
        if little {
            u32::from_le_bytes(four)
        } else {
            u32::from_be_bytes(four)
        }
    };
    let link = word(&header[20..]);
    let mut out = Vec::new();
    let mut at = 24;
    while let Some(record) = bytes.get(at..at + 16) {
        let (seconds, fraction, length) = (word(record), word(&record[4..]), word(&record[8..]));
        let start = at + 16;
        let Some(frame) = bytes.get(start..start + length as usize) else {
            break;
        };
        at = start + length as usize;
        let nanoseconds =
            u64::from(seconds) * 1_000_000_000 + u64::from(fraction) * if nano { 1 } else { 1_000 };
        if let Some(packet) = ipv4_in_frame(link, frame).and_then(|ip| udp(nanoseconds, ip)) {
            out.push(packet);
        }
    }
    out
}

/// The IPv4 packet a frame of link type `link` carries.
fn ipv4_in_frame(link: u32, frame: &[u8]) -> Option<&[u8]> {
    let (mut offset, mut kind) = match link {
        1 => (14, u16::from_be_bytes([*frame.get(12)?, *frame.get(13)?])),
        113 => (16, u16::from_be_bytes([*frame.get(14)?, *frame.get(15)?])),
        101 | 12 | 228 => (0, 0x0800),
        0 => (4, 0x0800),
        _ => return None,
    };
    while kind == 0x8100 {
        kind = u16::from_be_bytes([*frame.get(offset + 2)?, *frame.get(offset + 3)?]);
        offset += 4;
    }
    (kind == 0x0800).then(|| frame.get(offset..)).flatten()
}

/// The UDP packet an IPv4 packet is, at `nanoseconds`.
fn udp(nanoseconds: u64, ip: &[u8]) -> Option<Packet> {
    if ip.first()? >> 4 != 4 || *ip.get(9)? != 17 {
        return None;
    }
    let header = usize::from(ip[0] & 0x0f) * 4;
    let length = u64::from(u16::from_be_bytes([*ip.get(2)?, *ip.get(3)?]));
    let fragment = u16::from_be_bytes([*ip.get(6)?, *ip.get(7)?]) & 0x1fff;
    if fragment != 0 {
        return None;
    }
    let datagram = ip.get(header..)?;
    let port = |at: usize| {
        Some(u16::from_be_bytes([
            *datagram.get(at)?,
            *datagram.get(at + 1)?,
        ]))
    };
    Some(Packet {
        nanoseconds,
        ends: (
            ip.get(12..16)?.try_into().ok()?,
            port(0)?,
            ip.get(16..20)?.try_into().ok()?,
            port(2)?,
        ),
        length,
        payload: datagram.get(8..)?.iter().take(12).copied().collect(),
    })
}

/// What a payload of a call's flow is (RFC 3550, RFC 5761 section 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Media {
    /// An RTP packet, from the source its SSRC names.
    Rtp(u32),
    /// An RTCP packet: a packet type from 192 to 223, the range RFC 5761
    /// section 4 keeps apart from RTP's payload types where the two share
    /// a transport, as a browser's call does (a report, or the feedback a
    /// receiver sends every few frames).
    Rtcp,
}

/// What a payload is, where it is RTP's or RTCP's: version 2 and the
/// header's length.
fn rtp(payload: &[u8]) -> Option<Media> {
    if payload.len() < 8 || payload[0] >> 6 != 2 {
        return None;
    }
    if (64..=95).contains(&(payload[1] & 0x7f)) {
        return Some(Media::Rtcp);
    }
    Some(Media::Rtp(u32::from_be_bytes(
        payload.get(8..12)?.try_into().ok()?,
    )))
}

/// A flow of a capture, both ways: the packets each way, in order.
#[derive(Default)]
struct Recorded {
    original: Vec<(u64, u64)>,
    reply: Vec<(u64, u64)>,
    rtp: usize,
    rtcp: usize,
    ssrcs: [BTreeSet<u32>; 2],
}

/// One capture's flows, in the order they began.
fn recorded_flows(packets: &[Packet]) -> Vec<Recorded> {
    let mut by_ends: BTreeMap<([u8; 4], u16, [u8; 4], u16), usize> = BTreeMap::new();
    let mut recorded: Vec<Recorded> = Vec::new();
    for packet in packets {
        let (a, p, b, q) = packet.ends;
        let back = (b, q, a, p);
        let (index, way) = match (by_ends.get(&packet.ends), by_ends.get(&back)) {
            (Some(index), _) => (*index, 0),
            (None, Some(index)) => (*index, 1),
            (None, None) => {
                by_ends.insert(packet.ends, recorded.len());
                recorded.push(Recorded::default());
                (recorded.len() - 1, 0)
            }
        };
        let flow = &mut recorded[index];
        let list = if way == 0 {
            &mut flow.original
        } else {
            &mut flow.reply
        };
        list.push((packet.nanoseconds, packet.length));
        match rtp(&packet.payload) {
            Some(Media::Rtp(ssrc)) => {
                flow.rtp += 1;
                flow.ssrcs[way].insert(ssrc);
            }
            Some(Media::Rtcp) => flow.rtcp += 1,
            None => {}
        }
    }
    recorded
}

/// The counters of `packets` up to `at`.
fn counted(packets: &[(u64, u64)], at: u64) -> Counted {
    packets
        .iter()
        .filter(|(when, _)| *when <= at)
        .fold(Counted::default(), |sum, (_, length)| Counted {
            packets: sum.packets + 1,
            bytes: sum.bytes + length,
        })
}

/// The moments `flow` is sampled at: every minute from its start, and the
/// capture's `end`.
fn moments(flow: &Recorded, end: u64) -> (u64, Vec<u64>) {
    let start = flow
        .original
        .first()
        .map(|(at, _)| *at)
        .into_iter()
        .chain(flow.reply.first().map(|(at, _)| *at))
        .min()
        .expect("a packet");
    let mut moments: Vec<u64> = (start + 60_000_000_000..end)
        .step_by(60_000_000_000)
        .collect();
    moments.push(end);
    (start, moments)
}

/// The busiest of the samples of `flow`, either way: the most packets a
/// second, and the most bytes a packet, a sample counted -- what a media
/// flow's bounds are read against.
fn busiest(flow: &Recorded, end: u64) -> (u64, u64) {
    let (start, moments) = moments(flow, end);
    let mut most = (0, 0);
    let mut from = start;
    for at in moments {
        for way in [&flow.original, &flow.reply] {
            let (packets, bytes) = way
                .iter()
                .filter(|(when, _)| *when > from && *when <= at)
                .fold((0u64, 0u64), |(packets, bytes), (_, length)| {
                    (packets + 1, bytes + length)
                });
            if packets > 0 && at > from {
                most.0 = most.0.max(packets * 1_000_000_000 / (at - from));
                most.1 = most.1.max(bytes / packets);
            }
        }
        from = at;
    }
    most
}

/// Whether any minute's sample of `flow` from its start, and one at the
/// capture's `end`, counts it a media flow.
fn found(flow: &Recorded, end: u64) -> bool {
    let (start, moments) = moments(flow, end);
    let mut sampler = Sampler::default();
    moments.into_iter().any(|at| {
        let replied = flow.reply.first().is_some_and(|(first, _)| *first <= at);
        let tracked = Flow {
            id: Some(1),
            transport: Transport::Udp,
            translated: true,
            own: false,
            replied,
            started: Some(start),
            counters: Some(Counters {
                original: counted(&flow.original, at),
                reply: counted(&flow.reply, at),
            }),
        };
        sampler.sample(at, &[tracked]).media > 0
    })
}

/// Verifies: REQ-NET-805. Technique: measurement against recorded traffic.
/// Oracle: RFC 3550's RTP header, read from the packets -- research section
/// 5.2, R5.
#[test]
#[ignore = "a measurement: run it with --ignored when R5 is measured again, ATOMOS_CAPTURES naming the directory of its record's captures"]
fn r5_the_media_flow_classifier_against_recorded_calls() {
    let directory = std::env::var("ATOMOS_CAPTURES").expect("ATOMOS_CAPTURES names the captures");
    let (calls, missed, _, _) = judged(Path::new(&directory));
    assert!(calls + missed > 0, "the captures hold no call to measure");
}

/// Every capture of `directory` judged and said, a line a flow: the calls
/// found and missed, and the other flows passed and taken for calls.
fn judged(directory: &Path) -> (usize, usize, usize, usize) {
    let mut names: Vec<_> = std::fs::read_dir(directory)
        .expect("the captures' directory")
        .map(|entry| entry.expect("an entry").file_name())
        .collect();
    names.sort();
    let (mut calls, mut missed, mut others, mut taken) = (0, 0, 0, 0);
    reported(
        "capture\tflow\tcall\tfound\tseconds\tpackets/s each way\tbytes/packet each way\tbusiest sample: packets/s, bytes/packet",
    );
    for name in names {
        let bytes = std::fs::read(directory.join(&name)).expect("a capture");
        let packets = packets(&bytes);
        let Some(end) = packets.iter().map(|packet| packet.nanoseconds).max() else {
            reported(&format!(
                "{}\t-\tno UDP over IPv4 in a classic pcap",
                name.to_string_lossy()
            ));
            continue;
        };
        for (index, flow) in recorded_flows(&packets).iter().enumerate() {
            let total = flow.original.len() + flow.reply.len();
            let call = flow.ssrcs.iter().all(|sources| sources.len() <= STREAMS)
                && flow.ssrcs.iter().any(|sources| !sources.is_empty())
                && (flow.rtp + flow.rtcp) * 10 >= total * 9
                && flow.rtp * 2 >= total
                && total >= 10;
            let is_found = found(flow, end);
            let busy = busiest(flow, end);
            let first = flow.original.first().map_or(end, |(at, _)| *at);
            #[expect(clippy::cast_precision_loss, reason = "a printed figure")]
            let seconds = (end.saturating_sub(first)) as f64 / 1e9;
            #[expect(clippy::cast_precision_loss, reason = "a printed figure")]
            let rate = |way: &[(u64, u64)]| way.len() as f64 / seconds.max(1e-9);
            let size = |way: &[(u64, u64)]| {
                way.iter().map(|(_, length)| length).sum::<u64>() / (way.len().max(1) as u64)
            };
            reported(&format!(
                "{}\t{index}\t{call}\t{is_found}\t{seconds:.1}\t{:.1}/{:.1}\t{}/{}\t{}, {}",
                name.to_string_lossy(),
                rate(&flow.original),
                rate(&flow.reply),
                size(&flow.original),
                size(&flow.reply),
                busy.0,
                busy.1
            ));
            match (call, is_found) {
                (true, true) => calls += 1,
                (true, false) => missed += 1,
                (false, true) => taken += 1,
                (false, false) => others += 1,
            }
        }
    }
    reported(&format!(
        "R5: calls found {calls}, calls missed {missed}; other flows passed {others}, other flows taken for calls {taken}"
    ));
    (calls, missed, others, taken)
}

/// What tells this binary it runs inside the caller's namespace.
const INSIDE: &str = "ATOMOS_R5_INSIDE";

/// The directory the generated calls' captures are written to, which the
/// measurement's record keeps.
const WRITTEN: &str = "ATOMOS_R5_CALLS";

/// The caller's and the callee's addresses on the link between them.
const CALLER: &str = "10.47.0.1";
const CALLEE: &str = "10.47.0.2";

/// The callee's network namespace, by its name.
const CALLEE_NAMESPACE: &str = "callee";

/// Each call made: its name, and the picture the page is asked for.
const CALLS: [(&str, &str); 3] = [
    ("webrtc-voice", "none"),
    ("webrtc-video", "full"),
    ("webrtc-video-low", "low"),
];

/// How long each call is captured, in seconds: a minute's sample and half
/// of the next, as a call the sampler meets lasts. The capture ends itself
/// then (tcpdump's `-G` and `-W 1`), which ends the call.
const CALL_SECONDS: &str = "90";

/// The page each end of a call runs.
const PAGE: &str = include_str!("fixtures/webrtc/call.html");

/// Verifies: REQ-NET-805. Technique: measurement against generated traffic.
/// Oracle: RFC 3550's RTP header, read from the packets -- research section
/// 5.2, R5, its WebRTC calls.
#[test]
#[ignore = "a measurement: run it with --ignored when R5's WebRTC calls are measured again, on a machine with Chromium, tcpdump, iproute2 and util-linux, ATOMOS_R5_CALLS naming a directory for the captures"]
fn r5_generated_webrtc_calls_between_two_namespaces() {
    let written = PathBuf::from(std::env::var(WRITTEN).expect("ATOMOS_R5_CALLS names a directory"));
    if std::env::var_os(INSIDE).is_some() {
        called(&written);
        return;
    }
    std::fs::create_dir_all(&written).expect("the captures' directory");
    // This test again, as root of a user namespace of its own, in a network
    // namespace of its own -- the caller's -- and a mount namespace of its
    // own, where `ip netns` keeps the callee's.
    let this = std::env::current_exe().expect("this test's binary");
    let output = Run::new("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--net",
            "--mount",
            "--propagation",
            "private",
            "--kill-child",
            "--",
        ])
        .args([this.as_os_str()])
        .args([
            "--exact",
            "r5_generated_webrtc_calls_between_two_namespaces",
            "--ignored",
            "--nocapture",
        ])
        .env(INSIDE, "1")
        .timeout(Timeout::Scenario)
        .output()
        .expect("the calls made");
    reported(&String::from_utf8_lossy(&output.stdout));
    reported(&String::from_utf8_lossy(&output.stderr));
    assert!(output.status.success(), "the calls were not made");
    let (calls, missed, _, _) = judged(&written);
    assert_eq!(calls + missed, CALLS.len(), "a call's flow is no RTP's");
    assert_eq!(missed, 0, "a generated call was not taken for a media flow");
}

/// `text` said on the test's output.
#[expect(
    clippy::print_stdout,
    reason = "a measurement says its table, which its record keeps"
)]
fn reported(text: &str) {
    println!("{text}");
}

/// The calls made, inside the caller's namespace: the callee's namespace
/// made and linked, the page's server started, and each call captured.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn called(written: &Path) {
    // `ip netns` keeps a namespace's name under /run, the machine's; this
    // mount namespace has a /run of its own.
    commanded("mount", &["-t", "tmpfs", "tmpfs", "/run"]);
    commanded("ip", &["netns", "add", CALLEE_NAMESPACE]);
    commanded(
        "ip",
        &[
            "link",
            "add",
            "caller",
            "type",
            "veth",
            "peer",
            "name",
            "callee",
            "netns",
            CALLEE_NAMESPACE,
        ],
    );
    for (namespace, address, link) in [("", CALLER, "caller"), (CALLEE_NAMESPACE, CALLEE, "callee")]
    {
        let within = |arguments: &[&str]| {
            let mut all = if namespace.is_empty() {
                Vec::new()
            } else {
                vec!["-n", namespace]
            };
            all.extend(arguments);
            commanded("ip", &all);
        };
        within(&["link", "set", "lo", "up"]);
        within(&["address", "add", &format!("{address}/24"), "dev", link]);
        within(&["link", "set", link, "up"]);
    }
    let listener = TcpListener::bind((CALLER, 0)).expect("the page's server");
    let origin = format!(
        "http://{CALLER}:{}",
        listener.local_addr().expect("its port").port()
    );
    let held_offer: Arc<Mutex<[Option<String>; 2]>> = Arc::default();
    let shared = Arc::clone(&held_offer);
    std::thread::spawn(move || {
        for stream in TcpListener::incoming(&listener).flatten() {
            signalled(&stream, &shared);
        }
    });
    let profiles = tempfile::tempdir().expect("the browsers' profiles");
    for (name, picture) in CALLS {
        *Mutex::lock(&held_offer).expect("the server's state") = [None, None];
        let capture = written.join(format!("{name}.pcap"));
        let browser = |role: &str| {
            let profile = profiles.path().join(format!("{name}-{role}"));
            vec![
                "--headless=new".to_owned(),
                "--no-sandbox".to_owned(),
                "--disable-gpu".to_owned(),
                format!("--user-data-dir={}", profile.display()),
                "--use-fake-device-for-media-stream".to_owned(),
                "--use-fake-ui-for-media-stream".to_owned(),
                "--autoplay-policy=no-user-gesture-required".to_owned(),
                "--disable-features=WebRtcHideLocalIpsWithMdns".to_owned(),
                format!("--unsafely-treat-insecure-origin-as-secure={origin}"),
                format!("{origin}/call.html?role={role}&video={picture}"),
            ]
        };
        let mut first = Kept::started("chromium", browser("caller")).expect("the caller");
        let mut entered = vec![
            "netns".to_owned(),
            "exec".to_owned(),
            CALLEE_NAMESPACE.to_owned(),
            "chromium".to_owned(),
        ];
        entered.extend(browser("callee"));
        let mut second = Kept::started("ip", entered).expect("the callee");
        // The call is captured until the capture ends itself.
        commanded(
            "tcpdump",
            &[
                "-i",
                "caller",
                "-U",
                "-Z",
                "root",
                "-G",
                CALL_SECONDS,
                "-W",
                "1",
                "-w",
                capture.to_str().expect("a path"),
                "udp",
            ],
        );
        second.stop();
        first.stop();
        reported(&format!(
            "{name}: {} bytes captured",
            std::fs::metadata(&capture).map_or(0, |file| file.len())
        ));
    }
}

/// `program` run with `arguments`, which must succeed within a
/// [`Timeout::Scenario`]: a command of `mount` or `ip`, or a call's capture.
fn commanded(program: &str, arguments: &[&str]) {
    let output = Run::new(program)
        .args(arguments)
        .timeout(Timeout::Scenario)
        .output()
        .unwrap_or_else(|error| panic!("{program}: {}", atomos_error::said(&error)));
    assert!(
        output.status.success(),
        "{program} {}: {}",
        arguments.join(" "),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// One request to the page's server answered: the page, or the offer or
/// the answer it holds -- `[offer, answer]` -- taken or given.
fn signalled(stream: &TcpStream, held: &Mutex<[Option<String>; 2]>) {
    let mut reader = BufReader::new(stream);
    let mut request = String::new();
    if reader.read_line(&mut request).is_err() {
        return;
    }
    let mut length = 0;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            length = value.trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0; length];
    if reader.read_exact(&mut body).is_err() {
        return;
    }
    let mut words = request.split_whitespace();
    let (method, path) = (words.next().unwrap_or(""), words.next().unwrap_or(""));
    let place = |path: &str| usize::from(path.starts_with("/answer"));
    let (status, text) = match method {
        "GET" if path.starts_with("/call.html") => ("200 OK", PAGE.to_owned()),
        "GET" if path.starts_with("/offer") || path.starts_with("/answer") => {
            match held.lock().expect("the server's state")[place(path)].clone() {
                Some(text) => ("200 OK", text),
                None => ("204 No Content", String::new()),
            }
        }
        "POST" if path.starts_with("/offer") || path.starts_with("/answer") => {
            held.lock().expect("the server's state")[place(path)] =
                Some(String::from_utf8_lossy(&body).into_owned());
            ("200 OK", String::new())
        }
        _ => ("404 Not Found", String::new()),
    };
    let _ = write!(
        &mut &*stream,
        "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
        text.len()
    );
}
