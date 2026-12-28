// SPDX-License-Identifier: Apache-2.0

//! Each parser's speed, measured over the fuzz corpus's flows (roadmap
//! M5.258): an HTTP exchange, a TLS handshake, DNS over UDP and over TCP,
//! and a flow of no protocol read here, which the probe alone reads. Each
//! flow is read whole by a fresh [`Application`], as the engine reads a
//! flow, so that a parser's speed is what a flow of it costs.

use std::path::Path;
use std::time::{Duration, Instant};

use atomos_budget::{Budget, Limits};
use atomos_intrusion_protocols::detect::Transport;
use atomos_intrusion_protocols::{Application, Bounds, Direction, Output};

/// How many times each flow is read.
const ROUNDS: u32 = 20_000;

/// The corpus's flows, each of one parser.
const FLOWS: [&str; 5] = [
    "http.bin",
    "tls.bin",
    "dns-udp.bin",
    "dns-tcp.bin",
    "unknown.bin",
];

/// The flow a seed of `read_flow_application` says: its transport, the
/// client's bytes and the server's.
fn seeded(seed: &[u8]) -> (Transport, &[u8], &[u8]) {
    let (&[shape, high, low], rest) = seed.split_first_chunk::<3>().expect("a seed of a flow");
    let transport = if shape & 0x80 == 0 {
        Transport::Stream
    } else {
        Transport::Datagram
    };
    let length = usize::from(u16::from_be_bytes([high, low])).min(rest.len());
    let (client, server) = rest.split_at(length);
    (transport, client, server)
}

/// Verifies: REQ-IDS-23, REQ-IDS-24, REQ-IDS-28, REQ-IDS-29. Technique:
/// measurement. Oracle: none but the figures -- each parser's bytes a
/// second and time a flow, over its flow of the corpus read
/// [`ROUNDS`] times.
#[test]
#[ignore = "a measurement: run it with --ignored when a parser of this crate changes"]
fn each_parser_reads_its_flows_at_a_measured_speed() {
    let corpus =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/read_flow_application");
    for name in FLOWS {
        let seed = std::fs::read(corpus.join(name)).expect("the corpus's seed");
        let (transport, client, server) = seeded(&seed);
        let bytes = f64::from(u32::try_from(client.len() + server.len()).expect("a seed"));
        let started = Instant::now();
        for _ in 0..ROUNDS {
            let budget = Budget::new(Limits::UNLIMITED);
            let mut application = Application::new(transport, budget, Bounds::STANDARD);
            let mut out = Output::default();
            application.read(Direction::ToServer, std::hint::black_box(client), &mut out);
            if !server.is_empty() {
                application.read(Direction::ToClient, std::hint::black_box(server), &mut out);
            }
            std::hint::black_box(out);
        }
        let taken: Duration = started.elapsed();
        let rate = f64::from(ROUNDS) * bytes / taken.as_secs_f64() / f64::from(1_u32 << 20);
        let each = taken.as_secs_f64() * 1e9 / f64::from(ROUNDS);
        println!("{name}: {rate:.0} MiB/s, {each:.0} ns a flow");
    }
}
