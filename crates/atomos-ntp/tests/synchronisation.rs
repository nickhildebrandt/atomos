// SPDX-License-Identifier: Apache-2.0

//! The crate as the time service drives it, through its public interface
//! alone: an NTS key exchange's answer read, a source of each of two
//! operators made from it, each source's requests answered by a server
//! written with the crate's own answer, and the system's word carried out
//! -- a step where the servers agree on a time two seconds ahead.

use std::net::{IpAddr, SocketAddr};

use atomos_cryptography::nts::{Algorithm, Key};
use atomos_cryptography::tls::Validity;
use atomos_ntp::algorithm::ClockAction;
use atomos_ntp::algorithm::kalman::AlgorithmConfiguration;
use atomos_ntp::configuration::{Operator, SourceConfiguration, SourceId, Synchronisation};
use atomos_ntp::identifiers::ReferenceId;
use atomos_ntp::key_exchange::{self, Direction};
use atomos_ntp::packet::{Answer, NtpLeapIndicator, read};
use atomos_ntp::source::{NtpSource, NtpSourceAction, NtsSession};
use atomos_ntp::system::{System, SystemAction};
use atomos_ntp::time::{NtpDuration, NtpInstant, NtpTimestamp};

/// The answer of a key exchange server: NTP version 4, SIV-CMAC-256,
/// eight cookies.
fn key_exchange_answer() -> Vec<u8> {
    let mut bytes = vec![0x80, 1, 0, 2, 0, 0, 0x80, 4, 0, 2, 0, 15];
    for cookie in 0..8u8 {
        bytes.extend_from_slice(&[0, 5, 0, 64]);
        bytes.extend_from_slice(&[cookie; 64]);
    }
    bytes.extend_from_slice(&[0x80, 0, 0, 0]);
    bytes
}

/// The keys a TLS exporter would give both ends, client to server and
/// back, here made of each direction's context.
fn keys(algorithm: Algorithm) -> (Key, Key) {
    let derived = |direction: Direction| {
        let context = key_exchange::context(algorithm, direction);
        let mut material = vec![0; algorithm.key_length()];
        for (index, byte) in material.iter_mut().enumerate() {
            *byte = context[index % context.len()] ^ u8::try_from(index % 251).expect("small");
        }
        Key::new(algorithm, atomos_secret::bytes(&material)).expect("a key")
    };
    (
        derived(Direction::ClientToServer),
        derived(Direction::ServerToClient),
    )
}

/// What a stratum-one server says, its clock `ahead` seconds before the
/// client's at `sent`.
fn said(sent: NtpTimestamp, ahead: f64) -> Answer {
    let arrival = sent + NtpDuration::from_seconds(ahead + 0.005);
    Answer {
        leap: NtpLeapIndicator::NoWarning,
        stratum: 1,
        precision: -20,
        root_delay: NtpDuration::from_seconds(0.001),
        root_dispersion: NtpDuration::from_seconds(0.001),
        reference_id: ReferenceId::from_bytes(*b"PTB\0"),
        reference_timestamp: arrival,
        receive: arrival,
        transmit: arrival,
    }
}

/// One poll of `source`, answered by its server: the update it hands the
/// system.
fn poll(source: &mut NtpSource, keys: &(Key, Key), sent: NtpTimestamp) -> Vec<NtpSourceAction> {
    let now = NtpInstant::now();
    let actions = source.handle_timer(now).expect("a request");
    let Some(NtpSourceAction::Send(request)) = actions.first() else {
        panic!("a request first: {actions:?}");
    };
    // The server: the request read under the client-to-server key, the
    // answer sealed under the other, with a fresh cookie.
    let request = read(request, &keys.0).expect("a request the server reads");
    let back = request
        .answer(&said(sent, 2.0), &[vec![0xC0; 64]], &keys.1)
        .expect("an answer");
    let received = sent + NtpDuration::from_seconds(0.010);
    source.handle_incoming(&back, now, sent, received)
}

#[test]
fn two_operators_two_seconds_ahead_over_nts_step_the_clock() {
    let response = key_exchange::read(&key_exchange_answer()).expect("an answer");
    assert_eq!(response.cookies.len(), 8);
    let mut system = System::new(
        Synchronisation::default(),
        AlgorithmConfiguration::default(),
        0.0,
    );
    let mut sources: Vec<NtpSource> = (1..=2)
        .map(|operator| {
            let (source, actions) = system.create_ntp_source(
                SourceId(operator),
                (Some(Operator(operator)), Validity::Current),
                SourceConfiguration::default(),
                (
                    IpAddr::from([192, 0, 2, 100]),
                    SocketAddr::from(([192, 0, 2, 1], key_exchange::NTP_PORT)),
                ),
                {
                    let (client_to_server, server_to_client) = keys(response.algorithm);
                    NtsSession::new(client_to_server, server_to_client, response.cookies.clone())
                },
            );
            assert!(matches!(actions.as_slice(), [NtpSourceAction::SetTimer(_)]));
            source
        })
        .collect();

    // The server's keys: the same exporter's, at the other end.
    let server = keys(response.algorithm);
    let sent = NtpTimestamp::from_seconds_nanoseconds(4_000_000_000, 0);
    let mut clock = Vec::new();
    for (index, source) in sources.iter_mut().enumerate() {
        let actions = poll(source, &server, sent);
        let [NtpSourceAction::UpdateSystem(update)] = actions.as_slice() else {
            panic!("an update: {actions:?}");
        };
        let id = SourceId(u32::try_from(index + 1).expect("small"));
        clock.extend(system.handle_source_update(id, *update, sent));
    }
    let step = clock.iter().find_map(|action| match action {
        SystemAction::Clock(ClockAction::Step(step)) => Some(*step),
        _ => None,
    });
    let step = step.expect("a step");
    assert!(
        step.to_seconds() > 1.0 && step.to_seconds() <= 2.0,
        "{step:?}"
    );
    assert!(system.system_snapshot().synchronised);
    assert_eq!(system.used_sources().len(), 2);
    // Each source took the cookie it was handed.
    for source in &sources {
        assert_eq!(source.observe().nts_cookies, 8);
    }
}
