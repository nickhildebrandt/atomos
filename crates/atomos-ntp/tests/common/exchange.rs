// SPDX-License-Identifier: Apache-2.0

//! An NTS server written with the crate's own answer: the key exchange's
//! answer and the keys both ends derive, a source made of them, and one
//! poll of it answered with the time a server says.

use std::net::{IpAddr, SocketAddr};

use atomos_cryptography::nts::{Algorithm, Key};
use atomos_cryptography::tls::Validity;
use atomos_ntp::configuration::{Operator, SourceConfiguration, SourceId};
use atomos_ntp::identifiers::ReferenceId;
use atomos_ntp::key_exchange::{self, Direction};
use atomos_ntp::packet::{Answer, LeapIndicator, read};
use atomos_ntp::source::{NtsSession, Source, SourceAction};
use atomos_ntp::system::System;
use atomos_ntp::time::{MonotonicInstant, SignedDuration, Timestamp};

/// The answer of a key exchange server: NTP version 4, SIV-CMAC-256,
/// eight cookies.
pub(crate) fn key_exchange_answer() -> Vec<u8> {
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
pub(crate) fn keys(algorithm: Algorithm) -> (Key, Key) {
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

/// A source of `system` as `id`, a server of `operator` whose certificate
/// is current, its session's keys and cookies those of
/// [`key_exchange_answer`]: the source, the keys its server holds, and the
/// system's first word to it.
pub(crate) fn mobilised(
    system: &mut System,
    id: SourceId,
    operator: u32,
) -> (Source, (Key, Key), Vec<SourceAction>) {
    let response = key_exchange::read(&key_exchange_answer()).expect("an answer");
    let (client_to_server, server_to_client) = keys(response.algorithm);
    let (source, actions) = system.create_ntp_source(
        id,
        (Some(Operator(operator)), Validity::Current),
        SourceConfiguration::default(),
        (
            IpAddr::from([192, 0, 2, 100]),
            SocketAddr::from(([192, 0, 2, 1], key_exchange::NTP_PORT)),
        ),
        NtsSession::new(client_to_server, server_to_client, response.cookies),
    );
    (source, keys(response.algorithm), actions)
}

/// What a stratum-one server answers that received a request at `receive`
/// and sends its answer at `transmit`, by its own clock.
pub(crate) fn said(receive: Timestamp, transmit: Timestamp) -> Answer {
    Answer {
        leap: LeapIndicator::NoWarning,
        stratum: 1,
        precision: -20,
        root_delay: SignedDuration::from_seconds(0.001),
        root_dispersion: SignedDuration::from_seconds(0.001),
        reference_id: ReferenceId::from_bytes(*b"PTB\0"),
        reference_timestamp: receive,
        receive,
        transmit,
    }
}

/// One poll of `source` at `now` on the monotonic clock, the request sent
/// at `sent` and the answer read at `received` on the client's clock, the
/// server -- holding `keys` -- answering as `answer` says: what the source
/// asks of its caller as it polls, its request first, and after the
/// answer, the server's cookie taken.
pub(crate) fn answered(
    source: &mut Source,
    keys: &(Key, Key),
    now: MonotonicInstant,
    (sent, received): (Timestamp, Timestamp),
    answer: &Answer,
) -> (Vec<SourceAction>, Vec<SourceAction>) {
    let actions = source.handle_timer(now).expect("a request");
    let Some(SourceAction::Send(request)) = actions.first() else {
        panic!("a request first: {actions:?}");
    };
    // The server: the request read under the client-to-server key, the
    // answer sealed under the other, with a fresh cookie.
    let request = read(request, &keys.0).expect("a request the server reads");
    let back = request
        .answer(answer, &[vec![0xC0; 64]], &keys.1)
        .expect("an answer");
    let incoming = source.handle_incoming(&back, now, sent, received);
    (actions, incoming)
}
