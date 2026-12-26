// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-QUIC-11, REQ-QUIC-12. Technique: fuzz, property. Oracle: specification.
//!
//! A datagram at the link attestation's contact listener, before its
//! endpoint reads anything (D-20261224-1337, steps 0 to 6): any bytes from
//! anywhere, through `atomos-quic`'s pre-filter in front of an answering
//! end of the project whose contact key is 32 bytes of 7. Never a panic;
//! what it lets through as an attempt is a long header Initial of the
//! link's version in a datagram of at least 1,200 bytes, whose payload
//! opened -- which no input forges without the contact key --, and the
//! transport, handed the same datagram, answers it with a Retry no
//! larger than the datagram, or with nothing -- never with any other
//! answer.

use std::net::SocketAddr;
use std::num::{NonZeroU32, NonZeroUsize};
use std::sync::Arc;
use std::time::Instant;

use atomos_cryptography::quic::{ContactKey, Link};
use atomos_quic::crypto::Cryptography;
use atomos_quic::link::{Received, Transport};
use atomos_quic::prefilter::{Admission, Budgets, Prefilter, Rate};
use atomos_secret::SecretBox;
use bytes::BytesMut;

fn exercise(data: &[u8]) {
    let Ok(link) = Link::new(&ContactKey::new(SecretBox::new(Box::new([7; 32])))) else {
        return;
    };
    let crypto = Cryptography::new(Arc::new(link), Vec::new());
    let many = NonZeroU32::MAX;
    let rate = Rate {
        per_second: many,
        burst: many,
    };
    let budgets = Budgets {
        per_source: rate,
        overall: rate,
        sources: NonZeroUsize::MAX,
        first_destinations: NonZeroUsize::MAX,
    };
    let now = Instant::now();
    let Ok(mut transport) = Transport::new(&crypto, budgets, now) else {
        return;
    };
    let mut prefilter = Prefilter::new(crypto, budgets);
    let from = SocketAddr::from(([192, 0, 2, 1], 40_000));
    let admitted = prefilter.admit(transport.endpoint(), now, from, None, data);
    if admitted == Ok(Admission::Initial) {
        assert!(data.len() >= 1_200, "an attempt shorter than 1,200 bytes");
        assert_eq!(
            data[0] & 0xb0,
            0x80,
            "an attempt that is no long header Initial"
        );
    }
    let mut answer = Vec::new();
    let received = transport.receive(now, from, None, None, BytesMut::from(data), &mut answer);
    match received {
        Received::Retried(transmit) => {
            assert!(
                transmit.size <= data.len(),
                "a Retry larger than its datagram"
            );
        }
        Received::Answered(_) => panic!("an answer to a datagram that is no Retry"),
        Received::Dropped(_) | Received::Ignored => {}
        Received::Event(..) | Received::Accepted(..) => {
            panic!("a stranger's datagram reached a connection")
        }
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        return;
    }
    exercise(&data);
}
