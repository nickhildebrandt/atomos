// SPDX-License-Identifier: Apache-2.0

//! What reaches the Network Manager on its socket (§7: every parser
//! boundary; decision 0136): a connection's bytes, its messages apart by
//! NUL, each read by `atomos_network_manager::control::read` -- the one
//! place a compromised agent meets the privileged process.
//!
//! What reads is a call within every bound the interface states, and the
//! call written again reads as the same request: no value is taken that
//! the reader would not take back.
//!
//! Checksums: none.

use atomos_network_manager::control::{CAUSE, Called, KEY, MOST, Request, is_set_name, read};
use atomos_network_manager::explain::packet::FLAGS;
use atomos_varlink::message::{self, Message};

/// The bounds a request read holds to.
fn bounded(called: &Called) {
    match &called.request {
        Request::Subscribe(kinds) => assert!(!kinds.is_empty() && kinds.len() <= MOST),
        Request::Ingest(facts) => assert!(facts.len() <= MOST),
        Request::Enforce(elements) => {
            assert!(elements.len() <= MOST);
            for element in elements {
                assert!(is_set_name(&element.set));
                assert_eq!(element.element.network(), element.element);
                assert!(element.element.address().is_ipv4());
                assert!(!element.cause.is_empty() && element.cause.len() <= CAUSE);
                assert_ne!(element.timeout, Some(0));
            }
        }
        Request::Acknowledge(generation) => assert!(i64::try_from(*generation).is_ok()),
        Request::Explain((_, key)) => assert!(key.len() <= KEY),
        Request::Configured(networks) => assert!(networks.len() <= MOST),
        // The TCP flags a packet names are the six FLAGS words, each once.
        Request::ExplainPacket(packet) => {
            assert!(packet.flags.is_none_or(|flags| flags < 1 << FLAGS.len()));
        }
        Request::Service(_) | Request::Snapshot { .. } => {}
    }
}

/// One run: each message of the input read.
fn exercise(data: &[u8]) {
    for piece in data.split(|byte| *byte == 0) {
        let Ok(called) = read(piece) else {
            continue;
        };
        bounded(&called);
        let Ok(Message::Call(call)) = message::read(piece) else {
            panic!("a call read is a Varlink call");
        };
        assert_eq!(read(&call.json()).ok().as_ref(), Some(&called));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
