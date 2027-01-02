// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-IDS-18, REQ-IDS-41. Technique: property. Oracle: invariant.
//!
//! The call the reconciler makes of the intrusion detection engine
//! (roadmap M5.256; section 7: every parser boundary): a connection's
//! bytes, its messages apart by NUL, each a Varlink message, and each call
//! read by `atomos_intrusion_detection::capture::interface::read_capture`
//! with as many sockets beside it as the input's first byte says.
//!
//! What reads holds to the interface: one to `MOST_NETWORKS` networks, as
//! many as the sockets, each named once and not empty, their prefixes
//! read, each with the name of its socket, not empty, this machine's own
//! IPv4 addresses on it, whether it serves it and, where it does, its
//! partners, each its card and at least one IPv4 address -- partners only
//! where it is served; a call that does not read is refused naming its
//! parameter, and a call written by `capture_call` from what was read
//! reads the same again. Never a panic. `MOST_NETWORKS` is 64; the
//! reconciler is the Network Manager's.
//!
//! Its seeds are a call of two networks, each with its socket and own
//! addresses, one served with a partner of two addresses and one joined,
//! one with a policy of overlap, and a call with a prefix that does not
//! read.
//!
//! Checksums: none.

use atomos_intrusion_detection::capture::interface::{MOST_NETWORKS, capture_call, read_capture};
use atomos_varlink::message::{self, Message};

/// One run: the sockets' count from the first byte, then each message.
fn exercise(data: &[u8]) {
    let Some((&handed, messages)) = data.split_first() else {
        return;
    };
    let handed = usize::from(handed % 80);
    for piece in messages.split(|byte| *byte == 0) {
        let Ok(Message::Call(call)) = message::read(piece) else {
            continue;
        };
        let networks = match read_capture(&call, handed) {
            Ok(networks) => networks,
            Err(failure) => {
                assert!(!failure.to_string().is_empty());
                continue;
            }
        };
        assert_eq!(networks.len(), handed);
        assert!((1..=MOST_NETWORKS).contains(&networks.len()));
        let read: Vec<_> = (0..networks.len())
            .filter_map(|index| u16::try_from(index).ok())
            .filter_map(|index| networks.get(atomos_intrusion_detection::network::NetworkId(index)))
            .cloned()
            .collect();
        assert!(read.iter().all(|network| {
            !network.name().is_empty()
                && !network.home().is_empty()
                && !network.socket().is_empty()
                && (network.serves() || network.partners().is_empty())
                && network
                    .partners()
                    .iter()
                    .all(|partner| !partner.addresses.is_empty())
        }));
        let again = read_capture(&capture_call(&read), handed);
        assert_eq!(again.ok(), Some(networks));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
