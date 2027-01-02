// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-NET-853. Technique: property. Oracle: relation (an
//! advertisement read is its message written again) and invariant.
//!
//! What the intrusion detection engine reads off a served network to tell
//! a foreign IPv6 router by (§7: every parser boundary; roadmap M5.285): an
//! `ICMPv6` message read as a router advertisement (RFC 4861 section 4.2)
//! by `atomos-packet`, the one reader of a packet's headers and of
//! Neighbor Discovery's advertisement (decision 0440), its options read
//! one by one (section 4.6) and each lifetime as its RFC places it, by
//! the one table of every option type (`discovery::OPTIONS`).
//! Anybody on the network may send one; the reading ends in an
//! advertisement or an error.
//!
//! An advertisement read is the message it came in written again; each
//! option's body lies within the options; the options read end where the
//! bytes do or at the one refused, and a longest lifetime is said exactly
//! where every option reads and is no shorter than the router lifetime or
//! any option's.
//!
//! An option gives a lifetime only where the table says it keeps
//! something for a time: never a type the table does not hold, nor one
//! it says keeps nothing or is unread; a NAT64 prefix's is a multiple of
//! eight seconds below 65,536.
//!
//! Its seeds are an advertisement with a prefix, recursive DNS servers, a
//! search list and an MTU, and one with a NAT64 prefix, an encrypted
//! resolver and a captive portal.
//!
//! Checksums: the `ICMPv6` checksum, over IPv6's pseudo-header, which the
//! engine judges before it takes a message as an advertisement; the
//! reader behind it called directly, `read`, the checksum a field read and
//! written as it is.

use atomos_packet::discovery::Kept;
use atomos_packet::{discovery, icmp};

/// One run: the bytes as an `ICMPv6` message.
fn exercise(data: &[u8]) {
    let Ok(message) = icmp::read(data) else {
        return;
    };
    let Ok(advertised) = discovery::read(message) else {
        return;
    };
    let (header, body) = advertised.write();
    // The code and the checksum are the message's: a reader takes any.
    let header = icmp::Header {
        code: message.header.code,
        checksum: message.header.checksum,
        ..header
    };
    assert_eq!(header.write(&body), data);
    let mut read = 0;
    let mut refused = 0;
    let mut longest = u32::from(advertised.router_lifetime);
    for option in advertised.options() {
        match option {
            Ok(option) => {
                let options = advertised.options.as_ptr_range();
                let body = option.body.as_ptr_range();
                assert!(options.start <= body.start && body.end <= options.end);
                read += 2 + option.body.len();
                let lifetime = option.lifetime();
                match discovery::kept(option.kind) {
                    Some(Kept::Seconds(_)) => {}
                    Some(Kept::ScaledSeconds) => {
                        assert!(
                            lifetime.is_none_or(|seconds| seconds % 8 == 0 && seconds < 65_536)
                        );
                    }
                    Some(Kept::Nothing | Kept::Unread) | None => assert_eq!(lifetime, None),
                }
                longest = lifetime.map_or(longest, |of| longest.max(of));
            }
            Err(_) => refused += 1,
        }
    }
    assert!(refused <= 1);
    assert_eq!(refused == 0, read == advertised.options.len());
    assert_eq!(
        advertised.longest_lifetime(),
        (refused == 0).then_some(longest)
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
