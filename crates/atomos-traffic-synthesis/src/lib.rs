// SPDX-License-Identifier: Apache-2.0

//! Traffic with a known answer, made by atomos's own generator (roadmap
//! M5.255, the owner's D-20261227-0958): the corpus atomos's own intrusion
//! detection engine is held to, and compared with Suricata on in the lab.
//! Nothing of it is captured from a network and nothing is a foreign
//! suite's: every case is written here from the rule language's
//! documentation and the RFCs, with the verdict they imply.
//!
//! - **The layers**, each written by atomos's one writer of it: a capture
//!   in pcap's format ([`capture`]); a flow's two ends over Ethernet, IPv4
//!   and IPv6 with its extension headers, and a datagram cut into
//!   fragments ([`flow`]); TCP's connection with its handshake, sequence
//!   numbers, acknowledgements, options and teardown ([`tcp`]); UDP
//!   ([`udp`]); HTTP/1.1's requests and answers, framed by a length or by
//!   chunks, their bodies plain or gzip ([`http`]); DNS's questions and
//!   answers, over UDP and over TCP ([`dns`]); TLS's `ClientHello`,
//!   `ServerHello` and certificates ([`tls`]).
//! - **The rules' flows** ([`rule`]): for each rule the reader carries, a
//!   flow that satisfies every condition it states and near misses that
//!   each break exactly one, a bit the rule tests set first by a partner
//!   of its set -- the verdict of each derived from the language's
//!   documentation, never from an engine. A rule whose conditions the
//!   generator cannot satisfy is said, with what it cannot satisfy, and
//!   counted.
//! - **The evasions** ([`evasion`]): overlapping segments and fragments
//!   against each target policy, retransmissions with changed bytes,
//!   segments out of order and tiny, a second SYN, a window scale above
//!   fourteen, urgent data, resets and FINs that a target ignores, HTTP's
//!   shapes, TLS records and DNS messages split over segments -- each with
//!   the verdict the target's policy implies.
//! - **The corpus** ([`corpus`]): every case of a rule set and of the
//!   evasions, each its capture and its row of the manifest -- the rule,
//!   the case, the verdict expected, the policy and the seed.
//!
//! **Seeded and pure:** the same seed gives the same bytes on every run and
//! every machine; nothing here reads a clock, a file or the machine's
//! randomness, and a capture is handed to its caller as bytes.
//!
//! A rule's flows made from its text, and the verdict of each:
//!
//! ```
//! use atomos_intrusion_rules::{Classifications, Context, Variables, rules};
//! use atomos_traffic_synthesis::rule::{Verdict, synthesise};
//!
//! let context = Context {
//!     variables: Variables::new()
//!         .address("HOME_NET", "[192.168.0.0/16]")
//!         .address("EXTERNAL_NET", "!$HOME_NET"),
//!     classifications: Classifications::read("")?,
//! };
//! let text = r#"alert tcp $HOME_NET any -> $EXTERNAL_NET 4444 (msg:"a beacon"; flow:established,to_server; content:"beacon"; depth:6; sid:1000001; rev:1;)"#;
//! let read = rules(text, &context);
//! let synthesis = synthesise(&read.rules[0].rule, 7)?;
//! assert_eq!(synthesis.positive.expected, Verdict::Alert);
//! assert!(!synthesis.near_misses.is_empty());
//! assert!(synthesis.near_misses.iter().all(|case| case.expected == Verdict::Silent));
//! // The same seed writes the same bytes.
//! let again = synthesise(&read.rules[0].rule, 7)?;
//! assert_eq!(synthesis.positive.capture.written()?, again.positive.capture.written()?);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

pub mod capture;
pub mod corpus;
pub mod dns;
pub mod evasion;
pub mod flow;
pub mod http;
pub mod rule;
pub mod tcp;
pub mod tls;
pub mod udp;

/// `bytes` cut where `sizes` say: a piece of each size, in order, each cut
/// to what is left, and a last piece of what is left after them -- the
/// whole where there are no sizes. Pieces may be empty: a size of nought,
/// one after the bytes ran out, nothing left after the sizes; each caller
/// skips them.
pub(crate) fn cut<'bytes>(bytes: &'bytes [u8], sizes: &[usize]) -> Vec<&'bytes [u8]> {
    let mut pieces = Vec::with_capacity(sizes.len() + 1);
    let mut rest = bytes;
    for &size in sizes {
        let (piece, after) = rest.split_at(size.min(rest.len()));
        pieces.push(piece);
        rest = after;
    }
    pieces.push(rest);
    pieces
}
