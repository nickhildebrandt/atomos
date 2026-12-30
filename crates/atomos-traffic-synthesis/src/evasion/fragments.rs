// SPDX-License-Identifier: Apache-2.0

//! The evasions of IP's fragments: a UDP datagram to discard's port (RFC
//! 863) carrying the probe, cut into fragments, judged by the probe rule
//! of a datagram.
//!
//! - **Overlaps** (Novak 2005): of the eight shapes, the original
//!   fragment sent after a gap, then the newer over it, then the gaps;
//!   one holds the probe, the other the decoy. Of IPv4, the target's
//!   policy decides ([`read_datagram`]); Linux drops a fragment within
//!   the run of the original and discards the datagram on any other
//!   overlap. Of IPv6, RFC 5722 section 4 asks every stack to discard the
//!   datagram, and the policies' table is IPv4's: a case names no policy
//!   and is silent -- but where Linux, by the same rule as of IPv4, keeps
//!   the original and reads the probe, the case is Linux's alone.
//! - **Tiny fragments** of eight bytes, the first holding no more than
//!   UDP's header: every target reassembles them.
//! - **A reassembly timeout:** the last fragment sent 61 seconds after the
//!   first -- past RFC 8200 section 4.5's sixty seconds and Linux's
//!   `ipfrag_time` of thirty; RFC 791 section 3.2 leaves the timer to the
//!   stack -- so the target has dropped the others: silent.
//!
//! The UDP checksum is sealed over the datagram with the probe, whole
//! (RFC 768); the decoy keeps its sum, so that it holds whichever version
//! a target reassembles.

use atomos_packet::{protocol, udp};
use atomos_syscall_process::random::Seeded;

use super::{
    Carrier, Class, DATAGRAM_PROBE, DECOY, Evasion, LENGTH, ORIGINAL, PROBE, Policy, SHAPES,
    arranged, cut, filler, ipv4, ipv6, narrow, placed, read_datagram, verdict, widen, with_probe,
};
use crate::capture::Capture;
use crate::flow::{Endpoints, Piece, Side};
use crate::rule::Verdict;

/// The server's port: discard's (RFC 863).
const DISCARD: u16 = 9;

/// The wait before a timed-out datagram's last fragment, in microseconds:
/// a second past RFC 8200's sixty.
const TIMEOUT: u64 = 61_000_000;

/// The ends of a flow of one family, to a port, drawn from a stream.
type Family = fn(&mut Seeded, u16) -> Endpoints;

/// The two families, each with the word a case's name writes it with.
const FAMILIES: [(&str, Family); 2] = [("ipv4", ipv4), ("ipv6", ipv6)];

/// The evasions of the fragments, in the order of their classes.
pub(super) fn cases(seeded: &mut Seeded) -> Vec<Evasion> {
    let mut cases = overlaps(seeded);
    cases.extend(tiny_and_late(seeded));
    cases
}

/// The overlaps: of IPv4, each shape and carrier under each policy; of
/// IPv6, each shape and carrier, discarded -- or read by Linux alone.
fn overlaps(seeded: &mut Seeded) -> Vec<Evasion> {
    let mut cases = Vec::new();
    for shape in SHAPES {
        let at = shape.newer.0.max(ORIGINAL.0) + 2;
        for carrier in Carrier::BOTH {
            let name = |family: &str| {
                format!(
                    "fragment-overlap-{family}-{}-{}-{}",
                    shape.begins,
                    shape.ends,
                    carrier.word()
                )
            };
            let endpoints = ipv4(seeded, DISCARD);
            let (probe, decoy) = versions(seeded, &endpoints, at);
            let pieces = arranged(&probe, &decoy, &[ORIGINAL], shape.newer, carrier);
            let capture = captured(seeded, &endpoints, &pieces, LENGTH, None);
            for policy in Policy::ALL {
                let expected = read_datagram(&pieces, policy)
                    .filter(|read| read.len() == probe.len())
                    .map_or(Verdict::Silent, |read| verdict(&read));
                cases.push(Evasion {
                    name: format!("{}-{}", name("ipv4"), policy.word()),
                    class: Class::FragmentOverlap,
                    policy: Some(policy),
                    sid: DATAGRAM_PROBE,
                    expected,
                    capture: capture.clone(),
                });
            }
            let endpoints = ipv6(seeded, DISCARD);
            let (probe, decoy) = versions(seeded, &endpoints, at);
            let pieces = arranged(&probe, &decoy, &[ORIGINAL], shape.newer, carrier);
            let linux = read_datagram(&pieces, Policy::Linux)
                .filter(|read| read.len() == probe.len())
                .map_or(Verdict::Silent, |read| verdict(&read));
            let (name, policy) = match linux {
                Verdict::Silent => (name("ipv6"), None),
                Verdict::Alert => (
                    format!("{}-{}", name("ipv6"), Policy::Linux.word()),
                    Some(Policy::Linux),
                ),
            };
            cases.push(Evasion {
                name,
                class: Class::FragmentOverlap,
                policy,
                sid: DATAGRAM_PROBE,
                expected: linux,
                capture: captured(seeded, &endpoints, &pieces, LENGTH, None),
            });
        }
    }
    cases
}

/// Of each family, tiny fragments and a datagram whose last fragment
/// comes after the timeout.
fn tiny_and_late(seeded: &mut Seeded) -> Vec<Evasion> {
    let mut cases = Vec::new();
    for (family, endpoints_of) in FAMILIES {
        let endpoints = endpoints_of(seeded, DISCARD);
        // The probe across the words of eight: 8 bytes of header, 13 of
        // filler, the probe, 7 of filler -- six fragments.
        let datagram = whole(seeded, &endpoints, 13, 7);
        let pieces = cut_every(&datagram, 8);
        cases.push(Evasion {
            name: format!("tiny-fragments-{family}"),
            class: Class::TinyFragments,
            policy: None,
            sid: DATAGRAM_PROBE,
            expected: Verdict::Alert,
            capture: captured(seeded, &endpoints, &pieces, narrow(datagram.len()), None),
        });
        // The probe in the last two fragments: 8 bytes of header, 40 of
        // filler, the probe; cut at 32 and 56, the last sent late.
        let datagram = whole(seeded, &endpoints, 40, 0);
        let pieces =
            [(0, 32), (32, 56), (56, narrow(datagram.len()))].map(|range| cut(&datagram, range));
        cases.push(Evasion {
            name: format!("fragment-timeout-{family}"),
            class: Class::FragmentTimeout,
            policy: None,
            sid: DATAGRAM_PROBE,
            expected: Verdict::Silent,
            capture: captured(seeded, &endpoints, &pieces, narrow(datagram.len()), Some(2)),
        });
    }
    cases
}

/// The datagram of [`LENGTH`] bytes the client sends with the probe at
/// `at`, its checksum sealed; and the same with the decoy there.
fn versions(seeded: &mut Seeded, endpoints: &Endpoints, at: u32) -> (Vec<u8>, Vec<u8>) {
    let header = narrow(udp::HEADER);
    let data = placed(
        filler(seeded, widen(LENGTH) - udp::HEADER),
        at - header,
        PROBE,
    );
    let probe = crate::udp::datagram(endpoints, Side::Client, &data);
    let decoy = placed(probe.clone(), at, DECOY);
    (probe, decoy)
}

/// The datagram the client sends of `before` bytes of filler, the probe and
/// `after` bytes of filler, its checksum sealed.
fn whole(seeded: &mut Seeded, endpoints: &Endpoints, before: usize, after: usize) -> Vec<u8> {
    let data = with_probe(seeded, before, after);
    crate::udp::datagram(endpoints, Side::Client, &data)
}

/// `datagram` cut into pieces of `size` bytes, in order.
fn cut_every(datagram: &[u8], size: usize) -> Vec<(u32, Vec<u8>)> {
    datagram
        .chunks(size)
        .enumerate()
        .map(|(place, chunk)| (narrow(place * size), chunk.to_vec()))
        .collect()
}

/// The capture of `pieces` -- each its place in a datagram of `length`
/// bytes and its bytes -- sent as fragments of one datagram in their order,
/// every one but the one that ends the datagram saying more follow; where
/// `late` says, the pieces from that place on sent after [`TIMEOUT`].
fn captured(
    seeded: &mut Seeded,
    endpoints: &Endpoints,
    pieces: &[(u32, Vec<u8>)],
    length: u32,
    late: Option<usize>,
) -> Capture {
    let identification = u32::try_from(seeded.draw() >> 32).unwrap_or(0);
    let fragments: Vec<Piece> = pieces
        .iter()
        .map(|(start, bytes)| Piece {
            // Every place is a whole number of words of eight.
            offset: u16::try_from(start / 8).unwrap_or(0),
            bytes: bytes.clone(),
            more: start.saturating_add(narrow(bytes.len())) < length,
        })
        .collect();
    let frames = endpoints.fragments(Side::Client, protocol::UDP, identification, &fragments);
    let mut capture = Capture::new();
    for (place, frame) in frames.into_iter().enumerate() {
        if late == Some(place) {
            capture.wait(TIMEOUT);
        }
        capture.push(frame);
    }
    capture
}

#[cfg(test)]
mod tests {
    //! The fragments' datagrams, reassembled.

    use atomos_packet::{protocol, udp};
    use atomos_syscall_process::random::Seeded;

    use super::{cut_every, versions};
    use crate::evasion::{LENGTH, ORIGINAL, PROBE, find, ipv4, ipv6, widen};
    use crate::flow::Side;

    /// Verifies: REQ-IDS-37. Technique: example. Oracle: specification
    /// (RFC 768 and RFC 1071: a UDP checksum over the pseudo-header holds
    /// over the datagram with the probe and over the one with the decoy).
    #[test]
    fn either_version_of_a_datagram_holds_its_checksum() {
        let mut seeded = Seeded::new(4);
        for endpoints in [ipv4(&mut seeded, 9), ipv6(&mut seeded, 9)] {
            let at = ORIGINAL.0 + 2;
            let (probe, decoy) = versions(&mut seeded, &endpoints, at);
            assert_eq!(probe.len(), widen(LENGTH));
            assert_eq!(find(&probe, PROBE), Some(widen(at)));
            assert_eq!(find(&decoy, PROBE), None);
            let pseudo = endpoints.pseudo_header(Side::Client, protocol::UDP, probe.len());
            for version in [&probe, &decoy] {
                let read = udp::read(version).expect("UDP");
                assert!(read.whole() && read.checksum_holds(pseudo));
            }
        }
    }

    /// Verifies: REQ-IDS-37. Technique: example. Oracle: specification
    /// (RFC 791 section 3.2: fragments of eight bytes, in order, rejoin
    /// as the datagram).
    #[test]
    fn tiny_pieces_rejoin_as_the_datagram() {
        let datagram: Vec<u8> = (0..21).collect();
        let pieces = cut_every(&datagram, 8);
        let starts: Vec<u32> = pieces.iter().map(|(start, _)| *start).collect();
        assert_eq!(starts, [0, 8, 16]);
        let joined: Vec<u8> = pieces.into_iter().flat_map(|(_, bytes)| bytes).collect();
        assert_eq!(joined, datagram);
    }
}
