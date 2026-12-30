// SPDX-License-Identifier: Apache-2.0

//! The wireless access points a scan saw, and which of them may leave the
//! machine in a position lookup (the owner's P-2, 2026-12-20): for a precise
//! grant alone, while that application's session runs, filtered -- hidden
//! networks, mobile hotspots and those whose owners opted out are never
//! sent -- and never fewer than two.
//!
//! **What is dropped, and why:**
//! - **A hidden network** (an empty SSID, or one of zero bytes alone): its
//!   owner chose not to be seen.
//! - **An opted-out network**: an SSID that carries `_nomap` (Google's and
//!   Mozilla's mark, which beaconDB honours) or `_optout` (Microsoft's),
//!   matched without regard to case anywhere in it.
//! - **A locally administered address** (the second bit of the first
//!   octet, IEEE 802): a randomised BSSID, as phones give their hotspots
//!   (RFC 9724) -- it moves with its owner and says nothing about a place.
//! - **A group address** (the first bit) and the zero address: no access
//!   point has one.
//! - **A mobile hotspot** the scan names one: the network manager reads
//!   the hint an access point announces of itself (Android's metered hint
//!   in its vendor element, Apple's personal hotspot) into
//!   [`AccessPoint::hotspot`].
//! - **A stale sighting**, older than [`LONGEST_AGE`]: where the machine
//!   was, not where it is.
//!
//! SSIDs themselves are never sent: a lookup needs the BSSID alone.
//! Of what remains, the strongest [`MOST_SENT`] are sent, each once:
//! enough for a fix, and no more of the neighbourhood than that.

use std::collections::BTreeSet;
use std::time::Duration;

/// The fewest access points a lookup is made with: one alone would name
/// one network's place, and services refuse fewer than two.
pub const FEWEST_SENT: usize = 2;

/// The most access points a lookup is made with: the strongest, which
/// place the machine best.
pub const MOST_SENT: usize = 12;

/// How old a sighting may be and still be sent.
pub const LONGEST_AGE: Duration = Duration::from_secs(120);

/// One access point a scan saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessPoint {
    /// Its address (BSSID).
    pub bssid: [u8; 6],
    /// Its network's name as it announces it; empty where hidden.
    pub ssid: Vec<u8>,
    /// How strongly it was received, in dBm.
    pub signal: i16,
    /// How long ago it was last seen.
    pub age: Duration,
    /// Whether it announced itself a mobile hotspot.
    pub hotspot: bool,
}

/// Why an access point was not sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Withheld {
    /// Its network is hidden.
    Hidden,
    /// Its owner opted out of being mapped.
    OptedOut,
    /// Its address is randomised.
    LocallyAdministered,
    /// Its address is no access point's.
    NoAccessPoint,
    /// It is a mobile hotspot.
    Hotspot,
    /// It was seen too long ago.
    Stale,
}

impl AccessPoint {
    /// Why it may not be sent, if it may not.
    #[must_use]
    pub fn withheld(&self) -> Option<Withheld> {
        let [first, ..] = self.bssid;
        if self.bssid == [0; 6] || first & 0b01 != 0 {
            return Some(Withheld::NoAccessPoint);
        }
        if first & 0b10 != 0 {
            return Some(Withheld::LocallyAdministered);
        }
        if self.ssid.iter().all(|byte| *byte == 0) {
            return Some(Withheld::Hidden);
        }
        let lower = self.ssid.to_ascii_lowercase();
        if [b"_nomap".as_slice(), b"_optout".as_slice()]
            .iter()
            .any(|mark| lower.windows(mark.len()).any(|window| window == *mark))
        {
            return Some(Withheld::OptedOut);
        }
        if self.hotspot {
            return Some(Withheld::Hotspot);
        }
        if self.age > LONGEST_AGE {
            return Some(Withheld::Stale);
        }
        None
    }

    /// Its address as the lookup writes it: six pairs of lower-case
    /// hexadecimal digits joined by colons.
    #[must_use]
    pub fn address(&self) -> String {
        self.bssid
            .iter()
            .map(|octet| atomos_hexadecimal::encode([*octet]))
            .collect::<Vec<_>>()
            .join(":")
    }
}

/// The access points a lookup may be made with, out of what a scan saw:
/// every one that is not withheld, each address once at its strongest,
/// the strongest first ([`eligible`]), at most [`MOST_SENT`] of them -- or
/// none at all where fewer than [`FEWEST_SENT`] remain. The same sightings
/// in any order give the same selection.
#[must_use]
pub fn selected(seen: &[AccessPoint]) -> Vec<&AccessPoint> {
    let mut kept = eligible(seen);
    kept.truncate(MOST_SENT);
    if kept.len() < FEWEST_SENT {
        kept.clear();
    }
    kept
}

/// Every access point a scan saw that is not withheld, each address once
/// at its strongest and then youngest, the strongest first: what a lookup
/// is chosen from, and what a move is told by ([`apart`]) -- never sent as
/// it is.
#[must_use]
pub fn eligible(seen: &[AccessPoint]) -> Vec<&AccessPoint> {
    let mut kept: Vec<&AccessPoint> = seen
        .iter()
        .filter(|point| point.withheld().is_none())
        .collect();
    // Each address's sightings together, its strongest and then youngest
    // first, which the deduplication keeps; then the strongest first.
    kept.sort_by(|one, other| {
        one.bssid
            .cmp(&other.bssid)
            .then_with(|| other.signal.cmp(&one.signal))
            .then_with(|| one.age.cmp(&other.age))
    });
    kept.dedup_by(|later, earlier| later.bssid == earlier.bssid);
    kept.sort_by(|one, other| {
        other
            .signal
            .cmp(&one.signal)
            .then_with(|| one.bssid.cmp(&other.bssid))
    });
    kept
}

/// Whether the access points around `now` are apart from those around
/// `then`, when a lookup was made, each the [`eligible`] of a scan: where
/// one has none and the other some -- a machine that left every network's
/// reach, or came into one -- or where fewer than half of the smaller are
/// in both. Measured against the smaller and untruncated, so that a dense
/// street's many access points, whose strongest twelve change from scan to
/// scan, are the same place; a machine that moved a street's length sees
/// mostly others. Two empty -- a machine without a wireless card -- never
/// move.
#[must_use]
pub fn apart(then: &[[u8; 6]], now: &[[u8; 6]]) -> bool {
    let then: BTreeSet<&[u8; 6]> = then.iter().collect();
    let now: BTreeSet<&[u8; 6]> = now.iter().collect();
    if then.is_empty() || now.is_empty() {
        return then.is_empty() != now.is_empty();
    }
    2 * then.intersection(&now).count() < then.len().min(now.len())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{AccessPoint, LONGEST_AGE, MOST_SENT, Withheld, apart, eligible, selected};

    #[test]
    fn access_points_are_apart_where_fewer_than_half_of_the_fewer_are_shared() {
        let at = |lasts: &[u8]| -> Vec<[u8; 6]> {
            lasts
                .iter()
                .map(|last| [0x00, 0x1a, 0x2b, 0x3c, 0x4d, *last])
                .collect()
        };
        // Nothing then and nothing now: a machine on a cable.
        assert!(!apart(&[], &[]));
        assert!(!apart(&at(&[1, 2, 3]), &at(&[3, 2, 1])));
        // Half of the fewer shared, or more: the same place, however many
        // others came or went.
        assert!(!apart(&at(&[1, 2]), &at(&[2, 3])));
        assert!(!apart(&at(&[1, 2, 3, 4]), &at(&[3, 4, 5, 6, 7, 8, 9, 10])));
        // Fewer than half shared: apart.
        assert!(apart(&at(&[1, 2, 3]), &at(&[3, 4, 5])));
        assert!(apart(&at(&[1, 2, 3, 4, 5]), &at(&[5, 6, 7, 8, 9])));
        // Out of every network's reach, or into one: apart.
        assert!(apart(&at(&[1, 2]), &[]));
        assert!(apart(&[], &at(&[1, 2])));
    }

    #[test]
    fn a_dense_street_s_strongest_twelve_changing_is_the_same_place() {
        // Thirty access points of one street, each scan's signals shuffled
        // so that the strongest twelve of one are half of the other's.
        let scan = |strongest_first: &[u8]| -> Vec<AccessPoint> {
            strongest_first
                .iter()
                .enumerate()
                .map(|(rank, last)| {
                    point(*last, "street", -40 - i16::try_from(rank).expect("a rank"))
                })
                .collect()
        };
        let one: Vec<u8> = (1..=30).collect();
        let other: Vec<u8> = (7..=30).chain(1..=6).collect();
        let addresses = |seen: &[AccessPoint]| -> Vec<[u8; 6]> {
            eligible(seen).iter().map(|point| point.bssid).collect()
        };
        let (one, other) = (scan(&one), scan(&other));
        let sent = |seen: &[AccessPoint]| -> Vec<[u8; 6]> {
            selected(seen).iter().map(|point| point.bssid).collect()
        };
        // The twelve sent differ by half: 1 to 12, and 7 to 18...
        let (first, second) = (sent(&one), sent(&other));
        assert_eq!(
            first.iter().filter(|bssid| second.contains(bssid)).count(),
            6
        );
        // ...and the street seen is the same.
        assert!(!apart(&addresses(&one), &addresses(&other)));
        assert_eq!(eligible(&one).len(), 30);
        assert_eq!(selected(&one).len(), MOST_SENT);
    }

    fn point(last: u8, ssid: &str, signal: i16) -> AccessPoint {
        AccessPoint {
            bssid: [0x00, 0x1a, 0x2b, 0x3c, 0x4d, last],
            ssid: ssid.as_bytes().to_vec(),
            signal,
            age: Duration::ZERO,
            hotspot: false,
        }
    }

    #[test]
    fn each_reason_to_withhold_is_found() {
        assert_eq!(point(1, "office", -50).withheld(), None);
        assert_eq!(point(1, "", -50).withheld(), Some(Withheld::Hidden));
        let mut zeros = point(1, "", -50);
        zeros.ssid = vec![0; 8];
        assert_eq!(zeros.withheld(), Some(Withheld::Hidden));
        assert_eq!(
            point(1, "Home_NoMap", -50).withheld(),
            Some(Withheld::OptedOut)
        );
        assert_eq!(
            point(1, "cafe_optout_5g", -50).withheld(),
            Some(Withheld::OptedOut)
        );
        let mut local = point(1, "phone", -50);
        local.bssid[0] = 0x02;
        assert_eq!(local.withheld(), Some(Withheld::LocallyAdministered));
        let mut group = point(1, "office", -50);
        group.bssid[0] = 0x01;
        assert_eq!(group.withheld(), Some(Withheld::NoAccessPoint));
        let mut zero = point(0, "office", -50);
        zero.bssid = [0; 6];
        assert_eq!(zero.withheld(), Some(Withheld::NoAccessPoint));
        let mut hotspot = point(1, "car", -50);
        hotspot.hotspot = true;
        assert_eq!(hotspot.withheld(), Some(Withheld::Hotspot));
        let mut stale = point(1, "office", -50);
        stale.age = LONGEST_AGE + Duration::from_secs(1);
        assert_eq!(stale.withheld(), Some(Withheld::Stale));
        stale.age = LONGEST_AGE;
        assert_eq!(stale.withheld(), None);
    }

    #[test]
    fn an_address_is_written_as_the_lookup_takes_it() {
        assert_eq!(point(0xef, "x", 0).address(), "00:1a:2b:3c:4d:ef");
    }

    #[test]
    fn the_strongest_are_sent_each_once_and_never_one_alone() {
        let seen = vec![
            point(1, "a", -80),
            point(2, "", -30),
            point(3, "b", -40),
            point(1, "a", -60),
        ];
        let sent: Vec<(u8, i16)> = selected(&seen)
            .iter()
            .map(|point| (point.bssid[5], point.signal))
            .collect();
        assert_eq!(sent, [(3, -40), (1, -60)]);
        assert_eq!(selected(&seen[..2]), Vec::<&AccessPoint>::new());
        assert_eq!(selected(&[]), Vec::<&AccessPoint>::new());
        let many: Vec<AccessPoint> = (0..30)
            .map(|last| point(last, "x", -i16::from(last)))
            .collect();
        let sent = selected(&many);
        assert_eq!(sent.len(), MOST_SENT);
        assert_eq!(sent[0].signal, 0);
        // An address seen on either side of another: once, at its
        // strongest; seen as strong twice: its youngest sighting.
        let older = AccessPoint {
            age: Duration::from_secs(9),
            ..point(4, "c", -50)
        };
        let seen = vec![
            point(1, "a", -70),
            older,
            point(2, "b", -60),
            point(4, "c", -50),
            point(1, "a", -55),
        ];
        let sent: Vec<(u8, i16, Duration)> = selected(&seen)
            .iter()
            .map(|point| (point.bssid[5], point.signal, point.age))
            .collect();
        assert_eq!(
            sent,
            [
                (4, -50, Duration::ZERO),
                (1, -55, Duration::ZERO),
                (2, -60, Duration::ZERO)
            ]
        );
    }
}
