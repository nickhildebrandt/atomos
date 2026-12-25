// SPDX-License-Identifier: Apache-2.0

//! The connections each source holds, bounded across every thread of a
//! reactor (API-1118): a source that opens more than its share is refused
//! at the accept, before any byte of it is read.
//!
//! A source is a peer's IPv4 address, or its IPv6 address's /64 -- the
//! prefix one host is given, inside which it chooses addresses at will.
//! The counts are kept without a lock, in a count-min table: two rows of
//! counters, a source counted in one counter of each row, chosen by keyed
//! hashes whose key is drawn at the reactor's start, so that no peer can
//! choose addresses that share its counters with another's. A source's
//! count is the lesser of its two counters: never less than what it holds,
//! more only where both its counters are shared -- a source refused early
//! rather than one let past its bound.

use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

/// The bits of a row's index: 65 536 counters a row.
const ROW_BITS: u32 = 16;

/// The counters of a row.
const ROW: usize = 1 << ROW_BITS;

/// The bits of a hash that index a row.
const ROW_MASK: u64 = (1 << ROW_BITS) - 1;

/// The connections of each source, held across a reactor's threads.
#[derive(Debug)]
pub(crate) struct Sources {
    /// The most connections one source holds at once.
    most: u32,
    /// The rows of counters, each counter a source's connections where no
    /// other source shares it.
    rows: [Box<[AtomicU32]>; 2],
    /// The keys of the rows' hashes.
    keys: [RandomState; 2],
}

/// A connection a source was let hold: its count given back as it is
/// dropped.
#[derive(Debug)]
#[must_use = "the connection is counted while this is held"]
pub(crate) struct Admitted {
    sources: Arc<Sources>,
    places: [usize; 2],
}

impl Sources {
    /// Every source held to at most `most` connections at once.
    #[must_use]
    pub(crate) fn new(most: u32) -> Self {
        Self {
            most,
            rows: [row(), row()],
            keys: [RandomState::new(), RandomState::new()],
        }
    }

    /// A connection of `peer` counted, where its source holds fewer than
    /// the bound; `None` where it holds as many.
    #[must_use = "the connection is counted while what it answers is held"]
    pub(crate) fn admit(self: &Arc<Self>, peer: IpAddr) -> Option<Admitted> {
        let places = self.places(peer);
        let counts = [0, 1].map(|row| {
            self.counter(row, places[row])
                .fetch_add(1, Ordering::AcqRel)
        });
        let most = self.most;
        let admitted = Admitted {
            sources: Arc::clone(self),
            places,
        };
        if counts[0].min(counts[1]) < most {
            Some(admitted)
        } else {
            // Dropped, it gives back what it took.
            None
        }
    }

    /// The counter of each row `peer`'s source is counted in.
    fn places(&self, peer: IpAddr) -> [usize; 2] {
        let source = source(peer);
        [0, 1].map(|row| usize::try_from(self.keys[row].hash_one(source) & ROW_MASK).unwrap_or(0))
    }

    /// The counter `place` of row `row`.
    fn counter(&self, row: usize, place: usize) -> &AtomicU32 {
        // Both rows have `ROW` counters and every place is below it.
        &self.rows[row][place % ROW]
    }
}

impl Drop for Admitted {
    fn drop(&mut self) {
        for (row, &place) in self.places.iter().enumerate() {
            self.sources
                .counter(row, place)
                .fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// A row of counters, none counting.
fn row() -> Box<[AtomicU32]> {
    (0..ROW).map(|_| AtomicU32::new(0)).collect()
}

/// The source of a peer's address: an IPv4 address whole, an IPv6
/// address's /64 -- an IPv4 address mapped into IPv6 taken as the IPv4
/// address it is.
fn source(peer: IpAddr) -> u128 {
    match peer {
        IpAddr::V4(address) => u128::from(address.to_bits()),
        IpAddr::V6(address) => address.to_ipv4_mapped().map_or_else(
            || (address.to_bits() >> 64) | (1 << 64),
            |mapped| u128::from(mapped.to_bits()),
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;

    use proptest::prelude::*;

    use super::{Sources, source};

    /// How many connections `peer`'s source holds in `sources`, as its
    /// table counts them: never fewer than it holds.
    fn table_count(sources: &Sources, peer: IpAddr) -> u32 {
        let places = sources.places(peer);
        [0, 1]
            .map(|row| {
                sources
                    .counter(row, places[row])
                    .load(std::sync::atomic::Ordering::Acquire)
            })
            .into_iter()
            .min()
            .unwrap_or(0)
    }

    #[test]
    fn a_source_holds_at_most_its_bound_and_is_let_in_again_as_one_ends() {
        let sources = Arc::new(Sources::new(2));
        let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
        let first = sources.admit(peer).expect("the first");
        let second = sources.admit(peer).expect("the second");
        assert_eq!(sources.admit(peer).map(|_| ()), None);
        assert_eq!(table_count(&sources, peer), 2);
        // Another source is not this one's.
        let other = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 8));
        let _other = sources.admit(other).expect("another source's");
        drop(first);
        assert_eq!(table_count(&sources, peer), 1);
        let _third = sources.admit(peer).expect("let in again");
        drop(second);
    }

    #[test]
    fn an_ipv6_host_is_its_slash_64_and_a_mapped_ipv4_address_the_address() {
        let one: Ipv6Addr = "2001:db8:1:2::1".parse().expect("an address");
        let other: Ipv6Addr = "2001:db8:1:2:ffff::9".parse().expect("an address");
        let next: Ipv6Addr = "2001:db8:1:3::1".parse().expect("an address");
        assert_eq!(source(IpAddr::V6(one)), source(IpAddr::V6(other)));
        assert_eq!(source(IpAddr::V6(next)), (next.to_bits() >> 64) | (1 << 64));
        let mapped = Ipv4Addr::new(192, 0, 2, 7).to_ipv6_mapped();
        assert_eq!(
            source(IpAddr::V6(mapped)),
            source(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)))
        );
        let sources = Arc::new(Sources::new(1));
        let _held = sources.admit(IpAddr::V6(one)).expect("the first");
        assert_eq!(sources.admit(IpAddr::V6(other)).map(|_| ()), None);
        let _next = sources.admit(IpAddr::V6(next)).expect("another /64");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// However many sources hold connections, none is let past its
        /// bound, and every refusal is of a source the table counts at it.
        #[test]
        fn no_source_is_let_past_its_bound(
            peers in proptest::collection::vec(any::<u32>(), 1..400),
            most in 1_u32..4,
        ) {
            let sources = Arc::new(Sources::new(most));
            let mut held = Vec::new();
            let mut counted = std::collections::HashMap::<u32, u32>::new();
            for peer in peers {
                let address = IpAddr::V4(Ipv4Addr::from_bits(peer % 64));
                match sources.admit(address) {
                    Some(admitted) => {
                        let count = counted.entry(peer % 64).or_default();
                        *count += 1;
                        prop_assert!(*count <= most);
                        held.push(admitted);
                    }
                    None => prop_assert!(table_count(&sources, address) >= most),
                }
            }
            drop(held);
            prop_assert_eq!(table_count(&sources, IpAddr::V4(Ipv4Addr::from_bits(1))), 0);
        }
    }
}
