// SPDX-License-Identifier: Apache-2.0

//! Where the leases come from: a [`Source`], shaped as the Network
//! Manager's model answers a subscriber (decision 0136, `Subscribe`) -- a
//! snapshot of every lease served, then each change as the whole lease or a
//! tombstone for one that ended -- so that the program names leases the
//! same way whichever source gives them.
//!
//! Today's source is Kea's own files ([`kea`]), followed by inotify; the
//! model's served leases replace it (roadmap M21.21), and [`kea`] is the
//! one part that goes with Kea.

pub mod kea;

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::os::fd::BorrowedFd;

use atomos_ingress_definition::leases::Lease;

/// A change of the leases served: the whole lease, given or given again,
/// or the address whose lease ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// The lease, whole, as it is served now.
    Served(Lease),
    /// A tombstone: the address's lease is served no more.
    Ended(Ipv4Addr),
}

/// What gives the leases served.
pub trait Source {
    /// What is readable once the source may have changes to give: the one
    /// descriptor the program polls for it.
    fn descriptor(&self) -> BorrowedFd<'_>;

    /// The changes since it was last asked, at `now` in seconds since the
    /// epoch -- at its first asking every lease served, the snapshot.
    ///
    /// # Errors
    ///
    /// Where the source can no longer be followed.
    fn changes(&mut self, now: u64) -> Result<Vec<Change>, std::io::Error>;

    /// When it is to be asked again though its descriptor says nothing, in
    /// seconds since the epoch: where a lease ends by its time alone.
    fn due(&self) -> Option<u64>;
}

/// The leases served, as the changes of a [`Source`] say them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Served {
    /// Each lease served, by its address.
    pub leases: BTreeMap<Ipv4Addr, Lease>,
}

impl Served {
    /// `changes` taken in, in their order.
    pub fn apply(&mut self, changes: impl IntoIterator<Item = Change>) {
        for change in changes {
            match change {
                Change::Served(lease) => {
                    self.leases.insert(lease.address, lease);
                }
                Change::Ended(address) => {
                    self.leases.remove(&address);
                }
            }
        }
    }
}

/// The changes that make `before` into `after`: a tombstone for each
/// address served no more, then each lease new or changed, whole.
#[must_use]
pub fn between(
    before: &BTreeMap<Ipv4Addr, Lease>,
    after: &BTreeMap<Ipv4Addr, Lease>,
) -> Vec<Change> {
    before
        .keys()
        .filter(|address| !after.contains_key(address))
        .map(|address| Change::Ended(*address))
        .chain(
            after
                .iter()
                .filter(|(address, lease)| before.get(address) != Some(lease))
                .map(|(_, lease)| Change::Served(lease.clone())),
        )
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;

    use atomos_hardware_address::HardwareAddress;
    use atomos_ingress_definition::leases::Lease;
    use proptest::prelude::*;

    use super::{Change, Served, between};

    fn lease(host: u8, hostname: &str, end: u64) -> Lease {
        Lease {
            address: Ipv4Addr::new(192, 168, 10, host),
            hardware: Some(HardwareAddress([2, 0, 0, 0, 0, host])),
            hostname: hostname.to_owned(),
            subnet: 7,
            start: 0,
            end,
        }
    }

    #[test]
    fn a_change_is_a_whole_lease_or_a_tombstone() {
        let before = BTreeMap::from([
            (Ipv4Addr::new(192, 168, 10, 1), lease(1, "a", 10)),
            (Ipv4Addr::new(192, 168, 10, 2), lease(2, "b", 10)),
            (Ipv4Addr::new(192, 168, 10, 3), lease(3, "c", 10)),
        ]);
        let after = BTreeMap::from([
            (Ipv4Addr::new(192, 168, 10, 1), lease(1, "a", 10)),
            (Ipv4Addr::new(192, 168, 10, 2), lease(2, "b", 20)),
            (Ipv4Addr::new(192, 168, 10, 4), lease(4, "d", 10)),
        ]);
        assert_eq!(
            between(&before, &after),
            [
                Change::Ended(Ipv4Addr::new(192, 168, 10, 3)),
                Change::Served(lease(2, "b", 20)),
                Change::Served(lease(4, "d", 10)),
            ]
        );
        let mut served = Served {
            leases: before.clone(),
        };
        served.apply(between(&before, &after));
        assert_eq!(served.leases, after);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        #[test]
        fn the_changes_between_two_snapshots_make_the_first_the_second(
            before in proptest::collection::btree_map(any::<u8>(), 0_u64..3, 0..20),
            after in proptest::collection::btree_map(any::<u8>(), 0_u64..3, 0..20),
        ) {
            let of = |map: &BTreeMap<u8, u64>| -> BTreeMap<Ipv4Addr, Lease> {
                map.iter()
                    .map(|(host, end)| (Ipv4Addr::new(192, 168, 10, *host), lease(*host, "a", *end)))
                    .collect()
            };
            let (before, after) = (of(&before), of(&after));
            let mut served = Served { leases: before.clone() };
            served.apply(between(&before, &after));
            prop_assert_eq!(&served.leases, &after);
            // A snapshot is the changes from nothing.
            let mut fresh = Served::default();
            fresh.apply(between(&BTreeMap::new(), &after));
            prop_assert_eq!(fresh.leases, after);
        }
    }
}
