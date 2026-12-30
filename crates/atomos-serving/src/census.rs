// SPDX-License-Identifier: Apache-2.0
//
// The count-min table of sources -- two rows of counters, keyed hashes
// drawn at the start, a source's count the lesser of its two counters --
// from atomos-reactor's own `sources` (decision 0381), atomos's own; moved
// here to be the one census of every drive (D-20261226-2153).

//! The connections a service holds, counted in all and per source -- the
//! user the kernel names at a Unix socket's `connect`, the address prefix
//! of a TCP peer, the context ID of a vsock peer's machine -- and held to
//! the service's [`Caps`]: the one census of both drives, the serving
//! loop's one thread and atomos-reactor's many.
//!
//! A connection admitted holds a [`Place`] in the census, which it gives
//! back as it is dropped, however the connection ends. The census is
//! shared by every thread that admits -- a [`Census`] is a cheap clone of
//! the one table -- and kept without a lock: each admission is one atomic
//! addition to the total, where the caps have one, and one to each of two
//! counters of the source's, on cache lines a thread that admits alone
//! has alone.
//!
//! The per-source counts are a count-min table (Cormode and
//! Muthukrishnan, 2005): two rows of counters, a source counted in one
//! counter of each row, chosen by keyed hashes whose keys are drawn as the
//! census is made, so that no peer can choose sources that share their
//! counters with another's. A source's count is the lesser of its two
//! counters: never less than what it holds, more only where both its
//! counters are shared -- a source refused early rather than one let past
//! its cap. How likely that is depends on how many sources hold
//! connections at once against how many counters a row has, which the
//! kind of source says ([`Source::COUNTERS`]): a machine's users are few,
//! a server's peers many.
//!
//! The caps hold exactly where one thread admits. An admission adds to the
//! total and to a source's two counters one after the other, not in one
//! step: where several threads admit one source at once, each may read a
//! count its neighbours have not yet raised, so that `k` threads admitting
//! together let a source, or the service, past its cap by at most `k - 1`
//! -- atomos-reactor's threads, one a processor, at most one connection
//! each beyond it. What is held is still counted exactly, and given back.

use std::hash::{BuildHasher, DefaultHasher, Hasher as _};
use std::marker::PhantomData;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use atomos_peer::User;
use atomos_syscall::net::SocketAddrVsock;
use atomos_syscall_process::Errno;

use crate::Caps;

/// What a census counts a connection by: the source its caps hold to its
/// share.
pub trait Source {
    /// The counters of each row of a census of this kind of source: a
    /// power of two, past the number of sources that hold connections at
    /// once, so that two seldom share both their counters.
    const COUNTERS: usize;

    /// What a line calls a source of this kind: "user", "address".
    const NAME: &'static str;

    /// The source as the number its counters are chosen by: two sources
    /// are one where their numbers are.
    fn number(&self) -> u128;
}

impl Source for User {
    /// A machine's users that hold connections to one service at once are
    /// a handful: 1,024 counters a row, 8 KiB in all.
    const COUNTERS: usize = 1 << 10;

    const NAME: &'static str = "user";

    /// The user's ID.
    fn number(&self) -> u128 {
        u128::from(self.uid())
    }
}

/// The source of a TCP peer: an IPv4 address whole, an IPv6 address's
/// /64 -- the prefix one host is given, inside which it chooses addresses
/// at will (API-1118) -- and an IPv4 address mapped into IPv6 the IPv4
/// address it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Prefix(u128);

impl From<IpAddr> for Prefix {
    fn from(address: IpAddr) -> Self {
        Self(match address {
            IpAddr::V4(address) => u128::from(address.to_bits()),
            IpAddr::V6(address) => address.to_ipv4_mapped().map_or_else(
                // Above every IPv4 address: the two never meet.
                || (address.to_bits() >> 64) | (1 << 64),
                |mapped| u128::from(mapped.to_bits()),
            ),
        })
    }
}

impl Source for Prefix {
    /// A server's peers are many: 65,536 counters a row, 512 KiB in all,
    /// shared by every thread.
    const COUNTERS: usize = 1 << 16;

    const NAME: &'static str = "address";

    fn number(&self) -> u128 {
        self.0
    }
}

/// The source of a vsock peer: the context ID the host's kernel gave the
/// peer's machine, as it wrote it in the peer's address at the connection
/// (vsock(7)) -- a virtual machine's, which no guest says of itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ContextId(u32);

impl From<SocketAddrVsock> for ContextId {
    /// The context ID of `address`, a peer's as the kernel wrote it.
    fn from(address: SocketAddrVsock) -> Self {
        Self(address.cid())
    }
}

impl ContextId {
    /// The number.
    #[must_use]
    pub const fn cid(self) -> u32 {
        self.0
    }
}

impl Source for ContextId {
    /// The virtual machines that hold connections to one service of their
    /// node at once are a few dozen at the most -- the instance channel's
    /// listener holds 16 --: 1,024 counters a row, 8 KiB in all. A machine
    /// both of whose counters others hold is refused as though it held its
    /// cap: with a cap of one and fifteen others held, at most
    /// (15/1024)^2, about one admission in 4,660.
    const COUNTERS: usize = 1 << 10;

    const NAME: &'static str = "context ID";

    fn number(&self) -> u128 {
        u128::from(self.0)
    }
}

/// Which cap a connection would have passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Full {
    /// The service holds its most connections.
    #[error("the service holds its most connections, {0}")]
    Total(NonZeroU32),
    /// The connection's source is counted at the most connections allowed
    /// it: its own, or -- rarely, a count-min table's way -- another
    /// source's counted with it in both rows.
    #[error("the {source_name} is counted at the most connections allowed, {cap}")]
    Source {
        /// What the source is: [`Source::NAME`].
        source_name: &'static str,
        /// The per-source cap.
        cap: NonZeroU32,
    },
}

/// The connections a service holds, counted in all and per source of kind
/// `S`, held to its [`Caps`]; its counters chosen by the hashes `H` builds.
/// Its clones count in one table.
#[derive(Debug, Clone)]
pub struct Census<S: Source, H = Keyed> {
    caps: Caps,
    counters: Arc<Counters>,
    /// The keyed hashes of the two rows.
    hashes: [H; 2],
    source: PhantomData<fn(&S)>,
}

/// The keyed hash of a census's row: std's `DefaultHasher` (`SipHash`),
/// its input led by two words drawn from the kernel's randomness as the
/// census is made, which no peer knows.
///
/// Drawn by one `getrandom(2)` of atomos-syscall-process's rather than
/// std's `RandomState`, which reaches glibc's own per-thread state of
/// randomness and set it up at a small service's start for 20 us and
/// 12 kB more than the call (measurement 0525).
#[derive(Debug, Clone, Copy)]
pub struct Keyed([u64; 2]);

impl Keyed {
    /// The keys of the two rows, drawn now.
    fn drawn() -> Result<[Self; 2], Errno> {
        let mut bytes = [0_u8; 32];
        atomos_syscall_process::random::fill(&mut bytes)?;
        let (words, _) = bytes.as_chunks::<8>();
        // Four words of 32 bytes: every one there.
        let word = |at: usize| words.get(at).copied().map_or(0, u64::from_ne_bytes);
        Ok([Self([word(0), word(1)]), Self([word(2), word(3)])])
    }
}

impl BuildHasher for Keyed {
    type Hasher = DefaultHasher;

    fn build_hasher(&self) -> DefaultHasher {
        let mut hasher = DefaultHasher::new();
        let [first, second] = self.0;
        hasher.write_u64(first);
        hasher.write_u64(second);
        hasher
    }
}

/// What a census and its places count in.
#[derive(Debug)]
struct Counters {
    /// The connections held in all.
    total: AtomicU32,
    /// The two rows of counters, each a power of two long.
    rows: [Box<[AtomicU32]>; 2],
}

impl<S: Source> Census<S> {
    /// A census held to `caps`, counting nothing yet, its hashes' keys
    /// drawn now.
    ///
    /// # Errors
    ///
    /// What the kernel answered where it gave no randomness.
    pub fn new(caps: Caps) -> Result<Self, Errno> {
        Ok(Self::hashed_by(caps, Keyed::drawn()?))
    }
}

impl<S: Source, H: BuildHasher> Census<S, H> {
    /// A census held to `caps`, its rows' counters chosen by `hashes`.
    fn hashed_by(caps: Caps, hashes: [H; 2]) -> Self {
        let row = || (0..S::COUNTERS.next_power_of_two()).map(|_| AtomicU32::new(0));
        Self {
            caps,
            counters: Arc::new(Counters {
                total: AtomicU32::new(0),
                rows: [row().collect(), row().collect()],
            }),
            hashes,
            source: PhantomData,
        }
    }

    /// The counter of each row `source` is counted in: the low bits of its
    /// keyed hashes, as even as the hashes are.
    fn counters_of(&self, source: &S) -> [usize; 2] {
        let mask = u64::try_from(S::COUNTERS.next_power_of_two() - 1).unwrap_or(u64::MAX);
        let number = source.number();
        // Below the row's length, which is a `usize`.
        [0, 1].map(|row| usize::try_from(self.hashes[row].hash_one(number) & mask).unwrap_or(0))
    }

    /// A place for a connection of `source`, where neither cap is reached
    /// -- or, the total reached, where the reserve is not and `reserved`
    /// says the service's rule admits its caller.
    ///
    /// # Errors
    ///
    /// [`Full`]: the cap that is reached, the total first. What the
    /// admission counted is given back. Exact on one thread; threads that
    /// admit at once may each pass a cap by one (the module's doc).
    pub fn admit(&self, source: &S, reserved: impl FnOnce() -> bool) -> Result<Place, Full> {
        let counters = &self.counters;
        // Every count is its own: each counter's additions are ordered
        // among themselves, and nothing else is read beside them.
        let total = self.caps.total.map(|cap| {
            let held = counters.total.fetch_add(1, Ordering::Relaxed);
            (cap, held)
        });
        let total_full = total.is_some_and(|(cap, held)| {
            held >= cap.get() && !(held < cap.get().saturating_add(self.caps.reserve) && reserved())
        });
        let mut place = Place {
            counters: Arc::clone(counters),
            total: total.is_some(),
            counters_held: None,
        };
        if let (true, Some((cap, _))) = (total_full, total) {
            // Dropped, the place gives the total back.
            return Err(Full::Total(cap));
        }
        let at = self.counters_of(source);
        let counted = [0, 1].map(|row| counters.rows[row][at[row]].fetch_add(1, Ordering::Relaxed));
        place.counters_held = Some(at);
        let cap = self.caps.source_cap();
        if counted[0].min(counted[1]) >= cap.get() {
            return Err(Full::Source {
                source_name: S::NAME,
                cap,
            });
        }
        Ok(place)
    }
}

/// A connection's place among those its service holds under its
/// [`Caps`], given back as it is dropped.
#[derive(Debug)]
#[must_use = "the connection is counted while its place is held"]
pub struct Place {
    counters: Arc<Counters>,
    /// Whether it is counted in the total.
    total: bool,
    /// The counter of each row it is counted in, once it is.
    counters_held: Option<[usize; 2]>,
}

impl Drop for Place {
    fn drop(&mut self) {
        if self.total {
            self.counters.total.fetch_sub(1, Ordering::Relaxed);
        }
        if let Some(at) = self.counters_held {
            for (row, index) in at.into_iter().enumerate() {
                self.counters.rows[row][index].fetch_sub(1, Ordering::Relaxed);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::hash::DefaultHasher;
    use std::hash::{BuildHasher as _, BuildHasherDefault};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::num::NonZeroU32;
    use std::sync::atomic::Ordering;

    use atomos_peer::User;
    use proptest::prelude::*;

    use super::{Census, ContextId, Full, Keyed, Prefix, Source};
    use crate::Caps;

    /// The same hash for every census: a test's counters are where it can
    /// know them.
    type Fixed = BuildHasherDefault<DefaultHasher>;

    /// A user of ID `uid`: the source a Unix socket counts by.
    #[derive(Debug, Clone, Copy)]
    struct Uid(u32);

    impl Source for Uid {
        const COUNTERS: usize = <User as Source>::COUNTERS;
        const NAME: &'static str = <User as Source>::NAME;

        fn number(&self) -> u128 {
            u128::from(self.0)
        }
    }

    /// A census of users held to `caps`, its counters where a test knows
    /// them: users 0 to 15 share no counter of either row.
    fn census(caps: Caps) -> Census<Uid, Fixed> {
        Census::hashed_by(caps, [Fixed::default(), Fixed::default()])
    }

    /// A cap of `count`.
    fn cap(count: u32) -> NonZeroU32 {
        NonZeroU32::new(count).expect("a cap above nought")
    }

    /// The census's count of everything held.
    fn total<S: Source, H>(census: &Census<S, H>) -> u32 {
        census.counters.total.load(Ordering::Relaxed)
    }

    /// The count of `source` in `census`: the lesser of its counters.
    fn count<S: Source, H: std::hash::BuildHasher>(census: &Census<S, H>, source: &S) -> u32 {
        let at = census.counters_of(source);
        [0, 1]
            .map(|row| census.counters.rows[row][at[row]].load(Ordering::Relaxed))
            .into_iter()
            .min()
            .unwrap_or(0)
    }

    /// Verifies: REQ-SERVING-3. Technique: partition. Oracle: observation.
    ///
    /// The premise of the exact tests: the fixed hash gives users 0 to 15
    /// counters of their own in both rows.
    #[test]
    fn the_fixed_hash_gives_the_tests_users_counters_of_their_own() {
        let census = census(Caps::new(cap(1), cap(1)));
        let counters: std::collections::HashSet<[usize; 2]> =
            (0..16).map(|uid| census.counters_of(&Uid(uid))).collect();
        assert_eq!(counters.len(), 16);
        // Both rows hash alike: a counter of its own in one row is one in
        // the other.
        assert!(counters.iter().all(|[first, second]| first == second));
    }

    /// Verifies: REQ-SERVING-3. Technique: boundary. Oracle: specification.
    #[test]
    fn a_user_at_their_cap_is_refused_while_another_is_admitted_up_to_the_total() {
        let census = census(Caps::new(cap(3), cap(2)));
        let first = census.admit(&Uid(1), || false).expect("the first of 1");
        let _second = census.admit(&Uid(1), || false).expect("the second of 1");
        let user_full = Full::Source {
            source_name: "user",
            cap: cap(2),
        };
        assert_eq!(census.admit(&Uid(1), || false).err(), Some(user_full));
        // Another user is not held to the first one's count.
        let _other = census.admit(&Uid(2), || false).expect("the first of 2");
        assert_eq!(total(&census), 3);
        // The total reached refuses everyone, and is said first.
        assert_eq!(
            census.admit(&Uid(3), || false).err(),
            Some(Full::Total(cap(3)))
        );
        assert_eq!(
            census.admit(&Uid(1), || false).err(),
            Some(Full::Total(cap(3)))
        );
        // A connection that ends gives its place back.
        drop(first);
        assert_eq!(total(&census), 2);
        let _again = census.admit(&Uid(1), || false).expect("1 again");
        assert_eq!(
            user_full.to_string(),
            "the user is counted at the most connections allowed, 2"
        );
        assert_eq!(
            Full::Total(cap(3)).to_string(),
            "the service holds its most connections, 3"
        );
    }

    /// Verifies: REQ-SERVING-3. Technique: boundary. Oracle: specification.
    #[test]
    fn a_per_user_cap_above_the_total_is_the_total() {
        let total_four = census(Caps::new(cap(4), cap(9)));
        let held: Vec<_> = (0..4)
            .map(|_| total_four.admit(&Uid(1), || false).expect("held"))
            .collect();
        assert_eq!(
            total_four.admit(&Uid(1), || true).err(),
            Some(Full::Total(cap(4)))
        );
        drop(held);
        // With a reserve, it is all that may be held.
        let reserved = census(Caps::new(cap(2), cap(9)).with_reserve(1));
        let _held: Vec<_> = (0..3)
            .map(|_| reserved.admit(&Uid(1), || true).expect("held"))
            .collect();
        assert_eq!(total(&reserved), 3);
    }

    /// Verifies: REQ-SERVING-3. Technique: boundary. Oracle: specification.
    ///
    /// Past the total, the reserve holds only whom the service's rule
    /// admits -- its rule asked only there -- each still within the
    /// per-user cap, and no more than the reserve.
    #[test]
    fn the_reserve_past_the_total_holds_only_whom_the_rule_admits() {
        let census = census(Caps::new(cap(1), cap(1)).with_reserve(2));
        let _first = census
            .admit(&Uid(10), || panic!("the rule asked below the total"))
            .expect("the first");
        assert_eq!(
            census.admit(&Uid(11), || false).err(),
            Some(Full::Total(cap(1)))
        );
        let _reserved = census.admit(&Uid(0), || true).expect("the first reserved");
        // The per-user cap holds in the reserve too.
        assert_eq!(
            census.admit(&Uid(0), || true).err(),
            Some(Full::Source {
                source_name: "user",
                cap: cap(1)
            })
        );
        let _last = census.admit(&Uid(2), || true).expect("the second reserved");
        // The reserve full, the rule admits nobody more.
        assert_eq!(
            census.admit(&Uid(3), || true).err(),
            Some(Full::Total(cap(1)))
        );
        assert_eq!(total(&census), 3);
    }

    /// Verifies: REQ-SERVING-3. Technique: boundary. Oracle: specification.
    ///
    /// Caps of a source alone -- a drive whose threads bound what each
    /// holds -- count no total, and hold each source to its cap.
    #[test]
    fn caps_of_a_source_alone_count_no_total() {
        let census =
            Census::<Prefix>::new(Caps::per_source(cap(2))).expect("the kernel's randomness");
        let peer = Prefix::from(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)));
        let first = census.admit(&peer, || false).expect("the first");
        let _second = census.admit(&peer, || false).expect("the second");
        assert_eq!(
            census.admit(&peer, || true).err(),
            Some(Full::Source {
                source_name: "address",
                cap: cap(2)
            })
        );
        assert_eq!(count(&census, &peer), 2);
        assert_eq!(total(&census), 0);
        // Another source is not this one's.
        let other = Prefix::from(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 8)));
        let _other = census.admit(&other, || false).expect("another source's");
        // A clone counts in the same table.
        let clone = census.clone();
        drop(first);
        assert_eq!(count(&clone, &peer), 1);
        let _third = clone.admit(&peer, || false).expect("let in again");
    }

    /// Verifies: REQ-SERVING-3. Technique: partition. Oracle: specification
    /// (API-1118: an IPv6 source is its /64).
    #[test]
    fn an_ipv6_host_is_its_slash_64_and_a_mapped_ipv4_address_the_address() {
        let one: Ipv6Addr = "2001:db8:1:2::1".parse().expect("an address");
        let other: Ipv6Addr = "2001:db8:1:2:ffff::9".parse().expect("an address");
        let next: Ipv6Addr = "2001:db8:1:3::1".parse().expect("an address");
        assert_eq!(
            Prefix::from(IpAddr::V6(one)),
            Prefix::from(IpAddr::V6(other))
        );
        assert_eq!(
            Prefix::from(IpAddr::V6(next)).number(),
            (next.to_bits() >> 64) | (1 << 64)
        );
        let v4 = Ipv4Addr::new(192, 0, 2, 7);
        assert_eq!(
            Prefix::from(IpAddr::V6(v4.to_ipv6_mapped())),
            Prefix::from(IpAddr::V4(v4))
        );
        assert_eq!(
            Prefix::from(IpAddr::V4(v4)).number(),
            u128::from(v4.to_bits())
        );
        let census =
            Census::<Prefix>::new(Caps::per_source(cap(1))).expect("the kernel's randomness");
        let _held = census
            .admit(&Prefix::from(IpAddr::V6(one)), || false)
            .expect("the first");
        assert!(
            census
                .admit(&Prefix::from(IpAddr::V6(other)), || false)
                .is_err()
        );
        let _next = census
            .admit(&Prefix::from(IpAddr::V6(next)), || false)
            .expect("another /64");
    }

    /// Verifies: REQ-SERVING-3. Technique: error guessing. Oracle:
    /// specification (`getrandom(2)`).
    ///
    /// The keys of a census's two rows are drawn apart, and so are two
    /// censuses' -- a peer that learnt one table's counters learns no
    /// other's --, and a row hashes alike each time it is asked.
    #[test]
    fn the_rows_of_a_census_and_two_censuses_are_keyed_apart() {
        let [first, second] = Keyed::drawn().expect("the kernel's randomness");
        let [other, _] = Keyed::drawn().expect("the kernel's randomness");
        assert_ne!(first.0, second.0);
        assert_ne!(first.0, other.0);
        assert_ne!(first.0, [0; 2]);
        let number = u128::from(u32::MAX);
        assert_eq!(first.hash_one(number), first.hash_one(number));
        assert_ne!(first.hash_one(number), second.hash_one(number));
    }

    /// Verifies: REQ-SERVING-3. Technique: boundary. Oracle: specification
    /// (vsock(7): a peer's machine is its context ID, whatever its port).
    ///
    /// A virtual machine is counted by its context ID alone: a second
    /// connection of one machine, from another port, is over a cap of one
    /// while another machine is admitted -- and the place given back, the
    /// machine is admitted again.
    #[test]
    fn a_virtual_machine_is_counted_by_its_context_id_whatever_its_port() {
        use atomos_syscall::net::SocketAddrVsock;

        let census =
            Census::<ContextId>::new(Caps::new(cap(16), cap(1))).expect("the kernel's randomness");
        let machine = ContextId::from(SocketAddrVsock::new(3, 1_024));
        assert_eq!(machine.cid(), 3);
        assert_eq!(machine.number(), 3);
        let first = census.admit(&machine, || false).expect("the first");
        let again = ContextId::from(SocketAddrVsock::new(3, 2_048));
        assert_eq!(again, machine);
        assert_eq!(
            census.admit(&again, || false).err(),
            Some(Full::Source {
                source_name: "context ID",
                cap: cap(1)
            })
        );
        let _other = census
            .admit(&ContextId::from(SocketAddrVsock::new(4, 1_024)), || false)
            .expect("another machine");
        drop(first);
        let _again = census.admit(&again, || false).expect("admitted again");
        assert_eq!(total(&census), 2);
    }

    /// Verifies: REQ-SERVING-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_user_is_counted_by_their_id() {
        use std::os::unix::fs::MetadataExt as _;
        use std::os::unix::net::UnixStream;

        let (ours, _theirs) = UnixStream::pair().expect("a pair");
        let user = User::of(&ours).expect("the peer's user");
        // The process's own user: the owner of its /proc directory.
        let own = std::fs::metadata("/proc/self").expect("/proc/self").uid();
        assert_eq!(user.number(), u128::from(own));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-SERVING-3. Technique: property. Oracle: specification.
        ///
        /// Over any order of admissions and ends of sources with counters
        /// of their own, the census never holds more than the total nor
        /// more than the per-source cap of one source, refuses exactly
        /// where a cap is reached, and counts what a model of the places
        /// held counts.
        #[test]
        fn the_census_holds_its_caps_and_counts_what_is_held(
            total_cap in 1..8_u32,
            per_user in 1..8_u32,
            steps in proptest::collection::vec((any::<bool>(), 0..4_u32), 0..64),
        ) {
            let caps = Caps::new(cap(total_cap), cap(per_user));
            let census = census(caps);
            let mut places = Vec::new();
            for (admit, uid) in steps {
                if admit {
                    let users = u32::try_from(places.iter().filter(|(held, _)| *held == uid).count())
                        .expect("a count");
                    let all = u32::try_from(places.len()).expect("a count");
                    match census.admit(&Uid(uid), || false) {
                        Ok(place) => {
                            prop_assert!(all < total_cap);
                            prop_assert!(users < per_user.min(total_cap));
                            places.push((uid, place));
                        }
                        Err(Full::Total(_)) => prop_assert_eq!(all, total_cap),
                        Err(Full::Source { .. }) => {
                            prop_assert!(all < total_cap);
                            prop_assert_eq!(users, per_user);
                        }
                    }
                } else if let Some(index) = places.iter().position(|(held, _)| *held == uid) {
                    drop(places.swap_remove(index));
                }
                prop_assert_eq!(total(&census), u32::try_from(places.len()).expect("a count"));
            }
            drop(places);
            prop_assert_eq!(total(&census), 0);
            for uid in 0..4 {
                prop_assert_eq!(count(&census, &Uid(uid)), 0);
            }
        }

        /// Verifies: REQ-SERVING-3. Technique: property. Oracle:
        /// specification (count-min: never under the truth).
        ///
        /// However many sources hold connections in a table whose keys are
        /// drawn at random, none is let past its cap, and every refusal is
        /// of a source the table counts at it.
        #[test]
        fn no_source_is_let_past_its_cap(
            peers in proptest::collection::vec(any::<u32>(), 1..400),
            most in 1_u32..4,
        ) {
            let census = Census::<Prefix>::new(Caps::per_source(cap(most))).expect("the kernel's randomness");
            let mut held = Vec::new();
            let mut counted = HashMap::<u32, u32>::new();
            for peer in peers {
                let source = Prefix::from(IpAddr::V4(Ipv4Addr::from_bits(peer % 64)));
                match census.admit(&source, || false) {
                    Ok(place) => {
                        let count = counted.entry(peer % 64).or_default();
                        *count += 1;
                        prop_assert!(*count <= most);
                        held.push(place);
                    }
                    Err(_) => prop_assert!(count(&census, &source) >= most),
                }
            }
            drop(held);
            for peer in 0..64 {
                let source = Prefix::from(IpAddr::V4(Ipv4Addr::from_bits(peer)));
                prop_assert_eq!(count(&census, &source), 0);
            }
        }
    }
}
