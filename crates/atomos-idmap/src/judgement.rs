// SPDX-License-Identifier: Apache-2.0

//! The judgement of a map, pure: who asks ([`Caller`]), what is recorded
//! for them ([`Recorded`]), and the one map the service writes ([`Map`]),
//! made only by [`Map::judged`], which takes both.
//!
//! **This judgement is equivalent to root if it errs.** The service holds
//! `CAP_SETUID` and `CAP_SETGID` in the machine's first user namespace, and
//! the kernel writes whatever map such a writer hands it into a namespace
//! the writer's effective ids own. Seccomp cannot see what a map says: it
//! reads a call's numbers, never the text written. A map that named `disk`'s
//! group, `shadow`'s, or another person's user would give the caller's
//! namespace the files of that group or that person -- and from there the
//! machine. So what is written is built here alone, small, typed, held by
//! property tests to `user_namespaces(7)` and the range record, and fuzzed
//! (`fuzz/targets/judge_map.rs`): no other code of the service can make a
//! [`Map`], and nothing writes a map but [`Map::write`] -- the crate's one
//! caller of the kernel's writes, held by this module's test of the
//! crate's sources.
//!
//! A map is written where every extent of it is:
//!
//! - **one the kernel takes**: a count above nought, no id of `-1` -- the
//!   kernel's "no id" -- and no first id and count that pass 2^32 - 1
//!   (`map_write`'s checks);
//! - **never the machine's root**: no outside id nought, whatever a record
//!   says;
//! - **the caller's**: the caller's own id alone (a count of one), or ids
//!   all within the range `/etc/subuid` (users) or `/etc/subgid` (groups)
//!   records for them, as shadow's `newuidmap` and `newgidmap` judge it
//!   (`have_range`, read by `atomos_accounts::subid`, the one reader);
//! - **apart from every other**: no inside id and no outside id two
//!   extents share, so that the map is one-to-one both ways;
//!
//! and where the map has at least one extent, no more than the kernel takes
//! ([`MOST_EXTENTS`]), and a text it reads in its one write
//! ([`LONGEST_MAP`]).

use std::collections::BTreeMap;
use std::os::fd::BorrowedFd;

use atomos_accounts::subid::{self, Owner, Ranges, Source};
use atomos_idmap_interface::refusal::{ExtentFault, LONGEST_MAP, MapFault, Refusal, Step};
use atomos_syscall_process::thread::{self, Extent, Ids, MOST_EXTENTS, map_text};

/// Who may call, by `atomos-peer`'s admission: any user the kernel names
/// but the machine's root, whose namespaces need no service -- a caller
/// it refuses is told the interface's `Administrator`.
pub const ADMISSION: &[atomos_peer::Rule<'static>] = &[atomos_peer::Rule::AnyUserButRoot];

/// The caller, as the kernel named it when it connected
/// (`atomos_peer::User`): its effective user and group. Admitted by
/// [`ADMISSION`] before it is one: never the machine's root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caller {
    uid: u32,
    gid: u32,
}

impl Caller {
    /// The caller of user `uid` and group `gid`.
    #[must_use]
    pub fn new(uid: u32, gid: u32) -> Self {
        Self { uid, gid }
    }

    /// Its user.
    #[must_use]
    pub fn uid(self) -> u32 {
        self.uid
    }

    /// Its group.
    #[must_use]
    pub fn gid(self) -> u32 {
        self.gid
    }

    /// Its own id of the kind `ids`.
    #[must_use]
    pub fn own(self, ids: Ids) -> u32 {
        match ids {
            Ids::Users => self.uid,
            Ids::Groups => self.gid,
        }
    }
}

/// The texts the ranges are read from, as the machine holds them: the
/// files are read by the program, the service's judgement reads text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Texts<'text> {
    /// `/etc/nsswitch.conf`, which names the source of the ranges; empty
    /// where there is none.
    pub nsswitch: &'text str,
    /// `/etc/passwd`, which names the caller.
    pub passwd: &'text str,
    /// `/etc/subuid`; empty where there is none.
    pub subuid: &'text str,
    /// `/etc/subgid`; empty where there is none.
    pub subgid: &'text str,
}

/// What is recorded for a caller: the ranges of both files and the
/// accounts that name their owners, as `newuidmap` and `newgidmap` read
/// them -- read once, before the instance confines itself, since they
/// depend on who called alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    /// The caller's user.
    uid: u32,
    /// The caller's name, where `/etc/passwd` names them.
    name: Option<String>,
    /// Every account's name and user, for a line that names its owner by
    /// another name of the same user (`find_range`'s second search).
    accounts: BTreeMap<String, u32>,
    /// The ranges of `/etc/subuid`.
    users: Ranges,
    /// The ranges of `/etc/subgid`.
    groups: Ranges,
}

impl Recorded {
    /// What `texts` record for `caller`.
    ///
    /// # Errors
    ///
    /// [`Refusal::Unrecorded`] where `/etc/nsswitch.conf` names a source of
    /// the ranges other than the files -- a directory's library, which the
    /// service does not ask: its unit reaches no socket -- and where
    /// neither file gives the caller a range.
    pub fn read(caller: Caller, texts: Texts<'_>) -> Result<Self, Refusal> {
        if let Source::Module(module) = subid::source(texts.nsswitch) {
            return Err(Refusal::Unrecorded {
                place: format!("libsubid_{module}.so, which the service does not ask"),
            });
        }
        let mut accounts = BTreeMap::new();
        for entry in atomos_accounts::passwd::entries(texts.passwd) {
            accounts.entry(entry.name.to_owned()).or_insert(entry.uid);
        }
        let name = atomos_accounts::passwd::entries(texts.passwd)
            .find(|entry| entry.uid == caller.uid)
            .map(|entry| entry.name.to_owned());
        let recorded = Self {
            uid: caller.uid,
            name,
            accounts,
            users: Ranges::read(texts.subuid),
            groups: Ranges::read(texts.subgid),
        };
        let owned = {
            let uid_of = recorded.uid_of();
            [&recorded.users, &recorded.groups]
                .into_iter()
                .any(|ranges| ranges.owned(recorded.owner(), &uid_of).next().is_some())
        };
        if !owned {
            return Err(Refusal::Unrecorded {
                place: format!("{} and {}", subid::SUBUID, subid::SUBGID),
            });
        }
        Ok(recorded)
    }

    /// The caller, as the ranges' owner.
    fn owner(&self) -> Owner<'_> {
        Owner {
            name: self.name.as_deref(),
            uid: self.uid,
        }
    }

    /// `getpwnam(3)`'s answer for a name, from `/etc/passwd`.
    fn uid_of(&self) -> impl Fn(&str) -> Option<u32> + '_ {
        |name| self.accounts.get(name).copied()
    }

    /// Whether the record gives the caller every one of `count` ids of the
    /// kind `ids` from `first`.
    #[must_use]
    pub fn grants(&self, ids: Ids, first: u32, count: u32) -> bool {
        let ranges = match ids {
            Ids::Users => &self.users,
            Ids::Groups => &self.groups,
        };
        ranges.grants(
            self.owner(),
            &self.uid_of(),
            u64::from(first),
            u64::from(count),
        )
    }
}

/// A map the service writes: of one kind of ids, its extents judged for
/// one caller by [`Map::judged`], the one way to make it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Map {
    ids: Ids,
    extents: Vec<Extent>,
    ranged: bool,
}

impl Map {
    /// `extents`, asked as the map of `ids` by `caller`, judged against
    /// what is `recorded` for them.
    ///
    /// # Errors
    ///
    /// [`Refusal::Map`] for a map of no extent, of more than the kernel
    /// takes, or of a text longer than it reads; [`Refusal::Extent`] for
    /// the first extent the kernel would not take, that maps the machine's
    /// root, that is not the caller's, or that overlaps an earlier one.
    pub fn judged(
        caller: Caller,
        recorded: &Recorded,
        ids: Ids,
        extents: Vec<Extent>,
    ) -> Result<Self, Refusal> {
        if extents.is_empty() {
            return Err(Refusal::Map(MapFault::Empty));
        }
        if extents.len() > MOST_EXTENTS {
            return Err(Refusal::Map(MapFault::TooMany));
        }
        if map_text(&extents).len() > LONGEST_MAP {
            return Err(Refusal::Map(MapFault::TooLong));
        }
        let mut ranged = false;
        for (index, extent) in extents.iter().enumerate() {
            let refused = |fault| Refusal::Extent { index, fault };
            if extent.count == 0 {
                return Err(refused(ExtentFault::Empty));
            }
            let (Some(_), Some(_)) = (
                ending(extent.inside, extent.count),
                ending(extent.outside, extent.count),
            ) else {
                return Err(refused(ExtentFault::Unrepresentable));
            };
            if extent.outside == 0 {
                return Err(refused(ExtentFault::Root));
            }
            let own = extent.count == 1 && extent.outside == caller.own(ids);
            let granted = recorded.grants(ids, extent.outside, extent.count);
            if !own && !granted {
                return Err(refused(ExtentFault::Unowned));
            }
            ranged |= granted;
            for earlier in &extents[..index] {
                if overlap(earlier.inside, extent.inside, earlier.count, extent.count) {
                    return Err(refused(ExtentFault::OverlapsInside));
                }
                if overlap(earlier.outside, extent.outside, earlier.count, extent.count) {
                    return Err(refused(ExtentFault::OverlapsOutside));
                }
            }
        }
        Ok(Self {
            ids,
            extents,
            ranged,
        })
    }

    /// Its kind.
    #[must_use]
    pub fn ids(&self) -> Ids {
        self.ids
    }

    /// Its extents, in the order asked.
    #[must_use]
    pub fn extents(&self) -> &[Extent] {
        &self.extents
    }

    /// Whether `setgroups` is written `deny` before it: a map of groups of
    /// which no extent lies in the caller's range -- shadow's rule
    /// (`newgidmap.c`'s `verify_range` and `write_setgroups`), the remedy of
    /// CVE-2018-7169: a namespace mapped with only the caller's own group
    /// must not let it drop a group it holds, which a group denied what
    /// others may would then no longer bind.
    #[must_use]
    pub fn denies_setgroups(&self) -> bool {
        self.ids == Ids::Groups && !self.ranged
    }

    /// The map written into the user namespace of the process whose
    /// `/proc` directory `process` is: `setgroups` written `deny` first
    /// where [`Map::denies_setgroups`], then the map, in one write.
    ///
    /// # Errors
    ///
    /// [`Refusal::Kernel`] with the step the kernel refused and what it
    /// answered.
    pub fn write(&self, process: BorrowedFd<'_>) -> Result<(), Refusal> {
        let kernel = |step| move |errno| Refusal::Kernel { step, errno };
        if self.denies_setgroups() {
            thread::deny_setgroups(process).map_err(kernel(Step::DenySetgroups))?;
        }
        thread::map_user_namespace(process, self.ids, &self.extents).map_err(kernel(Step::Write))
    }
}

/// The last id of `count` from `first`, where it is an id: no sum past
/// 2^32 - 1, and no id of `-1` among them -- the kernel's "no id", which
/// it refuses as a first id and so as any.
fn ending(first: u32, count: u32) -> Option<u32> {
    first
        .checked_add(count - 1)
        .filter(|last| *last != u32::MAX)
}

/// Whether `count_a` ids from `a` and `count_b` from `b` share one.
fn overlap(a: u32, b: u32, count_a: u32, count_b: u32) -> bool {
    let (a, b) = (u64::from(a), u64::from(b));
    a < b + u64::from(count_b) && b < a + u64::from(count_a)
}

#[cfg(test)]
mod tests {
    use atomos_idmap_interface::refusal::{ExtentFault, LONGEST_MAP, MapFault, Refusal};
    use atomos_syscall_process::thread::{Extent, Ids, MOST_EXTENTS, map_text};
    use proptest::prelude::*;

    use super::{ADMISSION, Caller, Map, Recorded, Texts};

    /// Verifies: REQ-ENV-30. Technique: exhaustive -- every source file of
    /// the crate but this one. Oracle: specification (this module's
    /// documentation: nothing writes a map but [`Map::write`]).
    ///
    /// No other code of the service names the kernel's writes of a map or
    /// of `setgroups`, so that only a judged map reaches them.
    #[test]
    fn only_a_judged_map_reaches_the_kernel_s_writes() {
        for (file, source) in [
            ("lib.rs", include_str!("lib.rs")),
            ("main.rs", include_str!("main.rs")),
            ("confinement.rs", include_str!("confinement.rs")),
            ("instance.rs", include_str!("instance.rs")),
        ] {
            for writer in ["map_user_namespace(", "deny_setgroups("] {
                assert!(!source.contains(writer), "{file} calls {writer}");
            }
        }
    }

    /// The person of these tests: `ada`, user 1000, group 1000.
    const PASSWD: &str = "root:x:0:0::/root:/bin/sh\nada:x:1000:1000::/home/ada:/bin/bash\n\
                          bob:x:1001:1001::/home/bob:/bin/bash\nalias:x:1000:1000::/:/bin/sh\n";

    /// Ada's range of each kind, and Bob's after it.
    const RANGES: &str = "ada:1879048192:65536\nbob:1879113728:65536\n";

    /// The first id of Ada's range.
    const FIRST: u32 = 1_879_048_192;

    /// How many ids her range holds.
    const COUNT: u32 = 65_536;

    /// Ada, as the kernel names her.
    fn ada() -> Caller {
        Caller::new(1000, 1000)
    }

    /// What the files record for Ada, `nsswitch` naming their source.
    fn recorded_with(nsswitch: &str, users: &str, groups: &str) -> Result<Recorded, Refusal> {
        Recorded::read(
            ada(),
            Texts {
                nsswitch,
                passwd: PASSWD,
                subuid: users,
                subgid: groups,
            },
        )
    }

    /// What the files record for Ada, both of her ranges in them.
    fn recorded() -> Recorded {
        recorded_with("", RANGES, RANGES).expect("recorded")
    }

    /// An extent.
    fn extent(inside: u32, outside: u32, count: u32) -> Extent {
        Extent {
            inside,
            outside,
            count,
        }
    }

    /// `extents` judged as Ada's map of `ids`.
    fn judged(ids: Ids, extents: &[Extent]) -> Result<Map, Refusal> {
        Map::judged(ada(), &recorded(), ids, extents.to_vec())
    }

    /// Verifies: REQ-ENV-30, REQ-ENV-40. Technique: boundary. Oracle:
    /// specification.
    ///
    /// The machine's root is no caller of the service: user nought refused
    /// by the service's admission, which reads nothing of the process,
    /// and user one admitted by it and a caller.
    #[test]
    fn the_machine_s_root_is_refused_and_any_other_user_is_a_caller() {
        let roots = atomos_peer::Roots::machine();
        let pid = std::process::id();
        let refused =
            atomos_peer::judged_process(0, pid, &roots, ADMISSION).expect_err("root refused");
        assert!(
            matches!(
                refused,
                atomos_peer::Refusal::Unadmitted {
                    uid: 0,
                    pid: None,
                    ..
                }
            ),
            "{}",
            atomos_error::said(&refused)
        );
        assert!(matches!(
            atomos_peer::judged_process(1, pid, &roots, ADMISSION),
            Ok(0)
        ));
        let one = Caller::new(1, 0);
        assert_eq!((one.uid(), one.gid()), (1, 0));
        assert_eq!(
            (ada().own(Ids::Users), ada().own(Ids::Groups)),
            (1000, 1000)
        );
    }

    /// Verifies: REQ-ENV-10. Technique: partition. Oracle: specification.
    ///
    /// The caller's range is read where newuidmap finds it, and a caller
    /// with none, or whose source the service does not ask, is refused: a
    /// line by name, by user id written out, by another name of the same
    /// user, in one file alone; no line of hers; a directory's source
    /// named -- subuid(5) as shadow reads it (`atomos_accounts::subid`).
    #[test]
    fn the_range_is_read_where_newuidmap_finds_it_or_refused() {
        for (subuid, subgid) in [
            (RANGES, ""),
            ("", RANGES),
            ("1000:1879048192:65536\n", ""),
            ("alias:1879048192:65536\n", ""),
        ] {
            let recorded = recorded_with("", subuid, subgid).expect("recorded");
            let ids = if subuid.is_empty() {
                Ids::Groups
            } else {
                Ids::Users
            };
            assert!(recorded.grants(ids, FIRST, COUNT), "{subuid:?} {subgid:?}");
        }
        assert_eq!(
            recorded_with("", "bob:1879113728:65536\n", ""),
            Err(Refusal::Unrecorded {
                place: "/etc/subuid and /etc/subgid".to_owned()
            })
        );
        assert_eq!(
            recorded_with("passwd: files\nsubid: sss\n", RANGES, RANGES),
            Err(Refusal::Unrecorded {
                place: "libsubid_sss.so, which the service does not ask".to_owned()
            })
        );
        assert!(recorded_with("subid: files\n", RANGES, RANGES).is_ok());
    }

    /// Verifies: REQ-ENV-10, REQ-ENV-44. Technique: scenario. Oracle: specification.
    ///
    /// The map the person's tools ask -- their own id at nought, their
    /// range after it -- is written as asked, and a map of groups without
    /// their range denies `setgroups` first: the forms of `unshare
    /// --map-auto` and of a map of the own id alone, both kinds, held to
    /// `user_namespaces(7)` and shadow's `newgidmap` (`write_setgroups`).
    #[test]
    fn the_map_a_person_s_tools_ask_is_written_as_asked() {
        let asked = [extent(0, 1000, 1), extent(1, FIRST, COUNT)];
        for ids in Ids::ALL {
            let map = judged(ids, &asked).expect("judged");
            assert_eq!(map.ids(), ids);
            assert_eq!(map.extents(), &asked);
            assert!(!map.denies_setgroups());
        }
        let own = [extent(0, 1000, 1)];
        assert!(!judged(Ids::Users, &own).expect("judged").denies_setgroups());
        assert!(
            judged(Ids::Groups, &own)
                .expect("judged")
                .denies_setgroups()
        );
    }

    /// Verifies: REQ-ENV-10, REQ-ENV-30. Technique: partition, boundary.
    /// Oracle: specification.
    ///
    /// An extent is written only where it is the caller's own id alone or
    /// within their range, never the machine's root: the range's first and
    /// last id, a count that runs one past its end, an extent that begins
    /// one before it, Bob's range, the own id with a count of two, root's
    /// id alone and at the start of a count -- the range record and
    /// `user_namespaces(7)`.
    #[test]
    fn an_extent_outside_the_caller_s_ids_and_root_s_is_refused() {
        let last = FIRST + COUNT - 1;
        for granted in [
            extent(0, FIRST, 1),
            extent(0, last, 1),
            extent(0, FIRST, COUNT),
            extent(7, FIRST + 7, COUNT - 7),
        ] {
            assert!(judged(Ids::Users, &[granted]).is_ok(), "{granted:?}");
        }
        for (asked, fault) in [
            (extent(0, FIRST, COUNT + 1), ExtentFault::Unowned),
            (extent(0, FIRST - 1, 2), ExtentFault::Unowned),
            (extent(0, last + 1, 1), ExtentFault::Unowned),
            (extent(0, 1001, 1), ExtentFault::Unowned),
            (extent(0, 1000, 2), ExtentFault::Unowned),
            (extent(0, 0, 1), ExtentFault::Root),
            (extent(0, 0, 1001), ExtentFault::Root),
        ] {
            assert_eq!(
                judged(Ids::Users, &[extent(5000, FIRST + 10, 1), asked]),
                Err(Refusal::Extent { index: 1, fault }),
                "{asked:?}"
            );
        }
        // The own group is the caller's group, not their user.
        let groups = Map::judged(
            Caller::new(1000, 2000),
            &recorded(),
            Ids::Groups,
            vec![extent(0, 1000, 1)],
        );
        assert_eq!(
            groups,
            Err(Refusal::Extent {
                index: 0,
                fault: ExtentFault::Unowned
            })
        );
    }

    /// Verifies: REQ-ENV-30. Technique: boundary. Oracle: specification.
    ///
    /// An extent the kernel would not take is refused before it is asked:
    /// a count of nought, the id `-1` inside and outside, a first id and a
    /// count that reach `-1` and one short of it -- the kernel's
    /// `map_write` (an id of `-1` and a sum that wraps are invalid).
    #[test]
    fn an_extent_the_kernel_would_not_take_is_refused() {
        let max = u32::MAX;
        for (asked, fault) in [
            (extent(0, FIRST, 0), ExtentFault::Empty),
            (extent(max, FIRST, 1), ExtentFault::Unrepresentable),
            (extent(max - 1, FIRST, 2), ExtentFault::Unrepresentable),
            (extent(1, max, 1), ExtentFault::Unrepresentable),
            (extent(1, max - 1, 2), ExtentFault::Unrepresentable),
        ] {
            assert_eq!(
                judged(Ids::Users, &[asked]),
                Err(Refusal::Extent { index: 0, fault }),
                "{asked:?}"
            );
        }
        // One short of the end is an id: judged for whose it is.
        assert_eq!(
            judged(Ids::Users, &[extent(max - 1, 1000, 1)]).map(|map| map.extents().len()),
            Ok(1)
        );
    }

    /// Verifies: REQ-ENV-30. Technique: boundary. Oracle: specification.
    ///
    /// A map is one-to-one both ways: extents that share one id inside, one
    /// outside, and ones that touch without sharing -- `user_namespaces(7)`
    /// (overlapping extents are refused).
    #[test]
    fn extents_that_share_an_id_are_refused_and_touching_ones_are_not() {
        assert_eq!(
            judged(
                Ids::Users,
                &[extent(0, FIRST, 10), extent(9, FIRST + 100, 5)]
            ),
            Err(Refusal::Extent {
                index: 1,
                fault: ExtentFault::OverlapsInside
            })
        );
        assert_eq!(
            judged(
                Ids::Users,
                &[extent(0, FIRST, 10), extent(100, FIRST + 9, 5)]
            ),
            Err(Refusal::Extent {
                index: 1,
                fault: ExtentFault::OverlapsOutside
            })
        );
        assert!(
            judged(
                Ids::Users,
                &[extent(0, FIRST, 10), extent(10, FIRST + 10, 5)]
            )
            .is_ok()
        );
    }

    /// Verifies: REQ-ENV-30. Technique: boundary. Oracle: specification.
    ///
    /// A map as a whole is one the kernel takes in its one write: no
    /// extent, the kernel's 340 and one more, a text of exactly the longest
    /// and one byte more -- `user_namespaces(7)` and `map_write` (`count >=
    /// PAGE_SIZE`).
    #[test]
    fn a_map_of_no_extent_too_many_or_too_long_a_text_is_refused() {
        assert_eq!(judged(Ids::Users, &[]), Err(Refusal::Map(MapFault::Empty)));
        // One id each from the start of a range of five digits: 340 lines
        // of at most 12 bytes, short enough; the 341st is one too many.
        let low = recorded_with("", "ada:10000:65536\n", "").expect("recorded");
        let many: Vec<Extent> = (0..341)
            .map(|index| extent(index, 10_000 + index, 1))
            .collect();
        let judged_low =
            |extents: &[Extent]| Map::judged(ada(), &low, Ids::Users, extents.to_vec());
        assert!(judged_low(&many[..MOST_EXTENTS]).is_ok());
        assert_eq!(judged_low(&many), Err(Refusal::Map(MapFault::TooMany)));
        // 170 lines of 24 bytes -- ten digits inside, ten outside, one --
        // and one of 15 make the longest text, 4095 bytes; one line more
        // makes it longer.
        let mut exactly: Vec<Extent> = (0..170)
            .map(|index| extent(1_000_000_000 + index, FIRST + 1 + index, 1))
            .collect();
        exactly.push(extent(0, FIRST, 1));
        assert_eq!(map_text(&exactly).len(), LONGEST_MAP);
        assert!(judged(Ids::Users, &exactly).is_ok());
        let mut over = exactly;
        over.push(extent(1, FIRST + 500, 1));
        assert_eq!(
            judged(Ids::Users, &over),
            Err(Refusal::Map(MapFault::TooLong))
        );
    }

    /// Extents near Ada's range and her own id: what a property draws.
    fn near() -> impl Strategy<Value = Extent> {
        let id = prop_oneof![
            Just(0_u32),
            Just(1000),
            Just(1001),
            (FIRST - 3)..(FIRST + 3),
            (FIRST + COUNT - 3)..(FIRST + COUNT + 3),
            any::<u32>(),
        ];
        (
            0_u32..70_000,
            id,
            prop_oneof![Just(0_u32), 1_u32..4, Just(COUNT), any::<u32>()],
        )
            .prop_map(|(inside, outside, count)| extent(inside, outside, count))
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-ENV-10, REQ-ENV-30. Technique: property. Oracle:
        /// invariant.
        ///
        /// Every map the service writes is one-to-one, maps only the
        /// caller's own id and their range, and never the machine's root,
        /// over maps drawn about the range's edges and the caller's id:
        /// held to `user_namespaces(7)` and the range record, id by id at
        /// each extent's ends -- the range is one interval, so its ends
        /// within it are the whole within it.
        #[test]
        fn every_map_judged_is_one_to_one_and_the_caller_s_alone(
            users in any::<bool>(),
            extents in prop_oneof![
                proptest::collection::vec(near(), 1..6),
                // A map that may well be written: the caller's own id at 0,
                // then a part of the range -- so that a map of more than one
                // extent is judged one-to-one too, which drawn extents
                // seldom are.
                (1_u32..=COUNT, 0_u32..COUNT).prop_map(|(count, start)| vec![
                    extent(0, 1000, 1),
                    extent(1, FIRST + start % (COUNT - count + 1), count),
                ]),
            ],
        ) {
            let ids = if users { Ids::Users } else { Ids::Groups };
            if let Ok(map) = judged(ids, &extents) {
                let written = map.extents();
                prop_assert_eq!(written, &extents[..]);
                for (index, one) in written.iter().enumerate() {
                    let last = u64::from(one.outside) + u64::from(one.count) - 1;
                    let own = one.count == 1 && one.outside == 1000;
                    let ranged = u64::from(one.outside) >= u64::from(FIRST)
                        && last < u64::from(FIRST) + u64::from(COUNT);
                    prop_assert!(own || ranged, "{one:?}");
                    prop_assert!(one.outside != 0);
                    for other in &written[..index] {
                        let apart = |a: u32, b: u32| {
                            u64::from(a) + u64::from(one.count) <= u64::from(b)
                                || u64::from(b) + u64::from(other.count) <= u64::from(a)
                        };
                        prop_assert!(apart(one.inside, other.inside));
                        prop_assert!(apart(one.outside, other.outside));
                    }
                }
            }
        }
    }
}
