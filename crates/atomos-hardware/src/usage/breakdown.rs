// SPDX-License-Identifier: Apache-2.0

//! The machine's memory in parts that add up to all of it: what the
//! firmware, the graphics and the kernel keep at the start, what is in use
//! -- by the programs, the graphics, the system, a reserve the kernel keeps
//! free, and what no counter names --, the cache the system gives back
//! when programs need it, and what is free.
//!
//! The parts are made of the kernel's figures by difference, so that they
//! add up by construction, whatever the figures are:
//!
//! - **reserved at the start**: installed less `MemTotal`, where the
//!   installed memory is known ([`crate::installed`]) and not below it;
//! - **free**: `MemFree`;
//! - **cache**: `MemAvailable` less `MemFree` -- what the kernel would give
//!   back, its reserves already taken off -- and the ZFS cache's part above
//!   its least ([`crate::zfs::Arc::shrinkable`]), which `MemAvailable` does
//!   not count;
//! - **in use**: the rest, `MemTotal` less `MemAvailable` less the ZFS
//!   cache given back, split in its turn, each part what its reading says
//!   and never more than what the parts before it left:
//!   1. **programs**: what the control groups hold that the kernel cannot
//!      take back at once, less the kernel's own memory charged to them
//!      (`control_group::Holding`) -- their anonymous and shared memory,
//!      the graphics buffers a driver makes of shared memory (Intel's)
//!      among it, charged to the program that drew;
//!   2. **graphics**: what a graphics card's driver holds of the memory
//!      outside every group, where the card says it (AMD's `GTT`);
//!   3. **system**: the kernel's own memory it does not give back
//!      ([`super::account::Account::kernel_own`]), less what is charged to the
//!      programs' groups and the ZFS cache's given back its slab holds
//!      ([`crate::zfs::Arc::shrinkable_in_slab`]), which is cache;
//!   4. **kept free**: what is free or in the caches that the kernel does
//!      not count as available -- its reserves of free pages below the
//!      watermarks, and the caches' share it keeps;
//!   5. **not named**: the rest, which no counter of the kernel's names --
//!      free pages on the processors' own lists, which `MemFree` leaves out,
//!      and what drivers allocate page by page, the ZFS cache's data pages
//!      it does not give back among them.
//!
//! The order decides where two readings overlap: an earlier part keeps
//! its reading, a later one takes what is left, so that no part is ever
//! counted twice and the sum never passes the whole.

use atomos_syscall_process::control_group::Holding;

use super::Account;
use crate::zfs::Arc;

/// What the parts are made of: the kernel's account and the readings
/// beside it, each none where the machine does not say it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Readings {
    /// The kernel's account.
    pub account: Account,
    /// The memory installed ([`crate::installed`]).
    pub installed: Option<u64>,
    /// What the control groups hold, summed over the hierarchy's top: none
    /// where no group shows the memory controller.
    pub groups: Option<Holding>,
    /// What the graphics cards' drivers hold outside the groups.
    pub graphics: Option<u64>,
    /// The ZFS cache, where the machine has one.
    pub arc: Option<Arc>,
}

/// One part of the memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Part {
    /// Kept by the firmware, the graphics and the kernel at the start.
    Reserved,
    /// The programs'.
    Programs,
    /// The graphics drivers'.
    Graphics,
    /// The system's: the kernel's own.
    System,
    /// Kept free by the kernel.
    KeptFree,
    /// Named by no counter.
    Unnamed,
    /// The cache the system gives back.
    Cache,
    /// Free.
    Free,
}

impl Part {
    /// Whether it is in use: programs cannot have it at once.
    #[must_use]
    pub const fn in_use(self) -> bool {
        matches!(
            self,
            Self::Programs | Self::Graphics | Self::System | Self::KeptFree | Self::Unnamed
        )
    }
}

/// The memory in its parts, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Breakdown {
    /// Installed, where known and not below what the kernel manages.
    pub installed: Option<u64>,
    /// What the system can use: the memory the kernel manages.
    pub usable: u64,
    /// The programs'; none where no group says it.
    pub programs: Option<u64>,
    /// The graphics drivers'; none where no card says it.
    pub graphics: Option<u64>,
    /// The kernel's own.
    pub system: u64,
    /// Kept free by the kernel.
    pub kept_free: u64,
    /// Named by no counter.
    pub unnamed: u64,
    /// The cache the system gives back.
    pub cache: u64,
    /// Free.
    pub free: u64,
}

impl Breakdown {
    /// The parts `readings` make.
    #[must_use]
    pub fn of(readings: &Readings) -> Self {
        let account = &readings.account;
        let usable = account.total;
        let free = account.free.min(usable);
        let available = account.available.min(usable).max(free);
        let given_back = readings
            .arc
            .map_or(0, Arc::shrinkable)
            .min(usable - available);
        let cache = available - free + given_back;
        let mut left = usable - available - given_back;
        let mut take = |reading: u64| {
            let part = reading.min(left);
            left -= part;
            part
        };
        let charged = readings.groups.map_or(0, |groups| groups.kernel);
        let slab_given_back = readings
            .arc
            .map_or(0, Arc::shrinkable_in_slab)
            .min(given_back);
        let programs = readings
            .groups
            .map(|groups| take(groups.held.saturating_sub(groups.kernel)));
        let graphics = readings.graphics.map(&mut take);
        let system = take(
            account
                .kernel_own
                .saturating_sub(charged)
                .saturating_sub(slab_given_back),
        );
        let kept_free = take(
            account
                .free
                .saturating_add(account.file_lists)
                .saturating_add(account.kernel_reclaimable)
                .saturating_sub(account.available),
        );
        Self {
            installed: readings.installed.filter(|installed| *installed >= usable),
            usable,
            programs,
            graphics,
            system,
            kept_free,
            unnamed: left,
            cache,
            free,
        }
    }

    /// What the firmware, the graphics and the kernel keep at the start:
    /// installed less usable, none where the installed memory is not known.
    #[must_use]
    pub fn reserved(&self) -> Option<u64> {
        self.installed
            .map(|installed| installed.saturating_sub(self.usable))
    }

    /// The whole the parts add up to: installed where it is known, else
    /// what the system can use.
    #[must_use]
    pub fn whole(&self) -> u64 {
        self.installed.unwrap_or(self.usable)
    }

    /// In use: the usable memory less the cache and the free.
    #[must_use]
    pub const fn in_use(&self) -> u64 {
        self.usable
            .saturating_sub(self.cache)
            .saturating_sub(self.free)
    }

    /// Every part the machine says, in the bar's order -- reserved, the
    /// parts in use, cache, free --, with its bytes: they add up to
    /// [`Breakdown::whole`].
    #[must_use]
    pub fn parts(&self) -> Vec<(Part, u64)> {
        [
            (Part::Reserved, self.reserved()),
            (Part::Programs, self.programs),
            (Part::Graphics, self.graphics),
            (Part::System, Some(self.system)),
            (Part::KeptFree, Some(self.kept_free)),
            (Part::Unnamed, Some(self.unnamed)),
            (Part::Cache, Some(self.cache)),
            (Part::Free, Some(self.free)),
        ]
        .into_iter()
        .filter_map(|(part, bytes)| Some((part, bytes?)))
        .collect()
    }
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::control_group::Holding;
    use proptest::prelude::*;

    use super::{Breakdown, Part, Readings};
    use crate::usage::account::Account;
    use crate::usage::account::tests::LAPTOP;
    use crate::zfs::Arc;

    /// atomos-build14's account, as it gave it on 2026-12-27 at 09:18 UTC
    /// (clarity round 12, strand A1's captures, `run1.log`): a machine of
    /// 256 GiB its firmware says, with no groups read and no pool.
    const BUILD14: &str = "MemTotal:       263914196 kB\n\
                           MemFree:        29644980 kB\n\
                           MemAvailable:   225088888 kB\n\
                           Buffers:           34688 kB\n\
                           Cached:         193099388 kB\n\
                           SwapCached:            0 kB\n\
                           Active:         77765000 kB\n\
                           Inactive:       141160852 kB\n\
                           Active(anon):    8800512 kB\n\
                           Inactive(anon): 17335156 kB\n\
                           Active(file):   68964488 kB\n\
                           Inactive(file): 123825696 kB\n\
                           Unevictable:           0 kB\n\
                           Mlocked:               0 kB\n\
                           SwapTotal:             0 kB\n\
                           SwapFree:              0 kB\n\
                           Dirty:           5396156 kB\n\
                           Writeback:            32 kB\n\
                           AnonPages:      25629888 kB\n\
                           Mapped:           909300 kB\n\
                           Shmem:            343744 kB\n\
                           KReclaimable:    4865568 kB\n\
                           Slab:            7167836 kB\n\
                           SReclaimable:    4865568 kB\n\
                           SUnreclaim:      2302268 kB\n\
                           KernelStack:      232656 kB\n\
                           PageTables:       115560 kB\n\
                           SecPageTables:       304 kB\n\
                           NFS_Unstable:          0 kB\n\
                           Bounce:                0 kB\n\
                           WritebackTmp:          0 kB\n\
                           CommitLimit:    131957096 kB\n\
                           Committed_AS:   24529296 kB\n\
                           VmallocTotal:   34359738367 kB\n\
                           VmallocUsed:      293840 kB\n\
                           VmallocChunk:          0 kB\n\
                           Percpu:           213504 kB\n\
                           HardwareCorrupted:     0 kB\n\
                           AnonHugePages:  18491392 kB\n\
                           ShmemHugePages:        0 kB\n\
                           ShmemPmdMapped:        0 kB\n\
                           FileHugePages:   6922240 kB\n\
                           FilePmdMapped:      6144 kB\n\
                           Unaccepted:            0 kB\n\
                           HugePages_Total:       0\n\
                           HugePages_Free:        0\n\
                           HugePages_Rsvd:        0\n\
                           HugePages_Surp:        0\n\
                           Hugepagesize:       2048 kB\n\
                           Hugetlb:               0 kB\n\
                           DirectMap4k:     2774104 kB\n\
                           DirectMap2M:    194353152 kB\n\
                           DirectMap1G:    73400320 kB\n";

    /// The laptop's readings ([`LAPTOP`]): 32 GiB installed, its groups
    /// holding 0.94 GiB, 58.6 MiB of it the kernel's for them, no card
    /// that says its driver's memory, no pool.
    fn laptop() -> Readings {
        Readings {
            account: Account::read(LAPTOP.as_bytes()).expect("the laptop's account"),
            installed: Some(32 << 30),
            groups: Some(Holding {
                held: 987_735 << 10,
                kernel: 60_000 << 10,
            }),
            graphics: None,
            arc: None,
        }
    }

    /// Verifies: M22.828. Technique: scenario. Oracle: specification.
    /// The laptop's memory in its parts, each as its reading says: the
    /// fixture's lines reckoned by hand in kibibytes.
    #[test]
    fn the_laptop_s_memory_is_its_parts() {
        let breakdown = Breakdown::of(&laptop());
        let kib = |kib: u64| kib << 10;
        assert_eq!(
            breakdown,
            Breakdown {
                installed: Some(32 << 30),
                usable: kib(32_494_712),
                programs: Some(kib(987_735 - 60_000)),
                graphics: None,
                system: kib(401_797 - 60_000),
                // MemFree + the file lists + KReclaimable - MemAvailable.
                kept_free: kib(30_149_361 + 719_336 + 112_640 - 30_590_712),
                unnamed: kib(1_904_000 - 927_735 - 341_797 - 390_625),
                cache: kib(30_590_712 - 30_149_361),
                free: kib(30_149_361),
            }
        );
        // About a gibibyte kept at the start, 1.9 GB in use.
        assert_eq!(breakdown.reserved(), Some(kib(33_554_432 - 32_494_712)));
        assert_eq!(breakdown.in_use(), kib(1_904_000));
        assert_eq!(
            breakdown
                .parts()
                .iter()
                .map(|(part, _)| *part)
                .collect::<Vec<_>>(),
            [
                Part::Reserved,
                Part::Programs,
                Part::System,
                Part::KeptFree,
                Part::Unnamed,
                Part::Cache,
                Part::Free,
            ]
        );
    }

    /// Verifies: M22.828. Technique: scenario. Oracle: specification.
    /// atomos-build14's account, on which the System Monitor's in use
    /// (`MemTotal` - `MemAvailable`), cache (`Buffers` + `Cached` +
    /// `SReclaimable`) and free summed to 2,555,736 kB (0.97 %) more than
    /// the total (clarity round 12, item 3): its parts add up to the whole,
    /// in use, cache and free to `MemTotal`, each as reckoned by hand.
    #[test]
    fn the_account_whose_old_parts_overlapped_adds_up() {
        let account = Account::read(BUILD14.as_bytes()).expect("build14's account");
        let kib = |kib: u64| kib << 10;
        let (total, free, available) = (263_914_196, 29_644_980, 225_088_888);
        let overlapping = (total - available) + (34_688 + 193_099_388 + 4_865_568) + free;
        assert_eq!(overlapping - total, 2_555_736);
        let breakdown = Breakdown::of(&Readings {
            account,
            installed: Some(256 << 30),
            ..Readings::default()
        });
        assert_eq!(breakdown.in_use(), kib(total - available));
        assert_eq!(breakdown.cache, kib(available - free));
        assert_eq!(breakdown.free, kib(free));
        assert_eq!(
            breakdown.in_use() + breakdown.cache + breakdown.free,
            kib(total)
        );
        // The kernel's own: SUnreclaim, the page tables, the secure ones,
        // the per-processor areas and vmalloc's.
        assert_eq!(
            breakdown.system,
            kib(2_302_268 + 115_560 + 304 + 213_504 + 293_840)
        );
        // Free, the file lists and the reclaimable kernel memory, less the
        // available.
        assert_eq!(
            breakdown.kept_free,
            kib(free + 68_964_488 + 123_825_696 + 4_865_568 - available)
        );
        assert_eq!(breakdown.programs, None);
        assert_eq!(breakdown.reserved(), Some((256 << 30) - kib(total)));
        let sum: u64 = breakdown.parts().iter().map(|(_, bytes)| bytes).sum();
        assert_eq!(sum, 256 << 30);
    }

    /// Verifies: M22.828. Technique: partition. Oracle: specification.
    /// A pool's cache above its least is cache, and a machine without an
    /// installed figure or groups says usable alone.
    #[test]
    fn a_pool_s_cache_is_given_back_and_what_is_not_known_is_no_part() {
        let mut pooled = laptop();
        // A cache of 300 MiB, 100 of them its least and 60 in the slab:
        // of the 200 MiB given back, 40 are the slab's, counted by the
        // kernel as its own, and 160 data pages no counter names.
        pooled.arc = Some(Arc {
            size: 300 << 20,
            least: 100 << 20,
            most: 16 << 30,
            slab: 60 << 20,
        });
        pooled.graphics = Some(8 << 20);
        pooled.account.kernel_own += 60 << 20;
        let breakdown = Breakdown::of(&pooled);
        let plain = Breakdown::of(&laptop());
        assert_eq!(breakdown.cache, plain.cache + (200 << 20));
        assert_eq!(breakdown.in_use(), plain.in_use() - (200 << 20));
        assert_eq!(breakdown.graphics, Some(8 << 20));
        // The parts before keep theirs; the system holds the 20 MiB of the
        // slab the cache keeps, never the 40 given back; the rest shrinks
        // by what is given back, the graphics and those 20 MiB.
        assert_eq!(breakdown.programs, plain.programs);
        assert_eq!(breakdown.system, plain.system + (20 << 20));
        assert_eq!(breakdown.kept_free, plain.kept_free);
        assert_eq!(breakdown.unnamed, plain.unnamed - (228 << 20));
        let bare = Breakdown::of(&Readings {
            installed: None,
            groups: None,
            ..laptop()
        });
        assert_eq!(bare.whole(), bare.usable);
        assert_eq!(bare.reserved(), None);
        assert_eq!(bare.programs, None);
        assert!(!bare.parts().iter().any(|(part, _)| *part == Part::Programs));
        // An installed figure below what the kernel manages is none.
        let short = Breakdown::of(&Readings {
            installed: Some(1 << 30),
            ..laptop()
        });
        assert_eq!(short.installed, None);
        assert!(Part::Unnamed.in_use() && !Part::Cache.in_use() && !Part::Reserved.in_use());
    }

    /// Verifies: M22.828. Technique: boundary. Oracle: specification.
    /// Readings that overlap, or say more than there is, never make a part
    /// counted twice.
    #[test]
    fn readings_beyond_the_memory_fill_it_and_no_more() {
        let mut full = laptop();
        full.groups = Some(Holding {
            held: u64::MAX,
            kernel: 0,
        });
        let breakdown = Breakdown::of(&full);
        assert_eq!(breakdown.programs, Some(breakdown.in_use()));
        assert_eq!(
            (breakdown.system, breakdown.kept_free, breakdown.unnamed),
            (0, 0, 0)
        );
        // MemAvailable below MemFree: nothing is cache, in use is the rest.
        let mut account = laptop().account;
        account.available = account.free - 1;
        let reserve = Breakdown::of(&Readings {
            account,
            ..laptop()
        });
        assert_eq!(reserve.cache, 0);
        assert_eq!(reserve.in_use(), account.total - account.free);
    }

    /// An amount a reading says: most of a machine's size, some of any.
    fn amount() -> impl Strategy<Value = u64> {
        prop_oneof![3 => 0_u64..(1 << 40), 1 => any::<u64>()]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: M22.828. Technique: property. Oracle: invariant.
        /// The parts add up to the whole, whatever the kernel's figures, and
        /// keep /proc/meminfo's identities: free is `MemFree`, cache is
        /// `MemAvailable` - `MemFree` and the ZFS cache given back, in use
        /// the rest of `MemTotal`, and the installed memory's reserve on
        /// top; where the readings fit in use each part is its reading, and
        /// where they do not, nothing is left unnamed.
        #[test]
        fn the_parts_add_up_to_the_whole(
            total in 0u64..(1 << 41),
            free in 0u64..(1 << 42),
            available in 0u64..(1 << 42),
            file_lists in amount(),
            kernel_reclaimable in amount(),
            kernel_own in amount(),
            installed in proptest::option::of(0u64..(1 << 42)),
            groups in proptest::option::of((amount(), amount())),
            graphics in proptest::option::of(amount()),
            arc in proptest::option::of((amount(), amount(), amount())),
        ) {
            let readings = Readings {
                account: crate::usage::account::Account {
                    total,
                    free,
                    available,
                    file_lists,
                    kernel_reclaimable,
                    kernel_own,
                    swap_total: 0,
                    swap_free: 0,
                },
                installed,
                groups: groups.map(|(held, kernel)| Holding { held, kernel: kernel.min(held) }),
                graphics,
                arc: arc.map(|(size, least, slab)| Arc { size, least, most: u64::MAX, slab }),
            };
            let breakdown = Breakdown::of(&readings);
            let sum: u128 = breakdown.parts().iter().map(|(_, bytes)| u128::from(*bytes)).sum();
            prop_assert_eq!(sum, u128::from(breakdown.whole()));
            let in_use: u128 = breakdown
                .parts()
                .iter()
                .filter(|(part, _)| part.in_use())
                .map(|(_, bytes)| u128::from(*bytes))
                .sum();
            prop_assert_eq!(in_use, u128::from(breakdown.in_use()));
            // The identities, the kernel's figures held within its total.
            let said_free = free.min(total);
            let said_available = available.min(total).max(said_free);
            let given_back = arc
                .map_or(0, |(size, least, _)| size.saturating_sub(least))
                .min(total - said_available);
            prop_assert_eq!(breakdown.free, said_free);
            prop_assert_eq!(breakdown.cache, said_available - said_free + given_back);
            prop_assert_eq!(breakdown.in_use(), total - said_available - given_back);
            // Each reading as the module says it.
            let charged = readings.groups.map_or(0, |groups| groups.kernel);
            let programs = readings.groups.map(|groups| groups.held - groups.kernel);
            let slab_given_back = readings.arc.map_or(0, Arc::shrinkable_in_slab).min(given_back);
            let system = kernel_own.saturating_sub(charged).saturating_sub(slab_given_back);
            let kept_free = free
                .saturating_add(file_lists)
                .saturating_add(kernel_reclaimable)
                .saturating_sub(available);
            let asked = u128::from(programs.unwrap_or(0))
                + u128::from(graphics.unwrap_or(0))
                + u128::from(system)
                + u128::from(kept_free);
            if asked <= in_use {
                prop_assert_eq!(breakdown.programs, programs);
                prop_assert_eq!(breakdown.graphics, graphics);
                prop_assert_eq!(breakdown.system, system);
                prop_assert_eq!(breakdown.kept_free, kept_free);
                prop_assert_eq!(u128::from(breakdown.unnamed), in_use - asked);
            } else {
                prop_assert_eq!(breakdown.unnamed, 0);
            }
        }
    }
}
