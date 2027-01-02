// SPDX-License-Identifier: Apache-2.0

//! The kernel's account of the machine's memory, `/proc/meminfo`, as the
//! parts of it are made of: the lines read by the file's one parser
//! (`atomos_syscall_process::meminfo`), in bytes.
//!
//! | Line | What it is (proc(5), Linux 6.12's `fs/proc/meminfo.c`) | Taken as |
//! | --- | --- | --- |
//! | `MemTotal` | the memory the kernel manages: installed less what the firmware and the kernel keep at the start | the memory the system can use |
//! | `MemFree` | pages on no list and in no use, the processors' own lists of free pages aside | free |
//! | `MemAvailable` | the kernel's estimate of what programs could have without swapping: the free pages above the reserves and the caches it would give back | in use is the rest |
//! | `Active(file)`, `Inactive(file)` | the page cache on its reclaim lists | with `KReclaimable`, what the kernel could give back |
//! | `KReclaimable` | the kernel's caches it gives back under pressure, its reclaimable slab among them | see above |
//! | `SUnreclaim`, `PageTables`, `SecPageTables`, `Percpu`, `VmallocUsed`, `Hugetlb` | the kernel's own memory it cannot give back: its objects, the page tables of every process and of the virtual machines' memory, its per-processor areas, what it maps page by page -- the processes' kernel stacks among it, as an x86-64 kernel (`VMAP_STACK`) allocates them, which `KernelStack` counts again -- and the huge pages set aside | the system's, less what is charged to the programs' groups |
//! | `SwapTotal`, `SwapFree` | the swap | the swap in use |
//!
//! `SecPageTables` (Linux 6.0), `Percpu` and `Hugetlb` are written only by
//! kernels that have them, and read as nought where a kernel does not.

/// What the kernel's account says, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Account {
    /// The memory the kernel manages (`MemTotal`).
    pub total: u64,
    /// Free (`MemFree`).
    pub free: u64,
    /// What programs could have without swapping (`MemAvailable`).
    pub available: u64,
    /// The page cache on its reclaim lists (`Active(file)` and
    /// `Inactive(file)`).
    pub file_lists: u64,
    /// The kernel's caches it gives back (`KReclaimable`).
    pub kernel_reclaimable: u64,
    /// The kernel's own memory it does not give back (`SUnreclaim`,
    /// `PageTables`, `SecPageTables`, `Percpu`, `VmallocUsed`, `Hugetlb`).
    pub kernel_own: u64,
    /// The swap there is (`SwapTotal`).
    pub swap_total: u64,
    /// The swap unused (`SwapFree`).
    pub swap_free: u64,
}

/// Why a text is no account the parts can be made of.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unaccounted {
    /// It is not as the kernel writes the file.
    #[error(transparent)]
    Form(#[from] atomos_syscall_process::meminfo::Error),
    /// It says no size on a line every kernel since 4.20 writes.
    #[error("it says no size on its line `{0}`")]
    Missing(&'static str),
}

/// The lines every kernel since 4.20 writes, which the account needs.
const NEEDED: [&str; 11] = [
    "MemTotal",
    "MemFree",
    "MemAvailable",
    "Active(file)",
    "Inactive(file)",
    "KReclaimable",
    "SUnreclaim",
    "PageTables",
    "VmallocUsed",
    "SwapTotal",
    "SwapFree",
];

/// The lines a kernel writes only where it has them, nought where not.
const OPTIONAL: [&str; 3] = ["SecPageTables", "Percpu", "Hugetlb"];

impl Account {
    /// The account `written` says.
    ///
    /// # Errors
    ///
    /// [`Unaccounted::Form`] where it is not as the kernel writes it,
    /// [`Unaccounted::Missing`] naming the first line needed it lacks.
    pub fn read(written: &[u8]) -> Result<Self, Unaccounted> {
        let meminfo = atomos_syscall_process::meminfo::read(written)?;
        let mut needed = [0_u64; NEEDED.len()];
        for (value, name) in needed.iter_mut().zip(NEEDED) {
            *value = meminfo.bytes(name).ok_or(Unaccounted::Missing(name))?;
        }
        let [
            total,
            free,
            available,
            active_file,
            inactive_file,
            kernel_reclaimable,
            unreclaimable,
            page_tables,
            vmalloc,
            swap_total,
            swap_free,
        ] = needed;
        let optional = OPTIONAL
            .iter()
            .map(|name| meminfo.bytes(name).unwrap_or(0))
            .fold(0_u64, u64::saturating_add);
        Ok(Self {
            total,
            free,
            available,
            file_lists: active_file.saturating_add(inactive_file),
            kernel_reclaimable,
            kernel_own: [unreclaimable, page_tables, vmalloc, optional]
                .into_iter()
                .fold(0, u64::saturating_add),
            swap_total,
            swap_free,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use proptest::prelude::*;

    use super::{Account, NEEDED, Unaccounted};

    /// `/proc/meminfo` of a laptop of 32 GiB at rest in its session,
    /// Linux 6.12: its `MemTotal` is the test laptop's own, as its owner
    /// read it (32,494,712 kB, 2026-12-26); the other lines are laid to
    /// the figures measured beside it that day, since no capture of the
    /// whole file was kept -- 1.9 GB in use (`MemTotal` less
    /// `MemAvailable`), 1.1 GB of cache as the System Monitor summed it
    /// (`Buffers`, `Cached`, `SReclaimable`), the kernel's own about 0.4 GB
    /// and a reserve the kernel does not count as available about 0.4 GB.
    /// The lines the account does not read are left out.
    pub(crate) const LAPTOP: &str = "MemTotal:       32494712 kB\n\
                                     MemFree:        30149361 kB\n\
                                     MemAvailable:   30590712 kB\n\
                                     Buffers:           41000 kB\n\
                                     Cached:           920000 kB\n\
                                     SwapCached:            0 kB\n\
                                     Active(file):     380000 kB\n\
                                     Inactive(file):   339336 kB\n\
                                     Shmem:            241664 kB\n\
                                     KReclaimable:     112640 kB\n\
                                     Slab:             292640 kB\n\
                                     SReclaimable:     112640 kB\n\
                                     SUnreclaim:       180000 kB\n\
                                     KernelStack:       16384 kB\n\
                                     PageTables:        40000 kB\n\
                                     SecPageTables:         0 kB\n\
                                     SwapTotal:             0 kB\n\
                                     SwapFree:              0 kB\n\
                                     Percpu:            14000 kB\n\
                                     VmallocUsed:      167797 kB\n\
                                     Hugetlb:               0 kB\n";

    /// Verifies: M22.828. Technique: scenario. Oracle: specification.
    /// The account's lines in bytes, the kernel's own summed. Its expected
    /// values: proc(5)'s lines, summed by hand.
    #[test]
    fn the_laptop_s_account_is_its_lines_in_bytes() {
        assert_eq!(
            Account::read(LAPTOP.as_bytes()),
            Ok(Account {
                total: 32_494_712 << 10,
                free: 30_149_361 << 10,
                available: 30_590_712 << 10,
                file_lists: (380_000 + 339_336) << 10,
                kernel_reclaimable: 112_640 << 10,
                kernel_own: (180_000 + 40_000 + 14_000 + 167_797) << 10,
                swap_total: 0,
                swap_free: 0,
            })
        );
    }

    /// Verifies: M22.828. Technique: partition. Oracle: specification.
    /// A line needed and missing is named; an optional one is nought.
    #[test]
    fn a_missing_line_is_named_and_an_optional_one_is_nought() {
        for name in NEEDED {
            let without: String = LAPTOP
                .lines()
                .filter(|line| !line.starts_with(&format!("{name}:")))
                .flat_map(|line| [line, "\n"])
                .collect();
            assert_eq!(
                Account::read(without.as_bytes()),
                Err(Unaccounted::Missing(name))
            );
        }
        let bare: String = LAPTOP
            .lines()
            .filter(|line| {
                !["SecPageTables", "Percpu", "Hugetlb"]
                    .iter()
                    .any(|name| line.starts_with(name))
            })
            .flat_map(|line| [line, "\n"])
            .collect();
        assert_eq!(
            Account::read(bare.as_bytes()).map(|account| account.kernel_own),
            Ok((180_000 + 40_000 + 167_797) << 10)
        );
        assert!(matches!(
            Account::read(b"MemTotal 1 kB\n"),
            Err(Unaccounted::Form(_))
        ));
        assert_eq!(
            atomos_error::said(&Unaccounted::Missing("MemFree")),
            "it says no size on its line `MemFree`"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: M22.828. Technique: property. Oracle: invariant.
        /// Any bytes are read or refused, never a panic.
        #[test]
        fn any_bytes_read_or_are_refused(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
            let _ = Account::read(&bytes);
        }
    }
}
