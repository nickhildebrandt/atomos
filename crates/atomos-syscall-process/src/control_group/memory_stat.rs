// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! A group's `memory.stat`: what the kernel charges to the group and those
//! beneath it, a line `<key> <count>` for each kind (a flat-keyed file), in
//! bytes for the kinds of memory and as events for what reclaim did. Read
//! here for what of it the kernel can take back at once ([`reclaimable`]):
//! the pages of files on its reclaim lists, `active_file` and
//! `inactive_file`, and the slab it can free, `slab_reclaimable` -- as
//! `MemAvailable` counts them for the whole machine (proc(5)). Shared
//! memory and tmpfs lie on the anonymous lists and locked pages on neither
//! ("As these represent internal list state (eg. shmem pages are on anon
//! memory management lists), `inactive_foo` + `active_foo` may not be equal
//! to the value for the foo counter"), so neither is counted. And read for
//! what reclaim cost the group ([`reclaim`]): the pages it scanned, by
//! kswapd and by its own processes waiting, and those it had to read back
//! soon after they were taken. The kernel's
//! `Documentation/admin-guide/cgroup-v2.rst`, "memory.stat".

/// Why a text is no `memory.stat` this reader can take: one of the keys it
/// reads is missing or no count. The kernel never writes it so, and a test
/// or a fuzzer may.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("it says no `{0}` as one count")]
pub struct Error(&'static str);

/// The count `text` gives `key` ([`super::counted`]), or the error that
/// names it.
fn count(text: &str, key: &'static str) -> Result<u64, Error> {
    super::counted(text, key).ok_or(Error(key))
}

/// What `text` says the kernel can take back at once, in bytes:
/// `active_file`, `inactive_file` and `slab_reclaimable` together.
///
/// # Errors
///
/// An [`Error`] naming the first of them it does not say as one count.
pub fn reclaimable(text: &str) -> Result<u64, Error> {
    Ok(count(text, "active_file")?
        .saturating_add(count(text, "inactive_file")?)
        .saturating_add(count(text, "slab_reclaimable")?))
}

/// What reclaim did in a group and those beneath it since it was made, in
/// pages: what it scanned to take memory back, and what it took that the
/// group needed again soon after.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reclaim {
    /// Pages scanned by the kernel's own reclaim thread, kswapd, while the
    /// group's processes ran on (`pgscan_kswapd`).
    pub scanned_in_background: u64,
    /// Pages scanned by the group's own processes, each waiting while it
    /// did: direct reclaim (`pgscan_direct`).
    pub scanned_waiting: u64,
    /// Anonymous pages read back soon after reclaim took them: swapped out
    /// and needed again (`workingset_refault_anon`).
    pub refaulted_anonymous: u64,
    /// Pages of files read back soon after reclaim took them: the cache
    /// too small for what the group reads (`workingset_refault_file`).
    pub refaulted_file: u64,
}

/// What `text` says reclaim did ([`Reclaim`]).
///
/// # Errors
///
/// An [`Error`] naming the first of its four keys it does not say as one
/// count.
pub fn reclaim(text: &str) -> Result<Reclaim, Error> {
    Ok(Reclaim {
        scanned_in_background: count(text, "pgscan_kswapd")?,
        scanned_waiting: count(text, "pgscan_direct")?,
        refaulted_anonymous: count(text, "workingset_refault_anon")?,
        refaulted_file: count(text, "workingset_refault_file")?,
    })
}

#[cfg(test)]
mod tests {
    //! The reader held to the kernel's documented format, by partition, by
    //! a group's file as a build machine wrote it, and by property.

    use proptest::prelude::*;

    use super::{Error, Reclaim, reclaim, reclaimable};

    /// atomos-build17's gate slice at 2026-12-27T03:24:02Z, under
    /// `user.slice`'s bound, as QA's recorder kept it.
    const GATE: &str = "anon 241747058688\nfile 38965248\nkernel 810414080\nshmem 0\n\
                        inactive_anon 113116106752\nactive_anon 128630951936\n\
                        inactive_file 16338944\nactive_file 18542592\nunevictable 0\n\
                        slab_reclaimable 194557800\n";

    /// Verifies: REQ-SYSCALL-7. Technique: partition, boundary. Oracle:
    /// specification (cgroup-v2.rst, "memory.stat": the file pages on the
    /// reclaim lists and the reclaimable slab, never `file`, which holds
    /// shared memory, nor a key that only begins as one of them).
    #[test]
    fn what_the_kernel_takes_back_is_the_file_lists_and_the_reclaimable_slab() {
        assert_eq!(reclaimable(GATE), Ok(18_542_592 + 16_338_944 + 194_557_800));
        // Shared memory is in `file` and on the anonymous lists: not taken.
        assert_eq!(
            reclaimable(
                "file 800\nshmem 300\nactive_file 200\ninactive_file 300\nslab_reclaimable 50\n"
            ),
            Ok(550)
        );
        assert_eq!(
            reclaimable("active_file 0\ninactive_file 0\nslab_reclaimable 0"),
            Ok(0)
        );
        assert_eq!(
            reclaimable(&format!(
                "active_file {0}\ninactive_file {0}\nslab_reclaimable 1\n",
                u64::MAX
            )),
            Ok(u64::MAX)
        );
        for (unread, key) in [
            ("", "active_file"),
            ("anon 1\nfile 2\n", "active_file"),
            ("active_file_x 1\nactive_file 1\n", "inactive_file"),
            ("active_file 1\ninactive_file -1\n", "inactive_file"),
            (
                "active_file 1\ninactive_file 1\nslab_reclaimable max\n",
                "slab_reclaimable",
            ),
            ("active_file  1\n", "active_file"),
        ] {
            assert_eq!(reclaimable(unread), Err(Error(key)), "{unread:?}");
        }
        assert_eq!(
            Error("active_file").to_string(),
            "it says no `active_file` as one count"
        );
    }

    /// A `memory.stat` of Linux 6.12's, its reclaim's keys among the
    /// others, as a squeezed group's says them.
    const SQUEEZED: &str = "anon 524288000\nfile 8192\npgscan 90210\npgsteal 80000\n\
        pgscan_kswapd 61000\npgscan_direct 29210\npgscan_khugepaged 0\n\
        workingset_refault_anon 1200\nworkingset_refault_file 3400\n\
        workingset_activate_anon 7\n";

    /// Verifies: REQ-SYSCALL-7. Technique: partition. Oracle:
    /// specification (cgroup-v2.rst, "memory.stat": `pgscan_kswapd`,
    /// `pgscan_direct`, `workingset_refault_anon`, `workingset_refault_file`).
    #[test]
    fn what_reclaim_did_is_its_scans_by_whom_and_its_refaults_by_kind() {
        assert_eq!(
            reclaim(SQUEEZED),
            Ok(Reclaim {
                scanned_in_background: 61_000,
                scanned_waiting: 29_210,
                refaulted_anonymous: 1_200,
                refaulted_file: 3_400,
            })
        );
        for (unread, key) in [
            ("", "pgscan_kswapd"),
            ("pgscan 1\npgscan_kswapd 1\n", "pgscan_direct"),
            (
                "pgscan_kswapd 1\npgscan_direct 1\nworkingset_refault_anon x\n",
                "workingset_refault_anon",
            ),
            (
                "pgscan_kswapd 1\npgscan_direct 1\nworkingset_refault_anon 1\n",
                "workingset_refault_file",
            ),
        ] {
            assert_eq!(reclaim(unread), Err(Error(key)), "{unread:?}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-SYSCALL-7. Technique: property. Oracle:
        /// specification (any counts the kernel writes, in any order, are
        /// read as written).
        #[test]
        fn any_reclaim_the_kernel_could_write_is_read_as_written(
            counts in any::<[u64; 4]>(),
            reversed in any::<bool>(),
        ) {
            let mut lines = [
                format!("pgscan_kswapd {}", counts[0]),
                format!("pgscan_direct {}", counts[1]),
                format!("workingset_refault_anon {}", counts[2]),
                format!("workingset_refault_file {}", counts[3]),
            ];
            if reversed {
                lines.reverse();
            }
            prop_assert_eq!(
                reclaim(&(lines.join("\n") + "\n")),
                Ok(Reclaim {
                    scanned_in_background: counts[0],
                    scanned_waiting: counts[1],
                    refaulted_anonymous: counts[2],
                    refaulted_file: counts[3],
                })
            );
        }

        /// Verifies: REQ-SYSCALL-7. Technique: property. Oracle:
        /// specification (any counts the kernel writes, in any order and
        /// among any other keys, are read as their sum).
        #[test]
        fn any_counts_the_kernel_could_write_are_read_as_their_sum(
            active in any::<u32>(),
            inactive in any::<u32>(),
            slab in any::<u32>(),
            anon in any::<u64>(),
        ) {
            let text = format!(
                "anon {anon}\nslab_reclaimable {slab}\ninactive_file {inactive}\nshmem 0\n\
                 active_file {active}\n"
            );
            prop_assert_eq!(
                reclaimable(&text),
                Ok(u64::from(active) + u64::from(inactive) + u64::from(slab))
            );
        }
    }
}
