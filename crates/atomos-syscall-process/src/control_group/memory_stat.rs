// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! A group's `memory.stat`: what the kernel charges to the group and those
//! beneath it, a line `<key> <bytes>` for each kind (a flat-keyed file).
//! Read here for what of it the kernel can take back at once: the pages
//! of files on its reclaim lists, `active_file` and `inactive_file`, and
//! the slab it can free, `slab_reclaimable` -- as `MemAvailable` counts
//! them for the whole machine (proc(5)); and for what of the rest the
//! kernel holds for the group's processes, `kernel` less that slab.
//! Shared memory and tmpfs lie on the anonymous lists and locked pages on
//! neither ("As these represent
//! internal list state (eg. shmem pages are on anon memory management
//! lists), `inactive_foo` + `active_foo` may not be equal to the value for the
//! foo counter"), so neither is counted. The kernel's
//! `Documentation/admin-guide/cgroup-v2.rst`, "memory.stat".

/// Why a text is no `memory.stat` this reader can take: one of the keys it
/// reads is missing or no count of bytes. The kernel never writes it so,
/// and a test or a fuzzer may.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("it says no `{0}` as one count of bytes")]
pub struct Error(&'static str);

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

/// What `text` says the kernel holds for the group's processes that it
/// cannot take back at once, in bytes: `kernel` -- its slab, the
/// processes' stacks and page tables, per-processor and vmalloc'd memory,
/// each page once (Linux 5.18 and later) -- less `slab_reclaimable`.
///
/// # Errors
///
/// An [`Error`] naming the first of the two it does not say as one count.
pub fn kernel_held(text: &str) -> Result<u64, Error> {
    Ok(count(text, "kernel")?.saturating_sub(count(text, "slab_reclaimable")?))
}

/// The count of bytes `text` says for `key`, on its line `<key> <bytes>`.
fn count(text: &str, key: &'static str) -> Result<u64, Error> {
    text.lines()
        .find_map(|line| line.strip_prefix(key)?.strip_prefix(' '))
        .and_then(|bytes| bytes.parse::<u64>().ok())
        .ok_or(Error(key))
}

#[cfg(test)]
mod tests {
    //! The reader held to the kernel's documented format, by partition, by
    //! a group's file as a build machine wrote it, and by property.

    use proptest::prelude::*;

    use super::{Error, kernel_held, reclaimable};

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
            "it says no `active_file` as one count of bytes"
        );
    }

    /// Verifies: REQ-SYSCALL-7. Technique: partition, boundary. Oracle:
    /// specification (cgroup-v2.rst, "memory.stat": `kernel` holds the
    /// group's slab, the reclaimable part among it).
    #[test]
    fn what_the_kernel_holds_for_a_group_is_its_kernel_less_the_reclaimable_slab() {
        assert_eq!(kernel_held(GATE), Ok(810_414_080 - 194_557_800));
        assert_eq!(kernel_held("kernel 5\nslab_reclaimable 9\n"), Ok(0));
        assert_eq!(
            kernel_held("kernel_stack 5\nslab_reclaimable 1\n"),
            Err(Error("kernel"))
        );
        assert_eq!(kernel_held("kernel 5\n"), Err(Error("slab_reclaimable")));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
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
