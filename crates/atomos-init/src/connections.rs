// SPDX-License-Identifier: Apache-2.0

//! How many connections the kernel's table tracks on this machine, before
//! systemd starts (measurement 0097).
//!
//! On a machine that carries other machines' connections, the build
//! carries the share of the memory the table may take were every entry
//! used, at [`SHARE`]; how much memory that is, only the machine knows. So
//! atomos-init works the size out of `/proc/meminfo`'s `MemTotal` and
//! writes it to [`SETTINGS`], which `systemd-sysctl` applies once the module
//! is loaded: the share of the memory in bytes, divided by what one entry
//! takes, [`ENTRY`] bytes -- never below [`LEAST`], the size every client's
//! ceiling is a sixteenth of, nor above [`MOST`]. Any size will do as
//! `nf_conntrack_max`: the kernel spreads entries over its buckets by
//! `reciprocal_scale`, not by masking bits. The buckets are as many, rounded
//! up to a whole page of bucket heads, [`BUCKETS_PER_PAGE`], which is what
//! the kernel allocates whatever it is asked (`nf_ct_alloc_hashtable`), so
//! that the file says what the kernel then holds. The SYN proxy's thresholds
//! are written again for the table it sizes ([`HANDSHAKES`]). The claims
//! `firewall:connection_table` and `firewall:handshake_thresholds` work both
//! out the same way on the machine, and a test holds these numbers to
//! `atomos_config::filtering`'s.

use std::fmt::Write as _;

/// Where the image carries the table's share of the memory, under its
/// root: a line of comment or a number from 1 to 100, the one number the
/// file holds.
pub const SHARE: &str = "etc/atomos/connection-share";

/// Where the size is written for `systemd-sysctl`, under the root: after
/// the image's own `80-atomos-connections.conf`, which says nothing of the
/// size where the image carries a share.
pub const SETTINGS: &str = "etc/sysctl.d/81-atomos-connection-table.conf";

/// What one entry of the table takes, with its extensions, in bytes
/// (measurements 0051 and 0097).
pub const ENTRY: u64 = 384;

/// The least size: the one every client's ceiling of forwarded connections
/// is a sixteenth of.
pub const LEAST: u64 = 131_072;

/// The bucket heads one page holds: a 4 KiB page of 8-byte list heads,
/// every target being `x86_64` (decision 0039). The kernel rounds the
/// number of buckets it is asked for up to a multiple of it.
pub const BUCKETS_PER_PAGE: u64 = 512;

/// The greatest: 4,194,304 entries, whose buckets the kernel allocates at
/// once, 32 MiB.
pub const MOST: u64 = 1 << 22;

/// Where the image carries the SYN proxy's thresholds, under the root: a
/// named limit for each port it answers, `limit <name> {`, which the
/// ruleset includes -- written by the build for the least table, and by
/// atomos-init again at every start for the table it sizes
/// ([`Table::handshakes`]).
pub const HANDSHAKES: &str = "etc/atomos/handshakes.nft";

/// What part of the table a flood of forged SYNs may hold below every
/// threshold, every port together: a sixteenth.
pub const FLOOD_SHARE: u64 = 16;

/// How long the tracker keeps the entry of a handshake nobody completes, at
/// the longest, in seconds.
pub const HANDSHAKE_SECONDS: u64 = 120;

/// The rate of SYNs a second above which the SYN proxy answers those of one
/// of `openings` ports, on a table of `entries`: what keeps the entries a
/// flood below every threshold leaves, for [`HANDSHAKE_SECONDS`] each,
/// under the table's [`FLOOD_SHARE`]th -- never less than one.
#[must_use]
pub fn threshold(entries: u64, openings: usize) -> u64 {
    let openings = u64::try_from(openings.max(1)).unwrap_or(u64::MAX);
    (entries / FLOOD_SHARE / HANDSHAKE_SECONDS / openings).max(1)
}

/// The table's size on one machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Table {
    /// The share of the memory, in per cent.
    pub share: u8,
    /// The memory the machine has, in bytes.
    pub memory: u64,
    /// The entries.
    pub entries: u64,
}

/// Why the size could not be worked out.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unworked {
    /// The share file holds no number from 1 to 100, or more than one line
    /// that is not a comment.
    #[error("{SHARE} holds no share from 1 to 100 alone: {0:?}")]
    Share(String),
    /// `/proc/meminfo` says no `MemTotal` in kB.
    #[error("/proc/meminfo says no MemTotal in kB")]
    Memory,
    /// The memory is more than the arithmetic holds.
    #[error("{0} kB of memory is more than a byte count holds")]
    Overflow(u64),
}

/// The share `written` -- the text of [`SHARE`] -- holds: its one line that
/// is neither empty nor a comment, a number from 1 to 100.
///
/// # Errors
///
/// [`Unworked::Share`] for anything else.
pub fn share(written: &str) -> Result<u8, Unworked> {
    crate::arc::share(written).map_err(|_| Unworked::Share(written.to_owned()))
}

/// The table's size, of the share the image carries, `written`, and the
/// memory `meminfo` says.
///
/// # Errors
///
/// [`Unworked`]: either says nothing to work it out of.
pub fn table(written: &str, meminfo: &str) -> Result<Table, Unworked> {
    let share = share(written)?;
    let kilobytes = crate::arc::memory(meminfo).map_err(|_| Unworked::Memory)?;
    let memory = kilobytes
        .checked_mul(1024)
        .ok_or(Unworked::Overflow(kilobytes))?;
    let room = memory
        .checked_mul(u64::from(share))
        .ok_or(Unworked::Overflow(kilobytes))?
        / 100
        / ENTRY;
    let entries = room.clamp(LEAST, MOST);
    Ok(Table {
        share,
        memory,
        entries,
    })
}

impl Table {
    /// [`HANDSHAKES`]' text for this table, of what the image wrote there,
    /// `written`: each limit it names, at the threshold of all of them.
    #[must_use]
    pub fn handshakes(&self, written: &str) -> String {
        let names: Vec<&str> = written
            .lines()
            .filter_map(|line| line.strip_prefix("limit ")?.strip_suffix(" {"))
            .collect();
        let rate = threshold(self.entries, names.len());
        let mut out = format!(
            "# Written by atomos-init at this start. Do not edit.\n\
             # The SYN proxy's thresholds, of a table of {} entries: a flood below\n\
             # every one of them holds at most a {FLOOD_SHARE}th of it (measurement 0097).\n",
            self.entries
        );
        for name in names {
            let _ = write!(out, "limit {name} {{\n\trate over {rate}/second\n}}\n");
        }
        out
    }

    /// The buckets the entries are spread over: as many, rounded up to a
    /// whole page of bucket heads, as the kernel rounds them.
    #[must_use]
    pub const fn buckets(&self) -> u64 {
        self.entries.div_ceil(BUCKETS_PER_PAGE) * BUCKETS_PER_PAGE
    }

    /// [`SETTINGS`]' text.
    #[must_use]
    pub fn settings(&self) -> String {
        format!(
            "# Written by atomos-init at this start. Do not edit.\n\
             # The connection table holds {} entries, {} % of the {} bytes of\n\
             # memory at {ENTRY} bytes an entry: the share is the image's\n\
             # (measurement 0097), the memory this machine's. The buckets are\n\
             # as many, rounded up to a whole page of them, as the kernel\n\
             # allocates them.\n\
             net.netfilter.nf_conntrack_max = {}\n\
             net.netfilter.nf_conntrack_buckets = {}\n",
            self.entries,
            self.share,
            self.memory,
            self.entries,
            self.buckets()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{BUCKETS_PER_PAGE, LEAST, MOST, Table, Unworked, table};

    /// `/proc/meminfo`'s first line for `kilobytes`.
    fn meminfo(kilobytes: u64) -> String {
        format!("MemTotal:       {kilobytes} kB\nMemFree:         1622932 kB\n")
    }

    #[test]
    fn a_router_of_four_gibibytes_tracks_two_thirds_of_a_million_connections() {
        // 4 GiB, 6 %: 257,698,037 bytes, 671,088 entries of 384 -- no
        // rounding, so 6 % is what it is on every machine.
        let four = table("6\n", &meminfo(4 * 1024 * 1024)).expect("worked out");
        assert_eq!(
            four,
            Table {
                share: 6,
                memory: 4 << 30,
                entries: 671_088,
            }
        );
        // 3 GiB, 503,316 -- where a power of two would have halved it;
        // 8 GiB, 1,342,177.
        let three = table("6", &meminfo(3 * 1024 * 1024)).expect("worked out");
        assert_eq!(three.entries, 503_316);
        let eight = table("6", &meminfo(8 * 1024 * 1024)).expect("worked out");
        assert_eq!(eight.entries, 1_342_177);
    }

    #[test]
    fn a_small_machine_keeps_the_least_and_a_large_one_the_most() {
        // 1 GiB: 167,772 entries, above the least.
        assert_eq!(
            table("6", &meminfo(1024 * 1024))
                .expect("worked out")
                .entries,
            167_772
        );
        // 512 MiB would be 83,886: held at the least.
        assert_eq!(
            table("6", &meminfo(512 * 1024))
                .expect("worked out")
                .entries,
            LEAST
        );
        // 256 MiB would be 41,943: held at the least.
        assert_eq!(
            table("6", &meminfo(256 * 1024))
                .expect("worked out")
                .entries,
            LEAST
        );
        // No memory at all: still the least.
        assert_eq!(table("6", &meminfo(0)).expect("worked out").entries, LEAST);
        // 256 GiB would be 42,949,672: held at the most.
        assert_eq!(
            table("6", &meminfo(256 * 1024 * 1024))
                .expect("worked out")
                .entries,
            MOST
        );
    }

    #[test]
    fn what_cannot_be_worked_out_says_why() {
        assert_eq!(
            table("half\n", &meminfo(1024)),
            Err(Unworked::Share("half\n".to_owned()))
        );
        assert_eq!(table("6", "MemFree: 1 kB\n"), Err(Unworked::Memory));
        assert_eq!(
            table("6", &meminfo(u64::MAX)),
            Err(Unworked::Overflow(u64::MAX))
        );
        assert_eq!(
            table("100", &meminfo(u64::MAX / 1024)),
            Err(Unworked::Overflow(u64::MAX / 1024))
        );
        let said = Unworked::Share("x".to_owned()).to_string();
        assert!(said.contains("etc/atomos/connection-share"), "{said}");
    }

    #[test]
    fn the_buckets_are_the_entries_rounded_up_to_a_whole_page_of_them() {
        // 4 GiB: 671,088 entries, 1,310.7 pages of heads -- 1,311 pages,
        // 671,232 buckets, the kernel's own rounding.
        let four = table("6", &meminfo(4 * 1024 * 1024)).expect("worked out");
        assert_eq!(four.buckets(), 671_232);
        assert_eq!(four.buckets() % BUCKETS_PER_PAGE, 0);
        assert!(four.buckets() - four.entries < BUCKETS_PER_PAGE);
        // A size already a whole number of pages is left as it is: the
        // least and the most both are.
        for entries in [LEAST, MOST] {
            let table = Table {
                share: 6,
                memory: 0,
                entries,
            };
            assert_eq!(table.buckets(), entries);
        }
    }

    #[test]
    fn the_thresholds_are_written_again_for_the_table_each_port_at_its_share() {
        let image = "# Written by atomos: the SYN proxy's thresholds.\n\
                     limit handshakes.fibre.tcp22 {\n\trate over 34/second\n}\n\
                     limit handshakes.lte.tcp22 {\n\trate over 34/second\n}\n";
        let four = table("6", &meminfo(4 * 1024 * 1024)).expect("worked out");
        // 671,088 entries, a sixteenth over 120 s over two ports.
        assert_eq!(super::threshold(four.entries, 2), 174);
        let written = four.handshakes(image);
        assert!(
            written.ends_with(
                "limit handshakes.fibre.tcp22 {\n\trate over 174/second\n}\n\
                 limit handshakes.lte.tcp22 {\n\trate over 174/second\n}\n"
            ),
            "{written}"
        );
        assert!(written.contains("a table of 671088 entries"), "{written}");
        // Written again, it names the same limits.
        assert_eq!(four.handshakes(&written), written);
        // None named, none written; and never less than one a second.
        assert!(!four.handshakes("").contains("limit "));
        assert_eq!(super::threshold(0, 0), 1);
    }

    #[test]
    fn the_settings_say_the_size_and_the_buckets_and_where_they_came_from() {
        let settings = table("6", &meminfo(4 * 1024 * 1024))
            .expect("worked out")
            .settings();
        assert!(
            settings.ends_with(
                "net.netfilter.nf_conntrack_max = 671088\n\
                 net.netfilter.nf_conntrack_buckets = 671232\n"
            ),
            "{settings}"
        );
        assert!(
            settings.contains("6 % of the 4294967296 bytes"),
            "{settings}"
        );
    }
}
