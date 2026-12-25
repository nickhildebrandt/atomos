// SPDX-License-Identifier: Apache-2.0

//! How many connections the kernel's table tracks on a machine that carries
//! other machines' connections, and the SYN proxy's thresholds of that
//! table (measurement 0097): the one place both are worked out, by the
//! unit that sizes the table at every start -- this crate's program -- and
//! by whatever loads the ruleset.
//!
//! The build carries the share of the memory the table may take were every
//! entry used, at [`SHARE`]; how much memory that is, only the machine
//! knows. So the program works the size out of the memory the kernel says
//! the machine has (`atomos_hardware::memory`): the share of the memory in
//! bytes, divided by what one entry takes, [`ENTRY`] bytes -- never below
//! [`LEAST`], the size every client's ceiling is a sixteenth of, nor above
//! [`MOST`]. Any size will do as `nf_conntrack_max`: the kernel spreads
//! entries over its buckets by `reciprocal_scale`, not by masking bits. The
//! buckets are as many, rounded up to a whole page of bucket heads,
//! [`BUCKETS_PER_PAGE`], which is what the kernel allocates whatever it is
//! asked (`nf_ct_alloc_hashtable`), so that the file says what the kernel
//! then holds. It writes both into [`SETTINGS`], which `systemd-sysctl`
//! applies, and the SYN proxy's thresholds again for the table it sizes
//! into [`HANDSHAKES`], which the ruleset includes -- each a file of the
//! image's, written for the least table by the build, in place
//! ([`sized`]). The claims `firewall:connection_table` and
//! `firewall:handshake_thresholds` work both out the same way on the
//! machine, and a test holds these numbers to `atomos_config::filtering`'s.
//!
//! ## Why it is a crate of its own
//!
//! It was `atomos-init`'s, which wrote both before systemd started: nothing
//! of it has to come before the real init, and PID 1 does only what must
//! (docs/boot/atomos-init.md). The arithmetic is a leaf the sizing unit's
//! program and the ruleset's loader both reach (roadmap M21.19, whose
//! loader writes the thresholds into its one batch by the same functions),
//! and neither owns the other. It depends on nothing of this project but
//! the memory's share and the program's own needs: the kernel's count of
//! the memory, what it says to `--version`, and how it says why not.

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use atomos_hardware::memory::{Share, Unshared};
use atomos_journal::message::connection_table::CONNECTION_TABLE_LEAST;
use atomos_journal::{Journal, Priority};

/// Where the image carries the table's share of the memory: a line of
/// comment or a number from 1 to 100, the one number the file holds.
pub const SHARE: &str = "/etc/atomos/connection-share";

/// Where the size is written for `systemd-sysctl`: after the image's own
/// `80-atomos-connections.conf`, which says nothing of the size where the
/// image carries a share, and written by the build for the least table.
pub const SETTINGS: &str = "/etc/sysctl.d/81-atomos-connection-table.conf";

/// Where the image carries the SYN proxy's thresholds: a named limit for
/// each port it answers, `limit <name> {`, which the ruleset includes --
/// written by the build for the least table, and by the program again at
/// every start for the table it sizes ([`Table::handshakes`]).
pub const HANDSHAKES: &str = "/etc/atomos/handshakes.nft";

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

/// The table's size, of the share the image carries and the `memory` the
/// machine has, in bytes: the share's bytes over an entry's, held between
/// [`LEAST`] and [`MOST`].
#[must_use]
pub fn table(share: Share, memory: u64) -> Table {
    Table {
        share: share.percent(),
        memory,
        entries: (share.of(memory) / ENTRY).clamp(LEAST, MOST),
    }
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
            "# Written by atomos-connection-table at this start. Do not edit.\n\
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
            "# Written by atomos-connection-table at this start. Do not edit.\n\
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

/// Where the program reads the share and writes the size and the
/// thresholds: [`SHARE`], [`SETTINGS`] and [`HANDSHAKES`] on a machine.
#[derive(Debug, Clone)]
pub struct Places {
    /// [`SHARE`].
    pub share: PathBuf,
    /// [`SETTINGS`].
    pub settings: PathBuf,
    /// [`HANDSHAKES`].
    pub handshakes: PathBuf,
}

impl Places {
    /// The machine this runs on.
    #[must_use]
    pub fn this() -> Self {
        Self {
            share: PathBuf::from(SHARE),
            settings: PathBuf::from(SETTINGS),
            handshakes: PathBuf::from(HANDSHAKES),
        }
    }
}

/// Why the table was not sized: the machine keeps the size and the
/// thresholds the build wrote, those of the least table.
#[derive(Debug, thiserror::Error)]
pub enum Unsized {
    /// A file that could not be read.
    #[error("{} could not be read", path.display())]
    Unread {
        /// The file.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
    /// The share file holds no share.
    #[error("{} holds no share", path.display())]
    Unshared {
        /// The file.
        path: PathBuf,
        /// What it holds instead.
        #[source]
        source: Unshared,
    },
    /// A file that could not be written.
    #[error("{} could not be written", path.display())]
    Unwritten {
        /// The file.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
}

/// What [`sized`] did: the table, and whether the thresholds were written
/// -- on a machine whose image proxies no port, there are none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sized {
    /// The table.
    pub table: Table,
    /// Whether [`HANDSHAKES`] was there and was written again.
    pub thresholds: bool,
}

/// The table sized at `places` for a machine of `memory` bytes: the share
/// read, the size written to [`SETTINGS`] and the thresholds to
/// [`HANDSHAKES`] where the image carries them, each in place -- the unit
/// that runs this may write those two files and nothing else beside them.
///
/// # Errors
///
/// [`Unsized`]: the share unread or no share, or a file unwritten.
pub fn sized(places: &Places, memory: u64) -> Result<Sized, Unsized> {
    let read = |path: &Path| {
        std::fs::read_to_string(path).map_err(|source| Unsized::Unread {
            path: path.to_owned(),
            source,
        })
    };
    let written = |path: &Path, text: String| {
        std::fs::write(path, text).map_err(|source| Unsized::Unwritten {
            path: path.to_owned(),
            source,
        })
    };
    let share = Share::read(&read(&places.share)?).map_err(|source| Unsized::Unshared {
        path: places.share.clone(),
        source,
    })?;
    let table = table(share, memory);
    written(&places.settings, table.settings())?;
    // The SYN proxy's thresholds, where the image proxies a port: of this
    // table rather than the least the build wrote them for.
    let thresholds = match std::fs::read_to_string(&places.handshakes) {
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => false,
        image => {
            let image = image.map_err(|source| Unsized::Unread {
                path: places.handshakes.clone(),
                source,
            })?;
            written(&places.handshakes, table.handshakes(&image))?;
            true
        }
    };
    Ok(Sized { table, thresholds })
}

/// Why the program sized nothing: it was asked something, the kernel did
/// not say the memory, or the table was not sized.
#[derive(Debug, thiserror::Error)]
pub enum Unasked {
    /// It was given arguments, and takes none.
    #[error("it takes no arguments, and was given {0:?}")]
    Argued(Vec<String>),
    /// The kernel did not say how much memory the machine has.
    #[error("the memory is not known")]
    Memory(#[source] atomos_syscall_process::Errno),
    /// The table was not sized.
    #[error(transparent)]
    Unsized(#[from] Unsized),
}

/// What the program does asked `arguments`: none, the table sized at
/// `places` for the `memory` the machine has -- on a machine, what
/// `sysinfo(2)` says, as the unit's `ProcSubset=pid` shows it no
/// `/proc/meminfo` ([`atomos_syscall::system::total_memory`]); any,
/// nothing.
///
/// # Errors
///
/// [`Unasked`]: an argument, the memory not known, or [`Unsized`].
pub fn asked(
    arguments: &[String],
    places: &Places,
    memory: fn() -> Result<u64, atomos_syscall_process::Errno>,
) -> Result<Sized, Unasked> {
    if !arguments.is_empty() {
        return Err(Unasked::Argued(arguments.to_vec()));
    }
    Ok(sized(places, memory().map_err(Unasked::Memory)?)?)
}

/// What the program says of what was `sized`, and how it exits: the line on
/// its standard output and 0, or why not in `journal`, at the error level as
/// [`CONNECTION_TABLE_LEAST`], and 1 -- the machine then keeps the least
/// table, which the claim `firewall:connection_table` finds.
#[must_use]
pub fn told(sized: &Result<Sized, Unasked>, journal: &mut dyn Journal) -> (String, i32) {
    match sized {
        Ok(Sized { table, thresholds }) => (
            format!(
                "the connection table holds {} entries in {} buckets, {} % of the {} bytes of \
                 memory{}\n",
                table.entries,
                table.buckets(),
                table.share,
                table.memory,
                if *thresholds {
                    ", and the SYN proxy's thresholds are its"
                } else {
                    ""
                }
            ),
            0,
        ),
        Err(why) => {
            journal.say(
                Priority::Error,
                &CONNECTION_TABLE_LEAST,
                format_args!(
                    "the connection table keeps the least size, {LEAST} entries, as {}",
                    atomos_error::said(why)
                ),
            );
            (String::new(), 1)
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_hardware::memory::Share;
    use atomos_journal::Priority;
    use atomos_journal::message::connection_table::CONNECTION_TABLE_LEAST;

    use super::{
        BUCKETS_PER_PAGE, LEAST, MOST, Places, Sized, Table, Unasked, Unsized, asked, sized, table,
        told,
    };

    const GIB: u64 = 1 << 30;

    /// The share `percent` the image carries.
    fn share(percent: &str) -> Share {
        Share::read(percent).expect("a share")
    }

    #[test]
    fn a_router_of_four_gibibytes_tracks_two_thirds_of_a_million_connections() {
        // 4 GiB, 6 %: 257,698,037 bytes, 671,088 entries of 384 -- no
        // rounding, so 6 % is what it is on every machine.
        assert_eq!(
            table(share("6"), 4 * GIB),
            Table {
                share: 6,
                memory: 4 * GIB,
                entries: 671_088,
            }
        );
        // 3 GiB, 503,316 -- where a power of two would have halved it;
        // 8 GiB, 1,342,177.
        assert_eq!(table(share("6"), 3 * GIB).entries, 503_316);
        assert_eq!(table(share("6"), 8 * GIB).entries, 1_342_177);
    }

    #[test]
    fn a_small_machine_keeps_the_least_and_a_large_one_the_most() {
        // Boundaries: 1 GiB, 167,772 entries, above the least; 512 MiB and
        // 256 MiB below it, and no memory at all, held at it; 256 GiB above
        // the most, held at it.
        assert_eq!(table(share("6"), GIB).entries, 167_772);
        for memory in [GIB / 2, GIB / 4, 0] {
            assert_eq!(table(share("6"), memory).entries, LEAST, "{memory}");
        }
        assert_eq!(table(share("6"), 256 * GIB).entries, MOST);
        assert_eq!(table(share("100"), u64::MAX).entries, MOST);
    }

    #[test]
    fn the_buckets_are_the_entries_rounded_up_to_a_whole_page_of_them() {
        // 4 GiB: 671,088 entries, 1,310.7 pages of heads -- 1,311 pages,
        // 671,232 buckets, the kernel's own rounding.
        let four = table(share("6"), 4 * GIB);
        assert_eq!(four.buckets(), 671_232);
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

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Whatever the memory and the share, the size lies between the
        /// least and the most, and the buckets are its whole pages: never
        /// fewer than the entries, nor a page more.
        #[test]
        fn every_table_lies_between_the_least_and_the_most_in_whole_pages(
            memory: u64,
            percent in 1u8..=100,
        ) {
            let table = table(share(&percent.to_string()), memory);
            proptest::prop_assert!((LEAST..=MOST).contains(&table.entries));
            proptest::prop_assert_eq!(table.buckets() % BUCKETS_PER_PAGE, 0);
            proptest::prop_assert!(table.buckets() >= table.entries);
            proptest::prop_assert!(table.buckets() - table.entries < BUCKETS_PER_PAGE);
        }
    }

    #[test]
    fn the_thresholds_are_written_again_for_the_table_each_port_at_its_share() {
        let image = "# Written by atomos: the SYN proxy's thresholds.\n\
                     limit handshakes.fibre.tcp22 {\n\trate over 34/second\n}\n\
                     limit handshakes.lte.tcp22 {\n\trate over 34/second\n}\n";
        let four = table(share("6"), 4 * GIB);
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
        let settings = table(share("6"), 4 * GIB).settings();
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

    /// [`Places`] in `at`, the share `share` written there where it is
    /// given, and the image's thresholds where they are.
    fn places(at: &std::path::Path, share: Option<&str>, thresholds: Option<&str>) -> Places {
        let places = Places {
            share: at.join("connection-share"),
            settings: at.join("81-atomos-connection-table.conf"),
            handshakes: at.join("handshakes.nft"),
        };
        std::fs::write(&places.settings, "least\n").expect("written");
        if let Some(share) = share {
            std::fs::write(&places.share, share).expect("written");
        }
        if let Some(thresholds) = thresholds {
            std::fs::write(&places.handshakes, thresholds).expect("written");
        }
        places
    }

    #[test]
    fn a_machine_s_table_is_sized_in_place_with_its_thresholds_where_the_image_has_them() {
        let at = tempfile::tempdir().expect("a directory");
        // With thresholds: both files written again, for 4 GiB.
        let both = places(
            at.path(),
            Some("# share\n6\n"),
            Some("limit handshakes.fibre.tcp22 {\n\trate over 68/second\n}\n"),
        );
        let done = sized(&both, 4 * GIB).expect("sized");
        assert_eq!(
            done,
            Sized {
                table: table(share("6"), 4 * GIB),
                thresholds: true,
            }
        );
        let settings = std::fs::read_to_string(&both.settings).expect("read");
        assert!(
            settings.contains("nf_conntrack_max = 671088\n"),
            "{settings}"
        );
        let thresholds = std::fs::read_to_string(&both.handshakes).expect("read");
        assert!(
            thresholds.ends_with("limit handshakes.fibre.tcp22 {\n\trate over 349/second\n}\n"),
            "{thresholds}"
        );
        // Without: the size alone.
        std::fs::remove_file(&both.handshakes).expect("removed");
        assert!(!sized(&both, 4 * GIB).expect("sized").thresholds);
        assert!(!both.handshakes.exists());
    }

    #[test]
    fn a_table_that_cannot_be_sized_says_which_file_and_why() {
        let at = tempfile::tempdir().expect("a directory");
        // No share: unread.
        let none = places(at.path(), None, None);
        let said = atomos_error::said(&sized(&none, GIB).expect_err("no share"));
        assert!(
            said.starts_with(&format!("{} could not be read: ", none.share.display())),
            "{said}"
        );
        // A share that is none.
        std::fs::write(&none.share, "half\n").expect("written");
        assert!(matches!(sized(&none, GIB), Err(Unsized::Unshared { .. })));
        assert_eq!(
            atomos_error::said(&sized(&none, GIB).expect_err("no share")),
            format!(
                "{} holds no share: a share is a whole number from 1 to 100 alone, not \"half\"",
                none.share.display()
            )
        );
        // Settings that cannot be written: a directory in their place.
        std::fs::write(&none.share, "6\n").expect("written");
        std::fs::remove_file(&none.settings).expect("removed");
        std::fs::create_dir(&none.settings).expect("made");
        let said = atomos_error::said(&sized(&none, GIB).expect_err("unwritten"));
        assert!(
            said.starts_with(&format!(
                "{} could not be written: ",
                none.settings.display()
            )),
            "{said}"
        );
        // Thresholds that cannot be read: a directory in their place.
        std::fs::remove_dir(&none.settings).expect("removed");
        std::fs::create_dir(&none.handshakes).expect("made");
        let said = atomos_error::said(&sized(&none, GIB).expect_err("unread"));
        assert!(
            said.starts_with(&format!(
                "{} could not be read: ",
                none.handshakes.display()
            )),
            "{said}"
        );
    }

    #[test]
    fn the_program_says_the_table_or_why_it_keeps_the_least() {
        let four = table(share("6"), 4 * GIB);
        let mut journal = atomos_journal::Recording::default();
        assert_eq!(
            told(
                &Ok(Sized {
                    table: four,
                    thresholds: true,
                }),
                &mut journal
            ),
            (
                "the connection table holds 671088 entries in 671232 buckets, 6 % of the \
                 4294967296 bytes of memory, and the SYN proxy's thresholds are its\n"
                    .to_owned(),
                0
            )
        );
        assert!(
            told(
                &Ok(Sized {
                    table: four,
                    thresholds: false,
                }),
                &mut journal
            )
            .0
            .ends_with("bytes of memory\n")
        );
        assert!(journal.entries.is_empty(), "{journal:?}");
        assert_eq!(
            told(&Err(Unasked::Argued(vec!["now".to_owned()])), &mut journal),
            (String::new(), 1)
        );
        // Said once, as the least table kept, at the error level, naming
        // the least size and why.
        let [said] = journal.of(&CONNECTION_TABLE_LEAST)[..] else {
            panic!("one entry: {journal:?}");
        };
        assert_eq!(said.priority, Priority::Error);
        assert!(
            said.text.contains(&format!("{LEAST} entries")),
            "{}",
            said.text
        );
        assert!(said.text.ends_with("was given [\"now\"]"), "{}", said.text);
        assert_eq!(journal.said(), ["connection-table-least"]);
    }

    /// Requirement: the program sizes the table only asked nothing, of the
    /// memory the kernel counts. Technique: equivalence partitioning --
    /// no argument, an argument, memory unknown. Oracle: `sysinfo(2)` read
    /// the same way, and the files written.
    #[test]
    fn asked_nothing_it_sizes_the_table_of_the_memory_and_asked_anything_it_says_why_not() {
        let directory = tempfile::tempdir().expect("a directory");
        let places = Places {
            share: directory.path().join("share"),
            settings: directory.path().join("settings"),
            handshakes: directory.path().join("handshakes"),
        };
        std::fs::write(&places.share, "6\n").expect("written");
        std::fs::write(&places.settings, "").expect("written");
        let memory = atomos_syscall::system::total_memory;
        let machine = memory().expect("the kernel counts the memory");
        assert!(machine > 0);
        let done = asked(&[], &places, memory).expect("sized");
        assert_eq!(done.table.memory, machine);
        assert_eq!(done.table.share, 6);
        assert!(!done.thresholds);
        assert_eq!(
            std::fs::read_to_string(&places.settings).expect("read"),
            done.table.settings()
        );
        let said = |asked: Result<Sized, Unasked>| atomos_error::said(&asked.expect_err("none"));
        assert_eq!(
            said(asked(&["now".to_owned()], &places, memory)),
            "it takes no arguments, and was given [\"now\"]"
        );
        assert!(
            said(asked(&[], &places, || Err(
                atomos_syscall_process::Errno::RANGE
            )))
            .starts_with("the memory is not known: "),
        );
        std::fs::remove_file(&places.share).expect("removed");
        assert!(
            said(asked(&[], &places, memory))
                .starts_with(&format!("{} could not be read: ", places.share.display()))
        );
    }
}
