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
//! then holds. It writes both into [`SETTINGS`], under `/run`, which
//! `systemd-sysctl` applies after the image's own least size, and the SYN
//! proxy's thresholds of the table in force into [`HANDSHAKES`], which the
//! ruleset includes: of the table it sized, or -- where it sized none -- of
//! the least, for the limits the image names in [`LEAST_HANDSHAKES`]
//! ([`asked`]). Nothing of the image's is written: a start writes this
//! start's numbers under `/run` alone (STD-STRUCT-27, decision 0094), each
//! file whole or not at all ([`atomos_syscall_process::replacement`]). The
//! claims `firewall:connection_table` and `firewall:handshake_thresholds`
//! work both out the same way on the machine, and a test holds these
//! numbers to `atomos_config::filtering`'s.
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
//! the memory, its command line's tree ([`command_line`]), by which it
//! answers `--help` and `--version` and refuses any other word, and how it
//! says why not.

#![forbid(unsafe_code)]

pub mod command_line;

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use atomos_hardware::memory::{Share, Unshared};
use atomos_journal::message::connection_table::CONNECTION_TABLE_LEAST;
use atomos_journal::{Journal, Priority};
use atomos_syscall_process::replacement;

/// Where the image carries the table's share of the memory: a line of
/// comment or a number from 1 to 100, the one number the file holds.
pub const SHARE: &str = "/etc/atomos/connection-share";

/// Where the size this start worked out is written for `systemd-sysctl`:
/// in `/run/sysctl.d`, read beside `/etc/sysctl.d`, and named after the
/// image's own `80-atomos-connections.conf`, which holds the least size --
/// so that the size written here is the one the kernel is given, and the
/// least where nothing is (sysctl.d(5): of two files that set one key, the
/// later name's).
pub const SETTINGS: &str = "/run/sysctl.d/81-atomos-connection-table.conf";

/// Where the image carries the SYN proxy's thresholds for the least table:
/// for each port it answers a limit, and the variable the port's rule names
/// it by, `define <name> = ` -- what the program reads the ports' names
/// from, and never writes.
pub const LEAST_HANDSHAKES: &str = "/etc/atomos/handshakes.nft";

/// Where the thresholds of the table in force are written at every start,
/// which the ruleset includes ([`handshakes`]): those of the table sized,
/// or the least's where none was.
pub const HANDSHAKES: &str = "/run/atomos-connection-table/handshakes.nft";

/// What the ruleset includes after [`LEAST_HANDSHAKES`]: every `.nft` file
/// of [`HANDSHAKES`]' directory, a wildcard that nftables takes as nothing
/// where no file matches (measured with Debian's nft 1.1.3, block
/// startwritesinrun) -- so that the ruleset loads with the least table's
/// thresholds where the start wrote none, and with the sized table's where
/// it did. The file is written whole or not at all, by a name of the
/// replacement's own that no `*.nft` matches, so that no half of it is
/// ever read.
pub const SIZED_HANDSHAKES: &str = "/run/atomos-connection-table/*.nft";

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

/// [`HANDSHAKES`]' text for a table of `entries`, of the ports the image
/// names in `least` ([`LEAST_HANDSHAKES`]) by their variables: for each, a
/// limit of the port's name at the threshold of all of them, and the
/// variable redefined to name it -- so that the ruleset, which includes
/// this file after the image's, takes these limits and not the least
/// table's.
#[must_use]
pub fn handshakes(entries: u64, least: &str) -> String {
    let names: Vec<&str> = least
        .lines()
        .filter_map(|line| Some(line.strip_prefix("define ")?.split_once(" = ")?.0))
        .collect();
    let rate = threshold(entries, names.len());
    let mut out = format!(
        "# Written by atomos-connection-table at this start. Do not edit.\n\
         # The SYN proxy's thresholds, of a table of {entries} entries: a flood below\n\
         # every one of them holds at most a {FLOOD_SHARE}th of it (measurement 0097).\n"
    );
    for name in names {
        let _ = write!(
            out,
            "limit {name} {{\n\trate over {rate}/second\n}}\nredefine {name} = \"{name}\"\n"
        );
    }
    out
}

impl Table {
    /// The buckets the entries are spread over: as many, rounded up to a
    /// whole page of bucket heads, as the kernel rounds them.
    #[must_use]
    pub const fn buckets(&self) -> u64 {
        self.entries.div_ceil(BUCKETS_PER_PAGE) * BUCKETS_PER_PAGE
    }

    /// [`SETTINGS`]' text: its two parameters in the order of their keys,
    /// as the image's own file of the least table has them, which the
    /// build writes by the kernel parameters' one rendering
    /// (`atomos_composition`'s, decision 0275) -- one form for both files.
    #[must_use]
    pub fn settings(&self) -> String {
        format!(
            "# Written by atomos-connection-table at this start. Do not edit.\n\
             # The connection table holds {} entries, {} % of the {} bytes of\n\
             # memory at {ENTRY} bytes an entry: the share is the image's\n\
             # (measurement 0097), the memory this machine's. The buckets are\n\
             # as many, rounded up to a whole page of them, as the kernel\n\
             # allocates them.\n\
             net.netfilter.nf_conntrack_buckets = {}\n\
             net.netfilter.nf_conntrack_max = {}\n",
            self.entries,
            self.share,
            self.memory,
            self.buckets(),
            self.entries
        )
    }
}

/// Where the program reads the share and the limits' names and writes the
/// size and the thresholds: [`SHARE`], [`LEAST_HANDSHAKES`], [`SETTINGS`]
/// and [`HANDSHAKES`] on a machine.
#[derive(Debug, Clone)]
pub struct Places {
    /// [`SHARE`].
    pub share: PathBuf,
    /// [`LEAST_HANDSHAKES`].
    pub least_handshakes: PathBuf,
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
            least_handshakes: PathBuf::from(LEAST_HANDSHAKES),
            settings: PathBuf::from(SETTINGS),
            handshakes: PathBuf::from(HANDSHAKES),
        }
    }
}

atomos_error::error! {
    /// Why the table was not sized: the machine keeps the least size the image
    /// holds, and the thresholds of the least table where they were written.
    #[derive(Debug)]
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
}

/// What [`asked`] did: the table, and whether the thresholds were written
/// -- on a machine whose image proxies no port, there are none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sized {
    /// The table.
    pub table: Table,
    /// Whether the image names limits, and [`HANDSHAKES`] was written.
    pub thresholds: bool,
}

/// `text` as the whole content of the file at `path`: written beside it and
/// given its name ([`replacement::replace`]), so that a reader -- and the
/// start after a crash -- meets the old content or the new, whole, or no
/// file at all, never one cut short (CONTRIBUTING.md 5d rule 52).
fn written(path: &Path, text: &str) -> Result<(), Unsized> {
    replacement::replace(
        path,
        replacement::Attributes::mode(0o644),
        replacement::Existing::Replaced,
        |mut file| file.write_all(text.as_bytes()),
    )
    .map_err(|source| Unsized::Unwritten {
        path: path.to_owned(),
        source,
    })
}

/// The share the image carries at `places`.
fn shared(places: &Places) -> Result<Share, Unsized> {
    let text = std::fs::read_to_string(&places.share).map_err(|source| Unsized::Unread {
        path: places.share.clone(),
        source,
    })?;
    Share::read(&text).map_err(|source| Unsized::Unshared {
        path: places.share.clone(),
        source,
    })
}

/// The SYN proxy's thresholds of a table of `entries` written to
/// [`HANDSHAKES`] at `places`, for the limits the image names: whether it
/// names any -- one that proxies no port carries no file of them.
fn thresholds(places: &Places, entries: u64) -> Result<bool, Unsized> {
    match std::fs::read_to_string(&places.least_handshakes) {
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(Unsized::Unread {
            path: places.least_handshakes.clone(),
            source,
        }),
        Ok(least) => {
            written(&places.handshakes, &handshakes(entries, &least))?;
            Ok(true)
        }
    }
}

atomos_error::error! {
    /// Why the program sized nothing: the kernel did not say the memory, or
    /// the table was not sized.
    #[derive(Debug)]
    pub enum Unasked {
        /// The kernel did not say how much memory the machine has.
        #[error("the memory is not known")]
        Memory(#[source] atomos_syscall_process::Errno),
        /// The table was not sized.
        #[error(transparent)]
        Unsized(#[from] Unsized),
        /// The table was not sized, nor its thresholds written: each a fault
        /// of its own, both said -- why the table was not, as said, and the
        /// thresholds' cause below it.
        #[error("{sized}; and the SYN proxy's thresholds were not written")]
        Neither {
            /// Why the table was not sized, as said.
            sized: String,
            /// Why the thresholds were not written.
            #[source]
            thresholds: Unsized,
        },
    }
}

/// What the program does once its command line asked nothing
/// ([`command_line`]): the table sized at `places` for the `memory` the
/// machine has -- on a machine, what `sysinfo(2)` says, as the unit's
/// `ProcSubset=pid` shows it no `/proc/meminfo`
/// ([`atomos_syscall::system::total_memory`]).
///
/// The size first, where it was worked out; then the thresholds of the
/// table in force: of the table sized where its size was written, or of
/// the least, which the image's settings hold, where the share or the
/// memory is not known or the size could not be written -- so that the
/// ruleset finds the limits it names, at the rate of the table the kernel
/// is given, whether the table was sized or not. The unit that runs this
/// writes those two files and nothing else, in directories of its own
/// under `/run`.
///
/// # Errors
///
/// [`Unasked`]: the memory not known, or [`Unsized`] -- and, where neither
/// the table was sized nor the thresholds written, [`Unasked::Neither`],
/// which says both.
pub fn asked(
    places: &Places,
    memory: fn() -> Result<u64, atomos_syscall_process::Errno>,
) -> Result<Sized, Unasked> {
    let sized = shared(places).map_err(Unasked::from).and_then(|share| {
        let table = table(share, memory().map_err(Unasked::Memory)?);
        written(&places.settings, &table.settings())?;
        Ok(table)
    });
    let thresholds = thresholds(places, sized.as_ref().map_or(LEAST, |table| table.entries));
    match (sized, thresholds) {
        (Ok(table), Ok(thresholds)) => Ok(Sized { table, thresholds }),
        (Err(sized), Ok(_)) => Err(sized),
        (Ok(_), Err(thresholds)) => Err(thresholds.into()),
        (Err(sized), Err(thresholds)) => Err(Unasked::Neither {
            sized: atomos_error::said(&sized),
            thresholds,
        }),
    }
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
        BUCKETS_PER_PAGE, LEAST, MOST, Places, Sized, Table, Unasked, Unsized, asked, handshakes,
        table, threshold, told,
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
    fn the_thresholds_are_written_for_the_table_each_port_at_its_share() {
        let image = "# Written by atomos: the SYN proxy's thresholds.\n\
                     limit handshakes.fibre.tcp22.least {\n\trate over 34/second\n}\n\
                     define handshakes.fibre.tcp22 = \"handshakes.fibre.tcp22.least\"\n\
                     limit handshakes.lte.tcp22.least {\n\trate over 34/second\n}\n\
                     define handshakes.lte.tcp22 = \"handshakes.lte.tcp22.least\"\n";
        let four = table(share("6"), 4 * GIB);
        // 671,088 entries, a sixteenth over 120 s over two ports.
        assert_eq!(threshold(four.entries, 2), 174);
        let written = handshakes(four.entries, image);
        assert!(
            written.ends_with(
                "limit handshakes.fibre.tcp22 {\n\trate over 174/second\n}\n\
                 redefine handshakes.fibre.tcp22 = \"handshakes.fibre.tcp22\"\n\
                 limit handshakes.lte.tcp22 {\n\trate over 174/second\n}\n\
                 redefine handshakes.lte.tcp22 = \"handshakes.lte.tcp22\"\n"
            ),
            "{written}"
        );
        assert!(written.contains("a table of 671088 entries"), "{written}");
        // The ports are the image's alone: the start's own file defines
        // none.
        assert!(!handshakes(four.entries, &written).contains("limit "));
        // None named, none written; and never less than one a second.
        assert!(!handshakes(four.entries, "").contains("limit "));
        assert_eq!(threshold(0, 0), 1);
    }

    #[test]
    fn the_settings_say_the_size_and_the_buckets_and_where_they_came_from() {
        let settings = table(share("6"), 4 * GIB).settings();
        assert!(
            settings.ends_with(
                "net.netfilter.nf_conntrack_buckets = 671232\n\
                 net.netfilter.nf_conntrack_max = 671088\n"
            ),
            "{settings}"
        );
        assert!(
            settings.contains("6 % of the 4294967296 bytes"),
            "{settings}"
        );
    }

    /// [`Places`] in `at` -- the image's files in `etc`, this start's in
    /// `run`, as under `/run` each in a directory of its own -- the share
    /// `share` written where it is given, and the image's limits `least`.
    fn places(at: &std::path::Path, share: Option<&str>, least: &str) -> Places {
        let places = Places {
            share: at.join("etc/connection-share"),
            least_handshakes: at.join("etc/handshakes.nft"),
            settings: at.join("run/sysctl.d/81-atomos-connection-table.conf"),
            handshakes: at.join("run/atomos-connection-table/handshakes.nft"),
        };
        for file in [&places.share, &places.settings, &places.handshakes] {
            std::fs::create_dir_all(file.parent().expect("a directory")).expect("made");
        }
        if let Some(share) = share {
            std::fs::write(&places.share, share).expect("written");
        }
        std::fs::write(&places.least_handshakes, least).expect("written");
        places
    }

    /// The image's limits of one proxied port, at the least table's rate.
    const LEAST_LIMITS: &str = "limit handshakes.fibre.tcp22.least {\n\trate over 68/second\n}\n\
                                define handshakes.fibre.tcp22 = \"handshakes.fibre.tcp22.least\"\n";

    /// What the program writes of [`LEAST_LIMITS`] for a table whose
    /// threshold is `rate`.
    fn sized_limits(rate: u64) -> String {
        format!(
            "limit handshakes.fibre.tcp22 {{\n\trate over {rate}/second\n}}\n\
             redefine handshakes.fibre.tcp22 = \"handshakes.fibre.tcp22\"\n"
        )
    }

    /// A machine of 4 GiB, as `sysinfo(2)` would say it.
    const FOUR_GIBIBYTES: fn() -> Result<u64, atomos_syscall_process::Errno> = || Ok(4 * GIB);

    fn read(path: &std::path::Path) -> String {
        std::fs::read_to_string(path).expect("read")
    }

    /// Requirement: a start writes the size it worked out and the
    /// thresholds of that table under `/run`, and nothing of the image's
    /// (STD-STRUCT-27). Technique: equivalence partitioning -- an image
    /// that proxies a port, and one that proxies none. Oracle: the files
    /// written, and the image's files as they were.
    #[test]
    fn a_machine_s_table_is_sized_under_run_with_its_thresholds_where_the_image_names_limits() {
        let at = tempfile::tempdir().expect("a directory");
        let both = places(at.path(), Some("# share\n6\n"), LEAST_LIMITS);
        let done = asked(&both, FOUR_GIBIBYTES).expect("sized");
        assert_eq!(
            done,
            Sized {
                table: table(share("6"), 4 * GIB),
                thresholds: true,
            }
        );
        let settings = read(&both.settings);
        assert!(
            settings.contains("nf_conntrack_max = 671088\n"),
            "{settings}"
        );
        let thresholds = read(&both.handshakes);
        assert!(thresholds.ends_with(&sized_limits(349)), "{thresholds}");
        // The image's limits as the build wrote them.
        assert_eq!(read(&both.least_handshakes), LEAST_LIMITS);
        // Without limits in the image: the size alone, and no thresholds.
        std::fs::remove_file(&both.least_handshakes).expect("removed");
        std::fs::remove_file(&both.handshakes).expect("removed");
        assert!(!asked(&both, FOUR_GIBIBYTES).expect("sized").thresholds);
        assert!(!both.handshakes.exists());
    }

    /// Requirement: each file is replaced whole, never written over in
    /// place -- what a reader opened before meets the old content whole,
    /// and the name the new (CONTRIBUTING.md 5d rule 52, REQ-FILE-1).
    /// Technique: a reader holding each file open across a start. Oracle:
    /// what the reader's descriptor reads; truncating and writing in place,
    /// as `std::fs::write` does, would hand it the new content or none.
    #[test]
    fn a_start_replaces_each_file_whole_and_a_reader_of_the_last_keeps_it_whole() {
        use std::io::Read as _;
        let at = tempfile::tempdir().expect("a directory");
        let places = places(at.path(), Some("6\n"), LEAST_LIMITS);
        asked(&places, FOUR_GIBIBYTES).expect("sized");
        let before = [read(&places.settings), read(&places.handshakes)];
        let mut held = [
            std::fs::File::open(&places.settings).expect("opened"),
            std::fs::File::open(&places.handshakes).expect("opened"),
        ];
        std::fs::write(&places.share, "12\n").expect("written");
        asked(&places, FOUR_GIBIBYTES).expect("sized");
        for ((file, before), path) in held
            .iter_mut()
            .zip(&before)
            .zip([&places.settings, &places.handshakes])
        {
            let mut kept = String::new();
            file.read_to_string(&mut kept).expect("read");
            assert_eq!(&kept, before);
            assert_ne!(&read(path), before, "{}", path.display());
        }
    }

    /// Requirement: a table that cannot be sized leaves the least size the
    /// image holds, and the ruleset the thresholds of the least table, so
    /// that it loads; each reason said by its file. Technique: equivalence
    /// partitioning -- no share, no share in the file, no memory known.
    /// Oracle: the least table's threshold, 68 a second for one port.
    #[test]
    fn a_table_that_cannot_be_sized_leaves_the_least_and_its_thresholds_and_says_why() {
        let at = tempfile::tempdir().expect("a directory");
        let none = places(at.path(), None, LEAST_LIMITS);
        let said = atomos_error::said(&asked(&none, FOUR_GIBIBYTES).expect_err("no share"));
        assert!(
            said.starts_with(&format!("{} could not be read: ", none.share.display())),
            "{said}"
        );
        let least = |places: &Places| {
            let written = read(&places.handshakes);
            assert!(written.ends_with(&sized_limits(68)), "{written}");
            assert!(written.contains(&format!("a table of {LEAST} entries")));
            assert!(!places.settings.exists());
            std::fs::remove_file(&places.handshakes).expect("removed");
        };
        least(&none);
        // A share that is none.
        std::fs::write(&none.share, "half\n").expect("written");
        assert_eq!(
            atomos_error::said(&asked(&none, FOUR_GIBIBYTES).expect_err("no share")),
            format!(
                "{} holds no share: a share is a whole number from 1 to 100 alone, not \"half\"",
                none.share.display()
            )
        );
        least(&none);
        // The memory not known.
        std::fs::write(&none.share, "6\n").expect("written");
        assert!(matches!(
            asked(&none, || Err(atomos_syscall_process::Errno::RANGE)),
            Err(Unasked::Memory(_))
        ));
        least(&none);
    }

    /// Requirement: a file the program cannot read or write is said by its
    /// name, and the thresholds are always those of the table the kernel is
    /// given -- the least's where the size could not be written. Technique:
    /// error guessing -- a directory where each file is. Oracle: the error,
    /// and the files left: the least table's threshold, 68 a second for one
    /// port.
    #[test]
    fn a_file_that_cannot_be_read_or_written_is_said_by_its_name() {
        let at = tempfile::tempdir().expect("a directory");
        let places = places(at.path(), Some("6\n"), LEAST_LIMITS);
        let said = |places: &Places| {
            atomos_error::said(&asked(places, FOUR_GIBIBYTES).expect_err("refused"))
        };
        // Settings that cannot be written: a directory in their place, and
        // the least table's thresholds beside the least size.
        std::fs::create_dir(&places.settings).expect("made");
        assert!(matches!(
            asked(&places, FOUR_GIBIBYTES),
            Err(Unasked::Unsized(Unsized::Unwritten { .. }))
        ));
        assert!(said(&places).starts_with(&format!(
            "{} could not be written: ",
            places.settings.display()
        )));
        let least = read(&places.handshakes);
        assert!(least.ends_with(&sized_limits(68)), "{least}");
        std::fs::remove_dir(&places.settings).expect("removed");
        std::fs::remove_file(&places.handshakes).expect("removed");
        // Thresholds that cannot be written: a directory in their place,
        // said after the size was written.
        std::fs::create_dir(&places.handshakes).expect("made");
        assert!(
            said(&places).starts_with(&format!(
                "{} could not be written: ",
                places.handshakes.display()
            )),
            "{}",
            said(&places)
        );
        assert!(read(&places.settings).contains("nf_conntrack_max = 671088\n"));
        std::fs::remove_dir(&places.handshakes).expect("removed");
        // The image's limits that cannot be read.
        std::fs::remove_file(&places.least_handshakes).expect("removed");
        std::fs::create_dir(&places.least_handshakes).expect("made");
        assert!(said(&places).starts_with(&format!(
            "{} could not be read: ",
            places.least_handshakes.display()
        )));
    }

    /// Requirement: where the table is not sized and its thresholds are not
    /// written either, both faults are said -- neither hides the other.
    /// Technique: error guessing -- no share, and a directory where the
    /// thresholds go. Oracle: the error, said whole.
    #[test]
    fn a_table_not_sized_and_thresholds_not_written_are_both_said() {
        let at = tempfile::tempdir().expect("a directory");
        let places = places(at.path(), None, LEAST_LIMITS);
        std::fs::create_dir(&places.handshakes).expect("made");
        let error = asked(&places, FOUR_GIBIBYTES).expect_err("neither");
        let said = atomos_error::said(&error);
        assert!(matches!(error, Unasked::Neither { .. }), "{said}");
        assert!(
            said.starts_with(&format!("{} could not be read: ", places.share.display())),
            "{said}"
        );
        assert!(
            said.contains(&format!(
                "; and the SYN proxy's thresholds were not written: {} could not be written: ",
                places.handshakes.display()
            )),
            "{said}"
        );
    }

    /// Verifies: REQ-FIREWALL-55. Technique: partition -- the table sized
    /// with thresholds and without, and the memory unknown. Oracle:
    /// specification (the line on standard output and 0, or why not at the
    /// journal's error level and 1, the least table kept).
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
            told(
                &Err(Unasked::Memory(atomos_syscall_process::Errno::RANGE)),
                &mut journal
            ),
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
        assert!(
            said.text.contains("as the memory is not known: "),
            "{}",
            said.text
        );
        assert_eq!(journal.said(), ["connection-table-least"]);
    }

    /// Verifies: REQ-FIREWALL-55. Technique: partition -- the memory
    /// counted, the memory unknown, the share unread. Oracle: specification
    /// (`sysinfo(2)` read the same way, and the files written).
    #[test]
    fn it_sizes_the_table_of_the_memory_and_says_why_not_where_it_cannot() {
        let directory = tempfile::tempdir().expect("a directory");
        let places = Places {
            share: directory.path().join("share"),
            least_handshakes: directory.path().join("least"),
            settings: directory.path().join("settings"),
            handshakes: directory.path().join("handshakes"),
        };
        std::fs::write(&places.share, "6\n").expect("written");
        let memory = atomos_syscall::system::total_memory;
        let machine = memory().expect("the kernel counts the memory");
        assert!(machine > 0);
        let done = asked(&places, memory).expect("sized");
        assert_eq!(done.table.memory, machine);
        assert_eq!(done.table.share, 6);
        assert!(!done.thresholds);
        assert_eq!(
            std::fs::read_to_string(&places.settings).expect("read"),
            done.table.settings()
        );
        let said = |asked: Result<Sized, Unasked>| atomos_error::said(&asked.expect_err("none"));
        assert!(
            said(asked(&places, || Err(atomos_syscall_process::Errno::RANGE)))
                .starts_with("the memory is not known: "),
        );
        std::fs::remove_file(&places.share).expect("removed");
        assert!(
            said(asked(&places, memory))
                .starts_with(&format!("{} could not be read: ", places.share.display()))
        );
    }
}
