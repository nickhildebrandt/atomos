// SPDX-License-Identifier: Apache-2.0

//! A version's boot count, as the name of its system entry carries it
//! (roadmap M8.32): the Boot Loader Specification's automatic boot
//! assessment, read and changed exactly as systemd-boot 257 and
//! `systemd-bless-boot` read and change it -- the ending of a name
//! systemd-boot renames written `.conf`, as its rename writes it
//! ([`Named::started`]).
//!
//! A counted entry is named `<stem>+<left>-<done>.conf`, `-<done>` left out
//! where nothing is done yet: the tries left before systemd-boot takes the
//! version for bad, and the starts it has counted. The name is a state, and
//! three parties move it, each by one transition of [`Count`]:
//!
//! | Transition | Who | From | To |
//! | --- | --- | --- | --- |
//! | written | an update puts a version in place ([`Count::new_version`]) | uncounted | `+3-0` |
//! | [`Count::started`], [`Named::started`] | systemd-boot, as it starts the entry | `+L-D` | `+(L-1)-(D+1)`, `L` no lower than nought |
//! | blessed | `systemd-bless-boot good`, once `boot-complete.target` is reached | `+L-D` | uncounted |
//! | [`Count::failed`] | `systemd-bless-boot bad`, which atomos never runs | `+L-D` | `+0-D`, `+0` where `D` is nought |
//!
//! Only a version's system entry is ever counted: atomos Setup's entry of
//! the same UKI is a file of its own whose name carries no `+`
//! (`atomos_<version>-setup.conf`), so starting Setup moves no count, and
//! a version on trial keeps every try a start of Setup would have taken.
//! The version a new one falls back to counts no boots: an update leaves
//! its name as it is, as systemd-boot starts the newer version by the
//! version its entry says (decision 0067 as amended 2026-12-24, roadmap
//! M9.84).
//!
//! systemd-boot reads a counter only as the last `+` of the name, decimal
//! numbers no greater than `INT_MAX` and nothing between them and the
//! ending; any other name counts nothing, and so does it here ([`read`]).

use std::fmt;

/// How many tries a new version starts with: three, as systemd-boot's boot
/// counting is set up for every version (decision 0061).
pub const TRIES: u32 = 3;

/// The most either number of a count is, as systemd-boot reads one:
/// C's `INT_MAX`, where it keeps them.
pub const MOST: u32 = i32::MAX.unsigned_abs();

/// What an entry's file name ends with, in any case.
pub const ENDING: &str = ".conf";

/// A version's boot count: the tries it has left, and the starts counted -- the
/// latter as written, since `+3` and `+3-0` are one count to systemd-boot
/// and two names on the ESP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Count {
    left: u32,
    done: Option<u32>,
}

impl Count {
    /// The count `left` and `done`, `done` as written -- nothing where the
    /// name leaves it out; nothing for a number above [`MOST`], which
    /// systemd-boot reads as no count.
    #[must_use]
    pub const fn new(left: u32, done: Option<u32>) -> Option<Self> {
        let done_fits = match done {
            Some(done) => done <= MOST,
            None => true,
        };
        if left <= MOST && done_fits {
            Some(Self { left, done })
        } else {
            None
        }
    }

    /// A new version's count, as an update puts its UKI in place: [`TRIES`]
    /// left and nought done, `+3-0`.
    #[must_use]
    pub const fn new_version() -> Self {
        Self::untried(TRIES)
    }

    /// `left` tries and none done, spelled as atomos writes such a count,
    /// its nought written: `+3-0`.
    const fn untried(left: u32) -> Self {
        Self {
            left,
            done: Some(0),
        }
    }

    /// The tries left.
    #[must_use]
    pub const fn left(self) -> u32 {
        self.left
    }

    /// The starts counted, nought where the name writes none.
    #[must_use]
    pub const fn done(self) -> u32 {
        match self.done {
            Some(done) => done,
            None => 0,
        }
    }

    /// Whether systemd-boot starts the file's entries as any other's: a try
    /// left. One with none is ranked after every entry that has.
    #[must_use]
    pub const fn has_a_try(self) -> bool {
        self.left > 0
    }

    /// Whether a start was counted since the count was written: the version
    /// is on trial, a boot of it not yet marked good.
    #[must_use]
    pub const fn on_trial(self) -> bool {
        self.done() > 0
    }

    /// The count systemd-boot 257 renames the file to as it starts one of
    /// its entries (`boot_entry_bump_counters`): one try fewer, never below
    /// nought, and one more done, never above [`MOST`] -- the done count
    /// written always.
    #[must_use]
    pub const fn started(self) -> Self {
        let done = self.done();
        Self {
            left: self.left.saturating_sub(1),
            done: Some(if done < MOST { done + 1 } else { MOST }),
        }
    }

    /// The count `systemd-bless-boot bad` renames the file to: no try left,
    /// the done count kept -- left out where it is nought.
    #[must_use]
    pub const fn failed(self) -> Self {
        let done = self.done();
        Self {
            left: 0,
            done: if done == 0 { None } else { Some(done) },
        }
    }
}

impl fmt::Display for Count {
    /// The count as a file name carries it: `+3-0`, `+1-2`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.done {
            Some(done) => write!(formatter, "+{}-{done}", self.left),
            None => write!(formatter, "+{}", self.left),
        }
    }
}

/// An entry's file name, its count read out of it: what systemd-boot
/// starts as the entry, the count apart.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Named {
    stem: String,
    count: Option<Count>,
    ending: String,
}

impl Named {
    /// What precedes the count, or the ending where there is none: the
    /// entry's name as systemd-boot gives it, the ending after it.
    #[must_use]
    pub fn stem(&self) -> &str {
        &self.stem
    }

    /// The count, where the name carries one.
    #[must_use]
    pub const fn count(&self) -> Option<Count> {
        self.count
    }

    /// The same file under `count`, or under no count -- blessed, as
    /// `systemd-bless-boot good` renames it.
    #[must_use]
    pub fn with(&self, count: Option<Count>) -> Self {
        Self {
            count,
            ..self.clone()
        }
    }

    /// The name systemd-boot 257 renames the file to as it starts the entry
    /// (`boot_entry_bump_counters`): its count [`Count::started`], and its
    /// ending `.conf`, as systemd-boot writes the name it renames to with
    /// the ending it looked for, whatever case the file had. Nothing
    /// for a name that counts nothing, which systemd-boot leaves as it is.
    #[must_use]
    pub fn started(&self) -> Option<Self> {
        Some(Self {
            stem: self.stem.clone(),
            count: Some(self.count?.started()),
            ending: ENDING.to_owned(),
        })
    }
}

impl fmt::Display for Named {
    /// The file's name: the stem, the count, the ending as it was read.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.stem)?;
        if let Some(count) = self.count {
            write!(formatter, "{count}")?;
        }
        formatter.write_str(&self.ending)
    }
}

/// Why a file name is no entry's.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A name that does not end in `.conf`, in any case: systemd-boot takes
    /// no other file under `loader/entries/` for an entry.
    #[error("{name:?} does not end in .conf, as an entry's name does")]
    NotAnEntry {
        /// The name.
        name: String,
    },
}

/// The file name `name` of an entry, its count read as systemd-boot 257
/// reads it (`boot_entry_parse_tries`): after the name's last `+`, a decimal
/// number of tries left, `-` and one of starts done where it is written,
/// each at least one digit and no greater than [`MOST`], and then the
/// ending and nothing else. A name whose last `+` is followed by anything
/// else counts nothing, its `+` part of its stem, as systemd-boot then
/// takes the whole name for the entry's.
///
/// # Errors
///
/// [`Error::NotAnEntry`] for a name that does not end in `.conf`.
pub fn read(name: &str) -> Result<Named, Error> {
    let (before, ending) = ended(name, ENDING).ok_or_else(|| Error::NotAnEntry {
        name: name.to_owned(),
    })?;
    let (stem, count) = match counter_in(before) {
        Some((stem, count)) => (stem, Some(count)),
        None => (before, None),
    };
    Ok(Named {
        stem: stem.to_owned(),
        count,
        ending: ending.to_owned(),
    })
}

/// The count of a boot loader entry's file named `name` -- a UKI's, ending
/// in `.efi`, or a Type #1 entry's, ending in `.conf`, `ending` -- read as
/// [`read`] reads an entry's, and the name before its counter, its case kept:
/// what systemd-boot writes the entry's ID anew from
/// (`boot_entry_parse_tries`). Nothing for a name that counts nothing, or
/// does not end in `ending` in any case.
#[must_use]
pub fn counted(name: &str, ending: &str) -> Option<(String, Count)> {
    let (before, _) = ended(name, ending)?;
    counter_in(before).map(|(stem, count)| (stem.to_owned(), count))
}

/// `name` apart before `ending` and from it, where it ends in `ending` in
/// any case.
fn ended<'a>(name: &'a str, ending: &str) -> Option<(&'a str, &'a str)> {
    let at = name.len().checked_sub(ending.len()).filter(|at| {
        name.get(*at..)
            .is_some_and(|ended| ended.eq_ignore_ascii_case(ending))
    })?;
    Some(name.split_at(at))
}

/// The count after the last `+` of `before`, a name without its ending, and
/// what precedes it: nothing where what follows the last `+` is no count.
fn counter_in(before: &str) -> Option<(&str, Count)> {
    before
        .rsplit_once('+')
        .and_then(|(stem, counter)| Some((stem, counter_of(counter)?)))
}

/// The count `counter` writes, `<left>` or `<left>-<done>` and nothing
/// else; nothing for any other text.
fn counter_of(counter: &str) -> Option<Count> {
    let (left, done) = match counter.split_once('-') {
        Some((left, done)) => (left, Some(number(done)?)),
        None => (counter, None),
    };
    Count::new(number(left)?, done)
}

/// `digits` as systemd-boot reads a number of a count: at least one decimal
/// digit, nothing else, no greater than [`MOST`].
fn number(digits: &str) -> Option<u32> {
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    // Leading noughts read as systemd-boot reads them; a number past what
    // any count holds is none.
    digits
        .trim_start_matches('0')
        .parse::<u32>()
        .ok()
        .or_else(|| digits.bytes().all(|byte| byte == b'0').then_some(0))
        .filter(|number| *number <= MOST)
}

#[cfg(test)]
mod tests {
    use super::{Count, Error, MOST, TRIES, read};

    /// The count of `name`, which counts one.
    fn count_of(name: &str) -> Count {
        read(name)
            .expect("an entry's name")
            .count()
            .expect("a count")
    }

    /// Verifies: REQ-BOOT-112. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_count_is_read_after_the_last_plus_as_systemd_boot_reads_it() {
        for (name, stem, left, done) in [
            ("atomos_1+3.conf", "atomos_1", 3, 0),
            ("atomos_1+3-0.conf", "atomos_1", 3, 0),
            ("atomos_1+2-1.CONF", "atomos_1", 2, 1),
            ("a+b+0-4.conf", "a+b", 0, 4),
            ("atomos_1+03-007.conf", "atomos_1", 3, 7),
            ("+1.conf", "", 1, 0),
            (
                "atomos_1+2147483647-2147483647.conf",
                "atomos_1",
                MOST,
                MOST,
            ),
        ] {
            let named = read(name).expect("an entry's name");
            assert_eq!(named.stem(), stem, "{name}");
            let count = named.count().expect("a count");
            assert_eq!((count.left(), count.done()), (left, done), "{name}");
        }
    }

    /// Verifies: REQ-BOOT-112. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_counter_systemd_boot_would_not_read_counts_nothing() {
        for name in [
            "atomos_1.conf",
            "atomos_1+.conf",
            "atomos_1+x.conf",
            "atomos_1+3x.conf",
            "atomos_1+3-.conf",
            "atomos_1+3-x.conf",
            "atomos_1+3-1-2.conf",
            "atomos_1+-1.conf",
            "atomos_1+3-0+x.conf",
            "atomos_1+2147483648.conf",
            "atomos_1+1-2147483648.conf",
            "atomos_1+99999999999999999999999.conf",
            "atomos_1+ 3.conf",
        ] {
            let named = read(name).expect("an entry's name");
            assert_eq!(named.count(), None, "{name}");
            assert_eq!(named.stem(), &name[..name.len() - 5], "{name}");
            assert_eq!(named.to_string(), name, "{name}");
        }
    }

    /// Verifies: REQ-BOOT-112. Technique: partition. Oracle: specification.
    #[test]
    fn an_entry_s_count_is_read_before_its_own_ending_with_the_name_before_it_as_written() {
        // systemd-boot 257's `boot_entry_parse_tries`, called
        // with `.efi` for a UKI and `.conf` for a Type #1 entry, writes the
        // entry's ID anew from the name before the counter, its case kept.
        // Technique: equivalence partition, both endings, either case, and a
        // name that counts nothing. Oracle: the function's own reading.
        let counted = |name, ending| {
            super::counted(name, ending).map(|(stem, count)| (stem, count.left(), count.done()))
        };
        assert_eq!(
            counted("atomos_20261209t0130z+3-0.efi", ".efi"),
            Some(("atomos_20261209t0130z".to_owned(), 3, 0))
        );
        assert_eq!(
            counted("trial+1.CONF", ".conf"),
            Some(("trial".to_owned(), 1, 0))
        );
        for (name, ending) in [
            ("atomos_1.efi", ".efi"),
            ("trial+1.conf", ".efi"),
            ("trial+x.conf", ".conf"),
            ("onf", ".conf"),
        ] {
            assert_eq!(counted(name, ending), None, "{name} {ending}");
        }
    }

    #[test]
    fn a_name_that_does_not_end_in_conf_is_no_entry_s() {
        for name in [
            "",
            "conf",
            "atomos_1+3-0.efi",
            "atomos_1+3-0.conf.new",
            ".con",
        ] {
            assert_eq!(
                read(name),
                Err(Error::NotAnEntry {
                    name: name.to_owned()
                }),
                "{name}"
            );
        }
        assert_eq!(read(".conf").expect("a name").stem(), "");
        assert_eq!(
            read("a.efi").map_err(|error| error.to_string()),
            Err("\"a.efi\" does not end in .conf, as an entry's name does".to_owned())
        );
    }

    /// Verifies: REQ-BOOT-112. Technique: partition. Oracle: relation (read, written, read).
    #[test]
    fn a_name_is_written_back_with_its_count_and_its_ending_as_read() {
        for name in [
            "atomos_1+3-0.conf",
            "atomos_1+1.conf",
            "atomos_1+0-4.CONF",
            "atomos_1.Conf",
        ] {
            assert_eq!(read(name).expect("an entry's name").to_string(), name);
        }
        // Noughts before a number are systemd-boot's to read, not to write.
        assert_eq!(
            read("atomos_1+03.conf").expect("a name").to_string(),
            "atomos_1+3.conf"
        );
    }

    /// Verifies: REQ-BOOT-113. Technique: partition. Oracle: specification.
    #[test]
    fn atomos_writes_a_new_version_s_three_tries() {
        assert_eq!(Count::new_version().to_string(), "+3-0");
        assert_eq!(Count::new_version().left(), TRIES);
        assert!(!Count::new_version().on_trial());
    }

    /// Verifies: REQ-BOOT-113. Technique: state-transition, boundary. Oracle: specification.
    #[test]
    fn systemd_boot_s_start_takes_a_try_and_counts_one_done_as_its_comment_says() {
        // boot.c's own series: foobar+3 -> +2-1 -> +1-2 -> +0-3 -> STOP.
        let mut count = count_of("x+3.conf");
        let mut series = Vec::new();
        for _ in 0..4 {
            count = count.started();
            series.push(count.to_string());
        }
        assert_eq!(series, ["+2-1", "+1-2", "+0-3", "+0-4"]);
        assert_eq!(count_of("x+4-0.conf").started().to_string(), "+3-1");
        assert_eq!(
            Count::new(0, Some(MOST)).expect("a count").started(),
            Count::new(0, Some(MOST)).expect("a count")
        );
        assert!(count_of("x+0-4.conf").started().on_trial());
        assert!(!count_of("x+0-4.conf").has_a_try());
        assert!(count_of("x+1.conf").has_a_try());
    }

    /// Verifies: REQ-BOOT-113. Technique: partition. Oracle: specification.
    #[test]
    fn systemd_bless_boot_s_bad_leaves_no_try_and_keeps_the_done_count() {
        assert_eq!(count_of("x+2-1.conf").failed().to_string(), "+0-1");
        assert_eq!(count_of("x+3.conf").failed().to_string(), "+0");
        assert_eq!(count_of("x+3-0.conf").failed().to_string(), "+0");
        assert_eq!(count_of("x+0-7.conf").failed().to_string(), "+0-7");
    }

    /// Verifies: REQ-BOOT-113. Technique: partition. Oracle: specification.
    #[test]
    fn systemd_boot_renames_a_counted_name_with_the_ending_it_looked_for() {
        let renamed = |name: &str| {
            read(name)
                .expect("a name")
                .started()
                .map(|named| named.to_string())
        };
        assert_eq!(
            renamed("atomos_1+3.CONF").as_deref(),
            Some("atomos_1+2-1.conf")
        );
        assert_eq!(
            renamed("atomos_1+0-3.conf").as_deref(),
            Some("atomos_1+0-4.conf")
        );
        assert_eq!(renamed("atomos_1.CONF"), None);
    }

    /// Verifies: REQ-BOOT-112. Technique: boundary. Oracle: specification.
    #[test]
    fn a_count_past_what_systemd_boot_holds_is_none() {
        assert_eq!(Count::new(MOST + 1, None), None);
        assert_eq!(Count::new(1, Some(MOST + 1)), None);
        assert!(Count::new(MOST, Some(MOST)).is_some());
    }
}
