// SPDX-License-Identifier: Apache-2.0

//! The subordinate ids a user is given, read as shadow's `newuidmap` and
//! `newgidmap` read them (shadow 4.17.5, the version Debian 13 ships; its
//! `lib/nss.c` and `lib/subordinateio.c`, which 4.17.4 has unchanged).
//!
//! Two sources give them, and `/etc/nsswitch.conf` says which one: its
//! `subid:` line names one source, never a list ([`source`]). `files`, or
//! no such line, is subuid(5) and subgid(5): `/etc/subuid` and
//! `/etc/subgid`, a line `<owner>:<first>:<count>` each ([`Ranges`]). Any
//! other name is a library, `libsubid_<name>.so`, that answers for every
//! user -- SSSD's `libsubid_sss.so`, which serves FreeIPA's ranges, is the
//! one that exists ([`crate::sssd`]) -- and then the two files are not
//! read at all: shadow consults one source, "since local files seem bound
//! to step on any other allocations leading to insecure conditions" (its
//! `nss.c`).
//!
//! What is read here is what the programs grant, byte for byte, quirks
//! included, so that a range chosen from it is one they map: a line of more
//! than three fields is read for its first three; a number may be octal or
//! hexadecimal, as `strtoul(3)` reads one with base 0; a line whose owner
//! begins with `+` or `-` is a NIS entry and none; and a range may run on
//! into the next line of the same owner ([`Ranges::grants`]). Each rule
//! names the place of shadow's source it follows.

use std::borrow::Cow;
use std::fmt;

/// Where the ranges of user ids are given out, subuid(5).
pub const SUBUID: &str = "/etc/subuid";

/// Where the ranges of group ids are given out, subgid(5).
pub const SUBGID: &str = "/etc/subgid";

/// The file whose `subid:` line names the source, nsswitch.conf(5).
pub const NSSWITCH: &str = "/etc/nsswitch.conf";

/// The longest line `subordinate_parse` reads: its buffer's 1024 bytes,
/// the terminating NUL among them.
const LONGEST_LINE: usize = 1023;

/// The longest name of a source `nss_init` loads a library for.
const LONGEST_SOURCE: usize = 50;

/// The source `/etc/nsswitch.conf` names for the subordinate ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source<'text> {
    /// `/etc/subuid` and `/etc/subgid`, and why.
    Files(Files),
    /// A library, `libsubid_<name>.so`, by the name the line gives: what
    /// the programs ask instead of the files, where it loads.
    Module(&'text str),
}

/// Why the files are the source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Files {
    /// No line names a source: no `subid:` line, or only empty ones, or no
    /// `/etc/nsswitch.conf`.
    Unnamed,
    /// The line names `files`.
    Named,
    /// The name runs to the end of the text, with no blank or line break
    /// after it: `nss_init` finds no end to it, says "No usable subid NSS
    /// module found", and reads the files.
    Unended,
    /// The name is longer than the 50 bytes `nss_init` loads a library
    /// for.
    TooLong,
}

impl fmt::Display for Source<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Files(Files::Unnamed) => {
                write!(
                    formatter,
                    "{SUBUID} and {SUBGID} ({NSSWITCH} names no subid source)"
                )
            }
            Self::Files(Files::Named) => {
                write!(
                    formatter,
                    "{SUBUID} and {SUBGID} ({NSSWITCH} names `subid: files`)"
                )
            }
            Self::Files(Files::Unended) => write!(
                formatter,
                "{SUBUID} and {SUBGID} ({NSSWITCH}'s subid line ends without a line break, \
                 which shadow reads as no source)"
            ),
            Self::Files(Files::TooLong) => write!(
                formatter,
                "{SUBUID} and {SUBGID} ({NSSWITCH}'s subid source has a name longer than \
                 {LONGEST_SOURCE} bytes, which shadow passes over)"
            ),
            Self::Module(name) => write!(
                formatter,
                "the source `{name}` {NSSWITCH} names for subid, through libsubid_{name}.so"
            ),
        }
    }
}

/// The source `nsswitch`, the text of `/etc/nsswitch.conf`, names for the
/// subordinate ids, read as shadow's `nss_init` reads it: the first line
/// that begins with `subid:`, in any case, and names something after it;
/// of that, the first word, up to a blank, a tab or a line break. A line
/// that begins with `#`, and one shorter than eight bytes with its line
/// break, is passed over; so is the text after a NUL byte in a line, which
/// `strlen(3)` does not see.
#[must_use]
pub fn source(nsswitch: &str) -> Source<'_> {
    const DELIMITERS: [char; 3] = [' ', '\t', '\n'];
    for line in nsswitch.split_inclusive('\n') {
        let line = line.split('\0').next().unwrap_or_default();
        if line.starts_with('#') || line.len() < 8 {
            continue;
        }
        let Some(prefix) = line.get(..6) else {
            continue;
        };
        if !prefix.eq_ignore_ascii_case("subid:") {
            continue;
        }
        let named = line[6..].trim_start_matches(DELIMITERS);
        if named.is_empty() {
            continue;
        }
        let Some(end) = named.find(DELIMITERS) else {
            return Source::Files(Files::Unended);
        };
        let name = &named[..end];
        return if name == "files" {
            Source::Files(Files::Named)
        } else if name.len() > LONGEST_SOURCE {
            Source::Files(Files::TooLong)
        } else {
            Source::Module(name)
        };
    }
    Source::Files(Files::Unnamed)
}

/// A line of subuid(5) or subgid(5): `count` ids from `first`, given to
/// `owner`, by name or by user id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range<'line> {
    /// Whom: a user's name, or a user id written out.
    pub owner: &'line str,
    /// The first id.
    pub first: u64,
    /// How many.
    pub count: u64,
}

impl Range<'_> {
    /// The last id, as `find_range` computes it, in `unsigned long`
    /// arithmetic: `first + count - 1`, which a count of 0 at 0 wraps to the
    /// largest.
    fn last(&self) -> u64 {
        self.first.wrapping_add(self.count).wrapping_sub(1)
    }

    /// Whether `id` lies in the range.
    fn holds(&self, id: u64) -> bool {
        self.first <= id && id <= self.last()
    }
}

/// The line, as subuid(5) and subgid(5) write it and `useradd` appends it:
/// `<owner>:<first>:<count>`, the numbers in decimal. An owner that is an
/// account's name -- no colon, no line break, no NUL, not beginning with
/// `+` or `-` -- reads back as the range written ([`read`]).
impl fmt::Display for Range<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}:{}:{}", self.owner, self.first, self.count)
    }
}

/// A line of subuid(5) or subgid(5), read as shadow's `commonio_open` and
/// `subordinate_parse` read it; none where it is no range.
///
/// The line is read up to a NUL byte; one that begins with `+` or `-` is a
/// NIS entry (`name_is_nis`), and one of 1024 bytes or more is too long.
/// Its fields are separated by colons, the first three taken and any
/// further ones not read (`strsep(3)`, three times); each must be
/// non-empty, and the first id and the count numbers as [`number`] reads
/// them.
#[must_use]
pub fn read(line: &str) -> Option<Range<'_>> {
    let line = line.split('\0').next().unwrap_or_default();
    if line.starts_with(['+', '-']) || line.len() > LONGEST_LINE {
        return None;
    }
    let mut fields = line.split(':');
    let (Some(owner), Some(first), Some(count)) = (fields.next(), fields.next(), fields.next())
    else {
        return None;
    };
    if owner.is_empty() || first.is_empty() || count.is_empty() {
        return None;
    }
    Some(Range {
        owner,
        first: number(first)?,
        count: number(count)?,
    })
}

/// A number as shadow's `str2ul` reads one -- `strtoumax(3)` with base 0,
/// held to the whole field and to an `unsigned long`: blanks before it
/// (`isspace(3)`), a sign, then `0x` or `0X` and hexadecimal digits, `0`
/// and octal ones, or decimal ones, and nothing after. A minus sign is
/// refused before any value but zero (`strtou_noneg`).
#[must_use]
pub fn number(field: &str) -> Option<u64> {
    let unsigned = field.trim_start_matches([' ', '\t', '\n', '\u{b}', '\u{c}', '\r']);
    let (negative, unsigned) = match unsigned.as_bytes().first() {
        Some(b'-') => (true, &unsigned[1..]),
        Some(b'+') => (false, &unsigned[1..]),
        _ => (false, unsigned),
    };
    let hexadecimal = unsigned
        .strip_prefix("0x")
        .or_else(|| unsigned.strip_prefix("0X"))
        .filter(|digits| digits.starts_with(|digit: char| digit.is_ascii_hexdigit()));
    let (radix, digits) = match hexadecimal {
        Some(digits) => (16, digits),
        None if unsigned.len() > 1 && unsigned.starts_with('0') => (8, &unsigned[1..]),
        None => (10, unsigned),
    };
    if digits.is_empty() || !digits.chars().all(|digit| digit.is_digit(radix)) {
        return None;
    }
    let value = u64::from_str_radix(digits, radix).ok()?;
    (!negative || value == 0).then_some(value)
}

/// The user a range is looked for: their name, as `getpwuid(3)` gives it
/// to `newuidmap` and `newgidmap`, and their user id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Owner<'name> {
    /// Their name; none where no database this process reads names them.
    pub name: Option<&'name str>,
    /// Their user id.
    pub uid: u32,
}

/// The lines of a file as shadow's `commonio_open` reads them: each up to
/// its line break, the break not kept. A line that holds a NUL byte ends
/// there for the C library's `strrchr(3)`, which then finds no line break
/// in it, so `commonio_open` reads on with `fgets(3)` from the NUL: the next
/// line is joined to what came before the NUL, and so on until a line break
/// is seen. A last line without a break is a line.
#[must_use]
pub fn lines(text: &str) -> Vec<Cow<'_, str>> {
    let mut lines = Vec::new();
    let mut joined: Option<String> = None;
    for piece in text.split_inclusive('\n') {
        let (body, broken) = piece
            .strip_suffix('\n')
            .map_or((piece, false), |body| (body, true));
        let seen = body.split('\0').next().unwrap_or_default();
        let hidden = seen.len() < body.len();
        let line = match joined.take() {
            Some(mut before) => {
                before.push_str(seen);
                Cow::Owned(before)
            }
            None => Cow::Borrowed(seen),
        };
        if hidden && broken {
            joined = Some(line.into_owned());
        } else {
            lines.push(line);
        }
    }
    lines.extend(joined.map(Cow::Owned));
    lines
}

/// A range of [`Ranges`], its owner kept.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Kept {
    owner: String,
    first: u64,
    count: u64,
}

impl Kept {
    /// The range, its owner borrowed.
    fn range(&self) -> Range<'_> {
        Range {
            owner: &self.owner,
            first: self.first,
            count: self.count,
        }
    }
}

/// The ranges of one file, subuid(5) or subgid(5), in the order of its
/// lines ([`lines`]); a line that is none is passed over, as `commonio_next`
/// passes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ranges {
    kept: Vec<Kept>,
}

impl Ranges {
    /// The ranges of `text`, a whole file.
    #[must_use]
    pub fn read(text: &str) -> Self {
        Self {
            kept: lines(text)
                .iter()
                .filter_map(|line| {
                    read(line).map(|range| Kept {
                        owner: range.owner.to_owned(),
                        first: range.first,
                        count: range.count,
                    })
                })
                .collect(),
        }
    }

    /// Every range, in the order of the lines.
    pub fn all(&self) -> impl Iterator<Item = Range<'_>> {
        self.kept.iter().map(Kept::range)
    }

    /// The ranges given to `owner`, in the order of their lines: each a
    /// line that names them, by their name or by their user id.
    pub fn owned<'ranges>(
        &'ranges self,
        owner: Owner<'ranges>,
        uid_of: &'ranges dyn Fn(&str) -> Option<u32>,
    ) -> impl Iterator<Item = Range<'ranges>> {
        let number = owner.uid.to_string();
        self.all().filter(move |range| {
            owner.name == Some(range.owner) || by_number(range, owner.uid, &number, uid_of)
        })
    }

    /// The range that gives `owner` the id `id`, as shadow's `find_range`
    /// finds it: first a line that names them by their name, and only where
    /// there is none, a line that names them by their user id, written out
    /// or as another name of theirs.
    ///
    /// `find_range` searches by number for an owner whose name
    /// `getpwnam(3)` knows. One whose name no database read here gives is
    /// searched by number all the same: the programs learn it through the
    /// C library's sources, all of them, and a user they know nothing of is
    /// refused by them before any range is read.
    fn holding(
        &self,
        owner: Owner<'_>,
        number: &str,
        uid_of: &dyn Fn(&str) -> Option<u32>,
        id: u64,
    ) -> Option<Range<'_>> {
        self.all()
            .find(|range| owner.name == Some(range.owner) && range.holds(id))
            .or_else(|| {
                self.all()
                    .find(|range| range.holds(id) && by_number(range, owner.uid, number, uid_of))
            })
    }

    /// Whether `owner` is given every id of `count` from `first`, as
    /// shadow's `have_range` judges it for `newuidmap` and `newgidmap`: the
    /// range holding `first`, then the one holding the id after its last,
    /// until one reaches the last id asked for. A count of none is no
    /// range.
    ///
    /// `uid_of` is `getpwnam(3)`'s answer for a name, the user id it
    /// belongs to.
    #[must_use]
    pub fn grants(
        &self,
        owner: Owner<'_>,
        uid_of: &dyn Fn(&str) -> Option<u32>,
        first: u64,
        count: u64,
    ) -> bool {
        if count == 0 {
            return false;
        }
        let number = owner.uid.to_string();
        let end = first.wrapping_add(count).wrapping_sub(1);
        let mut start = first;
        while let Some(range) = self.holding(owner, &number, uid_of, start) {
            let last = range.last();
            if last >= end {
                return true;
            }
            // `last` holds `start`, so the next id asked for lies past it:
            // every turn moves on, and none wraps, since `last` < `end`.
            start = last + 1;
        }
        false
    }
}

/// Whether `range` names the user `uid` by their user id: written out
/// (`number`), or as another name `uid_of` gives the same user id
/// (`find_range`'s second search, which `getpwnam(3)` answers).
fn by_number(
    range: &Range<'_>,
    uid: u32,
    number: &str,
    uid_of: &dyn Fn(&str) -> Option<u32>,
) -> bool {
    range.owner == number || uid_of(range.owner) == Some(uid)
}

#[cfg(test)]
mod tests {
    use super::{Files, Owner, Range, Ranges, Source, number, read, source};

    /// Verifies: REQ-BUILD-737, REQ-BUILD-736. Technique: partition. Oracle: specification.
    ///
    /// The source is the one `newuidmap` asks (M15.115).
    /// Partitioned over shadow's `nss_init` -- no line, `files`, a
    /// library, a line passed over, a name without an end, too long a name.
    /// Against shadow 4.17.5's `lib/nss.c`, line by line.
    #[test]
    fn the_source_is_the_first_word_of_the_first_subid_line_that_names_one() {
        assert_eq!(source(""), Source::Files(Files::Unnamed));
        assert_eq!(
            source("passwd: files sss\ngroup: files\n"),
            Source::Files(Files::Unnamed)
        );
        assert_eq!(source("subid: files\n"), Source::Files(Files::Named));
        assert_eq!(source("subid:\tsss\n"), Source::Module("sss"));
        assert_eq!(source("SubID: sss files\n"), Source::Module("sss"));
        // An empty subid line is passed over for a later one.
        assert_eq!(source("subid:  \nsubid: sss\n"), Source::Module("sss"));
        // A comment, a line short of eight bytes, and one indented.
        assert_eq!(source("#subid: sss\n"), Source::Files(Files::Unnamed));
        assert_eq!(source("subid:a\n"), Source::Module("a"));
        assert_eq!(source("subid:\n"), Source::Files(Files::Unnamed));
        assert_eq!(source(" subid: sss\n"), Source::Files(Files::Unnamed));
        // The first line that names one is the line: a later is not read.
        assert_eq!(source("subid: sss\nsubid: files\n"), Source::Module("sss"));
        // A name with no end: the text ends right after it.
        assert_eq!(source("subid: sss"), Source::Files(Files::Unended));
        // A character across the sixth byte begins no `subid:`.
        assert_eq!(source("subid\u{e9} sss\n"), Source::Files(Files::Unnamed));
        // What a NUL hides is not there.
        assert_eq!(source("subid: \0sss\n"), Source::Files(Files::Unnamed));
        let long = format!("subid: {}\n", "s".repeat(51));
        assert_eq!(source(&long), Source::Files(Files::TooLong));
        let longest = format!("subid: {}\n", "s".repeat(50));
        assert!(matches!(source(&longest), Source::Module(name) if name.len() == 50));
        // A carriage return is part of the name, as in shadow.
        assert_eq!(source("subid: sss\r\n"), Source::Module("sss\r"));
    }

    /// Verifies: REQ-BUILD-737, REQ-BUILD-736. Technique: partition. Oracle: specification.
    #[test]
    fn each_source_says_what_it_is() {
        for (source, said) in [
            (Source::Files(Files::Unnamed), "names no subid source"),
            (Source::Files(Files::Named), "`subid: files`"),
            (Source::Files(Files::Unended), "without a line break"),
            (Source::Files(Files::TooLong), "longer than 50 bytes"),
            (Source::Module("sss"), "through libsubid_sss.so"),
        ] {
            assert!(source.to_string().contains(said), "{source}");
        }
    }

    /// Verifies: REQ-BUILD-737, REQ-BUILD-736. Technique: partition. Oracle: specification.
    ///
    /// A number is read as `newuidmap` reads it (M15.115).
    /// Partitioned over `strtoumax(3)` with base 0 and shadow's
    /// `strtou_noneg`. Against shadow 4.17.5's `lib/atoi`, and C's
    /// `strtoumax`.
    #[test]
    fn a_number_is_strtoul_s_with_base_zero_held_to_the_whole_field() {
        for (field, read) in [
            ("100000", Some(100_000)),
            ("0", Some(0)),
            (" \t100000", Some(100_000)),
            ("+65536", Some(65_536)),
            ("0x186a0", Some(100_000)),
            ("0X186A0", Some(100_000)),
            ("0303240", Some(100_000)),
            ("-0", Some(0)),
            ("18446744073709551615", Some(u64::MAX)),
            ("18446744073709551616", None),
            ("-1", None),
            ("100000 ", None),
            ("", None),
            ("+", None),
            ("0x", None),
            ("0xg", None),
            ("08", None),
            ("1e5", None),
            ("--1", None),
        ] {
            assert_eq!(number(field), read, "{field:?}");
        }
    }

    /// Verifies: REQ-BUILD-737, REQ-BUILD-736. Technique: partition. Oracle: specification.
    ///
    /// A line is read as `newuidmap` reads it (M15.115).
    /// Partitioned over `subordinate_parse` and `commonio_open`.
    /// Against shadow 4.17.5's `lib/subordinateio.c` and `lib/commonio.c`.
    #[test]
    fn a_line_has_three_fields_read_and_any_further_ones_not() {
        let ada = Range {
            owner: "ada",
            first: 100_000,
            count: 65_536,
        };
        assert_eq!(read("ada:100000:65536"), Some(ada));
        assert_eq!(ada.to_string(), "ada:100000:65536");
        assert_eq!(read("ada:100000:65536:anything"), Some(ada));
        // `subordinate_parse` copies the line up to its NUL.
        assert_eq!(read("ada:100000:65536\0:1"), Some(ada));
        assert_eq!(
            read("1000:0x186a0:65536"),
            Some(Range {
                owner: "1000",
                ..ada
            })
        );
        for none in [
            "ada:100000",
            "ada",
            "",
            ":100000:65536",
            "ada::65536",
            "ada:100000:",
            "+ada:100000:65536",
            "-ada:100000:65536",
            "ada:-1:65536",
            "ada:100000:65536 ",
        ] {
            assert_eq!(read(none), None, "{none:?}");
        }
        let longest = format!("{}:1:2", "a".repeat(1019));
        assert_eq!(longest.len(), 1023);
        assert!(read(&longest).is_some());
        assert_eq!(read(&format!("a{longest}")), None);
    }

    fn nobody(_: &str) -> Option<u32> {
        None
    }

    const ADA: Owner<'static> = Owner {
        name: Some("ada"),
        uid: 1000,
    };

    /// Verifies: REQ-BUILD-737, REQ-BUILD-736. Technique: partition. Oracle: specification.
    ///
    /// A range is granted where `newuidmap` grants it
    /// (M15.115). Partitioned over `have_range` and `find_range`
    /// -- one line, lines that run on, a gap, by name, by number, by
    /// another name of the same user, the name first. Against shadow
    /// 4.17.5's `lib/subordinateio.c`.
    #[test]
    fn a_range_is_granted_through_the_lines_that_hold_it_one_after_another() {
        let ranges = Ranges::read("ada:100000:65536\nbob:300000:65536\n");
        assert!(ranges.grants(ADA, &nobody, 100_000, 65_536));
        assert!(ranges.grants(ADA, &nobody, 100_001, 65_535));
        assert!(!ranges.grants(ADA, &nobody, 100_001, 65_536));
        assert!(!ranges.grants(ADA, &nobody, 300_000, 1));
        assert!(!ranges.grants(ADA, &nobody, 100_000, 0));

        // Lines that run on are one range; a gap between them is none.
        let joined = Ranges::read("ada:100000:1000\nbob:1:1\nada:101000:64536\n");
        assert!(joined.grants(ADA, &nobody, 100_000, 65_536));
        let gap = Ranges::read("ada:100000:1000\nada:101001:64536\n");
        assert!(!gap.grants(ADA, &nobody, 100_000, 65_536));

        // By the user id written out, or by another name of the same user.
        let numbered = Ranges::read("1000:200000:65536\n");
        assert!(numbered.grants(ADA, &nobody, 200_000, 65_536));
        let aliased = Ranges::read("lovelace:200000:65536\n");
        let lovelace = |name: &str| (name == "lovelace").then_some(1000);
        assert!(aliased.grants(ADA, &lovelace, 200_000, 65_536));
        assert!(!aliased.grants(ADA, &nobody, 200_000, 65_536));
        // A user whose name no database read here gives is searched by
        // number: the programs know a name through the C library's sources.
        let nameless = Owner {
            name: None,
            uid: 1000,
        };
        assert!(numbered.grants(nameless, &nobody, 200_000, 65_536));
        assert!(!ranges.grants(nameless, &nobody, 100_000, 65_536));
    }

    /// Verifies: REQ-BUILD-737, REQ-BUILD-736. Technique: partition. Oracle: specification.
    #[test]
    fn a_line_by_name_is_found_before_one_by_number_and_the_owned_are_listed_in_order() {
        // By name, the line that holds the id first; then by number.
        let both = Ranges::read("1000:100000:10\nada:100000:65536\n");
        assert!(both.grants(ADA, &nobody, 100_000, 65_536));
        let owned: Vec<_> = Ranges::read("ada:1:2\nbob:3:4\n1000:5:6\nother:7:8\n")
            .owned(ADA, &|name| (name == "other").then_some(1000))
            .map(|range| range.first)
            .collect::<Vec<_>>();
        assert_eq!(owned, [1, 5, 7]);
    }

    /// Verifies: REQ-BUILD-737, REQ-BUILD-736. Technique: partition. Oracle: specification.
    #[test]
    fn a_count_of_none_at_zero_wraps_to_every_id_as_in_shadow() {
        // `first + count - 1` in `unsigned long`: shadow grants every id to
        // a line `ada:0:0`. Read as it is, so that what is chosen is what
        // the programs map.
        let wrapped = Ranges::read("ada:0:0\n");
        assert!(wrapped.grants(ADA, &nobody, 100_000, 65_536));
        assert!(!Ranges::read("ada:5:0\n").grants(ADA, &nobody, 5, 1));
    }

    /// Verifies: REQ-BUILD-737, REQ-BUILD-736. Technique: partition. Oracle: specification.
    ///
    /// A file's lines are the ones `commonio_open` reads: a NUL hides the
    /// rest of its line and its break, so the next line is joined to it.
    /// Against shadow 4.17.5's `lib/commonio.c` (`strrchr` and `fgets` from
    /// `buf + strlen(buf)`).
    #[test]
    fn a_nul_joins_its_line_to_the_next_as_commonio_reads_them() {
        assert_eq!(super::lines("a\nb\n"), ["a", "b"]);
        assert_eq!(super::lines("a\nb"), ["a", "b"]);
        assert_eq!(super::lines(""), [] as [&str; 0]);
        assert_eq!(super::lines("a\0x\nb\0y\nc\n"), ["abc"]);
        assert_eq!(super::lines("a\0x\nb"), ["ab"]);
        assert_eq!(super::lines("a\0x\n"), ["a"]);
        assert_eq!(super::lines("a\0x"), ["a"]);
        // So a range a NUL ends is joined to the next line, and is none
        // where that makes no number.
        let joined = Ranges::read("ada:100000:65536\0:1\nbob:1:2\n");
        assert_eq!(joined.all().count(), 0);
        let mended = Ranges::read("ada:100000:65\0x\n536\n");
        assert_eq!(
            mended.all().collect::<Vec<_>>(),
            [Range {
                owner: "ada",
                first: 100_000,
                count: 65_536
            }]
        );
    }

    mod properties {
        use proptest::prelude::*;

        use super::super::{Owner, Range, Ranges, Source, number, read, source};

        /// An owner `subordinate_parse` reads: no colon, no NUL, no line
        /// break, not a NIS entry, not empty.
        fn owner() -> impl Strategy<Value = String> {
            "[a-z_][a-z0-9_.@-]{0,31}"
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]

            /// Verifies: REQ-BUILD-737, REQ-BUILD-736. Technique: property. Oracle: specification.
            ///
            /// Any number written as C writes it -- decimal, `0x`
            /// hexadecimal, `0` octal -- reads back as itself, as
            /// `strtoumax(3)` with base 0 reads it.
            #[test]
            fn a_number_in_any_of_its_bases_reads_back(value in any::<u64>()) {
                prop_assert_eq!(number(&value.to_string()), Some(value));
                prop_assert_eq!(number(&format!("{value:#x}")), Some(value));
                prop_assert_eq!(number(&format!("0{value:o}")), Some(value));
                prop_assert_eq!(number(&format!(" +{value}")), Some(value));
            }

            /// Verifies: REQ-BUILD-737, REQ-BUILD-736. Technique: property. Oracle: specification.
            ///
            /// A range written from any owner, first id and count reads
            /// back to them, with any further fields not read; and its
            /// owner owns it and is granted it where it does not wrap.
            #[test]
            fn a_line_written_reads_back_and_grants_its_own_range(
                owner in owner(),
                first in any::<u64>(),
                count in 1..=u64::MAX,
                further in "(:[^\n\0]{0,8})?",
            ) {
                let range = Range { owner: &owner, first, count };
                let line = format!("{range}{further}");
                let written = range.to_string();
                prop_assert_eq!(read(&written), Some(range));
                prop_assert_eq!(read(&line), Some(range));
                let ranges = Ranges::read(&line);
                let whom = Owner { name: Some(&owner), uid: u32::MAX };
                let nobody = |_: &str| None;
                prop_assert_eq!(ranges.owned(whom, &nobody).count(), 1);
                if first.checked_add(count).is_some() {
                    prop_assert!(ranges.grants(whom, &nobody, first, count));
                }
            }

            /// Verifies: REQ-BUILD-737, REQ-BUILD-736. Technique: property. Oracle: specification.
            ///
            /// Any source named on a subid line is that word, `files` and
            /// names of more than fifty bytes but read as the files.
            #[test]
            fn a_subid_line_names_its_first_word(name in "[a-z_]{1,60}", rest in "( [a-z]{1,8})?") {
                let line = format!("subid:\t{name}{rest}\n");
                let named = source(&line);
                if name == "files" || name.len() > 50 {
                    prop_assert!(matches!(named, Source::Files(_)));
                } else {
                    prop_assert_eq!(named, Source::Module(&name));
                }
            }
        }
    }
}
