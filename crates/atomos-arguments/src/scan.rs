// SPDX-License-Identifier: MIT OR Apache-2.0

//! The scanner: `getopt_long(3)` exactly as the GNU C Library reads an
//! argument vector (glibc 2.41, `posix/getopt.c`), over a table of
//! [`Switch`]es in place of an option string and a `struct option` array.
//!
//! - Letters cluster (`-rf`). A letter that requires an argument takes the
//!   rest of its word or, where nothing is left, the next word whatever it
//!   is (`-t --` takes `--`); one that takes an optional argument takes only
//!   the rest of its word.
//! - A long option is named whole or by any prefix that names one switch
//!   alone; an exact name wins over a longer name it begins. `--=x` is the
//!   empty prefix, which begins every name. Two names that match a prefix
//!   are one switch where they have one key and take an argument alike, as
//!   `getopt_long` compares `has_arg`, `flag` and `val`.
//! - A long option's argument follows `=`; a required one, without `=`, is
//!   the next word whatever it is; an optional one follows `=` only.
//! - `--` ends the options; `-` alone is an operand.
//! - [`Order::Permute`]: options and operands mix in any order (GNU's
//!   default). [`Order::RequireOrder`]: the first operand ends the options
//!   (an option string beginning with `+`, or `POSIXLY_CORRECT` set).
//!   [`Order::PermuteAlways`]: options and operands mix whatever
//!   `POSIXLY_CORRECT` says -- libtest's grammar, the one exception.
//!
//! The scan stops at the first word it refuses, as every GNU program stops
//! at getopt's first `'?'`; the refusal's text is glibc's, byte for byte in
//! the C locale ([`Refused::text`]). Not taken from getopt: `W;`, by which
//! `-W foo` stands for `--foo`, and `RETURN_IN_ORDER`, an option string
//! beginning with `-`, neither of which a program of atomos or of GNU's
//! coreutils uses.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;

/// Whether a switch takes an argument (`struct option`'s `has_arg`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Takes {
    /// `no_argument`.
    Nothing,
    /// `required_argument`: in the same word, or the next.
    Required,
    /// `optional_argument`: in the same word only.
    Optional,
}

/// How options and operands may mix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Order {
    /// GNU's permutation: an option anywhere before `--`.
    Permute,
    /// POSIX's order: the first operand ends the options.
    RequireOrder,
    /// GNU's permutation whatever `POSIXLY_CORRECT` says: libtest's
    /// grammar, which reads its options among its filters always, and which
    /// cargo's callers write so (`cargo test NAME -- --exact`). The one
    /// exception to the variable (REQ-ARG-7), held by the test harness's
    /// command alone.
    PermuteAlways,
}

impl Order {
    /// The order a program asks for, as the environment leaves it:
    /// `POSIXLY_CORRECT` set makes every scan [`Order::RequireOrder`] but
    /// one of [`Order::PermuteAlways`].
    #[must_use]
    pub const fn under(self, posixly_correct: bool) -> Self {
        match self {
            Self::PermuteAlways => Self::PermuteAlways,
            Self::Permute | Self::RequireOrder if posixly_correct => Self::RequireOrder,
            Self::Permute | Self::RequireOrder => self,
        }
    }
}

/// A letter a switch may be named by: a visible ASCII byte but `?`, `:`,
/// `;` and `-`, the bytes getopt gives other meanings -- the refusal it
/// returns, the marks of an argument and of `W;`, and an option's dash.
/// A letter is made only by [`Letter::of`] and [`Letter::new`], which
/// refuse any other byte; a `static` declaring one is a constant, so that a
/// tree naming `-?` does not build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Letter(u8);

impl Letter {
    /// The letter `byte`, where getopt can take it as one.
    #[must_use]
    pub const fn of(byte: u8) -> Option<Self> {
        if byte.is_ascii_graphic() && !matches!(byte, b'?' | b':' | b';' | b'-') {
            Some(Self(byte))
        } else {
            None
        }
    }

    /// The letter `byte`.
    ///
    /// # Panics
    ///
    /// Where `byte` is no letter getopt can take ([`Letter::of`]); in a
    /// constant -- a `static` tree -- that is an error of the build, never
    /// of a run.
    #[must_use]
    pub const fn new(byte: u8) -> Self {
        match Self::of(byte) {
            Some(letter) => letter,
            None => panic!("a flag's letter is a visible ASCII byte but ?, :, ; and -"),
        }
    }

    /// Its byte.
    #[must_use]
    pub const fn byte(self) -> u8 {
        self.0
    }
}

impl From<Letter> for char {
    fn from(letter: Letter) -> Self {
        Self::from(letter.0)
    }
}

/// One switch of a table: its letter, its long name, or both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Switch<K> {
    /// The letter after `-`.
    pub short: Option<Letter>,
    /// The name after `--`.
    pub long: Option<&'static str>,
    /// Whether it takes an argument.
    pub takes: Takes,
    /// What the scan calls it: two names of one key that take an argument
    /// alike are one switch (`getopt_long`'s `flag` and `val`).
    pub key: K,
}

/// One word, or part of one, as the scan reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item<K> {
    /// An option, with its argument where it took one.
    Option {
        /// Which switch.
        key: K,
        /// Its argument.
        argument: Option<OsString>,
        /// How it was named.
        named: Named,
    },
    /// An operand.
    Operand(OsString),
}

/// How an option was named on the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Named {
    /// By its letter.
    Short(u8),
    /// By its whole long name.
    Whole(&'static str),
    /// By a prefix of its long name, which `getopt_long` takes.
    Prefix(&'static str),
}

atomos_error::error! {
    /// Why the scan refused a word, as glibc's getopt says it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refused {
        /// A letter no switch has: `invalid option -- 'x'`.
        InvalidShort(u8),
        /// A letter that requires an argument, at the end of the words.
        ShortArgumentMissing(u8),
        /// A long name no switch's name begins with: the word after `--`, its
        /// argument and all.
        Unrecognised(OsString),
        /// A prefix of switches that differ: the word after `--`, its argument
        /// and all, and glibc's list -- the first match, then each later match
        /// that differs from the first, in the table's order.
        Ambiguous {
            /// The word after `--`.
            given: OsString,
            /// The names listed.
            candidates: Vec<&'static str>,
        },
        /// A long option that requires an argument, at the end of the words.
        LongArgumentMissing(&'static str),
        /// A long option that takes none, given one after `=`.
        LongArgumentUnexpected(&'static str),
    }
}

impl std::fmt::Display for Refused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}", String::from_utf8_lossy(&self.text()))
    }
}

impl Refused {
    /// The diagnostic glibc writes for this refusal after `program: `,
    /// without its newline: bytes, since a refused letter is written as the
    /// byte it is.
    #[must_use]
    pub fn text(&self) -> Vec<u8> {
        let mut text = Vec::new();
        match self {
            Self::InvalidShort(letter) => {
                text.extend_from_slice(b"invalid option -- '");
                text.push(*letter);
                text.push(b'\'');
            }
            Self::ShortArgumentMissing(letter) => {
                text.extend_from_slice(b"option requires an argument -- '");
                text.push(*letter);
                text.push(b'\'');
            }
            Self::Unrecognised(given) => {
                text.extend_from_slice(b"unrecognized option '--");
                text.extend_from_slice(given.as_bytes());
                text.push(b'\'');
            }
            Self::Ambiguous { given, candidates } => {
                text.extend_from_slice(b"option '--");
                text.extend_from_slice(given.as_bytes());
                text.extend_from_slice(b"' is ambiguous; possibilities:");
                for candidate in candidates {
                    text.extend_from_slice(b" '--");
                    text.extend_from_slice(candidate.as_bytes());
                    text.push(b'\'');
                }
            }
            Self::LongArgumentMissing(name) => {
                text.extend_from_slice(b"option '--");
                text.extend_from_slice(name.as_bytes());
                text.extend_from_slice(b"' requires an argument");
            }
            Self::LongArgumentUnexpected(name) => {
                text.extend_from_slice(b"option '--");
                text.extend_from_slice(name.as_bytes());
                text.extend_from_slice(b"' doesn't allow an argument");
            }
        }
        text
    }

    /// The whole line glibc writes to standard error: `program: text\n`.
    #[must_use]
    pub fn line(&self, program: &OsStr) -> Vec<u8> {
        let mut line = program.as_bytes().to_vec();
        line.extend_from_slice(b": ");
        line.extend_from_slice(&self.text());
        line.push(b'\n');
        line
    }
}

/// A scan of words by a table, item by item, as `getopt_long` is called in
/// a loop: the options in the order they stand, each operand as it is met,
/// and after the first refusal nothing.
#[derive(Debug)]
pub struct Scanner<'t, 'w, K> {
    table: &'t [Switch<K>],
    words: &'w [OsString],
    order: Order,
    next: usize,
    /// The rest of a cluster being read: its word and where it goes on.
    cluster: Option<(usize, usize)>,
    /// Every word from here on is an operand (`--`, or the first operand
    /// under [`Order::RequireOrder`]).
    operands_only: bool,
    done: bool,
}

impl<'t, 'w, K: Copy + PartialEq> Scanner<'t, 'w, K> {
    /// A scan of `words`, the program's name not among them, by `table`.
    #[must_use]
    pub const fn new(table: &'t [Switch<K>], words: &'w [OsString], order: Order) -> Self {
        Self {
            table,
            words,
            order,
            next: 0,
            cluster: None,
            operands_only: false,
            done: false,
        }
    }

    /// The words not yet read.
    #[must_use]
    pub fn rest(&self) -> &'w [OsString] {
        self.words.get(self.next..).unwrap_or_default()
    }

    /// Whether `--` has ended the options.
    #[must_use]
    pub const fn ended_options(&self) -> bool {
        self.operands_only
    }

    /// The next word, taken whole as one more argument of the option just
    /// read: what a caller of `getopt_long` reads as `argv[optind++]` after
    /// an option whose argument is two words. jq's `--arg NAME VALUE` and
    /// its kin are the one grammar of the kind, named as a departure from
    /// GNU's for jq alone (roadmap M24.46); no other program asks for it.
    /// `None` at the end of the words, inside a cluster of letters, and
    /// after a refusal.
    pub fn take_word(&mut self) -> Option<&'w OsString> {
        if self.done || self.cluster.is_some() {
            return None;
        }
        let word = self.words.get(self.next)?;
        self.next += 1;
        Some(word)
    }

    /// Reads up to the first operand and stops before it, leaving it and
    /// every word after it in [`Scanner::rest`]: the scan of a command with
    /// commands beneath it, whose first operand names one. A `--` is read
    /// and ends the options ([`Scanner::ended_options`]).
    ///
    /// # Errors
    ///
    /// The first word refused.
    pub fn options_before_operand(&mut self) -> Result<Vec<Item<K>>, Refused> {
        std::iter::from_fn(|| self.next_before_operand()).collect()
    }

    /// The next option before the first operand, as
    /// [`Scanner::options_before_operand`] reads them one at a time: `None`
    /// at the first operand, after a `--`, at the end of the words and
    /// after a refusal.
    pub fn next_before_operand(&mut self) -> Option<Result<Item<K>, Refused>> {
        if self.cluster.is_none() {
            let bytes = self.words.get(self.next)?.as_bytes();
            if bytes == b"--" {
                self.next += 1;
                self.operands_only = true;
                return None;
            }
            if !is_option(bytes) {
                return None;
            }
        }
        self.next()
    }

    /// The letter at `at` of the word at `word`, and its argument.
    fn short(&mut self, word: usize, at: usize) -> Result<Item<K>, Refused> {
        let bytes = self.words[word].as_bytes();
        let letter = bytes[at];
        let rest_at = at + 1;
        self.cluster = (rest_at < bytes.len()).then_some((word, rest_at));
        let switch = self
            .table
            .iter()
            .find(|switch| switch.short.map(Letter::byte) == Some(letter))
            .ok_or(Refused::InvalidShort(letter))?;
        let argument = match switch.takes {
            Takes::Nothing => None,
            Takes::Optional => self.cluster.take().map(|(_, from)| os(&bytes[from..])),
            Takes::Required => {
                if let Some((_, from)) = self.cluster.take() {
                    Some(os(&bytes[from..]))
                } else {
                    let next = self
                        .words
                        .get(self.next)
                        .ok_or(Refused::ShortArgumentMissing(letter))?;
                    self.next += 1;
                    Some(next.clone())
                }
            }
        };
        Ok(Item::Option {
            key: switch.key,
            argument,
            named: Named::Short(letter),
        })
    }

    /// The long option of `after_dashes`, the word after its `--`, and its
    /// argument.
    fn long(&mut self, after_dashes: &[u8]) -> Result<Item<K>, Refused> {
        let (name, attached) = match after_dashes.iter().position(|byte| *byte == b'=') {
            Some(equals) => (&after_dashes[..equals], Some(&after_dashes[equals + 1..])),
            None => (after_dashes, None),
        };
        let (switch, full, named) = self.find_long(after_dashes, name)?;
        let argument = match (switch.takes, attached) {
            (Takes::Nothing, Some(_)) => return Err(Refused::LongArgumentUnexpected(full)),
            (Takes::Nothing | Takes::Optional, None) => None,
            (Takes::Required | Takes::Optional, Some(value)) => Some(os(value)),
            (Takes::Required, None) => {
                let next = self
                    .words
                    .get(self.next)
                    .ok_or(Refused::LongArgumentMissing(full))?;
                self.next += 1;
                Some(next.clone())
            }
        };
        Ok(Item::Option {
            key: switch.key,
            argument,
            named,
        })
    }

    /// glibc's `process_long_option`: an exact name first, then the
    /// prefixes, ambiguous where a later match differs from the first.
    fn find_long(
        &self,
        after_dashes: &[u8],
        name: &[u8],
    ) -> Result<(&'t Switch<K>, &'static str, Named), Refused> {
        if let Some((switch, long)) = self.table.iter().find_map(|switch| {
            switch
                .long
                .filter(|long| long.as_bytes() == name)
                .map(|long| (switch, long))
        }) {
            return Ok((switch, long, Named::Whole(long)));
        }
        let mut found: Option<(&'t Switch<K>, &'static str)> = None;
        let mut differing: Vec<&'static str> = Vec::new();
        for switch in self.table {
            let Some(long) = switch.long.filter(|long| long.as_bytes().starts_with(name)) else {
                continue;
            };
            match found {
                None => found = Some((switch, long)),
                Some((first, _)) if first.takes != switch.takes || first.key != switch.key => {
                    differing.push(long);
                }
                Some(_) => {}
            }
        }
        match found {
            None => Err(Refused::Unrecognised(os(after_dashes))),
            Some((_, first)) if !differing.is_empty() => {
                let mut candidates = vec![first];
                candidates.extend(differing);
                Err(Refused::Ambiguous {
                    given: os(after_dashes),
                    candidates,
                })
            }
            Some((switch, long)) => Ok((switch, long, Named::Prefix(long))),
        }
    }
}

impl<K: Copy + PartialEq> Iterator for Scanner<'_, '_, K> {
    type Item = Result<Item<K>, Refused>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let result = if let Some((word, at)) = self.cluster {
            self.short(word, at)
        } else {
            let word = self.words.get(self.next)?;
            self.next += 1;
            let bytes = word.as_bytes();
            if self.operands_only {
                return Some(Ok(Item::Operand(word.clone())));
            }
            if bytes == b"--" {
                self.operands_only = true;
                return self.next();
            }
            if !is_option(bytes) {
                if self.order == Order::RequireOrder {
                    self.operands_only = true;
                }
                return Some(Ok(Item::Operand(word.clone())));
            }
            match bytes.strip_prefix(b"--") {
                Some(after_dashes) => self.long(after_dashes),
                None => self.short(self.next - 1, 1),
            }
        };
        if result.is_err() {
            self.done = true;
            self.cluster = None;
        }
        Some(result)
    }
}

/// Every option and operand of `words` in the order the scan meets them,
/// or the first refusal.
///
/// # Errors
///
/// The first word refused.
pub fn scan<K: Copy + PartialEq>(
    table: &[Switch<K>],
    words: &[OsString],
    order: Order,
) -> Result<Vec<Item<K>>, Refused> {
    Scanner::new(table, words, order).collect()
}

/// Whether a word is an option, or options: a `-` and something after it
/// (`--` alone is the end of the options, tested before).
fn is_option(bytes: &[u8]) -> bool {
    bytes.len() > 1 && bytes[0] == b'-'
}

/// Bytes cut from a word, as a word again.
fn os(bytes: &[u8]) -> OsString {
    OsStr::from_bytes(bytes).to_os_string()
}

#[cfg(test)]
mod tests {
    use std::ffi::{OsStr, OsString};

    use super::{Item, Letter, Named, Order, Refused, Scanner, Switch, Takes, scan};

    /// `-a`, `-b ARG`, `-c[ARG]`, `--all` (= `-a`), `--take=ARG`,
    /// `--tall`, `--talk[=ARG]`, `--verbose` and `--verbatim`, which one
    /// key gives as one switch.
    const TABLE: &[Switch<char>] = &[
        Switch {
            short: Some(Letter::new(b'a')),
            long: Some("all"),
            takes: Takes::Nothing,
            key: 'a',
        },
        Switch {
            short: Some(Letter::new(b'b')),
            long: None,
            takes: Takes::Required,
            key: 'b',
        },
        Switch {
            short: Some(Letter::new(b'c')),
            long: None,
            takes: Takes::Optional,
            key: 'c',
        },
        Switch {
            short: None,
            long: Some("take"),
            takes: Takes::Required,
            key: 't',
        },
        Switch {
            short: None,
            long: Some("tall"),
            takes: Takes::Nothing,
            key: 'T',
        },
        Switch {
            short: None,
            long: Some("talk"),
            takes: Takes::Optional,
            key: 'k',
        },
        Switch {
            short: None,
            long: Some("verbose"),
            takes: Takes::Nothing,
            key: 'v',
        },
        Switch {
            short: None,
            long: Some("verbatim"),
            takes: Takes::Nothing,
            key: 'v',
        },
    ];

    fn words(words: &[&str]) -> Vec<OsString> {
        words.iter().map(OsString::from).collect()
    }

    fn option(key: char, argument: Option<&str>, named: Named) -> Item<char> {
        Item::Option {
            key,
            argument: argument.map(OsString::from),
            named,
        }
    }

    fn operand(word: &str) -> Item<char> {
        Item::Operand(OsString::from(word))
    }

    /// Verifies: REQ-ARG-1. Technique: partition. Oracle: specification
    /// (getopt(3): letters, clusters and their arguments).
    #[test]
    fn letters_cluster_and_take_their_arguments_as_getopt_reads_them() {
        let read = scan(
            TABLE,
            &words(&["-ab", "x", "-bx", "-c", "-cy", "-ac"]),
            Order::Permute,
        );
        assert_eq!(
            read,
            Ok(vec![
                option('a', None, Named::Short(b'a')),
                option('b', Some("x"), Named::Short(b'b')),
                option('b', Some("x"), Named::Short(b'b')),
                option('c', None, Named::Short(b'c')),
                option('c', Some("y"), Named::Short(b'c')),
                option('a', None, Named::Short(b'a')),
                option('c', None, Named::Short(b'c')),
            ])
        );
        assert_eq!(
            scan(TABLE, &words(&["-b", "--"]), Order::Permute),
            Ok(vec![option('b', Some("--"), Named::Short(b'b'))]),
            "a required argument is the next word, whatever it is"
        );
    }

    /// Verifies: REQ-ARG-1. Technique: partition, boundary. Oracle:
    /// specification (`getopt_long(3)`: exact names, prefixes, `=`).
    #[test]
    fn long_names_are_taken_whole_or_by_a_prefix_naming_one_switch() {
        assert_eq!(
            scan(
                TABLE,
                &words(&[
                    "--all", "--al", "--take=1", "--tak", "2", "--talk", "--talk=3", "--verb"
                ]),
                Order::Permute
            ),
            Ok(vec![
                option('a', None, Named::Whole("all")),
                option('a', None, Named::Prefix("all")),
                option('t', Some("1"), Named::Whole("take")),
                option('t', Some("2"), Named::Prefix("take")),
                option('k', None, Named::Whole("talk")),
                option('k', Some("3"), Named::Whole("talk")),
                option('v', None, Named::Prefix("verbose")),
            ])
        );
        assert_eq!(
            scan(TABLE, &words(&["--talk", "x"]), Order::Permute),
            Ok(vec![option('k', None, Named::Whole("talk")), operand("x")]),
            "an optional argument follows `=` only"
        );
        assert_eq!(
            scan(TABLE, &words(&["--take="]), Order::Permute),
            Ok(vec![option('t', Some(""), Named::Whole("take"))]),
            "an empty argument after `=` is an argument"
        );
    }

    /// Verifies: REQ-ARG-1, REQ-ARG-2. Technique: partition. Oracle:
    /// specification (glibc's six diagnostics, `posix/getopt.c`).
    #[test]
    fn every_refusal_is_said_in_glibc_s_words() {
        let cases: &[(&[&str], &[u8])] = &[
            (&["-x"], b"invalid option -- 'x'"),
            (&["-b"], b"option requires an argument -- 'b'"),
            (&["--bogus=1"], b"unrecognized option '--bogus=1'"),
            (
                &["--ta=1"],
                b"option '--ta=1' is ambiguous; possibilities: '--take' '--tall' '--talk'",
            ),
            (&["--take"], b"option '--take' requires an argument"),
            (&["--al=1"], b"option '--all' doesn't allow an argument"),
            (&["---x"], b"unrecognized option '---x'"),
        ];
        for (given, said) in cases {
            let refused = scan(TABLE, &words(given), Order::Permute).expect_err("refused");
            assert_eq!(refused.text(), *said, "{given:?}");
            assert_eq!(refused.to_string().as_bytes(), *said, "{given:?}");
        }
        assert_eq!(
            Refused::InvalidShort(0xc3).line(OsStr::new("prog")),
            b"prog: invalid option -- '\xc3'\n",
            "a refused letter is written as the byte it is"
        );
    }

    /// Verifies: REQ-ARG-8. Technique: boundary (every byte). Oracle:
    /// specification (getopt's letters: a visible ASCII byte but `?`, `:`,
    /// `;` and `-`, which mean the refusal, an argument, `W;` and an
    /// option's dash).
    #[test]
    fn a_letter_is_every_visible_byte_but_the_four_getopt_reserves() {
        let letters: Vec<u8> = (0..=u8::MAX)
            .filter(|byte| Letter::of(*byte).is_some())
            .collect();
        let expected: Vec<u8> = (b'!'..=b'~')
            .filter(|byte| !b"?:;-".contains(byte))
            .collect();
        assert_eq!(letters, expected);
        assert_eq!(Letter::new(b'v').byte(), b'v');
        assert_eq!(char::from(Letter::new(b'v')), 'v');
        for reserved in [b'?', b':', b';', b'-', b' ', 0xc3] {
            assert!(
                std::panic::catch_unwind(|| Letter::new(reserved)).is_err(),
                "{reserved:#04x} made a letter"
            );
        }
    }

    /// Verifies: REQ-ARG-1. Technique: boundary. Oracle: specification
    /// (glibc: `--=x` is the empty prefix; `:` and `;` are never letters).
    #[test]
    fn the_empty_prefix_begins_every_name_and_colon_is_never_a_letter() {
        let one = [Switch {
            short: Some(Letter::new(b'o')),
            long: Some("only"),
            takes: Takes::Nothing,
            key: 'o',
        }];
        assert_eq!(
            scan(&one, &words(&["--=x"]), Order::Permute),
            Err(Refused::LongArgumentUnexpected("only"))
        );
        assert_eq!(
            scan(&one, &words(&["--="]), Order::Permute),
            Err(Refused::LongArgumentUnexpected("only"))
        );
        assert_eq!(
            scan(&one, &words(&["-:"]), Order::Permute),
            Err(Refused::InvalidShort(b':'))
        );
        assert_eq!(
            scan(TABLE, &words(&["--=x"]), Order::Permute),
            Err(Refused::Ambiguous {
                given: OsString::from("=x"),
                candidates: vec!["all", "take", "tall", "talk", "verbose", "verbatim"],
            }),
            "glibc lists the first match and each later one differing from the first"
        );
    }

    /// Verifies: REQ-ARG-1. Technique: state-transition. Oracle:
    /// specification (getopt(3): permutation, `--`, `-`, POSIX order).
    #[test]
    fn operands_mix_with_options_until_the_order_or_a_double_dash_ends_them() {
        let given = words(&["x", "-a", "-", "--", "-b", "--all"]);
        assert_eq!(
            scan(TABLE, &given, Order::Permute),
            Ok(vec![
                operand("x"),
                option('a', None, Named::Short(b'a')),
                operand("-"),
                operand("-b"),
                operand("--all"),
            ])
        );
        assert_eq!(
            scan(TABLE, &given, Order::RequireOrder),
            Ok(vec![
                operand("x"),
                operand("-a"),
                operand("-"),
                operand("--"),
                operand("-b"),
                operand("--all")
            ])
        );
        assert_eq!(
            scan(TABLE, &given, Order::PermuteAlways),
            scan(TABLE, &given, Order::Permute)
        );
    }

    /// Verifies: REQ-ARG-7. Technique: decision-table (each order, with
    /// `POSIXLY_CORRECT` set and unset). Oracle: specification (getopt(3):
    /// the variable makes every scan POSIX's; libtest's grammar permutes
    /// whatever it says).
    #[test]
    fn the_variable_orders_every_scan_but_one_that_permutes_always() {
        for (order, unset, set) in [
            (Order::Permute, Order::Permute, Order::RequireOrder),
            (
                Order::RequireOrder,
                Order::RequireOrder,
                Order::RequireOrder,
            ),
            (
                Order::PermuteAlways,
                Order::PermuteAlways,
                Order::PermuteAlways,
            ),
        ] {
            assert_eq!(order.under(false), unset, "{order:?} unset");
            assert_eq!(order.under(true), set, "{order:?} set");
        }
    }

    /// Verifies: REQ-ARG-1. Technique: state-transition. Oracle:
    /// specification (GNU programs stop at getopt's first refusal).
    #[test]
    fn the_scan_ends_at_its_first_refusal_and_says_nothing_after_it() {
        let given = words(&["-ax", "-a"]);
        let mut scanner = Scanner::new(TABLE, &given, Order::Permute);
        assert_eq!(
            scanner.next(),
            Some(Ok(option('a', None, Named::Short(b'a'))))
        );
        assert_eq!(scanner.next(), Some(Err(Refused::InvalidShort(b'x'))));
        assert_eq!(scanner.next(), None);
    }

    /// Verifies: REQ-ARG-3. Technique: state-transition. Oracle:
    /// specification (a level with commands is read up to its command's
    /// word, as git reads `git -C dir status`).
    #[test]
    fn a_scan_up_to_the_first_operand_leaves_it_and_reads_a_double_dash() {
        let given = words(&["-ab", "x", "run", "-a"]);
        let mut scanner = Scanner::new(TABLE, &given, Order::RequireOrder);
        assert_eq!(
            scanner.options_before_operand(),
            Ok(vec![
                option('a', None, Named::Short(b'a')),
                option('b', Some("x"), Named::Short(b'b')),
            ])
        );
        assert_eq!(scanner.rest(), &words(&["run", "-a"])[..]);
        assert!(!scanner.ended_options());
        let sealed = words(&["--", "-a"]);
        let mut scanner = Scanner::new(TABLE, &sealed, Order::RequireOrder);
        assert_eq!(scanner.options_before_operand(), Ok(Vec::new()));
        assert!(scanner.ended_options());
        assert_eq!(scanner.rest(), &words(&["-a"])[..]);
        let refused = words(&["-x", "run"]);
        assert_eq!(
            Scanner::new(TABLE, &refused, Order::RequireOrder).options_before_operand(),
            Err(Refused::InvalidShort(b'x'))
        );
        let nothing: Vec<OsString> = Vec::new();
        let mut scanner = Scanner::new(TABLE, &nothing, Order::RequireOrder);
        assert_eq!(scanner.options_before_operand(), Ok(Vec::new()));
        assert_eq!(scanner.rest(), &nothing[..]);
    }

    /// Verifies: jq's two-word options (roadmap M24.46). Technique:
    /// partition (after a long option, inside a cluster, at the end, after
    /// a refusal). Oracle: specification (`getopt_long(3)`: a caller reads
    /// `argv[optind]` and advances `optind` past it).
    #[test]
    fn a_word_taken_after_an_option_is_the_next_whole_word_and_the_scan_goes_on_after_it() {
        let given = words(&["--take", "name", "value", "-a", "rest"]);
        let mut scanner = Scanner::new(TABLE, &given, Order::Permute);
        assert_eq!(
            scanner.next(),
            Some(Ok(option('t', Some("name"), Named::Whole("take"))))
        );
        assert_eq!(scanner.take_word(), Some(&OsString::from("value")));
        assert_eq!(
            scanner.next(),
            Some(Ok(option('a', None, Named::Short(b'a'))))
        );
        assert_eq!(scanner.take_word(), Some(&OsString::from("rest")));
        assert_eq!(scanner.take_word(), None, "the end of the words");
        let cluster = words(&["-ab", "x"]);
        let mut scanner = Scanner::new(TABLE, &cluster, Order::Permute);
        assert_eq!(
            scanner.next(),
            Some(Ok(option('a', None, Named::Short(b'a'))))
        );
        assert_eq!(scanner.take_word(), None, "inside a cluster");
        let refused = words(&["-x", "y"]);
        let mut scanner = Scanner::new(TABLE, &refused, Order::Permute);
        assert_eq!(scanner.next(), Some(Err(Refused::InvalidShort(b'x'))));
        assert_eq!(scanner.take_word(), None, "after a refusal");
    }
}
