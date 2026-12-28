// SPDX-License-Identifier: Apache-2.0

//! The one matcher of shell patterns in atomos: whether a name matches a
//! pattern as `fnmatch(3)` decides it -- POSIX.1-2024's "Pattern Matching
//! Notation" (XCU 2.14) as the GNU C library reads it, the library the
//! programs atomos follows match with: systemd's presets, dpkg's path
//! filters, kmod's aliases, `sh`'s `case`. The CI's own lists are matched
//! by it too, and Cargo's members, as the one reading atomos has of them
//! (Cargo itself reads them by Rust's `glob`, which `atomos-cargo`
//! refuses where it differs).
//!
//! A pattern is read character by character:
//!
//! - `*` matches any run of characters, none included; `?` exactly one.
//! - `[...]` matches one character of a set: characters, ranges `a-z`
//!   (by the characters' values, as the C locale orders them), the
//!   classes `[:alpha:]` and their eleven siblings, an equivalence class
//!   `[=c=]` and a collating symbol `[.c.]` of one character; a `!` or a
//!   `^` first takes the set's complement, and a `]` first is a member. A
//!   `[` that no `]` closes is the character itself.
//! - `\` takes the character after it as itself, unless
//!   [`Flags::NOESCAPE`] makes it a character of its own.
//! - Every other character matches itself.
//!
//! [`Flags::PATHNAME`] keeps every wildcard from matching a `/`, which
//! only a `/` in the pattern matches, and [`Flags::PERIOD`] a name's
//! leading `.` -- after every `/` too where both are given -- which only
//! a `.` in the pattern matches.
//!
//! **The GNU C library's reading, quirks included.** The matcher is a
//! port of glibc 2.41's `posix/fnmatch_loop.c` (the paths a C locale and
//! no `FNM_EXTMATCH` take), not a reading of the standard of its own: where
//! the standard leaves a case open or glibc answers it unexpectedly, the
//! answer is glibc's, since what atomos matches is what those programs
//! matched. So a malformed class (`[[:nosuch:]]`) or collating symbol
//! matches nothing; a `*` facing a leading `.` under [`Flags::PERIOD`]
//! fails even where it could take nothing; and with
//! [`Flags::PATHNAME`], a `*` followed by an escaped `\/` matches no `/`.
//! glibc's own test of the reading, an oracle test of this crate, holds
//! every answer to the C library's over generated patterns and names.
//!
//! **Five departures, each said.** A class holds the characters the
//! POSIX locale puts in it, ASCII alone: glibc in a UTF-8 locale puts the
//! other scripts' letters and digits into `[:alpha:]` and the rest too,
//! by tables of its locale, which a name atomos matches never needs. A
//! range orders characters by their code points, as the POSIX locale's
//! collation does: glibc orders them by its locale's collation table,
//! which in `C.UTF-8` knows no character beyond U+00FF (beyond ASCII,
//! where `LC_COLLATE` is `C.UTF-8` too), and there a character it does not
//! know is in no range, and a range whose last end it does not know holds
//! its first end alone. Where
//! glibc in a multibyte locale finds no match by characters, it tries
//! again byte by byte (`fnmatch.c`), so that `??` matches `e` with an
//! acute accent; [`matches()`] matches by characters alone, and
//! [`matches_bytes`] by bytes alone, as the C locale does. A `^` first in
//! a set is its complement whatever the environment says, as glibc reads
//! it unless `POSIXLY_CORRECT` is set. And a NUL is a character like any
//! other, where C's strings end at it.
//!
//! ```
//! use atomos_fnmatch::{Flags, matches};
//!
//! assert!(matches("*.service", "ssh.service", Flags::NONE));
//! // A wildcard takes no `/` of a path, and no leading `.`.
//! assert!(!matches("etc/*", "etc/ssh/sshd_config", Flags::PATHNAME));
//! assert!(!matches("*", ".profile", Flags::PERIOD));
//! assert!(matches(".*", ".profile", Flags::PERIOD));
//! ```
//!
//! **Time.** Each `*` keeps the one place it was taken up to, and what
//! follows it is tried at each later place only until it reaches the next
//! `*`: a pattern of `m` characters against a name of `n` takes a step for
//! each pair at most, never the exponential count of a backtracking
//! matcher (`a*a*a*a*b` against a long run of `a`). A `[` that no `]`
//! closes is read to the pattern's end each time it is met, as glibc reads
//! it, so that such patterns take up to `m` times as many: polynomial
//! still.

#![forbid(unsafe_code)]

mod matcher;

use std::ops::BitOr;

use matcher::Matcher;

/// How a pattern is read: `fnmatch(3)`'s flags, each a set of one, joined
/// by `|`. The default reads it as `fnmatch(3)` with no flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Flags(u8);

impl Flags {
    /// No flag: `*`, `?` and a set match a `/` and a leading `.` too, and
    /// `\` escapes.
    pub const NONE: Self = Self(0);
    /// `FNM_PATHNAME`: a `/` of the name is matched only by a `/` of the
    /// pattern, never by `*`, `?` or a set.
    pub const PATHNAME: Self = Self(1);
    /// `FNM_NOESCAPE`: `\` is a character like any other.
    pub const NOESCAPE: Self = Self(2);
    /// `FNM_PERIOD`: a leading `.` of the name -- its first character, and
    /// with [`Flags::PATHNAME`] the first after each `/` -- is matched only
    /// by a `.` of the pattern.
    pub const PERIOD: Self = Self(4);

    /// These flags and those of `other`: `|` where a constant needs it.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether every flag of `other` is one of these.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// These flags without those of `other`.
    #[must_use]
    const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }
}

impl BitOr for Flags {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        self.union(other)
    }
}

/// Whether `name` matches `pattern` whole, as `fnmatch(3)` with `flags`
/// decides it, character by character.
#[must_use]
pub fn matches(pattern: &str, name: &str, flags: Flags) -> bool {
    Matcher::new(pattern, name).matched(flags)
}

/// Whether `name` matches `pattern` whole, as `fnmatch(3)` with `flags`
/// decides it in the C locale, byte by byte: a byte above 127 is one
/// character, of no class.
#[must_use]
pub fn matches_bytes(pattern: &[u8], name: &[u8], flags: Flags) -> bool {
    Matcher::new(pattern, name).matched(flags)
}

/// The pattern that matches `text` alone: each character that is a
/// pattern's own -- `*`, `?`, `[` and `\` -- taken as itself by a `\`
/// before it. A pattern is made of what a person typed or a file holds
/// as text by joining such runs with the wildcards the caller means, and
/// read without [`Flags::NOESCAPE`].
#[must_use]
pub fn literal(text: &str) -> String {
    let mut pattern = String::with_capacity(text.len());
    for character in text.chars() {
        if matches!(character, '*' | '?' | '[' | '\\') {
            pattern.push('\\');
        }
        pattern.push(character);
    }
    pattern
}
