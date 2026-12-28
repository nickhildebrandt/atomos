// SPDX-License-Identifier: Apache-2.0
//
// The rule is systemd's (v263, src/basic/socket-util.c), written anew.

//! A network interface's name, held to the one rule every crate of atomos
//! names a card by: systemd's `ifname_valid_full` without flags (v263,
//! `src/basic/socket-util.c:784-829`, its characters by
//! `ifname_valid_char`, `:768-782`), the strictest of the programs that
//! read the names atomos writes (D-20261227-1327-2, systemd first). Its
//! differential test asks Debian's systemd 257.13, the pinned oracle
//! (`tests/interface_name.rs`).
//!
//! The kernel's own rule (`dev_valid_name`, `net/core/dev.c`) is looser: it
//! takes `%`, which it reads as a pattern it fills with a number of its
//! choosing (`dev_prep_valid_name`), white space but for the usual six
//! characters, bytes beyond ASCII, `all`, `default` and names of digits
//! alone. systemd refuses each of them, and so does this type. A narrower
//! rule -- a composition's device, Kea's interfaces -- is a narrowing on top
//! of it, never a rule beside it.
//!
//! ```
//! use atomos_interface_name::{InterfaceName, Unnamed};
//!
//! let card = InterfaceName::read("wlp0s20f3")?;
//! assert_eq!(card.word(), "wlp0s20f3");
//! assert!(matches!(InterfaceName::read("0x7"), Err(Unnamed::Index(_))));
//! assert!(matches!(InterfaceName::read("all"), Err(Unnamed::Settings(_))));
//! # Ok::<(), Unnamed>(())
//! ```

#![forbid(unsafe_code)]

use std::fmt;
use std::str::FromStr;

/// A network interface's name that every program on the machine takes:
/// what [`InterfaceName::read`] reads.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InterfaceName(String);

/// Why a text is no interface's name: the first part of systemd's rule it
/// breaks, in the order systemd asks them.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unnamed {
    /// No bytes at all.
    #[error("an interface's name is not empty")]
    Empty,
    /// A number the kernel's interface indexes are told by, as systemd's
    /// `parse_ifindex` reads one -- `7`, `+7`, `0x7`, `0b111`, `0o7`:
    /// systemd reads it as an index, never a name.
    #[error("{0:?} reads as an interface's index, never as its name")]
    Index(String),
    /// Sixteen bytes or more: `IFNAMSIZ` holds fifteen and the zero that
    /// ends them.
    #[error("an interface's name is at most 15 bytes, not {0}")]
    Long(usize),
    /// `.` or `..`, which name a directory in sysfs, not a card.
    #[error("{0:?} names a directory, not an interface")]
    Directory(String),
    /// `all` or `default`, the sysctl directories every card's settings are
    /// beside (`/proc/sys/net/ipv4/conf/all`).
    #[error("{0:?} is a directory of the kernel's settings of every interface, not a name")]
    Settings(String),
    /// A byte that is no printable ASCII but space, or one of `%`, `:`
    /// and `/`.
    #[error("byte {at} of an interface's name is {found:?}, which no name holds: {why}")]
    Character {
        /// Its place, counted from 1.
        at: usize,
        /// What stands there.
        found: char,
        /// Why no name holds it.
        why: &'static str,
    },
    /// Digits alone, which are no index -- nought, or past an index's
    /// range -- and would be read as one.
    #[error("{0:?} is digits alone, which a reader takes for an interface's index")]
    Numeric(String),
}

impl InterfaceName {
    /// The longest name, in bytes: `IFNAMSIZ` less the zero that ends it.
    pub const LONGEST: usize = 15;

    /// The name `text` is, held to systemd's rule: 1 to 15 bytes, each of
    /// 33 to 126 but `%`, `:` and `/`; not a number systemd reads as an
    /// index; not digits alone; neither `.`, `..`, `all` nor `default`.
    ///
    /// # Errors
    ///
    /// [`Unnamed`]: the first part of the rule `text` breaks.
    pub fn read(text: &str) -> Result<Self, Unnamed> {
        // ifname_valid_full, :793-794.
        if text.is_empty() {
            return Err(Unnamed::Empty);
        }
        // :796-798: a valid ifindex is no name without IFNAME_VALID_NUMERIC.
        if is_index(text) {
            return Err(Unnamed::Index(text.to_owned()));
        }
        // :800-806: strlen(p) >= IFNAMSIZ.
        if text.len() > Self::LONGEST {
            return Err(Unnamed::Long(text.len()));
        }
        // :808-809: dot_or_dot_dot.
        if matches!(text, "." | "..") {
            return Err(Unnamed::Directory(text.to_owned()));
        }
        // :811-814: "to avoid collisions with the special sysctl
        // directories /proc/sys/net/{ipv4,ipv6}/conf/{all,default}".
        if matches!(text, "all" | "default") {
            return Err(Unnamed::Settings(text.to_owned()));
        }
        // :816-821 and ifname_valid_char, :768-782.
        for (index, found) in text.chars().enumerate() {
            let why = match found {
                ':' => "colons name the kernel's legacy aliases",
                '/' => "slashes part a path in sysfs",
                '%' => "the kernel fills `%d` with a number of its choosing",
                '!'..='~' => continue,
                _ => "a name is printable ASCII without space",
            };
            return Err(Unnamed::Character {
                at: index + 1,
                found,
                why,
            });
        }
        // :823-826: "fully numeric but didn't parse as valid ifindex".
        if text.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(Unnamed::Numeric(text.to_owned()));
        }
        Ok(Self(text.to_owned()))
    }

    /// The name, as the kernel is told it.
    #[must_use]
    pub fn word(&self) -> &str {
        &self.0
    }
}

/// Whether systemd's `parse_ifindex` (src/basic/parse-util.c) reads `text`
/// as an interface's index: `safe_atoi`, which takes `0b` and `0o` before
/// anything (`mangle_base`) and then asks the C library's `strtol` in base
/// 2 or 8, or else in base 0 -- a sign, then in base 0 `0x` and
/// hexadecimal, `0b` and binary, `0` and octal, or decimal, and in base 2 a
/// `0b` again (glibc 2.38 and C23) -- to the end of the text, an `int`
/// above nought. White space, which `safe_atoi` skips first, is no character of
/// a name and refused in its place. Held to systemd's own reading by the
/// oracle test `systemd_s_network_generator_takes_the_names_the_rule_takes`.
fn is_index(text: &str) -> bool {
    let (unsigned, radix) = match text.get(..2) {
        Some("0b" | "0B") => (&text[2..], Some(2)),
        Some("0o" | "0O") => (&text[2..], Some(8)),
        _ => (text, None),
    };
    let (negative, digits) = match unsigned.as_bytes().first() {
        Some(b'+') => (false, &unsigned[1..]),
        Some(b'-') => (true, &unsigned[1..]),
        _ => (false, unsigned),
    };
    let (digits, radix) = match radix {
        // strtol's base 2 takes its own `0b` once more, where a binary
        // digit follows it; base 8 takes no `0o`.
        Some(2) => match digits.get(..2) {
            Some("0b" | "0B") if digits[2..].starts_with(['0', '1']) => (&digits[2..], 2),
            _ => (digits, 2),
        },
        Some(radix) => (digits, radix),
        // strtol's base 0: `0x` and `0b` only where a digit of their base
        // follows, else the `0` is read alone and the letter is left over.
        None => match digits.get(..2) {
            Some("0x" | "0X")
                if digits[2..].starts_with(|digit: char| digit.is_ascii_hexdigit()) =>
            {
                (&digits[2..], 16)
            }
            Some("0b" | "0B") if digits[2..].starts_with(['0', '1']) => (&digits[2..], 2),
            _ if digits.starts_with('0') => (digits, 8),
            _ => (digits, 10),
        },
    };
    if negative || digits.is_empty() {
        // A negative number or nought is no index; no digit is no number.
        return false;
    }
    // Past `int`'s range is ERANGE, no index; a byte no digit leaves the
    // text unread to its end, EINVAL.
    i32::from_str_radix(digits, radix).is_ok_and(|index| index > 0)
        && !digits.starts_with(['+', '-'])
}

impl fmt::Display for InterfaceName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for InterfaceName {
    type Err = Unnamed;

    /// [`InterfaceName::read`].
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::read(text)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{InterfaceName, Unnamed, is_index};

    /// The kernel's own rule, `dev_valid_name` (net/core/dev.c): 1 to 15
    /// bytes, none of them `/`, `:`, white space (`isspace`) or a zero, and
    /// neither `.` nor `..`.
    fn kernel_takes(name: &str) -> bool {
        !name.is_empty()
            && name.len() <= 15
            && name != "."
            && name != ".."
            && !name
                .bytes()
                .any(|byte| matches!(byte, b'/' | b':' | 0 | b' ' | b'\t'..=b'\r'))
    }

    /// Verifies: REQ-NET-827. Technique: partition. Oracle: specification
    /// (systemd v263's own cases, src/test/test-socket-util.c,
    /// `TEST(ifname_valid)`, those of flags 0).
    /// Every case systemd's test asks of the rule without flags is answered
    /// as systemd answers it.
    #[test]
    fn systemd_s_own_cases_are_answered_as_systemd_answers_them() {
        for taken in ["foo", "eth0", "a99", "99a", "foo.bar", "xxxxxxxxxxxxxxx"] {
            assert_eq!(
                InterfaceName::read(taken).map(|name| name.word().to_owned()),
                Ok(taken.to_owned())
            );
        }
        for refused in [
            "0",
            "99",
            "",
            " ",
            " foo",
            "bar\n",
            ".",
            "..",
            "x:y",
            "xxxxxxxxxxxxxxxx",
        ] {
            assert!(InterfaceName::read(refused).is_err(), "{refused:?}");
        }
    }

    /// Verifies: REQ-NET-827. Technique: partition, boundary. Oracle:
    /// specification (systemd v263 src/basic/socket-util.c:768-829 and
    /// `parse-util.c`'s `parse_ifindex`, `safe_atoi` and `mangle_base`).
    /// Each part of the rule refuses with its own reason, in systemd's
    /// order: 15 bytes are taken and 16 refused; a sign, `0x`, `0b` and
    /// `0o` make an index of a number, and a number that is no index -- a
    /// negative one, nought, one past `int`, a prefix with no digit after
    /// it -- is a name where it is not digits alone.
    #[test]
    fn each_part_of_the_rule_refuses_with_its_reason() {
        let refused = |text: &str| InterfaceName::read(text).expect_err(text);
        assert_eq!(refused(""), Unnamed::Empty);
        for index in [
            "7",
            "+7",
            "0x7",
            "0X1f",
            "0b111",
            "0B1",
            "0o7",
            "0O17",
            "017",
            "2147483647",
        ] {
            assert_eq!(refused(index), Unnamed::Index(index.to_owned()), "{index}");
        }
        for numeric in ["0", "00", "2147483648", "99999999999999"] {
            assert_eq!(
                refused(numeric),
                Unnamed::Numeric(numeric.to_owned()),
                "{numeric}"
            );
        }
        for index in ["+0b1", "0b0b1", "0B0b1", "0b+0b1"] {
            assert_eq!(refused(index), Unnamed::Index(index.to_owned()), "{index}");
        }
        for name in [
            "+0b2",
            "0b-0b1",
            "0b0b2",
            "0o0o7",
            "-0b1",
            "+0o7",
            "-7",
            "0x",
            "0x0",
            "0xg",
            "0b",
            "0b2",
            "0o8",
            "-0x5",
            "0x80000000",
        ] {
            assert!(InterfaceName::read(name).is_ok(), "{name}");
        }
        assert_eq!(refused("enp0s31f6-guests"), Unnamed::Long(16));
        assert!(InterfaceName::read("enp0s31f6-guest").is_ok());
        assert_eq!(refused("."), Unnamed::Directory(".".to_owned()));
        assert_eq!(refused(".."), Unnamed::Directory("..".to_owned()));
        assert!(InterfaceName::read("...").is_ok());
        assert_eq!(refused("all"), Unnamed::Settings("all".to_owned()));
        assert_eq!(refused("default"), Unnamed::Settings("default".to_owned()));
        assert!(InterfaceName::read("All").is_ok());
        for (text, at, found) in [
            ("eth%d", 4, '%'),
            ("eth0:1", 5, ':'),
            ("a/b", 2, '/'),
            ("a b", 2, ' '),
            ("a\u{7f}", 2, '\u{7f}'),
            ("br\u{e9}", 3, '\u{e9}'),
            ("a\u{0}", 2, '\u{0}'),
        ] {
            assert!(
                matches!(refused(text), Unnamed::Character { at: place, found: byte, .. } if place == at && byte == found),
                "{text:?}"
            );
        }
        assert_eq!(
            refused("eth%d").to_string(),
            "byte 4 of an interface's name is '%', which no name holds: the kernel fills `%d` \
             with a number of its choosing"
        );
        assert_eq!(
            refused("all").to_string(),
            "\"all\" is a directory of the kernel's settings of every interface, not a name"
        );
        assert_eq!(
            refused("+7").to_string(),
            "\"+7\" reads as an interface's index, never as its name"
        );
        assert_eq!(
            refused("0").to_string(),
            "\"0\" is digits alone, which a reader takes for an interface's index"
        );
        assert_eq!(
            refused("enp0s31f6-guests").to_string(),
            "an interface's name is at most 15 bytes, not 16"
        );
        assert_eq!(
            refused(".").to_string(),
            "\".\" names a directory, not an interface"
        );
        assert_eq!(refused("").to_string(), "an interface's name is not empty");
        assert_eq!(
            "eth0".parse::<InterfaceName>().map(|name| name.to_string()),
            Ok("eth0".to_owned())
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-NET-827. Technique: property. Oracle: specification
        /// (the kernel's `dev_valid_name` is looser: every name systemd's rule
        /// takes the kernel takes, and the kernel's names it refuses hold a
        /// `%`, a byte beyond printable ASCII, or are `all`, `default`, an
        /// index or digits).
        #[test]
        fn every_name_taken_is_the_kernel_s_and_what_only_the_kernel_takes_is_named(
            text in "[a-z0-9%:/ .\\x7f\\u{e9}+-]{0,17}"
        ) {
            match InterfaceName::read(&text) {
                Ok(name) => {
                    prop_assert!(kernel_takes(name.word()));
                    prop_assert_eq!(name.word(), text.as_str());
                }
                Err(_) if kernel_takes(&text) => {
                    prop_assert!(
                        text.contains('%')
                            || text.bytes().any(|byte| !(b'!'..=b'~').contains(&byte))
                            || matches!(text.as_str(), "all" | "default")
                            || is_index(&text)
                            || text.bytes().all(|byte| byte.is_ascii_digit()),
                        "{:?}", text
                    );
                }
                Err(_) => {}
            }
        }
    }
}
