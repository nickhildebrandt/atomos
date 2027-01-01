// SPDX-License-Identifier: MIT OR Apache-2.0

//! The names an account may have, by the published rules atomos holds them
//! to, each written once (§5d rule 28): the reader of the databases applies
//! none of them ([`crate::passwd`] reads any name a line holds), and each
//! caller says at its call which one its place asks.
//!
//! - [`Rule::Person`] -- Debian's `NAME_REGEX` for a person's account, as
//!   `adduser` checks it: a lower-case ASCII letter, then lower-case ASCII
//!   letters, digits, `_` and `-`.
//! - [`Rule::System`] -- Debian's `SYS_NAME_REGEX` for a system account or
//!   group, as `adduser --system` checks it: the same, or `_` first, as
//!   Debian's own `_apt` begins.
//! - [`Rule::Systemd`] -- the strict form of systemd's
//!   `valid_user_group_name`, which `systemd-sysusers` declares accounts
//!   by: an ASCII letter of either case or `_`, then ASCII letters, digits,
//!   `_` and `-`.
//!
//! Debian's two take at most 32 bytes, what `useradd` takes;
//! systemd's at most 31, the `ut_user` field of a utmp record less its
//! terminating zero. The `$` both of Debian's expressions allow last, for a
//! Samba machine account, is taken by none: atomos makes no such account.
//! adduser 3.152 (Debian 13) widens its defaults to upper case; atomos keeps
//! the lower-case form its accounts are made in.

/// The longest name Debian's rules take, in bytes: what `useradd` takes.
const LONGEST: usize = 32;

/// The longest name systemd's strict rule takes, in bytes.
const LONGEST_OF_SYSTEMD: usize = 31;

/// A published rule of an account's name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Rule {
    /// Debian's `NAME_REGEX`, for a person's account.
    Person,
    /// Debian's `SYS_NAME_REGEX`, for a system account or group.
    System,
    /// systemd's `valid_user_group_name`, strict.
    Systemd,
}

impl Rule {
    /// Whether the rule admits `name`.
    #[must_use]
    pub fn admits(self, name: &str) -> bool {
        let mut bytes = name.bytes();
        let Some(first) = bytes.next() else {
            return false;
        };
        let (first, rest, longest) = match self {
            Self::Person => (first.is_ascii_lowercase(), lower(bytes), LONGEST),
            Self::System => (
                first.is_ascii_lowercase() || first == b'_',
                lower(bytes),
                LONGEST,
            ),
            Self::Systemd => (
                first.is_ascii_alphabetic() || first == b'_',
                bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')),
                LONGEST_OF_SYSTEMD,
            ),
        };
        first && rest && name.len() <= longest
    }
}

/// Whether every byte of `bytes` is a lower-case ASCII letter, a digit, `_`
/// or `-`: what Debian's rules take after the first.
fn lower(mut bytes: std::str::Bytes<'_>) -> bool {
    bytes.all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{LONGEST, LONGEST_OF_SYSTEMD, Rule};

    // Technique: equivalence classes of the first byte and the rest, and the
    // boundary values of each rule's length; oracle: each rule's published
    // text (adduser.conf(5), systemd's src/basic/user-util.c).

    #[test]
    fn debian_s_apt_nobody_and_a_32_byte_name_are_answered_as_each_rule_says() {
        let longest = "a".repeat(LONGEST);
        for (name, person, system, systemd) in [
            ("_apt", false, true, true),
            ("nobody", true, true, true),
            (longest.as_str(), true, true, false),
        ] {
            assert_eq!(Rule::Person.admits(name), person, "{name}");
            assert_eq!(Rule::System.admits(name), system, "{name}");
            assert_eq!(Rule::Systemd.admits(name), systemd, "{name}");
        }
    }

    #[test]
    fn each_rule_takes_its_characters_and_its_length_and_no_more() {
        for rule in [Rule::Person, Rule::System, Rule::Systemd] {
            for name in ["", "1a", "-a", "a.b", "a b", "a:b", "a$", "\u{e9}", "a\n"] {
                assert!(!rule.admits(name), "{rule:?} {name:?}");
            }
            for name in ["a", "a1", "a-b", "a_b", "www-data"] {
                assert!(rule.admits(name), "{rule:?} {name:?}");
            }
        }
        assert!(!Rule::Person.admits(&"a".repeat(LONGEST + 1)));
        assert!(!Rule::System.admits(&"a".repeat(LONGEST + 1)));
        assert!(Rule::Systemd.admits(&"a".repeat(LONGEST_OF_SYSTEMD)));
        for name in ["Ada", "aB"] {
            assert!(!Rule::Person.admits(name), "{name}");
            assert!(!Rule::System.admits(name), "{name}");
            assert!(Rule::Systemd.admits(name), "{name}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Whatever the text, what the person's rule admits the system's
        /// does, and what Debian's system rule admits in 31 bytes systemd's
        /// does: each widens the one before it.
        #[test]
        fn the_rules_widen_in_their_order(name in "[_a-zA-Z0-9.-]{0,34}") {
            if Rule::Person.admits(&name) {
                prop_assert!(Rule::System.admits(&name));
            }
            if Rule::System.admits(&name) && name.len() <= LONGEST_OF_SYSTEMD {
                prop_assert!(Rule::Systemd.admits(&name));
            }
        }
    }
}
