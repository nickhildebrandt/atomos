// SPDX-License-Identifier: Apache-2.0

//! The names and texts the directory's records carry, each a type whose
//! constructor refuses what it may not hold (REQ-IDENTITY-312,
//! REQ-IDENTITY-321).
//!
//! A person's, a group's, a device's and a role's name follow the one
//! grammar every name the operator gives follows (docs/schema/rules.md,
//! "Names"), read by the configuration's own reader, so that no name is
//! written one way in a project's files and another in its directory. A
//! person's and a group's name become an account's and a group's name on a
//! machine (roadmap M6.14), so they are held to what `useradd` takes as the
//! configuration's accounts are: [`ACCOUNT_NAME`] characters at most.

use std::fmt;
use std::str::FromStr;

use atomos_config::schema::units::{ACCOUNT_NAME, is_mail, name_expected};
use atomos_dns::name::{LONGEST_LABEL, is_name};

/// The longest display name, in characters: enough for any person's full
/// name, and a bound for every screen and record that shows one.
pub const DISPLAY_NAME: usize = 256;

/// What the names of atomos's own accounts begin with (§12b:
/// `atomos-greeter`, `atomos-time`, a unit's user of the moment such as
/// `atomos-printd`): what atomos names itself is told apart by its spelling
/// (docs/schema/rules.md, "Names"), so no person or group is ever named as
/// an account atomos makes, in an image built today or one built later.
pub const ATOMOS_ACCOUNTS: &str = "atomos-";

/// The characters Unicode's bidirectional algorithm reads as controls
/// (UAX #9, `Bidi_Control`): in a display name they would show a name in
/// another order than it is stored, so that one person reads as another.
const BIDI_CONTROLS: [char; 12] = [
    '\u{061c}', '\u{200e}', '\u{200f}', '\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}', '\u{202e}',
    '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
];

atomos_error::error! {
    /// Why a text is no name or text of its kind.
    #[error("{text:?} is no {what}: expected {expected}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Malformed {
        /// What it was read as: "account name", "mail address".
        pub what: &'static str,
        /// The text, as it was given.
        pub text: String,
        /// What a text of that kind is.
        pub expected: String,
    }
}

impl Malformed {
    fn of(what: &'static str, text: &str, expected: String) -> Self {
        Self {
            what,
            text: text.to_owned(),
            expected,
        }
    }
}

/// A person's or a group's name: one namespace for both, as a machine's
/// account and its own group share one (REQ-IDENTITY-312).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AccountName(String);

impl AccountName {
    /// Its text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }
}

impl FromStr for AccountName {
    type Err = Malformed;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if is_name(text, ACCOUNT_NAME) && !text.starts_with(ATOMOS_ACCOUNTS) {
            Ok(Self(text.to_owned()))
        } else {
            Err(Malformed::of(
                "account name",
                text,
                format!(
                    "{}, not beginning with `{ATOMOS_ACCOUNTS}`, which atomos's own accounts are \
                     named by",
                    name_expected(ACCOUNT_NAME)
                ),
            ))
        }
    }
}

impl fmt::Display for AccountName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A role's name, as the published configuration's `roles` writes it
/// (roadmap M3.34): the one grammar, one DNS label at most.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RoleName(String);

impl RoleName {
    /// Its text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }
}

impl FromStr for RoleName {
    type Err = Malformed;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if is_name(text, LONGEST_LABEL) {
            Ok(Self(text.to_owned()))
        } else {
            Err(Malformed::of(
                "role name",
                text,
                name_expected(LONGEST_LABEL),
            ))
        }
    }
}

impl fmt::Display for RoleName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A device's name in the directory: the one grammar, one DNS label at most,
/// as a device's name becomes a host name (REQ-IDENTITY-321).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeviceName(String);

impl DeviceName {
    /// Its text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }
}

impl FromStr for DeviceName {
    type Err = Malformed;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if is_name(text, LONGEST_LABEL) {
            Ok(Self(text.to_owned()))
        } else {
            Err(Malformed::of(
                "device name",
                text,
                name_expected(LONGEST_LABEL),
            ))
        }
    }
}

impl fmt::Display for DeviceName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// What a person is called where people read it: one line, no control
/// character, no bidirectional control, no space but U+0020 and none at
/// either end, [`DISPLAY_NAME`] characters at most.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DisplayName(String);

impl DisplayName {
    /// Its text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }
}

impl FromStr for DisplayName {
    type Err = Malformed;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let line = !text.is_empty()
            && text.chars().count() <= DISPLAY_NAME
            && text.chars().all(|character| {
                !character.is_control()
                    && (character == ' ' || !character.is_whitespace())
                    && !BIDI_CONTROLS.contains(&character)
            })
            && text.trim() == text;
        if line {
            Ok(Self(text.to_owned()))
        } else {
            Err(Malformed::of(
                "display name",
                text,
                format!(
                    "one line of text with no control character, no bidirectional control and \
                     no space but U+0020, none at either end, 1 to {DISPLAY_NAME} characters"
                ),
            ))
        }
    }
}

impl fmt::Display for DisplayName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A person's mail address, as the configuration writes one (the glossary's
/// `mail`), held by at most one person (REQ-IDENTITY-321).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Mail(String);

impl Mail {
    /// Its text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }

    /// The address with its letters in lower case: what two addresses are
    /// compared by, since a mail system takes `Ada@` and `ada@` for one
    /// mailbox, and two persons with one mailbox would share every
    /// invitation and reset sent there.
    #[must_use]
    pub fn folded(&self) -> String {
        self.0.to_ascii_lowercase()
    }
}

impl FromStr for Mail {
    type Err = Malformed;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if is_mail(text) {
            Ok(Self(text.to_owned()))
        } else {
            Err(Malformed::of(
                "mail address",
                text,
                "a local part of atoms joined by single dots, `@`, and a domain of two labels \
                 or more in lowercase letters, digits and hyphens"
                    .to_owned(),
            ))
        }
    }
}

impl fmt::Display for Mail {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::{AccountName, DISPLAY_NAME, DeviceName, DisplayName, Mail, Malformed, RoleName};

    /// Verifies: REQ-IDENTITY-312. Technique: boundary. Oracle: specification.
    #[test]
    fn an_account_name_is_taken_at_thirty_two_characters_and_refused_at_thirty_three() {
        let longest = "a".repeat(32);
        assert_eq!(
            longest.parse::<AccountName>().map(|name| name.to_string()),
            Ok(longest.clone())
        );
        let error = format!("{longest}a").parse::<AccountName>().unwrap_err();
        assert_eq!(error.what, "account name");
        assert!(
            error.expected.contains("32 characters at most"),
            "{}",
            atomos_error::said(&error)
        );
    }

    /// Verifies: REQ-IDENTITY-312. Technique: partition. Oracle: specification.
    #[test]
    fn an_account_name_is_lowercase_letters_digits_and_hyphens_beginning_with_a_letter() {
        for taken in ["ada", "a", "ada-lovelace", "r2d2"] {
            assert_eq!(taken.parse::<AccountName>().unwrap().text(), taken);
        }
        for refused in [
            "", "Ada", "2ada", "-ada", "ada-", "ada_l", "ada.l", "ada l", "\u{e4}da",
        ] {
            assert!(refused.parse::<AccountName>().is_err(), "{refused:?}");
        }
        // atomos's own accounts' spelling, today's and any later one's.
        for refused in ["atomos-greeter", "atomos-printd", "atomos-"] {
            let error = refused.parse::<AccountName>().unwrap_err();
            assert!(
                error.expected.contains("not beginning with `atomos-`"),
                "{}",
                atomos_error::said(&error)
            );
        }
        assert_eq!(
            "atomosfan".parse::<AccountName>().unwrap().text(),
            "atomosfan"
        );
    }

    /// Verifies: REQ-IDENTITY-321. Technique: boundary. Oracle: specification.
    #[test]
    fn a_role_s_and_a_device_s_name_are_taken_at_sixty_three_characters_and_refused_at_sixty_four()
    {
        let longest = "r".repeat(63);
        assert_eq!(longest.parse::<RoleName>().unwrap().text(), longest);
        assert_eq!(longest.parse::<DeviceName>().unwrap().text(), longest);
        assert_eq!(longest.parse::<RoleName>().unwrap().to_string(), longest);
        assert_eq!(longest.parse::<DeviceName>().unwrap().to_string(), longest);
        let longer = format!("{longest}r");
        assert_eq!(longer.parse::<RoleName>().unwrap_err().what, "role name");
        assert_eq!(
            longer.parse::<DeviceName>().unwrap_err().what,
            "device name"
        );
    }

    /// Verifies: REQ-IDENTITY-312. Technique: boundary. Oracle: specification.
    #[test]
    fn a_display_name_is_one_trimmed_line_of_at_most_its_bound_in_characters() {
        let both_ways = "Jos\u{e9} \u{627}\u{644}\u{62e}\u{648}\u{627}\u{631}\u{632}\u{645}\u{64a}";
        assert_eq!(both_ways.parse::<DisplayName>().unwrap().text(), both_ways);
        let longest = "\u{e4}".repeat(DISPLAY_NAME);
        assert_eq!(longest.parse::<DisplayName>().unwrap().text(), longest);
        assert_eq!(
            "Ada Lovelace".parse::<DisplayName>().unwrap().to_string(),
            "Ada Lovelace"
        );
        let longer = format!("{longest}\u{e4}");
        for refused in [
            "",
            " Ada",
            "Ada ",
            "Ada\nLovelace",
            "Ada\tL",
            "Ada\u{2028}L",
            "Ada\u{2029}L",
            "Ada\u{a0}L",
            "Ada\u{202e}ecalevoL",
            "Ada\u{2067}L\u{2069}",
            longer.as_str(),
        ] {
            let error = refused.parse::<DisplayName>().unwrap_err();
            assert_eq!(error.what, "display name", "{refused:?}");
        }
    }

    /// Verifies: REQ-IDENTITY-321. Technique: partition. Oracle: specification.
    #[test]
    fn a_mail_address_is_read_by_the_configuration_s_grammar_and_compared_folded() {
        let mail: Mail = "Ada.Lovelace@example.org".parse().unwrap();
        assert_eq!(mail.text(), "Ada.Lovelace@example.org");
        assert_eq!(mail.to_string(), "Ada.Lovelace@example.org");
        assert_eq!(mail.folded(), "ada.lovelace@example.org");
        let error = "ada@localhost".parse::<Mail>().unwrap_err();
        assert_eq!(
            error,
            Malformed {
                what: "mail address",
                text: "ada@localhost".to_owned(),
                expected: error.expected.clone(),
            }
        );
        assert!(
            error
                .to_string()
                .starts_with("\"ada@localhost\" is no mail address: expected")
        );
    }
}
