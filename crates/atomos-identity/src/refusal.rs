// SPDX-License-Identifier: Apache-2.0

//! Why the directory refuses an act: each refusal names the one rule that
//! refused it, and a refused act changes nothing (REQ-IDENTITY-319).

use std::fmt;

/// A rule of the directory an act can break.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Rule {
    /// A record is added only under an identifier no record of any kind is
    /// or was kept under (REQ-IDENTITY-320).
    IdentifierUsed,
    /// A person's or a group's name is held by no other person or group
    /// (REQ-IDENTITY-312).
    NameHeld,
    /// No person or group takes a name an image of the project uses for an
    /// account or a group (REQ-IDENTITY-313).
    SystemAccount,
    /// A published configuration is taken only while no person or group
    /// holds a name its images use for an account or a group
    /// (REQ-IDENTITY-313).
    SystemAccountHeld,
    /// A published configuration that withdraws a role still assigned is
    /// taken, ending those assignments, only when its act confirms it
    /// (REQ-IDENTITY-318).
    WithdrawalUnconfirmed,
    /// A mail address belongs to at most one person (REQ-IDENTITY-321).
    MailHeld,
    /// A device's name is held by no other device (REQ-IDENTITY-321).
    DeviceNameHeld,
    /// What an act names is a person of the directory (REQ-IDENTITY-314).
    NoSuchPerson,
    /// What an act names is a group of the directory (REQ-IDENTITY-314).
    NoSuchGroup,
    /// What an act names is a device of the directory (REQ-IDENTITY-314).
    NoSuchDevice,
    /// A role is assigned only from the catalogue (REQ-IDENTITY-315).
    RoleNotInCatalogue,
    /// A person is removed only once disabled (REQ-IDENTITY-317).
    StillActive,
    /// An act changes something, so that the ledger records only changes.
    Unchanged,
}

impl Rule {
    /// Every rule, in the order above.
    pub const ALL: [Self; 13] = [
        Self::IdentifierUsed,
        Self::NameHeld,
        Self::SystemAccount,
        Self::SystemAccountHeld,
        Self::WithdrawalUnconfirmed,
        Self::MailHeld,
        Self::DeviceNameHeld,
        Self::NoSuchPerson,
        Self::NoSuchGroup,
        Self::NoSuchDevice,
        Self::RoleNotInCatalogue,
        Self::StillActive,
        Self::Unchanged,
    ];

    /// Its word, as a refusal names it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::IdentifierUsed => "identifier-used",
            Self::NameHeld => "name-held",
            Self::SystemAccount => "system-account",
            Self::SystemAccountHeld => "system-account-held",
            Self::WithdrawalUnconfirmed => "withdrawal-unconfirmed",
            Self::MailHeld => "mail-held",
            Self::DeviceNameHeld => "device-name-held",
            Self::NoSuchPerson => "no-such-person",
            Self::NoSuchGroup => "no-such-group",
            Self::NoSuchDevice => "no-such-device",
            Self::RoleNotInCatalogue => "role-not-in-catalogue",
            Self::StillActive => "still-active",
            Self::Unchanged => "unchanged",
        }
    }
}

impl fmt::Display for Rule {
    /// The rule, as a sentence about what breaks it.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::IdentifierUsed => {
                "a record of the directory is or was kept under that identifier, which is never \
                 given again"
            }
            Self::NameHeld => "a person or a group of the directory holds that name",
            Self::SystemAccount => {
                "an image of the project uses that name for an account or a group, which no \
                 person or group of the directory takes"
            }
            Self::SystemAccountHeld => {
                "an image of the published configuration uses for an account or a group a name a \
                 person or a group of the directory holds: remove that person, once disabled, or \
                 that group, or the package that makes the account"
            }
            Self::WithdrawalUnconfirmed => {
                "the published configuration withdraws a role still assigned, and ends its \
                 assignments only when the publish is confirmed"
            }
            Self::MailHeld => "another person of the directory has that mail address",
            Self::DeviceNameHeld => "another device of the directory holds that name",
            Self::NoSuchPerson => "the directory has no such person",
            Self::NoSuchGroup => "the directory has no such group",
            Self::NoSuchDevice => "the directory has no such device",
            Self::RoleNotInCatalogue => {
                "the published configuration defines no such role, and rights arise only there"
            }
            Self::StillActive => "a person is removed only once disabled",
            Self::Unchanged => "the act would change nothing",
        })
    }
}

atomos_error::error! {
    /// An act the directory refused: the rule, and what the act named that
    /// broke it.
    #[error("refused: {subject}: {rule} (rule {})", rule.word())]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Refusal {
        /// The rule.
        pub rule: Rule,
        /// What broke it, in words: the name, the person, the group.
        pub subject: String,
    }
}

atomos_error::error! {
    /// Why an act was not done: the directory refused it, or its store failed.
    #[derive(Debug)]
    pub enum Error<Failure: std::error::Error + 'static> {
        /// The directory refused it, by a rule.
        #[error(transparent)]
        Refused(Refusal),
        /// The store could not be read or written.
        Store(#[source] Failure),
    }
}

impl<Failure: std::error::Error + 'static> fmt::Display for Error<Failure> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(inner) => fmt::Display::fmt(inner, formatter),
            Self::Store(..) => formatter.write_str("the directory's store failed"),
        }
    }
}

impl<Failure: std::error::Error + 'static> Error<Failure> {
    /// The refusal, where the directory refused.
    #[must_use]
    pub const fn refusal(&self) -> Option<&Refusal> {
        match self {
            Self::Refused(refusal) => Some(refusal),
            Self::Store(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Refusal, Rule};

    /// Verifies: REQ-IDENTITY-319. Technique: exhaustive. Oracle: specification.
    #[test]
    fn every_rule_is_named_by_its_word_and_said_as_what_breaks_it() {
        let said: Vec<(&str, String)> = Rule::ALL
            .iter()
            .map(|rule| (rule.word(), rule.to_string()))
            .collect();
        assert_eq!(
            said,
            [
                (
                    "identifier-used",
                    "a record of the directory is or was kept under that identifier, which is \
                     never given again"
                        .to_owned()
                ),
                (
                    "name-held",
                    "a person or a group of the directory holds that name".to_owned()
                ),
                (
                    "system-account",
                    "an image of the project uses that name for an account or a group, which no \
                     person or group of the directory takes"
                        .to_owned()
                ),
                (
                    "system-account-held",
                    "an image of the published configuration uses for an account or a group a \
                     name a person or a group of the directory holds: remove that person, once \
                     disabled, or that group, or the package that makes the account"
                        .to_owned()
                ),
                (
                    "withdrawal-unconfirmed",
                    "the published configuration withdraws a role still assigned, and ends its \
                     assignments only when the publish is confirmed"
                        .to_owned()
                ),
                (
                    "mail-held",
                    "another person of the directory has that mail address".to_owned()
                ),
                (
                    "device-name-held",
                    "another device of the directory holds that name".to_owned()
                ),
                (
                    "no-such-person",
                    "the directory has no such person".to_owned()
                ),
                (
                    "no-such-group",
                    "the directory has no such group".to_owned()
                ),
                (
                    "no-such-device",
                    "the directory has no such device".to_owned()
                ),
                (
                    "role-not-in-catalogue",
                    "the published configuration defines no such role, and rights arise only \
                     there"
                        .to_owned()
                ),
                (
                    "still-active",
                    "a person is removed only once disabled".to_owned()
                ),
                ("unchanged", "the act would change nothing".to_owned()),
            ]
        );
        let refusal = Refusal {
            rule: Rule::StillActive,
            subject: "the person ada".to_owned(),
        };
        assert_eq!(
            refusal.to_string(),
            "refused: the person ada: a person is removed only once disabled (rule still-active)"
        );
    }
}
