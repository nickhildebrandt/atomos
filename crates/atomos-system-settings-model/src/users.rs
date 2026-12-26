// SPDX-License-Identifier: GPL-3.0-or-later

//! The Users page: GNOME Settings' `panels/system/users/cc-user-page.blp`,
//! the person's own account, made of what accountsservice says of it
//! (`org.freedesktop.Accounts.User`'s `RealName`, `UserName` and
//! `IconFile`; decision 0241).
//!
//! accountsservice reads a person from the C library's name service --
//! `/etc/passwd`, which the system configuration's `users` module writes,
//! or atomos Identity's persons where Identity is switched on (Q-483) --
//! and keeps the picture the login screen and the lock screen show before
//! a home is open. On atomos a person's name is the configuration's or
//! Identity's, never changed on one machine: so the page shows it, read
//! only, with a line that says where it is set. Upstream's other rows --
//! the password, fingerprints, automatic login, administrator, language,
//! another person's account -- are not ported (roadmap M22.78).

use atomos_gettext::Message;

use crate::text::Text;
use crate::view::{Group, Kind, Row, View};

/// The page's messages: upstream's, and the port's own.
pub mod messages {
    use atomos_gettext::Message;

    /// The name's row.
    pub const NAME: Message = Message::new("_Name");
    /// Where the name is set: the port's.
    pub const NAME_LINE: Message =
        Message::new("Set by the system configuration or the organisation's identity service");
}

/// What accountsservice says of the person.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Person {
    /// `RealName`: the name a person is shown by; empty for none.
    pub name: String,
    /// `UserName`: the account's name.
    pub account: String,
    /// `IconFile`: the picture's file, where it has one.
    pub picture: Option<String>,
}

/// The name the person is shown by: their name, or their account's where
/// they have none, as upstream's `get_real_or_user_name` takes it.
impl std::fmt::Display for Person {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.name.trim().is_empty() {
            formatter.write_str(&self.account)
        } else {
            formatter.write_str(&self.name)
        }
    }
}

/// What the page shows of `person`: their picture, or their initials
/// where they have none, and their name.
#[must_use]
pub fn view(person: &Person) -> View {
    let shown = person.to_string();
    View {
        groups: vec![
            Group {
                key: "picture",
                title: None,
                description: None,
                header: Vec::new(),
                rows: vec![Row::new(
                    "picture",
                    Text::verbatim(&shown),
                    Kind::Picture(person.picture.clone()),
                )],
            },
            Group {
                key: "account",
                title: None,
                description: None,
                header: Vec::new(),
                rows: vec![
                    Row::new(
                        "name",
                        Text::of(messages::NAME),
                        Kind::Value(Some(Text::verbatim(&shown))),
                    )
                    .under(Text::of(messages::NAME_LINE)),
                ],
            },
        ],
        status: None,
    }
}

/// Every message the page can show.
#[must_use]
pub fn all() -> Vec<Message> {
    vec![messages::NAME, messages::NAME_LINE]
}

#[cfg(test)]
mod tests {
    use super::{Person, all, messages, view};
    use crate::text::Text;
    use crate::view::Kind;

    #[test]
    fn the_person_s_picture_and_name_are_shown() {
        let person = Person {
            name: String::from("Ada Lovelace"),
            account: String::from("ada"),
            picture: Some(String::from("/var/lib/AccountsService/icons/ada")),
        };
        let shown = view(&person);
        let picture = shown
            .row("picture", "picture")
            .unwrap_or_else(|| panic!("no picture"));
        assert_eq!(
            picture.kind,
            Kind::Picture(Some(String::from("/var/lib/AccountsService/icons/ada")))
        );
        assert_eq!(picture.title, Text::verbatim("Ada Lovelace"));
        let name = shown
            .row("account", "name")
            .unwrap_or_else(|| panic!("no name"));
        assert_eq!(name.title, Text::of(messages::NAME));
        assert_eq!(name.kind, Kind::Value(Some(Text::verbatim("Ada Lovelace"))));
        assert_eq!(name.subtitle, Some(Text::of(messages::NAME_LINE)));
        assert_eq!(all().len(), 2);
    }

    #[test]
    fn a_person_without_a_name_is_shown_by_their_account() {
        let person = Person {
            name: String::from("  "),
            account: String::from("ada"),
            picture: None,
        };
        assert_eq!(person.to_string(), "ada");
        let shown = view(&person);
        assert_eq!(
            shown.row("picture", "picture").map(|row| row.kind.clone()),
            Some(Kind::Picture(None))
        );
        assert_eq!(
            shown.row("account", "name").map(|row| row.kind.clone()),
            Some(Kind::Value(Some(Text::verbatim("ada"))))
        );
    }
}
