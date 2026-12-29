// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/gdm/loginDialog.js`; ported to Rust, the list sorted by the name
//! shown and then by account instead of by `AccountsService`'s count of logins.
//!
//! The persons the login daemon lists (`ListPeople`), as the login screen
//! shows them.
//!
//! The daemon lists only persons who may log in -- no service account, no
//! locked one -- so the greeter shows each it is given, as gnome-shell's
//! `UserList.addUser` shows each `AccountsService` user that is no system
//! account and not locked. **Order.** `AccountsService` sorts its users by
//! how often they logged in, then by name; atomos keeps no count of logins,
//! so the list is sorted by the name shown, in the desktop's one order of
//! names ([`atomos_matching::compare_names`], decision 0205), and then by
//! account, one order for every machine and every start.

use std::cmp::Ordering;

use atomos_matching::compare_names;
use serde::{Deserialize, Serialize};

/// The longest account read, in bytes: systemd's bound on a user's name
/// (`LOGIN_NAME_MAX`, 256).
pub(crate) const LONGEST_ACCOUNT: usize = 256;

/// The longest name read, in bytes: a passwd entry's comment field holds
/// far less.
pub(crate) const LONGEST_NAME: usize = 1024;

/// The most persons read: a list of the machine's people is far shorter,
/// and a longer one is refused whole.
pub const MOST_PEOPLE: usize = 512;

/// A person who may log in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Person {
    /// The account.
    pub account: String,
    /// The name shown: the passwd entry's, or the account where it has
    /// none.
    pub name: String,
}

impl Person {
    /// The person of `account`, named by it: one asked for by name after
    /// "Not listed?".
    #[must_use]
    pub(crate) fn named(account: &str) -> Self {
        Self {
            account: account.to_owned(),
            name: account.to_owned(),
        }
    }

    /// Whether the person is one the daemon may list: an account, not
    /// empty and within its bound, and a name within its bound.
    #[must_use]
    pub fn bounded(&self) -> bool {
        !self.account.is_empty()
            && self.account.len() <= LONGEST_ACCOUNT
            && self.name.len() <= LONGEST_NAME
    }
}

impl std::fmt::Display for Person {
    /// The name the list and the prompt show: the person's, or the account
    /// where the name is empty.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(if self.name.is_empty() {
            &self.account
        } else {
            &self.name
        })
    }
}

/// The list's order: the name shown, in the one order of names, then the
/// account, and then the name as the daemon wrote it -- an order of every
/// two persons, so that the list is the same whatever order they came in.
fn order(one: &Person, other: &Person) -> Ordering {
    compare_names(&one.to_string(), &other.to_string())
        .then_with(|| one.account.cmp(&other.account))
        .then_with(|| one.name.cmp(&other.name))
}

/// `people` in the list's order.
#[must_use]
pub fn ordered(mut people: Vec<Person>) -> Vec<Person> {
    people.sort_by(order);
    people
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{LONGEST_ACCOUNT, LONGEST_NAME, Person, ordered};

    fn person(account: &str, name: &str) -> Person {
        Person {
            account: account.to_owned(),
            name: name.to_owned(),
        }
    }

    /// Verifies: R23.4. Technique: partition. Oracle: specification (the
    /// one order of names, decision 0205: letters, then accents, then case,
    /// lower case first).
    #[test]
    fn the_list_is_ordered_by_the_name_shown_in_the_one_order_then_by_account() {
        let listed = ordered(vec![
            person("zed", "zed"),
            person("bob", "Bob Example"),
            person("alice", "Alice Example"),
            person("carol", ""),
            person("alice2", "Alice Example"),
            person("ALICE", "alice example"),
            person("eloise", "\u{C9}lo\u{EF}se"),
            person("eve", "Eve"),
        ]);
        let accounts: Vec<&str> = listed
            .iter()
            .map(|person| person.account.as_str())
            .collect();
        assert_eq!(
            accounts,
            [
                "ALICE", "alice", "alice2", "bob", "carol", "eloise", "eve", "zed"
            ]
        );
    }

    #[test]
    fn two_persons_shown_alike_of_one_account_are_ordered_by_the_name_written() {
        // Technique: equivalence class of the last tie-break. Oracle: the
        // daemon's two entries of one account, one unnamed and one named
        // as the account, are shown alike and ordered by the name written,
        // whatever order they came in.
        let unnamed = person("ada", "");
        let named = person("ada", "ada");
        let expected = vec![unnamed.clone(), named.clone()];
        assert_eq!(ordered(vec![named.clone(), unnamed.clone()]), expected);
        assert_eq!(ordered(vec![unnamed, named]), expected);
    }

    #[test]
    fn a_person_without_a_name_is_shown_by_the_account() {
        assert_eq!(person("carol", "").to_string(), "carol");
        assert_eq!(person("bob", "Bob").to_string(), "Bob");
        assert_eq!(Person::named("dave"), person("dave", "dave"));
    }

    /// Boundaries of each field: empty, at the bound, one past it.
    #[test]
    fn a_person_is_bounded_by_an_account_and_the_lengths_of_both_fields() {
        assert!(person("a", "").bounded());
        assert!(!person("", "Nobody").bounded());
        assert!(person(&"a".repeat(LONGEST_ACCOUNT), "").bounded());
        assert!(!person(&"a".repeat(LONGEST_ACCOUNT + 1), "").bounded());
        assert!(person("a", &"n".repeat(LONGEST_NAME)).bounded());
        assert!(!person("a", &"n".repeat(LONGEST_NAME + 1)).bounded());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Metamorphic: the order does not depend on the order the daemon
        /// listed the people in.
        #[test]
        fn the_order_is_the_same_whatever_order_came(
            people in proptest::collection::vec(("[a-c]{1,3}", "[a-cA-C ]{0,3}"), 0..12),
            seed in any::<u64>(),
        ) {
            let people: Vec<Person> = people
                .into_iter()
                .map(|(account, name)| person(&account, &name))
                .collect();
            let mut shuffled = people.clone();
            // A rotation and a reversal chosen by the seed.
            if !shuffled.is_empty() {
                let turn = usize::try_from(seed % shuffled.len() as u64).unwrap_or(0);
                shuffled.rotate_left(turn);
            }
            if seed % 2 == 1 {
                shuffled.reverse();
            }
            prop_assert_eq!(ordered(people), ordered(shuffled));
        }
    }
}
