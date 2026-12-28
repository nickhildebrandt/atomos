// SPDX-License-Identifier: Apache-2.0

//! The people who may log in at the machine's screen: the accounts of
//! persons systemd's user database holds (decision 0317) -- every account
//! in Debian's range for persons (`UID_MIN` 1000 to `UID_MAX` 59999, as
//! `/etc/login.defs` sets them), with a name a person's account can have
//! (Debian's `NAME_REGEX`) and a shell to log in with. Service accounts
//! (below 1000, or `nobody`'s 65534), the accounts systemd makes up for a
//! service (`DynamicUser=`, 61184 to 65519) and accounts without a login
//! shell are never listed and never authenticated.

use std::path::Path;

use atomos_password_policy::throttle::is_account_name;
use atomos_user_database::user;

use crate::protocol::Person;

/// The first id of a person's account (`UID_MIN`).
pub const FIRST: u32 = 1000;

/// The last id of a person's account (`UID_MAX`).
pub const LAST: u32 = 59_999;

/// The shells that refuse a login.
const REFUSING: [&str; 4] = [
    "/usr/sbin/nologin",
    "/sbin/nologin",
    "/bin/false",
    "/usr/bin/false",
];

/// A person's account, with its id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    /// What is shown and logged in as.
    pub person: Person,
    /// Its user id.
    pub uid: u32,
}

/// What the user database lists: the persons' accounts -- none where it
/// did not answer -- and the greeter's account's uid.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Listed {
    /// The persons' accounts, as [`of`] reads them; none where the
    /// database did not answer.
    pub people: Option<Vec<Account>>,
    /// The greeter's account's uid: as the database named it, or as it
    /// last named it where it did not answer.
    pub greeter: Option<u32>,
}

/// The persons' accounts among `users`, ordered by the name shown, as
/// GNOME's login screen orders them.
#[must_use]
pub fn of(users: &[user::Record]) -> Vec<Account> {
    let mut accounts: Vec<Account> = users.iter().filter_map(account).collect();
    accounts.sort_by(|one, other| {
        one.person
            .name
            .to_lowercase()
            .cmp(&other.person.name.to_lowercase())
            .then_with(|| one.person.account.cmp(&other.person.account))
    });
    accounts
}

/// The person `user` is, where it is one.
fn account(user: &user::Record) -> Option<Account> {
    let person = (FIRST..=LAST).contains(&user.uid)
        && is_account_name(&user.name)
        && user
            .shell
            .as_deref()
            .is_some_and(|shell| !REFUSING.iter().any(|refusing| shell == Path::new(refusing)));
    person.then(|| Account {
        person: Person {
            account: user.name.clone(),
            name: user.to_string(),
        },
        uid: user.uid,
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use atomos_user_database::record::Disposition;
    use atomos_user_database::user;

    use super::{Account, is_account_name, of};
    use crate::protocol::Person;

    fn account(account: &str, name: &str, uid: u32) -> Account {
        Account {
            person: Person {
                account: account.to_owned(),
                name: name.to_owned(),
            },
            uid,
        }
    }

    /// A user's record: its name, number, real name and shell.
    fn user(name: &str, uid: u32, real_name: &str, shell: Option<&str>) -> user::Record {
        user::Record {
            name: name.to_owned(),
            uid,
            gid: uid,
            real_name: (!real_name.is_empty()).then(|| real_name.to_owned()),
            home: None,
            shell: shell.map(PathBuf::from),
            disposition: Disposition::derived(uid, false),
        }
    }

    /// Verifies: REQ-LOGIN-41. Technique: partition. Oracle: specification.
    #[test]
    fn persons_are_listed_by_their_names_and_services_are_not() {
        let bash = Some("/bin/bash");
        let users = [
            user("root", 0, "root", bash),
            user("atomos-greeter", 990, "", Some("/usr/sbin/nologin")),
            user("zoe", 1001, "Zoe Example,,,", bash),
            user("alice", 1000, "", bash),
            user("bob", 1002, "bob", Some("/usr/bin/zsh")),
            user("nologin", 1003, "", Some("/usr/sbin/nologin")),
            user("noshell", 1004, "", None),
            user("nobody", 65_534, "nobody", bash),
            user("Upper", 1005, "", bash),
            user("atomos-forecasts", 61_400, "Dynamic User", bash),
        ];
        assert_eq!(
            of(&users),
            [
                account("alice", "alice", 1000),
                account("bob", "bob", 1002),
                account("zoe", "Zoe Example", 1001),
            ]
        );
    }

    #[test]
    fn persons_of_the_same_name_are_listed_by_their_accounts() {
        let bash = Some("/bin/bash");
        assert_eq!(
            of(&[
                user("sam2", 1001, "Sam", bash),
                user("sam1", 1000, "sam", bash)
            ]),
            [account("sam1", "sam", 1000), account("sam2", "Sam", 1001)]
        );
    }

    /// The cases the property below draws since its class is Unicode's,
    /// pinned: a full name of Unicode's white space alone shows the
    /// account's name, and one with it around shows the name without it.
    /// Technique: equivalence partition (ASCII's white space and Unicode's).
    /// Oracle: specification -- the name shown is the full name trimmed, or
    /// the account's where nothing is left of it.
    #[test]
    fn a_full_name_of_unicode_s_white_space_alone_shows_the_account_s_name() {
        let bash = Some("/bin/bash");
        assert_eq!(
            of(&[user("ida", 1000, "\u{3000}", bash)]),
            [account("ida", "ida", 1000)]
        );
        assert_eq!(
            of(&[user("jo", 1001, "\u{a0}Jo M\u{fc}ller\u{a0},,,", bash)]),
            [account("jo", "Jo M\u{fc}ller", 1001)]
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-LOGIN-41. Technique: property. Oracle: invariant.
        ///
        /// Whatever a record holds, a person read from it has an account's
        /// name, an id in the persons' range and a name to show that is
        /// more than white space -- Unicode's, which a full name may hold
        /// as much as an ASCII space.
        #[test]
        fn any_record_is_a_person_or_not(
            name in "[a-z0-9 -]{1,12}",
            uid in proptest::prelude::any::<u32>(),
            real_name in "[a-zA-Z ,\u{a0}\u{3000}]{0,20}",
            shell in proptest::option::of("/[a-z/]{0,12}"),
        ) {
            for read in of(&[user(&name, uid, &real_name, shell.as_deref())]) {
                proptest::prop_assert!(is_account_name(&read.person.account));
                proptest::prop_assert!((super::FIRST..=super::LAST).contains(&read.uid));
                proptest::prop_assert!(read.person.name.chars().any(|c| !c.is_whitespace()));
            }
        }
    }
}
