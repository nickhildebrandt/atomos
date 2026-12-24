// SPDX-License-Identifier: Apache-2.0

//! The account a user is, as systemd's user database names it (decision
//! 0317): each number's name, the first record's that names it. A service
//! that judges or records a caller by its account -- the print service's
//! rights and its jobs' records (decision 0249) -- names the
//! [`crate::User`] the kernel gave it by this ([`named`]), and the weather
//! forecasts' (decision 0206) keep their persons by it ([`Accounts`]).
//!
//! The one rule of atomos's services of what an account is: a record of
//! the dispositions systemd calls `intrinsic`, `system` and `regular`,
//! whose name is one atomos makes ([`is_name`]). A service's user of the
//! moment (`DynamicUser=yes`, `dynamic`), whose number systemd hands the
//! next such service, a container's and a number systemd reserves are no
//! account, and are named by none; so is a name atomos makes none of.
//! Nothing here reads `/etc/passwd`: the database answers for every
//! account the machine has, those of its files and those it makes up
//! alike.

use std::collections::BTreeMap;

use atomos_user_database::Database;
use atomos_user_database::record::Disposition;
use atomos_user_database::user;

/// The longest name of an account named, in bytes: as long as atomos lets
/// a name be.
const LONGEST_NAME: usize = 32;

/// The machine's accounts: each number's name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Accounts(BTreeMap<u32, String>);

impl Accounts {
    /// The accounts among `users`, the records the user database listed:
    /// a record that is no account ([`is_account`]) is passed over, and of
    /// two records of one number the first names it.
    #[must_use]
    pub fn of(users: &[user::Record]) -> Self {
        let mut accounts = BTreeMap::new();
        for user in users.iter().filter(|user| is_account(user)) {
            accounts
                .entry(user.uid)
                .or_insert_with(|| user.name.clone());
        }
        Self(accounts)
    }

    /// The name of the account of the number `uid`, where one is: the
    /// account a [`crate::User`] the kernel named is.
    #[must_use]
    pub fn name(&self, uid: u32) -> Option<&str> {
        self.0.get(&uid).map(String::as_str)
    }

    /// Each account, by its number, lowest first.
    pub fn iter(&self) -> impl Iterator<Item = (u32, &str)> {
        self.0.iter().map(|(uid, name)| (*uid, name.as_str()))
    }
}

/// The name of the account of the number `uid`, as `database` names it:
/// none where it names no record of the number, or one that is no account
/// ([`is_account`]).
///
/// # Errors
///
/// Why the database did not answer: no account is guessed at.
pub fn named(database: &Database, uid: u32) -> Result<Option<String>, atomos_user_database::Error> {
    Ok(database
        .user_by_uid(uid)?
        .filter(is_account)
        .map(|user| user.name))
}

/// Whether `user` is an account of the machine's: of the dispositions
/// `intrinsic`, `system` or `regular`, and named as atomos names one
/// ([`is_name`]).
#[must_use]
pub fn is_account(user: &user::Record) -> bool {
    matches!(
        user.disposition,
        Disposition::Intrinsic | Disposition::System | Disposition::Regular
    ) && is_name(&user.name)
}

/// Whether `name` is an account's name as atomos makes one: a lower-case
/// ASCII letter or `_`, then lower-case ASCII letters, digits, `_` and
/// `-`, 32 bytes at most.
#[must_use]
pub fn is_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_lowercase() || first == b'_')
        && name.len() <= LONGEST_NAME
        && bytes.all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
        })
}

#[cfg(test)]
mod tests {
    use atomos_user_database::multiplexer::{Multiplexer, Records};
    use atomos_user_database::user;
    use atomos_user_database::{Database, WITHIN};
    use proptest::prelude::*;

    use super::Accounts;

    /// The users of `records`, each a JSON user record.
    fn users(records: &[atomos_json::Value]) -> Vec<user::Record> {
        records
            .iter()
            .map(|record| user::read(record.to_string().as_bytes()).expect("a record"))
            .collect()
    }

    /// Verifies: decision 0317 (each number's name, the first record's;
    /// an account by its disposition and atomos's rule of a name).
    /// Technique: equivalence partitioning of records. Oracle: the
    /// records' names.
    #[test]
    fn a_user_is_named_by_the_first_account_of_its_number() {
        let accounts = Accounts::of(&users(&[
            atomos_json::json!({"userName": "root", "uid": 0}),
            atomos_json::json!({"userName": "Alice", "uid": 1000}),
            atomos_json::json!({"userName": "-bob", "uid": 1000}),
            atomos_json::json!({"userName": "1carol", "uid": 1000}),
            atomos_json::json!({"userName": "alice", "uid": 1000}),
            atomos_json::json!({"userName": "later", "uid": 1000}),
            atomos_json::json!({"userName": "a".repeat(33), "uid": 1001}),
            atomos_json::json!({"userName": "_svc-1", "uid": 1002}),
            atomos_json::json!({"userName": "printer", "uid": 61400, "disposition": "dynamic"}),
            atomos_json::json!({"userName": "guest", "uid": 524_289}),
            atomos_json::json!({"userName": "far", "uid": 2_147_483_648_u32}),
        ]));
        assert_eq!(accounts.name(1000), Some("alice"));
        assert_eq!(
            accounts.iter().collect::<Vec<_>>(),
            [(0, "root"), (1000, "alice"), (1002, "_svc-1")]
        );
        assert_eq!(Accounts::of(&[]).name(0), None);
    }

    /// Verifies: decision 0317 (one user asked by its number, the same
    /// rule; a database that does not answer names nobody and says so).
    /// Technique: state transition of the database. Oracle: the records
    /// it was given.
    #[test]
    fn a_caller_is_named_by_the_database_or_the_silence_is_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let socket = directory.path().join("io.systemd.Multiplexer");
        let multiplexer = Multiplexer::serving(
            &socket,
            Records {
                users: vec![
                    atomos_json::json!({"userName": "ada", "uid": 1000}),
                    atomos_json::json!({"userName": "Upper", "uid": 1001}),
                    atomos_json::json!({"userName": "moment", "uid": 61400, "disposition": "dynamic"}),
                ],
                ..Records::default()
            },
        )
        .expect("the multiplexer serving");
        let database = Database::at(socket, WITHIN);
        assert_eq!(
            super::named(&database, 1000).ok(),
            Some(Some("ada".to_owned()))
        );
        assert_eq!(super::named(&database, 1001).ok(), Some(None));
        assert_eq!(super::named(&database, 61400).ok(), Some(None));
        assert_eq!(super::named(&database, 1002).ok(), Some(None));
        drop(multiplexer);
        assert!(super::named(&database, 1000).is_err());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: §7 (what is named is an account's name, whatever the
        /// database answers). Technique: property, any names. Oracle: the
        /// name's rule.
        #[test]
        fn any_records_name_users_only_by_names_atomos_makes(
            named in proptest::collection::vec(("\\PC{1,40}", any::<u32>()), 0..20),
        ) {
            let users: Vec<user::Record> = named
                .iter()
                .filter_map(|(name, uid)| {
                    user::read(atomos_json::json!({"userName": name, "uid": uid}).to_string().as_bytes()).ok()
                })
                .collect();
            let accounts = Accounts::of(&users);
            for (uid, name) in accounts.iter() {
                prop_assert!(super::is_name(name));
                prop_assert_eq!(accounts.name(uid), Some(name));
            }
        }
    }
}
