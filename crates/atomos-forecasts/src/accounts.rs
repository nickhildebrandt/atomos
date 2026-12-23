// SPDX-License-Identifier: Apache-2.0

//! The accounts of the machine, whose persons the service holds forecasts
//! for (decision 0206, as amended on 2026-12-22 and 2026-12-23): asked of
//! systemd's user database at each start (decision 0317), as the Network
//! Manager resolves its agents.
//!
//! **A person is an account and its number together.** Every account of
//! an image is one the build alone writes (the account module) and a new
//! version alone changes, at a boot; its number is derived from its name
//! (Q-125). So within a run no account is removed and no number given to
//! another -- but across versions a number can pass to another account:
//! one removed leaves its number to an account whose own name led to it
//! too, which had the next free one until then. The name, which atomos
//! derives the number from and never gives two accounts of one version, is
//! what tells the one from the other: a person's forecasts are kept under
//! the two ([`Accounts::directory`]), so that a number that passed to
//! another account finds nothing of the one before.
//!
//! **No account, nothing held, nothing fetched.** The accounts are the
//! image's, of the dispositions `intrinsic`, `system` and `regular`. A
//! caller of another -- a service's user of the moment (`DynamicUser=`),
//! whose number systemd hands the next such service within the same run,
//! or a container's -- has no forecast held for it, and so nothing that
//! would keep its requests to MET's `Expires`: its `Forecast` is
//! `TooMany`, its share of MET's requests none.

use std::collections::BTreeMap;

use atomos_user_database::record::Disposition;
use atomos_user_database::user;

/// The longest name of an account held, in bytes: as long as atomos lets
/// a name be (the `users` block).
const LONGEST_NAME: usize = 32;

/// What separates the number from the name in a person's directory.
const SEPARATOR: char = '-';

/// The accounts of the machine: each number's name, the first record's
/// that names the number.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Accounts(BTreeMap<u32, String>);

/// Whether `name` is one a person's directory can be named by: no longer
/// than [`LONGEST_NAME`], of ASCII letters, digits, `_`, `.` and `-`, and
/// beginning with neither of the last two -- so that it is never `.` or
/// `..` and never a path.
fn named(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= LONGEST_NAME
        && !name.starts_with(['.', SEPARATOR])
        && name
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "_.-".contains(character))
}

impl Accounts {
    /// The image's accounts among `users`: those of the dispositions
    /// `intrinsic`, `system` and `regular`, whose name could name a
    /// directory -- no longer than 32 bytes, of ASCII letters, digits, `_`,
    /// `.` and `-`, beginning with neither `.` nor `-`.
    #[must_use]
    pub fn of(users: &[user::Record]) -> Self {
        let mut accounts = BTreeMap::new();
        for user in users {
            let image_s = matches!(
                user.disposition,
                Disposition::Intrinsic | Disposition::System | Disposition::Regular
            );
            if image_s && named(&user.name) {
                accounts
                    .entry(user.uid)
                    .or_insert_with(|| user.name.clone());
            }
        }
        Self(accounts)
    }

    /// The name of the directory of `uid`'s forecasts -- its number and its
    /// account's name, `1000-alice` -- or none where no account has it.
    #[must_use]
    pub fn directory(&self, uid: u32) -> Option<String> {
        self.0
            .get(&uid)
            .map(|name| format!("{uid}{SEPARATOR}{name}"))
    }

    /// Whether `name` is the directory of a person of these accounts.
    #[must_use]
    pub fn holds(&self, name: &str) -> bool {
        name.split_once(SEPARATOR)
            .and_then(|(uid, _)| uid.parse::<u32>().ok())
            .and_then(|uid| self.directory(uid))
            .is_some_and(|directory| directory == name)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use atomos_user_database::user;
    use proptest::prelude::*;

    use super::Accounts;

    /// The users of `records`, each a JSON user record.
    pub(crate) fn users(records: &[&str]) -> Vec<user::Record> {
        records
            .iter()
            .map(|record| user::read(record.as_bytes()).expect("a record"))
            .collect()
    }

    #[test]
    fn a_person_is_its_number_and_its_name_together() {
        let accounts = Accounts::of(&users(&[
            r#"{"userName":"root","uid":0}"#,
            r#"{"userName":"alice","uid":43207}"#,
            r#"{"userName":"bob","uid":17650}"#,
        ]));
        assert_eq!(accounts.directory(43_207).as_deref(), Some("43207-alice"));
        assert_eq!(accounts.directory(0).as_deref(), Some("0-root"));
        assert_eq!(accounts.directory(1_000), None);
        assert!(accounts.holds("43207-alice"));
        assert!(accounts.holds("17650-bob"));
        // The number another account had, or the name with another number,
        // or a number alone, or written otherwise: no person's.
        for other in [
            "43207-bob",
            "17650-alice",
            "43207",
            "043207-alice",
            "1000-carol",
            "state.json",
            "-alice",
        ] {
            assert!(!accounts.holds(other), "{other}");
        }
    }

    #[test]
    fn the_first_record_of_a_number_names_it_and_one_that_names_no_directory_is_passed_over() {
        let accounts = Accounts::of(&users(&[
            r#"{"userName":"first","uid":1000}"#,
            r#"{"userName":"second","uid":1000}"#,
            r#"{"userName":"a b","uid":1001}"#,
            r#"{"userName":"-compat","uid":1002}"#,
            r#"{"userName":".hidden","uid":1004}"#,
            r#"{"userName":"averyveryveryveryverylongnamethatis33","uid":1005}"#,
            r#"{"userName":"Debian-exim","uid":104}"#,
        ]));
        assert_eq!(accounts.directory(1_000).as_deref(), Some("1000-first"));
        for uid in 1_001..=1_005 {
            assert_eq!(accounts.directory(uid), None, "{uid}");
        }
        assert_eq!(accounts.directory(104).as_deref(), Some("104-Debian-exim"));
        assert!(accounts.holds("104-Debian-exim"));
        assert_eq!(Accounts::of(&[]), Accounts::default());
    }

    #[test]
    fn a_service_s_account_of_the_moment_holds_nothing() {
        let accounts = Accounts::of(&users(&[
            r#"{"userName":"atomos-forecasts","uid":61400,"disposition":"dynamic"}"#,
            r#"{"userName":"guest","uid":524289}"#,
            r#"{"userName":"far","uid":2147483648}"#,
            r#"{"userName":"ada","uid":1000,"disposition":"regular"}"#,
            r#"{"userName":"_chrony","uid":101}"#,
        ]));
        assert_eq!(accounts.directory(61_400), None, "dynamic");
        assert_eq!(accounts.directory(524_289), None, "a container's");
        assert_eq!(accounts.directory(2_147_483_648), None, "reserved");
        assert_eq!(accounts.directory(1_000).as_deref(), Some("1000-ada"));
        assert_eq!(accounts.directory(101).as_deref(), Some("101-_chrony"));
    }

    proptest! {
        /// Whatever the database answers, a directory it names is a single
        /// name below the cache directory, and named for its number alone.
        #[test]
        fn a_directory_named_is_one_name_and_its_number_s(
            named in proptest::collection::vec(("[ -~]{1,40}", any::<u32>()), 0..20),
        ) {
            let users: Vec<user::Record> = named
                .iter()
                .filter_map(|(name, uid)| {
                    user::read(serde_json::json!({"userName": name, "uid": uid}).to_string().as_bytes()).ok()
                })
                .collect();
            let accounts = Accounts::of(&users);
            for uid in accounts.0.keys() {
                let directory = accounts.directory(*uid).unwrap_or_default();
                prop_assert!(!directory.contains('/'));
                let prefix = format!("{uid}-");
                prop_assert!(directory.starts_with(&prefix));
                prop_assert!(accounts.holds(&directory));
            }
        }
    }
}
