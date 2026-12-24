// SPDX-License-Identifier: Apache-2.0

//! The account a user is, as the machine's accounts name it: `/etc/passwd`
//! read as passwd(5) writes it, each number's name the first line's that
//! names it, as `getpwuid(3)` takes it. A service that judges or records a
//! caller by its account -- the print service's rights and its jobs'
//! records (decision 0249) -- names the [`crate::User`] the kernel gave it
//! by this.
//!
//! The one reader of the machine's accounts in atomos's services: the
//! print service and the weather forecasts' (decision 0206) name their
//! callers by it, by one rule of what an account's name is ([`is_name`]).
//!
//! Every account of an image is in `/etc/passwd`, which the build alone
//! writes and a new version alone changes; a caller whose number no line
//! names -- a service's user of the moment (`DynamicUser=yes`) -- is no
//! account, and is named by none.

use std::collections::BTreeMap;

use atomos_accounts::{Database, Identity};

/// Where the machine's accounts are.
pub const PASSWD: &str = "/etc/passwd";

/// The longest name of an account read, in bytes: as long as atomos lets
/// a name be.
const LONGEST_NAME: usize = 32;

/// The machine's accounts: each number's name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Accounts(BTreeMap<u32, String>);

impl Accounts {
    /// The accounts `passwd` names, read by the one reader of the account
    /// databases (`atomos-accounts`, decision 0290): a line that is no
    /// entry of passwd(5), or whose name is none atomos makes -- empty,
    /// longer than 32 bytes, of more than lower-case ASCII letters, digits,
    /// `_` and `-`, or beginning with a digit or `-` -- is passed over, and
    /// so is NIS's `compat` line (`+`, `-`), which names no account.
    #[must_use]
    pub fn read(passwd: &str) -> Self {
        let mut accounts = BTreeMap::new();
        for Identity { name, id } in Database::Passwd.identities(passwd) {
            if is_name(name) {
                accounts.entry(id).or_insert_with(|| name.to_owned());
            }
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
    use std::os::unix::net::UnixStream;

    use proptest::prelude::*;

    use super::Accounts;
    use crate::User;

    /// The user at the other end of a socket of the test's own: the test's.
    fn ours() -> User {
        let (ours, _theirs) = UnixStream::pair().expect("a pair");
        User::of(&ours).expect("named")
    }

    /// Verifies: passwd(5) and `getpwuid(3)` (each number's name, the
    /// first line's). Technique: equivalence partitioning of lines.
    /// Oracle: the lines' names.
    #[test]
    fn a_user_is_named_by_the_first_account_of_its_number() {
        let uid = ours().uid();
        let accounts = Accounts::read(&format!(
            "root:x:0:0:root:/root:/bin/sh\n\
             +::::::\n\
             Alice:x:{uid}:{uid}::/home/alice:/bin/sh\n\
             -bob:x:{uid}:{uid}::/:/bin/sh\n\
             1carol:x:{uid}:{uid}::/:/bin/sh\n\
             broken:x:none:0::/:/bin/sh\n\
             short\n\
             alice:x:{uid}:{uid}::/home/alice:/bin/sh\n\
             later:x:{uid}:{uid}::/home/later:/bin/sh\n"
        ));
        assert_eq!(accounts.name(ours().uid()), Some("alice"));
        assert_eq!(
            accounts.iter().collect::<Vec<_>>(),
            [(0, "root"), (uid, "alice")]
        );
        assert_eq!(Accounts::read("").name(ours().uid()), None);
        let long = "a".repeat(33);
        assert_eq!(
            Accounts::read(&format!("{long}:x:{uid}:{uid}::/:/bin/sh\n")).name(ours().uid()),
            None
        );
        assert_eq!(
            Accounts::read(&format!("_svc-1:x:{uid}:{uid}::/:/bin/sh\n")).name(ours().uid()),
            Some("_svc-1")
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: §7 (the reader of the machine's accounts never
        /// panics, and what it names is an account's name). Technique:
        /// property, any text. Oracle: the name's rule.
        #[test]
        fn any_text_names_users_only_by_names_atomos_makes(text in "\\PC{0,200}") {
            let accounts = Accounts::read(&text);
            for (uid, name) in accounts.iter() {
                prop_assert!(super::is_name(name));
                prop_assert_eq!(accounts.name(uid), Some(name));
            }
        }
    }
}
