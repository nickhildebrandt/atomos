// SPDX-License-Identifier: Apache-2.0

//! The accounts of the machine, whose persons the service holds forecasts
//! for (decision 0206, as amended on 2026-12-22): read from `/etc/passwd`
//! (passwd(5)) at each start by the one reader of the account databases
//! (`atomos-accounts`, decision 0290), as the Network Manager resolves its
//! callers (decision 0136).
//!
//! **A person is an account and its number together.** Every account of
//! an image is in `/etc/passwd`, which the build alone writes (the account
//! module) and a new version alone changes, at a boot; its number is
//! derived from its name (Q-125). So within a run no account is removed
//! and no number given to another -- but across versions a number can pass
//! to another account: one removed leaves its number to an account whose
//! own name led to it too, which had the next free one until then. The
//! name, which atomos derives the number from and never gives two accounts
//! of one version, is what tells the one from the other: a person's
//! forecasts are kept under the two ([`Accounts::directory`]), so that a
//! number that passed to another account finds nothing of the one before.
//!
//! **No account, nothing held, nothing fetched.** A caller whose number no
//! line names -- a service's user of the moment (`DynamicUser=yes`), whose
//! number systemd hands the next such service within the same run -- has
//! no forecast held for it, and so nothing that would keep its requests to
//! MET's `Expires`: its `Forecast` is `TooMany`, its share of MET's
//! requests none.

/// Where the machine's accounts are.
pub const PASSWD: &str = atomos_peer::accounts::PASSWD;

/// What separates the number from the name in a person's directory.
const SEPARATOR: char = '-';

/// The accounts of the machine, as the one reader of them names them
/// ([`atomos_peer::accounts`]): each number's name, the first line's that
/// names the number, as `getpwuid(3)` takes it. Its rule of a name -- a
/// lower-case letter or `_` first, then lower-case letters, digits, `_`
/// and `-` -- never names `.`, `..`, a path or a line of NIS's `compat`,
/// so that each names a directory.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Accounts(atomos_peer::accounts::Accounts);

impl Accounts {
    /// The accounts `passwd` names, in passwd(5)'s form: a line whose
    /// number does not read, or whose name is none atomos makes, is
    /// passed over.
    #[must_use]
    pub fn read(passwd: &str) -> Self {
        Self(atomos_peer::accounts::Accounts::read(passwd))
    }

    /// The name of the directory of `uid`'s forecasts -- its number and its
    /// account's name, `1000-alice` -- or none where no account has it.
    #[must_use]
    pub fn directory(&self, uid: u32) -> Option<String> {
        self.0
            .name(uid)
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
mod tests {
    use proptest::prelude::*;

    use super::Accounts;

    #[test]
    fn a_person_is_its_number_and_its_name_together() {
        let accounts = Accounts::read(
            "root:x:0:0:root:/root:/bin/bash\n\
             alice:x:43207:43207:alice:/home/alice:/bin/bash\n\
             bob:x:17650:17650:bob:/home/bob:/bin/bash\n",
        );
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
    fn the_first_line_of_a_number_names_it_and_a_line_that_names_no_directory_is_passed_over() {
        let accounts = Accounts::read(
            "first:x:1000:1000::/home/first:/bin/bash\n\
             second:x:1000:1000::/home/second:/bin/bash\n\
             +nis::::::\n\
             -compat:x:1001:1001::/:/bin/false\n\
             ../up:x:1002:1002::/:/bin/false\n\
             a/b:x:1003:1003::/:/bin/false\n\
             .hidden:x:1004:1004::/:/bin/false\n\
             unnumbered:x:none:0::/:/bin/false\n\
             short:x\n\
             \n\
             averyveryveryveryverylongnamethatis33:x:1005:1005::/:/bin/false\n\
             Debian-exim:x:104:111::/var/spool/exim4:/usr/sbin/nologin\n",
        );
        assert_eq!(accounts.directory(1_000).as_deref(), Some("1000-first"));
        for uid in 1_001..=1_005 {
            assert_eq!(accounts.directory(uid), None, "{uid}");
        }
        // A name atomos makes none of -- upper case -- names no person.
        assert_eq!(accounts.directory(104), None);
        assert!(!accounts.holds("104-Debian-exim"));
        assert_eq!(Accounts::read(""), Accounts::default());
    }

    #[test]
    fn a_line_that_is_no_entry_of_passwd_names_no_person() {
        // Each begins with a name and a number in the third field, as an
        // entry does, but is none: cut short, a sign before the number, a
        // field too many.
        let accounts = Accounts::read(
            "cut:x:1000\n\
             signed:x:+1001:1001::/:/bin/bash\n\
             long:x:1002:1002::/:/bin/bash:more\n",
        );
        assert_eq!(accounts, Accounts::default());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Whatever `/etc/passwd` holds, a directory it names is a single
        /// name below the cache directory, and named for its number alone.
        #[test]
        fn a_directory_named_is_one_name_and_its_number_s(passwd in "[ -~\n]{0,400}") {
            let accounts = Accounts::read(&passwd);
            for (uid, _) in accounts.0.iter() {
                let directory = accounts.directory(uid).unwrap_or_default();
                prop_assert!(!directory.contains('/'));
                let prefix = format!("{uid}-");
                prop_assert!(directory.starts_with(&prefix));
                prop_assert!(accounts.holds(&directory));
            }
        }
    }
}
