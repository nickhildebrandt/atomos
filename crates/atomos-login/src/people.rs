// SPDX-License-Identifier: Apache-2.0

//! The people who may log in at the machine's screen: the image's own
//! accounts of persons, as `/etc/passwd` holds them -- every account in
//! Debian's range for persons (`UID_MIN` 1000 to `UID_MAX` 59999, as
//! `/etc/login.defs` sets them), with a name a person's account can have
//! (Debian's `NAME_REGEX`) and a shell to log in with. Service accounts
//! (below 1000, or `nobody`'s 65534) and accounts without a login shell
//! are never listed and never authenticated.

use atomos_password_policy::throttle::is_account_name;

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

/// The persons' accounts `passwd` lists, ordered by the name shown, as
/// GNOME's login screen orders them.
#[must_use]
pub fn read(passwd: &str) -> Vec<Account> {
    let mut accounts: Vec<Account> = passwd.lines().filter_map(account).collect();
    accounts.sort_by(|one, other| {
        one.person
            .name
            .to_lowercase()
            .cmp(&other.person.name.to_lowercase())
            .then_with(|| one.person.account.cmp(&other.person.account))
    });
    accounts
}

/// One line's person, where it is one.
fn account(line: &str) -> Option<Account> {
    let fields: Vec<&str> = line.split(':').collect();
    let [name, _password, uid, _gid, gecos, _home, shell] = fields.as_slice() else {
        return None;
    };
    let uid: u32 = uid.parse().ok()?;
    let person = (FIRST..=LAST).contains(&uid)
        && is_account_name(name)
        && !shell.is_empty()
        && !REFUSING.contains(shell);
    let shown = gecos.split(',').next().unwrap_or_default().trim();
    person.then(|| Account {
        person: Person {
            account: (*name).to_owned(),
            name: if shown.is_empty() { *name } else { shown }.to_owned(),
        },
        uid,
    })
}

#[cfg(test)]
mod tests {
    use super::{Account, is_account_name, read};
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

    #[test]
    fn persons_are_listed_by_their_names_and_services_are_not() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                      atomos-greeter:x:990:990::/nonexistent:/usr/sbin/nologin\n\
                      zoe:x:1001:1001:Zoe Example,,,:/home/zoe:/bin/bash\n\
                      alice:x:1000:1000::/home/alice:/bin/bash\n\
                      bob:x:1002:1002:bob:/home/bob:/usr/bin/zsh\n\
                      nologin:x:1003:1003::/home/n:/usr/sbin/nologin\n\
                      noshell:x:1004:1004::/home/n:\n\
                      nobody:x:65534:65534:nobody:/nonexistent:/bin/bash\n\
                      Upper:x:1005:1005::/home/u:/bin/bash\n\
                      broken line\n\
                      badid:x:a:1:::/bin/bash\n";
        assert_eq!(
            read(passwd),
            [
                account("alice", "alice", 1000),
                account("bob", "bob", 1002),
                account("zoe", "Zoe Example", 1001),
            ]
        );
    }

    #[test]
    fn persons_of_the_same_name_are_listed_by_their_accounts() {
        let passwd = "sam2:x:1001:1001:Sam:/home/sam2:/bin/bash\n\
                      sam1:x:1000:1000:sam:/home/sam1:/bin/bash\n";
        assert_eq!(
            read(passwd),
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
        assert_eq!(
            read("ida:x:1000:1000:\u{3000}:/home/ida:/bin/bash\n"),
            [account("ida", "ida", 1000)]
        );
        assert_eq!(
            read("jo:x:1001:1001:\u{a0}Jo M\u{fc}ller\u{a0},,,:/home/jo:/bin/bash\n"),
            [account("jo", "Jo M\u{fc}ller", 1001)]
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Whatever a line holds, a person read from it has an account's
        /// name, an id in the persons' range and a name to show that is
        /// more than white space -- Unicode's, which a full name may hold
        /// as much as an ASCII space.
        #[test]
        fn any_line_is_read_as_a_person_or_not(line in "[a-z0-9:,/ \u{a0}\u{3000}-]{0,60}") {
            for read in read(&line) {
                proptest::prop_assert!(is_account_name(&read.person.account));
                proptest::prop_assert!((super::FIRST..=super::LAST).contains(&read.uid));
                proptest::prop_assert!(read.person.name.chars().any(|c| !c.is_whitespace()));
            }
        }
    }
}
