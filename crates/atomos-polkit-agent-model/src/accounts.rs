// SPDX-License-Identifier: GPL-3.0-or-later

//! The identities polkitd offers, named: a user ID as the account the
//! helper is told to authenticate and the name the dialog shows, read from
//! the account database `/etc/passwd` (passwd(5)), where atomos writes
//! every account it declares.
//!
//! polkitd offers user IDs alone. GNOME Shell's agent library names each
//! by `getpwuid(3)` and drops one that has no name, and shows the person's
//! real name from `AccountsService`; here the real name is the first field
//! of the account's GECOS, as `AccountsService` reads it where it has no
//! record of its own, and the account's name where that is empty.
//!
//! Which identity the dialog starts with is GNOME Shell's choice
//! ([`chosen`]): the person's own account where it is offered, else root,
//! else the first offered.
//!
//! The same database names the user polkitd runs as ([`uid`]): the only
//! user whose calls the agent carries out.

/// The longest account name read, in bytes: the C library's
/// `LOGIN_NAME_MAX`, 256 with its terminating zero. A longer name, or one
/// with a control character, names nobody: no tool makes one, and the
/// helper is never given it.
pub const ACCOUNT_LIMIT: usize = 255;

/// An identity the person may authenticate as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// The user ID polkitd offered.
    pub uid: u32,
    /// The account's name, which the helper is given.
    pub account: String,
    /// The name shown: the account's real name, or its account's.
    pub name: String,
}

impl Identity {
    /// Whether it is the superuser's, which GNOME Shell shows as the
    /// administrator rather than by its name.
    #[must_use]
    pub fn root(&self) -> bool {
        self.uid == 0
    }
}

/// The identities of `uids` that `passwd` names, in the order of `uids`: a
/// user ID the file lists on no line is left out. Where two lines give one
/// ID, the first is taken, as `getpwuid(3)` takes it; a line that is no
/// account's -- the C library's `compat` entries, a half-written line, a
/// user ID that is no number, an empty name -- names nobody.
#[must_use]
pub fn identities(passwd: &str, uids: &[u32]) -> Vec<Identity> {
    uids.iter()
        .filter_map(|uid| passwd.lines().find_map(|line| identity(line, *uid)))
        .collect()
}

/// The user ID of `account`, as `getpwnam(3)` finds it: the first line
/// of `passwd` that is that account's; none where no line is.
#[must_use]
pub fn uid(passwd: &str, account: &str) -> Option<u32> {
    passwd
        .lines()
        .filter_map(entry)
        .find(|entry| entry.account == account)
        .map(|entry| entry.uid)
}

/// The identity line `line` gives `uid`, where it is that account's.
fn identity(line: &str, uid: u32) -> Option<Identity> {
    let entry = entry(line).filter(|entry| entry.uid == uid)?;
    let real = entry.gecos.split(',').next().unwrap_or_default().trim();
    Some(Identity {
        uid,
        account: entry.account.to_owned(),
        name: if real.is_empty() { entry.account } else { real }.to_owned(),
    })
}

/// An account's line, read.
struct Entry<'line> {
    account: &'line str,
    uid: u32,
    gecos: &'line str,
}

/// The account line `line` is, where it is one.
fn entry(line: &str) -> Option<Entry<'_>> {
    let fields: Vec<&str> = line.split(':').collect();
    let [account, _password, id, _gid, gecos, _home, _shell] = fields.as_slice() else {
        return None;
    };
    if !id.bytes().all(|byte| byte.is_ascii_digit())
        || account.is_empty()
        || account.len() > ACCOUNT_LIMIT
        || account.contains(char::is_control)
        || account.starts_with(['+', '-'])
    {
        return None;
    }
    Some(Entry {
        account,
        uid: id.parse().ok()?,
        gecos,
    })
}

/// The identity the dialog starts with, by its index in `identities`:
/// GNOME Shell's choice -- the account of `own`, the agent's own user,
/// where it is offered, else root's, else the first; none of none.
#[must_use]
pub fn chosen(identities: &[Identity], own: u32) -> Option<usize> {
    identities
        .iter()
        .position(|identity| identity.uid == own)
        .or_else(|| identities.iter().position(Identity::root))
        .or(if identities.is_empty() { None } else { Some(0) })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{ACCOUNT_LIMIT, Identity, chosen, identities, uid};

    const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\n\
                          ada:x:1000:1000:Ada Lovelace,,,:/home/ada:/bin/bash\n\
                          bob:x:1001:1001::/home/bob:/bin/bash\n\
                          toor:x:0:0::/:/bin/sh\n\
                          +::::::\n\
                          +nis:x:1003:1003::/:/bin/sh\n\
                          broken:x:1002\n\
                          odd:x:+1004:1004::/:/bin/sh\n\
                          :x:1005:1005::/:/bin/sh\n";

    fn identity(uid: u32, account: &str, name: &str) -> Identity {
        Identity {
            uid,
            account: account.to_owned(),
            name: name.to_owned(),
        }
    }

    #[test]
    fn the_offered_users_are_named_in_their_order() {
        assert_eq!(
            identities(PASSWD, &[1001, 1000, 0]),
            [
                identity(1001, "bob", "bob"),
                identity(1000, "ada", "Ada Lovelace"),
                identity(0, "root", "root"),
            ]
        );
    }

    /// The cases the property below draws since its class is Unicode's,
    /// pinned: a full name of Unicode's white space alone names the user by
    /// the account, and one with it around by the name without it.
    /// Technique: equivalence partition (ASCII's white space and Unicode's).
    /// Oracle: specification -- the name is the full name trimmed, or the
    /// account where nothing is left of it.
    #[test]
    fn a_full_name_of_unicode_s_white_space_alone_names_the_user_by_the_account() {
        let passwd = "ida:x:1000:1000:\u{3000}\u{a0}:/home/ida:/bin/bash\n\
                      jo:x:1001:1001:\u{a0}Jo M\u{fc}ller\u{3000},,,:/home/jo:/bin/bash\n";
        assert_eq!(
            identities(passwd, &[1000, 1001]),
            [
                identity(1000, "ida", "ida"),
                identity(1001, "jo", "Jo M\u{fc}ller"),
            ]
        );
    }

    #[test]
    fn a_user_no_line_names_is_left_out() {
        assert_eq!(identities(PASSWD, &[1002, 1003, 1004, 1005, 4242]), []);
        assert_eq!(identities("", &[0]), []);
    }

    #[test]
    fn an_account_too_long_or_with_a_control_character_names_nobody() {
        let longest = "a".repeat(ACCOUNT_LIMIT);
        let passwd =
            format!("{longest}a:x:1006:1006::/:/bin/sh\n{longest}:x:1007:1007::/:/bin/sh\n");
        assert_eq!(identities(&passwd, &[1006]), []);
        assert_eq!(identities(&passwd, &[1007]).len(), 1);
        assert_eq!(identities("a\0b:x:1008:1008::/:/bin/sh\n", &[1008]), []);
        assert_eq!(identities("a\tb:x:1008:1008::/:/bin/sh\n", &[1008]), []);
    }

    #[test]
    fn polkitd_s_user_is_found_by_its_account() {
        let passwd = format!("{PASSWD}polkitd:x:997:997:polkit:/nonexistent:/usr/sbin/nologin\n");
        assert_eq!(uid(&passwd, "polkitd"), Some(997));
        assert_eq!(
            uid(PASSWD, "root"),
            Some(0),
            "the first line of the account"
        );
        assert_eq!(uid(PASSWD, "polkitd"), None);
        assert_eq!(uid(PASSWD, "odd"), None, "a user ID that is no number");
        assert_eq!(uid("big:x:99999999999:0::/:/bin/sh\n", "big"), None);
    }

    #[test]
    fn root_is_the_administrator() {
        assert!(identity(0, "root", "root").root());
        assert!(!identity(1000, "ada", "Ada").root());
    }

    #[test]
    fn the_dialog_starts_with_the_own_account_then_root_then_the_first() {
        let ada = identity(1000, "ada", "Ada");
        let bob = identity(1001, "bob", "bob");
        let root = identity(0, "root", "root");
        let offered = [bob.clone(), root.clone(), ada.clone()];
        assert_eq!(chosen(&offered, 1000), Some(2));
        assert_eq!(chosen(&offered, 1002), Some(1));
        assert_eq!(chosen(&[bob, ada], 1002), Some(0));
        assert_eq!(chosen(&[], 1000), None);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_file_names_only_users_it_was_asked_for(
            // Unicode's white space beside ASCII's, which a full name's
            // trimming takes off alike.
            passwd in "[a-z0-9:,+\\-\n \u{a0}\u{3000}]{0,200}",
            uids in proptest::collection::vec(0_u32..5, 0..6),
        ) {
            let named = identities(&passwd, &uids);
            prop_assert!(named.len() <= uids.len());
            for identity in &named {
                prop_assert!(uids.contains(&identity.uid));
                prop_assert!(!identity.account.is_empty());
                prop_assert!(!identity.account.contains([':', '\n']));
            }
            if let Some(index) = chosen(&named, 1) {
                prop_assert!(index < named.len());
            }
        }
    }
}
