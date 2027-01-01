// SPDX-License-Identifier: GPL-3.0-or-later

//! The identities polkitd offers, named: a user ID as the account the
//! helper is told to authenticate and the name the dialog shows, as
//! systemd's user database answers for it (decision 0317) -- every account
//! of the machine, the C library's and a service's `DynamicUser=` alike.
//!
//! polkitd offers user IDs alone. GNOME Shell's agent library names each
//! by `getpwuid(3)` and drops one that has no name, and shows the person's
//! real name from `AccountsService`; here the real name is the first field
//! of the account's GECOS, as `AccountsService` reads it where it has no
//! record of its own, and the account's name where that is empty
//! (`user::Record`'s `Display`).
//!
//! Which identity the dialog starts with is GNOME Shell's choice
//! ([`chosen`]): the person's own account where it is offered, else root,
//! else the first offered.

use atomos_user_database::user;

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
    /// The identity of `user`'s account.
    #[must_use]
    pub fn of(user: &user::Record) -> Self {
        Self {
            uid: user.uid,
            account: user.name.clone(),
            name: user.to_string(),
        }
    }

    /// Whether it is the superuser's, which GNOME Shell shows as the
    /// administrator rather than by its name.
    #[must_use]
    pub fn root(&self) -> bool {
        self.uid == 0
    }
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
    use std::path::PathBuf;

    use atomos_user_database::record::Disposition;
    use atomos_user_database::user;
    use proptest::prelude::*;

    use super::{Identity, chosen};

    fn identity(uid: u32, account: &str, name: &str) -> Identity {
        Identity {
            uid,
            account: account.to_owned(),
            name: name.to_owned(),
        }
    }

    fn record(uid: u32, name: &str, real_name: Option<&str>) -> user::Record {
        user::Record {
            name: name.to_owned(),
            uid,
            gid: uid,
            real_name: real_name.map(str::to_owned),
            home: Some(PathBuf::from("/")),
            shell: None,
            disposition: Disposition::derived(uid, false),
        }
    }

    #[test]
    fn an_identity_is_its_account_named_by_its_real_name() {
        assert_eq!(
            Identity::of(&record(1000, "ada", Some("Ada Lovelace,,,"))),
            identity(1000, "ada", "Ada Lovelace")
        );
        assert_eq!(
            Identity::of(&record(1001, "bob", None)),
            identity(1001, "bob", "bob")
        );
        assert_eq!(
            Identity::of(&record(61_400, "atomos-forecasts", Some("Dynamic User"))),
            identity(61_400, "atomos-forecasts", "Dynamic User")
        );
    }

    /// A full name of Unicode's white space alone names the user by the
    /// account, and one with it around by the name without it. Technique:
    /// equivalence partition (ASCII's white space and Unicode's). Oracle:
    /// specification -- the name is the full name trimmed, or the account
    /// where nothing is left of it.
    #[test]
    fn a_full_name_of_unicode_s_white_space_alone_names_the_user_by_the_account() {
        assert_eq!(
            Identity::of(&record(1000, "ida", Some("\u{3000}\u{a0}"))),
            identity(1000, "ida", "ida")
        );
        assert_eq!(
            Identity::of(&record(1001, "jo", Some("\u{a0}Jo M\u{fc}ller\u{3000},,,"))),
            identity(1001, "jo", "Jo M\u{fc}ller")
        );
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
        fn any_offer_starts_with_one_of_its_identities(
            uids in proptest::collection::vec(0_u32..5, 0..6),
            own in 0_u32..5,
        ) {
            let offered: Vec<Identity> = uids
                .iter()
                .map(|uid| Identity::of(&record(*uid, &format!("u{uid}"), None)))
                .collect();
            match chosen(&offered, own) {
                Some(index) => prop_assert!(index < offered.len()),
                None => prop_assert!(offered.is_empty()),
            }
        }
    }
}
