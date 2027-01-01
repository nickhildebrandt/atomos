// SPDX-License-Identifier: Apache-2.0

//! The account a user is, as systemd's user database names it (decision
//! 0317): each number's name, the first record's that names it. A service
//! that judges or records a caller by its account -- the print service's
//! rights and its jobs' records (decision 0249) -- names the user the
//! kernel gave it (`atomos_peer::User`) by this ([`named`]), and the
//! weather forecasts' (decision 0206) keep their persons by it
//! ([`Accounts`]). Here, beside the database's client, rather than in
//! `atomos-peer`, whose Varlink server names its callers: the peer's crate
//! asks no database.
//!
//! The one rule of atomos's services of what an account is: a record of
//! the dispositions systemd calls `intrinsic`, `system` and `regular`,
//! whose name meets Debian's rule of a system account's, which every
//! account an image holds meets (`atomos_accounts::name::Rule::System`,
//! written once beside the reader: decision 0290, amended 2026-12-28). A
//! service's user of the moment (`DynamicUser=yes`, `dynamic`), whose
//! number systemd hands the next such service, a container's and a number
//! systemd reserves are no account, and are named by none; so is a name
//! the rule refuses.
//! Nothing here reads `/etc/passwd`: the database answers for every
//! account the machine has, those of its files and those it makes up
//! alike.

use std::collections::BTreeMap;

use atomos_accounts::name::Rule;

use crate::Database;
use crate::record::Disposition;
use crate::user;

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
    /// account a user the kernel named is.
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
pub fn named(database: &Database, uid: u32) -> Result<Option<String>, crate::Error> {
    Ok(database
        .user_by_uid(uid)?
        .filter(is_account)
        .map(|user| user.name))
}

/// Whether `user` is an account of the machine's: of the dispositions
/// `intrinsic`, `system` or `regular`, and named by Debian's rule of a
/// system account's name ([`Rule::System`]) -- not empty, 32 bytes at
/// most, of lower-case ASCII letters, digits, `_` and `-`, beginning with
/// neither a digit nor `-`.
#[must_use]
pub fn is_account(user: &user::Record) -> bool {
    matches!(
        user.disposition,
        Disposition::Intrinsic | Disposition::System | Disposition::Regular
    ) && Rule::System.admits(&user.name)
}
