// SPDX-License-Identifier: GPL-3.0-or-later

//! The user accounts' names, which a search of the processes matches for a
//! process's user ID, as upstream's `getpwuid(3)` lookup names it -- asked
//! of systemd's user database (decision 0317), so that every account is
//! named: the C library's, and a service's `DynamicUser=` account, which no
//! file holds.
//!
//! A sample asks for the IDs its processes run as and nothing else, over
//! one connection, and only for those it has no name for yet: an
//! ID's account cannot change while a process runs as it -- systemd hands a
//! `DynamicUser=` number to another service only once the unit that had it
//! has stopped, its processes with it -- and an ID no process has any more
//! is forgotten, so that the next process of that number is named anew.
//! An ID the database cannot name is shown by its number
//! ([`Accounts::name_of`]); where the database does not answer at all, the
//! IDs it was asked for are asked again at the next sample, and the
//! program says it once ([`Accounts::fault_begun`]). A record systemd's
//! rules refuse leaves its ID shown by its number, asked again at the next
//! sample, and is said once, until what is refused changes
//! ([`Accounts::refusal_begun`]).
//!
//! The database is asked through a handle of its own, [`UserDatabase`],
//! outside the source's lock ([`crate::sample::Source::names`]): a
//! database that does not answer holds a table for as long as it waits,
//! and neither a signal to a process nor the graphs.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

use atomos_user_database::Database;

use crate::sample::Names;

/// The names of the accounts the processes run as, by user ID.
#[derive(Debug, Clone, Default)]
pub struct Accounts {
    names: BTreeMap<u32, String>,
    fault: Option<Arc<atomos_user_database::Error>>,
    begun: bool,
    refusal: Option<String>,
    refusal_begun: bool,
}

impl Accounts {
    /// The account named for `uid`, where the database named one.
    #[must_use]
    pub fn name(&self, uid: u32) -> Option<&str> {
        self.names.get(&uid).map(String::as_str)
    }

    /// The name of `uid`'s user: its account's, or the number where it has
    /// none.
    #[must_use]
    pub fn name_of(&self, uid: u32) -> String {
        self.name(uid)
            .map_or_else(|| uid.to_string(), str::to_owned)
    }

    /// The names of `uids`: each named before kept, the others asked of
    /// `database` over one connection, and every other forgotten. Where the
    /// database does not answer, those not named before are left unnamed,
    /// to be asked again.
    pub fn ask(&mut self, uids: &BTreeSet<u32>, database: &Database) {
        let failing = self.fault.is_some();
        self.begun = false;
        self.refusal_begun = false;
        self.names.retain(|uid, _| uids.contains(uid));
        let unnamed: Vec<u32> = uids
            .iter()
            .copied()
            .filter(|uid| !self.names.contains_key(uid))
            .collect();
        if unnamed.is_empty() {
            return;
        }
        match database.users_by_uid(unnamed) {
            Ok(listing) => {
                let refusal = listing.left_out();
                self.refusal_begun = refusal.is_some() && refusal != self.refusal;
                self.refusal = refusal;
                self.names
                    .extend(listing.users.into_iter().map(|user| (user.uid, user.name)));
                self.fault = None;
            }
            Err(error) => {
                self.begun = !failing;
                self.fault = Some(Arc::new(error));
            }
        }
    }

    /// Why the database did not answer, on the sample where it first did
    /// not: what the program says once, until it answers again.
    #[must_use]
    pub fn fault_begun(&self) -> Option<&atomos_user_database::Error> {
        self.fault.as_deref().filter(|_| self.begun)
    }

    /// Which accounts' records systemd's rules refused, as the line the
    /// program says, on the sample where what is refused first came or
    /// changed: said once, not at every sample that asks for them again.
    #[must_use]
    pub fn refusal_begun(&self) -> Option<&str> {
        self.refusal.as_deref().filter(|_| self.refusal_begun)
    }
}

/// The accounts' names as systemd's user database gives them, kept from
/// one table to the next: what the machine's reader hands the program
/// ([`crate::reader::Reader::open`]).
#[derive(Debug)]
pub struct UserDatabase {
    database: Database,
    accounts: Mutex<Arc<Accounts>>,
}

impl UserDatabase {
    /// The names asked of `database`: the machine's
    /// ([`Database::machine`]), or a test's.
    #[must_use]
    pub fn new(database: Database) -> Self {
        Self {
            database,
            accounts: Mutex::default(),
        }
    }
}

impl Names for UserDatabase {
    /// The names of `uids`, asked as [`Accounts::ask`] asks, under this
    /// handle's own lock alone: one table asks at a time. A lock a
    /// panicking ask poisoned is taken all the same; its names are asked
    /// again where the ask did not end.
    fn named(&self, uids: &BTreeSet<u32>) -> Arc<Accounts> {
        let mut accounts = self.accounts.lock().unwrap_or_else(PoisonError::into_inner);
        Arc::make_mut(&mut accounts).ask(uids, &self.database);
        Arc::clone(&accounts)
    }
}
