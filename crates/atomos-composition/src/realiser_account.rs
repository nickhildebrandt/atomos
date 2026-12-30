// SPDX-License-Identifier: Apache-2.0

//! The account's realiser (decision 0275 point 4; roadmap M3.140): an
//! account's home, where it has one of its own that the machine's storage
//! does not lay (`Account::home_held`) -- a directory of [`HOME`], the
//! account's -- and nothing else, since its entries in the
//! four databases are the accounts' owner's composer's
//! (`realiser_owns`).

use crate::accounts_owner::HOME;
use crate::realise::{Body, Entry, Patch, Refusal, View};
use crate::resource::{Account, Mode};

/// The entries `account` adds to the tree: its home, or nothing.
///
/// # Errors
///
/// [`Refusal::Unmet`] for an account with a home whose identifiers the
/// accounts' owner did not give.
pub(crate) fn realise(account: &Account, view: &mut dyn View) -> Result<Patch, Refusal> {
    let Some(home) = account.home.as_ref().filter(|_| !account.home_held) else {
        return Ok(Patch::new());
    };
    let identifiers = view.account(&account.name).ok_or_else(|| {
        Refusal::Unmet(format!(
            "the accounts' owner gave {} no identifiers",
            account.name
        ))
    })?;
    let mode = Mode::new(HOME).map_err(|invalid| Refusal::Unmet(atomos_error::said(&invalid)))?;
    Patch::new().with(
        home.clone(),
        Entry {
            body: Body::Directory,
            mode,
            uid: identifiers.uid,
            gid: identifiers.gid,
        },
    )
}
