// SPDX-License-Identifier: Apache-2.0

//! The accounts' aggregate's owner (decision 0275 point 4; roadmap M3.140,
//! M3.207): its resource, and the identifiers it carries. Its composer is
//! the realiser of its kind, `realiser_owns`; an account's own home is
//! `realiser_account`'s.
//!
//! **The base is the tree's.** What the composer adds to is what the four
//! databases hold before it -- Debian's base, every account a package's
//! maintainer script made in the install layer, or the databases layer
//! zero wrote from its recipes' sysusers.d(5) declarations -- read once, by
//! the one reader ([`atomos_accounts::tables`]), through the view: a
//! machine's base is known when its packages are installed, never when its
//! plan is made, so the owner carries no table of its own, and an image's
//! accounts are one table whichever base it has.
//!
//! **What the owner carries** is what the project's lock list keeps for
//! the machine ([`Kept`]), as one line an identifier, so that the
//! catalogue shows it and a kept identifier is part of the owner's key:
//! the lock list moving a number moves the composition.
//!
//! What the composer decides and no contribution can: no account has a
//! password (`!`), an account's comment is its name, an account without a
//! home of its own has `/nonexistent`, a path no service can write into by
//! accident, and every account has a group of its own, named after it.

use std::collections::{BTreeMap, BTreeSet};

use atomos_objects::{Aggregate, Line, NormalPath, TreePath};

use crate::identifiers::{Kept, Unkept};
use crate::resource::{Form, Owns, Structured};

/// The key of the owner's parameters that holds what the lock list keeps.
const KEPT: &str = "kept";

/// The home of an account that has none of its own: a path that does not
/// exist, as Debian's own system accounts carry -- a service whose home is
/// `/`, `systemd-sysusers`' default, could write there by accident.
pub(crate) const NO_HOME: &str = "/nonexistent";

/// The mode of every home: nobody else reads what a person or a service
/// keeps there, and OpenSSH refuses a wider one anyway.
pub const HOME: u16 = 0o700;

/// Why the owner's parameters say no identifiers kept.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unparameterised {
    /// Parameters that are no list of kept identifiers.
    #[error("the accounts' owner's parameters are no list of the identifiers the lock list keeps")]
    Parameters,
    /// A line of the list that says no identifier kept.
    #[error("the accounts' owner's parameters keep no identifiers")]
    Kept(#[source] Unkept),
}

/// The owner of the accounts' aggregate, carrying `kept`, what the
/// project's lock list keeps for the machine: the composer adds to the four
/// databases the tree holds every account and group contributed, each with
/// the identifiers given around the base and `kept`.
///
/// # Errors
///
/// [`Unparameterised::Parameters`] where a line of `kept` is none the vocabulary
/// holds: a name of the vocabulary and numbers never are.
pub fn owner(kept: &Kept) -> Result<Owns, Unparameterised> {
    let lines = kept
        .lines()
        .into_iter()
        .map(|line| {
            let line = Line::read(&line).map_err(|_| Unparameterised::Parameters)?;
            Structured::new(Form::Text(line)).map_err(|_| Unparameterised::Parameters)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let list = Structured::new(Form::List(lines)).map_err(|_| Unparameterised::Parameters)?;
    let key = Line::read(KEPT).map_err(|_| Unparameterised::Parameters)?;
    let parameters = Structured::new(Form::Map(BTreeMap::from([(key, list)])))
        .map_err(|_| Unparameterised::Parameters)?;
    Ok(Owns {
        aggregate: Aggregate::Accounts,
        paths: databases(),
        parameters,
    })
}

/// What `owns` carries of the lock list ([`owner`]).
///
/// # Errors
///
/// [`Unparameterised`] for parameters that hold no such list, a line that
/// is none, or one number kept for two names.
pub fn kept(owns: &Owns) -> Result<Kept, Unparameterised> {
    let Form::Map(entries) = owns.parameters.form() else {
        return Err(Unparameterised::Parameters);
    };
    let Some(Form::List(lines)) = entries
        .iter()
        .find(|(key, _)| key.text() == KEPT)
        .map(|(_, value)| value.form())
    else {
        return Err(Unparameterised::Parameters);
    };
    let mut kept = Kept::default();
    for line in lines {
        let Form::Text(line) = line.form() else {
            return Err(Unparameterised::Parameters);
        };
        kept = kept.with_line(line.text()).map_err(Unparameterised::Kept)?;
    }
    Ok(kept)
}

/// The four account databases, where the owner writes them: the one
/// reader's paths ([`atomos_accounts::tables::FILES`]).
pub(crate) fn databases() -> BTreeSet<NormalPath> {
    atomos_accounts::tables::FILES
        .into_iter()
        .map(|path| NormalPath::from(TreePath::built(path.to_owned())))
        .collect()
}
