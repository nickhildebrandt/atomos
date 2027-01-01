// SPDX-License-Identifier: Apache-2.0

//! Whether a pool's restore order is due as the pool's key is loaded: the
//! key's own proof that no restore of the pool is left half done.
//!
//! A restore order (Q-300, Q-454) is carried by the machine's image, one
//! file a pool below [`ORDERS`], and carried out in two starts: in the
//! first, the backups are fetched and checked, and the check marks the
//! order on the pool's root ([`ORDERED`]); early in the next,
//! `restore-a-pool` marks the order on the dataset it moves the live ones
//! aside into ([`REPLACED`]), checks that what it puts in place is what was
//! checked -- refusing, the mark set and nothing moved, where it is not --,
//! moves each live dataset of the pool's key below `REPLACED` and renames
//! the one fetched into its place, records the order carried out
//! ([`RESTORED`]), and only then takes the mark away. The pool's key is
//! loaded after it, by the key's own unit.
//!
//! The key's unit is ordered after the restore's, but an order between two
//! units is only as good as systemd's word that the first ended: systemd 257
//! may count a command of a unit with `PrivatePIDs=yes` as done while its
//! process still runs, about once in 13,000 starts, and then kill it and
//! record its success (the earlydone study, its row D8). A restore cut so
//! after it began leaves the order begun and not carried out: between two
//! renames, which leaves some datasets of the backup's moment and some of
//! the live ones, or a live dataset moved aside and its backup not yet in
//! its place. A key loaded then would start the machine's services on a
//! mixture of two moments, or -- where the dataset is made where it is
//! missing -- on an empty one.
//!
//! So the key reads the restore's own result, in its own process, before it
//! loads or makes anything ([`due`]): a restore is due where the image
//! carries a restore order, the pool marks it begun -- [`REPLACED`]'s
//! [`ORDERED`] names it --, has moved one of the key's datasets aside below
//! `REPLACED` ([`moved_aside`]), the proof of a rename, and does not record
//! it carried out. While a restore is due the key loads and makes nothing
//! and says why, at the error level, failing its unit; the next start runs
//! the restore again from where it was left, and the key then loads. A
//! restore that moved nothing -- one that waits for its check, one cut
//! before its first rename, one that refused: an earlier restore kept
//! unconfirmed, or, its mark already set, what it was to put in place not
//! sealed, not what was checked, or not fetched -- holds nothing back: the
//! key loads the live datasets as they are, the restore's own unit failed
//! where it refused, saying why. A confirmation, and an order recorded
//! carried out, are no restore due.
//!
//! The proof is a dataset moved aside, never one fetched and missing from
//! the staging -- a fetch that failed leaves that too -- nor a live dataset
//! carrying the checked snapshot's GUID: a sent snapshot keeps its GUID, so
//! the live dataset the backup was taken of carries it as well. What it
//! does not see is a restore cut after it renamed in only datasets that had
//! no live one to move aside, before any that had: the pool then holds, its
//! own live datasets untouched, the backup's of those it had none of -- and
//! the next start puts the rest in place.
//!
//! `REPLACED`'s `ORDERED` is read as ZFS answers it, set there or inherited
//! from the root's mark: a `REPLACED` with no mark of its own is the one
//! the restore of the root's mark made and was cut before it marked, below
//! which nothing is moved yet.
//!
//! The names of the order's file and of the pool's marks -- [`ORDERS`],
//! [`ORDERED`], [`RESTORED`] -- are read from the leaf that holds the
//! backup's names for every side ([`atomos_backup_moment::keeping`]), never
//! copied. [`REPLACED`] is the configuration's, as
//! `atomos_config::schema::backup` names it, held equal by atomos-modules'
//! tests, which see both: this crate links neither the configuration nor
//! the backup's programs.
//!
//! [`ORDERED`]: atomos_backup_moment::keeping::ORDERED
//! [`RESTORED`]: atomos_backup_moment::keeping::RESTORED

use std::io;
use std::path::Path;

use atomos_backup_moment::keeping::ORDERS;

/// The dataset below a pool's root a restore moves the live datasets aside
/// into, and marks with the order ([`ORDERED`]) as it begins, as
/// `atomos_config::schema::backup::REPLACED` names it.
///
/// [`ORDERED`]: atomos_backup_moment::keeping::ORDERED
pub const REPLACED: &str = "atomos-replaced";

/// The restore order of a pool its image carries, as the key reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Carried {
    /// A restore, by the order's name: `restore <order> <moment|newest>`.
    Restore(String),
    /// A confirmation of an earlier restore: `confirm <order>`.
    Confirm,
}

atomos_error::error! {
    /// Why the file of a pool's restore order is read as none.
    #[error(
        "the image's restore order of the pool {pool}, {ORDERS}/{pool}, holds {text:?}, which is \
         neither `restore <order> <moment|newest>` nor `confirm <order>`, one line: nothing of the \
         pool's key is loaded while no restore can be told apart from none"
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unordered {
        /// The pool.
        pub pool: String,
        /// What the file holds.
        pub text: String,
    }
}

impl Carried {
    /// The order `text`, the file of the pool `pool`'s, says: one line, its
    /// words apart by one space, as the build writes it.
    ///
    /// # Errors
    ///
    /// [`Unordered`] for anything else.
    pub fn read(pool: &str, text: &str) -> Result<Self, Unordered> {
        let unordered = || Unordered {
            pool: pool.to_owned(),
            text: text.to_owned(),
        };
        let line = text.strip_suffix('\n').ok_or_else(unordered)?;
        let words: Vec<&str> = line.split(' ').collect();
        if words
            .iter()
            .any(|word| word.is_empty() || word.contains(|c: char| c.is_ascii_control()))
        {
            return Err(unordered());
        }
        match words[..] {
            ["restore", order, _moment] => Ok(Self::Restore(order.to_owned())),
            ["confirm", _order] => Ok(Self::Confirm),
            _ => Err(unordered()),
        }
    }
}

/// The text of the pool `pool`'s restore order in `directory` -- [`ORDERS`]
/// on a machine -- or none where its image carries none.
///
/// # Errors
///
/// What the system said where the file is there and cannot be read.
pub fn carried(directory: &Path, pool: &str) -> Result<Option<String>, io::Error> {
    match std::fs::read_to_string(directory.join(pool)) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

atomos_error::error! {
    /// A restore order that moved datasets aside and is not carried out: what
    /// keeps the pool's key from being loaded.
    #[error(
        "the pool {pool}'s restore {order} has moved datasets aside and is not recorded carried \
         out: nothing of the pool's key is loaded or made, so nothing kept under it is mounted, \
         until the restore is carried out -- this start's restore ended without it, and the next \
         start takes it up where it was left"
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Due {
        /// The pool.
        pub pool: String,
        /// The order's name.
        pub order: String,
    }
}

/// Where the restore moves each of `datasets` of the pool `pool` -- named
/// as ZFS names them, `<pool>/<name>` -- aside: `<pool>/REPLACED/<name>`.
/// One there is the proof that a restore renamed: [`due`]'s `moved`. A
/// name not below the pool has none.
#[must_use]
pub fn moved_aside(pool: &str, datasets: &[String]) -> Vec<String> {
    datasets
        .iter()
        .filter_map(|dataset| dataset.strip_prefix(pool)?.strip_prefix('/'))
        .map(|name| format!("{pool}/{REPLACED}/{name}"))
        .collect()
}

/// The restore due on the pool `pool`, where one is: its image carrying
/// `carried`, the text of its order's file, its root the value of
/// [`RESTORED`] it has, `restored`, its [`REPLACED`] the value of
/// [`ORDERED`], `begun` -- none where it has none, or there is no
/// `REPLACED` --, and whether one of the key's datasets is `moved` aside
/// below it ([`moved_aside`]).
///
/// # Errors
///
/// [`Unordered`] for an order's file that says no order.
///
/// [`ORDERED`]: atomos_backup_moment::keeping::ORDERED
/// [`RESTORED`]: atomos_backup_moment::keeping::RESTORED
pub fn due(
    pool: &str,
    carried: Option<&str>,
    (restored, begun, moved): (Option<&str>, Option<&str>, bool),
) -> Result<Option<Due>, Unordered> {
    let Some(text) = carried else {
        return Ok(None);
    };
    let Carried::Restore(order) = Carried::read(pool, text)? else {
        return Ok(None);
    };
    let begun = begun.and_then(|marked| marked.split(' ').next()) == Some(order.as_str());
    let done = restored == Some(order.as_str());
    Ok((begun && moved && !done).then(|| Due {
        pool: pool.to_owned(),
        order,
    }))
}

#[cfg(test)]
mod tests;
