// SPDX-License-Identifier: Apache-2.0

//! The datasets of a pool given through ZFS's libraries as its record says
//! ([`atomos_pools_model::datasets`]): the record read from and written to
//! its root's user property, each dataset asked for (`lzc_exists()`) and
//! made (`lzc_create()`) -- with a key, where the act that makes it holds
//! one. The one place a dataset of a pool is made. Each dataset lost, and
//! each not made below one, held: its fact laid where its mount's
//! assertion and the pool's unit that says what it lost read it
//! ([`atomos_pools_model::datasets::held`]).

use std::path::Path;

use atomos_pools_model::acts::Told;
use atomos_pools_model::datasets::{Given, PROPERTY, Store, held};
use atomos_zfs::Zfs;
use atomos_zfs_model::encryption::Encryption;

/// A pool's record and datasets, through ZFS's libraries.
pub(super) struct Pooled<'a> {
    /// The libraries.
    zfs: &'a Zfs,
    /// The pool.
    pool: &'a str,
    /// The encryption and the key a dataset is made with, its own
    /// encryption root, where the act holds one.
    key: Option<(Encryption, &'a [u8])>,
}

impl<'a> Pooled<'a> {
    /// The pool `pool`'s record and datasets, through `zfs`, making none
    /// with a key.
    pub(super) fn of(zfs: &'a Zfs, pool: &'a str) -> Self {
        Self {
            zfs,
            pool,
            key: None,
        }
    }
}

impl Store for Pooled<'_> {
    type Error = atomos_zfs::Error;

    fn recorded(&self) -> Result<Option<String>, Self::Error> {
        // Opened anew at each read: a handle keeps the properties it was
        // opened with.
        self.zfs.dataset(self.pool)?.user_property(PROPERTY)
    }

    fn record(&mut self, text: &str) -> Result<(), Self::Error> {
        self.zfs.dataset(self.pool)?.set(PROPERTY, text)
    }

    fn there(&self, name: &str) -> Result<bool, Self::Error> {
        self.zfs.exists(name)
    }

    fn make(&mut self, name: &str) -> Result<(), Self::Error> {
        self.zfs.make(name, self.key)
    }
}

/// Each of `named`, datasets of the pool `pool`, given to it as its record
/// says ([`atomos_pools_model::datasets::given`]), each made with `key`
/// where one is given, and each held laid in [`held::DIRECTORY`]: what
/// became of each, in `named`'s order.
pub(super) fn given(
    zfs: &Zfs,
    (pool, key): (&str, Option<(Encryption, &[u8])>),
    named: &[String],
    told: &mut Told,
) -> Vec<Given> {
    let mut pooled = Pooled { zfs, pool, key };
    let given = atomos_pools_model::datasets::given(&mut pooled, pool, named, told);
    held::laid(Path::new(held::DIRECTORY), (named, &given), told);
    given
}

/// The act `lost <pool>`: each dataset of the pool `pool` its acts found
/// lost said with its fields, from the facts in [`held::DIRECTORY`]
/// ([`held::said`]).
pub(super) fn lost(pool: &str, told: &mut Told) {
    held::said(Path::new(held::DIRECTORY), pool, told);
}
