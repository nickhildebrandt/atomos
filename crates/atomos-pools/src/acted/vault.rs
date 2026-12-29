// SPDX-License-Identifier: Apache-2.0

//! The device vault's entry in its pool's record read, and its maker, the
//! keyring, told what it says over its socket
//! ([`atomos_pools_model::datasets::things`]; decision 0033 as amended
//! 2026-12-27; the coordinator's rulings of 2026-12-29): `make` where the
//! record holds it planned -- recorded made once the keyring made it or
//! holds it --, `lost` where it holds it made or has no entry of it, and
//! nothing where the record says nothing. The pools' program reads and
//! writes the record, which ZFS answers in the machine's user namespace
//! alone; the keyring makes the file, as it holds the key. One word, one
//! connection, each read and write bounded in time ([`Keyring`]).

use std::path::Path;

use atomos_pools_model::acts::Told;
use atomos_pools_model::datasets::things::{self, Keyring, SOCKET, VAULT};
use atomos_zfs::Zfs;

/// The device vault of the dataset `dataset` of the pool `pool` made once,
/// as its record says, through ZFS's libraries and the keyring's socket,
/// each step said in `told`, and the act failed there where it fails.
pub(super) fn told(zfs: &Zfs, (pool, dataset): (&str, &str), told: &mut Told) {
    let mut store = super::datasets::Pooled::of(zfs, pool);
    let key = things::key(dataset, VAULT);
    let mut keyring = Keyring::at(Path::new(SOCKET));
    things::made_once(&mut store, (pool, &key), &mut keyring, told);
}
