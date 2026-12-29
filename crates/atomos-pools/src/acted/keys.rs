// SPDX-License-Identifier: Apache-2.0

//! A key loaded into each of a pool's datasets that does not have it yet:
//! given as a credential -- by the keyring, an encrypted pool's, or by the
//! early unit, the early key (Q-399), derived at every start from the
//! unlock key that opened the vault and kept nowhere (decision 0258 as
//! amended 2026-12-23) -- read into memory that is wiped as it goes, and
//! handed to ZFS from there (`lzc_load_key`), never a file. The copies
//! `libzfs_core` makes of it -- the list it builds and the buffer it packs
//! that list into for the kernel -- it frees unwiped, as `zfs load-key`
//! leaves them; they live in this program's memory alone, for the call.
//! Each dataset is given to the pool as its record says
//! ([`super::datasets`]): one the record never had -- the machine's first
//! start, or one the configuration added since (Q-370) -- or whose creation
//! a start cut short is made with that key, its own encryption root
//! (`lzc_create`), never mounted; one the pool lost is said, never made
//! again, empty (the owner's D-20261225-0413-3), and its mount held. A
//! start cut short after a dataset is made loads it at the next with the
//! same key.

use atomos_error::said;
use atomos_pools_model::acts::Told;
use atomos_pools_model::datasets::{Given, Named};
use atomos_secret::credential;
use atomos_zfs::Zfs;
use atomos_zfs::dataset::Property;
use atomos_zfs_model::encryption::Encryption;

/// The credential the key is given under.
const KEY: &str = "key";

/// What `keystatus` says of a dataset whose key is loaded.
const AVAILABLE: &str = "available";

/// The key loaded into each of `datasets` of the pool `pool` that is
/// there, each given to the pool as its record says -- one made, with the
/// key, of the encryption `encryption`, its names in form D where it holds
/// people's files --, said in `told`.
///
/// # Errors
///
/// What is said at the journal's error level, the unit failed with it.
pub(super) fn loaded(
    zfs: &Zfs,
    (pool, encryption): (&str, Encryption),
    datasets: &[Named],
    told: &mut Told,
) -> Result<(), String> {
    let directory = credential::directory();
    let key = credential::bytes(directory.as_deref(), KEY).map_err(|why| said(&why))?;
    let key = key.expose_secret();
    let given = super::datasets::given(zfs, (pool, Some((encryption, key)), None), datasets, told);
    for (one, given) in datasets.iter().zip(given) {
        if given != Given::There {
            continue;
        }
        let dataset = zfs.dataset(&one.name).map_err(|why| said(&why))?;
        let available = dataset.property(Property::KeyStatus).as_deref() == Some(AVAILABLE);
        let loaded = (!available).then(|| zfs.load_key(&one.name, key));
        loaded.transpose().map_err(|why| said(&why))?;
    }
    Ok(())
}
