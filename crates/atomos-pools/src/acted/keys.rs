// SPDX-License-Identifier: Apache-2.0

//! A key loaded into each of a pool's datasets that does not have it yet:
//! given as a credential -- by the keyring, an encrypted pool's, or by the
//! early unit, the early key (Q-399), derived at every start from the
//! unlock key that opened the vault and kept nowhere (decision 0258 as
//! amended 2026-12-23) -- read into memory that is wiped as it goes, and
//! handed to ZFS from there (`lzc_load_key`), never a file. The copies
//! `libzfs_core` makes of it -- the list it builds and the buffer it packs
//! that list into for the kernel -- it frees unwiped, as `zfs load-key`
//! leaves them; they live in this program's memory alone, for the call. A
//! dataset not there yet -- the machine's first start, or one the
//! configuration added since (Q-370) -- is made with that key, its own
//! encryption root (`lzc_create`), never mounted. A start cut short after a
//! dataset is made loads it at the next with the same key.

use atomos_error::said;
use atomos_secret::credential;
use atomos_zfs::Zfs;
use atomos_zfs::dataset::Property;
use atomos_zfs_model::encryption::Encryption;

/// The credential the key is given under.
const KEY: &str = "key";

/// What `keystatus` says of a dataset whose key is loaded.
const AVAILABLE: &str = "available";

/// The key loaded into each of `datasets`, or each made with it of the
/// encryption `encryption`.
///
/// # Errors
///
/// What is said at the journal's error level, the unit failed with it.
pub(super) fn loaded(zfs: &Zfs, encryption: Encryption, datasets: &[String]) -> Result<(), String> {
    let directory = credential::directory();
    let key = credential::bytes(directory.as_deref(), KEY).map_err(|why| said(&why))?;
    let key = key.expose_secret();
    for one in datasets {
        if !zfs.exists(one).map_err(|why| said(&why))? {
            zfs.make(one, Some((encryption, key)))
                .map_err(|why| said(&why))?;
            continue;
        }
        let dataset = zfs.dataset(one).map_err(|why| said(&why))?;
        let available = dataset.property(Property::KeyStatus).as_deref() == Some(AVAILABLE);
        let loaded = (!available).then(|| zfs.load_key(one, key));
        loaded.transpose().map_err(|why| said(&why))?;
    }
    Ok(())
}
