// SPDX-License-Identifier: Apache-2.0

//! A key loaded into each of a pool's datasets that does not have it yet:
//! given as a credential -- by the keyring, an encrypted pool's, or by the
//! early unit, the early key (Q-399) -- read into memory that is wiped as
//! it goes, and handed to ZFS from there (`lzc_load_key`), never a file.
//! The copies `libzfs_core` makes of it -- the list it builds and the
//! buffer it packs that list into for the kernel -- it frees unwiped, as
//! `zfs load-key` leaves them; they live in this program's memory alone,
//! for the call. A
//! dataset not there yet -- the machine's first start, or one the
//! configuration added since (Q-370) -- is made with that key, its own
//! encryption root (`lzc_create`), never mounted. The early key's act
//! first keeps the early key sealed on the pool where the pool keeps none:
//! before any dataset is made with it, so that a start cut short between
//! the two opens the same key at the next.

use atomos_error::said;
use atomos_secret::credential;
use atomos_zfs::dataset::Property;
use atomos_zfs::{Encryption, Zfs};

/// The credential the key is given under.
const KEY: &str = "key";

/// The credential the early key's unit is given the key sealed as, which it
/// keeps on a pool that keeps none yet (Q-370).
const SEALED: &str = "sealed";

/// What `keystatus` says of a dataset whose key is loaded.
const AVAILABLE: &str = "available";

/// The key loaded into each of `datasets` of the pool `pool`, or each made
/// with it of the encryption `encryption`; for the early key, `early` the
/// property of the pool's root dataset the key is kept on, sealed.
///
/// # Errors
///
/// What is said at the journal's error level, the unit failed with it.
pub(super) fn loaded(
    zfs: &Zfs,
    (pool, encryption): (&str, &str),
    early: Option<&str>,
    datasets: &[String],
) -> Result<(), String> {
    let Some(encryption) = Encryption::named(encryption) else {
        return Err(format!(
            "the encryption {encryption:?} is not one atomos makes a dataset with"
        ));
    };
    let directory = credential::directory();
    let key = credential::bytes(directory.as_deref(), KEY).map_err(|why| said(&why))?;
    let key = key.expose_secret();
    if let Some(property) = early {
        let root = zfs.dataset(pool).map_err(|why| said(&why))?;
        if root
            .user_property(property)
            .map_err(|why| said(&why))?
            .is_none()
        {
            let sealed =
                credential::text(directory.as_deref(), SEALED).map_err(|why| said(&why))?;
            root.set(property, sealed.expose_secret())
                .map_err(|why| said(&why))?;
        }
    }
    for one in datasets {
        if !zfs.exists(one).map_err(|why| said(&why))? {
            zfs.make(one, Some((encryption, key)))
                .map_err(|why| said(&why))?;
            continue;
        }
        let dataset = zfs.dataset(one).map_err(|why| said(&why))?;
        if dataset.property(Property::KeyStatus).as_deref() != Some(AVAILABLE) {
            zfs.load_key(one, key).map_err(|why| said(&why))?;
        }
    }
    Ok(())
}
