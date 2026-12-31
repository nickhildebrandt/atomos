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
//!
//! The pool's own key -- never the early key, whose datasets no restore puts
//! back -- loads, makes and gives nothing while a restore of the pool has
//! begun, has moved one of its datasets aside, and is not carried out
//! ([`atomos_pools_model::restoring`]): it reads the image's order and the
//! pool's own marks of the restore itself, before anything of the key, so
//! that a restore systemd counted done while it still ran -- and killed --
//! leaves nothing loaded, made or held on a pool half restored.

use std::path::Path;

use atomos_backup_moment::keeping::{ORDERED, ORDERS, PLACED, RESTORED};
use atomos_error::said;
use atomos_pools_model::acts::Told;
use atomos_pools_model::datasets::proven::Declared;
use atomos_pools_model::datasets::{Given, Named};
use atomos_pools_model::restoring;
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
/// people's files, and each of `things` made in it planned with it --, said
/// in `told`; where the key is one a restore puts back (`restored`), only
/// once no restore of the pool is due ([`no_restore_due`]), read first, so
/// that nothing of the key is done where it is; then the pool proven,
/// `containers` the plain ones atomos makes on it, before any dataset is
/// given or loaded.
///
/// # Errors
///
/// What is said at the journal's error level, the unit failed with it.
pub(super) fn loaded(
    zfs: &impl Keyed,
    (pool, encryption, restored): (&str, Encryption, bool),
    (datasets, things, containers): (&[Named], &[String], &[String]),
    told: &mut Told,
) -> Result<(), String> {
    if restored {
        zfs.no_restore_due(pool, datasets)?;
    }
    zfs.given_and_loaded((pool, encryption), (datasets, things, containers), told)
}

/// What the key acts on, ZFS through its libraries: the two steps of
/// [`loaded`], apart, so that the order it takes them in is a test's to
/// see.
pub(super) trait Keyed {
    /// Nothing of the pool `pool`'s restore due ([`no_restore_due`]).
    ///
    /// # Errors
    ///
    /// The restore due, or what could not be read, said.
    fn no_restore_due(&self, pool: &str, datasets: &[Named]) -> Result<(), String>;

    /// The pool proven against `datasets` and `containers`, then each of
    /// `datasets` of the pool given as its record says, each of `things`
    /// planned with its dataset, and the key loaded into each that is there
    /// ([`given_and_loaded`]).
    ///
    /// # Errors
    ///
    /// What ZFS or the credential refused, said.
    fn given_and_loaded(
        &self,
        keyed: (&str, Encryption),
        made: (&[Named], &[String], &[String]),
        told: &mut Told,
    ) -> Result<(), String>;
}

impl Keyed for Zfs {
    fn no_restore_due(&self, pool: &str, datasets: &[Named]) -> Result<(), String> {
        no_restore_due(self, pool, datasets)
    }

    fn given_and_loaded(
        &self,
        keyed: (&str, Encryption),
        made: (&[Named], &[String], &[String]),
        told: &mut Told,
    ) -> Result<(), String> {
        given_and_loaded(self, keyed, made, told)
    }
}

/// The pool `pool` proven against `datasets` and `containers`; then each of
/// `datasets` given as its record says, and the key loaded into each that
/// is there.
fn given_and_loaded(
    zfs: &Zfs,
    (pool, encryption): (&str, Encryption),
    (datasets, things, containers): (&[Named], &[String], &[String]),
    told: &mut Told,
) -> Result<(), String> {
    let directory = credential::directory();
    let key = credential::bytes(directory.as_deref(), KEY).map_err(|why| said(&why))?;
    let key = key.expose_secret();
    // The pool proven first: where any dataset is not as the image declares
    // it, those of this key are held, and no key is loaded into anything
    // (attack-r20-2).
    let names: Vec<String> = datasets.iter().map(|one| one.name.clone()).collect();
    let declared = Declared {
        pool,
        encryption,
        named: &names,
        containers,
    };
    if !super::datasets::held_unless_proven(zfs, &declared, told)? {
        return Ok(());
    }
    let given = super::datasets::given(
        zfs,
        (pool, Some((encryption, key)), None),
        (datasets, &[], things),
        told,
    );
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

/// Nothing of the pool `pool`'s restore due: no restore order its image
/// carries ([`ORDERS`]), or none the pool -- read anew here, in
/// the act's own process -- marks begun ([`restoring::REPLACED`]), has moved
/// one of `datasets` aside for ([`restoring::moved_aside`]) and does not
/// record carried out on its root -- but one left pending, its root's mark
/// spent and each dataset moved aside recorded put in place ([`PLACED`]),
/// the rest waiting for a later start ([`restoring::due`]).
///
/// # Errors
///
/// What is said at the journal's error level, the unit failed with it: the
/// restore due, an order's file that says no order or cannot be read, or
/// the pool's root or its `REPLACED` that cannot be read.
fn no_restore_due(zfs: &Zfs, pool: &str, datasets: &[Named]) -> Result<(), String> {
    let carried = restoring::carried(Path::new(ORDERS), pool).map_err(|why| {
        format!(
            "the image's restore order of the pool {pool} could not be read: nothing of its key \
             is loaded ({})",
            said(&why)
        )
    })?;
    let Some(carried) = carried else {
        return Ok(());
    };
    let root = zfs.dataset(pool).map_err(|why| said(&why))?;
    let restored = root.user_property(RESTORED).map_err(|why| said(&why))?;
    let placed = root.user_property(PLACED).map_err(|why| said(&why))?;
    // The root's own: it has no parent to inherit from.
    let marked = root.user_property(ORDERED).map_err(|why| said(&why))?;
    let replaced = format!("{pool}/{}", restoring::REPLACED);
    let (begun, moved) = if zfs.exists(&replaced).map_err(|why| said(&why))? {
        let begun = zfs
            .dataset(&replaced)
            .and_then(|replaced| replaced.user_property(ORDERED))
            .map_err(|why| said(&why))?;
        let mut moved = Vec::new();
        let names: Vec<String> = datasets.iter().map(|one| one.name.clone()).collect();
        for aside in restoring::moved_aside(pool, &names) {
            if zfs.exists(&aside).map_err(|why| said(&why))? {
                moved.push(aside);
            }
        }
        (begun, moved)
    } else {
        (None, Vec::new())
    };
    let marks = (
        restored.as_deref(),
        marked.as_deref(),
        begun.as_deref(),
        placed.as_deref(),
    );
    match restoring::due(pool, Some(&carried), marks, &moved) {
        Ok(None) => Ok(()),
        Ok(Some(due)) => Err(said(&due)),
        Err(unordered) => Err(said(&unordered)),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use atomos_pools_model::acts::Told;
    use atomos_pools_model::datasets::Named;
    use atomos_zfs_model::encryption::Encryption;

    use super::{Keyed, loaded};

    /// The dataset the key is asked for: one holding people's files.
    fn home() -> Named {
        Named {
            name: "data/h".to_owned(),
            people_s: true,
        }
    }

    /// A thing planned with it, which the key hands on untouched.
    fn etcd() -> String {
        "data/h#etcd".to_owned()
    }

    /// A stand-in for ZFS that writes down each step [`loaded`] asks of it,
    /// its restore due where `due`.
    struct Steps {
        due: bool,
        taken: RefCell<Vec<&'static str>>,
    }

    impl Keyed for Steps {
        fn no_restore_due(&self, pool: &str, datasets: &[Named]) -> Result<(), String> {
            assert_eq!((pool, datasets), ("data", &[home()][..]));
            self.taken.borrow_mut().push("check");
            if self.due {
                Err("due".to_owned())
            } else {
                Ok(())
            }
        }

        fn given_and_loaded(
            &self,
            keyed: (&str, Encryption),
            made: (&[Named], &[String], &[String]),
            _: &mut Told,
        ) -> Result<(), String> {
            assert_eq!(
                (keyed, made),
                (
                    ("data", Encryption::Aes256Gcm),
                    (
                        &[home()][..],
                        &[etcd()][..],
                        &["data/atomos-replaced".to_owned()][..]
                    )
                )
            );
            self.taken.borrow_mut().push("given");
            Ok(())
        }
    }

    /// Verifies: REQ-ZFS-21. Technique: decision-table. Oracle: the
    /// review of 2026-12-30 (finding 4): the restore's check before anything
    /// of the key -- before a dataset is given, made or held by its record.
    ///
    /// The pool's own key: the check first, and the rest only where no
    /// restore is due; the early key's: no check at all.
    #[test]
    fn the_restore_s_check_comes_before_anything_of_the_key_and_stops_it() {
        for (restored, due, steps, ends) in [
            (true, false, &["check", "given"][..], Ok(())),
            (true, true, &["check"][..], Err("due".to_owned())),
            (false, true, &["given"][..], Ok(())),
            (false, false, &["given"][..], Ok(())),
        ] {
            let zfs = Steps {
                due,
                taken: RefCell::new(Vec::new()),
            };
            let ended = loaded(
                &zfs,
                ("data", Encryption::Aes256Gcm, restored),
                (&[home()], &[etcd()], &["data/atomos-replaced".to_owned()]),
                &mut Told::default(),
            );
            assert_eq!(ended, ends, "{restored} {due}");
            assert_eq!(zfs.taken.into_inner(), steps, "{restored} {due}");
        }
    }
}
