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
use atomos_pools_model::datasets::proven::{self, Declared, Found};
use atomos_pools_model::datasets::{Given, Named, PROPERTY, Store, held, made_with};
use atomos_zfs::Zfs;
use atomos_zfs::dataset::Property;
use atomos_zfs_model::encryption::Encryption;
use atomos_zfs_model::made::Made;

/// A pool's record and datasets, through ZFS's libraries.
pub(super) struct Pooled<'a> {
    /// The libraries.
    zfs: &'a Zfs,
    /// The pool.
    pool: &'a str,
    /// The encryption and the key a dataset is made with, its own
    /// encryption root, where the act holds one.
    key: Option<(Encryption, &'a [u8])>,
    /// The one dataset made with a property of its own, and the property:
    /// the headroom, with its reservation.
    made: Beside<'a>,
    /// The datasets that hold people's files.
    people: Vec<&'a str>,
    /// The datasets made apart ([`Made::Apart`]): a backup hub's tree.
    apart: &'a [String],
}

/// The one dataset made with a property of its own, and the property:
/// none where every dataset is made alike.
pub(super) type Beside<'a> = Option<(&'a str, Made)>;

impl<'a> Pooled<'a> {
    /// The pool `pool`'s record and datasets, through `zfs`, making none
    /// with a key, none with a property of its own, and none that holds
    /// people's files.
    pub(super) fn of(zfs: &'a Zfs, pool: &'a str) -> Self {
        Self {
            zfs,
            pool,
            key: None,
            made: None,
            people: Vec::new(),
            apart: &[],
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

    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the record of the datasets, written as each is made"
    )]
    fn record(&mut self, text: &str) -> Result<(), Self::Error> {
        self.zfs.dataset(self.pool)?.set(PROPERTY, text)
    }

    fn there(&self, name: &str) -> Result<bool, Self::Error> {
        self.zfs.exists(name)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "made here: a dataset its record never had, or whose creation a start cut short, made"
    )]
    fn make(&mut self, name: &str) -> Result<(), Self::Error> {
        // What it holds decides how its names are kept; the headroom is
        // made with its reservation besides, and a backup hub's tree apart.
        let mut made = made_with(self.people.contains(&name));
        if let Some((one, beside)) = self.made
            && one == name
        {
            made.push(beside);
        }
        if self.apart.iter().any(|one| one == name) {
            made.push(Made::Apart);
        }
        self.zfs.make(name, self.key, &made)
    }
}

/// Each of `named`, datasets of the pool `pool`, given to it as its record
/// says ([`atomos_pools_model::datasets::given`]), each made with `key`
/// where one is given, with its names in form D where it holds people's
/// files ([`made_with`]) -- and the one `made` names with its property
/// besides, and each of `apart` apart ([`Made::Apart`]) --, each of
/// `things` planned with its dataset, and each held laid in
/// [`held::DIRECTORY`]: what became of each, in `named`'s order.
pub(super) fn given(
    zfs: &Zfs,
    (pool, key, made): (&str, Option<(Encryption, &[u8])>, Beside<'_>),
    (named, apart, things): (&[Named], &[String], &[String]),
    told: &mut Told,
) -> Vec<Given> {
    let mut pooled = Pooled {
        zfs,
        pool,
        key,
        made,
        people: named
            .iter()
            .filter(|one| one.people_s)
            .map(|one| one.name.as_str())
            .collect(),
        apart,
    };
    let asked: Vec<String> = named.iter().map(|one| one.name.clone()).collect();
    let given = atomos_pools_model::datasets::given(&mut pooled, pool, (&asked, things), told);
    held::laid(Path::new(held::DIRECTORY), (&asked, &given), told);
    given
}

/// Whether the pool of `declared` is as the image declares it: every
/// filesystem and volume of it, below its root at any depth, read from ZFS
/// and proven ([`proven::proven`]), and no dataset of it held by an earlier
/// act as not so ([`held::unlike_held`]); where one is not, each difference
/// said and every dataset `declared` names held ([`held::unproven`]) --
/// beside what the earlier act held ([`held::beside`]) -- and false. Run by
/// the import, at every start whether or not any key opens, which declares
/// every dataset the image names on the pool, and by each act that loads a
/// key before it loads it, which declares its own.
pub(super) fn held_unless_proven(
    zfs: &Zfs,
    declared: &Declared<'_>,
    told: &mut Told,
) -> Result<bool, String> {
    let directory = Path::new(held::DIRECTORY);
    let found = every_dataset(zfs, declared.pool)?;
    let unlike = proven::proven(declared, &found);
    if !unlike.is_empty() {
        held::unproven(directory, (declared, &unlike), told);
        return Ok(false);
    }
    let earlier = held::unlike_held(directory, declared.pool).map_err(|wrong| {
        wrong
            .iter()
            .map(|why| atomos_error::said(why))
            .collect::<Vec<_>>()
            .join("; ")
    })?;
    match earlier {
        Some(first) => {
            held::beside(directory, (declared.named, &[], &first), told);
            Ok(false)
        }
        None => Ok(true),
    }
}

/// Every filesystem and volume of the pool `pool`, its root among them, as
/// ZFS says its encryption: each
/// dataset's children listed in turn. A dataset whose encryption or key
/// format does not read fails it: nothing unread is taken for proven.
fn every_dataset(zfs: &Zfs, pool: &str) -> Result<Vec<Found>, String> {
    let mut found = Vec::new();
    let mut next = vec![pool.to_owned()];
    while let Some(name) = next.pop() {
        let dataset = zfs.dataset(&name).map_err(|why| atomos_error::said(&why))?;
        let read = |property, what: &str| {
            dataset
                .property(property)
                .ok_or_else(|| format!("the {what} of {name} does not read"))
        };
        let root = dataset
            .property(Property::EncryptionRoot)
            .filter(|root| !root.is_empty() && root != "-");
        found.push(Found {
            encryption: read(Property::Encryption, "encryption")?,
            keyformat: read(Property::KeyFormat, "key format")?,
            root,
            name,
        });
        next.extend(dataset.children().map_err(|why| atomos_error::said(&why))?);
    }
    found.sort_by(|one, other| one.name.cmp(&other.name));
    Ok(found)
}

/// The act `lost <pool>`: each dataset of the pool `pool` its acts found
/// lost, or unlike what the image declares, said with its fields, from the
/// facts in [`held::DIRECTORY`] ([`held::said`]).
pub(super) fn lost(pool: &str, told: &mut Told) {
    held::said(Path::new(held::DIRECTORY), pool, told);
}
