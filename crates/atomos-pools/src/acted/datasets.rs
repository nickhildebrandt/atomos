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

use atomos_error::said;
use atomos_journal::Priority;
use atomos_pools_model::acts::Told;
use atomos_pools_model::acts::properties::{self, Giving};
use atomos_pools_model::datasets::{BEGUN, Begun, Given, Named, PROPERTY, Store, held, made_with};
use atomos_zfs::Zfs;
use atomos_zfs::dataset::Property;
use atomos_zfs_model::encryption::Encryption;
use atomos_zfs_model::made::Made;
use atomos_zfs_model::names::Dataset;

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

impl Begun for Pooled<'_> {
    fn begun(&self) -> Result<Option<String>, Self::Error> {
        self.zfs.pool(self.pool)?.user_property(BEGUN)
    }

    fn alone(&self) -> Result<bool, Self::Error> {
        let root = Dataset::new(self.pool)?;
        Ok(
            none(self.zfs.children(&root).map(|below| below.is_empty()))?
                && none(self.zfs.snapshots(&root).map(|taken| taken.is_empty()))?
                && none(self.zfs.bookmarks(&root).map(|marked| marked.is_empty()))?,
        )
    }
}

/// Whether a listing of a pool's root found nothing there, as `listed`
/// answers it: an answer that names an entry atomos does not take, or one
/// whose entry or list cannot be read, lists something there all the same
/// -- the root is not alone, and the finish leaves it untouched. Only a
/// listing ZFS refused, or one never asked, fails.
fn none(listed: Result<bool, atomos_zfs::Error>) -> Result<bool, atomos_zfs::Error> {
    match listed {
        Err(
            atomos_zfs::Error::Name(_)
            | atomos_zfs::Error::Answer(_)
            | atomos_zfs::Error::Malformed(_),
        ) => Ok(false),
        listed => listed,
    }
}

/// The creation of the pool `pool`, imported, finished where a cut left
/// its root without its record ([`atomos_pools_model::datasets::finished`]):
/// the pool's mark read of the pool, and what stands on it beside its root
/// -- datasets below it (`zfs_iter_filesystems_v2()`), its snapshots and
/// its bookmarks -- and the record written through its one writer,
/// [`Store::record`]. Asked only by the start that found the pool made and
/// its GUID not kept (`create::kept_late`).
pub(super) fn finished(zfs: &Zfs, pool: &str, told: &mut Told) {
    atomos_pools_model::datasets::finished(&mut Pooled::of(zfs, pool), pool, told);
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

/// Each of `named` -- a pool's datasets, its root among them -- that
/// `given` says is there, made before or now, given its properties as
/// [`properties::giving`] has it, by the dataset's own record of what
/// atomos last gave it ([`properties::GIVEN`]): one the configuration now
/// gives otherwise than atomos last gave it, or never gave, set
/// (`zfs_prop_set()`), once, and said at the notice level with its value
/// before and after -- so that a configuration's change of what a dataset
/// holds reaches the dataset the image meets (roadmap M19.20); one ZFS
/// holds otherwise than atomos last gave it, set so since, said at the
/// warning level and left, as atomos repairs no departure by itself
/// (D-20261223-0423-2), which the dataset's claim says too; nothing set,
/// and nothing written to the pool's history, where ZFS holds what atomos
/// gives. A dataset lost or not made is given nothing; nor one whose
/// record cannot be read, said at the error level
/// ([`properties::planned`]). A property ZFS refuses -- a quota written
/// below what the dataset holds -- is said at the error level, not
/// recorded given, and the rest given all the same: the unit goes on, as
/// the machine starts as far as it can (D-20261225-0413-3). Each record
/// is written anew with the dataset's own properties given now alone
/// ([`properties::rewritten`]).
pub(super) fn profiled(zfs: &Zfs, (named, given): (&[Named], &[Given]), told: &mut Told) {
    let said_refused = |told: &mut Told, what: String| {
        properties::said_departed(told, Priority::Error, what);
    };
    for (one, given) in named.iter().zip(given) {
        if !matches!(given, Given::There | Given::Made) || one.properties.is_empty() {
            continue;
        }
        let dataset = match zfs.dataset(&one.name) {
            Ok(dataset) => dataset,
            Err(why) => {
                let why = said(&why);
                said_refused(
                    told,
                    format!("the dataset {}'s profile is not given: {why}", one.name),
                );
                continue;
            }
        };
        let recorded = dataset
            .user_property(properties::GIVEN)
            .map_err(|why| said(&why));
        let found: Vec<Option<String>> = one
            .properties
            .iter()
            .map(|(property, _)| {
                Property::named(property).and_then(|named| dataset.property(named))
            })
            .collect();
        let read = (
            recorded
                .as_ref()
                .map(Option::as_deref)
                .map_err(String::as_str),
            found.as_slice(),
        );
        let Some((before, steps)) = properties::planned(&one.name, &one.properties, read, told)
        else {
            continue;
        };
        let mut done = Vec::with_capacity(steps.len());
        for (((property, value), giving), found) in one.properties.iter().zip(steps).zip(&found) {
            #[expect(
                clippy::disallowed_methods,
                reason = "applied configuration: a property of the dataset's profile its configuration gives anew, set once at the first start with it (roadmap M19.20)"
            )]
            if giving == Giving::Given
                && let Err(why) = dataset.set(property, value)
            {
                let why = said(&why);
                said_refused(
                    told,
                    format!(
                        "the dataset {}'s {property}={value} is not given: {why}",
                        one.name
                    ),
                );
                done.push(None);
                continue;
            }
            properties::said_giving(told, &one.name, (property, value, found.as_deref()), giving);
            done.push(Some(giving));
        }
        let after = properties::rewritten(&one.name, &one.properties, &before, &done).written();
        let own = before.written();
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the dataset's record of what atomos gave it, written as it is given"
        )]
        if own != after
            && let Err(why) = dataset.set(properties::GIVEN, &after)
        {
            let why = said(&why);
            said_refused(
                told,
                format!(
                    "the dataset {}'s record of what atomos gave it is not written: {why}",
                    one.name
                ),
            );
        }
    }
}

/// The act `lost <pool>`: each dataset of the pool `pool` its acts found
/// lost said with its fields, from the facts in [`held::DIRECTORY`]
/// ([`held::said`]).
pub(super) fn lost(pool: &str, told: &mut Told) {
    held::said(Path::new(held::DIRECTORY), pool, told);
}

#[cfg(test)]
mod tests {
    use atomos_zfs::Error;
    use atomos_zfs_model::answer::Unread;
    use atomos_zfs_model::names::Dataset;
    use atomos_zfs_model::nvlist;

    use super::none;

    /// Verifies: REQ-ZFS-24. Technique: equivalence partitioning, one
    /// answer of each kind a listing of the root ends in -- found nothing,
    /// found something, a name atomos does not take, an entry whose
    /// properties are not read, a list not read, and a refusal. Oracle:
    /// the rule that any answer naming an entry leaves the root not alone
    /// and only a refused listing fails.
    #[test]
    fn a_root_is_alone_only_where_its_listing_found_nothing_and_fails_only_where_it_was_refused() {
        assert!(matches!(none(Ok(true)), Ok(true)));
        assert!(matches!(none(Ok(false)), Ok(false)));
        let answered = [
            Error::Name(Dataset::new("data/a%b").expect_err("atomos takes no %")),
            Error::Answer(Unread::Missing {
                what: "a snapshot's user properties",
                name: "atomos:made".to_owned(),
            }),
            Error::Malformed(nvlist::read(&[]).expect_err("no bytes are no list")),
        ];
        for one in answered {
            let said = one.to_string();
            assert!(matches!(none(Err(one)), Ok(false)), "{said}");
        }
        let refused = Error::Gone {
            doing: "listing the datasets below data".to_owned(),
        };
        assert!(matches!(none(Err(refused)), Err(Error::Gone { .. })));
    }
}
