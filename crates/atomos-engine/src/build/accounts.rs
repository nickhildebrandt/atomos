// SPDX-License-Identifier: Apache-2.0

//! The identifiers of the image's accounts, as a build holds the finished
//! tree to them (REQ-PERM-184, REQ-PERM-185, REQ-RESOURCE-60): the id each
//! account of the tree has (`given`), read by the one reader of the
//! image's account databases; the identifiers of every account and group
//! the machine's modules declared, which the lock list keeps for the next
//! version (`kept`); and the refusal of a declared account's id the image
//! held where files outlive it (`accounts_held`).
//!
//! That a declared account keeps what the lock list kept for it is the
//! accounts' owner's to hold, as it gives the identifiers: it gives a
//! kept identifier to its name again and to no other, and refuses one a
//! written `uid` would change (`atomos_composition::identifiers`).

use std::collections::BTreeMap;

use atomos_accounts::tables::Tables;
use atomos_composition::Resource;
use atomos_composition::identifiers::{Doubled, Kept};
use atomos_composition::realise::Identifiers;
use atomos_config::schema::Config;
use atomos_modulekit::rootfs::Rootfs;

use super::Error;
use crate::plan::Plan;

/// The ids of the image's accounts a build holds the finished tree to
/// (`accounts_held`).
#[derive(Debug)]
pub struct Ids {
    /// The id each account of the finished tree has, by name: the
    /// declared ones and the ones the image made of its own.
    pub given: BTreeMap<String, u32>,
}

/// The ids `rootfs`'s accounts have, and the lock list as the build leaves
/// it: keeping, for the image of `locking`, what it kept and the
/// identifiers of every account and group `plan`'s declared actions
/// realised, as the finished tree gives them -- an account no longer
/// declared keeps its numbers reserved, so that no other is given them
/// (REQ-RESOURCE-56).
///
/// # Errors
///
/// [`Error::AccountsUnread`] for databases that do not read;
/// [`Error::KeptTwice`] for one identifier the tree gives two declared
/// accounts or groups, or one the lock list keeps for another name.
pub(super) fn of_the_tree(
    plan: &Plan,
    rootfs: &Rootfs,
    locking: Option<&crate::lock::Locking>,
    lock: Option<crate::lock::Lock>,
) -> Result<(Ids, Option<crate::lock::Lock>), Error> {
    let tables = rootfs
        .accounts()
        .map_err(|unread| Error::AccountsUnread(Box::new(unread)))?;
    let given = given(&tables);
    let lock = match (locking, lock) {
        (Some(locking), Some(mut lock)) => {
            let realised = plan
                .steps
                .iter()
                .flat_map(|planned| planned.step.realises());
            let earlier = lock.ids_of(&locking.image);
            let kept = declared(earlier, realised, &tables).map_err(Error::KeptTwice)?;
            lock.keep_ids(&locking.image, kept);
            Some(lock)
        }
        (_, lock) => lock,
    };
    Ok((Ids { given }, lock))
}

/// The id each account of `tables` has, by name: the declared ones and
/// those the image made of its own -- the base's, or one a package made.
/// Read from the finished tree, so that every build holds them, and not
/// only the one whose step ran.
fn given(tables: &Tables) -> BTreeMap<String, u32> {
    tables
        .users()
        .map(|entry| (entry.name.to_owned(), entry.uid))
        .collect()
}

/// What the lock list kept for the image, `earlier`, and the identifiers
/// of every account and group of `realised` -- what the plan's declared
/// actions realise --, as `tables`, the finished tree's databases, give
/// them: what the lock list keeps for the image from now on. What it kept
/// stands, an account no longer declared among it; one the tree has not,
/// which no build that composed it leaves, is none to keep.
fn declared<'a>(
    earlier: Kept,
    realised: impl IntoIterator<Item = &'a Resource>,
    tables: &Tables,
) -> Result<Kept, Doubled> {
    let mut kept = earlier;
    for resource in realised {
        match resource {
            Resource::Account(account) => {
                if let Some(entry) = tables.user(account.name.text()) {
                    let identifiers = Identifiers {
                        uid: entry.uid,
                        gid: entry.gid,
                    };
                    kept = kept.account(account.name.clone(), identifiers)?;
                }
            }
            Resource::Group(group) => {
                if let Some(entry) = tables.group(group.name.text()) {
                    kept = kept.group(group.name.clone(), entry.gid)?;
                }
            }
            _ => {}
        }
    }
    Ok(kept)
}

/// A declared account's id the image held, where files outlive it:
/// refused, before anything is packed (REQ-PERM-184), at the account's
/// line of `file`, by the ids the tree gives (`given`).
pub(super) fn accounts_held(config: &Config, file: &str, Ids { given }: &Ids) -> Result<(), Error> {
    let outlived = !(config.pools.is_empty() && config.mounts.is_empty());
    atomos_config::accounts::not_held(file, (&config.users, outlived), given)
        .map_err(|error| Error::Accounts(Box::new(error)))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use atomos_accounts::tables::Tables;
    use atomos_composition::Resource;
    use atomos_composition::identifiers::Kept;
    use atomos_composition::realise::Identifiers;
    use atomos_composition::resource::{Account, Class, Group, Identifier};
    use atomos_objects::{Name, NormalPath, TreePath};

    fn name(text: &str) -> Name {
        Name::read(text).expect("a name")
    }

    /// Verifies: REQ-PERM-184. Technique: partition, scenario. Oracle: specification.
    #[test]
    fn an_account_whose_id_the_image_had_is_refused_where_files_outlive_it() {
        let accounts =
            "users:\n  - name: ada\n    service: false\n  - name: grace\n    service: false\n";
        let config = atomos_config::recommended::alone(
            "gw.atomos.yaml",
            "gw",
            &format!(
                "{accounts}pools:\n  - name: data\n    disks: 2\n    datasets:\n      - \
                 name: srv\n        path: /srv\n"
            ),
        )
        .expect("it reads");
        // ada's name leads to 36398, which a package's account holds here,
        // and the next free one was hers; grace has her own.
        let passwd = "root:x:0:0::/root:/bin/bash\nholder:x:36398:36398::/:/bin/sh\n\
                  ada:x:36399:36399::/home/ada:/bin/bash\n\
                  grace:x:47091:47091::/home/grace:/bin/bash\n";
        let given = super::given(&Tables::read(passwd, "", "", "").expect("it reads"));
        assert_eq!(
            given
                .iter()
                .map(|(name, id)| (name.as_str(), *id))
                .collect::<Vec<_>>(),
            [
                ("ada", 36_399),
                ("grace", 47_091),
                ("holder", 36_398),
                ("root", 0)
            ]
        );
        let ids = super::Ids { given };
        let refused = |config: &atomos_config::schema::Config| {
            super::accounts_held(config, "gw.atomos.yaml", &ids)
                .map_err(|error| atomos_error::said(&error))
        };
        // Refused at ada's line, naming who holds it and an id nobody has.
        let why = refused(&config).expect_err("ada's id is held");
        assert!(
            why.contains("\"ada\"'s id, 36398, is held by \"holder\", which the image already has"),
            "{why}"
        );
        assert!(why.contains("`uid: 36399` is free"), "{why}");
        assert!(why.contains(":2:"), "at ada's line: {why}");
        // A filesystem mounted keeps its owners as a pool does.
        let mounted = atomos_config::recommended::alone(
            "gw.atomos.yaml",
            "gw",
            &format!("{accounts}mounts:\n  - path: /srv/cache\n    label: cache\n"),
        )
        .expect("it reads");
        assert!(refused(&mounted).is_err());
        // No pool and nothing mounted: nothing the account owns outlives
        // the image, which gives it the next free one.
        let unpooled =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", accounts).expect("reads");
        assert_eq!(refused(&unpooled), Ok(()));
        // Nothing declared, or nothing made yet: nothing to refuse.
        let none = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
        assert_eq!(refused(&none), Ok(()));
        assert!(super::given(&Tables::default()).is_empty());
    }

    /// Verifies: REQ-RESOURCE-60. Technique: partition. Oracle:
    /// specification: the lock list keeps the identifiers of every account
    /// and group the machine's modules declared, as the finished tree gives
    /// them, and of no other -- neither the base's nor a package's.
    #[test]
    fn the_lock_list_keeps_the_identifiers_of_every_declared_account_and_group() {
        let tables = Tables::read(
            "root:x:0:0::/root:/bin/bash\nmessagebus:x:100:101::/nonexistent:/usr/sbin/nologin\n\
             atomos-time:x:412:412:atomos-time:/nonexistent:/usr/sbin/nologin\n",
            "root:x:0:\nmessagebus:x:101:\natomos-time:x:412:\natomos-gpio:x:733:\n",
            "",
            "",
        )
        .expect("it reads");
        let account = |text: &str| {
            Resource::Account(Account {
                name: name(text),
                class: Class::System,
                uid: Identifier::Allocated,
                groups: BTreeSet::new(),
                shell: NormalPath::from(TreePath::built("/usr/sbin/nologin".to_owned())),
                home: None,
                home_held: false,
            })
        };
        let group = |text: &str| {
            Resource::Group(Group {
                name: name(text),
                gid: Identifier::Allocated,
            })
        };
        let realised = [
            account("atomos-time"),
            group("atomos-gpio"),
            // Declared, and not in the tree: nothing to keep.
            account("atomos-absent"),
            group("atomos-absent-group"),
        ];
        let kept = super::declared(Kept::default(), &realised, &tables).expect("one number a name");
        assert_eq!(
            kept.lines(),
            ["account atomos-time 412 412", "group atomos-gpio 733"]
        );
        // What the lock list kept stands: an account no longer declared
        // keeps its numbers, and one kept at others than the tree's keeps
        // the kept ones -- the accounts' owner gave them, so no tree a build
        // composed differs.
        let earlier = Kept::default()
            .account(name("atomos-gone"), Identifiers { uid: 300, gid: 300 })
            .and_then(|kept| kept.account(name("atomos-time"), Identifiers { uid: 412, gid: 412 }))
            .expect("kept once");
        let again = super::declared(earlier, &realised, &tables).expect("one number a name");
        assert_eq!(
            again.lines(),
            [
                "account atomos-gone 300 300",
                "account atomos-time 412 412",
                "group atomos-gpio 733"
            ]
        );
        // A number the lock list keeps for a name no longer declared, which
        // the tree gives another: refused, naming both.
        let held = Kept::default()
            .account(name("atomos-gone"), Identifiers { uid: 412, gid: 999 })
            .expect("kept once");
        assert!(super::declared(held, &realised, &tables).is_err());
        // The lock list holds what it is given for the image, and nothing
        // for one that keeps nothing.
        let mut lock = crate::lock::Lock::default();
        lock.keep_ids("gw", kept.clone());
        assert_eq!(lock.ids_of("gw"), kept);
        lock.keep_ids("gw", Kept::default());
        assert!(lock.ids_of("gw").is_empty());
        // One number the tree gives two declared accounts is refused.
        let doubled = Tables::read(
            "a:x:500:500::/:/bin/sh\nb:x:500:501::/:/bin/sh\n",
            "",
            "",
            "",
        )
        .expect("it reads");
        assert!(super::declared(Kept::default(), &[account("a"), account("b")], &doubled).is_err());
    }
}
