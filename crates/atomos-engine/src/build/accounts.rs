// SPDX-License-Identifier: Apache-2.0

//! The ids of the image's declared accounts, as a build holds the finished
//! tree to them (REQ-PERM-184, REQ-PERM-185): the id each account of the
//! tree has (`given`), the ones the lock list kept and keeps
//! (`ids_kept`), and the refusal of a declared account's id the image held
//! or the lock list kept another of (`accounts_held`).

use std::collections::BTreeMap;

use atomos_config::schema::Config;
use atomos_modulekit::rootfs::Rootfs;

use super::Error;

/// The ids of the image's accounts a build holds the finished tree to
/// (`accounts_held`).
#[derive(Debug)]
pub struct Ids {
    /// The id each account of the finished tree has, by name: the
    /// declared ones and the ones the image made of its own.
    pub given: BTreeMap<String, u32>,
    /// The id the project's lock list kept for each declared account of
    /// the image, by name, as the build started (REQ-PERM-185).
    pub kept: BTreeMap<String, u32>,
}

/// The ids `rootfs`'s accounts have ([`given`]) and the ones the lock list
/// kept ([`ids_kept`]), and the lock list as the build leaves it.
pub(super) fn of_the_tree(
    config: &Config,
    rootfs: &Rootfs,
    locking: Option<&crate::lock::Locking>,
    lock: Option<crate::lock::Lock>,
) -> (Ids, Option<crate::lock::Lock>) {
    let given = given(rootfs);
    let (kept, lock) = ids_kept(config, locking, lock, &given);
    (Ids { given, kept }, lock)
}

/// A declared account's id the image held, where files outlive it, or one
/// the lock list kept another of: refused, before anything is packed
/// (REQ-PERM-184, REQ-PERM-185), at the account's line of `file`: the ids
/// the tree gives (`given`) and the ones the lock list kept (`kept`).
pub(super) fn accounts_held(
    config: &Config,
    file: &str,
    Ids { given, kept }: &Ids,
) -> Result<(), Error> {
    let outlived = !(config.pools.is_empty() && config.mounts.is_empty());
    atomos_config::accounts::not_held(file, (&config.users, outlived), given)
        .and_then(|()| atomos_config::accounts::kept(file, &config.users, (given, kept)))
        .map_err(|error| Error::Accounts(Box::new(error)))
}

/// The ids the lock list kept for the image's declared accounts as the
/// build started -- which the build holds the ones the tree gives
/// (`given`) to, once it knows the file it says them of -- and the lock
/// list as the build leaves it, keeping the ones given now for the next
/// version.
pub(super) fn ids_kept(
    config: &Config,
    locking: Option<&crate::lock::Locking>,
    lock: Option<crate::lock::Lock>,
    given: &BTreeMap<String, u32>,
) -> (BTreeMap<String, u32>, Option<crate::lock::Lock>) {
    let Some(locking) = locking else {
        return (BTreeMap::new(), lock);
    };
    let lock = lock.map(|mut lock| {
        let declared = config
            .users
            .iter()
            .filter_map(|user| {
                let name = &user.name.value;
                given.get(name).map(|id| (name.clone(), *id))
            })
            .collect();
        lock.keep_ids(&locking.image, declared);
        lock
    });
    (locking.lock.ids_of(&locking.image), lock)
}

/// The id each account of the finished tree has, by name, as its
/// `/etc/passwd` says: the declared ones and those the image made of its own
/// -- the root's, or one a package made. Read from the finished tree, so
/// that every build holds them, and not only the one whose step ran.
pub(super) fn given(rootfs: &Rootfs) -> BTreeMap<String, u32> {
    let passwd = rootfs
        .read("/etc/passwd")
        .map_or_default(String::from_utf8_lossy);
    atomos_accounts::passwd::entries(&passwd)
        .map(|entry| (entry.name.to_owned(), entry.uid))
        .collect()
}

#[cfg(test)]
mod tests {
    /// Verifies: REQ-PERM-184. Technique: partition, scenario. Oracle: specification.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn an_account_whose_id_the_image_had_is_refused_where_files_outlive_it() {
        use atomos_modulekit::rootfs::{Entry, Rootfs};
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
        let rootfs = Rootfs::seeded([("etc/passwd".to_owned(), Entry::file(passwd, 0o644))].into())
            .expect("a tree");
        let given = super::given(&rootfs);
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
        let ids = super::Ids {
            given,
            kept: std::collections::BTreeMap::new(),
        };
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
        assert!(super::given(&Rootfs::default()).is_empty());
    }

    /// Verifies: REQ-PERM-185. Technique: partition. Oracle: specification.
    #[test]
    fn the_lock_list_keeps_the_ids_the_declared_accounts_were_given_and_says_the_ones_it_kept() {
        use std::collections::BTreeMap;

        use crate::lock::{Lock, Locking, Mode};

        let config = atomos_config::recommended::alone(
            "gw.atomos.yaml",
            "gw",
            "users:\n  - name: ada\n    service: false\n  - name: grace\n    service: false\n",
        )
        .expect("it reads");
        let ids = |pairs: &[(&str, u32)]| -> BTreeMap<String, u32> {
            pairs
                .iter()
                .map(|(name, id)| ((*name).to_owned(), *id))
                .collect()
        };
        // The tree gives ada and grace theirs, and root its own; grace is
        // not made yet in this one.
        let given = ids(&[("ada", 36_398), ("root", 0)]);
        let mut earlier = Lock::default();
        earlier.keep_ids("gw", ids(&[("ada", 36_398), ("gone", 1234)]));
        let locking = Locking {
            lock: earlier.clone(),
            at: None,
            image: "gw".to_owned(),
            mode: Mode::Kept,
            current: None,
        };
        let (kept, lock) = super::ids_kept(&config, Some(&locking), Some(earlier), &given);
        // What the lock list kept as the build started, to hold the tree to.
        assert_eq!(kept, ids(&[("ada", 36_398), ("gone", 1234)]));
        // As it leaves it: the declared accounts the tree made, and no
        // other -- neither root's nor one no longer declared.
        assert_eq!(lock.expect("kept").ids_of("gw"), ids(&[("ada", 36_398)]));
        // A build of no lock list keeps nothing.
        let (kept, lock) = super::ids_kept(&config, None, None, &given);
        assert!(kept.is_empty() && lock.is_none());
        // A moved one is refused at its line, through the build's own error.
        let moved = super::accounts_held(
            &config,
            "gw.atomos.yaml",
            &super::Ids {
                given: ids(&[("ada", 36_399)]),
                kept: ids(&[("ada", 36_398)]),
            },
        );
        assert!(
            matches!(&moved, Err(crate::build::Error::Accounts(_))),
            "{moved:?}"
        );
    }
}
