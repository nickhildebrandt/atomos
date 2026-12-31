// SPDX-License-Identifier: Apache-2.0

//! Each dataset of an encrypted pool proven to be as the image declares it
//! before any is mounted (attack-r20-2, attack-r3-4; the coordinator's
//! ruling R28-9 point 1, held by its ruling on this block's review,
//! 2026-12-30 22:13): every dataset the image names is its own encryption
//! root, encrypted with the pool's encryption under a raw key, and every
//! plain dataset of the pool is a difference but the pool's root dataset,
//! which ZFS makes plain, which holds the record alone and is never
//! mounted, and the containers atomos makes plain beside the named -- a
//! backup hub's machines, a restore's staging and the datasets it replaced
//! -- with what lies below them, which nothing mounts. Those are declared
//! in the storage schema (`atomos_config::schema::storage::CONTAINERS`) and
//! handed to the acts beside the named, as the named are ([`Declared`]).
//!
//! A disk holder needs no key to put a plain dataset under an encrypted
//! one's name: the pool's root is plain, and a rename and a create of a
//! plain child take no key. Mounted, its files would stand where the
//! machine trusts its own -- the journal, a service's state, a cluster's
//! manifests. So the import -- which runs at every start, whether or not
//! any key opens -- and each act that loads a key prove the pool by
//! [`proven`], and a pool with any difference has every dataset the image
//! names held, the one found unlike its declaration said at its name
//! ([`super::held::Held::Unlike`], [`super::held::Held::Beside`]): nothing
//! is set back (D-20261223-0423-2) and nothing made (D-20261225-0413-3).
//!
//! The declaration is the image's storage schema's, handed to the acts by
//! their units: never the pool's record, `atomos:made`, a plain property
//! anybody with the disk writes, so that a dataset the record lacks is
//! judged all the same.

use atomos_zfs_model::encryption::Encryption;

/// The key format every dataset of an encrypted pool has: a raw key,
/// derived from the vault or the early key, never a passphrase ZFS
/// stretches (decision 0054, Q-399).
pub const RAW: &str = "raw";

/// What ZFS says of a dataset that is not encrypted, as `encryption`.
pub const OFF: &str = "off";

/// What the image declares of an encrypted pool's datasets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Declared<'a> {
    /// The pool.
    pub pool: &'a str,
    /// The encryption each of its datasets has.
    pub encryption: Encryption,
    /// Every dataset the image names on it, as ZFS names them: each its
    /// own encryption root.
    pub named: &'a [String],
    /// The containers atomos makes plain on it, as ZFS names them: each,
    /// and what lies below it, plain or not, atomos's own and never
    /// mounted.
    pub containers: &'a [String],
}

/// A dataset of a pool, as ZFS says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// Its name.
    pub name: String,
    /// Its `encryption`: [`OFF`], or the cipher and mode.
    pub encryption: String,
    /// Its `keyformat`.
    pub keyformat: String,
    /// Its `encryptionroot`; none for a dataset ZFS names none for.
    pub root: Option<String>,
}

/// How a dataset found is unlike its declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unlike {
    /// It is not encrypted.
    Plain,
    /// Another dataset's key opens it -- or none ZFS names.
    AnotherRoot(Option<String>),
    /// It is encrypted otherwise than the pool's datasets are.
    AnotherEncryption(String),
    /// Its key is of another format than a raw key.
    AnotherFormat(String),
}

/// A dataset of a pool found unlike what the image declares of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Difference {
    /// The dataset, as ZFS names it.
    pub dataset: String,
    /// How.
    pub unlike: Unlike,
}

impl Difference {
    /// What is said of it on the pool `declared` -- by the act that found
    /// it, and by the pool's unit that says what is held, as the journal's
    /// catalogue's `dataset-missing`.
    #[must_use]
    pub fn said(&self, declared: &Declared<'_>) -> String {
        let found = match &self.unlike {
            Unlike::Plain => "it is not encrypted".to_owned(),
            Unlike::AnotherRoot(Some(root)) => format!("the key of {root} opens it"),
            Unlike::AnotherRoot(None) => "no encryption root is named for it".to_owned(),
            Unlike::AnotherEncryption(encryption) => format!("it is encrypted with {encryption}"),
            Unlike::AnotherFormat(format) => format!("its key is a {format} key"),
        };
        format!(
            "the dataset {} of the pool {} is not as this image declares it: {found}, where \
             every dataset of the pool is encrypted with {} under a raw key{}. It was put there \
             or changed by somebody with the disk: no dataset of the pool is mounted, and \
             nothing that keeps its state there starts",
            self.dataset,
            declared.pool,
            declared.encryption.word(),
            if declared.named.contains(&self.dataset) {
                ", its own encryption root"
            } else {
                ""
            },
        )
    }
}

/// Every dataset of `found` -- the pool's, its root dataset among them or
/// not -- that is not as `declared`: each the image names its own
/// encryption root, of the pool's encryption, under a raw key; each other
/// encrypted but the pool's root dataset and `declared`'s containers with
/// what lies below them. In `found`'s order, one
/// difference a dataset -- the first of plain, root, encryption and
/// format. A dataset the image names and `found` lacks is no difference:
/// the record of the pool's datasets tells a new one from one lost
/// ([`super::given`]).
#[must_use]
pub fn proven(declared: &Declared<'_>, found: &[Found]) -> Vec<Difference> {
    found
        .iter()
        .filter(|one| one.name != declared.pool)
        .filter_map(|one| {
            let unlike = unlike(declared, one)?;
            Some(Difference {
                dataset: one.name.clone(),
                unlike,
            })
        })
        .collect()
}

/// How `one` is unlike `declared`, if it is.
fn unlike(declared: &Declared<'_>, one: &Found) -> Option<Unlike> {
    if one.encryption == OFF {
        // Plain: atomos's alone where one of its containers holds it.
        let atomos_s = declared.containers.iter().any(|container| {
            one.name == *container
                || one
                    .name
                    .strip_prefix(container.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        });
        return (!atomos_s).then_some(Unlike::Plain);
    }
    if !declared.named.contains(&one.name) {
        return None;
    }
    if one.root.as_deref() != Some(one.name.as_str()) {
        return Some(Unlike::AnotherRoot(one.root.clone()));
    }
    if one.encryption != declared.encryption.word() {
        return Some(Unlike::AnotherEncryption(one.encryption.clone()));
    }
    (one.keyformat != RAW).then(|| Unlike::AnotherFormat(one.keyformat.clone()))
}

#[cfg(test)]
mod tests {
    use atomos_zfs_model::encryption::Encryption;

    use super::{Declared, Difference, Found, OFF, RAW, Unlike, proven};

    /// A dataset `name` as ZFS says it, of the encryption `encryption`
    /// under a key of `keyformat`, opened by `root`'s.
    fn found(name: &str, encryption: &str, keyformat: &str, root: Option<&str>) -> Found {
        Found {
            name: name.to_owned(),
            encryption: encryption.to_owned(),
            keyformat: keyformat.to_owned(),
            root: root.map(str::to_owned),
        }
    }

    /// The containers atomos makes on the pool `data`, as the storage
    /// schema declares them.
    fn containers() -> Vec<String> {
        ["atomos-backups", "atomos-restore", "atomos-replaced"]
            .map(|name| format!("data/{name}"))
            .to_vec()
    }

    /// Verifies: REQ-ZFS-22. Technique: partition, over (encryption root
    /// as expected, another, or none) x (encrypted with the pool's
    /// encryption under a raw key, another encryption, another format, or
    /// plain) x (named by the image, below a named one, beside them, a
    /// container atomos makes, below one, beside one under a name it
    /// begins, or the pool's root dataset). Oracle: specification (the
    /// coordinator's ruling R28-9 point 1, held on this block's review
    /// 2026-12-30 22:13; attack-r20-2, attack-r3-4 (2)): each named dataset
    /// its own root, of the suite, raw; every plain dataset a difference
    /// but the pool's root and atomos's containers with what they hold.
    #[test]
    fn a_dataset_is_proven_as_the_image_declares_it_or_said_how_it_is_not() {
        let named = vec!["data/home".to_owned(), "data/atomos-journal".to_owned()];
        let containers = containers();
        let declared = Declared {
            pool: "data",
            encryption: Encryption::Aes256Gcm,
            named: &named,
            containers: &containers,
        };
        let suite = Encryption::Aes256Gcm.word();
        for (name, is_named, atomos_s) in [
            ("data/home", true, false),
            ("data/atomos-journal", true, false),
            ("data/home/below", false, false),
            ("data/homestead", false, false),
            ("data/atomos-backups", false, true),
            ("data/atomos-backups/machine/data/home", false, true),
            ("data/atomos-restore/home", false, true),
            ("data/atomos-replaced", false, true),
            ("data/atomos-backupsx", false, false),
            ("data", false, true),
        ] {
            for (root, root_is_own) in [
                (Some(name), true),
                (Some("data/other"), false),
                (None, false),
            ] {
                for (encryption, keyformat) in [
                    (suite, RAW),
                    ("aes-128-ccm", RAW),
                    (suite, "passphrase"),
                    (OFF, "none"),
                ] {
                    let one = found(name, encryption, keyformat, root);
                    let wanted = if name == "data" {
                        None
                    } else if encryption == OFF {
                        (!atomos_s).then_some(Unlike::Plain)
                    } else if !is_named {
                        None
                    } else if !root_is_own {
                        Some(Unlike::AnotherRoot(root.map(str::to_owned)))
                    } else if encryption != suite {
                        Some(Unlike::AnotherEncryption(encryption.to_owned()))
                    } else if keyformat != RAW {
                        Some(Unlike::AnotherFormat(keyformat.to_owned()))
                    } else {
                        None
                    };
                    let differences = proven(&declared, std::slice::from_ref(&one));
                    assert_eq!(
                        differences,
                        wanted
                            .map(|unlike| Difference {
                                dataset: name.to_owned(),
                                unlike,
                            })
                            .into_iter()
                            .collect::<Vec<_>>(),
                        "{one:?}"
                    );
                }
            }
        }
        // Declared no container, a plain one atomos would make is a
        // difference like any other.
        let bare = Declared {
            containers: &[],
            ..declared
        };
        assert_eq!(
            proven(&bare, &[found("data/atomos-backups", OFF, "none", None)]),
            [Difference {
                dataset: "data/atomos-backups".to_owned(),
                unlike: Unlike::Plain,
            }]
        );
        // A pool as made, every dataset as declared: nothing; a named one
        // missing is no difference.
        let made = [
            found("data", OFF, "none", None),
            found("data/home", suite, RAW, Some("data/home")),
        ];
        assert_eq!(proven(&declared, &made), Vec::new());
    }

    /// Verifies: REQ-ZFS-22. Technique: scenario, the attack as
    /// attack-r20's probe planted it. Oracle: specification (the ruling's
    /// "said at its dataset (pool, dataset, the root or encryption found and
    /// the one expected)"): a plain dataset put under a name the image
    /// mounts is said at its name, in the order found, with the pool, the
    /// encryption the image declares, and what follows.
    #[test]
    fn a_dataset_planted_plain_under_a_named_one_is_said_at_its_name() {
        let named = vec!["data/home".to_owned(), "data/atomos-journal".to_owned()];
        let containers = containers();
        let declared = Declared {
            pool: "data",
            encryption: Encryption::Aes256Gcm,
            named: &named,
            containers: &containers,
        };
        let planted = [
            found("data", OFF, "none", None),
            found("data/home", OFF, "none", None),
            found(
                "data/home-aside",
                "aes-256-gcm",
                RAW,
                Some("data/home-aside"),
            ),
            found("data/atomos-journal", "aes-256-gcm", RAW, Some("data/home")),
        ];
        let differences = proven(&declared, &planted);
        assert_eq!(
            differences,
            [
                Difference {
                    dataset: "data/home".to_owned(),
                    unlike: Unlike::Plain,
                },
                Difference {
                    dataset: "data/atomos-journal".to_owned(),
                    unlike: Unlike::AnotherRoot(Some("data/home".to_owned())),
                },
            ]
        );
        assert_eq!(
            differences[0].said(&declared),
            "the dataset data/home of the pool data is not as this image declares it: it is not \
             encrypted, where every dataset of the pool is encrypted with aes-256-gcm under a raw \
             key, its own encryption root. It was put there or changed by somebody with the \
             disk: no dataset of the pool is mounted, and nothing that keeps its state there \
             starts"
        );
        assert!(
            differences[1]
                .said(&declared)
                .contains(": the key of data/home opens it, where")
        );
        for (unlike, said) in [
            (
                Unlike::AnotherRoot(None),
                "no encryption root is named for it",
            ),
            (
                Unlike::AnotherEncryption("aes-128-ccm".to_owned()),
                "it is encrypted with aes-128-ccm",
            ),
            (
                Unlike::AnotherFormat("passphrase".to_owned()),
                "its key is a passphrase key",
            ),
        ] {
            let difference = Difference {
                dataset: "data/other".to_owned(),
                unlike,
            };
            let text = difference.said(&declared);
            assert!(text.contains(said), "{text}");
            // Not named: no root is declared for it.
            assert!(!text.contains("its own encryption root"), "{text}");
        }
    }
}
