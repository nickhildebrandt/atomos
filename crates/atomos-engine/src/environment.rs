// SPDX-License-Identifier: Apache-2.0

//! A root of Debian's packages laid outside a build, for a program atomos
//! asks off a machine (CONTRIBUTING §15.14): `journalctl`, for `atomos
//! journal verify`.
//!
//! A program atomos asks is never the build machine's, which is whatever
//! that machine has (§3): it is Debian's, at the versions a machine of the
//! project holds, run in the build sandbox (§14) as every package step's
//! programs are -- no network, subordinate ids, its root its own.
//!
//! - **Pinned to the machine.** The archive is taken at the state the
//!   project's lock list names ([`crate::supply`]), and every package of
//!   the root -- Debian's essential and required ones, and those named,
//!   each as the resolver chooses it ([`crate::facility::packages`]) --
//!   must be one the lock list pins for the machine, version and checksum
//!   alike: the `journalctl` that verifies a machine's journal is the one
//!   that machine's image holds, never another version of the format. A
//!   package it does not pin refuses the root before anything is laid.
//! - **Laid every time, from the pinned packages alone.** By the package
//!   module -- the extractor and dpkg (§15.5) -- which the engine does not
//!   reach (§5): the caller hands its laying in ([`Layer`]). Every `.deb`
//!   is handed over only where its SHA-256 is one the lock list pins for
//!   the machine ([`crate::lock::Admitted`]), and held to that SHA-256 as
//!   it is ([`crate::pool`]): from the archive, from the build machine's
//!   package pool or from a pool carried from another computer alike. The
//!   root is then held to the packages it was laid of
//!   ([`crate::facility::holds_only`]). No laid root is ever kept or taken
//!   from the store: what a store holds is never what runs, so a store's
//!   content is trusted for nothing (§13) -- an index table or an answer
//!   of the archive taken from it chooses among the pinned packages, and
//!   cannot bring in another.
//! - **Reached, so that it can be carried.** What the laying used of the
//!   cache -- the packages, the index tables and the archive's answer -- is
//!   noted on the cache ([`crate::store::Cache::used`]), for the caller to
//!   register as a root (decision 0091): a computer that never reaches the
//!   archive lays the same root from a store carried to it.

use atomos_config::warnings::Warning;
use atomos_modulekit::build::Build;
use atomos_modulekit::facility::Package;
use atomos_modulekit::registry::Registry;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sandbox::{Refusal, Sandbox};
use atomos_modulekit::sources::Sources;
use atomos_modulekit::written::Written;

use crate::lock::{Lock, Locking, Mode};
use crate::progress::{Ended, Progress};
use crate::store::{Cache, Unstored};

/// How a root is laid: Debian's essential and required packages laid into
/// the build's empty tree, and the packages named installed into it --
/// what `atomos_modules::apt::lay` and `install` do, handed in by the
/// caller.
pub type Layer<'a> =
    dyn Fn(&mut Build<'_>, &[String]) -> Result<(), atomos_modulekit::module::Error> + 'a;

/// Why a root could not be laid.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The lock list names no state of the archive, or pins nothing for the
    /// machine: there are no versions to lay it at.
    #[error(
        "the lock list pins no packages for {machine}, so there are no versions to lay {purpose} \
         at: build {machine} first, which writes them"
    )]
    Unlocked {
        /// The machine.
        machine: String,
        /// What the root is for.
        purpose: String,
    },
    /// The archive could not be had as the lock list names it.
    #[error("{purpose}: the archive at the state the lock list names")]
    Supply {
        /// What the root is for.
        purpose: String,
        /// Why.
        #[source]
        source: Box<crate::build::Error>,
    },
    /// The indexes cannot make the root.
    #[error("{purpose}: its packages")]
    Unresolved {
        /// What the root is for.
        purpose: String,
        /// Why.
        #[source]
        source: Refusal,
    },
    /// A package of the root is not one the lock list pins for the machine.
    #[error(
        "{purpose} needs {package}, which the lock list does not pin for {machine}: what it ran \
         would not be what {machine} holds. Build {machine}, so that the lock list pins what its \
         image holds"
    )]
    Unpinned {
        /// What the root is for.
        purpose: String,
        /// The package, as its line says it.
        package: String,
        /// The machine.
        machine: String,
    },
    /// Laying it failed.
    #[error("{purpose}: laying it")]
    Laid {
        /// What the root is for.
        purpose: String,
        /// Why.
        #[source]
        source: atomos_modulekit::module::Error,
    },
    /// It came out holding a package it was not laid of.
    #[error("{purpose}: what it holds")]
    Unheld {
        /// What the root is for.
        purpose: String,
        /// Why.
        #[source]
        source: Refusal,
    },
}

/// What a root is laid of.
#[derive(Debug, Clone, Copy)]
pub struct Wanted<'a> {
    /// The project's lock list.
    pub lock: &'a Lock,
    /// The machine whose packages it is laid of, by its name.
    pub machine: &'a str,
    /// The packages it is given beside Debian's essential and required ones,
    /// by name.
    pub names: &'a [String],
    /// What it is for, as a refusal names it: `the tools root of atomos
    /// journal verify`.
    pub purpose: &'a str,
}

/// Where each stage of [`laid`] is among its caller's stages.
#[derive(Debug, Clone, Copy)]
pub struct Stages {
    /// The archive's release files asked.
    pub release: usize,
    /// Its indexes read.
    pub indexes: usize,
    /// The root laid.
    pub laying: usize,
}

/// A root laid.
#[derive(Debug)]
pub struct Laid {
    /// The root.
    pub root: Rootfs,
    /// Every package it holds, in the order of their names.
    pub packages: Vec<Package>,
    /// How long laying it took, from the packages handed over to the root
    /// held to them.
    pub took: std::time::Duration,
    /// What a person is told: an archive not asked, a lock list behind it.
    pub warnings: Vec<Warning>,
    /// What the store could not keep.
    pub unkept: Vec<Unstored>,
}

/// The root `wanted` names, laid in `sandbox` by `layer` from the archive
/// at the lock list's state, its packages taken from the archive or from
/// `cache`'s pool, each held to the SHA-256 the lock list pins; every
/// entry of `cache` it used noted there. Each stage `progress` hears of,
/// at `at`.
///
/// # Errors
///
/// [`Error`]: a lock list that pins nothing for the machine, an archive
/// that cannot be had at its state, a package that is not the machine's,
/// and a root that could not be laid or holds more than it was laid of.
pub fn laid(
    wanted: &Wanted<'_>,
    (registry, cache): (&Registry, &Cache),
    (sandbox, layer): (&dyn Sandbox, &Layer<'_>),
    (progress, at): (&dyn Progress, Stages),
) -> Result<Laid, Error> {
    let Wanted {
        lock,
        machine,
        names,
        purpose,
    } = *wanted;
    if lock.state().is_none() || lock.pinned_for(machine).next().is_none() {
        return Err(Error::Unlocked {
            machine: machine.to_owned(),
            purpose: purpose.to_owned(),
        });
    }
    let archive = atomos_oci::archive::Archive::default();
    let supply = supply(wanted, (registry, cache), &archive, (progress, at))?;
    let warnings = supply
        .upstream
        .warning()
        .into_iter()
        .chain(supply.behind.clone())
        .collect();
    progress.began(at.laying);
    let started = std::time::Instant::now();
    let universe = crate::resolve::Universe::of(&supply.catalogue);
    let packages = chosen(wanted, &supply.catalogue, &universe)?;
    let downloaded = crate::supply::packages_from(&archive);
    let fetched = crate::recorded::packages(None, &supply.origin, &downloaded);
    // Nothing handed over but what the lock list pins for the machine, by
    // its SHA-256.
    let admitted = crate::lock::Admitted {
        image: machine.to_owned(),
        sha256: lock
            .pinned_for(machine)
            .map(|pinned| pinned.sha256.clone())
            .collect(),
    };
    let supplies = crate::run::Supplies {
        catalogue: &supply.catalogue,
        universe: &universe,
        fetch: &fetched,
        epoch: supply.upstream.epoch(),
        admitted: Some(&admitted),
        recipes: None,
        // journalctl's root is packages alone: no step of it downloads.
        downloads: None,
        usage: cache.usage(),
    };
    let sandboxed = crate::run::Supplied {
        sandbox,
        supplies: Some(&supplies),
    };
    let mut root = Rootfs::new();
    let (sources, written) = (Sources::new(""), Written::default());
    layer(
        &mut Build {
            image: &mut root,
            sources: &sources,
            sandbox: &sandboxed,
            written: &written,
        },
        names,
    )
    .map_err(|source| Error::Laid {
        purpose: purpose.to_owned(),
        source,
    })?;
    crate::facility::holds_only(&root, &packages).map_err(|source| Error::Unheld {
        purpose: purpose.to_owned(),
        source,
    })?;
    let took = started.elapsed();
    tracing::info!(
        "{purpose}: laid from {} pinned packages in {took:.1?}",
        packages.len()
    );
    progress.ended(at.laying, Ended::Ran);
    Ok(Laid {
        root,
        packages,
        took,
        warnings,
        unkept: supply.unkept,
    })
}

/// What the root `wanted` names is laid from: the archive at the lock
/// list's state, its files fetched into `archive`, each stage `progress`
/// hears of at `at`.
///
/// # Errors
///
/// [`Error::Supply`]: an archive that cannot be had at that state, or a
/// name its indexes do not have.
fn supply(
    wanted: &Wanted<'_>,
    (registry, cache): (&Registry, &Cache),
    archive: &atomos_oci::archive::Archive,
    (progress, at): (&dyn Progress, Stages),
) -> Result<crate::supply::Supply, Error> {
    let locking = Locking {
        lock: wanted.lock.clone(),
        image: wanted.machine.to_owned(),
        mode: Mode::Held,
    };
    crate::supply::supplied(
        (None, Some(&locking)),
        (registry, cache),
        crate::supply::Wanted::Named {
            names: wanted.names,
            asked: wanted.purpose,
        },
        &crate::supply::files_from(archive),
        (
            progress,
            crate::supply::Stages {
                release: at.release,
                indexes: at.indexes,
            },
        ),
    )
    .map_err(|source| Error::Supply {
        purpose: wanted.purpose.to_owned(),
        source: Box::new(source),
    })
}

/// Every package of the root `wanted` names, as the resolver chooses them
/// from `universe` -- `catalogue`'s -- each one the lock list pins for the
/// machine: what is laid, and before anything is.
///
/// # Errors
///
/// [`Error::Unresolved`] where the indexes cannot make the root, and
/// [`Error::Unpinned`] for a package the lock list does not pin.
fn chosen(
    wanted: &Wanted<'_>,
    catalogue: &crate::index::Catalogue,
    universe: &crate::resolve::Universe<'_>,
) -> Result<Vec<Package>, Error> {
    let packages =
        crate::facility::packages(catalogue, universe, wanted.names).map_err(|source| {
            Error::Unresolved {
                purpose: wanted.purpose.to_owned(),
                source,
            }
        })?;
    pinned(wanted, &packages)?;
    Ok(packages)
}

/// Whether the lock list pins every one of `packages` for the machine
/// `wanted` names, by its name, version, architecture and checksum.
///
/// # Errors
///
/// [`Error::Unpinned`], naming the first it does not.
fn pinned(wanted: &Wanted<'_>, packages: &[Package]) -> Result<(), Error> {
    let pins: Vec<_> = wanted.lock.pinned_for(wanted.machine).collect();
    match packages.iter().find(|package| {
        !pins.iter().any(|pin| {
            (&pin.name, &pin.version, &pin.architecture, &pin.sha256)
                == (
                    &package.name,
                    &package.version,
                    &package.architecture,
                    &package.sha256,
                )
        })
    }) {
        Some(package) => Err(Error::Unpinned {
            purpose: wanted.purpose.to_owned(),
            package: format!(
                "{} {} ({})",
                package.name, package.version, package.architecture
            ),
            machine: wanted.machine.to_owned(),
        }),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use atomos_modulekit::facility::Package;

    use super::{Error, Wanted, chosen, pinned};
    use crate::lock::{Lock, Pinned};

    /// A package of `name` at `version`, its checksum `sha256`.
    fn package(name: &str, version: &str, sha256: &str) -> Package {
        Package {
            name: name.to_owned(),
            version: version.to_owned(),
            architecture: "amd64".to_owned(),
            sha256: sha256.to_owned(),
        }
    }

    #[test]
    fn only_what_the_lock_list_pins_for_the_machine_is_laid() {
        let pin = |name: &str, version: &str, sha256: &str| Pinned {
            name: name.to_owned(),
            version: version.to_owned(),
            architecture: "amd64".to_owned(),
            sha256: sha256.to_owned(),
            size: 1,
            url: format!("http://archive/pool/{name}.deb"),
            images: BTreeSet::new(),
        };
        let mut lock = Lock::of(Vec::new(), Vec::new());
        lock.pin(
            "gw",
            vec![pin("dash", "1", "aa"), pin("systemd", "257", "bb")],
        );
        lock.pin("other", vec![pin("libgcrypt20", "1.11", "cc")]);
        let names = ["systemd".to_owned()];
        let wanted = Wanted {
            lock: &lock,
            machine: "gw",
            names: &names,
            purpose: "the tools root",
        };
        assert!(
            pinned(
                &wanted,
                &[package("dash", "1", "aa"), package("systemd", "257", "bb")]
            )
            .is_ok()
        );
        for (not_pinned, said) in [
            (package("systemd", "258", "bb"), "systemd 258 (amd64)"),
            (package("systemd", "257", "bx"), "systemd 257 (amd64)"),
            (
                package("libgcrypt20", "1.11", "cc"),
                "libgcrypt20 1.11 (amd64)",
            ),
        ] {
            let Err(refused) = pinned(&wanted, &[package("dash", "1", "aa"), not_pinned]) else {
                panic!("{said} was laid");
            };
            assert!(matches!(&refused, Error::Unpinned { package, .. } if package == said));
            let said = atomos_journal::said(&refused);
            assert!(
                said.starts_with("the tools root needs ")
                    && said.contains("which the lock list does not pin for gw")
                    && said.ends_with("Build gw, so that the lock list pins what its image holds"),
                "{said}"
            );
        }
    }

    #[test]
    fn a_root_the_indexes_cannot_make_is_refused_before_anything_is_laid() {
        let index = format!(
            "Package: dash\nVersion: 1\nArchitecture: amd64\nEssential: yes\nPriority: \
             required\nFilename: pool/dash.deb\nSize: 1\nSHA256: {:064x}\n\nPackage: \
             systemd\nVersion: 257\nArchitecture: amd64\nDepends: libsystemd-shared\n\
             Filename: pool/systemd.deb\nSize: 1\nSHA256: {:064x}\n\n",
            1, 2
        );
        let table = crate::index::derived(index.as_bytes()).expect("an index");
        let catalogue =
            crate::index::Catalogue::of(std::str::from_utf8(&table).expect("text"), "http://a")
                .expect("a catalogue");
        let universe = crate::resolve::Universe::of(&catalogue);
        let lock = Lock::of(Vec::new(), Vec::new());
        let names = ["systemd".to_owned()];
        let wanted = Wanted {
            lock: &lock,
            machine: "gw",
            names: &names,
            purpose: "the tools root",
        };
        let Err(refused) = chosen(&wanted, &catalogue, &universe) else {
            panic!("a root of what nothing satisfies was chosen");
        };
        let said = atomos_journal::said(&refused);
        assert!(
            matches!(refused, Error::Unresolved { .. })
                && said.starts_with("the tools root: its packages")
                && said.contains("libsystemd-shared"),
            "{said}"
        );
        // What it can make, the lock list pinning none of it: refused too.
        let Err(refused) = chosen(
            &Wanted {
                names: &[],
                ..wanted
            },
            &catalogue,
            &universe,
        ) else {
            panic!("a root the machine does not hold was chosen");
        };
        assert!(matches!(refused, Error::Unpinned { .. }), "{refused:?}");
    }
}
