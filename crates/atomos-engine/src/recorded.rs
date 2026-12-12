// SPDX-License-Identifier: Apache-2.0

//! A build from an earlier build's record (Q-328, M2.7).
//!
//! Reproducibility is that the same inputs give the same result: never
//! today's build against tomorrow's, as an update of Debian is a new input.
//! The record a build writes beside its image ([`crate::manifest`]) is its
//! lock list, and a build given it takes exactly those inputs and no others:
//!
//! - **the atomos** that built it, by its version;
//! - **the configuration** as it was rendered -- every variable with the value
//!   it had, and every step of the plan by its key, which covers the
//!   configuration, each file it names, the modules and the key material;
//! - **the base image** by its digest, which the registry's answer is held to;
//! - **the archive's state**, its release files taken from
//!   snapshot.debian.org at the import each is in and held to the state the
//!   record names ([`crate::upstream::recall`]) -- never from the archive as
//!   it is now;
//! - **every package**, from the cache where it is kept, else from that
//!   import, each one the record names and held to its SHA-256: the indexes
//!   of the recorded state name the versions apt installs, and the image is
//!   held to the record's list of them after the steps have run.
//!
//! Wherever an input cannot be had as recorded, the build is refused, naming
//! the input ([`Refusal`]): it is a build of other inputs, which is a new
//! build, not this one again.

use std::time::SystemTime;

use atomos_modulekit::registry::Registry;
use atomos_modulekit::rootfs::Rootfs;
use serde::Deserialize;

use crate::manifest::{Archive, Package, Variable};
use crate::plan::Plan;
use crate::run::Download;
use crate::snapshot::Snapshot;
use crate::store::Cache;
use crate::upstream::{self, Fetch, Heard, ReleaseFile, Unfetched};
use crate::variables::Filled;

/// Why a build cannot take its inputs as the record says, naming the input.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not as recorded: {0}")]
pub struct Refusal(pub String);

/// What a build from a record reads of it: its inputs.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Recorded {
    /// The atomos that built it.
    pub atomos: String,
    /// The configuration's `name`.
    pub configuration: String,
    /// What it was built on.
    pub base: Base,
    /// The archive its packages came from, when a step installed any.
    pub archive: Option<Archive>,
    /// Every variable the configuration was rendered with.
    pub variables: Vec<Variable>,
    /// Every step of the plan, in order.
    pub steps: Vec<Step>,
    /// Every package installed in the image.
    pub packages: Vec<Package>,
    /// Every package the initramfs carries something of.
    pub initramfs: Vec<Package>,
}

/// The base image, as the record names it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Base {
    /// The digest its manifest was served under.
    pub digest: String,
}

/// One step of the plan, as the record names it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Step {
    /// The module that did it.
    pub module: String,
    /// What it did, in the module's words.
    pub summary: String,
    /// Its key, whole.
    pub key: String,
}

/// The archive's state a record names, and the release files it is the
/// digest of.
type Locked<'r> = ([u8; 32], &'r [ReleaseFile]);

/// The atomos this is, which a record has to have been built by.
pub(crate) const ATOMOS: &str = env!("CARGO_PKG_VERSION");

impl Recorded {
    /// The record a build wrote, read: its inputs, if this atomos can build
    /// from them.
    ///
    /// # Errors
    ///
    /// A [`Refusal`]: it is no record of a build, another atomos built it,
    /// or the archive's state it names is no state, or not the one its
    /// release files make.
    pub fn read(text: &str) -> Result<Self, Refusal> {
        let recorded: Self = serde_json::from_str(text)
            .map_err(|error| Refusal(format!("it is not the record of a build: {error}")))?;
        if recorded.atomos != ATOMOS {
            return Err(Refusal(format!(
                "the record was built by atomos {}, and this is atomos {ATOMOS}: the atomos that \
                 builds is an input too",
                recorded.atomos
            )));
        }
        recorded.state()?;
        Ok(recorded)
    }

    /// The record of the build before, read for what it says of the build
    /// -- whichever atomos wrote it, unlike [`Self::read`]: none where it is
    /// no record that this atomos can read at all.
    #[must_use]
    pub fn earlier(text: &str) -> Option<Self> {
        serde_json::from_str(text).ok()
    }

    /// The base image as a build fetches it: by the digest the record names,
    /// which no tag can be moved under.
    #[must_use]
    pub fn base(&self) -> String {
        by_digest(&self.base.digest)
    }

    /// The archive's state the record names, with the release files it is
    /// the digest of; none for a build that installed nothing.
    fn state(&self) -> Result<Option<Locked<'_>>, Refusal> {
        let Some(archive) = &self.archive else {
            return Ok(None);
        };
        let Some(written) = &archive.state else {
            return Err(Refusal(format!(
                "the record's build never knew the state of the archive it installed from ({}, \
                 not answered): there is no state to build from",
                archive.source
            )));
        };
        let state = unhex(written).ok_or_else(|| {
            Refusal(format!(
                "the record's state of the archive, `{written}`, is no SHA-256"
            ))
        })?;
        if archive.releases.is_empty() {
            return Err(Refusal(
                "the record names the state of the archive and none of the release files it is \
                 the digest of"
                    .to_owned(),
            ));
        }
        if upstream::state_of(&archive.releases) != state {
            return Err(Refusal(
                "the record's release files do not make the state of the archive it names: it \
                 was changed after it was written"
                    .to_owned(),
            ));
        }
        Ok(Some((state, &archive.releases)))
    }

    /// Whether this build is the one the record is of: the same
    /// configuration, rendered with the same variables into the same plan,
    /// step by step and key by key.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] naming the first input that differs.
    pub fn matches(
        &self,
        configuration: &str,
        variables: &[Filled],
        plan: &Plan,
    ) -> Result<(), Refusal> {
        if self.configuration != configuration {
            return Err(Refusal(format!(
                "the record is of the configuration `{}`, and this one is `{configuration}`",
                self.configuration
            )));
        }
        for then in &self.variables {
            let Some(now) = variables.iter().find(|now| now.name == then.name) else {
                return Err(Refusal(format!(
                    "the record's variable `{}` is not declared now",
                    then.name
                )));
            };
            if (&now.from, &now.value) != (&then.from, &then.value) {
                return Err(Refusal(format!(
                    "the variable `{}` is `{}` now, from {}, and the record's is `{}`, from {}",
                    then.name, now.value, now.from, then.value, then.from
                )));
            }
        }
        if let Some(now) = variables
            .iter()
            .find(|now| !self.variables.iter().any(|then| then.name == now.name))
        {
            return Err(Refusal(format!(
                "the variable `{}` is declared now, and the record has none of that name",
                now.name
            )));
        }
        if plan.steps.len() != self.steps.len() {
            return Err(Refusal(format!(
                "the plan has {} steps, and the record's {}: the configuration, the files it \
                 names or the modules are not those it was built from",
                plan.steps.len(),
                self.steps.len()
            )));
        }
        for (position, (now, then)) in plan.steps.iter().zip(&self.steps).enumerate() {
            let key = now.key.to_string();
            if now.module != then.module || key != then.key {
                return Err(Refusal(format!(
                    "step {}, `{}` of {}, is keyed {key} now, and the record's, `{}` of {}, {}: \
                     the configuration, a file it names, a module or the key material is not \
                     what it was built from",
                    position + 1,
                    now.step.summary,
                    now.module,
                    then.summary,
                    then.module,
                    then.key
                )));
            }
        }
        Ok(())
    }

    /// Whether the record names the package whose file is at `url`.
    fn names(&self, url: &str) -> bool {
        self.packages
            .iter()
            .chain(&self.initramfs)
            .any(|package| package.url.as_deref() == Some(url))
    }

    /// Whether the image holds the packages the record names, and the
    /// initramfs the one it names -- every one by name, version,
    /// architecture and SHA-256, and no other.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] naming the first package that differs.
    pub fn holds(&self, packages: &[Package], initramfs: &[Package]) -> Result<(), Refusal> {
        let differs = |now: &[Package], then: &[Package], what: &str| {
            if let Some(more) = now.iter().find(|package| !then.contains(package)) {
                return Some(format!(
                    "the {what} has {}, which the record's does not",
                    said(more)
                ));
            }
            then.iter()
                .find(|package| !now.contains(package))
                .map(|less| {
                    format!(
                        "the record's {what} has {}, which this one does not",
                        said(less)
                    )
                })
        };
        differs(packages, &self.packages, "image")
            .or_else(|| differs(initramfs, &self.initramfs, "initramfs"))
            .map_or(Ok(()), |why| Err(Refusal(why)))
    }
}

/// A package as a refusal names it.
fn said(package: &Package) -> String {
    format!(
        "{} {} ({}), its .deb {}",
        package.name,
        package.version,
        package.architecture,
        package.sha256.as_deref().unwrap_or("named by no index")
    )
}

/// A SHA-256 written in hex, as bytes.
fn unhex(text: &str) -> Option<[u8; 32]> {
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(text, &mut bytes).ok()?;
    Some(bytes)
}

/// The base image's repository with `digest`, as a build fetches an image
/// no tag can be moved under: `debian@sha256:...`.
#[must_use]
pub fn by_digest(digest: &str) -> String {
    let repository = crate::bootstrap::BASE_IMAGE
        .split_once(':')
        .map_or(crate::bootstrap::BASE_IMAGE, |(repository, _)| repository);
    format!("{repository}@{digest}")
}

/// The base image as a build fetches it: by its tag, which is asked what it
/// names now, or by the digest a record names.
#[must_use]
pub fn base(recorded: Option<&Recorded>) -> String {
    recorded.map_or_else(|| crate::bootstrap::BASE_IMAGE.to_owned(), Recorded::base)
}

/// Whether the tree a build's steps made holds what its record names, for a
/// build from one ([`Recorded::holds`]): the packages `dpkg` says are
/// installed, as the verified indexes name them, and the rescue shell's --
/// asked once the steps have run, before anything is packed.
///
/// # Errors
///
/// A [`Refusal`] naming the first package that differs.
pub fn held(
    recorded: Option<&Recorded>,
    tree: &Rootfs,
    catalogue: &crate::index::Catalogue,
    rescue: Option<&crate::rescue::Shell>,
) -> Result<(), Refusal> {
    recorded.map_or(Ok(()), |recorded| {
        recorded.holds(
            &crate::manifest::installed(tree, catalogue),
            rescue.map_or(&[], |shell| std::slice::from_ref(&shell.package)),
        )
    })
}

/// Where a build takes what it installs from: the archive as it is now, or
/// the imports of snapshot.debian.org a record's state is in -- or a lock
/// list's, where the archive no longer has a file of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// The archive, as it is now.
    Archive,
    /// The archive as it was, for a build from a record.
    Snapshot(Snapshot),
    /// The archive as it was, for a build of a lock list whose state the
    /// archive has moved on from ([`crate::lock`]): each file from the
    /// archive first, where it still has it -- a stable release's mirror
    /// keeps a superseded package until its next point release, and an
    /// index by its hash for a while -- and else from snapshot.debian.org.
    /// What either serves is held to the hash it has to have by whoever
    /// asked, as every file is.
    Pinned(Snapshot),
}

impl Origin {
    /// The file the archive keeps at `url`, from where this build takes it.
    ///
    /// # Errors
    ///
    /// Why it could not be had: for a lock list's state, why
    /// snapshot.debian.org could not give it, the archive not having it
    /// being why it was asked.
    pub fn fetch(&self, url: &str, fetch: Fetch<'_>) -> Result<Vec<u8>, Unfetched> {
        let snapshot = |snapshot: &Snapshot| {
            snapshot
                .fetch(url, fetch)
                .map_err(|error| Unfetched::from(Box::new(error)))
        };
        match self {
            Self::Archive => fetch(url),
            Self::Snapshot(taken) => snapshot(taken),
            Self::Pinned(taken) => fetch(url).or_else(|missing| {
                tracing::debug!("{url}: {missing}; from snapshot.debian.org");
                snapshot(taken)
            }),
        }
    }
}

/// What a build hears of the archive it installs from: the archive asked as
/// it is now ([`upstream::ask`]), or -- for a build from a record -- the
/// state the record names, from snapshot.debian.org ([`upstream::recall`]).
/// And where it takes the indexes and packages from.
///
/// # Errors
///
/// For a build from a record, a [`Refusal`]: it installs packages and the
/// record names no state, or it names one and this build installs none, or
/// the archive cannot be had in that state.
pub fn heard(
    recorded: Option<&Recorded>,
    (registry, base, cache): (&Registry, &Rootfs, &Cache),
    installs: bool,
    fetch: Fetch<'_>,
    now: SystemTime,
) -> Result<(Heard, Origin), Refusal> {
    let asked = |installs| upstream::ask(registry, base, cache, installs, fetch, now);
    let Some(recorded) = recorded else {
        return Ok((asked(installs), Origin::Archive));
    };
    match (recorded.state()?, installs) {
        (None, false) => Ok((asked(false), Origin::Archive)),
        (None, true) => Err(Refusal(
            "this build installs packages, and the record names no state of the archive: its \
             build installed none"
                .to_owned(),
        )),
        (Some(_), false) => Err(Refusal(
            "the record names a state of the archive, and this build installs no packages"
                .to_owned(),
        )),
        (Some((state, releases)), true) => {
            let (heard, snapshot) = upstream::recall(registry, base, (&state, releases), fetch)
                .map_err(|error| Refusal(error.to_string()))?;
            Ok((heard, Origin::Snapshot(snapshot)))
        }
    }
}

/// What a build gives its steps' programs for each package they want, of
/// at most a size: fetched with `download` from where the build takes them
/// -- and, for a build from a record, only a package the record names. The
/// bytes are held to the hash the verified index names by whoever asked, as
/// every package is.
pub fn packages<'a>(
    recorded: Option<&'a Recorded>,
    origin: &'a Origin,
    download: &'a Download<'a>,
) -> impl Fn(&str, u64) -> Result<Vec<u8>, Unfetched> + Sync + 'a {
    move |url: &str, size: u64| {
        if recorded.is_some_and(|recorded| !recorded.names(url)) {
            return Err(Unfetched::Unrecorded {
                url: url.to_owned(),
            });
        }
        origin.fetch(url, &|address| download(address, size))
    }
}

impl crate::build::Prepared {
    /// The same build, from `recorded`: its configuration, its variables and
    /// its plan held to the record's before anything is fetched, and the
    /// record's inputs taken from then on.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] naming the first input that differs ([`Recorded::matches`]).
    pub fn from_record(
        self,
        recorded: Recorded,
        configuration: &str,
        variables: &[Filled],
    ) -> Result<Self, Refusal> {
        recorded.matches(configuration, variables, self.plan())?;
        Ok(Self {
            recorded: Some(recorded),
            ..self
        })
    }
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::limit::Limit;
    use atomos_modulekit::step::Step as Planned;

    use super::{ATOMOS, Origin, Recorded, Refusal, Step, packages, unhex};
    use crate::keys::Key;
    use crate::manifest::{Archive, Package, Variable};
    use crate::plan::{self, Plan};
    use crate::upstream::{Named, ReleaseFile, state_of};
    use crate::variables::Filled;

    fn release() -> ReleaseFile {
        ReleaseFile {
            url: "http://deb.debian.org/debian/dists/trixie/InRelease".to_owned(),
            date: 1_795_252_544,
            indexes: vec![Named {
                path: "main/binary-amd64/Packages".to_owned(),
                sha256: Some("ab".repeat(32)),
                size: Some(56),
            }],
            snapshot: None,
        }
    }

    fn package(name: &str, sha256: &str) -> Package {
        Package {
            name: name.to_owned(),
            version: "1.0-1".to_owned(),
            architecture: "amd64".to_owned(),
            sha256: Some(sha256.repeat(64)),
            url: Some(format!("http://deb.debian.org/debian/pool/main/{name}.deb")),
        }
    }

    /// The record of a build of `gw`: one variable, one step, one package
    /// and the rescue shell's.
    fn recorded() -> Recorded {
        let releases = vec![release()];
        Recorded {
            atomos: ATOMOS.to_owned(),
            configuration: "gw".to_owned(),
            base: super::Base {
                digest: format!("sha256:{}", "c".repeat(64)),
            },
            archive: Some(Archive {
                source: "Debian's archive".to_owned(),
                answered: true,
                state: Some(hex::encode(state_of(&releases))),
                as_of: None,
                epoch: Some(1_795_252_544),
                releases,
            }),
            variables: vec![Variable {
                name: "revision".to_owned(),
                from: "/usr/bin/git rev-parse HEAD".to_owned(),
                value: "abc".to_owned(),
            }],
            steps: vec![Step {
                module: "packages".to_owned(),
                summary: "Install packages: vim".to_owned(),
                key: Key::root().to_string(),
            }],
            packages: vec![package("vim", "1")],
            initramfs: vec![package("busybox-static", "2")],
        }
    }

    fn filled(value: &str) -> Vec<Filled> {
        vec![Filled {
            name: "revision".to_owned(),
            from: "/usr/bin/git rev-parse HEAD".to_owned(),
            value: value.to_owned(),
        }]
    }

    fn plan(module: &'static str, key: Key) -> Plan {
        Plan {
            steps: vec![plan::Planned {
                step: Planned::new(module, "Install packages: vim", Limit::minutes(1)),
                module,
                key,
                installs: true,
            }],
        }
    }

    /// The record as JSON, after `change` changed it.
    #[test]
    fn the_build_before_is_read_whichever_atomos_wrote_it() {
        let other = written(|value| value["atomos"] = "0.0.1".into());
        assert!(Recorded::read(&other).is_err(), "no build from it");
        let earlier = Recorded::earlier(&other).expect("read for what it says");
        assert_eq!(earlier.atomos, "0.0.1");
        assert_eq!(earlier.steps, recorded().steps[..1]);
        assert_eq!(Recorded::earlier("{}"), None, "no record at all");
    }

    fn written(change: impl FnOnce(&mut serde_json::Value)) -> String {
        let record = recorded();
        let mut value = serde_json::json!({
            "atomos": record.atomos,
            "configuration": record.configuration,
            "base": {"reference": "debian:trixie-slim", "digest": record.base.digest},
            "archive": record.archive,
            "variables": record.variables,
            "steps": [{"module": "packages", "summary": "Install packages: vim", "key": record.steps[0].key, "from_cache": false}],
            "packages": record.packages,
            "initramfs": record.initramfs,
            "warnings": [],
        });
        change(&mut value);
        value.to_string()
    }

    #[test]
    fn a_record_is_read_as_the_inputs_it_names() {
        assert_eq!(Recorded::read(&written(|_| {})), Ok(recorded()));
        assert_eq!(
            recorded().base(),
            format!("debian@sha256:{}", "c".repeat(64)),
            "by its digest, of the base image's repository"
        );
        // A build that installed nothing names no archive, and is one too.
        let nothing = Recorded::read(&written(|value| value["archive"] = serde_json::Value::Null))
            .expect("read");
        assert_eq!(nothing.state(), Ok(None));
    }

    #[test]
    fn a_record_of_another_atomos_or_none_is_refused() {
        let other = Recorded::read(&written(|value| value["atomos"] = "0.0.1".into()));
        assert_eq!(
            other,
            Err(Refusal(format!(
                "the record was built by atomos 0.0.1, and this is atomos {ATOMOS}: the atomos \
                 that builds is an input too"
            )))
        );
        let none = Recorded::read("<html>").expect_err("no record");
        assert!(
            none.0.starts_with("it is not the record of a build: "),
            "{none}"
        );
        assert!(
            none.to_string().starts_with("not as recorded: it is not"),
            "{none}"
        );
    }

    #[test]
    fn a_record_whose_archive_state_is_none_or_not_its_own_is_refused() {
        let unknown = Recorded::read(&written(|value| {
            value["archive"]["state"] = serde_json::Value::Null;
        }));
        assert_eq!(
            unknown,
            Err(Refusal(
                "the record's build never knew the state of the archive it installed from \
                 (Debian's archive, not answered): there is no state to build from"
                    .to_owned()
            ))
        );
        let garbled = Recorded::read(&written(|value| value["archive"]["state"] = "abc".into()));
        assert_eq!(
            garbled,
            Err(Refusal(
                "the record's state of the archive, `abc`, is no SHA-256".to_owned()
            ))
        );
        let bare = Recorded::read(&written(|value| {
            value["archive"]["releases"] = serde_json::json!([]);
        }));
        assert!(bare.is_err_and(|refused| refused.0.contains("none of the release files")),);
        let changed = Recorded::read(&written(|value| {
            value["archive"]["releases"][0]["date"] = 1.into();
        }));
        assert!(changed.is_err_and(|refused| refused.0.contains("changed after it was written")),);
    }

    #[test]
    fn a_state_is_read_as_sixty_four_hex_digits_and_nothing_else() {
        assert_eq!(unhex(&"ab".repeat(32)), Some([0xab; 32]));
        for wrong in [
            "ab".repeat(31),
            "zz".repeat(32),
            "\u{e9}".repeat(32),
            "+1".repeat(32),
        ] {
            assert_eq!(unhex(&wrong), None, "{wrong}");
        }
    }

    #[test]
    fn the_same_configuration_variables_and_plan_are_the_record_s_build() {
        let recorded = recorded();
        assert_eq!(
            recorded.matches("gw", &filled("abc"), &plan("packages", Key::root())),
            Ok(())
        );
        let refused = |configuration: &str, variables: &[Filled], plan: &Plan| {
            recorded
                .matches(configuration, variables, plan)
                .expect_err("refused")
                .0
        };
        let same = plan("packages", Key::root());
        assert_eq!(
            refused("office", &filled("abc"), &same),
            "the record is of the configuration `gw`, and this one is `office`"
        );
        assert_eq!(
            refused("gw", &[], &same),
            "the record's variable `revision` is not declared now"
        );
        assert_eq!(
            refused("gw", &filled("def"), &same),
            "the variable `revision` is `def` now, from /usr/bin/git rev-parse HEAD, and the \
             record's is `abc`, from /usr/bin/git rev-parse HEAD"
        );
        let mut more = filled("abc");
        more.push(Filled {
            name: "branch".to_owned(),
            from: "a literal".to_owned(),
            value: "main".to_owned(),
        });
        assert_eq!(
            refused("gw", &more, &same),
            "the variable `branch` is declared now, and the record has none of that name"
        );
        assert!(
            refused("gw", &filled("abc"), &Plan { steps: Vec::new() })
                .starts_with("the plan has 0 steps, and the record's 1: ")
        );
        let rekeyed = refused(
            "gw",
            &filled("abc"),
            &plan("packages", Key::root().beyond(&[1; 32])),
        );
        assert!(
            rekeyed.starts_with("step 1, `Install packages: vim` of packages, is keyed "),
            "{rekeyed}"
        );
        assert!(
            rekeyed.contains(&format!("of packages, {}: ", Key::root())),
            "{rekeyed}"
        );
        let other = refused("gw", &filled("abc"), &plan("apt", Key::root()));
        assert!(other.contains("of apt, is keyed"), "{other}");
    }

    #[test]
    fn the_image_holds_the_record_s_packages_and_no_other() {
        let recorded = recorded();
        let shell = package("busybox-static", "2");
        assert_eq!(
            recorded.holds(&[package("vim", "1")], std::slice::from_ref(&shell)),
            Ok(())
        );
        assert_eq!(
            recorded.holds(&[package("vim", "3")], std::slice::from_ref(&shell)),
            Err(Refusal(format!(
                "the image has vim 1.0-1 (amd64), its .deb {}, which the record's does not",
                "3".repeat(64)
            )))
        );
        assert_eq!(
            recorded.holds(&[], std::slice::from_ref(&shell)),
            Err(Refusal(format!(
                "the record's image has vim 1.0-1 (amd64), its .deb {}, which this one does not",
                "1".repeat(64)
            )))
        );
        let unnamed = Package {
            sha256: None,
            ..package("vim", "1")
        };
        assert!(
            recorded
                .holds(
                    &[package("vim", "1"), unnamed],
                    std::slice::from_ref(&shell)
                )
                .is_err_and(|refused| refused.0.contains("its .deb named by no index")),
        );
        assert!(
            recorded
                .holds(&[package("vim", "1")], &[])
                .is_err_and(|refused| refused.0.starts_with("the record's initramfs has busybox")),
        );
    }

    #[test]
    fn a_build_from_no_record_stands_on_the_tag_and_is_held_to_nothing() {
        assert_eq!(super::base(None), crate::bootstrap::BASE_IMAGE);
        assert_eq!(super::base(Some(&recorded())), recorded().base());
        let catalogue = crate::index::Catalogue::of(
            &format!(
                "vim\t1.0-1\tamd64\t{}\tpool/main/vim.deb\t1\t1\t\n",
                "1".repeat(64)
            ),
            "http://deb.debian.org/debian",
        )
        .expect("a catalogue");
        let mut tree = atomos_modulekit::rootfs::Rootfs::new();
        assert_eq!(super::held(None, &tree, &catalogue, None), Ok(()));
        tree.write(
            "/var/lib/dpkg/status",
            b"Package: vim\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0-1\n",
            0o644,
        )
        .expect("written");
        let shell = crate::rescue::Shell {
            program: Vec::new(),
            package: package("busybox-static", "2"),
        };
        assert_eq!(
            super::held(Some(&recorded()), &tree, &catalogue, Some(&shell)),
            Ok(())
        );
        assert!(super::held(Some(&recorded()), &tree, &catalogue, None).is_err());
        assert!(
            super::held(
                Some(&recorded()),
                &atomos_modulekit::rootfs::Rootfs::new(),
                &catalogue,
                Some(&shell)
            )
            .is_err_and(|refused| refused.0.starts_with("the record's image has vim")),
        );
    }

    #[test]
    fn the_programs_are_given_only_a_package_the_record_names() {
        let recorded = recorded();
        let download = |url: &str, size: u64| Ok(format!("{url} {size}").into_bytes());
        let origin = Origin::Archive;
        let given = packages(Some(&recorded), &origin, &download);
        assert_eq!(
            given("http://deb.debian.org/debian/pool/main/vim.deb", 7).ok(),
            Some(b"http://deb.debian.org/debian/pool/main/vim.deb 7".to_vec())
        );
        assert_eq!(
            given(
                "http://deb.debian.org/debian/pool/main/busybox-static.deb",
                7
            )
            .map(|bytes| bytes.len())
            .ok(),
            Some(59),
            "the initramfs's"
        );
        assert_eq!(
            given("http://deb.debian.org/debian/pool/main/emacs.deb", 7)
                .map_err(|error| error.to_string()),
            Err("not as recorded: the programs want \
                 http://deb.debian.org/debian/pool/main/emacs.deb, which the record does not \
                 name among its packages"
                .to_owned())
        );
        // A build from no record is given whatever the verified index names.
        let any = packages(None, &origin, &download);
        assert!(any("http://deb.debian.org/debian/pool/main/emacs.deb", 1).is_ok());
    }
}
