// SPDX-License-Identifier: Apache-2.0

//! The project's one consent for everything proprietary, held to what an
//! image installs (the owner, 2026-12-18; Q-521;
//! [decision 0118](../../../../docs/decisions/0118-one-consent-for-everything-proprietary.md)).
//!
//! A project that writes `proprietary: false` gets no package only the
//! consent takes, whatever asks for it -- a module, or the machine's own
//! `packages`:
//!
//! - **none of Debian's `non-free` or `non-free-firmware`**, by the component
//!   of the index that named the package: what the archive says it is in,
//!   whatever directory of its pool the file lies in;
//! - **no codec under a patent pool**, which Debian ships in `main`: none
//!   built from a source [`atomos_config::proprietary::PATENT_POOL_SOURCES`]
//!   names, and none [`atomos_config::proprietary::PATENT_POOL_BINARIES`]
//!   names;
//! - **nothing of no provenance it can tell**: a package no index this build
//!   read names, which atomos did not build either, is refused rather than
//!   taken for free.
//!
//! The same rule, `why`, twice: `ahead` on what the plan's steps would
//! install, as the resolver chooses it, before the first of them runs --
//! so that a refusal costs no build -- and `held` on what the finished
//! tree holds, which is what ships, whatever a step installed beyond what
//! it declared. Each package refused is named with why, and with what asks
//! for it: the packages that depend on it and the step that installs it.

use std::collections::BTreeMap;

use atomos_config::schema::Config;
use atomos_modulekit::module::ModuleId;
use atomos_modulekit::packages::Chosen;

use crate::index::{Catalogue, Entry, Unread};
use crate::manifest::Package;
use crate::plan::Plan;

/// One package only the project's consent takes, with why and what asks
/// for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    /// The package.
    pub package: String,
    /// Why only the consent takes it.
    pub why: String,
    /// What asks for it: the packages that depend on it, the step that
    /// installs it -- or nothing but its own name.
    pub asked: String,
}

/// Every package of an image only the project's consent takes, where the
/// project takes nothing proprietary.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{} only the project's consent for everything proprietary takes -- {} -- and the project \
     takes nothing proprietary (proprietary: false, line {} of its file): take out of the \
     configuration what asks for {} -- a package its `packages` names, or the block whose step \
     installs {} -- or let the project consent with proprietary: true",
    if .refused.len() == 1 { "the image is to hold a package" } else { "the image is to hold packages" },
    .refused.iter().map(|one| format!("{} ({}; {})", one.package, one.why, one.asked)).collect::<Vec<_>>().join("; "),
    .line,
    if .refused.len() == 1 { "it" } else { "them" },
    if .refused.len() == 1 { "it" } else { "them" }
)]
pub struct Refusal {
    /// Each package, in the order of their names.
    pub refused: Vec<Refused>,
    /// The line of the project's file its consent is written at.
    pub line: u64,
}

/// Why only the project's consent takes the package `name`, as `entry` --
/// the index's that named it -- says, or nothing where anybody may have it.
///
/// # Errors
///
/// [`Unread`], for the source of a package of a free component that does
/// not read.
fn why(name: &str, entry: Option<&Entry>) -> Result<Option<String>, Unread> {
    let Some(entry) = entry else {
        return Ok(Some(
            "named by no index this build read, so of no component it can tell".to_owned(),
        ));
    };
    let Some(component) = entry.component else {
        return Ok(Some(
            "named by an index of no component Debian has".to_owned(),
        ));
    };
    if !component.is_free() {
        return Ok(Some(format!("Debian's {}", component.word())));
    }
    // The source package it was built from: the one its `Source` field
    // names, or the package itself where it names none (Debian Policy
    // 5.6.1).
    let source = entry
        .relationships()?
        .source
        .as_ref()
        .map_or(name, |source| source.name.as_str());
    Ok(atomos_config::proprietary::patent_pool(name, source)
        .map(|carries| format!("a codec under a patent pool: {carries}")))
}

/// What asks for `name` among `among`, each a package and its index entry:
/// those whose `Pre-Depends` or `Depends` name it, by the names the index
/// writes -- and `step`, where one installs it.
///
/// # Errors
///
/// [`Unread`], for relationships of one of `among` that do not read.
pub(super) fn asked<'a>(
    name: &str,
    among: impl Iterator<Item = (&'a str, &'a Entry)>,
    step: Option<ModuleId>,
) -> Result<String, Unread> {
    let mut needing = Vec::new();
    for (package, entry) in among {
        let read = entry.relationships()?;
        if read
            .pre_depends
            .iter()
            .chain(&read.depends)
            .flat_map(|relation| &relation.alternatives)
            .any(|alternative| alternative.name == name)
        {
            needing.push(package);
        }
    }
    let mut said = Vec::new();
    if !needing.is_empty() {
        said.push(format!("needed by {}", needing.join(", ")));
    }
    if let Some(step) = step {
        said.push(format!("installed by the {step} step"));
    }
    Ok(if said.is_empty() {
        "asked for by its own name".to_owned()
    } else {
        said.join(", ")
    })
}

/// Refused where the project takes nothing proprietary and a step of
/// `plan` would install a package only its consent takes: before any
/// step runs, of what the resolver chooses for each.
///
/// # Errors
///
/// [`super::Error::Proprietary`] naming every such package, and
/// [`super::Error::Unread`] for relationships of one of them that do not
/// read.
pub(super) fn ahead(
    config: &Config,
    plan: &Plan,
    (catalogue, planned): (&Catalogue, &[(Chosen, usize)]),
) -> Result<(), super::Error> {
    if atomos_config::proprietary::taken(config) {
        return Ok(());
    }
    let entries: Vec<(&str, &Entry)> = planned
        .iter()
        .filter_map(|(one, _)| {
            catalogue
                .entry(&one.name, &one.version, &one.architecture)
                .map(|entry| (one.name.as_str(), entry))
        })
        .collect();
    let mut refused = BTreeMap::new();
    for (one, index) in planned {
        let entry = catalogue.entry(&one.name, &one.version, &one.architecture);
        if let (Some(why), false) = (why(&one.name, entry)?, refused.contains_key(&one.name)) {
            let step = plan.steps.get(*index).map(|planned| planned.module);
            let asked = asked(&one.name, entries.iter().copied(), step)?;
            refused.insert(
                one.name.clone(),
                Refused {
                    package: one.name.clone(),
                    why,
                    asked,
                },
            );
        }
    }
    Ok(refusal(config, refused)?)
}

/// Refused where the project takes nothing proprietary and the finished
/// tree holds a package only its consent takes: of `packages`, what dpkg
/// says is installed, each by the index entry that named it -- a package
/// atomos built is its own, and of no archive's component.
///
/// # Errors
///
/// [`super::Error::Proprietary`] naming every such package, and
/// [`super::Error::Unread`] for relationships of a package it holds that
/// do not read.
pub(super) fn held(
    config: &Config,
    catalogue: &Catalogue,
    packages: &[Package],
) -> Result<(), super::Error> {
    if atomos_config::proprietary::taken(config) {
        return Ok(());
    }
    let named: Vec<(&Package, Option<&Entry>)> = packages
        .iter()
        .filter(|package| package.built_from.is_none())
        .map(|package| {
            let entry = catalogue.entry(&package.name, &package.version, &package.architecture);
            (package, entry)
        })
        .collect();
    let entries = || {
        named
            .iter()
            .filter_map(|(package, entry)| entry.map(|entry| (package.name.as_str(), entry)))
    };
    let mut refused = BTreeMap::new();
    for (package, entry) in &named {
        if let Some(why) = why(&package.name, *entry)? {
            refused.insert(
                package.name.clone(),
                Refused {
                    package: package.name.clone(),
                    why,
                    asked: asked(&package.name, entries(), None)?,
                },
            );
        }
    }
    Ok(refusal(config, refused)?)
}

/// Nothing where nothing is refused; else every refused package, at the
/// project's consent.
fn refusal(config: &Config, refused: BTreeMap<String, Refused>) -> Result<(), Refusal> {
    if refused.is_empty() {
        return Ok(());
    }
    Err(Refusal {
        refused: refused.into_values().collect(),
        line: config.proprietary.defined.line(),
    })
}

#[cfg(test)]
mod tests {
    use super::{Refusal, ahead, held};
    use crate::build::tests::fixtures::{package, plan, planned, row};
    use crate::index::{Catalogue, Component};
    use crate::manifest::Package;

    /// The indexes of three components: `main`'s, with a codec of a named
    /// source, Mesa's VA-API driver among Mesa's, and what needs them;
    /// `non-free-firmware`'s and `contrib`'s.
    fn catalogue() -> Catalogue {
        let main = [
            row("bash", "", ""),
            row("libavcodec61", "ffmpeg (7:7.1-1)", ""),
            // Needed at a version, as Debian writes most relationships:
            // before decision 0273, what needed a package was found by its
            // name between commas alone, and "needed by player" went unsaid.
            row("player", "", "libavcodec61 (>= 1), bash"),
            row("mesa-va-drivers", "mesa", ""),
            row("libgl1-mesa-dri", "mesa", ""),
        ]
        .concat();
        let (firmware, contrib, stranger) = (
            row("firmware-iwlwifi", "firmware-nonfree", ""),
            row("b43-fwcutter", "", ""),
            row("stranger", "", ""),
        );
        Catalogue::of_tables([
            (main.as_str(), "http://archive", Some(Component::Main)),
            (
                firmware.as_str(),
                "http://archive",
                Some(Component::NonFreeFirmware),
            ),
            (contrib.as_str(), "http://archive", Some(Component::Contrib)),
            (stranger.as_str(), "http://archive", None),
        ])
        .expect("a table")
    }

    fn project(proprietary: bool) -> atomos_config::schema::Config {
        atomos_config::recommended::on(
            &format!("proprietary: {proprietary}\n"),
            "target: installation\n",
        )
        .expect("the machine assembles")
    }

    /// Every package [`catalogue`] names, installed -- and one atomos
    /// built, and one nobody names.
    fn installed() -> Vec<Package> {
        let mut out: Vec<Package> = [
            "bash",
            "libavcodec61",
            "player",
            "mesa-va-drivers",
            "libgl1-mesa-dri",
            "firmware-iwlwifi",
            "b43-fwcutter",
            "stranger",
            "unheard-of",
        ]
        .into_iter()
        .map(package)
        .collect();
        out.push(Package {
            built_from: Some("https://example.org/zfs.tar.gz".to_owned()),
            ..package("zfs")
        });
        out
    }

    #[test]
    fn what_the_tree_holds_is_refused_by_component_codec_and_provenance_alike() {
        let Err(crate::build::Error::Proprietary(refusal)) =
            held(&project(false), &catalogue(), &installed())
        else {
            panic!("what only the consent takes went in");
        };
        let said: Vec<String> = refusal
            .refused
            .iter()
            .map(|one| format!("{}: {}; {}", one.package, one.why, one.asked))
            .collect();
        assert_eq!(
            said,
            [
                "firmware-iwlwifi: Debian's non-free-firmware; asked for by its own name",
                "libavcodec61: a codec under a patent pool: H.264, HEVC, VC-1 and AAC, decoded \
                 and encoded; needed by player",
                "mesa-va-drivers: a codec under a patent pool: Mesa's VA-API drivers, which \
                 Debian builds with H.264, HEVC and VC-1; asked for by its own name",
                "stranger: named by an index of no component Debian has; asked for by its own \
                 name",
                "unheard-of: named by no index this build read, so of no component it can tell; \
                 asked for by its own name",
            ]
        );
        assert_eq!(refusal.line, 1, "the consent's line in the project file");
        let message = refusal.to_string();
        assert!(
            message.starts_with(
                "the image is to hold packages only the project's consent for everything \
                 proprietary takes -- firmware-iwlwifi (Debian's non-free-firmware; asked for by \
                 its own name); libavcodec61 ("
            ),
            "{message}"
        );
        assert!(
            message.ends_with(
                "and the project takes nothing proprietary (proprietary: false, line 1 of its \
                 file): take out of the configuration what asks for them -- a package its \
                 `packages` names, or the block whose step installs them -- or let the project \
                 consent with proprietary: true"
            ),
            "{message}"
        );
        let one = Refusal {
            refused: refusal.refused[..1].to_vec(),
            line: 3,
        }
        .to_string();
        assert!(
            one.starts_with("the image is to hold a package only"),
            "{one}"
        );
        assert!(one.contains("what asks for it -- "), "{one}");
        assert!(one.contains("whose step installs it -- "), "{one}");
    }

    #[test]
    fn a_project_that_consents_or_holds_only_what_is_free_is_built() {
        assert!(held(&project(true), &catalogue(), &installed()).is_ok());
        let free: Vec<Package> = installed()
            .into_iter()
            .filter(|package| {
                ["bash", "libgl1-mesa-dri", "b43-fwcutter", "zfs"].contains(&package.name.as_str())
            })
            .collect();
        assert!(held(&project(false), &catalogue(), &free).is_ok());
    }

    #[test]
    fn what_a_step_would_install_is_refused_before_it_runs_with_the_step_that_asks() {
        let catalogue = catalogue();
        let player = plan("packages", &["player"]);
        let chosen = planned(&player, &catalogue);
        let Err(crate::build::Error::Proprietary(refusal)) =
            ahead(&project(false), &player, (&catalogue, &chosen))
        else {
            panic!("a codec would have gone in");
        };
        let said: Vec<(&str, &str)> = refusal
            .refused
            .iter()
            .map(|one| (one.package.as_str(), one.asked.as_str()))
            .collect();
        assert_eq!(
            said,
            [(
                "libavcodec61",
                "needed by player, installed by the packages step"
            )]
        );
        assert!(ahead(&project(true), &player, (&catalogue, &chosen)).is_ok());
        let free = plan("packages", &["bash"]);
        assert!(
            ahead(
                &project(false),
                &free,
                (&catalogue, &planned(&free, &catalogue))
            )
            .is_ok()
        );
    }
}
