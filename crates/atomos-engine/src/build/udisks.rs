// SPDX-License-Identifier: Apache-2.0

//! udisks enters an image only by its own declaration
//! ([decision 0203](../../../../docs/decisions/0203-udf-mounted-read-only.md)).
//!
//! udisks is the one reader of the mount options the hardening lays for it
//! -- UDF mounted read-only alone -- and those options, and the claim that
//! holds a machine to them, follow its package named in the configuration's
//! `packages` ([`atomos_config::expectations::udisks_declared`]). So the image holds
//! udisks only where that declaration is: a package that needs it, or a
//! module's list, would bring a udisks no option and no claim was laid for.
//! Such an image is refused, naming what asks for udisks, and the remedy is
//! the declaration itself.
//!
//! Nor does udisks share an image with polkit's daemon, whatever brings
//! it -- a dependency, a module's list, a service's package: udisks asks
//! polkit one action for a check, a repair and a label alike, so a person
//! in a seated session would check and repair a medium as root, unconfined
//! ([`atomos_config::expectations::UDISKS_BESIDE_POLKIT`]). The
//! configuration's own `packages` naming both is refused at validation;
//! this holds the image to it, whoever asks for polkit.
//!
//! The same rules twice: `ahead` on what the plan's steps would install,
//! before the first of them runs -- so that a refusal costs no build -- and
//! `held` on what the finished tree holds, which is what ships.

use atomos_config::expectations::{
    POLKIT_PACKAGE, UDISKS_BESIDE_POLKIT, UDISKS_PACKAGE, udisks_declared,
};
use atomos_config::schema::Config;
use atomos_modulekit::module::ModuleId;
use atomos_modulekit::packages::Chosen;

use crate::index::{Catalogue, Entry, Unread};
use crate::manifest::Package;
use crate::plan::Plan;

atomos_error::error! {
    /// Why the image is refused for its udisks.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refusal {
        /// The image is to hold udisks, which its configuration does not
        /// install.
        #[error(
            "the image is to hold {UDISKS_PACKAGE} ({asked}), and the configuration's `packages` do \
             not name it: udisks enters an image only by its own declaration, which lays its mount \
             options and their claim with it (decision 0203) -- write `- {UDISKS_PACKAGE}` {}, or \
             take out of the configuration what asks for it",
            where_to_write(packages.as_ref())
        )]
        Undeclared {
            /// What asks for it: the packages that depend on it, the step that
            /// installs it.
            asked: String,
            /// The line of the machine's file its `packages` list begins at,
            /// where it has one: where the declaration is written.
            packages: Option<u64>,
        },
        /// The image is to hold udisks beside polkit's daemon.
        #[error(
            "the image is to hold {UDISKS_PACKAGE} beside {POLKIT_PACKAGE} ({asked}): \
             {UDISKS_BESIDE_POLKIT} -- take out of the configuration what asks for {POLKIT_PACKAGE}, \
             or {UDISKS_PACKAGE}"
        )]
        BesidePolkit {
            /// What asks for polkit's daemon: the packages that depend on it,
            /// the step that installs it.
            asked: String,
        },
    }
}

/// Where the declaration goes: into the `packages` list at its line, or a
/// list of its own where the file has none.
fn where_to_write(packages: Option<&u64>) -> String {
    packages.map_or_else(
        || "in a `packages:` list of the machine's file".to_owned(),
        |line| format!("into its `packages` list, beside line {line}"),
    )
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

/// Refused where a step of `plan` would install udisks and the
/// configuration does not, or udisks beside polkit's daemon: before any
/// step runs, of what the resolver chooses for the plan's steps
/// (`planned`, each package with the position of the first step that
/// installs it), asked once for every refusal.
///
/// # Errors
///
/// [`super::Error::Udisks`], naming what asks for udisks or for polkit's
/// daemon; [`super::Error::Unread`] for relationships of what it reads
/// that do not read.
pub(super) fn ahead(
    config: &Config,
    plan: &Plan,
    (catalogue, planned): (&Catalogue, &[(Chosen, usize)]),
) -> Result<(), super::Error> {
    let holds = |name: &str| {
        planned
            .iter()
            .find_map(|(one, index)| (one.name == name).then_some(*index))
    };
    let entries = || {
        planned.iter().filter_map(|(one, _)| {
            catalogue
                .entry(&one.name, &one.version, &one.architecture)
                .map(|entry| (one.name.as_str(), entry))
        })
    };
    let asked = |name: &str, index: usize| {
        let step = plan.steps.get(index).map(|planned| planned.module);
        asked(name, entries(), step)
    };
    let udisks = holds(UDISKS_PACKAGE).map(|index| asked(UDISKS_PACKAGE, index));
    let polkit = holds(POLKIT_PACKAGE).map(|index| asked(POLKIT_PACKAGE, index));
    Ok(refused(config, udisks.transpose()?, polkit.transpose()?)?)
}

/// Refused where the finished tree -- of `packages`, what dpkg says is
/// installed -- holds udisks the configuration does not install, or udisks
/// beside polkit's daemon.
///
/// # Errors
///
/// [`super::Error::Udisks`], naming what asks for udisks or for polkit's
/// daemon; [`super::Error::Unread`] for relationships of what it reads
/// that do not read.
pub(super) fn held(
    config: &Config,
    catalogue: &Catalogue,
    packages: &[Package],
) -> Result<(), super::Error> {
    let entries = || {
        packages.iter().filter_map(|package| {
            catalogue
                .entry(&package.name, &package.version, &package.architecture)
                .map(|entry| (package.name.as_str(), entry))
        })
    };
    let asked = |name: &str| {
        packages
            .iter()
            .any(|package| package.name == name)
            .then(|| asked(name, entries(), None))
    };
    let (udisks, polkit) = (asked(UDISKS_PACKAGE), asked(POLKIT_PACKAGE));
    Ok(refused(config, udisks.transpose()?, polkit.transpose()?)?)
}

/// The one judgement of `ahead` and `held`: `udisks` and `polkit` say what
/// asks for each where the image is to hold it.
fn refused(config: &Config, udisks: Option<String>, polkit: Option<String>) -> Result<(), Refusal> {
    let Some(udisks) = udisks else {
        return Ok(());
    };
    if udisks_declared(config).is_none() {
        return Err(Refusal::Undeclared {
            asked: udisks,
            packages: config.packages.first().map(|first| first.defined.line()),
        });
    }
    polkit.map_or(Ok(()), |asked| Err(Refusal::BesidePolkit { asked }))
}

#[cfg(test)]
mod tests {
    use super::{Refusal, ahead};
    use crate::build::tests::fixtures::{package, plan, planned, row};
    use crate::index::{Catalogue, Component};
    use crate::manifest::Package;

    /// `main`'s index: udisks, a disk utility that needs it at a version, as
    /// Debian's does, a package that needs neither, polkit's daemon and a
    /// session that needs it.
    fn catalogue() -> Catalogue {
        let main = [
            row("udisks2", "", ""),
            row("gnome-disk-utility", "", "udisks2:any (>= 1), libc6 | vim"),
            row("vim", "", ""),
            row("polkitd", "", ""),
            row("a-session", "", "polkitd (>= 1)"),
        ]
        .concat();
        Catalogue::of(&main, "http://archive", Some(Component::Main)).expect("a table")
    }

    /// The machine whose file is `source`, after its `target` line.
    fn machine(source: &str) -> atomos_config::schema::Config {
        atomos_config::recommended::on("", &format!("target: installation\n{source}"))
            .expect("the machine assembles")
    }

    /// What the build says of `config`'s image, whose one step `module`'s
    /// installs `names`, before the step runs.
    fn asked_ahead(
        config: &atomos_config::schema::Config,
        module: &'static str,
        names: &[&str],
    ) -> Result<(), Refusal> {
        let catalogue = catalogue();
        let plan = plan(module, names);
        refusal(ahead(
            config,
            &plan,
            (&catalogue, &planned(&plan, &catalogue)),
        ))
    }

    /// What the build says of the finished tree of `config`'s image,
    /// which holds `packages`, as `catalogue` names them.
    fn held(
        config: &atomos_config::schema::Config,
        catalogue: &Catalogue,
        packages: &[Package],
    ) -> Result<(), Refusal> {
        refusal(super::held(config, catalogue, packages))
    }

    /// The refusal of udisks `judged` is, if it is one.
    fn refusal(judged: Result<(), crate::build::Error>) -> Result<(), Refusal> {
        judged.map_err(|error| match error {
            crate::build::Error::Udisks(refusal) => refusal,
            other => panic!("{}", atomos_error::said(&other)),
        })
    }

    #[test]
    fn udisks_a_package_needs_is_refused_before_its_step_runs_naming_what_asks_and_where_to_write()
    {
        let config = machine("packages:\n  - gnome-disk-utility\n");
        let refusal = asked_ahead(&config, "packages", &["gnome-disk-utility"]);
        assert_eq!(
            refusal,
            Err(Refusal::Undeclared {
                asked: "needed by gnome-disk-utility, installed by the packages step".to_owned(),
                packages: Some(3),
            })
        );
        let said = refusal.err().map(|refusal| refusal.to_string());
        assert_eq!(
            said.as_deref(),
            Some(
                "the image is to hold udisks2 (needed by gnome-disk-utility, installed by the \
                 packages step), and the configuration's `packages` do not name it: udisks \
                 enters an image only by its own declaration, which lays its mount options and \
                 their claim with it (decision 0203) -- write `- udisks2` into its `packages` \
                 list, beside line 3, or take out of the configuration what asks for it"
            )
        );
    }

    #[test]
    fn udisks_a_module_s_list_names_is_refused_where_the_file_has_no_packages() {
        let refusal = asked_ahead(&machine(""), "desktop", &["udisks2"]);
        assert_eq!(
            refusal,
            Err(Refusal::Undeclared {
                asked: "installed by the desktop step".to_owned(),
                packages: None,
            })
        );
        let said = refusal.err().map(|refusal| refusal.to_string());
        assert!(
            said.as_deref().is_some_and(|said| said.contains(
                "-- write `- udisks2` in a `packages:` list of the machine's file, or take out"
            )),
            "{said:?}"
        );
    }

    #[test]
    fn udisks_declared_or_absent_is_built() {
        for (source, names) in [
            (
                "packages:\n  - gnome-disk-utility\n  - udisks2\n",
                &["gnome-disk-utility", "udisks2"][..],
            ),
            ("packages:\n  - udisks2\n", &["udisks2"][..]),
            ("packages:\n  - vim\n", &["vim"][..]),
            ("packages:\n  - polkitd\n", &["polkitd"][..]),
        ] {
            assert_eq!(
                asked_ahead(&machine(source), "packages", names),
                Ok(()),
                "{source:?}"
            );
            let installed: Vec<Package> = names.iter().map(|name| package(name)).collect();
            assert_eq!(
                held(&machine(source), &catalogue(), &installed),
                Ok(()),
                "{source:?}"
            );
        }
    }

    #[test]
    fn udisks_the_finished_tree_holds_undeclared_is_refused_naming_what_needs_it() {
        let installed = vec![package("gnome-disk-utility"), package("udisks2")];
        assert_eq!(
            held(
                &machine("packages:\n  - gnome-disk-utility\n"),
                &catalogue(),
                &installed
            ),
            Err(Refusal::Undeclared {
                asked: "needed by gnome-disk-utility".to_owned(),
                packages: Some(3),
            })
        );
        // A udisks no index names, asked for by nothing the tree holds.
        assert_eq!(
            held(&machine(""), &Catalogue::default(), &[package("udisks2")]),
            Err(Refusal::Undeclared {
                asked: "asked for by its own name".to_owned(),
                packages: None,
            })
        );
    }

    #[test]
    fn the_build_says_the_refusal_as_it_is() {
        let error = crate::build::Error::from(Refusal::Undeclared {
            asked: "installed by the desktop step".to_owned(),
            packages: None,
        });
        assert!(matches!(error, crate::build::Error::Udisks(_)));
        let said = atomos_error::said(&error);
        assert!(
            said.starts_with("the image is to hold udisks2 (installed by the desktop step), "),
            "{said}"
        );
    }

    #[test]
    fn udisks_beside_polkit_s_daemon_is_refused_ahead_naming_what_asks_for_polkit() {
        let config = machine("packages:\n  - udisks2\n  - a-session\n");
        let refusal = asked_ahead(&config, "packages", &["a-session", "udisks2"]);
        assert_eq!(
            refusal,
            Err(Refusal::BesidePolkit {
                asked: "needed by a-session, installed by the packages step".to_owned(),
            })
        );
        let said = refusal.err().map(|refusal| refusal.to_string());
        assert_eq!(
            said.as_deref(),
            Some(
                "the image is to hold udisks2 beside polkitd (needed by a-session, installed by \
                 the packages step): with both, a person in a seated session checks and repairs \
                 a medium through udisks as root, unconfined -- e2fsck and fsck.exfat run in \
                 udisksd's own context, and a repair writes with nothing shown first (decision \
                 0203) -- until Files' host-access profile brings the services' own way \
                 (M22.23) -- take out of the configuration what asks for polkitd, or udisks2"
            )
        );
        // Whoever installs it: a module's list as much as a dependency.
        assert_eq!(
            asked_ahead(&config, "desktop", &["polkitd", "udisks2"]),
            Err(Refusal::BesidePolkit {
                asked: "installed by the desktop step".to_owned(),
            })
        );
    }

    #[test]
    fn udisks_beside_polkit_s_daemon_in_the_finished_tree_is_refused() {
        let config = machine("packages:\n  - udisks2\n");
        assert_eq!(
            held(
                &config,
                &catalogue(),
                &[package("udisks2"), package("polkitd"), package("a-session")]
            ),
            Err(Refusal::BesidePolkit {
                asked: "needed by a-session".to_owned(),
            })
        );
    }
}
