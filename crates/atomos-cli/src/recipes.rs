// SPDX-License-Identifier: Apache-2.0

//! `atomos build --recipes-only`: a configuration's recipes -- what its
//! steps build from source in the build facility (decision 0056): OpenZFS
//! for the image's kernel, the XDP ingress program -- in the cache, and
//! nothing else made. For a build machine whose cache is to hold them before
//! the builds that need them start: a CI's, before its tests build their
//! images at once.
//!
//! The steps run the first through the last that builds from source, as a
//! build runs them, against material made for the run and a Secure Boot db
//! key made for it, both dropped at its end: a recipe's key is the hash of
//! its own inputs alone -- its module's, the kernel's and the packages of
//! its environment (docs/build/cache.md) -- so a result kept here is the
//! one every build of the same inputs finds, whatever it signs with. No
//! image, no record and no key is written. Two runs that ask for one recipe
//! at once build it once: the second waits for the first's result
//! ([`atomos_engine::store::Cache::recipe_making`]).

use std::path::PathBuf;

use anyhow::{Context as _, Error};
use atomos_engine::build::Prebuilt;
use atomos_modulekit::facility::Made;
use atomos_output::{Output, Summary};

use crate::reading::{self, Place, Reading};

/// That a run builds nothing an image is made of, which nothing but this
/// module can say: what binds a public half made for the run
/// ([`reading::Absent::MadeForTheRun`]) takes it, so that no build of an
/// image can bind one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NothingShipped(());

impl NothingShipped {
    /// For a test of what binds one.
    #[cfg(test)]
    pub(crate) const fn for_a_test() -> Self {
        Self(())
    }
}

/// The recipes of the machine `place` names in the cache at `cache` --
/// fresh, every one built again, where `fresh` -- each said as it was found
/// or built.
///
/// # Errors
///
/// Where the configuration does not read, the cache cannot be opened, or a
/// step or recipe fails: with what failed.
pub(crate) fn built(
    place: &Place,
    (cache, fresh): (Option<&PathBuf>, bool),
    output: &Output,
) -> Result<(), Error> {
    let route = output.route(format!("Recipes of {}", place.file().display()));
    let reading = Reading::on(&route);
    let (display, mut read) = reading::checked(place, &route, &reading)?;
    // Bound as a build binds it, from beside the project; a public half the
    // project has not made yet bound as one made for the run, which no
    // recipe reads and nothing ships.
    let given = place.shared_keys();
    let absent = reading::Absent::MadeForTheRun(NothingShipped(()));
    reading::trusting(&mut read.config, &[&given])?;
    reading::linking(&display, &mut read.config, &[&given], absent)?;
    reading::backing_up(&display, &mut read.config, &[&given], absent)?;
    crate::ssh_hosts::bound(&mut read.config, &[&given], &place.keys())?;
    let config = &read.config;
    let registry = atomos_modules::registry().context("building the module registry")?;
    let sources = crate::program::sources_beside(place.file());
    let root = crate::program::cache_root(cache)?;
    let (store, sandbox) = route.step(format!("Open build cache in {}", root.display()), || {
        let store = atomos_engine::store::Cache::at(&root).context("opening the cache")?;
        let store = if fresh { store.fresh() } else { store };
        Ok::<_, anyhow::Error>((store, crate::build::sandbox_for(&root)?))
    })?;
    let prepared = route.step("Derive build plan", || {
        let wanted = atomos_engine::material::Material::wanted(config);
        let material = atomos_engine::material::Material::produced(
            &wanted,
            &atomos_engine::material::Given::new(),
        )
        .context("making the material the plan is keyed with")?;
        atomos_engine::build::prepare(config, &registry, &sources, material)
            .with_context(|| format!("{display}: working out what to build"))
            .map_err(|error| read.lines.of(error))
    })?;
    let prepared = prepared.fetching(crate::fetching::shared()?);
    let signer = route.step("Make a Secure Boot db key for the run", || {
        let (key, certificate) =
            atomos_engine::secure_boot::made_for_a_project(&config.name.value)?;
        atomos_engine::secure_boot::Signer::new(key.expose_secret(), &certificate)
    })?;
    let prebuilt = route.step("Build the recipes", || {
        atomos_engine::build::recipes(
            (config, &registry, &sources),
            (&sandbox, &signer),
            &store,
            prepared,
            &atomos_engine::progress::Silent,
        )
        .with_context(|| format!("{display}: building its recipes"))
        .map_err(|error| read.lines.of(error))
    })?;
    let mut summary = Summary::new("Recipes");
    for row in said(&display, &prebuilt) {
        summary.row(row);
    }
    output.summary(&summary);
    Ok(())
}

/// What `prebuilt` found of the recipes of the configuration `display`
/// names, in plain words, a row each: a recipe, in the cache or built, and a
/// step whose whole result was in the cache.
fn said(display: &str, prebuilt: &Prebuilt) -> Vec<Vec<String>> {
    let row = |cells: &[&str]| cells.iter().map(|cell| (*cell).to_owned()).collect();
    let mut rows = vec![row(&["File", display])];
    if prebuilt.steps == 0 {
        rows.push(row(&[
            "Recipes",
            "none: no step of its plan builds from source",
        ]));
        return rows;
    }
    rows.push(row(&["Steps run", &prebuilt.steps.to_string()]));
    for asked in &prebuilt.asked {
        let key = hex::encode(asked.digest);
        let made = match asked.made {
            Made::Kept => "in the cache",
            Made::Built => "built, and kept in the cache",
        };
        rows.push(row(&[&asked.what, made, key.get(..12).unwrap_or(&key)]));
    }
    for (module, step) in &prebuilt.kept {
        rows.push(row(&[
            &format!("{module}: {step}"),
            "in the cache, its step's whole result with its recipes",
        ]));
    }
    rows
}

#[cfg(test)]
mod tests {
    use atomos_engine::build::Prebuilt;
    use atomos_engine::facility::Asked;
    use atomos_modulekit::facility::Made;
    use atomos_modulekit::module::ModuleId;

    use super::said;

    #[test]
    fn a_recipe_is_said_in_the_cache_or_built_with_its_key_and_a_kept_step_by_its_summary() {
        let asked = |what: &str, made| Asked {
            what: what.to_owned(),
            digest: [0xab; 32],
            made,
        };
        let prebuilt = Prebuilt {
            steps: 7,
            asked: vec![
                asked("OpenZFS 2.4.5 for 6.12.57+deb13-amd64", Made::Built),
                asked("the XDP ingress program", Made::Kept),
            ],
            kept: vec![(ModuleId::new("zfs"), "Build OpenZFS".to_owned())],
        };
        let rows = said("gw.atomos.yaml", &prebuilt);
        assert_eq!(
            rows,
            [
                vec!["File", "gw.atomos.yaml"],
                vec!["Steps run", "7"],
                vec![
                    "OpenZFS 2.4.5 for 6.12.57+deb13-amd64",
                    "built, and kept in the cache",
                    "abababababab"
                ],
                vec!["the XDP ingress program", "in the cache", "abababababab"],
                vec![
                    "zfs: Build OpenZFS",
                    "in the cache, its step's whole result with its recipes"
                ],
            ]
        );
        let none = said("kiosk.atomos.yaml", &Prebuilt::default());
        assert_eq!(
            none,
            [
                vec!["File", "kiosk.atomos.yaml"],
                vec!["Recipes", "none: no step of its plan builds from source"],
            ]
        );
    }
}
