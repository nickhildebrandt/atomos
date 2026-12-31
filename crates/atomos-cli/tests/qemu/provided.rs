// SPDX-License-Identifier: Apache-2.0

//! Every library a program of atomos's that ships needs is provided by the
//! base on the image that carries it (rule C-RECIPES-1, class P): each
//! program of the one table that an image carries, or that a machine's test
//! runs before an image carries it -- the programs the effect stage builds,
//! as they ship -- held by its `DT_NEEDED` to the recipe list (roadmap
//! M24.8). A library no source of the list provides -- no recipe of the
//! line ships it, no planned recipe will and no module's recipe builds it
//! -- and no replacement still to stand takes away is one the base would
//! lack, as the first list of the base lacked Giac and its libraries
//! (archreview-r23 §7): the stage fails, naming each program and library,
//! before any image is laid without it. A replaced source provides none:
//! once its replacement stands, its entry names no library, and a program
//! that still links one fails here (the coordinator's ruling of
//! 2026-12-29).
//!
//! A module's library is there only on an image its module is on, which
//! lays it (`RecipeList::unprovided`): so the check judges by image, not
//! by program (the brief moduleperimage). The images are the machines of
//! the examples (the coordinator's ruling (iv) on folds2's design), each
//! with what its own configuration says through the modules -- the programs
//! they run ([`Registry::runs`]), the atomos Desktop's it shows and the init
//! every image boots, and the modules its configuration asks for work
//! ([`atomos_engine::plan::Answers::modules`], the one computation of
//! them; a module only pulled in by another's need plans nothing, and lays
//! nothing). A
//! program no example's image carries -- one a machine's test runs, or one
//! of a module no example turns on -- is judged on an image with no module
//! on it: what it may need of a module no image of it says. Every other
//! source's library is asked of the base as a whole, on every image alike,
//! until images are laid from the line's recipes (roadmap M24.29).
//!
//! A planned library counts as provided until the base is laid from the
//! recipes, and a module's, built from its pin, is not counted; the stage
//! prints, by program, those no recipe ships yet and those a replacement is
//! still to take away, and their number, and fails where it is not
//! [`atomos_base_line::UNBUILT`]'s: a rise is refused, and a fall is
//! written down there, so that the number may only fall. Boots no machine:
//! it is here because the effect stage is where the programs are built as
//! they ship.
//!
//! [`Registry::runs`]: atomos_modulekit::registry::Registry::runs

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use atomos_modulekit::instances::Presence;
use atomos_programs::Program;

/// Where the effect stage builds `program`: beside the release's programs
/// ([`atomos_testkit_machines::measured::programs`]) for the release profile, and in
/// its own profile's directory beside them for another (the compositor's
/// `release-compositor`, ci/release-flags.sh's `release_desktop`).
fn where_it_ships(program: &Program) -> PathBuf {
    let release = atomos_testkit_machines::measured::programs();
    match release.parent() {
        Some(target) if program.profile != "release" => {
            target.join(program.profile).join(program.name)
        }
        _ => release.join(program.name),
    }
}

/// An image the check judges: a machine of an example, by its file.
struct Image {
    /// Its machine's file, under [`crate::warmed::EXAMPLES`]:
    /// `office/files.atomos.yaml`.
    name: String,
    /// The programs of atomos's own it carries, in the table's order.
    programs: Vec<&'static Program>,
    /// The modules on it that its configuration asks for work, each by its
    /// name: those that lay what they lay -- never one only pulled in by
    /// another's need, which plans nothing of its own.
    modules: BTreeSet<&'static str>,
}

/// Every machine of every example ([`crate::warmed::EXAMPLES`]), as an
/// image ([`images_in`]).
fn images() -> Vec<Image> {
    images_in(&Path::new(env!("CARGO_MANIFEST_DIR")).join(crate::warmed::EXAMPLES))
}

/// Every machine of every project in `directory`, as an image: what its
/// configuration says through the modules -- the programs they run, the
/// atomos Desktop's it shows, and the init every image boots in its
/// initramfs -- and the modules it asks for work, both as a build of it
/// works them out. Each entry of `directory` is a project, read by the
/// examples' one reader ([`crate::warmed::projects_in`]): one that is none
/// is refused, never passed over unjudged.
fn images_in(directory: &Path) -> Vec<Image> {
    let registry =
        atomos_modules::registry().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut images = Vec::new();
    for project in crate::warmed::projects_in(directory) {
        let project = directory.join(project).join(atomos_config::project::FILE);
        for (file, config) in crate::common::administrator::every_machine(&project) {
            let name = file
                .strip_prefix(directory)
                .unwrap_or(&file)
                .display()
                .to_string();
            let modules = atomos_engine::plan::Answers::of(
                &config,
                &registry,
                &atomos_modulekit::material::Generated::unknown(),
            )
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)))
            .modules(&registry)
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
            let mut carried: BTreeSet<&str> = registry
                .runs(&config)
                .iter()
                .map(|run| run.program.name)
                .collect();
            carried.extend(
                atomos_config::schema::desktop::carried(&config)
                    .map_or_default(|desktop| desktop.programs())
                    .iter()
                    .map(|program| program.name),
            );
            carried.insert(atomos_programs::INIT.name);
            images.push(Image {
                name,
                programs: atomos_programs::PROGRAMS
                    .iter()
                    .filter(|program| carried.contains(program.name))
                    .collect(),
                modules: modules
                    .iter()
                    .filter(|(_, presence)| matches!(presence, Presence::Selected))
                    .map(|(id, _)| id.word())
                    .collect(),
            });
        }
    }
    images
}

/// The libraries `program` needs, as the effect stage built it: its
/// `DT_NEEDED`, read by the one reader of ELF.
fn needed(program: &Program) -> Vec<String> {
    let path = where_it_ships(program);
    assert!(
        path.is_file(),
        "{} is not there. The effect stage builds it; running this test by hand needs\n  {}",
        path.display(),
        crate::common::released::lay()
    );
    atomos_testkit_programs::linked::read(&path)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .libraries
}

/// What `program` lacks on `image`, whose modules are `modules` -- each
/// library of `libraries` no source provides there, with the module that
/// lays it where a module's recipe builds it -- as a line under the image's
/// name: nothing where it lacks none.
fn lacking(
    list: &atomos_recipe::list::RecipeList,
    (image, modules): (&str, &BTreeSet<&str>),
    program: &Program,
    libraries: &[String],
) -> String {
    let unprovided = list.unprovided(libraries.iter().map(String::as_str), |module| {
        modules.contains(module)
    });
    if unprovided.is_empty() {
        return String::new();
    }
    let said: Vec<String> = unprovided
        .iter()
        .map(|library| match list.laid_by(library) {
            Some(module) => format!("{library} (the {module} module's, not on it)"),
            None => (*library).to_owned(),
        })
        .collect();
    format!("  {image}: {}: {}\n", program.name, said.join(", "))
}

/// Requirement: no library a shipped program of atomos's needs is missed
/// by the base's recipes on the image that carries it -- a module's only
/// where the image carries the module -- and the libraries only planned or
/// awaited from a replacement do not grow in number (M24.8: "the recipe list checked against
/// the `DT_NEEDED` of atomos's shipped binaries"; C-RECIPES-1; the brief
/// moduleperimage). Technique: every program the effect stage builds, read
/// by the one reader of ELF, on each example's image that carries it, and
/// on an image of no module where no example's does. Oracle: the recipe
/// list, each library one source's and a module's laid by its module, and
/// the bound kept beside it.
#[test]
fn every_library_a_shipped_program_needs_is_provided_by_the_base() {
    let list =
        atomos_base_line::list().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let shipped: Vec<&'static Program> = atomos_programs::PROGRAMS
        .iter()
        .filter(|program| program.built_for_machines())
        .collect();
    assert_ne!(shipped.len(), 0);
    let libraries: BTreeMap<&str, Vec<String>> = shipped
        .iter()
        .map(|program| (program.name, needed(program)))
        .collect();
    let images = images();
    assert_ne!(images.len(), 0, "no example in {}", crate::warmed::EXAMPLES);
    let mut lacks = String::new();
    let mut on_an_example: BTreeSet<&str> = BTreeSet::new();
    for image in &images {
        for program in &image.programs {
            let needs = libraries.get(program.name).unwrap_or_else(|| {
                panic!(
                    "{}: {} is carried, and the effect stage builds it for no machine",
                    image.name, program.name
                )
            });
            lacks.push_str(&lacking(
                &list,
                (&image.name, &image.modules),
                program,
                needs,
            ));
            on_an_example.insert(program.name);
        }
    }
    let no_module = BTreeSet::new();
    let mut elsewhere: Vec<&str> = Vec::new();
    for program in shipped
        .iter()
        .filter(|program| !on_an_example.contains(program.name))
    {
        lacks.push_str(&lacking(
            &list,
            ("no example's image; on one of no module", &no_module),
            program,
            &libraries[program.name],
        ));
        elsewhere.push(program.name);
    }
    println!(
        "{} programs judged on {} images of the examples; {} on an image of no module, no \
         example's image carrying them: {}",
        on_an_example.len(),
        images.len(),
        elsewhere.len(),
        elsewhere.join(", ")
    );
    let mut only_planned = String::new();
    let mut unbuilt: BTreeSet<String> = BTreeSet::new();
    for (program, needs) in &libraries {
        let planned = list.unbuilt(needs.iter().map(String::as_str));
        if !planned.is_empty() {
            let _ = writeln!(only_planned, "  {program}: {}", planned.join(", "));
            unbuilt.extend(planned.into_iter().map(str::to_owned));
        }
    }
    let count = unbuilt.len();
    let bound = atomos_base_line::UNBUILT;
    println!(
        "{count} libraries the shipped programs need are only planned or replaced, no recipe of \
         the line ships them yet:\n{only_planned}"
    );
    assert!(
        lacks.is_empty(),
        "these images carry programs that need libraries no source of the recipe list provides \
         on them (crates/atomos-base-line/data/list.yaml): a recipe, or a planned one with its \
         row, is written for each, and a module's library is provided where the module that \
         lays it is on the image\n{lacks}"
    );
    assert!(
        count <= bound,
        "{count} libraries the shipped programs need are only planned or replaced, more than \
         the {bound} of atomos_base_line::UNBUILT: that number may only fall, so a recipe \
         ships each new one\n{only_planned}"
    );
    assert!(
        count >= bound,
        "{count} libraries the shipped programs need are only planned or replaced, fewer than \
         the {bound} of atomos_base_line::UNBUILT: lower it to {count}, so that what a \
         recipe took off it cannot come back unseen\n{only_planned}"
    );
}

/// Requirement: what a program lacks is said by the image that carries
/// it, and a module's library by the module that lays it -- atomos-pools on
/// an image without the `zfs` module lacks OpenZFS's three, which the same
/// program on an image with it has (the brief moduleperimage's breaker).
/// Technique: the breaker, atomos-pools' libraries on two images. Oracle:
/// the recipe list's `module` entry.
#[test]
fn atomos_pools_on_an_image_without_the_zfs_module_is_said_lacking_openzfs() {
    let list =
        atomos_base_line::list().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let needs: Vec<String> = [
        "libc.so.6",
        "libnvpair.so.3",
        "libzfs.so.7",
        "libzfs_core.so.3",
    ]
    .map(str::to_owned)
    .into();
    let pools = &atomos_programs::POOLS;
    assert_eq!(
        lacking(
            &list,
            ("router", &BTreeSet::from(["storage"])),
            pools,
            &needs
        ),
        "  router: atomos-pools: libnvpair.so.3 (the zfs module's, not on it), libzfs.so.7 (the \
         zfs module's, not on it), libzfs_core.so.3 (the zfs module's, not on it)\n"
    );
    assert_eq!(
        lacking(
            &list,
            ("files", &BTreeSet::from(["storage", "zfs"])),
            pools,
            &needs
        ),
        ""
    );
    assert_eq!(
        lacking(
            &list,
            ("files", &BTreeSet::from(["zfs"])),
            pools,
            &["libnorecipe.so.1".to_owned()]
        ),
        "  files: atomos-pools: libnorecipe.so.1\n"
    );
}

/// Requirement: the images judged are the examples' machines, each with
/// the modules its build works out: atomos-pools, which the storage module
/// runs, is carried exactly where the `zfs` module, which lays OpenZFS's
/// libraries, is on the image -- the one condition storage.rs and zfs.rs
/// both write today, which on the examples' machines the main check no
/// longer relies on -- and the examples hold images of both kinds, so that
/// the check judges each.
/// Technique: the examples, read as `atomos validate` reads them. Oracle:
/// the modules' own answers.
#[test]
fn every_example_s_image_carries_atomos_pools_where_it_carries_zfs() {
    let images = images();
    let pooled = |image: &Image| image.programs.contains(&&atomos_programs::POOLS);
    assert!(
        images.iter().any(pooled),
        "no example's image carries atomos-pools"
    );
    assert!(
        !images.iter().all(pooled),
        "every example's image carries atomos-pools"
    );
    for image in &images {
        assert_eq!(
            pooled(image),
            image.modules.contains("zfs"),
            "{}",
            image.name
        );
    }
}

/// Requirement: every entry of the examples is judged, so an entry that is
/// no project -- its project's file renamed or gone -- is refused, naming
/// it, never passed over with its machines unjudged (review finding 1 of
/// moduleperimage). Technique: the breaker, a directory beside a project
/// that holds no project's file. Oracle: the examples' one reader.
#[test]
#[should_panic(expected = "stray in ")]
fn an_entry_of_the_examples_that_is_no_project_is_refused_not_passed_over() {
    let at = tempfile::tempdir().expect("a directory");
    std::fs::create_dir(at.path().join("stray")).expect("a directory");
    let _ = images_in(at.path());
}
