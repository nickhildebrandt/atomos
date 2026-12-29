// SPDX-License-Identifier: Apache-2.0

//! The recipe list (roadmap M24.8) across the repository: its plans held
//! to the roadmap's open rows (rule C-RECIPES-3, class P), a program's
//! `DT_NEEDED` held to it as the effect stage holds every program of
//! atomos's, what it answers held to what was measured on a build host, and
//! the fuzz target's seed.

use std::collections::BTreeSet;

use atomos_recipe::list::{Disposition, Library, Package, RecipeList};
use atomos_testkit::golden;
use proptest::prelude::*;

/// The crate's directory.
const HERE: &str = env!("CARGO_MANIFEST_DIR");

/// The list's file, as the line compiles it in.
const LIST: &str = include_str!("../data/list.yaml");

/// `DT_NEEDED`, as the System V ABI's dynamic section numbers it.
const NEEDED: u64 = 1;

fn list() -> RecipeList {
    atomos_base_line::list().expect("the line's list")
}

/// Each library a program of atomos's needed in the release build of
/// develop cd29e401d4 on 2026-12-27, with its Debian source as `dpkg -S`
/// and dpkg-query found it on the build host (the basesdk report,
/// "Evidence"): an oracle read off the machine, not off the list.
const MEASURED: [(&str, &str); 38] = [
    ("libEGL.so.1", "libglvnd"),
    ("libGLESv2.so.2", "libglvnd"),
    ("libadwaita-1.so.0", "libadwaita-1"),
    ("libbz2.so.1.0", "bzip2"),
    ("libc.so.6", "glibc"),
    ("libcairo.so.2", "cairo"),
    ("libcrypto.so.3", "openssl"),
    ("libgbm.so.1", "mesa"),
    ("libgcc_s.so.1", "gcc-14"),
    ("libgdk_pixbuf-2.0.so.0", "gdk-pixbuf"),
    ("libgio-2.0.so.0", "glib2.0"),
    ("libglib-2.0.so.0", "glib2.0"),
    ("libgmp.so.10", "gmp"),
    ("libgobject-2.0.so.0", "glib2.0"),
    ("libgraphene-1.0.so.0", "graphene"),
    ("libgstbase-1.0.so.0", "gstreamer1.0"),
    ("libgstpbutils-1.0.so.0", "gst-plugins-base1.0"),
    ("libgstreamer-1.0.so.0", "gstreamer1.0"),
    ("libgstvideo-1.0.so.0", "gst-plugins-base1.0"),
    ("libgtk-4.so.1", "gtk4"),
    ("libgtksourceview-5.so.0", "gtksourceview5"),
    ("libinput.so.10", "libinput"),
    ("libjemalloc.so.2", "jemalloc"),
    ("liblzma.so.5", "xz-utils"),
    ("libm.so.6", "glibc"),
    ("libmpc.so.3", "mpclib3"),
    ("libmpfr.so.6", "mpfr4"),
    ("libpam.so.0", "pam"),
    ("libpango-1.0.so.0", "pango1.0"),
    ("libssl.so.3", "openssl"),
    ("libtss2-esys.so.0", "tpm2-tss"),
    ("libtss2-mu.so.0", "tpm2-tss"),
    ("libtss2-tctildr.so.0", "tpm2-tss"),
    ("libudev.so.1", "systemd"),
    ("libvte-2.91-gtk4.so.0", "vte2.91"),
    ("libxkbcommon.so.0", "libxkbcommon"),
    ("libz.so.1", "zlib"),
    ("libzstd.so.1", "libzstd"),
];

/// Requirement: a library is planned by a row of the roadmap that is not
/// done, so that the plan is someone's work still to do (M24.8: "so no
/// library is missed again"; C-RECIPES-3). Technique: the repository's
/// data. Oracle: docs/planning/roadmap.md's rows, each a table line
/// opening with its identifier, its Done column the fourth.
#[test]
fn every_plan_names_an_open_row_of_the_roadmap() {
    let roadmap =
        std::fs::read_to_string(std::path::Path::new(HERE).join("../../docs/planning/roadmap.md"))
            .expect("the roadmap");
    let open = open_rows(&roadmap);
    let list = list();
    let planned = planned_rows(&list);
    assert_ne!(planned.len(), 0);
    for (source, row) in planned {
        assert!(
            open.contains(row),
            "{source}: {row} is no row of the roadmap that is not done"
        );
    }
}

/// Requirement: a row whose Done column says 100 is no open row, nor is a
/// line that is no row; a row below 100 is (C-RECIPES-3). Technique: one
/// table of each case, the Item cell holding the separator once. Oracle:
/// the roadmap's columns, ID, Item, Days, Done, Source.
#[test]
fn a_done_row_is_no_open_row() {
    let roadmap = "| ID | Item | Days | Done | Source |\n\
                   | --- | --- | --- | --- | --- |\n\
                   | M24.5 | done | 3 | 100 | a |\n\
                   | M24.6 | half | 3 | 50 | a |\n\
                   | M24.7 | a | b | c | 4 | 0 | a |\n\
                   M24.9 | no row | 1 | 0 | a |\n";
    assert_eq!(open_rows(roadmap), BTreeSet::from(["M24.6", "M24.7"]));
}

/// The rows of `roadmap` whose Done column is below 100: each table line
/// opening with its identifier, read from its end, since an item may hold
/// the column separator.
fn open_rows(roadmap: &str) -> BTreeSet<&str> {
    roadmap
        .lines()
        .filter_map(|line| line.strip_prefix("| "))
        .filter_map(|line| {
            let (row, _) = line.split_once(" | ")?;
            let done: u8 = line.rsplit(" | ").nth(1)?.trim().parse().ok()?;
            (done < 100).then_some(row)
        })
        .collect()
}

/// Each planned entry's source and row, owned by `list`.
fn planned_rows(list: &RecipeList) -> Vec<(&str, &str)> {
    list.entries()
        .iter()
        .filter_map(|(source, entry)| match &entry.disposition {
            Disposition::Planned { row, .. } => Some((source.as_str(), row.as_str())),
            _ => None,
        })
        .collect()
}

/// Requirement: a program linked against a library with no recipe fails
/// the check (the brief's breaker; archreview-r23 §7, Giac). Technique:
/// a program made with the testkit's ELF builder, read by the one ELF
/// reader. Oracle: its dynamic section, as written.
#[test]
fn a_program_that_needs_a_library_no_source_provides_is_named_with_it() {
    let mut program = atomos_testkit::elf::Builder::new();
    program
        .interpreter("/lib64/ld-linux-x86-64.so.2")
        .named(NEEDED, "libc.so.6")
        .named(NEEDED, "libnorecipe.so.1")
        .named(NEEDED, "libssl.so.3")
        .named(NEEDED, "libgtk-4.so.1");
    let read = atomos_elf::read(&program.bytes()).expect("an ELF program");
    let list = list();
    assert_eq!(
        list.unprovided_on(read.needed.iter().map(String::as_str), |_| true),
        ["libnorecipe.so.1"]
    );
    assert_eq!(
        list.provider("libc.so.6").map(Package::as_str),
        Some("glibc")
    );
    assert_eq!(
        list.provider("libssl.so.3").map(Package::as_str),
        Some("openssl")
    );
    assert_eq!(
        list.provider("libgtk-4.so.1").map(Package::as_str),
        Some("gtk4")
    );
}

/// Requirement: OpenZFS's libraries, which atomos-pools links, are
/// provided only on an image that carries the `zfs` module, which lays
/// them: an image with atomos-pools and without that module lacks each,
/// whatever other module it carries -- the image the check judges by, not
/// the program (the brief moduleperimage). Technique: the breaker, the
/// libraries atomos-pools needs on an image with no module, with another
/// module and with `zfs`. Oracle: the list's `module` entry and its
/// registered recipe.
#[test]
fn atomos_pools_on_an_image_without_the_zfs_module_lacks_openzfs_s_libraries() {
    let list = list();
    let needs = [
        "libc.so.6",
        "libnvpair.so.3",
        "libzfs.so.7",
        "libzfs_core.so.3",
    ];
    let openzfs = ["libnvpair.so.3", "libzfs.so.7", "libzfs_core.so.3"];
    assert_eq!(list.unprovided_on(needs, |_| false), openzfs);
    assert_eq!(
        list.unprovided_on(needs, |module| module == "storage"),
        openzfs
    );
    assert_eq!(
        list.unprovided_on(needs, |module| module == "zfs"),
        [] as [&str; 0]
    );
    for library in openzfs {
        assert_eq!(list.laid_by(library), Some("zfs"), "{library}");
    }
    assert_eq!(list.laid_by("libc.so.6"), None);
    assert_eq!(list.laid_by("libnorecipe.so.1"), None);
}

/// Requirement: a module entry's libraries are not written a second time
/// by hand: they are what the module's recipe ships, and a change to
/// either fails here (the coordinator's ruling of 2026-12-28 on
/// C-RECIPES-1). Technique: the repository's data. Oracle: the sysroot's
/// pin of each module's recipe, read by its one reader -- every file and
/// link it lays whose name is a library's, as the build made it
/// (`atomos_sysroot::laid::lay` lays only what the pin names) -- of the
/// release the recipe is registered with.
#[test]
fn a_module_entry_names_what_its_recipe_ships_as_the_pin_records_it() {
    let pins = atomos_sysroot::components().expect("the sysroot's pins");
    let list = list();
    let modules: Vec<(&str, &str, Vec<&str>)> = list
        .entries()
        .iter()
        .filter_map(|(source, entry)| match &entry.disposition {
            Disposition::Module { recipe, libraries } => Some((
                source.as_str(),
                recipe.as_str(),
                libraries.iter().map(Library::as_str).collect(),
            )),
            _ => None,
        })
        .collect();
    assert_eq!(
        modules
            .iter()
            .map(|(source, _, _)| *source)
            .collect::<Vec<_>>(),
        ["atomos-openzfs"]
    );
    for (source, recipe, listed) in modules {
        let pin = pins
            .iter()
            .find(|pin| pin.component == recipe)
            .unwrap_or_else(|| panic!("{source}: no pin of {recipe}"));
        assert_eq!(pin.version, atomos_zfs_model::pin::VERSION);
        let shipped: BTreeSet<&str> = pin
            .entries
            .keys()
            .filter_map(|path| path.rsplit('/').next())
            .filter(|name| Library::try_from((*name).to_owned()).is_ok())
            .collect();
        let listed: BTreeSet<&str> = listed.into_iter().collect();
        assert_eq!(listed, shipped, "{source}: the entry and {recipe}'s pin");
        assert!(shipped.contains("libzfs.so.7"), "{shipped:?}");
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Requirement: every library a program of atomos's was measured to
    /// need is provided, by the source the machine says it is, and a name
    /// no source ships is unprovided, in the order asked (M24.8: "so no
    /// library is missed again"). Technique: property, over the measured
    /// libraries mixed with names no source has. Oracle: the measurement
    /// ([`MEASURED`]), read off the build host, not off the list.
    #[test]
    fn a_measured_library_is_its_source_s_and_an_unlisted_one_none_s(
        picks in proptest::collection::vec(any::<proptest::sample::Index>(), 0..12),
        unlisted in proptest::collection::vec("libunlisted[a-z]{1,8}\\.so\\.[0-9]", 0..6),
    ) {
        let list = list();
        let picked: Vec<(&str, &str)> =
            picks.iter().map(|index| *index.get(&MEASURED)).collect();
        for (library, source) in &picked {
            prop_assert_eq!(list.provider(library).map(Package::as_str), Some(*source));
        }
        let needed: Vec<&str> = picked
            .iter()
            .map(|(library, _)| *library)
            .chain(unlisted.iter().map(String::as_str))
            .collect();
        let expected: Vec<&str> = unlisted.iter().map(String::as_str).collect();
        prop_assert_eq!(list.unprovided_on(needed, |_| false), expected);
    }
}

/// Requirement: the fuzz target that reads the list starts from the line's
/// own (CONTRIBUTING.md 7). Technique: golden file. Oracle: the line's
/// list, blessed with `ATOMOS_BLESS=1`.
#[test]
fn the_fuzz_target_s_seed_is_the_line_s_list() {
    golden::held(
        std::path::Path::new(HERE).join("../../fuzz/corpus/read_recipe_list/list.yaml"),
        LIST,
    );
}
