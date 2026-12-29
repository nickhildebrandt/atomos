// SPDX-License-Identifier: Apache-2.0

//! The recipe list's form (roadmap M24.8), `atomos_recipe::list`, read
//! against the line's own recipes: what an entry may name, what it says,
//! and what a list that contradicts the line is refused with.

use atomos_recipe::Recipe;
use atomos_recipe::list::{
    Contradiction, Disposition, Library, Malformed, ModuleRecipe, Package, Refused, read,
};
use atomos_recipe::value::Name;

/// The line's recipes by their names.
fn named(names: &[&str]) -> Vec<Recipe> {
    let mut every = atomos_base_line::recipes().expect("the line's recipes");
    every.extend(atomos_base_line::toolchain_recipes().expect("the toolchain's recipes"));
    names
        .iter()
        .map(|name| {
            every
                .iter()
                .find(|recipe| recipe.name.as_str() == *name)
                .cloned()
                .expect("a recipe of the line")
        })
        .collect()
}

/// The recipes of the build's modules the line registers.
fn modules() -> Vec<ModuleRecipe> {
    atomos_base_line::module_recipes().expect("the modules' recipes")
}

/// What reading `text` against `recipes` and the modules' contradicts, said.
fn contradiction(text: &str, recipes: &[Recipe]) -> Contradiction {
    match read(text, recipes, &modules()) {
        Err(Refused::Contradiction(contradiction)) => contradiction,
        other => panic!("a contradiction, not {other:?}"),
    }
}

/// The reader's refusal of `text`, said whole.
fn refusal(text: &str) -> String {
    match read(text, &[], &[]) {
        Err(error @ Refused::Read(_)) => atomos_error::said(&error),
        other => panic!("a refusal, not {other:?}"),
    }
}

// Requirement: a library is named as DT_NEEDED names it: a stem,
// `.so`, its version's numbers each after a dot. Technique: boundary
// values of each part. Oracle: the System V ABI's soname, as
// ld.so(8) and the line's recipes write them.
#[test]
fn a_library_is_a_stem_so_and_its_version_s_numbers() {
    for name in [
        "libc.so.6",
        "ld-linux-x86-64.so.2",
        "libstdc++.so.6",
        "libgdk_pixbuf-2.0.so.0",
        "libbz2.so.1.0",
        "pam_systemd.so",
        "UTF-16.so",
        "libfoo.so-helper.so.2",
    ] {
        assert_eq!(
            Library::try_from(name.to_owned()).map(|library| library.to_string()),
            Ok(name.to_owned())
        );
    }
    for name in [
        "",
        ".so.1",
        "libc.so.",
        "libc.so.6.",
        "libc.so..6",
        "libc.so.6a",
        "libc.sox",
        "libc",
        "lib c.so.6",
        "dir/libc.so.6",
    ] {
        assert_eq!(
            Library::try_from(name.to_owned()),
            Err(Malformed::Library(name.to_owned())),
            "{name:?}"
        );
    }
}

// Requirement: a source and a package are named as Debian Policy 5.6.1
// allows. Technique: one valid and one invalid name of each class.
// Oracle: the policy's sentence, as atomos-debian reads it.
#[test]
fn a_source_and_a_package_are_named_as_debian_policy_allows() {
    assert_eq!(
        Package::try_from("libgtk-4-dev".to_owned()).map(|package| package.to_string()),
        Ok("libgtk-4-dev".to_owned())
    );
    for name in ["x", "Libgtk", "-dev", "lib_gtk"] {
        assert_eq!(
            Package::try_from(name.to_owned()),
            Err(Malformed::Package(name.to_owned()))
        );
    }
}

// Requirement: an entry says what becomes of its source by exactly one
// kind, a recipe entry names a recipe, a plan and a replacement name
// what they are for, and what is taken finished holds no host package.
// Technique: every count of kinds but one, an empty recipe list, an
// empty plan and an empty replacement, a finished entry with a host's
// package. Oracle: the module's grammar.
#[test]
fn an_entry_says_exactly_one_kind_and_a_plan_says_what_for() {
    let none = refusal("zlib:\n  development: [zlib1g-dev]\n");
    assert!(none.contains(&Malformed::NotOneKind.to_string()), "{none}");
    let two = refusal("zlib:\n  recipe: [zlib-rs]\n  host: \"0069\"\n");
    assert!(two.contains(&Malformed::NotOneKind.to_string()), "{two}");
    let three = refusal(
        "gtk4:\n  planned:\n    row: M24.22\n    libraries: [libgtk-4.so.1]\n  \
         replaced:\n    decision: D-20261226-1736\n    libraries: [libadwaita-1.so.0]\n",
    );
    assert!(
        three.contains(&Malformed::NotOneKind.to_string()),
        "{three}"
    );
    let no_recipe = refusal("zlib:\n  recipe: []\n");
    assert!(
        no_recipe.contains(&Malformed::NoRecipe.to_string()),
        "{no_recipe}"
    );
    // One recipe is a list of one, not a name.
    let bare = refusal("zlib:\n  recipe: zlib-rs\n");
    assert!(bare.contains("expected a list here"), "{bare}");
    for empty in [
        "gtk4:\n  planned:\n    row: M24.22\n",
        "gtk4:\n  replaced:\n    decision: D-20261226-1736\n",
    ] {
        let said = refusal(empty);
        assert!(said.contains(&Malformed::ForNothing.to_string()), "{said}");
    }
    // Debian's LLVM on the hosts is no LLVM taken finished.
    let on_hosts = refusal(
        "llvm-toolchain-19:\n  finished: D-20261224-0014\n  \
         development: [libclang-common-19-dev]\n",
    );
    assert!(
        on_hosts.contains(&Malformed::FinishedOnHosts.to_string()),
        "{on_hosts}"
    );
    let unknown = refusal("zlib:\n  recipe: [zlib-rs]\n  rebuilt: yes\n");
    assert!(unknown.contains("rebuilt"), "{unknown}");
    let twice = refusal("zlib:\n  recipe: [zlib-rs]\nzlib:\n  recipe: [zlib-rs]\n");
    assert!(twice.contains("zlib"), "{twice}");
}

// Requirement: every kind reads into its disposition; the libraries a
// recipe ships are its runtime files' and links' that are libraries --
// not its development part, its directories or its other files --, a
// source built by several recipes provides each one's; and a plan's
// and a replacement's libraries are provided but unbuilt. Technique:
// one entry of each kind against the line's zlib-rs, systemd, glibc
// and linux-headers, one source of two recipes. Oracle: their recipes'
// outputs.
#[test]
fn each_kind_reads_and_a_recipe_provides_the_libraries_it_ships() {
    let list = read(
        "zlib:\n  recipe: [zlib-rs]\n  development: [zlib1g-dev]\n\
         systemd:\n  recipe: [systemd]\n\
         glibc:\n  recipe: [glibc, linux-headers]\n\
         vte2.91:\n  planned:\n    row: M24.25\n    libraries: [libvte-2.91-gtk4.so.0]\n\
         gtk4:\n  replaced:\n    decision: D-20261226-1736\n    libraries: [libgtk-4.so.1]\n\
         llvm-toolchain-19:\n  finished: D-20261224-0014\n\
         dpkg:\n  host: \"0069\"\n  development: [dpkg-dev]\n",
        &named(&["zlib-rs", "systemd", "glibc", "linux-headers"]),
        &[],
    )
    .expect("a list");
    let disposition = |source: &str| {
        &list
            .entries()
            .iter()
            .find(|(name, _)| name.as_str() == source)
            .expect("the entry")
            .1
            .disposition
    };
    let recipe_names = |source: &str| -> Vec<&str> {
        match disposition(source) {
            Disposition::Recipe(builders) => builders.iter().map(Name::as_str).collect(),
            other => panic!("a recipe entry, not {other:?}"),
        }
    };
    assert_eq!(recipe_names("zlib"), ["zlib-rs"]);
    assert_eq!(recipe_names("glibc"), ["glibc", "linux-headers"]);
    assert!(matches!(
        disposition("vte2.91"),
        Disposition::Planned { row, libraries }
            if row.as_str() == "M24.25" && libraries[0].as_str() == "libvte-2.91-gtk4.so.0"
    ));
    assert!(matches!(
        disposition("gtk4"),
        Disposition::Replaced { decision, libraries }
            if decision.as_str() == "D-20261226-1736"
                && libraries[0].as_str() == "libgtk-4.so.1"
    ));
    assert!(
        matches!(disposition("llvm-toolchain-19"), Disposition::Finished(decision) if decision.as_str() == "D-20261224-0014")
    );
    assert!(
        matches!(disposition("dpkg"), Disposition::Host(decision) if decision.as_str() == "0069")
    );
    let provider = |library: &str| list.provider(library).map(Package::as_str);
    assert_eq!(provider("libz.so.1"), Some("zlib"));
    assert_eq!(provider("libgtk-4.so.1"), Some("gtk4"));
    assert_eq!(provider("libvte-2.91-gtk4.so.0"), Some("vte2.91"));
    assert_eq!(provider("libc.so.6"), Some("glibc"));
    assert_eq!(provider("libudev.so.1"), Some("systemd"));
    assert_eq!(provider("libsystemd.so.0"), Some("systemd"));
    // Its development part's link and its headers are no library it
    // ships.
    assert_eq!(provider("libz.so"), None);
    assert_eq!(provider("libgiac.so.0"), None);
    assert_eq!(
        list.unprovided_on(
            [
                "libz.so.1",
                "libgiac.so.0",
                "libgtk-4.so.1",
                "libtss2-esys.so.0"
            ],
            |_| true
        ),
        ["libgiac.so.0", "libtss2-esys.so.0"]
    );
    // Of what is provided, a plan's and a replacement's are unbuilt; a
    // recipe's and what no source provides are not.
    assert_eq!(
        list.unbuilt([
            "libz.so.1",
            "libvte-2.91-gtk4.so.0",
            "libc.so.6",
            "libgtk-4.so.1",
            "libgiac.so.0"
        ]),
        ["libvte-2.91-gtk4.so.0", "libgtk-4.so.1"]
    );
    assert_eq!(
        list.developed_by("zlib1g-dev").map(Package::as_str),
        Some("zlib")
    );
    assert_eq!(
        list.developed_by("dpkg-dev").map(Package::as_str),
        Some("dpkg")
    );
    assert_eq!(list.developed_by("libgtk-4-dev"), None);
    assert_eq!(list.developed_by("zlib1g"), None);
}

// Requirement: the list is held to the line -- each recipe it names is
// the line's, each recipe of the line is named, and a library and a
// development package are one source's. Technique: one breaker each.
// Oracle: the module's contradictions.
#[test]
fn a_list_that_contradicts_the_line_is_refused_naming_the_entries() {
    let zlib = named(&["zlib-rs"]);
    assert_eq!(
        contradiction("zlib:\n  recipe: [zlib]\n", &zlib).to_string(),
        "zlib: the line has no recipe zlib"
    );
    assert_eq!(
        contradiction("dpkg:\n  host: \"0069\"\n", &zlib).to_string(),
        "the line's recipe zlib-rs is no source's of the list: an entry says recipe: zlib-rs"
    );
    assert_eq!(
        contradiction(
            "zlib:\n  recipe: [zlib-rs]\nzlib-ng:\n  planned:\n    row: M24.18\n    libraries: [libz.so.1]\n",
            &zlib
        )
        .to_string(),
        "libz.so.1 is provided by zlib and by zlib-ng: a library is one source's"
    );
    assert_eq!(
        contradiction(
            "zlib:\n  recipe: [zlib-rs]\n  development: [zlib1g-dev]\nzlib-ng:\n  planned:\n    row: M24.18\n  development: [zlib1g-dev]\n",
            &zlib
        )
        .to_string(),
        "the development package zlib1g-dev is named by zlib and by zlib-ng: a package is one source's"
    );
    assert_eq!(
        contradiction(
            "zlib:\n  recipe: [zlib-rs]\nzlib-ng:\n  recipe: [zlib-rs]\n",
            &zlib
        )
        .to_string(),
        "the recipe zlib-rs is named by zlib and by zlib-ng: a recipe is one source's"
    );
    // The second recipe of a source is held to the line as its first.
    assert_eq!(
        contradiction("zlib:\n  recipe: [zlib-rs, zlib-ng]\n", &zlib).to_string(),
        "zlib: the line has no recipe zlib-ng"
    );
    // The refusal says the contradiction as its cause, once.
    let Err(refused) = read("zlib:\n  recipe: [zlib]\n", &zlib, &[]) else {
        panic!("a contradiction");
    };
    assert_eq!(
        atomos_error::said(&refused),
        "the recipe list contradicts the line: zlib: the line has no recipe zlib"
    );
}

// Requirement: an entry names each recipe, each library and each
// development package once. Technique: a repeat in each list. Oracle:
// the module's grammar.
#[test]
fn an_entry_that_names_a_library_or_a_package_twice_is_refused() {
    for text in [
        "zlib:\n  recipe: [zlib-rs, zlib-rs]\n",
        "gtk4:\n  replaced:\n    decision: D-20261226-1736\n    libraries: [libgtk-4.so.1, libgtk-4.so.1]\n",
        "gtk4:\n  planned:\n    row: M24.22\n    libraries: [libgtk-4.so.1, libgtk-4.so.1]\n",
        "zlib:\n  recipe: [zlib-rs]\n  development: [zlib1g-dev, zlib1g-dev]\n",
    ] {
        let said = refusal(text);
        assert!(said.contains("is named twice in one entry"), "{said}");
    }
}

// Requirement: a list held to a line whose recipe is refused says the
// recipe's refusal, as its own. Technique: one refused recipe.
// Oracle: the recipe reader's refusal.
#[test]
fn a_refused_recipe_of_the_line_is_said_as_the_list_s_refusal() {
    let refused = atomos_recipe::read("broken", "name: broken\n").expect_err("no recipe");
    let said = refused.to_string();
    assert_eq!(Refused::from(refused).to_string(), said);
}

// Requirement: the line's own list reads against the line, and names
// the line's every recipe. Technique: the repository's data. Oracle:
// the line's recipes.
#[test]
fn the_line_s_list_is_read() {
    let list = atomos_base_line::list().expect("the line's list");
    let mut every = atomos_base_line::recipes().expect("the recipes");
    every.extend(atomos_base_line::toolchain_recipes().expect("the toolchain's recipes"));
    for recipe in &every {
        assert!(
            list.entries().values().any(|entry| matches!(
                &entry.disposition,
                Disposition::Recipe(named) if named.contains(&recipe.name)
            )),
            "{}",
            recipe.name
        );
    }
}

// Requirement: a module entry names a recipe the build registers and the
// libraries it ships, which are provided and never unbuilt: built today,
// from their pinned release (the coordinator's ruling of 2026-12-28 on
// C-RECIPES-1). Technique: one module entry beside a plan, read against
// the line's modules. Oracle: the module's grammar.
#[test]
fn a_module_s_libraries_are_provided_and_not_unbuilt() {
    let list = read(
        "atomos-openzfs:\n  module:\n    recipe: openzfs\n    libraries: [libzfs.so.7, \
         libnvpair.so.3]\n\
         vte2.91:\n  planned:\n    row: M24.25\n    libraries: [libvte-2.91-gtk4.so.0]\n",
        &[],
        &modules(),
    )
    .expect("a list");
    let (_, entry) = list
        .entries()
        .iter()
        .find(|(source, _)| source.as_str() == "atomos-openzfs")
        .expect("the entry");
    assert!(matches!(
        &entry.disposition,
        Disposition::Module { recipe, libraries }
            if recipe.as_str() == "openzfs"
                && libraries.iter().map(Library::as_str).eq(["libzfs.so.7", "libnvpair.so.3"])
    ));
    let provider = |library: &str| list.provider(library).map(Package::as_str);
    assert_eq!(provider("libzfs.so.7"), Some("atomos-openzfs"));
    assert_eq!(provider("libnvpair.so.3"), Some("atomos-openzfs"));
    assert_eq!(
        list.unprovided_on(["libzfs.so.7", "libzfs_core.so.3"], |module| module
            == "zfs"),
        ["libzfs_core.so.3"]
    );
    assert_eq!(
        list.unbuilt(["libzfs.so.7", "libnvpair.so.3", "libvte-2.91-gtk4.so.0"]),
        ["libvte-2.91-gtk4.so.0"]
    );
}

// Requirement: a module's library is provided only on an image that
// carries the module its recipe is registered with -- each module's for
// itself, never any module's for every other: a second module's library
// lacks on an image with `zfs` alone, and OpenZFS's on one with the second
// alone (the brief moduleperimage). Technique: the breaker, two modules'
// recipes and an entry each, judged on images carrying none, either and
// both. Oracle: the registration of each recipe with its module.
#[test]
fn a_module_s_library_is_provided_only_where_its_own_module_is_carried() {
    let mut modules = modules();
    modules.push(
        ModuleRecipe::new(
            "xdp-ingress",
            "ingress",
            "0000000000000000000000000000000000000000000000000000000000000000",
        )
        .expect("a module's recipe"),
    );
    let list = read(
        "atomos-openzfs:\n  module:\n    recipe: openzfs\n    libraries: [libzfs.so.7]\n\
         atomos-xdp:\n  module:\n    recipe: xdp-ingress\n    libraries: [libxdp.so.1]\n",
        &[],
        &modules,
    )
    .expect("a list");
    let needed = ["libzfs.so.7", "libxdp.so.1"];
    let on = |carried: &[&str]| list.unprovided_on(needed, |module| carried.contains(&module));
    assert_eq!(on(&[]), needed);
    assert_eq!(on(&["zfs"]), ["libxdp.so.1"]);
    assert_eq!(on(&["ingress"]), ["libzfs.so.7"]);
    assert_eq!(on(&["ingress", "zfs"]), [] as [&str; 0]);
    assert_eq!(list.laid_by("libxdp.so.1"), Some("ingress"));
    assert_eq!(list.laid_by("libzfs.so.7"), Some("zfs"));
}

// Requirement: a module entry names the libraries its recipe ships, each
// once, and is one kind alone. Technique: an empty list, a repeat, a
// module beside a plan. Oracle: the module's grammar.
#[test]
fn a_module_entry_names_what_its_recipe_ships_and_nothing_beside() {
    let empty = refusal("atomos-openzfs:\n  module:\n    recipe: openzfs\n");
    assert!(empty.contains(&Malformed::NoLibrary.to_string()), "{empty}");
    let twice = refusal(
        "atomos-openzfs:\n  module:\n    recipe: openzfs\n    libraries: [libzfs.so.7, \
         libzfs.so.7]\n",
    );
    assert!(twice.contains("is named twice in one entry"), "{twice}");
    let two_kinds = refusal(
        "atomos-openzfs:\n  module:\n    recipe: openzfs\n    libraries: [libzfs.so.7]\n  \
         planned:\n    row: M24.14\n    libraries: [libnvpair.so.3]\n",
    );
    assert!(
        two_kinds.contains(&Malformed::NotOneKind.to_string()),
        "{two_kinds}"
    );
}

// Requirement: the form is taken only for a source whose recipe the build
// registers as a module's, its release pinned by its content and built in
// the build sandbox: a Debian package under it is refused (the
// coordinator's ruling of 2026-12-28), and one module's recipe is one
// source's. Technique: the breaker -- PAM, a Debian package atomos-login
// links, written as a module's -- and a recipe named by two sources, read
// against the line's own modules. Oracle: the module's contradictions.
#[test]
fn a_debian_package_is_no_module_s_recipe() {
    assert_eq!(
        contradiction(
            "pam:\n  module:\n    recipe: libpam0g\n    libraries: [libpam.so.0]\n",
            &[]
        )
        .to_string(),
        "pam: libpam0g is no module's recipe the build registers, built from a release pinned by \
         its content in the build sandbox: a Debian package is none"
    );
    assert_eq!(
        contradiction(
            "atomos-openzfs:\n  module:\n    recipe: openzfs\n    libraries: [libzfs.so.7]\n\
             zfs-linux:\n  module:\n    recipe: openzfs\n    libraries: [libnvpair.so.3]\n",
            &[]
        )
        .to_string(),
        "the recipe openzfs is named by atomos-openzfs and by zfs-linux: a recipe is one source's"
    );
    // Without the registered recipe, OpenZFS's own entry is refused as well.
    assert!(matches!(
        read(
            "atomos-openzfs:\n  module:\n    recipe: openzfs\n    libraries: [libzfs.so.7]\n",
            &[],
            &[]
        ),
        Err(Refused::Contradiction(
            Contradiction::NoSuchModuleRecipe { .. }
        ))
    ));
}

// Requirement: a module's recipe is registered only with its release's
// content pin, a SHA-256: a version or a package's name is none.
// Technique: the line's own registration, a version in the pin's place, a
// name no recipe's. Oracle: the recipe format's values.
#[test]
fn a_module_s_recipe_is_pinned_by_its_release_s_content() {
    let modules = modules();
    assert_eq!(modules.len(), 1);
    assert_eq!(modules[0].name.as_str(), "openzfs");
    assert_eq!(modules[0].module, "zfs");
    assert_eq!(
        modules[0].release.to_string(),
        atomos_zfs_model::pin::SHA256
    );
    assert_eq!(
        ModuleRecipe::new("openzfs", "zfs", atomos_zfs_model::pin::VERSION),
        Err(atomos_recipe::value::Malformed::Sha256(
            atomos_zfs_model::pin::VERSION.to_owned()
        ))
    );
    assert!(matches!(
        ModuleRecipe::new("Open ZFS", "zfs", atomos_zfs_model::pin::SHA256),
        Err(atomos_recipe::value::Malformed::Name(_))
    ));
    // Refused so, the list says it as its own refusal, the value beneath.
    let refused = Refused::from(atomos_recipe::value::Malformed::Name("Open ZFS".to_owned()));
    assert!(
        atomos_error::said(&refused).starts_with("a module's recipe of the line is refused: "),
        "{}",
        atomos_error::said(&refused)
    );
}
