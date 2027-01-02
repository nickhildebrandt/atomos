// SPDX-License-Identifier: Apache-2.0

//! The recipe list (roadmap M24.8) across the repository: its plans held
//! to the roadmap's open rows (rule C-RECIPES-3, class P), a program's
//! `DT_NEEDED` held to it as the effect stage holds every program of
//! atomos's, what it answers held to what was measured on a build host,
//! Chromium's `chrome` held to what it was measured to need, and the fuzz
//! target's seed.

use std::collections::BTreeSet;
use std::path::Path;

use atomos_recipe::list::{Disposition, Library, Package, RecipeList};
use atomos_recipe::reason::Reason;
use atomos_roadmap::{DONE, Files, Roadmap};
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
/// "Evidence"): an oracle read off the machine, not off the list -- but
/// `libtss2-tctildr.so.0` (tpm2-tss), which left every program when
/// atomos-tss2 took its own way to the TPM (the brief tpmtransport,
/// 2027-01-01).
const MEASURED: [(&str, &str); 37] = [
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
    ("libudev.so.1", "systemd"),
    ("libvte-2.91-gtk4.so.0", "vte2.91"),
    ("libxkbcommon.so.0", "libxkbcommon"),
    ("libz.so.1", "zlib"),
    ("libzstd.so.1", "libzstd"),
];

/// The dynamic section of `chrome` as the Chromium recipe's configuration
/// built it, as `readelf -d` printed it: the evidence build of 2026-12-29
/// on a build VM (the chromiumbuild report, "Evidence"), a measurement of
/// the machine, not of the list.
const CHROMIUM_DYNAMIC: &str = include_str!("fixtures/chromium/dynamic");

/// Its dynamic symbols of libffi, as `nm -D` printed them in that build.
const CHROMIUM_FFI: &str = include_str!("fixtures/chromium/ffi-symbols");

/// Each library `chrome` needs, in its dynamic section's order, with the
/// source the line's list names for it -- none where the line has no
/// source of it yet: NSS and NSPR, ATK and at-spi2-core, D-Bus, alsa-lib.
const CHROMIUM_NEEDED: [(&str, Option<&str>); 21] = [
    ("libglib-2.0.so.0", Some("glib2.0")),
    ("libgobject-2.0.so.0", Some("glib2.0")),
    ("libnspr4.so", None),
    ("libnss3.so", None),
    ("libnssutil3.so", None),
    ("libsmime3.so", None),
    ("libgio-2.0.so.0", Some("glib2.0")),
    ("libatk-1.0.so.0", None),
    ("libatk-bridge-2.0.so.0", None),
    ("libdbus-1.so.3", None),
    ("libexpat.so.1", Some("expat")),
    ("libxkbcommon.so.0", Some("libxkbcommon")),
    ("libasound.so.2", None),
    ("libffi.so.8", Some("libffi")),
    ("libgbm.so.1", Some("mesa")),
    ("libudev.so.1", Some("systemd")),
    ("libm.so.6", Some("glibc")),
    ("libatspi.so.0", None),
    ("libgcc_s.so.1", Some("gcc-14")),
    ("libc.so.6", Some("glibc")),
    ("ld-linux-x86-64.so.2", Some("glibc")),
];

/// Requirement: `chrome` needs exactly the libraries measured, among them
/// the system's libffi (`use_system_libffi`, D-20261223-2358) whose
/// `ffi_call` it calls rather than a copy of its own, each library the
/// source the line names or a gap named here, and it is linked to bind
/// every symbol at load, as a position-independent program (the brief
/// chromiumbuild, "an expected `DT_NEEDED` set"). Technique: the
/// measurement read whole. Oracle: `readelf -d` and `nm -D` on the build
/// VM, read off the binary, not off the list.
#[test]
fn chrome_needs_the_measured_libraries_and_calls_the_system_s_libffi() {
    let needed: Vec<&str> = CHROMIUM_DYNAMIC
        .lines()
        .filter(|line| line.contains("(NEEDED)"))
        .filter_map(|line| line.split_once("Shared library: ["))
        .filter_map(|(_, library)| library.strip_suffix(']'))
        .collect();
    assert_eq!(needed, CHROMIUM_NEEDED.map(|(library, _)| library));
    let list = list();
    for (library, source) in CHROMIUM_NEEDED {
        assert_eq!(
            list.provider(library).map(Package::as_str),
            source,
            "{library}"
        );
    }
    let ffi: Vec<(&str, &str)> = CHROMIUM_FFI
        .lines()
        .filter_map(|line| line.trim().split_once(' '))
        .collect();
    assert!(ffi.contains(&("U", "ffi_call@LIBFFI_BASE_8.0")), "{ffi:?}");
    assert!(ffi.iter().all(|(kind, _)| *kind == "U"), "{ffi:?}");
    assert!(
        CHROMIUM_DYNAMIC
            .lines()
            .any(|line| line.contains("(FLAGS_1)") && line.ends_with("Flags: NOW PIE"))
    );
}

/// Requirement: Chromium's own Vulkan loader, in Chromium's directory,
/// provides nothing to the loader's search, so the line's vulkan-loader
/// stays the one source of `libvulkan.so.1`; the same file laid in the
/// line's library directory is refused as a library two sources provide
/// (the coordinator's ruling 2 on chromiumbuild, 2026-12-29: WebGL must
/// not be lost, one rule with systemd's private library, with a breaker).
/// Technique: the line's list over its recipes, then over the same with
/// Chromium's loader moved into `/usr/lib`. Oracle: ld.so's search by
/// directory, `ld.so(8)`; the list's rule that a library is one source's.
#[test]
fn chromium_s_own_vulkan_loader_provides_nothing_to_the_loader_s_search() {
    assert_eq!(
        list().provider("libvulkan.so.1").map(Package::as_str),
        Some("vulkan-loader")
    );
    let text = include_str!("../data/recipes/chromium.yaml");
    let own = "    - file: /usr/lib/chromium/libvulkan.so.1\n";
    assert!(text.contains(own), "Chromium lays its own loader");
    let searched = atomos_recipe::read(
        "chromium",
        &text.replace(own, "    - file: /usr/lib/libvulkan.so.1\n"),
    )
    .expect("a recipe");
    let mut recipes: Vec<_> = (atomos_base_line::recipes().expect("the line's recipes"))
        .into_iter()
        .map(|recipe| {
            if recipe.name.as_str() == "chromium" {
                searched.clone()
            } else {
                recipe
            }
        })
        .collect();
    recipes.extend(atomos_base_line::toolchain_recipes().expect("the toolchain's"));
    let modules = atomos_base_line::module_recipes().expect("the modules' recipes");
    let refused = atomos_recipe::list::read(LIST, &recipes, &modules, &atomos_recipe::BASE.layout)
        .expect_err("a library twice");
    assert!(
        atomos_error::said(&refused).contains(
            "libvulkan.so.1 is named by chromium and by vulkan-loader: a library is one \
             source's"
        ),
        "{}",
        atomos_error::said(&refused)
    );
}

/// The roadmap's directory in the repository: a page each milestone,
/// `M<n>.md`, and the ledger of the shares done, `done.tsv`.
const ROADMAP: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/planning/roadmap");

/// Requirement: a library is planned, and a source left out by a row, by
/// a row of the roadmap that is not done, so that each is someone's work
/// still to do; a replacement names the row that builds it, and while that
/// row is below 100 the entry is not settled -- once the row is done, the
/// entry names its crate, which the workspace has, and no library atomos's
/// programs link of it (M24.8: "so no library is missed again";
/// C-RECIPES-3; the coordinator's ruling of 2026-12-29). Technique: the
/// repository's data. Oracle: the roadmap's milestones' rows and their
/// shares done, as its one reader reads the pages and the ledger
/// (`atomos-roadmap`); the workspace's crates.
#[test]
fn every_plan_replacement_and_source_left_out_by_a_row_names_an_open_row() {
    let files = Files::read(Path::new(ROADMAP))
        .unwrap_or_else(|unread| panic!("the roadmap: {}", atomos_error::said(&unread)));
    let open_rows = open_rows(&files.roadmap());
    let open: BTreeSet<&str> = open_rows.iter().map(String::as_str).collect();
    let list = list();
    let planned = planned_rows(&list);
    assert_ne!(planned.len(), 0);
    for (source, row) in planned {
        assert!(
            open.contains(row),
            "{source}: {row} is no row of the roadmap that is not done"
        );
    }
    let judged = replacements_judged(&list, &open, crate_stands);
    assert!(judged.is_empty(), "{}", judged.join("\n"));
}

/// What C-RECIPES-3 finds wrong with each replacement of `list`, `open`
/// the roadmap's rows not done and `stands` whether the workspace has a
/// crate: a crate it names that the workspace lacks; and, once its row is
/// done, no crate named, or a library still named. Each a sentence naming
/// the entry, in the order of the sources' names.
fn replacements_judged(
    list: &RecipeList,
    open: &BTreeSet<&str>,
    stands: impl Fn(&str) -> bool,
) -> Vec<String> {
    let mut judged = Vec::new();
    for (source, entry) in list.entries() {
        let Disposition::Replaced {
            row,
            replacement,
            libraries,
            ..
        } = &entry.disposition
        else {
            continue;
        };
        if let Some(replacement) = replacement
            && !stands(replacement.as_str())
        {
            judged.push(format!(
                "{source}: the workspace has no crate {replacement}"
            ));
        }
        if open.contains(row.as_str()) {
            continue;
        }
        if replacement.is_none() {
            judged.push(format!(
                "{source}: {} is done, so the replacement stands: the entry names its crate",
                row.as_str()
            ));
        }
        if !libraries.is_empty() {
            judged.push(format!(
                "{source}: {} is done, so atomos's programs link none of it: the entry names \
                 no library",
                row.as_str()
            ));
        }
    }
    judged
}

/// Requirement: a replacement whose row is open is unsettled and judged
/// only by the crate it names; one whose row is done names its crate and no
/// library (C-RECIPES-3; the coordinator's ruling of 2026-12-29).
/// Technique: one entry of each case, a row open and one done, a crate the
/// workspace has and one it lacks. Oracle: the ruling's words.
#[test]
fn a_replacement_settles_when_its_row_is_done_naming_its_crate_and_no_library() {
    let list = atomos_recipe::list::read(
        "gtk4:\n  replaced:\n    decision: D-20261226-1736\n    row: M22.607\n    \
         libraries: [libgtk-4.so.1]\n\
         cups:\n  replaced:\n    decision: Q-366\n    row: M22.607\n    crate: atomos-nothing\n\
         pam:\n  replaced:\n    decision: D-20261227-1044\n    row: M22.16\n    \
         crate: atomos-login\n\
         tar:\n  replaced:\n    decision: \"0300\"\n    row: M24.38\n\
         ppp:\n  replaced:\n    decision: \"0145\"\n    row: M21.9\n    crate: atomos-login\n    \
         libraries: [libppp.so.2]\n",
        &[],
        &[],
        &atomos_recipe::BASE.layout,
    )
    .expect("a list");
    let open = BTreeSet::from(["M22.607"]);
    assert_eq!(
        replacements_judged(&list, &open, |name| name == "atomos-login"),
        [
            "cups: the workspace has no crate atomos-nothing",
            "ppp: M21.9 is done, so atomos's programs link none of it: the entry names no library",
            "tar: M24.38 is done, so the replacement stands: the entry names its crate",
        ]
    );
}

/// Whether the workspace has the crate `name`, by its manifest in its
/// directory under `crates/`.
fn crate_stands(name: &str) -> bool {
    std::path::Path::new(HERE)
        .join(format!("../{name}/Cargo.toml"))
        .is_file()
}

/// Requirement: a crate stands where its directory holds its manifest, and
/// not where none does (C-RECIPES-3, a replacement's crate). Technique:
/// this crate, another, and a name no crate has. Oracle: the workspace's
/// layout.
#[test]
fn a_replacement_s_crate_stands_where_the_workspace_has_it() {
    assert!(crate_stands("atomos-base-line"));
    assert!(crate_stands("atomos-recipe"));
    assert!(!crate_stands("atomos-no-such-crate"));
}

/// Requirement: every entry's disposition is verified against what is
/// written: a recipe by the line (the reader), a row by the roadmap
/// (C-RECIPES-3), every decision an entry names -- a replacement's, a
/// finished release's, a host's, a source's left out -- by its record: a
/// record of `docs/decisions/` by its four digits, a settled question by
/// its row of `docs/QUESTIONS.md`, an entry of the owner's register by the
/// record or roadmap row that writes it down, whole; and every measurement
/// a source is left out by, by its record of `docs/measurements/` (roadmap
/// M24.8, the r43 addendum: "each with a verified disposition").
/// Technique: exhaustive, every entry of the line's list. Oracle: the
/// repository's records.
#[test]
fn every_decision_and_measurement_the_list_names_is_written_down() {
    let docs = std::path::Path::new(HERE).join("../../docs");
    let mut written = String::new();
    let mut records = BTreeSet::new();
    for entry in std::fs::read_dir(docs.join("decisions")).expect("the decisions") {
        let path = entry.expect("an entry").path();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .expect("a name")
            .to_owned();
        if let Some((number, _)) = name.split_once('-') {
            records.insert(number.to_owned());
        }
        written.push_str(&std::fs::read_to_string(&path).expect("a record"));
    }
    let questions = std::fs::read_to_string(docs.join("QUESTIONS.md")).expect("the questions");
    let mut pages: Vec<std::path::PathBuf> = std::fs::read_dir(docs.join("planning/roadmap"))
        .expect("the roadmap's pages")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "md"))
        .collect();
    pages.sort();
    for page in pages {
        written.push_str(&std::fs::read_to_string(page).expect("a page of the roadmap"));
    }
    let measured: BTreeSet<String> = std::fs::read_dir(docs.join("measurements"))
        .expect("the measurements")
        .filter_map(|entry| {
            let name = entry.expect("an entry").file_name();
            let (number, _) = name.to_str()?.split_once('-')?;
            Some(number.to_owned())
        })
        .collect();
    let list = list();
    let mut named = 0;
    for (source, entry) in list.entries() {
        if let Disposition::LeftOut(Reason::Measurement(measurement)) = &entry.disposition {
            assert!(
                measured.contains(&measurement.to_string()),
                "{source}: measurement {measurement} has no record in docs/measurements/"
            );
            continue;
        }
        let decision = match &entry.disposition {
            Disposition::Replaced { decision, .. }
            | Disposition::Finished(decision)
            | Disposition::Host(decision)
            | Disposition::LeftOut(Reason::Decision(decision)) => decision.as_str(),
            _ => continue,
        };
        named += 1;
        let found = if decision.starts_with("Q-") {
            questions.contains(&format!("| {decision} |"))
        } else if decision.starts_with("D-") {
            names_whole(&written, decision)
        } else {
            records.contains(decision)
        };
        assert!(
            found,
            "{source}: {decision} is written down nowhere: no record of docs/decisions/, no \
             settled question and no roadmap row names it"
        );
    }
    assert_ne!(named, 0);
}

/// Whether `text` names `id` whole: not only as the beginning of a longer
/// identifier -- `D-20261223-0556` within `D-20261223-0556-4`, or a time
/// within a longer number.
fn names_whole(text: &str, id: &str) -> bool {
    text.match_indices(id).any(|(at, _)| {
        let rest = &text[at + id.len()..];
        !rest.starts_with(|next: char| next.is_ascii_digit())
            && !rest
                .strip_prefix('-')
                .is_some_and(|after| after.starts_with(|next: char| next.is_ascii_digit()))
    })
}

/// Requirement: a register entry is written down only where its whole
/// identifier is, never as the head of a longer one (the r43 addendum's
/// "verified disposition"). Technique: boundary values -- the id at the
/// end, before a word, before a further part, before a digit. Oracle: the
/// register's grammar, `D-<date>-<time>[-<n>]`.
#[test]
fn a_register_entry_is_named_only_by_its_whole_identifier() {
    assert!(names_whole("as D-20261223-0556 said", "D-20261223-0556"));
    assert!(names_whole("(D-20261223-0556)", "D-20261223-0556"));
    assert!(names_whole("D-20261223-0556", "D-20261223-0556"));
    assert!(names_whole(
        "D-20261223-0556-4 and D-20261223-0556.",
        "D-20261223-0556"
    ));
    assert!(!names_whole("D-20261223-0556-4", "D-20261223-0556"));
    assert!(!names_whole("D-20261223-05561", "D-20261223-0556"));
    assert!(!names_whole("nothing", "D-20261223-0556"));
}

/// Requirement: a row the ledger of the shares done says 100 for is no
/// open row, nor is a line that is no row; a row below 100, or one the
/// ledger has no line for, is (C-RECIPES-3). Technique: one page of each
/// case, the Item cell holding the separator once. Oracle: the roadmap's
/// columns, ID, Item, Days, Source, and its ledger, a row and its share a
/// line under its comment lines.
#[test]
fn a_done_row_is_no_open_row() {
    let page = "# M24 -- The own base\n\n| ID | Item | Days | Source |\n\
                | --- | --- | --- | --- |\n\
                | M24.5 | done | 3 | a |\n\
                | M24.6 | half | 3 | a |\n\
                | M24.7 | a | b | 4 | a |\n\
                | M24.8 | not begun | 1 | a |\n\
                M24.9 | no row | 1 | a |\n";
    let ledger = "# The shares done.\nM24.5\t100\nM24.6\t50\nM24.7\t20\n";
    let roadmap = Roadmap::new([("docs/planning/roadmap/M24.md", page), (DONE, ledger)]);
    assert_eq!(
        open_rows(&roadmap),
        BTreeSet::from(["M24.6", "M24.7", "M24.8"].map(str::to_owned))
    );
}

/// The rows of the roadmap `roadmap`'s milestones that are not done: each
/// row its one reader reads, but one whose share the ledger says is 100.
fn open_rows(roadmap: &Roadmap<'_>) -> BTreeSet<String> {
    roadmap
        .milestones()
        .into_iter()
        .filter(|(_, milestone)| milestone.share < 100)
        .map(|(row, _)| row)
        .collect()
}

/// Each planned entry's source and row, and each entry's left out by a
/// row, owned by `list`.
fn planned_rows(list: &RecipeList) -> Vec<(&str, &str)> {
    list.entries()
        .iter()
        .filter_map(|(source, entry)| match &entry.disposition {
            Disposition::Planned { row, .. } | Disposition::LeftOut(Reason::Row(row)) => {
                Some((source.as_str(), row.as_str()))
            }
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
        list.unprovided(read.needed.iter().map(String::as_str), |_| true),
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
    // GTK is replaced: no provider, and awaited while its replacement is to
    // stand.
    assert_eq!(list.provider("libgtk-4.so.1"), None);
    assert_eq!(
        list.source_of("libgtk-4.so.1").map(Package::as_str),
        Some("gtk4")
    );
    assert_eq!(list.unbuilt(["libgtk-4.so.1"]), ["libgtk-4.so.1"]);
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
    assert_eq!(list.unprovided(needs, |_| false), openzfs);
    assert_eq!(
        list.unprovided(needs, |module| module == "storage"),
        openzfs
    );
    assert_eq!(
        list.unprovided(needs, |module| module == "zfs"),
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
    /// need is the list's, by the source the machine says it is, and the
    /// base lacks none of them, while a name no source ships is unprovided,
    /// in the order asked (M24.8: "so no library is missed again").
    /// Technique: property, over the measured libraries mixed with names no
    /// source has. Oracle: the measurement ([`MEASURED`]), read off the
    /// build host, not off the list.
    #[test]
    fn a_measured_library_is_its_source_s_and_an_unlisted_one_none_s(
        picks in proptest::collection::vec(any::<proptest::sample::Index>(), 0..12),
        unlisted in proptest::collection::vec("libunlisted[a-z]{1,8}\\.so\\.[0-9]", 0..6),
    ) {
        let list = list();
        let picked: Vec<(&str, &str)> =
            picks.iter().map(|index| *index.get(&MEASURED)).collect();
        for (library, source) in &picked {
            prop_assert_eq!(list.source_of(library).map(Package::as_str), Some(*source));
        }
        let needed: Vec<&str> = picked
            .iter()
            .map(|(library, _)| *library)
            .chain(unlisted.iter().map(String::as_str))
            .collect();
        let expected: Vec<&str> = unlisted.iter().map(String::as_str).collect();
        prop_assert_eq!(list.unprovided(needed, |_| false), expected);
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
