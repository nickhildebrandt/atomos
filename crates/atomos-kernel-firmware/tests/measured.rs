// SPDX-License-Identifier: Apache-2.0

//! What a kernel's drivers ask of a release of linux-firmware, measured
//! per hardware category: the evidence the selection by `.modinfo` rests
//! on (roadmap M24.15), taken again whenever the kernel or the release
//! changes. Run on a build VM with the kernel's module tree unpacked (its
//! `modules.dep` beside the modules), the release's `WHENCE`, and the
//! release's listing as `tar -tvf` prints it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use atomos_kernel_firmware::families;
use atomos_kernel_firmware::selection::{Admitted, select};
use atomos_kernel_firmware::whence;
use atomos_kernel_modules::tree::Tree;
use atomos_kernel_modules::{Name, aliases, builtin, dependencies, modinfo, soft};

/// A path's environment variable, read.
fn given(variable: &str) -> PathBuf {
    PathBuf::from(std::env::var_os(variable).unwrap_or_else(|| panic!("{variable} is not set")))
}

/// A module's object, decompressed where it is.
fn object(path: &Path) -> Vec<u8> {
    let bytes = std::fs::read(path).expect("a module");
    if path.extension().is_some_and(|extension| extension == "xz") {
        let bounds = atomos_archive_decoder::Bounds {
            expanded_bytes: 128 << 20,
            memory_bytes: atomos_archive_decoder::PRESET_MEMORY,
        };
        atomos_archive_decoder::decode(atomos_archive_methods::Xz::default(), &bytes, bounds)
            .expect("an xz stream")
    } else {
        bytes
    }
}

/// Requirement: M24.15, the evidence that a module's `firmware` fields,
/// resolved through `WHENCE`, carry its hardware. Technique: measurement
/// over a real kernel and a real release. Oracle: none -- what it prints is
/// read and recorded.
#[test]
#[ignore = "a measurement: run it with --ignored when a kernel or a release of linux-firmware is taken"]
fn what_a_kernel_s_drivers_ask_of_the_release_is_measured() {
    let modules = given("ATOMOS_FIRMWARE_MODULES");
    let text = |name: &str| std::fs::read_to_string(modules.join(name)).expect(name);
    let tree = Tree::new(
        dependencies::read(&text(dependencies::FILE)).expect("modules.dep"),
        soft::read(&text("modules.softdep")).expect("modules.softdep"),
        aliases::read(&text("modules.alias")).expect("modules.alias"),
        builtin::read(&text(builtin::FILE)).expect("modules.builtin"),
    );
    let catalogue =
        whence::read(&std::fs::read_to_string(given("ATOMOS_FIRMWARE_WHENCE")).expect("WHENCE"))
            .expect("the release's WHENCE");
    let sizes: BTreeMap<String, u64> = std::fs::read_to_string(given("ATOMOS_FIRMWARE_LISTING"))
        .expect("the listing")
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let size = fields.get(2)?.parse().ok()?;
            let path = fields.get(5..)?.join(" ");
            Some((path.split_once('/')?.1.to_owned(), size))
        })
        .collect();

    let mut asked_by: BTreeMap<Name, Vec<String>> = BTreeMap::new();
    let mut globbed = Vec::new();
    for module in tree.dependencies().modules() {
        let read = modinfo::read(&object(&modules.join(&module.path))).expect(&module.path);
        for name in &read.firmware {
            if name.contains(['*', '?', '[']) {
                globbed.push(format!("{} {name}", module.path));
            }
        }
        if !read.firmware.is_empty() {
            asked_by.insert(module.name(), read.firmware);
        }
    }
    let all: usize = asked_by.values().map(Vec::len).sum();
    println!(
        "modules {} of which ask for firmware {}, names {all}, with a pattern {}",
        tree.dependencies().modules().count(),
        asked_by.len(),
        globbed.len()
    );
    for line in globbed.iter().take(40) {
        println!("  pattern: {line}");
    }

    let mut covered: BTreeSet<Name> = BTreeSet::new();
    let mut every = BTreeSet::new();
    for family in families::ALL {
        let (carried, files) = family_measured(family, &tree, &catalogue, &asked_by, &sizes);
        covered.extend(carried);
        every.extend(files);
    }
    println!(
        "every family together: files {} ({:.1} MiB)",
        every.len(),
        mib(size(&sizes, &every))
    );
    let rest: BTreeMap<&Name, &Vec<String>> = asked_by
        .iter()
        .filter(|(module, _)| !covered.contains(*module))
        .collect();
    let rest_asking: BTreeMap<Name, Vec<String>> = rest
        .iter()
        .map(|(module, names)| ((*module).clone(), (*names).clone()))
        .collect();
    let rest_selection = select(&catalogue, &rest_asking, Admitted::Proprietary);
    println!(
        "modules asking for firmware in no family: {}, files {} ({:.1} MiB)",
        rest.len(),
        rest_selection.files.len(),
        mib(size(&sizes, &rest_selection.files))
    );
    let paths: BTreeMap<Name, &str> = tree
        .dependencies()
        .modules()
        .map(|module| (module.name(), module.path.as_str()))
        .collect();
    for (module, names) in rest {
        println!(
            "  outside: {} ({} names)",
            paths.get(module).copied().unwrap_or(module.as_str()),
            names.len()
        );
    }
}

/// What `family` carries and asks of the release, printed: the modules it
/// carries, and the files it takes with the stanzas.
#[expect(
    clippy::print_stdout,
    reason = "a measurement's lines, which cargo's test harness shows with the test, are no tool's output (CONTRIBUTING.md, section 6b)"
)]
fn family_measured(
    family: families::Family,
    tree: &Tree,
    catalogue: &whence::Catalogue,
    asked_by: &BTreeMap<Name, Vec<String>>,
    sizes: &BTreeMap<String, u64>,
) -> (BTreeSet<Name>, BTreeSet<String>) {
    let category = family.word();
    let roots: Vec<&dependencies::Module> =
        tree.dependencies().under(family.directories()).collect();
    let carried = families::carried(tree.dependencies(), &[family]);
    let asking: BTreeMap<Name, Vec<String>> = carried
        .iter()
        .map(|module| {
            (
                module.clone(),
                asked_by.get(module).cloned().unwrap_or_default(),
            )
        })
        .collect();
    let names: usize = asking.values().map(Vec::len).sum();
    let selection = select(catalogue, &asking, Admitted::Proprietary);
    let free = select(catalogue, &asking, Admitted::Free);
    // By the modules' own names alone, without what the release keeps
    // for each by its stanzas.
    let named_only: BTreeMap<Name, Vec<String>> = asking
        .iter()
        .map(|(module, names)| {
            (
                Name::new(&format!("named_{}", module.as_str())),
                names.clone(),
            )
        })
        .collect();
    let by_names = select(catalogue, &named_only, Admitted::Proprietary);
    // What `WHENCE` lists beside the files reached, in their
    // directories: other versions of the same firmware no driver names.
    let directories_reached: BTreeSet<&str> = selection
        .files
        .iter()
        .filter_map(|file| file.rsplit_once('/').map(|(directory, _)| directory))
        .collect();
    let beside: BTreeSet<String> = catalogue
        .entries()
        .filter(|(path, entry)| {
            matches!(entry.kind(), whence::Kind::File)
                && path
                    .rsplit_once('/')
                    .is_some_and(|(directory, _)| directories_reached.contains(directory))
                && !selection.files.contains(*path)
        })
        .map(|(path, _)| path.to_owned())
        .collect();
    println!(
        "{category}: roots {}, carried {}, names {}, by the names alone files {} ({:.1} MiB), \
         with the stanzas files {} ({:.1} MiB), links {}, \
         texts {}, unlisted {}, free files {} ({:.1} MiB), beside in their directories {} \
         ({:.1} MiB)",
        roots.len(),
        carried.len(),
        names,
        by_names.files.len(),
        mib(size(sizes, &by_names.files)),
        selection.files.len(),
        mib(size(sizes, &selection.files)),
        selection.links.len(),
        selection.texts.len(),
        selection.unlisted.len(),
        free.files.len(),
        mib(size(sizes, &free.files)),
        beside.len(),
        mib(size(sizes, &beside)),
    );
    for name in &selection.unlisted {
        println!("  unlisted: {name}");
    }
    for path in &beside {
        println!("  beside: {path}");
    }
    let mut kept: Vec<(u64, String)> = asking
        .keys()
        .map(|module| {
            let files: BTreeSet<String> = catalogue
                .driven(module)
                .filter(|path| {
                    matches!(
                        catalogue.entry(path).map(whence::Entry::kind),
                        Some(whence::Kind::File)
                    )
                })
                .map(str::to_owned)
                .collect();
            (size(sizes, &files), module.to_string())
        })
        .filter(|(bytes, _)| *bytes > 0)
        .collect();
    kept.sort_unstable_by(|one, other| other.cmp(one));
    for (bytes, module) in kept.iter().take(12) {
        println!("  kept for {module}: {:.1} MiB", mib(*bytes));
    }
    (carried, selection.files)
}

/// What `files` weigh in the release's listing.
fn size(sizes: &BTreeMap<String, u64>, files: &BTreeSet<String>) -> u64 {
    files.iter().filter_map(|file| sizes.get(file)).sum()
}

/// `bytes` in MiB, to a tenth.
fn mib(bytes: u64) -> f64 {
    f64::from(u32::try_from(bytes / 1024).expect("under 4 TiB")) / 1024.0
}
