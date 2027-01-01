// SPDX-License-Identifier: Apache-2.0

//! A kernel's module tree read whole (roadmap M15.71): Linux 7.3's own
//! files, the readers held to what they write back and to the order a
//! module loads in over any tree, and `modprobe` as the oracle of that
//! order over the running kernel's tree.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use atomos_kernel_modules::tree::Tree;
use atomos_kernel_modules::{Name, aliases, builtin, dependencies, soft};
use atomos_testkit::kernel_module::linux_7_3;

/// Linux 7.3.10's tree, read.
fn tree() -> Tree {
    let said = |error: &dyn std::error::Error| atomos_error::said(error);
    Tree::new(
        dependencies::read(linux_7_3("modules.dep").expect("modules.dep"))
            .unwrap_or_else(|error| panic!("{}", said(&error))),
        soft::read(&format!(
            "{}{}",
            linux_7_3("modules.softdep").expect("modules.softdep"),
            linux_7_3("modules.weakdep").expect("modules.weakdep")
        ))
        .unwrap_or_else(|error| panic!("{}", said(&error))),
        aliases::read(linux_7_3("modules.alias").expect("modules.alias"))
            .unwrap_or_else(|error| panic!("{}", said(&error))),
        builtin::read(linux_7_3("modules.builtin").expect("modules.builtin"))
            .unwrap_or_else(|error| panic!("{}", said(&error))),
    )
}

/// The names of `modules`, in their order.
fn names<'a>(modules: impl IntoIterator<Item = &'a dependencies::Module>) -> Vec<String> {
    modules
        .into_iter()
        .map(|module| module.name().to_string())
        .collect()
}

#[test]
fn linux_7_3_s_files_are_read_whole() {
    // Requirement: M15.71 -- one reader of `modules.dep`, the soft
    // dependencies and the aliases, seeded from the kernel atomos builds.
    // Technique: example-based; oracle: the files' own line counts.
    let tree = tree();
    assert_eq!(tree.dependencies().modules().count(), 76);
    let softdeps = tree.soft().softdeps_written();
    assert_eq!(
        softdeps
            .lines()
            .filter(|line| line.starts_with("softdep "))
            .count(),
        4
    );
    // No weak dependency: the whole is its soft dependencies alone.
    assert_eq!(
        &soft::read(&softdeps).expect("modules.softdep"),
        tree.soft()
    );
    assert_eq!(tree.aliases().aliases().count(), 1643);
    assert_eq!(tree.builtin().names().count(), 283);
    // Each written again reads as the same.
    assert_eq!(
        &dependencies::read(&tree.dependencies().written()).expect("modules.dep"),
        tree.dependencies()
    );
    assert_eq!(
        &aliases::read(&tree.aliases().written()).expect("modules.alias"),
        tree.aliases()
    );
}

#[test]
fn linux_7_3_s_boot_modules_load_in_modprobe_s_order() {
    // Requirement: M15.71 -- `atomos-init` loads as `modprobe` would.
    // Technique: example-based; oracle: kmod 34.2's `modprobe -d <tree>
    // --show-depends` over this tree (2026-12-23).
    let tree = tree();
    let order = |name: &str| names(tree.load_order(&Name::new(name)));
    assert_eq!(
        order("dm-verity"),
        ["dax", "dm_mod", "reed_solomon", "dm_bufio", "dm_verity"]
    );
    assert_eq!(order("ext4"), ["jbd2", "mbcache", "crc16", "ext4"]);
    assert_eq!(order("ahci"), ["libata", "libahci", "ahci"]);
    assert_eq!(order("uas"), ["usb_storage", "uas"]);
    // A soft dependency placed before the module, with what it needs.
    assert_eq!(order("r8169"), ["phy_package", "realtek", "r8169"]);
    assert_eq!(order("uhci_hcd"), ["ehci_hcd", "ehci_pci", "uhci_hcd"]);
    // Built in: nothing to load, and known.
    assert!(order("vfat").contains(&"vfat".to_owned()));
    assert!(tree.knows(&Name::new("sd_mod")));
    for built_in in ["fat", "nls_base"] {
        assert!(
            tree.load_order(&Name::new(built_in)).is_empty(),
            "{built_in}"
        );
    }
}

#[test]
fn the_disks_roots_carry_what_each_needs_and_nothing_else() {
    // Requirement: M15.71 -- the initramfs's module set is the closure of
    // its roots. Technique: example-based; oracle: `modules.dep`'s lines of
    // the roots, by hand.
    let tree = tree();
    let carried: BTreeSet<String> = tree
        .carried(["nvme", "dm-verity", "efivarfs", "uhci_hcd"].map(Name::new))
        .iter()
        .map(ToString::to_string)
        .collect();
    let expected: BTreeSet<String> = [
        "nvme_core",
        "nvme",
        "dax",
        "dm_mod",
        "dm_bufio",
        "reed_solomon",
        "dm_verity",
        "efivarfs",
        "ehci_hcd",
        "ehci_pci",
        "uhci_hcd",
    ]
    .map(str::to_owned)
    .into();
    assert_eq!(carried, expected);
    let restricted = tree.restricted(&tree.carried([Name::new("uhci_hcd")]));
    assert_eq!(
        restricted.soft().softdeps_written(),
        "# Soft dependencies extracted from modules themselves.\nsoftdep uhci_hcd pre: ehci_pci\n"
    );
    assert!(
        restricted
            .aliases()
            .aliases()
            .all(|alias| ["ehci_hcd", "ehci_pci", "uhci_hcd"].contains(&alias.module.as_str()))
    );
    assert!(restricted.aliases().aliases().count() > 0);
}

#[test]
fn a_tree_depmod_would_not_write_is_refused_by_its_line() {
    // Requirement: M15.71 -- strict reading of the kernel's files.
    // Technique: partition over the line forms; boundary: an empty file, a
    // module with no needs.
    use dependencies::Error;
    assert_eq!(dependencies::read("").expect("empty").modules().count(), 0);
    assert_eq!(
        dependencies::read("kernel/a.ko:\n")
            .expect("alone")
            .modules()
            .count(),
        1
    );
    for (text, error) in [
        ("kernel/a.ko\n", Error::Unseparated { line: 1 }),
        (
            "kernel/a.ko:\n/kernel/b.ko:\n",
            Error::NoModule {
                line: 2,
                path: "/kernel/b.ko".to_owned(),
            },
        ),
        (
            "kernel/a.ko: kernel/b\n",
            Error::NoModule {
                line: 1,
                path: "kernel/b".to_owned(),
            },
        ),
        (
            "kernel/a.ko:\n\nkernel/x/a.ko.zst:\n",
            Error::Twice {
                line: 3,
                name: Name::new("a"),
            },
        ),
        (
            "\nkernel/a.ko: kernel/b.ko\n",
            Error::Unlisted {
                line: 2,
                path: "kernel/b.ko".to_owned(),
            },
        ),
        (
            "kernel/a.ko: kernel/x/b.ko\nkernel/b.ko:\n",
            Error::Unlisted {
                line: 1,
                path: "kernel/x/b.ko".to_owned(),
            },
        ),
    ] {
        assert_eq!(dependencies::read(text), Err(error), "{text:?}");
    }
}

/// A tree of `count` modules as `depmod` writes one: module `i` needs some
/// of those after it, its needs' needs among them, the deepest last; with
/// soft dependencies of each before and after it on any module.
fn any_tree() -> impl proptest::strategy::Strategy<Value = (String, String)> {
    use proptest::prelude::*;
    (2_usize..12).prop_flat_map(|count| {
        (
            proptest::collection::vec(proptest::collection::vec(any::<bool>(), count), count),
            proptest::collection::vec(
                (
                    0..count,
                    proptest::collection::vec(0..count, 0..3),
                    proptest::collection::vec(0..count, 0..3),
                ),
                0..4,
            ),
        )
            .prop_map(move |(edges, softdeps)| {
                // Direct needs: only of later modules; then closed.
                let mut needs: Vec<BTreeSet<usize>> = (0..count)
                    .map(|module| {
                        (module + 1..count)
                            .filter(|need| edges[module][*need])
                            .collect()
                    })
                    .collect();
                for module in (0..count).rev() {
                    let more: Vec<usize> = needs[module]
                        .iter()
                        .flat_map(|need| needs[*need].iter().copied().collect::<Vec<_>>())
                        .collect();
                    needs[module].extend(more);
                }
                let path = |module: usize| format!("kernel/m{module}.ko.zst");
                let mut dependencies = String::new();
                for (module, listed) in needs.iter().enumerate().take(count) {
                    let listed: Vec<String> = listed.iter().map(|need| path(*need)).collect();
                    writeln!(dependencies, "{}: {}", path(module), listed.join(" "))
                        .expect("a string takes it");
                }
                let named = |list: &[usize]| {
                    list.iter()
                        .map(|one| format!("m{one}"))
                        .collect::<Vec<_>>()
                        .join(" ")
                };
                let mut soft = String::new();
                for (module, pre, post) in &softdeps {
                    writeln!(
                        soft,
                        "softdep m{module} pre: {} post: {}",
                        named(pre),
                        named(post)
                    )
                    .expect("a string takes it");
                }
                (dependencies, soft)
            })
    })
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn every_module_loads_after_everything_it_needs_each_once(
        (dependencies_text, soft_text) in any_tree(),
    ) {
        // Requirement: M15.71 -- the load order. Technique: property;
        // oracle: the invariant `modprobe`'s order keeps -- a module after
        // each it needs, every file once, the module itself in it.
        // Precondition: no soft dependency leads from a module's needs back
        // to a module that needs them. With one (A needs B, B places C
        // before it, C needs A), kmod's order is A, C, B, and so is this
        // one's -- a module before its need. The generator keeps to such
        // trees by drawing needs only to later modules, as depmod's trees
        // of a real kernel are (the oracle over every module of one).
        let tree = Tree::new(
            dependencies::read(&dependencies_text).expect("modules.dep"),
            soft::read(&soft_text).expect("modules.softdep"),
            aliases::Aliases::default(),
            builtin::Builtin::default(),
        );
        for module in tree.dependencies().modules() {
            let order = tree.load_order(&module.name());
            let at: BTreeMap<&str, usize> = order
                .iter()
                .enumerate()
                .map(|(at, loaded)| (loaded.path.as_str(), at))
                .collect();
            proptest::prop_assert_eq!(at.len(), order.len());
            proptest::prop_assert!(at.contains_key(module.path.as_str()));
            for loaded in &order {
                for need in &loaded.needs {
                    proptest::prop_assert!(at[need.as_str()] < at[loaded.path.as_str()]);
                }
            }
        }
    }

    #[test]
    fn a_tree_written_and_restricted_loads_as_it_did(
        (dependencies_text, soft_text) in any_tree(),
        roots in proptest::collection::vec(0_usize..12, 0..4),
    ) {
        // Requirement: M15.71 -- the initramfs's files hold its modules
        // together on their own. Technique: metamorphic; oracle: the whole
        // tree's load order of every module kept.
        let read = dependencies::read(&dependencies_text).expect("modules.dep");
        proptest::prop_assert_eq!(&dependencies::read(&read.written()).expect("again"), &read);
        let tree = Tree::new(
            read,
            soft::read(&soft_text).expect("modules.softdep"),
            aliases::Aliases::default(),
            builtin::Builtin::default(),
        );
        let carried = tree.carried(roots.iter().map(|root| Name::new(&format!("m{root}"))));
        let restricted = tree.restricted(&carried);
        let written = Tree::new(
            dependencies::read(&restricted.dependencies().written()).expect("modules.dep"),
            soft::read(&restricted.soft().softdeps_written()).expect("modules.softdep"),
            aliases::Aliases::default(),
            builtin::Builtin::default(),
        );
        for name in &carried {
            proptest::prop_assert_eq!(written.load_order(name), tree.load_order(name));
        }
    }

    #[test]
    fn any_text_is_read_or_refused_and_what_is_read_reads_back(text in "\\PC{0,200}") {
        // Requirement: §7, every parser boundary. Technique: property over
        // any text; the fuzz target `read_module_tree` runs the same.
        if let Ok(read) = dependencies::read(&text) {
            proptest::prop_assert_eq!(&dependencies::read(&read.written()).expect("again"), &read);
        }
        if let Ok(read) = aliases::read(&text) {
            proptest::prop_assert_eq!(&aliases::read(&read.written()).expect("again"), &read);
        }
        if let Ok(read) = soft::read(&text) {
            let again = soft::read(&read.softdeps_written()).expect("again");
            proptest::prop_assert_eq!(again.softdeps_written(), read.softdeps_written());
        }
        let _ = builtin::read(&text);
    }
}

#[test]
#[ignore = "an oracle: needs the pinned modprobe, and the mechanism stage runs it"]
fn every_module_of_the_running_kernel_loads_in_the_order_modprobe_shows() {
    // Requirement: M15.71 -- `atomos-init` and the build load and carry as
    // `modprobe` would. Technique: differential; oracle: kmod's `modprobe
    // --show-depends` -- the image's, Debian's pinned (decision 0077) --
    // with no configuration but the tree's own files, over every module of
    // the build machine's kernel: the same files in the same order, each
    // where it first comes.
    let release = String::from_utf8(
        atomos_testkit::run::command("uname")
            .arg("-r")
            .output()
            .expect("uname runs")
            .stdout,
    )
    .expect("text");
    let release = release.trim();
    let directory = format!("/lib/modules/{release}");
    let file =
        |name: &str| std::fs::read_to_string(format!("{directory}/{name}")).unwrap_or_default();
    let tree = Tree::new(
        dependencies::read(&file("modules.dep")).expect("modules.dep"),
        soft::read(&format!(
            "{}{}",
            file("modules.softdep"),
            file("modules.weakdep")
        ))
        .expect("modules.softdep"),
        aliases::read(&file("modules.alias")).expect("modules.alias"),
        builtin::read(&file("modules.builtin")).expect("modules.builtin"),
    );
    let modules: Vec<Name> = tree
        .dependencies()
        .modules()
        .map(atomos_kernel_modules::dependencies::Module::name)
        .collect();
    assert!(modules.len() > 1000, "{} modules", modules.len());
    for name in modules {
        let out = atomos_testkit::run::pinned("/usr/sbin/modprobe")
            .args([
                "-C",
                "/dev/null",
                "-S",
                release,
                "--show-depends",
                name.as_str(),
            ])
            .output()
            .expect("modprobe runs");
        assert!(
            out.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let mut theirs: Vec<String> = Vec::new();
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let Some(path) = line.strip_prefix("insmod ") else {
                continue;
            };
            let path = path
                .trim()
                .split(' ')
                .next()
                .unwrap_or_default()
                .trim_start_matches(&format!("{directory}/"))
                .to_owned();
            if !theirs.contains(&path) {
                theirs.push(path);
            }
        }
        let ours: Vec<String> = tree
            .load_order(&name)
            .iter()
            .map(|module| module.path.clone())
            .collect();
        assert_eq!(ours, theirs, "{name}");
    }
}
