// SPDX-License-Identifier: Apache-2.0

//! A kernel's modules drawn into a composition (roadmap M15.71): each
//! module's needs, soft and weak dependencies and firmware as edges the
//! grammar admits, each with its evidence.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use atomos_composition::{Builder, Derivation, KernelModules, Tree, Undrawn};
use atomos_graph::{Relation, Strength};
use atomos_kernel_modules::tree::Tree as ModuleTree;
use atomos_kernel_modules::{Name, aliases, builtin, dependencies, soft};
use atomos_objects::TreePath;

use common::{node, reason};

/// Linux 7.3's lines for the Realtek card's driver, its PHY, USB's host
/// controllers and one module that may ask for another while it binds.
fn modules() -> ModuleTree {
    ModuleTree::new(
        dependencies::read(
            "kernel/drivers/net/phy/phy_package.ko.zst:\n\
             kernel/drivers/net/phy/realtek/realtek.ko.zst: kernel/drivers/net/phy/phy_package.ko.zst\n\
             kernel/drivers/net/ethernet/realtek/r8169.ko.zst:\n\
             kernel/drivers/usb/host/ehci-hcd.ko.zst:\n\
             kernel/drivers/usb/host/ehci-pci.ko.zst: kernel/drivers/usb/host/ehci-hcd.ko.zst\n\
             kernel/drivers/usb/host/uhci-hcd.ko.zst:\n",
        )
        .expect("modules.dep"),
        soft::read(
            "softdep r8169 pre: realtek crypto-sha256\n\
             softdep uhci_hcd pre: ehci_pci\n\
             weakdep uhci_hcd usb-ehci\n",
        )
        .expect("modules.softdep"),
        aliases::read("alias usb-ehci ehci_hcd\nalias crypto-sha256 sha256\n")
            .expect("modules.alias"),
        builtin::read("kernel/crypto/sha256.ko\n").expect("modules.builtin"),
    )
}

/// Every edge of the composition from the node of `from`, as text.
fn edges_of(composition: &atomos_composition::Composition, from: &str) -> BTreeSet<String> {
    let graph = composition.graph();
    let at = graph.node(&node(from)).expect("the node");
    graph
        .dependencies(at)
        .map(|step| format!("{} {} [{}]", step.relation, step.to, step.reason))
        .collect()
}

#[test]
fn every_module_s_needs_soft_and_weak_dependencies_and_firmware_are_drawn_with_their_evidence() {
    // Requirement: M15.71 -- the composition's edges from the one reader,
    // and modinfo's `firmware` as an edge that selects nothing (Q-466).
    // Technique: example-based; oracle: decision 0264's grammar table and
    // the lines above, by hand.
    let modules = modules();
    let firmware = BTreeMap::from([(
        Name::new("r8169"),
        vec![
            "rtl_nic/rtl8125b-2.fw".to_owned(),
            "rtl_nic/rtl8168h-2.fw".to_owned(),
        ],
    )]);
    let directory = TreePath::read("/usr/lib/modules/7.3.10").expect("a path");
    let mut builder = Builder::new();
    KernelModules {
        tree: &Tree::System,
        directory: &directory,
        modules: &modules,
        firmware: &firmware,
    }
    .draw(&mut builder)
    .expect("drawn");
    // Each file owned, as its package's list says.
    let kernel = node("component:debian:linux-image-7.3.10_7.3.10-1_amd64");
    builder.node(kernel.clone());
    for module in modules.dependencies().modules() {
        builder.edge(
            kernel.clone(),
            Relation::Contains,
            node(&format!(
                "file:system:/usr/lib/modules/7.3.10/{}",
                module.path
            )),
            reason(Derivation::Listed, ""),
        );
    }
    let composition = builder
        .build()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));

    let file = |path: &str| format!("file:system:/usr/lib/modules/7.3.10/kernel/drivers/{path}");
    assert_eq!(
        edges_of(&composition, &file("net/ethernet/realtek/r8169.ko.zst")),
        BTreeSet::from([
            "wants interface:kmod:realtek [softdep: modules.softdep: pre: realtek]".to_owned(),
            "observes interface:firmware:rtl_nic/rtl8125b-2.fw [firmware: modinfo]".to_owned(),
            "observes interface:firmware:rtl_nic/rtl8168h-2.fw [firmware: modinfo]".to_owned(),
        ]),
        "a soft dependency on a module built in wants no file"
    );
    assert_eq!(
        edges_of(&composition, &file("net/phy/realtek/realtek.ko.zst")),
        BTreeSet::from([
            "requires interface:kmod:phy_package [kernel-dependency: modules.dep]".to_owned()
        ])
    );
    assert_eq!(
        edges_of(&composition, &file("usb/host/uhci-hcd.ko.zst")),
        BTreeSet::from([
            "wants interface:kmod:ehci_pci [softdep: modules.softdep: pre: ehci_pci]".to_owned(),
            "observes interface:kmod:ehci_hcd [weakdep: modules.weakdep: usb-ehci]".to_owned(),
        ])
    );
    // The firmware's interface has no member here: what provides it is the
    // owners' lists' to draw, and nothing is selected by the edge.
    let graph = composition.graph();
    let firmware = graph
        .node(&node("interface:firmware:rtl_nic/rtl8125b-2.fw"))
        .expect("the interface");
    assert_eq!(graph.dependencies(firmware).count(), 0);
}

#[test]
fn the_grammar_admits_a_module_s_firmware_and_weak_dependency_as_observations_alone() {
    // Requirement: decision 0264's grammar, as M15.71 extends it and the
    // coordinator ruled (2026-12-23): a module's firmware and weak
    // dependencies are observed, never required or wanted. Technique:
    // decision table over the relation (requires, wants, observes) for each
    // derivation; oracle: the grammar table's rows.
    for (derivation, to) in [
        (
            Derivation::Firmware,
            "interface:firmware:e100/d101m_ucode.bin",
        ),
        (Derivation::Weakdep, "interface:kmod:leds"),
    ] {
        for (relation, admitted) in [
            (Relation::Requires(Strength::Hard), false),
            (Relation::Requires(Strength::Soft), false),
            (Relation::Observes, true),
        ] {
            let from = node("file:system:/usr/lib/modules/7.3.10/kernel/a.ko.zst");
            let owner = node("component:debian:linux-image-7.3.10_7.3.10-1_amd64");
            let mut builder = Builder::new();
            builder
                .node(owner.clone())
                .node(from.clone())
                .node(node(to))
                .edge(
                    owner,
                    Relation::Contains,
                    from.clone(),
                    reason(Derivation::Listed, ""),
                )
                .edge(from, relation, node(to), reason(derivation, "modinfo"));
            assert_eq!(
                builder.build().is_ok(),
                admitted,
                "{derivation:?} {relation:?}"
            );
        }
    }
    assert_eq!(Derivation::Firmware.word(), "firmware");
    assert_eq!(Derivation::Weakdep.word(), "weakdep");
}

#[test]
fn the_run_closure_with_soft_edges_on_never_reaches_a_firmware_s_package() {
    // Requirement: Q-466's "never selected", held by construction (the
    // coordinator's ruling of 2026-12-23 on the review of M15.71): a
    // module's firmware is an observation, which no closure over the four
    // strengths follows -- so no later walk ships firmware no category
    // selected by forgetting an exclusion. Technique: example-based, with a contrast;
    // oracle: the closure of the run phase (0264 point 5) with soft edges
    // followed, where the soft dependency's package is reached and the
    // firmware's is not.
    let modules = modules();
    let firmware = BTreeMap::from([(Name::new("r8169"), vec!["rtl_nic/rtl8125b-2.fw".to_owned()])]);
    let directory = TreePath::read("/usr/lib/modules/7.3.10").expect("a path");
    let mut builder = Builder::new();
    KernelModules {
        tree: &Tree::System,
        directory: &directory,
        modules: &modules,
        firmware: &firmware,
    }
    .draw(&mut builder)
    .expect("drawn");
    let kernel = node("component:debian:linux-image-7.3.10_7.3.10-1_amd64");
    let realtek = node("component:debian:realtek-phy_1_amd64");
    let blobs = node("component:debian:firmware-realtek_20251021-1_all");
    for (package, interface) in [
        (&realtek, "interface:kmod:realtek"),
        (&blobs, "interface:firmware:rtl_nic/rtl8125b-2.fw"),
    ] {
        builder.node(package.clone()).edge(
            node(interface),
            Relation::HasMember,
            package.clone(),
            reason(Derivation::Contents, ""),
        );
    }
    // Each file owned by the kernel's package, as its list says.
    builder.node(kernel.clone());
    for module in modules.dependencies().modules() {
        builder.edge(
            kernel.clone(),
            Relation::Contains,
            node(&format!(
                "file:system:/usr/lib/modules/7.3.10/{}",
                module.path
            )),
            reason(Derivation::Listed, ""),
        );
    }
    let composition = builder
        .build()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let graph = composition.graph();
    let at = |name: &atomos_composition::Node| graph.node(name).expect("a node");
    let run = graph.closure(
        &[at(&kernel)],
        atomos_graph::Direction::Dependencies,
        |relation| {
            matches!(
                relation,
                Relation::Requires(_) | Relation::HasMember | Relation::Contains
            )
        },
    );
    assert!(run.contains(&at(&realtek)), "a soft dependency is followed");
    assert!(
        !run.contains(&at(&blobs)),
        "the firmware's package is never reached"
    );
    // And no relation a closure could select reaches it but the
    // observation itself.
    let everything = graph.closure(
        &[at(&kernel)],
        atomos_graph::Direction::Dependencies,
        |relation| relation != Relation::Observes,
    );
    assert!(!everything.contains(&at(&blobs)));
}

/// Verifies: REQ-RESOURCE-2. Technique: error guessing -- a module's place
/// the kernel's list names that makes no path of the tree, a control
/// character in it. Oracle: the tree's paths' one spelling, and the
/// refusal naming the place by its role, the place held as a field.
#[test]
fn a_module_whose_place_makes_no_path_of_the_tree_is_not_drawn() {
    let modules = ModuleTree::new(
        dependencies::read("kernel/a\u{1}b.ko:\n").expect("modules.dep"),
        soft::read("").expect("modules.softdep"),
        aliases::read("").expect("modules.alias"),
        builtin::read("").expect("modules.builtin"),
    );
    let directory = TreePath::read("/usr/lib/modules/7.3.10").expect("a path");
    let drawn = KernelModules {
        tree: &Tree::System,
        directory: &directory,
        modules: &modules,
        firmware: &BTreeMap::new(),
    }
    .draw(&mut Builder::new());
    let refusal = drawn.expect_err("refused");
    let said = atomos_error::said(&refusal);
    assert_eq!(
        said,
        "a module's place in the kernel's tree, \"/usr/lib/modules/7.3.10/kernel/a\\u{1}b.ko\", \
         makes no path of the tree: the text is no absolute path in its one spelling: it \
         holds a control character"
    );
    assert!(
        matches!(&refusal, Undrawn::Place { place, .. } if place == "/usr/lib/modules/7.3.10/kernel/a\u{1}b.ko"),
        "{said}"
    );
}

#[test]
fn a_module_the_kernel_would_not_load_by_its_name_is_not_drawn() {
    // Requirement: REQ-RESOURCE-2 -- a module's interface is a validated
    // kernel module's name, never a bare string, here as M15.71 draws it.
    // Technique: boundary value analysis (55 bytes, 56) and partition over
    // the characters (a letter, `+`); oracle: the kernel's MODULE_NAME_LEN
    // and the characters of a module's name.
    let longest = "a".repeat(55);
    for (needed, drawn) in [
        (longest.clone(), true),
        (format!("{longest}a"), false),
        ("a+b".to_owned(), false),
    ] {
        let modules = ModuleTree::new(
            dependencies::read(&format!(
                "kernel/needer.ko: kernel/{needed}.ko\nkernel/{needed}.ko:\n"
            ))
            .expect("modules.dep"),
            soft::read("").expect("modules.softdep"),
            aliases::read("").expect("modules.alias"),
            builtin::read("").expect("modules.builtin"),
        );
        let directory = TreePath::read("/usr/lib/modules/7.3.10").expect("a path");
        let drawn_as = KernelModules {
            tree: &Tree::System,
            directory: &directory,
            modules: &modules,
            firmware: &BTreeMap::new(),
        }
        .draw(&mut Builder::new());
        match drawn_as {
            Ok(()) => assert!(drawn, "{needed}"),
            Err(refusal) => {
                assert!(!drawn, "{needed}");
                let said = atomos_error::said(&refusal);
                let Undrawn::Module { module, cause } = refusal else {
                    panic!("{needed}: {said}");
                };
                assert_eq!(module, needed);
                assert_eq!(cause.what, "kernel module name");
                assert_eq!(
                    said,
                    format!(
                        "the module {needed:?} the kernel's tree names is no kernel module's \
                         name: {}",
                        atomos_error::said(&cause)
                    )
                );
            }
        }
    }
}
