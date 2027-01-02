// SPDX-License-Identifier: Apache-2.0

//! The resolver, over a `Packages` index (decision 0055): which packages a
//! root holds and in which order dpkg installs them, and what installing a
//! name brings -- chosen from whatever the index names, its relationships
//! however tangled: alternatives, versioned constraints, virtual packages,
//! pre-dependencies in a cycle, a name nobody provides.
//!
//! The resolver answers or refuses, never panics, and stops; and it is a
//! function of the index -- asked twice, it answers the same. A seed is an
//! index of a few packages: an essential set with a pre-dependency, a
//! virtual package two provide, and a cycle.
//!
//! Checksums: none.

use atomos_engine::resolve::{self, Held, Universe};
use atomos_modulekit::packages::Variant;

fn exercise(data: &[u8]) {
    let Ok(table) = atomos_engine::index::derived(data) else {
        return;
    };
    let Ok(text) = std::str::from_utf8(&table) else {
        return;
    };
    let Ok(catalogue) = atomos_engine::index::Catalogue::of(
        text,
        "http://archive/debian",
        Some(atomos_engine::index::Component::Main),
    ) else {
        return;
    };
    let universe = Universe::of(&catalogue);
    for variant in [Variant::Essential, Variant::Required] {
        assert_eq!(
            resolve::root(&universe, variant),
            resolve::root(&universe, variant)
        );
    }
    let names: Vec<String> = catalogue
        .packages()
        .map(|((name, _, _), _)| name.to_owned())
        .take(8)
        .collect();
    for name in &names {
        let one = std::slice::from_ref(name);
        let installed = resolve::install(&universe, &Held::default(), one);
        assert_eq!(
            installed,
            resolve::install(&universe, &Held::default(), one)
        );
        if let Ok(batches) = installed {
            let all: Vec<&str> = batches
                .iter()
                .flatten()
                .map(|chosen| chosen.name.as_str())
                .collect();
            let once: std::collections::BTreeSet<&str> = all.iter().copied().collect();
            assert_eq!(once.len(), all.len(), "a package chosen twice: {all:?}");
            assert!(once.contains(name.as_str()), "{name} not among {all:?}");
        }
    }
    let _ = resolve::environment(&universe, Variant::Essential, &names);
    let _ = resolve::environment(&universe, Variant::Required, &names);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
