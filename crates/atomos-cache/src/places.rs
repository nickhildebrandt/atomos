// SPDX-License-Identifier: Apache-2.0

//! The places of a build machine's cache, by name, and the one table a
//! collection of it reads ([`PLACES`]).
//!
//! A [`crate::Store`] knows no place: it is handed a directory. What
//! writes to the cache names its place here -- the engine its steps,
//! downloads, recipes, sources, Debian's packages and test images, the
//! vulnerability scan its feeds -- and `atomos cache` collects them all by
//! the same table, so that a place a writer keeps entries in is never one a
//! collection does not know.

use crate::collection::{Domain, Layout, Place};

/// Where under a cache what steps produced is kept -- and what was read of
/// the indexes, the rescue shell, the compressed blocks and the answers
/// remembered beside it.
pub const STEPS: &str = "steps";

/// Where under a cache every download of a known digest is kept, by it --
/// and every file of every artefact the base's store keeps
/// ([`crate::content`]): one place for bytes under the digest that names
/// them.
pub const BLOBS: &str = crate::content::BLOBS;

/// Where under a cache every artefact's manifest is kept
/// ([`crate::content`]).
pub const MANIFESTS: &str = crate::content::MANIFESTS;

/// Where under a cache the output index is kept: what every action made,
/// recorded once ([`crate::content::outputs`]).
pub const OUTPUTS: &str = crate::content::OUTPUTS;

/// Where under a cache what recipes built is kept (`atomos_engine::facility`).
pub const RECIPES: &str = "recipes";

/// Where under a cache the pinned sources of the recipes are kept, by their
/// SHA-256 (roadmap M24.2): retained, not cached. A collection keeps it
/// whole, whatever reaches it and under any cap, and only `atomos cache
/// clean` empties it, deliberately (Q-307): a build needs no project's
/// server again for a source once it is here. It is what a release's
/// corresponding source is published from, and what a build rebuilds from
/// when the project has taken the release down
/// (`docs/build/recipes.md`, "The source store").
pub const SOURCES: &str = "sources";

/// Where under a build machine's cache the vulnerability scan keeps its
/// feeds (`atomos scan`, decision 0075): beside the build's results,
/// collected with them.
pub const SCAN: &str = "scan";

/// Where under a cache Debian's packages are kept (`atomos_engine::pool`).
pub const POOL: &str = "packages/pool";

/// What a pool's file ends with, and the only files of it that count towards
/// the cache's ceiling (Q-213).
pub const POOL_ENDING: &str = ".deb";

/// Where under a cache the images `atomos test` boots are kept, made from
/// the images that ship (`atomos_test_image::tested`).
pub const TESTS: &str = "tests";

/// What the test images are named with at the end: each is kept sealed,
/// its hash in front (`atomos_engine::store::sealed_test_image`), and is no
/// EFI file as it is.
pub const TESTS_ENDING: &str = ".sealed";

/// Every place of a cache a collection keeps in bounds: the steps' results,
/// the blobs, the recipes, the scan's feeds, Debian's packages and the test
/// images, the base's manifests and output index -- whichever command wrote
/// them -- and the recipes' sources, which it keeps whole ([`SOURCES`]).
pub const PLACES: [Place; 9] = [
    Place {
        name: STEPS,
        layout: Layout::Store,
        retained: false,
    },
    Place {
        name: BLOBS,
        layout: Layout::Store,
        retained: false,
    },
    Place {
        name: RECIPES,
        layout: Layout::Store,
        retained: false,
    },
    Place {
        name: SCAN,
        layout: Layout::Store,
        retained: false,
    },
    Place {
        name: POOL,
        layout: Layout::Files {
            ending: POOL_ENDING,
        },
        retained: false,
    },
    Place {
        name: TESTS,
        layout: Layout::Files {
            ending: TESTS_ENDING,
        },
        retained: false,
    },
    Place {
        name: SOURCES,
        layout: Layout::Store,
        retained: true,
    },
    Place {
        name: MANIFESTS,
        layout: Layout::Store,
        retained: false,
    },
    Place {
        name: OUTPUTS,
        layout: Layout::Store,
        retained: false,
    },
];

/// The cache at `root`, as a collection keeps it in bounds.
#[must_use]
pub fn domain(root: &std::path::Path) -> Domain {
    Domain::new(root, &PLACES)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::PathBuf;
    use std::time::SystemTime;

    use super::{PLACES, domain};
    use crate::Store;
    use crate::collection::{GRACE, Layout, Policy};

    #[test]
    fn a_collection_finds_an_entry_in_every_place_of_the_one_table() {
        let names: BTreeSet<&str> = PLACES.iter().map(|place| place.name).collect();
        assert_eq!(names.len(), PLACES.len(), "each name once: {PLACES:?}");
        let temporary = tempfile::Builder::new()
            .prefix("atomos-places-")
            .tempdir()
            .expect("a directory of the test's own");
        let root = temporary.path();
        // Unused for longer than the grace: what nothing reaches is taken.
        let long_ago = SystemTime::now() - GRACE - GRACE;
        for place in PLACES {
            let directory = root.join(place.name);
            let path: PathBuf = match place.layout {
                Layout::Store => {
                    let key = "ab".repeat(32);
                    Store::open(&directory)
                        .expect("a store")
                        .put(&key, place.name.as_bytes())
                        .expect("kept");
                    directory.join(&key[..2]).join(&key[2..])
                }
                Layout::Files { ending } => {
                    std::fs::create_dir_all(&directory).expect("a place");
                    let path = directory.join(format!("{}{ending}", "cd".repeat(32)));
                    std::fs::write(&path, place.name).expect("written");
                    path
                }
            };
            std::fs::File::options()
                .write(true)
                .open(&path)
                .and_then(|file| file.set_modified(long_ago))
                .expect("aged");
        }

        let cache = domain(root);
        assert_eq!(cache.places(), PLACES);
        // Each place's one entry found where the table puts it: kept where
        // the place is retained, taken by the next collection elsewhere.
        let found: Vec<(&str, u64, u64)> = cache
            .survey(&Policy::reached(None))
            .places
            .iter()
            .map(|(name, standing)| (*name, standing.kept.entries, standing.unreached.entries))
            .collect();
        let placed: Vec<(&str, u64, u64)> = PLACES
            .iter()
            .map(|place| {
                (
                    place.name,
                    u64::from(place.retained),
                    u64::from(!place.retained),
                )
            })
            .collect();
        assert_eq!(found, placed);
        let collected = cache.collect(&Policy::reached(None)).expect("collected");
        assert_eq!(
            (collected.unreached.entries, collected.retained.entries),
            (8, 1),
            "{collected:?}"
        );
    }
}
