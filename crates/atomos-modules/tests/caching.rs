// SPDX-License-Identifier: Apache-2.0

//! A build that has already been done.
//!
//! The one property everything else serves: **a build that reuses results
//! produces the image a build that did the work would have produced.** A cache
//! that is fast and slightly wrong is worse than no cache, because what it is
//! wrong about is invisible until the machine is running.

mod common;

use std::collections::BTreeSet;
use std::fs;

use atomos_config::schema::Config;
use atomos_engine::plan;
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::material::Generated;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sources::Sources;

/// A cache directory of its own per test.
struct CacheDir(tempfile::TempDir);

impl CacheDir {
    fn new(name: &str) -> Self {
        Self(
            tempfile::Builder::new()
                .prefix(&format!("atomos-caching-{name}-"))
                .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
                .expect("a directory of the test's own"),
        )
    }

    fn path(&self) -> &std::path::Path {
        self.0.path()
    }

    fn cache(&self) -> Cache {
        // Every build here stands on the same stand-in root.
        Cache::at(self.path()).expect("a usable cache")
    }
}

/// One build, against one cache.
fn build_cached(config: &Config, cache: &Cache) -> (Rootfs, run::Report) {
    let registry = atomos_modules::registry().expect("it registers");
    let sources = Sources::new("/nonexistent");
    let aux = plan::gather(config, &registry, &sources, &Generated::unknown())
        .expect("nothing to gather");
    let plan = plan::derive(config, &registry, &aux).expect("a plan");

    let mut image = common::image();
    let report = run::run(
        &plan,
        &registry,
        &mut image,
        &sources,
        &common::sandboxes::Nothing,
        cache,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (image, report)
}

/// The gateway of a project in Berlin, called `name`: the machine every
/// build here builds, the one change it is ever given its name.
fn office_gateway(name: &str) -> Config {
    common::projects::machine(
        &format!(
            "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n  \
             - name: {name}\n    instances: one\n    site: berlin\n"
        ),
        name,
        "users:\n  - name: ada\n    service: false\n",
    )
    .expect("the fixture reads")
}

#[test]
fn a_build_from_the_cache_is_the_build_that_was_not_done() {
    let workspace = CacheDir::new("same");

    let (first, ran) = build_cached(&office_gateway("gw01"), &workspace.cache());
    let (second, reused) = build_cached(&office_gateway("gw01"), &workspace.cache());

    assert!(reused.ran.is_empty(), "{reused:?}");
    assert_eq!(reused.reused, ran.ran, "everything came back, in order");
    assert_eq!(
        first.entries(),
        second.entries(),
        "and the image is the same image, entry for entry"
    );
}

#[test]
fn nothing_is_reused_when_nothing_was_stored() {
    let (_, report) = build_cached(&office_gateway("gw01"), &Cache::none());
    assert_eq!(report.reused, Vec::<String>::new());
    assert_ne!(report.ran, Vec::<String>::new());
    assert!(report.unstored.is_empty(), "there was nowhere to store it");
}

#[test]
fn a_change_costs_the_step_it_changed_and_everything_after_it() {
    // Keys chain, so a step's key covers everything the build did before it.
    // That is what makes a hit safe in the middle of a run, and it is why a
    // change early in a configuration is not free.
    let workspace = CacheDir::new("changed");
    build_cached(&office_gateway("gw01"), &workspace.cache());

    let changed = office_gateway("other");
    let (_, report) = build_cached(&changed, &workspace.cache());

    // The order is the plan's, and the plan is asked rather than assumed: what
    // matters is where the changed step sits, not which step happens to be first.
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&changed, &registry, &plan::Auxiliary::new()).expect("a plan");
    let order: Vec<&str> = plan
        .steps
        .iter()
        .map(|planned| planned.step.summary.as_str())
        .collect();
    let at = order
        .iter()
        .position(|summary| *summary == "Set hostname: other")
        .expect("the changed step is in the plan");

    assert!(
        report.ran.contains(&"Set hostname: other".to_owned()),
        "the step that changed ran: {report:?}"
    );
    for summary in &order[at..] {
        assert!(
            report.ran.iter().any(|ran| ran == summary),
            "{summary} comes after the change, so its key moved and it ran: {report:?}"
        );
    }
    for reused in &report.reused {
        let position = order
            .iter()
            .position(|summary| summary == reused)
            .expect("a planned step");
        assert!(
            position < at,
            "only what comes before the change may be reused: {reused} is after it"
        );
    }
}

#[test]
fn a_second_configuration_reuses_what_the_first_one_did() {
    // Two configurations that begin the same way share the beginning: the
    // steps are the same work under the same keys, so the second build starts
    // where the first one got to. A machine renamed is the common case.
    let workspace = CacheDir::new("shared");
    build_cached(&office_gateway("gw01"), &workspace.cache());

    let renamed = office_gateway("gw02");
    let (_, report) = build_cached(&renamed, &workspace.cache());

    // Every step that runs a program came from the cache: the name is a step
    // that writes files, and every one of those runs after every program
    // (Q-106). What ran again is the name and the cheap steps after it.
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&renamed, &registry, &plan::Auxiliary::new()).expect("a plan");
    for planned in &plan.steps {
        let program = planned.step.write_set() == &atomos_modulekit::effects::Places::Everything;
        let summary = &planned.step.summary;
        assert!(
            !program || report.reused.contains(summary),
            "{summary} runs a program and ran again: {report:?}"
        );
    }
    assert_eq!(
        report.ran.first().map(String::as_str),
        Some("Set hostname: gw02"),
        "and what ran again begins with what changed: {report:?}"
    );
}

#[test]
fn an_entry_that_cannot_be_read_costs_the_step_and_nothing_else() {
    // A crash, a half-deleted cache, a file somebody edited. Every one of them
    // is a miss, because doing the work is always correct.
    let workspace = CacheDir::new("damaged");
    build_cached(&office_gateway("gw01"), &workspace.cache());

    let mut pending = vec![workspace.path().to_path_buf()];
    while let Some(directory) = pending.pop() {
        for child in fs::read_dir(&directory).expect("the cache").flatten() {
            let path = child.path();
            if path.is_dir() {
                pending.push(path);
            } else {
                fs::write(&path, b"not a layer").expect("damage it");
            }
        }
    }

    let (image, report) = build_cached(&office_gateway("gw01"), &workspace.cache());
    assert!(report.reused.is_empty(), "{report:?}");
    assert_eq!(
        image.read("/etc/hostname").map(<[u8]>::to_vec),
        build_cached(&office_gateway("gw01"), &Cache::none())
            .0
            .read("/etc/hostname")
            .map(<[u8]>::to_vec),
        "and the image is what a build with no cache at all produces"
    );
}

#[test]
fn a_cache_that_cannot_be_written_is_said_rather_than_swallowed() {
    // Not a failure -- the image is there -- but not silence either: a build
    // that caches nothing looks exactly like one that is slow for a reason
    // nobody can see (§6a).
    use std::os::unix::fs::PermissionsExt as _;

    let workspace = CacheDir::new("readonly");
    let cache = workspace.cache();
    // The directory the step store is in, rather than the one above it: what
    // has to fail is writing an entry, and the cache has already made its
    // directories by the time a build starts.
    let steps = workspace.path().join("steps");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test closes its own cache folder to provoke a refusal"
    )]
    fs::set_permissions(&steps, fs::Permissions::from_mode(0o500)).expect("close it");

    let (image, report) = build_cached(&office_gateway("gw01"), &cache);
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test opens its own cache folder again for cleanup"
    )]
    fs::set_permissions(&steps, fs::Permissions::from_mode(0o755)).expect("open it again");

    assert!(!report.ran.is_empty(), "the build still happened");
    assert!(image.exists("/etc/hostname"), "and produced an image");
    assert_eq!(
        report.unstored.len(),
        report.ran.len(),
        "and said so for every step it could not keep: {report:?}"
    );
}

/// The crates of the workspace this one depends on: those its manifest's
/// `[dependencies]` name that the workspace's manifest gives a path.
fn workspace_crates_depended_on() -> Vec<(String, String)> {
    let section = |text: &str, header: &str| -> Vec<String> {
        text.split(&format!("\n{header}\n"))
            .nth(1)
            .and_then(|after| after.split("\n[").next())
            .unwrap_or_else(|| panic!("a {header} section"))
            .lines()
            .map(str::to_owned)
            .collect()
    };
    let own = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
        .expect("the crate's manifest");
    let root = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.toml"))
        .expect("the workspace's manifest");
    let places: Vec<(String, String)> = section(&root, "[workspace.dependencies]")
        .into_iter()
        .filter_map(|line| {
            let (name, rest) = line.split_once(" = ")?;
            let path = rest.split("path = \"").nth(1)?.split('"').next()?;
            Some((name.trim().to_owned(), path.to_owned()))
        })
        .collect();
    section(&own, "[dependencies]")
        .into_iter()
        .filter_map(|line| {
            line.split_once(" = ")
                .map(|(name, _)| name.trim().to_owned())
        })
        .filter_map(|name| places.iter().find(|(place, _)| *place == name).cloned())
        .collect()
}

/// What the build script says went into the modules' epochs: every
/// module's `crates` lines and its `pinned` lines, the root's (`_`) among
/// them, each list's names together.
fn foundation_hashed() -> (BTreeSet<String>, BTreeSet<String>) {
    let generated =
        fs::read_to_string(concat!(env!("OUT_DIR"), "/epochs.rs")).expect("the generated epochs");
    let said = |part: &str| -> BTreeSet<String> {
        generated
            .lines()
            .filter_map(|line| line.strip_prefix("// "))
            .filter_map(|comment| comment.split_once(&format!(" {part}: ")))
            .flat_map(|(_, names)| names.split(", "))
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
            .collect()
    };
    (said("crates"), said("pinned"))
}

#[test]
fn every_crate_a_module_can_call_invalidates_its_cached_results() {
    let (crates, pinned) = foundation_hashed();
    let depended = workspace_crates_depended_on();
    assert!(
        depended.iter().any(|(name, _)| name == "atomos-archive"),
        "the manifests read: {depended:?}"
    );
    // Each in the epoch of a module whose code names it, or of the root.
    let missing: Vec<&String> = depended
        .iter()
        .map(|(name, _)| name)
        .filter(|name| !crates.contains(*name))
        .collect();
    assert!(
        missing.is_empty(),
        "{missing:?} can change what a module produces and are not hashed: {crates:?}"
    );
    // Beneath them too: atomos-graph is linked through atomos-modulekit
    // alone; atomos-config's data is hashed with its crate.
    for name in ["atomos-graph", "atomos-config"] {
        assert!(crates.contains(name), "{name}: {crates:?}");
    }
    // A crate from a registry the modules link is pinned at its version; one
    // only the desktop links is not, so that its new version costs the
    // modules' cache nothing.
    assert!(
        pinned.iter().any(|line| line.starts_with("hex ")),
        "{pinned:?}"
    );
    assert!(
        !pinned.iter().any(|line| line.starts_with("gtk4 ")),
        "{pinned:?}"
    );
}
