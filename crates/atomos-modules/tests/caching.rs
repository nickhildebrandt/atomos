// SPDX-License-Identifier: Apache-2.0

//! A build that has already been done.
//!
//! The one property everything else serves: **a build that reuses results
//! produces the image a build that did the work would have produced.** A cache
//! that is fast and slightly wrong is worse than no cache, because what it is
//! wrong about is invisible until the machine is running.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use atomos_config::schema::{Config, Sleep};
use atomos_engine::plan;
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::ModuleId;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sources::Sources;
use atomos_testkit::read_only::ReadOnly;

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
    let (image, _, report) = build_cached_in(config, cache, &common::sandboxes::Nothing);
    (image, report)
}

/// [`build_cached`] in `sandbox`, with the plan it ran.
fn build_cached_in(
    config: &Config,
    cache: &Cache,
    sandbox: &dyn atomos_modulekit::sandbox::Sandbox,
) -> (Rootfs, plan::Plan, run::Report) {
    let registry = atomos_modules::registry().expect("it registers");
    let sources = Sources::new("/nonexistent");
    let asked = common::answers(config, &registry, &Generated::unknown()).expect("its steps");
    let aux = asked
        .gather(&registry, &sources, None)
        .expect("nothing to gather");
    let plan = asked.derive(&registry, &aux).expect("a plan");

    let mut image = common::image();
    let report = run::run(&plan, &registry, &mut image, &sources, sandbox, cache)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (image, plan, report)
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

/// `plan`'s step that hardens the kernel's settings: the hardening
/// module's one step that installs, where it installs anything.
fn hardening_of(plan: &plan::Plan) -> &plan::Planned {
    let [step] = &plan::steps_of(plan, atomos_modules::hardening::ID)
        .into_iter()
        .filter(|planned| planned.step.summary.starts_with("Harden kernel settings"))
        .collect::<Vec<_>>()[..]
    else {
        panic!("one step that hardens the kernel's settings");
    };
    step
}

/// That `second`'s hardening step, alike in its inputs to `first`'s,
/// installs `AppArmor`'s parser, and so does `first`'s: the waiter of the
/// clock synchronised (D-20261230-0038-3) and the status agent (decision
/// 0302), which every machine runs, are enforced, as is atomos's own
/// authority (decision 0297 point 4), so no machine's
/// hardening is without the parser, and a layer `second` takes from the
/// cache `first`'s build filled carries it. Where the step ran in the build
/// `report` says of, it handed dpkg `apparmor`, which no other step
/// installs (`installs`: what dpkg was handed each time the second build
/// asked the sandbox); else it took that layer.
fn hardening_carries_the_parser(
    first: &plan::Plan,
    second: &plan::Plan,
    report: &run::Report,
    installs: &[Vec<String>],
) {
    let (one, other) = (hardening_of(first), hardening_of(second));
    assert_eq!(one.step.inputs, other.step.inputs, "alike");
    assert_eq!(one.step.installs, ["apparmor"]);
    assert_eq!(other.step.installs, ["apparmor"]);
    if report.ran.contains(&other.step.summary) {
        assert!(
            installs
                .iter()
                .any(|call| call.iter().any(|handed| handed == "apparmor")),
            "{installs:?}"
        );
    } else {
        assert!(report.reused.contains(&other.step.summary), "{report:?}");
    }
}

/// Verifies: REQ-MODULE-252. Technique: scenario. Oracle: observation.
///
/// What a step installs is in its key, so that a machine whose hardening
/// installs `AppArmor`'s parser never takes the layer of one whose
/// hardening does not: the example company's file server, refused by its
/// shipping audit in QA's effect run of develop d2e9486d5de, after its
/// laptop filled the cache (stepkeyinstalls). Since the waiter of the clock
/// synchronised (D-20261230-0038-3) and the status agent (decision 0302),
/// which every machine runs, are enforced, and atomos's own authority
/// (decision 0297 point 4), the laptop's hardening installs
/// the parser too, so no layer without it is left to take: the file
/// server's hardening carries the parser, run or taken. What holds the key
/// itself is [`every_two_planned_steps_of_one_own_key_are_one_step`].
/// The audit needs the packages' files, which a build in process has none
/// of: the QEMU test `warmed::the_example_company_is_built_from_a_checkout`
/// holds it.
#[test]
fn a_machine_whose_hardening_installs_the_parser_takes_no_layer_of_one_without() {
    // The order a build of the project ran them in: the laptop, which has
    // no pool, first, then the file server, whose pool's units are enforced
    // beside the status agent. The laptop is taken as one that never
    // sleeps, so that what installs its parser is the status agent and the
    // authority alone, not its way to sleep under an enforced profile
    // (decision 0400).
    let workspace = CacheDir::new("installs");
    let built = |example: &str, never_sleeps: bool| {
        let (mut config, sources) = common::assembled_as_built(example);
        if never_sleeps {
            let sleep = config
                .sleep
                .as_mut()
                .expect("the laptop says whether it sleeps");
            sleep.value = Sleep::Never;
            assert!(!config.holds_the_way_to_sleep(), "{example}");
        }
        let plan = common::planned(example, &config, &sources);
        let registry = atomos_modules::registry().expect("it registers");
        let sandbox = common::sandboxes::Recording::default();
        let report = run::run(
            &plan,
            &registry,
            &mut common::image(),
            &sources,
            &sandbox,
            &workspace.cache(),
        )
        .unwrap_or_else(|error| panic!("{example}: {}", atomos_error::said(&error)));
        (plan, report, sandbox.installs())
    };
    let (laptop, _, _) = built("company/laptop.atomos.yaml", true);
    let (files, report, installs) = built("company/files.atomos.yaml", false);
    hardening_carries_the_parser(&laptop, &files, &report, &installs);
}

/// Verifies: REQ-MODULE-252. Technique: scenario. Oracle: observation.
///
/// The same, on one machine built once without a pool and then with one,
/// into one cache: the way an administrator takes who gives a machine
/// without a pool one (realuse-r23, finding realuse-r23-5, on a desktop).
/// The machine never sleeps, so that without a pool it enforces nothing:
/// one that may sleep holds its way to sleep under an enforced profile
/// (decision 0400) and installs the parser with or without a pool.
#[test]
fn a_machine_given_a_pool_keeps_the_parser_its_hardening_installed_before() {
    let workspace = CacheDir::new("pooled");
    let machine = |pools: &str| {
        common::projects::machine(
            "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n  \
             - name: gw01\n    instances: one\n    site: berlin\n",
            "gw01",
            &format!("users:\n  - name: ada\n    service: false\nsleep: never\n{pools}"),
        )
        .expect("the fixture reads")
    };
    let (_, without, _) = build_cached_in(
        &machine(""),
        &workspace.cache(),
        &common::sandboxes::Nothing,
    );
    let pooled = machine(
        "pools:\n  - name: data\n    disks: 1\n    datasets:\n      - name: srv\n        \
         path: /srv\n",
    );
    let sandbox = common::sandboxes::Recording::default();
    let (_, with, report) = build_cached_in(&pooled, &workspace.cache(), &sandbox);
    hardening_carries_the_parser(&without, &with, &report, &sandbox.installs());
}

/// What of a step its key holds, read from the step's fields rather than
/// from the rendering the key is made of (`Step::canonical`): its module,
/// its inputs, what it reads of the project, the packages it installs and
/// the paths it takes over, each list as a set.
type Keyed<'s> = (
    ModuleId,
    &'s BTreeMap<String, String>,
    BTreeSet<&'s atomos_modulekit::sources::Need>,
    BTreeSet<&'s str>,
    BTreeSet<&'s str>,
);

/// [`Keyed`] of `planned`.
fn keyed(planned: &plan::Planned) -> Keyed<'_> {
    let step = &planned.step;
    (
        planned.module,
        &step.inputs,
        step.needs.iter().collect(),
        step.installs.iter().map(String::as_str).collect(),
        step.takes_over.iter().map(String::as_str).collect(),
    )
}

/// That every two steps of `plans`, each by its name, whose own keys
/// (`Planned::own`) are one, are one step in every field [`Keyed`] names.
fn one_key_is_one_step(plans: &[(String, plan::Plan)]) {
    let mut first: BTreeMap<atomos_engine::keys::Key, (&str, Keyed<'_>)> = BTreeMap::new();
    for (name, plan) in plans {
        for planned in &plan.steps {
            let step = keyed(planned);
            if let Some((earlier, its)) = first.get(&planned.own) {
                assert_eq!(*its, step, "{earlier} and {name}: one key, {}", planned.own);
            } else {
                first.insert(planned.own, (name.as_str(), step));
            }
        }
    }
}

/// Verifies: REQ-MODULE-252. Technique: property. Oracle: relation.
///
/// Two steps that agree as data have one key, and two that differ never
/// the same one (`Step::canonical`), on the plans of every machine of every
/// example, and on two copies of a file alike but for whether they take
/// over what atomos writes there: a field of a step that decides its result
/// and is not in its key gives two such steps one key.
#[test]
fn every_two_planned_steps_of_one_own_key_are_one_step() {
    let mut plans: Vec<(String, plan::Plan)> = common::example_machines()
        .into_iter()
        .map(|example| {
            let plan = common::plan_of(&example);
            (example, plan)
        })
        .collect();
    let workspace = CacheDir::new("taking-over");
    fs::write(workspace.path().join("motd"), b"The office's gateway.\n").expect("a source");
    let sources = Sources::new(workspace.path());
    let registry = atomos_modules::registry().expect("it registers");
    for (named, replaces) in [
        ("a copy", ""),
        ("a copy over", "    replaces_atomos: true\n"),
    ] {
        let config = common::alone(&format!(
            "files:\n  - from: motd\n    to: /etc/motd\n{replaces}"
        ));
        let asked = common::answers(&config, &registry, &Generated::unknown()).expect("its steps");
        let aux = asked.gather(&registry, &sources, None).expect("its source");
        plans.push((
            named.to_owned(),
            asked.derive(&registry, &aux).expect("a plan"),
        ));
    }
    let [.., (_, alone), (_, over)] = &plans[..] else {
        panic!("the two copies' plans");
    };
    let copy = |plan: &plan::Plan| {
        plan::steps_of(plan, atomos_modules::files::ID)
            .into_iter()
            .map(|planned| (planned.step.inputs.clone(), planned.step.takes_over.clone()))
            .collect::<Vec<_>>()
    };
    let ([(inputs, none)], [(also, taken)]) = (&copy(alone)[..], &copy(over)[..]) else {
        panic!("one copy each");
    };
    assert_eq!(inputs, also, "alike but for taking over");
    assert_eq!(*none, Vec::<String>::new());
    assert_eq!(*taken, ["/etc/motd"]);

    one_key_is_one_step(&plans);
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
    let workspace = CacheDir::new("readonly");
    let cache = workspace.cache();
    // Every folder of the step store, rather than the one above it: what has
    // to fail is writing an entry, and the cache has already made its
    // folders by the time a build starts -- one a writer finds writable is
    // one it keeps in.
    let steps = workspace.path().join("steps");
    let read_only = ReadOnly::every_directory_of(&steps).expect("read-only");

    let (image, report) = build_cached(&office_gateway("gw01"), &cache);
    drop(read_only);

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
        pinned.iter().any(|line| line.starts_with("thiserror ")),
        "{pinned:?}"
    );
    assert!(
        !pinned.iter().any(|line| line.starts_with("gtk4 ")),
        "{pinned:?}"
    );
}
