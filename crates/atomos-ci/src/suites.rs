// SPDX-License-Identifier: Apache-2.0

//! Every test of the workspace in the stages that run it: the test targets
//! as Cargo declares them, each in the suite its features give it, and the
//! stages of each suite (CONTRIBUTING §10, "Every test target is run").
//!
//! A test nobody runs proves nothing, and the requirement it is traced to
//! counts as verified wrongly: three targets of `atomos-modules` that need
//! the network were named by no stage, and two of them had been red unseen
//! (2026-12-23). So no stage names a target of its own: each suite's
//! targets are read from `cargo metadata` -- every target, its kind and its
//! `required-features` -- and from the one other place §5d rule 33 lets a
//! test target be gated, the `#![cfg(feature = "...")]` at the head of its
//! file ([`atomos_conformance::target_gates`]). A target is in the suite its
//! gates give it ([`Suite::of`]), and the stages of the shell script ask
//! the driver for the targets of their suite (`cargo xtask __suites <suite>`):
//! a target added is run where its suite runs, without a word written
//! anywhere else.
//!
//! The contract stage holds the rest ([`run`]): every target and every
//! feature of rule 33 a crate declares is in a suite, and so in the stages
//! of its tiers; a gate no rule names, a bench or an example (which no stage
//! runs), a test target Cargo passes over (`test = false`), or a feature of
//! rule 33 that gates no target -- so that a test behind it sits where no
//! stage that turns it on looks -- is a finding.
//!
//! A feature of the product gates no test target, but it may gate test
//! functions within one: `atomos-archive-read`'s `harness`, a module of the
//! library under `#[cfg(feature = "harness")]`, holds tests of its own (as
//! `atomos-wayland`'s `harness` held 17 tests no stage compiled,
//! archreview-r29 R29-9, r49 R49-8, before it became the crate
//! `atomos-wayland-harness`). Which of a crate's features compile test
//! functions of its `src/` is read from its module graph
//! ([`atomos_conformance::target_gates::within_targets`]), and each such set
//! of features is a unit of the suite [`Suite::FeatureGated`], whose stages
//! build the crate's library and programs with it (CONTRIBUTING §10, "A
//! feature that gates tests runs them in a named stage").
//!
//! The measurements' stage runs of each target it is given the module
//! [`MEASURED`] alone, and refuses a target whose listing of it is empty:
//! a module renamed or moved fails rather than leave it nothing to run. So
//! it is given, of the test targets a crate's measurements turn on, the
//! targets that hold the module at the top of their module graph under the
//! features those turn on ([`atomos_conformance::target_gates::holding`]);
//! a crate whose measurements turn on none such is a finding. A target the
//! feature turns on for another reason -- `atomos-cli`'s `variants_booted`,
//! behind `qemu` -- is not the measurements' (2026-12-29: named, it made the
//! release tier's stage red).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::Path;

use atomos_conformance::Tree;
use atomos_conformance::target_gates::Gated;

use crate::deps::metadata::{self, Metadata};
use crate::model::{Stage, Tier};
use crate::process::Program;
use crate::run::Outcome;

/// The feature of the tests that fetch from Debian's archive, a registry or
/// a publisher (§5d rule 33).
pub const NETWORK: &str = "network";

/// The feature of the acceptance tests, which boot machines.
pub const QEMU: &str = "qemu";

/// The feature of the tests that need a KMS device of their own.
pub const KMS: &str = "kms";

/// The feature of the measurements that ask services outside the host.
pub const REAL_WORLD: &str = "real-world";

/// The module of a test target that holds the measurements: the stage asks
/// a target's program for its tests, and those
/// [`crate::listing::NAMED`] names beside them
/// (`__gating --measurements --package <crate> --test <target>`).
pub const MEASURED: &str = "real_world";

/// The features §5d rule 33 names a test's needs by: every other feature
/// of a crate is the product's, and gates no test target -- where it
/// compiles test functions within one, they are [`Suite::FeatureGated`]'s.
pub const GATES: [&str; 4] = [KMS, NETWORK, QEMU, REAL_WORLD];

/// The sets of features under which test functions of a crate's `src/` are
/// compiled, each with where they lie -- a file that holds one, and the
/// roots of the targets that compile them -- by the crate's directory from
/// the repository's root
/// ([`atomos_conformance::target_gates::within_targets`]).
pub type Within = BTreeMap<String, BTreeMap<BTreeSet<String>, Gated>>;

/// A suite: the tests a set of stages runs alike.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Suite {
    /// The tests no feature gates: L1-L2, as `cargo test --workspace --lib
    /// --bins --tests` runs them.
    Ordinary,
    /// The tests behind `network`: those of the crates a block changed in
    /// stage 2, all of them in stage 3.
    Network,
    /// The acceptance tests, behind `qemu` (and `network` where they fetch
    /// what they boot).
    Acceptance,
    /// The measurements behind `real-world`, recorded and never failing.
    Measurements,
    /// The tests behind `kms`, which only a guest with a vkms card runs: by
    /// hand, as decision 0157 records, until roadmap M22.31 makes them a
    /// gate.
    ByHand,
    /// A library's documentation's examples, which rustdoc runs.
    Documentation,
    /// A fuzz target, built and run over its committed corpus.
    Corpus,
    /// The test functions a feature of the product compiles within a
    /// crate's library or programs: `cargo test -p <crate> --features
    /// <features> --lib --bins`, beside the ordinary tests.
    FeatureGated,
    /// A crate's loom models, which only a build with `--cfg loom` compiles
    /// (CONTRIBUTING §7a rule 13): the library tests of the crates
    /// [`crate::plan::LOOM_CRATES`] names, by the `loom` jobs.
    Interleavings,
}

/// The suites the stages of the shell script ask the driver for.
pub const LISTED: [Suite; 4] = [
    Suite::Network,
    Suite::Acceptance,
    Suite::Measurements,
    Suite::FeatureGated,
];

// The suites the stages of the shell script name to the driver
// (`cargo xtask __suites <SUITE>`), by the tree's words, each `Suite::word`
// of [`LISTED`] in its order, which a test holds.
impl atomos_arguments::Choice for Suite {
    const NAMES: &'static [&'static [&'static str]] = &atomos_task_grammar::suites::LISTED_CHOICES;
    const VALUES: &'static [Self] = &LISTED;
}

impl Suite {
    /// The suite of a target gated on `gates`, the features §5d rule 33
    /// names; none for a set no rule gives a suite.
    #[must_use]
    pub fn of(gates: &BTreeSet<String>) -> Option<Self> {
        let named: Vec<&str> = gates.iter().map(String::as_str).collect();
        match named.as_slice() {
            [] => Some(Self::Ordinary),
            [NETWORK] => Some(Self::Network),
            [QEMU] | [NETWORK, QEMU] => Some(Self::Acceptance),
            [REAL_WORLD] | [QEMU, REAL_WORLD] | [NETWORK, QEMU, REAL_WORLD] => {
                Some(Self::Measurements)
            }
            [KMS] => Some(Self::ByHand),
            _ => None,
        }
    }

    /// The stages that run the suite, each with its tier: none for the
    /// tests run by hand.
    #[must_use]
    pub fn runs(self) -> &'static [(Tier, Stage)] {
        match self {
            Self::Ordinary => &[
                (Tier::Feature, Stage::Affected),
                (Tier::Feature, Stage::Coverage),
                (Tier::Release, Stage::Mechanism),
                (Tier::Release, Stage::Coverage),
                (Tier::Release, Stage::Flakes),
            ],
            // The tests a feature turns on run beside the ordinary ones of
            // the crates a block changed, and of every crate in stage 3; the
            // loom models beside them, every crate's in both.
            Self::Network | Self::Interleavings => &[
                (Tier::Feature, Stage::Affected),
                (Tier::Release, Stage::Mechanism),
            ],
            // And the product's features' lines are measured as every
            // other line is (§7): coverage builds each unit with them.
            Self::FeatureGated => &[
                (Tier::Feature, Stage::Affected),
                (Tier::Feature, Stage::Coverage),
                (Tier::Release, Stage::Mechanism),
                (Tier::Release, Stage::Coverage),
            ],
            Self::Acceptance => &[(Tier::Release, Stage::Effect)],
            Self::Measurements => &[(Tier::Release, Stage::Measurements)],
            Self::ByHand => &[],
            Self::Documentation => &[
                (Tier::Feature, Stage::Docbuild),
                (Tier::Release, Stage::Docbuild),
            ],
            Self::Corpus => &[
                (Tier::Feature, Stage::Replay),
                (Tier::Release, Stage::Replay),
            ],
        }
    }

    /// The word the suite is written with, on the command line and in the
    /// listing.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Ordinary => "ordinary",
            Self::Network => "network",
            Self::Acceptance => "effect",
            Self::Measurements => "measurements",
            Self::ByHand => "by-hand",
            Self::Documentation => "documentation",
            Self::Corpus => "corpus",
            Self::FeatureGated => "feature-gated",
            Self::Interleavings => "loom",
        }
    }

    /// Why a suite of no stage runs by hand, from the decision that says so.
    #[must_use]
    pub fn by_hand(self) -> Option<&'static str> {
        (self == Self::ByHand).then_some(
            "decision 0157: on a vkms card, in a guest of Debian's own kernel, until roadmap \
             M22.31 makes them a gate",
        )
    }
}

/// What Cargo builds of a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// A library, its unit tests and its documentation's examples.
    Library,
    /// A program, its unit tests.
    Program,
    /// A file of `tests/`.
    Test,
    /// A file of `benches/`.
    Bench,
    /// A file of `examples/`.
    Example,
}

impl Kind {
    /// The kind of `kinds`, as Cargo says them; none for a build script.
    fn of(kinds: &[String]) -> Option<Self> {
        kinds.iter().find_map(|kind| match kind.as_str() {
            "lib" | "rlib" | "dylib" | "cdylib" | "staticlib" | "proc-macro" => Some(Self::Library),
            "bin" => Some(Self::Program),
            "test" => Some(Self::Test),
            "bench" => Some(Self::Bench),
            "example" => Some(Self::Example),
            _ => None,
        })
    }
}

/// A unit the stages run: a target of a crate, the tests a feature of
/// rule 33 adds within a crate's targets, a library's documentation, or a
/// fuzz target.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Unit {
    /// The crate.
    pub package: String,
    /// The target, or the feature, by name.
    pub name: String,
    /// What it is: `test`, `lib`, `bin`, `feature`, `doc`, `fuzz`.
    pub what: &'static str,
    /// The features of rule 33 it is built with.
    pub gates: BTreeSet<String>,
    /// Its suite.
    pub suite: Suite,
}

/// The workspace's tests, read.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Inventory {
    /// Every unit, in the order of its crate, its name and what it is.
    pub units: Vec<Unit>,
    /// What is in no suite, or that no stage reaches, each said with what
    /// to do.
    pub findings: Vec<String>,
    /// What the measurements' stage runs of each crate that has them, by
    /// the crate.
    pub measured: BTreeMap<String, Measured>,
    /// The root file of each test target, from the repository's root, by
    /// its crate and its name.
    pub roots: BTreeMap<(String, String), String>,
}

/// What the measurements' stage runs of a crate: the test targets that
/// hold [`MEASURED`], built with the features its units of the suite are
/// turned on by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Measured {
    /// The features: a feature of rule 33 by its name, a target by its
    /// gates.
    pub features: BTreeSet<String>,
    /// The targets, by name.
    pub targets: BTreeSet<String>,
}

/// The source of a file, from the repository's root, where it has one.
pub type Source<'a> = &'a dyn Fn(&str) -> Option<Vec<u8>>;

/// The sets of features under which the test target whose root is the
/// file at a path from the repository's root holds [`MEASURED`] at the top
/// of its module graph; none where it does not
/// ([`atomos_conformance::target_gates::holding`]).
pub type Measuring<'a> = &'a dyn Fn(&str) -> BTreeSet<BTreeSet<String>>;

impl Inventory {
    /// The units of the workspace `workspace` and of the fuzz targets'
    /// project `fuzz`, both as Cargo said them, with the repository at
    /// `root`, each test target's file read from `source`, the test
    /// functions features compile within the targets `within`, and where
    /// a test target holds [`MEASURED`] said by `measuring`.
    #[must_use]
    pub fn read(
        workspace: &Metadata,
        fuzz: &Metadata,
        root: &Path,
        source: Source<'_>,
        within: &Within,
        measuring: Measuring<'_>,
    ) -> Self {
        let mut inventory = Self::default();
        for package in &workspace.packages {
            if workspace.is_member(&package.id) {
                inventory.crate_of(package, root, source, measuring);
                let directory = relative(
                    root,
                    package
                        .manifest_path
                        .strip_suffix("/Cargo.toml")
                        .unwrap_or(&package.manifest_path),
                );
                if let Some(sets) = within.get(&directory) {
                    inventory.within_of(package, root, sets);
                }
            }
        }
        for package in &fuzz.packages {
            if !fuzz.is_member(&package.id) {
                continue;
            }
            for target in &package.targets {
                if Kind::of(&target.kind) == Some(Kind::Program) {
                    inventory.units.push(Unit {
                        package: package.name.clone(),
                        name: target.name.clone(),
                        what: "fuzz",
                        gates: BTreeSet::new(),
                        suite: Suite::Corpus,
                    });
                }
            }
        }
        inventory.units.sort();
        inventory
    }

    /// The units of the member `package`, where a test target holds
    /// [`MEASURED`] said by `measuring`.
    fn crate_of(
        &mut self,
        package: &metadata::Package,
        root: &Path,
        source: Source<'_>,
        measuring: Measuring<'_>,
    ) {
        self.models_of(package);
        let mut gating = BTreeSet::new();
        // Each test target gated on something: its name, its gates and its
        // root.
        let mut tests: Vec<(String, BTreeSet<String>, String)> = Vec::new();
        for target in &package.targets {
            let Some(kind) = Kind::of(&target.kind) else {
                continue;
            };
            let place = relative(root, &target.src_path);
            let said = format!("{}/{} ({place})", package.name, target.name);
            match kind {
                Kind::Bench | Kind::Example => {
                    self.findings.push(format!(
                        "{said} is a {} target, which no stage runs: make it a test target, or \
                         remove it",
                        kind_word(kind)
                    ));
                    continue;
                }
                Kind::Test if !target.test => {
                    self.findings.push(format!(
                        "{said} is a test target with `test = false`, which cargo test passes \
                         over and so no stage runs: take the line out of its [[test]]"
                    ));
                    continue;
                }
                _ => {}
            }
            if kind == Kind::Library && target.doctest {
                self.units.push(Unit {
                    package: package.name.clone(),
                    name: target.name.clone(),
                    what: "doc",
                    gates: BTreeSet::new(),
                    suite: Suite::Documentation,
                });
            }
            if !target.test {
                continue;
            }
            if kind == Kind::Test {
                self.roots
                    .insert((package.name.clone(), target.name.clone()), place.clone());
            }
            let mut gates: BTreeSet<String> = target.required_features.iter().cloned().collect();
            if kind == Kind::Test {
                match source(&place)
                    .map(|bytes| atomos_conformance::target_gates::of_file(&place, &bytes))
                {
                    Some(Ok(head)) => gates.extend(head),
                    Some(Err(finding)) => {
                        self.findings.push(format!("{said}: {}", finding.message));
                        continue;
                    }
                    None => {
                        self.findings
                            .push(format!("{said}: its file could not be read (the contract stage reads the index: a new file is staged first)"));
                        continue;
                    }
                }
            }
            gating.extend(gates.iter().cloned());
            if kind == Kind::Test && !gates.is_empty() {
                tests.push((target.name.clone(), gates.clone(), place));
            }
            self.place(&package.name, &target.name, kind_word(kind), gates, &said);
        }
        // A feature of rule 33 the crate declares that gates none of its
        // targets adds tests within them, or nothing.
        for feature in package.features.keys() {
            if !GATES.contains(&feature.as_str()) || gating.contains(feature) {
                continue;
            }
            let said = format!("{}, feature {feature}", package.name);
            match feature.as_str() {
                KMS | REAL_WORLD => {
                    let gates: BTreeSet<String> = closure(&package.features, feature)
                        .into_iter()
                        .filter(|gate| GATES.contains(&gate.as_str()))
                        .collect();
                    self.place(&package.name, feature, "feature", gates, &said);
                }
                _ => self.findings.push(format!(
                    "{said} gates none of its targets, so the tests behind it sit where no \
                     stage that turns it on looks: give them a test target of their own, \
                     gated by `required-features` or `#![cfg(feature = \"{feature}\")]` at its \
                     head (\u{a7}5d rule 33)"
                )),
            }
        }
        self.measured_of(package, &tests, measuring);
    }

    /// What the measurements' stage runs of `package`, whose test targets
    /// gated on something are `tests` (each its name, its gates and its
    /// root): the features its units of the measurements are turned on by,
    /// and of the targets those turn on -- gated on no more than one of the
    /// units is -- those whose module graph holds [`MEASURED`] under the
    /// features they turn on (`measuring`, asked of those targets alone); a
    /// finding where that is none, whose stage would otherwise run nothing
    /// of the crate without a word.
    fn measured_of(
        &mut self,
        package: &metadata::Package,
        tests: &[(String, BTreeSet<String>, String)],
        measuring: Measuring<'_>,
    ) {
        let units: Vec<&Unit> = self
            .units
            .iter()
            .filter(|unit| unit.package == package.name && unit.suite == Suite::Measurements)
            .collect();
        if units.is_empty() {
            return;
        }
        let mut features = BTreeSet::new();
        for unit in &units {
            if unit.what == "feature" {
                features.insert(unit.name.clone());
            } else {
                features.extend(unit.gates.iter().cloned());
            }
        }
        let on: BTreeSet<String> = features
            .iter()
            .flat_map(|feature| closure(&package.features, feature))
            .collect();
        let targets: BTreeSet<String> = tests
            .iter()
            .filter(|(_, gates, root)| {
                units.iter().any(|unit| gates.is_subset(&unit.gates))
                    && measuring(root.as_str())
                        .iter()
                        .any(|needs| needs.is_subset(&on))
            })
            .map(|(name, _, _)| name.clone())
            .collect();
        if targets.is_empty() {
            let named: Vec<&str> = features.iter().map(String::as_str).collect();
            self.findings.push(format!(
                "{}, feature {} turns on none of its test targets that hold the module \
                 {MEASURED}, so the measurements stage measures nothing of it: gate a target on \
                 no more than the feature turns on, and declare the module {MEASURED} at the top \
                 of its root under no feature it does not turn on (\u{a7}5d rule 33)",
                package.name,
                named.join(",")
            ));
            return;
        }
        self.measured
            .insert(package.name.clone(), Measured { features, targets });
    }

    /// The unit of the member `package`'s loom models, where it takes loom
    /// to write them with, and a finding where it takes loom any other
    /// way, which would build it without them.
    fn models_of(&mut self, package: &metadata::Package) {
        for declaration in &package.dependencies {
            if declaration.name == "loom" && !models_with_loom(declaration) {
                self.findings.push(format!(
                    "{} takes `loom` otherwise than as a development dependency under \
                     `cfg(loom)`, the one way decision 0435 lets a crate take it: move it to \
                     [target.'cfg(loom)'.dev-dependencies]",
                    package.name
                ));
            }
        }
        if package.dependencies.iter().any(models_with_loom) {
            self.units.push(Unit {
                package: package.name.clone(),
                name: MODELS.to_owned(),
                what: "loom",
                gates: BTreeSet::new(),
                suite: Suite::Interleavings,
            });
        }
    }

    /// The crates the loom jobs run, `modelled` ([`crate::plan::LOOM_CRATES`]),
    /// held to the crates whose loom models it read: one that holds models
    /// the jobs do not run is a finding. A crate the jobs name that holds
    /// none is cargo's to refuse where it is no crate of the workspace, and
    /// fails the jobs themselves where it is one ([`crate::loom`]).
    pub fn held_to(&mut self, modelled: &[&str]) {
        let unrun: Vec<String> = self
            .units
            .iter()
            .filter(|unit| {
                unit.suite == Suite::Interleavings && !modelled.contains(&unit.package.as_str())
            })
            .map(|unit| {
                format!(
                    "{} holds loom models -- it takes `loom` as a development dependency under \
                     `cfg(loom)` -- that no stage runs: name it in atomos-ci's \
                     plan::LOOM_CRATES (CONTRIBUTING \u{a7}7a rule 13)",
                    unit.package
                )
            })
            .collect();
        self.findings.extend(unrun);
    }

    /// The units of the test functions of `package`'s library and programs
    /// that features compile, `sets` each set of features with where its
    /// tests lie: a set of the product's features is a unit of
    /// [`Suite::FeatureGated`], and a finding where a target that compiles
    /// such tests is one cargo test is told not to build; one of rule 33's
    /// that a stage with no test target to name runs -- by hand -- is placed
    /// as that feature's unit; any other is a finding, the measurements'
    /// among them, whose stage runs the test targets it names alone. Tests
    /// in a file no target's module graph holds are compiled by none.
    fn within_of(
        &mut self,
        package: &metadata::Package,
        root: &Path,
        sets: &BTreeMap<BTreeSet<String>, Gated>,
    ) {
        for (gates, gated) in sets {
            let name: Vec<&str> = gates.iter().map(String::as_str).collect();
            let name = name.join(",");
            let said = format!(
                "{}, its tests in {} behind {name}",
                package.name, gated.file
            );
            let compiling: Vec<&metadata::Target> = package
                .targets
                .iter()
                .filter(|target| {
                    matches!(Kind::of(&target.kind), Some(Kind::Library | Kind::Program))
                        && gated.roots.contains(&relative(root, &target.src_path))
                })
                .collect();
            if compiling.is_empty() {
                continue;
            }
            if let Some(untested) = compiling.iter().find(|target| !target.test) {
                self.findings.push(format!(
                    "{said} sit in {}/{} ({}), which cargo test is told not to build \
                     (`test = false`), so no stage runs them: take the line out of its [lib] or \
                     [[bin]], or move the tests to a test target",
                    package.name,
                    untested.name,
                    relative(root, &untested.src_path)
                ));
                continue;
            }
            let ruled = gates
                .iter()
                .filter(|gate| GATES.contains(&gate.as_str()))
                .count();
            if ruled == 0 {
                self.units.push(Unit {
                    package: package.name.clone(),
                    name,
                    what: "feature",
                    gates: gates.clone(),
                    suite: Suite::FeatureGated,
                });
                continue;
            }
            if Suite::of(gates) == Some(Suite::ByHand) {
                // The feature's unit, where the crate's own feature has not
                // placed it already: the tests are run by hand, the target
                // with them.
                let placed = self.units.iter().any(|unit| {
                    unit.package == package.name && unit.what == "feature" && unit.gates == *gates
                });
                if !placed {
                    self.place(&package.name, &name, "feature", gates.clone(), &said);
                }
                continue;
            }
            self.findings.push(format!(
                "{said} are run by no stage: a stage that turns on a feature of \u{a7}5d rule \
                 33 runs the test targets it names, and the product's features are turned on \
                 alone, never beside one of rule 33's; give them a test target gated at its \
                 head (\u{a7}5d rule 33), or gate them on the product's features alone \
                 (\u{a7}10, a feature that gates tests runs them in a named stage)"
            ));
        }
    }

    /// The unit `name` of `package`, gated on `gates`, put in its suite, or
    /// a finding where no rule gives it one.
    fn place(
        &mut self,
        package: &str,
        name: &str,
        what: &'static str,
        gates: BTreeSet<String>,
        said: &str,
    ) {
        if let Some(suite) = Suite::of(&gates) {
            self.units.push(Unit {
                package: package.to_owned(),
                name: name.to_owned(),
                what,
                gates,
                suite,
            });
        } else {
            let named: Vec<&str> = gates.iter().map(String::as_str).collect();
            self.findings.push(format!(
                "{said} is gated on {}, which no suite runs: \u{a7}5d rule 33 names network, \
                 qemu (with network), kms and real-world, each run by its stages; gate it on \
                 one of them, or name the new need in the rule and its stages first",
                named.join(" and ")
            ));
        }
    }

    /// The lines a stage of the shell script reads for `suite`, of the
    /// crates `crates` or of every crate where none is named: a crate's
    /// targets of the suite, `<crate>\t<features>\t<target>...`, the
    /// features comma-separated -- one line a crate for the network's
    /// suite, whose targets are built and run together, and for the
    /// measurements, the targets that hold [`MEASURED`] of those their
    /// features turn on; one a target for the acceptance tests, each run
    /// alone (Q-188); and one a set of features for the feature-gated
    /// tests, `<crate>\t<features>` and what of the crate holds them
    /// (`--lib`, `--bins`).
    #[must_use]
    pub fn listed(&self, suite: Suite, crates: &[String]) -> Vec<String> {
        let asked = |package: &String| crates.is_empty() || crates.contains(package);
        if suite == Suite::Measurements {
            return self
                .measured
                .iter()
                .filter(|(package, _)| asked(package))
                .map(|(package, measured)| {
                    let features: Vec<&str> =
                        measured.features.iter().map(String::as_str).collect();
                    let targets: Vec<&str> = measured.targets.iter().map(String::as_str).collect();
                    format!("{package}\t{}\t{}", features.join(","), targets.join("\t"))
                })
                .collect();
        }
        let mut by_crate: BTreeMap<&str, (BTreeSet<&str>, BTreeSet<&str>)> = BTreeMap::new();
        let mut lines = Vec::new();
        for unit in &self.units {
            if unit.suite != suite || !asked(&unit.package) {
                continue;
            }
            match suite {
                Suite::Network => {
                    let entry = by_crate.entry(&unit.package).or_default();
                    entry.0.extend(unit.gates.iter().map(String::as_str));
                    entry.1.insert(&unit.name);
                }
                Suite::FeatureGated => lines.push(format!(
                    "{}\t{}\t{}",
                    unit.package,
                    unit.name,
                    self.built(&unit.package).join("\t")
                )),
                _ => lines.push(format!(
                    "{}\t{}\t{}",
                    unit.package,
                    unit.gates
                        .iter()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .join(","),
                    unit.name
                )),
            }
        }
        for (package, (features, targets)) in by_crate {
            let features: Vec<&str> = features.into_iter().collect();
            let targets: Vec<&str> = targets.into_iter().collect();
            lines.push(format!(
                "{package}\t{}\t{}",
                features.join(","),
                targets.join("\t")
            ));
        }
        lines
    }

    /// What of `package` holds its test functions, as `cargo test` selects
    /// it: `--lib` where it has a library, `--bins` where it has programs.
    fn built(&self, package: &str) -> Vec<&'static str> {
        let has = |what: &str| {
            self.units
                .iter()
                .any(|unit| unit.package == package && unit.what == what)
        };
        [("lib", "--lib"), ("bin", "--bins")]
            .into_iter()
            .filter(|(what, _)| has(what))
            .map(|(_, selection)| selection)
            .collect()
    }

    /// The table a person reads: every unit, its suite and the stages that
    /// run it, each in its tier -- or why none does.
    #[must_use]
    pub fn table(&self) -> Vec<String> {
        self.units
            .iter()
            .map(|unit| {
                let runs: Vec<String> = unit
                    .suite
                    .runs()
                    .iter()
                    .map(|(tier, stage)| format!("{}/{stage}", tier.word()))
                    .collect();
                let gates: Vec<&str> = unit.gates.iter().map(String::as_str).collect();
                format!(
                    "{}\t{}\t{}\t{}\t{}\t{}",
                    unit.package,
                    unit.what,
                    unit.name,
                    if gates.is_empty() {
                        "-".to_owned()
                    } else {
                        gates.join(",")
                    },
                    unit.suite.word(),
                    unit.suite
                        .by_hand()
                        .map_or_else(|| runs.join(" "), str::to_owned)
                )
            })
            .collect()
    }
}

/// The name a crate's loom models are a unit by: the module each crate's
/// models are written in, which the `loom` jobs run alone.
pub const MODELS: &str = "interleavings";

/// Whether `declaration` is of loom, the model checker of interleavings, as
/// a crate takes it to write its models with: a development dependency
/// under `cfg(loom)` (CONTRIBUTING §7a rule 13).
fn models_with_loom(declaration: &metadata::Declaration) -> bool {
    declaration.name == "loom"
        && declaration.kind.as_deref() == Some("dev")
        && declaration.target.as_deref() == Some("cfg(loom)")
}

/// The word a unit's kind is written with.
fn kind_word(kind: Kind) -> &'static str {
    match kind {
        Kind::Library => "lib",
        Kind::Program => "bin",
        Kind::Test => "test",
        Kind::Bench => "bench",
        Kind::Example => "example",
    }
}

/// `path`, absolute, from `root`; as it is where it lies outside it.
fn relative(root: &Path, path: &str) -> String {
    Path::new(path).strip_prefix(root).map_or_else(
        |_| path.to_owned(),
        |inside| inside.to_string_lossy().into_owned(),
    )
}

/// The features `feature` turns on of the crate whose features are
/// `declared`, itself among them; a dependency's feature (`dep:`, `a/b`)
/// is not the crate's own.
fn closure(declared: &BTreeMap<String, Vec<String>>, feature: &str) -> BTreeSet<String> {
    let mut on = BTreeSet::new();
    let mut asked = vec![feature.to_owned()];
    while let Some(next) = asked.pop() {
        if !on.insert(next.clone()) {
            continue;
        }
        if let Some(turned) = declared.get(&next) {
            asked.extend(
                turned
                    .iter()
                    .filter(|named| !named.contains(':') && !named.contains('/'))
                    .cloned(),
            );
        }
    }
    on
}

/// Why the workspace's tests could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Cargo could not say a workspace's targets.
    #[error("the targets could not be asked of cargo")]
    Metadata(#[from] metadata::Error),
}

/// The workspace at `root` and its fuzz targets, as `cargo` says them,
/// each test target's file and the crates' module graphs -- of their
/// libraries and programs, and the tops of their test targets' -- read
/// from `crates`, the files under `crates/`.
///
/// # Errors
///
/// Cargo could not be asked, refused, or answered out of its form.
pub fn asked(root: &Path, cargo: &Program, crates: &Tree) -> Result<Inventory, Error> {
    let workspace = metadata::asked(root, "the workspace", cargo, None)?;
    let fuzz = metadata::asked(&root.join("fuzz"), "the fuzz targets", cargo, None)?;
    let source = |path: &str| crates.file(path).map(<[u8]>::to_vec);
    let within = atomos_conformance::target_gates::within_targets(crates);
    let measuring =
        |target: &str| atomos_conformance::target_gates::holding(crates, target, MEASURED);
    let mut inventory = Inventory::read(&workspace, &fuzz, root, &source, &within, &measuring);
    inventory.held_to(&crate::plan::LOOM_CRATES);
    Ok(inventory)
}

/// The contract stage's job: every test of the repository at `root` in a
/// suite, each test target's file read from the index (the tree the next
/// commit would be), what it found written to `log`.
#[must_use]
pub fn run(root: &Path, log: File) -> Outcome {
    let (lines, outcome) = checked(root, &Program::cargo());
    crate::run::written(log, &lines);
    outcome
}

/// What [`run`] writes and how the job comes out, `cargo` the program
/// asked for the targets.
fn checked(root: &Path, cargo: &Program) -> (Vec<String>, Outcome) {
    let failed = |why: String| {
        let why = format!("every test in its stages: {why}");
        (vec![format!("  FAIL  {why}")], Outcome::Failed(why))
    };
    let index = match crate::repository::index(root, &["crates"]) {
        Ok(index) => index,
        Err(error) => {
            return failed(format!(
                "the index could not be read: {}",
                atomos_error::said(&error)
            ));
        }
    };
    let inventory = match asked(root, cargo, &index) {
        Ok(inventory) => inventory,
        Err(error) => return failed(atomos_error::said(&error)),
    };
    judged(&inventory)
}

/// The lines and the outcome of `inventory`'s judgement.
fn judged(inventory: &Inventory) -> (Vec<String>, Outcome) {
    if inventory.findings.is_empty() {
        let count = |suite: Suite| {
            inventory
                .units
                .iter()
                .filter(|unit| unit.suite == suite)
                .count()
        };
        let mut lines = vec![format!(
            "  ok    every test in its stages: {} units -- {} ordinary, {} feature-gated, {} over \
             the network, {} acceptance, {} measured, {} documented, {} fuzzed, {} modelled by \
             loom, {} by hand",
            inventory.units.len(),
            count(Suite::Ordinary),
            count(Suite::FeatureGated),
            count(Suite::Network),
            count(Suite::Acceptance),
            count(Suite::Measurements),
            count(Suite::Documentation),
            count(Suite::Corpus),
            count(Suite::Interleavings),
            count(Suite::ByHand),
        )];
        for unit in inventory
            .units
            .iter()
            .filter(|unit| unit.suite == Suite::ByHand)
        {
            lines.push(format!(
                "        {} {} {}: by hand, {}",
                unit.package,
                unit.what,
                unit.name,
                unit.suite.by_hand().unwrap_or_default()
            ));
        }
        return (lines, Outcome::Passed);
    }
    let mut lines: Vec<String> = inventory
        .findings
        .iter()
        .map(|finding| format!("  FAIL  {finding}"))
        .collect();
    lines.push(
        "        every test target is run by the stages of its suite (CONTRIBUTING \u{a7}10): \
         one in none proves nothing"
            .to_owned(),
    );
    (
        lines,
        Outcome::Failed(format!(
            "{} test(s) or target(s) in no stage",
            inventory.findings.len()
        )),
    )
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Path;

    use super::{Inventory, LISTED, Suite, Within, judged};
    use crate::deps::metadata::{Declaration, Metadata, Package, Resolve, Target};
    use crate::model::{Stage, Tier};
    use crate::run::Outcome;

    /// Verifies: M3.221, the driver is asked for a suite by the word the
    /// suite is said with. Technique: the whole domain. Oracle:
    /// [`Suite::word`] and [`LISTED`], each read through `__suites`.
    #[test]
    fn a_listed_suite_is_asked_for_by_its_word() {
        let read = |words: &[&str]| {
            let words: Vec<std::ffi::OsString> =
                words.iter().map(std::ffi::OsString::from).collect();
            atomos_arguments::read(
                &crate::task::grammar::PROGRAM,
                &words,
                &atomos_arguments::Environment::default(),
            )
        };
        for suite in LISTED {
            let Ok(atomos_arguments::Asked::Run(invocation)) = read(&["__suites", suite.word()])
            else {
                panic!("{}: a run", suite.word());
            };
            assert_eq!(
                crate::task::operand::<Suite>(&invocation, 0).ok(),
                Some(suite)
            );
        }
        let Err(refused) = read(&["__suites", Suite::Ordinary.word()]) else {
            panic!("a suite no stage asks for is refused");
        };
        assert_eq!(refused.status, 3);
        assert_eq!(
            <Suite as atomos_arguments::Choice>::NAMES.len(),
            LISTED.len()
        );
    }

    fn set(features: &[&str]) -> BTreeSet<String> {
        features
            .iter()
            .map(|feature| (*feature).to_owned())
            .collect()
    }

    fn target(name: &str, kind: &str, path: &str, required: &[&str]) -> Target {
        Target {
            name: name.to_owned(),
            kind: vec![kind.to_owned()],
            src_path: format!("/r/{path}"),
            required_features: required
                .iter()
                .map(|feature| (*feature).to_owned())
                .collect(),
            test: true,
            doctest: kind == "lib",
        }
    }

    fn package(name: &str, targets: Vec<Target>, features: &[(&str, &[&str])]) -> Package {
        Package {
            id: name.to_owned(),
            name: name.to_owned(),
            version: "0.1.0".to_owned(),
            source: None,
            manifest_path: format!("/r/crates/{name}/Cargo.toml"),
            license: None,
            license_file: None,
            authors: Vec::new(),
            description: None,
            homepage: None,
            repository: None,
            rust_version: None,
            readme: None,
            categories: Vec::new(),
            links: None,
            dependencies: Vec::new(),
            targets,
            features: features
                .iter()
                .map(|(feature, turned)| {
                    (
                        (*feature).to_owned(),
                        turned.iter().map(|on| (*on).to_owned()).collect(),
                    )
                })
                .collect(),
            metadata: None,
        }
    }

    fn workspace(packages: Vec<Package>) -> Metadata {
        Metadata {
            workspace_members: packages.iter().map(|package| package.id.clone()).collect(),
            packages,
            resolve: Resolve { nodes: Vec::new() },
        }
    }

    /// The files of the planted workspace: a head gated on the network, one
    /// on two features whose target holds the measurements' module, one on
    /// a disjunction, and ungated ones.
    const PLANTED: &[(&str, &str)] = &[
        (
            "crates/a/tests/names.rs",
            "#![cfg(feature = \"network\")]\n#[test]\nfn t() {}\n",
        ),
        (
            "crates/b/tests/qemu.rs",
            "#![cfg(all(feature = \"qemu\", feature = \"network\"))]\nfn t() {}\nmod real_world {}\n",
        ),
        (
            "crates/c/tests/either.rs",
            "#![cfg(any(feature = \"a\", feature = \"b\"))]\n",
        ),
        ("crates/a/tests/zfs_built.rs", "fn main() {}\n"),
        ("crates/a/tests/plain.rs", "fn main() {}\n"),
    ];

    /// The inventory of `workspace` and `fuzz` with the files `files`, each
    /// a path and its text, read as [`super::asked`] reads the index: each
    /// test target's head, and where one holds the measurements' module;
    /// the test functions within the targets `within`.
    fn planted(
        workspace: &Metadata,
        fuzz: &Metadata,
        files: &[(&str, &str)],
        within: &Within,
    ) -> Inventory {
        let mut tree = atomos_conformance::Tree::new();
        for (path, text) in files {
            tree.insert(*path, text.as_bytes());
        }
        let measuring =
            |root: &str| atomos_conformance::target_gates::holding(&tree, root, super::MEASURED);
        let source = |path: &str| tree.file(path).map(<[u8]>::to_vec);
        Inventory::read(
            workspace,
            fuzz,
            Path::new("/r"),
            &source,
            within,
            &measuring,
        )
    }

    fn fuzz() -> Metadata {
        workspace(vec![package(
            "atomos-fuzz",
            vec![target("read_a", "bin", "fuzz/targets/read_a.rs", &[])],
            &[],
        )])
    }

    /// Verifies: REQ-CI-6142, REQ-DEP-277. Technique: partition (by how a
    /// crate takes loom). Oracle: specification -- loom a development
    /// dependency under `cfg(loom)` makes a crate's models a unit the
    /// `loom` jobs of `affected` and `mechanism` run, and loom taken any
    /// other way is none and a finding; a crate with models the jobs do
    /// not name is a finding.
    #[test]
    fn a_crate_that_takes_loom_for_its_models_alone_holds_models_the_loom_jobs_run() {
        let taking = |name: &str, kind: Option<&str>, condition: Option<&str>| {
            let mut taking = package(
                name,
                vec![target(
                    name,
                    "lib",
                    &format!("crates/{name}/src/lib.rs"),
                    &[],
                )],
                &[],
            );
            taking.dependencies = vec![Declaration {
                name: "loom".to_owned(),
                rename: None,
                features: Vec::new(),
                req: "^0.7.3".to_owned(),
                kind: kind.map(str::to_owned),
                optional: false,
                target: condition.map(str::to_owned),
            }];
            taking
        };
        let read = || {
            planted(
                &workspace(vec![
                    taking("modelled", Some("dev"), Some("cfg(loom)")),
                    taking("unconditional", Some("dev"), None),
                    taking("linked", None, Some("cfg(loom)")),
                    taking("building", Some("build"), Some("cfg(loom)")),
                ]),
                &fuzz(),
                &[],
                &Within::new(),
            )
        };
        let mut named = read();
        let taken_otherwise = |name: &str| {
            format!(
                "{name} takes `loom` otherwise than as a development dependency under \
                 `cfg(loom)`, the one way decision 0435 lets a crate take it: move it to \
                 [target.'cfg(loom)'.dev-dependencies]"
            )
        };
        // In the order the workspace lists its crates.
        let otherwise = [
            taken_otherwise("unconditional"),
            taken_otherwise("linked"),
            taken_otherwise("building"),
        ];
        assert_eq!(named.findings, otherwise);
        let models: Vec<(&str, &str, &str)> = named
            .units
            .iter()
            .filter(|unit| unit.suite == Suite::Interleavings)
            .map(|unit| (unit.package.as_str(), unit.name.as_str(), unit.what))
            .collect();
        assert_eq!(models, [("modelled", "interleavings", "loom")]);
        assert_eq!(Suite::Interleavings.word(), "loom");
        assert_eq!(
            Suite::Interleavings.runs(),
            [
                (Tier::Feature, Stage::Affected),
                (Tier::Release, Stage::Mechanism)
            ]
        );
        named.held_to(&["modelled"]);
        assert_eq!(named.findings, otherwise);
        let mut unnamed = read();
        unnamed.held_to(&["unconditional"]);
        let mut unrun = otherwise.to_vec();
        unrun.push(
            "modelled holds loom models -- it takes `loom` as a development dependency under \
             `cfg(loom)` -- that no stage runs: name it in atomos-ci's plan::LOOM_CRATES \
             (CONTRIBUTING \u{a7}7a rule 13)"
                .to_owned(),
        );
        assert_eq!(unnamed.findings, unrun);
    }

    /// Verifies: REQ-CI-587. Technique: decision-table. Oracle: specification.
    #[test]
    fn each_set_of_gates_is_the_suite_rule_33_gives_it() {
        // Every rule of the table, and sets it has no rule for.
        let cases: [(&[&str], Option<Suite>); 11] = [
            (&[], Some(Suite::Ordinary)),
            (&["network"], Some(Suite::Network)),
            (&["qemu"], Some(Suite::Acceptance)),
            (&["network", "qemu"], Some(Suite::Acceptance)),
            (&["real-world"], Some(Suite::Measurements)),
            (&["qemu", "real-world"], Some(Suite::Measurements)),
            (
                &["network", "qemu", "real-world"],
                Some(Suite::Measurements),
            ),
            (&["kms"], Some(Suite::ByHand)),
            (&["kms", "network"], None),
            (&["shortwave"], None),
            (&["network", "real-world"], None),
        ];
        for (gates, suite) in cases {
            assert_eq!(Suite::of(&set(gates)), suite, "{gates:?}");
        }
    }

    /// Verifies: REQ-CI-587, REQ-CI-588. Technique: partition. Oracle: specification.
    #[test]
    fn every_suite_but_the_one_run_by_hand_runs_in_stage_3_and_the_network_s_in_stage_2() {
        // Decision 0059: stage 3 runs everything; stage 2 the tests of what
        // a block changed, its network targets among them.
        for suite in [
            Suite::Ordinary,
            Suite::Network,
            Suite::Acceptance,
            Suite::Measurements,
            Suite::Documentation,
            Suite::Corpus,
            Suite::FeatureGated,
            Suite::Interleavings,
        ] {
            assert!(
                suite.runs().iter().any(|(tier, _)| *tier == Tier::Release),
                "{suite:?}"
            );
            assert!(
                suite
                    .runs()
                    .iter()
                    .all(|(tier, stage)| stage.runs_in(*tier)),
                "{suite:?} names a stage its tier does not run"
            );
            assert_eq!(suite.by_hand(), None);
        }
        assert!(
            Suite::Network
                .runs()
                .contains(&(Tier::Feature, Stage::Affected))
        );
        assert_eq!(Suite::ByHand.runs(), []);
        assert!(
            Suite::ByHand
                .by_hand()
                .is_some_and(|why| why.contains("0157"))
        );
    }

    /// Verifies: REQ-CI-587. Technique: partition. Oracle: specification.
    #[test]
    fn each_target_is_in_the_suite_its_manifest_and_its_head_give_it() {
        // Partition of a target: a library (and its documentation), a
        // program, a test of no gate, one gated by its manifest, one by its
        // head, one by both features at its head; a crate's feature that
        // gates within its targets; and a fuzz target.
        let workspace = workspace(vec![
            package(
                "a",
                vec![
                    target("a", "lib", "crates/a/src/lib.rs", &[]),
                    target("a", "bin", "crates/a/src/main.rs", &[]),
                    target("plain", "test", "crates/a/tests/plain.rs", &[]),
                    target(
                        "zfs_built",
                        "test",
                        "crates/a/tests/zfs_built.rs",
                        &["network"],
                    ),
                    target("names", "test", "crates/a/tests/names.rs", &[]),
                ],
                &[("network", &[])],
            ),
            package(
                "b",
                vec![target("qemu", "test", "crates/b/tests/qemu.rs", &[])],
                &[
                    ("network", &[]),
                    ("qemu", &[]),
                    ("real-world", &["qemu", "network"]),
                    ("kms", &[]),
                ],
            ),
        ]);
        let inventory = planted(&workspace, &fuzz(), PLANTED, &Within::new());
        assert_eq!(inventory.findings, Vec::<String>::new());
        let suites: Vec<(&str, &str, &str, Suite)> = inventory
            .units
            .iter()
            .map(|unit| {
                (
                    unit.package.as_str(),
                    unit.what,
                    unit.name.as_str(),
                    unit.suite,
                )
            })
            .collect();
        assert_eq!(
            suites,
            [
                ("a", "bin", "a", Suite::Ordinary),
                ("a", "doc", "a", Suite::Documentation),
                ("a", "lib", "a", Suite::Ordinary),
                ("a", "test", "names", Suite::Network),
                ("a", "test", "plain", Suite::Ordinary),
                ("a", "test", "zfs_built", Suite::Network),
                ("atomos-fuzz", "fuzz", "read_a", Suite::Corpus),
                ("b", "feature", "kms", Suite::ByHand),
                ("b", "test", "qemu", Suite::Acceptance),
                ("b", "feature", "real-world", Suite::Measurements),
            ]
        );
        // The stages' lists: the network's targets of a crate together,
        // the acceptance tests one by one, the measurements by the
        // feature's closure; a crate named alone.
        assert_eq!(
            inventory.listed(Suite::Network, &[]),
            ["a\tnetwork\tnames\tzfs_built"]
        );
        assert_eq!(
            inventory.listed(Suite::Network, &["b".to_owned()]),
            Vec::<String>::new()
        );
        assert_eq!(
            inventory.listed(Suite::Acceptance, &[]),
            ["b\tnetwork,qemu\tqemu"]
        );
        // Each test target's root, by its crate and name.
        assert_eq!(
            inventory
                .roots
                .get(&("b".to_owned(), "qemu".to_owned()))
                .map(String::as_str),
            Some("crates/b/tests/qemu.rs")
        );
        assert_eq!(inventory.roots.len(), 4);
        // The measurements' feature turns on qemu and network, which the
        // acceptance target needs, and it holds their module.
        assert_eq!(
            inventory.listed(Suite::Measurements, &[]),
            ["b\treal-world\tqemu"]
        );
        let table = inventory.table();
        assert!(table.contains(
            &"a\ttest\tzfs_built\tnetwork\tnetwork\tfeature/affected release/mechanism".to_owned()
        ));
        assert!(
            table
                .iter()
                .any(|line| line.starts_with("b\tfeature\tkms\tkms\tby-hand\tdecision 0157"))
        );
        let (lines, outcome) = judged(&inventory);
        assert_eq!(outcome, Outcome::Passed);
        assert!(lines[0].contains("10 units"), "{lines:?}");
        assert!(
            lines
                .iter()
                .any(|line| line.contains("b feature kms: by hand"))
        );
    }

    /// Verifies: REQ-CI-587. Technique: partition. Oracle: specification.
    #[test]
    fn a_target_in_no_stage_fails_the_check_saying_what_to_do() {
        // The invalid classes: a gate no rule names, by the manifest and by
        // the head; a bench and an example; a test Cargo passes over; a
        // feature of rule 33 that gates no target, and one for the
        // measurements that turns on none; a head of no conjunction; a file
        // that cannot be read.
        let mut skipped = target("skipped", "test", "crates/c/tests/skipped.rs", &[]);
        skipped.test = false;
        let workspace = workspace(vec![package(
            "c",
            vec![
                target("radio", "test", "crates/c/tests/radio.rs", &["shortwave"]),
                target("speed", "bench", "crates/c/benches/speed.rs", &[]),
                target("demo", "example", "crates/c/examples/demo.rs", &[]),
                skipped,
                target("either", "test", "crates/c/tests/either.rs", &[]),
            ],
            &[("network", &[]), ("shortwave", &[]), ("real-world", &[])],
        )]);
        let inventory = planted(&workspace, &fuzz(), PLANTED, &Within::new());
        let found = inventory.findings.join("\n");
        for said in [
            "c/radio (crates/c/tests/radio.rs): its file could not be read",
            "c/speed (crates/c/benches/speed.rs) is a bench target, which no stage runs",
            "c/demo (crates/c/examples/demo.rs) is a example target",
            "c/skipped (crates/c/tests/skipped.rs) is a test target with `test = false`",
            "c/either (crates/c/tests/either.rs): gates the file by a predicate",
            "c, feature network gates none of its targets",
            "c, feature real-world turns on none of its test targets that hold the module \
             real_world",
        ] {
            assert!(found.contains(said), "{said}\n{found}");
        }
        // The product's own feature is no test's gate.
        assert!(!found.contains("feature shortwave"), "{found}");
        let (lines, outcome) = judged(&inventory);
        assert_eq!(
            outcome,
            Outcome::Failed("7 test(s) or target(s) in no stage".to_owned())
        );
        assert_eq!(
            lines
                .iter()
                .filter(|line| line.starts_with("  FAIL  "))
                .count(),
            7
        );
        // A gate no rule names, its file readable.
        let gated = workspace_of_gate();
        let inventory = planted(&gated, &fuzz(), PLANTED, &Within::new());
        assert_eq!(
            inventory.findings,
            [
                "a/plain (crates/a/tests/plain.rs) is gated on shortwave, which no suite runs: \
                 \u{a7}5d rule 33 names network, qemu (with network), kms and real-world, each \
                 run by its stages; gate it on one of them, or name the new need in the rule \
                 and its stages first"
            ]
        );
    }

    fn workspace_of_gate() -> Metadata {
        workspace(vec![package(
            "a",
            vec![target(
                "plain",
                "test",
                "crates/a/tests/plain.rs",
                &["shortwave"],
            )],
            &[("shortwave", &[])],
        )])
    }

    /// Verifies: REQ-CI-587. Technique: partition. Oracle: specification.
    #[test]
    fn a_feature_s_closure_is_the_crate_s_own_features_it_turns_on() {
        let declared: BTreeMap<String, Vec<String>> = [
            ("real-world", vec!["qemu", "network", "dep:x", "y/z"]),
            ("qemu", vec!["network", "tls"]),
            ("network", vec![]),
        ]
        .into_iter()
        .map(|(feature, turned)| {
            (
                feature.to_owned(),
                turned.into_iter().map(str::to_owned).collect(),
            )
        })
        .collect();
        // A feature named that the crate does not declare is on, and turns
        // on nothing further.
        assert_eq!(
            super::closure(&declared, "real-world"),
            set(&["network", "qemu", "real-world", "tls"])
        );
        assert_eq!(super::closure(&declared, "network"), set(&["network"]));
    }

    /// Verifies: REQ-CI-587. Technique: partition. Oracle: specification.
    #[test]
    fn what_cargo_tests_not_is_no_unit_and_a_measurement_is_its_own_target() {
        // A build script and a program Cargo tests not are no unit; a test
        // gated on real-world alone is the measurements' target of its own;
        // a package the fuzz targets' project only depends on is none of
        // its targets.
        let mut untested = target("tool", "bin", "crates/m/src/main.rs", &[]);
        untested.test = false;
        let workspace = workspace(vec![package(
            "m",
            vec![
                target(
                    "build-script-build",
                    "custom-build",
                    "crates/m/build.rs",
                    &[],
                ),
                untested,
                target("world", "test", "crates/m/tests/world.rs", &["real-world"]),
            ],
            &[("real-world", &[])],
        )]);
        // A package of the lock that is no member: a dependency of the
        // workspace, no unit of it.
        let mut workspace = workspace;
        workspace.packages.push(package(
            "serde",
            vec![target("serde", "lib", "elsewhere/serde.rs", &[])],
            &[],
        ));
        let mut fuzz = fuzz();
        fuzz.packages.push(package(
            "arbitrary",
            vec![target("arbitrary", "lib", "elsewhere/lib.rs", &[])],
            &[],
        ));
        let files = [("crates/m/tests/world.rs", "fn t() {}\nmod real_world {}\n")];
        let inventory = planted(&workspace, &fuzz, &files, &Within::new());
        assert_eq!(inventory.findings, Vec::<String>::new());
        let names: Vec<(&str, &str)> = inventory
            .units
            .iter()
            .map(|unit| (unit.what, unit.name.as_str()))
            .collect();
        assert_eq!(names, [("fuzz", "read_a"), ("test", "world")]);
        assert_eq!(
            inventory.listed(Suite::Measurements, &[]),
            ["m\treal-world\tworld"]
        );
    }

    /// The planted crates' module graphs, read as the contract stage reads
    /// the index's: `w`'s library holds a module of tests behind its
    /// product's feature `harness`, `s`'s a test behind `kms`, `x`'s tests
    /// behind `harness` and `network` together, `k`'s behind `kms` as its
    /// test target is, `m`'s behind `real-world`,
    /// `n`'s and `o`'s behind `harness` in a library built without its
    /// tests, `r`'s behind `qemu` and `real-world` together, and `p`
    /// holds tests behind no feature, and a file of tests behind `harness`
    /// no target compiles.
    fn within() -> Within {
        let mut tree = atomos_conformance::Tree::new();
        for (path, text) in [
            (
                "crates/w/src/lib.rs",
                "#[cfg(feature = \"harness\")]\npub mod harness;\n",
            ),
            (
                "crates/w/src/harness.rs",
                "#[test]\nfn the_reference_server_answers() {}\n",
            ),
            (
                "crates/s/src/lib.rs",
                "#[cfg(all(test, feature = \"kms\"))]\nmod tests {\n    #[test]\n    fn t() {}\n}\n",
            ),
            (
                "crates/x/src/main.rs",
                "#[cfg(all(feature = \"harness\", feature = \"network\"))]\n#[test]\nfn t() {}\n",
            ),
            (
                "crates/k/src/lib.rs",
                "#[cfg(all(test, feature = \"kms\"))]\nmod tests {\n    #[test]\n    fn t() {}\n}\n",
            ),
            (
                "crates/m/src/lib.rs",
                "#[cfg(all(test, feature = \"real-world\"))]\nmod tests {\n    #[test]\n    fn t() {}\n}\n",
            ),
            (
                "crates/n/src/lib.rs",
                "#[cfg(all(test, feature = \"harness\"))]\nmod tests {\n    #[test]\n    fn t() {}\n}\n",
            ),
            (
                "crates/o/src/lib.rs",
                "#[cfg(all(test, feature = \"harness\"))]\nmod tests {\n    #[test]\n    fn t() {}\n}\n",
            ),
            (
                "crates/r/src/lib.rs",
                "#[cfg(all(test, feature = \"qemu\", feature = \"real-world\"))]\nmod tests {\n    \
                 #[test]\n    fn t() {}\n}\n",
            ),
            (
                "crates/p/src/lib.rs",
                "#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() {}\n}\n",
            ),
            // A file no target's module graph holds: compiled by none.
            (
                "crates/p/src/orphan.rs",
                "#[cfg(feature = \"harness\")]\n#[test]\nfn t() {}\n",
            ),
        ] {
            tree.insert(path, text.as_bytes());
        }
        atomos_conformance::target_gates::within_targets(&tree)
    }

    /// Verifies: REQ-CI-668. Technique: partition over the features a test
    /// function within a target is compiled under -- the product's alone,
    /// one of rule 33's a stage without a target runs, the two mixed, and
    /// none. Oracle: specification (CONTRIBUTING §10, a feature that gates
    /// tests runs them in a named stage).
    #[test]
    fn a_feature_that_compiles_tests_within_a_target_is_a_unit_its_stages_run() {
        let workspace = workspace(vec![
            package(
                "w",
                vec![target("w", "lib", "crates/w/src/lib.rs", &[])],
                &[("harness", &[])],
            ),
            package(
                "s",
                vec![target("s", "lib", "crates/s/src/lib.rs", &[])],
                &[("kms", &[])],
            ),
            package(
                "p",
                vec![target("p", "lib", "crates/p/src/lib.rs", &[])],
                &[],
            ),
            // `kms` gates a test target here, so that no unit of the
            // feature stands before the tests within the library.
            package(
                "k",
                vec![
                    target("k", "lib", "crates/k/src/lib.rs", &[]),
                    target("screen", "test", "crates/k/tests/screen.rs", &["kms"]),
                ],
                &[("kms", &[])],
            ),
        ]);
        let inventory = planted(
            &workspace,
            &fuzz(),
            &[("crates/k/tests/screen.rs", "#[test]\nfn t() {}\n")],
            &within(),
        );
        assert_eq!(inventory.findings, Vec::<String>::new());
        let gated: Vec<(&str, &str, &str, Suite)> = inventory
            .units
            .iter()
            .filter(|unit| unit.what == "feature")
            .map(|unit| {
                (
                    unit.package.as_str(),
                    unit.what,
                    unit.name.as_str(),
                    unit.suite,
                )
            })
            .collect();
        assert_eq!(
            gated,
            [
                ("k", "feature", "kms", Suite::ByHand),
                ("s", "feature", "kms", Suite::ByHand),
                ("w", "feature", "harness", Suite::FeatureGated),
            ]
        );
        assert_eq!(Suite::FeatureGated.word(), "feature-gated");
        assert_eq!(
            inventory.listed(Suite::FeatureGated, &[]),
            ["w\tharness\t--lib"]
        );
        assert_eq!(
            inventory.listed(Suite::FeatureGated, &["p".to_owned()]),
            Vec::<String>::new()
        );
        let (lines, outcome) = judged(&inventory);
        assert_eq!(outcome, Outcome::Passed);
        assert!(lines[0].contains("1 feature-gated"), "{lines:?}");
        assert_eq!(
            Suite::FeatureGated.runs(),
            [
                (Tier::Feature, Stage::Affected),
                (Tier::Feature, Stage::Coverage),
                (Tier::Release, Stage::Mechanism),
                (Tier::Release, Stage::Coverage)
            ]
        );
    }

    /// Verifies: REQ-CI-668. Technique: boundary -- the product's feature
    /// beside one of rule 33's, which no stage turns on together; tests
    /// behind `real-world` within a library, which the measurements' stage,
    /// running the test targets it names, never builds; and tests behind
    /// the product's feature in a library cargo test is told not to build.
    /// Oracle: specification (§5d rule 33, §10).
    #[test]
    fn tests_within_a_target_no_stage_builds_are_a_finding() {
        let mut untested = target("n", "lib", "crates/n/src/lib.rs", &[]);
        untested.test = false;
        let mut library_untested = target("o", "lib", "crates/o/src/lib.rs", &[]);
        library_untested.test = false;
        let workspace = workspace(vec![
            package(
                "x",
                vec![target("x", "bin", "crates/x/src/main.rs", &[])],
                &[("harness", &[]), ("network", &[])],
            ),
            package(
                "m",
                vec![target("m", "lib", "crates/m/src/lib.rs", &[])],
                &[("real-world", &[])],
            ),
            package("n", vec![untested], &[("harness", &[])]),
            // A library built without its tests beside a program built
            // with them: the library's own tests run in neither.
            package(
                "o",
                vec![
                    library_untested,
                    target("o", "bin", "crates/o/src/main.rs", &[]),
                ],
                &[("harness", &[])],
            ),
            // `real-world`'s unit, the crate's own feature placed it, and
            // tests within the library behind the same set, which the
            // measurements' stage never builds.
            package(
                "r",
                vec![
                    target("r", "lib", "crates/r/src/lib.rs", &[]),
                    target("machine", "test", "crates/r/tests/machine.rs", &["qemu"]),
                ],
                &[("qemu", &[]), ("real-world", &["qemu"])],
            ),
        ]);
        // `r`'s measurements are run of its target that holds their module.
        let files = [(
            "crates/r/tests/machine.rs",
            "#[test]\nfn t() {}\nmod real_world {}\n",
        )];
        let inventory = planted(&workspace, &fuzz(), &files, &within());
        // Beside the five, `x`'s `network` and `m`'s `real-world` gate
        // none of their targets, each a finding of its own.
        assert_eq!(inventory.findings.len(), 7, "{:?}", inventory.findings);
        for opening in [
            "x, its tests in crates/x/src/main.rs behind harness,network are run by no stage",
            "m, its tests in crates/m/src/lib.rs behind real-world are run by no stage",
            "n, its tests in crates/n/src/lib.rs behind harness sit in n/n (crates/n/src/lib.rs), \
             which cargo test is told not to build",
            "o, its tests in crates/o/src/lib.rs behind harness sit in o/o (crates/o/src/lib.rs), \
             which cargo test is told not to build",
            "r, its tests in crates/r/src/lib.rs behind qemu,real-world are run by no stage",
        ] {
            assert!(
                inventory
                    .findings
                    .iter()
                    .any(|finding| finding.starts_with(opening)),
                "{opening}: {:?}",
                inventory.findings
            );
        }
        let (_, outcome) = judged(&inventory);
        assert!(matches!(outcome, Outcome::Failed(_)));
    }

    /// A crate whose `real-world` turns on `qemu`, and its `targets`.
    fn measuring(name: &str, targets: Vec<Target>) -> Package {
        package(name, targets, &[("qemu", &[]), ("real-world", &["qemu"])])
    }

    /// Verifies: REQ-CI-588, REQ-CI-587. Technique: partition -- the
    /// breaker of both sides: of two targets the measurements' feature
    /// turns on, the one whose root holds `real_world` is named and the
    /// other not (`atomos-cli`'s `variants_booted`, 2026-12-29); with
    /// neither holding it, the crate is no line but a finding. Oracle:
    /// specification (the stage runs the module `real_world` alone, and
    /// refuses a target whose listing of it is empty).
    #[test]
    fn the_measurements_name_the_targets_that_hold_their_module_and_no_other() {
        let workspace = workspace(vec![measuring(
            "m",
            vec![
                target("measured", "test", "crates/m/tests/measured.rs", &[]),
                target("booted", "test", "crates/m/tests/booted.rs", &["qemu"]),
            ],
        )]);
        let held = [
            (
                "crates/m/tests/measured.rs",
                "#![cfg(feature = \"qemu\")]\n#[path = \"measured/real_world.rs\"]\nmod real_world;\n",
            ),
            (
                "crates/m/tests/measured/real_world.rs",
                "#![cfg(feature = \"real-world\")]\n#[test]\n#[ignore]\nfn quad9() {}\n",
            ),
            ("crates/m/tests/booted.rs", "fn main() {}\n"),
        ];
        let inventory = planted(&workspace, &fuzz(), &held, &Within::new());
        assert_eq!(inventory.findings, Vec::<String>::new());
        // Both targets are the acceptance tests', the feature the
        // measurements'.
        assert_eq!(
            inventory.listed(Suite::Acceptance, &[]),
            ["m\tqemu\tbooted", "m\tqemu\tmeasured"]
        );
        assert_eq!(
            inventory.listed(Suite::Measurements, &[]),
            ["m\treal-world\tmeasured"]
        );
        assert_eq!(
            inventory.listed(Suite::Measurements, &["m".to_owned()]),
            ["m\treal-world\tmeasured"]
        );
        assert_eq!(
            inventory.listed(Suite::Measurements, &["n".to_owned()]),
            Vec::<String>::new()
        );
        // Neither holds the module.
        let neither = [
            (
                "crates/m/tests/measured.rs",
                "#![cfg(feature = \"qemu\")]\nmod acceptance {}\n",
            ),
            ("crates/m/tests/booted.rs", "fn main() {}\n"),
        ];
        let inventory = planted(&workspace, &fuzz(), &neither, &Within::new());
        assert_eq!(
            inventory.findings,
            [
                "m, feature real-world turns on none of its test targets that hold the module \
                 real_world, so the measurements stage measures nothing of it: gate a target \
                 on no more than the feature turns on, and declare the module real_world at \
                 the top of its root under no feature it does not turn on (\u{a7}5d rule 33)"
            ]
        );
        assert_eq!(
            inventory.listed(Suite::Measurements, &[]),
            Vec::<String>::new()
        );
        let (_, outcome) = judged(&inventory);
        assert_eq!(
            outcome,
            Outcome::Failed("1 test(s) or target(s) in no stage".to_owned())
        );
    }

    /// Verifies: REQ-CI-588, REQ-CI-587. Technique: partition over where
    /// the module lies -- inline, under a `cfg` of the measurements'
    /// feature, under a product feature it turns on -- and boundary: under
    /// a feature it does not turn on, on the declaration or in the module's
    /// own file, declared below the top, and a target gated on `real-world`
    /// itself without it (`what_cargo_tests_not_...` holds one with it).
    /// Oracle: specification (the reference's `cfg`; libtest names a test
    /// by its module path).
    #[test]
    fn a_target_holds_the_module_where_the_features_turned_on_compile_it_at_its_top() {
        let machine = |name: &str| {
            measuring(
                name,
                vec![target(
                    "machine",
                    "test",
                    &format!("crates/{name}/tests/machine.rs"),
                    &["qemu"],
                )],
            )
        };
        let mut turning_tls = machine("t");
        turning_tls.features.insert(
            "real-world".to_owned(),
            vec!["qemu".to_owned(), "tls".to_owned()],
        );
        turning_tls.features.insert("tls".to_owned(), Vec::new());
        let workspace = workspace(vec![
            machine("i"),
            machine("g"),
            turning_tls,
            package(
                "w",
                vec![target(
                    "world",
                    "test",
                    "crates/w/tests/world.rs",
                    &["real-world"],
                )],
                &[("real-world", &[])],
            ),
            machine("k"),
            machine("o"),
            machine("d"),
        ]);
        let files = [
            ("crates/i/tests/machine.rs", "mod real_world {}\n"),
            (
                "crates/g/tests/machine.rs",
                "#[cfg(feature = \"real-world\")]\nmod real_world {}\n",
            ),
            (
                "crates/t/tests/machine.rs",
                "#[cfg(feature = \"tls\")]\nmod real_world {}\n",
            ),
            ("crates/w/tests/world.rs", "fn main() {}\n"),
            (
                "crates/k/tests/machine.rs",
                "#[cfg(feature = \"kms\")]\nmod real_world {}\n",
            ),
            ("crates/o/tests/machine.rs", "mod real_world;\n"),
            (
                "crates/o/tests/real_world/mod.rs",
                "#![cfg(feature = \"kms\")]\n#[test]\nfn t() {}\n",
            ),
            (
                "crates/d/tests/machine.rs",
                "mod outer {\n    mod real_world {}\n}\n",
            ),
        ];
        let inventory = planted(&workspace, &fuzz(), &files, &Within::new());
        assert_eq!(
            inventory.listed(Suite::Measurements, &[]),
            [
                "g\treal-world\tmachine",
                "i\treal-world\tmachine",
                "t\treal-world\tmachine"
            ]
        );
        let found: Vec<&str> = inventory
            .findings
            .iter()
            .map(|finding| {
                finding
                    .split_once(
                        " turns on none of its test targets that hold the module real_world",
                    )
                    .map_or(finding.as_str(), |(said, _)| said)
            })
            .collect();
        assert_eq!(
            found,
            [
                "w, feature real-world",
                "k, feature real-world",
                "o, feature real-world",
                "d, feature real-world"
            ]
        );
    }

    /// Verifies: REQ-CI-587. Technique: partition. Oracle: specification.
    #[test]
    fn a_path_outside_the_root_is_said_as_it_is() {
        assert_eq!(
            super::relative(Path::new("/r"), "/r/crates/a/tests/t.rs"),
            "crates/a/tests/t.rs"
        );
        assert_eq!(
            super::relative(Path::new("/r"), "/elsewhere/t.rs"),
            "/elsewhere/t.rs"
        );
    }
}
