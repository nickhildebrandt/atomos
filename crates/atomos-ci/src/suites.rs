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
//! the driver for the targets of their suite (`cargo xtask suites <suite>`):
//! a target added is run where its suite runs, without a word written
//! anywhere else.
//!
//! The contract stage holds the rest ([`run`]): every target and every
//! feature of rule 33 a crate declares is in a suite, and so in the stages
//! of its tiers; a gate no rule names, a bench or an example (which no stage
//! runs), a test target Cargo passes over (`test = false`), or a feature of
//! rule 33 that gates no target -- so that a test behind it sits where no
//! stage that turns it on looks -- is a finding.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::Path;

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

/// The features §5d rule 33 names a test's needs by: every other feature
/// of a crate is the product's, and gates no test.
pub const GATES: [&str; 4] = [KMS, NETWORK, QEMU, REAL_WORLD];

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
}

/// The suites the stages of the shell script ask the driver for.
pub const LISTED: [Suite; 3] = [Suite::Network, Suite::Acceptance, Suite::Measurements];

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
            Self::Network => &[
                (Tier::Feature, Stage::Affected),
                (Tier::Release, Stage::Mechanism),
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
    pub fn word(self) -> &'static str {
        match self {
            Self::Ordinary => "ordinary",
            Self::Network => "network",
            Self::Acceptance => "effect",
            Self::Measurements => "measurements",
            Self::ByHand => "by-hand",
            Self::Documentation => "documentation",
            Self::Corpus => "corpus",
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
}

/// The source of a file, from the repository's root, where it has one.
pub type Source<'a> = &'a dyn Fn(&str) -> Option<Vec<u8>>;

impl Inventory {
    /// The units of the workspace `workspace` and of the fuzz targets'
    /// project `fuzz`, both as Cargo said them, with the repository at
    /// `root` and each test target's file read from `source`.
    #[must_use]
    pub fn read(workspace: &Metadata, fuzz: &Metadata, root: &Path, source: Source<'_>) -> Self {
        let mut inventory = Self::default();
        for package in &workspace.packages {
            if workspace.is_member(&package.id) {
                inventory.crate_of(package, root, source);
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

    /// The units of the member `package`.
    fn crate_of(&mut self, package: &metadata::Package, root: &Path, source: Source<'_>) {
        let mut gating = BTreeSet::new();
        let mut tests: Vec<BTreeSet<String>> = Vec::new();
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
                tests.push(gates.clone());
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
                    if feature == REAL_WORLD && !tests.iter().any(|test| test.is_subset(&gates)) {
                        self.findings.push(format!(
                            "{said} turns on none of its test targets, so the measurements \
                             stage measures nothing of it: gate its target on no more than the \
                             feature turns on (\u{a7}5d rule 33)"
                        ));
                        continue;
                    }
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
    /// measurements, the crate's targets their features turn on; one a
    /// target for the acceptance tests, each run alone (Q-188).
    #[must_use]
    pub fn listed(&self, suite: Suite, crates: &[String]) -> Vec<String> {
        let mut by_crate: BTreeMap<&str, (BTreeSet<&str>, BTreeSet<&str>)> = BTreeMap::new();
        let mut lines = Vec::new();
        for unit in &self.units {
            if unit.suite != suite || !(crates.is_empty() || crates.contains(&unit.package)) {
                continue;
            }
            match suite {
                Suite::Network => {
                    let entry = by_crate.entry(&unit.package).or_default();
                    entry.0.extend(unit.gates.iter().map(String::as_str));
                    entry.1.insert(&unit.name);
                }
                Suite::Measurements => {
                    // The feature a crate's measurements are turned on by:
                    // a feature of rule 33 by its name, a target by its
                    // gates; and the targets it turns on.
                    let entry = by_crate.entry(&unit.package).or_default();
                    if unit.what == "feature" {
                        entry.0.insert(&unit.name);
                    } else {
                        entry.0.extend(unit.gates.iter().map(String::as_str));
                    }
                    entry.1.extend(self.turned_on(unit));
                }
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

    /// The test targets of `unit`'s crate its gates turn on: those gated on
    /// something, and on nothing beyond them.
    fn turned_on<'a>(&'a self, unit: &'a Unit) -> impl Iterator<Item = &'a str> {
        self.units
            .iter()
            .filter(move |target| {
                target.package == unit.package
                    && target.what == "test"
                    && !target.gates.is_empty()
                    && target.gates.is_subset(&unit.gates)
            })
            .map(|target| target.name.as_str())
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
/// each test target's file read from `source`.
///
/// # Errors
///
/// Cargo could not be asked, refused, or answered out of its form.
pub fn asked(root: &Path, cargo: &Program, source: Source<'_>) -> Result<Inventory, Error> {
    let workspace = metadata::asked(root, "the workspace", cargo)?;
    let fuzz = metadata::asked(&root.join("fuzz"), "the fuzz targets", cargo)?;
    Ok(Inventory::read(&workspace, &fuzz, root, source))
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
    let source = |path: &str| index.file(path).map(<[u8]>::to_vec);
    let inventory = match asked(root, cargo, &source) {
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
            "  ok    every test in its stages: {} units -- {} ordinary, {} over the network, \
             {} acceptance, {} measured, {} documented, {} fuzzed, {} by hand",
            inventory.units.len(),
            count(Suite::Ordinary),
            count(Suite::Network),
            count(Suite::Acceptance),
            count(Suite::Measurements),
            count(Suite::Documentation),
            count(Suite::Corpus),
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

    use super::{Inventory, Suite, judged};
    use crate::deps::metadata::{Metadata, Package, Resolve, Target};
    use crate::model::{Stage, Tier};
    use crate::run::Outcome;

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
    /// on two features, one on a disjunction, and ungated ones.
    fn source(path: &str) -> Option<Vec<u8>> {
        let text = match path {
            "crates/a/tests/names.rs" => "#![cfg(feature = \"network\")]\n#[test]\nfn t() {}\n",
            "crates/b/tests/qemu.rs" => {
                "#![cfg(all(feature = \"qemu\", feature = \"network\"))]\nfn t() {}\n"
            }
            "crates/c/tests/either.rs" => "#![cfg(any(feature = \"a\", feature = \"b\"))]\n",
            "crates/a/tests/zfs_built.rs" | "crates/a/tests/plain.rs" => "fn main() {}\n",
            _ => return None,
        };
        Some(text.as_bytes().to_vec())
    }

    fn fuzz() -> Metadata {
        workspace(vec![package(
            "atomos-fuzz",
            vec![target("read_a", "bin", "fuzz/targets/read_a.rs", &[])],
            &[],
        )])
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
            (&["bluetooth"], None),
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
        let inventory = Inventory::read(&workspace, &fuzz(), Path::new("/r"), &source);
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
        // The measurements' feature turns on qemu and network, which the
        // acceptance target needs.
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
                target("radio", "test", "crates/c/tests/radio.rs", &["bluetooth"]),
                target("speed", "bench", "crates/c/benches/speed.rs", &[]),
                target("demo", "example", "crates/c/examples/demo.rs", &[]),
                skipped,
                target("either", "test", "crates/c/tests/either.rs", &[]),
            ],
            &[("network", &[]), ("bluetooth", &[]), ("real-world", &[])],
        )]);
        let inventory = Inventory::read(&workspace, &fuzz(), Path::new("/r"), &source);
        let found = inventory.findings.join("\n");
        for said in [
            "c/radio (crates/c/tests/radio.rs): its file could not be read",
            "c/speed (crates/c/benches/speed.rs) is a bench target, which no stage runs",
            "c/demo (crates/c/examples/demo.rs) is a example target",
            "c/skipped (crates/c/tests/skipped.rs) is a test target with `test = false`",
            "c/either (crates/c/tests/either.rs): gates the file by a predicate",
            "c, feature network gates none of its targets",
            "c, feature real-world turns on none of its test targets",
        ] {
            assert!(found.contains(said), "{said}\n{found}");
        }
        // The product's own feature is no test's gate.
        assert!(!found.contains("feature bluetooth"), "{found}");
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
        let inventory = Inventory::read(&gated, &fuzz(), Path::new("/r"), &source);
        assert_eq!(
            inventory.findings,
            [
                "a/plain (crates/a/tests/plain.rs) is gated on bluetooth, which no suite runs: \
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
                &["bluetooth"],
            )],
            &[("bluetooth", &[])],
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
        let source =
            |path: &str| (path == "crates/m/tests/world.rs").then(|| b"fn t() {}\n".to_vec());
        let inventory = Inventory::read(&workspace, &fuzz, Path::new("/r"), &source);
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
