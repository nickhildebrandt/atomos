// SPDX-License-Identifier: Apache-2.0

//! [`TEST_SURFACE`], C-CRYPTO-3: a crate's test-only surface -- a feature
//! that opens a test double, a stand-in for a component, a key of its own
//! or a way past a check -- is turned on by no build that ships (CONTRIBUTING
//! §4, "The one cryptography crate", and §7, "A reader behind an outer
//! layer is fuzzed past it").
//!
//! A fuzz target passes a layer under a key -- a MAC, a binder, a
//! signature -- or a check -- a CRC, the check words of a code -- by
//! applying it itself; where only the product's crate holds the key's
//! derivation or the check, the crate hands the target the computation
//! behind a feature of its own, `harness`; a crate that drives a protocol's
//! other half hands the target a reference peer the same way. A test of
//! another crate may need a helper that does what no program may: fill in
//! the choices a person makes. Such a feature hands out what the crate
//! exists to keep. So every feature of every member -- but `default`,
//! cargo's name for the set a dependent gets unasked, judged by what it
//! turns on -- stands, in its crate's own manifest, in exactly one of three
//! lists of `[package.metadata.atomos]`:
//!
//! ```toml
//! [package.metadata.atomos]
//! fuzzing-only = ["harness"]
//! shipped = ["audit"]
//! testing-only = ["recommended"]
//! ```
//!
//! A feature in none, or in two, is a finding: no feature is shipped by a
//! crate's forgetting. [`FUZZING_ONLY`]'s features no build root of the
//! main workspace turns on -- the fuzz targets turn them on, and the
//! feature-gated test run of the CI (`cargo test --features`, a command's
//! flag and no root); [`TESTING_ONLY`]'s only the workspace's tests' root
//! ([`TESTS`]) may turn on -- a test's helper, or a gate of tests on what
//! is outside the machine (§5d rule 33); [`SHIPPED`]'s any root may. The
//! rule holds the build roots to that, as the file of what cargo resolves
//! says (`crates/atomos-epoch/data/resolved-features.tsv`, which the `deps`
//! stage's job of the derived files holds byte for byte to cargo's own
//! resolution, decision 0159): the workspace, the workspace with its tests'
//! dependencies, and each program whose build works out a cache epoch. The
//! workspace's own root, its programs without their tests, turns on what
//! any one program's build does, so no shipped program is missed. So a
//! crate that turns a fenced feature on, by its dependency's features, the
//! workspace's entry, a feature of its own or a test's dependency, is found
//! however it does: what is judged is what cargo unifies, never a
//! manifest's text. The fuzz targets' workspace, `fuzz/`, is no root of
//! the file.
//!
//! A feature named `harness` is §7's name for the fuzz targets' harness, so
//! a crate whose `harness` its `fuzzing-only` does not name is a finding:
//! a harness is fenced by construction. A name a list holds that is no
//! feature of the crate's is a finding (a list of nothing), and so is a
//! list of another form. Where a crate fences a feature and the file is not
//! there or not in its form, the rule fails closed. A workspace whose
//! crates fence none has nothing to judge in the file. An absence that is
//! the security property itself (class S, decision 0279), as C-CRYPTO-2's.

use std::collections::BTreeMap;

use atomos_cargo::resolved::{self, NONE, TESTS};
use atomos_cargo_workspace::manifest::{FUZZING_ONLY, SHIPPED, TESTING_ONLY};

use crate::manifests;
use crate::{Case, Class, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id.
const ID: &str = "C-CRYPTO-3";

/// The name a crate gives the feature that opens its harness for the fuzz
/// targets (CONTRIBUTING §7): always in [`FUZZING_ONLY`].
const HARNESS: &str = "harness";

/// Cargo's name for the features a dependent gets unasked: no feature of
/// its own, judged by the features it turns on.
const DEFAULT: &str = "default";

/// Each crate's fenced features by its package's name: its manifest's
/// path, and each feature with the fence that names it.
type Fenced<'tree> = BTreeMap<String, (&'tree str, Vec<(String, Fence)>)>;

/// A fence of `[package.metadata.atomos]` around a crate's features, and
/// where they may be turned on; a feature in [`SHIPPED`] has none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fence {
    /// [`FUZZING_ONLY`]: by no build root.
    FuzzingOnly,
    /// [`TESTING_ONLY`]: by the workspace's tests' root alone.
    TestingOnly,
}

impl Fence {
    /// The list's key in `[package.metadata.atomos]`.
    const fn key(self) -> &'static str {
        match self {
            Self::FuzzingOnly => FUZZING_ONLY,
            Self::TestingOnly => TESTING_ONLY,
        }
    }

    /// Whether the build root `root` may turn the fence's features on.
    fn admits(self, root: &str) -> bool {
        match self {
            Self::FuzzingOnly => false,
            Self::TestingOnly => root == TESTS,
        }
    }

    /// Who alone may turn the fence's features on, as a finding says it.
    const fn reserved(self) -> &'static str {
        match self {
            Self::FuzzingOnly => {
                "no build root may turn it on; the fuzz targets and the CI's feature-gated \
                 test run alone do"
            }
            Self::TestingOnly => "a test's build alone may turn it on, never a program's",
        }
    }
}

/// The three lists of `[package.metadata.atomos]`, in the order a crate's
/// are read: each key, and the fence its features stand behind.
const LISTS: [(&str, Option<Fence>); 3] = [
    (FUZZING_ONLY, Some(Fence::FuzzingOnly)),
    (TESTING_ONLY, Some(Fence::TestingOnly)),
    (SHIPPED, None),
];

/// A finding of the rule at line `line` of `path`.
fn finding(path: &str, line: usize, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    }
}

/// Each crate's fenced features; what cannot be read, names no feature of
/// the crate's, leaves a feature in no list or in two, or a [`HARNESS`]
/// out of [`FUZZING_ONLY`], pushed to `found`.
fn fenced<'tree>(tree: &'tree Tree, found: &mut Vec<Finding>) -> Fenced<'tree> {
    let mut fenced = BTreeMap::new();
    for path in manifests::crate_manifests(tree) {
        let table = match manifests::toml_of(tree, path, ID) {
            Ok(table) => table,
            Err(unread) => {
                found.push(unread);
                continue;
            }
        };
        let name = manifests::package_name(&table).unwrap_or(path).to_owned();
        let own = table.get("features").and_then(toml::Value::as_table);
        let section = table
            .get("package")
            .and_then(|package| package.get("metadata"))
            .and_then(|metadata| metadata.get("atomos"));
        let mut features = Vec::new();
        for (key, fence) in LISTS {
            let Some(listed) = section.and_then(|section| section.get(key)) else {
                continue;
            };
            let Some(listed) = listed.as_array().and_then(|listed| {
                listed
                    .iter()
                    .map(|feature| feature.as_str().map(str::to_owned))
                    .collect::<Option<Vec<String>>>()
            }) else {
                found.push(finding(
                    path,
                    0,
                    format!("{name}'s `{key}` is no list of the names of its features"),
                ));
                continue;
            };
            for feature in listed {
                if !own.is_some_and(|own| own.contains_key(&feature)) {
                    found.push(finding(
                        path,
                        0,
                        format!(
                            "{name}'s `{key}` names `{feature}`, no feature of its [features]: a \
                             list of nothing"
                        ),
                    ));
                }
                features.push((feature, key, fence));
            }
        }
        placed(path, &name, own, &features, found);
        let features: Vec<(String, Fence)> = features
            .into_iter()
            .filter_map(|(feature, _, fence)| fence.map(|fence| (feature, fence)))
            .collect();
        if !features.is_empty() {
            fenced.insert(name, (path, features));
        }
    }
    fenced
}

/// Each feature of a crate's own `[features]` -- in the manifest at
/// `path`, of the package `name` -- standing in exactly one of the lists
/// `features` were read from, and a [`HARNESS`] in [`FUZZING_ONLY`]; what
/// is not, pushed to `found`.
fn placed(
    path: &str,
    name: &str,
    own: Option<&toml::Table>,
    features: &[(String, &str, Option<Fence>)],
    found: &mut Vec<Finding>,
) {
    for feature in own
        .into_iter()
        .flat_map(toml::Table::keys)
        .filter(|feature| *feature != DEFAULT)
    {
        let lists: Vec<&str> = features
            .iter()
            .filter(|(listed, _, _)| listed == feature)
            .map(|(_, key, _)| *key)
            .collect();
        match lists.as_slice() {
            [_] => {}
            [] => found.push(finding(
                path,
                0,
                format!(
                    "{name}'s feature `{feature}` stands in none of `{FUZZING_ONLY}`, \
                     `{TESTING_ONLY}` and `{SHIPPED}` of its [package.metadata.atomos]: each \
                     feature stands in exactly one"
                ),
            )),
            [first, second, ..] => found.push(finding(
                path,
                0,
                format!(
                    "{name}'s feature `{feature}` stands in both `{first}` and `{second}`: \
                     each feature stands in exactly one"
                ),
            )),
        }
    }
    if own.is_some_and(|own| own.contains_key(HARNESS))
        && !features
            .iter()
            .any(|(feature, _, fence)| feature == HARNESS && *fence == Some(Fence::FuzzingOnly))
    {
        found.push(finding(
            path,
            0,
            format!(
                "{name}'s feature `{HARNESS}` is in no `{FUZZING_ONLY}` of its \
                 [package.metadata.atomos]: a harness is the fuzz targets' alone, fenced \
                 from every build root"
            ),
        ));
    }
}

/// C-CRYPTO-3: no build root of the main workspace turns on a feature a
/// crate names [`FUZZING_ONLY`], and none but the tests' one it names
/// [`TESTING_ONLY`].
fn held(tree: &Tree) -> Vec<Finding> {
    let mut found = Vec::new();
    let fenced = fenced(tree, &mut found);
    if fenced.is_empty() {
        // A workspace whose crates fence none has nothing to judge here.
        return found;
    }
    let Some(bytes) = tree.file(resolved::PATH) else {
        found.push(finding(
            resolved::PATH,
            0,
            format!(
                "{} is not there, so what the build roots turn on in the crates that fence \
                 features cannot be read; `{}` writes it",
                resolved::PATH,
                resolved::REGENERATE
            ),
        ));
        return found;
    };
    let Some(text) = std::str::from_utf8(bytes).ok() else {
        found.push(finding(
            resolved::PATH,
            0,
            format!("{} is no UTF-8", resolved::PATH),
        ));
        return found;
    };
    let read = match resolved::read(text) {
        Ok(read) => read,
        Err(refused) => {
            found.push(finding(
                resolved::PATH,
                refused.line,
                format!(
                    "{} is not in its form: line {} is {}",
                    resolved::PATH,
                    refused.line,
                    refused.form
                ),
            ));
            return found;
        }
    };
    for (root, rows) in &read.roots {
        for (package, features) in rows {
            let name = package
                .split_once(' ')
                .map_or(package.as_str(), |(name, _)| name);
            let Some((path, only)) = fenced.get(name) else {
                continue;
            };
            if features == NONE {
                continue;
            }
            let row = format!("{root}\t{package}\t{features}");
            let line = text
                .lines()
                .position(|line| line == row)
                .map_or(0, |at| at + 1);
            for on in features.split(',') {
                for (_, fence) in only.iter().filter(|(feature, _)| feature == on) {
                    if fence.admits(root) {
                        continue;
                    }
                    found.push(finding(
                        resolved::PATH,
                        line,
                        format!(
                            "the build root {root} turns on {name}'s feature `{on}`, which {path} \
                             names `{}`: it opens the crate's test-only surface, and {}",
                            fence.key(),
                            fence.reserved()
                        ),
                    ));
                }
            }
        }
    }
    found
}

/// The policy, naming its feature `harness` only the fuzz targets may turn
/// on, and its `audit` shipped (the test daemon's, C-CRYPTO-2).
const THE_POLICY: (&str, &str) = (
    "crates/atomos-cryptography/Cargo.toml",
    "[package]\nname = \"atomos-cryptography\"\n\n[package.metadata.atomos]\nfuzzing-only = [\"harness\"]\nshipped = [\"audit\"]\n\n[features]\naudit = []\nharness = []\n",
);

/// The ACME crate, naming its reference store and authority, `harness`,
/// only the fuzz targets may turn on.
const THE_ACME_CRATE: (&str, &str) = (
    "crates/atomos-acme/Cargo.toml",
    "[package]\nname = \"atomos-acme\"\n\n[package.metadata.atomos]\nfuzzing-only = [\"harness\"]\n\n[features]\nharness = []\n",
);

/// The recovery code's crate, naming its way past the check words,
/// `harness`, only the fuzz targets may turn on.
const THE_RECOVERY_CRATE: (&str, &str) = (
    "crates/atomos-recovery/Cargo.toml",
    "[package]\nname = \"atomos-recovery\"\n\n[package.metadata.atomos]\nfuzzing-only = [\"harness\"]\n\n[features]\nharness = []\n",
);

/// The configuration's crate, naming its filler of a person's choices,
/// `recommended`, only a test's build may turn on.
const THE_CONFIGURATION: (&str, &str) = (
    "crates/atomos-config/Cargo.toml",
    "[package]\nname = \"atomos-config\"\n\n[package.metadata.atomos]\ntesting-only = [\"recommended\"]\n\n[features]\nrecommended = []\n",
);

/// The replacement's crate, naming its seam `fault-injection` only the
/// tests may turn on.
const THE_SEAM: (&str, &str) = (
    "crates/atomos-syscall-process/Cargo.toml",
    "[package]\nname = \"atomos-syscall-process\"\n\n[package.metadata.atomos]\ntesting-only = [\"fault-injection\"]\n\n[features]\nfault-injection = []\n",
);

/// The rule.
pub(crate) const TEST_SURFACE: Rule = Rule {
    id: ID,
    paragraph: ID,
    holds: "every feature of every member stands in exactly one of its manifest's lists fuzzing-only, testing-only and shipped in [package.metadata.atomos], every feature named harness in fuzzing-only; no build root of the main workspace turns on a fuzzing-only feature -- a harness that opens a keyed layer, a check or a reference peer for the fuzz targets -- and none but the workspace's tests a testing-only one, as the resolved features cargo unifies say",
    // The absence is the security property itself: a build of a product
    // that holds what the crate exists to keep (decision 0279, class S).
    class: Class::Security,
    set: Set::Deps,
    // What every root turns on, read from the resolution and every
    // member's manifest.
    reach: Reach::Tree,
    places: &["crates/"],
    reads: Reads::Text,
    check: held,
    breakers: &[
        Case {
            name: "a build root that turns the feature on",
            files: &[
                THE_POLICY,
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-cryptography 0.1.0\taudit,harness\nworkspace\tatomos-vault 0.1.0\t-\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a test's build that turns it on alone",
            files: &[
                THE_POLICY,
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-cryptography 0.1.0\taudit\nworkspace-tests\tatomos-cryptography 0.1.0\tharness\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a member that turns on the ACME harness through a dependency's features",
            files: &[
                THE_ACME_CRATE,
                (
                    "crates/atomos-certificates/Cargo.toml",
                    "[package]\nname = \"atomos-certificates\"\n\n[package.metadata.atomos]\nshipped = [\"issue\"]\n\n[dependencies]\natomos-acme = { workspace = true }\n\n[features]\nissue = [\"atomos-acme/harness\"]\n",
                ),
                (
                    "crates/atomos-node/Cargo.toml",
                    "[package]\nname = \"atomos-node\"\n\n[dependencies]\natomos-certificates = { features = [\"issue\"], workspace = true }\n",
                ),
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-acme 0.1.0\tharness\nworkspace\tatomos-certificates 0.1.0\tissue\nworkspace\tatomos-node 0.1.0\t-\natomos-node\tatomos-acme 0.1.0\tharness\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a member that turns on the recovery code's harness through a dependency's features",
            files: &[
                THE_RECOVERY_CRATE,
                (
                    "crates/atomos-vault/Cargo.toml",
                    "[package]\nname = \"atomos-vault\"\n\n[dependencies]\natomos-recovery = { features = [\"harness\"], workspace = true }\n",
                ),
                (
                    "crates/atomos-cli/Cargo.toml",
                    "[package]\nname = \"atomos-cli\"\n\n[dependencies]\natomos-vault = { workspace = true }\n",
                ),
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-recovery 0.1.0\tharness\nworkspace\tatomos-vault 0.1.0\t-\natomos-cli\tatomos-recovery 0.1.0\tharness\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a program's build that turns on a test's helper",
            files: &[
                THE_CONFIGURATION,
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-config 0.1.0\trecommended\nworkspace-tests\tatomos-config 0.1.0\trecommended\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a harness its crate fences in no list",
            files: &[
                (
                    "crates/atomos-recovery/Cargo.toml",
                    "[package]\nname = \"atomos-recovery\"\n\n[package.metadata.atomos]\ndomain = \"foundation\"\n\n[features]\nharness = []\n",
                ),
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-recovery 0.1.0\t-\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a harness fenced for the tests alone",
            files: &[
                (
                    "crates/atomos-acme/Cargo.toml",
                    "[package]\nname = \"atomos-acme\"\n\n[package.metadata.atomos]\ntesting-only = [\"harness\"]\n\n[features]\nharness = []\n",
                ),
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-acme 0.1.0\t-\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a feature in no list",
            files: &[(
                "crates/atomos-vault/Cargo.toml",
                "[package]\nname = \"atomos-vault\"\n\n[package.metadata.atomos]\nshipped = [\"tpm\"]\n\n[features]\nfixed-key = []\ntpm = []\n",
            )],
            links: &[],
        },
        Case {
            name: "a feature in two lists",
            files: &[
                (
                    "crates/atomos-config/Cargo.toml",
                    "[package]\nname = \"atomos-config\"\n\n[package.metadata.atomos]\nshipped = [\"recommended\"]\ntesting-only = [\"recommended\"]\n\n[features]\nrecommended = []\n",
                ),
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-config 0.1.0\t-\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a fence named but the resolution not there",
            files: &[THE_POLICY],
            links: &[],
        },
        Case {
            name: "a list of no feature of the crate's",
            files: &[
                (
                    "crates/atomos-cryptography/Cargo.toml",
                    "[package]\nname = \"atomos-cryptography\"\n\n[package.metadata.atomos]\nfuzzing-only = [\"harnes\"]\n\n[features]\nharness = []\n",
                ),
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-cryptography 0.1.0\t-\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a list that is no list",
            files: &[
                (
                    "crates/atomos-config/Cargo.toml",
                    "[package]\nname = \"atomos-config\"\n\n[package.metadata.atomos]\ntesting-only = \"recommended\"\n\n[features]\nrecommended = []\n",
                ),
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-config 0.1.0\t-\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a resolution not in its form",
            files: &[
                THE_POLICY,
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "workspace\tatomos-cryptography 0.1.0\taudit\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a build root but the tests' that turns a testing-only feature on",
            files: &[
                THE_SEAM,
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-syscall-process 0.1.0\tfault-injection\nworkspace-tests\tatomos-syscall-process 0.1.0\tfault-injection\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a testing-only fence that is no list",
            files: &[
                (
                    "crates/atomos-syscall-process/Cargo.toml",
                    "[package]\nname = \"atomos-syscall-process\"\n\n[package.metadata.atomos]\ntesting-only = \"fault-injection\"\n\n[features]\nfault-injection = []\n",
                ),
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-syscall-process 0.1.0\t-\n",
                ),
            ],
            links: &[],
        },
    ],
    passers: &[
        Case {
            name: "the tests' build alone turns a testing-only feature on",
            files: &[
                THE_SEAM,
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-syscall-process 0.1.0\t-\nworkspace-tests\tatomos-syscall-process 0.1.0\tfault-injection\natomos-cli\tatomos-syscall-process 0.1.0\t-\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "every root leaves the fenced feature off, another feature of the crate on",
            files: &[
                THE_POLICY,
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-cryptography 0.1.0\taudit\nworkspace\tatomos-harnessed 0.1.0\tharness\nworkspace-tests\tatomos-cryptography 0.1.0\taudit\natomos-cli\tatomos-cryptography 0.1.0\t-\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the tests' build alone turns on a test's helper",
            files: &[
                THE_CONFIGURATION,
                THE_ACME_CRATE,
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-acme 0.1.0\t-\nworkspace\tatomos-config 0.1.0\t-\nworkspace-tests\tatomos-acme 0.1.0\t-\nworkspace-tests\tatomos-config 0.1.0\trecommended\natomos-cli\tatomos-config 0.1.0\t-\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a workspace whose features all ship, without the resolution",
            files: &[
                (
                    "crates/atomos-vault/Cargo.toml",
                    "[package]\nname = \"atomos-vault\"\n\n[package.metadata.atomos]\ndomain = \"foundation\"\nshipped = [\"tpm\"]\n\n[features]\ndefault = [\"tpm\"]\ntpm = []\n",
                ),
                (
                    "crates/atomos-time/Cargo.toml",
                    "[package]\nname = \"atomos-time\"\n",
                ),
            ],
            links: &[],
        },
    ],
};

#[cfg(test)]
mod tests {
    use atomos_cargo::resolved;
    use atomos_testkit::workspace::crate_directories;

    use super::Fence;
    use crate::Tree;

    /// Verifies: C-CRYPTO-3 never passes emptily on atomos's own workspace,
    /// and fences each crate's test-only surface. Technique: a test of the
    /// repository itself. Oracle: the brief of harnessfences, 2026-12-27
    /// (the coordinator's ruling R6 of coretech-r31), and the coordinator's
    /// ruling on its review, 2026-12-28 -- every feature in exactly one
    /// list; every `harness` fenced for the fuzz targets; `atomos-config`'s
    /// filler of a person's choices and every gate of tests on what is
    /// outside the machine (§5d rule 33) for the tests; the ruling of
    /// fuzzsecretfork's fix, 2026-12-29 -- `atomos-ntp`'s fixed key set and
    /// cookie nonce, behind its `harness`, for the fuzz targets; and no
    /// build root that may not turn one on does.
    #[test]
    fn atomos_s_own_workspace_fences_each_test_only_surface_and_leaves_it_off() {
        // The resolution, named beneath the repository as it is read.
        let mut tree = Tree::new();
        tree.insert(
            resolved::PATH.to_owned(),
            std::fs::read(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../crates/atomos-epoch/data/resolved-features.tsv"
            ))
            .expect("the resolution"),
        );
        let crates = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../crates"));
        for directory in crate_directories(crates).expect("the crates listed") {
            let within = directory.strip_prefix(crates).expect("under the crates");
            tree.insert(
                format!("crates/{}/Cargo.toml", within.to_string_lossy()),
                std::fs::read(directory.join("Cargo.toml")).expect("a manifest"),
            );
        }
        let mut found = Vec::new();
        let fenced = super::fenced(&tree, &mut found);
        assert!(found.is_empty(), "{found:?}");
        let listed: Vec<(&str, &str, Fence)> = fenced
            .iter()
            .flat_map(|(name, (_, features))| {
                features
                    .iter()
                    .map(move |(feature, fence)| (name.as_str(), feature.as_str(), *fence))
            })
            .collect();
        assert_eq!(
            listed,
            [
                ("atomos-acme", "harness", Fence::FuzzingOnly),
                ("atomos-archive-read", "harness", Fence::FuzzingOnly),
                ("atomos-cli", "qemu", Fence::TestingOnly),
                ("atomos-cli", "real-world", Fence::TestingOnly),
                ("atomos-compositor", "lock-role", Fence::TestingOnly),
                ("atomos-config", "recommended", Fence::TestingOnly),
                ("atomos-cryptography", "harness", Fence::FuzzingOnly),
                ("atomos-cryptography", "network", Fence::TestingOnly),
                ("atomos-dbus", "harness", Fence::FuzzingOnly),
                ("atomos-http", "harness", Fence::FuzzingOnly),
                ("atomos-manual-build", "network", Fence::TestingOnly),
                ("atomos-modules", "network", Fence::TestingOnly),
                ("atomos-ntp", "harness", Fence::FuzzingOnly),
                ("atomos-oci", "network", Fence::TestingOnly),
                ("atomos-pdf-interpret", "network", Fence::TestingOnly),
                ("atomos-pdf-syntax", "network", Fence::TestingOnly),
                ("atomos-pipewire", "harness", Fence::FuzzingOnly),
                ("atomos-recovery", "harness", Fence::FuzzingOnly),
                ("atomos-scan", "network", Fence::TestingOnly),
                ("atomos-syscall", "kms", Fence::TestingOnly),
                (
                    "atomos-syscall-process",
                    "fault-injection",
                    Fence::TestingOnly
                ),
                ("atomos-testkit", "network", Fence::TestingOnly),
                ("atomos-testkit", "qemu", Fence::TestingOnly),
                ("atomos-wayland", "harness", Fence::FuzzingOnly),
                ("atomos-wayland", "reference", Fence::TestingOnly),
            ]
        );
        let judged = super::held(&tree);
        assert!(judged.is_empty(), "{judged:?}");
    }

    /// Verifies: a test-only feature is admitted by the tests' build root
    /// alone, a fuzzing-only one by none. Technique: decision table, both
    /// lists by the workspace's three kinds of root. Oracle: the rule's
    /// definition (CONTRIBUTING §4, C-CRYPTO-3).
    #[test]
    fn the_tests_root_alone_admits_a_test_only_feature_and_no_root_a_fuzzing_only_one() {
        for (fence, root, admitted) in [
            (Fence::FuzzingOnly, "workspace", false),
            (Fence::FuzzingOnly, resolved::TESTS, false),
            (Fence::FuzzingOnly, "atomos-cli", false),
            (Fence::TestingOnly, "workspace", false),
            (Fence::TestingOnly, resolved::TESTS, true),
            (Fence::TestingOnly, "atomos-cli", false),
        ] {
            assert_eq!(fence.admits(root), admitted, "{fence:?} in {root}");
        }
    }

    /// Verifies: C-CRYPTO-3 fails closed on what it cannot read. Technique:
    /// fault injection, one file a case: a manifest that is no TOML, and a
    /// resolution that is no UTF-8 beside a crate that fences a feature.
    /// Oracle: the rule's definition (fail closed).
    #[test]
    fn a_manifest_or_a_resolution_the_rule_cannot_read_is_a_finding() {
        let mut tree = Tree::new();
        tree.insert("crates/atomos-vault/Cargo.toml", "[package\nname =");
        let found = super::held(&tree);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].path, "crates/atomos-vault/Cargo.toml");
        let mut tree = Tree::new();
        tree.insert(
            "crates/atomos-cryptography/Cargo.toml",
            "[package]\nname = \"atomos-cryptography\"\n\n[package.metadata.atomos]\nfuzzing-only = [\"harness\"]\n\n[features]\nharness = []\n",
        );
        tree.insert(resolved::PATH, b"inputs\t\xff\n".to_vec());
        let found = super::held(&tree);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].message.ends_with("is no UTF-8"), "{found:?}");
    }
}
