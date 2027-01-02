// SPDX-License-Identifier: Apache-2.0

//! [`WEAKENING`], C-CRYPTO-3: a crate's weakening feature is turned on only
//! by its sanctioned builder -- a dev-dependency, or the fuzz targets'
//! workspace (CONTRIBUTING §4, "The one cryptography crate", and §7, "A
//! reader behind an outer layer is fuzzed past it"; roadmap M4.62).
//!
//! A weakening feature hands out what its crate exists to keep: a keyed
//! computation a fuzz target applies to pass a layer under a key -- a MAC,
//! a binder, a signature -- or a test's key of an algorithm it names, of no
//! row of the register of keys. So every feature of every member -- but
//! `default`, cargo's name for the set a dependent gets unasked, judged by
//! the features it turns on -- stands, in its crate's own manifest, in
//! exactly one of three lists of `[package.metadata.atomos]`, and a
//! feature in none, or in two, is a finding: no feature reaches a program
//! by its crate's forgetting. Which builder may turn the features of each
//! list on is one list in code, [`SANCTIONED`]:
//!
//! - **The fuzz targets' workspace** turns on every feature a crate's own
//!   manifest names `fuzzing-only`, `atomos-cryptography`'s `harness` the
//!   first, and every other crate's `harness`, a way past a check or to a
//!   reference peer -- `atomos-acme`'s, `atomos-archive-read`'s,
//!   `atomos-dbus`'s, `atomos-http`'s, `atomos-ntp`'s, `atomos-pipewire`'s,
//!   `atomos-recovery`'s and `atomos-wayland`'s wire driver:
//!
//!   ```toml
//!   [package.metadata.atomos]
//!   fuzzing-only = ["harness"]
//!   ```
//!
//!   No build root of the main workspace may.
//! - **A dev-dependency** turns on every feature a crate's own manifest
//!   names `testing-only` -- a seam a crate opens for tests alone, the
//!   replacement's crashes, `atomos-syscall-process`'s `fault-injection`
//!   (CONTRIBUTING.md §5d rule 52), and `atomos-compositor`'s `harness`,
//!   which grants a test's session the lock role no unit of its image has
//!   (`Session::grant_lock_role`, roadmap M22.109), a test's helper --
//!   `atomos-config`'s `recommended`, `atomos-wayland`'s `reference` -- and
//!   a gate of tests on what is outside the machine ([`GATES`]: `network`,
//!   `qemu`, `real-world`, `kms`), and the tests' own TPM on the loopback,
//!   `atomos-tss2`'s and `atomos-cryptography`'s `tpm-emulator` (roadmap
//!   M4.302) -- and the feature the rule's own list names,
//!   `atomos-cryptography`'s `probe`, which compiles `KeyKind::probe`: the
//!   root of the workspace with its tests' dependencies alone may, where
//!   the tests that use them are built, no root a program is built in.
//! - **Any build** may turn on a feature its crate's own manifest names
//!   `shipped`, what any build may be made with -- `atomos-cryptography`'s
//!   `tpm` and the TLS checker's `audit`, which C-CRYPTO-2 holds to the
//!   test daemon, the codecs of the archive crates, `atomos-engine`'s
//!   `bzip2`, a side of the Wayland protocols:
//!
//!   ```toml
//!   [package.metadata.atomos]
//!   fuzzing-only = ["harness"]
//!   shipped = ["audit", "tpm"]
//!   testing-only = ["network", "tpm-emulator"]
//!   ```
//!
//! A feature the rule's own list names, `atomos-cryptography`'s `probe`,
//! stands in that list, and in none of its crate's: a test's key is never
//! listed `shipped` as well. Where the crate is there without it, the rule
//! says it cannot tell: the feature taken out, or renamed past the list.
//!
//! What is judged is what cargo unifies, never a manifest's text: the file
//! of what cargo resolves for each build root of the main workspace -- the
//! workspace, the workspace with its tests' dependencies, and each program
//! whose build works out a cache epoch
//! (`crates/atomos-epoch/data/resolved-features.tsv`, which the `deps`
//! stage's job of the derived files holds byte for byte to cargo's own
//! resolution, decision 0159). So a crate that turns a feature on -- by its
//! dependency's features, the workspace's entry, a feature of its own, a
//! build script's dependency, or the policy's `default` -- is found however
//! it does. The fuzz targets' workspace is no root of the file. What the
//! rule cannot see, said: a feature turned on under a target's table for a
//! platform other than the one cargo resolves for -- the build's own,
//! x86_64 Linux, the one platform atomos compiles for -- which no build
//! of atomos's compiles either.
//!
//! A name of a list that is no feature of the crate's, a list of nothing,
//! is a finding, and so is a list of another form. A gate its
//! `testing-only` leaves out is refused where the rule's own words name
//! it: a crate's feature of a name [`GATES`] holds is a gate no root is
//! fenced from unless `testing-only` lists it, even where `shipped` does.
//! Where a weakening feature is known and the file is not there or not in
//! its form, the rule fails closed. A workspace without one has nothing to
//! fence. An absence that is the security property itself (class S,
//! decision 0279), as C-CRYPTO-2's.

use std::collections::BTreeMap;

use atomos_cargo::resolved::{self, NONE, WITH_TESTS};
use atomos_cargo_workspace::manifest::{FEATURE_LISTS, FUZZING_ONLY, TESTING_ONLY};

use crate::manifests;
use crate::{Case, Class, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id.
const ID: &str = "C-CRYPTO-3";

/// Cargo's name for the features a dependent gets unasked: no feature of
/// its own, judged by the features it turns on.
const DEFAULT: &str = "default";

/// The names of the gates of tests on what is outside the machine -- the
/// network, a QEMU machine, the world's servers, a display's hardware
/// (CONTRIBUTING.md §5d rule 33): a crate's feature of one of these names
/// is a gate, which its `testing-only` lists.
const GATES: [&str; 4] = ["network", "qemu", "real-world", "kms"];

/// The builder a weakening feature is sanctioned to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Builder {
    /// The fuzz targets' workspace, which is no root of the resolution:
    /// no build root of the main workspace may turn the feature on.
    Fuzzing,
    /// A dev-dependency: the root of the workspace with its tests'
    /// dependencies alone may.
    Testing,
}

impl Builder {
    /// Whether the build root `root` may turn the feature on.
    fn admits(self, root: &str) -> bool {
        match self {
            Self::Fuzzing => false,
            Self::Testing => root == WITH_TESTS,
        }
    }

    /// The builder, as a finding names it.
    fn said(self) -> &'static str {
        match self {
            Self::Fuzzing => "the fuzz targets' workspace",
            Self::Testing => "a dev-dependency",
        }
    }
}

/// Where the weakening features of a row of [`SANCTIONED`] are named.
#[derive(Debug, Clone, Copy)]
enum Named {
    /// By each crate's own manifest, under this key of
    /// `[package.metadata.atomos]`.
    Marker(&'static str),
    /// By the list itself: a package and its feature, which stands in no
    /// list of its crate's.
    Listed {
        /// The package.
        package: &'static str,
        /// Its feature.
        feature: &'static str,
    },
}

/// A row of [`SANCTIONED`]: the features, their builder, and what they
/// hand out.
struct Sanctioned {
    /// Where its features are named.
    named: Named,
    /// Who may turn them on.
    builder: Builder,
    /// What they hand out, as a finding says it.
    opens: &'static str,
}

/// Which builder may turn each weakening feature on; the features of the
/// third list, `shipped`, any build may.
static SANCTIONED: [Sanctioned; 3] = [
    Sanctioned {
        named: Named::Marker(FUZZING_ONLY),
        builder: Builder::Fuzzing,
        opens: "it opens a keyed layer for the fuzz targets",
    },
    Sanctioned {
        named: Named::Marker(TESTING_ONLY),
        builder: Builder::Testing,
        opens: "it opens a seam for the tests, which no program may hold",
    },
    Sanctioned {
        named: Named::Listed {
            package: "atomos-cryptography",
            feature: "probe",
        },
        builder: Builder::Testing,
        opens: "a test's key of no row of the register of keys (roadmap M4.62)",
    },
];

/// The rule's own list, as a finding names it beside a crate's lists.
const LISTED: &str = "C-CRYPTO-3's own list";

/// A weakening feature found in the tree: who names it, and its row.
struct Weakening {
    /// Who names it a weakening feature, as a finding says it.
    source: String,
    /// Its row of [`SANCTIONED`].
    row: &'static Sanctioned,
}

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

/// The gates of tests on what is outside the machine ([`GATES`]) the crate
/// of `table`, at `path` and named `name`, has and its `testing-only` does
/// not list, pushed to `found`: no build root is fenced from them.
fn unfenced_gates(
    table: &toml::Table,
    (path, name): (&str, &str),
    has: impl Fn(&str) -> bool,
    found: &mut Vec<Finding>,
) {
    let marked: Vec<&str> = table
        .get("package")
        .and_then(|package| package.get("metadata"))
        .and_then(|metadata| metadata.get("atomos"))
        .and_then(|facts| facts.get(TESTING_ONLY))
        .and_then(toml::Value::as_array)
        .map_or_else(Vec::new, |listed| {
            listed.iter().filter_map(toml::Value::as_str).collect()
        });
    for gate in GATES {
        if has(gate) && !marked.contains(&gate) {
            found.push(finding(
                path,
                0,
                format!(
                    "{name}'s feature `{gate}` is a gate of tests on what is outside the \
                     machine, and its `{TESTING_ONLY}` does not list it: no build root is \
                     fenced from it; list it there"
                ),
            ));
        }
    }
}

/// The weakening features found, by their package's name and the
/// feature's.
type Known = BTreeMap<(String, String), Weakening>;

/// Every weakening feature of the tree, by its package's name and the
/// feature's; what cannot be read, refused or told is pushed to `found`,
/// and so is a feature in none of its crate's lists or in more than one.
fn weakenings(tree: &Tree, found: &mut Vec<Finding>) -> Known {
    let mut known = BTreeMap::new();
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
        let has = |feature: &str| own.is_some_and(|own| own.contains_key(feature));
        unfenced_gates(&table, (path, &name), has, found);
        // The lists that name each feature, by the feature, as a finding
        // names them.
        let mut named = BTreeMap::new();
        marked(&table, (path, &name), has, (&mut named, &mut known), found);
        listed((path, &name), has, (&mut named, &mut known), found);
        for feature in own.into_iter().flat_map(|own| own.keys()) {
            if feature == DEFAULT {
                continue;
            }
            match named.get(feature.as_str()).map_or(&[][..], Vec::as_slice) {
                [_] => {}
                [] => found.push(finding(
                    path,
                    0,
                    format!(
                        "{name}'s feature `{feature}` stands in none of its lists `{}`: no \
                         feature reaches a program by its crate's forgetting; list it where \
                         the builds that may turn it on say",
                        FEATURE_LISTS.join("`, `")
                    ),
                )),
                lists => found.push(finding(
                    path,
                    0,
                    format!(
                        "{name}'s feature `{feature}` is named {} times, in {}: a feature \
                         stands in exactly one list, once",
                        lists.len(),
                        lists.join(" and ")
                    ),
                )),
            }
        }
    }
    known
}

/// The features the lists of `table`'s `[package.metadata.atomos]` name,
/// of the crate at `path` named `name`, each into `named` under its list
/// and, where the list is a fence ([`Named::Marker`]), into `known`; a list
/// of another form, or a name of no feature `has`, pushed to `found`.
fn marked<'table>(
    table: &'table toml::Table,
    (path, name): (&str, &str),
    has: impl Fn(&str) -> bool,
    (named, known): (&mut BTreeMap<&'table str, Vec<String>>, &mut Known),
    found: &mut Vec<Finding>,
) {
    let facts = table
        .get("package")
        .and_then(|package| package.get("metadata"))
        .and_then(|metadata| metadata.get("atomos"));
    for key in FEATURE_LISTS {
        let Some(value) = facts.and_then(|facts| facts.get(key)) else {
            continue;
        };
        let Some(features) = value.as_array().and_then(|names| {
            names
                .iter()
                .map(toml::Value::as_str)
                .collect::<Option<Vec<&str>>>()
        }) else {
            found.push(finding(
                path,
                0,
                format!("{name}'s `{key}` is no list of the names of its features"),
            ));
            continue;
        };
        let fence = SANCTIONED
            .iter()
            .find(|row| matches!(row.named, Named::Marker(marker) if marker == key));
        for feature in features {
            if !has(feature) {
                found.push(finding(
                    path,
                    0,
                    format!(
                        "{name}'s `{key}` names `{feature}`, no feature of its [features]: a \
                         list of nothing"
                    ),
                ));
            }
            named.entry(feature).or_default().push(format!("`{key}`"));
            if let Some(row) = fence {
                known.insert(
                    (name.to_owned(), feature.to_owned()),
                    Weakening {
                        source: format!("`{key}` in {path}"),
                        row,
                    },
                );
            }
        }
    }
}

/// The features of the crate at `path` named `name` that the rule's own
/// list names ([`Named::Listed`]), each into `named` under [`LISTED`] and
/// into `known`; one the crate is there without, which `has` denies,
/// pushed to `found`: the rule cannot tell what became of it.
fn listed(
    (path, name): (&str, &str),
    has: impl Fn(&str) -> bool,
    (named, known): (&mut BTreeMap<&str, Vec<String>>, &mut Known),
    found: &mut Vec<Finding>,
) {
    for row in &SANCTIONED {
        let Named::Listed { package, feature } = row.named else {
            continue;
        };
        if name != package {
            continue;
        }
        if !has(feature) {
            found.push(finding(
                path,
                0,
                format!(
                    "{name} has no feature `{feature}`, which {LISTED} sanctions to {} \
                     alone, and no marker of its own says what became of it: the rule cannot \
                     tell whether it was taken out or renamed past the list; change the list \
                     with the crate",
                    row.builder.said()
                ),
            ));
            continue;
        }
        named.entry(feature).or_default().push(LISTED.to_owned());
        known.insert(
            (name.to_owned(), feature.to_owned()),
            Weakening {
                source: LISTED.to_owned(),
                row,
            },
        );
    }
}

/// C-CRYPTO-3: every build root of the main workspace turns on a
/// weakening feature only where its builder is sanctioned.
fn held(tree: &Tree) -> Vec<Finding> {
    let mut found = Vec::new();
    let known = weakenings(tree, &mut found);
    if known.is_empty() {
        // A workspace without a weakening feature has nothing to fence.
        return found;
    }
    let Some(bytes) = tree.file(resolved::PATH) else {
        found.push(finding(
            resolved::PATH,
            0,
            format!(
                "{} is not there, so what the build roots turn on in the crates of weakening \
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
            if features == NONE {
                continue;
            }
            let name = package
                .split_once(' ')
                .map_or(package.as_str(), |(name, _)| name);
            let line = || {
                let row = format!("{root}\t{package}\t{features}");
                text.lines()
                    .position(|line| line == row)
                    .map_or(0, |at| at + 1)
            };
            for on in features.split(',') {
                let Some(weakening) = known.get(&(name.to_owned(), on.to_owned())) else {
                    continue;
                };
                let row = weakening.row;
                if row.builder.admits(root) {
                    continue;
                }
                found.push(finding(
                    resolved::PATH,
                    line(),
                    format!(
                        "the build root {root} turns on {name}'s feature `{on}`, sanctioned to \
                         {} alone by {}: {}",
                        row.builder.said(),
                        weakening.source,
                        row.opens
                    ),
                ));
            }
        }
    }
    found
}

/// The policy, naming its feature `harness` only the fuzz targets may turn
/// on, beside its probe a dev-dependency alone may and its TLS checker any
/// build may.
const THE_POLICY: (&str, &str) = (
    "crates/atomos-cryptography/Cargo.toml",
    "[package]\nname = \"atomos-cryptography\"\n\n[package.metadata.atomos]\nfuzzing-only = [\"harness\"]\nshipped = [\"audit\"]\n\n[features]\naudit = []\nharness = []\nprobe = []\n",
);

/// The replacement's crates, naming its feature `fault-injection` only the
/// tests may turn on.
const THE_SEAM: (&str, &str) = (
    "crates/atomos-syscall-process/Cargo.toml",
    "[package]\nname = \"atomos-syscall-process\"\n\n[package.metadata.atomos]\ntesting-only = [\"fault-injection\"]\n\n[features]\nfault-injection = []\n",
);

/// The compositor, naming its feature `harness`, the tests' way in to the
/// session's own lock, which only the tests may turn on.
const THE_LOCK: (&str, &str) = (
    "crates/atomos-compositor/Cargo.toml",
    "[package]\nname = \"atomos-compositor\"\n\n[package.metadata.atomos]\ntesting-only = [\"harness\"]\n\n[features]\nharness = []\n",
);

/// The ACME crate, naming its feature `harness`, the fuzz targets' reference
/// store and authority, which only they may turn on.
const THE_ACME_HARNESS: (&str, &str) = (
    "crates/atomos-acme/Cargo.toml",
    "[package]\nname = \"atomos-acme\"\n\n[package.metadata.atomos]\nfuzzing-only = [\"harness\"]\n\n[features]\nharness = []\n",
);

/// The configuration crate, naming its feature `recommended`, the tests' one
/// helper, which only the tests may turn on.
const THE_HELPER: (&str, &str) = (
    "crates/atomos-config/Cargo.toml",
    "[package]\nname = \"atomos-config\"\n\n[package.metadata.atomos]\ntesting-only = [\"recommended\"]\n\n[features]\nrecommended = []\n",
);

/// The cryptography crate, naming its TPM on the loopback, `tpm-emulator`,
/// only the tests may turn on, beside the TPM a program reaches.
const THE_EMULATOR: (&str, &str) = (
    "crates/atomos-cryptography/Cargo.toml",
    "[package]\nname = \"atomos-cryptography\"\n\n[package.metadata.atomos]\nshipped = [\"tpm\"]\ntesting-only = [\"tpm-emulator\"]\n\n[features]\ntpm = []\ntpm-emulator = [\"tpm\"]\n",
);

/// The rule.
pub(crate) const WEAKENING: Rule = Rule {
    id: ID,
    paragraph: ID,
    holds: "every feature of every member but default stands in exactly one of its manifest's lists fuzzing-only, testing-only or shipped in [package.metadata.atomos], and a crate's weakening feature is turned on only by its sanctioned builder, as the resolved features cargo unifies for every build root of the main workspace say: a feature a crate's manifest names fuzzing-only in [package.metadata.atomos] -- atomos-cryptography's harness, which opens the link's binder for the fuzz targets, and every other crate's harness -- by the fuzz targets' workspace, no root of the main workspace; a feature it names testing-only -- atomos-syscall-process's fault-injection, atomos-compositor's harness, the lock role granted a test's session, a test's helper such as atomos-config's recommended and atomos-wayland's reference compositor, and a gate of tests on what is outside the machine, which a crate's feature named network, qemu, real-world or kms is and its testing-only lists, and the tests' TPM emulator, atomos-tss2's and atomos-cryptography's tpm-emulator -- and the feature the rule's own list names, atomos-cryptography's probe, a test's key of an algorithm it names, by a dev-dependency, the root of the workspace with its tests' dependencies alone",
    // The absence is the security property itself: a build of a product
    // that holds what the crate exists to keep, or makes a key the
    // register does not hold (decision 0279, class S).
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
            name: "a build root that turns the fuzz targets' feature on",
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
            name: "the workspace's build that turns the probe on",
            files: &[
                THE_POLICY,
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-cryptography 0.1.0\taudit,probe\nworkspace-tests\tatomos-cryptography 0.1.0\taudit,probe\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a program's build that turns the probe on",
            files: &[
                THE_POLICY,
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-cryptography 0.1.0\taudit\natomos-cli\tatomos-cryptography 0.1.0\tprobe\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the listed feature gone from its crate",
            files: &[
                (
                    "crates/atomos-cryptography/Cargo.toml",
                    "[package]\nname = \"atomos-cryptography\"\n\n[features]\nprobing = []\n",
                ),
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-cryptography 0.1.0\t-\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a feature in none of its crate's lists",
            files: &[
                (
                    "crates/atomos-cryptography/Cargo.toml",
                    "[package]\nname = \"atomos-cryptography\"\n\n[package.metadata.atomos]\nfuzzing-only = [\"harness\"]\n\n[features]\nharness = []\nprobing = []\n",
                ),
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-cryptography 0.1.0\t-\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a feature in two of its crate's lists",
            files: &[
                (
                    "crates/atomos-config/Cargo.toml",
                    "[package]\nname = \"atomos-config\"\n\n[package.metadata.atomos]\nshipped = [\"recommended\"]\ntesting-only = [\"recommended\"]\n\n[features]\nrecommended = []\n",
                ),
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-config 0.1.0\t-\nworkspace-tests\tatomos-config 0.1.0\trecommended\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the test's key of the rule's own list listed shipped as well",
            files: &[
                (
                    "crates/atomos-cryptography/Cargo.toml",
                    "[package]\nname = \"atomos-cryptography\"\n\n[package.metadata.atomos]\nshipped = [\"probe\"]\n\n[features]\nprobe = []\n",
                ),
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-cryptography 0.1.0\t-\nworkspace-tests\tatomos-cryptography 0.1.0\tprobe\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a shipped feature that is none of its crate's",
            files: &[
                (
                    "crates/atomos-engine/Cargo.toml",
                    "[package]\nname = \"atomos-engine\"\n\n[package.metadata.atomos]\nshipped = [\"bzip\"]\n\n[features]\nbzip2 = []\n",
                ),
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-engine 0.1.0\t-\n",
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
            name: "a fence of no feature of the crate's",
            files: &[
                (
                    "crates/atomos-cryptography/Cargo.toml",
                    "[package]\nname = \"atomos-cryptography\"\n\n[package.metadata.atomos]\nfuzzing-only = [\"harnes\"]\n\n[features]\nharness = []\nprobe = []\n",
                ),
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-cryptography 0.1.0\t-\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a fence that is no list",
            files: &[
                (
                    "crates/atomos-cryptography/Cargo.toml",
                    "[package]\nname = \"atomos-cryptography\"\n\n[package.metadata.atomos]\nfuzzing-only = \"harness\"\n\n[features]\nharness = []\nprobe = []\n",
                ),
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-cryptography 0.1.0\t-\n",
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
            name: "a shipped program's build that turns the compositor's lock role on",
            files: &[
                THE_LOCK,
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-compositor 0.1.0\t-\nworkspace-tests\tatomos-compositor 0.1.0\tharness\natomos-compositor\tatomos-compositor 0.1.0\tharness\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the workspace's build that turns the compositor's lock role on",
            files: &[
                THE_LOCK,
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-compositor 0.1.0\tharness\nworkspace-tests\tatomos-compositor 0.1.0\tharness\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a program's build that turns on the ACME harness",
            files: &[
                THE_ACME_HARNESS,
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-acme 0.1.0\t-\natomos-node\tatomos-acme 0.1.0\tharness\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a test's build that turns on the ACME harness",
            files: &[
                THE_ACME_HARNESS,
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-acme 0.1.0\t-\nworkspace-tests\tatomos-acme 0.1.0\tharness\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the workspace's build that turns on a test's helper",
            files: &[
                THE_HELPER,
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-config 0.1.0\trecommended\nworkspace-tests\tatomos-config 0.1.0\trecommended\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a program's build that turns on the tests' TPM emulator",
            files: &[
                THE_EMULATOR,
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-cryptography 0.1.0\ttpm\nworkspace-tests\tatomos-cryptography 0.1.0\ttpm,tpm-emulator\natomos-update\tatomos-cryptography 0.1.0\ttpm,tpm-emulator\n",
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
        Case {
            name: "a gate of tests on what is outside the machine its crate leaves unmarked",
            files: &[
                (
                    "crates/atomos-pki/Cargo.toml",
                    "[package]\nname = \"atomos-pki\"\n\n[features]\nnetwork = []\n",
                ),
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-pki 0.1.0\t-\n",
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
    ],
    passers: &[
        Case {
            name: "every root leaves the fuzz targets' feature off, the tests' root alone turns the probe on",
            files: &[
                THE_POLICY,
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-cryptography 0.1.0\taudit\nworkspace\tatomos-harnessed 0.1.0\tharness,probe\nworkspace-tests\tatomos-cryptography 0.1.0\taudit,probe\natomos-cli\tatomos-cryptography 0.1.0\t-\n",
                ),
            ],
            links: &[],
        },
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
            name: "the tests' build alone turns the compositor's lock role on",
            files: &[
                THE_LOCK,
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-compositor 0.1.0\t-\nworkspace-tests\tatomos-compositor 0.1.0\tharness\natomos-compositor\tatomos-compositor 0.1.0\t-\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the fuzz targets alone turn the ACME harness on, the tests' build alone a test's helper",
            files: &[
                THE_ACME_HARNESS,
                THE_HELPER,
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-acme 0.1.0\t-\nworkspace\tatomos-config 0.1.0\t-\nworkspace-tests\tatomos-acme 0.1.0\t-\nworkspace-tests\tatomos-config 0.1.0\trecommended\natomos-node\tatomos-acme 0.1.0\t-\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a gate of tests on what is outside the machine marked, the tests' build alone turning it on",
            files: &[
                (
                    "crates/atomos-time/Cargo.toml",
                    "[package]\nname = \"atomos-time\"\n\n[package.metadata.atomos]\ntesting-only = [\"real-world\"]\n\n[features]\nreal-world = []\n",
                ),
                (
                    "crates/atomos-epoch/data/resolved-features.tsv",
                    "inputs\t0123456789abcdef\nworkspace\tatomos-time 0.1.0\t-\nworkspace-tests\tatomos-time 0.1.0\treal-world\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a workspace whose features are all shipped, without the resolution",
            files: &[(
                "crates/atomos-engine/Cargo.toml",
                "[package]\nname = \"atomos-engine\"\n\n[package.metadata.atomos]\nshipped = [\"bzip2\"]\n\n[features]\nbzip2 = []\ndefault = [\"bzip2\"]\n",
            )],
            links: &[],
        },
    ],
};

#[cfg(test)]
mod tests {
    use atomos_cargo::resolved;
    use atomos_testkit::workspace::crate_directories;

    use crate::Tree;

    /// Verifies: C-CRYPTO-3 never passes emptily on atomos's own workspace.
    /// Technique: a test of the repository itself. Oracle: the brief of
    /// fuzzbehindlayers' fix, 2026-12-27, and roadmap M4.62 --
    /// `atomos-cryptography` fences `harness` and holds `probe`, no build
    /// root of the workspace turns the first on, and the tests' root alone
    /// the second; the review of replacementonce, finding 5 --
    /// `atomos-syscall-process` fences `fault-injection`, which only the
    /// tests' build turns on; and the ruling of fuzzsecretfork's fix,
    /// 2026-12-29 -- `atomos-ntp`'s fixed key set and cookie nonce, behind
    /// its `harness`, reachable from no build of the workspace; and the
    /// coordinator's order of harnessfences, 2026-12-31 --
    /// `atomos-compositor` fences `harness`, `Session::grant_lock_role`,
    /// which only the tests' build turns on; and of harnessfences2 -- every
    /// other crate's `harness` the fuzz targets', `atomos-wayland`'s
    /// reference compositor, `atomos-config`'s helper and the gates of tests
    /// on what is outside the machine the tests' build's alone; and the
    /// coordinator's answer on coretech-r151-7, 2027-01-01 -- `atomos-pki`'s
    /// `network` and `atomos-time`'s `real-world` marked, no gate left
    /// unmarked; and the ruling of coretech-r104 A-5b, 2026-12-30 -- the
    /// tests' TPM emulator, `atomos-tss2`'s and `atomos-cryptography`'s
    /// `tpm-emulator`, turned on by the tests' build alone; and the
    /// coordinator's ruling on harnessfences, 2026-12-28, kept 2026-12-30 --
    /// every feature of every member in exactly one of the three lists, so
    /// that no finding is left.
    #[test]
    fn atomos_s_own_workspace_holds_its_weakening_features_to_their_builders() {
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
        let known = super::weakenings(&tree, &mut found);
        assert!(found.is_empty(), "{found:?}");
        // What each of those crates builds its weakening features for.
        let expected = [
            ("atomos-acme", "harness", super::Builder::Fuzzing),
            ("atomos-archive-read", "harness", super::Builder::Fuzzing),
            ("atomos-cli", "qemu", super::Builder::Testing),
            ("atomos-cli", "real-world", super::Builder::Testing),
            ("atomos-compositor", "harness", super::Builder::Testing),
            ("atomos-config", "recommended", super::Builder::Testing),
            ("atomos-cryptography", "harness", super::Builder::Fuzzing),
            ("atomos-cryptography", "network", super::Builder::Testing),
            ("atomos-cryptography", "probe", super::Builder::Testing),
            (
                "atomos-cryptography",
                "tpm-emulator",
                super::Builder::Testing,
            ),
            ("atomos-dbus", "harness", super::Builder::Fuzzing),
            ("atomos-http", "harness", super::Builder::Fuzzing),
            ("atomos-manual-build", "network", super::Builder::Testing),
            ("atomos-modules", "network", super::Builder::Testing),
            ("atomos-ntp", "harness", super::Builder::Fuzzing),
            ("atomos-oci", "network", super::Builder::Testing),
            ("atomos-pdf-interpret", "network", super::Builder::Testing),
            ("atomos-pdf-syntax", "network", super::Builder::Testing),
            ("atomos-pipewire", "harness", super::Builder::Fuzzing),
            ("atomos-pki", "network", super::Builder::Testing),
            ("atomos-recovery", "harness", super::Builder::Fuzzing),
            ("atomos-scan", "network", super::Builder::Testing),
            ("atomos-syscall", "kms", super::Builder::Testing),
            (
                "atomos-syscall-process",
                "fault-injection",
                super::Builder::Testing,
            ),
            ("atomos-testkit", "network", super::Builder::Testing),
            ("atomos-testkit", "qemu", super::Builder::Testing),
            ("atomos-time", "real-world", super::Builder::Testing),
            ("atomos-tss2", "tpm-emulator", super::Builder::Testing),
            ("atomos-wayland", "harness", super::Builder::Fuzzing),
            ("atomos-wayland", "reference", super::Builder::Testing),
            ("atomos-xml", "network", super::Builder::Testing),
        ];
        let builders: Vec<(&str, &str, super::Builder)> = known
            .iter()
            .filter(|((name, _), _)| expected.iter().any(|(owner, _, _)| *owner == name.as_str()))
            .map(|((name, feature), weakening)| {
                (name.as_str(), feature.as_str(), weakening.row.builder)
            })
            .collect();
        assert_eq!(builders, expected);
        let judged = super::held(&tree);
        assert!(judged.is_empty(), "{judged:?}");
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
        tree.insert(super::THE_POLICY.0, super::THE_POLICY.1);
        tree.insert(resolved::PATH, b"inputs\t\xff\n".to_vec());
        let found = super::held(&tree);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].message.ends_with("is no UTF-8"), "{found:?}");
    }
}
