// SPDX-License-Identifier: Apache-2.0

//! M22.74 (the owner's decision of 2026-12-21), as §7 states it of
//! coverage: generated code is in `crates/atomos-wayland-protocols/src/generated/`
//! alone.
//!
//! The Wayland protocols' code is generated once, by `cargo xtask generate
//! wayland`, into that directory, which stage 2's `cargo xtask generate
//! --check` holds to the pinned XML byte for byte -- every file generated
//! there and no other, each XML held to its SHA-256 -- and which coverage
//! does not measure for that reason. That registry, `ci/generated.tsv`,
//! names the files generated; what it cannot say is where generated code
//! may not be, which this rule does. A `src/generated/` of
//! any other crate would be code nothing holds to a generator, under a name
//! that says it is: this rule finds every file of one -- a directory
//! `src/generated/` at any depth below a crate's, as the ported check's
//! pathspec `crates/*/src/generated/*` matched -- and a symbolic link
//! there alike. The directory the code belongs in must hold it: a tree
//! where it holds nothing is a finding, never a pass (D8).

use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-GENERATED-2";

/// The one directory of generated code.
const HELD: &str = "crates/atomos-wayland-protocols/src/generated/";

/// Where the crates are.
const CRATES: &str = "crates/";

/// What the rule reads: every crate's paths.
const PLACES: &[&str] = &[CRATES];

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "generated code is in crates/atomos-wayland-protocols/src/generated/ alone, and is \
            there",
    verifies: &["REQ-CI-54"],
    // Positive (decision 0279): the directories named for generated code
    // are matched to the one the decision names, and it is present. That
    // what it holds is its generator's output is the protocols' crate's
    // own test, a construction over the generator itself.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "generated code in another crate",
            files: &[
                (
                    "crates/atomos-wayland-protocols/src/generated/mod.rs",
                    "//! Generated.\n",
                ),
                (
                    "crates/atomos-alpha/src/generated/mod.rs",
                    "//! Written by hand.\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/generated/mod.rs",
                line: 0,
                says: "is generated code outside",
            }]),
        },
        Breaker {
            name: "no generated code where it belongs",
            files: &[(
                "crates/atomos-wayland-protocols/src/lib.rs",
                "//! The protocols.\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-wayland-protocols/src/generated/",
                line: 0,
                says: "holds no file, and the protocols' code is generated into it",
            }]),
        },
        Breaker {
            name: "a src/generated/ deeper in a crate, the protocols' own too",
            files: &[
                (
                    "crates/atomos-wayland-protocols/src/generated/mod.rs",
                    "//! Generated.\n",
                ),
                (
                    "crates/atomos-a/tests/fixtures/src/generated/x.rs",
                    "//! Generated.\n",
                ),
                (
                    "crates/atomos-wayland-protocols/tests/src/generated/x.rs",
                    "//! Generated.\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/tests/fixtures/src/generated/x.rs",
                    line: 0,
                    says: "is generated code outside",
                },
                Expected {
                    path: "crates/atomos-wayland-protocols/tests/src/generated/x.rs",
                    line: 0,
                    says: "is generated code outside",
                },
            ]),
        },
        Breaker {
            name: "a symbolic link in another crate's src/generated/",
            files: &[(
                "crates/atomos-wayland-protocols/src/generated/mod.rs",
                "//! Generated.\n",
            )],
            links: &["crates/atomos-a/src/generated/mod.rs"],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/generated/mod.rs",
                line: 0,
                says: "is generated code outside",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "the protocols' generated code, and names like it elsewhere",
        files: &[
            (
                "crates/atomos-wayland-protocols/src/generated/mod.rs",
                "//! Generated.\n",
            ),
            (
                "crates/atomos-wayland-protocols/src/generated/wayland/server/wl_output.rs",
                "//! Generated.\n",
            ),
            ("crates/atomos-a/src/generated.rs", "//! Written by hand.\n"),
            (
                "crates/atomos-a/src/generated_tables/x.rs",
                "//! Written by hand.\n",
            ),
            (
                "crates/atomos-a/src/tables/generated/x.rs",
                "//! Written by hand.\n",
            ),
            ("crates/atomos-a/generated/x.rs", "//! Written by hand.\n"),
            ("docs/src/generated/x.md", "# Elsewhere\n"),
        ],
        links: &["crates/atomos-wayland-protocols/src/generated/linked.rs"],
    }]),
};

/// Whether `path` is in a directory of generated code of a crate: a
/// `src/generated/` below `crates/<name>/`, at any depth.
fn is_generated(path: &str) -> bool {
    path.strip_prefix(CRATES)
        .is_some_and(|within| within.contains("/src/generated/"))
}

/// Every place in `tree` that breaks the rule.
fn check(tree: &Tree) -> Vec<Finding> {
    let finding = |path: &str, message: String| Finding {
        path: path.to_owned(),
        line: 0,
        column: 0,
        rule: ID,
        message,
    };
    let mut findings = Vec::new();
    if tree.under(&[HELD]).next().is_none() {
        findings.push(finding(
            HELD,
            "holds no file, and the protocols' code is generated into it: run cargo xtask \
             generate wayland, or point the rule at where it went"
                .to_owned(),
        ));
    }
    let files = tree.under(PLACES).map(|(path, _)| path);
    for path in files.chain(tree.links_under(PLACES)) {
        if is_generated(path) && !path.starts_with(HELD) {
            findings.push(finding(
                path,
                format!(
                    "is generated code outside {HELD}, which nothing holds to its generator: \
                     generate it there from pinned XML, or write it by hand outside src/generated/"
                ),
            ));
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::{HELD, RULE, check, is_generated};

    /// Verifies: REQ-CI-54. Technique: partition. Oracle: specification
    /// (M22.74, and the ported check's pathspec `crates/*/src/generated/*`).
    /// A path is generated code where a crate's directory holds a
    /// `src/generated/` at any depth, and nowhere else.
    #[test]
    fn generated_code_is_a_src_generated_directory_below_a_crate() {
        for generated in [
            "crates/atomos-a/src/generated/mod.rs",
            "crates/atomos-a/src/generated/a/b.rs",
            "crates/atomos-a/tests/src/generated/x.txt",
            "crates/atomos-wayland-protocols/src/generated/mod.rs",
        ] {
            assert!(is_generated(generated), "{generated}");
        }
        for not in [
            "crates/atomos-a/src/generated.rs",
            "crates/atomos-a/src/generatedx/mod.rs",
            "crates/atomos-a/src/a/generated/mod.rs",
            "crates/atomos-a/mysrc/generated/mod.rs",
            "crates/src/generatedx",
            "src/generated/mod.rs",
            "docs/crates/a/src/generated/x.md",
        ] {
            assert!(!is_generated(not), "{not}");
        }
    }

    /// Verifies: REQ-CI-54. Technique: partition. Oracle: specification
    /// (M22.74, and the legacy check's wording).
    /// Each breaker is found for what it breaks, where it breaks it.
    #[test]
    fn each_breaker_is_found_for_what_it_breaks_where_it_breaks_it() {
        let outside = |path: &str| {
            (
                path.to_owned(),
                format!(
                    "is generated code outside {HELD}, which nothing holds to its generator: \
                     generate it there from pinned XML, or write it by hand outside src/generated/"
                ),
            )
        };
        let expected: Vec<(&str, Vec<(String, String)>)> = vec![
            (
                "generated code in another crate",
                vec![outside("crates/atomos-alpha/src/generated/mod.rs")],
            ),
            (
                "no generated code where it belongs",
                vec![(
                    HELD.to_owned(),
                    "holds no file, and the protocols' code is generated into it: run cargo \
                     xtask generate wayland, or point the rule at where it went"
                        .to_owned(),
                )],
            ),
            (
                "a src/generated/ deeper in a crate, the protocols' own too",
                vec![
                    outside("crates/atomos-a/tests/fixtures/src/generated/x.rs"),
                    outside("crates/atomos-wayland-protocols/tests/src/generated/x.rs"),
                ],
            ),
            (
                "a symbolic link in another crate's src/generated/",
                vec![outside("crates/atomos-a/src/generated/mod.rs")],
            ),
        ];
        assert_eq!(expected.len(), RULE.breakers.all().len());
        for (name, findings) in &expected {
            let breaker = RULE
                .breakers
                .all()
                .iter()
                .find(|breaker| breaker.name == *name)
                .expect("a breaker of the name");
            let mut found: Vec<(String, String)> = check(&breaker.tree())
                .into_iter()
                .inspect(|finding| assert_eq!((finding.line, finding.column), (0, 0)))
                .map(|finding| (finding.path, finding.message))
                .collect();
            found.sort();
            assert_eq!(found, *findings, "{name}");
        }
    }
}
