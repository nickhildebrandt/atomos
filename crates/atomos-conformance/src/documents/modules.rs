// SPDX-License-Identifier: Apache-2.0

//! §8: every module has a page of its own, `docs/modules/<id>.md`, with the
//! nine sections the index names, and the index, `docs/modules/README.md`,
//! links to it.
//!
//! A module is a source of `crates/atomos-modules/src/` that declares its
//! identifier, `pub const ID: ModuleId = ModuleId::new("<id>")`, read as the
//! compiler reads it; a section is a heading of level two that says its
//! name, read as `CommonMark` reads the page -- a line `## Summary` in a code
//! fence is none.
//! Every YAML block of those pages goes through the check step in the test
//! suite (`crates/atomos-config/tests/documented.rs`), so an example cannot
//! go stale; that is the tests', not this rule's.

use super::{missing, module, read};
use crate::syntax;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-DOCS-3";

/// The modules' sources.
const SOURCES: &str = "crates/atomos-modules/src/";

/// The modules' pages.
const PAGES: &str = "docs/modules/";

/// The index of the pages.
const INDEX: &str = "docs/modules/README.md";

/// The sections every page has, in order.
const SECTIONS: &[&str] = &[
    "Summary",
    "Parameters",
    "Prerequisites",
    "Declared ports",
    "Hardening",
    "Tests",
    "Pitfalls",
    "Example",
    "See also",
];

/// A page of the nine sections, which the cases share.
const PAGE: &str = "# ssh\n\n## Summary\n\n## Parameters\n\n## Prerequisites\n\n\
                    ## Declared ports\n\n## Hardening\n\n## Tests\n\n## Pitfalls\n\n\
                    ## Example\n\n## See also\n";

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every module has its page, with the nine sections, and the index links to it",
    verifies: &[],
    // The modules matched to their pages.
    class: Class::Positive,
    set: Set::Docs,
    reach: Reach::Tree,
    places: &[SOURCES, PAGES],
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a module without its page",
            files: &[
                (
                    "crates/atomos-modules/src/ssh.rs",
                    "pub const ID: ModuleId = ModuleId::new(\"ssh\");\n",
                ),
                (INDEX, "# Modules\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-modules/src/ssh.rs",
                line: 1,
                says: "module \"ssh\" has no page at docs/modules/ssh.md",
            }]),
        },
        Breaker {
            name: "a page the index does not link to",
            files: &[
                (
                    "crates/atomos-modules/src/ssh.rs",
                    "pub const ID: ModuleId = ModuleId::new(\"ssh\");\n",
                ),
                (INDEX, "[ssh](ssh.rs)\n"),
                ("docs/modules/ssh.md", PAGE),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: INDEX,
                line: 0,
                says: "does not link to ssh.md",
            }]),
        },
        Breaker {
            name: "a page without a section, and one whose section is in a fence",
            files: &[
                (
                    "crates/atomos-modules/src/ssh.rs",
                    "pub const ID: ModuleId = ModuleId::new(\"ssh\");\n",
                ),
                (
                    "crates/atomos-modules/src/time.rs",
                    "pub const ID: ModuleId = ModuleId::new(\"time\");\n",
                ),
                (INDEX, "[ssh](ssh.md) [time](time.md)\n"),
                (
                    "docs/modules/ssh.md",
                    "## Summary\n## Parameters\n## Prerequisites\n## Declared ports\n\
                     ## Hardening\n## Tests\n## Pitfalls\n## Example\n",
                ),
                (
                    "docs/modules/time.md",
                    "## Summary\n## Parameters\n## Prerequisites\n## Declared ports\n\
                     ## Hardening\n## Tests\n## Pitfalls\n## Example\n```\n## See also\n```\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "docs/modules/ssh.md",
                    line: 0,
                    says: "has no \"## See also\" section",
                },
                Expected {
                    path: "docs/modules/time.md",
                    line: 0,
                    says: "has no \"## See also\" section",
                },
            ]),
        },
        Breaker {
            name: "the modules and the index moved",
            files: &[],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: SOURCES,
                    line: 0,
                    says: "is not there, and the module pages' check reads it",
                },
                Expected {
                    path: INDEX,
                    line: 0,
                    says: "is not there, and the module pages' check reads it",
                },
            ]),
        },
        Breaker {
            name: "a module that is no Rust",
            files: &[
                (
                    "crates/atomos-modules/src/ssh.rs",
                    "pub const ID: ModuleId = ModuleId::new(\"ssh\")",
                ),
                (INDEX, ""),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-modules/src/ssh.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "a module with its page and a source that is no module",
        files: &[
            (
                "crates/atomos-modules/src/ssh.rs",
                "//! The module.\n\npub const ID: ModuleId = ModuleId::new(\"ssh\");\n",
            ),
            ("crates/atomos-modules/src/lib.rs", "pub mod ssh;\n"),
            ("crates/atomos-modules/src/README.txt", "not Rust\n"),
            (INDEX, "| [ssh](ssh.md#summary) | the shell |\n"),
            ("docs/modules/ssh.md", PAGE),
        ],
        links: &[],
    }]),
};

/// The rule's check.
fn check(tree: &Tree) -> Vec<Finding> {
    let finding = |path: &str, line: usize, message: String| Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    };
    let sources: Vec<(&str, &[u8])> = tree
        .under(&[SOURCES])
        .filter(|(path, _)| syntax::is_rust(path))
        .collect();
    let index = tree
        .file(INDEX)
        .map(|bytes| read(&String::from_utf8_lossy(bytes)));
    let mut findings = Vec::new();
    if sources.is_empty() {
        findings.push(missing(SOURCES, "the module pages' check", ID));
    }
    let Some(index) = index else {
        findings.push(missing(INDEX, "the module pages' check", ID));
        return findings;
    };
    for (path, bytes) in sources {
        let id = match module(path, bytes, ID) {
            Ok(module) => module.id,
            Err(refused) => {
                findings.push(refused);
                continue;
            }
        };
        let Some((id, line)) = id else {
            continue;
        };
        let page = format!("{PAGES}{id}.md");
        let Some(bytes) = tree.file(&page) else {
            findings.push(finding(
                path,
                line,
                format!("module \"{id}\" has no page at {page}"),
            ));
            continue;
        };
        if !index.links_to(&format!("{id}.md")) {
            findings.push(finding(INDEX, 0, format!("does not link to {id}.md")));
        }
        let read = read(&String::from_utf8_lossy(bytes));
        for section in SECTIONS.iter().filter(|section| !read.has_section(section)) {
            findings.push(finding(
                &page,
                0,
                format!("has no \"## {section}\" section"),
            ));
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::RULE;

    #[test]
    fn every_breaker_is_found_for_what_it_breaks() {
        // One breaker per kind of finding; the oracle is the shell's
        // check's wording.
        let found: Vec<Vec<String>> = RULE
            .breakers
            .all()
            .iter()
            .map(|case| {
                (RULE.check)(&case.tree())
                    .iter()
                    .map(|finding| format!("{}:{} {}", finding.path, finding.line, finding.message))
                    .collect()
            })
            .collect();
        let reads = "reads it: a check with nothing to read holds nothing";
        assert_eq!(
            found,
            [
                vec![
                    "crates/atomos-modules/src/ssh.rs:1 module \"ssh\" has no page at docs/modules/ssh.md"
                        .to_owned()
                ],
                vec!["docs/modules/README.md:0 does not link to ssh.md".to_owned()],
                vec![
                    "docs/modules/ssh.md:0 has no \"## See also\" section".to_owned(),
                    "docs/modules/time.md:0 has no \"## See also\" section".to_owned(),
                ],
                vec![
                    format!(
                        "crates/atomos-modules/src/:0 is not there, and the module pages' check {reads}"
                    ),
                    format!("docs/modules/README.md:0 is not there, and the module pages' check {reads}"),
                ],
                vec![
                    "crates/atomos-modules/src/ssh.rs:0 is no Rust the rule can read (line 1, column 1: \
                     expected `;`; the compiler refuses it too)"
                        .to_owned()
                ],
            ]
        );
    }
}
