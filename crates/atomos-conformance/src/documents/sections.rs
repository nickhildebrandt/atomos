// SPDX-License-Identifier: Apache-2.0

//! §8: the pages written to a fixed form have its sections.
//!
//! - **Every module has a page of its own**, `docs/modules/<id>.md`, with
//!   the nine sections the index names, and the index,
//!   `docs/modules/README.md`, links to it. A module is a source of
//!   `crates/atomos-modules/src/` that declares its identifier, `pub const
//!   ID: ModuleId = ModuleId::new("<id>")`, read as the compiler reads it.
//!   A module's page may say more than the nine: a section of its own, the
//!   cut to atomos of §12e, stands beside them.
//! - **Every runbook of the maintainers' part**, a page of `docs/upkeep/`
//!   but its index, `docs/upkeep/README.md`, has the eleven sections of
//!   decision 0412 point 5 -- those, no other, each once and in their
//!   order -- and the index links to it, so that a maintainer finds the
//!   same thing in the same place on every page. The fault class is a
//!   runbook that drifts from the form every kind of part is kept up by: a
//!   section left out, one added that only one kind has, or the order
//!   changed, each of which hides a step's place from the reader who acts
//!   on it.
//!
//! A section is a heading of level two that says its name, read as
//! `CommonMark` reads the page by the crate's one reader of Markdown -- a
//! line `## Summary` in a code fence is none.
//! Every YAML block of the module pages goes through the check step in the
//! test suite (`crates/atomos-config/tests/documented.rs`), so an example
//! cannot go stale; that is the tests', not this rule's.

use pulldown_cmark::HeadingLevel;

use super::{missing, module, read};
use crate::syntax;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-DOCS-3";

/// The modules' sources.
const SOURCES: &str = "crates/atomos-modules/src/";

/// The modules' pages.
const PAGES: &str = "docs/modules/";

/// The index of the modules' pages.
const INDEX: &str = "docs/modules/README.md";

/// The sections every module's page has, in order.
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

/// The runbooks of the maintainers' part (decision 0412).
const RUNBOOKS: &str = "docs/upkeep/";

/// The index of the runbooks.
const RUNBOOK_INDEX: &str = "docs/upkeep/README.md";

/// The sections every runbook has, and no others, in this order (decision
/// 0412 point 5).
const RUNBOOK_SECTIONS: &[&str] = &[
    "Trigger",
    "Roles",
    "Before",
    "Steps",
    "Checks after",
    "Automatic or a person's",
    "Undo",
    "Records written",
    "Signs of failure",
    "Deadlines",
    "Examples",
];

/// A page of the nine sections, which the cases share.
const PAGE: &str = "# ssh\n\n## Summary\n\n## Parameters\n\n## Prerequisites\n\n\
                    ## Declared ports\n\n## Hardening\n\n## Tests\n\n## Pitfalls\n\n\
                    ## Example\n\n## See also\n";

/// A runbook of the eleven sections, which the cases share.
const RUNBOOK: &str = "# Sources\n\n## Trigger\n\n## Roles\n\n## Before\n\n## Steps\n\n\
                       ### The toolchain\n\n## Checks after\n\n\
                       ## Automatic or a person's\n\n## Undo\n\n## Records written\n\n\
                       ## Signs of failure\n\n## Deadlines\n\n## Examples\n";

/// The module and its page every runbook case holds, so that a runbook's
/// findings are its own.
const MODULE: (&str, &str) = (
    "crates/atomos-modules/src/ssh.rs",
    "pub const ID: ModuleId = ModuleId::new(\"ssh\");\n",
);

/// The modules' index of the runbook cases.
const MODULES_INDEX: (&str, &str) = (INDEX, "[ssh](ssh.md)\n");

/// The module's page of the runbook cases.
const MODULE_PAGE: (&str, &str) = ("docs/modules/ssh.md", PAGE);

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every module has its page, with the nine sections, and the index links to it; \
            every runbook of the maintainers' part has the eleven sections, those alone, in \
            order, and its index links to it",
    verifies: &[],
    // The modules matched to their pages, and each runbook's sections to the
    // one form.
    class: Class::Positive,
    set: Set::Docs,
    reach: Reach::Tree,
    places: &[SOURCES, PAGES, RUNBOOKS],
    reads: Reads::Rust,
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
                (RUNBOOK_INDEX, "[sources](sources.md)\n"),
                ("docs/upkeep/sources.md", RUNBOOK),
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
                (RUNBOOK_INDEX, "[sources](sources.md)\n"),
                ("docs/upkeep/sources.md", RUNBOOK),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/modules/README.md",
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
                (RUNBOOK_INDEX, "[sources](sources.md)\n"),
                ("docs/upkeep/sources.md", RUNBOOK),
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
            name: "the modules, the runbooks and both indices moved",
            files: &[],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-modules/src/",
                    line: 0,
                    says: "is not there, and the module pages' check reads it: a check with nothing to read holds nothing",
                },
                Expected {
                    path: "docs/modules/README.md",
                    line: 0,
                    says: "is not there, and the module pages' check reads it: a check with nothing to read holds nothing",
                },
                Expected {
                    path: "docs/upkeep/",
                    line: 0,
                    says: "is not there, and the runbooks' check reads it: a check with nothing to read holds nothing",
                },
                Expected {
                    path: "docs/upkeep/README.md",
                    line: 0,
                    says: "is not there, and the runbooks' check reads it: a check with nothing to read holds nothing",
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
                (RUNBOOK_INDEX, "[sources](sources.md)\n"),
                ("docs/upkeep/sources.md", RUNBOOK),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-modules/src/ssh.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
        Breaker {
            name: "a runbook without a section, and one whose section is in a fence",
            files: &[
                MODULE,
                MODULES_INDEX,
                MODULE_PAGE,
                (RUNBOOK_INDEX, "[keys](keys.md) [sources](sources.md)\n"),
                (
                    "docs/upkeep/keys.md",
                    "# Keys\n\n## Trigger\n\n## Roles\n\n## Before\n\n## Steps\n\n\
                     ## Checks after\n\n## Automatic or a person's\n\n## Undo\n\n\
                     ## Records written\n\n## Deadlines\n\n## Examples\n",
                ),
                (
                    "docs/upkeep/sources.md",
                    "# Sources\n\n## Trigger\n\n## Roles\n\n## Before\n\n## Steps\n\n\
                     ## Checks after\n\n## Automatic or a person's\n\n## Undo\n\n\
                     ## Records written\n\n## Signs of failure\n\n## Deadlines\n\n\
                     ```\n## Examples\n```\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "docs/upkeep/keys.md",
                    line: 0,
                    says: "has no \"## Signs of failure\" section",
                },
                Expected {
                    path: "docs/upkeep/sources.md",
                    line: 0,
                    says: "has no \"## Examples\" section",
                },
            ]),
        },
        Breaker {
            name: "a runbook with a section of its own, and one with a section twice",
            files: &[
                MODULE,
                MODULES_INDEX,
                MODULE_PAGE,
                (RUNBOOK_INDEX, "[keys](keys.md) [sources](sources.md)\n"),
                (
                    "docs/upkeep/keys.md",
                    "# Keys\n\n## Trigger\n\n## Roles\n\n## Before\n\n## Steps\n\n\
                     ## Checks after\n\n## Automatic or a person's\n\n## Undo\n\n\
                     ## Records written\n\n## Signs of failure\n\n## Deadlines\n\n\
                     ## Examples\n\n## History\n",
                ),
                (
                    "docs/upkeep/sources.md",
                    "# Sources\n\n## Trigger\n\n## Roles\n\n## Before\n\n## Steps\n\n\
                     ## Checks after\n\n## Automatic or a person's\n\n## Undo\n\n\
                     ## Records written\n\n## Signs of failure\n\n## Deadlines\n\n\
                     ## Examples\n\n## Steps\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "docs/upkeep/keys.md",
                    line: 25,
                    says: "has a section \"## History\", which no runbook has: a runbook's sections are the eleven of decision 0412, Trigger, Roles, Before, Steps, Checks after, Automatic",
                },
                Expected {
                    path: "docs/upkeep/sources.md",
                    line: 25,
                    says: "has the section \"## Steps\" twice",
                },
            ]),
        },
        Breaker {
            name: "a runbook whose sections are out of their order",
            files: &[
                MODULE,
                MODULES_INDEX,
                MODULE_PAGE,
                (RUNBOOK_INDEX, "[sources](sources.md)\n"),
                (
                    "docs/upkeep/sources.md",
                    "# Sources\n\n## Trigger\n\n## Roles\n\n## Steps\n\n## Before\n\n\
                     ## Checks after\n\n## Automatic or a person's\n\n## Undo\n\n\
                     ## Records written\n\n## Signs of failure\n\n## Deadlines\n\n\
                     ## Examples\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/upkeep/sources.md",
                line: 9,
                says: "has \"## Before\" after \"## Steps\": a runbook's sections stand in the order of decision 0412, Trigger, Roles, Before, Steps, Checks after, Automatic or a",
            }]),
        },
        Breaker {
            name: "runbooks the index does not link to, one in a directory below",
            files: &[
                MODULE,
                MODULES_INDEX,
                MODULE_PAGE,
                (RUNBOOK_INDEX, "[sources](sources.txt) [keys](keys.md)\n"),
                ("docs/upkeep/kinds/keys.md", RUNBOOK),
                ("docs/upkeep/sources.md", RUNBOOK),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "docs/upkeep/README.md",
                    line: 0,
                    says: "does not link to kinds/keys.md",
                },
                Expected {
                    path: "docs/upkeep/README.md",
                    line: 0,
                    says: "does not link to sources.md",
                },
            ]),
        },
        Breaker {
            name: "an index without runbooks",
            files: &[
                MODULE,
                MODULES_INDEX,
                MODULE_PAGE,
                (RUNBOOK_INDEX, "# Upkeep\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/upkeep/",
                line: 0,
                says: "holds no runbook beside its index, and the runbooks' check reads them: a check with nothing to read holds nothing",
            }]),
        },
        Breaker {
            name: "runbooks without their index",
            files: &[
                MODULE,
                MODULES_INDEX,
                MODULE_PAGE,
                ("docs/upkeep/sources.md", RUNBOOK),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/upkeep/README.md",
                line: 0,
                says: "is not there, and the runbooks' check reads it: a check with nothing to read holds nothing",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "a module with its page, a source that is no module, and the runbooks whole, \
               one in a directory below",
        files: &[
            (
                "crates/atomos-modules/src/ssh.rs",
                "//! The module.\n\npub const ID: ModuleId = ModuleId::new(\"ssh\");\n",
            ),
            ("crates/atomos-modules/src/lib.rs", "pub mod ssh;\n"),
            ("crates/atomos-modules/src/README.txt", "not Rust\n"),
            (INDEX, "| [ssh](ssh.md#summary) | the shell |\n"),
            (
                "docs/modules/ssh.md",
                "# ssh\n\n## Summary\n\n## Parameters\n\n## Prerequisites\n\n\
                 ## Declared ports\n\n## Hardening\n\n## Cut to atomos\n\n## Tests\n\n\
                 ## Pitfalls\n\n## Example\n\n## See also\n",
            ),
            (
                RUNBOOK_INDEX,
                "# Upkeep\n\n## The kinds\n\n| [sources](sources.md#steps) | what we take |\n\
                 | [keys](kinds/keys.md) | what we hold |\n",
            ),
            ("docs/upkeep/sources.md", RUNBOOK),
            ("docs/upkeep/figures/kinds.svg", "<svg/>\n"),
            ("docs/upkeep/kinds/keys.md", RUNBOOK),
        ],
        links: &[],
    }]),
};

/// The rule's check.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings = module_pages(tree);
    findings.extend(runbooks(tree));
    findings
}

/// A finding of the rule at `path` and `line`.
fn finding(path: &str, line: usize, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    }
}

/// Every module's page, linked from the index, with the nine sections.
fn module_pages(tree: &Tree) -> Vec<Finding> {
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

/// Every runbook of the maintainers' part, linked from its index, with the
/// eleven sections, those alone, each once, in their order.
fn runbooks(tree: &Tree) -> Vec<Finding> {
    // Every page of the part but its index is a runbook, in a directory
    // below as well: a kind's page put there is judged as any.
    let pages: Vec<(&str, &[u8])> = tree
        .under(&[RUNBOOKS])
        .filter(|(path, _)| path.strip_suffix(".md").is_some() && *path != RUNBOOK_INDEX)
        .collect();
    let mut findings = Vec::new();
    if tree.under(&[RUNBOOKS]).next().is_none() {
        findings.push(missing(RUNBOOKS, "the runbooks' check", ID));
    } else if pages.is_empty() {
        findings.push(finding(
            RUNBOOKS,
            0,
            "holds no runbook beside its index, and the runbooks' check reads them: a check \
             with nothing to read holds nothing"
                .to_owned(),
        ));
    }
    let Some(index) = tree.file(RUNBOOK_INDEX) else {
        findings.push(missing(RUNBOOK_INDEX, "the runbooks' check", ID));
        return findings;
    };
    let index = read(&String::from_utf8_lossy(index));
    for (path, bytes) in pages {
        let name = &path[RUNBOOKS.len()..];
        if !index.links_to(name) {
            findings.push(finding(
                RUNBOOK_INDEX,
                0,
                format!("does not link to {name}"),
            ));
        }
        findings.extend(sections_of(path, &String::from_utf8_lossy(bytes)));
    }
    findings
}

/// What is wrong with the sections of the runbook `text` at `path`: each of
/// the eleven it lacks, each section it has that is none of them, each of
/// them it has twice, and the first of them that stands before one it
/// should follow.
fn sections_of(path: &str, text: &str) -> Vec<Finding> {
    let page = read(text);
    let said: Vec<(&str, usize)> = page
        .headings
        .iter()
        .filter(|heading| heading.level == HeadingLevel::H2)
        .map(|heading| (heading.text.as_str(), page.line(heading.start)))
        .collect();
    let mut findings = Vec::new();
    for section in RUNBOOK_SECTIONS {
        if !said.iter().any(|(text, _)| text == section) {
            findings.push(finding(path, 0, format!("has no \"## {section}\" section")));
        }
    }
    let mut seen: Vec<&str> = Vec::new();
    let mut ordered: Vec<(usize, &str, usize)> = Vec::new();
    for &(text, line) in &said {
        match RUNBOOK_SECTIONS.iter().position(|section| *section == text) {
            None => findings.push(finding(
                path,
                line,
                format!(
                    "has a section \"## {text}\", which no runbook has: a runbook's sections \
                     are the eleven of decision 0412, {}",
                    RUNBOOK_SECTIONS.join(", ")
                ),
            )),
            Some(_) if seen.contains(&text) => findings.push(finding(
                path,
                line,
                format!("has the section \"## {text}\" twice"),
            )),
            Some(place) => {
                seen.push(text);
                ordered.push((place, text, line));
            }
        }
    }
    let inverted = ordered
        .iter()
        .zip(ordered.iter().skip(1))
        .find(|(before, after)| before.0 > after.0);
    if let Some(((_, earlier, _), (_, later, line))) = inverted {
        findings.push(finding(
            path,
            *line,
            format!(
                "has \"## {later}\" after \"## {earlier}\": a runbook's sections stand in \
                 the order of decision 0412, {}",
                RUNBOOK_SECTIONS.join(", ")
            ),
        ));
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::{RULE, sections_of};

    /// Verifies: REQ-CI-6109. Technique: decision-table. Oracle: specification.
    /// Every breaker of the rule is found for what it breaks, and only that.
    #[test]
    fn every_breaker_is_found_for_what_it_breaks() {
        // One breaker per kind of finding; the oracle for the module pages
        // is the shell's check's wording, and for the runbooks decision
        // 0412's eleven sections.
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
        let eleven = "Trigger, Roles, Before, Steps, Checks after, Automatic or a person's, \
                      Undo, Records written, Signs of failure, Deadlines, Examples";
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
                    format!("docs/upkeep/:0 is not there, and the runbooks' check {reads}"),
                    format!("docs/upkeep/README.md:0 is not there, and the runbooks' check {reads}"),
                ],
                vec![
                    "crates/atomos-modules/src/ssh.rs:0 is no Rust the rule can read (line 1, column 1: \
                     expected `;`; the compiler refuses it too)"
                        .to_owned()
                ],
                vec![
                    "docs/upkeep/keys.md:0 has no \"## Signs of failure\" section".to_owned(),
                    "docs/upkeep/sources.md:0 has no \"## Examples\" section".to_owned(),
                ],
                vec![
                    format!(
                        "docs/upkeep/keys.md:25 has a section \"## History\", which no runbook \
                         has: a runbook's sections are the eleven of decision 0412, {eleven}"
                    ),
                    "docs/upkeep/sources.md:25 has the section \"## Steps\" twice".to_owned(),
                ],
                vec![format!(
                    "docs/upkeep/sources.md:9 has \"## Before\" after \"## Steps\": a runbook's \
                     sections stand in the order of decision 0412, {eleven}"
                )],
                vec![
                    "docs/upkeep/README.md:0 does not link to kinds/keys.md".to_owned(),
                    "docs/upkeep/README.md:0 does not link to sources.md".to_owned(),
                ],
                vec![
                    "docs/upkeep/:0 holds no runbook beside its index, and the runbooks' check \
                     reads them: a check with nothing to read holds nothing"
                        .to_owned(),
                ],
                vec![format!(
                    "docs/upkeep/README.md:0 is not there, and the runbooks' check {reads}"
                )],
            ]
        );
    }

    /// Verifies: REQ-CI-6109. Technique: partition. Oracle: specification.
    /// A runbook's sections are its headings of level two, wherever and
    /// however written, and no other heading.
    #[test]
    fn a_runbook_s_sections_are_judged_by_their_headings_of_level_two_alone() {
        // Partition by the heading's level and by where it stands: a
        // heading of level three, a setext heading of level two and a
        // heading in a fence, beside the eleven in order; the oracle is
        // decision 0412's list.
        let whole = "# Sources\n\n## Trigger\n\n### Trigger\n\nRoles\n-----\n\n## Before\n\n\
                     ## Steps\n\n```\n## Signs of failure\n```\n\n## Checks after\n\n\
                     ## Automatic or a person's\n\n## Undo\n\n## Records written\n\n\
                     ## Signs of failure\n\n## Deadlines\n\n## Examples\n";
        assert_eq!(sections_of("docs/upkeep/sources.md", whole), []);
        let reordered: Vec<String> =
            sections_of("docs/upkeep/sources.md", "## Examples\n## Trigger\n")
                .iter()
                .map(|finding| finding.message.clone())
                .collect();
        assert_eq!(
            reordered.len(),
            10,
            "nine left out and one out of its order"
        );
        assert!(
            reordered.last().is_some_and(
                |message| message.starts_with("has \"## Trigger\" after \"## Examples\"")
            ),
            "{reordered:?}"
        );
    }
}
