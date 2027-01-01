// SPDX-License-Identifier: Apache-2.0

//! C-DOCS-1 (§8): every page of the brain is reached by links from one of
//! its two entries, `docs/README.md` and the manual's
//! `manual/src/SUMMARY.md`.
//!
//! Class P, positive: the rule computes what the documentation *is* -- the
//! graph of its pages and their links, read by the `CommonMark` parser the
//! manual is rendered with -- and holds the set of the pages reached from
//! the two entries equal to the set of the pages under `docs/`. A page
//! nothing reaches is one no reader walking the brain front to back ever
//! finds (§8: "walkable front to back ... every page reachable"), which a
//! check of each link alone cannot see: `check_links` holds that a link
//! resolves, this that a page is linked.
//!
//! A link is followed where it names a page of the tree: a relative path
//! from the page it is written in, its anchor and query left aside, and a
//! directory as the `README.md` it holds, as a forge renders it. A link out
//! of the repository, to a page the tree does not hold, or to a file that
//! is no Markdown page, is followed nowhere; a dead link is
//! `check_links`'s to say. The walk passes through every page the rule
//! reads, the manual's as well as the brain's, so that a page of the brain
//! a page of the manual links is reached.
//!
//! An unreached page is said with the page that should link it: the
//! nearest index -- of the reached pages that link into the page's
//! directory, those in it or in the closest directory above it, and of
//! them the one that links the most pages of that directory:
//! `docs/desktop/porting.md` for a porting specification of
//! `docs/desktop/ports/` -- or, where none links into the directory, the
//! same of the directory above, up to `docs/README.md`.
//!
//! Verifies: STD-DOC-12.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use pulldown_cmark::{Event, Options, Parser, Tag};

use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id.
const ID: &str = "C-DOCS-1";

/// The brain: every Markdown page under it must be reached.
const BRAIN: &str = "docs/";

/// The two entries a reader starts from.
const ENTRIES: [&str; 2] = ["docs/README.md", "manual/src/SUMMARY.md"];

/// The places the rule reads: the brain, and the manual's sources, whose
/// summary is an entry and whose pages are walked through.
const PLACES: &[&str] = &["docs/", "manual/src/"];

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every page under docs/ is reached by links from docs/README.md or \
            manual/src/SUMMARY.md",
    verifies: &[],
    // It states what the documentation is: one graph of pages, every
    // page reached from an entry, against the tree's links.
    class: Class::Positive,
    reach: Reach::Tree,
    places: PLACES,
    set: Set::Docs,
    reads: Reads::Text,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a page no page links",
            files: &[
                ("docs/README.md", "# atomos\n\n[The plan](plan.md)\n"),
                ("docs/plan.md", "# The plan\n"),
                ("docs/orphan.md", "# Nobody links me\n"),
                ("manual/src/SUMMARY.md", "# Summary\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/orphan.md",
                line: 0,
                says: "no link leads here",
            }]),
        },
        Breaker {
            name: "a page linked only by a page nothing reaches",
            files: &[
                ("docs/README.md", "# atomos\n"),
                ("docs/island.md", "[The other](other.md)\n"),
                ("docs/other.md", "[Back](island.md)\n"),
                ("manual/src/SUMMARY.md", "# Summary\n"),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "docs/island.md",
                    line: 0,
                    says: "no link leads here",
                },
                Expected {
                    path: "docs/other.md",
                    line: 0,
                    says: "no link leads here",
                },
            ]),
        },
        Breaker {
            name: "a link written inside a code block, which is no link",
            files: &[
                ("docs/README.md", "```text\n[Hidden](hidden.md)\n```\n"),
                ("docs/hidden.md", "# Hidden\n"),
                ("manual/src/SUMMARY.md", "# Summary\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/hidden.md",
                line: 0,
                says: "no link leads here",
            }]),
        },
        Breaker {
            name: "the brain's entry missing",
            files: &[
                ("docs/plan.md", "# The plan\n"),
                ("manual/src/SUMMARY.md", "# Summary\n"),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "docs/README.md",
                    line: 0,
                    says: "an entry every page of the brain is reached from, is not in the tree",
                },
                Expected {
                    path: "docs/plan.md",
                    line: 0,
                    says: "no link leads here",
                },
            ]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "every page reached, by a path, a reference, a directory and an anchor",
            files: &[
                (
                    "docs/README.md",
                    "# atomos\n\n- [The plan](./plan.md#its-start)\n- [Records](decisions/)\n\
                     - [Builds][builds]\n\n[builds]: build/plan.md\n",
                ),
                (
                    "docs/plan.md",
                    "# The plan\n\nSee [the site](https://example.org/).\n",
                ),
                ("docs/decisions/README.md", "- [0001](0001-one.md)\n"),
                (
                    "docs/decisions/0001-one.md",
                    "# One\n\n[Up](../README.md)\n",
                ),
                ("docs/build/plan.md", "# Building\n"),
                ("manual/src/SUMMARY.md", "# Summary\n"),
            ],
            links: &[],
        },
        Case {
            name: "a page of the brain reached through a page of the manual",
            files: &[
                ("docs/README.md", "# atomos\n"),
                ("docs/deep.md", "# Deep\n"),
                ("manual/src/SUMMARY.md", "- [Intro](intro.md)\n"),
                ("manual/src/intro.md", "[More](../../docs/deep.md)\n"),
            ],
            links: &[],
        },
    ]),
};

/// The rule over the tree.
fn check(tree: &Tree) -> Vec<Finding> {
    findings(tree)
}

/// Every page under `docs/` that neither entry reaches, each said with the
/// index that should link it.
fn findings(tree: &Tree) -> Vec<Finding> {
    let graph = Graph::of(tree);
    let mut findings = Vec::new();
    for entry in ENTRIES {
        if !graph.pages.contains_key(entry) {
            findings.push(Finding {
                path: entry.to_owned(),
                line: 0,
                column: 0,
                rule: ID,
                message: format!(
                    "{entry}, an entry every page of the brain is reached from, is not in the tree"
                ),
            });
        }
    }
    let reached = graph.reached(&ENTRIES);
    for page in graph.pages.keys() {
        if page.starts_with(BRAIN) && !reached.contains(page.as_str()) {
            findings.push(Finding {
                path: page.clone(),
                line: 0,
                column: 0,
                rule: ID,
                message: format!(
                    "no link leads here from {} or {}: link it from {}",
                    ENTRIES[0],
                    ENTRIES[1],
                    graph.nearest_index(page, &reached)
                ),
            });
        }
    }
    findings
}

/// The pages the rule reads, each with the pages of the tree it links.
struct Graph {
    /// Every Markdown page, by its path, and the pages it links.
    pages: BTreeMap<String, BTreeSet<String>>,
}

impl Graph {
    /// The graph of every Markdown page `tree` holds under the rule's
    /// places.
    fn of(tree: &Tree) -> Self {
        let files: BTreeSet<&str> = tree.under(PLACES).map(|(path, _)| path).collect();
        let pages = tree
            .under(PLACES)
            .filter(|(path, _)| page(path))
            .map(|(path, bytes)| {
                let text = String::from_utf8_lossy(bytes);
                let linked = destinations(&text)
                    .filter_map(|destination| resolved(path, &destination, &files))
                    .filter(|target| page(target))
                    .collect();
                (path.to_owned(), linked)
            })
            .collect();
        Self { pages }
    }

    /// Every page reached from `entries`, the entries among them.
    fn reached(&self, entries: &[&str]) -> BTreeSet<&str> {
        let mut reached = BTreeSet::new();
        let mut waiting: Vec<&str> = entries
            .iter()
            .filter_map(|entry| {
                self.pages
                    .get_key_value(*entry)
                    .map(|(page, _)| page.as_str())
            })
            .collect();
        while let Some(page) = waiting.pop() {
            if reached.insert(page) {
                waiting.extend(
                    self.pages
                        .get(page)
                        .into_iter()
                        .flatten()
                        .filter_map(|target| self.pages.get_key_value(target))
                        .map(|(target, _)| target.as_str()),
                );
            }
        }
        reached
    }

    /// The index of `page`'s directory: of the reached pages that link
    /// other pages of the directory, the nearest -- in the directory
    /// itself, then in each directory above it, then anywhere -- and of
    /// those the one that links the most of them, the first by its path
    /// among equals. Where no reached page links into the directory, the
    /// directory above's; the brain's entry where none links into any.
    fn nearest_index(&self, page: &str, reached: &BTreeSet<&str>) -> String {
        let mut directory = parent(page);
        while let Some(within) = directory {
            let best = reached
                .iter()
                .filter_map(|index| {
                    let count = self.pages.get(*index).map_or(0, |linked| {
                        linked
                            .iter()
                            .filter(|target| {
                                target.as_str() != page
                                    && target.as_str() != *index
                                    && parent(target) == Some(within)
                            })
                            .count()
                    });
                    (count > 0).then(|| (distance(within, index), Reverse(count), *index))
                })
                .min();
            if let Some((_, _, index)) = best {
                return index.to_owned();
            }
            directory = parent(within.trim_end_matches('/'));
        }
        ENTRIES[0].to_owned()
    }
}

/// How far the page `index` is from the directory `within`: the levels
/// between them where `index` is in `within` or a directory above it, and
/// past every such level where it is elsewhere.
fn distance(within: &str, index: &str) -> usize {
    parent(index)
        .and_then(|home| within.strip_prefix(home))
        .map_or(usize::MAX, |below| below.matches('/').count())
}

/// The directory `path` is in, with its `/`: none for a path at the root.
fn parent(path: &str) -> Option<&str> {
    path.rfind('/').map(|at| &path[..=at])
}

/// Whether `path` names a page: a Markdown file, as mdBook names its
/// chapters, `.md` in lower case.
fn page(path: &str) -> bool {
    std::path::Path::new(path)
        .extension()
        .is_some_and(|extension| extension == "md")
}

/// Every link destination of the Markdown `text`, as the `CommonMark` parser
/// with mdBook's extensions reads it: inline and reference links alike, a
/// link written inside code none.
fn destinations(text: &str) -> impl Iterator<Item = String> + '_ {
    let options = Options::ENABLE_TABLES
        | Options::ENABLE_FOOTNOTES
        | Options::ENABLE_STRIKETHROUGH
        | Options::ENABLE_TASKLISTS
        | Options::ENABLE_HEADING_ATTRIBUTES;
    Parser::new_ext(text, options).filter_map(|event| match event {
        Event::Start(Tag::Link { dest_url, .. }) => Some(dest_url.into_string()),
        _ => None,
    })
}

/// The file of `files` the link `destination`, written in the page `from`,
/// names: a relative path, its anchor and query left aside, `%20` read as
/// a space, a directory as its `README.md`. None for a link out of the
/// repository, one to an anchor of the page itself, and one to nothing the
/// tree holds.
fn resolved(from: &str, destination: &str, files: &BTreeSet<&str>) -> Option<String> {
    if destination.contains("://") || destination.starts_with("mailto:") {
        return None;
    }
    let path = destination
        .split(['#', '?'])
        .next()
        .unwrap_or_default()
        .replace("%20", " ");
    if path.is_empty() || path.starts_with('/') {
        return None;
    }
    let joined = format!("{}{path}", parent(from).unwrap_or_default());
    let mut parts: Vec<&str> = Vec::new();
    for part in joined.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            part => parts.push(part),
        }
    }
    let normal = parts.join("/");
    if files.contains(normal.as_str()) {
        Some(normal)
    } else {
        let readme = format!("{normal}/README.md");
        files.contains(readme.as_str()).then_some(readme)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::*;

    use super::{Graph, RULE, findings, resolved};
    use crate::Tree;

    /// The tree of `files`, each a path and its text.
    fn tree(files: &[(&str, &str)]) -> Tree {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(*path, text.as_bytes());
        }
        tree
    }

    /// A link is resolved as a forge resolves one (partition: relative,
    /// up, current, directory, anchored, external, outside the root,
    /// absolute, missing).
    #[test]
    fn a_link_names_the_file_a_forge_opens_for_it() {
        let files: BTreeSet<&str> = [
            "docs/a.md",
            "docs/b c.md",
            "docs/sub/README.md",
            "docs/sub/x.md",
            "README.md",
        ]
        .into_iter()
        .collect();
        let from = "docs/sub/x.md";
        for (destination, expected) in [
            ("../a.md", Some("docs/a.md")),
            ("./../a.md#heading", Some("docs/a.md")),
            ("../b%20c.md", Some("docs/b c.md")),
            ("../sub/", Some("docs/sub/README.md")),
            ("../sub", Some("docs/sub/README.md")),
            ("README.md?plain=1", Some("docs/sub/README.md")),
            ("../../README.md", Some("README.md")),
            ("../../../outside.md", None),
            ("/docs/a.md", None),
            ("https://example.org/a.md", None),
            ("mailto:someone", None),
            ("#heading", None),
            ("../missing.md", None),
        ] {
            assert_eq!(
                resolved(from, destination, &files).as_deref(),
                expected,
                "{destination}"
            );
        }
    }

    /// The nearest index is the reached page linking the most siblings,
    /// then the directory above's, then the brain's entry (boundary: no
    /// index at all).
    #[test]
    fn an_unreached_page_is_said_with_the_page_that_indexes_its_directory() {
        let found = findings(&tree(&[
            (
                "docs/README.md",
                "[Porting](desktop/porting.md) [Rules](desktop/rules.md) [Hub](hub/all.md)\n",
            ),
            // A page linking more of the ports than their index, from
            // elsewhere: the index is the nearer.
            (
                "docs/hub/all.md",
                "[A](../desktop/ports/a.md) [B](../desktop/ports/b.md) [D](../desktop/ports/d.md)\n",
            ),
            ("docs/desktop/ports/d.md", "# D\n"),
            (
                "docs/desktop/porting.md",
                "[A](ports/a.md) [B](ports/b.md)\n",
            ),
            ("docs/desktop/rules.md", "[A](ports/a.md)\n"),
            ("docs/desktop/ports/a.md", "# A\n"),
            ("docs/desktop/ports/b.md", "# B\n"),
            ("docs/desktop/ports/c.md", "# C\n"),
            ("docs/desktop/lost.md", "# Lost\n"),
            ("docs/far/away.md", "# Away\n"),
            ("manual/src/SUMMARY.md", "# Summary\n"),
        ]));
        let said: Vec<(&str, &str)> = found
            .iter()
            .map(|finding| (finding.path.as_str(), finding.message.as_str()))
            .collect();
        assert_eq!(
            said,
            [
                (
                    "docs/desktop/lost.md",
                    "no link leads here from docs/README.md or manual/src/SUMMARY.md: \
                     link it from docs/README.md"
                ),
                (
                    "docs/desktop/ports/c.md",
                    "no link leads here from docs/README.md or manual/src/SUMMARY.md: \
                     link it from docs/desktop/porting.md"
                ),
                (
                    "docs/far/away.md",
                    "no link leads here from docs/README.md or manual/src/SUMMARY.md: \
                     link it from docs/README.md"
                ),
            ]
        );
        assert!(found.iter().all(|finding| finding.rule == RULE.id));
    }

    #[test]
    fn a_missing_entry_is_said_and_the_other_still_reaches() {
        let found = findings(&tree(&[
            ("docs/README.md", "[A](a.md)\n"),
            ("docs/a.md", "# A\n"),
        ]));
        let said: Vec<String> = found.iter().map(ToString::to_string).collect();
        assert_eq!(
            said,
            [
                "manual/src/SUMMARY.md:0:0: manual/src/SUMMARY.md, an entry every page of the \
              brain is reached from, is not in the tree (C-DOCS-1)"
            ]
        );
    }

    /// A page that is no UTF-8 is read as far as it can be, its links
    /// followed.
    #[test]
    fn a_page_of_another_encoding_is_read_for_its_links() {
        let mut files = tree(&[
            ("docs/a.md", "# A\n"),
            ("manual/src/SUMMARY.md", "# Summary\n"),
        ]);
        files.insert("docs/README.md", b"caf\xe9 [A](a.md)\n".to_vec());
        assert_eq!(findings(&files), []);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Metamorphic: in a chain of pages, a page is reached exactly
        /// when every link before it is written; writing the missing link
        /// from a reached page reaches it and every page after it.
        #[test]
        fn a_chain_is_reached_up_to_its_first_missing_link(
            length in 1_usize..8,
            missing in 0_usize..8,
        ) {
            let mut pages: Vec<(String, String)> = (0..length)
                .map(|at| {
                    let text = if at + 1 < length && at != missing {
                        format!("[Next](p{}.md)\n", at + 1)
                    } else {
                        "# The end\n".to_owned()
                    };
                    (format!("docs/p{at}.md"), text)
                })
                .collect();
            pages.push(("docs/README.md".to_owned(), "[First](p0.md)\n".to_owned()));
            pages.push(("manual/src/SUMMARY.md".to_owned(), String::new()));
            let mut built = Tree::new();
            for (path, text) in &pages {
                built.insert(path.clone(), text.as_bytes());
            }
            let unreached: Vec<String> =
                findings(&built).into_iter().map(|finding| finding.path).collect();
            let expected: Vec<String> = (0..length)
                .filter(|at| *at > missing)
                .map(|at| format!("docs/p{at}.md"))
                .collect();
            prop_assert_eq!(unreached, expected);
            if missing + 1 < length {
                built.insert(
                    format!("docs/p{missing}.md"),
                    format!("[Next](p{}.md)\n", missing + 1).into_bytes(),
                );
                prop_assert!(findings(&built).is_empty());
            }
            let graph = Graph::of(&built);
            prop_assert_eq!(graph.pages.len(), length + 2);
        }
    }
}
