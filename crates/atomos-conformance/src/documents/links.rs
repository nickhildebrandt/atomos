// SPDX-License-Identifier: Apache-2.0

//! §8: a dead link breaks the build -- internal links, anchors and
//! referenced file paths alike, reference links and their definitions too.
//!
//! Markdown fails silently. A link to a page that has been renamed still
//! renders as a link, still looks right in review, and gives a dead end to
//! the one person who follows it; an anchor is worse, for the page loads and
//! the reader lands somewhere else. So every page of the tree -- every file
//! named `*.md` -- is read as `CommonMark` reads it, and each inline link and
//! image, and each reference definition, is resolved against the tree: a
//! file of it, or a directory, which is a prefix of one of its files; above
//! the root is nowhere, and a path from `/` is from the root, as GitHub reads
//! it. An anchor is held to the headings of the file it names, read as a
//! page whatever its name, by the anchors GitHub gives them. A full or
//! collapsed reference no definition answers is dead too; a shortcut, `[x]`,
//! is text as often as a link, and is not read as one. A page that is not
//! UTF-8 is a finding of its own, and the pages after it are read all the
//! same.
//!
//! External links -- `http://`, `https://` and `mailto:` -- are not fetched:
//! a check that reaches the network turns somebody else's outage into a
//! failed build, and what it would catch is not this repository's to fix.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use pulldown_cmark::LinkType;

use super::{anchor, none_to_read, read};
use crate::syntax;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-DOCS-6";

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every internal link, anchor, reference and reference definition of every page resolves",
    verifies: &[],
    // The links matched to the tree they name.
    class: Class::Positive,
    set: Set::Docs,
    reach: Reach::Tree,
    places: &[""],
    reads: Reads::Text,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a tree without a page, whose links none could read",
            files: &[("a.rs", "fn f() {}\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "",
                line: 0,
                says: "the tree holds no page (*.md), which the links check reads: a check with nothing to read holds nothing",
            }]),
        },
        Breaker {
            name: "a reference definition to no file",
            files: &[("a.md", "See [the page][page].\n\n[page]: missing.md\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "a.md",
                line: 3,
                says: "links to \"missing.md\": no such file",
            }]),
        },
        Breaker {
            name: "a reference no line defines",
            files: &[("a.md", "See [the page][nowhere].\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "a.md",
                line: 1,
                says: "uses the reference [nowhere], which no line defines",
            }]),
        },
        Breaker {
            name: "a dead link on the page after one in Latin-1, whose bytes a case cannot hold",
            files: &[("z.md", "[gone](gone.md)\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "z.md",
                line: 1,
                says: "links to \"gone.md\": no such file",
            }]),
        },
        Breaker {
            name: "a dead link on a page whose name has a blank",
            files: &[("a page.md", "[gone](gone.md)\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "a page.md",
                line: 1,
                says: "links to \"gone.md\": no such file",
            }]),
        },
        Breaker {
            name: "an anchor no heading of the page it names gives",
            files: &[
                ("docs/a.md", "See [b](b.md#gone).\n"),
                ("docs/b.md", "# Here\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/a.md",
                line: 1,
                says: "links to \"b.md#gone\": no such heading",
            }]),
        },
        Breaker {
            name: "an anchor of the page itself that its headings do not give",
            files: &[("a.md", "## A \u{2014} B\n\nSee [up](#a-b).\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "a.md",
                line: 3,
                says: "links to \"#a-b\": no such heading",
            }]),
        },
        Breaker {
            name: "a link above the root",
            files: &[("docs/a.md", "[up](../../a.md)\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/a.md",
                line: 1,
                says: "links to \"../../a.md\": no such file",
            }]),
        },
        Breaker {
            name: "a collapsed reference no line defines",
            files: &[("a.md", "See [page][].\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "a.md",
                line: 1,
                says: "uses the reference [page], which no line defines",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "links to a page, a directory, a heading and the root",
            files: &[
                (
                    "docs/a.md",
                    "# A \u{2014} b `c`\n\nSee [b](b.md), [the brain](../docs/), [up](#a--b-c), \
                     [b's](./b.md#here), [root](..), [abs](/docs/b.md) and ![i](<img/x y.png> \"t\").\n\n\
                     [c]: b.md#here\n\nAnd [c][] and [d][c] and [shortcut], `[q][w]`.\n",
                ),
                ("docs/b.md", "Here\n====\n"),
                ("docs/img/x y.png", ""),
            ],
            links: &[],
        },
        Case {
            name: "external links, a link in code and a definition in a fence",
            files: &[(
                "a.md",
                "[w](https://example.org/x) [m](mailto:a@example.org) [h](http://a) <https://b>\n\n\
                 ```\n[x](gone.md)\n\n[y]: gone.md\n```\n\n    [z](gone.md)\n",
            )],
            links: &[],
        },
        Case {
            name: "a link from a file that is no page, which is not read",
            files: &[("a.txt", "[gone](gone.md)\n"), ("a.md", "# A\n")],
            links: &[],
        },
        Case {
            name: "a link to a symbolic link of the tree",
            files: &[("a.md", "[l](l.md) [d](d/x)\n")],
            links: &["l.md", "d/x/y"],
        },
    ]),
};

/// The paths of the tree that exist: its files, its symbolic links, and
/// every directory one of them is in -- the root, the empty path, too.
pub(super) fn existing(tree: &Tree) -> HashSet<&str> {
    let mut paths = HashSet::from([""]);
    for path in tree
        .under(&[""])
        .map(|(path, _)| path)
        .chain(tree.links_under(&[""]))
    {
        paths.insert(path);
        paths.extend(path.match_indices('/').map(|(at, _)| &path[..at]));
    }
    paths
}

/// The path `target` names from the page at `page`, from the root, where it
/// stays within the tree: a path from `/` is from the root.
fn resolved(page: &str, target: &str) -> Option<String> {
    let mut parts: Vec<&str> = if target.starts_with('/') {
        Vec::new()
    } else {
        page.split('/').collect()
    };
    if !target.starts_with('/') {
        parts.pop();
    }
    for part in target.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            _ => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

/// What is wrong with a link to `target` from the page at `page`: no file,
/// or no heading; nothing where it resolves.
pub(super) fn dead(
    tree: &Tree,
    existing: &HashSet<&str>,
    anchors: &mut BTreeMap<String, BTreeSet<String>>,
    page: &str,
    target: &str,
) -> Option<&'static str> {
    if ["http://", "https://", "mailto:"]
        .iter()
        .any(|scheme| target.starts_with(scheme))
    {
        return None;
    }
    let (file, fragment) = target.split_once('#').unwrap_or((target, ""));
    let path = if file.is_empty() {
        page.to_owned()
    } else {
        match resolved(page, file) {
            Some(path) if existing.contains(path.as_str()) => path,
            _ => return Some("no such file"),
        }
    };
    let bytes = tree.file(&path)?;
    if fragment.is_empty() {
        return None;
    }
    let given = anchors.entry(path).or_insert_with(|| {
        std::str::from_utf8(bytes).map_or_else(
            |_| BTreeSet::new(),
            |text| {
                read(text)
                    .headings
                    .iter()
                    .map(|heading| anchor(&heading.text))
                    .collect()
            },
        )
    });
    (!given.contains(fragment)).then_some("no such heading")
}

/// The rule's check.
fn check(tree: &Tree) -> Vec<Finding> {
    let existing = existing(tree);
    let mut anchors = BTreeMap::new();
    let mut findings = Vec::new();
    let mut pages = 0;
    for (path, bytes) in tree.under(&[""]) {
        if !syntax::has_extension(path, "md") {
            continue;
        }
        pages += 1;
        let finding = |line: usize, message: String| Finding {
            path: path.to_owned(),
            line,
            column: 0,
            rule: ID,
            message,
        };
        let Ok(text) = std::str::from_utf8(bytes) else {
            let name = path.rsplit('/').next().unwrap_or(path);
            findings.push(finding(
                0,
                format!("{name} is not UTF-8, so no link of it can be read"),
            ));
            continue;
        };
        let page = read(text);
        // An inline link is on the line of its end, where its destination
        // is; one a reference makes is its definition's to answer.
        let targets = page
            .links
            .iter()
            .filter(|link| link.kind == LinkType::Inline)
            .map(|link| (link.destination.as_str(), link.span.end - 1))
            .chain(
                page.definitions
                    .iter()
                    .map(|(destination, at)| (destination.as_str(), *at)),
            );
        for (target, at) in targets {
            if let Some(why) = dead(tree, &existing, &mut anchors, path, target) {
                findings.push(finding(
                    page.line(at),
                    format!("links to \"{target}\": {why}"),
                ));
            }
        }
        for (label, at) in &page.undefined {
            findings.push(finding(
                page.line(*at),
                format!("uses the reference [{label}], which no line defines"),
            ));
        }
    }
    // A tree without a page holds no link the rule could read (D8).
    if pages == 0 {
        findings.push(none_to_read("page (*.md)", "the links check", ID));
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::{RULE, resolved};
    use crate::Tree;

    /// What the rule says of `tree`, as the shell's checker said it.
    fn said(tree: &Tree) -> Vec<String> {
        (RULE.check)(tree)
            .iter()
            .map(|finding| format!("{}:{} {}", finding.path, finding.line, finding.message))
            .collect()
    }

    #[test]
    fn every_breaker_is_found_where_the_shell_s_checker_found_it() {
        // The oracle: the legacy breakers' expected texts, and the line each
        // link is on.
        let found: Vec<Vec<String>> = RULE
            .breakers
            .all()
            .iter()
            .map(|case| said(&case.tree()))
            .collect();
        assert_eq!(
            found,
            [
                vec![
                    ":0 the tree holds no page (*.md), which the links check reads: a check with \
                     nothing to read holds nothing"
                ],
                vec!["a.md:3 links to \"missing.md\": no such file"],
                vec!["a.md:1 uses the reference [nowhere], which no line defines"],
                vec!["z.md:1 links to \"gone.md\": no such file"],
                vec!["a page.md:1 links to \"gone.md\": no such file"],
                vec!["docs/a.md:1 links to \"b.md#gone\": no such heading"],
                vec!["a.md:3 links to \"#a-b\": no such heading"],
                vec!["docs/a.md:1 links to \"../../a.md\": no such file"],
                vec!["a.md:1 uses the reference [page], which no line defines"],
            ]
        );
    }

    #[test]
    fn a_page_that_is_not_utf_8_is_a_finding_and_the_pages_after_it_are_read() {
        // The legacy breaker_links_encoding, whose Latin-1 page no case can
        // hold: a unit test over a tree of its bytes.
        let mut tree = Tree::new();
        tree.insert("docs/latin.md", b"caf\xe9\n".to_vec());
        tree.insert("z.md", "[gone](gone.md)\n[l](docs/latin.md#caf)\n");
        assert_eq!(
            said(&tree),
            [
                "docs/latin.md:0 latin.md is not UTF-8, so no link of it can be read",
                "z.md:1 links to \"gone.md\": no such file",
                "z.md:2 links to \"docs/latin.md#caf\": no such heading",
            ]
        );
    }

    #[test]
    fn a_link_wrapped_over_lines_is_on_the_line_of_its_destination() {
        let mut tree = Tree::new();
        tree.insert(
            "a.md",
            "A [link\nwrapped](gone.md) and [ref\nwrapped][gone].\n",
        );
        assert_eq!(
            said(&tree),
            [
                "a.md:2 links to \"gone.md\": no such file",
                "a.md:3 uses the reference [gone], which no line defines",
            ]
        );
    }

    #[test]
    fn the_anchors_of_a_page_are_read_once_and_held_to_each_link() {
        let mut tree = Tree::new();
        tree.insert("b.md", "# One\n## Two\n");
        tree.insert(
            "a.md",
            "[1](b.md#one) [2](b.md#two) [3](b.md#three) [4](b.md#One)\n",
        );
        assert_eq!(
            said(&tree),
            [
                "a.md:1 links to \"b.md#three\": no such heading",
                "a.md:1 links to \"b.md#One\": no such heading",
            ]
        );
    }

    #[test]
    fn a_target_is_resolved_from_its_page_s_directory_within_the_tree() {
        // Partition: relative, current, parent, root, above the root.
        assert_eq!(resolved("docs/a.md", "b.md").as_deref(), Some("docs/b.md"));
        assert_eq!(
            resolved("docs/a.md", "./x/../b.md").as_deref(),
            Some("docs/b.md")
        );
        assert_eq!(
            resolved("docs/a.md", "../README.md").as_deref(),
            Some("README.md")
        );
        assert_eq!(resolved("docs/a.md", "..").as_deref(), Some(""));
        assert_eq!(resolved("docs/a.md", "x//y/").as_deref(), Some("docs/x/y"));
        assert_eq!(resolved("docs/a.md", "/c/d.md").as_deref(), Some("c/d.md"));
        assert_eq!(resolved("a.md", "../b.md"), None);
        assert_eq!(resolved("docs/a.md", "/../b.md"), None);
    }
}
