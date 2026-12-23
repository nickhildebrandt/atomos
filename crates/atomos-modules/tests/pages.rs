// SPDX-License-Identifier: Apache-2.0

//! Every module its page, and every page a module's (C-DOCS-3,
//! CONTRIBUTING.md §8; class P): the pages of `docs/modules/` are the
//! modules of [`atomos_modules::registry`] -- the set the build itself composes, never
//! a reading of the sources -- each linked from the index and with the
//! sections the index says a page has. A page of a module still to come is
//! there from the start, saying `**Status:** planned` under its title, and
//! leaves the mark when its module is in the registry.
//!
//! Technique: set equality between the registry and the pages, both ways,
//! with a partition of the ways a page and a module can disagree, each a
//! case of [`findings`]; oracle: the registry, the one list of modules.
//!
//! Verifies: STD-DOC-02.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

/// The pages, beside the index.
const PAGES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/modules");

/// The index, which links every page.
const INDEX: &str = "README.md";

/// The line under its title that marks a page of a module still to come.
const PLANNED: &str = "**Status:** planned";

/// The sections every page of a built module has, in the words of the
/// index's table "What a page contains" -- all but "Cut to atomos", which
/// only a module that runs a daemon has (§12e, `check_cut_to_atomos`).
const SECTIONS: [&str; 9] = [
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

/// Whether `page` is of a module still to come: the first line under its
/// title that says anything is [`PLANNED`].
fn planned(page: &str) -> bool {
    page.lines()
        .skip_while(|line| !line.starts_with("# "))
        .skip(1)
        .find(|line| !line.trim().is_empty())
        == Some(PLANNED)
}

/// Everything wrong between the modules `ids`, the `pages` by their
/// modules' names and the `index`, a sentence each.
fn findings(ids: &BTreeSet<&str>, pages: &BTreeMap<String, String>, index: &str) -> Vec<String> {
    let mut found = Vec::new();
    for section in SECTIONS {
        if !index.contains(&format!("| {section} |")) {
            found.push(format!(
                "the index's table of what a page contains has no row \"{section}\""
            ));
        }
    }
    for id in ids {
        if !pages.contains_key(*id) {
            found.push(format!(
                "the module {id} has no page: write docs/modules/{id}.md"
            ));
        }
    }
    for (name, page) in pages {
        let built = ids.contains(name.as_str());
        match (built, planned(page)) {
            (false, false) => found.push(format!(
                "docs/modules/{name}.md is the page of no module of the registry: take it out \
                 with its module, or mark it `{PLANNED}` under its title"
            )),
            (true, true) => found.push(format!(
                "docs/modules/{name}.md is marked planned, and its module is built: write it \
                 out and take the mark off"
            )),
            (false, true) => {}
            (true, false) => {
                for section in SECTIONS {
                    if !page.lines().any(|line| line == format!("## {section}")) {
                        found.push(format!(
                            "docs/modules/{name}.md has no section \"## {section}\""
                        ));
                    }
                }
            }
        }
        if !index.contains(&format!("]({name}.md)")) {
            found.push(format!(
                "docs/modules/{INDEX} does not link {name}.md: link the module's name in its row"
            ));
        }
    }
    found
}

/// The index of the tests' own cases, with every section's row and the
/// pages named.
fn index(linked: &[&str]) -> String {
    let mut text = String::from("# Modules\n\n| Section | Content |\n| --- | --- |\n");
    for section in SECTIONS {
        let _ = writeln!(text, "| {section} | what it holds |");
    }
    for name in linked {
        let _ = writeln!(text, "| [`{name}`]({name}.md) | a module |");
    }
    text
}

/// A page of a built module, every section in it.
fn whole_page(title: &str) -> String {
    let mut text = format!("# {title}\n\n");
    for section in SECTIONS {
        let _ = write!(text, "## {section}\n\nText.\n\n");
    }
    text
}

#[test]
fn the_pages_are_the_registry_s_modules_each_linked_and_whole() {
    let registry = atomos_modules::registry().expect("the registry composes");
    let ids: BTreeSet<&str> = registry
        .ordered()
        .map(atomos_modulekit::module::Module::id)
        .collect();
    assert_eq!(ids.len(), registry.len());
    let mut pages = BTreeMap::new();
    for entry in std::fs::read_dir(PAGES).expect("docs/modules") {
        let path = entry.expect("an entry").path();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        if let Some(module) = name.strip_suffix(".md").filter(|_| name != INDEX) {
            pages.insert(
                module.to_owned(),
                std::fs::read_to_string(&path).expect("a page"),
            );
        }
    }
    let index = std::fs::read_to_string(Path::new(PAGES).join(INDEX)).expect("the index");
    assert_eq!(findings(&ids, &pages, &index), Vec::<String>::new());
}

/// Partition: a module without a page, a page of no module, a planned page
/// of a built module, a planned page of a module to come, a page short of a
/// section, a page the index does not link, an index without a section's
/// row -- each found, and nothing where all agree.
#[test]
fn every_way_a_page_and_a_module_disagree_is_found() {
    let ids: BTreeSet<&str> = ["ssh", "time", "zfs"].into_iter().collect();
    let mut pages = BTreeMap::new();
    pages.insert("ssh".to_owned(), whole_page("ssh"));
    pages.insert("time".to_owned(), whole_page("time"));
    pages.insert("zfs".to_owned(), whole_page("zfs"));
    pages.insert(
        "mail".to_owned(),
        format!("# mail\n\n{PLANNED}\n\nWhat it will hold.\n"),
    );
    let all = index(&["ssh", "time", "zfs", "mail"]);
    assert_eq!(findings(&ids, &pages, &all), Vec::<String>::new());

    let mut broken = pages.clone();
    broken.remove("zfs");
    broken.insert("old".to_owned(), "# old\n\nGone.\n".to_owned());
    broken.insert(
        "ssh".to_owned(),
        format!("# ssh\n\n{PLANNED}\n\nTo come.\n"),
    );
    broken.insert(
        "time".to_owned(),
        whole_page("time").replace("## Pitfalls\n", ""),
    );
    let partial = index(&["ssh", "time", "zfs", "mail"]).replace("| Hardening |", "| Hardened |");
    assert_eq!(
        findings(&ids, &broken, &partial),
        [
            "the index's table of what a page contains has no row \"Hardening\"",
            "the module zfs has no page: write docs/modules/zfs.md",
            "docs/modules/old.md is the page of no module of the registry: take it out with its \
             module, or mark it `**Status:** planned` under its title",
            "docs/modules/README.md does not link old.md: link the module's name in its row",
            "docs/modules/ssh.md is marked planned, and its module is built: write it out and \
             take the mark off",
            "docs/modules/time.md has no section \"## Pitfalls\"",
        ]
    );
}

/// Boundary: the mark counts only as the first line under the title that
/// says anything.
#[test]
fn a_page_is_planned_by_the_first_line_under_its_title_alone() {
    assert!(planned(&format!("# a\n\n{PLANNED}\n")));
    assert!(planned(&format!("<!-- a note -->\n# a\n{PLANNED}\n")));
    assert!(!planned(&format!("# a\n\nText.\n\n{PLANNED}\n")));
    assert!(!planned(&format!("{PLANNED}\n# a\n")));
    assert!(!planned("# a\n"));
}
