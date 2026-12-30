// SPDX-License-Identifier: Apache-2.0

//! The sections of the manual a program's message sends its reader to
//! (`ci/manual-citations.tsv`), each found in the built manual: the page
//! under its title, and the section's id on a heading of its words -- as
//! mdBook wrote them, so that the one rule of a heading's id is mdBook's
//! own, read from what it built, never one worked out beside it.

use std::collections::BTreeMap;

/// The list, as the repository holds it.
pub(crate) const LISTED: &str =
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/manual-citations.tsv");

/// The book's title, which mdBook writes after each page's in its
/// `<title>`.
const BOOK: &str = "The atomos Manual";

/// Every row of `listed`, the list's text, whose section the built manual
/// `files` -- each file by its path in the build -- does not hold as the
/// row says, each said with its line; and a row that is not six fields.
pub(crate) fn unfound(listed: &str, files: &BTreeMap<String, Vec<u8>>) -> Vec<String> {
    let mut found = Vec::new();
    for (number, line) in listed.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let at = format!("ci/manual-citations.tsv:{}", number + 1);
        let fields: Vec<&str> = line.split('\t').collect();
        let [_, page, id, title, heading, _] = fields[..] else {
            found.push(format!(
                "{at}: six fields, a tab between: the crate, the page, the id, the page's title, \
                 the section's heading and why"
            ));
            continue;
        };
        let Some(html) = files.get(page) else {
            found.push(format!("{at}: the built manual has no page {page}"));
            continue;
        };
        let html = String::from_utf8_lossy(html);
        if !html.contains(&format!("<title>{title} - {BOOK}</title>")) {
            found.push(format!("{at}: {page} is not titled {title:?}"));
        }
        if !html.contains(&format!(
            " id=\"{id}\"><a class=\"header\" href=\"#{id}\">{heading}</a></h"
        )) {
            found.push(format!(
                "{at}: {page} has no heading {heading:?} whose id is {id}"
            ));
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::unfound;

    /// A page as mdBook 0.5 builds one: its title, and a section's heading.
    const PAGE: &str = "<title>Trust and keys - The atomos Manual</title>\n\
        <h1 id=\"trust-and-keys\"><a class=\"header\" href=\"#trust-and-keys\">Trust and keys</a></h1>\n\
        <h2 id=\"the-passphrase\"><a class=\"header\" href=\"#the-passphrase\">The passphrase</a></h2>\n";

    fn built() -> BTreeMap<String, Vec<u8>> {
        BTreeMap::from([("concepts/trust.html".to_owned(), PAGE.as_bytes().to_vec())])
    }

    /// Verifies a row is held to the built page: found where the page, its
    /// title, the id and the heading's words are all there, and each
    /// departure said with its line. Technique: equivalence partitioning --
    /// one row right, and one row for each of its fields wrong. Oracle: the
    /// HTML mdBook writes for a page's title and a heading (its
    /// `<title>` and `<a class="header">`).
    #[test]
    fn a_cited_section_is_found_in_the_built_page_or_its_line_is_said() {
        let row = |page: &str, id: &str, title: &str, heading: &str| {
            format!("# kind: data\natomos-a\t{page}\t{id}\t{title}\t{heading}\ta message\n")
        };
        let files = built();
        assert_eq!(
            unfound(
                &row(
                    "concepts/trust.html",
                    "the-passphrase",
                    "Trust and keys",
                    "The passphrase"
                ),
                &files
            ),
            Vec::<String>::new()
        );
        assert_eq!(
            unfound(
                &row(
                    "concepts/gone.html",
                    "the-passphrase",
                    "Trust and keys",
                    "The passphrase"
                ),
                &files
            ),
            ["ci/manual-citations.tsv:2: the built manual has no page concepts/gone.html"]
        );
        assert_eq!(
            unfound(
                &row(
                    "concepts/trust.html",
                    "the-passphrase",
                    "Trust",
                    "The passphrase"
                ),
                &files
            ),
            ["ci/manual-citations.tsv:2: concepts/trust.html is not titled \"Trust\""]
        );
        let unheaded = "ci/manual-citations.tsv:2: concepts/trust.html has no heading";
        for (id, heading) in [
            ("the-key", "The passphrase"),
            ("the-passphrase", "The key"),
            ("trust-and-keys", "The passphrase"),
        ] {
            let said = unfound(
                &row("concepts/trust.html", id, "Trust and keys", heading),
                &files,
            );
            assert!(
                said.len() == 1 && said[0].starts_with(unheaded),
                "{id} {heading}: {said:?}"
            );
        }
        assert_eq!(
            unfound("atomos-a\tconcepts/trust.html\tthe-passphrase\n", &files),
            [
                "ci/manual-citations.tsv:1: six fields, a tab between: the crate, the page, the id, \
                 the page's title, the section's heading and why"
            ]
        );
    }
}
