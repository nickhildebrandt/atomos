// SPDX-License-Identifier: Apache-2.0

//! The manual's page of third-party notices held to what a build ships
//! (CONTRIBUTING §8a): every file the build writes that is not atomos's is
//! named on it.
//!
//! What is atomos's is the text and what the manual's sources hold: the
//! pages, the search index made of their words, the build's mark, each file
//! whose source is in `src/`, and each style sheet `book.toml` adds
//! (`additional-css`). A file of `theme/` replaces one of mdBook's, and is
//! atomos's only where it holds nothing but comments, as the fonts' sheet
//! does, leaving mdBook's fonts out: one with more is a copy of mdBook's
//! work, named as mdBook's is. Every other file -- mdBook's
//! front end, the libraries it bundles, a file a later mdBook adds -- is
//! named on the page in code, by its file name without the hash mdBook gives
//! it (`highlight.css`), or by the directory it is in (`css/`). A file the
//! page does not name would ship in every copy of the manual with no word
//! of whose it is (the review of 2026-12-21, finding 1).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use mdbook_markdown::pulldown_cmark::Event;
use mdbook_markdown::{MarkdownOptions, new_cmark_parser};

use super::book::MARK;
use crate::stylesheet::uncommented;

/// The page of third-party notices, in the manual's directory.
pub(super) const PAGE: &str = "src/reference/third-party-notices.md";

/// Every file of a built manual, `files` by their paths there, that is not
/// atomos's and that `page`, the notices, does not name; `own` says whether
/// the manual's sources hold a file of a path, its hash left out.
pub(super) fn unnamed(
    files: &BTreeMap<String, Vec<u8>>,
    own: impl Fn(&str) -> bool,
    page: &str,
) -> Vec<String> {
    let named: BTreeSet<String> = new_cmark_parser(page, &MarkdownOptions::default())
        .filter_map(|event| match event {
            Event::Code(code) => Some(code.into_string()),
            _ => None,
        })
        .collect();
    files
        .keys()
        .filter(|path| !text(path))
        .map(|path| (path, unhashed(path)))
        .filter(|(_, plain)| !own(plain))
        .filter(|(_, plain)| {
            let name = plain.rsplit('/').next().unwrap_or(plain);
            !named.contains(name)
                && !named.contains(plain.as_str())
                && !named.iter().any(|directory| {
                    directory
                        .strip_suffix('/')
                        .is_some_and(|directory| plain.starts_with(&format!("{directory}/")))
                })
        })
        .map(|(path, plain)| {
            format!(
                "{path} is built into every copy of the manual, and {PAGE} does not name it: name \
                 `{}` or its directory there, with whose it is and its licence",
                plain.rsplit('/').next().unwrap_or(&plain)
            )
        })
        .collect()
}

/// Whether the built file at `path`, its hash left out, is atomos's work in
/// the manual in `source`, whose `book.toml` adds the style sheets
/// `additional`: a file of `src/`, one of those sheets, or a file of
/// `theme/` that holds nothing but comments.
pub(super) fn atomos_s(source: &Path, additional: &[PathBuf], path: &str) -> bool {
    source.join("src").join(path).is_file()
        || additional.iter().any(|sheet| sheet == Path::new(path))
        || std::fs::read_to_string(source.join("theme").join(path))
            .is_ok_and(|text| uncommented(&text).trim().is_empty())
}

/// Whether the file at `path` is the manual's text: a page, the search
/// index made of the pages' words, or the build's own mark.
fn text(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    std::path::Path::new(name)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("html"))
        || name.starts_with("searchindex")
        || name == MARK
}

/// The path of a built file as its source names it: without the hash mdBook
/// puts before its first extension, `highlight-493f70e1.css` as
/// `highlight.css`.
fn unhashed(path: &str) -> String {
    let (directory, name) = path.rsplit_once('/').unwrap_or(("", path));
    let plain = name
        .split_once('.')
        .and_then(|(stem, extension)| {
            let (stem, hash) = stem.rsplit_once('-')?;
            (hash.len() == 8 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
                .then(|| format!("{stem}.{extension}"))
        })
        .unwrap_or_else(|| name.to_owned());
    if directory.is_empty() {
        plain
    } else {
        format!("{directory}/{plain}")
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use super::{PAGE, atomos_s, unhashed, unnamed};

    #[test]
    fn a_file_the_page_does_not_name_is_found_and_one_it_names_is_not() {
        let files: BTreeMap<String, Vec<u8>> = [
            "index.html",
            "reference/glossary.html",
            "searchindex-0123abcd.js",
            ".atomos-manual-build",
            "theme/atomos-2fb8f5d6.css",
            "css/general-e96d0476.css",
            "book-609e4cb8.js",
            "elasticlunr-ef4e11c1.min.js",
            "highlight-493f70e1.css",
            "tomorrow-night-4c0ae647.css",
            ".nojekyll",
            "fonts/OpenSans-Regular.woff2",
        ]
        .into_iter()
        .map(|path| (path.to_owned(), Vec::new()))
        .collect();
        let page = "# Notices\n\nThe style sheets in `css/` and `book.js`, `elasticlunr.min.js` and \
                    `.nojekyll`; `highlight` is no file, nor css/ outside code.\n\n```text\n\
                    tomorrow-night.css\n```\n";
        let own = |path: &str| path == "theme/atomos.css";
        assert_eq!(
            unnamed(&files, own, page),
            [
                format!(
                    "fonts/OpenSans-Regular.woff2 is built into every copy of the manual, and \
                     {PAGE} does not name it: name `OpenSans-Regular.woff2` or its directory \
                     there, with whose it is and its licence"
                ),
                format!(
                    "highlight-493f70e1.css is built into every copy of the manual, and {PAGE} \
                     does not name it: name `highlight.css` or its directory there, with whose \
                     it is and its licence"
                ),
                format!(
                    "tomorrow-night-4c0ae647.css is built into every copy of the manual, and \
                     {PAGE} does not name it: name `tomorrow-night.css` or its directory there, \
                     with whose it is and its licence"
                ),
            ]
        );
    }

    #[test]
    fn every_file_mdbook_builds_into_a_book_set_up_as_the_manual_is_named_on_its_page() {
        // A book of mdBook's, its fonts left out as the manual's theme does;
        // every file built held to the manual's own page.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        std::fs::create_dir_all(root.join("src")).expect("made");
        std::fs::create_dir_all(root.join("theme/fonts")).expect("made");
        std::fs::write(root.join("theme/fonts/fonts.css"), "").expect("written");
        std::fs::write(root.join("book.toml"), "[book]\ntitle = \"A test\"\n").expect("written");
        std::fs::write(
            root.join("src/SUMMARY.md"),
            "# Summary\n\n[Home](index.md)\n",
        )
        .expect("written");
        std::fs::write(root.join("src/index.md"), "# Home\n").expect("written");
        mdbook_driver::MDBook::load(root)
            .expect("loaded")
            .build()
            .expect("built");
        let mut files = BTreeMap::new();
        let mut waiting = vec![root.join("book")];
        while let Some(directory) = waiting.pop() {
            for entry in std::fs::read_dir(&directory).expect("listed") {
                let path = entry.expect("an entry").path();
                if path.is_dir() {
                    waiting.push(path);
                } else {
                    let relative = path
                        .strip_prefix(root.join("book"))
                        .expect("within")
                        .to_string_lossy()
                        .into_owned();
                    files.insert(relative, Vec::new());
                }
            }
        }
        assert!(files.keys().any(|path| path.starts_with("ayu-highlight-")));
        let own = |path: &str| atomos_s(root, &[], path);
        let page = include_str!("../../../../manual/src/reference/third-party-notices.md");
        assert_eq!(unnamed(&files, own, page), Vec::<String>::new());
    }

    #[test]
    fn atomos_s_are_its_pages_the_sheets_book_toml_adds_and_an_empty_theme_file() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        for (path, content) in [
            ("src/index.md", "# Home\n"),
            ("src/picture.svg", "<svg/>"),
            ("theme/atomos.css", ":root {}"),
            ("theme/fonts/fonts.css", "/* No font. */\n"),
            ("theme/book.js", "// mdBook's, copied to change it"),
        ] {
            let at = root.join(path);
            std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
            std::fs::write(at, content).expect("written");
        }
        let additional = [PathBuf::from("theme/atomos.css")];
        let own = |path: &str| atomos_s(root, &additional, path);
        assert!(own("picture.svg") && own("theme/atomos.css") && own("fonts/fonts.css"));
        assert!(!own("book.js") && !own("index.md.html") && !own("theme/book.js"));
        assert!(!own("fonts") && !own("css/general.css"));
    }

    #[test]
    fn a_hash_is_eight_lower_case_hexadecimal_digits_before_the_first_extension() {
        assert_eq!(unhashed("css/chrome-d279d366.css"), "css/chrome.css");
        assert_eq!(unhashed("mark-09e88c2c.min.js"), "mark.min.js");
        assert_eq!(unhashed("tomorrow-night.css"), "tomorrow-night.css");
        assert_eq!(unhashed("a-D279D366.css"), "a-D279D366.css");
        assert_eq!(unhashed("a-d279d36.css"), "a-d279d36.css");
        assert_eq!(unhashed("a-d279d36g.css"), "a-d279d36g.css");
        assert_eq!(unhashed("LICENSE"), "LICENSE");
        assert_eq!(unhashed("x/.nojekyll"), "x/.nojekyll");
    }
}
