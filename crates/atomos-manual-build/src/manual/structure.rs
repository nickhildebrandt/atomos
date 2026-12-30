// SPDX-License-Identifier: Apache-2.0

//! The sidebar's structure (Q-503): parts with titles of their own, every
//! chapter numbered -- the generated ones too, nested as what they are
//! generated from nests them -- folded to the parts and their chapters, and
//! held to that by the build.
//!
//! mdBook takes a chapter's depth in the sidebar from its section number
//! alone, and folds by it: a chapter with no number sits at the top level,
//! whatever it is under. So the build numbers each page it generates as
//! the chapter it is generated for numbers its own, and then holds the
//! whole book to these rules, each a fault of the build:
//!
//! - **every chapter numbered**, but the title page before the first part;
//! - **no title twice**, a part's or a chapter's, so that no part opens on
//!   a chapter of its own name;
//! - **every page headed by its title in the sidebar**, so that the page a
//!   reader opens is the one the sidebar named, the duplicate titles held
//!   on the page as well;
//! - **a link that reads a part's title opens its first chapter**, as the
//!   sidebar does;
//! - **no chapter deeper than [`DEPTH`]**;
//! - **no more than [`VISIBLE`] lines** in the folded sidebar: the title
//!   page, the parts and their chapters;
//! - **every task page within [`REACH`] links of the first page**: a
//!   written tutorial, how-to or troubleshooting page is reached from the
//!   first page through one page between -- the Guides overview, a page of
//!   Start here -- by the links of the pages' own text, so that a task is
//!   found without the sidebar;
//! - **links by anchor, never by number**: a page names another by a link
//!   to it, never as "chapter 14" or by a link that reads `14.3` and leads
//!   to the chapter of that number, as a chapter inserted before it would
//!   move the number and not the page. A standard's chapter, "chapter 10 of
//!   the Debian Policy Manual", and a version, `[1.2](release-notes.md)`,
//!   are no chapter of the manual's.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use mdbook_driver::book::{Book, BookItem, Chapter, SectionNumber};
use mdbook_markdown::pulldown_cmark::{Event, HeadingLevel, Tag, TagEnd};
use mdbook_markdown::{MarkdownOptions, new_cmark_parser};

use super::commands::Generated;

/// How deep a chapter may be: a part's chapter, its pages, a page of
/// theirs and one level below that -- the command reference's
/// `atomos admin confirm` is the third.
pub(super) const DEPTH: usize = 4;

/// How many lines the folded sidebar may show: the title page, the parts
/// and their chapters. The manual's has 46; the guides of the Rust project
/// that fold, as this one does, show from 22 (the Reference) to about 99
/// (rustc-dev-guide).
pub(super) const VISIBLE: usize = 50;

/// How many links of the pages' own text a reader follows from the first
/// page to a task page at most: the first page links a part's or an area's
/// overview, and that the page.
pub(super) const REACH: usize = 2;

/// The pages `generated` for `chapter`, as the chapters of its sidebar:
/// each numbered after it, its own pages under it as [`Generated::under`]
/// says, each level in the order of its titles; and a fault for a page that
/// names a page to be under that is not generated, which no chapter would
/// show.
pub(super) fn nested(
    generated: &BTreeMap<String, Generated>,
    chapter: &Chapter,
) -> (Vec<BookItem>, Vec<String>) {
    let faults = generated
        .iter()
        .filter_map(|(path, page)| {
            let under = page.under.as_ref()?;
            (!generated.contains_key(under)).then(|| {
                format!(
                    "{path}: it is generated under {under}, which is not generated; no chapter \
                     would show it"
                )
            })
        })
        .collect();
    let mut parents = chapter.parent_names.clone();
    parents.push(chapter.name.clone());
    (
        level(
            generated,
            None,
            chapter.number.as_deref().map(Vec::as_slice),
            &parents,
        ),
        faults,
    )
}

/// The generated pages directly `under` a page, or under the chapter where
/// it is none, numbered after `number`, each with its own beneath it.
fn level(
    generated: &BTreeMap<String, Generated>,
    under: Option<&str>,
    number: Option<&[u32]>,
    parents: &[String],
) -> Vec<BookItem> {
    let mut here: Vec<(&String, &Generated)> = generated
        .iter()
        .filter(|(_, page)| page.under.as_deref() == under)
        .collect();
    here.sort_by(|(_, one), (_, two)| one.title.cmp(&two.title));
    here.into_iter()
        .zip(1..)
        .map(|((path, page), at)| {
            let mut made = Chapter::new(&page.title, page.content.clone(), path, parents.to_vec());
            made.source_path = None;
            made.number = number.map(|number| {
                let mut numbered = number.to_vec();
                numbered.push(at);
                SectionNumber::new(numbered)
            });
            let mut deeper = parents.to_vec();
            deeper.push(page.title.clone());
            made.sub_items = level(
                generated,
                Some(path),
                made.number.as_deref().map(Vec::as_slice),
                &deeper,
            );
            BookItem::Chapter(made)
        })
        .collect()
}

/// Every way the sidebar of `book` breaks the rules, a line each.
pub(super) fn faults(book: &Book) -> Vec<String> {
    let mut found = Vec::new();
    let mut titles: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut visible = 0;
    for (at, item) in book.items.iter().enumerate() {
        match item {
            BookItem::PartTitle(title) => {
                visible += 1;
                titles
                    .entry(title.trim().to_lowercase())
                    .or_default()
                    .push(format!("the part `{title}`"));
            }
            BookItem::Chapter(chapter) => {
                visible += 1;
                walk(chapter, 1, at == 0, &mut titles, &mut found);
            }
            BookItem::Separator => {}
        }
    }
    for (title, entries) in titles {
        if entries.len() > 1 {
            found.push(format!(
                "`{title}` is the title of {} entries of the sidebar, {}: a part opens on chapters \
                 of their own titles, and no two chapters share one",
                entries.len(),
                entries.join(", ")
            ));
        }
    }
    if visible > VISIBLE {
        found.push(format!(
            "the sidebar shows {visible} lines folded, its parts and their chapters, and is to \
             show {VISIBLE} at most: group chapters under one of their own"
        ));
    }
    let openers = openers(book);
    let numbers: BTreeMap<&Path, String> = book
        .iter()
        .filter_map(|item| match item {
            BookItem::Chapter(chapter) => {
                Some((chapter.path.as_deref()?, chapter.number.as_ref()?))
            }
            _ => None,
        })
        .map(|(path, number)| (path, number.to_string()))
        .collect();
    for item in book.iter() {
        if let BookItem::Chapter(chapter) = item
            && let Some(path) = &chapter.path
        {
            found.extend(page_faults(chapter, path, &openers, &numbers));
        }
    }
    found
}

/// Every page of `tasks` -- each a written task page, by its path -- that
/// the first page of `book` does not reach by [`REACH`] links of the pages'
/// own text, a line each.
pub(super) fn unreached(book: &Book, tasks: &BTreeSet<PathBuf>) -> Vec<String> {
    let pages: BTreeMap<&Path, &Chapter> = book
        .iter()
        .filter_map(|item| match item {
            BookItem::Chapter(chapter) => Some((chapter.path.as_deref()?, chapter)),
            _ => None,
        })
        .collect();
    let first = book.items.iter().find_map(|item| match item {
        BookItem::Chapter(chapter) => chapter.path.clone(),
        _ => None,
    });
    let mut reached: BTreeSet<PathBuf> = first.iter().cloned().collect();
    let mut frontier: Vec<PathBuf> = first.into_iter().collect();
    for _ in 0..REACH {
        let mut next = Vec::new();
        for page in &frontier {
            let Some(chapter) = pages.get(page.as_path()) else {
                continue;
            };
            for destination in linked(&chapter.content) {
                let target = resolved(page, &destination);
                if reached.insert(target.clone()) {
                    next.push(target);
                }
            }
        }
        frontier = next;
    }
    tasks
        .iter()
        .filter(|task| !reached.contains(*task))
        .map(|task| {
            format!(
                "{}: a written task page, and the first page does not reach it by {REACH} links \
                 of the pages' own text: link it from a page the first page links -- a guide \
                 from the Guides overview, a tutorial from a page of Start here",
                task.display()
            )
        })
        .collect()
}

/// Every link's destination of the page `content`, in order.
fn linked(content: &str) -> Vec<String> {
    new_cmark_parser(content, &MarkdownOptions::default())
        .filter_map(|event| match event {
            Event::Start(Tag::Link { dest_url, .. }) => Some(dest_url.into_string()),
            _ => None,
        })
        .collect()
}

/// The first chapter of each part, by the part's title: where the sidebar
/// opens it.
fn openers(book: &Book) -> BTreeMap<&str, &Path> {
    let mut part = None;
    let mut found = BTreeMap::new();
    for item in &book.items {
        match item {
            BookItem::PartTitle(title) => part = Some(title.trim()),
            BookItem::Chapter(chapter) => {
                if let (Some(title), Some(path)) = (part.take(), chapter.path.as_deref()) {
                    found.insert(title, path);
                }
            }
            BookItem::Separator => {}
        }
    }
    found
}

/// The page of `chapter`, at `path`, held to the sidebar: headed by the
/// chapter's title, each of its links that reads a part's title leading to
/// that part's first chapter, as `openers` has them, and none that reads
/// the number of the chapter it leads to, as `numbers` has them.
///
/// The page is read as mdBook reads the sidebar's titles, without smart
/// punctuation, so that `What's new` is the same on both.
fn page_faults(
    chapter: &Chapter,
    path: &Path,
    openers: &BTreeMap<&str, &Path>,
    numbers: &BTreeMap<&Path, String>,
) -> Vec<String> {
    let mut headings = Vec::new();
    let mut heading: Option<String> = None;
    let mut links = Vec::new();
    let mut link: Option<(String, String)> = None;
    let mut options = MarkdownOptions::default();
    options.smart_punctuation = false;
    for event in new_cmark_parser(&chapter.content, &options) {
        match event {
            Event::Start(Tag::Heading {
                level: HeadingLevel::H1,
                ..
            }) => heading = Some(String::new()),
            Event::End(TagEnd::Heading(HeadingLevel::H1)) => headings.extend(heading.take()),
            Event::Start(Tag::Link { dest_url, .. }) => {
                link = Some((dest_url.into_string(), String::new()));
            }
            Event::End(TagEnd::Link) => links.extend(link.take()),
            Event::Text(text) | Event::Code(text) => {
                for read in [heading.as_mut(), link.as_mut().map(|(_, text)| text)]
                    .into_iter()
                    .flatten()
                {
                    read.push_str(&text);
                }
            }
            _ => {}
        }
    }
    let at = path.display();
    let mut found = Vec::new();
    match headings.first().map(|heading| heading.trim()) {
        Some(heading) if heading == chapter.name.trim() => {}
        Some(heading) => found.push(format!(
            "{at}: the page is headed `{heading}`, and the sidebar names it `{}`: a page is \
             headed by its title in the sidebar",
            chapter.name
        )),
        None => found.push(format!(
            "{at}: the page has no heading `# {}`, its title in the sidebar",
            chapter.name
        )),
    }
    for (destination, text) in links {
        let target = resolved(path, &destination);
        if numbers
            .get(target.as_path())
            .is_some_and(|number| number.trim_end_matches('.') == text.trim().trim_end_matches('.'))
        {
            found.push(format!(
                "{at}: a link reads `{text}`, the number of the chapter it leads to; it reads the \
                 chapter's title, which a chapter inserted before it does not move"
            ));
        }
        let Some(first) = openers.get(text.trim()) else {
            continue;
        };
        if target != *first {
            found.push(format!(
                "{at}: the link `{text}` reads the title of a part and leads to `{destination}`; \
                 it leads to the part's first chapter, `{}`, as the sidebar does",
                first.display()
            ));
        }
    }
    found
}

/// The page a link to `destination` leads to from the page at `path`,
/// both relative to the book's sources: its fragment left out, `.` and
/// `..` followed.
fn resolved(path: &Path, destination: &str) -> PathBuf {
    let file = destination
        .split_once('#')
        .map_or(destination, |(file, _)| file);
    if file.is_empty() {
        return path.to_owned();
    }
    let mut parts: Vec<String> = path
        .parent()
        .into_iter()
        .flat_map(Path::iter)
        .map(|part| part.to_string_lossy().into_owned())
        .collect();
    for part in file.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(part.to_owned()),
        }
    }
    parts.iter().collect()
}

/// One chapter at `depth` and every chapter under it, held to the rules;
/// `first` where it is the book's first item, the title page.
fn walk(
    chapter: &Chapter,
    depth: usize,
    first: bool,
    titles: &mut BTreeMap<String, Vec<String>>,
    found: &mut Vec<String>,
) {
    let path = chapter
        .path
        .as_ref()
        .map_or_else(|| "a draft".to_owned(), |path| path.display().to_string());
    titles
        .entry(chapter.name.trim().to_lowercase())
        .or_default()
        .push(path.clone());
    let depth = chapter.number.as_ref().map_or(depth, |number| number.len());
    if chapter.number.is_none() && !(first && depth == 1) {
        found.push(format!(
            "{path}: the chapter `{}` has no number; every chapter but the title page has one, \
             as every Rust book's has",
            chapter.name
        ));
    }
    if depth > DEPTH {
        found.push(format!(
            "{path}: the chapter `{}` is {depth} levels deep, and the sidebar is {DEPTH} at most",
            chapter.name
        ));
    }
    for item in &chapter.sub_items {
        if let BookItem::Chapter(sub) = item {
            walk(sub, depth + 1, false, titles, found);
        }
    }
}

/// Every place the page `content`, at `at`, names a chapter of the manual
/// by its number in prose, "chapter 14" -- outside code, where a number is
/// the code's. A link that reads a number is held where the chapters are
/// numbered, in [`faults`].
pub(super) fn cited(at: &str, content: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut in_code = false;
    for event in new_cmark_parser(content, &MarkdownOptions::default()) {
        match event {
            Event::Start(Tag::CodeBlock(_)) => in_code = true,
            Event::End(TagEnd::CodeBlock) => in_code = false,
            Event::Text(text) if !in_code => {
                if let Some(said) = chapter_named(&text) {
                    found.push(format!(
                        "{at}: it says `{said}`; a page names another by a link to it, never by \
                         its number, which a chapter inserted before it moves"
                    ));
                }
            }
            _ => {}
        }
    }
    found
}

/// Where `text` says "chapter" or "chapters" followed by a number: the
/// words, as they are written. A chapter "of" another work -- "chapter 10
/// of the Debian Policy Manual" -- is that work's, and not said here.
fn chapter_named(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let mut from = 0;
    while let Some(found) = lower[from..].find("chapter") {
        let start = from + found;
        from = start + "chapter".len();
        let before = lower[..start].chars().next_back();
        if before.is_some_and(char::is_alphanumeric) {
            continue;
        }
        let rest = lower[from..].strip_prefix('s').unwrap_or(&lower[from..]);
        let gap = rest.len() - rest.trim_start().len();
        if gap > 0 && rest.trim_start().starts_with(|c: char| c.is_ascii_digit()) {
            let digits = rest.trim_start();
            let number = digits
                .find(|c: char| !(c.is_ascii_digit() || c == '.'))
                .unwrap_or(digits.len());
            if digits[number..].trim_start().starts_with("of ") {
                continue;
            }
            let end = text.len() - digits.len() + number;
            return Some(text[start..end].trim_end_matches('.').to_owned());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::PathBuf;

    use mdbook_driver::book::{Book, BookItem, Chapter, SectionNumber};
    use proptest::prelude::{any, prop_assert, proptest};

    use super::{DEPTH, REACH, VISIBLE, chapter_named, cited, faults, nested, resolved, unreached};
    use crate::manual::commands::Generated;

    fn page(title: &str, under: Option<&str>) -> Generated {
        Generated {
            title: title.to_owned(),
            content: format!("# {title}\n"),
            under: under.map(str::to_owned),
        }
    }

    fn chapter(name: &str, number: Option<&[u32]>, subs: Vec<BookItem>) -> BookItem {
        let mut made = Chapter::new(
            name,
            format!("# {name}\n"),
            format!("{name}.md"),
            Vec::new(),
        );
        made.number = number.map(|number| SectionNumber::new(number.to_vec()));
        made.sub_items = subs;
        BookItem::Chapter(made)
    }

    /// A chapter at `path` whose page links each of `links`.
    fn linking(path: &str, links: &[&str]) -> BookItem {
        let content = links
            .iter()
            .map(|link| format!("[a]({link})"))
            .collect::<Vec<_>>()
            .join("\n");
        BookItem::Chapter(Chapter::new(path, content, path, Vec::new()))
    }

    #[test]
    fn a_task_page_is_reached_from_the_first_page_through_an_overview_and_no_further() {
        // A part's title before the first page, as a book with no title
        // page has it: the first page is the first chapter.
        let book = Book::new_with_items(vec![
            BookItem::PartTitle("Start here".to_owned()),
            linking("index.md", &["guides/index.md", "https://example.org/"]),
            linking("guides/index.md", &["users/add.md#verify", "deep.md"]),
            linking("guides/users/add.md", &[]),
            linking("guides/deep.md", &["far.md"]),
            linking("guides/far.md", &[]),
        ]);
        let tasks: BTreeSet<PathBuf> = ["guides/users/add.md", "guides/deep.md", "guides/far.md"]
            .into_iter()
            .map(PathBuf::from)
            .collect();
        assert_eq!(
            unreached(&book, &tasks),
            [format!(
                "guides/far.md: a written task page, and the first page does not reach it by \
                 {REACH} links of the pages' own text: link it from a page the first page links \
                 -- a guide from the Guides overview, a tutorial from a page of Start here"
            )]
        );
        assert_eq!(
            unreached(&Book::new_with_items(Vec::new()), &tasks).len(),
            3,
            "a book with no first page reaches nothing"
        );
    }

    #[test]
    fn generated_pages_are_numbered_after_their_chapter_and_nested_as_they_say() {
        let generated = BTreeMap::from([
            (
                "c/atomos-vault-set.md".to_owned(),
                page("atomos vault set", Some("c/atomos-vault.md")),
            ),
            ("c/atomos-vault.md".to_owned(), page("atomos vault", None)),
            ("c/atomos.md".to_owned(), page("atomos", None)),
            ("c/atomos-admin.md".to_owned(), page("atomos admin", None)),
        ]);
        let BookItem::Chapter(mut commands) = chapter("Commands", Some(&[25]), Vec::new()) else {
            unreachable!("a chapter");
        };
        commands.parent_names = vec!["Reference".to_owned()];
        let (items, found) = nested(&generated, &commands);
        assert!(found.is_empty(), "{found:?}");
        let said: Vec<(String, String, Vec<String>)> = items
            .iter()
            .filter_map(|item| match item {
                BookItem::Chapter(chapter) => Some(chapter),
                _ => None,
            })
            .map(|chapter| {
                (
                    chapter
                        .number
                        .as_ref()
                        .map_or_else(String::new, ToString::to_string),
                    chapter.name.clone(),
                    chapter.parent_names.clone(),
                )
            })
            .collect();
        assert_eq!(
            said,
            [
                (
                    "25.1.".to_owned(),
                    "atomos".to_owned(),
                    vec!["Reference".to_owned(), "Commands".to_owned()]
                ),
                (
                    "25.2.".to_owned(),
                    "atomos admin".to_owned(),
                    vec!["Reference".to_owned(), "Commands".to_owned()]
                ),
                (
                    "25.3.".to_owned(),
                    "atomos vault".to_owned(),
                    vec!["Reference".to_owned(), "Commands".to_owned()]
                ),
            ]
        );
        let BookItem::Chapter(vault) = &items[2] else {
            unreachable!("a chapter");
        };
        let BookItem::Chapter(set) = &vault.sub_items[0] else {
            unreachable!("a chapter");
        };
        assert_eq!(
            set.number.as_ref().map(ToString::to_string).as_deref(),
            Some("25.3.1.")
        );
        assert_eq!(set.parent_names, ["Reference", "Commands", "atomos vault"]);
        assert_eq!(set.source_path, None);
        assert_eq!(set.content, "# atomos vault set\n");
        // A chapter with no number numbers nothing under it.
        let BookItem::Chapter(bare) = chapter("Commands", None, Vec::new()) else {
            unreachable!("a chapter");
        };
        let (items, _) = nested(&generated, &bare);
        assert!(
            items
                .iter()
                .all(|item| matches!(item, BookItem::Chapter(chapter) if chapter.number.is_none()))
        );
    }

    #[test]
    fn a_generated_page_under_one_not_generated_is_named() {
        let generated = BTreeMap::from([(
            "c/atomos-vault-set.md".to_owned(),
            page("atomos vault set", Some("c/atomos-vault.md")),
        )]);
        let BookItem::Chapter(commands) = chapter("Commands", Some(&[1]), Vec::new()) else {
            unreachable!("a chapter");
        };
        let (items, found) = nested(&generated, &commands);
        assert_eq!(items.len(), 0);
        assert_eq!(
            found,
            [
                "c/atomos-vault-set.md: it is generated under c/atomos-vault.md, which is not \
                 generated; no chapter would show it"
            ]
        );
    }

    #[test]
    fn a_sidebar_of_parts_and_numbered_chapters_keeps_the_rules() {
        let book = Book::new_with_items(vec![
            chapter("The manual", None, Vec::new()),
            BookItem::PartTitle("Start here".to_owned()),
            chapter(
                "Overview",
                Some(&[1]),
                vec![
                    chapter("Use cases", Some(&[1, 1]), Vec::new()),
                    BookItem::Separator,
                    chapter("Hardware", Some(&[1, 2]), Vec::new()),
                ],
            ),
            BookItem::Separator,
            BookItem::PartTitle("Reference".to_owned()),
            chapter("Commands", Some(&[2]), Vec::new()),
        ]);
        assert_eq!(faults(&book), Vec::<String>::new());
    }

    #[test]
    fn a_page_headed_otherwise_and_a_part_s_link_elsewhere_are_named() {
        let mut title = Chapter::new(
            "The manual",
            "---\ntype: overview\n---\n\n# The manual\n\n| Part | For |\n| --- | --- |\n\
             | [Start here](overview/index.md) | the start |\n| [Reference](reference/x.md) | \
             looking up |\n| [`Reference`](./reference/../reference/commands.md#a) | again |\n\n\
             See [Start here](#here) and [the commands](reference/x.md), [1.](overview/index.md) \
             and [`4`](reference/commands.md), but not [1.2](reference/commands.md), a version.\n"
                .to_owned(),
            "index.md",
            Vec::new(),
        );
        title.number = None;
        let mut desktop = Chapter::new(
            "Desktop apps",
            "# The atomos Desktop\n\n# Desktop apps\n".to_owned(),
            "desktop/index.md",
            Vec::new(),
        );
        desktop.number = Some(SectionNumber::new(vec![2]));
        let mut bare = Chapter::new(
            "Bare",
            "Words, no heading.\n".to_owned(),
            "bare.md",
            Vec::new(),
        );
        bare.number = Some(SectionNumber::new(vec![3]));
        let mut overview = Chapter::new(
            "Overview",
            "# Overview\n\nBack to [Reference](../reference/commands.md).\n".to_owned(),
            "overview/index.md",
            Vec::new(),
        );
        overview.number = Some(SectionNumber::new(vec![1]));
        let mut commands = Chapter::new(
            "Commands -- what's there",
            "# Commands -- what's there\n".to_owned(),
            "reference/commands.md",
            Vec::new(),
        );
        commands.number = Some(SectionNumber::new(vec![4]));
        let book = Book::new_with_items(vec![
            BookItem::Chapter(title),
            BookItem::PartTitle("Start here".to_owned()),
            BookItem::Chapter(overview),
            BookItem::Chapter(desktop),
            BookItem::Chapter(bare),
            BookItem::PartTitle("Reference".to_owned()),
            BookItem::Chapter(commands),
        ]);
        assert_eq!(
            faults(&book),
            [
                "index.md: the link `Reference` reads the title of a part and leads to \
                 `reference/x.md`; it leads to the part's first chapter, \
                 `reference/commands.md`, as the sidebar does",
                "index.md: the link `Start here` reads the title of a part and leads to `#here`; \
                 it leads to the part's first chapter, `overview/index.md`, as the sidebar does",
                "index.md: a link reads `1.`, the number of the chapter it leads to; it reads the \
                 chapter's title, which a chapter inserted before it does not move",
                "index.md: a link reads `4`, the number of the chapter it leads to; it reads the \
                 chapter's title, which a chapter inserted before it does not move",
                "desktop/index.md: the page is headed `The atomos Desktop`, and the sidebar names \
                 it `Desktop apps`: a page is headed by its title in the sidebar",
                "bare.md: the page has no heading `# Bare`, its title in the sidebar",
            ]
        );
        assert_eq!(
            resolved(std::path::Path::new("a/b.md"), "../../../c.md"),
            std::path::Path::new("c.md")
        );
    }

    #[test]
    fn an_unnumbered_chapter_a_title_twice_a_deep_chapter_and_a_long_sidebar_are_named() {
        let deep = chapter(
            "d1",
            Some(&[2, 1]),
            vec![chapter(
                "d2",
                Some(&[2, 1, 1]),
                vec![chapter(
                    "d3",
                    Some(&[2, 1, 1, 1]),
                    vec![chapter("d4", Some(&[2, 1, 1, 1, 1]), Vec::new())],
                )],
            )],
        );
        let mut draft = Chapter::new_draft("A draft", Vec::new());
        draft.number = None;
        let mut items = vec![
            BookItem::PartTitle("Concepts".to_owned()),
            chapter(
                "Concepts",
                Some(&[1]),
                vec![chapter("loose", None, Vec::new())],
            ),
            chapter("Deep", Some(&[2]), vec![deep]),
            BookItem::Chapter(draft),
        ];
        for at in 0..VISIBLE {
            items.push(chapter(
                &format!("c{at}"),
                Some(&[u32::try_from(at).unwrap_or(0) + 3]),
                Vec::new(),
            ));
        }
        let found = faults(&Book::new_with_items(items));
        assert_eq!(
            found,
            [
                "loose.md: the chapter `loose` has no number; every chapter but the title page \
                 has one, as every Rust book's has"
                    .to_owned(),
                format!(
                    "d4.md: the chapter `d4` is 5 levels deep, and the sidebar is {DEPTH} at most"
                ),
                "a draft: the chapter `A draft` has no number; every chapter but the title page \
                 has one, as every Rust book's has"
                    .to_owned(),
                "`concepts` is the title of 2 entries of the sidebar, the part `Concepts`, \
                 Concepts.md: a part opens on chapters of their own titles, and no two chapters \
                 share one"
                    .to_owned(),
                format!(
                    "the sidebar shows {} lines folded, its parts and their chapters, and is to \
                     show {VISIBLE} at most: group chapters under one of their own",
                    VISIBLE + 4
                ),
            ]
        );
    }

    #[test]
    fn a_chapter_named_by_its_number_is_found_outside_code_and_a_link_by_its_title_is_not() {
        let page = "# A page\n\nSee [the cache](cache.md), and [14.3](x.md).\n\n\
                    As chapter 14.3. says, and Chapters 2 and 3.\n\nThe RFC's section 15.6.4, \
                    a subchapter 2, chapter one, chapter 10 of the Debian Policy Manual.\n\n\
                    ```text\nchapter 9\n```\n";
        assert_eq!(
            cited("x.md", page),
            [
                "x.md: it says `chapter 14.3`; a page names another by a link to it, never by \
                 its number, which a chapter inserted before it moves",
            ]
        );
        assert_eq!(
            chapter_named("Chapters 2 and 3"),
            Some("Chapters 2".to_owned())
        );
        assert_eq!(
            chapter_named("chapter 10 of the Debian Policy Manual"),
            None
        );
        assert_eq!(
            chapter_named("chapter 4 of RFC 8446, then chapter 5."),
            Some("chapter 5".to_owned())
        );
        assert_eq!(chapter_named("chapter"), None);
        assert_eq!(chapter_named("chapter2"), None);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_page_is_read_without_a_panic(page in any::<String>()) {
            let _ = cited("x.md", &page);
            prop_assert!(chapter_named(&page).is_none_or(|said| said.to_ascii_lowercase().starts_with("chapter")));
        }
    }
}
