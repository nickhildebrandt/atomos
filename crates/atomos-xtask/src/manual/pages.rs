// SPDX-License-Identifier: Apache-2.0

//! A page of the manual, as CONTRIBUTING §8a has it written: its front
//! matter -- what type of page it is (Diataxis's four, and two of the
//! manual's own), its area, the release it came in, and whether it is only
//! planned -- and the shape its type asks for. The front matter is read
//! here and taken out; a planned page gets the note that says so.
//!
//! The shapes are `manual/STYLE.md`'s templates: what a reader of a
//! tutorial, a guide or an explanation can count on finding, in its place.

use std::path::Path;

use mdbook_markdown::pulldown_cmark::{Event, HeadingLevel, Tag, TagEnd};
use mdbook_markdown::{MarkdownOptions, new_cmark_parser};
use serde::Deserialize;

/// What a page says about itself, between two `---` lines at its top.
#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FrontMatter {
    /// The page's type.
    #[serde(rename = "type")]
    pub(super) kind: Kind,
    /// The product area it is about, where it is about one.
    #[serde(default)]
    pub(super) area: Option<Area>,
    /// The release its subject came in: `0.2`.
    #[serde(default)]
    pub(super) since: Option<String>,
    /// `planned`, for a page that holds its place in the manual and only
    /// says what it will be.
    #[serde(default)]
    pub(super) status: Option<Status>,
    /// The project in `manual/listings/` its transcripts are run in, where
    /// it shows any to run.
    #[serde(default)]
    pub(super) listing: Option<String>,
}

/// The types of page: Diataxis's four and the manual's two (§8a).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Kind {
    /// Learning by doing, start to finish.
    Tutorial,
    /// One task, done.
    HowTo,
    /// Facts to look up.
    Reference,
    /// Why atomos is as it is.
    Explanation,
    /// What a section holds, and for whom.
    Overview,
    /// A symptom, its cause and its fix.
    Troubleshooting,
}

/// The areas, in the manual's one order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Area {
    /// Projects and configuration.
    Projects,
    /// Building.
    Building,
    /// Installing and delivering.
    Installing,
    /// Networking.
    Networking,
    /// Services.
    Services,
    /// Storage.
    Storage,
    /// Users and access.
    Users,
    /// Secrets and keys.
    Secrets,
    /// Updates.
    Updates,
    /// Testing.
    Testing,
    /// Security.
    Security,
    /// Observability.
    Observability,
    /// The atomos Desktop and its apps.
    Desktop,
}

/// Where a page is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Status {
    /// It holds its place and says what it will be: a title and one
    /// sentence, nothing more.
    Planned,
}

/// Why a page's front matter cannot be read.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub(super) enum Malformed {
    /// The page does not begin with `---` on a line of its own.
    #[error("it begins with no front matter: `---`, then `type: <its type>`, then `---`")]
    Absent,
    /// The opening `---` is never closed.
    #[error("its front matter is never closed by a line `---`")]
    Unclosed,
    /// What is between the lines is not front matter.
    #[error("its front matter does not read: {0}")]
    Unreadable(String),
}

/// A page's front matter, and the page after it.
///
/// # Errors
///
/// [`Malformed`]: no front matter, one never closed, or one that is not
/// the fields a page has.
pub(super) fn read(page: &str) -> Result<(FrontMatter, &str), Malformed> {
    let rest = page.strip_prefix("---\n").ok_or(Malformed::Absent)?;
    let end = if rest.starts_with("---\n") {
        0
    } else {
        rest.find("\n---\n")
            .map(|at| at + 1)
            .ok_or(Malformed::Unclosed)?
    };
    let front = serde_saphyr::from_str(&rest[..end])
        .map_err(|error| Malformed::Unreadable(atomos_journal::said(&error)))?;
    Ok((front, &rest[end + "---\n".len()..]))
}

/// One heading, its level and its text.
#[derive(Debug, PartialEq, Eq)]
struct Heading {
    level: usize,
    text: String,
}

/// What a page's Markdown holds that its shape is checked by.
#[derive(Debug, Default)]
struct Outline {
    headings: Vec<Heading>,
    /// How many blocks -- paragraphs, lists, fences, tables -- after the
    /// title.
    blocks: usize,
}

/// The headings and blocks of a page, as mdBook reads it.
fn outline(body: &str) -> Outline {
    let mut found = Outline::default();
    let mut heading: Option<Heading> = None;
    let mut depth = 0_usize;
    for event in new_cmark_parser(body, &MarkdownOptions::default()) {
        match event {
            Event::Start(Tag::Heading { level, .. }) => {
                heading = Some(Heading {
                    level: level_of(level),
                    text: String::new(),
                });
            }
            Event::End(TagEnd::Heading(_)) => found.headings.extend(heading.take()),
            Event::Text(ref text) | Event::Code(ref text) => {
                if let Some(heading) = heading.as_mut() {
                    heading.text.push_str(text);
                }
            }
            _ => {}
        }
        match event {
            // A heading is no block of its section's: the blocks are what
            // is under the title.
            Event::Start(Tag::Heading { .. }) | Event::End(TagEnd::Heading(_)) => {}
            Event::Start(_) => {
                if depth == 0 {
                    found.blocks += 1;
                }
                depth += 1;
            }
            Event::End(_) => depth = depth.saturating_sub(1),
            Event::Rule if depth == 0 => found.blocks += 1,
            _ => {}
        }
    }
    found
}

/// A heading level as its number.
fn level_of(level: HeadingLevel) -> usize {
    match level {
        HeadingLevel::H1 => 1,
        HeadingLevel::H2 => 2,
        HeadingLevel::H3 => 3,
        HeadingLevel::H4 => 4,
        HeadingLevel::H5 => 5,
        HeadingLevel::H6 => 6,
    }
}

/// The second-level headings a type asks for: those it opens with, and
/// those it closes with, in order. Between them, whatever the page needs,
/// and at least one more where a type has both.
fn shape(kind: Kind) -> (&'static [&'static str], &'static [&'static str]) {
    match kind {
        Kind::Tutorial => (
            &["What you build", "Before you begin"],
            &["What you learned", "Next"],
        ),
        Kind::HowTo => (&["Before you begin"], &["Verify", "Related"]),
        Kind::Explanation => (&[], &["Related"]),
        Kind::Reference | Kind::Overview | Kind::Troubleshooting => (&[], &[]),
    }
}

/// The page, its front matter taken out and a planned page's note put in,
/// or every rule it breaks, each named with the page.
///
/// # Errors
///
/// Each rule of §8a the page breaks, a line each beginning with its path.
pub(super) fn page(path: &Path, text: &str, root: &Path) -> Result<String, Vec<String>> {
    let at = path.display().to_string();
    let (front, body) = read(text).map_err(|why| vec![format!("{at}: {why}")])?;
    let outline = outline(body);
    let mut faults = heading_faults(&at, &outline);
    faults.extend(section_faults(&at, &front, &outline));
    faults.extend(listing_fault(&at, &front, root));
    faults.extend(unresolved(&at, body));
    if !faults.is_empty() {
        return Err(faults);
    }
    Ok(if front.status == Some(Status::Planned) {
        planned(body)
    } else {
        body.to_owned()
    })
}

/// What is wrong with a page's headings: its title not first, a second
/// title, a level skipped.
fn heading_faults(at: &str, outline: &Outline) -> Vec<String> {
    let mut faults = Vec::new();
    match outline.headings.first() {
        Some(Heading { level: 1, .. }) => {}
        _ => faults.push(format!(
            "{at}: its first line after the front matter is not its title, `# <title>`"
        )),
    }
    if outline
        .headings
        .iter()
        .filter(|heading| heading.level == 1)
        .count()
        > 1
    {
        faults.push(format!(
            "{at}: it has more than one title, `# `; a page has one"
        ));
    }
    for pair in outline.headings.windows(2) {
        if pair[1].level > pair[0].level + 1 {
            faults.push(format!(
                "{at}: \"{}\" is a heading of level {} under one of level {}: no level is skipped",
                pair[1].text, pair[1].level, pair[0].level
            ));
        }
    }
    faults
}

/// What is wrong with a page's sections: a planned page more than its title
/// and a paragraph, a written one without its kind's sections in order.
fn section_faults(at: &str, front: &FrontMatter, outline: &Outline) -> Option<String> {
    if front.status == Some(Status::Planned) {
        return (outline.headings.len() != 1 || outline.blocks != 1).then(|| {
            format!(
                "{at}: it is planned, and a planned page is its title and one paragraph that \
                 says what it will be -- written, it says so by losing `status: planned`"
            )
        });
    }
    let sections: Vec<&str> = outline
        .headings
        .iter()
        .filter(|heading| heading.level == 2)
        .map(|heading| heading.text.as_str())
        .collect();
    let (opening, closing) = shape(front.kind);
    let fits = sections.starts_with(opening)
        && sections.ends_with(closing)
        && (opening.is_empty()
            || closing.is_empty()
            || sections.len() > opening.len() + closing.len());
    (!fits).then(|| {
        format!(
            "{at}: a page of its type has the sections {}, then its own, then {} \
             (manual/STYLE.md); it has {}",
            listed(opening),
            listed(closing),
            listed(&sections)
        )
    })
}

/// What is wrong with a page's listing: one that is no project. What runs
/// in it, and how, is the transcripts' test's to say (decision 0072).
fn listing_fault(at: &str, front: &FrontMatter, root: &Path) -> Option<String> {
    let listing = front.listing.as_deref()?;
    (!is_listing(root, listing)).then(|| {
        format!(
            "{at}: its listing manual/listings/{listing} is no project: it has no \
             atomos.project.yaml"
        )
    })
}

/// Every directive of mdBook's -- `{{#include}}`, `{{#title}}` -- left in a
/// page after mdBook's own preprocessors ran: one it could not resolve, a
/// file not there or a name misspelt, which mdBook says in a log line and
/// leaves in the page as text. The manual shows none as text. Named by its
/// line's text, which finds it in the source, where a line number would
/// count what mdBook included above it.
fn unresolved(at: &str, body: &str) -> Vec<String> {
    body.lines()
        .filter(|line| line.contains("{{#"))
        .map(|line| {
            format!(
                "{at}: `{}` is a directive mdBook could not resolve: a file that is not there, \
                 or a name it does not know",
                line.trim()
            )
        })
        .collect()
}

/// Whether `listing` is a project in the manual's `listings/`.
fn is_listing(root: &Path, listing: &str) -> bool {
    root.join("listings")
        .join(listing)
        .join("atomos.project.yaml")
        .is_file()
}

/// Headings as a page's reader would list them, or "none".
fn listed(headings: &[&str]) -> String {
    if headings.is_empty() {
        "none".to_owned()
    } else {
        headings
            .iter()
            .map(|heading| format!("\"{heading}\""))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// A planned page with its note: after its title, that it is planned and
/// where its progress is.
fn planned(body: &str) -> String {
    let start = body.find("# ").unwrap_or(0);
    let end = body[start..].find('\n').map_or(body.len(), |at| start + at);
    let (title, rest) = body.split_at(end);
    format!(
        "{title}\n\n> [!NOTE]\n> This page is planned. Its place in the manual is fixed, and it \
         is written with the work it describes.\n{rest}"
    )
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use mdbook_markdown::{MarkdownOptions, new_cmark_parser};
    use proptest::prelude::{any, proptest};

    use super::{Area, FrontMatter, Kind, Malformed, Status, outline, page, read};

    const TUTORIAL: &str = "---\ntype: tutorial\n---\n\n# Your first image\n\n## What you \
                            build\n\nA machine.\n\n## Before you begin\n\natomos.\n\n## 1. Make a \
                            project\n\nRun it.\n\n## What you learned\n\nHow.\n\n## Next\n\nMore.\n";

    #[test]
    fn every_heading_level_a_rule_and_an_html_block_are_read_as_mdbook_reads_them() {
        let found = outline(
            "# One\n\n## Two\n\n### Three\n\n#### Four\n\n##### Five\n\n###### Six\n\n\
             ---\n\n<div>not a comment</div>\n\n```console\n$ atomos validate\n```\n",
        );
        let levels: Vec<usize> = found.headings.iter().map(|heading| heading.level).collect();
        assert_eq!(levels, [1, 2, 3, 4, 5, 6]);
        // The rule, the HTML block and the fence.
        assert_eq!(found.blocks, 3);
    }

    #[test]
    fn front_matter_is_read_and_taken_off_the_page() {
        let (front, body) = read(
            "---\ntype: how-to\narea: networking\nsince: \"0.2\"\n---\n\n# Bond two interfaces\n",
        )
        .expect("it reads");
        assert_eq!(
            front,
            FrontMatter {
                kind: Kind::HowTo,
                area: Some(Area::Networking),
                since: Some("0.2".into()),
                status: None,
                listing: None,
            }
        );
        assert_eq!(body, "\n# Bond two interfaces\n");
    }

    #[test]
    fn a_page_without_front_matter_or_with_one_unclosed_or_unknown_is_refused() {
        assert_eq!(read("# A page\n"), Err(Malformed::Absent));
        assert_eq!(
            read("---\ntype: tutorial\n# A page\n"),
            Err(Malformed::Unclosed)
        );
        assert!(matches!(
            read("---\ntype: tutorial\nmood: happy\n---\n"),
            Err(Malformed::Unreadable(_))
        ));
        assert!(matches!(
            read("---\ntype: poem\n---\n"),
            Err(Malformed::Unreadable(_))
        ));
        assert!(matches!(read("---\n---\n"), Err(Malformed::Unreadable(_))));
    }

    #[test]
    fn a_tutorial_with_its_sections_in_their_places_is_kept_as_written() {
        let kept = page(Path::new("first.md"), TUTORIAL, Path::new(".")).expect("it fits");
        assert!(kept.starts_with("\n# Your first image\n"));
        assert!(!kept.contains("type: tutorial"));
    }

    #[test]
    fn a_tutorial_without_its_closing_sections_is_refused_with_what_it_has() {
        let short = "---\ntype: tutorial\n---\n\n# A\n\n## What you build\n\n## Before you \
                     begin\n\n## Step\n";
        let faults = page(Path::new("t.md"), short, Path::new(".")).expect_err("refused");
        assert_eq!(
            faults,
            [
                "t.md: a page of its type has the sections \"What you build\", \"Before you \
              begin\", then its own, then \"What you learned\", \"Next\" (manual/STYLE.md); it \
              has \"What you build\", \"Before you begin\", \"Step\""
            ]
        );
    }

    #[test]
    fn a_how_to_needs_a_step_between_its_opening_and_its_closing() {
        let bare = "---\ntype: how-to\n---\n\n# Do it\n\n## Before you begin\n\n## Verify\n\n## \
                    Related\n";
        assert!(page(Path::new("h.md"), bare, Path::new(".")).is_err());
        let done = bare.replace("## Verify", "## Bond them\n\n## Verify");
        assert!(page(Path::new("h.md"), &done, Path::new(".")).is_ok());
    }

    #[test]
    fn an_explanation_ends_with_related_and_a_reference_asks_for_no_section() {
        let explanation = "---\ntype: explanation\n---\n\n# Why\n\n## The problem\n\n## Related\n";
        assert!(page(Path::new("e.md"), explanation, Path::new(".")).is_ok());
        let unrelated = explanation.replace("## Related\n", "");
        assert!(page(Path::new("e.md"), &unrelated, Path::new(".")).is_err());
        let reference = "---\ntype: reference\n---\n\n# Facts\n\n| a | b |\n|---|---|\n";
        assert!(page(Path::new("r.md"), reference, Path::new(".")).is_ok());
    }

    #[test]
    fn a_page_has_one_title_first_and_skips_no_heading_level() {
        let untitled = "---\ntype: reference\n---\n\nText first.\n\n## A\n";
        let faults = page(Path::new("p.md"), untitled, Path::new(".")).expect_err("refused");
        assert!(faults[0].contains("is not its title"), "{faults:?}");
        let twice = "---\ntype: reference\n---\n\n# One\n\n# Two\n";
        let faults = page(Path::new("p.md"), twice, Path::new(".")).expect_err("refused");
        assert!(faults[0].contains("more than one title"), "{faults:?}");
        let skipped = "---\ntype: reference\n---\n\n# One\n\n### Deep\n";
        let faults = page(Path::new("p.md"), skipped, Path::new(".")).expect_err("refused");
        assert_eq!(
            faults,
            ["p.md: \"Deep\" is a heading of level 3 under one of level 1: no level is skipped"]
        );
    }

    #[test]
    fn a_planned_page_is_a_title_and_a_sentence_and_gets_its_note() {
        let planned = "---\ntype: how-to\narea: networking\nstatus: planned\n---\n\n# Bond two \
                       interfaces\n\nLACP and failover, on one machine.\n";
        let shown = page(Path::new("b.md"), planned, Path::new(".")).expect("a planned page");
        assert!(shown.starts_with("\n# Bond two interfaces\n\n> [!NOTE]\n> This page is planned."));
        assert!(shown.ends_with("LACP and failover, on one machine.\n"));
        let grown = planned.replace("machine.\n", "machine.\n\nMore.\n");
        let faults = page(Path::new("b.md"), &grown, Path::new(".")).expect_err("refused");
        assert!(faults[0].contains("it is planned"), "{faults:?}");
        assert_eq!(
            read(planned).expect("reads").0.status,
            Some(Status::Planned)
        );
    }

    #[test]
    fn a_listing_is_a_project_of_the_manuals_listings() {
        let listing = tempfile::tempdir().expect("a directory of the test's own");
        let project = listing.path().join("listings/first");
        std::fs::create_dir_all(&project).expect("made");
        std::fs::write(project.join("atomos.project.yaml"), "name: first\n").expect("written");
        let run = "---\ntype: reference\nlisting: first\n---\n\n# Run\n\nText.\n";
        assert!(page(Path::new("r.md"), run, listing.path()).is_ok());
        let elsewhere = run.replace("listing: first", "listing: second");
        let faults = page(Path::new("r.md"), &elsewhere, listing.path()).expect_err("refused");
        assert_eq!(
            faults,
            [
                "r.md: its listing manual/listings/second is no project: it has no \
              atomos.project.yaml"
            ]
        );
    }

    #[test]
    fn a_directive_mdbook_left_in_a_page_is_named_with_its_line() {
        let page_text = "---\ntype: reference\n---\n\n# Facts\n\n```toml\n{{#include \
                         ../listings/gone.toml}}\n```\n\nAnd {{#titel Facts}} in prose.\n";
        let faults = page(Path::new("f.md"), page_text, Path::new(".")).expect_err("refused");
        assert_eq!(
            faults,
            [
                "f.md: `{{#include ../listings/gone.toml}}` is a directive mdBook could not \
              resolve: a file that is not there, or a name it does not know",
                "f.md: `And {{#titel Facts}} in prose.` is a directive mdBook could not resolve: \
              a file that is not there, or a name it does not know",
            ]
        );
    }

    #[test]
    fn mdbook_reads_every_page_as_the_manual_s_tests_read_it() {
        // The extensions `crates/atomos-cli/tests/common/manual.rs` parses
        // the manual's blocks with, which its transcripts and stage 3 run:
        // the same events as mdBook's own parser for every page, or that
        // list is no longer mdBook's.
        use mdbook_markdown::pulldown_cmark::{Options, Parser};
        let theirs = Options::ENABLE_TABLES
            | Options::ENABLE_FOOTNOTES
            | Options::ENABLE_STRIKETHROUGH
            | Options::ENABLE_TASKLISTS
            | Options::ENABLE_HEADING_ATTRIBUTES
            | Options::ENABLE_SMART_PUNCTUATION
            | Options::ENABLE_DEFINITION_LIST
            | Options::ENABLE_GFM;
        let mut waiting = vec![Path::new(crate::manual::SOURCE).join("src")];
        let mut read = 0;
        while let Some(directory) = waiting.pop() {
            for entry in std::fs::read_dir(&directory).expect("the manual's sources") {
                let path = entry.expect("listed").path();
                if path.is_dir() {
                    waiting.push(path);
                    continue;
                }
                let text = std::fs::read_to_string(&path).expect("a page");
                let mdbook: Vec<_> = new_cmark_parser(&text, &MarkdownOptions::default()).collect();
                let tests: Vec<_> = Parser::new_ext(&text, theirs).collect();
                assert_eq!(mdbook, tests, "{}", path.display());
                read += 1;
            }
        }
        assert!(read > 10, "{read} pages");
        // And the book asks for what the default gives.
        let book = std::fs::read_to_string(Path::new(crate::manual::SOURCE).join("book.toml"))
            .expect("book.toml");
        for setting in [
            "smart-punctuation = true",
            "definition-lists = true",
            "admonitions = true",
        ] {
            assert!(book.contains(setting), "{setting}");
        }
    }

    proptest! {
        #[test]
        fn no_page_whatever_it_holds_makes_the_reader_fail_other_than_by_saying_so(
            text in any::<String>()
        ) {
            let _ = read(&text);
            let _ = page(Path::new("any.md"), &text, Path::new("."));
        }

        #[test]
        fn front_matter_of_any_type_reads_back_and_leaves_the_page_untouched(
            kind in 0..6_usize, body in "[a-zA-Z #\n]{0,64}"
        ) {
            let names = ["tutorial", "how-to", "reference", "explanation", "overview", "troubleshooting"];
            let text = format!("---\ntype: {}\n---\n{body}", names[kind]);
            let (_, rest) = read(&text).expect("it reads");
            assert_eq!(rest, body);
        }
    }
}
