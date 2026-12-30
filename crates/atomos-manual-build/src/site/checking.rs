// SPDX-License-Identifier: Apache-2.0

//! How a release is checked, said once: the section *Checking a release*
//! of `docs/releases.md`, the owner's page of releases
//! (D-20261223-0652-2). The download page shows it, and the manual's page
//! *Verify a release* holds it where its directive `{{#release checks}}`
//! stands; neither has words of its own for a step, so that what a reader
//! runs to trust a release is the same wherever they read it (clarity
//! round 8, X5).
//!
//! The section is read as mdBook reads it, by its parser: from its heading
//! to the next heading of the same level, a comment in it left to its
//! writer. For the download page it is cut into what it says before its
//! steps, each step's paragraphs and command blocks in their order, and
//! what it says after them; a paragraph is the HTML the parser writes of
//! it, and a block its text, which the page shows in its own frame.

use std::path::Path;

use mdbook_markdown::pulldown_cmark::{CodeBlockKind, Event, HeadingLevel, Tag, TagEnd, html};
use mdbook_markdown::{MarkdownOptions, new_cmark_parser};

use super::release::RELEASES;

/// The section's heading.
pub(crate) const HEADING: &str = "Checking a release";

/// The one part of the page of releases a manual's page holds, by the
/// name its directive gives it.
pub(crate) const CHECKS: &str = "checks";

/// A part of a step: a paragraph, as HTML, or the commands of a block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Part {
    /// A paragraph, as the parser writes it in HTML.
    Said(String),
    /// A block's commands, as written.
    Run(String),
}

/// The section as the download page shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Checking {
    /// What it says before its steps, as HTML.
    pub(super) before: String,
    /// Each step's parts, in order.
    pub(super) steps: Vec<Vec<Part>>,
    /// What it says after its steps, as HTML.
    pub(super) after: String,
}

/// What a manual's page holds where its directive `{{#release <name>}}`
/// stands, the page of releases of `workspace` read: the section
/// [`HEADING`], as it is written but for the comment it opens with, its
/// writer's, for [`CHECKS`]; or why there is nothing to hold -- another
/// name, a page that cannot be read, or one without the section or without
/// its numbered steps, which the download page could not show either.
///
/// # Errors
///
/// Each fault, in a sentence.
pub(crate) fn held(workspace: &Path, name: &str) -> Result<String, Vec<String>> {
    if name != CHECKS {
        return Err(vec![format!(
            "it holds the part {name} of {RELEASES}, which has one part to hold, {CHECKS}"
        )]);
    }
    let page = std::fs::read_to_string(workspace.join(RELEASES)).map_err(|error| {
        vec![format!(
            "it holds the checks of {RELEASES}, which could not be read: {}",
            atomos_error::said(&error)
        )]
    })?;
    // Held only as the download page reads it: a section of steps.
    read(&page).map_err(|why| vec![format!("it holds the checks of {RELEASES}, where {why}")])?;
    let text = section(&page).unwrap_or_default();
    let said = text
        .strip_prefix("<!--")
        .and_then(|comment| comment.split_once("-->"))
        .map_or(text, |(_, after)| after.trim_start());
    Ok(format!("{said}\n"))
}

/// The Markdown of the section [`HEADING`] of `page`, from below its
/// heading to the next heading of its level, or nothing where the page
/// has no such section.
fn section(page: &str) -> Option<&str> {
    let mut heading: Option<String> = None;
    let mut begins = None;
    for (event, range) in new_cmark_parser(page, &MarkdownOptions::default()).into_offset_iter() {
        match event {
            Event::Start(Tag::Heading {
                level: HeadingLevel::H2,
                ..
            }) => {
                if let Some(begun) = begins {
                    return Some(page[begun..range.start].trim());
                }
                heading = Some(String::new());
            }
            Event::Text(text) | Event::Code(text) => {
                if let Some(said) = heading.as_mut() {
                    said.push_str(&text);
                }
            }
            Event::End(TagEnd::Heading(HeadingLevel::H2)) => {
                if heading.take().is_some_and(|said| said == HEADING) {
                    begins = Some(range.end);
                }
            }
            _ => {}
        }
    }
    begins.map(|begun| page[begun..].trim())
}

/// The section of `page` as the download page shows it, or why it cannot
/// be: no such section, or one with no step.
///
/// # Errors
///
/// What is wrong with the section, in a sentence.
pub(super) fn read(page: &str) -> Result<Checking, String> {
    let text = section(page).ok_or_else(|| format!("it has no section \"{HEADING}\""))?;
    let mut before = Vec::new();
    let mut after = Vec::new();
    let mut steps: Vec<Vec<Part>> = Vec::new();
    // The step being read: its parts so far, the paragraphs not yet
    // written, and the commands of a block open in it.
    let mut step = Vec::new();
    let mut said = Vec::new();
    let mut run: Option<String> = None;
    let mut depth = 0_usize;
    let mut listed = false;
    for event in new_cmark_parser(text, &MarkdownOptions::default()) {
        if let Some(commands) = run.as_mut() {
            // A fenced block holds its text and then its end, nothing else.
            if let Event::Text(text) = &event {
                commands.push_str(text);
            } else {
                step.push(Part::Run(commands.trim_end().to_owned()));
                run = None;
            }
            continue;
        }
        match event {
            // A comment is its writer's.
            Event::Html(_) | Event::Start(Tag::HtmlBlock) | Event::End(TagEnd::HtmlBlock)
                if depth == 0 => {}
            Event::Start(Tag::List(Some(_))) if depth == 0 && !listed => depth = 1,
            Event::End(TagEnd::List(true)) if depth == 1 => {
                depth = 0;
                listed = true;
            }
            Event::Start(Tag::Item) if depth == 1 => depth = 2,
            Event::End(TagEnd::Item) if depth == 2 => {
                depth = 1;
                flushed(&mut said, &mut step);
                steps.push(std::mem::take(&mut step));
            }
            Event::Start(Tag::CodeBlock(CodeBlockKind::Fenced(_))) if depth == 2 => {
                flushed(&mut said, &mut step);
                run = Some(String::new());
            }
            event if depth >= 2 => {
                // A list within a step is the step's.
                match event {
                    Event::Start(Tag::Item) => depth += 1,
                    Event::End(TagEnd::Item) => depth -= 1,
                    _ => {}
                }
                said.push(event);
            }
            event if listed => after.push(event),
            event => before.push(event),
        }
    }
    if steps.is_empty() {
        return Err(format!(
            "its section \"{HEADING}\" has no numbered list of steps"
        ));
    }
    Ok(Checking {
        before: written(before),
        steps,
        after: written(after),
    })
}

/// The paragraphs `said` holds, written as HTML into `step`, and `said`
/// emptied; nothing where it holds none, as before a step's first block.
fn flushed(said: &mut Vec<Event<'_>>, step: &mut Vec<Part>) {
    if !said.is_empty() {
        step.push(Part::Said(written(std::mem::take(said))));
    }
}

/// `events` as the parser writes them in HTML.
fn written(events: Vec<Event<'_>>) -> String {
    let mut out = String::new();
    html::push_html(&mut out, events.into_iter());
    out
}

#[cfg(test)]
mod tests {
    use super::{CHECKS, Checking, HEADING, Part, RELEASES, held, read, section};

    /// A page with the section between two others.
    const PAGE: &str = "# Releases\n\n## The key\n\nIts halves.\n\n## Checking a release\n\n\
                        <!-- a writer's note -->\n\nWith `openssl`:\n\n\
                        1. Check the keys:\n\n   ```sh\n   openssl pkey a\n   openssl pkey b\n   ```\n\n\
                        \x20  They must print the *fingerprints*.\n\n\
                        2. Check the sums: `sha256sum -c`.\n\n\
                        Each release says the same.\n\n## What is checked\n\nMore.\n";

    /// Verifies: REQ-RELEASE-118. Technique: partition. Oracle: specification.
    #[test]
    fn the_section_runs_from_below_its_heading_to_the_next_of_its_level() {
        let text = section(PAGE).expect("the section");
        assert!(text.starts_with("<!-- a writer's note -->"), "{text}");
        assert!(text.ends_with("Each release says the same."), "{text}");
        assert_eq!(
            section("## Checking a release\n\nTo the end.\n"),
            Some("To the end.")
        );
        assert_eq!(
            section("## Checking `a` release\n\nCode is words.\n## Other\n"),
            Some("Code is words.")
        );
        assert_eq!(section("## Checking releases\n\nNot this.\n"), None);
        assert_eq!(section("# Checking a release\n\nA title.\n"), None);
    }

    /// Verifies: REQ-RELEASE-118. Technique: decision-table. Oracle: specification.
    #[test]
    fn the_steps_are_read_as_paragraphs_and_blocks_in_their_order() {
        assert_eq!(
            read(PAGE),
            Ok(Checking {
                before: "<p>With <code>openssl</code>:</p>\n".to_owned(),
                steps: vec![
                    vec![
                        Part::Said("<p>Check the keys:</p>\n".to_owned()),
                        Part::Run("openssl pkey a\nopenssl pkey b".to_owned()),
                        Part::Said(
                            "<p>They must print the <em>fingerprints</em>.</p>\n".to_owned()
                        ),
                    ],
                    vec![Part::Said(
                        "<p>Check the sums: <code>sha256sum -c</code>.</p>\n".to_owned()
                    )],
                ],
                after: "<p>Each release says the same.</p>\n".to_owned(),
            })
        );
    }

    /// Verifies: REQ-RELEASE-118. Technique: partition. Oracle: specification.
    #[test]
    fn a_step_of_a_block_alone_or_with_a_list_of_its_own_is_read_whole() {
        let page = "## Checking a release\n\n1. ```sh\n   one\n   ```\n\
                    2. Either:\n\n   - this\n   - that\n\n   ```sh\n   two\n   ```\n";
        assert_eq!(
            read(page),
            Ok(Checking {
                before: String::new(),
                steps: vec![
                    vec![Part::Run("one".to_owned())],
                    vec![
                        Part::Said(
                            "<p>Either:</p>\n<ul>\n<li>this</li>\n<li>that</li>\n</ul>\n"
                                .to_owned()
                        ),
                        Part::Run("two".to_owned()),
                    ],
                ],
                after: String::new(),
            })
        );
    }

    /// Verifies: REQ-RELEASE-119. Technique: partition. Oracle: specification.
    #[test]
    fn a_page_without_the_section_or_its_steps_is_refused_saying_which() {
        assert_eq!(
            read("# Releases\n"),
            Err(format!("it has no section \"{HEADING}\""))
        );
        assert_eq!(
            read("## Checking a release\n\n- a bullet, no step\n"),
            Err(format!(
                "its section \"{HEADING}\" has no numbered list of steps"
            ))
        );
    }

    /// Verifies: REQ-RELEASE-118, REQ-RELEASE-119. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_manual_s_page_holds_the_checks_as_written_and_nothing_else() {
        let workspace = tempfile::tempdir().expect("a directory of the test's own");
        let unread = held(workspace.path(), CHECKS).expect_err("no page");
        assert!(
            unread[0].starts_with(&format!(
                "it holds the checks of {RELEASES}, which could not be read: "
            )),
            "{unread:?}"
        );
        let page = workspace.path().join(RELEASES);
        std::fs::create_dir_all(page.parent().expect("its directory")).expect("made");
        std::fs::write(&page, "# Releases\n").expect("written");
        assert_eq!(
            held(workspace.path(), CHECKS),
            Err(vec![format!(
                "it holds the checks of {RELEASES}, where it has no section \"{HEADING}\""
            )])
        );
        // Its steps written as bullets: no numbered step to hold.
        std::fs::write(&page, "## Checking a release\n\n- Check the keys.\n").expect("written");
        assert_eq!(
            held(workspace.path(), CHECKS),
            Err(vec![format!(
                "it holds the checks of {RELEASES}, where its section \"{HEADING}\" has no \
                 numbered list of steps"
            )])
        );
        std::fs::write(&page, PAGE).expect("written");
        let checks = held(workspace.path(), CHECKS).expect("held");
        assert!(checks.starts_with("With `openssl`:"), "{checks}");
        assert!(
            checks.ends_with("Each release says the same.\n"),
            "{checks}"
        );
        assert_eq!(
            held(workspace.path(), "key"),
            Err(vec![format!(
                "it holds the part key of {RELEASES}, which has one part to hold, {CHECKS}"
            )])
        );
    }

    /// Verifies: REQ-RELEASE-118. Technique: scenario. Oracle: specification.
    #[test]
    fn the_repository_s_page_says_its_checks() {
        let page = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/releases.md"
        ))
        .expect("the repository's page");
        let checking = read(&page).expect("its checks");
        // The key, its halves, the signature's halves, M' and each half
        // verified: the composite checked by OpenSSL alone (Q-410).
        assert_eq!(checking.steps.len(), 5);
        assert!(
            checking
                .steps
                .iter()
                .all(|step| step.iter().any(|part| matches!(part, Part::Run(_))))
        );
    }
}
