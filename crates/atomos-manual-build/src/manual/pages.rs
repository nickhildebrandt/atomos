// SPDX-License-Identifier: Apache-2.0

//! A page of the manual, as CONTRIBUTING §8a has it written: its front
//! matter -- what type of page it is (Diataxis's four, and two of the
//! manual's own), its area, the release it came in, and whether it is only
//! planned -- and the shape its type asks for. The front matter is read
//! here and taken out; a planned page gets the note that says so.
//!
//! The shapes are `manual/STYLE.md`'s templates: what a reader of a
//! tutorial, a guide or an explanation can count on finding, in its place.
//! A page of the Foundations, which teach the standards, protocols and
//! principles atomos rests on (decision 0087, Q-503), has a shape of its
//! own besides: it draws its principle, states its caveats, links the
//! chapters of atomos that use it and names the specifications that
//! define it. A page of the desktop's chapter shows what it describes
//! (decision 0087, amended 2026-12-22): its subject's main view under its
//! title, and a picture in every section that describes what is on screen.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use mdbook_markdown::pulldown_cmark::{Event, HeadingLevel, Tag, TagEnd};
use mdbook_markdown::{MarkdownOptions, new_cmark_parser};
use serde::Deserialize;

use crate::site::Roadmap;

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
    /// The sections of a page of the desktop's chapter that describe
    /// nothing on screen -- a table of keys, a command line, how it works
    /// inside -- and so show no picture; every other shows one.
    #[serde(default)]
    pub(super) offscreen: Vec<String>,
    /// The sections of a page of the desktop's chapter that describe what
    /// a row of the roadmap is still to build, each by that row: they show
    /// no picture until the row is done.
    #[serde(default)]
    pub(super) awaiting: BTreeMap<String, String>,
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

atomos_error::error! {
    /// Why a page's front matter cannot be read.
    #[derive(Debug, PartialEq, Eq)]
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
    let front = atomos_yaml::read(&rest[..end])
        .map_err(|error| Malformed::Unreadable(atomos_error::said(&error)))?;
    Ok((front, &rest[end + "---\n".len()..]))
}

/// Whether the page `text` is a task page that is written -- a tutorial, a
/// how-to or a troubleshooting page, and not planned -- which its reader
/// comes to from the first page by [`super::structure::REACH`] links at
/// most.
pub(super) fn task(text: &str) -> bool {
    read(text).is_ok_and(|(front, _)| {
        front.status.is_none()
            && matches!(
                front.kind,
                Kind::Tutorial | Kind::HowTo | Kind::Troubleshooting
            )
    })
}

/// The Foundations' directory beneath `src/`: a chapter's overview,
/// `index.md`, and its pages, each an explanation.
const FOUNDATIONS: &str = "foundations";

/// The page of a Foundations chapter that lists its pages.
const CHAPTER: &str = "index.md";

/// The sections a Foundations page closes with, in this order: what fails
/// or misleads, the chapters of atomos that use it, the specifications that
/// define it, and its neighbours.
const FOUNDATION: [&str; 4] = [CAVEATS, USES, SPECIFICATIONS, RELATED];

/// What fails, misleads or is attacked, stated openly.
const CAVEATS: &str = "Caveats";

/// The chapters of atomos that use what a page explains: the one section
/// of a Foundations page that speaks of atomos.
const USES: &str = "Where atomos uses it";

/// The standards, protocols and papers that define it, each linked.
const SPECIFICATIONS: &str = "Specifications";

/// The neighbouring pages of the Foundations.
const RELATED: &str = "Related";

/// The class of the figure a diagram is drawn into (`diagrams::inline`).
const FIGURE: &str = "<figure class=\"diagram\"";

/// The chapter of the atomos Desktop and its apps beneath `src/`: its
/// overview, `index.md`, and a page for each app and part of the desktop.
const DESKTOP: &str = "desktop";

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
    /// Every link's destination, with the second-level section it is in,
    /// none before the first.
    links: Vec<(Option<String>, String)>,
    /// How many diagrams are drawn into the page.
    figures: usize,
    /// The second-level section of each picture shown on the page, none
    /// for one before the first.
    pictures: Vec<Option<String>>,
}

/// The headings and blocks of a page, as mdBook reads it.
fn outline(body: &str) -> Outline {
    let mut found = Outline::default();
    let mut heading: Option<Heading> = None;
    let mut section: Option<String> = None;
    let mut depth = 0_usize;
    for event in new_cmark_parser(body, &MarkdownOptions::default()) {
        match event {
            Event::Start(Tag::Heading { level, .. }) => {
                heading = Some(Heading {
                    level: level_of(level),
                    text: String::new(),
                });
            }
            Event::End(TagEnd::Heading(_)) => {
                // A second-level heading opens a section, and a deeper one
                // stays in the section it is in. A title is the page's
                // first heading, before any section; a second one is
                // refused by `heading_faults`.
                let ended = heading.take();
                section = match ended.as_ref().map(|ended| (ended.level, &ended.text)) {
                    Some((2, text)) => Some(text.clone()),
                    _ => section.take(),
                };
                found.headings.extend(ended);
            }
            Event::Text(ref text) | Event::Code(ref text) => {
                if let Some(heading) = heading.as_mut() {
                    heading.text.push_str(text);
                }
            }
            Event::Start(Tag::Link { ref dest_url, .. }) => {
                found.links.push((section.clone(), dest_url.to_string()));
            }
            Event::Html(ref html) | Event::InlineHtml(ref html) if html.contains(FIGURE) => {
                found.figures += 1;
            }
            Event::Html(ref html) | Event::InlineHtml(ref html)
                if html.contains(super::pictures::FIGURE) =>
            {
                found.pictures.push(section.clone());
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
/// and at least one more where a type has both. A Foundations page is an
/// explanation that closes with [`FOUNDATION`].
fn shape(kind: Kind, foundation: bool) -> (&'static [&'static str], &'static [&'static str]) {
    match kind {
        Kind::Explanation if foundation => (&[], &FOUNDATION),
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
/// or every rule it breaks, each named with the page; the rows a section
/// of the desktop's chapter awaits held to `rows`, the roadmap.
///
/// # Errors
///
/// Each rule of §8a the page breaks, a line each beginning with its path.
pub(super) fn page(
    path: &Path,
    text: &str,
    root: &Path,
    rows: &Roadmap,
) -> Result<String, Vec<String>> {
    let at = path.display().to_string();
    let (front, body) = read(text).map_err(|why| vec![format!("{at}: {why}")])?;
    let outline = outline(body);
    let foundation = foundation(path);
    let mut faults = heading_faults(&at, &outline);
    faults.extend(section_faults(
        &at,
        &front,
        &outline,
        foundation == Some(false),
    ));
    if let Some(chapter) = foundation {
        faults.extend(foundation_faults(&at, path, chapter, &front, &outline));
    }
    faults.extend(picture_faults(&at, path, &front, &outline, rows));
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
fn section_faults(
    at: &str,
    front: &FrontMatter,
    outline: &Outline,
    foundation: bool,
) -> Option<String> {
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
    let (opening, closing) = shape(front.kind, foundation);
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

/// Whether a page is one of the Foundations', and if so whether it is a
/// chapter's overview (`true`) or a page of a chapter (`false`).
fn foundation(path: &Path) -> Option<bool> {
    let mut parts = path.components();
    (parts.next() == Some(Component::Normal(FOUNDATIONS.as_ref())))
        .then(|| path.file_name() == Some(CHAPTER.as_ref()))
}

/// What is wrong with a written page of the Foundations: a chapter's page
/// that is no overview, a page that is no explanation, or one that draws
/// nothing, names no specification by a link to it, or links no chapter of
/// atomos that uses what it explains.
fn foundation_faults(
    at: &str,
    path: &Path,
    chapter: bool,
    front: &FrontMatter,
    outline: &Outline,
) -> Vec<String> {
    if front.status == Some(Status::Planned) {
        return Vec::new();
    }
    if chapter {
        return (front.kind != Kind::Overview)
            .then(|| {
                format!(
                    "{at}: a Foundations chapter's page lists its pages, and is of the type \
                     `overview`"
                )
            })
            .into_iter()
            .collect();
    }
    if front.kind != Kind::Explanation {
        return vec![format!(
            "{at}: a page of the Foundations explains a principle, and is of the type \
             `explanation`"
        )];
    }
    let mut faults = Vec::new();
    if outline.figures == 0 {
        faults.push(format!(
            "{at}: a page of the Foundations draws the principle it explains, and it shows no \
             diagram (manual/STYLE.md, \"Foundations\")"
        ));
    }
    let linked = |under: &str, holds: &dyn Fn(&str) -> bool| {
        outline
            .links
            .iter()
            .any(|(section, link)| section.as_deref() == Some(under) && holds(link))
    };
    if !linked(SPECIFICATIONS, &|link| link.starts_with("https://")) {
        faults.push(format!(
            "{at}: it names no specification: its section \"{SPECIFICATIONS}\" links none, by \
             `https://`, of the standards, protocols or papers that define what it explains"
        ));
    }
    if !linked(USES, &|link| uses(path, link)) {
        faults.push(format!(
            "{at}: its section \"{USES}\" links no page of the manual outside the Foundations: \
             it names the chapters that use what it explains"
        ));
    }
    faults.extend(atomos_named(at, outline));
    faults
}

/// The headings of a Foundations page that name atomos outside its closing
/// sections: the page explains the technology, and says what atomos does
/// with it under [`USES`] alone (manual/STYLE.md, "Foundations").
fn atomos_named(at: &str, outline: &Outline) -> Vec<String> {
    let mut section = "";
    let mut faults = Vec::new();
    for heading in outline.headings.iter().filter(|heading| heading.level >= 2) {
        if heading.level == 2 {
            section = &heading.text;
        }
        let named = heading
            .text
            .split(|character: char| !character.is_ascii_alphanumeric())
            .any(|word| word.eq_ignore_ascii_case("atomos"));
        if named && !FOUNDATION.contains(&section) {
            faults.push(format!(
                "{at}: its heading \"{}\" speaks of atomos: a page of the Foundations explains \
                 the technology, and what atomos does with it under \"{USES}\" alone \
                 (manual/STYLE.md, \"Foundations\")",
                heading.text
            ));
        }
    }
    faults
}

/// What is wrong with the pictures of a page: a written page of the
/// desktop's chapter, other than its overview, that does not show its
/// subject's main view under its title, before its first section, or a
/// section on screen without a picture -- one that `offscreen` names as
/// describing nothing on screen, or `awaiting` as showing what a row of
/// `rows`, the roadmap, is still to build, excepted; a section either list
/// names that is no section of the page or shows a picture, or both name;
/// an `awaiting` row that is not in the roadmap, is done or was dropped;
/// and either list on any other page.
fn picture_faults(
    at: &str,
    path: &Path,
    front: &FrontMatter,
    outline: &Outline,
    rows: &Roadmap,
) -> Vec<String> {
    let desktop = path.components().next() == Some(Component::Normal(DESKTOP.as_ref()))
        && path.file_name() != Some(CHAPTER.as_ref());
    if !desktop || front.status == Some(Status::Planned) {
        return (!front.offscreen.is_empty() || !front.awaiting.is_empty())
            .then(|| {
                format!(
                    "{at}: `offscreen` and `awaiting` name sections of a written page of the \
                     desktop's chapter, and this is none"
                )
            })
            .into_iter()
            .collect();
    }
    let shown = |section: Option<&str>| {
        outline
            .pictures
            .iter()
            .any(|shown| shown.as_deref() == section)
    };
    let mut faults = Vec::new();
    if !shown(None) {
        faults.push(format!(
            "{at}: it shows no picture under its title, before its first section: a page of the \
             desktop's chapter opens with its subject's main view, `{{{{#picture <id>}}}}` \
             (manual/STYLE.md, \"Pictures\")"
        ));
    }
    let sections: Vec<&str> = outline
        .headings
        .iter()
        .filter(|heading| heading.level == 2)
        .map(|heading| heading.text.as_str())
        .collect();
    for section in &sections {
        let off = front.offscreen.iter().any(|named| named == section);
        let waits = front.awaiting.contains_key(*section);
        match (off, waits, shown(Some(section))) {
            (false, false, false) => faults.push(format!(
                "{at}: its section \"{section}\" shows no picture: a section that describes what \
                 is on screen shows it, `{{{{#picture <id>}}}}`, and one that describes nothing \
                 on screen is named in the front matter's `offscreen` (manual/STYLE.md, \
                 \"Pictures\")"
            )),
            (true, true, _) => faults.push(format!(
                "{at}: `offscreen` and `awaiting` both name its section \"{section}\"; it \
                 describes nothing on screen, or what a row is still to build"
            )),
            (true, false, true) => faults.push(format!(
                "{at}: its section \"{section}\" shows a picture, and `offscreen` names it as one \
                 that describes nothing on screen"
            )),
            (false, true, true) => faults.push(format!(
                "{at}: its section \"{section}\" shows a picture, and `awaiting` names it as one \
                 whose picture is still to be built"
            )),
            _ => {}
        }
    }
    for named in front.offscreen.iter().chain(front.awaiting.keys()) {
        if !sections.contains(&named.as_str()) {
            faults.push(format!(
                "{at}: its front matter names \"{named}\", which is no section of the page"
            ));
        }
    }
    for (section, row) in &front.awaiting {
        if let Some(why) = unbuilt(rows, row) {
            faults.push(format!(
                "{at}: `awaiting` holds \"{section}\" for {row}, which {why}: show the section \
                 as it is now, and take it off `awaiting`"
            ));
        }
    }
    faults
}

/// Why `row` of the roadmap `rows` no longer carries what a page says is
/// not built yet -- dropped or changed, no row, no share in its Done, or
/// done -- or nothing where it still does: what an `awaiting` row and a
/// card's mark are held to.
pub(super) fn unbuilt(rows: &crate::site::Roadmap, row: &str) -> Option<&'static str> {
    if rows.dropped.contains(row) {
        return Some("was dropped or changed");
    }
    match rows
        .done
        .get(row)
        .map(|done| done.as_deref().and_then(atomos_roadmap::share))
    {
        None => Some("is no row of the roadmap"),
        Some(None) => Some("says no share in per cent in its Done"),
        Some(Some(100)) => Some("is done"),
        Some(Some(_)) => None,
    }
}

/// Whether a link from the page at `path` is to a page of the manual
/// outside the Foundations: a chapter of atomos that uses a principle.
fn uses(path: &Path, link: &str) -> bool {
    if link.contains("://") {
        return false;
    }
    let file = link.split('#').next().unwrap_or_default();
    let Some(within) = resolved(path.parent().unwrap_or(Path::new("")), file) else {
        return false;
    };
    within.extension() == Some("md".as_ref())
        && within.components().next() != Some(Component::Normal(FOUNDATIONS.as_ref()))
}

/// `link` taken from `directory`, both beneath `src/`, with its `.` and
/// `..` worked out; none where it leaves `src/`.
fn resolved(directory: &Path, link: &str) -> Option<PathBuf> {
    let mut within = PathBuf::new();
    for part in directory.join(link).components() {
        match part {
            Component::Normal(name) => within.push(name),
            Component::ParentDir => {
                if !within.pop() {
                    return None;
                }
            }
            Component::CurDir => {}
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(within)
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

    use super::{
        Area, FrontMatter, Kind, Malformed, Status, foundation, outline, read, resolved, task, uses,
    };
    use crate::site::Roadmap;

    #[test]
    fn a_task_page_is_a_written_tutorial_how_to_or_troubleshooting_page() {
        let front = |kind: &str, planned: bool| {
            let status = if planned { "status: planned\n" } else { "" };
            format!("---\ntype: {kind}\n{status}---\n\n# A page\n")
        };
        for kind in ["tutorial", "how-to", "troubleshooting"] {
            assert!(task(&front(kind, false)), "{kind}");
            assert!(!task(&front(kind, true)), "{kind}, planned");
        }
        for kind in ["reference", "explanation", "overview"] {
            assert!(!task(&front(kind, false)), "{kind}");
        }
        assert!(!task("# A page with no front matter\n"));
    }

    /// The page `text` at `path` held to its rules, with `root` the
    /// manual's directory, against a roadmap of no rows.
    fn page(path: &Path, text: &str, root: &Path) -> Result<String, Vec<String>> {
        super::page(path, text, root, &Roadmap::default())
    }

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

    /// A figure of a picture, as `pictures::inline` draws one in.
    const PICTURE: &str = "<figure class=\"picture\"><img src=\"../pictures/a.png\" alt=\"A\">\
                           <figcaption>A.</figcaption></figure>\n";

    /// A reference page of the desktop's chapter: front matter with
    /// `offscreen` naming `off`, the main view where `main`, and each of
    /// `sections` with a picture where it says so.
    fn desktop(off: &str, main: bool, sections: &[(&str, bool)]) -> String {
        let mut text = format!(
            "---\ntype: reference\narea: desktop\noffscreen: [{off}]\n---\n\n# App\n\nWhat it does.\n\n"
        );
        if main {
            text.push_str(PICTURE);
        }
        for (section, pictured) in sections {
            text.push_str("\n## ");
            text.push_str(section);
            text.push_str("\n\nWhat it shows.\n\n");
            if *pictured {
                text.push_str(PICTURE);
            }
            text.push_str("\n### Within\n\nMore.\n");
        }
        text
    }

    #[test]
    fn a_desktop_page_shows_its_main_view_and_a_picture_in_each_section_on_screen() {
        let at = Path::new("desktop/app.md");
        let sound = desktop("Keys", true, &[("Use it", true), ("Keys", false)]);
        assert!(page(at, &sound, Path::new(".")).is_ok(), "{sound}");
        let faults = page(
            at,
            &desktop(
                "Keys, Gone",
                false,
                &[("Use it", false), ("Keys", true), ("Set it", true)],
            ),
            Path::new("."),
        )
        .expect_err("refused");
        assert_eq!(
            faults,
            [
                "desktop/app.md: it shows no picture under its title, before its first section: \
                 a page of the desktop's chapter opens with its subject's main view, \
                 `{{#picture <id>}}` (manual/STYLE.md, \"Pictures\")",
                "desktop/app.md: its section \"Use it\" shows no picture: a section that \
                 describes what is on screen shows it, `{{#picture <id>}}`, and one that \
                 describes nothing on screen is named in the front matter's `offscreen` \
                 (manual/STYLE.md, \"Pictures\")",
                "desktop/app.md: its section \"Keys\" shows a picture, and `offscreen` names it \
                 as one that describes nothing on screen",
                "desktop/app.md: its front matter names \"Gone\", which is no section of the page",
            ]
        );
    }

    #[test]
    fn the_desktops_overview_a_planned_page_and_any_other_page_need_no_picture_or_offscreen() {
        let overview = "---\ntype: overview\narea: desktop\n---\n\n# Desktop apps\n\nThe apps.\n";
        assert!(page(Path::new("desktop/index.md"), overview, Path::new(".")).is_ok());
        let planned = "---\ntype: reference\nstatus: planned\n---\n\n# App\n\nTo come.\n";
        assert!(page(Path::new("desktop/app.md"), planned, Path::new(".")).is_ok());
        let elsewhere = "---\ntype: reference\n---\n\n# Keys\n\nThem.\n\n## All\n\nList.\n";
        assert!(page(Path::new("reference/keys.md"), elsewhere, Path::new(".")).is_ok());
        let named =
            "---\ntype: reference\noffscreen: [All]\n---\n\n# Keys\n\nThem.\n\n## All\n\nList.\n";
        assert_eq!(
            page(Path::new("reference/keys.md"), named, Path::new(".")),
            Err(vec![
                "reference/keys.md: `offscreen` and `awaiting` name sections of a written page of \
                 the desktop's chapter, and this is none"
                    .to_owned()
            ])
        );
    }

    #[test]
    fn a_section_awaits_only_a_row_still_to_build_and_shows_nothing_meanwhile() {
        let at = Path::new("desktop/app.md");
        let rows = crate::site::roadmap(
            "| M1.1 | Open | 1 | 40 | s |\n| M1.2 | Done | 1 | 100 | s |\n\
             | M1.3 | Dropped | 1 | 0 | s |\n| M1.4 | No share | 1 | many | s |\n\n\
             ## Dropped or changed\n\n| Was | Now | Why |\n| --- | --- | --- |\n\
             | M1.3 Dropped | gone | reasons |\n",
        );
        let text = |awaiting: &[&str], sections: &[(&str, bool)]| {
            let held = awaiting
                .iter()
                .fold(String::new(), |held, line| held + "  " + line + "\n");
            desktop("Keys", true, sections).replacen(
                "offscreen: [Keys]\n",
                &format!("offscreen: [Keys]\nawaiting:\n{held}"),
                1,
            )
        };
        let sound = text(&["Print: M1.1"], &[("Print", false), ("Keys", false)]);
        assert_eq!(
            super::page(at, &sound, Path::new("."), &rows).map(|_| ()),
            Ok(())
        );
        let faults = super::page(
            at,
            &text(
                &[
                    "Print: M1.2",
                    "Save: M1.3",
                    "Open: M9.9",
                    "Many: M1.4",
                    "Keys: M1.1",
                    "Gone: M1.1",
                    "Shown: M1.1",
                ],
                &[
                    ("Print", false),
                    ("Save", false),
                    ("Open", false),
                    ("Many", false),
                    ("Keys", false),
                    ("Shown", true),
                ],
            ),
            Path::new("."),
            &rows,
        )
        .expect_err("refused");
        assert_eq!(
            faults,
            [
                "desktop/app.md: `offscreen` and `awaiting` both name its section \"Keys\"; it \
                 describes nothing on screen, or what a row is still to build",
                "desktop/app.md: its section \"Shown\" shows a picture, and `awaiting` names it \
                 as one whose picture is still to be built",
                "desktop/app.md: its front matter names \"Gone\", which is no section of the page",
                "desktop/app.md: `awaiting` holds \"Many\" for M1.4, which says no share in per \
                 cent in its Done: show the section as it is now, and take it off `awaiting`",
                "desktop/app.md: `awaiting` holds \"Open\" for M9.9, which is no row of the \
                 roadmap: show the section as it is now, and take it off `awaiting`",
                "desktop/app.md: `awaiting` holds \"Print\" for M1.2, which is done: show the \
                 section as it is now, and take it off `awaiting`",
                "desktop/app.md: `awaiting` holds \"Save\" for M1.3, which was dropped or \
                 changed: show the section as it is now, and take it off `awaiting`",
            ]
        );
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
                offscreen: Vec::new(),
                awaiting: std::collections::BTreeMap::new(),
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

    /// A written page of the Foundations with all its shape asks for: a
    /// diagram drawn into it, its four closing sections, a specification
    /// linked and a chapter of atomos that uses it.
    const FOUNDATION_PAGE: &str = "---\ntype: explanation\n---\n\n# DHCP\n\nHow a host gets an \
                                   address.\n\n## The four messages\n\n<figure \
                                   class=\"diagram\" id=\"diagram-dhcp\">\n<svg></svg>\n</figure>\n\n\
                                   ## Caveats\n\nAnyone may answer.\n\n## Where atomos uses \
                                   it\n\n- [Rate limits](../../concepts/rate-limits.md#dhcp)\n\n\
                                   ## Specifications\n\n- \
                                   [RFC 2131](https://www.rfc-editor.org/rfc/rfc2131)\n\n## \
                                   Related\n\n- [DNS](dns.md)\n";

    fn checked(path: &str, text: &str) -> Vec<String> {
        page(Path::new(path), text, Path::new("."))
            .err()
            .unwrap_or_default()
    }

    #[test]
    fn a_foundations_page_with_its_diagram_sections_and_links_is_kept() {
        assert_eq!(
            checked("foundations/services/dhcp.md", FOUNDATION_PAGE),
            Vec::<String>::new()
        );
        // The same page elsewhere in the manual is an explanation like any
        // other, which closes with "Related" alone.
        let elsewhere = FOUNDATION_PAGE.replace("## Specifications", "### Specifications");
        assert_eq!(
            checked("concepts/dhcp.md", &elsewhere),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_foundations_page_without_its_diagram_specification_or_user_is_refused_for_each() {
        let bare = FOUNDATION_PAGE
            .replace(
                "<figure class=\"diagram\" id=\"diagram-dhcp\">\n<svg></svg>\n</figure>",
                "Text.",
            )
            .replace("https://www.rfc-editor.org/rfc/rfc2131", "dhcp-rfc.md")
            .replace("../../concepts/rate-limits.md#dhcp", "dns.md");
        assert_eq!(
            checked("foundations/services/dhcp.md", &bare),
            [
                "foundations/services/dhcp.md: a page of the Foundations draws the principle it \
                 explains, and it shows no diagram (manual/STYLE.md, \"Foundations\")",
                "foundations/services/dhcp.md: it names no specification: its section \
                 \"Specifications\" links none, by `https://`, of the standards, protocols or \
                 papers that define what it explains",
                "foundations/services/dhcp.md: its section \"Where atomos uses it\" links no page \
                 of the manual outside the Foundations: it names the chapters that use what it \
                 explains",
            ]
        );
        // A link counts in its own section only: the specification linked
        // under "Related" names none.
        let misplaced = FOUNDATION_PAGE.replace(
            "- [RFC 2131](https://www.rfc-editor.org/rfc/rfc2131)\n\n## Related\n\n",
            "None.\n\n## Related\n\n- [RFC 2131](https://www.rfc-editor.org/rfc/rfc2131)\n",
        );
        let faults = checked("foundations/services/dhcp.md", &misplaced);
        assert_eq!(faults.len(), 1, "{faults:?}");
        assert!(faults[0].contains("names no specification"), "{faults:?}");
        // A specification by `http://` is not named by the manual.
        let plain = FOUNDATION_PAGE.replace("https://www.rfc", "http://www.rfc");
        assert!(checked("foundations/services/dhcp.md", &plain)[0].contains("no specification"));
    }

    #[test]
    fn a_link_under_a_deeper_heading_counts_in_the_section_the_heading_is_in() {
        // Specifications grouped by their publisher, `### IETF`, are the
        // section's still.
        let grouped =
            FOUNDATION_PAGE.replace("## Specifications\n\n", "## Specifications\n\n### IETF\n\n");
        assert_eq!(
            checked("foundations/services/dhcp.md", &grouped),
            Vec::<String>::new()
        );
        // And a chapter of atomos listed under a heading of its own is
        // still a use.
        let grouped = FOUNDATION_PAGE.replace(
            "## Where atomos uses it\n\n",
            "## Where atomos uses it\n\n### On a router\n\n",
        );
        assert_eq!(
            checked("foundations/services/dhcp.md", &grouped),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_foundations_page_speaks_of_atomos_under_its_uses_alone() {
        let own = FOUNDATION_PAGE.replace(
            "## The four messages",
            "## The four messages\n\nText.\n\n### What atomos-cli sends",
        );
        assert_eq!(
            checked("foundations/services/dhcp.md", &own),
            [
                "foundations/services/dhcp.md: its heading \"What atomos-cli sends\" speaks of \
                 atomos: a page of the Foundations explains the technology, and what atomos does \
                 with it under \"Where atomos uses it\" alone (manual/STYLE.md, \"Foundations\")"
            ]
        );
        let section = FOUNDATION_PAGE.replace("## The four messages", "## Why Atomos serves it");
        assert_eq!(checked("foundations/services/dhcp.md", &section).len(), 1);
        // Under its uses, and in a word that only begins with the name,
        // it may.
        let under = FOUNDATION_PAGE.replace(
            "## Where atomos uses it\n\n",
            "## Where atomos uses it\n\n### On an atomos router\n\n",
        );
        let atmosphere = FOUNDATION_PAGE.replace("## The four messages", "## Atomospheres");
        for page in [under, atmosphere] {
            assert_eq!(
                checked("foundations/services/dhcp.md", &page),
                Vec::<String>::new()
            );
        }
        // A page elsewhere in the manual is about atomos.
        let concept = FOUNDATION_PAGE.replace("## The four messages", "## Why atomos serves it");
        assert_eq!(checked("concepts/dhcp.md", &concept), Vec::<String>::new());
    }

    #[test]
    fn a_foundations_page_closes_with_caveats_users_specifications_and_related() {
        let short = FOUNDATION_PAGE.replace("## Caveats", "## Limits");
        assert_eq!(
            checked("foundations/services/dhcp.md", &short),
            [
                "foundations/services/dhcp.md: a page of its type has the sections none, then its \
                 own, then \"Caveats\", \"Where atomos uses it\", \"Specifications\", \
                 \"Related\" (manual/STYLE.md); it has \"The four messages\", \"Limits\", \
                 \"Where atomos uses it\", \"Specifications\", \"Related\""
            ]
        );
    }

    #[test]
    fn a_foundations_chapter_is_an_overview_and_its_pages_are_explanations() {
        let overview =
            "---\ntype: overview\n---\n\n# Network services\n\n| Page | What |\n|---|---|\n";
        assert_eq!(
            checked("foundations/services/index.md", overview),
            Vec::<String>::new()
        );
        let explained = overview.replace("overview", "explanation") + "\n## Related\n";
        assert_eq!(
            checked("foundations/services/index.md", &explained),
            [
                "foundations/services/index.md: a Foundations chapter's page lists its pages, and \
                 is of the type `overview`"
            ]
        );
        let how_to = "---\ntype: how-to\n---\n\n# Lease\n\n## Before you begin\n\n## Do\n\n## \
                      Verify\n\n## Related\n";
        assert_eq!(
            checked("foundations/services/lease.md", how_to),
            [
                "foundations/services/lease.md: a page of the Foundations explains a principle, \
                 and is of the type `explanation`"
            ]
        );
        // Planned, a chapter and its pages are a title and a paragraph.
        for path in [
            "foundations/services/index.md",
            "foundations/services/dhcp.md",
        ] {
            let planned = "---\ntype: explanation\nstatus: planned\n---\n\n# DHCP\n\nSoon.\n";
            assert_eq!(checked(path, planned), Vec::<String>::new(), "{path}");
        }
    }

    #[test]
    fn a_page_is_of_the_foundations_by_its_first_directory() {
        assert_eq!(
            foundation(Path::new("foundations/services/dhcp.md")),
            Some(false)
        );
        assert_eq!(
            foundation(Path::new("foundations/services/index.md")),
            Some(true)
        );
        assert_eq!(foundation(Path::new("concepts/foundations/x.md")), None);
        assert_eq!(foundation(Path::new("foundations.md")), None);
    }

    #[test]
    fn a_chapter_that_uses_a_principle_is_a_page_of_the_manual_outside_the_foundations() {
        let from = Path::new("foundations/services/dhcp.md");
        assert!(uses(from, "../../concepts/backups.md"));
        assert!(uses(from, "../../guides/networking/index.md#vlans"));
        assert!(uses(from, "./../.././concepts/backups.md"));
        // Within the Foundations, out of the manual, or no page.
        assert!(!uses(from, "dns.md"));
        assert!(!uses(from, "../networking/vlans.md"));
        assert!(!uses(from, "https://www.rfc-editor.org/rfc/rfc2131"));
        assert!(!uses(from, "#the-four-messages"));
        assert!(!uses(from, "mailto:someone"));
        assert!(!uses(from, "../../../docs/decisions/README.md"));
        assert!(!uses(from, "../../concepts/"));
        assert!(!uses(from, "/concepts/backups.md"));
        assert!(!uses(Path::new("dhcp.md"), ""));
        // From a page at the top of the sources, a link may begin with `./`.
        assert!(uses(Path::new("index.md"), "./concepts/backups.md"));
    }

    #[test]
    fn a_link_is_resolved_within_the_sources_or_not_at_all() {
        assert_eq!(
            resolved(
                Path::new("foundations/services"),
                "../../concepts/./backups.md"
            ),
            Some("concepts/backups.md".into())
        );
        assert_eq!(resolved(Path::new("foundations"), "../../x.md"), None);
        assert_eq!(resolved(Path::new("foundations"), "/x.md"), None);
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
        #![proptest_config(atomos_testkit::properties::configuration())]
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
