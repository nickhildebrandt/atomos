// SPDX-License-Identifier: Apache-2.0

//! A crate's `ATTRIBUTION.md` read in its one closed template (CONTRIBUTING
//! §5d rule 47): its head, a table of the upstreams the crate comes from,
//! then its sections, each a level-two heading of [`Heading`]'s names, in
//! that order and no other.
//!
//! The head is the document's first table, of the columns [`COLUMNS`], one
//! row an upstream. Five sections hold lines, each an item of the lists
//! beneath its heading, read by [`super::lines`]: the changes taken, the
//! upstream tests, the names, what was not taken and the file list. A
//! section of lines that has none says [`NONE`]. Which sections a record
//! must have is its kind's ([`Heading::required`]). Read by the Markdown
//! parser every page of the repository is read with.

use atomos_cargo_workspace::origin::Kind;
use pulldown_cmark::{Event, HeadingLevel, Options, Parser, Tag, TagEnd};

use super::lines::{self, Change, Listed, Named, Tested, Untaken};

/// The head's columns, in their order.
pub(super) const COLUMNS: [&str; 5] = ["Upstream", "Source", "Version", "Follows", "Licence"];

/// What a head's `Follows` says of code that follows nothing.
pub(super) const NOTHING_FOLLOWED: &str = "-";

/// What a section of lines that has none says.
pub(super) const NONE: &str = "None.";

/// A section of the template, in the template's order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Heading {
    /// `## Licence`: upstream's notices.
    Licence,
    /// `## What atomos changed`: what the crate guarantees beyond or
    /// instead of upstream.
    Changed,
    /// `## Changes taken`: each change of an upstream taken or cited.
    ChangesTaken,
    /// `## Upstream tests`: what became of upstream's tests.
    UpstreamTests,
    /// `## Names`: the upstream items renamed, and the names kept.
    Names,
    /// `## Not taken`: the units of an upstream not followed, and why.
    NotTaken,
    /// `## Files`: each file of the crate's `src/` and what it follows.
    Files,
}

impl Heading {
    /// Every section, in the template's order.
    pub(super) const ALL: [Self; 7] = [
        Self::Licence,
        Self::Changed,
        Self::ChangesTaken,
        Self::UpstreamTests,
        Self::Names,
        Self::NotTaken,
        Self::Files,
    ];

    /// Its heading's text.
    pub(super) fn word(self) -> &'static str {
        match self {
            Self::Licence => "Licence",
            Self::Changed => "What atomos changed",
            Self::ChangesTaken => "Changes taken",
            Self::UpstreamTests => "Upstream tests",
            Self::Names => "Names",
            Self::NotTaken => "Not taken",
            Self::Files => "Files",
        }
    }

    /// Whether it holds lines.
    pub(super) fn holds_lines(self) -> bool {
        !matches!(self, Self::Licence | Self::Changed)
    }

    /// The sections a record of code of `kind` has: an adopted crate's all
    /// seven; a ported crate's the head's, its changes, what it did not take
    /// and its files; a studied or generated crate's its licence; an own
    /// crate has no record.
    pub(super) fn required(kind: Kind) -> &'static [Self] {
        match kind {
            Kind::Adopted => &Self::ALL,
            Kind::Ported => &[Self::Licence, Self::Changed, Self::NotTaken, Self::Files],
            Kind::Studied | Kind::Generated => &[Self::Licence],
            Kind::Own => &[],
        }
    }

    /// The section a level-two heading of the text `said` names.
    fn named(said: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|heading| heading.word() == said)
    }
}

/// A row of the head, cell by cell, and the line it is on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct HeadRow {
    /// Its cells, in the order of [`COLUMNS`].
    pub(super) cells: Vec<String>,
    /// Its line, from one.
    pub(super) line: usize,
}

/// What an `ATTRIBUTION.md` says, read in the template.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct Attribution {
    /// The head's rows, or `None` where the document has no table.
    pub(super) head: Option<Vec<HeadRow>>,
    /// The first table's columns where they are not [`COLUMNS`], with its
    /// line.
    pub(super) columns: Option<(Vec<String>, usize)>,
    /// Every heading but the title, its level, its text and its line, in
    /// the document's order.
    pub(super) headings: Vec<(HeadingLevel, String, usize)>,
    /// The sections of lines that hold none and do not say [`NONE`], each
    /// with its heading's line.
    pub(super) unsaid: Vec<(Heading, usize)>,
    /// The file list, or `None` where the document has no `## Files`.
    pub(super) files: Option<Vec<Listed>>,
    /// What was not taken.
    pub(super) not_taken: Vec<Untaken>,
    /// The changes taken.
    pub(super) changes: Vec<Change>,
    /// The upstream tests.
    pub(super) tests: Vec<Tested>,
    /// The names.
    pub(super) names: Vec<Named>,
    /// The lines of `## What atomos changed` that hold a date, each with
    /// the date.
    pub(super) dated: Vec<(usize, String)>,
    /// Each item of a section of lines out of its form: its line, and why.
    pub(super) malformed: Vec<(usize, String)>,
}

/// The line of byte `at` of `text`, from one.
fn line_of(text: &str, at: usize) -> usize {
    text[..at.min(text.len())].matches('\n').count() + 1
}

/// A row of a table: its line, and its cells.
type Row = (usize, Vec<String>);

/// The section being read: its heading, the line the heading is on, how
/// many lines it held, and whether it said [`NONE`].
struct Open {
    /// The section.
    heading: Heading,
    /// Its heading's line.
    line: usize,
    /// The items of its outermost lists: of a section of lines, its lines.
    lines: usize,
    /// Whether a paragraph of it is [`NONE`].
    none: bool,
    /// Whether it says anything: a paragraph, a line or a block.
    said: bool,
}

/// What `text` says in the template: every document is read, what it lacks
/// of the template said by what [`Attribution`] holds.
#[must_use]
pub(super) fn template(text: &str) -> Attribution {
    let mut read = Attribution::default();
    let mut table: Option<(Vec<Row>, usize)> = None;
    let mut tables = 0_usize;
    let mut cell: Option<String> = None;
    let mut heading: Option<(HeadingLevel, String, usize)> = None;
    let mut paragraph: Option<String> = None;
    let mut open: Option<Open> = None;
    let mut titled = false;
    let mut depth = 0_usize;
    for (event, range) in Parser::new_ext(text, Options::ENABLE_TABLES).into_offset_iter() {
        match event {
            Event::Start(Tag::Table(_)) => {
                tables += 1;
                if tables == 1 {
                    table = Some((Vec::new(), line_of(text, range.start)));
                }
            }
            Event::End(TagEnd::Table) => {
                if let Some((rows, line)) = table.take() {
                    head(&mut read, rows, line);
                }
            }
            Event::Start(Tag::TableRow | Tag::TableHead) => {
                if let Some((rows, _)) = table.as_mut() {
                    rows.push((line_of(text, range.start), Vec::new()));
                }
            }
            Event::Start(Tag::TableCell) if table.is_some() => cell = Some(String::new()),
            Event::End(TagEnd::TableCell) => {
                if let (Some(said), Some((rows, _))) = (cell.take(), table.as_mut())
                    && let Some((_, row)) = rows.last_mut()
                {
                    row.push(said.trim().to_owned());
                }
            }
            Event::Start(Tag::Paragraph) if depth == 0 => paragraph = Some(String::new()),
            Event::End(TagEnd::Paragraph) => {
                if let (Some(said), Some(open)) = (paragraph.take(), open.as_mut()) {
                    open.none |= said.trim() == NONE;
                    open.said |= !said.trim().is_empty();
                }
            }
            Event::Text(said) | Event::Code(said) => {
                for collecting in [cell.as_mut(), paragraph.as_mut()].into_iter().flatten() {
                    collecting.push_str(&said);
                }
                if let Some((_, heading, _)) = heading.as_mut() {
                    heading.push_str(&said);
                }
            }
            Event::Start(Tag::Heading { level, .. }) => {
                heading = Some((level, String::new(), line_of(text, range.start)));
            }
            Event::End(TagEnd::Heading(_)) => {
                if let Some((level, said, line)) = heading.take()
                    && level <= HeadingLevel::H2
                {
                    close(&mut read, open.take());
                    open = opened(&mut read, &mut titled, (level, said.trim(), line));
                }
            }
            Event::Start(Tag::CodeBlock(_)) => {
                if let Some(open) = open.as_mut() {
                    open.said = true;
                }
            }
            Event::Start(Tag::Item) => {
                if let Some(open) = open.as_mut() {
                    open.said = true;
                }
                depth += 1;
                if let (Some(open), 1) = (open.as_mut(), depth) {
                    open.lines += 1;
                    item(
                        &mut read,
                        open.heading,
                        &text[range.clone()],
                        line_of(text, range.start),
                    );
                }
            }
            Event::End(TagEnd::Item) => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    close(&mut read, open);
    dates(&mut read, text);
    read
}

/// The section the heading `level`, `said` on `line` opens, if it is one
/// of the template's; the heading kept in `read` -- but for the first
/// level-one heading, the title, which `titled` says was read.
fn opened(
    read: &mut Attribution,
    titled: &mut bool,
    (level, said, line): (HeadingLevel, &str, usize),
) -> Option<Open> {
    if level == HeadingLevel::H1 && !*titled {
        *titled = true;
    } else {
        read.headings.push((level, said.to_owned(), line));
    }
    (level == HeadingLevel::H2)
        .then(|| Heading::named(said))
        .flatten()
        .map(|heading| Open {
            heading,
            line,
            lines: 0,
            none: false,
            said: false,
        })
}

/// The section `open`, ended: a section of lines that held none and did
/// not say [`NONE`], and one of prose that says nothing, is said in `read`.
fn close(read: &mut Attribution, open: Option<Open>) {
    if let Some(open) = open {
        if open.heading == Heading::Files {
            read.files.get_or_insert_with(Vec::new);
        }
        let unsaid = if open.heading.holds_lines() {
            open.lines == 0 && !open.none
        } else {
            !open.said
        };
        if unsaid {
            read.unsaid.push((open.heading, open.line));
        }
    }
}

/// The dates `## What atomos changed` holds, each `YYYY-MM-DD`, with their
/// lines, read into `read`: the section says what holds, and a date says
/// when something happened.
fn dates(read: &mut Attribution, text: &str) {
    let section = |heading: &(HeadingLevel, String, usize)| {
        heading.0 == HeadingLevel::H2 && heading.1 == Heading::Changed.word()
    };
    let Some(start) = read.headings.iter().position(section) else {
        return;
    };
    let first = read.headings[start].2;
    let end = read
        .headings
        .iter()
        .skip(start + 1)
        .find(|(level, _, _)| *level <= HeadingLevel::H2)
        .map_or(usize::MAX, |(_, _, line)| *line);
    for (index, said) in text.lines().enumerate() {
        let line = index + 1;
        if line <= first || line >= end {
            continue;
        }
        let bytes = said.as_bytes();
        for at in 0..bytes.len().saturating_sub(9) {
            let window = &bytes[at..at + 10];
            let shaped = window.iter().enumerate().all(|(place, byte)| match place {
                4 | 7 => *byte == b'-',
                _ => byte.is_ascii_digit(),
            });
            let bounded = |byte: Option<&u8>| byte.is_none_or(|byte| !byte.is_ascii_alphanumeric());
            if shaped
                && bounded(at.checked_sub(1).and_then(|before| bytes.get(before)))
                && bounded(bytes.get(at + 10))
            {
                read.dated.push((line, said[at..at + 10].to_owned()));
            }
        }
    }
}

/// The item `item` on `line` of the section `heading`, read into `read`:
/// an item of a section of prose is no line, and is not read.
fn item(read: &mut Attribution, heading: Heading, item: &str, line: usize) {
    let form = match heading {
        Heading::Files => match lines::listed(item, line) {
            Some(listed) => {
                read.files.get_or_insert_with(Vec::new).push(listed);
                return;
            }
            None => {
                "`<upstream>:<path>` -> `<file>` -- unchanged but for <names, format, bounds>, or \
                 -- <what changed>: <why>, a defect's mend after it as `; forwarded: <address>`, \
                 `; not-forwarded: <why>` or `; not-needed: <why>`; or own -> `<file>`, a remark after \" -- \" or none"
            }
        },
        Heading::NotTaken => match lines::untaken(item, line) {
            Some(untaken) => {
                read.not_taken.push(untaken);
                return;
            }
            None => "`<upstream>:<unit>` -- why it was not taken",
        },
        Heading::ChangesTaken => match lines::change(item, line) {
            Some(change) => {
                read.changes.push(change);
                return;
            }
            None => {
                "`<upstream>` issue <N>, pull request <N> or advisory <id>, `, commit `<hash>`` \
                 where it has one, or commit `<hash>` alone -> `<file>`, ... -- what it changes"
            }
        },
        Heading::UpstreamTests => match lines::tested(item, line) {
            Some(tested) => {
                read.tests.push(tested);
                return;
            }
            None => {
                "`<upstream>:<path>` `<test>` -> `<file>` `<test>`, ... (the tests' names \
                 optional), or `<upstream>:<path>` `<test>` -- not ported: <why>, or \
                 `<upstream>` documentation examples: <N> -- <their fate>"
            }
        },
        Heading::Names => match lines::named(item, line) {
            Some(named) => {
                read.names.push(named);
                return;
            }
            None => {
                "`<upstream>:<path>` `<item>` -> `<file>` `<item>`, or `<upstream>:<path>` \
                 `<item>` -- kept: <the interface>"
            }
        },
        Heading::Licence | Heading::Changed => return,
    };
    read.malformed.push((
        line,
        format!(
            "{:?} is no line of `## {}`: {form}",
            lines::plain(item),
            heading.word()
        ),
    ));
}

/// The first table's `rows`, which begins on `line`, taken as the head:
/// its first row the columns, which must be [`COLUMNS`].
fn head(read: &mut Attribution, rows: Vec<Row>, line: usize) {
    let mut rows = rows.into_iter();
    let columns: Vec<String> = rows.next().map_or_default(|(_, cells)| cells);
    if columns != COLUMNS {
        read.columns = Some((columns, line));
        return;
    }
    read.head = Some(rows.map(|(line, cells)| HeadRow { cells, line }).collect());
}

/// What of the template the record `read` of code of `kind` breaks: each
/// heading of no name of the template, out of its order, or twice, and each
/// section its kind requires that it lacks -- its line, or nought, and why.
pub(super) fn out_of_template(read: &Attribution, kind: Kind) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    let mut last: Option<Heading> = None;
    let names = || {
        Heading::ALL
            .iter()
            .map(|heading| format!("`## {}`", heading.word()))
            .collect::<Vec<_>>()
            .join(", ")
    };
    for (level, said, line) in &read.headings {
        let heading = (*level == HeadingLevel::H2)
            .then(|| Heading::named(said))
            .flatten();
        match heading {
            None => found.push((
                *line,
                format!(
                    "has the heading {said:?}, which is no section of the template: its title, \
                     then {}, in this order",
                    names()
                ),
            )),
            Some(heading) if last.is_some_and(|last| last >= heading) => found.push((
                *line,
                format!(
                    "has `## {}` out of the template's order: {}",
                    heading.word(),
                    names()
                ),
            )),
            Some(heading) => last = Some(heading),
        }
    }
    for heading in Heading::required(kind) {
        let present = read
            .headings
            .iter()
            .any(|(level, said, _)| *level == HeadingLevel::H2 && said == heading.word());
        if !present {
            found.push((
                0,
                format!(
                    "has no `## {}`, which the record of {kind} code has",
                    heading.word()
                ),
            ));
        }
    }
    for (heading, line) in &read.unsaid {
        found.push((
            *line,
            if heading.holds_lines() {
                format!(
                    "`## {}` holds no line and does not say {NONE:?}",
                    heading.word()
                )
            } else {
                format!("`## {}` says nothing", heading.word())
            },
        ));
    }
    for (line, date) in &read.dated {
        found.push((
            *line,
            format!(
                "says {date} in `## {}`, which says what holds now: the history is git's",
                Heading::Changed.word()
            ),
        ));
    }
    found
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use proptest::prelude::*;

    use super::{COLUMNS, Heading, Kind, NONE, out_of_template, template};
    use crate::origin::lines::{Followed, Listed, Relation, Untaken};

    /// A record of an adopted crate in the whole template.
    const WHOLE: &str = "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| rustix | crates.io | 1.1.6 | 1.1.7 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |\n\nProse, and a second table:\n\n| A |\n| --- |\n| b |\n\n## Licence\n\n- not a line of the list\n\n## What atomos changed\n\nThe calls hold.\n\n### Of `fs`\n\n- a list of prose\n\n## Changes taken\n\n- `rustix` issue 5 -> `src/io.rs` -- a fix\n\n## Upstream tests\n\n- `rustix` documentation examples: 3 -- none apply\n\n## Names\n\nNone.\n\n## Not taken\n\n- `rustix:src/mm/` -- nothing of atomos maps\n  memory through it\n- `rustix:src/pipe.rs` -- no pipe is made\n\n## Files\n\n- `rustix:src/io/read_write.rs` -> `src/io.rs` -- unchanged but for names\n- `rustix:src/fs/at.rs` -> `src/fs.rs` -- the at-calls alone,\n  of a remark that wraps: the rest is not used\n- own -> `src/lib.rs`\n";

    /// Verifies: REQ-CI-635 (the ATTRIBUTION template, CONTRIBUTING §5d
    /// rule 47). Technique: partition, a whole document. Oracle:
    /// specification (the template).
    #[test]
    fn the_head_and_every_section_are_read_from_the_template() {
        let read = template(WHOLE);
        assert_eq!(out_of_template(&read, Kind::Adopted), Vec::new());
        let head = read.head.clone().expect("a head");
        assert_eq!(
            head.iter()
                .map(|row| (row.cells.clone(), row.line))
                .collect::<Vec<_>>(),
            [(
                vec![
                    "rustix".to_owned(),
                    "crates.io".to_owned(),
                    "1.1.6".to_owned(),
                    "1.1.7".to_owned(),
                    "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT".to_owned()
                ],
                5
            )]
        );
        assert_eq!(
            read.files.clone().expect("a list"),
            [
                Listed {
                    followed: Some(Followed {
                        upstream: "rustix".to_owned(),
                        path: "src/io/read_write.rs".to_owned(),
                        listed_by: None,
                    }),
                    file: "src/io.rs".to_owned(),
                    relation: Some(Relation::Unchanged(vec![
                        crate::origin::lines::Aspect::Names
                    ])),
                    line: 45,
                },
                Listed {
                    followed: Some(Followed {
                        upstream: "rustix".to_owned(),
                        path: "src/fs/at.rs".to_owned(),
                        listed_by: None,
                    }),
                    file: "src/fs.rs".to_owned(),
                    relation: Some(Relation::Changed {
                        what: "the at-calls alone, of a remark that wraps".to_owned(),
                        why: "the rest is not used".to_owned(),
                        mend: None,
                    }),
                    line: 46,
                },
                Listed {
                    followed: None,
                    file: "src/lib.rs".to_owned(),
                    relation: None,
                    line: 48,
                },
            ]
        );
        assert_eq!(
            read.not_taken,
            [
                Untaken {
                    upstream: "rustix".to_owned(),
                    unit: "src/mm/".to_owned(),
                    line: 39,
                },
                Untaken {
                    upstream: "rustix".to_owned(),
                    unit: "src/pipe.rs".to_owned(),
                    line: 41,
                },
            ]
        );
        assert_eq!(
            (
                read.changes.len(),
                read.tests.len(),
                read.names.len(),
                read.columns,
                read.malformed
            ),
            (1, 1, 0, None, Vec::new())
        );
    }

    /// Verifies: REQ-CI-635. Technique: partition, a document without a
    /// table, one whose first table is another's, one without a file list.
    /// Oracle: specification.
    #[test]
    fn a_document_out_of_the_template_says_what_it_lacks() {
        let none = template("# Attribution\n\nProse alone.\n");
        assert_eq!((none.head, none.columns, none.files), (None, None, None));
        let other = template("# Attribution\n\n| Crate | Licence |\n| --- | --- |\n| a | MIT |\n");
        assert_eq!(
            (other.head, other.columns),
            (
                None,
                Some((vec!["Crate".to_owned(), "Licence".to_owned()], 3))
            )
        );
        let empty = template(&format!(
            "# A\n\n| {} |\n| --- | --- | --- | --- | --- |\n\n## Files\n\nNone.\n",
            COLUMNS.join(" | ")
        ));
        assert_eq!(
            (empty.head, empty.files, empty.unsaid),
            (Some(Vec::new()), Some(Vec::new()), Vec::new())
        );
    }

    /// Verifies: REQ-CI-635. Technique: partition, each way a document can
    /// leave the template's headings: one unknown at each place, each two
    /// neighbours out of order, one twice, each one missing, a second
    /// title; and an own crate's record, which
    /// has no section. Oracle: specification (the template's closed order).
    #[test]
    fn each_heading_out_of_the_template_is_named_with_its_line() {
        let sections = |names: &[&str]| {
            let mut text = String::from("# Attribution\n");
            for name in names {
                let _ = write!(text, "\n## {name}\n\n{NONE}\n");
            }
            text
        };
        let all: Vec<&str> = Heading::ALL.iter().map(|heading| heading.word()).collect();
        assert_eq!(
            out_of_template(&template(&sections(&all)), Kind::Adopted),
            Vec::new()
        );
        let lines = |names: &[&str], kind: Kind| {
            out_of_template(&template(&sections(names)), kind)
                .into_iter()
                .map(|(line, why)| (line, why.split(',').next().unwrap_or_default().to_owned()))
                .collect::<Vec<_>>()
        };
        let mut unknown = all.clone();
        unknown.insert(1, "Read");
        assert_eq!(
            lines(&unknown, Kind::Adopted),
            [(7, "has the heading \"Read\"".to_owned())]
        );
        let mut swapped = all.clone();
        swapped.swap(5, 6);
        assert_eq!(
            lines(&swapped, Kind::Adopted),
            [(
                27,
                "has `## Not taken` out of the template's order: `## Licence`".to_owned()
            )]
        );
        // Each heading of the template left out, an unknown one at each
        // place, and each two neighbours swapped: one finding, on its line.
        let line = |place: usize| 3 + 4 * place;
        for (place, heading) in Heading::ALL.iter().enumerate() {
            let mut missing = all.clone();
            missing.remove(place);
            assert_eq!(
                lines(&missing, Kind::Adopted),
                [(0, format!("has no `## {}`", heading.word()))],
                "{heading:?}"
            );
            let mut unknown = all.clone();
            unknown.insert(place, "Read");
            assert_eq!(
                lines(&unknown, Kind::Adopted),
                [(line(place), "has the heading \"Read\"".to_owned())],
                "{place}"
            );
            if place + 1 < all.len() {
                let mut swapped = all.clone();
                swapped.swap(place, place + 1);
                assert_eq!(
                    lines(&swapped, Kind::Adopted),
                    [(
                        line(place + 1),
                        format!(
                            "has `## {}` out of the template's order: `## Licence`",
                            heading.word()
                        )
                    )],
                    "{heading:?}"
                );
            }
        }
        let mut twice = all.clone();
        twice.push("Files");
        assert_eq!(lines(&twice, Kind::Adopted).len(), 1);
        assert_eq!(
            lines(&all[1..], Kind::Adopted),
            [(0, "has no `## Licence`".to_owned())]
        );
        assert_eq!(lines(&["Licence"], Kind::Studied), Vec::new());
        assert_eq!(lines(&["Licence"], Kind::Ported).len(), 3);
        assert_eq!(
            lines(&[], Kind::Studied),
            [(0, "has no `## Licence`".to_owned())]
        );
        assert_eq!(lines(&[], Kind::Own), Vec::new());
        let titled = template("# A\n\n# B\n\n## Licence\n\nText.\n");
        assert_eq!(out_of_template(&titled, Kind::Studied).len(), 1);
    }

    /// Verifies: REQ-CI-635. Technique: partition, a section of lines that
    /// holds none, says `None.`, or says something else; a section of prose
    /// that says nothing, and one that holds a code block alone, indented or
    /// fenced; a date in the changes and outside them. Oracle:
    /// specification.
    #[test]
    fn an_empty_section_says_none_and_the_changes_hold_no_date() {
        let read = template(
            "# A\n\n## What atomos changed\n\nRead on 2026-12-20; v12026-12-200 is no date.\n\n## Changes taken\n\nNothing at all.\n\n## Upstream tests\n\nNone.\n\n## Names\n\n### Of a\n\n## Not taken\n\nSaid 2026-12-21.\n",
        );
        assert_eq!(
            read.unsaid,
            [
                (Heading::ChangesTaken, 7),
                (Heading::Names, 15),
                (Heading::NotTaken, 19)
            ]
        );
        assert_eq!(read.dated, [(5, "2026-12-20".to_owned())]);
        let prose = template("# A\n\n## Licence\n\n## What atomos changed\n\nIt holds.\n");
        assert_eq!(prose.unsaid, [(Heading::Licence, 3)]);
        let blocks = template(
            "```\nA block before any section.\n```\n\n## Licence\n\n    The notice, indented.\n\n## What atomos changed\n\n```text\nFenced.\n```\n",
        );
        assert_eq!(blocks.unsaid, Vec::new());
    }

    /// Verifies: REQ-CI-635. Technique: partition, a line of each section
    /// out of its form. Oracle: specification (each section's grammar).
    #[test]
    fn a_line_out_of_its_section_s_form_is_named_with_its_line() {
        for heading in Heading::ALL
            .into_iter()
            .filter(|heading| heading.holds_lines())
        {
            let read = template(&format!("# A\n\n## {}\n\n- a line\n", heading.word()));
            assert_eq!(
                read.malformed
                    .iter()
                    .map(|(line, why)| (*line, why.starts_with("\"a line\" is no line of `## ")))
                    .collect::<Vec<_>>(),
                [(5, true)],
                "{heading:?}"
            );
        }
        let read = template("# A\n\n## Licence\n\n- any\n\n## What atomos changed\n\n- any\n");
        assert_eq!(read.malformed, Vec::new());
    }

    /// Verifies: REQ-CI-635. Technique: partition, the list markers and the
    /// heading levels the file list meets. Oracle: specification (an item
    /// of a bulleted list beneath `## Files` is a line; a deeper heading
    /// stays in the list; an ordered item is no line of the template).
    #[test]
    fn a_bullet_of_either_marker_is_a_line_and_a_numbered_item_is_none() {
        let read = template(
            "## Files\n\n* own -> `src/a.rs`\n\n### Further\n\n- own -> `src/b.rs`\n\n1. own -> `src/c.rs`\n\n# Files\n\n- own -> `src/d.rs`\n",
        );
        assert_eq!(
            read.files
                .unwrap_or_default()
                .into_iter()
                .map(|listed| (listed.file, listed.line))
                .collect::<Vec<_>>(),
            [("src/a.rs".to_owned(), 3), ("src/b.rs".to_owned(), 7)]
        );
        assert_eq!(
            read.malformed
                .iter()
                .map(|(line, why)| (*line, why.starts_with("\"1. own")))
                .collect::<Vec<_>>(),
            [(9, true)]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-635. Technique: property, any text. Oracle:
        /// invariant (the reader reads any document, and every line of the
        /// file list it gives names a file).
        #[test]
        fn any_text_is_read_and_each_line_listed_names_a_file(text in "\\PC{0,400}") {
            let read = template(&text);
            let _ = out_of_template(&read, Kind::Adopted);
            for listed in read.files.unwrap_or_default() {
                prop_assert!(!listed.file.is_empty());
            }
            for untaken in read.not_taken {
                prop_assert!(!untaken.upstream.is_empty() && !untaken.unit.is_empty());
            }
        }

        /// Verifies: REQ-CI-635. Technique: property, a round trip. Oracle:
        /// invariant (a line written in the template is read back as
        /// written).
        #[test]
        fn a_line_written_in_the_template_is_read_back(
            name in "[a-z][a-z0-9-]{0,10}",
            path in "[a-z][a-z0-9_/]{0,20}\\.rs",
            file in "src/[a-z][a-z0-9_/]{0,20}\\.rs",
        ) {
            let read = template(&format!("## Not taken\n\n- `{name}:{path}` -- {file}\n\n## Files\n\n- `{name}:{path}` -> `{file}` -- unchanged but for names\n- own -> `{file}`\n"));
            prop_assert_eq!(
                read.files.unwrap_or_default().into_iter().map(|listed| (listed.followed.map(|followed| (followed.upstream, followed.path)), listed.file, listed.line)).collect::<Vec<_>>(),
                vec![(Some((name.clone(), path.clone())), file.clone(), 7), (None, file, 8)]
            );
            prop_assert_eq!(read.not_taken, vec![Untaken { upstream: name, unit: path, line: 3 }]);
        }
    }
}
