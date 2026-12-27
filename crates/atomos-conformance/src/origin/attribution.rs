// SPDX-License-Identifier: Apache-2.0

//! A crate's `ATTRIBUTION.md` read in its one template (CONTRIBUTING §5d
//! rule 47): the head, a table of the upstreams the crate comes from, and,
//! for adopted code, the file list, `## Files`, and what of its upstreams it
//! did not take, `## Not taken`.
//!
//! The head is the document's first table, of the columns [`COLUMNS`], one
//! row an upstream. The file list is every item of the lists beneath the
//! heading `## Files`, each one pair of an upstream file and the crate's
//! file that follows it -- `` `<upstream>:<path>` -> `<file>` `` -- or one
//! file of atomos's own -- `` own -> `<file>` `` -- and, after ` -- `, a
//! remark. What was not taken is every item of the lists beneath the
//! heading `## Not taken`, each one unit of an upstream by its path from the
//! upstream's root -- a file, or a directory ending in `/` -- and why it was
//! not taken:
//! `` `<upstream>:<unit>` -- <why> ``. Read by the Markdown parser every page
//! of the repository is read with.

use pulldown_cmark::{Event, HeadingLevel, Options, Parser, Tag, TagEnd};

/// The head's columns, in their order.
pub(super) const COLUMNS: [&str; 5] = ["Upstream", "Source", "Version", "Follows", "Licence"];

/// The heading of the file list.
pub(super) const FILES: &str = "Files";

/// The heading of the list of what was not taken.
pub(super) const NOT_TAKEN: &str = "Not taken";

/// What a head's `Follows` says of code that follows nothing.
pub(super) const NOTHING_FOLLOWED: &str = "-";

/// What a file list's line names on its left for a file of atomos's own.
pub(super) const OWN: &str = "own";

/// A row of the head, cell by cell, and the line it is on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct HeadRow {
    /// Its cells, in the order of [`COLUMNS`].
    pub(super) cells: Vec<String>,
    /// Its line, from one.
    pub(super) line: usize,
}

/// A line of the file list: an upstream file and the crate's file that
/// follows it, or a file of atomos's own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Listed {
    /// The upstream and its file's path, or `None` for atomos's own.
    pub(super) upstream: Option<(String, String)>,
    /// The crate's file, from the crate's directory.
    pub(super) file: String,
    /// Its line, from one.
    pub(super) line: usize,
}

/// A line of the list of what was not taken: a unit of an upstream, by its
/// path from the upstream's root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Untaken {
    /// The upstream.
    pub(super) upstream: String,
    /// The unit, from the upstream's root: `src/mm/` or `src/pipe.rs`.
    pub(super) unit: String,
    /// Its line, from one.
    pub(super) line: usize,
}

/// The list beneath a heading of the template that is being read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    /// `## Files`.
    Files,
    /// `## Not taken`.
    NotTaken,
}

/// What an `ATTRIBUTION.md` says, read in the template.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct Attribution {
    /// The head's rows, or `None` where the document has no table.
    pub(super) head: Option<Vec<HeadRow>>,
    /// The first table's columns where they are not [`COLUMNS`], with its
    /// line.
    pub(super) columns: Option<(Vec<String>, usize)>,
    /// The file list, or `None` where the document has no `## Files`.
    pub(super) files: Option<Vec<Listed>>,
    /// What was not taken, empty where the document has no `## Not taken`.
    pub(super) not_taken: Vec<Untaken>,
    /// Each item of either list out of its form: its line, and why.
    pub(super) malformed: Vec<(usize, String)>,
}

/// The line of byte `at` of `text`, from one.
fn line_of(text: &str, at: usize) -> usize {
    text[..at.min(text.len())].matches('\n').count() + 1
}

/// A row of a table: its line, and its cells.
type Row = (usize, Vec<String>);

/// What `text` says in the template: every document is read, what it lacks
/// of the template said by what [`Attribution`] holds.
#[must_use]
pub(super) fn template(text: &str) -> Attribution {
    let mut read = Attribution::default();
    let mut table: Option<(Vec<Row>, usize)> = None;
    let mut tables = 0_usize;
    let mut cell: Option<String> = None;
    let mut heading: Option<(HeadingLevel, String)> = None;
    let mut section: Option<Section> = None;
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
            Event::Text(said) | Event::Code(said) => {
                if let Some(cell) = cell.as_mut() {
                    cell.push_str(&said);
                }
                if let Some((_, heading)) = heading.as_mut() {
                    heading.push_str(&said);
                }
            }
            Event::Start(Tag::Heading { level, .. }) => heading = Some((level, String::new())),
            Event::End(TagEnd::Heading(_)) => {
                if let Some((level, said)) = heading.take()
                    && level <= HeadingLevel::H2
                {
                    section = match said.trim() {
                        FILES if level == HeadingLevel::H2 => {
                            read.files.get_or_insert_with(Vec::new);
                            Some(Section::Files)
                        }
                        NOT_TAKEN if level == HeadingLevel::H2 => Some(Section::NotTaken),
                        _ => None,
                    };
                }
            }
            Event::Start(Tag::Item) => {
                depth += 1;
                if let (Some(section), 1) = (section, depth) {
                    item(
                        &mut read,
                        section,
                        &text[range.clone()],
                        line_of(text, range.start),
                    );
                }
            }
            Event::End(TagEnd::Item) => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    read
}

/// The item `item` on `line` of the list `section`, read into `read`.
fn item(read: &mut Attribution, section: Section, item: &str, line: usize) {
    match section {
        Section::Files => match listed(item) {
            Some((upstream, file)) => read.files.get_or_insert_with(Vec::new).push(Listed {
                upstream,
                file,
                line,
            }),
            None => read.malformed.push((line, unlisted(item))),
        },
        Section::NotTaken => match untaken(item) {
            Some((upstream, unit)) => read.not_taken.push(Untaken {
                upstream,
                unit,
                line,
            }),
            None => read.malformed.push((
                line,
                format!(
                    "{:?} is no line of what was not taken: `<upstream>:<unit>` -- why it was \
                     not taken",
                    plain(item)
                ),
            )),
        },
    }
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

/// The text of a code span at the start of `text`, and what follows it.
fn code(text: &str) -> Option<(&str, &str)> {
    let inner = text.strip_prefix('`')?;
    let end = inner.find('`')?;
    Some((&inner[..end], &inner[end + 1..]))
}

/// What the item `item` of the file list says when it is out of its form.
fn unlisted(item: &str) -> String {
    format!(
        "{:?} is no line of the file list: `<upstream>:<path>` -> `<file>`, or {OWN} -> `<file>`, \
         each with a remark after \" -- \" or none",
        plain(item)
    )
}

/// The text of the item `item`, its marker and its line breaks gone.
fn plain(item: &str) -> String {
    let said = item.split_whitespace().collect::<Vec<_>>().join(" ");
    said.strip_prefix("- ")
        .or_else(|| said.strip_prefix("* "))
        .map_or_else(|| said.clone(), str::to_owned)
}

/// An upstream's name and a path of it, written `<upstream>:<path>` at the
/// start of `said`, and what follows; `None` where `said` does not start so.
fn pair(said: &str) -> Option<((String, String), &str)> {
    let (pair, rest) = code(said)?;
    let (name, path) = pair.split_once(':')?;
    (!name.is_empty() && !path.is_empty() && !path.contains(' '))
        .then(|| ((name.to_owned(), path.to_owned()), rest))
}

/// One item of the list of what was not taken, its source `item`: the
/// upstream and the unit; `None` where it is out of its form or says no
/// reason.
fn untaken(item: &str) -> Option<(String, String)> {
    let said = plain(item);
    let (unit, rest) = pair(&said)?;
    rest.strip_prefix(" -- ")
        .is_some_and(|why| !why.trim().is_empty())
        .then_some(unit)
}

/// One item of the file list, its source `item`: the upstream and its
/// file's path, or `None` for atomos's own, and the crate's file; `None`
/// where it is out of its form.
fn listed(item: &str) -> Option<(Option<(String, String)>, String)> {
    let said = plain(item);
    let (upstream, rest) = if let Some(rest) = said.strip_prefix(OWN) {
        (None, rest)
    } else {
        let (upstream, rest) = pair(&said)?;
        (Some(upstream), rest)
    };
    let (file, remark) = code(rest.strip_prefix(" -> ")?)?;
    let remarked = remark.is_empty()
        || remark
            .strip_prefix(" -- ")
            .is_some_and(|remark| !remark.trim().is_empty());
    (!file.is_empty() && !file.contains(' ') && remarked).then(|| (upstream, file.to_owned()))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{COLUMNS, Listed, Untaken, template};

    /// A document of the template: its head, prose, and its file list.
    const WHOLE: &str = "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| rustix | crates.io | 1.1.6 | 1.1.7 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |\n\nProse, and a second table:\n\n| A |\n| --- |\n| b |\n\n## Files\n\n- `rustix:src/io/read_write.rs` -> `src/io.rs`\n- `rustix:src/fs/at.rs` -> `src/fs.rs` -- the at-calls alone,\n  of a remark that wraps\n- own -> `src/lib.rs`\n\n## Not taken\n\n- `rustix:src/mm/` -- nothing of atomos maps\n  memory through it\n- `rustix:src/pipe.rs` -- no pipe is made\n\n## Licence\n\n- not a line of the list\n";

    /// Verifies: REQ-CI-635.
    ///
    /// REQ-CI-635 (the ATTRIBUTION template, CONTRIBUTING §5d
    /// rule 47). Technique: partition, a whole document. Oracle:
    /// specification (the template).
    #[test]
    fn the_head_and_the_file_list_are_read_from_the_template() {
        let read = template(WHOLE);
        let head = read.head.expect("a head");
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
            read.files.expect("a list"),
            [
                Listed {
                    upstream: Some(("rustix".to_owned(), "src/io/read_write.rs".to_owned())),
                    file: "src/io.rs".to_owned(),
                    line: 15,
                },
                Listed {
                    upstream: Some(("rustix".to_owned(), "src/fs/at.rs".to_owned())),
                    file: "src/fs.rs".to_owned(),
                    line: 16,
                },
                Listed {
                    upstream: None,
                    file: "src/lib.rs".to_owned(),
                    line: 18,
                },
            ]
        );
        assert_eq!(
            read.not_taken,
            [
                Untaken {
                    upstream: "rustix".to_owned(),
                    unit: "src/mm/".to_owned(),
                    line: 22,
                },
                Untaken {
                    upstream: "rustix".to_owned(),
                    unit: "src/pipe.rs".to_owned(),
                    line: 24,
                },
            ]
        );
        assert_eq!((read.columns, read.malformed), (None, Vec::new()));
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
            "# A\n\n| {} |\n| --- | --- | --- | --- | --- |\n\n## Files\n",
            COLUMNS.join(" | ")
        ));
        assert_eq!(
            (empty.head, empty.files),
            (Some(Vec::new()), Some(Vec::new()))
        );
    }

    /// Verifies: REQ-CI-635. Technique: partition, each way a line can
    /// leave its form. Oracle: specification (the line's grammar).
    #[test]
    fn a_line_of_the_file_list_out_of_its_form_is_named_with_its_line() {
        for item in [
            "src/io.rs",
            "`rustix` -> `src/io.rs`",
            "`:src/io.rs` -> `src/io.rs`",
            "`rustix:src/io.rs` => `src/io.rs`",
            "`rustix:src/io.rs` -> src/io.rs",
            "`rustix:src/io.rs` -> `src/io.rs` and more",
            "`rustix:src/io.rs` -> `src/io.rs` -- ",
            "own `src/lib.rs`",
            "own -> ``",
            "`rustix:src/io.rs",
        ] {
            let read = template(&format!("# A\n\n## Files\n\n- {item}\n"));
            assert_eq!(
                (
                    read.files,
                    read.malformed
                        .iter()
                        .map(|(line, _)| *line)
                        .collect::<Vec<_>>()
                ),
                (Some(Vec::new()), vec![5]),
                "{item}"
            );
        }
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

    /// Verifies: REQ-CI-635. Technique: partition, each way a line of what
    /// was not taken can leave its form, a reason missing among them.
    /// Oracle: specification (the line's grammar).
    #[test]
    fn a_line_of_what_was_not_taken_out_of_its_form_is_named_with_its_line() {
        for item in [
            "src/mm/",
            "`rustix:src/mm/`",
            "`rustix:src/mm/` -- ",
            "`rustix:src/mm/` because",
            "`rustix` -- no map",
            "`:src/mm/` -- no map",
            "`rustix:src/m m/` -- no map",
        ] {
            let read = template(&format!("# A\n\n## Not taken\n\n- {item}\n\n## Files\n"));
            assert_eq!(
                (
                    read.not_taken,
                    read.malformed
                        .iter()
                        .map(|(line, why)| (
                            *line,
                            why.contains("is no line of what was not taken")
                        ))
                        .collect::<Vec<_>>()
                ),
                (Vec::new(), vec![(5, true)]),
                "{item}"
            );
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-635. Technique: property, any text. Oracle:
        /// invariant (the reader reads any document, and every line of the
        /// file list it gives names a file).
        #[test]
        fn any_text_is_read_and_each_line_listed_names_a_file(text in "\\PC{0,400}") {
            let read = template(&text);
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
            let read = template(&format!("## Files\n\n- `{name}:{path}` -> `{file}`\n- own -> `{file}`\n\n## Not taken\n\n- `{name}:{path}` -- {file}\n"));
            prop_assert_eq!(
                read.files.unwrap_or_default(),
                vec![
                    Listed { upstream: Some((name.clone(), path.clone())), file: file.clone(), line: 3 },
                    Listed { upstream: None, file, line: 4 },
                ]
            );
            prop_assert_eq!(read.not_taken, vec![Untaken { upstream: name, unit: path, line: 8 }]);
        }
    }
}
