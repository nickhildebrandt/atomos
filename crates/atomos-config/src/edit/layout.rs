// SPDX-License-Identifier: Apache-2.0

//! A document's layout, as the reader read it: each node with where its
//! text is, built from `atomos-yaml`'s events and their places, and the
//! file's own indentation and sequence style. What a line is, where an entry
//! begins and ends with the comments it owns, is read from the text around
//! those places.

use std::ops::Range;

use atomos_yaml::events::{Event, Notation, Style as Written};

use super::{Error, Kind, Path};

/// What every template statement or comment begins with, as the template
/// engine reads one anywhere in a file (`atomos_engine::variables::rendered`).
pub(super) const TEMPLATE_STATEMENTS: [&str; 2] = ["{%", "{#"];

/// What a template expression begins with, and what ends it: a value a
/// variable fills -- Jinja's today, and the `${name}` the configuration
/// keeps once Jinja leaves the YAML (Q-270, roadmap M3.1).
pub(super) const TEMPLATE_EXPRESSIONS: [(&str, &str); 2] = [("{{", "}}"), ("${", "}")];

/// A document's layout.
#[derive(Debug, Clone)]
pub(super) struct Layout {
    /// The root node; none for a document with nothing but comments.
    pub(super) root: Option<Node>,
    /// Where each comment begins, in order.
    pub(super) comments: Vec<usize>,
    /// Each block scalar's reach: from its indicator to where what it owns
    /// ends -- its last line of text, or the blank lines it keeps.
    pub(super) blocks: Vec<Range<usize>>,
}

impl Layout {
    /// Whether a block scalar begins before `at` and reaches over it.
    pub(super) fn reached_over(&self, at: usize) -> bool {
        self.blocks
            .iter()
            .any(|block| block.start < at && block.end > at)
    }
}

/// A node and where its text is.
#[derive(Debug, Clone)]
pub(super) struct Node {
    /// What it is.
    pub(super) shape: Shape,
    /// Where its text begins: a scalar's first byte, a block scalar's
    /// indicator, a flow collection's bracket, a block collection's first
    /// key or dash.
    pub(super) start: usize,
    /// Where its text ends: after a scalar, a block scalar's last line of
    /// text, a flow collection's bracket, a block collection's last value.
    pub(super) end: usize,
    /// Where what it owns ends: its end, but for a block scalar that keeps
    /// its final line breaks (`|+`), whose blank lines are its text.
    pub(super) tail: usize,
}

/// What a node is.
#[derive(Debug, Clone)]
pub(super) enum Shape {
    /// A single value.
    Scalar {
        /// Its text, after the parser's escapes.
        text: String,
        /// How it is written.
        style: Written,
    },
    /// A mapping.
    Mapping {
        /// Written `{...}`.
        flow: bool,
        /// Its entries, in order.
        entries: Vec<Entry>,
    },
    /// A list.
    Sequence {
        /// Written `[...]`.
        flow: bool,
        /// Its items, in order.
        items: Vec<Item>,
    },
}

/// An entry of a mapping.
#[derive(Debug, Clone)]
pub(super) struct Entry {
    /// Its key, a scalar.
    pub(super) key: Node,
    /// Its value.
    pub(super) value: Node,
}

/// An item of a list.
#[derive(Debug, Clone)]
pub(super) struct Item {
    /// Its dash, in a block list.
    pub(super) dash: Option<usize>,
    /// The item.
    pub(super) node: Node,
}

impl Node {
    /// What it is, as a caller asks.
    pub(super) fn kind(&self) -> Kind {
        match self.shape {
            Shape::Scalar { .. } => Kind::Scalar,
            Shape::Mapping { .. } => Kind::Mapping,
            Shape::Sequence { .. } => Kind::Sequence,
        }
    }

    /// Its text, where it is a scalar.
    pub(super) fn text(&self) -> Option<&str> {
        match &self.shape {
            Shape::Scalar { text, .. } => Some(text),
            Shape::Mapping { .. } | Shape::Sequence { .. } => None,
        }
    }

    /// Whether it is a null: nothing written, `~`, or `null`.
    pub(super) fn is_null(&self) -> bool {
        matches!(&self.shape, Shape::Scalar { text, style: Written::Plain }
            if super::meaning::is_null(text))
    }

    /// Whether it is a flow collection.
    pub(super) fn is_flow(&self) -> bool {
        matches!(
            self.shape,
            Shape::Mapping { flow: true, .. } | Shape::Sequence { flow: true, .. }
        )
    }

    /// Whether it is a block scalar, `|`.
    pub(super) fn is_block_scalar(&self) -> bool {
        matches!(
            self.shape,
            Shape::Scalar {
                style: Written::Literal,
                ..
            }
        )
    }
}

/// The file's own way of writing a block, which new text follows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Style {
    /// How much deeper a nested mapping's keys stand than their parent's.
    pub(super) step: usize,
    /// How much deeper a list's dashes stand than the key it is the value
    /// of: the step, or none where the file writes `- ` under its key.
    pub(super) dashes: usize,
}

/// The reference's: two spaces, and a list's dashes under its key two deeper.
const REFERENCE: Style = Style { step: 2, dashes: 2 };

impl Style {
    /// The style of `text`, laid out as `layout`: the first nested mapping's
    /// step and the first list's dashes, the reference's where it has none.
    pub(super) fn of(text: &str, layout: &Layout) -> Self {
        let mut style = Self {
            step: 0,
            dashes: usize::MAX,
        };
        if let Some(root) = &layout.root {
            style.find(text, root);
        }
        Self {
            step: if style.step == 0 {
                REFERENCE.step
            } else {
                style.step
            },
            dashes: if style.dashes == usize::MAX {
                REFERENCE.dashes
            } else {
                style.dashes
            },
        }
    }

    /// The first step and dashes under `node`.
    fn find(&mut self, text: &str, node: &Node) {
        match &node.shape {
            Shape::Scalar { .. } => {}
            Shape::Mapping { flow, entries } => {
                for entry in entries {
                    if !*flow {
                        let key_column = column(text, entry.key.start);
                        match &entry.value.shape {
                            Shape::Mapping {
                                flow: false,
                                entries: inner,
                            } if self.step == 0 => {
                                // Deeper than its key, as a block mapping
                                // under a key always is.
                                self.step = column_of_first(text, inner).saturating_sub(key_column);
                            }
                            Shape::Sequence { flow: false, items } if self.dashes == usize::MAX => {
                                // A block list's first item has its dash.
                                self.dashes = items
                                    .first()
                                    .and_then(|item| item.dash)
                                    .map_or(usize::MAX, |dash| {
                                        column(text, dash).saturating_sub(key_column)
                                    });
                            }
                            _ => {}
                        }
                    }
                    self.find(text, &entry.value);
                }
            }
            Shape::Sequence { items, .. } => {
                for item in items {
                    self.find(text, &item.node);
                }
            }
        }
    }
}

/// The column of the first key of `entries`.
fn column_of_first(text: &str, entries: &[Entry]) -> usize {
    entries
        .first()
        .map_or(0, |entry| column(text, entry.key.start))
}

/// The paths of `node`, at `path`, and every node under it, onto `paths`.
pub(super) fn paths(node: &Node, path: &mut Path, paths: &mut Vec<Path>) {
    paths.push(path.clone());
    match &node.shape {
        Shape::Scalar { .. } => {}
        Shape::Mapping { entries, .. } => {
            for entry in entries {
                path.segments.push(super::Segment::Key(
                    entry.key.text().unwrap_or_default().to_owned(),
                ));
                self::paths(&entry.value, path, paths);
                path.segments.pop();
            }
        }
        Shape::Sequence { items, .. } => {
            for (index, item) in items.iter().enumerate() {
                path.segments.push(super::Segment::Index(index));
                self::paths(&item.node, path, paths);
                path.segments.pop();
            }
        }
    }
}

/// `text` read: its layout, every comment's place, and every place a
/// template expression may stand checked.
pub(super) fn read(text: &str) -> Result<Layout, Error> {
    if let Some(at) = TEMPLATE_STATEMENTS
        .iter()
        .filter_map(|opening| text.find(opening))
        .min()
    {
        return Err(Error::Template {
            line: line(text, at),
        });
    }
    let mut events = Vec::new();
    let mut comments = Vec::new();
    for (event, span) in atomos_yaml::events::read(text).map_err(|error| syntax(text, &error))? {
        match event {
            Event::Comment(_) => comments.push(span.start),
            other => events.push((other, span.range())),
        }
    }
    let mut builder = Builder {
        text,
        events,
        at: 0,
        last: 0,
        blocks: Vec::new(),
    };
    let root = if builder.events.is_empty() {
        None
    } else {
        Some(builder.node()?)
    };
    Ok(Layout {
        root,
        comments,
        blocks: builder.blocks,
    })
}

/// What the reader said, where -- but for two braces opened together,
/// which the reader refuses as a table for a key at the one or the other:
/// a template expression written outside a value, `{{ x }}`, which the
/// template engine would read as structure. Nowhere else does `{{` stand
/// outside a scalar and a comment.
fn syntax(text: &str, error: &atomos_yaml::Error) -> Error {
    let at = error.location().offset();
    if text[at..].starts_with("{{") || text[at..].starts_with('{') && text[..at].ends_with('{') {
        return Error::Template {
            line: line(text, at),
        };
    }
    Error::Syntax {
        line: usize::try_from(error.location().line()).unwrap_or(usize::MAX),
        column: usize::try_from(error.location().column()).unwrap_or(usize::MAX),
        why: error.kind().to_string(),
    }
}

/// What YAML reads as white space between the tokens of a text, and as a
/// blank line: a space, a tab and the line feed -- no other character
/// Unicode counts as white space, which the reader takes for text: a line
/// that begins with a no-break space and a `#` holds a key, not a comment.
pub(super) const BLANK: [char; 3] = [' ', '\t', '\n'];

/// The builder of a layout from the reader's events.
struct Builder<'t> {
    /// The text.
    text: &'t str,
    /// The events, but for comments.
    events: Vec<(Event<'t>, Range<usize>)>,
    /// The next event.
    at: usize,
    /// Where the last token read ends: what lies between it and the next is
    /// white space, comments, and the indicators `:` and `-`.
    last: usize,
    /// Each block scalar's reach.
    blocks: Vec<Range<usize>>,
}

impl Builder<'_> {
    /// Refused at `at` as `what`.
    fn unsupported(&self, at: usize, what: &'static str) -> Error {
        Error::Unsupported {
            line: line(self.text, at),
            what,
        }
    }

    /// The next node, its events read.
    fn node(&mut self) -> Result<Node, Error> {
        let (event, range) = &self.events[self.at];
        let range = range.clone();
        self.at += 1;
        match event {
            Event::Scalar { text, style } => {
                let (text, style) = (text.to_string(), *style);
                // A block scalar's lines of white space at its end are its
                // text, but the line they end is not where an edit can tell
                // it ends.
                // So are the lines of one of no text, which decide how deep
                // the text an edit brings under it must stand.
                let white = |line: &str| !line.is_empty() && line.trim_matches(BLANK).is_empty();
                if style == Written::Literal {
                    if text
                        .trim_end_matches('\n')
                        .rsplit('\n')
                        .next()
                        .is_some_and(white)
                    {
                        return Err(self.unsupported(
                            range.start,
                            "a block scalar whose last line is white space",
                        ));
                    }
                    // Its lines: after its indicator's, up to the end of
                    // the reader's range and the break that ends it.
                    let lines = (line_end(self.text, range.start) + 1).min(range.end);
                    let reach = (range.end + 1).min(self.text.len());
                    if text.trim_matches(BLANK).is_empty()
                        && self.text[lines..reach]
                            .trim_end_matches(' ')
                            .split('\n')
                            .any(white)
                    {
                        return Err(self.unsupported(
                            range.start,
                            "a block scalar of nothing but white space",
                        ));
                    }
                }
                Ok(self.scalar(text, style, range))
            }
            Event::MappingStart(notation) => {
                let flow = *notation == Notation::Flow;
                self.mapping(flow, range)
            }
            // A sequence: the reader ends every collection it starts, so
            // that no end comes where a node does.
            _ => {
                let flow = matches!(event, Event::SequenceStart(Notation::Flow));
                self.sequence(flow, range)
            }
        }
    }

    /// A scalar of `text`, written in `style`, whose reader's range is
    /// `range`.
    fn scalar(&mut self, text: String, style: Written, range: Range<usize>) -> Node {
        let source = self.text;
        let (start, end, tail) = if style == Written::Literal {
            // The reader's range runs from its indicator to the end of its
            // last line -- of text, or of the blank lines a `|+` keeps. The
            // node ends with its last line of text; what it owns, for one
            // that keeps its line breaks, with the break of its last line.
            let header = range.start;
            let header_end = header
                + 1
                + source[header + 1..]
                    .bytes()
                    .take_while(|byte| b"+-123456789".contains(byte))
                    .count();
            let last = source[..range.end].trim_end_matches(BLANK).len();
            let end = if last > line_end(source, header) {
                line_end(source, last)
            } else {
                last.max(header_end)
            };
            let keeps = source[header..header_end].contains('+');
            let tail = if keeps {
                range.end + usize::from(source[range.end..].starts_with('\n'))
            } else {
                end
            };
            self.blocks.push(header..tail);
            (header, end, tail)
        } else {
            (range.start, range.end, range.end)
        };
        self.last = end.max(self.last);
        Node {
            shape: Shape::Scalar { text, style },
            start,
            end,
            tail,
        }
    }

    /// A mapping whose start's range is `opening`, its entries read up to
    /// its end.
    fn mapping(&mut self, flow: bool, opening: Range<usize>) -> Result<Node, Error> {
        if flow {
            self.last = opening.end;
        }
        let mut entries: Vec<Entry> = Vec::new();
        loop {
            if let (Event::MappingEnd, close) = &self.events[self.at] {
                let close = close.clone();
                self.at += 1;
                let first = entries.first().map(|entry| entry.key.start);
                let last = entries
                    .last()
                    .map(|entry| (entry.value.end, entry.value.tail));
                return self.collection(
                    Shape::Mapping { flow, entries },
                    flow.then_some((opening.start, close.end)),
                    (first, last),
                );
            }
            // The reader reads a key as a scalar on its line, written once
            // in its mapping.
            let key = self.node()?;
            if key.is_null() {
                return Err(self.unsupported(key.start, "a key that is a null"));
            }
            let value = self.node()?;
            entries.push(Entry { key, value });
        }
    }

    /// A list whose start's range is `opening`, its items read up to its end.
    fn sequence(&mut self, flow: bool, opening: Range<usize>) -> Result<Node, Error> {
        if flow {
            self.last = opening.end;
        }
        let mut items: Vec<Item> = Vec::new();
        loop {
            if let (Event::SequenceEnd, close) = &self.events[self.at] {
                let close = close.clone();
                self.at += 1;
                let first = items.first().and_then(|item| item.dash);
                let last = items.last().map(|item| (item.node.end, item.node.tail));
                return self.collection(
                    Shape::Sequence { flow, items },
                    flow.then_some((opening.start, close.end)),
                    (first, last),
                );
            }
            let before = self.last;
            let node = self.node()?;
            let dash = (!flow).then(|| dash(self.text, before, node.start));
            items.push(Item { dash, node });
        }
    }

    /// A collection of `shape`, between `brackets` where it is a flow one,
    /// and otherwise from where its first child begins -- a block list's at
    /// its dash -- to where its last ends, and its tail.
    #[expect(
        clippy::disallowed_methods,
        reason = "a place in a file's text: no field of the schema"
    )]
    fn collection(
        &mut self,
        shape: Shape,
        brackets: Option<(usize, usize)>,
        (first, last): (Option<usize>, Option<(usize, usize)>),
    ) -> Result<Node, Error> {
        if let Some((start, end)) = brackets {
            // A tab that indents a line of a flow collection is read only
            // where a child stands before it on its line; a comma that
            // begins a line belongs to the child on a line before it.
            for line in self.text[start..end].split('\n').skip(1) {
                let indented = line.trim_start_matches(' ');
                if indented.starts_with('\t') {
                    return Err(
                        self.unsupported(start, "a tab that indents a line of a flow collection")
                    );
                }
                if indented.starts_with(',') {
                    return Err(
                        self.unsupported(start, "a flow collection's comma that begins a line")
                    );
                }
            }
            self.last = end;
            return Ok(Node {
                shape,
                start,
                end,
                tail: end,
            });
        }
        // A block collection has an entry or an item: the reader reads
        // nothing else as one.
        let (end, tail) = last.unwrap_or((self.last, self.last));
        Ok(Node {
            start: first.unwrap_or(end),
            shape,
            end,
            tail,
        })
    }
}

/// Where the dash of the block list item whose text begins at `start` is:
/// the last `-` outside a comment between `from`, where the token before it
/// ends, and there.
#[expect(
    clippy::disallowed_methods,
    reason = "a place in a file's text: no field of the schema"
)]
fn dash(text: &str, from: usize, start: usize) -> usize {
    last_outside_comments(text, from, start, |character| character == '-').unwrap_or(start)
}

/// The last character of `text[from..to]` that is `wanted`, outside a
/// comment.
fn last_outside_comments(
    text: &str,
    from: usize,
    to: usize,
    wanted: impl Fn(char) -> bool,
) -> Option<usize> {
    let mut found = None;
    let mut comment = false;
    let from = from.min(to);
    for (offset, character) in text[from..to].char_indices() {
        match character {
            '\n' => comment = false,
            '#' => comment = true,
            _ if !comment && wanted(character) => found = Some(from + offset),
            _ => {}
        }
    }
    found
}

/// `text` with the white space after `at` emptied from its line and from
/// every line of nothing else after it, among the comment lines up to the
/// first with text.
pub(super) fn blanked(text: &str, at: usize) -> String {
    let mut blanked = String::with_capacity(text.len());
    blanked.push_str(&text[..at]);
    let mut from = at;
    while from < text.len() {
        let end = line_end(text, from);
        let line = text[from..end].trim_matches(BLANK);
        if line.starts_with('#') {
            blanked.push_str(&text[from..end]);
        } else if !line.is_empty() {
            break;
        }
        blanked.push_str(&text[end..(end + 1).min(text.len())]);
        from = end + 1;
    }
    blanked.push_str(text.get(from..).unwrap_or_default());
    blanked
}

/// The one-based line of the byte `at` of `text`.
#[expect(
    clippy::disallowed_methods,
    reason = "a place in a file's text: no field of the schema"
)]
pub(super) fn line(text: &str, at: usize) -> usize {
    text.get(..at).unwrap_or(text).matches('\n').count() + 1
}

/// Where the line holding `at` begins.
pub(super) fn line_start(text: &str, at: usize) -> usize {
    text[..at].rfind('\n').map_or(0, |found| found + 1)
}

/// Where the line holding `at` ends: its line break, or the text's end.
pub(super) fn line_end(text: &str, at: usize) -> usize {
    text[at..].find('\n').map_or(text.len(), |found| at + found)
}

/// The column of `at`, in bytes from its line's start.
pub(super) fn column(text: &str, at: usize) -> usize {
    at - line_start(text, at)
}

#[cfg(test)]
mod tests {
    use super::{Shape, Style, blanked, read};
    use crate::edit::Error;

    #[test]
    fn a_block_scalar_runs_from_its_indicator_to_its_last_line_of_text() {
        let text = "a: |  # said\n  one\n  two\n\n# after\nb: |+\n  kept\n\nc: 1\n";
        let layout = read(text).expect("read");
        let Some(Shape::Mapping { entries, .. }) = layout.root.map(|root| root.shape) else {
            panic!("a mapping");
        };
        let literal = &entries[0].value;
        assert_eq!(&text[literal.start..literal.end], "|  # said\n  one\n  two");
        assert_eq!(literal.tail, literal.end);
        let kept = &entries[1].value;
        assert_eq!(&text[kept.start..kept.end], "|+\n  kept");
        assert_eq!(&text[kept.start..kept.tail], "|+\n  kept\n\n");
    }

    #[test]
    fn nothing_written_stands_after_the_colon_or_the_dash() {
        let text = "a:\nb: # empty\nc:\n  -\n  - x\n";
        let layout = read(text).expect("read");
        let Some(Shape::Mapping { entries, .. }) = layout.root.map(|root| root.shape) else {
            panic!("a mapping");
        };
        assert_eq!(entries[0].value.start, 2);
        assert_eq!(entries[1].value.start, 5);
        let Shape::Sequence { items, .. } = &entries[2].value.shape else {
            panic!("a list");
        };
        assert_eq!(items[0].node.start, 20);
        assert_eq!(items[0].dash, Some(19));
        assert_eq!(items[1].dash, Some(23));
    }

    #[test]
    fn a_character_of_several_bytes_moves_every_place_after_it() {
        let text = "name: Gr\u{fc}\u{df}e\nnext: [\u{e4}, b]\n";
        let layout = read(text).expect("read");
        let Some(Shape::Mapping { entries, .. }) = layout.root.map(|root| root.shape) else {
            panic!("a mapping");
        };
        assert_eq!(
            &text[entries[0].value.start..entries[0].value.end],
            "Gr\u{fc}\u{df}e"
        );
        assert_eq!(
            &text[entries[1].value.start..entries[1].value.end],
            "[\u{e4}, b]"
        );
    }

    /// Every text of `cases` refused as said beside it, every one that is
    /// not listed.
    fn refused_as_said(cases: &[(&str, &str)]) {
        let wrong: Vec<String> = cases
            .iter()
            .filter_map(|(text, said)| {
                let refused =
                    read(text).map_or_else(|error| atomos_error::said(&error), |_| "read".into());
                (refused != *said).then(|| format!("{text:?}: {refused}"))
            })
            .collect();
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn what_the_reader_refuses_is_refused_at_its_place_in_its_words() {
        // The reader's own words, each kind of refusal tested in full in
        // atomos-yaml; here, that they come through placed and whole.
        refused_as_said(&[
            (
                "a: 1\r\n",
                "line 1, column 5: a carriage return: atomos reads lines that end with a line \
                 feed alone, as Unix writes them -- save the file with Unix line endings",
            ),
            (
                "a: 1\n---\nb: 2\n",
                "line 2, column 1: a document marker (`---` or `...`): a file is one document, \
                 with nothing before or after it",
            ),
            (
                "a: &x 1\n",
                "line 1, column 4: an anchor (`&`): atomos's YAML has no anchors and aliases -- \
                 write the value where it is used",
            ),
            (
                "{[a]: 1}\n",
                "line 1, column 2: a list or a table as a key: a key is one word or one quoted \
                 text",
            ),
            (
                "a: 1\na: 2\n",
                "line 2, column 1: the key `a` is written twice in one table, first on line 1",
            ),
            ("a: [\n", "line 1, column 4: a `[` that is never closed"),
            (
                "a: [b,\n\tc]\n",
                "line 2, column 2: a line inside brackets indented no deeper than the key or \
                 the dash the brackets belong to: indent it deeper, with spaces",
            ),
            (
                "\tname: x\n",
                "line 1, column 1: a tab where YAML counts the indentation: indent with spaces",
            ),
        ]);
    }

    #[test]
    fn a_template_s_syntax_outside_a_value_is_refused_at_its_line() {
        let refused = |text: &str| read(text).expect_err("refused").to_string();
        let template = "line 2: a template's syntax outside a value";
        assert!(refused("a: 1\n{% if x %}\n").starts_with(template));
        assert!(refused("a: 1\n# {# x #}\n").starts_with(template));
        assert!(refused("a: 1\nb: {{ x }}\n").starts_with(template));
        assert!(refused("a: 1\nb: [1, {{ x }}]\n").starts_with(template));
        assert!(refused("a: 1\n{{ x }}: 1\n").starts_with(template));
        let Err(Error::Template { line }) = read("a: [\n{% for %}\n") else {
            panic!("a template refused before the syntax");
        };
        assert_eq!(line, 2);
    }

    #[test]
    fn a_layout_the_editor_cannot_place_in_is_refused_at_its_line() {
        refused_as_said(&[
            (
                "a: [b,\n \tc]\n",
                "line 1: a tab that indents a line of a flow collection, which the editor does \
                 not edit",
            ),
            (
                "a: |+\n  x\n     \nb: 1\n",
                "line 1: a block scalar whose last line is white space, which the editor does \
                 not edit",
            ),
            (
                "a: |+\n     \nb: 1\n",
                "line 1: a block scalar of nothing but white space, which the editor does not \
                 edit",
            ),
            (
                "a: [\n  b\n  , c]\n",
                "line 1: a flow collection's comma that begins a line, which the editor does not \
                 edit",
            ),
            (
                "~: 1\n",
                "line 1: a key that is a null, which the editor does not edit",
            ),
        ]);
        // A colon with nothing after it is a key's own; a quoted key's may
        // have its value right after it, as JSON writes one.
        for text in ["a: {b: , c: 1}\n", "a: {b: }\n", "a: {\"b\":1}\n"] {
            assert!(read(text).is_ok(), "{text}");
        }
    }

    #[test]
    fn white_space_after_a_place_is_blanked_up_to_the_next_line_of_text() {
        assert_eq!(blanked("a\n  \n\t\nb\n  \n", 2), "a\n\n\nb\n  \n");
        assert_eq!(blanked("a  \n", 1), "a\n");
        assert_eq!(blanked("a\n  \n  # c\n\t\nb\n", 2), "a\n\n  # c\n\nb\n");
        assert_eq!(blanked("a\n  ", 2), "a\n");
        assert_eq!(blanked("a\n", 2), "a\n");
    }

    #[test]
    fn a_template_expression_in_a_value_or_a_comment_is_read() {
        read("a: \"{{ x }}\"\n# {{ y }}\nb: |\n  {{ z }}\n").expect("read");
        read("").expect("an empty file");
        assert!(read("# nothing but this\n").expect("read").root.is_none());
    }

    #[test]
    fn the_style_is_the_file_s_own_and_the_reference_s_where_it_says_none() {
        let style = |text: &str| Style::of(text, &read(text).expect("read"));
        assert_eq!(style("a: 1\n"), Style { step: 2, dashes: 2 });
        assert_eq!(
            style("a:\n    b: 1\nc:\n- x\n"),
            Style { step: 4, dashes: 0 }
        );
        assert_eq!(
            style("l:\n  - a:\n       b: 1\n"),
            Style { step: 3, dashes: 2 }
        );
        // A flow collection says nothing of a block's indentation.
        assert_eq!(
            style("f: {a: {b: 1}}\ns: [x]\n"),
            Style { step: 2, dashes: 2 }
        );
    }
}
