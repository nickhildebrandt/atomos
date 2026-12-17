// SPDX-License-Identifier: Apache-2.0

//! A document's layout, as the parser read it: each node with where its
//! text is, built from `granit-parser`'s events and their places, and the
//! file's own indentation and sequence style. What a line is, where an entry
//! begins and ends with the comments it owns, is read from the text around
//! those places.

use std::collections::BTreeSet;
use std::ops::Range;

use granit_parser::{Event, Parser, ScalarStyle, ScanError, Span, StructureStyle};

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
        style: ScalarStyle,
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
        matches!(&self.shape, Shape::Scalar { text, style: ScalarStyle::Plain }
            if super::meaning::is_null(text))
    }

    /// Whether it is a flow collection.
    pub(super) fn is_flow(&self) -> bool {
        matches!(
            self.shape,
            Shape::Mapping { flow: true, .. } | Shape::Sequence { flow: true, .. }
        )
    }

    /// Whether it is a block scalar, `|` or `>`.
    pub(super) fn is_block_scalar(&self) -> bool {
        matches!(
            self.shape,
            Shape::Scalar {
                style: ScalarStyle::Literal | ScalarStyle::Folded,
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
    if let Some(at) = text.find('\r') {
        return Err(Error::Unsupported {
            line: line(text, at),
            what: "a carriage return",
        });
    }
    if let Some(at) = TEMPLATE_STATEMENTS
        .iter()
        .filter_map(|opening| text.find(opening))
        .min()
    {
        return Err(Error::Template {
            line: line(text, at),
        });
    }
    let offsets = Offsets::of(text);
    let mut parser = Parser::new_from_str(text);
    let mut events = Vec::new();
    let mut comments = Vec::new();
    while let Some(next) = parser.next_event() {
        let (event, span) = next.map_err(|error| syntax(&error))?;
        let range = offsets.range(span);
        match event {
            Event::Comment(..) => comments.push(range.start),
            Event::StreamStart | Event::StreamEnd | Event::DocumentEnd => {}
            // Refused as it is read: its anchor, refused where the node is
            // built, comes before it.
            Event::Alias(..) => {
                return Err(Error::Unsupported {
                    line: line(text, range.start),
                    what: "an alias",
                });
            }
            other => events.push((other, range)),
        }
    }
    let mut builder = Builder {
        text,
        events,
        at: 0,
        last: 0,
        blocks: Vec::new(),
    };
    let root = builder.document()?;
    Ok(Layout {
        root,
        comments,
        blocks: builder.blocks,
    })
}

/// What the parser said, where.
fn syntax(error: &ScanError) -> Error {
    Error::Syntax {
        line: error.marker().line(),
        column: error.marker().col() + 1,
        why: error.info(),
    }
}

/// The byte offsets of a text's characters, which the parser counts in.
struct Offsets {
    /// Each character's byte offset and the text's length after them; none
    /// where every character is one byte.
    table: Option<Vec<usize>>,
}

impl Offsets {
    /// The offsets of `text`.
    fn of(text: &str) -> Self {
        Self {
            table: (!text.is_ascii()).then(|| {
                text.char_indices()
                    .map(|(at, _)| at)
                    .chain(std::iter::once(text.len()))
                    .collect()
            }),
        }
    }

    /// The bytes `span` covers.
    fn range(&self, span: Span) -> Range<usize> {
        self.byte(span.start.index())..self.byte(span.end.index())
    }

    /// The byte offset of the character at `index`.
    fn byte(&self, index: usize) -> usize {
        match &self.table {
            None => index,
            Some(table) => table[index.min(table.len() - 1)],
        }
    }
}

/// The builder of a layout from the parser's events.
struct Builder<'t> {
    /// The text.
    text: &'t str,
    /// The events, but for comments and the stream's.
    events: Vec<(Event<'t>, Range<usize>)>,
    /// The next event.
    at: usize,
    /// Where the last token read ends: what lies between it and the next is
    /// white space, comments, and the indicators `:`, `-`, `|` and `>`.
    last: usize,
    /// Each block scalar's reach.
    blocks: Vec<Range<usize>>,
}

impl Builder<'_> {
    /// The document's root, after refusing a second document.
    fn document(&mut self) -> Result<Option<Node>, Error> {
        let mut root = None;
        let mut documents = 0;
        while let Some((event, range)) = self.events.get(self.at) {
            if let Event::DocumentStart(explicit, ..) = event {
                documents += 1;
                if documents > 1 {
                    return Err(self.unsupported(range.start, "several documents"));
                }
                // After `---`; an implicit start's range is its first node's,
                // which a block scalar's indicator stands before.
                if *explicit {
                    self.last = range.end;
                }
                self.at += 1;
                continue;
            }
            root = Some(self.node()?);
        }
        Ok(root)
    }

    /// Whether a tab stands before `at` -- a block's key or dash -- on its
    /// line: YAML reads none as indentation, and the editor would count it
    /// as a column.
    fn tabbed(&self, at: usize) -> bool {
        self.text[line_start(self.text, at)..at].contains('\t')
    }

    /// Refused where `node`, a child of a flow collection, is a plain
    /// scalar over several lines: where its lines end, and what is its own
    /// beside them, changes with what an edit writes around it.
    fn on_one_line(&self, node: &Node) -> Result<(), Error> {
        let plain = matches!(
            node.shape,
            Shape::Scalar {
                style: ScalarStyle::Plain,
                ..
            }
        );
        if plain && self.text[node.start..node.end].contains('\n') {
            return Err(self.unsupported(
                node.start,
                "a plain value over several lines in a flow collection",
            ));
        }
        Ok(())
    }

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
            Event::Scalar(value, style, anchor, tag) => {
                if *anchor != 0 {
                    return Err(self.unsupported(range.start, "an anchor"));
                }
                if tag.is_some() {
                    return Err(self.unsupported(range.start, "a tag"));
                }
                let (text, style) = (value.to_string(), *style);
                // A block scalar's lines of white space at its end are its
                // text, but the line they end is not where an edit can tell
                // it ends.
                // So are the lines of one of no text, which decide how deep
                // the text an edit brings under it must stand.
                let white = |line: &str| !line.is_empty() && line.trim().is_empty();
                if matches!(style, ScalarStyle::Literal | ScalarStyle::Folded) {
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
                    // Its lines: after its indicator's, up to where the
                    // parser's range ends, but for the next line's
                    // indentation.
                    let header = indicator(self.text, self.last, range.start);
                    let lines = (line_end(self.text, header) + 1).min(range.end);
                    if text.trim().is_empty()
                        && self.text[lines..range.end]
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
            Event::MappingStart(_, anchor, tag) | Event::SequenceStart(_, anchor, tag)
                if *anchor != 0 || tag.is_some() =>
            {
                let what = if *anchor == 0 { "a tag" } else { "an anchor" };
                Err(self.unsupported(range.start, what))
            }
            Event::MappingStart(style, ..) => {
                let flow = *style == StructureStyle::Flow;
                self.mapping(flow, range)
            }
            // A sequence: an alias was refused as it was read, the parser
            // ends every collection it starts, and starts no document
            // inside a node.
            _ => {
                let flow = matches!(event, Event::SequenceStart(StructureStyle::Flow, ..));
                self.sequence(flow, range)
            }
        }
    }

    /// A scalar of `text`, written in `style`, whose parser's range is
    /// `range`.
    fn scalar(&mut self, text: String, style: ScalarStyle, range: Range<usize>) -> Node {
        let source = self.text;
        let (start, end, tail) = match style {
            ScalarStyle::Literal | ScalarStyle::Folded => {
                // The parser's range begins at the text's first line and
                // runs past its last line break, over the blank lines after
                // it: the node begins at its indicator, and ends with its
                // last line of text -- or, keeping its line breaks, where
                // the parser's range does.
                let header = indicator(source, self.last, range.start);
                let header_end = header
                    + source[header..]
                        .find(|character: char| !"|>+-0123456789".contains(character))
                        .unwrap_or(source.len() - header);
                // Its last line of text ends with what stands on it -- a
                // literal's trailing spaces are its text too.
                let last = source[..range.end].trim_end().len();
                let trimmed = if last > line_end(source, header) {
                    line_end(source, last)
                } else {
                    last.max(header_end)
                };
                // Its range runs on over the next line's indentation.
                let kept = source[..range.end].trim_end_matches(' ').len().max(trimmed);
                let keeps = source[header..header_end].contains('+');
                let tail = if keeps { kept } else { trimmed };
                self.blocks.push(header..tail);
                (header, trimmed, tail)
            }
            ScalarStyle::Plain if range.is_empty() => {
                // Nothing written: the parser places it at the colon of its
                // entry, or after the dash of its item. It stands after the
                // colon.
                let at = if source[range.start..].starts_with(':') {
                    range.start + 1
                } else {
                    range.start
                };
                (at, at, at)
            }
            _ => (range.start, range.end, range.end),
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
            // A mapping of one entry written in a flow list without its
            // braces, `[a: 1]`, has no brackets to keep an empty one in.
            if !self.text[opening.start..].starts_with('{') {
                return Err(
                    self.unsupported(opening.start, "a flow list's entry without its braces")
                );
            }
            // Two flow mappings opened together, the outer's first key the
            // inner: a template expression written outside a value, which
            // the template engine would read as structure. Nowhere else does
            // `{{` stand outside a scalar and a comment.
            if self.text[..opening.start].ends_with('{') {
                return Err(Error::Template {
                    line: line(self.text, opening.start),
                });
            }
            self.last = opening.end;
        }
        let mut entries: Vec<Entry> = Vec::new();
        // The keys read so far: a key written twice is found in a look of
        // logarithmic cost, so that a mapping of many entries reads in time
        // all but linear in them -- in an order of their own, never the
        // process's random one, so that a fuzz target's run repeats.
        let mut keys: BTreeSet<String> = BTreeSet::new();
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
            let before = self.last;
            let key = self.node()?;
            // An explicit key, `? key`, whose value may stand on a line of
            // its own after `: ` -- or be missing, a null with no colon to
            // write one after.
            if last_outside_comments(self.text, before, key.start, |character| character == '?')
                .is_some()
            {
                return Err(self.unsupported(key.start, "an explicit key, written `? `"));
            }
            if !flow && self.tabbed(key.start) {
                return Err(self.unsupported(key.start, "a tab that indents a line of a block"));
            }
            let Some(word) = key.text() else {
                return Err(self.unsupported(key.start, "a key that is not a single value"));
            };
            let plain = matches!(
                key.shape,
                Shape::Scalar {
                    style: ScalarStyle::Plain,
                    ..
                }
            );
            if plain && word == "<<" {
                return Err(self.unsupported(key.start, "a merge key"));
            }
            if plain && super::meaning::is_null(word) {
                return Err(self.unsupported(key.start, "a key that is a null"));
            }
            // A key is read on its line (YAML 1.2, 7.4.2): one over several
            // lines is read only in a flow mapping, and the parser's reading
            // there changes with what an edit writes around it.
            if self.text[key.start..key.end].contains('\n') {
                return Err(self.unsupported(key.start, "a key over several lines"));
            }
            if !keys.insert(word.to_owned()) {
                return Err(Error::Duplicate {
                    line: line(self.text, key.start),
                    key: word.to_owned(),
                });
            }
            let mut value = self.node()?;
            // A key of a flow mapping with no colon after it, `{a, b: 1}`,
            // has a null the parser places at what follows it -- on a later
            // line, perhaps. It stands right after its key, where a value is
            // written with its colon.
            if flow
                && last_outside_comments(self.text, key.end, value.start, |character| {
                    character == ':'
                })
                .is_none()
            {
                (value.start, value.end, value.tail) = (key.end, key.end, key.end);
            }
            if flow {
                self.on_one_line(&value)?;
            }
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
            let mut node = self.node()?;
            if flow {
                self.on_one_line(&node)?;
            }
            let dash = (!flow).then(|| dash(self.text, before, node.start));
            if let Some(at) = dash
                && self.tabbed(at)
            {
                return Err(self.unsupported(at, "a tab that indents a line of a block"));
            }
            // Nothing written after a dash -- a comment, perhaps -- stands
            // right after the dash, wherever the parser places it.
            if let Some(at) = dash
                && node.start == node.end
                && node.is_null()
            {
                (node.start, node.end, node.tail) = (at + 1, at + 1, at + 1);
                self.last = self.last.max(at + 1);
            }
            items.push(Item { dash, node });
        }
    }

    /// A collection of `shape`, between `brackets` where it is a flow one,
    /// and otherwise from where its first child begins -- a block list's at
    /// its dash -- to where its last ends, and its tail.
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
        // A block collection has an entry or an item: the parser reads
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

/// Where the indicator of the block scalar whose text begins at `text_start`
/// is: the last `|` or `>` outside a comment between `from`, where the token
/// before it ends, and there.
fn indicator(text: &str, from: usize, text_start: usize) -> usize {
    last_outside_comments(text, from, text_start, |character| {
        character == '|' || character == '>'
    })
    .unwrap_or(text_start)
}

/// Where the dash of the block list item whose text begins at `start` is:
/// the last `-` outside a comment between `from`, where the token before it
/// ends, and there.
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
        let line = text[from..end].trim();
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

    #[test]
    fn what_the_editor_does_not_edit_is_refused_at_its_line() {
        let refused = |text: &str| read(text).expect_err("refused").to_string();
        assert_eq!(
            refused("a: 1\r\n"),
            "line 1: a carriage return, which the editor does not edit"
        );
        assert_eq!(
            refused("a: 1\n---\nb: 2\n"),
            "line 2: several documents, which the editor does not edit"
        );
        assert_eq!(
            refused("a: &x 1\n"),
            "line 1: an anchor, which the editor does not edit"
        );
        assert_eq!(
            refused("a: !!str 1\n"),
            "line 1: a tag, which the editor does not edit"
        );
        assert_eq!(
            refused("a: &x [1]\n"),
            "line 1: an anchor, which the editor does not edit"
        );
        assert_eq!(
            refused("a: !!seq [1]\n"),
            "line 1: a tag, which the editor does not edit"
        );
        assert_eq!(
            refused("a: &x 1\nb: *x\n"),
            "line 2: an alias, which the editor does not edit"
        );
        assert_eq!(
            refused("? [a]\n: 1\n"),
            "line 1: an explicit key, written `? `, which the editor does not edit"
        );
        assert_eq!(
            refused("a: 1\n? b\nc: 2\n"),
            "line 2: an explicit key, written `? `, which the editor does not edit"
        );
        assert_eq!(
            refused("{[a]: 1}\n"),
            "line 1: a key that is not a single value, which the editor does not edit"
        );
        assert_eq!(
            refused("<<: {a: 1}\n"),
            "line 1: a merge key, which the editor does not edit"
        );
        assert_eq!(
            refused("a: 1\na: 2\n"),
            "line 2: the key `a` is written twice in its mapping"
        );
        assert!(
            refused("a: [\n").starts_with("line 1, column 4: "),
            "{}",
            refused("a: [\n")
        );
        let template = "line 2: a template's syntax outside a value";
        assert!(refused("a: 1\n{% if x %}\n").starts_with(template));
        assert!(refused("a: 1\n# {# x #}\n").starts_with(template));
        assert!(refused("a: 1\nb: {{ x }}\n").starts_with(template));
        assert!(refused("a: 1\nb: [1, {{ x }}]\n").starts_with(template));
        assert!(refused("a: 1\n{{ x }}: 1\n").starts_with(template));
        assert_eq!(
            refused("a: 1\nb: { {x}: 1 }\n"),
            "line 2: a key that is not a single value, which the editor does not edit"
        );
        let Err(Error::Template { line }) = read("a: [\n{% for %}\n") else {
            panic!("a template refused before the syntax");
        };
        assert_eq!(line, 2);
    }

    #[test]
    fn a_layout_the_editor_cannot_place_in_is_refused_at_its_line() {
        let refused = |text: &str| read(text).expect_err("refused").to_string();
        assert_eq!(
            refused("a: [b: 1]\n"),
            "line 1: a flow list's entry without its braces, which the editor does not edit"
        );
        assert_eq!(
            refused("a: [b,\n\tc]\n"),
            "line 1: a tab that indents a line of a flow collection, which the editor does not edit"
        );
        assert_eq!(
            refused("\tname: x\n"),
            "line 1: a tab that indents a line of a block, which the editor does not edit"
        );
        assert_eq!(
            refused("a: [b\n  c, d]\n"),
            "line 1: a plain value over several lines in a flow collection, which the editor does \
             not edit"
        );
        assert_eq!(
            refused("a: {b: c\n  d}\n"),
            "line 1: a plain value over several lines in a flow collection, which the editor does \
             not edit"
        );
        assert_eq!(
            refused("a:\n  \t - x\n"),
            "line 2: a tab that indents a line of a block, which the editor does not edit"
        );
        assert_eq!(
            refused("a: |+\n     \nb: 1\n"),
            "line 3: a block scalar of nothing but white space, which the editor does not edit"
        );
        assert_eq!(
            refused("a: [\n  b\n  , c]\n"),
            "line 1: a flow collection's comma that begins a line, which the editor does not edit"
        );
        assert_eq!(
            refused("a: {b\n  c: 1}\n"),
            "line 1: a key over several lines, which the editor does not edit"
        );
        assert_eq!(
            refused("a: |\n  x\n   \nb: 1\n"),
            "line 2: a block scalar whose last line is white space, which the editor does not edit"
        );
        // A colon with nothing after it is a key's own.
        for text in [
            "a: {b: , c: 1}\n",
            "a: {b:}\n",
            "a: {\"b\":1}\n",
            "a: {b, c: 1}\n",
        ] {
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
