// SPDX-License-Identifier: Apache-2.0

//! A document in its one canonical form (decision 0282, S-FORM-1): every
//! mapping's keys in the order a caller gives -- the schema's -- a list of
//! single words or names in flow style, every other collection in block
//! style, each text written as the editor writes a value, quoted only
//! where it would not read back plain as the same text (Q-525), the
//! reference's indentation, and every comment kept where a person wrote it.
//!
//! The form is written anew from the document's layout -- the editor's, of
//! the reader's own events -- by the editor's one writer of a value
//! ([`render::text_form`]), never by serialising what the file means: a
//! comment is no part of the meaning, and is carried by where it belongs.
//! Each comment belongs to exactly one place ([`Place`]): the file's header,
//! above an entry or an item, beside a value on its line, or after a
//! collection's last child; a block's entry or item takes its comments
//! with it wherever its keys' order moves it, and a blank line before it
//! too.
//!
//! What is written is then read again, by the same reader, and held to two
//! things before it is answered: it means what the document meant, each
//! mapping's entries in the order given and nothing else changed; and
//! every comment is at the place it was, read by the same rule from the
//! text written. Anything else refuses the document as it was.

use std::collections::BTreeMap;

use super::layout::{self, Entry, Item, Layout, Node, Shape};
use super::meaning::{self, Meaning, Reads};
use super::render::{self, Context, Form};
use super::{Document, Error, Path, Segment};

/// How much deeper a nested block's keys, and a list's dashes under its
/// key, stand: the reference's two columns.
const STEP: usize = 2;

/// What stands between a value and the comment beside it.
const BESIDE: &str = "  ";

/// The order a mapping's keys are written in, asked by the mapping's path:
/// the keys it names first, in its order, then every other key in the
/// order the file writes them.
pub type Order<'o> = &'o dyn Fn(&Path) -> Vec<String>;

/// Where a comment belongs.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Place {
    /// The file's header: before anything it holds.
    Header,
    /// Above the entry or item at this path.
    Above(Vec<Segment>),
    /// Beside the value at this path, on its line -- or its key's, where
    /// the value is a block below it.
    Beside(Vec<Segment>),
    /// After the last child of the collection at this path.
    After(Vec<Segment>),
}

/// A comment, and whether a blank line stands before its line.
#[derive(Debug, Clone)]
struct Said {
    /// Its text, from its `#`, without white space after it.
    text: String,
    /// Whether the line before it is blank.
    apart: bool,
}

impl Document {
    /// The document in its canonical form (decision 0282, S-FORM-1), each
    /// mapping's keys in `order`: written anew, read again, and held to
    /// mean what the document means and to keep every comment where it
    /// belongs. A document in that form already is answered unchanged.
    ///
    /// # Errors
    ///
    /// [`Error::Unwritable`] for a key the form cannot write on its line,
    /// and [`Error::Unverified`] where the text written does not read as
    /// the document with its keys ordered, or holds a comment elsewhere --
    /// each with nothing changed.
    pub fn canonical(&self, order: Order<'_>) -> Result<Self, Error> {
        let body = self.body();
        let survey = Survey::of(body, &self.layout);
        let placed = survey.placed(body, &self.layout.comments);
        let mut said: BTreeMap<Place, Vec<Said>> = BTreeMap::new();
        for (place, comment) in &placed {
            said.entry(place.clone()).or_default().push(comment.clone());
        }
        let mut writer = Writer {
            text: body,
            survey: &survey,
            said,
            order,
            lines: Vec::new(),
            fresh: true,
        };
        writer.document(self.layout.root.as_ref())?;
        let mut written = writer.lines.join("\n");
        if !written.is_empty() {
            written.push('\n');
        }
        self.verified(&written, placed, order)
    }

    /// `written`, the form of this document, read again: answered where it
    /// means what the document means with its keys in `order`, and holds
    /// each comment at the place `placed` says it belongs.
    ///
    /// # Errors
    ///
    /// [`Error::Unverified`] where it does not.
    fn verified(
        &self,
        written: &str,
        placed: Vec<(Place, Said)>,
        order: Order<'_>,
    ) -> Result<Self, Error> {
        let unverified = || Error::Unverified {
            path: Path::root().to_string(),
            operation: "format",
        };
        let after = super::read(written).map_err(|_| unverified())?;
        let mut expected = self.meaning.clone();
        ordered(&mut expected, &mut Path::root(), order);
        if after.meaning != expected {
            return Err(unverified());
        }
        let shapes = Shapes::of(&after.layout);
        let kept = |placed: Vec<(Place, Said)>| {
            let mut kept: Vec<(Place, String)> = placed
                .into_iter()
                .map(|(place, said)| (shapes.normal(place), said.text))
                .collect();
            kept.sort();
            kept
        };
        let again = Survey::of(written, &after.layout).placed(written, &after.layout.comments);
        if kept(placed) != kept(again) {
            return Err(unverified());
        }
        Ok(after)
    }
}

impl super::Value {
    /// This value, to be written at `at`, with every mapping's entries in
    /// `order` -- as [`Document::canonical`] writes them, so that what an
    /// edit writes anew is in the canonical form already.
    #[must_use]
    pub fn arranged(self, at: &Path, order: Order<'_>) -> Self {
        match self {
            Self::Scalar(_) => self,
            Self::Mapping(entries) => {
                let keys: Vec<&str> = entries.iter().map(|(key, _)| key.as_str()).collect();
                let permutation = sorted(&keys, &order(at));
                let mut entries: Vec<Option<(String, Self)>> =
                    entries.into_iter().map(Some).collect();
                Self::Mapping(
                    permutation
                        .into_iter()
                        .filter_map(|index| entries[index].take())
                        .map(|(key, value)| {
                            let value = value.arranged(&at.clone().key(&key), order);
                            (key, value)
                        })
                        .collect(),
                )
            }
            Self::Sequence(items) => Self::Sequence(
                items
                    .into_iter()
                    .enumerate()
                    .map(|(index, item)| item.arranged(&at.clone().index(index), order))
                    .collect(),
            ),
        }
    }
}

/// `meaning`, at `path`, with every mapping's entries in `order`.
fn ordered(meaning: &mut Meaning, path: &mut Path, order: Order<'_>) {
    if meaning.reads == Reads::Mapping {
        let keys: Vec<&str> = meaning
            .children
            .iter()
            .map(|(key, _)| key.as_str())
            .collect();
        let permutation = sorted(&keys, &order(path));
        let mut children: Vec<Option<(String, Meaning)>> =
            meaning.children.drain(..).map(Some).collect();
        meaning.children = permutation
            .into_iter()
            .filter_map(|index| children[index].take())
            .collect();
    }
    for (index, (key, child)) in meaning.children.iter_mut().enumerate() {
        path.segments.push(if meaning.reads == Reads::Mapping {
            Segment::Key(key.clone())
        } else {
            Segment::Index(index)
        });
        ordered(child, path, order);
        path.segments.pop();
    }
}

/// The positions of `keys` in the order `order` gives: the keys it names
/// first, in its order, then the others as they are.
fn sorted(keys: &[&str], order: &[String]) -> Vec<usize> {
    let rank = |key: &str| order.iter().position(|named| named == key);
    let mut positions: Vec<usize> = (0..keys.len()).collect();
    positions.sort_by_key(|position| rank(keys[*position]).unwrap_or(usize::MAX));
    positions
}

/// A child of a collection, where it begins.
#[derive(Debug, Clone)]
struct Child {
    /// Where it begins: an entry's key, a block item's dash, a flow item.
    start: usize,
    /// Its column.
    column: usize,
    /// Its path.
    path: Vec<Segment>,
}

/// A collection that has children.
#[derive(Debug, Clone)]
struct Collection {
    /// Its path.
    path: Vec<Segment>,
    /// The column its first child stands at.
    column: usize,
    /// Where its last child ends.
    last: usize,
}

/// A node's end, as a comment beside it is placed by.
#[derive(Debug, Clone)]
struct Ended {
    /// Where its text ends.
    end: usize,
    /// The path of its value: a key's is its entry's value's.
    path: Vec<Segment>,
}

/// What a layout holds that a comment is placed by.
#[derive(Debug, Default)]
struct Survey {
    /// Where the document's first node begins; none for one of nothing but
    /// comments.
    start: Option<usize>,
    /// Every child of every collection, in the order they begin.
    children: Vec<Child>,
    /// Every collection that has children.
    collections: Vec<Collection>,
    /// Every node's end and every key's.
    ended: Vec<Ended>,
    /// The paths of the lists that hold single words alone, each with its
    /// words as a flow list holds them.
    words: BTreeMap<Vec<Segment>, Vec<String>>,
}

impl Survey {
    /// The survey of `layout`, of `text`.
    fn of(text: &str, layout: &Layout) -> Self {
        let mut survey = Self::default();
        if let Some(root) = &layout.root {
            survey.start = Some(root.start);
            survey.node(text, root, &mut Vec::new());
        }
        survey.children.sort_by_key(|child| child.start);
        survey
    }

    /// `node`, at `path`, and everything under it, surveyed.
    fn node(&mut self, text: &str, node: &Node, path: &mut Vec<Segment>) {
        self.ended.push(Ended {
            end: node.end,
            path: path.clone(),
        });
        match &node.shape {
            Shape::Scalar { .. } => {}
            Shape::Mapping { entries, .. } => {
                for entry in entries {
                    path.push(Segment::Key(key_of(entry).to_owned()));
                    self.child(text, entry.key.start, path);
                    self.ended.push(Ended {
                        end: entry.key.end,
                        path: path.clone(),
                    });
                    self.node(text, &entry.value, path);
                    path.pop();
                }
                if let (Some(first), Some(last)) = (entries.first(), entries.last()) {
                    self.collection(text, path, first.key.start, last.value.end);
                }
            }
            Shape::Sequence { items, .. } => {
                for (index, item) in items.iter().enumerate() {
                    path.push(Segment::Index(index));
                    self.child(text, begins(item), path);
                    // A comment after a dash, with the item's value on the
                    // lines below, is beside the item.
                    if let Some(dash) = item.dash {
                        self.ended.push(Ended {
                            end: dash + 1,
                            path: path.clone(),
                        });
                    }
                    self.node(text, &item.node, path);
                    path.pop();
                }
                if let (Some(first), Some(last)) = (items.first(), items.last()) {
                    self.collection(text, path, begins(first), last.node.end);
                }
                let words: Option<Vec<String>> = items.iter().map(word).collect();
                if let Some(words) = words.filter(|words| !words.is_empty()) {
                    self.words.insert(path.clone(), words);
                }
            }
        }
    }

    /// A child at `path` that begins at `start`.
    fn child(&mut self, text: &str, start: usize, path: &[Segment]) {
        self.children.push(Child {
            start,
            column: layout::column(text, start),
            path: path.to_vec(),
        });
    }

    /// A collection at `path` whose first child begins at `first` and
    /// whose last ends at `last`.
    fn collection(&mut self, text: &str, path: &[Segment], first: usize, last: usize) {
        self.collections.push(Collection {
            path: path.to_vec(),
            column: layout::column(text, first),
            last,
        });
    }

    /// The first child that begins after `at`.
    fn next(&self, at: usize) -> Option<&Child> {
        let index = self.children.partition_point(|child| child.start <= at);
        self.children.get(index)
    }

    /// Every comment of `text`, each beginning at one of `comments`, with
    /// the place it belongs to.
    fn placed(&self, text: &str, comments: &[usize]) -> Vec<(Place, Said)> {
        comments
            .iter()
            .map(|at| {
                let line_start = layout::line_start(text, *at);
                let said = Said {
                    text: text[*at..layout::line_end(text, *at)]
                        .trim_end_matches(layout::BLANK)
                        .to_owned(),
                    apart: blank_before(text, line_start),
                };
                (self.place(text, *at, line_start), said)
            })
            .collect()
    }

    /// The place of the comment at `at`, whose line begins at `line_start`.
    ///
    /// A comment after text on its line is beside the node that ends last
    /// before it there -- the innermost of several that end together -- a
    /// key's being its entry's. A comment on a line of its own before the
    /// document's first node is the header's where a blank line stands
    /// between it and that node, and above the first child where none
    /// does: the comment is of that child. Otherwise it is above the
    /// child that begins next, where it stands at that child's column or
    /// further left; after the last child of a collection that ended right
    /// before it -- the innermost whose children stand at its column or
    /// further left -- where it stands further right; above the next child
    /// where no such collection is; and after the root's last child where
    /// nothing follows.
    fn place(&self, text: &str, at: usize, line_start: usize) -> Place {
        let beside = self
            .ended
            .iter()
            .filter(|ended| ended.end > line_start && ended.end <= at)
            .max_by_key(|ended| (ended.end, ended.path.len()));
        if let Some(ended) = beside {
            return Place::Beside(ended.path.clone());
        }
        if let Some(start) = self.start.filter(|start| at < *start) {
            return match self.next(at) {
                Some(first) if !blank_between(text, at, start) => Place::Above(first.path.clone()),
                _ => Place::Header,
            };
        }
        if self.start.is_none() {
            return Place::Header;
        }
        let column = at - line_start;
        let next = self.next(at);
        if let Some(next) = next
            && column <= next.column
        {
            return Place::Above(next.path.clone());
        }
        let after = self
            .collections
            .iter()
            .filter(|collection| {
                collection.last <= at
                    && collection.column <= column
                    && self
                        .next(collection.last)
                        .is_none_or(|child| child.start > at)
            })
            .max_by_key(|collection| collection.path.len());
        match (after, next) {
            (Some(collection), _) => Place::After(collection.path.clone()),
            (None, Some(next)) => Place::Above(next.path.clone()),
            (None, None) => Place::After(Vec::new()),
        }
    }
}

/// Whether a blank line stands between the line of `at` and that of
/// `later`.
fn blank_between(text: &str, at: usize, later: usize) -> bool {
    let mut line = layout::line_end(text, at) + 1;
    let last = layout::line_start(text, later);
    while line < last {
        let end = layout::line_end(text, line);
        if text[line..end].trim_matches(layout::BLANK).is_empty() {
            return true;
        }
        line = end + 1;
    }
    false
}

/// Whether the line before the one that begins at `line_start` is blank.
fn blank_before(text: &str, line_start: usize) -> bool {
    line_start > 0 && {
        let previous = layout::line_start(text, line_start - 1);
        text[previous..line_start - 1]
            .trim_matches(layout::BLANK)
            .is_empty()
    }
}

/// An entry's key, as the reader reads it.
fn key_of(entry: &Entry) -> &str {
    entry.key.text().unwrap_or_default()
}

/// Where an item begins: its dash, in a block list.
fn begins(item: &Item) -> usize {
    item.dash.unwrap_or(item.node.start)
}

/// `item` as a flow list holds it, where it is a single word or name: one
/// value on its line, with no white space in it, that a flow list can hold
/// as it is read -- as written where it reads as other than text, else in
/// its one form.
fn word(item: &Item) -> Option<String> {
    let Shape::Scalar { text, style } = &item.node.shape else {
        return None;
    };
    let as_written = *style == atomos_yaml::events::Style::Plain && !meaning::reads_as_text(text);
    (render::word(text) && (!as_written || render::plain(text, Context::Flow))).then(|| {
        if as_written {
            text.clone()
        } else {
            render::inline_text(text, Context::Flow)
        }
    })
}

/// The shapes of a document written canonically, as the places of its
/// comments are compared by: a comment the form had to move to the line
/// a child shares with its item's dash, or above the document's first
/// entry, is at the place it is then read at.
struct Shapes {
    /// Each block collection that has children, by its path: its first
    /// child's path.
    first: BTreeMap<Vec<Segment>, Vec<Segment>>,
    /// The path of the root's first child, where it has one.
    root_first: Option<Vec<Segment>>,
}

impl Shapes {
    /// The shapes of `layout`.
    fn of(layout: &Layout) -> Self {
        let mut shapes = Self {
            first: BTreeMap::new(),
            root_first: None,
        };
        if let Some(root) = &layout.root {
            shapes.node(root, &mut Vec::new());
            shapes.root_first = shapes.first.get(&Vec::new()).cloned();
        }
        shapes
    }

    /// `node`, at `path`, and everything under it.
    fn node(&mut self, node: &Node, path: &mut Vec<Segment>) {
        match &node.shape {
            Shape::Scalar { .. } => {}
            Shape::Mapping { flow, entries } => {
                for entry in entries {
                    path.push(Segment::Key(key_of(entry).to_owned()));
                    if !*flow && !self.first.contains_key(&path[..path.len() - 1]) {
                        self.first
                            .insert(path[..path.len() - 1].to_vec(), path.clone());
                    }
                    self.node(&entry.value, path);
                    path.pop();
                }
            }
            Shape::Sequence { flow, items } => {
                for (index, item) in items.iter().enumerate() {
                    path.push(Segment::Index(index));
                    if !*flow && index == 0 {
                        self.first
                            .insert(path[..path.len() - 1].to_vec(), path.clone());
                    }
                    self.node(&item.node, path);
                    path.pop();
                }
            }
        }
    }

    /// `place` as it is read in this form: above the first child of an
    /// item -- on the line of the item's dash -- is above the item; above
    /// the document's first entry is the header's, as a comment there with
    /// a blank line below it is read; and beside an item or the root that
    /// is a block is beside its first child, on whose line it stands.
    fn normal(&self, place: Place) -> Place {
        match place {
            Place::Above(mut path) => loop {
                if self.root_first.as_ref() == Some(&path) {
                    return Place::Header;
                }
                let parent = path[..path.len().saturating_sub(1)].to_vec();
                let item = matches!(parent.last(), Some(Segment::Index(_)));
                if path.is_empty() || !item || self.first.get(&parent) != Some(&path) {
                    return Place::Above(path);
                }
                path = parent;
            },
            Place::Beside(mut path) => {
                while path.is_empty() || matches!(path.last(), Some(Segment::Index(_))) {
                    match self.first.get(&path) {
                        Some(first) => path.clone_from(first),
                        None => break,
                    }
                }
                Place::Beside(path)
            }
            other => other,
        }
    }
}

/// The canonical form, written line by line.
struct Writer<'w, 'o> {
    /// The document's text.
    text: &'w str,
    /// What its layout holds.
    survey: &'w Survey,
    /// Its comments, by the place each belongs to, in the order written.
    said: BTreeMap<Place, Vec<Said>>,
    /// Each mapping's keys' order.
    order: Order<'o>,
    /// The lines written.
    lines: Vec<String>,
    /// Whether nothing is written yet in the block being written: a blank
    /// line there is none.
    fresh: bool,
}

/// How a node is written after its key or its dash.
enum Written<'n> {
    /// On the same line: the text after `key: ` or `- `.
    Inline(String),
    /// A literal block: its indicator on the line, its lines below.
    Literal(&'static str, Vec<String>),
    /// A block mapping below, of these entries.
    Entries(&'n [Entry]),
    /// A block list, of these items.
    Items(&'n [Item]),
}

impl Writer<'_, '_> {
    /// A line, written.
    fn line(&mut self, line: String) {
        self.lines.push(line);
        self.fresh = false;
    }

    /// A blank line, where something stands before it in its block.
    fn blank(&mut self) {
        if !self.fresh && self.lines.last().is_some_and(|line| !line.is_empty()) {
            self.lines.push(String::new());
        }
    }

    /// The comments of `place`, each on a line of its own at `column`.
    fn comments(&mut self, place: &Place, column: usize) {
        for said in self.said.remove(place).unwrap_or_default() {
            if said.apart {
                self.blank();
            }
            self.line(format!("{}{}", " ".repeat(column), said.text));
        }
    }

    /// The comment beside `path` -- or `inherited`, beside the item or root
    /// it begins -- as it follows the line's text; nothing where there is
    /// none.
    ///
    /// # Errors
    ///
    /// [`Error::Unwritable`] where two comments belong beside it -- one
    /// beside a key and one beside its value on the line below, or one
    /// beside an item and one beside its first child: a line holds one
    /// comment, and the form does not choose which of them goes elsewhere.
    fn beside(&mut self, path: &[Segment], inherited: Option<String>) -> Result<String, Error> {
        let mut said: Vec<String> = inherited.into_iter().collect();
        said.extend(
            self.said
                .remove(&Place::Beside(path.to_vec()))
                .unwrap_or_default()
                .into_iter()
                .map(|said| said.text),
        );
        match said.as_slice() {
            [] => Ok(String::new()),
            [one] => Ok(format!("{BESIDE}{one}")),
            _ => Err(Error::Unwritable {
                path: Path {
                    segments: path.to_vec(),
                }
                .to_string(),
                why: "two comments stand beside one value, which the form writes on one line: \
                      move one above it",
            }),
        }
    }

    /// Whether a blank line stands before the child that begins at `at`:
    /// one that begins its line, and not one of several a flow collection
    /// holds on one.
    fn apart(&self, at: usize) -> bool {
        let line_start = layout::line_start(self.text, at);
        self.text[line_start..at]
            .trim_matches(layout::BLANK)
            .is_empty()
            && blank_before(self.text, line_start)
    }

    /// The document, from its header to the comments after its end.
    fn document(&mut self, root: Option<&Node>) -> Result<(), Error> {
        let header = self.said.contains_key(&Place::Header);
        self.comments(&Place::Header, 0);
        let Some(root) = root else {
            return Ok(());
        };
        let mut path = Vec::new();
        // The header stands apart from what follows it, or it would be read
        // as the comment of the first entry.
        if header || self.apart(root.start) {
            self.blank();
        }
        let written = match self.flow_list(&path) {
            Some(flow) => Written::Inline(flow),
            None if is_empty_collection(root) => Written::Inline(empty_of(root)),
            None => form_of(root, Context::Block),
        };
        match written {
            Written::Entries(entries) => {
                let inherited = self.inherited(&path)?;
                self.entries_after(entries, &mut path, 0, None, inherited)?;
            }
            Written::Items(items) => {
                let inherited = self.inherited(&path)?;
                self.items_after(items, &mut path, 0, None, inherited)?;
            }
            Written::Literal(indicator, body) => {
                let said = self.beside(&path, None)?;
                self.line(format!("{indicator}{said}"));
                self.lines.extend(render::indented(&body, STEP));
            }
            Written::Inline(text) => {
                let said = self.beside(&path, None)?;
                self.line(format!("{text}{said}"));
            }
        }
        self.comments(&Place::After(path), 0);
        Ok(())
    }

    /// The comment beside the block at `path`, an item or the root, which
    /// its first child's line carries.
    fn inherited(&mut self, path: &[Segment]) -> Result<Option<String>, Error> {
        let said = self.beside(path, None)?;
        Ok((!said.is_empty()).then(|| said.trim_start().to_owned()))
    }

    /// The entries of a block mapping at `path`, their keys at `indent`:
    /// the first's comment beside it given `inherited`, the first written
    /// after the dash of the item the mapping is, where it is one.
    fn entries(
        &mut self,
        entries: &[Entry],
        path: &mut Vec<Segment>,
        indent: usize,
        inherited: Option<String>,
    ) -> Result<(), Error> {
        self.entries_after(entries, path, indent, None, inherited)
    }

    /// [`Self::entries`], the first's line begun with `lead` where it is
    /// given: an item's dash.
    fn entries_after(
        &mut self,
        entries: &[Entry],
        path: &mut Vec<Segment>,
        indent: usize,
        lead: Option<String>,
        mut inherited: Option<String>,
    ) -> Result<(), Error> {
        let keys: Vec<&str> = entries.iter().map(key_of).collect();
        let order = (self.order)(&Path {
            segments: path.clone(),
        });
        let mut lead = lead;
        for (index, position) in sorted(&keys, &order).into_iter().enumerate() {
            let entry = &entries[position];
            path.push(Segment::Key(key_of(entry).to_owned()));
            let first_line = lead.take();
            if first_line.is_none() {
                let above = Place::Above(path.clone());
                // The document's first entry stands right below its
                // comments, as the header is told from them: apart from it
                // by a blank line (`Survey::place`).
                let touching = path.len() == 1 && index == 0 && self.said.contains_key(&above);
                self.comments(&above, indent);
                if self.apart(entry.key.start) && !touching {
                    self.blank();
                }
            }
            let start = first_line.unwrap_or_else(|| " ".repeat(indent));
            let key =
                render::key(key_of(entry), Context::Block).map_err(|why| Error::Unwritable {
                    path: Path {
                        segments: path.clone(),
                    }
                    .to_string(),
                    why,
                })?;
            let head = format!("{start}{key}:");
            self.value(&entry.value, path, &head, indent, inherited.take())?;
            path.pop();
        }
        self.comments(&Place::After(path.clone()), indent);
        Ok(())
    }

    /// The items of a block list at `path`, their dashes at `dash`.
    fn items(
        &mut self,
        items: &[Item],
        path: &mut Vec<Segment>,
        dash: usize,
        inherited: Option<String>,
    ) -> Result<(), Error> {
        self.items_after(items, path, dash, None, inherited)
    }

    /// [`Self::items`], the first's line begun with `lead` where it is
    /// given: the dash of the item the list is.
    fn items_after(
        &mut self,
        items: &[Item],
        path: &mut Vec<Segment>,
        dash: usize,
        lead: Option<String>,
        mut inherited: Option<String>,
    ) -> Result<(), Error> {
        let mut lead = lead;
        for (index, item) in items.iter().enumerate() {
            path.push(Segment::Index(index));
            let first_line = lead.take();
            if first_line.is_none() {
                self.comments(&Place::Above(path.clone()), dash);
                if self.apart(begins(item)) {
                    self.blank();
                }
            }
            let start = first_line.unwrap_or_else(|| " ".repeat(dash));
            self.item(&item.node, path, &start, dash, inherited.take())?;
            path.pop();
        }
        self.comments(&Place::After(path.clone()), dash);
        Ok(())
    }

    /// The item `node` at `path`, its dash after `start`, at `dash`: a
    /// block's first child after the dash, the comments above that child
    /// above the dash.
    fn item(
        &mut self,
        node: &Node,
        path: &mut Vec<Segment>,
        start: &str,
        dash: usize,
        inherited: Option<String>,
    ) -> Result<(), Error> {
        let lead = format!("{start}- ");
        // The comments above a child written after the dash stand above
        // the line's first dash.
        let column = start.len() - start.trim_start_matches(' ').len();
        match (&node.shape, self.flow_list(path)) {
            (_, Some(flow)) => {
                let said = self.beside(path, inherited)?;
                self.line(format!("{lead}{flow}{said}"));
            }
            (Shape::Mapping { entries, .. }, None) if !entries.is_empty() => {
                let keys: Vec<&str> = entries.iter().map(key_of).collect();
                let order = (self.order)(&Path {
                    segments: path.clone(),
                });
                let first = key_of(&entries[sorted(&keys, &order)[0]]).to_owned();
                let mut above = path.clone();
                above.push(Segment::Key(first));
                self.comments(&Place::Above(above), column);
                let said = self.beside(path, inherited)?;
                let said = (!said.is_empty()).then(|| said.trim_start().to_owned());
                self.entries_after(entries, path, dash + STEP, Some(lead), said)?;
            }
            (Shape::Sequence { items, .. }, None) if !items.is_empty() => {
                let mut above = path.clone();
                above.push(Segment::Index(0));
                self.comments(&Place::Above(above), column);
                let said = self.beside(path, inherited)?;
                let said = (!said.is_empty()).then(|| said.trim_start().to_owned());
                self.items_after(items, path, dash + STEP, Some(lead), said)?;
            }
            _ => {
                self.value(node, path, lead.trim_end(), dash, inherited)?;
            }
        }
        Ok(())
    }

    /// The value `node` at `path`, after `head` -- `key:` or a dash -- whose
    /// block stands at `indent` and deeper.
    fn value(
        &mut self,
        node: &Node,
        path: &mut Vec<Segment>,
        head: &str,
        indent: usize,
        inherited: Option<String>,
    ) -> Result<(), Error> {
        let written = match self.flow_list(path) {
            Some(flow) => Written::Inline(flow),
            None if is_empty_collection(node) => Written::Inline(empty_of(node)),
            None => form_of(node, Context::Block),
        };
        let said = self.beside(path, inherited)?;
        match written {
            Written::Inline(text) if text.is_empty() => self.line(format!("{head}{said}")),
            Written::Inline(text) => self.line(format!("{head} {text}{said}")),
            Written::Literal(indicator, body) => {
                self.line(format!("{head} {indicator}{said}"));
                for line in render::indented(&body, indent + STEP) {
                    self.lines.push(line);
                }
            }
            Written::Entries(entries) => {
                self.line(format!("{head}{said}"));
                self.fresh = true;
                self.entries(entries, path, indent + STEP, None)?;
            }
            Written::Items(items) => {
                self.line(format!("{head}{said}"));
                self.fresh = true;
                self.items(items, path, indent + STEP, None)?;
            }
        }
        Ok(())
    }

    /// The list at `path` as a flow list, where it is one: a list of single
    /// words or names with no comment of its own.
    fn flow_list(&self, path: &[Segment]) -> Option<String> {
        let words = self.survey.words.get(path)?;
        let commented = |index| {
            let mut own = path.to_vec();
            own.push(Segment::Index(index));
            self.said.contains_key(&Place::Above(own.clone()))
                || self.said.contains_key(&Place::Beside(own))
        };
        (!self.said.contains_key(&Place::After(path.to_vec())) && !(0..words.len()).any(commented))
            .then(|| format!("[{}]", words.join(", ")))
    }
}

/// How the single value or collection `node` is written in `context`:
/// a collection as a block; a plain value that reads as other than text
/// as written; text in its one form.
fn form_of(node: &Node, context: Context) -> Written<'_> {
    match &node.shape {
        Shape::Scalar { text, style }
            if *style == atomos_yaml::events::Style::Plain && !meaning::reads_as_text(text) =>
        {
            Written::Inline(text.clone())
        }
        Shape::Scalar { text, .. } => match render::text_form(text, context) {
            Form::Inline(text) => Written::Inline(text),
            Form::Literal(indicator, body) => Written::Literal(indicator, body),
        },
        Shape::Mapping { entries, .. } => Written::Entries(entries),
        Shape::Sequence { items, .. } => Written::Items(items),
    }
}

/// Whether `node` is a collection with nothing in it.
fn is_empty_collection(node: &Node) -> bool {
    match &node.shape {
        Shape::Mapping { entries, .. } => entries.is_empty(),
        Shape::Sequence { items, .. } => items.is_empty(),
        Shape::Scalar { .. } => false,
    }
}

/// An empty collection as it is written: `{}` or `[]`.
fn empty_of(node: &Node) -> String {
    match &node.shape {
        Shape::Mapping { .. } => "{}".to_owned(),
        Shape::Sequence { .. } | Shape::Scalar { .. } => "[]".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Error, Path, read};
    use super::Survey;

    /// Verifies: S-FORM-1. Technique: fault injection -- a form other than
    /// the one written, handed to the check every form passes. Oracle:
    /// specification (a form that does not read as the file did, or holds
    /// a comment elsewhere, is refused).
    #[test]
    fn a_form_that_reads_otherwise_or_moves_a_comment_is_refused() {
        let document = read("a: 1  # of a\nb: 2\n").expect("read");
        let body = document.body();
        let placed = || Survey::of(body, &document.layout).placed(body, &document.layout.comments);
        let none = |_: &Path| Vec::new();
        for written in ["a: [\n", "a: 2  # of a\nb: 2\n", "a: 1\nb: 2  # of a\n"] {
            assert!(
                matches!(
                    document.verified(written, placed(), &none),
                    Err(Error::Unverified {
                        operation: "format",
                        ..
                    })
                ),
                "{written:?}"
            );
        }
        let held = document
            .verified("a: 1  # of a\nb: 2\n", placed(), &none)
            .expect("the form itself");
        assert_eq!(held.text(), "a: 1  # of a\nb: 2\n");
    }
}
