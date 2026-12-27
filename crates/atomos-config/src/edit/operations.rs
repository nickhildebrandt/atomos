// SPDX-License-Identifier: Apache-2.0

//! Each operation as one replacement of a range of the text, and the
//! meaning the document is to have after it.
//!
//! The ranges are the file's own lines: an entry is its key's line, the
//! lines of its value, the comment lines below it indented deeper than its
//! key, and the comment lines directly above it at its key's column. New
//! text stands in the file's indentation, and a block the document's root
//! gains is set apart by a blank line, as the reference writes one. What is
//! new is written in the canonical form (decision 0282, S-FORM-1): an empty
//! flow collection, or a null, that gains an entry or an item becomes a
//! block where it stands in one -- but a list of single words or names,
//! written in flow style, `[a]`; a flow collection with something in it
//! stays one.

use std::ops::Range;

use super::layout::{self, Entry, Item, Layout, Node, Shape, Style};
use super::meaning::{self, Meaning, Reads};
use super::render::{self, Context, Form};
use super::{Document, Error, Operation, Path, Placement, Scalar, Segment, Substitution, Value};

/// An operation, planned: what replaces which range, and what the document
/// is to mean after it.
#[derive(Debug)]
pub(super) struct Planned {
    /// The range replaced.
    pub(super) range: Range<usize>,
    /// What stands there.
    pub(super) text: String,
    /// What the document is to mean.
    pub(super) meaning: Meaning,
    /// Where a comment written is to begin, in the text after.
    pub(super) comment: Option<usize>,
    /// The text whose comments go with the operation: a removed child's own
    /// lines, by the rule of what a child owns ([`Editing::owned`]) -- none
    /// for any other operation.
    pub(super) owned: Range<usize>,
    /// The node the operation is made on -- the value set, the key renamed,
    /// the collection or null that gains a child, the collection that loses
    /// one -- whose first and last lines a comment beside it may change on.
    pub(super) subject: Option<Range<usize>>,
}

/// A node found at a path, and the steps to it.
#[derive(Debug)]
pub(super) struct Site<'l> {
    /// The node.
    pub(super) node: &'l Node,
    /// Each collection on the way and the position taken in it, the root's
    /// first.
    steps: Vec<Step<'l>>,
}

/// A collection on the way to a node, and the position taken in it.
#[derive(Debug, Clone, Copy)]
struct Step<'l> {
    /// The collection.
    node: &'l Node,
    /// Its children.
    children: Children<'l>,
    /// The position taken.
    index: usize,
}

/// The children of a collection.
#[derive(Debug, Clone, Copy)]
enum Children<'l> {
    /// A mapping's entries.
    Entries(&'l [Entry]),
    /// A list's items.
    Items(&'l [Item]),
}

impl Step<'_> {
    /// Where the child taken begins -- an entry's key, an item's dash -- and
    /// where it ends and what it owns ends.
    fn child(&self, index: usize) -> (usize, usize, usize) {
        match self.children {
            Children::Entries(entries) => {
                let entry = &entries[index];
                (entry.key.start, entry.value.end, entry.value.tail)
            }
            Children::Items(items) => {
                let item = &items[index];
                (
                    item.dash.unwrap_or(item.node.start),
                    item.node.end,
                    item.node.tail,
                )
            }
        }
    }

    /// How many children the collection has.
    fn count(&self) -> usize {
        match self.children {
            Children::Entries(entries) => entries.len(),
            Children::Items(items) => items.len(),
        }
    }
}

impl Site<'_> {
    /// The position of each step, as the meaning is walked.
    fn indices(&self) -> Vec<usize> {
        self.steps.iter().map(|step| step.index).collect()
    }

    /// The collection the node is in, and its position there.
    fn parent(&self) -> Option<Step<'_>> {
        self.steps.last().copied()
    }

    /// Where the node is written: in a flow collection, or in a block.
    fn context(&self) -> Context {
        match self.parent() {
            Some(step) if step.node.is_flow() => Context::Flow,
            _ => Context::Block,
        }
    }
}

/// The node at `path` in `layout`.
pub(super) fn locate<'l>(layout: &'l Layout, path: &Path) -> Result<Site<'l>, Error> {
    let Some(mut node) = layout.root.as_ref() else {
        return Err(Error::Missing {
            path: path.to_string(),
        });
    };
    let mut steps = Vec::new();
    for (number, segment) in path.segments.iter().enumerate() {
        let walked = || Path {
            segments: path.segments[..=number].to_vec(),
        };
        let found = match (&node.shape, segment) {
            (Shape::Mapping { entries, .. }, Segment::Key(key)) => entries
                .iter()
                .position(|entry| entry.key.text() == Some(key.as_str()))
                .map(|index| (Children::Entries(entries), index, &entries[index].value)),
            (Shape::Sequence { items, .. }, Segment::Index(index)) => items
                .get(*index)
                .map(|item| (Children::Items(items), *index, &item.node)),
            (Shape::Sequence { items, .. }, Segment::Item { field, value }) => items
                .iter()
                .position(|item| named(&item.node, field, value))
                .map(|index| (Children::Items(items), index, &items[index].node)),
            (_, Segment::Key(_)) => {
                return Err(mismatched(&walked(), "a mapping before its last step"));
            }
            (_, Segment::Index(_) | Segment::Item { .. }) => {
                return Err(mismatched(&walked(), "a list before its last step"));
            }
        };
        let Some((children, index, next)) = found else {
            return Err(Error::Missing {
                path: walked().to_string(),
            });
        };
        steps.push(Step {
            node,
            children,
            index,
        });
        node = next;
    }
    Ok(Site { node, steps })
}

/// Whether `node` is a mapping whose entry `field` is `value`.
fn named(node: &Node, field: &str, value: &str) -> bool {
    match &node.shape {
        Shape::Mapping { entries, .. } => entries
            .iter()
            .any(|entry| entry.key.text() == Some(field) && entry.value.text() == Some(value)),
        Shape::Scalar { .. } | Shape::Sequence { .. } => false,
    }
}

/// Refused at `path`, which needs to be `expected`.
fn mismatched(path: &Path, expected: &'static str) -> Error {
    Error::Mismatched {
        path: path.to_string(),
        expected,
    }
}

/// Refused at `path`: `why`.
fn unwritable(path: &Path, why: &'static str) -> Error {
    Error::Unwritable {
        path: path.to_string(),
        why,
    }
}

/// `operation` planned on `document`.
pub(super) fn plan(document: &Document, operation: &Operation) -> Result<Planned, Error> {
    let editing = Editing {
        text: document.body(),
        style: document.style,
        meaning: &document.meaning,
    };
    let mut planned = match operation {
        Operation::Insert {
            path, key, value, ..
        } if path.segments.is_empty() && document.layout.root.is_none() => {
            editing.first(key, value)
        }
        Operation::Set {
            path,
            value,
            substitution,
        } => editing.set(&locate(&document.layout, path)?, path, value, *substitution),
        Operation::Insert {
            path,
            key,
            value,
            placement,
        } => editing.insert(
            &locate(&document.layout, path)?,
            path,
            key,
            value,
            placement,
        ),
        Operation::Remove { path } => editing.remove(&locate(&document.layout, path)?, path),
        Operation::Append { path, value } => {
            editing.append(&locate(&document.layout, path)?, path, value)
        }
        Operation::Rename { path, key } => {
            editing.rename(&locate(&document.layout, path)?, path, key)
        }
        Operation::Comment { path, text } => {
            editing.comment(&locate(&document.layout, path)?, path, text)
        }
    }?;
    // Lines written at the end of a file that has no last line break --
    // nothing but white space after them -- end with one: a block scalar
    // written last would otherwise lose its own.
    let text = editing.text;
    if text[planned.range.end..]
        .trim_matches(layout::BLANK)
        .is_empty()
        && !text.ends_with('\n')
        && planned.text.contains('\n')
        && !planned.text.ends_with('\n')
    {
        planned.text.push('\n');
    }
    Ok(planned)
}

/// What an operation is planned on.
struct Editing<'d> {
    /// The text.
    text: &'d str,
    /// Its style.
    style: Style,
    /// What it means.
    meaning: &'d Meaning,
}

impl Editing<'_> {
    /// A plan replacing `range` with `text`, the meaning changed by `change`
    /// at `indices`.
    fn planned(
        &self,
        range: Range<usize>,
        text: String,
        indices: &[usize],
        change: impl FnOnce(&mut Meaning),
    ) -> Planned {
        let mut meaning = self.meaning.clone();
        change(meaning::at(&mut meaning, indices));
        Planned {
            range,
            text,
            meaning,
            comment: None,
            owned: 0..0,
            subject: None,
        }
    }

    /// The column of `at`.
    fn column(&self, at: usize) -> usize {
        layout::column(self.text, at)
    }

    /// The first entry of a document of nothing but comments: at its end,
    /// apart from them by a blank line.
    fn first(&self, key: &str, value: &Value) -> Result<Planned, Error> {
        let lines = render::entry(key, value, 0, self.style)
            .map_err(|why| unwritable(&Path::root(), why))?;
        let mut written = String::new();
        if !self.text.is_empty() && !self.text.ends_with('\n') {
            written.push('\n');
        }
        if !self.text.trim_matches(layout::BLANK).is_empty() {
            written.push('\n');
        }
        written.push_str(&lines.join("\n"));
        written.push('\n');
        let end = self.text.len();
        Ok(self.planned(end..end, written, &[], |meaning| {
            meaning
                .children
                .push((key.to_owned(), meaning::value(value)));
        }))
    }

    /// [`Operation::Set`].
    fn set(
        &self,
        site: &Site<'_>,
        path: &Path,
        value: &Scalar,
        substitution: Substitution,
    ) -> Result<Planned, Error> {
        let node = site.node;
        let Some(current) = node.text() else {
            return Err(mismatched(path, "a single value"));
        };
        if substitution == Substitution::Kept
            && let Some(expression) = reference_in(current)
        {
            return Err(Error::Substituted {
                path: path.to_string(),
                expression: expression.to_owned(),
            });
        }
        // A comment after a block scalar's indicator stays on its line.
        let said = if node.is_block_scalar() {
            let header = &self.text[node.start..layout::line_end(self.text, node.start)];
            header.find('#').map_or("", |at| {
                &header[header[..at].trim_end_matches(layout::BLANK).len()..]
            })
        } else {
            ""
        };
        let space = Self::lead(site);
        let indent = match site.parent() {
            Some(step) => {
                let column = self.column(step.child(step.index).0);
                match step.children {
                    Children::Entries(_) => column + self.style.step,
                    Children::Items(_) => column + 2,
                }
            }
            None => self.style.step,
        };
        // The rest of an inline value's line -- a comment -- stays after a
        // block's indicator.
        let end = if node.is_block_scalar() {
            node.end
        } else {
            layout::line_end(self.text, node.end)
        };
        let rest = if node.is_block_scalar() {
            said
        } else {
            &self.text[node.end..end]
        };
        let form =
            match render::scalar(value, site.context()).map_err(|why| unwritable(path, why))? {
                // A line after it as deep as its text -- a comment continuing
                // the one beside it -- would be read as its text.
                Form::Literal(..) if self.first_written_depth(end) >= indent => Form::Inline(
                    render::inline(value, Context::Block).map_err(|why| unwritable(path, why))?,
                ),
                form => form,
            };
        let (range, text) = match form {
            Form::Inline(inline) => (node.start..node.end, format!("{space}{inline}{said}")),
            Form::Literal(indicator, lines) => {
                let body = render::indented(&lines, indent).join("\n");
                (node.start..end, format!("{space}{indicator}{rest}\n{body}"))
            }
        };
        let meaning = meaning::value(&Value::Scalar(value.clone()));
        let mut planned = self.planned(range, text, &site.indices(), |here| *here = meaning);
        planned.subject = Some(node.start..node.end);
        Ok(planned)
    }

    /// What stands between the place of `site`'s node and a value written
    /// there: nothing before a value written, and where nothing is, a space
    /// after the colon or the dash nothing follows -- every key has its
    /// colon, the reader refusing `{key}` without one.
    fn lead(site: &Site<'_>) -> &'static str {
        if site.node.start == site.node.end {
            " "
        } else {
            ""
        }
    }

    /// [`Operation::Insert`].
    fn insert(
        &self,
        site: &Site<'_>,
        path: &Path,
        key: &str,
        value: &Value,
        placement: &Placement,
    ) -> Result<Planned, Error> {
        let node = site.node;
        let entries: &[Entry] = match &node.shape {
            Shape::Mapping { entries, .. } => entries,
            Shape::Scalar { .. } if node.is_null() => &[],
            Shape::Scalar { .. } | Shape::Sequence { .. } => {
                return Err(mismatched(path, "a mapping, or nothing"));
            }
        };
        if entries.iter().any(|entry| entry.key.text() == Some(key)) {
            return Err(Error::Exists {
                path: path.to_string(),
                key: key.to_owned(),
            });
        }
        let keys: Vec<&str> = entries
            .iter()
            .map(|entry| entry.key.text().unwrap_or_default())
            .collect();
        let index = position(placement, &keys, key);
        let added = (key.to_owned(), meaning::value(value));
        let indices = site.indices();
        let change = |here: &mut Meaning| {
            if here.reads != Reads::Mapping {
                *here = Meaning::mapping();
            }
            here.children.insert(index, added);
        };
        let (range, text) = if entries.is_empty() {
            self.made(site, path, New::Entry(key, value))?
        } else if node.is_flow() {
            let written = format!(
                "{}: {}",
                render::key(key, Context::Flow).map_err(|why| unwritable(path, why))?,
                render::flow(value).map_err(|why| unwritable(path, why))?
            );
            let places: Vec<(usize, usize)> = entries
                .iter()
                .map(|entry| (entry.key.start, entry.value.end))
                .collect();
            self.in_flow(&places, index, &written)
        } else {
            let indent = self.column(entries[0].key.start);
            let lines = render::entry(key, value, indent, self.style)
                .map_err(|why| unwritable(path, why))?;
            let apart = site.steps.is_empty() && lines.len() > 1;
            self.in_block(
                &lines,
                indent,
                apart,
                |number| {
                    let entry = &entries[number];
                    (entry.key.start, &entry.value)
                },
                index,
            )
            .map_err(|why| unwritable(path, why))?
        };
        let mut planned = self.planned(range, text, &indices, change);
        planned.subject = Some(node.start..node.end);
        Ok(planned)
    }

    /// [`Operation::Append`].
    fn append(&self, site: &Site<'_>, path: &Path, value: &Value) -> Result<Planned, Error> {
        let node = site.node;
        let items: &[Item] = match &node.shape {
            Shape::Sequence { items, .. } => items,
            Shape::Scalar { .. } if node.is_null() => &[],
            Shape::Scalar { .. } | Shape::Mapping { .. } => {
                return Err(mismatched(path, "a list, or nothing"));
            }
        };
        let added = meaning::value(value);
        let change = |here: &mut Meaning| {
            if here.reads != Reads::Sequence {
                *here = Meaning::sequence();
            }
            here.children.push((String::new(), added));
        };
        let (range, text) = if items.is_empty() {
            self.made(site, path, New::Item(value))?
        } else if node.is_flow() {
            let written = render::flow(value).map_err(|why| unwritable(path, why))?;
            let places: Vec<(usize, usize)> = items
                .iter()
                .map(|item| (item.node.start, item.node.end))
                .collect();
            self.in_flow(&places, items.len(), &written)
        } else {
            let dash = self.column(items[0].dash.unwrap_or(items[0].node.start));
            let lines =
                render::item(value, dash, self.style).map_err(|why| unwritable(path, why))?;
            self.in_block(
                &lines,
                dash,
                false,
                |number| {
                    let item = &items[number];
                    (item.dash.unwrap_or(item.node.start), &item.node)
                },
                items.len(),
            )
            .map_err(|why| unwritable(path, why))?
        };
        let mut planned = self.planned(range, text, &site.indices(), change);
        planned.subject = Some(node.start..node.end);
        Ok(planned)
    }

    /// The text that puts `lines` -- standing at `indent` -- into a block
    /// collection at `index` of its children, each child's start and node
    /// given by `child`: after the child before it, or before the first; set
    /// `apart` by blank lines, but where a block scalar before it would take
    /// one for its text.
    fn in_block<'n>(
        &self,
        lines: &[String],
        indent: usize,
        apart: bool,
        child: impl Fn(usize) -> (usize, &'n Node),
        index: usize,
    ) -> Result<(Range<usize>, String), render::Unwritable> {
        let joined = lines.join("\n");
        if index > 0 {
            let (_, before) = child(index - 1);
            // A block scalar the child before ends with takes a blank line
            // after it for its text where it keeps its line breaks, and a
            // line break where none ends the file, unless it strips it.
            let last = last_scalar(before);
            let header = if last.is_block_scalar() {
                &self.text[last.start..layout::line_end(self.text, last.start)]
            } else {
                "-"
            };
            let header = header.split('#').next().unwrap_or_default();
            let keeps = header.contains('+');
            // What follows its last line break, where the file ends without
            // one, is white space at most.
            if !header.contains('-')
                && self.text[last.tail..]
                    .trim_matches(layout::BLANK)
                    .is_empty()
                && !self.text.ends_with('\n')
            {
                return Err(
                    "it follows a block scalar at the end of a file that has no last line \
                            break, which would gain one",
                );
            }
            let at = self.lines_end(before.tail, indent);
            let next_written = at < self.text.len() && {
                let next = at + 1;
                !self.text[next..layout::line_end(self.text, next)]
                    .trim_matches(layout::BLANK)
                    .is_empty()
            };
            // Set apart, but where the line it follows is blank already:
            // the last of a block scalar's kept line breaks.
            let line = &self.text[layout::line_start(self.text, at)..at];
            let blank = if apart && !keeps && !line.trim_matches(layout::BLANK).is_empty() {
                "\n"
            } else {
                ""
            };
            let after = if apart && next_written { "\n" } else { "" };
            return Ok((at..at, format!("\n{blank}{joined}{after}")));
        }
        let (start, _) = child(0);
        let line_start = layout::line_start(self.text, start);
        if !self.text[line_start..start]
            .trim_matches(layout::BLANK)
            .is_empty()
        {
            // The first child shares its line with a dash: the new one takes
            // its place behind the dash, and it moves to a line of its own.
            let text = format!("{}\n{}", &joined[indent..], " ".repeat(indent));
            return Ok((start..start, text));
        }
        let at = self.region_start(start, indent);
        let after = if apart { "\n\n" } else { "\n" };
        Ok((at..at, format!("{joined}{after}")))
    }

    /// The text that puts `written` into a flow collection at `index` of its
    /// children, whose places are `places`: before the child it comes
    /// before on a line of its own where that child stands on one -- before
    /// the comments above it -- and after the child before it otherwise, on
    /// a line of its own where the children stand on lines of their own, and
    /// after the comment beside that child, which keeps it: never between a
    /// child and a comment of its own.
    fn in_flow(
        &self,
        places: &[(usize, usize)],
        index: usize,
        written: &str,
    ) -> (Range<usize>, String) {
        if let Some(&(next, _)) = places.get(index)
            && self.begins_line(next)
        {
            let mut at = self.region_start(next, self.column(next));
            // A comment between the child before and the next's own lines
            // is neither's: the new child goes right after the one before,
            // and the comment stays above what it stood above.
            if let Some(before) = index.checked_sub(1).map(|before| places[before].1) {
                let after = (layout::line_end(self.text, self.flow_own_end(before)) + 1).min(at);
                if self.text[after..at].contains('#') {
                    at = after;
                }
            }
            let indent = " ".repeat(self.column(next));
            return (at..at, format!("{indent}{written},\n"));
        }
        let first = places[0].0;
        let Some(previous) = index.checked_sub(1).map(|before| places[before].1) else {
            return (first..first, format!("{written}, "));
        };
        // The column of the last child before it that begins its line, or
        // the first child's.
        let column = places[..index]
            .iter()
            .rev()
            .map(|(start, _)| *start)
            .find(|start| self.begins_line(*start))
            .map_or_else(|| self.column(first), |start| self.column(start));
        let indent = " ".repeat(column);
        let line_end = layout::line_end(self.text, previous);
        // A null written as nothing ends right after its key's colon: a
        // space keeps the comma off it, which the reader refuses as `{a:,`.
        let comma = if self.text[..previous].ends_with(':') {
            " ,"
        } else {
            ","
        };
        if self.flow_own_end(previous) == previous {
            return if self.begins_line(first) {
                (previous..previous, format!("{comma}\n{indent}{written}"))
            } else {
                (previous..previous, format!("{comma} {written}"))
            };
        }
        // The last child, a comment beside it: the comma goes before the
        // comment, where it has none, and the new child on a line after it.
        let rest = &self.text[previous..line_end];
        if rest.trim_start_matches(layout::BLANK).starts_with(',') {
            (line_end..line_end, format!("\n{indent}{written}"))
        } else {
            (
                previous..line_end,
                format!("{comma}{rest}\n{indent}{written}"),
            )
        }
    }

    /// Whether nothing but white space stands before `at` on its line.
    fn begins_line(&self, at: usize) -> bool {
        self.text[layout::line_start(self.text, at)..at]
            .trim_matches(layout::BLANK)
            .is_empty()
    }

    /// Where the text a child of a flow collection that ends at `end` owns
    /// ends: the end of its line, where a comment follows it there -- after
    /// its comma, where it has one -- and `end` otherwise.
    fn flow_own_end(&self, end: usize) -> usize {
        let line_end = layout::line_end(self.text, end);
        let rest = self.text[end..line_end].trim_start_matches(layout::BLANK);
        let rest = rest
            .strip_prefix(',')
            .unwrap_or(rest)
            .trim_start_matches(layout::BLANK);
        if rest.starts_with('#') { line_end } else { end }
    }

    /// Where the white space and the comma after a flow child's own text,
    /// ending at `own`, end on its line: taken with the last child, they
    /// would leave `[,]`, or a tab first on its line.
    fn flow_trailing(&self, own: usize) -> usize {
        let blank = [' ', '\t'];
        let rest = &self.text[own..layout::line_end(self.text, own)];
        let after = rest.trim_start_matches(blank);
        let after = after
            .strip_prefix(',')
            .unwrap_or(after)
            .trim_start_matches(blank);
        own + rest.len() - after.len()
    }

    /// The text that writes `new` where the empty flow collection or the
    /// null `site` is: a block in a block, but a list of single words or
    /// names in flow style, as the canonical form writes them.
    fn made(
        &self,
        site: &Site<'_>,
        path: &Path,
        new: New<'_>,
    ) -> Result<(Range<usize>, String), Error> {
        let node = site.node;
        let flow = new.flow();
        let line_end = layout::line_end(self.text, node.end);
        let rest = &self.text[node.end..line_end];
        let space = Self::lead(site);
        // A list of single words or names is written in flow style, every
        // other new collection in a block as a block.
        let words = new.words();
        // An empty flow collection with comments inside keeps them: the
        // child goes in after its opening bracket.
        let commented = node.is_flow() && self.text[node.start..node.end].contains('#');
        if commented || (node.is_flow() && words) {
            let flow = flow.map_err(|why| unwritable(path, why))?;
            let inner = &flow[1..flow.len() - 1];
            return Ok((node.start + 1..node.start + 1, inner.to_owned()));
        }
        if site.context() == Context::Flow || words {
            let flow = flow.map_err(|why| unwritable(path, why))?;
            return Ok((node.start..node.end, format!("{space}{flow}")));
        }
        // A block: under the key it is the value of, after the dash of the
        // item it is, or the document's root.
        let parent = site.parent();
        let column = parent.map_or(0, |step| self.column(step.child(step.index).0));
        let (indent, dash) = match parent.map(|step| step.children) {
            None => (0, 0),
            Some(Children::Entries(_)) => (column + self.style.step, column + self.style.dashes),
            // Where the block begins at the null -- nothing beside it -- its
            // later lines stand under its first: at the null's own column,
            // which white space or a line break may put elsewhere than two
            // past the dash, `-  ~` or `-\n ~`.
            Some(Children::Items(_)) if rest.trim_start_matches(layout::BLANK).is_empty() => {
                let at = self.column(node.start) + space.len();
                (at, at)
            }
            Some(Children::Items(_)) => (column + 2, column + 2),
        };
        let lines = new
            .block(indent, dash, self.style)
            .map_err(|why| unwritable(path, why))?;
        let joined = lines.join("\n");
        // A comment beside the null stays on its line, and the block begins
        // on the line after it.
        let said = rest.trim_start_matches(layout::BLANK);
        let said = if said.is_empty() {
            String::new()
        } else {
            format!(" {said}")
        };
        Ok(match parent {
            Some(Step {
                children: Children::Entries(entries),
                index,
                ..
            }) => {
                let colon = colon_end(self.text, &entries[index].key);
                // A null on a line after its key, below a comment: the block
                // would be written over the comment.
                if self
                    .text
                    .get(colon..node.start)
                    .is_some_and(|between| between.contains('#'))
                {
                    return Err(unwritable(
                        path,
                        "its null stands below a comment on the lines after its key",
                    ));
                }
                (colon..line_end, format!("{said}\n{joined}"))
            }
            // White space after the null goes with it: the block's last
            // line would end in it.
            Some(_) if said.is_empty() => (
                node.start..line_end,
                format!("{space}{}", &joined[indent..]),
            ),
            Some(_) => (node.start..line_end, format!("{said}\n{joined}")),
            // From its line's start: the block's later lines are written at
            // the first column, and so is its first. A root begins its line:
            // nothing but a byte order mark, which the editor reads past, may
            // stand before it, the reader refusing `---`.
            None if said.is_empty() => {
                (layout::line_start(self.text, node.start)..line_end, joined)
            }
            // The comment keeps its place, first on its line.
            None => (
                node.start..line_end,
                format!("{}\n{joined}", said.trim_start_matches(layout::BLANK)),
            ),
        })
    }

    /// [`Operation::Remove`].
    fn remove(&self, site: &Site<'_>, path: &Path) -> Result<Planned, Error> {
        let Some(parent) = site.parent() else {
            return Err(unwritable(path, "the root is not removed"));
        };
        let (count, index) = (parent.count(), parent.index);
        let (start, _, tail) = parent.child(index);
        let (range, text) = if parent.node.is_flow() {
            self.flow_removed(&parent, index, count)
        } else if count == 1 {
            self.emptied(site, &parent, (start, tail))
        } else if index == 0 && !self.begins_line(start) {
            // The first entry of an item, after its dash: the next takes its
            // place there -- where no comment above the next is its own,
            // which would have to move onto the dash's line.
            let next = parent.child(1).0;
            // A comment line between its own lines and the next's: above
            // the next, or neither's.
            let between = self
                .text
                .get(self.lines_end(tail, self.column(start))..layout::line_start(self.text, next))
                .unwrap_or_default();
            if self.region_start(next, self.column(next)) < layout::line_start(self.text, next)
                || between.contains('#')
            {
                return Err(unwritable(
                    path,
                    "it stands after its item's dash, and the comment above the entry after it \
                     would have to move onto the dash's line",
                ));
            }
            (start..next, String::new())
        } else {
            // Blank lines a block scalar before it keeps (`|+`) are its
            // text: none of them goes, and none after it comes to follow it.
            let (floor, kept) = if index == 0 {
                (0, false)
            } else {
                let (before, end, owned) = parent.child(index - 1);
                (self.lines_end(owned, self.column(before)) + 1, owned > end)
            };
            (
                self.region(start, tail, (index, count), (floor, kept)),
                String::new(),
            )
        };
        let indices = site.indices();
        let mut planned = self.planned(range, text, &indices[..indices.len() - 1], |here| {
            here.children.remove(index);
        });
        planned.owned = self.owned(&parent);
        planned.subject = Some(parent.node.start..parent.node.end);
        Ok(planned)
    }

    /// What the child `parent` takes owns, by the rule every removal is held
    /// to: a child of a block its lines -- the comment lines directly above
    /// it at its column, but for the first entry after an item's dash, and
    /// the comment lines after it indented deeper -- and a child of a flow
    /// collection its text, the comment lines directly above it where it
    /// begins its line, and the comment beside it.
    fn owned(&self, parent: &Step<'_>) -> Range<usize> {
        let (start, end, tail) = parent.child(parent.index);
        let column = self.column(start);
        let through = |end: usize| (end + 1).min(self.text.len());
        if parent.node.is_flow() {
            let from = if self.begins_line(start) {
                self.region_start(start, column)
            } else {
                start
            };
            from..self.flow_own_end(end)
        } else if self.begins_line(start) {
            self.region_start(start, column)..through(self.lines_end(tail, column))
        } else {
            start..through(self.lines_end(tail, column))
        }
    }

    /// The range a child of the flow collection `parent`, the `index`th of
    /// `count`, is removed with, and what stands in its place: its text, its
    /// comma, the comment beside it, and its whole lines where it stands on
    /// lines of its own -- never a comment of a child beside it. The last
    /// child takes the comma of the one before with it, which keeps its
    /// comment.
    fn flow_removed(
        &self,
        parent: &Step<'_>,
        index: usize,
        count: usize,
    ) -> (Range<usize>, String) {
        let (mut range, mut written) = self.flow_removal(parent, index, count);
        // A line a removal leaves beginning with `---` or `...` and a blank
        // or its end reads as a document marker: what moves to the line's
        // first column is written a space in; an item the removal leaves
        // with blanks after it is followed by the comma they stood before,
        // the blanks gone with the item, or keeps the comma after it, which
        // a flow collection may end with.
        let line_start = layout::line_start(self.text, range.start);
        let line = format!(
            "{}{written}{}",
            &self.text[line_start..range.start],
            &self.text[range.end..layout::line_end(self.text, range.end)]
        );
        if marks_a_document(&line) {
            let after = &self.text[range.end..];
            let blanks = after.len() - after.trim_start_matches(layout::BLANK).len();
            if range.start == line_start {
                written.insert(0, ' ');
            } else if written.is_empty() && after[blanks..].starts_with(',') {
                range.end += blanks;
            } else {
                written.insert(0, ',');
            }
        }
        (range, written)
    }

    /// [`Self::flow_removed`]'s range and text, before its line is held to
    /// read as no document marker.
    fn flow_removal(
        &self,
        parent: &Step<'_>,
        index: usize,
        count: usize,
    ) -> (Range<usize>, String) {
        let (start, end, _) = parent.child(index);
        let own = self.flow_own_end(end);
        let line_end = layout::line_end(self.text, own);
        let begins = self.begins_line(start);
        // On lines of its own: nothing after it on its last line but its
        // comma and its comment.
        let rest = self.text[own..line_end].trim_start_matches(layout::BLANK);
        let alone = begins
            && rest
                .strip_prefix(',')
                .unwrap_or(rest)
                .trim_matches(layout::BLANK)
                .is_empty();
        let from = if begins {
            self.region_start(start, self.column(start))
        } else {
            start
        };
        let through = (line_end + 1).min(self.text.len());
        if index + 1 < count {
            let next = parent.child(index + 1).0;
            if alone && self.begins_line(next) {
                // Its lines, and the blank ones up to the next child's: a
                // comment between them is neither's, and stays.
                let next_start = self.region_start(next, self.column(next));
                let blank = self
                    .text
                    .get(through..next_start)
                    .is_some_and(|between| between.trim_matches(layout::BLANK).is_empty());
                let to = if blank { next_start } else { through };
                return (from..to, String::new());
            }
            if self.begins_line(next) {
                // The next child, on a line of its own, keeps the comments
                // above it: this one goes with its comma and its comment.
                return (start..line_end, String::new());
            }
            return (start..next, String::new());
        }
        if count == 1 {
            return if alone {
                (from..through, String::new())
            } else {
                (start..self.flow_trailing(own), String::new())
            };
        }
        let previous = parent.child(index - 1).1;
        let previous_end = layout::line_end(self.text, previous);
        let rest = &self.text[previous..previous_end];
        let between_blank = self
            .text
            .get(previous_end + 1..from)
            .is_some_and(|between| between.trim_matches(layout::BLANK).is_empty());
        // A null written as nothing before it ends right after its key's
        // colon: a space stays after the colon, which the reader refuses
        // against a bracket or a comma as `{a:}`. What follows the comma
        // on the null's line is a comment after a blank, or nothing.
        let bare = self.text[..previous].ends_with(':');
        match rest.trim_start_matches(layout::BLANK).strip_prefix(',') {
            Some(after) if alone && between_blank => (previous..line_end, after.to_owned()),
            _ if alone => (from..through, String::new()),
            // The bracket follows it on its line: its text goes, the line
            // and the comma before it stay.
            _ if begins => (start..self.flow_trailing(own), String::new()),
            _ if bare => (previous..own, " ".to_owned()),
            _ => (previous..own, String::new()),
        }
    }

    /// What a block collection `parent` whose one child -- at `(start,
    /// tail)` -- is removed becomes: nothing at the root, where it is a
    /// mapping -- an empty document reads as one -- and `{}` or `[]`
    /// elsewhere.
    fn emptied(
        &self,
        site: &Site<'_>,
        parent: &Step<'_>,
        (start, tail): (usize, usize),
    ) -> (Range<usize>, String) {
        let column = self.column(start);
        let end = self.lines_end(tail, column);
        let empty = match parent.children {
            Children::Entries(_) => "{}",
            Children::Items(_) => "[]",
        };
        let outer = site
            .steps
            .len()
            .checked_sub(2)
            .map(|outer| site.steps[outer]);
        match outer {
            None => {
                let from = self.region_start(start, column);
                let to = (end + 1).min(self.text.len());
                // An empty document reads as an empty mapping -- but after
                // `---`, where the parser reads a null.
                let started = self.text[..from]
                    .lines()
                    .any(|line| line.starts_with("---"));
                let text = if empty == "{}" && !started {
                    String::new()
                } else {
                    format!("{empty}\n")
                };
                (from..to, text)
            }
            Some(Step {
                children: Children::Entries(entries),
                index,
                ..
            }) => {
                // The key's line keeps what follows its colon -- a comment
                // -- after the empty collection, and what stands between it
                // and the child's own lines stays as it is.
                let colon = colon_end(self.text, &entries[index].key);
                let key_line_end = layout::line_end(self.text, colon);
                let said = self.text[colon..key_line_end].trim_matches(layout::BLANK);
                let said = if said.is_empty() {
                    String::new()
                } else {
                    format!(" {said}")
                };
                let from = self.region_start(start, column);
                let between = self
                    .text
                    .get(key_line_end..from.saturating_sub(1))
                    .unwrap_or_default();
                (colon..end, format!(" {empty}{said}{between}"))
            }
            Some(Step {
                children: Children::Items(_),
                ..
            }) => (parent.node.start..end, empty.to_owned()),
        }
    }

    /// The lines of a child of a block collection that begins at `start`
    /// and owns up to `tail`, the `index`th of `count`: with the comments
    /// above it at its column, its line break, and the blank lines that
    /// would otherwise stand twice -- those before it, down to `floor`,
    /// where blank lines follow it or nothing does, those after it where it
    /// is the first or follows a block scalar that keeps its line breaks
    /// (`kept`), which would take them for its text.
    fn region(
        &self,
        start: usize,
        tail: usize,
        (index, count): (usize, usize),
        (floor, kept): (usize, bool),
    ) -> Range<usize> {
        let column = self.column(start);
        let mut from = self.region_start(start, column);
        let mut to = (self.lines_end(tail, column) + 1).min(self.text.len());
        let mut blank_before = from;
        while blank_before > floor {
            let previous = layout::line_start(self.text, blank_before - 1);
            if !self.text[previous..blank_before]
                .trim_matches(layout::BLANK)
                .is_empty()
            {
                break;
            }
            blank_before = previous;
        }
        let mut blank_after = to;
        while blank_after < self.text.len() {
            let end = layout::line_end(self.text, blank_after);
            if !self.text[blank_after..end]
                .trim_matches(layout::BLANK)
                .is_empty()
            {
                break;
            }
            blank_after = (end + 1).min(self.text.len());
        }
        if kept {
            to = blank_after;
        } else if blank_before < from && (blank_after > to || index + 1 == count) {
            from = blank_before;
        } else if index == 0 && blank_after > to {
            to = blank_after;
        }
        from..to
    }

    /// Where the lines of a child that begins at `start`, at `column`,
    /// begin: its line, and the comment lines directly above it at its
    /// column -- but for those that begin the document, or follow its `---`:
    /// the file's own header, never its first entry's.
    fn region_start(&self, start: usize, column: usize) -> usize {
        let own = layout::line_start(self.text, start);
        let mut from = own;
        while from > 0 {
            let previous = layout::line_start(self.text, from - 1);
            let line = &self.text[previous..from - 1];
            let trimmed = line.trim_start_matches(layout::BLANK);
            if trimmed.starts_with('#') && line.len() - trimmed.len() == column {
                from = previous;
            } else {
                break;
            }
        }
        let header = from == 0
            || self.text[layout::line_start(self.text, from - 1)..from - 1].starts_with("---");
        if from < own && header { own } else { from }
    }

    /// Where the lines of a child at `column` that owns up to `tail` end:
    /// the end of the line `tail` is on -- or of the line before, where
    /// `tail` begins one -- and of the comment lines after it indented
    /// deeper than `column`.
    fn lines_end(&self, tail: usize, column: usize) -> usize {
        let mut end = if tail > 0 && self.text.as_bytes()[tail - 1] == b'\n' {
            tail - 1
        } else {
            layout::line_end(self.text, tail)
        };
        while end < self.text.len() {
            let next = end + 1;
            let next_end = layout::line_end(self.text, next);
            let line = &self.text[next..next_end];
            let trimmed = line.trim_start_matches(layout::BLANK);
            if trimmed.starts_with('#') && line.len() - trimmed.len() > column {
                end = next_end;
            } else {
                break;
            }
        }
        end
    }

    /// How deep the first line after the line `at` ends that is not blank
    /// stands; nothing after it stands at no depth.
    fn first_written_depth(&self, at: usize) -> usize {
        self.text[at..]
            .lines()
            .skip(1)
            .find(|line| !line.trim_matches(layout::BLANK).is_empty())
            .map_or(0, |line| {
                line.len() - line.trim_start_matches(layout::BLANK).len()
            })
    }

    /// [`Operation::Rename`].
    fn rename(&self, site: &Site<'_>, path: &Path, key: &str) -> Result<Planned, Error> {
        let Some(Step {
            children: Children::Entries(entries),
            index,
            ..
        }) = site.parent()
        else {
            return Err(mismatched(path, "an entry of a mapping"));
        };
        if entries
            .iter()
            .enumerate()
            .any(|(other, entry)| other != index && entry.key.text() == Some(key))
        {
            return Err(Error::Exists {
                path: path.to_string(),
                key: key.to_owned(),
            });
        }
        let old = &entries[index].key;
        // A quoted key may have its `:` with no space after it, `{'a':1}`
        // or `{'a' :1}`; a plain one written there would take the colon
        // in, or be refused.
        let colon_after = self.text[old.end..]
            .trim_start_matches([' ', '\t'])
            .strip_prefix(':')
            .is_some_and(|after| !after.is_empty() && !after.starts_with([' ', '\t', '\n']));
        let written = if colon_after {
            render::key_before_a_colon(key, site.context())
        } else {
            render::key(key, site.context())
        }
        .map_err(|why| unwritable(path, why))?;
        let indices = site.indices();
        let mut planned = self.planned(
            old.start..old.end,
            written,
            &indices[..indices.len() - 1],
            |here| key.clone_into(&mut here.children[index].0),
        );
        planned.subject = Some(old.start..old.end);
        Ok(planned)
    }

    /// [`Operation::Comment`].
    fn comment(&self, site: &Site<'_>, path: &Path, text: &str) -> Result<Planned, Error> {
        if let Some((place, character)) = text
            .chars()
            .enumerate()
            .find(|(_, character)| atomos_yaml::write::escaped(*character))
        {
            return Err(Error::Unescapable {
                path: path.to_string(),
                character,
                place: place + 1,
            });
        }
        let at = match site.parent() {
            Some(step) if !step.node.is_flow() => step.child(step.index).0,
            _ => {
                return Err(unwritable(
                    path,
                    "a comment stands above an entry or an item of a block",
                ));
            }
        };
        let line_start = layout::line_start(self.text, at);
        if !self.text[line_start..at]
            .trim_matches(layout::BLANK)
            .is_empty()
        {
            return Err(unwritable(
                path,
                "it shares its line with its item's dash: the comment is the item's",
            ));
        }
        let column = at - line_start;
        if line_start > 0 {
            let previous = layout::line_start(self.text, line_start - 1);
            let line = &self.text[previous..line_start - 1];
            let trimmed = line.trim_start_matches(layout::BLANK);
            if trimmed.starts_with('#') && line.len() - trimmed.len() == column {
                return Err(Error::Commented {
                    path: path.to_string(),
                });
            }
        }
        let said = if text.is_empty() {
            "#".to_owned()
        } else {
            format!("# {text}")
        };
        let mut planned = self.planned(
            line_start..line_start,
            format!("{}{said}\n", " ".repeat(column)),
            &[],
            |_| {},
        );
        planned.comment = Some(at);
        Ok(planned)
    }
}

/// The first reference in `text`, a value's text as substitution reads it
/// (decision 0282, T2): a `${` that is no part of a `$${`, up to the `}`
/// that closes it where one does.
fn reference_in(text: &str) -> Option<&str> {
    let mut at = 0;
    while let Some(found) = text[at..].find('$') {
        let dollar = at + found;
        let rest = &text[dollar..];
        if rest.starts_with("$${") {
            at = dollar + "$${".len();
        } else if rest.starts_with("${") {
            return Some(rest.find('}').map_or(rest, |end| &rest[..=end]));
        } else {
            at = dollar + 1;
        }
    }
    None
}

/// What an empty flow collection or a null gains.
#[derive(Debug, Clone, Copy)]
enum New<'v> {
    /// The entry `key: value`, the mapping's one.
    Entry(&'v str, &'v Value),
    /// The item `value`, the list's one.
    Item(&'v Value),
}

impl New<'_> {
    /// Whether the collection of it is a list of single words or names,
    /// which the canonical form writes in flow style.
    fn words(self) -> bool {
        match self {
            Self::Item(value) => render::words(std::slice::from_ref(value)),
            Self::Entry(..) => false,
        }
    }

    /// The collection of it, as a flow collection.
    fn flow(self) -> Result<String, render::Unwritable> {
        match self {
            Self::Entry(key, value) => Ok(format!(
                "{{{}: {}}}",
                render::key(key, Context::Flow)?,
                render::flow(value)?
            )),
            Self::Item(value) => Ok(format!("[{}]", render::flow(value)?)),
        }
    }

    /// The lines of the collection of it, as a block: an entry's key at
    /// `indent`, an item's dash at `dash`.
    fn block(
        self,
        indent: usize,
        dash: usize,
        style: Style,
    ) -> Result<Vec<String>, render::Unwritable> {
        match self {
            Self::Entry(key, value) => render::entry(key, value, indent, style),
            Self::Item(value) => render::item(value, dash, style),
        }
    }
}

/// The last single value under `node`: itself, or its last child's.
fn last_scalar(node: &Node) -> &Node {
    match &node.shape {
        Shape::Mapping { entries, .. } => entries
            .last()
            .map_or(node, |entry| last_scalar(&entry.value)),
        Shape::Sequence { items, .. } => items.last().map_or(node, |item| last_scalar(&item.node)),
        Shape::Scalar { .. } => node,
    }
}

/// Where the colon after `key` ends.
fn colon_end(text: &str, key: &Node) -> usize {
    key.end + text[key.end..].find(':').map_or(0, |colon| colon + 1)
}

/// Where `key` lands among `keys` by `placement`.
fn position(placement: &Placement, keys: &[&str], key: &str) -> usize {
    let Placement::Ordered(order) = placement else {
        return keys.len();
    };
    let rank = |name: &str| order.iter().position(|ordered| ordered == name);
    let Some(own) = rank(key) else {
        return keys.len();
    };
    if let Some(after) = keys
        .iter()
        .rposition(|other| rank(other).is_some_and(|ranked| ranked < own))
    {
        return after + 1;
    }
    keys.iter()
        .position(|other| rank(other).is_some_and(|ranked| ranked > own))
        .unwrap_or(keys.len())
}

/// Whether `line`, a line's text from its first column, begins with a
/// document marker: `---` or `...`, and after it nothing, a blank or the
/// line's end.
fn marks_a_document(line: &str) -> bool {
    ["---", "..."].iter().any(|marker| {
        line.strip_prefix(marker)
            .is_some_and(|after| after.is_empty() || after.starts_with(layout::BLANK))
    })
}

#[cfg(test)]
mod tests {
    use super::{position, reference_in};
    use crate::edit::Placement;

    #[test]
    fn a_reference_is_a_dollar_brace_that_no_escape_takes() {
        // Decision 0282 T2: `$${` is the characters `${`, every other `${`
        // a reference. Technique: partition by what stands before the
        // brace; oracle: the substitution's reading, written out per case.
        assert_eq!(reference_in("${name}"), Some("${name}"));
        assert_eq!(reference_in("a ${x} b ${y}"), Some("${x}"));
        assert_eq!(reference_in("a ${x"), Some("${x"));
        assert_eq!(reference_in("$${x} ${y}"), Some("${y}"));
        assert_eq!(reference_in("$${x}"), None);
        assert_eq!(reference_in("$$${x}"), None);
        assert_eq!(reference_in("$$$${x}"), None);
        assert_eq!(reference_in("$6$salt$hash {{ x }} {% if %}"), None);
    }

    #[test]
    fn an_entry_lands_after_the_last_key_before_its_own_in_the_order() {
        let order = Placement::Ordered(
            ["name", "key", "created", "expires", "admitted", "renewed"]
                .map(str::to_owned)
                .to_vec(),
        );
        let keys = ["name", "key", "renewed"];
        assert_eq!(position(&order, &keys, "admitted"), 2);
        assert_eq!(position(&order, &["renewed"], "name"), 0);
        assert_eq!(position(&order, &["other"], "name"), 1);
        assert_eq!(position(&order, &keys, "unordered"), 3);
        assert_eq!(position(&Placement::Last, &keys, "name"), 3);
    }
}
