// SPDX-License-Identifier: Apache-2.0

//! The manual's diagrams ([decision 0087]): Graphviz sources in
//! `manual/diagrams/`, drawn into the pages that name them.
//!
//! A page names a diagram on a line of its own, `{{#diagram <name>}}`, and
//! the build puts the drawing of `manual/diagrams/<name>.dot` in its place:
//! a figure with the drawing inline and its caption, the diagram in words
//! within the drawing for whoever cannot see it.
//!
//! - **Drawn by Graphviz, never by this task** (§3): `ci/manual-diagrams.sh`
//!   renders every source to SVG under the target directory by the recipe
//!   `diagrams.recipe` writes down -- the Graphviz, its plugins, its
//!   arguments -- each file named by the SHA-256 of that recipe and the
//!   source together, so that a drawing is the drawing of the source as it
//!   is now, drawn as the recipe now says, or is not there at all -- never
//!   a stale one. Graphviz draws with its own estimates of the type's
//!   widths, not with the machine's fonts, so the same source and the same
//!   Graphviz draw the same bytes on every machine. The recipe's arguments
//!   are the house style (Q-502): rounded boxes, their spacing, the labels'
//!   sizes, a cluster's label at its foot -- a source says its structure
//!   and its words, nothing of how it looks.
//! - **Drawn in the theme's colours**: a source sets no colour and no font
//!   of its own; black is drawn as the text's colour and the canvas is left
//!   out, and `theme/diagrams.css` fills and strokes every shape from the
//!   variables of whichever of mdBook's themes the reader picks, by the
//!   class a source gives it -- [`CLASSES`], each a meaning. A node's first
//!   line is its title and the lines below it its detail, which the build
//!   marks for the stylesheet. Colour is never the only carrier: the words
//!   say each class too (WCAG 2.2, success criterion 1.4.1).
//! - **Sequence diagrams in the same tool**: a graph of the class
//!   `sequence` is a protocol's exchange drawn from the house template --
//!   participants, a column of instants under each, named
//!   `<participant>_<n>`, joined by lifelines, and the messages between
//!   them -- and its words are the participants and then each message, in
//!   order.
//! - **The house style holds**: Graphviz lets the recipe's defaults win
//!   over a default a source sets at its root -- `node [shape=point]`
//!   there draws boxes all the same -- so a source that sets one of them
//!   there is refused, naming the subgraph where it holds.
//! - **Nothing but a drawing**: no link, picture, script or style -- only
//!   the elements and attributes Graphviz draws a graph with, each held to
//!   what it may say; anything else is refused by name.
//! - **Accessible, and nothing shown twice**: the graph's name is the
//!   figure's caption and, by `aria-labelledby`, the drawing's accessible
//!   name -- no SVG `<title>`, which a browser shows as a tooltip; the
//!   diagram in words -- each cluster with what is in it, each edge from its
//!   tail to its head with its label -- is the drawing's `<desc>`, its
//!   accessible description, which a screen reader reads and nobody sees
//!   (WCAG 2.2, success criterion 1.1.1; Q-502). It is made from the same
//!   drawing, so it cannot say anything else.
//!
//! [decision 0087]: ../../../../docs/decisions/0087-the-documentation-explains-the-principles.md

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

use html5ever::tendril::StrTendril;
use html5ever::tokenizer::{
    BufferQueue, Tag, TagKind, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts,
};

use super::Error;

/// Where the sources are, beneath the manual's directory.
pub(super) const SOURCES: &str = "diagrams";

/// Where `ci/manual-diagrams.sh` renders them, beneath the target
/// directory.
pub(super) const RENDERED: &str = "manual/diagrams";

/// The recipe they are drawn by, beneath the manual's directory: the
/// Graphviz, its plugins and its arguments, which `ci/manual-diagrams.sh`
/// reads and draws by, and which names each drawing with its source.
pub(super) const RECIPE: &str = "diagrams.recipe";

/// The line a page names a diagram with, before and after its name.
const DIRECTIVE: (&str, &str) = ("{{#diagram ", "}}");

/// The classes a source may give a node, an edge or a cluster, each a
/// meaning the theme colours, with what the words say of it -- which the
/// drawing says by colour and line alone -- unless its label says so
/// already.
const CLASSES: [(&str, &str); 9] = [
    ("accent", "the subject"),
    ("check", "a check"),
    ("good", "succeeds"),
    ("refused", "refused"),
    ("atomos", "an atomos machine"),
    ("external", "outside atomos"),
    ("store", "stored data"),
    ("planned", "planned"),
    ("reply", "a reply"),
];

/// The classes of a sequence diagram's structure, which the words never
/// say: the graph that is one, an instant on a lifeline, a lifeline. A
/// reply, of [`CLASSES`], is a sequence diagram's alone too.
const SEQUENCE: [&str; 3] = ["sequence", "instant", "lifeline"];

/// The classes only a sequence diagram has, but the graph's own.
const OF_A_SEQUENCE: [&str; 3] = ["instant", "lifeline", "reply"];

/// Whether `class` is one a source may give: a meaning, or a sequence
/// diagram's structure.
fn known(class: &str) -> bool {
    CLASSES.iter().any(|(name, _)| *name == class) || SEQUENCE.contains(&class)
}

/// The classes Graphviz gives the groups it draws.
const GROUPS: [&str; 4] = ["graph", "node", "edge", "cluster"];

/// The font Graphviz is told to measure every label in, which the theme
/// sets in a face of the same widths.
const FONT: &str = "Helvetica,sans-Serif";

/// The elements Graphviz draws a graph with.
const ELEMENTS: [&str; 8] = [
    "svg", "g", "title", "polygon", "polyline", "path", "ellipse", "text",
];

/// The attributes those elements may have, as the HTML tokenizer names
/// them (in lower case).
const ATTRIBUTES: [&str; 22] = [
    "width",
    "height",
    "viewbox",
    "xmlns",
    "xmlns:xlink",
    "id",
    "class",
    "transform",
    "fill",
    "stroke",
    "stroke-width",
    "points",
    "d",
    "cx",
    "cy",
    "rx",
    "ry",
    "x",
    "y",
    "text-anchor",
    "font-family",
    "font-size",
];

/// The attributes left out of the figure: what names a drawing within its
/// own file, or says what the theme says instead.
const LEFT_OUT: [&str; 4] = ["id", "xmlns", "xmlns:xlink", "font-family"];

/// A diagram drawn for a page: the figure, and the diagram in words.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Drawing {
    /// The graph's name: the caption.
    pub(super) caption: String,
    /// The figure, as HTML with no empty line, which a page holds as one
    /// block.
    pub(super) figure: String,
    /// The diagram in words, a line each.
    pub(super) words: Vec<String>,
}

/// One thing the tokenizer read.
#[derive(Debug)]
enum Read {
    /// An element opened: its name, its attributes, and whether it closes
    /// itself.
    Start(String, Vec<(String, String)>, bool),
    /// An element closed.
    End(String),
    /// Text.
    Text(String),
}

/// What the tokenizer hands over, kept in order. Comments, the XML
/// declaration and the document type Graphviz writes are not kept.
#[derive(Default)]
struct Collector {
    read: RefCell<Vec<Read>>,
}

impl TokenSink for Collector {
    type Handle = ();

    fn process_token(&self, token: Token, _: u64) -> TokenSinkResult<()> {
        let read = match token {
            Token::TagToken(Tag {
                kind: TagKind::StartTag,
                name,
                self_closing,
                attrs,
                ..
            }) => Read::Start(
                name.to_string(),
                // The tokenizer reads a name as HTML does, `xmlns:xlink`
                // whole and in lower case.
                attrs
                    .iter()
                    .map(|attribute| {
                        (
                            attribute.name.local.to_string(),
                            attribute.value.to_string(),
                        )
                    })
                    .collect(),
                self_closing,
            ),
            Token::TagToken(Tag {
                kind: TagKind::EndTag,
                name,
                ..
            }) => Read::End(name.to_string()),
            Token::CharacterTokens(text) => Read::Text(text.to_string()),
            _ => return TokenSinkResult::Continue,
        };
        self.read.borrow_mut().push(read);
        TokenSinkResult::Continue
    }
}

/// What an SVG file holds, read in order.
fn tokens(svg: &str) -> Vec<Read> {
    let tokenizer = Tokenizer::new(Collector::default(), TokenizerOpts::default());
    let queue = BufferQueue::default();
    queue.push_back(StrTendril::from(svg));
    let _ = tokenizer.feed(&queue);
    tokenizer.end();
    tokenizer.sink.read.take()
}

/// What Graphviz draws as a group: the graph, a node, an edge, a cluster.
#[derive(Debug, Default)]
struct Group {
    /// Its class: `graph`, `node`, `edge` or `cluster`.
    kind: String,
    /// The classes a source gave it, of [`CLASSES`] and [`SEQUENCE`].
    marks: Vec<String>,
    /// Its title: the graph's name, a node's, an edge's `tail->head`.
    title: String,
    /// The lines of its label.
    label: Vec<String>,
    /// The box its first shape is drawn in: the least and the greatest x
    /// and y.
    extent: Option<[f64; 4]>,
}

impl Group {
    /// Its label as one line, or its title where it has none; then what
    /// its classes say.
    fn named(&self) -> String {
        let mut named = if self.label.is_empty() {
            self.title.clone()
        } else {
            joined(&self.label)
        };
        named.push_str(&self.marked());
        named
    }

    /// Its label's first line, or its title where it has none: what a
    /// sequence diagram's message names a participant by.
    fn headline(&self) -> String {
        self.label
            .iter()
            .map(|line| line.trim())
            .find(|line| !line.is_empty())
            .map_or_else(|| self.title.clone(), str::to_owned)
    }

    /// Whether it has the class `class`.
    fn is(&self, class: &str) -> bool {
        self.marks.iter().any(|mark| mark == class)
    }

    /// What its classes say, in parentheses, where it has any its label
    /// does not say already.
    fn marked(&self) -> String {
        let label = joined(&self.label).to_lowercase();
        let said: Vec<&str> = CLASSES
            .iter()
            .filter(|(class, said)| self.is(class) && !label.contains(said))
            .map(|(_, said)| *said)
            .collect();
        if said.is_empty() {
            String::new()
        } else {
            format!(" ({})", said.join(", "))
        }
    }

    /// The middle of its box.
    fn middle(&self) -> Option<(f64, f64)> {
        self.extent.map(|[left, top, right, bottom]| {
            (f64::midpoint(left, right), f64::midpoint(top, bottom))
        })
    }

    /// Whether `point` is within its box.
    fn holds(&self, (x, y): (f64, f64)) -> bool {
        self.extent.is_some_and(|[left, top, right, bottom]| {
            (left..=right).contains(&x) && (top..=bottom).contains(&y)
        })
    }
}

/// The lines of a label as one: each after a comma, where the line before
/// does not end its own clause, so that "TPM 2.0" over "PCR 7" is read as
/// two things and not as one. A line of white space alone says nothing.
fn joined(lines: &[String]) -> String {
    let mut out = String::new();
    for line in lines
        .iter()
        .map(|line| line.trim())
        .filter(|line| !line.is_empty())
    {
        if !out.is_empty() {
            out.push_str(if out.ends_with([',', ';', '.']) {
                " "
            } else {
                ", "
            });
        }
        out.push_str(line);
    }
    out
}

/// The coordinates a shape is drawn through: every number of its `points`
/// or its path's `d`, in pairs, or its ellipse's box.
fn coordinates(attributes: &[(String, String)]) -> Vec<(f64, f64)> {
    let value = |name: &str| {
        attributes
            .iter()
            .find(|(named, _)| named == name)
            .and_then(|(_, value)| value.parse::<f64>().ok())
    };
    if let (Some(cx), Some(cy), Some(rx), Some(ry)) =
        (value("cx"), value("cy"), value("rx"), value("ry"))
    {
        return vec![(cx - rx, cy - ry), (cx + rx, cy + ry)];
    }
    let numbers: Vec<f64> = attributes
        .iter()
        .filter(|(name, _)| name == "points" || name == "d")
        .flat_map(|(_, value)| {
            value
                .split(|c: char| !(c.is_ascii_digit() || c == '.' || c == '-'))
                .filter_map(|number| number.parse::<f64>().ok())
                .collect::<Vec<_>>()
        })
        .collect();
    numbers
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&[x, y]| (x, y))
        .collect()
}

/// The box `points` lie in.
fn extent(points: &[(f64, f64)]) -> Option<[f64; 4]> {
    let (&(x, y), rest) = points.split_first()?;
    Some(
        rest.iter()
            .fold([x, y, x, y], |[left, top, right, bottom], &(x, y)| {
                [left.min(x), top.min(y), right.max(x), bottom.max(y)]
            }),
    )
}

/// Text as HTML writes it, in an element or in an attribute's quotes.
fn escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            other => out.push(other),
        }
    }
    out
}

/// The widths Graphviz draws lines in by the recipe, as `stroke-width`:
/// a node's outline and an edge, `-Npenwidth` and `-Epenwidth`.
const PEN_WIDTHS: [&str; 2] = ["1.4", "1.2"];

/// What is wrong with one attribute of a drawing, where anything is.
fn attribute_fault(element: &str, name: &str, value: &str) -> Option<String> {
    if name == "stroke-dasharray" {
        return Some(format!(
            "it draws a dashed `{element}`, a style of its own: what is decided and not built \
             is `class=\"planned\"`, which the theme dashes and the words say"
        ));
    }
    if !ATTRIBUTES.contains(&name) {
        return Some(format!(
            "it has an attribute `{name}` on a `{element}`, which no diagram of the manual has"
        ));
    }
    match name {
        "fill" | "stroke" if !matches!(value, "black" | "none") => Some(format!(
            "it sets the colour `{value}`: a diagram is drawn in the theme's, a node, an edge or \
             a cluster given a class by its meaning, {}",
            CLASSES
                .iter()
                .map(|(name, _)| *name)
                .collect::<Vec<_>>()
                .join(", ")
        )),
        "stroke-width" if !PEN_WIDTHS.contains(&value) => Some(format!(
            "it draws a line {value} wide, a style of its own: lines are as wide as {RECIPE} \
             draws them, {}",
            PEN_WIDTHS.join(" and ")
        )),
        "font-family" if value != FONT => Some(format!(
            "it sets the font `{value}`: every label is measured in the one the theme sets, so \
             a diagram sets none"
        )),
        "class" => value
            .split_whitespace()
            .find(|class| !GROUPS.contains(class) && !known(class))
            .map(|class| {
                let meanings: Vec<&str> = CLASSES.iter().map(|(name, _)| *name).collect();
                format!(
                    "it has the class `{class}`, which the theme does not colour: a diagram's \
                     classes are {}, and a sequence diagram's {}",
                    meanings.join(", "),
                    SEQUENCE.join(", ")
                )
            }),
        _ => None,
    }
}

/// How an attribute is written in the figure, where it is: black drawn in
/// the text's colour, and an SVG name in its case.
fn written(name: &str, value: &str) -> Option<String> {
    if LEFT_OUT.contains(&name) {
        return None;
    }
    let name = if name == "viewbox" { "viewBox" } else { name };
    let value = if value == "black" {
        "currentColor"
    } else {
        value
    };
    Some(format!(" {name}=\"{}\"", escaped(value)))
}

/// A drawing read token by token: what it is to be checked against, and
/// the figure's drawing as it is written.
#[derive(Debug, Default)]
struct Reader {
    /// Every way it is not a diagram the manual draws.
    faults: Vec<String>,
    /// The graph, its nodes, edges and clusters, in the order drawn.
    groups: Vec<Group>,
    /// The elements open, each with the group it opened, where it is one.
    open: Vec<Option<usize>>,
    /// The drawing, as the figure holds it.
    body: String,
    /// Whether the text read is a title's, or a label's.
    in_title: bool,
    in_text: bool,
    /// Where in the body each `<svg>` element's content begins: where its
    /// title and its description go.
    opened: Vec<usize>,
}

impl Reader {
    /// The innermost group open.
    fn current(&self) -> Option<usize> {
        self.open.iter().rev().find_map(|at| *at)
    }

    /// An element opened, `closed` where it closes itself.
    fn start(&mut self, name: &str, element: &str, attributes: &[(String, String)], closed: bool) {
        if !ELEMENTS.contains(&element) {
            self.faults.push(format!(
                "it has a `{element}` element, which no diagram of the manual has: a diagram is \
                 only drawn, it links to nothing and loads nothing"
            ));
            return;
        }
        let current = self.current();
        let has = |name: &str, value: &str| attributes.iter().any(|(n, v)| n == name && v == value);
        // The canvas Graphviz lays under the graph: the page's own
        // background is the drawing's.
        if element == "polygon"
            && current.is_some_and(|at| self.groups[at].kind == "graph")
            && has("fill", "white")
            && has("stroke", "transparent")
        {
            return;
        }
        self.faults.extend(
            attributes
                .iter()
                .filter_map(|(attribute, value)| attribute_fault(element, attribute, value)),
        );
        let opened = (element == "g").then(|| {
            let mut classes = attributes
                .iter()
                .find(|(name, _)| name == "class")
                .map(|(_, value)| value.split_whitespace())
                .into_iter()
                .flatten();
            let kind = classes.next().unwrap_or_default();
            self.groups.push(Group {
                kind: kind.to_owned(),
                marks: classes
                    .filter(|class| known(class))
                    .map(str::to_owned)
                    .collect(),
                ..Group::default()
            });
            self.groups.len() - 1
        });
        let shaped = matches!(element, "polygon" | "polyline" | "path" | "ellipse");
        // A node's or a cluster's first line is its title, the lines below
        // it its detail, which the stylesheet sets apart.
        let mut line = None;
        if let Some(group) = current.map(|at| &mut self.groups[at]) {
            match element {
                // One line of the label, which the tokenizer may hand over
                // in pieces.
                "text" => {
                    if matches!(group.kind.as_str(), "node" | "cluster") {
                        line = Some(if group.label.is_empty() {
                            "title"
                        } else {
                            "detail"
                        });
                    }
                    group.label.push(String::new());
                }
                _ if shaped && group.extent.is_none() => {
                    group.extent = extent(&coordinates(attributes));
                }
                _ => {}
            }
        }
        self.in_title |= element == "title";
        self.in_text |= element == "text";
        if !closed {
            self.open.push(opened);
        }
        if element == "title" {
            return;
        }
        let _ = write!(self.body, "<{element}");
        if element == "svg" {
            let _ = write!(
                self.body,
                " role=\"img\" aria-labelledby=\"diagram-{name}-caption\" \
                 aria-describedby=\"diagram-{name}-desc\""
            );
        }
        if let Some(line) = line {
            let _ = write!(self.body, " class=\"{line}\"");
        }
        for (attribute, value) in attributes {
            if ATTRIBUTES.contains(&attribute.as_str()) {
                self.body.extend(written(attribute, value));
            }
        }
        self.body.push_str(if closed { "/>" } else { ">" });
        if element == "svg" {
            self.opened.push(self.body.len());
        }
    }

    /// An element closed.
    fn end(&mut self, element: &str) {
        if !ELEMENTS.contains(&element) {
            return;
        }
        self.open.pop();
        self.in_text &= element != "text";
        if element == "title" {
            self.in_title = false;
        } else {
            let _ = write!(self.body, "</{element}>");
        }
    }

    /// Text: a title's, a label's, or the white space between elements,
    /// which the figure does without.
    fn text(&mut self, text: &str) {
        let current = self.current().map(|at| &mut self.groups[at]);
        if self.in_title {
            if let Some(group) = current {
                group.title.push_str(text);
            }
        } else if self.in_text {
            if let Some(line) = current.and_then(|group| group.label.last_mut()) {
                line.push_str(text);
            }
            self.body.push_str(&escaped(text));
        }
    }
}

/// The drawing Graphviz rendered of the diagram `name`, as `svg`: checked,
/// and made a figure for a page, with its caption and its words.
///
/// # Errors
///
/// Every way it is not a diagram the manual draws, a line each: an element
/// or an attribute Graphviz does not draw a graph with, a colour, a font
/// or a class of its own, no caption, an edge whose ends it cannot name.
pub(super) fn drawn(name: &str, svg: &str) -> Result<Drawing, Vec<String>> {
    let mut reader = Reader::default();
    for read in tokens(svg) {
        match read {
            Read::Start(element, attributes, closed) => {
                reader.start(name, &element, &attributes, closed);
            }
            Read::End(element) => reader.end(&element),
            Read::Text(text) => reader.text(&text),
        }
    }
    let Reader {
        mut faults,
        groups,
        mut body,
        opened,
        ..
    } = reader;
    if opened.len() != 1 {
        faults.push(format!(
            "it holds {} drawings: Graphviz draws one, `<svg>`, of a source",
            opened.len()
        ));
    }
    let caption = groups
        .iter()
        .find(|group| group.kind == "graph")
        .map(|graph| graph.title.trim().to_owned())
        .filter(|title| !title.is_empty() && !title.starts_with('%'))
        .unwrap_or_default();
    if caption.is_empty() {
        faults.push(
            "it has no caption: the graph's name is the figure's, `digraph \"What it shows\" {`"
                .to_owned(),
        );
    }
    let words = words(&groups, &mut faults);
    let (&[at], true) = (opened.as_slice(), faults.is_empty()) else {
        return Err(faults);
    };
    // The drawing's accessible description, first in it as SVG has it:
    // read by a screen reader, shown to nobody. Its accessible name is the
    // figure's caption, which the drawing names by its id: an SVG `<title>`
    // would show as a tooltip besides.
    body.insert_str(
        at,
        &format!(
            "<desc id=\"diagram-{name}-desc\">{}</desc>",
            escaped(&description(&words))
        ),
    );
    // The drawing on one line, and no line empty: a blank line would end
    // the page's HTML block, and the rest would be read as Markdown.
    let figure = format!(
        "<figure class=\"diagram\" id=\"diagram-{name}\">\n{body}\n<figcaption \
         id=\"diagram-{name}-caption\">{}</figcaption>\n</figure>\n",
        escaped(&caption)
    );
    Ok(Drawing {
        caption,
        figure,
        words,
    })
}

/// The diagram in words: each cluster with the nodes drawn within it in
/// parentheses, then each edge from its tail to its head with its label in
/// parentheses, then each node no edge meets -- no colon, after which the
/// style would have a label begin in lower case. What a class colours is
/// said in parentheses after it. An edge whose ends are not two nodes of
/// the drawing is a fault.
///
/// A sequence diagram's words are its participants, then each message in
/// the order drawn, from the participant whose instant it leaves to the one
/// whose instant it reaches, each by its title: its lifelines and its
/// instants are its drawing's structure, and say nothing. An instant not
/// named `<participant>_<n>`, after a participant of the drawing, is a
/// fault, and so is a class of a sequence diagram's in a graph that is
/// none.
fn words(groups: &[Group], faults: &mut Vec<String>) -> Vec<String> {
    let sequence = groups
        .iter()
        .any(|group| group.kind == "graph" && group.is("sequence"));
    if !sequence {
        for group in groups {
            if let Some(class) = OF_A_SEQUENCE.iter().find(|class| group.is(class)) {
                faults.push(format!(
                    "its {} `{}` has the class `{class}`, which only a sequence diagram has: \
                     `digraph \"What it shows\" {{ class=\"sequence\"; ...`",
                    group.kind, group.title
                ));
            }
        }
    }
    let nodes: BTreeMap<&str, &Group> = groups
        .iter()
        .filter(|group| group.kind == "node")
        .map(|node| (node.title.as_str(), node))
        .collect();
    // What each end of an edge stands for: a node itself, or in a sequence
    // diagram, for an instant, the participant whose lifeline it is on.
    let mut standing = nodes.clone();
    if sequence {
        for (name, instant) in nodes.iter().filter(|(_, node)| node.is("instant")) {
            match participant(name, &nodes) {
                Some(participant) => {
                    standing.insert(name, participant);
                }
                None => faults.push(format!(
                    "its instant `{}` is named after no participant: name each instant \
                     `<participant>_<n>`, after a node of the drawing that is no instant",
                    instant.title
                )),
            }
        }
    }
    let mut words = Vec::new();
    for cluster in groups.iter().filter(|group| group.kind == "cluster") {
        let within: Vec<String> = groups
            .iter()
            .filter(|group| group.kind == "node")
            .filter(|node| node.middle().is_some_and(|middle| cluster.holds(middle)))
            .map(Group::named)
            .collect();
        words.push(format!("{} ({})", cluster.named(), within.join("; ")));
    }
    if sequence {
        words.extend(
            groups
                .iter()
                .filter(|group| group.kind == "node" && !group.is("instant"))
                .map(Group::named),
        );
    }
    if sequence {
        faults.extend(crowded(groups, &nodes));
    }
    let mut met = BTreeSet::new();
    for edge in groups
        .iter()
        .filter(|group| group.kind == "edge" && !(sequence && group.is("lifeline")))
    {
        let ends = [("->", "\u{2192}"), ("--", "\u{2013}")]
            .iter()
            .find_map(|(between, said)| {
                edge.title.split_once(between).and_then(|(tail, head)| {
                    Some((standing.get(tail)?, standing.get(head)?, *said, tail, head))
                })
            });
        let Some((tail, head, said, tail_name, head_name)) = ends else {
            faults.push(format!(
                "its edge `{}` does not join two of its nodes by their names: name each node \
                 with letters, digits and `_` alone, and draw no edge to a port",
                edge.title
            ));
            continue;
        };
        met.insert(tail_name);
        met.insert(head_name);

        let label = joined(&edge.label);
        let label = if label.is_empty() {
            String::new()
        } else {
            format!(" ({label})")
        };
        let (tail, head) = if sequence {
            (tail.headline(), head.headline())
        } else {
            (tail.named(), head.named())
        };
        words.push(format!("{tail} {said} {head}{label}{}", edge.marked()));
    }
    if !sequence {
        words.extend(
            groups
                .iter()
                .filter(|group| group.kind == "node" && !met.contains(group.title.as_str()))
                .map(Group::named),
        );
    }
    words
}

/// Every row of a sequence diagram, of `groups` and its `nodes`, that holds
/// a second message, a line each: a message is an edge from an instant,
/// its row the instant's number.
fn crowded(groups: &[Group], nodes: &BTreeMap<&str, &Group>) -> Vec<String> {
    let mut rows: BTreeMap<&str, &str> = BTreeMap::new();
    let mut found = Vec::new();
    let messages = groups
        .iter()
        .filter(|group| group.kind == "edge" && !group.is("lifeline"))
        .filter_map(|edge| {
            let tail = edge.title.split(['-', '>']).next()?;
            let (_, row) = tail.rsplit_once('_')?;
            nodes
                .get(tail)
                .filter(|node| node.is("instant"))
                .map(|_| (row, edge.title.as_str()))
        });
    for (row, title) in messages {
        if let Some(before) = rows.insert(row, title) {
            found.push(format!(
                "its row {row} holds two messages, `{before}` and `{title}`: one message a row, a \
                 message past a participant drawn as two hops, each on its own row"
            ));
        }
    }
    found
}

/// The participant an instant named `name` is on: the node before its
/// last `_`, followed by digits alone, where that node is no instant.
fn participant<'a>(name: &str, nodes: &BTreeMap<&str, &'a Group>) -> Option<&'a Group> {
    let (participant, number) = name.rsplit_once('_')?;
    if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    nodes
        .get(participant)
        .copied()
        .filter(|node| !node.is("instant"))
}

/// The diagram in words as the drawing's description: a sentence a line.
fn description(words: &[String]) -> String {
    words
        .iter()
        .map(|line| {
            if line.ends_with(['.', '?', '!']) {
                line.clone()
            } else {
                format!("{line}.")
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The names of the diagrams in `root`'s `diagrams/`, each a `<name>.dot`;
/// none where there is no such directory.
///
/// # Errors
///
/// A directory that cannot be listed; a file in it that is not a source
/// whose name is lower-case letters, digits and hyphens.
pub(super) fn sources(root: &Path) -> Result<Vec<String>, Error> {
    let directory = root.join(SOURCES);
    let listing = |source| Error::File {
        doing: "listing",
        path: directory.clone(),
        source,
    };
    let entries = match std::fs::read_dir(&directory) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        entries => entries.map_err(listing)?,
    };
    let files = entries
        .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(listing)?;
    sorted_out(files).map_err(Error::Faults)
}

/// The diagrams' names among `files`, those of their directory, in order;
/// or, where any is no diagram's source, each such fault, in the order of
/// the files' names -- the same whatever order the files came in
/// (CONTRIBUTING.md §5d rule 41).
fn sorted_out(mut files: Vec<String>) -> Result<Vec<String>, Vec<String>> {
    files.sort_unstable();
    let mut names = Vec::new();
    let mut faults = Vec::new();
    for file in files {
        match file.strip_suffix(".dot").filter(|name| named(name)) {
            Some(name) => names.push(name.to_owned()),
            None => faults.push(format!(
                "{SOURCES}/{file}: the diagrams' directory holds sources alone, each \
                 `<name>.dot`, its name lower-case letters, digits and hyphens"
            )),
        }
    }
    if faults.is_empty() {
        Ok(names)
    } else {
        Err(faults)
    }
}

/// Whether `name` is a diagram's: lower-case letters, digits and hyphens.
fn named(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The file `ci/manual-diagrams.sh` renders the source `text` to by the
/// recipe `recipe`, beneath `rendered`: named by the SHA-256 of the
/// recipe's SHA-256, in hexadecimal, a line feed, and the source -- so
/// that a drawing of a source by another recipe is never taken for its
/// drawing by this one.
pub(super) fn rendering(rendered: &Path, recipe: &[u8], text: &[u8]) -> std::path::PathBuf {
    let mut keyed = hex::encode(atomos_cryptography::digest::shared(
        atomos_cryptography::digest::Shared::ManualDiagram,
        recipe,
    ))
    .into_bytes();
    keyed.push(b'\n');
    keyed.extend_from_slice(text);
    rendered.join(format!(
        "{}.svg",
        hex::encode(atomos_cryptography::digest::shared(
            atomos_cryptography::digest::Shared::ManualDiagram,
            &keyed
        ))
    ))
}

/// The diagram `name` of the manual in `root`, as `rendered` holds its
/// drawing: read, checked and made a figure.
///
/// # Errors
///
/// A line for a name no diagram can have, a source or a recipe that is not
/// there, a source not rendered as it and the recipe are now, or a drawing
/// that is no diagram of the manual's.
pub(super) fn diagram(root: &Path, rendered: &Path, name: &str) -> Result<Drawing, Vec<String>> {
    if !named(name) {
        return Err(vec![format!(
            "`{name}` is no diagram's name: a diagram is named by its source in the manual's \
             diagrams' directory, in lower-case letters, digits and hyphens"
        )]);
    }
    let source = format!("{SOURCES}/{name}.dot");
    let Ok(text) = std::fs::read(root.join(&source)) else {
        return Err(vec![format!(
            "{source} is not there: a diagram is a source of the manual's diagrams' directory"
        )]);
    };
    let Ok(recipe) = std::fs::read(root.join(RECIPE)) else {
        return Err(vec![format!(
            "{RECIPE} is not there: it says how every diagram is drawn"
        )]);
    };
    let overridden = overridden(
        &String::from_utf8_lossy(&text),
        &String::from_utf8_lossy(&recipe),
    );
    if !overridden.is_empty() {
        return Err(overridden
            .into_iter()
            .map(|fault| format!("{source}: {fault}"))
            .collect());
    }
    let Ok(svg) = std::fs::read_to_string(rendering(rendered, &recipe, &text)) else {
        return Err(vec![format!(
            "{source} is not rendered as it is now: `ci/manual-diagrams.sh` renders it, as \
             `cargo xtask ci docbuild` does"
        )]);
    };
    drawn(name, &svg).map_err(|faults| {
        faults
            .into_iter()
            .map(|fault| format!("{source}: {fault}"))
            .collect()
    })
}

/// A word of a DOT source, as Graphviz's grammar reads one: a name or a
/// number, as `Name`; a quoted string, as `Quoted`, which is never a
/// keyword; or one of `{ } [ ] = ; ,`, as `Mark`. Edge operators, comments
/// and HTML strings are left out.
#[derive(Debug, PartialEq)]
enum Word {
    Name(String),
    Quoted(String),
    Mark(char),
}

/// The words of a DOT source, its comments, its preprocessor lines and its
/// HTML strings left out.
fn dot_words(text: &str) -> Vec<Word> {
    let mut words = Vec::new();
    let mut chars = text.chars().peekable();
    let mut line_start = true;
    while let Some(c) = chars.next() {
        let starts = line_start;
        line_start = c == '\n' || (line_start && c.is_whitespace());
        match c {
            '#' if starts => {
                chars.by_ref().find(|&c| c == '\n');
                line_start = true;
            }
            '/' if chars.peek() == Some(&'/') => {
                chars.by_ref().find(|&c| c == '\n');
                line_start = true;
            }
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                let mut last = ' ';
                for c in chars.by_ref() {
                    if last == '*' && c == '/' {
                        break;
                    }
                    last = c;
                }
            }
            '"' => {
                let mut quoted = String::new();
                while let Some(c) = chars.next() {
                    match c {
                        '"' => break,
                        '\\' => quoted.extend(chars.next()),
                        _ => quoted.push(c),
                    }
                }
                words.push(Word::Quoted(quoted));
            }
            '<' => {
                let mut depth = 1;
                for c in chars.by_ref() {
                    depth += match c {
                        '<' => 1,
                        '>' => -1,
                        _ => 0,
                    };
                    if depth == 0 {
                        break;
                    }
                }
            }
            '{' | '}' | '[' | ']' | '=' | ';' | ',' => words.push(Word::Mark(c)),
            _ if c.is_alphanumeric() || c == '_' || c == '.' => {
                let mut name = String::from(c);
                while let Some(&next) = chars.peek() {
                    if !(next.is_alphanumeric() || next == '_' || next == '.') {
                        break;
                    }
                    name.push(next);
                    chars.next();
                }
                words.push(Word::Name(name));
            }
            _ => {}
        }
    }
    words
}

/// Every default the DOT source `text` sets at its root that the recipe
/// `recipe` sets too -- a graph's attribute, or one of `node [...]`,
/// `edge [...]` or `graph [...]` -- where the recipe's wins and the
/// source's does nothing, a line each. The recipe is read as
/// `ci/manual-diagrams.sh` reads it: a setting a line, its name and its
/// value parted by white space, the last `arguments` line the one used.
fn overridden(text: &str, recipe: &str) -> Vec<String> {
    let set: BTreeSet<(char, &str)> = recipe
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            (words.next() == Some("arguments")).then_some(words)
        })
        .next_back()
        .into_iter()
        .flatten()
        .filter_map(|argument| {
            let argument = argument.strip_prefix('-')?;
            let kind = argument
                .chars()
                .next()
                .filter(|kind| "GNE".contains(*kind))?;
            Some((kind, argument[1..].split('=').next().unwrap_or_default()))
        })
        .collect();
    let words = dot_words(text);
    let mut found = Vec::new();
    let mut depth = 0_usize;
    let mut kind = None;
    let mut listed = false;
    for (at, word) in words.iter().enumerate() {
        let next = words.get(at + 1);
        match word {
            Word::Mark('{') => depth += 1,
            Word::Mark('}') => depth = depth.saturating_sub(1),
            Word::Mark('[') => listed = true,
            Word::Mark(']') => (listed, kind) = (false, None),
            Word::Name(name) if depth == 1 && !listed && next == Some(&Word::Mark('[')) => {
                kind = match name.to_ascii_lowercase().as_str() {
                    "node" => Some('N'),
                    "edge" => Some('E'),
                    "graph" => Some('G'),
                    _ => None,
                };
            }
            Word::Name(name) | Word::Quoted(name)
                if depth == 1 && next == Some(&Word::Mark('=')) =>
            {
                let kind = if listed { kind } else { Some('G') };
                if let Some(kind) = kind.filter(|kind| set.contains(&(*kind, name.as_str()))) {
                    let whose = match kind {
                        'N' => "the nodes'",
                        'E' => "the edges'",
                        _ => "the graph's",
                    };
                    found.push(format!(
                        "at its root it sets {whose} `{name}`, which {RECIPE} sets for every \
                         drawing and which wins there: set it in a subgraph, where it holds"
                    ));
                }
            }
            _ => {}
        }
    }
    found
}

/// The fence a line of Markdown opens or closes a fenced code block with,
/// as `CommonMark` reads one: three or more backticks or tildes, indented
/// by three spaces at most; its character and its length.
fn fence(line: &str) -> Option<(char, usize)> {
    let indented = line.len() - line.trim_start_matches(' ').len();
    let line = line.trim_start_matches(' ');
    let mark = line.chars().next().filter(|c| matches!(c, '`' | '~'))?;
    let length = line.chars().take_while(|&c| c == mark).count();
    (indented <= 3 && length >= 3).then_some((mark, length))
}

/// The page `content`, at `at`, with each line `{{#diagram <name>}}` made
/// the figure of its diagram, each name put into `used`; and every diagram
/// that cannot be drawn, or that the page names twice, whose figures would
/// share their anchors -- its line left out, as it is said here. The line
/// is the directive where it begins the line and is no part of a fenced
/// code block: a page that shows the directive shows it as it is.
pub(super) fn inline(
    at: &str,
    content: &str,
    (root, rendered): (&Path, &Path),
    used: &mut BTreeSet<String>,
) -> (String, Vec<String>) {
    let mut faults = Vec::new();
    let mut named = BTreeSet::new();
    let mut page = String::with_capacity(content.len());
    let mut fenced: Option<(char, usize)> = None;
    for line in content.split_inclusive('\n') {
        let opened_or_closed = fence(line);
        match (fenced, opened_or_closed) {
            // A closing fence is of the opening's character, as long or
            // longer, and says nothing after it.
            (Some((mark, length)), Some((closing, at_least)))
                if closing == mark
                    && at_least >= length
                    && line.trim().chars().all(|c| c == mark) =>
            {
                fenced = None;
            }
            (None, Some(opening)) => fenced = Some(opening),
            _ => {}
        }
        let directive = (fenced.is_none() && opened_or_closed.is_none())
            .then(|| line.trim_end())
            .and_then(|line| line.strip_prefix(DIRECTIVE.0))
            .and_then(|rest| rest.strip_suffix(DIRECTIVE.1))
            .map(str::trim);
        let Some(name) = directive else {
            page.push_str(line);
            continue;
        };
        if !named.insert(name.to_owned()) {
            faults.push(format!(
                "{at}: it shows the diagram {name} twice; a page shows a diagram once"
            ));
            continue;
        }
        used.insert(name.to_owned());
        match diagram(root, rendered, name) {
            Ok(drawing) => page.push_str(&drawing.figure),
            Err(found) => faults.extend(found.into_iter().map(|fault| format!("{at}: {fault}"))),
        }
    }
    (page, faults)
}

/// The diagram in words, as a page Vale reads: the caption as its title and
/// a line of the list for each line of the words.
pub(super) fn worded(drawing: &Drawing) -> String {
    let mut page = format!("# {}\n\n", drawing.caption);
    for line in &drawing.words {
        let _ = writeln!(page, "- {line}");
    }
    page
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeSet;
    use std::path::Path;

    use proptest::prelude::{Just, Strategy as _, any, prop_assert, prop_assert_eq, proptest};

    use super::{
        CLASSES, Drawing, Error, Group, PEN_WIDTHS, RECIPE, SEQUENCE, SOURCES, Word, coordinates,
        description, diagram, dot_words, drawn, escaped, extent, fence, inline, joined, known,
        named, overridden, rendering, sorted_out, sources, worded,
    };

    /// What Graphviz 2.42 draws of
    /// `digraph "How a vault opens" { subgraph cluster_boot { label="At boot"; tpm [label="TPM\nPCR 7"]; } tpm -> key [label="unseals", class="accent"]; lone [shape=ellipse]; }`,
    /// as `ci/manual-diagrams.sh` asks it to.
    pub(crate) const SVG: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="no"?>
<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN"
 "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd">
<!-- Generated by graphviz version 2.42.4 (0)
 -->
<!-- Title: How a vault opens Pages: 1 -->
<svg width="241pt" height="139pt"
 viewBox="0.00 0.00 241.00 139.00" xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink">
<g id="graph0" class="graph" transform="scale(1 1) rotate(0) translate(4 135)">
<title>How a vault opens</title>
<polygon fill="white" stroke="transparent" points="-4,4 -4,-135 237,-135 237,4 -4,4"/>
<g id="clust1" class="cluster">
<title>cluster_boot</title>
<polygon fill="none" stroke="black" points="8,-48 8,-123 225,-123 225,-48 8,-48"/>
<text text-anchor="middle" x="116.5" y="-107.8" font-family="Helvetica,sans-Serif" font-size="14.00">At boot</text>
</g>
<!-- tpm -->
<g id="node1" class="node">
<title>tpm</title>
<polygon fill="none" stroke="black" points="80,-92 16,-92 16,-56 80,-56 80,-92"/>
<text text-anchor="middle" x="43" y="-77.8" font-family="Helvetica,sans-Serif" font-size="14.00">TPM</text>
<text text-anchor="middle" x="43" y="-62.8" font-family="Helvetica,sans-Serif" font-size="14.00">PCR 7</text>
</g>
<!-- key -->
<g id="node2" class="node">
<title>key</title>
<polygon fill="none" stroke="black" points="224,-37 156,-37 156,-1 224,-1 224,-37"/>
<text text-anchor="middle" x="190" y="-15.3" font-family="Helvetica,sans-Serif" font-size="14.00">key</text>
</g>
<!-- tpm&#45;&gt;key -->
<g id="edge1" class="edge accent">
<title>tpm&#45;&gt;key</title>
<path fill="none" stroke="black" d="M80.22,-60C100.02,-50 124.69,-30 145.53,-19"/>
<polygon fill="black" stroke="black" points="145.73,-22.5 155.73,-19 145.73,-15.5 145.73,-22.5"/>
<text text-anchor="middle" x="118" y="-42.8" font-family="Helvetica,sans-Serif" font-size="14.00">unseals</text>
</g>
<!-- lone -->
<g id="node3" class="node">
<title>lone</title>
<ellipse fill="none" stroke="black" cx="100" cy="-18" rx="27" ry="18"/>
<text text-anchor="middle" x="100" y="-14.3" font-family="Helvetica,sans-Serif" font-size="14.00">lone</text>
</g>
</g>
</svg>
"#;

    /// What Graphviz 2.42 draws, by the manual's recipe, of a sequence
    /// diagram from the house template: participants `a` ("Asker", "wants
    /// to know") and `b` ("Answerer"), the instants `a_1`, `b_1`, `a_2`,
    /// `b_2` on their lifelines, the message `a_1 -> b_1` ("ask") and the
    /// reply `b_2 -> a_2` ("answer").
    pub(crate) const SEQUENCE_SVG: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="no"?>
<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN"
 "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd">
<!-- Generated by graphviz version 2.42.4 (0)
 -->
<!-- Title: Ask and answer Pages: 1 -->
<svg width="317pt" height="152pt"
 viewBox="0.00 0.00 316.80 151.85" xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink">
<g id="graph0" class="graph sequence" transform="scale(1 1) rotate(0) translate(14.4 137.45)">
<title>Ask and answer</title>
<polygon fill="white" stroke="transparent" points="-14.4,14.4 -14.4,-137.45 302.4,-137.45 302.4,14.4 -14.4,14.4"/>
<!-- a -->
<g id="node1" class="node">
<title>a</title>
<path fill="none" stroke="black" stroke-width="1.4" d="M114,-123.05C114,-123.05 12,-123.05 12,-123.05 6,-123.05 0,-117.05 0,-111.05 0,-111.05 0,-95.05 0,-95.05 0,-89.05 6,-83.05 12,-83.05 12,-83.05 114,-83.05 114,-83.05 120,-83.05 126,-89.05 126,-95.05 126,-95.05 126,-111.05 126,-111.05 126,-117.05 120,-123.05 114,-123.05"/>
<text text-anchor="middle" x="63" y="-106.65" font-family="Helvetica,sans-Serif" font-size="13.00">Asker</text>
<text text-anchor="middle" x="63" y="-92.65" font-family="Helvetica,sans-Serif" font-size="13.00">wants to know</text>
</g>
<!-- b -->
<g id="node2" class="node">
<title>b</title>
<path fill="none" stroke="black" stroke-width="1.4" d="M276,-121.05C276,-121.05 202,-121.05 202,-121.05 196,-121.05 190,-115.05 190,-109.05 190,-109.05 190,-97.05 190,-97.05 190,-91.05 196,-85.05 202,-85.05 202,-85.05 276,-85.05 276,-85.05 282,-85.05 288,-91.05 288,-97.05 288,-97.05 288,-109.05 288,-109.05 288,-115.05 282,-121.05 276,-121.05"/>
<text text-anchor="middle" x="239" y="-99.65" font-family="Helvetica,sans-Serif" font-size="13.00">Answerer</text>
</g>
<!-- a&#45;&gt;b -->
<!-- a_1 -->
<g id="node3" class="node instant">
<title>a_1</title>
<ellipse fill="black" stroke="black" stroke-width="1.4" cx="63" cy="-44.25" rx="1.8" ry="1.8"/>
</g>
<!-- a&#45;&gt;a_1 -->
<g id="edge4" class="edge lifeline">
<title>a&#45;&gt;a_1</title>
<path fill="none" stroke="black" stroke-width="1.2" d="M63,-82.82C63,-68.4 63,-50.45 63,-46.18"/>
</g>
<!-- b_1 -->
<g id="node4" class="node instant">
<title>b_1</title>
<ellipse fill="black" stroke="black" stroke-width="1.4" cx="239" cy="-44.25" rx="1.8" ry="1.8"/>
</g>
<!-- b&#45;&gt;b_1 -->
<g id="edge6" class="edge lifeline">
<title>b&#45;&gt;b_1</title>
<path fill="none" stroke="black" stroke-width="1.2" d="M239,-85C239,-70.36 239,-50.9 239,-46.27"/>
</g>
<!-- a_1&#45;&gt;b_1 -->
<!-- a_1&#45;&gt;b_1 -->
<g id="edge8" class="edge">
<title>a_1&#45;&gt;b_1</title>
<path fill="none" stroke="black" stroke-width="1.2" d="M64.98,-44.25C81.48,-44.25 196.54,-44.25 229.94,-44.25"/>
<polygon fill="black" stroke="black" stroke-width="1.2" points="230.04,-46.7 237.04,-44.25 230.04,-41.8 230.04,-46.7"/>
<text text-anchor="middle" x="151" y="-50.45" font-family="Helvetica,sans-Serif" font-size="11.00">ask</text>
</g>
<!-- a_2 -->
<g id="node5" class="node instant">
<title>a_2</title>
<ellipse fill="black" stroke="black" stroke-width="1.4" cx="63" cy="-3.65" rx="1.8" ry="1.8"/>
</g>
<!-- a_1&#45;&gt;a_2 -->
<g id="edge5" class="edge lifeline">
<title>a_1&#45;&gt;a_2</title>
<path fill="none" stroke="black" stroke-width="1.2" d="M63,-42.29C63,-37.09 63,-12.17 63,-6.02"/>
</g>
<!-- b_2 -->
<g id="node6" class="node instant">
<title>b_2</title>
<ellipse fill="black" stroke="black" stroke-width="1.4" cx="239" cy="-3.65" rx="1.8" ry="1.8"/>
</g>
<!-- b_1&#45;&gt;b_2 -->
<g id="edge7" class="edge lifeline">
<title>b_1&#45;&gt;b_2</title>
<path fill="none" stroke="black" stroke-width="1.2" d="M239,-42.29C239,-37.09 239,-12.17 239,-6.02"/>
</g>
<!-- a_2&#45;&gt;b_2 -->
<!-- b_2&#45;&gt;a_2 -->
<g id="edge9" class="edge reply">
<title>b_2&#45;&gt;a_2</title>
<path fill="none" stroke="black" stroke-width="1.2" d="M237.04,-3.65C220.6,-3.65 105.54,-3.65 72.09,-3.65"/>
<polygon fill="black" stroke="black" stroke-width="1.2" points="71.98,-1.2 64.98,-3.65 71.98,-6.1 71.98,-1.2"/>
<text text-anchor="middle" x="151" y="-9.85" font-family="Helvetica,sans-Serif" font-size="11.00">answer</text>
</g>
</g>
</svg>
"#;

    /// `SVG` with `from` made `to`, which is to be in it.
    fn changed(from: &str, to: &str) -> String {
        assert!(SVG.contains(from), "{from}");
        SVG.replacen(from, to, 1)
    }

    /// A drawing's faults, which it is to have.
    fn faults(svg: &str) -> Vec<String> {
        drawn("vault", svg).expect_err("refused")
    }

    #[test]
    fn a_drawing_is_made_a_figure_with_its_caption_its_words_hidden_within_it() {
        let Drawing {
            caption,
            figure,
            words,
        } = drawn("vault", SVG).expect("drawn");
        assert_eq!(caption, "How a vault opens");
        assert_eq!(
            words,
            [
                "At boot (TPM, PCR 7)",
                "TPM, PCR 7 \u{2192} key (unseals) (the subject)",
                "lone",
            ]
        );
        assert!(
            figure.starts_with(
                "<figure class=\"diagram\" id=\"diagram-vault\">\n<svg role=\"img\" \
                 aria-labelledby=\"diagram-vault-caption\" aria-describedby=\"diagram-vault-desc\" \
                 width=\"241pt\" height=\"139pt\" viewBox=\"0.00 0.00 241.00 139.00\"><desc \
                 id=\"diagram-vault-desc\">At boot (TPM, PCR 7). TPM, PCR 7 \u{2192} key (unseals) \
                 (the subject). lone.</desc><g class=\"graph\""
            ),
            "the caption the drawing's name, the words its description: {figure}"
        );
        assert!(figure.contains("<g class=\"edge accent\">"), "{figure}");
        assert!(figure.contains("stroke=\"currentColor\""), "{figure}");
        assert!(
            figure.ends_with(
                "\n<figcaption id=\"diagram-vault-caption\">How a vault opens</figcaption>\n\
                 </figure>\n"
            ),
            "{figure}"
        );
        // A node's first line is its title, the lines below its detail; a
        // cluster's label is its title; an edge's label is neither.
        assert!(
            figure.contains("<text class=\"title\" text-anchor=\"middle\" x=\"43\" y=\"-77.8\" font-size=\"14.00\">TPM</text><text class=\"detail\" text-anchor=\"middle\" x=\"43\" y=\"-62.8\" font-size=\"14.00\">PCR 7</text>"),
            "{figure}"
        );
        assert!(
            figure.contains("<text class=\"title\" text-anchor=\"middle\" x=\"116.5\""),
            "{figure}"
        );
        assert!(
            figure.contains("<text text-anchor=\"middle\" x=\"118\""),
            "{figure}"
        );
        for gone in [
            "black",
            "white",
            "<details",
            "<ul",
            "id=\"graph0\"",
            "<title>",
            "font-family",
            "<!--",
            "<?xml",
            "DOCTYPE",
            "xmlns",
        ] {
            assert!(!figure.contains(gone), "{gone}: {figure}");
        }
        assert_eq!(
            figure.matches("<title").count(),
            0,
            "no tooltip, the caption the drawing's name: {figure}"
        );
        assert!(
            figure.lines().all(|line| !line.trim().is_empty()),
            "no line ends the page's HTML block: {figure}"
        );
    }

    #[test]
    fn the_description_is_a_sentence_a_line() {
        assert_eq!(
            description(&["one".into(), "two.".into(), "three?".into(), "four!".into()]),
            "one. two. three? four!"
        );
        assert_eq!(description(&[]), "");
    }

    #[test]
    fn a_class_the_label_says_already_is_not_said_again() {
        let svg = changed(
            "class=\"node\">\n<title>tpm",
            "class=\"node refused planned\">\n<title>tpm",
        )
        .replacen(">PCR 7<", ">refused, as planned<", 1);
        let drawing = drawn("vault", &svg).expect("drawn");
        assert_eq!(drawing.words[0], "At boot (TPM, refused, as planned)");
        let svg = changed(
            "class=\"node\">\n<title>tpm",
            "class=\"node check good atomos external store\">\n<title>tpm",
        );
        assert_eq!(
            drawn("vault", &svg).expect("drawn").words[0],
            "At boot (TPM, PCR 7 (a check, succeeds, an atomos machine, outside atomos, stored \
             data))"
        );
    }

    #[test]
    fn an_undirected_edge_is_said_with_a_dash() {
        let drawing = drawn(
            "vault",
            &changed(
                "<title>tpm&#45;&gt;key</title>",
                "<title>tpm&#45;&#45;key</title>",
            ),
        )
        .expect("drawn");
        assert_eq!(
            drawing.words[1],
            "TPM, PCR 7 \u{2013} key (unseals) (the subject)"
        );
        let unlabelled = changed(
            r#"<text text-anchor="middle" x="118" y="-42.8" font-family="Helvetica,sans-Serif" font-size="14.00">unseals</text>"#,
            "",
        );
        assert_eq!(
            drawn("vault", &unlabelled).expect("drawn").words[1],
            "TPM, PCR 7 \u{2192} key (the subject)"
        );
    }

    #[test]
    fn what_a_class_colours_the_words_say() {
        // A node, a cluster and an edge: each says what its colour says,
        // and a class the words do not know -- Graphviz's own -- nothing.
        let svg = changed(
            "class=\"node\">\n<title>tpm",
            "class=\"node refused\">\n<title>tpm",
        );
        let svg = svg.replacen("class=\"cluster\"", "class=\"cluster accent\"", 1);
        let svg = svg.replacen("class=\"edge accent\"", "class=\"edge accent refused\"", 1);
        let drawing = drawn("vault", &svg).expect("drawn");
        assert_eq!(
            drawing.words,
            [
                "At boot (the subject) (TPM, PCR 7 (refused))",
                "TPM, PCR 7 (refused) \u{2192} key (unseals) (the subject, refused)",
                "lone",
            ]
        );
    }

    #[test]
    fn a_label_s_lines_are_read_as_a_list() {
        let lines = |lines: &[&str]| -> Vec<String> {
            lines.iter().map(|line| (*line).to_owned()).collect()
        };
        assert_eq!(
            joined(&lines(&["TPM 2.0", "PCR 7, 11 and 12"])),
            "TPM 2.0, PCR 7, 11 and 12"
        );
        assert_eq!(
            joined(&lines(&["over its ceiling,", "or not allowed"])),
            "over its ceiling, or not allowed"
        );
        assert_eq!(
            joined(&lines(&["one;", " two.", "three ", " "])),
            "one; two. three"
        );
        assert_eq!(joined(&[]), "");
    }

    #[test]
    fn a_node_without_a_label_is_said_by_its_name() {
        let drawing = drawn(
            "vault",
            &changed(
                r#"<text text-anchor="middle" x="100" y="-14.3" font-family="Helvetica,sans-Serif" font-size="14.00">lone</text>"#,
                "",
            ),
        )
        .expect("drawn");
        assert_eq!(drawing.words[2], "lone");
    }

    #[test]
    fn a_link_a_picture_or_a_script_is_refused_by_name() {
        let found = faults(&changed(
            "<g id=\"node3\" class=\"node\">",
            "<a href=\"https://example.org\"><image href=\"x.png\"/></a><script>alert(1)</script><g id=\"node3\" class=\"node\">",
        ));
        for element in ["a", "image", "script"] {
            assert!(
                found.iter().any(|fault| fault.starts_with(&format!(
                    "it has a `{element}` element, which no diagram of the manual has"
                ))),
                "{element}: {found:?}"
            );
        }
        let found = faults(&changed("<ellipse ", "<ellipse onclick=\"x\" "));
        assert_eq!(
            found,
            ["it has an attribute `onclick` on a `ellipse`, which no diagram of the manual has"]
        );
    }

    #[test]
    fn a_colour_a_font_or_a_class_of_its_own_is_refused() {
        let found = faults(&changed(
            "<ellipse fill=\"none\"",
            "<ellipse fill=\"lightgrey\"",
        ));
        assert!(
            found[0].starts_with("it sets the colour `lightgrey`"),
            "{found:?}"
        );
        let found = faults(&changed(
            "font-family=\"Helvetica,sans-Serif\" font-size=\"14.00\">lone",
            "font-family=\"Times,serif\" font-size=\"14.00\">lone",
        ));
        assert!(
            found[0].starts_with("it sets the font `Times,serif`"),
            "{found:?}"
        );
        let found = faults(&changed("class=\"edge accent\"", "class=\"edge loud\""));
        assert!(
            found[0].starts_with("it has the class `loud`, which the theme does not colour"),
            "{found:?}"
        );
    }

    #[test]
    fn a_line_dashed_or_as_wide_as_the_recipe_does_not_draw_is_refused() {
        let found = faults(&changed(
            "<path fill=\"none\" stroke=\"black\" d=\"M80.22",
            "<path fill=\"none\" stroke=\"black\" stroke-dasharray=\"5,2\" d=\"M80.22",
        ));
        assert_eq!(
            found,
            [
                "it draws a dashed `path`, a style of its own: what is decided and not built is \
              `class=\"planned\"`, which the theme dashes and the words say"
            ]
        );
        let found = faults(&changed(
            "<path fill=\"none\" stroke=\"black\" d=\"M80.22",
            "<path fill=\"none\" stroke=\"black\" stroke-width=\"3\" d=\"M80.22",
        ));
        assert_eq!(
            found,
            [format!(
                "it draws a line 3 wide, a style of its own: lines are as wide as {RECIPE} draws \
                 them, 1.4 and 1.2"
            )]
        );
        assert!(
            drawn(
                "vault",
                &changed(
                    "<path fill=\"none\" stroke=\"black\" d=\"M80.22",
                    "<path fill=\"none\" stroke=\"black\" stroke-width=\"1.2\" d=\"M80.22",
                ),
            )
            .is_ok()
        );
        // The widths are the recipe's own.
        let recipe = include_str!("../../../../manual/diagrams.recipe");
        for (kind, width) in [("N", PEN_WIDTHS[0]), ("E", PEN_WIDTHS[1])] {
            assert!(
                recipe.contains(&format!(" -{kind}penwidth={width} ")),
                "{kind}"
            );
        }
    }

    #[test]
    fn a_drawing_without_a_caption_is_refused() {
        for title in ["%3", " ", ""] {
            let found = faults(&changed(
                "<title>How a vault opens</title>",
                &format!("<title>{title}</title>"),
            ));
            assert_eq!(
                found,
                [
                    "it has no caption: the graph's name is the figure's, `digraph \"What it shows\" {`"
                ],
                "{title:?}"
            );
        }
        let found = faults("<svg></svg>");
        assert_eq!(found.len(), 1, "{found:?}");
        // A title and a label outside every group name nothing.
        let found = faults("<svg><title>Loose</title><text>loose</text></svg>");
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].starts_with("it has no caption"), "{found:?}");
    }

    #[test]
    fn a_file_with_no_drawing_or_two_is_refused() {
        assert!(
            faults("not a drawing").contains(
                &"it holds 0 drawings: Graphviz draws one, `<svg>`, of a source".to_owned()
            )
        );
        let twice = format!("{SVG}{SVG}");
        assert!(
            faults(&twice).contains(
                &"it holds 2 drawings: Graphviz draws one, `<svg>`, of a source".to_owned()
            )
        );
    }

    #[test]
    fn an_edge_that_joins_no_two_nodes_by_name_is_refused() {
        for title in ["tpm&#45;&gt;elsewhere", "tpm:port&#45;&gt;key", "tpm"] {
            let found = faults(&changed(
                "<title>tpm&#45;&gt;key</title>",
                &format!("<title>{title}</title>"),
            ));
            assert_eq!(found.len(), 1, "{title}: {found:?}");
            assert!(
                found[0].ends_with(
                    "name each node with letters, digits and `_` alone, and draw no edge to a port"
                ),
                "{found:?}"
            );
        }
    }

    #[test]
    fn a_shape_s_box_is_read_from_its_points_its_path_or_its_ellipse() {
        let attributes = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
            pairs
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect()
        };
        assert_eq!(
            extent(&coordinates(&attributes(&[("points", "1,-2 3,4 -5,6")]))),
            Some([-5.0, -2.0, 3.0, 6.0])
        );
        assert_eq!(
            extent(&coordinates(&attributes(&[("d", "M1,2C3,4 5,6 7,8")]))),
            Some([1.0, 2.0, 7.0, 8.0])
        );
        assert_eq!(
            extent(&coordinates(&attributes(&[
                ("cx", "10"),
                ("cy", "-10"),
                ("rx", "2"),
                ("ry", "3"),
            ]))),
            Some([8.0, -13.0, 12.0, -7.0])
        );
        assert_eq!(extent(&coordinates(&attributes(&[("fill", "none")]))), None);
    }

    #[test]
    fn text_is_escaped_as_html_writes_it() {
        assert_eq!(escaped("a & <b> \"c\""), "a &amp; &lt;b&gt; &quot;c&quot;");
    }

    #[test]
    fn the_words_are_a_page_vale_reads() {
        let drawing = drawn("vault", SVG).expect("drawn");
        assert_eq!(
            worded(&drawing),
            "# How a vault opens\n\n- At boot (TPM, PCR 7)\n- TPM, PCR 7 \u{2192} key (unseals) \
             (the subject)\n- lone\n"
        );
    }

    /// A recipe, as a test draws by one.
    pub(crate) const RECIPED: &str = "graphviz 2.42.4\n";

    /// A manual's directory with the diagram sources `named`, each `x.dot`
    /// holding `digraph x {}`, and the recipe [`RECIPED`].
    fn manual(named: &[&str]) -> tempfile::TempDir {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::create_dir(root.path().join("diagrams")).expect("made");
        std::fs::write(root.path().join(RECIPE), RECIPED).expect("written");
        for name in named {
            std::fs::write(root.path().join("diagrams").join(name), "digraph x {}\n")
                .expect("written");
        }
        root
    }

    /// The drawing of every source of the manual in `root`, written where
    /// `ci/manual-diagrams.sh` renders it beneath `rendered`: [`SVG`] for
    /// each, as a test needs a drawing and no Graphviz.
    pub(crate) fn rendered_for(root: &Path, rendered: &Path) {
        std::fs::create_dir_all(rendered).expect("made");
        let recipe = std::fs::read(root.join(RECIPE)).expect("the recipe");
        for name in sources(root).expect("listed") {
            let text = std::fs::read(root.join(format!("diagrams/{name}.dot"))).expect("read");
            std::fs::write(rendering(rendered, &recipe, &text), SVG).expect("written");
        }
    }

    #[test]
    fn a_drawing_is_named_by_the_recipe_and_the_source_together() {
        let here = Path::new("r");
        let name = |recipe: &[u8], text: &[u8]| rendering(here, recipe, text);
        // What ci/manual-diagrams.sh names it, by sha256sum.
        assert_eq!(
            name(b"recipe\n", b"digraph x {}\n"),
            here.join("a04b743bc87098c28c9f327b2a393ffa056e6d1f48f2aea17922925c81cd0fef.svg")
        );
        assert_ne!(name(b"recipe\n", b"a"), name(b"recipe 2\n", b"a"));
        assert_ne!(name(b"recipe\n", b"a"), name(b"recipe\n", b"b"));
        // The line feed between them: no recipe and source run into one
        // another's.
        assert_ne!(name(b"ab", b"c"), name(b"a", b"bc"));
    }

    #[test]
    fn the_sources_are_every_dot_file_by_its_name_and_nothing_else() {
        let root = manual(&["b-two.dot", "a1.dot"]);
        assert_eq!(sources(root.path()).expect("listed"), ["a1", "b-two"]);
        let none = tempfile::tempdir().expect("a directory of the test's own");
        assert_eq!(sources(none.path()).expect("none"), Vec::<String>::new());
        let wrong = manual(&["Upper.dot", "notes.txt", ".dot"]);
        let Err(Error::Faults(found)) = sources(wrong.path()) else {
            panic!("refused");
        };
        // Each said, in the order of the files' names.
        assert_eq!(
            found
                .iter()
                .map(|fault| fault.split(':').next().unwrap_or_default())
                .collect::<Vec<_>>(),
            [".dot", "Upper.dot", "notes.txt"].map(|file| format!("{SOURCES}/{file}")),
            "{found:?}"
        );
        assert!(found.iter().all(|fault| fault.ends_with(
            "the diagrams' directory holds sources alone, each `<name>.dot`, its name lower-case \
             letters, digits and hyphens"
        )));
        let file = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::write(file.path().join("diagrams"), "").expect("written");
        assert!(matches!(
            sources(file.path()),
            Err(Error::File {
                doing: "listing",
                ..
            })
        ));
    }

    #[test]
    fn a_diagram_is_its_source_s_drawing_as_it_is_now_or_none() {
        let root = manual(&["vault.dot"]);
        let rendered = root.path().join("rendered");
        assert_eq!(
            diagram(root.path(), &rendered, "vault").expect_err("not rendered"),
            [
                "diagrams/vault.dot is not rendered as it is now: `ci/manual-diagrams.sh` \
                 renders it, as `cargo xtask ci docbuild` does"
            ]
        );
        rendered_for(root.path(), &rendered);
        assert_eq!(
            diagram(root.path(), &rendered, "vault")
                .expect("drawn")
                .caption,
            "How a vault opens"
        );
        // The recipe changed: the drawing by the old one is not this one's.
        std::fs::write(root.path().join(RECIPE), "graphviz 2.43.0\n").expect("written");
        assert!(diagram(root.path(), &rendered, "vault").is_err());
        std::fs::write(root.path().join(RECIPE), RECIPED).expect("written");
        // The source changed: the drawing of what it was is not its own.
        std::fs::write(root.path().join("diagrams/vault.dot"), "digraph y {}\n").expect("written");
        assert!(diagram(root.path(), &rendered, "vault").is_err());
        assert_eq!(
            diagram(root.path(), &rendered, "absent").expect_err("no source"),
            [
                "diagrams/absent.dot is not there: a diagram is a source of the manual's diagrams' directory"
            ]
        );
        std::fs::write(
            rendering(&rendered, RECIPED.as_bytes(), b"digraph y {}\n"),
            "<svg><title>%0</title></svg>",
        )
        .expect("written");
        let found = diagram(root.path(), &rendered, "vault").expect_err("no caption");
        assert!(found[0].starts_with("diagrams/vault.dot: it "), "{found:?}");
        // A default at the root that the recipe sets, refused before the
        // drawing is looked at.
        std::fs::write(
            root.path().join(RECIPE),
            "graphviz 2.42.4\narguments -Tsvg -Nshape=box\n",
        )
        .expect("written");
        std::fs::write(
            root.path().join("diagrams/vault.dot"),
            "digraph y { node [shape=point]; a }\n",
        )
        .expect("written");
        assert_eq!(
            diagram(root.path(), &rendered, "vault").expect_err("overridden"),
            [format!(
                "diagrams/vault.dot: at its root it sets the nodes' `shape`, which {RECIPE} sets \
                 for every drawing and which wins there: set it in a subgraph, where it holds"
            )]
        );
        std::fs::remove_file(root.path().join(RECIPE)).expect("removed");
        assert_eq!(
            diagram(root.path(), &rendered, "vault").expect_err("no recipe"),
            ["diagrams.recipe is not there: it says how every diagram is drawn"]
        );
    }

    #[test]
    fn a_default_the_recipe_sets_is_refused_at_the_root_and_kept_in_a_subgraph() {
        let recipe = "graphviz 2.42.4\narguments -Tsvg -Gnodesep=0.45 -Glabelloc=b -Nshape=box \
                      -Nstyle=rounded -Epenwidth=1.2 -Earrowsize=0.7\n";
        let source = "digraph \"A caption\" {\n\
                      # a preprocessor line, labelloc=t\n\
                      class=\"sequence\"; labelloc=t;\n\
                      // node [shape=point];\n\
                      /* edge [penwidth=3] */\n\
                      NODE [shape=point, label=<<b>shape=x</b>>];\n\
                      edge [style=invis, arrowsize=1];\n\
                      graph [nodesep=1, rankdir=LR];\n\
                      a -> b [penwidth=2, shape=box];\n\
                      subgraph cluster_a { labelloc=t; node [shape=point]; edge [penwidth=2]; c }\n\
                      x [label=\"say \\\"shape=1\\\"\"];\n\
                      }\n";
        let said = |whose: &str, name: &str| {
            format!(
                "at its root it sets {whose} `{name}`, which {RECIPE} sets for every drawing and \
                 which wins there: set it in a subgraph, where it holds"
            )
        };
        assert_eq!(
            overridden(source, recipe),
            [
                said("the graph's", "labelloc"),
                said("the nodes'", "shape"),
                said("the edges'", "arrowsize"),
                said("the graph's", "nodesep"),
            ]
        );
        assert_eq!(
            overridden(source, "graphviz 2.42.4\n"),
            Vec::<String>::new()
        );
        // The recipe read as the shell reads it: white space of any kind
        // after the setting's name, the last `arguments` line the one used.
        assert_eq!(
            overridden(
                "digraph x { labelloc=t; nodesep=1 }",
                "arguments -Gnodesep=1\n  arguments\t-Glabelloc=b\n# arguments -Gpad=1\n"
            ),
            [said("the graph's", "labelloc")]
        );
        // A quoted word is a name, never a keyword; a quoted attribute is
        // the attribute.
        assert_eq!(
            overridden(
                "digraph x { \"node\" [shape=point]; \"labelloc\"=t }",
                "arguments -Nshape=box -Glabelloc=b\n"
            ),
            [said("the graph's", "labelloc")]
        );
        // The recipe as it is sets 18 defaults, each refused at a root.
        let every = "digraph x { fontname=a; fontsize=1; nodesep=1; ranksep=1; pad=1; newrank=1; \
                     labelloc=t; style=a; node [fontname=a, fontsize=1, shape=a, style=a, \
                     margin=1, penwidth=1]; edge [fontname=a, fontsize=1, penwidth=1, \
                     arrowsize=1] }";
        assert_eq!(
            overridden(every, include_str!("../../../../manual/diagrams.recipe")).len(),
            18
        );
        assert_eq!(
            dot_words("x [label=\"a \\\"b\\\"\"] /* c */ <d<e>> -> y;"),
            [
                Word::Name("x".to_owned()),
                Word::Mark('['),
                Word::Name("label".to_owned()),
                Word::Mark('='),
                Word::Quoted("a \"b\"".to_owned()),
                Word::Mark(']'),
                Word::Name("y".to_owned()),
                Word::Mark(';'),
            ]
        );
    }

    #[test]
    fn a_name_no_diagram_can_have_reads_nothing() {
        // Above the diagrams' directory, or a file in it no source is.
        let root = manual(&["vault.dot"]);
        std::fs::write(root.path().join("secret.dot"), "digraph s {}\n").expect("written");
        for name in ["../secret", "/etc/passwd", "Vault", "", "vault.dot"] {
            assert_eq!(
                diagram(root.path(), &root.path().join("rendered"), name).expect_err("refused"),
                [format!(
                    "`{name}` is no diagram's name: a diagram is named by its source in the \
                     manual's diagrams' directory, in lower-case letters, digits and hyphens"
                )],
                "{name}"
            );
        }
    }

    #[test]
    fn a_fence_is_three_backticks_or_tildes_indented_three_spaces_at_most() {
        assert_eq!(fence("```markdown\n"), Some(('`', 3)));
        assert_eq!(fence("   ~~~~\n"), Some(('~', 4)));
        assert_eq!(
            fence("    ```\n"),
            None,
            "indented four: a code block's line"
        );
        assert_eq!(fence("``\n"), None);
        assert_eq!(fence("text\n"), None);
        assert_eq!(fence(""), None);
    }

    #[test]
    fn a_directive_in_a_code_block_or_not_at_a_line_s_start_is_shown_as_it_is() {
        let root = manual(&["vault.dot"]);
        let rendered = root.path().join("rendered");
        rendered_for(root.path(), &rendered);
        let shown = "```markdown\n{{#diagram vault}}\n```\n\
                     ~~~~\n```\n{{#diagram vault}}\n~~~\n{{#diagram vault}}\n~~~~~\n\
                     \x20   {{#diagram vault}}\n- {{#diagram vault}}\n";
        let mut used = BTreeSet::new();
        let (page, found) = inline("x.md", shown, (root.path(), &rendered), &mut used);
        assert_eq!(page, shown);
        assert!(found.is_empty(), "{found:?}");
        assert!(used.is_empty(), "{used:?}");
        // After the block closes, a directive is one again.
        let (page, found) = inline(
            "x.md",
            "```\n{{#diagram vault}}\n```\n{{#diagram vault}}\n",
            (root.path(), &rendered),
            &mut used,
        );
        assert!(found.is_empty(), "{found:?}");
        assert_eq!(page.matches("<figure").count(), 1, "{page}");
        assert!(
            page.starts_with("```\n{{#diagram vault}}\n```\n<figure"),
            "{page}"
        );
    }

    #[test]
    fn a_page_s_directive_is_its_diagram_s_figure_once() {
        let root = manual(&["vault.dot"]);
        let rendered = root.path().join("rendered");
        rendered_for(root.path(), &rendered);
        let mut used = BTreeSet::new();
        let (page, found) = inline(
            "concepts/x.md",
            "# A page\n\n{{#diagram vault}}\n\nAfter.\n",
            (root.path(), &rendered),
            &mut used,
        );
        assert!(found.is_empty(), "{found:?}");
        assert!(page.starts_with("# A page\n\n<figure class=\"diagram\" id=\"diagram-vault\">\n"));
        assert!(page.ends_with("</figure>\n\nAfter.\n"), "{page}");
        assert_eq!(used, BTreeSet::from(["vault".to_owned()]));
        let (page, found) = inline(
            "concepts/x.md",
            "{{#diagram vault}}\n{{#diagram vault}}\n{{#diagram absent}}\n",
            (root.path(), &rendered),
            &mut used,
        );
        assert_eq!(
            page.matches("<figure").count(),
            1,
            "the lines refused are left out"
        );
        assert!(!page.contains("{{#"), "{page}");
        assert_eq!(
            found,
            [
                "concepts/x.md: it shows the diagram vault twice; a page shows a diagram once",
                "concepts/x.md: diagrams/absent.dot is not there: a diagram is a source of the \
                 manual's diagrams' directory"
            ]
        );
        assert!(
            used.contains("absent"),
            "a name the page uses, there or not"
        );
    }

    #[test]
    fn a_sequence_diagram_says_its_participants_then_each_message_in_order() {
        let drawing = drawn("ask", SEQUENCE_SVG).expect("drawn");
        assert_eq!(
            drawing.words,
            [
                "Asker, wants to know",
                "Answerer",
                "Asker \u{2192} Answerer (ask)",
                "Answerer \u{2192} Asker (answer) (a reply)",
            ]
        );
        assert!(
            drawing.figure.contains("<g class=\"graph sequence\""),
            "{}",
            drawing.figure
        );
        assert!(drawing.figure.contains("<g class=\"node instant\">"));
        assert!(drawing.figure.contains("<g class=\"edge lifeline\">"));
        assert!(drawing.figure.contains("<g class=\"edge reply\">"));
    }

    #[test]
    fn two_messages_on_one_row_are_refused() {
        let svg = SEQUENCE_SVG.replacen(
            "<title>b_2&#45;&gt;a_2</title>",
            "<title>b_1&#45;&gt;a_1</title>",
            1,
        );
        assert_ne!(svg, SEQUENCE_SVG);
        assert_eq!(
            drawn("ask", &svg).expect_err("refused"),
            [
                "its row 1 holds two messages, `a_1->b_1` and `b_1->a_1`: one message a row, a \
                 message past a participant drawn as two hops, each on its own row"
            ]
        );
    }

    #[test]
    fn an_instant_named_after_no_participant_is_refused() {
        let svg = SEQUENCE_SVG.replacen("<title>b_2</title>", "<title>c_2</title>", 1);
        let found = drawn("ask", &svg).expect_err("refused");
        assert_eq!(
            found,
            [
                "its instant `c_2` is named after no participant: name each instant \
                 `<participant>_<n>`, after a node of the drawing that is no instant",
                "its edge `b_2->a_2` does not join two of its nodes by their names: name each \
                 node with letters, digits and `_` alone, and draw no edge to a port",
            ]
        );
    }

    #[test]
    fn a_sequence_diagram_s_classes_in_another_graph_are_refused() {
        let svg = SEQUENCE_SVG.replacen("class=\"graph sequence\"", "class=\"graph\"", 1);
        let found = drawn("ask", &svg).expect_err("refused");
        assert!(
            found.contains(
                &"its node `a_1` has the class `instant`, which only a sequence diagram has: \
                  `digraph \"What it shows\" { class=\"sequence\"; ...`"
                    .to_owned()
            ),
            "{found:?}"
        );
        assert!(
            found
                .iter()
                .any(|fault| fault.starts_with("its edge `a->a_1` has the class `lifeline`")),
            "{found:?}"
        );
        assert!(
            found
                .iter()
                .any(|fault| fault.starts_with("its edge `b_2->a_2` has the class `reply`")),
            "{found:?}"
        );
        assert_eq!(
            found.len(),
            9,
            "four instants, four lifelines, a reply: {found:?}"
        );
    }

    #[test]
    fn an_instant_is_on_the_participant_before_its_last_underscore_and_digits() {
        let node = |title: &str, marks: &[&str]| Group {
            kind: "node".into(),
            title: title.into(),
            marks: marks.iter().map(|mark| (*mark).to_owned()).collect(),
            ..Group::default()
        };
        let (client, instant) = (node("client", &[]), node("client_1", &["instant"]));
        let nodes = std::collections::BTreeMap::from([("client", &client), ("client_1", &instant)]);
        let on = |name: &str| super::participant(name, &nodes).map(|group| group.title.clone());
        assert_eq!(on("client_12").as_deref(), Some("client"));
        for none in ["client", "client_", "client_1x", "server_1", "client_1_2"] {
            assert_eq!(on(none), None, "{none}");
        }
    }

    #[test]
    fn a_message_names_a_participant_by_its_first_line_or_its_name() {
        let mut group = Group {
            title: "client".into(),
            ..Group::default()
        };
        assert_eq!(group.headline(), "client");
        group.label = vec![" ".into(), "Client ".into(), "detail".into()];
        assert_eq!(group.headline(), "Client");
    }

    #[test]
    fn the_classes_known_are_the_meanings_and_a_sequence_s_structure() {
        for (class, said) in CLASSES {
            assert!(known(class), "{class}");
            assert!(!said.is_empty(), "{class} says what its colour says");
        }
        for class in SEQUENCE {
            assert!(known(class), "{class}");
        }
        for unknown in ["graph", "node", "loud", ""] {
            assert!(!known(unknown), "{unknown}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_text_is_drawn_or_refused_and_never_panics(text in any::<String>()) {
            let _ = drawn("any", &text);
        }

        #[test]
        fn any_label_is_escaped_into_the_figure(label in "[ -~]{1,40}") {
            let svg = changed(">unseals<", &format!(">{}<", escaped(&label)));
            let drawing = drawn("vault", &svg).expect("drawn");
            let said = if label.trim().is_empty() {
                String::new()
            } else {
                format!(" ({})", label.trim())
            };
            prop_assert_eq!(
                &drawing.words[1],
                &format!("TPM, PCR 7 \u{2192} key{said} (the subject)")
            );
            let escaped_label = format!("{}</text>", escaped(&label));
            prop_assert!(drawing.figure.contains(&escaped_label));
        }

        #[test]
        fn the_sources_and_their_faults_are_the_same_in_every_order_listed(
            (files, listed) in proptest::collection::btree_set("[a-zA-Z0-9-]{0,6}(\\.dot|\\.txt)?", 0..10)
                .prop_flat_map(|files| {
                    let files: Vec<String> = files.into_iter().collect();
                    (Just(files.clone()), Just(files).prop_shuffle())
                })
        ) {
            let sorted = sorted_out(files.clone());
            prop_assert_eq!(&sorted_out(listed), &sorted);
            // In the order of the files' names: each a diagram's name, or
            // where any is none, each that is none a fault.
            let mut names = Vec::new();
            let mut wrong = Vec::new();
            for file in &files {
                match file.strip_suffix(".dot").filter(|name| named(name)) {
                    Some(name) => names.push(name.to_owned()),
                    None => wrong.push(format!("{SOURCES}/{file}: ")),
                }
            }
            match sorted {
                Ok(sources) => prop_assert_eq!(sources, names),
                Err(faults) => {
                    prop_assert_eq!(faults.len(), wrong.len());
                    for (fault, wrong) in faults.iter().zip(&wrong) {
                        prop_assert!(fault.starts_with(wrong), "{}", fault);
                    }
                }
            }
        }
    }
}
