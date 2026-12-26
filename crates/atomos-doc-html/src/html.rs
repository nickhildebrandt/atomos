// SPDX-License-Identifier: Apache-2.0

//! The page's writer: an HTML tree whose types say only what the page may
//! say, written out as text by one function.
//!
//! An element is a [`Tag`] of a closed list, its attributes each a
//! [`Name`] of a closed list and a value, its children elements and text.
//! Neither list has a `style` attribute or an event handler (`onclick`,
//! `onload` and every other `on...`), and there is no way to name an
//! attribute by a string: a page this writer writes holds no inline style
//! and no inline script, which its Content Security Policy refuses anyway
//! (decision 0314 §5), by construction rather than by a search of the
//! output. Every text and every attribute value is escaped by atomos's one
//! escaping, [`atomos_xml::escaped`], which is HTML's as well: markup's
//! characters as entities HTML names alike. The bodies of the page's one
//! style element and its one script are [`Raw`], which only this crate
//! makes, from its own sheet and script.
//!
//! ```compile_fail
//! use atomos_doc_html::html::{Element, Name, Tag};
//! // No attribute is named by a string ...
//! let paragraph = Element::new(Tag::P).attribute("onclick", "alert(1)");
//! ```
//!
//! ```compile_fail
//! use atomos_doc_html::html::{Element, Name, Tag};
//! // ... and the list of names has no inline style ...
//! let paragraph = Element::new(Tag::P).attribute(Name::Style, "color: red");
//! ```
//!
//! ```compile_fail
//! use atomos_doc_html::html::{Element, Name, Tag};
//! // ... and no event handler.
//! let paragraph = Element::new(Tag::P).attribute(Name::OnClick, "alert(1)");
//! ```
//!
//! ```
//! use atomos_doc_html::html::{Element, Name, Tag};
//!
//! let paragraph = Element::new(Tag::P)
//!     .attribute(Name::Class, "note")
//!     .text("Sound & <checked>");
//! assert_eq!(paragraph.written(), "<p class=\"note\">Sound &amp; &lt;checked&gt;</p>");
//! ```

use std::collections::BTreeSet;

/// An element's kind: every element the page is made of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tag {
    /// `a`: a link.
    A,
    /// `abbr`: an abbreviation, its expansion in `title`.
    Abbr,
    /// `body`.
    Body,
    /// `button`: a control a script gives its action.
    Button,
    /// `caption`: what a table proves.
    Caption,
    /// `circle`: an SVG circle of a drawn verdict.
    Circle,
    /// `code`: a value set in the monospace face.
    Code,
    /// `dd`: a description's value.
    Dd,
    /// `details`: a part that opens on request.
    Details,
    /// `div`.
    Div,
    /// `dl`: a description list.
    Dl,
    /// `dt`: a description's term.
    Dt,
    /// `footer`.
    Footer,
    /// `h1`.
    H1,
    /// `h2`.
    H2,
    /// `h3`.
    H3,
    /// `head`.
    Head,
    /// `header`.
    Header,
    /// `html`: the root.
    Html,
    /// `input`: the search field.
    Input,
    /// `label`: a control's name.
    Label,
    /// `li`: an item of a list.
    Li,
    /// `main`: the document itself.
    Main,
    /// `meta`.
    Meta,
    /// `nav`: the contents.
    Nav,
    /// `ol`: an ordered list.
    Ol,
    /// `option`: a choice of a filter.
    Option,
    /// `p`: a paragraph.
    P,
    /// `path`: an SVG path of a drawn verdict.
    Path,
    /// `pre`: preformatted text.
    Pre,
    /// `rect`: an SVG rectangle of a drawn verdict.
    Rect,
    /// `script`: the page's one script.
    Script,
    /// `section`: a part of the document.
    Section,
    /// `select`: a table's filter.
    Select,
    /// `span`.
    Span,
    /// `strong`.
    Strong,
    /// `style`: the page's one style sheet.
    Style,
    /// `summary`: what a `details` says while closed.
    Summary,
    /// `svg`: a drawn verdict.
    Svg,
    /// `table`.
    Table,
    /// `tbody`.
    Tbody,
    /// `td`: a data cell.
    Td,
    /// `th`: a header cell.
    Th,
    /// `thead`.
    Thead,
    /// `title`: the page's title.
    Title,
    /// `tr`: a row.
    Tr,
    /// `ul`: an unordered list.
    Ul,
}

impl Tag {
    /// The element's name as HTML writes it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::A => "a",
            Self::Abbr => "abbr",
            Self::Body => "body",
            Self::Button => "button",
            Self::Caption => "caption",
            Self::Circle => "circle",
            Self::Code => "code",
            Self::Dd => "dd",
            Self::Details => "details",
            Self::Div => "div",
            Self::Dl => "dl",
            Self::Dt => "dt",
            Self::Footer => "footer",
            Self::H1 => "h1",
            Self::H2 => "h2",
            Self::H3 => "h3",
            Self::Head => "head",
            Self::Header => "header",
            Self::Html => "html",
            Self::Input => "input",
            Self::Label => "label",
            Self::Li => "li",
            Self::Main => "main",
            Self::Meta => "meta",
            Self::Nav => "nav",
            Self::Ol => "ol",
            Self::Option => "option",
            Self::P => "p",
            Self::Path => "path",
            Self::Pre => "pre",
            Self::Rect => "rect",
            Self::Script => "script",
            Self::Section => "section",
            Self::Select => "select",
            Self::Span => "span",
            Self::Strong => "strong",
            Self::Style => "style",
            Self::Summary => "summary",
            Self::Svg => "svg",
            Self::Table => "table",
            Self::Tbody => "tbody",
            Self::Td => "td",
            Self::Th => "th",
            Self::Thead => "thead",
            Self::Title => "title",
            Self::Tr => "tr",
            Self::Ul => "ul",
        }
    }

    /// Whether HTML gives the element no content and no end tag (its void
    /// elements).
    fn void(self) -> bool {
        matches!(self, Self::Input | Self::Meta)
    }
}

/// An attribute's name: every attribute the page sets, and no other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Name {
    /// `aria-controls`.
    AriaControls,
    /// `aria-hidden`.
    AriaHidden,
    /// `aria-label`.
    AriaLabel,
    /// `aria-labelledby`.
    AriaLabelledby,
    /// `aria-live`.
    AriaLive,
    /// `aria-pressed`.
    AriaPressed,
    /// `autocomplete`.
    Autocomplete,
    /// `charset`.
    Charset,
    /// `class`.
    Class,
    /// `content`.
    Content,
    /// `cx`.
    Cx,
    /// `cy`.
    Cy,
    /// `d`.
    D,
    /// `data-column`: the column a filter selects rows by.
    DataColumn,
    /// `data-filter`: the value a row has in a filter's column.
    DataFilter,
    /// `data-view`: the view a button shows.
    DataView,
    /// `data-views`: the views a part is shown in.
    DataViews,
    /// `height`.
    Height,
    /// `hidden`: written as `hidden=""`.
    Hidden,
    /// `href`.
    Href,
    /// `http-equiv`.
    HttpEquiv,
    /// `id`.
    Id,
    /// `lang`.
    Lang,
    /// `name`.
    Name,
    /// `placeholder`.
    Placeholder,
    /// `r`.
    R,
    /// `role`.
    Role,
    /// `rx`.
    Rx,
    /// `scope`.
    Scope,
    /// `title`.
    Title,
    /// `type`.
    Type,
    /// `value`.
    Value,
    /// `viewBox`.
    ViewBox,
    /// `width`.
    Width,
    /// `x`.
    X,
    /// `y`.
    Y,
}

impl Name {
    /// The attribute's name as HTML writes it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::AriaControls => "aria-controls",
            Self::AriaHidden => "aria-hidden",
            Self::AriaLabel => "aria-label",
            Self::AriaLabelledby => "aria-labelledby",
            Self::AriaLive => "aria-live",
            Self::AriaPressed => "aria-pressed",
            Self::Autocomplete => "autocomplete",
            Self::Charset => "charset",
            Self::Class => "class",
            Self::Content => "content",
            Self::Cx => "cx",
            Self::Cy => "cy",
            Self::D => "d",
            Self::DataColumn => "data-column",
            Self::DataFilter => "data-filter",
            Self::DataView => "data-view",
            Self::DataViews => "data-views",
            Self::Height => "height",
            Self::Hidden => "hidden",
            Self::Href => "href",
            Self::HttpEquiv => "http-equiv",
            Self::Id => "id",
            Self::Lang => "lang",
            Self::Name => "name",
            Self::Placeholder => "placeholder",
            Self::R => "r",
            Self::Role => "role",
            Self::Rx => "rx",
            Self::Scope => "scope",
            Self::Title => "title",
            Self::Type => "type",
            Self::Value => "value",
            Self::ViewBox => "viewBox",
            Self::Width => "width",
            Self::X => "x",
            Self::Y => "y",
        }
    }
}

/// The body of the page's style element or of its script: text this crate
/// wrote itself, written as it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Raw(String);

impl Raw {
    /// The crate's own sheet or script, which holds no end tag of its
    /// element: the one way a [`Raw`] is made.
    pub(crate) fn own(text: String) -> Self {
        Self(text)
    }

    /// The text, as the page holds it.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }
}

/// What an element holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Node {
    /// An element.
    Element(Element),
    /// Text, escaped when written.
    Text(String),
    /// The body of the style element or the script, written as it is.
    Raw(Raw),
}

/// An element: its tag, its attributes in the order they were given, and
/// what it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Element {
    tag: Tag,
    attributes: Vec<(Name, String)>,
    children: Vec<Node>,
}

impl Element {
    /// An element of `tag`, with nothing set and nothing in it.
    #[must_use]
    pub fn new(tag: Tag) -> Self {
        Self {
            tag,
            attributes: Vec::new(),
            children: Vec::new(),
        }
    }

    /// The element with the attribute `name` set to `value`.
    #[must_use]
    pub fn attribute(mut self, name: Name, value: impl Into<String>) -> Self {
        self.attributes.push((name, readable(value.into())));
        self
    }

    /// The element with `child` added after what it holds.
    #[must_use]
    pub fn child(mut self, child: Self) -> Self {
        self.children.push(Node::Element(child));
        self
    }

    /// The element with every one of `children` added, in their order.
    #[must_use]
    pub fn children(mut self, children: impl IntoIterator<Item = Self>) -> Self {
        self.children
            .extend(children.into_iter().map(Node::Element));
        self
    }

    /// The element with `text` added after what it holds.
    #[must_use]
    pub fn text(mut self, text: impl Into<String>) -> Self {
        self.children.push(Node::Text(readable(text.into())));
        self
    }

    /// The element with `raw` as what it holds: only the style element and
    /// the script hold raw text.
    #[must_use]
    pub(crate) fn raw(mut self, raw: Raw) -> Self {
        self.children.push(Node::Raw(raw));
        self
    }

    /// The value of the attribute `name`, where it is set.
    #[must_use]
    pub fn value(&self, name: Name) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(given, _)| *given == name)
            .map(|(_, value)| value.as_str())
    }

    /// The element as HTML text.
    #[must_use]
    pub fn written(&self) -> String {
        let mut out = String::new();
        self.write(&mut out);
        out
    }

    /// The element written onto `out`.
    fn write(&self, out: &mut String) {
        let tag = self.tag.word();
        out.push('<');
        out.push_str(tag);
        for (name, value) in &self.attributes {
            out.push(' ');
            out.push_str(name.word());
            out.push_str("=\"");
            out.push_str(&atomos_xml::escaped(value));
            out.push('"');
        }
        out.push('>');
        if self.tag.void() {
            return;
        }
        for child in &self.children {
            match child {
                Node::Element(element) => element.write(out),
                Node::Text(text) => out.push_str(&atomos_xml::escaped(text)),
                Node::Raw(raw) => out.push_str(raw.text()),
            }
        }
        out.push_str("</");
        out.push_str(tag);
        out.push('>');
    }

    /// Every character the element's text and attribute values set, which
    /// the page's fonts are cut to; the raw style and script set none.
    pub(crate) fn characters(&self, into: &mut BTreeSet<char>) {
        for (_, value) in &self.attributes {
            into.extend(value.chars());
        }
        for child in &self.children {
            match child {
                Node::Element(element) => element.characters(into),
                Node::Text(text) => into.extend(text.chars()),
                Node::Raw(_) => {}
            }
        }
    }
}

/// `text` as HTML's input stream holds it without a parse error (HTML,
/// 13.2.3.5, "preprocessing the input stream"): a carriage return, alone
/// or before a line feed, a line feed -- which the escaping would write as
/// a character reference HTML refuses --, and a character the stream
/// refuses -- NUL, a control but tab, line feed and form feed, a
/// noncharacter -- the replacement character U+FFFD.
fn readable(text: String) -> String {
    let refused = |character: char| {
        matches!(character, '\0'..='\u{8}' | '\u{b}' | '\u{d}'..='\u{1f}' | '\u{7f}'..='\u{9f}')
            || noncharacter(character)
    };
    if !text.chars().any(refused) {
        return text;
    }
    let mut out = String::with_capacity(text.len());
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        if character == '\r' {
            if characters.peek() == Some(&'\n') {
                characters.next();
            }
            out.push('\n');
        } else if refused(character) {
            out.push('\u{fffd}');
        } else {
            out.push(character);
        }
    }
    out
}

/// Whether `character` is a noncharacter (Unicode, 23.7): U+FDD0 to
/// U+FDEF, and the last two code points of every plane.
pub(crate) fn noncharacter(character: char) -> bool {
    let point = u32::from(character);
    (0xFDD0..=0xFDEF).contains(&point) || point & 0xFFFE == 0xFFFE
}

/// A whole page: the document type, then `root`.
#[must_use]
pub fn document(root: &Element) -> String {
    let mut out = String::from("<!DOCTYPE html>\n");
    root.write(&mut out);
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::{Element, Name, Tag, noncharacter, readable};

    /// Verifies: REQ-DOCUMENT-11. Technique: partition. Oracle: specification.
    /// Partition (oracle: HTML's preprocessing of the input stream): a line
    /// end of any form is a line feed; NUL, a control but tab, line feed and
    /// form feed, and a noncharacter are each the replacement character;
    /// every other character stays.
    #[test]
    fn a_text_holds_only_what_html_s_input_stream_reads_without_error() {
        assert_eq!(readable("a\r\nb\rc\nd".to_owned()), "a\nb\nc\nd");
        assert_eq!(
            readable("\0\u{1}\u{b}\u{7f}\u{85}\u{9f}\u{fdd0}\u{fffe}\u{10ffff}".to_owned()),
            "\u{fffd}".repeat(9)
        );
        let kept = "tab\t, form feed\u{c}, \u{a0}\u{fdcf}\u{fdf0}\u{fffd} & <a>";
        assert_eq!(readable(kept.to_owned()), kept);
        assert_eq!(
            Element::new(Tag::P)
                .attribute(Name::Title, "x\ry")
                .text("1\r\n2")
                .written(),
            "<p title=\"x&#10;y\">1&#10;2</p>"
        );
    }

    /// Verifies: REQ-DOCUMENT-11. Technique: boundary. Oracle: specification.
    /// Boundary (oracle: Unicode's definition of a noncharacter, 23.7): the
    /// first and last of U+FDD0 to U+FDEF, and the last two of a plane, are
    /// noncharacters; the code points beside them are not.
    #[test]
    fn a_noncharacter_is_one_of_unicode_s_sixty_six() {
        for point in [
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            assert!(noncharacter(point), "{:x}", u32::from(point));
        }
        for point in ['\u{fdcf}', '\u{fdf0}', '\u{fffd}', '\u{1fffd}', '\u{20000}'] {
            assert!(!noncharacter(point), "{:x}", u32::from(point));
        }
    }
}
