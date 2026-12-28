// SPDX-License-Identifier: Apache-2.0

//! The page's frame and what its parts share: the head with its Content
//! Security Policy, the bar with the views, the search and the switch, the
//! contents, the anchors every part links by, and the shapes of a chapter
//! -- its verdict first, then its overview, its details and its sources
//! (the release document's design, §3) -- and of a table.

mod appendix;
mod chapters;
mod control;
mod first;

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use atomos_doc_model::{Applicability, Bill, Document, Finding, Listing, Part};

use crate::html::{Element, Name, Raw, Tag};
use crate::verdict::Verdict;
use crate::words::Words;

/// The views a part is shown in (decision 0314 §2): filters of the one
/// document, each a word of `data-views`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum View {
    /// Everything: administrators, the integrator.
    Technical,
    /// The first page and the summaries, with no address or host name.
    Management,
    /// Everything, with the standards' index and the approval sheet.
    Audit,
    /// What a responder needs first.
    Emergency,
    /// Everything, with the approval sheet, for the customer at handover.
    Handover,
}

impl View {
    /// Every view, in the order the bar offers them.
    pub(crate) const ALL: [Self; 5] = [
        Self::Technical,
        Self::Management,
        Self::Audit,
        Self::Emergency,
        Self::Handover,
    ];

    /// The word `data-view` and `data-views` write it with.
    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::Technical => "technical",
            Self::Management => "management",
            Self::Audit => "audit",
            Self::Emergency => "emergency",
            Self::Handover => "handover",
        }
    }

    /// The name the bar's button says.
    fn label(self) -> &'static str {
        match self {
            Self::Technical => "Technical",
            Self::Management => "Management",
            Self::Audit => "Audit",
            Self::Emergency => "Emergency",
            Self::Handover => "Handover",
        }
    }
}

/// The value of `data-views` for `views`.
pub(crate) fn views(views: &[View]) -> String {
    views
        .iter()
        .map(|view| view.word())
        .collect::<Vec<_>>()
        .join(" ")
}

/// A source a chapter's data came from (the release document's design,
/// §2), by its code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Source {
    /// The configuration at the version, resolved and derived.
    Configuration,
    /// The build's analyses.
    Analysis,
    /// The build's bills of materials.
    Bills,
    /// The build's test evidence.
    Tests,
    /// The project's metadata.
    Metadata,
}

impl Source {
    /// The code the design names the source by.
    fn word(self) -> &'static str {
        match self {
            Self::Configuration => "CFG",
            Self::Analysis => "ANA",
            Self::Bills => "SBOM",
            Self::Tests => "TST",
            Self::Metadata => "DOC",
        }
    }

    /// What the code stands for.
    fn expansion(self) -> &'static str {
        match self {
            Self::Configuration => "the project's configuration, resolved and derived",
            Self::Analysis => "the build's risk analysis, its findings and their answers",
            Self::Bills => "the bill of materials of each machine's image",
            Self::Tests => "the claims the build carries into its test images",
            Self::Metadata => "the project's metadata",
        }
    }
}

/// The anchor of every thing a part names, made once from the model so
/// that a link and its target agree: each the kind's word and the name
/// made safe for a fragment, the second of two alike numbered.
#[derive(Debug, Clone, Default)]
pub(crate) struct Anchors {
    /// Each thing's anchor, by its kind and its key.
    named: BTreeMap<(Kind, String), String>,
    /// Every anchor made, and every chapter's.
    taken: BTreeSet<String>,
    /// The anchors already given to an element: a model that names a
    /// thing twice -- two machines of one name -- gives its anchor to the
    /// first alone, so that no id is given twice.
    given: RefCell<BTreeSet<String>>,
}

/// A kind of thing with an anchor of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Kind {
    /// A site.
    Site,
    /// A machine.
    Machine,
    /// A finding on a machine: the machine's name, a space and its id.
    Finding,
    /// A claim of a machine: the machine's name, a space and its id.
    Claim,
    /// A machine's bill of materials.
    Bill,
    /// An emergency contact, by its place in the list.
    Contact,
}

impl Kind {
    /// The anchor's first word.
    fn word(self) -> &'static str {
        match self {
            Self::Site => "site",
            Self::Machine => "machine",
            Self::Finding => "finding",
            Self::Claim => "claim",
            Self::Bill => "bill",
            Self::Contact => "contact",
        }
    }
}

impl Anchors {
    /// The anchors of everything `document` names, in its order.
    pub(crate) fn of(document: &Document) -> Self {
        let mut anchors = Self::default();
        for id in chapters::IDS {
            anchors.taken.insert((*id).to_owned());
        }
        for part in document.design.parts.items() {
            match part {
                Part::SystemContext(Applicability::Present(context)) => {
                    for site in context.sites.items() {
                        anchors.add(Kind::Site, site.name.as_text());
                    }
                    for machine in context.machines.items() {
                        anchors.add(Kind::Machine, machine.name.as_text());
                    }
                }
                Part::RiskAnalysis(Applicability::Present(analysis)) => {
                    for machine in analysis.machines.items() {
                        for finding in findings(&machine.findings) {
                            anchors.add_within(
                                Kind::Finding,
                                machine.machine.as_text(),
                                finding.id.as_text(),
                            );
                        }
                    }
                }
                Part::SoftwareInventory(Applicability::Present(inventory)) => {
                    for bill in inventory.bills.items() {
                        anchors.add(Kind::Bill, bill.machine.as_text());
                    }
                }
                Part::TestEvidence(Applicability::Present(evidence)) => {
                    for machine in evidence.machines.items() {
                        for claim in machine.claims.items() {
                            anchors.add_within(
                                Kind::Claim,
                                machine.machine.as_text(),
                                claim.id.as_text(),
                            );
                        }
                    }
                }
                Part::EmergencyContacts(Applicability::Present(contacts)) => {
                    for (place, _) in contacts.contacts.items().iter().enumerate() {
                        anchors.add(Kind::Contact, &(place + 1).to_string());
                    }
                }
                _ => {}
            }
        }
        anchors
    }

    /// The anchor of `name` of `kind`, made the first time it is asked.
    fn add(&mut self, kind: Kind, name: &str) {
        self.made(kind, name.to_owned(), name);
    }

    /// The anchor of `name` of `kind` within the machine `machine`, made
    /// the first time it is asked: its fragment of both, its key
    /// [`pair`]'s.
    fn add_within(&mut self, kind: Kind, machine: &str, name: &str) {
        self.made(kind, pair(machine, name), &format!("{machine} {name}"));
    }

    /// The anchor of the thing of `kind` keyed `key`, its fragment made of
    /// `shown`, unless it has one.
    fn made(&mut self, kind: Kind, key: String, shown: &str) {
        if self.named.contains_key(&(kind, key.clone())) {
            return;
        }
        let stem = format!("{}-{}", kind.word(), fragment(shown));
        let mut anchor = stem.clone();
        let mut number = 1_u32;
        while self.taken.contains(&anchor) {
            number += 1;
            anchor = format!("{stem}-{number}");
        }
        self.taken.insert(anchor.clone());
        self.named.insert((kind, key), anchor);
    }

    /// The anchor of `name` of `kind`, where the document has one: what a
    /// link leads to.
    pub(crate) fn of_thing(&self, kind: Kind, name: &str) -> Option<&str> {
        self.named.get(&(kind, name.to_owned())).map(String::as_str)
    }

    /// The anchor of `name` of `kind` as an element's id: the first time
    /// it is asked for alone, and none after.
    pub(crate) fn given(&self, kind: Kind, name: &str) -> Option<String> {
        let anchor = self.of_thing(kind, name)?;
        self.given
            .borrow_mut()
            .insert(anchor.to_owned())
            .then(|| anchor.to_owned())
    }
}

/// The key of a thing within a machine, as [`Anchors`] keys it: the
/// machine's name's length, the name and the thing's, so that no two
/// pairs of names are one key.
pub(crate) fn pair(machine: &str, id: &str) -> String {
    format!("{}:{machine}:{id}", machine.len())
}

/// `name` as a fragment: its ASCII letters in lower case and its digits,
/// every run of anything else one hyphen, none at either end.
fn fragment(name: &str) -> String {
    let mut out = String::new();
    for character in name.chars() {
        if character.is_ascii_alphanumeric() {
            out.push(character.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "named".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// The findings of a listing, none where it says why there is none.
pub(crate) fn findings(listing: &Listing<Finding>) -> &[Finding] {
    match listing {
        Listing::Of(items) => items.items(),
        Listing::None(_) => &[],
    }
}

/// The SHA-512 digests the page shows: the model's, of its canonical
/// JSON, and its design part's, which the plan the approvers sign carries
/// (decision 0314 section 4).
pub(crate) struct Digests {
    /// The model's.
    pub(crate) model: [u8; 64],
    /// The design part's.
    pub(crate) design: [u8; 64],
}

/// The page's body: the skip link, the bar, the contents and the
/// document, then `script`.
pub(crate) fn body(document: &Document, words: &Words, digests: &Digests, script: Raw) -> Element {
    let anchors = Anchors::of(document);
    let mut sections = vec![
        first::page(document, words, &digests.model, &anchors),
        control::section(document, digests),
    ];
    let chapters = chapters::all(document, &anchors);
    let entries: Vec<(&'static str, String, String)> = chapters
        .iter()
        .map(|chapter| (chapter.division, chapter.id.to_owned(), chapter.heading()))
        .collect();
    sections.extend(chapters.into_iter().map(chapters::Chapter::element));
    sections.push(appendix::standards(document));
    sections.push(appendix::approval(document, &digests.model));
    sections.push(appendix::notices());
    let main = Element::new(Tag::Main)
        .attribute(Name::Id, "document")
        .children(sections)
        .child(Element::new(Tag::Footer).text(
            "Rendered from the model alone by atomos. The page loads nothing from anywhere.",
        ));
    Element::new(Tag::Body)
        .child(
            Element::new(Tag::A)
                .attribute(Name::Class, "skip")
                .attribute(Name::Href, "#document")
                .text("Skip to the document"),
        )
        .child(bar(document))
        .child(
            Element::new(Tag::Div)
                .attribute(Name::Class, "layout")
                .child(contents(&entries))
                .child(main),
        )
        .child(Element::new(Tag::Script).raw(script))
}

/// The bar: the document's name, the views, the search and the switch,
/// the last three hidden until the script shows them.
fn bar(document: &Document) -> Element {
    let control = &document.design.control;
    let views = View::ALL.iter().map(|view| {
        Element::new(Tag::Button)
            .attribute(Name::Type, "button")
            .attribute(Name::DataView, view.word())
            .attribute(Name::DataPressed, "false")
            .text(view.label())
    });
    Element::new(Tag::Header)
        .attribute(Name::Class, "bar")
        .child(
            Element::new(Tag::Span)
                .attribute(Name::Class, "heading")
                .text(format!("{}: release document", control.title.as_text())),
        )
        .child(
            Element::new(Tag::Div)
                .attribute(Name::Class, "views scripted")
                .attribute(Name::Hidden, "")
                .children(views),
        )
        .child(
            Element::new(Tag::Div)
                .attribute(Name::Class, "search scripted")
                .attribute(Name::Hidden, "")
                .child(
                    Element::new(Tag::Input)
                        .attribute(Name::Id, "search")
                        .attribute(Name::Type, "search")
                        .attribute(Name::Placeholder, "Search")
                        .attribute(Name::Autocomplete, "off"),
                )
                .child(
                    Element::new(Tag::Ul)
                        .attribute(Name::Id, "results")
                        .attribute(Name::Class, "results")
                        .attribute(Name::Hidden, ""),
                ),
        )
        .child(
            Element::new(Tag::Button)
                .attribute(Name::Type, "button")
                .attribute(Name::Class, "theme scripted")
                .attribute(Name::DataPressed, "false")
                .attribute(Name::Hidden, "")
                .text("Dark colours"),
        )
}

/// The contents: the first page, the document control, each chapter under
/// its division of the design's table of contents, and the appendices.
fn contents(chapters: &[(&'static str, String, String)]) -> Element {
    let link = |id: &str, text: &str| {
        Element::new(Tag::Li).child(
            Element::new(Tag::A)
                .attribute(Name::Href, format!("#{id}"))
                .text(text),
        )
    };
    let division = |text: &str| {
        Element::new(Tag::Li)
            .attribute(Name::Class, "division")
            .text(text)
    };
    let mut items = vec![
        link("start", "First page"),
        link(control::ID, "Document control"),
    ];
    let mut last: Option<&'static str> = None;
    for (heading, id, text) in chapters {
        if last != Some(*heading) {
            items.push(division(heading));
            last = Some(*heading);
        }
        items.push(link(id, text));
    }
    items.push(division("Appendices"));
    items.push(link(
        appendix::STANDARDS,
        "I Where a standard's document is",
    ));
    items.push(link(appendix::APPROVAL, "J Approval sheet"));
    items.push(link(appendix::NOTICES, "Notices"));
    Element::new(Tag::Nav)
        .attribute(Name::Class, "contents")
        .child(Element::new(Tag::Ol).children(items))
}

/// A chapter's verdict box: its mark and word, then what it rests on.
pub(crate) fn verdict_box(verdict: Verdict, word: &str, why: Vec<Element>) -> Element {
    Element::new(Tag::Div)
        .attribute(Name::Class, format!("verdict {}", verdict.word()))
        .child(
            Element::new(Tag::P)
                .attribute(Name::Class, "judged")
                .child(verdict.mark(word)),
        )
        .children(why)
}

/// The sources a part's data came from, each code with what it stands for.
pub(crate) fn sources(sources: &[Source]) -> Element {
    let mut paragraph = Element::new(Tag::P)
        .attribute(Name::Class, "sources")
        .text("Sources: ");
    for (place, source) in sources.iter().enumerate() {
        if place > 0 {
            paragraph = paragraph.text(", ");
        }
        paragraph = paragraph
            .child(
                Element::new(Tag::Abbr)
                    .attribute(Name::Title, source.expansion())
                    .text(source.word()),
            )
            .text(format!(" ({})", source.expansion()));
    }
    paragraph
}

/// A column of a table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Column {
    /// Its header.
    pub(crate) title: &'static str,
    /// Whether it holds counts, set right-aligned.
    pub(crate) count: bool,
    /// Whether a filter chooses rows by it, by its cells' `data-filter`.
    pub(crate) filter: bool,
}

impl Column {
    /// A column of text.
    pub(crate) const fn text(title: &'static str) -> Self {
        Self {
            title,
            count: false,
            filter: false,
        }
    }

    /// A column of counts.
    pub(crate) const fn count(title: &'static str) -> Self {
        Self {
            title,
            count: true,
            filter: false,
        }
    }

    /// A column a filter chooses rows by.
    pub(crate) const fn filtered(title: &'static str) -> Self {
        Self {
            title,
            count: false,
            filter: true,
        }
    }
}

/// A row of a table: its anchor, where it has one, and its cells.
#[derive(Debug, Clone)]
pub(crate) struct Row {
    /// Its anchor.
    pub(crate) id: Option<String>,
    /// Its cells, a `td` each, in the columns' order.
    pub(crate) cells: Vec<Element>,
}

/// A table with its id, its caption saying what it proves, a header row
/// whose cells head their columns, and its rows; with the filters of its
/// filtered columns before it, hidden until the script shows them.
pub(crate) fn table(id: &str, caption: &str, columns: &[Column], rows: Vec<Row>) -> Element {
    let head = Element::new(Tag::Thead).child(Element::new(Tag::Tr).children(columns.iter().map(
        |column| {
            let cell = Element::new(Tag::Th).attribute(Name::Scope, "col");
            let cell = if column.count {
                cell.attribute(Name::Class, "count")
            } else {
                cell
            };
            cell.text(column.title)
        },
    )));
    let filters: Vec<Element> = columns
        .iter()
        .enumerate()
        .filter(|(_, column)| column.filter)
        .map(|(place, column)| {
            let values: BTreeSet<&str> = rows
                .iter()
                .filter_map(|row| row.cells.get(place))
                .filter_map(|cell| cell.value(Name::DataFilter))
                .collect();
            Element::new(Tag::Label)
                .text(format!("{} ", column.title))
                .child(
                    Element::new(Tag::Select)
                        .attribute(Name::Name, format!("{id}-{place}"))
                        .attribute(Name::DataColumn, place.to_string())
                        .child(
                            Element::new(Tag::Option)
                                .attribute(Name::Value, "")
                                .text("every"),
                        )
                        .children(values.into_iter().map(|value| {
                            Element::new(Tag::Option)
                                .attribute(Name::Value, value)
                                .text(value)
                        })),
                )
        })
        .collect();
    let body = Element::new(Tag::Tbody).children(rows.into_iter().map(|row| {
        let element = Element::new(Tag::Tr);
        let element = match row.id {
            Some(id) => element.attribute(Name::Id, id),
            None => element,
        };
        element.children(row.cells)
    }));
    let wrapped = Element::new(Tag::Div)
        .attribute(Name::Class, "tablewrap")
        .child(
            Element::new(Tag::Table)
                .attribute(Name::Id, id)
                .child(Element::new(Tag::Caption).text(caption))
                .child(head)
                .child(body),
        );
    if filters.is_empty() {
        wrapped
    } else {
        Element::new(Tag::Div)
            .child(
                Element::new(Tag::Div)
                    .attribute(Name::Class, "filters scripted")
                    .attribute(Name::DataTable, id)
                    .attribute(Name::Hidden, "")
                    .children(filters),
            )
            .child(wrapped)
    }
}

/// How many components `bills` list together: each bill's count, a count
/// below nought as none, summed without overflowing -- a model's integers
/// reach 2^53, and a sum of many of them would pass `usize`'s end.
pub(crate) fn components(bills: &[Bill]) -> usize {
    bills
        .iter()
        .map(|bill| usize::try_from(bill.components.value()).unwrap_or_default())
        .fold(0, usize::saturating_add)
}

/// A cell of text.
pub(crate) fn cell(text: &str) -> Element {
    Element::new(Tag::Td).text(text)
}

/// A cell of a count, right-aligned.
pub(crate) fn count(value: i64) -> Element {
    Element::new(Tag::Td)
        .attribute(Name::Class, "count")
        .text(value.to_string())
}

/// A cell a filter chooses its row by: `text`, filtered as `value`.
pub(crate) fn filtered(text: &str, value: &str) -> Element {
    Element::new(Tag::Td)
        .attribute(Name::DataFilter, value)
        .text(text)
}

/// A cell naming `name`, a link to its anchor where it has one.
pub(crate) fn linked(name: &str, anchor: Option<&str>) -> Element {
    match anchor {
        Some(anchor) => Element::new(Tag::Td).child(
            Element::new(Tag::A)
                .attribute(Name::Href, format!("#{anchor}"))
                .text(name),
        ),
        None => cell(name),
    }
}

/// `bytes` as lower-case hexadecimal.
pub(crate) fn hexadecimal(bytes: &[u8]) -> String {
    atomos_hexadecimal::encode(bytes)
}

/// The short code of a model's SHA-512 (decision 0314 §6): its first 40
/// bits as eight symbols of Crockford's Base32, in two groups of four.
pub(crate) fn short_code(digest: &[u8; 64]) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let bits = digest
        .iter()
        .take(5)
        .fold(0_u64, |bits, byte| (bits << 8) | u64::from(*byte));
    let mut code = String::with_capacity(9);
    for place in 0..8_u32 {
        if place == 4 {
            code.push('-');
        }
        let symbol = usize::try_from((bits >> (35 - 5 * place)) & 0x1f).unwrap_or_default();
        code.extend(ALPHABET.get(symbol).map(|symbol| char::from(*symbol)));
    }
    code
}

#[cfg(test)]
mod tests {
    use super::{Anchors, Kind, fragment, pair, short_code};

    /// Verifies: REQ-DOCUMENT-17. Technique: boundary. Oracle: specification.
    /// Boundary (oracle: Crockford's alphabet, crockford.com/base32.html):
    /// forty bits of zeros are "0000-0000", of ones "ZZZZ-ZZZZ", and a
    /// single bit at the top or the bottom lands on the first or the last
    /// symbol.
    #[test]
    fn the_short_code_is_the_digest_s_first_forty_bits_in_crockford_s_base32() {
        let mut digest = [0_u8; 64];
        assert_eq!(short_code(&digest), "0000-0000");
        digest[..5].copy_from_slice(&[0xff; 5]);
        assert_eq!(short_code(&digest), "ZZZZ-ZZZZ");
        let mut top = [0_u8; 64];
        top[0] = 0x80;
        assert_eq!(short_code(&top), "G000-0000");
        let mut bottom = [0_u8; 64];
        bottom[4] = 0x01;
        bottom[5] = 0xff;
        assert_eq!(short_code(&bottom), "0000-0001");
    }

    /// Verifies: REQ-DOCUMENT-18. Technique: partition. Oracle: specification.
    /// Partition (oracle: RFC 3986's fragment, which these characters need
    /// no escape in): letters lowered, digits kept, every other run one
    /// hyphen, none at the ends, and a name of none of them a word.
    #[test]
    fn a_fragment_holds_lower_case_letters_digits_and_single_hyphens() {
        assert_eq!(fragment("Office-PC 01"), "office-pc-01");
        assert_eq!(fragment("  \u{c4}rzte  & Co. "), "rzte-co");
        assert_eq!(fragment("***"), "named");
    }

    /// Verifies: REQ-DOCUMENT-18. Technique: partition. Oracle: invariant.
    /// Property (oracle: uniqueness of an id, HTML's rule): two names that
    /// make one fragment are told apart by a number, and an anchor taken by
    /// a chapter is never given to a thing.
    #[test]
    fn two_names_alike_as_fragments_get_two_anchors() {
        let mut anchors = Anchors::default();
        anchors.taken.insert("machine-a".to_owned());
        anchors.add(Kind::Machine, "a");
        anchors.add(Kind::Machine, "A");
        anchors.add(Kind::Machine, "a");
        assert_eq!(anchors.of_thing(Kind::Machine, "a"), Some("machine-a-2"));
        assert_eq!(anchors.of_thing(Kind::Machine, "A"), Some("machine-a-3"));
        assert_eq!(anchors.of_thing(Kind::Site, "a"), None);
    }

    /// Verifies: REQ-DOCUMENT-18. Technique: partition. Oracle: invariant.
    /// Partition (oracle: HTML's rule that an id is given once): a thing
    /// the model names twice -- two machines of one name -- has one anchor,
    /// given to the first element that asks and to none after, and every
    /// link leads to it.
    #[test]
    fn an_anchor_is_given_to_one_element_alone() {
        let mut anchors = Anchors::default();
        anchors.add(Kind::Machine, "&");
        anchors.add(Kind::Machine, "&");
        assert_eq!(
            anchors.given(Kind::Machine, "&").as_deref(),
            Some("machine-named")
        );
        assert_eq!(anchors.given(Kind::Machine, "&"), None);
        assert_eq!(anchors.of_thing(Kind::Machine, "&"), Some("machine-named"));
        assert_eq!(anchors.given(Kind::Site, "&"), None);
    }

    /// Verifies: REQ-DOCUMENT-18. Technique: partition. Oracle: invariant.
    /// Partition (oracle: injectivity of a key): two pairs of names that
    /// read alike joined by a space -- "a b" and "c", "a" and "b c" -- are
    /// two keys, and so two anchors.
    #[test]
    fn two_pairs_alike_when_joined_are_two_things() {
        assert_ne!(pair("a b", "c"), pair("a", "b c"));
        let mut anchors = Anchors::default();
        anchors.add_within(Kind::Finding, "a b", "c");
        anchors.add_within(Kind::Finding, "a", "b c");
        assert_eq!(
            anchors.of_thing(Kind::Finding, &pair("a b", "c")),
            Some("finding-a-b-c")
        );
        assert_eq!(
            anchors.of_thing(Kind::Finding, &pair("a", "b c")),
            Some("finding-a-b-c-2")
        );
    }
}
