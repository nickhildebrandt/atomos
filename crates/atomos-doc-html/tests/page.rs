// SPDX-License-Identifier: Apache-2.0

//! The page as decision 0314 §5 asks it to be: rendered from the model
//! alone, the same bytes for the same model, parsed without error by
//! HTML's own algorithm, locked by a policy whose digests are those of its
//! one style and one script, every link's target on the page, every table
//! headed and captioned, readable without scripts, and each example
//! model's page held to its golden file.

mod common;

use std::collections::BTreeSet;
use std::path::PathBuf;

use atomos_doc_html::html::{Name, Tag};
use atomos_doc_model::{Applicability, Instances, Listing, Machine, Part};
use proptest::prelude::*;

use common::dom::{Node, parse};
use common::{any_document, office, office_with_nothing_applicable, section, text};

/// The page of `document`.
fn page(document: &atomos_doc_model::Document) -> String {
    atomos_doc_html::render(document).expect("the page")
}

/// The first element of `tag` in `root`.
fn first(root: &std::rc::Rc<Node>, tag: &str) -> std::rc::Rc<Node> {
    root.elements(tag)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("no {tag}"))
}

/// Every link within the page (`href="#..."`) leads to an element of the
/// page with that id, and no id is given twice.
fn every_link_has_its_target(root: &std::rc::Rc<Node>) {
    let all = root.all();
    let mut ids = BTreeSet::new();
    for node in &all {
        if let Some(id) = node.attribute("id") {
            assert!(ids.insert(id.clone()), "the id {id} is given twice");
        }
    }
    for link in root.elements("a") {
        let href = link.attribute("href").expect("every link has its href");
        let target = href
            .strip_prefix('#')
            .expect("every link is within the page");
        assert!(ids.contains(target), "no element is {href}");
    }
}

/// Every table has a caption first and a header row of header cells, one
/// for each column of its rows.
fn every_table_is_headed(root: &std::rc::Rc<Node>) {
    for table in root.elements("table") {
        let caption = first(&table, "caption");
        assert!(
            !caption.content().trim().is_empty(),
            "a table's caption says nothing"
        );
        let head = first(&table, "thead");
        let headers = head.elements("th");
        assert!(!headers.is_empty(), "a table without header cells");
        assert!(
            headers
                .iter()
                .all(|cell| cell.attribute("scope").as_deref() == Some("col"))
        );
        for row in first(&table, "tbody").elements("tr") {
            assert_eq!(
                row.elements("td").len(),
                headers.len(),
                "a row unlike its header"
            );
        }
    }
}

/// The page's one data block is the model: its text, read as JSON, is the
/// value of the model's canonical JSON.
fn the_data_block_is_the_model(root: &std::rc::Rc<Node>, document: &atomos_doc_model::Document) {
    let blocks: Vec<_> = root
        .elements("script")
        .into_iter()
        .filter(|script| script.attribute("type").is_some())
        .collect();
    assert_eq!(blocks.len(), 1, "one data block");
    assert_eq!(
        (
            blocks[0].attribute("type").as_deref(),
            blocks[0].attribute("id").as_deref()
        ),
        (Some("application/json"), Some("model"))
    );
    let read: atomos_json::Value =
        atomos_json::from_str(&blocks[0].content()).expect("the data block is JSON");
    let model: atomos_json::Value =
        atomos_json::from_str(&document.canonical().expect("the canonical model"))
            .expect("the model is JSON");
    assert_eq!(read, model);
}

/// The CSP's style and script sources are the SHA-256 of the page's one
/// style element's text and one script's text (CSP Level 3, hash-source:
/// the element's text, UTF-8, base64 of its digest).
fn the_policy_names_the_style_and_the_script(root: &std::rc::Rc<Node>) {
    let metas = root.elements("meta");
    assert_eq!(metas[0].attribute("charset").as_deref(), Some("utf-8"));
    assert_eq!(
        metas[1].attribute("http-equiv").as_deref(),
        Some("Content-Security-Policy")
    );
    let policy = metas[1].attribute("content").expect("the policy");
    let styles = root.elements("style");
    let scripts: Vec<_> = root
        .elements("script")
        .into_iter()
        .filter(|script| script.attribute("type").is_none())
        .collect();
    assert_eq!((styles.len(), scripts.len()), (1, 1));
    let source = |text: String| {
        format!(
            "'sha256-{}'",
            atomos_cryptography::base64::encode(&atomos_cryptography::digest::standard(
                atomos_cryptography::digest::Standard::CspHashSource,
                text.as_bytes()
            ))
        )
    };
    let directives: Vec<&str> = policy.split("; ").collect();
    assert_eq!(
        directives,
        vec![
            "default-src 'none'",
            &format!("style-src {}", source(styles[0].content())),
            &format!("script-src {}", source(scripts[0].content())),
            "img-src data:",
            "font-src data:",
            "base-uri 'none'",
            "form-action 'none'",
        ]
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-DOCUMENT-11. Technique: property. Oracle: invariant.
    /// Property (oracle: the definition of a function): the same model
    /// renders the same bytes, whatever was rendered before.
    #[test]
    fn the_same_model_gives_the_same_bytes(document in any_document(), other in any_document()) {
        let once = page(&document);
        let _ = page(&other);
        prop_assert_eq!(once, page(&document));
    }

    /// Verifies: REQ-DOCUMENT-11, REQ-DOCUMENT-12, REQ-DOCUMENT-13, REQ-DOCUMENT-18. Technique: property. Oracle: reference.
    /// Property (oracle: the HTML standard's parsing algorithm, html5ever):
    /// every page parses without a single parse error, in standards mode,
    /// and every link leads to an element of the page, every table is
    /// headed and captioned, the policy names the page's own style and
    /// script by their digests, and the data block is the model (oracle:
    /// atomos-json, reading both).
    #[test]
    fn every_page_parses_without_error_and_holds_its_structure(document in any_document()) {
        let (root, errors) = parse(&page(&document));
        prop_assert_eq!(errors, Vec::<String>::new());
        every_link_has_its_target(&root);
        every_table_is_headed(&root);
        the_policy_names_the_style_and_the_script(&root);
        the_data_block_is_the_model(&root, &document);
    }

    /// Verifies: REQ-DOCUMENT-18. Technique: property. Oracle: specification.
    /// Property (oracle: the design's ladder, `the-release-document.md`
    /// section 3, "a chapter that describes and judges nothing carries
    /// Stated, and no chapter with a judgement may"): the chapters that
    /// describe (4, 10, 28, 30, 32) carry "stated" whatever the model; the
    /// chapter that judges (25) never does, whatever its findings; and
    /// every numbered chapter of the page is one or the other, so a new
    /// chapter is sorted before it is written.
    #[test]
    fn a_chapter_carries_stated_exactly_when_it_judges_nothing(document in any_document()) {
        const DESCRIBING: [&str; 5] = ["4", "10", "28", "30", "32"];
        const JUDGING: [&str; 1] = ["25"];
        let (root, _) = parse(&page(&document));
        for section in root.elements("section") {
            let Some(number) = section
                .elements("span")
                .into_iter()
                .find(|span| span.attribute("class").as_deref() == Some("number"))
                .map(|span| span.content())
                .filter(|number| number.parse::<u8>().is_ok())
            else {
                continue;
            };
            let verdict = section
                .elements("div")
                .into_iter()
                .filter_map(|div| div.attribute("class"))
                .find(|class| class.starts_with("verdict "))
                .expect("a chapter's verdict box");
            let stated = verdict == "verdict stated";
            if DESCRIBING.contains(&number.as_str()) {
                prop_assert!(stated, "chapter {} describes and reads {}", number, verdict);
            } else {
                prop_assert!(JUDGING.contains(&number.as_str()), "chapter {} is sorted neither way", number);
                prop_assert!(!stated, "chapter {} judges and reads {}", number, verdict);
            }
        }
    }
}

/// Verifies: REQ-DOCUMENT-19. Technique: partition. Oracle: specification.
/// Partition (oracle: decision 0314 §1, "a chapter that does not apply is
/// one row of the not applicable table with its reason"): a part not
/// applicable is no chapter, and its reason is a row of the document
/// control's table.
#[test]
fn a_part_that_does_not_apply_is_a_row_with_its_reason_and_no_chapter() {
    let rendered = page(&office_with_nothing_applicable());
    let (root, errors) = parse(&rendered);
    assert!(errors.is_empty(), "{errors:?}");
    let rows: Vec<String> = first(&root, "table")
        .elements("tr")
        .iter()
        .skip(1)
        .map(|row| row.content())
        .collect();
    assert_eq!(
        rows,
        vec![
            "4 System contextNo site is declared yet.",
            "10 Protection matrixNo machine is bound yet.",
            "25 Risk analysisNothing is analysed yet.",
            "28 Software inventoryNo image is built.",
            "30 Test evidenceNo test image is built.",
            "32 Incident readinessThe firm keeps none.",
        ]
    );
    let sections: Vec<String> = root
        .elements("section")
        .iter()
        .filter_map(|section| section.attribute("id"))
        .collect();
    assert_eq!(
        sections,
        vec!["start", "control", "standards", "approval", "notices"]
    );
}

/// Verifies: REQ-DOCUMENT-15. Technique: partition. Oracle: reference.
/// State (oracle: the page's structure without its script, as a browser
/// without scripts shows it): every part of the model is in the page's
/// markup, not made by the script; the controls only the script works
/// are hidden until it shows them.
#[test]
fn without_scripts_every_part_is_in_the_page_and_no_dead_control_is_shown() {
    let (root, _) = parse(&page(&office("en")));
    let sections: Vec<String> = root
        .elements("section")
        .iter()
        .filter_map(|section| section.attribute("id"))
        .collect();
    assert_eq!(
        sections,
        vec![
            "start",
            "control",
            "system-context",
            "protection-matrix",
            "risk-analysis",
            "software-inventory",
            "test-evidence",
            "incident-readiness",
            "standards",
            "approval",
            "notices",
        ]
    );
    for node in root.all() {
        if node.tag() == "button" || node.tag() == "input" || node.tag() == "select" {
            let mut hidden = false;
            for ancestor in root.all() {
                if ancestor.attribute("hidden").is_some()
                    && ancestor
                        .all()
                        .iter()
                        .any(|below| std::rc::Rc::ptr_eq(below, &node))
                {
                    hidden = true;
                }
            }
            assert!(
                hidden,
                "a {} is shown before the script works it",
                node.tag()
            );
        }
    }
}

/// Verifies: REQ-DOCUMENT-11, REQ-DOCUMENT-18. Technique: metamorphic. Oracle: relation.
/// Metamorphic (oracle: the model's relation, one machine more): the page
/// of a model with one machine more holds its row and its anchor, and
/// every section the machine is not in -- each chapter but the system
/// context -- is the same, byte for byte.
#[test]
fn one_machine_more_adds_its_row_and_changes_no_other_chapter() {
    let before = office("en");
    let mut after = before.clone();
    let mut parts = after.design.parts.items().to_vec();
    if let Part::SystemContext(Applicability::Present(context)) = &mut parts[0] {
        let mut machines = context.machines.items().to_vec();
        machines.push(Machine {
            name: text("printer"),
            site: text("Berlin"),
            instances: Instances::One,
        });
        context.machines = common::list(machines);
    }
    after.design.parts = common::parts(parts);
    let (one, two) = (page(&before), page(&after));
    assert!(!one.contains("id=\"machine-printer\""));
    assert!(two.contains("<tr id=\"machine-printer\"><td>printer</td>"));
    for id in [
        "protection-matrix",
        "risk-analysis",
        "software-inventory",
        "test-evidence",
        "incident-readiness",
        "standards",
        "notices",
    ] {
        assert_eq!(section(&one, id), section(&two, id), "{id} changed");
    }
}

/// Verifies: REQ-DOCUMENT-16, REQ-DOCUMENT-17. Technique: partition. Oracle: specification.
/// Partition (oracle: the model's language, BCP 47, and the desktop's
/// languages): a German, a French or a Brazilian organisation's first
/// page is in its language and says so in its `lang`; one whose language
/// the desktop does not speak reads English; the chapters stay English,
/// as the page's `lang` says.
#[test]
fn the_first_page_speaks_the_organisation_s_language_and_the_chapters_english() {
    let (root, _) = parse(&page(&office("de-DE")));
    assert_eq!(
        first(&root, "html").attribute("lang").as_deref(),
        Some("en")
    );
    let start = first(&root, "section");
    assert_eq!(start.attribute("lang").as_deref(), Some("de"));
    assert!(start.content().contains("Gesamturteil: Handlungsbedarf"));
    assert!(start.content().contains("Ist dieses Dokument echt?"));
    let (english, _) = parse(&page(&office("en")));
    assert!(
        first(&english, "section")
            .content()
            .contains("Overall verdict: Attention needed")
    );
    let (french, _) = parse(&page(&office("fr-BE")));
    let start = first(&french, "section");
    assert_eq!(start.attribute("lang").as_deref(), Some("fr"));
    assert!(start.content().contains("Verdict global"));
    assert!(start.content().contains("Action requise"));
    let (brazilian, _) = parse(&page(&office("pt-BR")));
    assert_eq!(
        first(&brazilian, "section").attribute("lang").as_deref(),
        Some("pt-BR")
    );
    let (japanese, _) = parse(&page(&office("ja")));
    let start = first(&japanese, "section");
    assert_eq!(start.attribute("lang").as_deref(), Some("en"));
    assert!(
        start
            .content()
            .contains("Overall verdict: Attention needed")
    );
}

/// The text of `node` a reader sees in `view`: every part whose
/// `data-views` does not name the view left out, as the sheet hides it.
fn seen_in(node: &std::rc::Rc<Node>, view: &str) -> String {
    if node
        .attribute("data-views")
        .is_some_and(|views| !views.split(' ').any(|word| word == view))
        || matches!(node.tag().as_str(), "style" | "script" | "head")
    {
        return String::new();
    }
    let mut out = format!("{} ", node.text.borrow());
    for child in node.children.borrow().iter() {
        out.push_str(&seen_in(child, view));
    }
    out
}

/// Verifies: REQ-DOCUMENT-21. Technique: partition. Oracle: specification.
/// Property over the views (oracle: the release document's design, §4.1:
/// the management view holds no address, prefix, port, fingerprint or
/// host name): no machine's name is a word of what the management view
/// shows, while the technical view shows each.
#[test]
fn the_management_view_names_no_machine() {
    let (root, _) = parse(&page(&office("en")));
    let words = |text: String| -> BTreeSet<String> {
        text.split(|character: char| !(character.is_alphanumeric() || character == '-'))
            .map(str::to_owned)
            .collect()
    };
    let management = words(seen_in(&root, "management"));
    let technical = words(seen_in(&root, "technical"));
    for machine in ["gateway", "files", "desk", "branch-gateway", "branch-desk"] {
        assert!(
            !management.contains(machine),
            "the management view names {machine}"
        );
        assert!(
            technical.contains(machine),
            "the technical view leaves out {machine}"
        );
    }
}

/// Verifies: REQ-DOCUMENT-11. Technique: partition. Oracle: approved.
/// Golden (oracle: the page as blessed and looked at, `ATOMOS_BLESS=1`):
/// each example model's page. The German first page is held by its
/// partition above, not by a golden: a golden is English throughout
/// (C-LANGUAGE-1), and German letters are the catalogue's alone.
#[test]
fn each_example_model_s_page_is_its_golden_file() {
    let goldens = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/golden");
    for (id, document) in [
        ("office", office("en")),
        ("nothing-applicable", office_with_nothing_applicable()),
    ] {
        atomos_testkit::golden::held(goldens.join(id).join("page.html"), page(&document));
    }
}

/// Every tag the writer names, as [`every_tag`] holds them.
const TAGS: [Tag; 47] = [
    Tag::A,
    Tag::Abbr,
    Tag::Body,
    Tag::Button,
    Tag::Caption,
    Tag::Circle,
    Tag::Code,
    Tag::Dd,
    Tag::Details,
    Tag::Div,
    Tag::Dl,
    Tag::Dt,
    Tag::Footer,
    Tag::H1,
    Tag::H2,
    Tag::H3,
    Tag::Head,
    Tag::Header,
    Tag::Html,
    Tag::Input,
    Tag::Label,
    Tag::Li,
    Tag::Main,
    Tag::Meta,
    Tag::Nav,
    Tag::Ol,
    Tag::Option,
    Tag::P,
    Tag::Path,
    Tag::Pre,
    Tag::Rect,
    Tag::Script,
    Tag::Section,
    Tag::Select,
    Tag::Span,
    Tag::Strong,
    Tag::Style,
    Tag::Summary,
    Tag::Svg,
    Tag::Table,
    Tag::Tbody,
    Tag::Td,
    Tag::Th,
    Tag::Thead,
    Tag::Title,
    Tag::Tr,
    Tag::Ul,
];

/// Every tag the writer names. The match fails to build when a tag is
/// added and not listed here, so the list is the whole enum.
fn every_tag() -> Vec<Tag> {
    let tags = TAGS.to_vec();
    for tag in &tags {
        match tag {
            Tag::A
            | Tag::Abbr
            | Tag::Body
            | Tag::Button
            | Tag::Caption
            | Tag::Circle
            | Tag::Code
            | Tag::Dd
            | Tag::Details
            | Tag::Div
            | Tag::Dl
            | Tag::Dt
            | Tag::Footer
            | Tag::H1
            | Tag::H2
            | Tag::H3
            | Tag::Head
            | Tag::Header
            | Tag::Html
            | Tag::Input
            | Tag::Label
            | Tag::Li
            | Tag::Main
            | Tag::Meta
            | Tag::Nav
            | Tag::Ol
            | Tag::Option
            | Tag::P
            | Tag::Path
            | Tag::Pre
            | Tag::Rect
            | Tag::Script
            | Tag::Section
            | Tag::Select
            | Tag::Span
            | Tag::Strong
            | Tag::Style
            | Tag::Summary
            | Tag::Svg
            | Tag::Table
            | Tag::Tbody
            | Tag::Td
            | Tag::Th
            | Tag::Thead
            | Tag::Title
            | Tag::Tr
            | Tag::Ul => {}
        }
    }
    tags
}

/// Every attribute the writer names, as [`every_name`] holds them.
const NAMES: [Name; 31] = [
    Name::Autocomplete,
    Name::Charset,
    Name::Class,
    Name::Content,
    Name::Cx,
    Name::Cy,
    Name::D,
    Name::DataColumn,
    Name::DataFilter,
    Name::DataPressed,
    Name::DataTable,
    Name::DataView,
    Name::DataViews,
    Name::Height,
    Name::Hidden,
    Name::Href,
    Name::HttpEquiv,
    Name::Id,
    Name::Lang,
    Name::Name,
    Name::Placeholder,
    Name::R,
    Name::Rx,
    Name::Scope,
    Name::Title,
    Name::Type,
    Name::Value,
    Name::ViewBox,
    Name::Width,
    Name::X,
    Name::Y,
];

/// Every attribute the writer names, held whole as [`every_tag`] holds
/// the tags.
fn every_name() -> Vec<Name> {
    let names = NAMES.to_vec();
    for name in &names {
        match name {
            Name::Autocomplete
            | Name::Charset
            | Name::Class
            | Name::Content
            | Name::Cx
            | Name::Cy
            | Name::D
            | Name::DataColumn
            | Name::DataFilter
            | Name::DataPressed
            | Name::DataTable
            | Name::DataView
            | Name::DataViews
            | Name::Height
            | Name::Hidden
            | Name::Href
            | Name::HttpEquiv
            | Name::Id
            | Name::Lang
            | Name::Name
            | Name::Placeholder
            | Name::R
            | Name::Rx
            | Name::Scope
            | Name::Title
            | Name::Type
            | Name::Value
            | Name::ViewBox
            | Name::Width
            | Name::X
            | Name::Y => {}
        }
    }
    names
}

/// The office with no finding raised on any machine: its risk analysis
/// sound, so that its verdict's own shape is drawn.
fn sound_office() -> atomos_doc_model::Document {
    let mut document = office("en");
    let mut parts = document.design.parts.items().to_vec();
    for part in &mut parts {
        if let Part::RiskAnalysis(Applicability::Present(analysis)) = part {
            let mut machines = analysis.machines.items().to_vec();
            for machine in &mut machines {
                machine.findings = Listing::None(text("Its configuration raises none."));
            }
            analysis.machines = common::list(machines);
        }
    }
    document.design.parts = common::parts(parts);
    document
}

/// Verifies: REQ-DOCUMENT-11. Technique: partition. Oracle: specification.
/// Partition (oracle: the writer's vocabulary is the page's, nothing kept
/// for later): every element and every attribute the typed writer can
/// name is written by one of the example models' pages -- the office's,
/// one with nothing applicable and the office with no finding, whose
/// verdict is sound -- one that no page writes is dead and goes until a
/// part needs it.
#[test]
fn every_word_the_writer_names_is_written_by_a_page() {
    let pages = [
        page(&office("en")),
        page(&office_with_nothing_applicable()),
        page(&sound_office()),
    ];
    for tag in every_tag() {
        let word = tag.word();
        assert!(
            pages
                .iter()
                .any(|page| page.contains(&format!("<{word}>"))
                    || page.contains(&format!("<{word} "))),
            "no page writes the element {word}"
        );
    }
    for name in every_name() {
        let word = name.word();
        assert!(
            pages
                .iter()
                .any(|page| page.contains(&format!(" {word}=\""))),
            "no page writes the attribute {word}"
        );
    }
}

/// The office with `answered` done to each machine's analysis of risk.
fn office_with_risks(
    answered: impl Fn(&mut atomos_doc_model::MachineRisk),
) -> atomos_doc_model::Document {
    let mut document = office("en");
    let mut parts = document.design.parts.items().to_vec();
    for part in &mut parts {
        if let Part::RiskAnalysis(Applicability::Present(analysis)) = part {
            let mut machines = analysis.machines.items().to_vec();
            machines.iter_mut().for_each(&answered);
            analysis.machines = common::list(machines);
        }
    }
    document.design.parts = common::parts(parts);
    document
}

/// Verifies: REQ-DOCUMENT-17, REQ-DOCUMENT-18. Technique: partition. Oracle: specification.
/// Partition (oracle: the design's ladder, "sound with acknowledged
/// weaknesses" where every finding is acknowledged): the office with its
/// one open finding acknowledged gives that rung on the first page and in
/// chapter 25, by word, class and the reason counted.
#[test]
fn every_finding_acknowledged_is_the_ladder_s_second_rung() {
    let document = office_with_risks(|machine| {
        if let Listing::Of(findings) = &machine.findings {
            let mut items = findings.items().to_vec();
            for finding in &mut items {
                finding.answer =
                    common::acknowledgement(&["Admin #1"], None, text("the names annex"));
            }
            machine.findings = Listing::Of(common::list(items));
        }
    });
    let page = page(&document);
    let start = section(&page, "start");
    assert!(
        start.contains("Sound with acknowledged weaknesses"),
        "{start}"
    );
    let chapter = section(&page, "risk-analysis");
    assert!(
        chapter.contains("<div class=\"verdict acknowledged\">"),
        "{chapter}"
    );
    assert!(
        chapter.contains(
            "Every finding is acknowledged, each with where its reason stands, who signed it and \
             until when: 3 findings."
        ),
        "{chapter}"
    );
}

/// Verifies: REQ-DOCUMENT-18. Technique: partition. Oracle: specification.
/// Partition (oracle: "every link of the page shall lead to an element of
/// it"): where the system context does not apply, no machine has a row of
/// its own, so the chapters that name a machine name it in plain text,
/// and no link of the page leads to a machine.
#[test]
fn a_machine_with_no_row_of_its_own_is_named_without_a_link() {
    let mut document = office("en");
    let mut parts = document.design.parts.items().to_vec();
    for part in &mut parts {
        if let Part::SystemContext(_) = part {
            *part = Part::SystemContext(Applicability::NotApplicable(text(
                "The project declares no site.",
            )));
        }
    }
    document.design.parts = common::parts(parts);
    let page = page(&document);
    assert!(!page.contains("href=\"#machine-"), "a link to a machine");
    let chapter = section(&page, "risk-analysis");
    assert!(chapter.contains("<td>gateway</td>"), "{chapter}");
}

/// Verifies: REQ-DOCUMENT-15, REQ-DOCUMENT-18. Technique: partition. Oracle: specification.
/// Partition over the matrix's cells (oracle: decision 0314's amendment of
/// 2026-12-29, "the page shows the part as a table", and the kinds of a
/// cell research network-isolation §7.2 names): chapter 10 holds a row a
/// flow, each layer's cell saying its kind -- a present layer's claim a
/// link to its row in chapter 30, a gap's finding a link to its row in
/// chapter 25, and a claim or finding the document has no row of named
/// in plain code -- a layer the class does not ask for said so, and a
/// machine no flow passes with its reason.
#[test]
fn the_protection_matrix_is_a_row_a_flow_and_a_cell_a_layer() {
    let page = page(&office("en"));
    let chapter = section(&page, "protection-matrix");
    let (root, errors) = parse(&page);
    assert!(errors.is_empty(), "{errors:?}");
    let table = root
        .elements("table")
        .into_iter()
        .find(|table| table.attribute("id").as_deref() == Some("flows"))
        .expect("the flows' table");
    let rows: Vec<String> = table
        .elements("tr")
        .iter()
        .skip(1)
        .map(|row| row.content())
        .collect();
    assert_eq!(rows.len(), 2, "{rows:?}");
    for (row, expected) in rows.iter().zip([
        [
            "gateway",
            "C8 unsolicited from the internet",
            "uplink",
            "Present: the firewall's input chain, held by firewall:answers",
            "Not built yet: M21.24",
            "Known at run time: M21.29",
            "Gap: ssh-password, for sshd",
            "not asked for",
        ],
        [
            "gateway",
            "C1 client to client",
            "office",
            "Absent by design: Every port of the office is the firm's own.",
            "Present: the bridge's isolated ports, held by isolation:clients",
            "Another machine's: the destination machine",
            "Gap: open-ports (raised for the machine as a whole)",
            "not asked for",
        ],
    ]) {
        for words in expected {
            assert!(row.contains(words), "{words:?} is not in {row:?}");
        }
    }
    let claim = "claim-gateway-firewall-answers";
    let finding = "finding-gateway-ssh-password";
    assert!(
        chapter.contains(&format!("<a href=\"#{claim}\">firewall:answers</a>")),
        "{chapter}"
    );
    assert!(
        chapter.contains(&format!("<a href=\"#{finding}\">ssh-password</a>")),
        "{chapter}"
    );
    assert!(
        page.contains(&format!("<tr id=\"{claim}\">")),
        "no row {claim}"
    );
    assert!(
        page.contains(&format!("<tr id=\"{finding}\">")),
        "no row {finding}"
    );
    assert!(
        chapter.contains("<code>isolation:clients</code>"),
        "{chapter}"
    );
    assert!(chapter.contains("<code>open-ports</code>"), "{chapter}");
    assert!(
        chapter.contains("<li>desk: No network of its passes a flow of another.</li>"),
        "{chapter}"
    );
}

/// Verifies: REQ-DOCUMENT-15, REQ-DOCUMENT-19. Technique: exhaustive. Oracle: specification.
/// Exhaustive over the model's parts, each present and each not applicable
/// (oracle: decision 0314 §1, every part a chapter or a row of the not
/// applicable table): no part the model holds is left out of the page.
#[test]
fn every_part_is_its_chapter_or_its_row_of_not_applicable() {
    let present = office("en");
    let absent = office_with_nothing_applicable();
    assert_eq!(present.design.parts.items().len(), Part::WORDS.len());
    assert_eq!(absent.design.parts.items().len(), Part::WORDS.len());
    let (shown, not_applicable) = (page(&present), page(&absent));
    for (word, (id, heading)) in Part::WORDS.iter().zip([
        ("system-context", "4 System context"),
        ("protection-matrix", "10 Protection matrix"),
        ("risk-analysis", "25 Risk analysis"),
        ("software-inventory", "28 Software inventory"),
        ("test-evidence", "30 Test evidence"),
        ("incident-readiness", "32 Incident readiness"),
    ]) {
        assert!(
            section(&shown, id).contains("class=\"number\""),
            "{word}: no chapter {id}"
        );
        assert!(
            !not_applicable.contains(&format!("<section id=\"{id}\"")),
            "{word}: a chapter"
        );
        assert!(
            section(&not_applicable, "control").contains(&format!("<td>{heading}</td>")),
            "{word}: no row {heading}"
        );
    }
}
