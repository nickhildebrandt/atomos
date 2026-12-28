// SPDX-License-Identifier: Apache-2.0

//! The document control (the release document's design, §3.1): what the
//! document is of and by whom, the model's and the design part's digests,
//! the renderer, the personal data it holds, the "not applicable" table
//! with each reason, and how to read it.

use atomos_doc_model::{Applicability, Document, Part};

use crate::html::{Element, Name, Tag};
use crate::page::{Column, Digests, Row, Source, View, cell, hexadecimal, sources, table, views};

/// The section's anchor.
pub(crate) const ID: &str = "control";
/// The "not applicable" table.
pub(crate) const NOT_APPLICABLE: &str = "not-applicable";

/// The document control.
pub(super) fn section(document: &Document, digests: &Digests) -> Element {
    let control = &document.design.control;
    let facts: [(&str, Element); 7] = [
        (
            "Organisation",
            Element::new(Tag::Dd).text(control.organisation.as_text()),
        ),
        ("Title", Element::new(Tag::Dd).text(control.title.as_text())),
        (
            "Project",
            Element::new(Tag::Dd).child(Element::new(Tag::Code).text(control.project.as_text())),
        ),
        (
            "Language of the first page",
            Element::new(Tag::Dd).child(Element::new(Tag::Code).text(control.language.as_text())),
        ),
        (
            "The model's SHA-512",
            Element::new(Tag::Dd).child(Element::new(Tag::Code).text(hexadecimal(&digests.model))),
        ),
        (
            "The design part's SHA-512, which the plan the approvers sign carries",
            Element::new(Tag::Dd).child(Element::new(Tag::Code).text(hexadecimal(&digests.design))),
        ),
        (
            "Rendered by",
            Element::new(Tag::Dd).text(
                "atomos, from the model alone: the same model gives the same page, byte for byte",
            ),
        ),
    ];
    let mut list = Element::new(Tag::Dl).attribute(Name::Class, "digest");
    for (term, value) in facts {
        list = list.child(Element::new(Tag::Dt).text(term)).child(value);
    }
    let not_applicable = not_applicable(document);
    Element::new(Tag::Section)
        .attribute(Name::Id, ID)
        .attribute(
            Name::DataViews,
            views(&[View::Technical, View::Audit, View::Handover]),
        )
        .child(Element::new(Tag::H2).text("Document control"))
        .child(list)
        .child(Element::new(Tag::H3).text("Personal data"))
        .child(Element::new(Tag::P).text(
            "The document names duties, roles and machines, never a person: a person's name is \
             in no part of it (Q-489).",
        ))
        .child(Element::new(Tag::H3).text("Not applicable"))
        .child(not_applicable)
        .child(Element::new(Tag::H3).text("How to read it"))
        .child(Element::new(Tag::P).text(
            "Every chapter opens with its verdict, said in words and drawn as a shape, then its \
             overview, then its details, then the sources its data came from. A chapter states \
             only what atomos has built and the project holds; what stays the organisation's -- \
             its policies, its acceptance of risk, the persons behind each duty, its approval -- \
             is named as the organisation's. With scripts, the bar's views filter the one \
             document; without them every part is shown.",
        ))
        .child(sources(&[Source::Metadata, Source::Configuration]))
}

/// The "not applicable" table: each part that does not apply, with the
/// project's reason; or that every part applies.
fn not_applicable(document: &Document) -> Element {
    let rows: Vec<Row> = document
        .design
        .parts
        .items()
        .iter()
        .filter_map(|part| {
            let (chapter, why) = match part {
                Part::SystemContext(Applicability::NotApplicable(why)) => ("4 System context", why),
                Part::ProtectionMatrix(Applicability::NotApplicable(why)) => {
                    ("10 Protection matrix", why)
                }
                Part::RiskAnalysis(Applicability::NotApplicable(why)) => ("25 Risk analysis", why),
                Part::SoftwareInventory(Applicability::NotApplicable(why)) => {
                    ("28 Software inventory", why)
                }
                Part::TestEvidence(Applicability::NotApplicable(why)) => ("30 Test evidence", why),
                Part::EmergencyContacts(Applicability::NotApplicable(why)) => {
                    ("32 Incident readiness", why)
                }
                Part::SystemContext(Applicability::Present(_))
                | Part::ProtectionMatrix(Applicability::Present(_))
                | Part::RiskAnalysis(Applicability::Present(_))
                | Part::SoftwareInventory(Applicability::Present(_))
                | Part::TestEvidence(Applicability::Present(_))
                | Part::EmergencyContacts(Applicability::Present(_)) => return None,
            };
            Some(Row {
                id: None,
                cells: vec![cell(chapter), cell(why.as_text())],
            })
        })
        .collect();
    if rows.is_empty() {
        Element::new(Tag::P).text("Every part this issue holds applies to the project.")
    } else {
        table(
            NOT_APPLICABLE,
            "Each part that does not apply to the project, and the reason the project gives.",
            &[
                Column::text("Chapter"),
                Column::text("Why it does not apply"),
            ],
            rows,
        )
    }
}
