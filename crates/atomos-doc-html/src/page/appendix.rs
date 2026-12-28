// SPDX-License-Identifier: Apache-2.0

//! The appendices this issue holds (the release document's design, §3.3):
//! Appendix I, where each document a standard asks for is; Appendix J, the
//! approval sheet, which names the document by its digest for the
//! organisation's own approval outside atomos (Q-504); and the notices of
//! the fonts the page carries.

use atomos_doc_model::{Applicability, Document, Part};
use atomos_font::Face;

use crate::html::{Element, Name, Tag};
use crate::page::{Column, Row, View, cell, chapters, hexadecimal, linked, short_code, views};

/// Appendix I's anchor.
pub(crate) const STANDARDS: &str = "standards";
/// Appendix I's table.
pub(crate) const STANDARDS_TABLE: &str = "standards-table";
/// Appendix J's anchor.
pub(crate) const APPROVAL: &str = "approval";
/// The notices' anchor.
pub(crate) const NOTICES: &str = "notices";

/// Standards, each with what it asks for.
type Standards = &'static [(&'static str, &'static str)];

/// What a standard asks for that each part holds, and the standard: the
/// norms the design's table of contents names for the part's chapter
/// (§3.2), each limited to what the part supplies.
fn asked_of(part: &Part) -> Option<(&'static str, &'static str, Standards)> {
    match part {
        Part::SystemContext(Applicability::Present(_)) => Some((
            "4 System context",
            chapters::SYSTEM_CONTEXT,
            &[
                ("ISO/IEC 27001:2022, 4.3", "the scope's sites and machines"),
                (
                    "BSI-Standard 200-2, A.1",
                    "the structure analysis's sites and IT systems",
                ),
            ],
        )),
        Part::ProtectionMatrix(Applicability::Present(_)) => Some((
            "10 Protection matrix",
            chapters::PROTECTION_MATRIX,
            &[
                (
                    "IEC 62443-3-3, SR 5.1 and SR 5.2",
                    "network segmentation and the protection of zone boundaries, flow by flow",
                ),
                (
                    "ISO/IEC 27001:2022, A.8.20 to A.8.22",
                    "the networks' security and their segregation",
                ),
            ],
        )),
        Part::RiskAnalysis(Applicability::Present(_)) => Some((
            "25 Risk analysis",
            chapters::RISK_ANALYSIS,
            &[
                (
                    "ISO/IEC 27001:2022, 6.1.2 and 8.2",
                    "the risk assessment's inputs",
                ),
                (
                    "IEC 62443-3-2, ZCR 5",
                    "the detailed risk assessment's inputs",
                ),
                ("BSI-Standard 200-3", "the risk analysis's inputs"),
            ],
        )),
        Part::SoftwareInventory(Applicability::Present(_)) => Some((
            "28 Software inventory",
            chapters::SOFTWARE_INVENTORY,
            &[
                (
                    "BSI TR-03183-2",
                    "the software bill of materials of each image",
                ),
                (
                    "Cyber Resilience Act, Annex VII 2(b)",
                    "the software bill of materials",
                ),
            ],
        )),
        Part::TestEvidence(Applicability::Present(_)) => Some((
            "30 Test evidence",
            chapters::TEST_EVIDENCE,
            &[(
                "ISO/IEC 27001:2022, A.8.29",
                "the security tests the build carries",
            )],
        )),
        Part::EmergencyContacts(Applicability::Present(_)) => Some((
            "32 Incident readiness",
            chapters::INCIDENT_READINESS,
            &[
                (
                    "BSI-Standard 200-4",
                    "the emergency entry: contacts by duty",
                ),
                (
                    "NIS2, Article 21(2)(b)",
                    "incident handling's contacts by role",
                ),
            ],
        )),
        Part::SystemContext(Applicability::NotApplicable(_))
        | Part::ProtectionMatrix(Applicability::NotApplicable(_))
        | Part::RiskAnalysis(Applicability::NotApplicable(_))
        | Part::SoftwareInventory(Applicability::NotApplicable(_))
        | Part::TestEvidence(Applicability::NotApplicable(_))
        | Part::EmergencyContacts(Applicability::NotApplicable(_)) => None,
    }
}

/// Appendix I: each document a standard asks for that this issue holds,
/// and the chapter it is in.
pub(super) fn standards(document: &Document) -> Element {
    let rows: Vec<Row> = document
        .design
        .parts
        .items()
        .iter()
        .filter_map(asked_of)
        .flat_map(|(chapter, anchor, asked)| {
            asked.iter().map(move |(standard, what)| Row {
                id: None,
                cells: vec![cell(standard), cell(what), linked(chapter, Some(anchor))],
            })
        })
        .collect();
    let body = if rows.is_empty() {
        Element::new(Tag::P).text("This issue holds no part a standard asks for.")
    } else {
        crate::page::table(
            STANDARDS_TABLE,
            "Each document a standard asks for that this issue holds, as far as its part supplies it, and the chapter it is in.",
            &[
                Column::text("Standard"),
                Column::text("What it asks for"),
                Column::text("Chapter"),
            ],
            rows,
        )
    };
    Element::new(Tag::Section)
        .attribute(Name::Id, STANDARDS)
        .attribute(
            Name::DataViews,
            views(&[View::Technical, View::Audit, View::Handover]),
        )
        .child(
            Element::new(Tag::H2)
                .child(
                    Element::new(Tag::Span)
                        .attribute(Name::Class, "number")
                        .text("I"),
                )
                .text(" Where a standard's document is"),
        )
        .child(body)
}

/// Appendix J: the approval sheet, naming the document by its digest and
/// code, for the organisation's own approval outside atomos.
pub(super) fn approval(document: &Document, digest: &[u8; 64]) -> Element {
    let control = &document.design.control;
    let given = |term: &str, value: Element| {
        [
            Element::new(Tag::Dt).text(term),
            Element::new(Tag::Dd)
                .attribute(Name::Class, "given")
                .child(value),
        ]
    };
    let blank = |term: &str| [Element::new(Tag::Dt).text(term), Element::new(Tag::Dd)];
    let mut sheet = Element::new(Tag::Dl).attribute(Name::Class, "sheet");
    for pair in [
        given(
            "Organisation",
            Element::new(Tag::Span).text(control.organisation.as_text()),
        ),
        given(
            "Document",
            Element::new(Tag::Span).text(format!(
                "{}, release document of the project {}",
                control.title.as_text(),
                control.project.as_text()
            )),
        ),
        given(
            "The model's SHA-512",
            Element::new(Tag::Code).text(hexadecimal(digest)),
        ),
        given(
            "Short code",
            Element::new(Tag::Code).text(short_code(digest)),
        ),
        blank("Approved by, with role"),
        blank("Date"),
        blank("Signature"),
    ] {
        sheet = sheet.children(pair);
    }
    Element::new(Tag::Section)
        .attribute(Name::Id, APPROVAL)
        .attribute(
            Name::DataViews,
            views(&[View::Technical, View::Audit, View::Handover]),
        )
        .child(
            Element::new(Tag::H2)
                .child(
                    Element::new(Tag::Span)
                        .attribute(Name::Class, "number")
                        .text("J"),
                )
                .text(" Approval sheet"),
        )
        .child(Element::new(Tag::P).text(
            "The organisation approves this document outside atomos, by its own procedure. The \
             sheet names the document by the digest of its model, so that what is approved is \
             exactly this issue.",
        ))
        .child(sheet)
}

/// The notices: the fonts the page carries and their licence, whole.
pub(super) fn notices() -> Element {
    Element::new(Tag::Section)
        .attribute(Name::Id, NOTICES)
        .attribute(
            Name::DataViews,
            views(&[View::Technical, View::Audit, View::Handover]),
        )
        .child(Element::new(Tag::H2).text("Notices"))
        .child(Element::new(Tag::P).text(
            "The page carries subsets of Liberation Sans, regular and bold, and Liberation Mono, \
             release 2.1.5, cut to the characters it sets. As the licence reserves the name \
             Liberation for the released fonts, the subsets are named atomos Document Sans and \
             atomos Document Mono. They are licensed under the SIL Open Font License 1.1:",
        ))
        .child(
            Element::new(Tag::Details)
                .child(Element::new(Tag::Summary).text("The fonts' licence"))
                .child(Element::new(Tag::Pre).text(Face::licence())),
        )
}
