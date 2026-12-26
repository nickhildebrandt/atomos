// SPDX-License-Identifier: Apache-2.0

//! Verdicts: the ladder the release document judges by (its design, §3.2,
//! chapter 1) and the statement of a chapter that judges nothing, each
//! said by its word and drawn as a shape of its own, so that neither a
//! screen reader nor a reader in greyscale depends on its colour, and no
//! glyph of a font draws it (decision 0314 §5): a circle, a shield, a
//! triangle, a diamond and a square.

use atomos_doc_model::{Answer, Applicability, Document, Part, RiskAnalysis};

use crate::html::{Element, Name, Tag};

/// What a chapter, or the whole document, says of the project.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Verdict {
    /// Sound: nothing judged stands against the project.
    Sound,
    /// Sound with acknowledged weaknesses: what stands is acknowledged,
    /// each with its reason.
    Acknowledged,
    /// Attention needed: something stands without an acknowledgement.
    Attention,
    /// Not verifiable: the document holds nothing to judge by.
    Unverifiable,
    /// Stated: the chapter says what the configuration and the build say,
    /// and judges nothing.
    Stated,
}

impl Verdict {
    /// The class its box and its mark are coloured by.
    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::Sound => "sound",
            Self::Acknowledged => "acknowledged",
            Self::Attention => "attention",
            Self::Unverifiable => "unverifiable",
            Self::Stated => "stated",
        }
    }

    /// The verdict of a risk analysis: attention where a finding stands
    /// unacknowledged, acknowledged where every finding is, sound where
    /// there is none.
    pub(crate) fn of_risks(analysis: &RiskAnalysis) -> Self {
        let answers: Vec<&Answer> = analysis
            .machines
            .items()
            .iter()
            .flat_map(|machine| crate::page::findings(&machine.findings))
            .map(|finding| &finding.answer)
            .collect();
        if answers
            .iter()
            .any(|answer| matches!(answer, Answer::Unacknowledged(_)))
        {
            Self::Attention
        } else if answers.is_empty() {
            Self::Sound
        } else {
            Self::Acknowledged
        }
    }

    /// The document's overall verdict: its risk analysis's, and not
    /// verifiable where it holds none that applies.
    pub(crate) fn overall(document: &Document) -> Self {
        document
            .design
            .parts
            .items()
            .iter()
            .find_map(|part| match part {
                Part::RiskAnalysis(Applicability::Present(analysis)) => {
                    Some(Self::of_risks(analysis))
                }
                _ => None,
            })
            .unwrap_or(Self::Unverifiable)
    }

    /// Its drawn shape: a filled form of its own and a sign on it, hidden
    /// from a screen reader, which reads the word beside it.
    pub(crate) fn shape(self) -> Element {
        let (form, sign) = match self {
            Self::Sound => (
                Element::new(Tag::Circle)
                    .attribute(Name::Cx, "8")
                    .attribute(Name::Cy, "8")
                    .attribute(Name::R, "7.5"),
                "M4.5 8.3l2.3 2.3 4.7-5",
            ),
            Self::Acknowledged => (
                Element::new(Tag::Path).attribute(
                    Name::D,
                    "M8 0.5l7 3.2v4.6c0 3.8-3 6.5-7 7.5-4-1-7-3.7-7-7.5V3.7z",
                ),
                "M4.8 8.2l2.1 2.1 4.2-4.3",
            ),
            Self::Attention => (
                Element::new(Tag::Path).attribute(Name::D, "M8 0.8l7.6 14.2H0.4z"),
                "M8 5.5v4.2M8 12.4v0.2",
            ),
            Self::Unverifiable => (
                Element::new(Tag::Path).attribute(Name::D, "M8 0.2l7.8 7.8-7.8 7.8-7.8-7.8z"),
                "M5.6 6a2.4 2.4 0 1 1 3.4 2.2c-0.7 0.4-1 0.9-1 1.6M8 12.4v0.2",
            ),
            Self::Stated => (
                Element::new(Tag::Rect)
                    .attribute(Name::X, "0.5")
                    .attribute(Name::Y, "0.5")
                    .attribute(Name::Width, "15")
                    .attribute(Name::Height, "15")
                    .attribute(Name::Rx, "3"),
                "M8 7.2v5M8 4.2v0.2",
            ),
        };
        Element::new(Tag::Svg)
            .attribute(Name::ViewBox, "0 0 16 16")
            .attribute(Name::AriaHidden, "true")
            .child(form.attribute(Name::Class, "shape"))
            .child(
                Element::new(Tag::Path)
                    .attribute(Name::Class, "sign")
                    .attribute(Name::D, sign),
            )
    }

    /// Its mark: the shape and `word`, in the class that colours it.
    pub(crate) fn mark(self, word: &str) -> Element {
        Element::new(Tag::Span)
            .attribute(Name::Class, format!("mark {}", self.word()))
            .child(self.shape())
            .child(Element::new(Tag::Span).text(word))
    }
}
