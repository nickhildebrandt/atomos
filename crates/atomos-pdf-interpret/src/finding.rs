// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! What of a page was not drawn as its file writes it.
//!
//! Every construct the interpreter draws otherwise than written -- an
//! operator or a colour space it does not know, a budget that ran out, a
//! form nested past [`FORM_DEPTH`](crate::FORM_DEPTH), an image refused or
//! decoded in part, a font substituted, a content stream broken off,
//! content that draws itself -- is a [`Finding`]: a code of the PDF
//! engine's one catalogue (`atomos_pdf_syntax::diagnostic::Code`,
//! `docs/pdf/diagnostics.md`) with the provenance of the operation that
//! met it, so that a viewer and a print job say it by page and place.
//! The findings travel with the page's list: they are part of the
//! [`Interpretation`](crate::Interpretation), never only a line of a
//! journal.

use std::sync::{Mutex, PoisonError};

use atomos_paint::list::Provenance;
use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::object::ObjectIdentifier;

/// One construct of a page not drawn as written. A record.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Finding {
    /// What was met, and what was done instead.
    pub code: Code,
    /// The operation that met it, as an item's provenance says it.
    pub provenance: Provenance,
    /// The object it concerns -- an image, a form, a font --, where there
    /// is one.
    pub object: Option<ObjectIdentifier>,
}

/// The most findings one interpretation keeps: past it, further findings
/// are counted ([`Findings::not_kept`]), so that a stream of a million
/// unknown operators holds no million records.
pub const MOST_FINDINGS: usize = 1024;

/// An interpretation's findings, in the order they were met.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Findings {
    kept: Vec<Finding>,
    not_kept: u64,
}

impl Findings {
    /// Records `finding`, or counts it past [`MOST_FINDINGS`]; the stop of
    /// the budget, met once, is kept past them too.
    pub(crate) fn record(&mut self, finding: Finding) {
        if self.kept.len() < MOST_FINDINGS || finding.code == Code::InterpretationExhausted {
            self.kept.push(finding);
        } else {
            self.not_kept = self.not_kept.saturating_add(1);
        }
    }

    /// The findings kept, in the order they were met.
    #[must_use]
    pub fn kept(&self) -> &[Finding] {
        &self.kept
    }

    /// How many findings were met past [`MOST_FINDINGS`] and not kept.
    #[must_use]
    pub fn not_kept(&self) -> u64 {
        self.not_kept
    }

    /// Whether a finding of `code` was kept.
    #[must_use]
    pub fn contains(&self, code: Code) -> bool {
        self.kept.iter().any(|finding| finding.code == code)
    }
}

/// The findings of a page's images, met when the list is drawn: an image
/// is decoded at the size it is drawn at (REQ-PDF-23), not when its page
/// is interpreted, so whether its codec refused it or its data ended
/// early is known only then. Each is kept once, however many tiles and
/// sizes decode the image again; shared by the page's image sources and
/// its [`Interpretation`](crate::Interpretation).
#[derive(Debug, Default)]
pub struct Decoding(Mutex<Findings>);

impl Decoding {
    /// Records `finding`, unless one of its code and provenance was kept.
    pub(crate) fn record(&self, finding: Finding) {
        let mut findings = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let kept = findings
            .kept
            .iter()
            .any(|kept| kept.code == finding.code && kept.provenance == finding.provenance);
        if !kept {
            findings.record(finding);
        }
    }

    /// The findings met so far.
    #[must_use]
    pub fn findings(&self) -> Findings {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}
