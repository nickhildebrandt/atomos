// SPDX-License-Identifier: Apache-2.0

//! The fresh read that proves a save: the file the save made, opened anew
//! by the one reader of PDF, by nothing the session already read. In the
//! Document Viewer it is a fresh confined helper's (decision 0254 §4,
//! wired by the viewer); a program that edits no hostile document -- the
//! Document Scanner's new files, the command line's papers -- opens it in
//! its own process ([`InProcess`], [`OWN`]).

use atomos_budget::{Budget, Limits as BudgetLimits};
use atomos_pdf_syntax::Bytes;
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::document::Document;

/// What opens a file's bytes as a document, afresh.
pub trait Reopen {
    /// `bytes`, opened as a document by a read that shares nothing with
    /// any read before it.
    ///
    /// # Errors
    ///
    /// [`Unopened`] where the reader refuses the file.
    fn open(&self, bytes: Bytes) -> Result<Document, Unopened>;
}

atomos_error::error! {
    /// Why a fresh read opened no document.
    #[error("the saved file could not be opened again")]
    #[derive(Debug)]
    pub struct Unopened(#[source] pub atomos_pdf_syntax::Error);
}

/// The fresh read in the writer's own process, held to `budget` and the
/// reader's limits.
#[derive(Debug, Clone, Copy)]
pub struct InProcess {
    /// The budget each read is held to.
    pub budget: BudgetLimits,
}

/// The fresh read of a file a program made of its own data alone, no
/// document of anyone else's among it -- the emergency sheet, the
/// cold-start card: in its own process, held to no budget but the reader's
/// limits.
pub const OWN: InProcess = InProcess {
    budget: BudgetLimits::UNLIMITED,
};

impl Reopen for InProcess {
    fn open(&self, bytes: Bytes) -> Result<Document, Unopened> {
        let context = Context::new(Budget::new(self.budget), Limits::DEFAULT);
        Document::read(bytes, context).map_err(Unopened)
    }
}
