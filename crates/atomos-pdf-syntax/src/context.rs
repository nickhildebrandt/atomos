// SPDX-License-Identifier: Apache-2.0

//! What every read of a document is given: its budget, its limits and the
//! one place its diagnostics go.

use std::sync::{Arc, OnceLock};

use atomos_budget::{Budget, Exhausted, Stop, Store};

use crate::diagnostic::{Code, Diagnostic, Diagnostics};
use crate::object::ObjectIdentifier;

/// The syntax's own limits, beside the budget's bytes and work.
///
/// Each is a bound on a walk or a size a document chooses, so that no
/// document makes the syntax recurse, loop or allocate past it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The most bytes one stream decodes to, whatever its filters.
    pub stream_bytes: u64,
    /// The most bytes one stream decodes to per byte of its encoded data
    /// (Flate's own bound is 1032; a stream may always reach
    /// [`Self::stream_floor`]).
    pub stream_ratio: u64,
    /// What any stream may decode to, whatever its ratio.
    pub stream_floor: u64,
    /// How deep arrays and dictionaries nest (the bound
    /// `kParserMaxRecursionDepth` of `PDFium`).
    pub nesting: usize,
    /// The most cross-reference sections a `/Prev` chain is followed
    /// for, and the most revisions a file's end markers make. The objects
    /// a document reads are counted by its budget's work units, one an
    /// object and one for each kilobyte begun of each array or dictionary
    /// it walks, and
    /// the bytes of its tables, of its decodes and of what its tokens
    /// decode to by its budget's bytes.
    pub sections: usize,
}

impl Limits {
    /// The limits a document is read with unless its reader says others.
    pub const DEFAULT: Self = Self {
        stream_bytes: 1 << 30,
        stream_ratio: 1100,
        stream_floor: 1 << 20,
        nesting: 64,
        sections: 4096,
    };

    /// The most bytes a stream of `encoded` bytes decodes to.
    #[must_use]
    pub fn stream_limit(&self, encoded: usize) -> u64 {
        let by_ratio = u64::try_from(encoded)
            .unwrap_or(u64::MAX)
            .saturating_mul(self.stream_ratio)
            .max(self.stream_floor);
        by_ratio.min(self.stream_bytes)
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// A document's budget, limits, store and diagnostics, shared by every
/// read.
#[derive(Debug, Clone)]
pub struct Context {
    budget: Budget,
    limits: Limits,
    store: Arc<Store>,
    diagnostics: Arc<Diagnostics>,
    refusal: Arc<OnceLock<Exhausted>>,
}

impl Context {
    /// A context drawing on `budget`, held to `limits`, keeping its
    /// reusable results in a new store of that budget, collecting into a
    /// new list of diagnostics.
    #[must_use]
    pub fn new(budget: Budget, limits: Limits) -> Self {
        Self {
            store: Store::new(&budget),
            budget,
            limits,
            diagnostics: Arc::new(Diagnostics::new()),
            refusal: Arc::new(OnceLock::new()),
        }
    }

    /// The document's budget.
    #[must_use]
    pub fn budget(&self) -> &Budget {
        &self.budget
    }

    /// The document's one store: every cache of the engine is an entry
    /// kind of it (decision 0254).
    #[must_use]
    pub fn store(&self) -> &Store {
        &self.store
    }

    /// The syntax's limits.
    #[must_use]
    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// The document's diagnostics, shared: a value read once and kept --
    /// a font program -- holds them to say what it meets later, when it is
    /// drawn and the context is no longer at hand.
    #[must_use]
    pub fn diagnostics(&self) -> &Arc<Diagnostics> {
        &self.diagnostics
    }

    /// Records `diagnostic`.
    pub fn record(&self, diagnostic: Diagnostic) {
        self.diagnostics.record(diagnostic);
    }

    /// Records that the budget refused the bytes of a table, keeping the
    /// first refusal: a document whose structure it leaves unread is
    /// refused with it.
    pub(crate) fn refused(&self, exhausted: Exhausted) {
        self.keep_refusal(exhausted);
        self.record(Diagnostic::new(Code::BudgetExhausted));
    }

    /// Says why the budget stopped a walk or a read, of `object` if one:
    /// a refusal is kept and said; a stale request's stop is the
    /// request's, not the document's, and says nothing.
    pub(crate) fn stopped(&self, stop: Stop, object: Option<ObjectIdentifier>) {
        if let Stop::Exhausted(exhausted) = stop {
            self.keep_refusal(exhausted);
            self.record(Diagnostic {
                code: Code::BudgetExhausted,
                offset: None,
                object,
                glyph: None,
                glyphs: None,
                cause: None,
            });
        }
    }

    /// Keeps `exhausted` where it is the first refusal of the budget.
    pub(crate) fn keep_refusal(&self, exhausted: Exhausted) {
        let _ = self.refusal.set(exhausted);
    }

    /// The first refusal of the budget, of a table's bytes or a decode's.
    pub(crate) fn first_refusal(&self) -> Option<Exhausted> {
        self.refusal.get().copied()
    }
}
