// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! What every read of a document is given: its budget, its limits and the
//! one place its diagnostics go.

use std::cell::Cell;
use std::sync::{Arc, OnceLock};

use atomos_budget::{Budget, Exhausted, Stop, Store};

use crate::diagnostic::{Code, Diagnostic, Diagnostics};
use crate::object::ObjectIdentifier;

/// The syntax's own limits, beside the budget's bytes and work.
///
/// Each is a bound on a walk or a size a document chooses, so that no
/// document makes the syntax recurse, loop or allocate past it.
/// [`Limits::DEFAULT`] is the one source of them, and its bounds are
/// ceilings: a reader may tighten each (`with_*`), and none can lift one
/// past the default, which is measured to hold on the smallest stack the
/// engine runs on (a helper thread's 256 KiB, where a nesting lifted to
/// `usize::MAX` aborted on a 10,000-deep array).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    stream_bytes: u64,
    stream_ratio: u64,
    stream_floor: u64,
    nesting: usize,
    sections: usize,
}

impl Limits {
    /// The limits a document is read with unless its reader tightens them:
    /// the ceiling of each.
    pub const DEFAULT: Self = Self {
        stream_bytes: 1 << 30,
        stream_ratio: 1100,
        stream_floor: 1 << 20,
        nesting: 64,
        sections: 4096,
    };

    /// The most bytes one stream decodes to, whatever its filters.
    #[must_use]
    pub const fn stream_bytes(&self) -> u64 {
        self.stream_bytes
    }

    /// The most bytes one stream decodes to per byte of its encoded data
    /// (Flate's own bound is 1032; a stream may always reach
    /// [`Self::stream_floor`]).
    #[must_use]
    pub const fn stream_ratio(&self) -> u64 {
        self.stream_ratio
    }

    /// What any stream may decode to, whatever its ratio.
    #[must_use]
    pub const fn stream_floor(&self) -> u64 {
        self.stream_floor
    }

    /// How deep arrays and dictionaries nest, and PostScript's procedures
    /// (the bound `kParserMaxRecursionDepth` of `PDFium`).
    #[must_use]
    pub const fn nesting(&self) -> usize {
        self.nesting
    }

    /// The most cross-reference sections a `/Prev` chain is followed for,
    /// and the most revisions a file's end markers make. The objects a
    /// document reads are counted by its budget's work units, one an
    /// object and one for each kilobyte begun of each array or dictionary
    /// it walks, and the bytes of its tables, of its decodes and of what
    /// its tokens decode to by its budget's bytes.
    #[must_use]
    pub const fn sections(&self) -> usize {
        self.sections
    }

    /// The same limits, a stream decoding to at most `bytes`, where that
    /// is fewer than these allow.
    #[must_use]
    pub const fn with_stream_bytes(self, bytes: u64) -> Self {
        Self {
            stream_bytes: smaller(self.stream_bytes, bytes),
            ..self
        }
    }

    /// The same limits, a stream decoding to at most `ratio` bytes per
    /// encoded byte, where that is fewer than these allow.
    #[must_use]
    pub const fn with_stream_ratio(self, ratio: u64) -> Self {
        Self {
            stream_ratio: smaller(self.stream_ratio, ratio),
            ..self
        }
    }

    /// The same limits, any stream reaching at most `floor` bytes whatever
    /// its ratio, where that is fewer than these allow.
    #[must_use]
    pub const fn with_stream_floor(self, floor: u64) -> Self {
        Self {
            stream_floor: smaller(self.stream_floor, floor),
            ..self
        }
    }

    /// The same limits, nesting at most `levels` deep, where that is
    /// fewer than these allow.
    #[must_use]
    pub const fn with_nesting(self, levels: usize) -> Self {
        Self {
            nesting: fewer(self.nesting, levels),
            ..self
        }
    }

    /// The same limits, at most `sections` sections and revisions, where
    /// that is fewer than these allow.
    #[must_use]
    pub const fn with_sections(self, sections: usize) -> Self {
        Self {
            sections: fewer(self.sections, sections),
            ..self
        }
    }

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

/// The smaller of `held` and `asked`: a limit only ever tightens.
const fn smaller(held: u64, asked: u64) -> u64 {
    if asked < held { asked } else { held }
}

/// The smaller of `held` and `asked`, for the limits that count.
const fn fewer(held: usize, asked: usize) -> usize {
    if asked < held { asked } else { held }
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

thread_local! {
    /// The refusals of a budget met on this thread ([`Context::refusals`]).
    static REFUSALS: Cell<u64> = const { Cell::new(0) };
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

    /// Records the refusal `held` carries, if any, as [`Self::refused`]
    /// does; whether there was one.
    pub(crate) fn refused_if(&self, held: Result<(), Exhausted>) -> bool {
        let Err(exhausted) = held else {
            return false;
        };
        self.refused(exhausted);
        true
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
        REFUSALS.with(|refusals| refusals.set(refusals.get().wrapping_add(1)));
    }

    /// How many times a budget has refused a walk, a read, a table or a
    /// decode on this thread so far: a reader that found nothing where it
    /// looked tells a refusal in between, its own, from an absence by it
    /// -- a refusal another thread met reading the same document, while
    /// it drew another page, is that thread's.
    #[must_use]
    pub fn refusals(&self) -> u64 {
        REFUSALS.with(Cell::get)
    }

    /// The first refusal of the budget, of a table's bytes or a decode's.
    pub(crate) fn first_refusal(&self) -> Option<Exhausted> {
        self.refusal.get().copied()
    }
}
