// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `object::origin` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the nesting bound taken from the document's limits and
// the diagnostics recorded with the file's offsets, the document's budget
// for a container's walk and a token's bytes are atomos's own, the
// decryption state gone with the upstream cryptography.

//! Where an object is read from, and so what its references mean.
//!
//! The same bytes are different objects in different places: in a file,
//! `12 0 R` is an indirect reference (ISO 32000-2 section 7.3.10) that the
//! file's cross-reference data resolves; in a content stream it is three
//! operands, two integers and the operator `R`, since a content stream
//! holds only direct objects (section 7.8.2); and in bytes read on their
//! own there is nothing to resolve it with. An [`Origin`] travels with
//! every lazily read array and dictionary, so that an entry read later is
//! read by the same rules as the object around it, and so that what the
//! reading tolerates is recorded with the document the object came from.

use std::sync::atomic::{AtomicBool, Ordering};

use atomos_budget::{Budget, Exhausted, Stop};

use crate::context::{Context, Limits};
use crate::diagnostic::{Code, Diagnostic};
use crate::object::{MaybeRef, Object, ObjectIdentifier};
use crate::xref::{ReadObject, XRef};

/// The bytes of a document's container walked for each work unit it
/// spends: a container read again and again -- the resources many pages
/// inherit, the nested arrays of a hostile file -- costs work in proportion
/// to its size, so that no reading outlasts the document's budget
/// (REQ-PDF-9).
pub(crate) const BYTES_A_WORK_UNIT: usize = 1024;

/// What a reading learns of the budget's stops. The call that begins a
/// reading holds one and hands it down with the [`Origin`]; each walk, token
/// or load of that reading that the budget stops notes it here. So the call
/// tells a value the budget left unread from one the file left out, by its
/// own reading alone, whatever other threads read in the same document
/// meanwhile.
#[derive(Debug, Default)]
pub(crate) struct Watch(AtomicBool);

impl Watch {
    /// Notes that the budget stopped a part of the reading.
    pub(crate) fn note(&self) {
        // Ordering: Relaxed -- a flag that publishes no data: the reading that holds the watch
        // notes and reads it on its own call path, and what the stop was is kept with the
        // document's context, not passed through the flag.
        self.0.store(true, Ordering::Relaxed);
    }

    /// Whether the budget stopped a part of the reading.
    pub(crate) fn stopped(&self) -> bool {
        // Ordering: Relaxed -- as in `note`: the flag publishes no data, and on seeing it the
        // reading reads nothing else through it.
        self.0.load(Ordering::Relaxed)
    }

    /// Notes the stop in `watch`, where the reading has one.
    pub(crate) fn note_in(watch: Option<&Self>) {
        if let Some(watch) = watch {
            watch.note();
        }
    }
}

/// Where an object is read from.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Origin<'a> {
    /// A content stream of a document, which holds no references: its
    /// operands and its inline images' dictionaries are held to the
    /// document's budget as its other objects are (REQ-PDF-5).
    Content {
        /// The document's context.
        context: &'a Context,
    },
    /// Bytes without cross-reference data to resolve references with.
    Detached,
    /// A PDF file.
    File {
        /// The file's cross-reference data.
        xref: &'a XRef,
        /// The indirect object that is being read, if any.
        id: Option<ObjectIdentifier>,
        /// How many object streams are being loaded around this read.
        object_stream_depth: u8,
        /// Where the reading notes the budget's stops, if its caller asks.
        watch: Option<&'a Watch>,
    },
}

impl<'a> Origin<'a> {
    /// The file `xref` describes, outside any indirect object.
    pub(crate) fn file(xref: &'a XRef) -> Self {
        Self::File {
            xref,
            id: None,
            object_stream_depth: 0,
            watch: None,
        }
    }

    /// The same origin, its reading's stops noted in `watch`.
    pub(crate) fn watched(self, watch: &'a Watch) -> Self {
        match self {
            Self::File {
                xref,
                id,
                object_stream_depth,
                ..
            } => Self::File {
                xref,
                id,
                object_stream_depth,
                watch: Some(watch),
            },
            other => other,
        }
    }

    /// Where the reading notes the budget's stops, if anywhere.
    pub(crate) fn watch(self) -> Option<&'a Watch> {
        match self {
            Self::File { watch, .. } => watch,
            Self::Content { .. } | Self::Detached => None,
        }
    }

    /// Says that the budget stopped the reading, of the object being
    /// read: kept and said with the document, and noted in the watch.
    fn stopped(self, context: &Context, stop: Stop) {
        context.stopped(stop, self.id());
        Watch::note_in(self.watch());
    }

    /// The context of the document read from, if there is one: its
    /// budget, and where a refusal is kept.
    pub(crate) fn context(self) -> Option<&'a Context> {
        match self {
            Self::File { xref, .. } => Some(xref.context()),
            Self::Content { context } => Some(context),
            Self::Detached => None,
        }
    }

    /// The budget of the document read from, if there is one: what a
    /// token's decode reserves its bytes of.
    pub(crate) fn budget(self) -> Option<&'a Budget> {
        self.context().map(Context::budget)
    }

    /// Spends the work of a walk over `walked` bytes of a container -- an
    /// array or a dictionary, which a reading walks again for each level of
    /// nesting around it -- one unit for each [`BYTES_A_WORK_UNIT`] begun,
    /// so that every walk, however small, is counted and checks its
    /// request: no reading outlasts the document's work, and a stale
    /// request stops it at the next container (REQ-PDF-6, REQ-PDF-9).
    /// Bytes on their own spend none. None where the budget stops the
    /// reading, which is said.
    pub(crate) fn spend_walk(self, walked: usize) -> Option<()> {
        let Some(context) = self.context() else {
            return Some(());
        };
        let units = u64::try_from(walked.div_ceil(BYTES_A_WORK_UNIT)).unwrap_or(u64::MAX);
        if let Err(stop) = context.budget().spend(units) {
            self.stopped(context, stop);
            return None;
        }
        Some(())
    }

    /// Says that the budget refused the bytes a token decodes to, of the
    /// object being read.
    pub(crate) fn refused(self, exhausted: Exhausted) {
        if let Some(context) = self.context() {
            self.stopped(context, Stop::Exhausted(exhausted));
        }
    }

    /// The indirect object being read, if any.
    pub(crate) fn id(self) -> Option<ObjectIdentifier> {
        match self {
            Self::File { id, .. } => id,
            Self::Content { .. } | Self::Detached => None,
        }
    }

    /// Whether `N G R` is a reference here, rather than three operands.
    pub(crate) fn has_refs(self) -> bool {
        !matches!(self, Self::Content { .. })
    }

    /// How deep arrays and dictionaries may nest here: the document's
    /// limit, or the default one where there is no document.
    pub(crate) fn nesting(self) -> usize {
        match self {
            Self::File { xref, .. } => xref.context().limits().nesting,
            Self::Content { context } => context.limits().nesting,
            Self::Detached => Limits::DEFAULT.nesting,
        }
    }

    /// `object`, its reference resolved as an indirect object, which may
    /// be a stream.
    pub(crate) fn resolve(self, object: MaybeRef<'a>) -> Option<Object<'a>> {
        self.resolve_with(object, Object::read_indirect)
    }

    /// `object`, its reference resolved as a direct object only: where a
    /// stream would read the very value being resolved again (a stream's
    /// `/Length`).
    pub(crate) fn resolve_direct(self, object: MaybeRef<'a>) -> Option<Object<'a>> {
        self.resolve_with(object, Object::read)
    }

    /// Records `code` with the document read from, if there is one, for
    /// the object being read, at `offset` of `data`: the offset is said
    /// where `data` is the file's own bytes (the very slice, not a copy),
    /// and left out where it is an offset in a decoded object stream.
    pub(crate) fn record_at(self, code: Code, data: &[u8], offset: usize) {
        if let Self::File { xref, id, .. } = self {
            let in_file = core::ptr::eq(data, xref.data());
            xref.context().record(Diagnostic {
                code,
                offset: u64::try_from(offset).ok().filter(|_| in_file),
                object: id,
            });
        }
    }

    fn resolve_with(self, object: MaybeRef<'a>, read: ReadObject<'a>) -> Option<Object<'a>> {
        match (object, self) {
            (MaybeRef::NotRef(object), _) => Some(object),
            (
                MaybeRef::Ref(reference),
                Self::File {
                    xref,
                    object_stream_depth,
                    watch,
                    ..
                },
            ) => xref.load(reference.into(), object_stream_depth, read, 0, watch),
            (MaybeRef::Ref(_), Self::Content { .. } | Self::Detached) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_budget::{Exhausted, Resource};

    use crate::object::origin::{Origin, Watch};

    /// Verifies: REQ-PDF-9. Technique: equivalence partitioning (bytes
    /// on their own, which no document's budget holds). Oracle: invariant
    /// (a refusal said of no document panics nothing, walks spend nothing,
    /// and no watch is handed down where no budget can stop the reading).
    #[test]
    fn bytes_read_without_a_document_say_nothing_and_spend_nothing() {
        let watch = Watch::default();
        let origin = Origin::Detached.watched(&watch);
        origin.refused(Exhausted {
            resource: Resource::Bytes,
            asked: 1,
            available: 0,
        });
        assert!(origin.budget().is_none());
        assert!(origin.watch().is_none());
        assert_eq!(origin.spend_walk(usize::MAX), Some(()));
        assert!(!watch.stopped());
    }
}
