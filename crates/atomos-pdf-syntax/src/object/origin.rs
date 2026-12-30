// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-syntax`: `hayro-syntax/src/object/origin.rs`; the nesting
//! bound taken from the document's limits, the diagnostics recorded with the
//! file's offsets, and the document's budget for a container's walk and a
//! token's bytes are atomos's own.
//!
//! Where an object is read from, and so what its references mean. The
//! decryption state upstream's origin carries is gone with upstream's
//! cryptography, which is not taken.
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
use crate::cross_reference::{CrossReference, ReadObject};
use crate::diagnostic::{Code, Diagnostic};
use crate::encryption::Security;
use crate::object::{FromObject, MaybeReference, Object, ObjectIdentifier};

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
        cross_reference: &'a CrossReference,
        /// The indirect object that is being read, if any.
        identifier: Option<ObjectIdentifier>,
        /// How many object streams are being loaded around this read.
        object_stream_depth: u8,
        /// Whether the strings read here are left as they are whatever
        /// the document's string filter (ISO 32000-2 section 7.6.2): a
        /// member of an object stream, read from the stream's decoded data,
        /// which was decrypted as a whole, and a signature's `/Contents`,
        /// which is never encrypted ([`Self::plain`]).
        plain: bool,
        /// Where the reading notes the budget's stops, if its caller asks.
        watch: Option<&'a Watch>,
    },
}

impl<'a> Origin<'a> {
    /// The file `cross_reference` describes, outside any indirect object.
    pub(crate) fn file(cross_reference: &'a CrossReference) -> Self {
        Self::File {
            cross_reference,
            identifier: None,
            object_stream_depth: 0,
            plain: false,
            watch: None,
        }
    }

    /// The same origin, its reading's stops noted in `watch`.
    pub(crate) fn watched(self, watch: &'a Watch) -> Self {
        match self {
            Self::File {
                cross_reference,
                identifier,
                object_stream_depth,
                plain,
                ..
            } => Self::File {
                cross_reference,
                identifier,
                object_stream_depth,
                plain,
                watch: Some(watch),
            },
            other => other,
        }
    }

    /// The same origin, its strings left as they are: a signature's
    /// `/Contents` (section 7.6.2), which is never encrypted.
    pub(crate) fn plain(mut self) -> Self {
        if let Self::File { plain, .. } = &mut self {
            *plain = true;
        }
        self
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
        context.stopped(stop, self.identifier());
        Watch::note_in(self.watch());
    }

    /// The context of the document read from, if there is one: its
    /// budget, and where a refusal is kept.
    pub(crate) fn context(self) -> Option<&'a Context> {
        match self {
            Self::File {
                cross_reference, ..
            } => Some(cross_reference.context()),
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
    pub(crate) fn identifier(self) -> Option<ObjectIdentifier> {
        match self {
            Self::File { identifier, .. } => identifier,
            Self::Content { .. } | Self::Detached => None,
        }
    }

    /// The security handler a string or a stream read here is decrypted
    /// by, with the indirect object it is in: one of an object read from
    /// the file of an encrypted document itself, never one of an object
    /// stream's member, of the trailer or of bytes on their own.
    pub(crate) fn encrypted_object(self) -> Option<(&'a Security, ObjectIdentifier)> {
        match self {
            Self::File {
                cross_reference,
                identifier: Some(identifier),
                plain: false,
                ..
            } => Some((cross_reference.security()?, identifier)),
            Self::File { .. } | Self::Content { .. } | Self::Detached => None,
        }
    }

    /// Whether what the reading tolerates here is said: read from a file,
    /// whose diagnostics [`Self::record_at`] records.
    pub(crate) fn says(self) -> bool {
        matches!(self, Self::File { .. })
    }

    /// Whether `N G R` is a reference here, rather than three operands.
    pub(crate) fn has_references(self) -> bool {
        !matches!(self, Self::Content { .. })
    }

    /// How deep arrays and dictionaries may nest here: the document's
    /// limit, or the default one where there is no document.
    pub(crate) fn nesting(self) -> usize {
        match self {
            Self::File {
                cross_reference, ..
            } => cross_reference.context().limits().nesting(),
            Self::Content { context } => context.limits().nesting(),
            Self::Detached => Limits::DEFAULT.nesting(),
        }
    }

    /// `object` as a `T`, if it is one: a real taken as an integer, toward
    /// zero and within the integer's range, is said with the document read
    /// from (section 7.3.3 keeps the two kinds apart), as
    /// [`Code::IntegerFromReal`].
    pub(crate) fn cast<T: FromObject<'a>>(self, object: Object<'a>) -> Option<T> {
        let real = T::INTEGER && matches!(&object, Object::Number(number) if !number.is_integer());
        let value = T::from_object(object)?;
        if real && let Some(context) = self.context() {
            context.record(Diagnostic {
                code: Code::IntegerFromReal,
                offset: None,
                object: self.identifier(),
                glyph: None,
                glyphs: None,
                cause: None,
            });
        }
        Some(value)
    }

    /// `object`, its reference resolved as an indirect object, which may
    /// be a stream.
    pub(crate) fn resolve(self, object: MaybeReference<'a>) -> Option<Object<'a>> {
        self.resolve_with(object, Object::read_indirect)
    }

    /// `object`, its reference resolved as a direct object only: where a
    /// stream would read the very value being resolved again (a stream's
    /// `/Length`).
    pub(crate) fn resolve_direct(self, object: MaybeReference<'a>) -> Option<Object<'a>> {
        self.resolve_with(object, Object::read)
    }

    /// Records `code` with the document read from, if there is one, for
    /// the object being read, at `offset` of `data`: the offset is said in
    /// the file where `data` lies within the file's own bytes -- the file,
    /// or the bytes of a container read again, so that a value met once at
    /// the open and again in its container is said once -- and left out
    /// where it is an offset in a decoded object stream.
    pub(crate) fn record_at(self, code: Code, data: &[u8], offset: usize) {
        if let Self::File {
            cross_reference,
            identifier,
            ..
        } = self
        {
            let file = cross_reference.data();
            let start = data
                .as_ptr()
                .addr()
                .checked_sub(file.as_ptr().addr())
                .filter(|start| start.saturating_add(data.len()) <= file.len());
            cross_reference.context().record(Diagnostic {
                code,
                offset: start
                    .and_then(|start| start.checked_add(offset))
                    .and_then(|at| u64::try_from(at).ok()),
                object: identifier,
                glyph: None,
                glyphs: None,
                cause: None,
            });
        }
    }

    /// Records `code` with the document read from, if there is one, for
    /// the object being read, at no offset: what a value read later met --
    /// a text string's decode -- whose place in the file the value does
    /// not keep. A content stream's document says it too, of no object.
    pub(crate) fn record(self, code: Code) {
        if let Some(context) = self.context() {
            context.record(Diagnostic {
                code,
                offset: None,
                object: self.identifier(),
                glyph: None,
                glyphs: None,
                cause: None,
            });
        }
    }

    fn resolve_with(self, object: MaybeReference<'a>, read: ReadObject<'a>) -> Option<Object<'a>> {
        match (object, self) {
            (MaybeReference::Direct(object), _) => Some(object),
            (
                MaybeReference::Indirect(reference),
                Self::File {
                    cross_reference,
                    object_stream_depth,
                    watch,
                    ..
                },
            ) => cross_reference.load(reference, object_stream_depth, read, 0, watch),
            (MaybeReference::Indirect(_), Self::Content { .. } | Self::Detached) => None,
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
        assert!(origin.plain().encrypted_object().is_none());
        assert_eq!(origin.spend_walk(usize::MAX), Some(()));
        assert!(!watch.stopped());
    }
}
