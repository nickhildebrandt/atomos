// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `object::origin` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the nesting bound taken from the document's limits and
// the diagnostics recorded with the file's offsets are atomos's own, the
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

use crate::context::{Context, Limits};
use crate::diagnostic::{Code, Diagnostic};
use crate::object::{MaybeRef, Object, ObjectIdentifier};
use crate::xref::{ReadObject, XRef};

/// Where an object is read from.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Origin<'a> {
    /// A content stream, which holds no references.
    Content,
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
    },
}

impl<'a> Origin<'a> {
    /// The file `xref` describes, outside any indirect object.
    pub(crate) fn file(xref: &'a XRef) -> Self {
        Self::File {
            xref,
            id: None,
            object_stream_depth: 0,
        }
    }

    /// The context of the document read from, if there is one: its
    /// budget, and where a refusal is kept.
    pub(crate) fn context(self) -> Option<&'a Context> {
        match self {
            Self::File { xref, .. } => Some(xref.context()),
            Self::Content | Self::Detached => None,
        }
    }

    /// The indirect object being read, if any.
    pub(crate) fn id(self) -> Option<ObjectIdentifier> {
        match self {
            Self::File { id, .. } => id,
            Self::Content | Self::Detached => None,
        }
    }

    /// Whether `N G R` is a reference here, rather than three operands.
    pub(crate) fn has_refs(self) -> bool {
        !matches!(self, Self::Content)
    }

    /// How deep arrays and dictionaries may nest here: the document's
    /// limit, or the default one where there is no document.
    pub(crate) fn nesting(self) -> usize {
        match self {
            Self::File { xref, .. } => xref.context().limits().nesting,
            Self::Content | Self::Detached => Limits::DEFAULT.nesting,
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
                    ..
                },
            ) => xref.load(reference.into(), object_stream_depth, read, 0),
            (MaybeRef::Ref(_), Self::Content | Self::Detached) => None,
        }
    }
}
