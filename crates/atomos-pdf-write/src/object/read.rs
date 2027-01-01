// SPDX-License-Identifier: Apache-2.0

//! The reader's objects taken whole: an indirect object of a document read
//! by `atomos-pdf-syntax`, its references left as references, made into
//! the writer's own [`Indirect`] -- how an object a session changes, an
//! object copied from another document, and what a fresh read of a saved
//! file holds come to be compared and written.
//!
//! The reader bounds what it reads by the document's budget and its
//! nesting limit, so the objects made here nest no deeper than the
//! reader's limits allow.

use atomos_pdf_syntax::cross_reference::CrossReference;
use atomos_pdf_syntax::object::{self as syntax, MaybeReference, ObjectIdentifier};

use super::{Dictionary, Indirect, Name, Object, Real, Reference, Stream, String};

atomos_error::error! {
    /// Why an object could not be taken from a document.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Unread {
        /// The document has no such object, or its reader could not read it
        /// (said among the document's diagnostics).
        #[error("object {0} could not be read")]
        Missing(Reference),
        /// The object refers to one by a generation outside 0 to 65535, which
        /// section 7.3.10 does not allow.
        #[error("object {0} refers to an object of a generation outside 0 to 65535")]
        Generation(Reference),
        /// The object holds a stream inside an array or a dictionary, which
        /// section 7.3.8 does not allow.
        #[error("object {0} holds a stream that is not an indirect object")]
        NestedStream(Reference),
    }
}

/// Object `reference` of the document `cross_reference` reads, taken
/// whole: a stream with its data as the file holds it, encoded.
///
/// # Errors
///
/// [`Unread`] as named.
pub fn read_indirect(
    cross_reference: &CrossReference,
    reference: Reference,
) -> Result<Indirect, Unread> {
    let identifier = ObjectIdentifier::new(reference.number, i32::from(reference.generation));
    let object = cross_reference
        .get::<syntax::Object<'_>>(identifier)
        .ok_or(Unread::Missing(reference))?;
    Ok(match object {
        syntax::Object::Stream(stream) => Indirect::Stream(Stream::new(
            dictionary(stream.dictionary(), reference)?,
            stream.raw_data(),
        )),
        other => Indirect::Object(read_object(other, reference)?),
    })
}

/// A direct object of the reader's taken whole, inside object `within`.
pub(super) fn read_object(object: syntax::Object<'_>, within: Reference) -> Result<Object, Unread> {
    Ok(match object {
        syntax::Object::Null(_) => Object::Null,
        syntax::Object::Boolean(value) => Object::Boolean(value),
        syntax::Object::Number(number) if number.is_integer() => Object::Integer(number.as_i64()),
        // A real the reader read is finite: its digits name a value.
        syntax::Object::Number(number) => {
            Real::new(number.as_f64()).map_or(Object::Null, Object::Real)
        }
        syntax::Object::String(string) => Object::String(String::new(string.as_bytes())),
        syntax::Object::Name(name) => Object::Name(Name::new(&name)),
        syntax::Object::Dictionary(value) => Object::Dictionary(dictionary(&value, within)?),
        syntax::Object::Array(array) => Object::Array(
            array
                .items()
                .map(|item| value(item, within))
                .collect::<Result<_, _>>()?,
        ),
        syntax::Object::Stream(_) => return Err(Unread::NestedStream(within)),
    })
}

/// A dictionary of the reader's that is no object's -- a trailer --
/// taken whole; what it holds is said as of object 0, which no file has.
pub(crate) fn read_dictionary(dictionary: &syntax::Dictionary<'_>) -> Result<Dictionary, Unread> {
    self::dictionary(dictionary, Reference::new(0))
}

/// A dictionary of the reader's taken whole.
fn dictionary(
    dictionary: &syntax::Dictionary<'_>,
    within: Reference,
) -> Result<Dictionary, Unread> {
    let mut taken = Dictionary::new();
    for (key, item) in dictionary.entries() {
        taken.set(Name::new(&key), value(item, within)?);
    }
    Ok(taken)
}

/// A value as the file writes it: its reference kept as one.
fn value(item: MaybeReference<'_>, within: Reference) -> Result<Object, Unread> {
    match item {
        MaybeReference::Indirect(identifier) => {
            let generation =
                u16::try_from(identifier.generation).map_err(|_| Unread::Generation(within))?;
            Ok(Object::Reference(Reference {
                number: identifier.number,
                generation,
            }))
        }
        MaybeReference::Direct(object) => read_object(object, within),
    }
}
