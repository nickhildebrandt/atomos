// SPDX-License-Identifier: Apache-2.0
//
// From MiniJinja 2.24.0's `utils` by Armin Ronacher, under the Apache License
// 2.0 (ATTRIBUTION.md); changed for atomos: the bounds on text and lists, and
// the errors past them, are atomos's own.

//! What bounds what the engine makes: text at 16 MiB and a list at 100,000
//! items, the errors past them, and the ways to make text and lists that stop
//! there -- where a string doubled or a list grown in a loop would otherwise
//! run on until memory does
//! ([decision 0030](../../../docs/decisions/0030-the-template-engine-is-ours.md)).

use std::borrow::Cow;
use std::fmt;

use crate::error::{Error, ErrorKind};
use crate::value::{Value, ValueRepr};

/// A size hint taken only as far as 1,024: an iterator's hint is what it
/// says of itself, and room reserved for it is reserved before an item is
/// paid for.
#[inline]
pub(crate) fn untrusted_size_hint(value: usize) -> usize {
    value.min(1024)
}

/// The longest text the engine makes: as long as the longest template it
/// compiles and the longest file atomos writes, and far past what either
/// comes near. A value's text, a string an operator or a filter makes, and
/// what a render or a `{% set %}` block writes stop here with an error, where
/// they would otherwise run on until memory does.
pub(crate) const MAX_TEXT: usize = 16 << 20;

/// The most items a list the engine makes holds: Jinja2's own bound on
/// `range` in its sandbox, and far past any list a configuration holds. A
/// list doubled in a loop stops here rather than at the end of memory.
pub(crate) const MAX_ITEMS: usize = 100_000;

/// The error for text past [`MAX_TEXT`].
pub(crate) fn too_long() -> Error {
    Error::new(
        ErrorKind::InvalidOperation,
        format!(
            "the text is longer than {}, which no template comes near",
            atomos_quantity_notation::Memory(u64::try_from(MAX_TEXT).unwrap_or(u64::MAX))
                .written(&atomos_quantity_notation::Notation::ENGLISH)
        ),
    )
}

/// The error for a list past [`MAX_ITEMS`].
pub(crate) fn too_many() -> Error {
    Error::new(
        ErrorKind::InvalidOperation,
        format!("a list of more than {MAX_ITEMS} items, which no template comes near"),
    )
}

/// Adds `piece` to text the engine is making, refused past [`MAX_TEXT`].
pub(crate) fn push_bounded(text: &mut String, piece: &str) -> Result<(), Error> {
    if text.len() + piece.len() > MAX_TEXT {
        return Err(too_long());
    }
    text.push_str(piece);
    Ok(())
}

/// Text written up to [`MAX_TEXT`], and refused past it.
#[derive(Default)]
struct Bounded {
    text: String,
    too_long: bool,
}

impl fmt::Write for Bounded {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if self.text.len() + s.len() > MAX_TEXT {
            self.too_long = true;
            return Err(fmt::Error);
        }
        self.text.push_str(s);
        Ok(())
    }
}

/// A value's text, as `{{ }}` prints it unescaped: text as it is, anything
/// else written out -- and refused past [`MAX_TEXT`], which a list that holds
/// one list many times over passes long before memory runs out.
pub(crate) fn text_of(value: &Value) -> Result<Cow<'_, str>, Error> {
    match value.0 {
        ValueRepr::String(ref text, _) => return Ok(Cow::Borrowed(text)),
        ValueRepr::SmallStr(ref text) => return Ok(Cow::Borrowed(text.as_str())),
        // An integer is short, and written fastest by its own conversion.
        ValueRepr::I64(number) => return Ok(Cow::Owned(number.to_string())),
        ValueRepr::U64(number) => return Ok(Cow::Owned(number.to_string())),
        _ => {}
    }
    let mut out = Bounded::default();
    match fmt::write(&mut out, format_args!("{value}")) {
        Ok(()) => Ok(Cow::Owned(out.text)),
        Err(_) if out.too_long => Err(too_long()),
        Err(error) => Err(Error::from(error)),
    }
}

/// The items of an iteration, collected into a list of at most
/// [`MAX_ITEMS`].
pub(crate) fn collect_bounded(iter: impl Iterator<Item = Value>) -> Result<Vec<Value>, Error> {
    let mut items = Vec::with_capacity(iter.size_hint().0.min(MAX_ITEMS));
    for item in iter {
        if items.len() == MAX_ITEMS {
            return Err(too_many());
        }
        items.push(item);
    }
    Ok(items)
}

#[cfg(test)]
mod tests {
    use std::fmt;
    use std::sync::Arc;

    use super::text_of;
    use crate::error::ErrorKind;
    use crate::value::{Object, Value};

    /// An object that cannot be written: what a caller's object answers when
    /// its own formatting fails.
    #[derive(Debug)]
    struct Unwritable;

    impl Object for Unwritable {
        fn render(self: &Arc<Self>, _: &mut fmt::Formatter<'_>) -> fmt::Result {
            Err(fmt::Error)
        }
    }

    #[test]
    fn a_value_that_fails_to_write_itself_is_a_write_failure_and_not_too_long() {
        let error = text_of(&Value::from_object(Unwritable)).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::WriteFailure);
    }
}
