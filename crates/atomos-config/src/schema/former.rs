// SPDX-License-Identifier: Apache-2.0

//! Former spellings (Q-331): a field rebuilt for rules that hold together is
//! read once more in the spelling it had, as what that meant -- translated as
//! the file is read, said at every `validate` and build as the warning
//! `former-spelling`, and refused beside its successor, naming both lines.
//! Every translation is a row of the rulebook's
//! [former spellings](../../../../docs/schema/rules.md#former-spellings).
//!
//! One reader does it for every field, `read_as_successor`: a block's
//! entry hands it its former field, taken out, and the place its successor
//! is held, and nothing is translated anywhere else.

use serde_saphyr::Spanned;

use super::at;
use crate::error::{Anchor, Contradiction, Error, Location};

/// A former spelling a file was read with, translated (Q-331): said at every
/// `validate` and build as the warning `former-spelling`, so that the file
/// is written anew in the spelling it is read as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Translated {
    /// The field as written: `networks.public`.
    pub field: &'static str,
    /// The line it was written on.
    pub line: u64,
    /// What was written: `public: true`.
    pub written: String,
    /// What it is read as: `internet: exposed`.
    pub read_as: String,
}

/// A value as a file writes it, for a message that quotes it: `true`,
/// `exposed`, `/srv`.
pub(crate) trait Said {
    /// The value, as a file writes it.
    fn said(&self) -> String;
}

impl Said for bool {
    fn said(&self) -> String {
        self.to_string()
    }
}

impl Said for String {
    /// As written, and quoted where YAML would read it as a number: a mode,
    /// `"0644"`, is text only in quotes.
    fn said(&self) -> String {
        if self.parse::<f64>().is_ok() {
            format!("{self:?}")
        } else {
            self.clone()
        }
    }
}

/// A block, or an entry of one, a file may write in a former spelling.
pub(crate) trait Spelled {
    /// Read each former spelling it writes as its successor, through
    /// [`read_as_successor`], and keep the translations in `translated`.
    ///
    /// # Errors
    ///
    /// As [`read_as_successor`] and [`required`].
    fn read_former_spellings(
        &mut self,
        path: &str,
        translated: &mut Vec<Translated>,
    ) -> Result<(), Error>;
}

/// Where a field's successor is held as the file is read: a field that may
/// be left out, or one that is required, whose default -- at line 0, as
/// every default is -- says that the file did not write it.
pub(crate) trait Successor<U> {
    /// The successor, where the file wrote it.
    fn written(&self) -> Option<&Spanned<U>>;
    /// Hold `value`, read from the former spelling.
    fn hold(&mut self, value: Spanned<U>);
}

impl<U> Successor<U> for Option<Spanned<U>> {
    fn written(&self) -> Option<&Spanned<U>> {
        self.as_ref()
    }

    fn hold(&mut self, value: Spanned<U>) {
        *self = Some(value);
    }
}

impl<U> Successor<U> for Spanned<U> {
    fn written(&self) -> Option<&Spanned<U>> {
        (self.defined.line() != 0).then_some(self)
    }

    fn hold(&mut self, value: Spanned<U>) {
        *self = value;
    }
}

/// What a required field holds before the file is read into it: nothing, at
/// line 0, which is how a field the file did not write is told apart --
/// [`required`] refuses it where its former spelling did not stand for it.
pub(crate) fn unwritten() -> Spanned<String> {
    Spanned::new(
        String::new(),
        serde_saphyr::Location::UNKNOWN,
        serde_saphyr::Location::UNKNOWN,
    )
}

/// The key a field is written with: the last part of its path.
fn key(field: &str) -> &str {
    field.rsplit('.').next().unwrap_or(field)
}

/// Read a former spelling as its successor (Q-331): `former`, the field as it
/// was spelt and taken out of the entry, is read as `translate` makes it, at
/// the line it was written on, and the translation kept in `translated`.
///
/// `former` and `successor` are the fields' paths with what each holds:
/// `("networks.public", public.take())`, `("networks.internet", &mut
/// internet)`.
///
/// # Errors
///
/// [`Error::Contradiction`] where the successor is written too, naming
/// both lines.
pub(crate) fn read_as_successor<T: Said, U: Said>(
    path: &str,
    (former_field, former): (&'static str, Option<Spanned<T>>),
    (field, successor): (&'static str, &mut impl Successor<U>),
    translate: impl FnOnce(&T) -> U,
    translated: &mut Vec<Translated>,
) -> Result<(), Error> {
    let Some(old) = former else {
        return Ok(());
    };
    let (old_key, new_key) = (key(former_field), key(field));
    let read = translate(&old.value);
    let written = format!("{old_key}: {}", old.value.said());
    let read_as = format!("{new_key}: {}", read.said());
    if let Some(new) = successor.written() {
        return Err(twice(
            path,
            (former_field, at(&old), &written),
            (field, at(new), &format!("{new_key}: {}", new.value.said())),
            &read_as,
        ));
    }
    translated.push(Translated {
        field: former_field,
        line: old.defined.line(),
        written,
        read_as,
    });
    successor.hold(Spanned::new(read, old.referenced, old.defined));
    Ok(())
}

/// Read a block written in a former spelling as its successor (Q-337): as
/// [`read_as_successor`] does a value, for a block -- which carries no line
/// of its own, so `anchor` says the line it is at: its first field's.
///
/// # Errors
///
/// [`Error::Contradiction`] where the successor is written too, naming
/// both blocks' lines.
pub(crate) fn read_block_as_successor<T: Said>(
    path: &str,
    (former_field, former): (&'static str, Option<T>),
    (field, successor): (&'static str, &mut Option<T>),
    anchor: impl Fn(&T) -> Location,
    translated: &mut Vec<Translated>,
) -> Result<(), Error> {
    let Some(old) = former else {
        return Ok(());
    };
    let (old_key, new_key) = (key(former_field), key(field));
    let written = format!("{old_key}: {}", old.said());
    let read_as = format!("{new_key}: {}", old.said());
    if let Some(new) = successor.as_ref() {
        return Err(twice(
            path,
            (former_field, anchor(&old), &written),
            (field, anchor(new), &format!("{new_key}: {}", new.said())),
            &read_as,
        ));
    }
    translated.push(Translated {
        field: former_field,
        line: anchor(&old).line,
        written,
        read_as,
    });
    *successor = Some(old);
    Ok(())
}

/// A field said twice, once in its former spelling: refused, naming both
/// lines, keeping the successor.
fn twice(
    path: &str,
    (former_field, old_at, written): (&'static str, Location, &str),
    (field, new_at, new_said): (&'static str, Location, &str),
    read_as: &str,
) -> Error {
    let (old_key, new_key) = (key(former_field), key(field));
    Contradiction {
        path: path.to_owned(),
        problem: format!("`{new_key}` said twice: once more in its former spelling `{old_key}`"),
        primary: Anchor {
            location: old_at,
            field: former_field.to_owned(),
            note: format!("{written}, the former spelling"),
        },
        related: vec![Anchor {
            location: new_at,
            field: field.to_owned(),
            note: new_said.to_owned(),
        }],
        remedy: format!(
            "keep `{new_key}` and take `{old_key}` out: `{written}` is read as `{read_as}`"
        ),
    }
    .at()
}

/// A required field, written or read from its former spelling: refused where
/// the entry says neither, at `near`, a line of the entry that is written.
///
/// # Errors
///
/// [`Error::Invalid`] at `near`.
pub(crate) fn required<U>(
    path: &str,
    field: &'static str,
    successor: &Spanned<U>,
    (near, expected): (Location, &str),
) -> Result<(), Error> {
    if successor.written().is_some() {
        return Ok(());
    }
    let new_key = key(field);
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: near,
        field: field.to_owned(),
        problem: format!("an entry without its `{new_key}`"),
        expected: format!("`{new_key}`: {expected}"),
        found: "nothing".to_owned(),
        remedy: format!("write `{new_key}`: an entry without it says nothing of what it is"),
    }
    .at())
}

#[cfg(test)]
mod tests {
    use super::{Successor, key, unwritten};

    #[test]
    fn a_field_s_key_is_the_last_part_of_its_path() {
        assert_eq!(key("storage.pools.subvolumes.mount"), "mount");
        assert_eq!(key("every"), "every");
    }

    #[test]
    fn a_required_field_s_default_is_not_written_and_what_it_is_handed_is() {
        let mut held = unwritten();
        assert!(held.written().is_none(), "line 0 is nobody's");
        held.hold(serde_saphyr::from_str("x").expect("a value with its line"));
        assert_eq!(held.written().map(|said| said.value.as_str()), Some("x"));
    }
}
