// SPDX-License-Identifier: Apache-2.0

//! `termed_record!`: a record's [`Termed`](crate::term::Termed), its
//! kind's word and its fields in order, for the parameters of the resource
//! kinds and of the effects alike.

/// A record whose term is its kind's word and its fields in order.
macro_rules! termed_record {
    ($type:ty, $word:literal, $what:literal, $($field:ident),+) => {
        impl $crate::term::Termed for $type {
            fn term(&self) -> $crate::term::Term {
                $crate::term::Term::list(
                    $word,
                    vec![$($crate::term::Termed::term(&self.$field)),+],
                )
            }

            fn from_term(term: &$crate::term::Term) -> Result<Self, atomos_objects::Invalid> {
                let mut fields = $crate::term::Fields::of(term, $word, $what)?;
                let value = Self {
                    $($field: fields.next()?),+
                };
                fields.end()?;
                Ok(value)
            }
        }
    };
}

pub(crate) use termed_record;
