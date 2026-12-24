// SPDX-License-Identifier: Apache-2.0
//
// From wayland-scanner 0.31.11 (`src/common.rs`, its `ToTokens for Enum`)
// by Elinor Berger and the wayland-rs contributors, under the MIT licence,
// whose notice is in this crate's ATTRIBUTION.md; restructured for atomos.

//! An interface's enumerations as Rust types.
//!
//! An enumeration of values is a Rust `enum` whose discriminants are the
//! values, exhaustive: a value a newer version of the protocol adds is
//! a variant every `match` over it has to answer, the moment the code is
//! generated again -- where wayland-scanner marks the type
//! `#[non_exhaustive]`, and every `match` ends in an arm that answers
//! nothing in particular (CONTRIBUTING.md §5d rule 26). A value the code
//! does not know comes to it as `WEnum::Unknown`. An enumeration of flags
//! (`bitfield`) is a set of them: a type over the wire's `u32` with a
//! constant for each flag, written out here rather than by the `bitflags`
//! macro, whose expansion no reader of the generated file would see and
//! which prettyplease cannot lay out. Either converts from and to the
//! wire's `u32`.
//!
//! The version each value came in is data of the type, where
//! wayland-scanner keeps it in the documentation alone: an enumeration's
//! `since()` says a value's, a set's `available(version)` the flags a
//! version has, and either's `is_valid(value, version)` whether a number is
//! one the interface at that version defines -- libwayland's generated
//! `*_is_valid`. What a compositor tells a client of an older version, and
//! what it takes from one, is held to it without a table of its own.

use proc_macro2::{Ident, Span, TokenStream};
use quote::quote;

use crate::documentation::{documented, outer};
use crate::naming::{camel, ident, upper};
use crate::protocol::{Entry, Enumeration};

/// The code of each enumeration.
pub(crate) fn generated(enumerations: &[Enumeration]) -> TokenStream {
    enumerations.iter().map(enumeration).collect()
}

/// An entry's value as a literal written as the XML writes it, its digits
/// grouped as Clippy's `unreadable_literal` asks: in fours after `0x`, in
/// threes in decimal from five digits on.
pub(crate) fn literal(entry: &Entry) -> TokenStream {
    number(entry.value, entry.hexadecimal)
}

/// `value` as a literal, in hexadecimal or decimal, its digits grouped as
/// [`literal`]'s are.
fn number(value: u32, hexadecimal: bool) -> TokenStream {
    let (digits, group, prefix) = if hexadecimal {
        (format!("{value:x}"), 4, "0x")
    } else {
        (value.to_string(), 3, "")
    };
    let grouped = if hexadecimal || digits.len() > 4 {
        grouped_digits(&digits, group)
    } else {
        digits
    };
    // Digits, underscores between them and a radix's prefix: an integer
    // literal, which is all `LitInt::new` asks of its text.
    let literal = syn::LitInt::new(&format!("{prefix}{grouped}"), Span::call_site()).token();
    quote!(#literal)
}

/// `digits` with an underscore between each `group` of them, counted from
/// the last.
fn grouped_digits(digits: &str, group: usize) -> String {
    let mut grouped = String::with_capacity(digits.len() + digits.len() / group);
    for (at, digit) in digits.chars().enumerate() {
        if at > 0 && (digits.len() - at).is_multiple_of(group) {
            grouped.push('_');
        }
        grouped.push(digit);
    }
    grouped
}

/// The name of `entry` in its enumeration's type: its own in camel case,
/// after the enumeration's where it starts with a digit, which no
/// identifier may (`wl_output.transform`'s `90`, `Transform90`), or is a
/// keyword in camel case (`self`, `KindSelf`).
pub(crate) fn variant(enumeration: &Enumeration, entry: &Entry) -> proc_macro2::Ident {
    // camel writes a keyword after an underscore, and only a keyword.
    if entry.name.starts_with(|first: char| first.is_ascii_digit())
        || camel(&entry.name).starts_with('_')
    {
        ident(&camel(&format!("{}_{}", enumeration.name, entry.name)))
    } else {
        ident(&camel(&entry.name))
    }
}

/// The name of `entry`'s constant in its set of flags: its own in upper
/// case, after the enumeration's where it starts with a digit.
pub(crate) fn flag(enumeration: &Enumeration, entry: &Entry) -> proc_macro2::Ident {
    if entry.name.starts_with(|first: char| first.is_ascii_digit()) {
        ident(&upper(&format!("{}_{}", enumeration.name, entry.name)))
    } else {
        ident(&upper(&entry.name))
    }
}

fn enumeration(enumeration: &Enumeration) -> TokenStream {
    let mut documentation = documented(
        enumeration.description.as_ref(),
        None,
        &since_notes(enumeration.since, None),
    );
    if enumeration.description.is_none() {
        documentation.insert_str(0, &format!("The values of `{}`.\n\n", enumeration.name));
    }
    let documentation = outer(documentation.trim_end());
    let name = ident(&camel(&enumeration.name));
    if enumeration.bitfield {
        flags(enumeration, &documentation, &name)
    } else {
        let variants = enumeration.entries.iter().map(|entry| {
            let documentation = outer(&entry_documentation(entry));
            let variant = variant(enumeration, entry);
            let value = literal(entry);
            quote! {
                #documentation
                #variant = #value
            }
        });
        let every = enumeration.entries.iter().map(|entry| {
            let variant = variant(enumeration, entry);
            quote!(Self::#variant)
        });
        let count = proc_macro2::Literal::usize_unsuffixed(enumeration.entries.len());
        let since = since_arms(enumeration);
        let shared = if versions(enumeration).len() < enumeration.entries.len() {
            quote! {
                #[expect(
                    clippy::match_same_arms,
                    reason = "an arm a value, in the protocol's order; values of one version share their body"
                )]
            }
        } else {
            quote!()
        };
        quote! {
            #documentation
            #[repr(u32)]
            #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
            pub enum #name {
                #(#variants,)*
            }

            impl #name {
                /// Every value, in the protocol's order.
                pub const ALL: [Self; #count] = [#(#every),*];

                #shared
                /// The version of the interface the value came in.
                #[must_use]
                pub const fn since(self) -> u32 {
                    match self {
                        #since
                    }
                }

                /// Whether `value` is a value the interface defines at
                /// `version`: one of the enumeration's, which came in at that
                /// version or before.
                #[must_use]
                pub fn is_valid(value: u32, version: u32) -> bool {
                    Self::try_from(value).is_ok_and(|known| known.since() <= version)
                }
            }

            impl TryFrom<u32> for #name {
                type Error = ();

                fn try_from(value: u32) -> Result<Self, ()> {
                    Self::ALL
                        .into_iter()
                        .find(|candidate| u32::from(*candidate) == value)
                        .ok_or(())
                }
            }

            impl From<#name> for u32 {
                fn from(value: #name) -> u32 {
                    value as u32
                }
            }
        }
    }
}

/// A set of flags: the type, a constant for each flag, the set
/// operations, and the conversions from and to the wire's `u32`.
fn flags(enumeration: &Enumeration, documentation: &TokenStream, name: &Ident) -> TokenStream {
    let flags = enumeration.entries.iter().map(|entry| {
        let documentation = outer(&entry_documentation(entry));
        let flag = flag(enumeration, entry);
        let value = literal(entry);
        quote! {
            #documentation
            pub const #flag: Self = Self(#value);
        }
    });
    let every = number(
        enumeration
            .entries
            .iter()
            .fold(0, |all, entry| all | entry.value),
        enumeration.entries.iter().any(|entry| entry.hexadecimal),
    );
    let versions = flag_versions(enumeration);
    quote! {
        #documentation
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
        pub struct #name(u32);

        impl #name {
            #(#flags)*

            /// No flag.
            #[must_use]
            pub const fn empty() -> Self {
                Self(0)
            }

            /// Every flag the protocol defines.
            #[must_use]
            pub const fn all() -> Self {
                Self(#every)
            }

            #versions

            /// The flags' bits, as the wire carries them.
            #[must_use]
            pub const fn bits(self) -> u32 {
                self.0
            }

            /// The flags `bits` sets, where each is one the protocol
            /// defines.
            #[must_use]
            pub const fn from_bits(bits: u32) -> Option<Self> {
                if bits & !Self::all().0 == 0 {
                    Some(Self(bits))
                } else {
                    None
                }
            }

            /// The flags `bits` sets, every bit the protocol does not
            /// define dropped.
            #[must_use]
            pub const fn from_bits_truncate(bits: u32) -> Self {
                Self(bits & Self::all().0)
            }

            /// The bits as they are, a bit the protocol does not define
            /// kept: what a peer that breaks the protocol sends.
            #[must_use]
            pub const fn from_bits_retain(bits: u32) -> Self {
                Self(bits)
            }

            /// Whether no flag is set.
            #[must_use]
            pub const fn is_empty(self) -> bool {
                self.0 == 0
            }

            /// Whether every flag of `other` is set.
            #[must_use]
            pub const fn contains(self, other: Self) -> bool {
                self.0 & other.0 == other.0
            }

            /// Whether a flag of `other` is set.
            #[must_use]
            pub const fn intersects(self, other: Self) -> bool {
                self.0 & other.0 != 0
            }
        }

        impl BitOr for #name {
            type Output = Self;

            fn bitor(self, other: Self) -> Self {
                Self(self.0 | other.0)
            }
        }

        impl BitOrAssign for #name {
            fn bitor_assign(&mut self, other: Self) {
                self.0 |= other.0;
            }
        }

        impl BitAnd for #name {
            type Output = Self;

            fn bitand(self, other: Self) -> Self {
                Self(self.0 & other.0)
            }
        }

        impl TryFrom<u32> for #name {
            type Error = ();

            fn try_from(value: u32) -> Result<Self, ()> {
                Self::from_bits(value).ok_or(())
            }
        }

        impl From<#name> for u32 {
            fn from(value: #name) -> u32 {
                value.bits()
            }
        }
    }
}

/// The version of the interface `entry` came in: its own, but never
/// before its enumeration's -- `wl_data_device_manager.dnd_action` came in
/// at version 3, its entries with it, though none says a version of its
/// own.
fn came_in(enumeration: &Enumeration, entry: &Entry) -> u32 {
    entry.since.max(enumeration.since)
}

/// The versions the entries of `enumeration` came in, from the lowest: each
/// once, in order.
fn versions(enumeration: &Enumeration) -> Vec<u32> {
    let mut versions: Vec<u32> = enumeration
        .entries
        .iter()
        .map(|entry| came_in(enumeration, entry))
        .collect();
    versions.sort_unstable();
    versions.dedup();
    versions
}

/// The arms of an enumeration's `since`: one a value, in the protocol's
/// order -- arms of a version's values joined by `|` would make one
/// pattern as long as an enumeration, past what a reader of the generated
/// code bounds a run of tokens to (`wl_shm.format` has 130 values).
fn since_arms(enumeration: &Enumeration) -> TokenStream {
    enumeration
        .entries
        .iter()
        .map(|entry| {
            let variant = variant(enumeration, entry);
            let version = proc_macro2::Literal::u32_unsuffixed(came_in(enumeration, entry));
            quote!(Self::#variant => #version,)
        })
        .collect()
}

/// A set's functions of the versions: the flags a version has, and whether
/// a number is a set of them.
fn flag_versions(enumeration: &Enumeration) -> TokenStream {
    let available = available(enumeration);
    quote! {
        /// The flags the interface defines at `version`: each that came
        /// in at that version or before.
        #[must_use]
        pub const fn available(version: u32) -> Self {
            Self(#available)
        }

        /// Whether `value` is a set of flags the interface defines at
        /// `version`: no bit of a flag that came in later, or of none.
        #[must_use]
        pub const fn is_valid(value: u32, version: u32) -> bool {
            value & !Self::available(version).0 == 0
        }
    }
}

/// The body of a set's `available(version)`: the bits of every flag that
/// came in at the version or before, from the newest version down, and
/// none before the first.
fn available(enumeration: &Enumeration) -> TokenStream {
    let hexadecimal = enumeration.entries.iter().any(|entry| entry.hexadecimal);
    let mut body = quote!({ 0 });
    for version in versions(enumeration) {
        let bits = number(
            enumeration
                .entries
                .iter()
                .filter(|entry| came_in(enumeration, entry) <= version)
                .fold(0, |all, entry| all | entry.value),
            hexadecimal,
        );
        let at = proc_macro2::Literal::u32_unsuffixed(version);
        body = quote!(if version >= #at { #bits } else #body);
    }
    body
}

fn entry_documentation(entry: &Entry) -> String {
    let documentation = documented(
        entry.description.as_ref(),
        entry.summary.as_deref(),
        &since_notes(entry.since, entry.deprecated_since),
    );
    if entry.description.is_none() && entry.summary.is_none() {
        let named = format!("`{}`", entry.name);
        if documentation.is_empty() {
            named
        } else {
            format!("{named}\n\n{documentation}")
        }
    } else {
        documentation
    }
}

/// What the documentation says of the version something came in and the
/// one it is no longer to be used from.
pub(crate) fn since_notes(since: u32, deprecated_since: Option<u32>) -> Vec<String> {
    let mut notes = Vec::new();
    if since > 1 {
        notes.push(format!("Since version {since} of the interface."));
    }
    if let Some(deprecated) = deprecated_since {
        notes.push(format!(
            "Deprecated from version {deprecated} of the interface on."
        ));
    }
    notes
}
