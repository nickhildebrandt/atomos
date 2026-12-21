// SPDX-License-Identifier: Apache-2.0
//
// From wayland-scanner 0.31.11 (`src/util.rs`) by Elinor Berger and the
// wayland-rs contributors, under the MIT licence, whose notice is in this
// crate's ATTRIBUTION.md; restructured for atomos.

//! What a protocol's name becomes in Rust.
//!
//! An interface is a module of its own name (`wl_surface`) holding a type
//! of its name in camel case (`WlSurface`); a message is a variant in camel
//! case and, for what is sent, a method of its own name; an argument a
//! field of its own name. A snake-case name that is a Rust keyword --
//! `move`, a request of `xdg_toplevel` -- is written with an underscore
//! after it, as Rust's own API guidelines write one (`move_`); one before
//! it would mark a binding unused, which Clippy refuses to see used. An
//! enumeration's entry that starts with a digit -- `wl_output.transform`'s
//! `90` -- or is a keyword in camel case (`Self`) is named after its
//! enumeration ([`crate::enumerations::variant`]).

use proc_macro2::{Ident, Span};

/// Whether `word` is one of Rust's keywords as of the 2024 edition:
/// whatever syn does not take as an identifier -- the strict, reserved and
/// item-naming weak keywords -- and `gen`, which the 2024 edition reserves.
#[must_use]
pub(crate) fn is_keyword(word: &str) -> bool {
    word == "gen" || syn::parse_str::<Ident>(word).is_err()
}

/// `name` in camel case: each part between underscores with its first
/// letter in upper case, the parts joined; after an underscore where it
/// would be a keyword (`Self`), which no interface or message of a
/// protocol is named. An entry's name is
/// [`crate::enumerations::variant`]'s.
#[must_use]
pub(crate) fn camel(name: &str) -> String {
    let joined: String = name
        .split('_')
        .flat_map(|part| {
            let mut characters = part.chars();
            characters
                .next()
                .map(|first| first.to_ascii_uppercase())
                .into_iter()
                .chain(characters)
        })
        .collect();
    if is_keyword(&joined) {
        format!("_{joined}")
    } else {
        joined
    }
}

/// `name` as a snake-case identifier: as it is, with an underscore after
/// it where it is a keyword.
#[must_use]
pub(crate) fn snake(name: &str) -> String {
    if is_keyword(name) {
        format!("{name}_")
    } else {
        name.to_owned()
    }
}

/// `name` in upper case, for a constant.
#[must_use]
pub(crate) fn upper(name: &str) -> String {
    name.to_ascii_uppercase()
}

/// An identifier of `text`, which the reader made sure is one.
pub(crate) fn ident(text: &str) -> Ident {
    Ident::new(text, Span::call_site())
}

#[cfg(test)]
mod tests {
    use super::{camel, is_keyword, snake, upper};

    #[test]
    fn camel_case_joins_the_parts_each_capitalised() {
        assert_eq!(camel("wl_surface"), "WlSurface");
        assert_eq!(camel("xdg_toplevel"), "XdgToplevel");
        assert_eq!(camel("argb8888"), "Argb8888");
        assert_eq!(camel("constrained_left"), "ConstrainedLeft");
    }

    #[test]
    fn digits_after_an_underscore_join_the_part_before() {
        assert_eq!(camel("flipped_90"), "Flipped90");
        assert_eq!(camel("transform_90"), "Transform90");
    }

    #[test]
    fn a_keyword_is_written_after_an_underscore() {
        assert!(is_keyword("move"));
        assert!(is_keyword("gen"), "reserved in the 2024 edition");
        assert!(!is_keyword("attach"));
        assert_eq!(snake("move"), "move_");
        assert_eq!(snake("attach"), "attach");
        assert_eq!(camel("self"), "_Self", "Self is a keyword in camel case");
    }

    #[test]
    fn a_constant_is_in_upper_case() {
        assert_eq!(upper("wl_surface"), "WL_SURFACE");
    }

    #[test]
    fn underscores_in_a_row_leave_no_empty_part() {
        assert_eq!(camel("a__b"), "AB");
        assert_eq!(camel("_a"), "A");
    }
}
