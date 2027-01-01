// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! libadwaita's style classes as a type: a component takes a [`Variant`],
//! never a class's name as text, so that a variant no component knows
//! cannot be written (the rulebook's R4.5: one style among several is a
//! typed variant of this crate).

use crate::typography::TypeStyle;

/// A style variant of a component, by libadwaita's style class: the
/// classes the apps use. Success, warning and error are no variant: a
/// component that shows one names its [`Tone`](crate::Tone).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Variant {
    /// A control without a background until it is hovered (`.flat`).
    Flat,
    /// The action a view suggests, in the accent (`.suggested-action`).
    Suggested,
    /// An action that destroys, in the destructive colour
    /// (`.destructive-action`).
    Destructive,
    /// A round control (`.circular`).
    Circular,
    /// A control with its ends fully round (`.pill`).
    Pill,
    /// A surface raised as a card (`.card`).
    Card,
    /// A list drawn as a card with its rows parted (`.boxed-list`).
    BoxedList,
    /// A dark, translucent surface over content (`.osd`).
    Osd,
    /// An element dimmed (`.dimmed`; libadwaita 1.7's `.dim-label`).
    Dim,
    /// A list of a sidebar's places (`.navigation-sidebar`).
    NavigationSidebar,
    /// Text or an icon in the accent (`.accent`).
    Accent,
    /// A text style: a title, a heading, a caption, numeric figures
    /// (`.title-1`, `.heading`, `.caption`, `.numeric`).
    Type(TypeStyle),
}

impl Variant {
    /// libadwaita's name of its style class.
    #[must_use]
    pub const fn class(self) -> &'static str {
        match self {
            Self::Flat => "flat",
            Self::Suggested => "suggested-action",
            Self::Destructive => "destructive-action",
            Self::Circular => "circular",
            Self::Pill => "pill",
            Self::Card => "card",
            Self::BoxedList => "boxed-list",
            Self::Osd => "osd",
            Self::Dim => "dimmed",
            Self::NavigationSidebar => "navigation-sidebar",
            Self::Accent => "accent",
            Self::Type(style) => match style {
                TypeStyle::Title1 => "title-1",
                TypeStyle::Title2 => "title-2",
                TypeStyle::Title3 => "title-3",
                TypeStyle::Title4 => "title-4",
                TypeStyle::Heading => "heading",
                TypeStyle::CaptionHeading => "caption-heading",
                TypeStyle::Caption => "caption",
                TypeStyle::Body => "body",
                TypeStyle::Monospace => "monospace",
                TypeStyle::Numeric => "numeric",
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::Variant;
    use crate::TypeStyle;

    /// Verifies: M22.505, R10.2. Technique: exhaustive. Oracle: invariant (one
    /// class for each variant, no class twice).
    #[test]
    fn each_variant_is_one_class_of_its_own() {
        let mut variants = vec![
            Variant::Flat,
            Variant::Suggested,
            Variant::Destructive,
            Variant::Circular,
            Variant::Pill,
            Variant::Card,
            Variant::BoxedList,
            Variant::Osd,
            Variant::Dim,
            Variant::NavigationSidebar,
            Variant::Accent,
        ];
        variants.extend(
            [
                TypeStyle::Title1,
                TypeStyle::Title2,
                TypeStyle::Title3,
                TypeStyle::Title4,
                TypeStyle::Heading,
                TypeStyle::CaptionHeading,
                TypeStyle::Caption,
                TypeStyle::Body,
                TypeStyle::Monospace,
                TypeStyle::Numeric,
            ]
            .map(Variant::Type),
        );
        let classes: BTreeSet<&str> = variants.iter().map(|variant| variant.class()).collect();
        assert_eq!(classes.len(), variants.len());
        assert!(classes.contains("suggested-action") && classes.contains("title-1"));
    }
}
