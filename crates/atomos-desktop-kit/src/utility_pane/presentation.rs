// SPDX-License-Identifier: Apache-2.0

//! Where a utility pane is shown at each of the kit's widths (the desktop's
//! rulebook, R23.7).

use atomos_layout::Breakpoint;

/// Where a [`UtilityPane`](super::UtilityPane) shows its pane, chosen by
/// the room it is given: the desktop's breakpoint
/// ([`atomos_layout::Breakpoint`]) the pane applies there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, glib::Enum)]
#[enum_type(name = "AtomosKitUtilityPanePresentation")]
pub enum Presentation {
    /// Beside the content, which gives it room: wider than the two-column
    /// width. Whether it is open there is the person's lasting choice.
    #[default]
    #[enum_value(name = "beside", nick = "beside")]
    Beside,
    /// Over the content at its side, below the two-column width, where
    /// the pane and the content no longer stand side by side (R23.7's
    /// two-column width: two columns reflow into one).
    #[enum_value(name = "overlay", nick = "overlay")]
    Overlay,
    /// A bottom sheet over the content, from the narrow width down, where
    /// a window shows one pane (R23.7's narrow width).
    #[enum_value(name = "sheet", nick = "sheet")]
    Sheet,
}

impl Presentation {
    /// The presentation at the breakpoint whose condition is `condition`,
    /// as `adw::BreakpointCondition` writes it, or with no breakpoint
    /// applied (`None`): beside above the two-column width, over the
    /// content below it, a sheet from the narrow width down. A condition
    /// that is none of the desktop's widths, which `layout::conditions`
    /// keeps out of every interface definition, moves nothing: beside.
    #[must_use]
    pub fn at(condition: Option<&str>) -> Self {
        let applied = condition.and_then(|condition| {
            Breakpoint::ALL
                .into_iter()
                .find(|breakpoint| breakpoint.to_string() == condition)
        });
        match applied {
            Some(Breakpoint::TwoColumn) => Self::Overlay,
            Some(Breakpoint::Narrow | Breakpoint::Compact) => Self::Sheet,
            None => Self::Beside,
        }
    }

    /// Whether the pane is over the content, where it shows only until it
    /// has been used, and a window shows one at a time.
    #[must_use]
    pub const fn over_content(self) -> bool {
        !matches!(self, Self::Beside)
    }
}

#[cfg(test)]
mod tests {
    use atomos_layout::Breakpoint;
    use glib::prelude::*;

    use super::Presentation;

    /// The condition of `breakpoint` as libadwaita's templates write it.
    fn written(breakpoint: Breakpoint) -> String {
        breakpoint.to_string()
    }

    /// Verifies: R23.7. (a utility pane becomes a bottom sheet at the narrow
    /// width, and content in two columns reflows into one at the
    /// two-column width). Technique: equivalence partitioning over the
    /// breakpoints a window can apply, none included. Oracle: R23.7's
    /// table of widths.
    #[test]
    fn each_width_of_the_kit_has_its_presentation() {
        assert_eq!(Presentation::at(None), Presentation::Beside);
        assert_eq!(
            Presentation::at(Some(&written(Breakpoint::TwoColumn))),
            Presentation::Overlay
        );
        assert_eq!(
            Presentation::at(Some(&written(Breakpoint::Narrow))),
            Presentation::Sheet
        );
        assert_eq!(
            Presentation::at(Some(&written(Breakpoint::Compact))),
            Presentation::Sheet
        );
    }

    /// Verifies: R23.7. (a window rearranges only at the kit's widths).
    /// Technique: equivalence partitioning, the class of conditions
    /// outside the kit's. Oracle: R23.7 -- such a condition is no width
    /// of the rulebook, so it moves no pane.
    #[test]
    fn a_condition_outside_the_kit_s_widths_moves_no_pane() {
        for condition in [
            "max-width: 699px",
            "max-width: 500sp",
            "min-width: 600sp",
            "",
        ] {
            assert_eq!(
                Presentation::at(Some(condition)),
                Presentation::Beside,
                "{condition:?}"
            );
        }
    }

    /// Verifies: R23.7. (a pane over the content shows until used).
    /// Technique: equivalence partitioning over the presentations.
    /// Oracle: the definition -- only beside stands apart from the
    /// content.
    #[test]
    fn only_a_pane_beside_the_content_is_not_over_it() {
        assert!(!Presentation::Beside.over_content());
        assert!(Presentation::Overlay.over_content());
        assert!(Presentation::Sheet.over_content());
    }

    /// Verifies: the presentation is a GObject enumeration a template and
    /// a binding can name. Technique: specification check. Oracle: the
    /// nicks this module declares, in order.
    #[test]
    fn the_presentations_carry_their_nicks() {
        let class = glib::EnumClass::new::<Presentation>();
        let nicks: Vec<(i32, &str)> = class
            .values()
            .iter()
            .map(|value| (value.value(), value.nick()))
            .collect();
        assert_eq!(nicks, [(0, "beside"), (1, "overlay"), (2, "sheet")]);
        assert_eq!(Presentation::default(), Presentation::Beside);
        assert_eq!(
            Presentation::static_type().name(),
            "AtomosKitUtilityPanePresentation"
        );
    }
}
