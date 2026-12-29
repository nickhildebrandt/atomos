// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The house style of every figure: one style sheet, which the page that
//! shows figures takes into its own (the release document's one style
//! sheet, allowed by its digest; decision 0314 section 5).
//!
//! The figures carry semantic classes alone -- what an element is (`node`,
//! `cluster`, `edge`, `bus`), what a text is to it (`title`, `detail`,
//! `label`, `heading`, `code`) and what it means (the house classes,
//! [`Meaning`]) -- and no colour, font or size of their own. This sheet
//! gives each its look, from the variables of mdBook's stock themes that
//! the page defines (`--fg`, `--bg`, `--links`, `--blockquote-*-color`;
//! Q-503), as the manual's `theme/diagrams.css` does, so that a figure of
//! the document and one of the manual look like one family, light and
//! dark. Each text role's face and size are written from the very table
//! its texts are measured by ([`Style`]), and kerning, ligatures and
//! synthesised faces are off, so that a browser draws each text at the
//! width it was measured at.

use std::fmt::Write as _;

use atomos_font::Face;

use crate::drawing::Meaning;
use crate::text::{Role, Setting, Style};

/// The families a face is reached by, first the name the page's embedded
/// subset is declared under -- the licence reserves "Liberation" for the
/// unmodified fonts -- then the faces of the same widths a machine may
/// have.
#[must_use]
pub const fn families(face: Face) -> &'static str {
    match face {
        Face::SansRegular | Face::SansBold => {
            "\"atomos Document Sans\", \"Liberation Sans\", Arimo, Arial, sans-serif"
        }
        Face::MonoRegular => {
            "\"atomos Document Mono\", \"Liberation Mono\", Cousine, \"Courier New\", monospace"
        }
    }
}

/// The theme's colour a meaning's hue is taken from, as the manual's
/// `theme/diagrams.css` takes it: a step as a note, a check as a warning,
/// what succeeds as a tip, what is refused as a caution, an atomos
/// machine as important, the subject as a link, the rest neutral.
const fn hue(meaning: Meaning) -> &'static str {
    match meaning {
        Meaning::Step | Meaning::Planned => "var(--blockquote-note-color)",
        Meaning::Check => "var(--blockquote-warning-color)",
        Meaning::Good => "var(--blockquote-tip-color)",
        Meaning::Refused => "var(--blockquote-caution-color)",
        Meaning::Atomos => "var(--blockquote-important-color)",
        Meaning::External | Meaning::Store => "var(--diagram-neutral)",
        Meaning::Accent => "var(--links)",
    }
}

/// The style sheet of every figure.
#[must_use]
pub fn sheet() -> String {
    let mut sheet = String::from(
        "svg.diagram {\n\
        \x20 color: var(--fg);\n\
        \x20 --diagram-line: color-mix(in srgb, var(--fg) 72%, var(--bg));\n\
        \x20 --diagram-muted: color-mix(in srgb, var(--fg) 82%, var(--bg));\n\
        \x20 --diagram-neutral: color-mix(in srgb, var(--fg) 65%, var(--bg));\n\
        }\n",
    );
    let _ = write!(
        sheet,
        "svg.diagram text {{\n  fill: var(--fg);\n  font-family: {};\n  font-kerning: none;\n  \
         font-variant-ligatures: none;\n  font-synthesis: none;\n  letter-spacing: 0;\n  word-spacing: 0;\n}}\n",
        families(Face::SansRegular)
    );
    for role in Role::ALL {
        let prose = Style::new(role, Setting::Prose);
        let size = crate::geometry::Length::steps(role.size());
        let _ = writeln!(
            sheet,
            "svg.diagram text.{} {{ font-size: {size}px; font-weight: {}; }}",
            role.word(),
            prose.face().weight()
        );
    }
    let _ = writeln!(
        sheet,
        "svg.diagram text.code {{ font-family: {}; font-weight: {}; }}",
        families(Face::MonoRegular),
        Face::MonoRegular.weight()
    );
    sheet.push_str(
        "svg.diagram .node { --hue: var(--blockquote-note-color); --tint: 12%; }\n\
         svg.diagram .cluster { --hue: var(--diagram-neutral); --tint: 5%; }\n\
         svg.diagram .edge { --hue: var(--diagram-line); }\n\
         svg.diagram .bus, svg.diagram .tunnel { --hue: var(--fg); }\n",
    );
    for meaning in Meaning::ALL {
        let _ = writeln!(
            sheet,
            "svg.diagram .{} {{ --hue: {}; }}",
            meaning.word(),
            hue(meaning)
        );
    }
    sheet.push_str(
        "svg.diagram .node > rect, svg.diagram .cluster > rect {\n\
        \x20 stroke: var(--hue);\n\
        \x20 stroke-width: 1.2px;\n\
        \x20 fill: color-mix(in srgb, var(--hue) var(--tint), var(--bg));\n\
        }\n\
        svg.diagram .accent > rect { stroke-width: 2.2px; }\n\
        svg.diagram .edge > path, svg.diagram .bus > path { fill: none; stroke: var(--hue); stroke-width: 1.3px; }\n\
        svg.diagram .bus > path { stroke-width: 3.5px; }\n\
        svg.diagram .tunnel > path { fill: none; stroke: var(--hue); stroke-width: 2.5px; stroke-dasharray: 8 4; }\n\
        svg.diagram path.arrowhead { fill: var(--hue); stroke: none; }\n\
        svg.diagram path.jump { stroke: var(--bg); stroke-width: 7px; }\n\
        svg.diagram .planned > rect, svg.diagram .planned > path { stroke-dasharray: 5 3; }\n\
        svg.diagram .planned > path.arrowhead, svg.diagram .planned > path.jump { stroke-dasharray: none; }\n\
        svg.diagram .edge > text, svg.diagram .bus > text { fill: var(--diagram-muted); }\n\
        svg.diagram a:focus-visible > g > rect, svg.diagram a:hover > g > rect { stroke-width: 2.6px; }\n",
    );
    sheet
}

#[cfg(test)]
mod tests {
    use atomos_font::Face;

    use super::{families, sheet};
    use crate::drawing::Meaning;
    use crate::text::Role;

    /// Verifies: REQ-DIAGRAM-20. Technique: partition. Oracle: specification.
    #[test]
    fn the_sheet_sets_each_role_at_the_size_and_weight_it_is_measured_at() {
        let sheet = sheet();
        assert!(sheet.contains("svg.diagram text.title { font-size: 12px; font-weight: 700; }"));
        assert!(sheet.contains("svg.diagram text.detail { font-size: 11px; font-weight: 400; }"));
        assert!(sheet.contains("svg.diagram text.label { font-size: 11px; font-weight: 400; }"));
        assert!(sheet.contains("svg.diagram text.heading { font-size: 13px; font-weight: 700; }"));
        assert!(
            sheet.contains("font-kerning: none;")
                && sheet.contains("font-variant-ligatures: none;")
        );
        assert!(sheet.contains(families(Face::MonoRegular)));
        assert!(families(Face::SansBold).starts_with("\"atomos Document Sans\""));
        for role in Role::ALL {
            assert!(
                sheet.contains(&format!("text.{} {{", role.word())),
                "{role:?}"
            );
        }
        for meaning in Meaning::ALL {
            assert!(
                sheet.contains(&format!("svg.diagram .{} {{ --hue: var(--", meaning.word())),
                "{meaning:?}"
            );
        }
    }
}
