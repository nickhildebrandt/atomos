// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The faces the substitutes are drawn from on the desktop image: for every
//! script the engine draws and every letterform a document's descriptor
//! asks for, the family the machine's fonts answer with (decision 0254
//! section 5, Q10).
//!
//! The Noto faces among them are the fonts library's of `atomos-modules`,
//! from their projects' releases -- the image's one source of Noto (the
//! coordinator's ruling of 2026-12-27; D-20261226-2153) --, Cantarell and
//! `DejaVu` the faces of the desktop's own Debian packages. Every family is
//! what [`SystemFonts::find`](super::SystemFonts::find) chose for the
//! request among exactly those faces, measured on 2026-12-27: `DejaVu`
//! Serif draws a Latin, Greek or Cyrillic serif, `DejaVu` Sans Mono their
//! monospace, and Hebrew sans; Noto's serif faces of Hebrew, Devanagari,
//! Thai and the Han script draw their serifs, as Debian's Noto drew them
//! before; Arabic has no face of Noto's the index counts as serifed, and
//! takes its sans for both. `atomos-modules`' fonts library holds that
//! every family named here is laid, and the desktop's claim
//! `desktop:fonts/scripts` that the booted image's index chooses each.

use super::{Request, Script};

/// The letterforms a document's font descriptor asks of a substitute: its
/// `Serif` flag and its `FixedPitch` flag, upright and regular.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Letterforms {
    /// Neither flag: a sans face.
    Sans,
    /// `Serif`: a face with serifs.
    Serif,
    /// `FixedPitch`: a face whose every glyph advances alike.
    Monospace,
}

impl Letterforms {
    /// Every letterform, in their order.
    pub const ALL: [Self; 3] = [Self::Sans, Self::Serif, Self::Monospace];

    /// The request a document whose font names nothing the machine has
    /// makes for `script` in these letterforms, upright and regular.
    #[must_use]
    pub fn request(self, script: Script) -> Request {
        Request {
            script,
            serif: self == Self::Serif,
            monospace: self == Self::Monospace,
            weight: 400,
            italic: false,
            names: Vec::new(),
        }
    }
}

/// One substitute of the desktop image: the family that draws `script` in
/// `letterforms`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Drawn {
    /// The script of the document's text.
    pub script: Script,
    /// The letterforms its font asks for.
    pub letterforms: Letterforms,
    /// The family of the face that draws it, as its `name` table says it.
    pub family: &'static str,
}

/// A substitute of [`DRAWN`].
const fn drawn(script: Script, letterforms: Letterforms, family: &'static str) -> Drawn {
    Drawn {
        script,
        letterforms,
        family,
    }
}

/// Every substitute of the desktop image, a script's three letterforms
/// together, in [`Script::ALL`]'s order.
pub const DRAWN: [Drawn; 33] = {
    use self::Letterforms::{Monospace, Sans, Serif};
    use super::Script::{
        Arabic, ChineseSimplified, ChineseTraditional, Cyrillic, Devanagari, Greek, Hebrew,
        Japanese, Korean, Latin, Thai,
    };
    [
        drawn(Latin, Sans, "Cantarell"),
        drawn(Latin, Serif, "DejaVu Serif"),
        drawn(Latin, Monospace, "DejaVu Sans Mono"),
        drawn(Greek, Sans, "Cantarell"),
        drawn(Greek, Serif, "DejaVu Serif"),
        drawn(Greek, Monospace, "DejaVu Sans Mono"),
        drawn(Cyrillic, Sans, "Cantarell"),
        drawn(Cyrillic, Serif, "DejaVu Serif"),
        drawn(Cyrillic, Monospace, "DejaVu Sans Mono"),
        drawn(Hebrew, Sans, "DejaVu Sans"),
        drawn(Hebrew, Serif, "Noto Serif Hebrew"),
        drawn(Hebrew, Monospace, "DejaVu Sans"),
        drawn(Arabic, Sans, "Noto Sans Arabic"),
        drawn(Arabic, Serif, "Noto Sans Arabic"),
        drawn(Arabic, Monospace, "DejaVu Sans Mono"),
        drawn(Devanagari, Sans, "Noto Sans Devanagari"),
        drawn(Devanagari, Serif, "Noto Serif Devanagari"),
        drawn(Devanagari, Monospace, "Noto Sans Devanagari"),
        drawn(Thai, Sans, "Noto Sans Thai"),
        drawn(Thai, Serif, "Noto Serif Thai"),
        drawn(Thai, Monospace, "Noto Sans Thai"),
        drawn(Japanese, Sans, "Noto Sans CJK JP"),
        drawn(Japanese, Serif, "Noto Serif CJK JP"),
        drawn(Japanese, Monospace, "Noto Sans CJK JP"),
        drawn(ChineseSimplified, Sans, "Noto Sans CJK SC"),
        drawn(ChineseSimplified, Serif, "Noto Serif CJK SC"),
        drawn(ChineseSimplified, Monospace, "Noto Sans CJK SC"),
        drawn(ChineseTraditional, Sans, "Noto Sans CJK TC"),
        drawn(ChineseTraditional, Serif, "Noto Serif CJK TC"),
        drawn(ChineseTraditional, Monospace, "Noto Sans CJK TC"),
        drawn(Korean, Sans, "Noto Sans CJK KR"),
        drawn(Korean, Serif, "Noto Serif CJK KR"),
        drawn(Korean, Monospace, "Noto Sans CJK KR"),
    ]
};

#[cfg(test)]
mod tests {
    use super::{DRAWN, Drawn, Letterforms, drawn};
    use crate::substitute::Script;

    /// Verifies: REQ-PDF-42. Technique: example. Oracle: specification
    /// (decision 0254 section 5) -- a row of the table is the script, the
    /// letterforms and the family it is written with, each where it says.
    #[test]
    fn a_row_holds_its_script_its_letterforms_and_its_family() {
        assert_eq!(
            drawn(Script::Thai, Letterforms::Serif, "Noto Serif Thai"),
            Drawn {
                script: Script::Thai,
                letterforms: Letterforms::Serif,
                family: "Noto Serif Thai",
            }
        );
        assert!(DRAWN.contains(&drawn(Script::Latin, Letterforms::Sans, "Cantarell")));
    }

    /// Verifies: REQ-PDF-42. Technique: exhaustive. Oracle: specification
    /// (decision 0254 section 5: every script the engine draws has a face,
    /// in every letterform a descriptor asks for).
    #[test]
    fn every_script_has_one_face_for_each_letterform_in_their_order() {
        let mut expected = Vec::new();
        for script in Script::ALL {
            for letterforms in Letterforms::ALL {
                expected.push((script, letterforms));
            }
        }
        let named: Vec<_> = DRAWN
            .iter()
            .map(|drawn| (drawn.script, drawn.letterforms))
            .collect();
        assert_eq!(named, expected);
        assert!(DRAWN.iter().all(|drawn| !drawn.family.is_empty()));
    }

    /// Verifies: REQ-PDF-42. Technique: decision-table. Oracle:
    /// specification (a descriptor's `Serif` and `FixedPitch` flags are the
    /// request's; a substitute is asked upright and regular).
    #[test]
    fn a_letterform_asks_its_flags_upright_and_regular() {
        let serif = Letterforms::Serif.request(Script::Thai);
        assert!(serif.serif && !serif.monospace);
        assert_eq!((serif.weight, serif.italic), (400, false));
        assert_eq!(serif.names, Vec::<String>::new());
        let monospace = Letterforms::Monospace.request(Script::Latin);
        assert!(monospace.monospace && !monospace.serif);
        let sans = Letterforms::Sans.request(Script::Korean);
        assert!(!sans.monospace && !sans.serif);
        assert_eq!(sans.script, Script::Korean);
    }
}
