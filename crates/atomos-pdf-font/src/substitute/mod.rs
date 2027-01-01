// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A font a document names but does not embed, and which is none of the
//! standard 14, drawn from a face of the machine's fonts chosen by the
//! script of its text and its style (decision 0254 section 5). Upstream's
//! hayro-font substitutes only the standard 14 and leaves every other face
//! to its embedder's resolver.
//!
//! The desktop image carries faces for every script the engine draws (Q10):
//! Latin, Greek and Cyrillic in Cantarell and `DejaVu`, Hebrew, Arabic,
//! Devanagari and Thai in their Noto families, and the regional forms of
//! the Han script in Noto Sans and Serif CJK, each face of Noto's the
//! fonts library's of `atomos-modules`, from its project's release;
//! [`DRAWN`] names the face of each script and letterform. [`SystemFonts`]
//! reads their facts from the font index, [`SystemFonts::find`] chooses one
//! for a [`Request`], and [`Synthesis`] says what the display list adds
//! where the face lacks the
//! weight or the slant asked for. The font layer fits each glyph to the
//! document's widths (ISO 32000-2 section 9.6.2.1's `/Widths`).
//!
//! # The machine's faces from the font index
//!
//! The faces are those of the font index the image builder writes into
//! the image (`atomos-font-index`, at [`atomos_font_index::PATH`], decision
//! 0393 point 9), not a walk of the directory's files: one reading of the
//! machine's faces for every program that chooses one (the owner's
//! D-20261227-0946-5, the tools for fonts atomos's own). The index lies
//! within `/usr/share/fonts`, the one directory decision 0254 lets the
//! document's helper read, so its confinement is unchanged; fontconfig's
//! configuration and cache stay out of its reach. The index holds every
//! face's names, style and coverage, and is checked whole when it is read:
//! its coverage is checked against the characters a document shows, which
//! fontconfig's language sets only approximate. The choice is
//! deterministic: the same index and the same request give the same face
//! on every machine that has it.
//!
//! The index is read only when a choice is first asked for, whole, into
//! the process's memory, until it is mapped instead (roadmap M22.477): a
//! document whose fonts are embedded never reads it. A face's whole file is read
//! only when a document draws a font from it: its bytes are reserved from
//! that document's budget and kept in its store, evicted as any entry is;
//! where the budget refuses them, the font is drawn from the standard 14
//! (decision 0254 section 1).

mod drawn;
mod script;
mod synthesis;
mod system;

use std::path::PathBuf;

pub use drawn::{DRAWN, Drawn, Letterforms};
pub use script::Script;
pub use synthesis::{EMBOLDENING_PER_300, OBLIQUE_SHEAR, Synthesis};
pub use system::{MOST_INDEX_BYTES, SystemFonts, Unread};

/// What a document asks of a substitute: the script of the text it shows
/// and the style its font dictionary and descriptor give.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// The script of the font's text.
    pub script: Script,
    /// Whether the font has serifs (the descriptor's `Serif` flag).
    pub serif: bool,
    /// Whether every glyph advances alike (`FixedPitch`).
    pub monospace: bool,
    /// The weight, 100 to 900 (`/FontWeight`, or the name's `Bold`).
    pub weight: u16,
    /// Whether the font slants (`Italic`, `/ItalicAngle`).
    pub italic: bool,
    /// The document's names for the font, without a subset's prefix
    /// (`/BaseFont`, `/FontName`, `/FontFamily`): a face one of them
    /// names is taken before any other of the script.
    pub names: Vec<String>,
}

/// A face of the machine's fonts, chosen for a request: what the index
/// knows of it, its file not read. A document reads the file when it
/// draws a font from the face, paying for its bytes from its own budget
/// and keeping them in its store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Face {
    /// The file that holds the face.
    pub path: PathBuf,
    /// The face's index in its file: `0` for a lone face, its place in a
    /// collection.
    pub index: u32,
    /// The face's family, as its `name` table says it.
    pub family: String,
    /// Its weight, 1 to 1000.
    pub weight: u16,
    /// Whether it slants, italic or oblique.
    pub italic: bool,
    /// Its place among the machine's faces: its key in a document's store.
    pub place: usize,
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use crate::substitute::{EMBOLDENING_PER_300, Face, OBLIQUE_SHEAR, Request, Script, Synthesis};

    /// A request of `weight`, italic or not.
    fn request(weight: u16, italic: bool) -> Request {
        Request {
            script: Script::Latin,
            serif: false,
            monospace: false,
            weight,
            italic,
            names: Vec::new(),
        }
    }

    /// A face of `weight`, italic or not.
    fn face(weight: u16, italic: bool) -> Face {
        Face {
            path: PathBuf::from("/fonts/any.ttf"),
            index: 0,
            family: "Any".to_owned(),
            weight,
            italic,
            place: 3,
        }
    }

    /// Verifies: REQ-PDF-43. Technique: decision-table.
    /// Oracle: specification (FreeType's emboldening strength, an em over
    /// 24 from regular to bold; its oblique, tan 12 degrees).
    #[test]
    fn a_face_is_emboldened_and_slanted_by_what_it_lacks_alone() {
        let none = Synthesis::for_face(&request(700, true), &face(700, true));
        assert!(none.is_none());
        assert_eq!(none, Synthesis::default());
        let bold = Synthesis::for_face(&request(700, false), &face(400, false));
        assert!((bold.embolden - 1000.0 / 24.0).abs() < 1e-3);
        assert!((EMBOLDENING_PER_300 - 41.666_668).abs() < 1e-3);
        assert_eq!(bold.shear.to_bits(), 0);
        let italic = Synthesis::for_face(&request(400, true), &face(400, false));
        assert_eq!(italic.embolden.to_bits(), 0);
        assert!((italic.shear - 12.0_f32.to_radians().tan()).abs() < 1e-4);
        assert_eq!(italic.shear.to_bits(), OBLIQUE_SHEAR.to_bits());
        assert!(!italic.is_none());
    }

    /// Verifies: REQ-PDF-43. Technique: boundary.
    /// Oracle: specification (CSS's and the `OS/2` table's weights: 600,
    /// `SemiBold`, is the first bold; the stroke grows with the distance).
    #[test]
    fn a_stroke_is_drawn_from_semibold_on_and_grows_with_the_weights_distance() {
        let medium = Synthesis::for_face(&request(599, false), &face(400, false));
        assert_eq!(medium.embolden.to_bits(), 0);
        let semibold = Synthesis::for_face(&request(600, false), &face(400, false));
        assert!((semibold.embolden - EMBOLDENING_PER_300 * 200.0 / 300.0).abs() < 1e-3);
        let black = Synthesis::for_face(&request(900, false), &face(400, false));
        assert!(black.embolden > semibold.embolden);
        let already = Synthesis::for_face(&request(900, false), &face(600, false));
        assert_eq!(already.embolden.to_bits(), 0);
    }

    /// Verifies: REQ-PDF-42. Technique: partition. Oracle:
    /// specification (a chosen face's debug form shows where it lies and
    /// the facts the choice is made on -- its family, weight and posture;
    /// it holds no bytes, which a document reads when it draws from it).
    #[test]
    fn a_face_s_debug_form_shows_its_file_and_its_facts() {
        let shown = format!("{:?}", face(400, false));
        assert_eq!(
            shown,
            "Face { path: \"/fonts/any.ttf\", index: 0, family: \"Any\", weight: 400, \
             italic: false, place: 3 }"
        );
        assert_eq!(face(400, false), face(400, false).clone());
    }
}
