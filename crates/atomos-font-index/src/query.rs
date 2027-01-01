// SPDX-License-Identifier: Apache-2.0

//! Asking an index read: a face by its family and a style, and the face
//! that draws a character of a script and a language.
//!
//! **A face by family and style** is chosen among the faces of the family
//! as CSS Fonts Level 4 chooses one (§5.2, the font matching algorithm,
//! step 4): the width nearest the one asked for, narrower first where it is
//! normal or narrower and wider first where it is wider; then the slant,
//! italic before oblique before upright where italic is asked for, oblique
//! before italic before upright where oblique is, upright before oblique
//! before italic where upright is; then the weight, a face whose `wght`
//! axis spans the weight asked for drawing it exactly, else for 400 to 500
//! the weights up to 500 first, then the lighter downwards, then the
//! heavier; below 400 the lighter downwards, then the heavier; above 500
//! the heavier upwards, then the lighter. Faces alike in all of that are
//! taken in the index's order, so the same index always gives the same
//! face. A family is named by its family or by one of a face's other
//! names, compared without regard to the case of ASCII letters, as
//! fontconfig compares families.
//!
//! **A face for a character** is the first of the families the most
//! specific chain names that covers the character, each family's face
//! chosen for the style as above: the chain of the generic family asked,
//! the script and the language; else of its language's shorter tags, its
//! subtags dropped from the end (`zh-hant-hk`, `zh-hant`, `zh`); else of
//! no language; each first for the script, then for [`Script::ANY`]. Where
//! no family of the chain covers the character, the faces are searched by
//! coverage: the first family in the index's order a face of which covers
//! it and is of the generic family asked answers -- for `monospace` a face
//! whose glyphs advance alike, for `serif` one with serifs and for
//! `sans-serif` one without, neither of fixed pitch -- else the first
//! family any face of which covers it, so that a `sans-serif` Hebrew text
//! is drawn in a sans face where the image has one, as fontconfig draws it;
//! its face is chosen for the style among the family's that cover it.
//!
//! **Whether a face has serifs** is read once, here ([`Face::serif`],
//! [`FaceView::serif`]), for the index's choice and for a document's
//! substitute alike: by its PANOSE classification where it is of the Latin
//! text kind (family type 2, serif styles 2 to 10 serifed, 11 to 15 sans),
//! else by its IBM family class (classes 1 to 5 and 7 serifed, 8 sans),
//! else by its family's name (a word `Serif`, `Mincho`, `Ming`, `Song`,
//! `Myeongjo` or `Batang`, and no word `Sans`).

use crate::read::{ChainView, FaceView, View};
use crate::{Face, Generic, Script, Slant};

/// The style a face is asked for in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Style {
    /// The weight, 1 to 1000.
    pub weight: u16,
    /// The width in per cent of the normal, 50 to 200.
    pub width: u16,
    /// The slant.
    pub slant: Slant,
}

impl Style {
    /// Normal: weight 400, width 100, upright.
    pub const NORMAL: Self = Self {
        weight: 400,
        width: 100,
        slant: Slant::Upright,
    };
}

/// What a character is to be drawn in: the generic family the text asks
/// for, its script and its language, and the style.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request<'r> {
    /// The generic family.
    pub generic: Generic,
    /// The script of the character's run.
    pub script: Script,
    /// The language of the text, a BCP 47 tag in any case (`zh-Hant-HK`),
    /// or empty where it is not known.
    pub language: &'r str,
    /// The style.
    pub style: Style,
}

impl<'a> View<'a> {
    /// The face of `family` -- its family or another of its names -- nearest
    /// `style`; `None` where no face has the name.
    #[must_use]
    pub fn face(&self, family: &str, style: Style) -> Option<&FaceView<'a>> {
        let named = |face: &&FaceView<'a>| {
            face.family().eq_ignore_ascii_case(family)
                || face
                    .names()
                    .iter()
                    .any(|name| name.eq_ignore_ascii_case(family))
        };
        nearest(self.faces().iter().filter(named), style)
    }

    /// The face that draws `character` as `request` asks: through the most
    /// specific chain's families, then by coverage; `None` where no face
    /// covers it.
    #[must_use]
    pub fn fallback(&self, character: char, request: &Request<'_>) -> Option<&FaceView<'a>> {
        if let Some(chain) = self.chain(request) {
            for family in &chain.families {
                let covering = self
                    .faces()
                    .iter()
                    .filter(|face| face.family() == *family && face.covers(character));
                if let Some(face) = nearest(covering, request.style) {
                    return Some(face);
                }
            }
        }
        let covering = || self.faces().iter().filter(|face| face.covers(character));
        let family = covering()
            .find(|face| of_generic(request.generic, face.fixed_pitch(), face.serif()))
            .or_else(|| covering().next())?
            .family();
        nearest(
            self.faces()
                .iter()
                .filter(|face| face.family() == family && face.covers(character)),
            request.style,
        )
    }

    /// The most specific chain for `request`.
    fn chain(&self, request: &Request<'_>) -> Option<&ChainView<'a>> {
        let language = request.language.to_ascii_lowercase().replace('_', "-");
        let mut languages = vec![language.as_str()];
        let mut rest = language.as_str();
        while let Some((shorter, _)) = rest.rsplit_once('-') {
            languages.push(shorter);
            rest = shorter;
        }
        if !language.is_empty() {
            languages.push("");
        }
        languages.into_iter().find_map(|language| {
            [request.script, Script::ANY]
                .into_iter()
                .find_map(|script| {
                    self.chains.iter().find(|chain| {
                        chain.generic == request.generic
                            && chain.script == script
                            && chain.language == language
                    })
                })
        })
    }
}

impl Face {
    /// Whether its letters have serifs, as the module says.
    #[must_use]
    pub fn serif(&self) -> bool {
        serif(&self.panose, self.family_class, &self.family)
    }
}

impl FaceView<'_> {
    /// Whether its letters have serifs, as the module says.
    #[must_use]
    pub fn serif(&self) -> bool {
        serif(&self.panose(), self.family_class(), self.family())
    }
}

/// Whether a face of `fixed_pitch` and `serif` is of `generic`.
const fn of_generic(generic: Generic, fixed_pitch: bool, serif: bool) -> bool {
    match generic {
        Generic::Monospace => fixed_pitch,
        Generic::Serif => !fixed_pitch && serif,
        Generic::SansSerif => !fixed_pitch && !serif,
    }
}

/// Whether a face of `panose`, IBM `class` and `family` has serifs, as the
/// module says.
fn serif(panose: &[u8; 10], class: i16, family: &str) -> bool {
    if let [2, style, ..] = panose
        && (2..=15).contains(style)
    {
        return *style <= 10;
    }
    let class = class >> 8;
    if class != 0 {
        return matches!(class, 1..=5 | 7);
    }
    let words: Vec<&str> = family.split_whitespace().collect();
    let serifed = words.iter().any(|word| {
        ["serif", "mincho", "ming", "song", "myeongjo", "batang"]
            .iter()
            .any(|serifed| word.eq_ignore_ascii_case(serifed))
    });
    serifed && !words.iter().any(|word| word.eq_ignore_ascii_case("sans"))
}

/// The face of `faces` nearest `style`, as CSS Fonts Level 4 §5.2 step 4
/// narrows: width, then slant, then weight; the first in order among
/// equals.
fn nearest<'f, 'a: 'f>(
    faces: impl Iterator<Item = &'f FaceView<'a>> + Clone,
    style: Style,
) -> Option<&'f FaceView<'a>> {
    let width = faces
        .clone()
        .map(FaceView::width)
        .min_by_key(|width| width_distance(style.width, *width))?;
    let slant = faces
        .clone()
        .filter(|face| face.width() == width)
        .map(FaceView::slant)
        .min_by_key(|slant| slant_rank(style.slant, *slant))?;
    faces
        .filter(|face| face.width() == width && face.slant() == slant)
        .min_by_key(|face| weight_distance(style.weight, weights(face)))
}

/// The weights a face draws: its `wght` axis's range, else its weight.
fn weights(face: &FaceView<'_>) -> (u16, u16) {
    face.axes()
        .iter()
        .find(|axis| axis.tag == *b"wght")
        .map_or((face.weight(), face.weight()), |axis| {
            (whole(axis.least), whole(axis.greatest))
        })
}

/// A 16.16 fixed-point weight as a whole one, within 1 to 1000.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "clamped into 1 to 1000 first"
)]
const fn whole(fixed: i32) -> u16 {
    let weight = fixed >> 16;
    let weight = if weight < 1 {
        1
    } else if weight > 1000 {
        1000
    } else {
        weight
    };
    weight as u16
}

/// How far `width` is from `wanted`, as CSS orders the widths: nearest
/// first, on the side it prefers first.
fn width_distance(wanted: u16, width: u16) -> (bool, u16) {
    let narrower_first = wanted <= 100;
    if width == wanted {
        (false, 0)
    } else if (width < wanted) == narrower_first {
        (false, wanted.abs_diff(width))
    } else {
        (true, wanted.abs_diff(width))
    }
}

/// The rank of `slant` where `wanted` is asked for.
fn slant_rank(wanted: Slant, slant: Slant) -> usize {
    let order = match wanted {
        Slant::Italic => [Slant::Italic, Slant::Oblique, Slant::Upright],
        Slant::Oblique => [Slant::Oblique, Slant::Italic, Slant::Upright],
        Slant::Upright => [Slant::Upright, Slant::Oblique, Slant::Italic],
    };
    order.iter().take_while(|ranked| **ranked != slant).count()
}

/// How far a face of `(least, greatest)` weights is from `wanted`, as CSS
/// orders the weights: one that spans it first, then the side it prefers.
fn weight_distance(wanted: u16, (least, greatest): (u16, u16)) -> (u8, u16) {
    if (least..=greatest).contains(&wanted) {
        return (0, 0);
    }
    let lighter = greatest < wanted;
    let distance = if lighter {
        wanted - greatest
    } else {
        least - wanted
    };
    match (wanted, lighter) {
        // 400 to 500: heavier up to 500 first, then lighter, then heavier.
        (400..=500, false) if least <= 500 => (1, distance),
        (400..=500, false) => (3, distance),
        // Below 400 lighter first, above 500 heavier first; and the other
        // side second, as 400 to 500's lighter.
        (0..400, true) | (501.., false) => (1, distance),
        _ => (2, distance),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Request, Style, of_generic, serif, slant_rank, weight_distance, whole, width_distance,
    };
    use crate::tests::{chain, face};
    use crate::{Axis, Face, Generic, Index, Script, Slant, read, write};

    /// A face of `family` in `path` of `weight`, `width` and `slant`.
    fn styled(path: &str, family: &str, weight: u16, width: u16, slant: Slant) -> Face {
        let mut face = face(path, family, vec![(0x20, 0x7e)]);
        face.weight = weight;
        face.width = width;
        face.slant = slant;
        face
    }

    /// The path of the face `index` answers for `family` in `style`.
    fn chosen(index: &Index, family: &str, style: Style) -> Option<String> {
        let bytes = write(index);
        let view = read(&bytes).expect("an index");
        view.face(family, style).map(|face| face.path().to_owned())
    }

    /// Verifies: REQ-FONTINDEX-6. Technique: decision-table. Oracle:
    /// specification (CSS Fonts Level 4 §5.2 step 4's order of widths,
    /// slants and weights).
    #[test]
    fn a_face_is_matched_by_width_then_slant_then_weight_as_css_matches() {
        let index = Index::new(
            vec![
                styled("/1", "F", 400, 100, Slant::Upright),
                styled("/2", "F", 700, 100, Slant::Upright),
                styled("/3", "F", 400, 100, Slant::Italic),
                styled("/4", "F", 400, 75, Slant::Upright),
                styled("/5", "F", 300, 100, Slant::Upright),
                styled("/6", "F", 600, 100, Slant::Upright),
            ],
            vec![],
        )
        .expect("an index");
        let ask = |weight, width, slant| Style {
            weight,
            width,
            slant,
        };
        let asked = |weight, width, slant| chosen(&index, "f", ask(weight, width, slant));
        assert_eq!(asked(400, 100, Slant::Upright).as_deref(), Some("/1"));
        assert_eq!(asked(700, 100, Slant::Upright).as_deref(), Some("/2"));
        assert_eq!(asked(400, 100, Slant::Italic).as_deref(), Some("/3"));
        // Oblique takes italic before upright.
        assert_eq!(asked(400, 100, Slant::Oblique).as_deref(), Some("/3"));
        // A narrower width asked for takes the condensed face.
        assert_eq!(asked(400, 80, Slant::Upright).as_deref(), Some("/4"));
        // A wider one takes the normal before the condensed.
        assert_eq!(asked(400, 125, Slant::Upright).as_deref(), Some("/1"));
        // 450: up to 500 first (none), then lighter (400).
        assert_eq!(asked(450, 100, Slant::Upright).as_deref(), Some("/1"));
        // 350: lighter first (300).
        assert_eq!(asked(350, 100, Slant::Upright).as_deref(), Some("/5"));
        // 650: heavier first (700).
        assert_eq!(asked(650, 100, Slant::Upright).as_deref(), Some("/2"));
        assert_eq!(asked(900, 100, Slant::Upright).as_deref(), Some("/2"));
        assert_eq!(asked(100, 100, Slant::Upright).as_deref(), Some("/5"));
        assert_eq!(chosen(&index, "G", Style::NORMAL), None);
    }

    /// Verifies: REQ-FONTINDEX-6. Technique: boundary. Oracle:
    /// specification (CSS Fonts Level 4 §5.2: 400 to 500 look up to 500
    /// first; a variable face's `wght` range matches inside it exactly).
    #[test]
    fn weights_are_ordered_as_css_orders_them_and_an_axis_spans_its_range() {
        assert_eq!(weight_distance(400, (400, 400)), (0, 0));
        assert_eq!(weight_distance(400, (500, 500)), (1, 100));
        assert_eq!(weight_distance(400, (300, 300)), (2, 100));
        assert_eq!(weight_distance(400, (600, 600)), (3, 200));
        assert_eq!(weight_distance(300, (200, 200)), (1, 100));
        assert_eq!(weight_distance(300, (400, 400)), (2, 100));
        assert_eq!(weight_distance(600, (700, 700)), (1, 100));
        assert_eq!(weight_distance(600, (500, 500)), (2, 100));
        assert_eq!(weight_distance(550, (100, 900)), (0, 0));
        assert_eq!(width_distance(100, 75), (false, 25));
        assert_eq!(width_distance(100, 125), (true, 25));
        assert_eq!(width_distance(150, 125), (true, 25));
        assert_eq!(width_distance(150, 200), (false, 50));
        assert_eq!(
            (whole(0), whole(1000 << 16), whole(2000 << 16)),
            (1, 1000, 1000)
        );
        assert_eq!(slant_rank(Slant::Upright, Slant::Oblique), 1);
        assert_eq!(slant_rank(Slant::Upright, Slant::Italic), 2);
        assert_eq!(slant_rank(Slant::Italic, Slant::Upright), 2);
        let mut variable = styled("/v", "V", 400, 100, Slant::Upright);
        variable.axes = vec![Axis {
            tag: *b"wght",
            least: 100 << 16,
            default: 400 << 16,
            greatest: 900 << 16,
        }];
        let index = Index::new(
            vec![variable, styled("/w", "V", 800, 100, Slant::Upright)],
            vec![],
        )
        .expect("an index");
        let heavy = Style {
            weight: 800,
            ..Style::NORMAL
        };
        assert_eq!(chosen(&index, "V", heavy).as_deref(), Some("/v"));
    }

    /// Verifies: REQ-FONTINDEX-7. Technique: decision-table. Oracle:
    /// specification (fontconfig's order: the language's face after the
    /// generic's first; ja, zh-Hans, zh-Hant and ko each their region's
    /// CJK face, decision 0254 §5).
    #[test]
    fn a_character_is_drawn_by_the_most_specific_chain_then_by_coverage() {
        let han = vec![(0x4e00, 0x9fff)];
        let mut latin = face("/c.otf", "Cantarell", vec![(0x20, 0x7e)]);
        latin.names = vec!["Cantarell-Regular".to_owned()];
        let index = Index::new(
            vec![
                latin,
                face("/jp.otc", "Noto Sans CJK JP", han.clone()),
                face("/sc.otc", "Noto Sans CJK SC", han.clone()),
                face("/tc.otc", "Noto Sans CJK TC", han),
                face("/th.ttf", "Noto Sans Thai", vec![(0x0e01, 0x0e5b)]),
            ],
            vec![
                chain(Generic::SansSerif, *b"Zyyy", "", &["Cantarell"]),
                chain(
                    Generic::SansSerif,
                    *b"Zyyy",
                    "ja",
                    &["Cantarell", "Noto Sans CJK JP"],
                ),
                chain(
                    Generic::SansSerif,
                    *b"Zyyy",
                    "zh-hant",
                    &["Cantarell", "Noto Sans CJK TC"],
                ),
                chain(Generic::SansSerif, *b"Hani", "", &["Noto Sans CJK SC"]),
            ],
        )
        .expect("an index");
        let bytes = write(&index);
        let view = read(&bytes).expect("an index");
        let drawn = |character, language| {
            let request = Request {
                generic: Generic::SansSerif,
                script: Script::new(if character == 'A' { *b"Latn" } else { *b"Hani" })
                    .expect("a script"),
                language,
                style: Style::NORMAL,
            };
            view.fallback(character, &request)
                .map(|face| face.family().to_owned())
        };
        assert_eq!(drawn('A', "ja").as_deref(), Some("Cantarell"));
        assert_eq!(drawn('\u{4E2D}', "ja").as_deref(), Some("Noto Sans CJK JP"));
        assert_eq!(
            drawn('\u{4E2D}', "ja_JP").as_deref(),
            Some("Noto Sans CJK JP")
        );
        assert_eq!(
            drawn('\u{4E2D}', "zh-Hant-HK").as_deref(),
            Some("Noto Sans CJK TC")
        );
        // No chain of zh: the script's chain of no language.
        assert_eq!(drawn('\u{4E2D}', "zh").as_deref(), Some("Noto Sans CJK SC"));
        assert_eq!(drawn('\u{4E2D}', "").as_deref(), Some("Noto Sans CJK SC"));
        // Thai in no chain: by coverage.
        assert_eq!(drawn('\u{0E01}', "th").as_deref(), Some("Noto Sans Thai"));
        assert_eq!(drawn('\u{10000}', "ja"), None);
        assert_eq!(
            view.face("cantarell-regular", Style::NORMAL)
                .map(crate::FaceView::path),
            Some("/c.otf")
        );
        // A serif request has no chain here: by coverage, in order.
        let serif = Request {
            generic: Generic::Serif,
            script: Script::ANY,
            language: "",
            style: Style::NORMAL,
        };
        assert_eq!(
            view.fallback('\u{4E2D}', &serif)
                .map(crate::FaceView::family),
            Some("Noto Sans CJK JP")
        );
    }

    /// Verifies: REQ-FONTINDEX-7, REQ-PDF-42. Technique: decision-table.
    /// Oracle: specification (PANOSE 2.0's serif styles, the `OS/2`
    /// table's IBM family classes).
    #[test]
    fn serifs_are_read_from_panose_then_the_family_class_then_the_name() {
        assert!(serif(&[2, 2, 5, 3, 0, 0, 0, 0, 0, 0], 0, "Any"));
        assert!(serif(&[2, 10, 5, 3, 0, 0, 0, 0, 0, 0], 0, "Any"));
        assert!(!serif(
            &[2, 11, 5, 3, 0, 0, 0, 0, 0, 0],
            0x0100,
            "Any Serif"
        ));
        assert!(!serif(
            &[2, 15, 5, 3, 0, 0, 0, 0, 0, 0],
            0x0100,
            "Any Serif"
        ));
        // A serif style outside 2 to 15 says nothing: the class says.
        assert!(serif(&[2, 1, 0, 0, 0, 0, 0, 0, 0, 0], 0x0105, "Any"));
        assert!(!serif(&[2, 16, 0, 0, 0, 0, 0, 0, 0, 0], 0x0800, "Any"));
        assert!(serif(&[0; 10], 0x0105, "Any"));
        assert!(serif(&[0; 10], 0x0700, "Any"));
        assert!(!serif(&[0; 10], 0x0600, "Any Serif"));
        assert!(!serif(&[0; 10], 0x0800, "Any Serif"));
        assert!(serif(&[0; 10], 0, "Noto Serif CJK JP"));
        assert!(serif(&[0; 10], 0, "MS Mincho"));
        assert!(!serif(&[0; 10], 0, "Noto Sans"));
        assert!(!serif(&[0; 10], 0, "Liberation Sans Serif"));
        let mut face = face("/f.ttf", "Noto Serif Thai", vec![(0x0e01, 0x0e5b)]);
        assert!(face.serif());
        face.panose[..2].copy_from_slice(&[2, 11]);
        assert!(!face.serif());
        let bytes = write(&Index::new(vec![face], vec![]).expect("an index"));
        assert!(!read(&bytes).expect("an index").faces()[0].serif());
    }

    /// Verifies: REQ-FONTINDEX-7. Technique: decision-table. Oracle:
    /// specification (CSS Fonts Level 4 §4.2's generic families: a
    /// monospace face's glyphs advance alike; a serif face has serifs, a
    /// sans-serif face none).
    #[test]
    fn a_face_is_of_a_generic_family_by_its_pitch_and_its_serifs() {
        let rows = [
            // (generic, fixed pitch, serif, of it)
            (Generic::Monospace, true, false, true),
            (Generic::Monospace, true, true, true),
            (Generic::Monospace, false, false, false),
            (Generic::Serif, false, true, true),
            (Generic::Serif, true, true, false),
            (Generic::Serif, false, false, false),
            (Generic::SansSerif, false, false, true),
            (Generic::SansSerif, true, false, false),
            (Generic::SansSerif, false, true, false),
        ];
        for (generic, fixed_pitch, serif, of) in rows {
            assert_eq!(
                of_generic(generic, fixed_pitch, serif),
                of,
                "{generic:?} {fixed_pitch} {serif}"
            );
        }
    }

    /// The desktop's faces in the order the image lays them, each classed
    /// as its file classes itself -- its PANOSE and pitch as the booted
    /// desktop's index read them (2026-12-31) -- the fonts library's under
    /// `noto/`, then `Cantarell` and `DejaVu`'s; Noto Serif Hebrew's and
    /// Noto Sans Bengali's PANOSE are zeros, so their names class them.
    fn desktop_faces() -> Vec<Face> {
        let (hebrew, thai, bengali) = ((0x0591, 0x05f4), (0x0e01, 0x0e5b), (0x0980, 0x09fe));
        let latin = (0x20, 0x7e);
        let classed = |path: &str, family: &str, ranges, panose: [u8; 10], fixed| {
            let mut face = face(path, family, ranges);
            face.panose = panose;
            face.fixed_pitch = fixed;
            face
        };
        let noto = "/usr/share/fonts/noto";
        let dejavu = "/usr/share/fonts/truetype/dejavu";
        vec![
            classed(
                &format!("{noto}/NotoSansBengali[wdth,wght].ttf"),
                "Noto Sans Bengali",
                vec![bengali],
                [0; 10],
                false,
            ),
            classed(
                &format!("{noto}/NotoSansThai[wdth,wght].ttf"),
                "Noto Sans Thai",
                vec![thai],
                [2, 11, 5, 2, 4, 5, 4, 2, 2, 4],
                false,
            ),
            classed(
                &format!("{noto}/NotoSerifHebrew[wdth,wght].ttf"),
                "Noto Serif Hebrew",
                vec![hebrew],
                [0; 10],
                false,
            ),
            classed(
                &format!("{noto}/NotoSerifThai[wdth,wght].ttf"),
                "Noto Serif Thai",
                vec![thai],
                [2, 2, 5, 2, 6, 5, 5, 2, 2, 4],
                false,
            ),
            classed(
                "/usr/share/fonts/opentype/cantarell/Cantarell-VF.otf",
                "Cantarell",
                vec![latin],
                [2, 0, 5, 3, 0, 0, 0, 0, 0, 0],
                false,
            ),
            classed(
                &format!("{dejavu}/DejaVuSans.ttf"),
                "DejaVu Sans",
                vec![latin, (0x05b0, 0x05ea)],
                [2, 11, 6, 3, 3, 8, 4, 2, 2, 4],
                false,
            ),
            classed(
                &format!("{dejavu}/DejaVuSansMono.ttf"),
                "DejaVu Sans Mono",
                vec![latin, (0x05d0, 0x05ea)],
                [2, 11, 6, 9, 3, 8, 4, 2, 2, 4],
                true,
            ),
            classed(
                &format!("{dejavu}/DejaVuSerif.ttf"),
                "DejaVu Serif",
                vec![latin],
                [2, 6, 6, 3, 5, 6, 5, 2, 2, 4],
                false,
            ),
        ]
    }

    /// Verifies: REQ-FONTINDEX-7. Technique: partition. Oracle:
    /// specification (fontconfig answers `sans-serif` Hebrew with
    /// `DejaVu Sans`, not the documents' `Noto Serif Hebrew`; the review
    /// of 2026-12-31, finding 1).
    ///
    /// The desktop's faces in the order the image lays them -- the fonts
    /// library's Noto faces first, under `noto/` -- each classed as its file
    /// classes itself, and the chains of the one table: a character no
    /// chain's family covers is drawn by the first face of the generic
    /// family asked that covers it, else by the first face that covers it.
    #[test]
    fn a_character_no_chain_draws_is_drawn_by_a_face_of_its_generic_family() {
        let faces = desktop_faces();
        let chains = crate::order::chains(&["Cantarell", "DejaVu Sans Mono", "DejaVu Serif"]);
        let bytes = write(&Index::new(faces, chains).expect("an index"));
        let view = read(&bytes).expect("an index");
        let drawn = |character, generic, language| {
            let request = Request {
                generic,
                script: Script::ANY,
                language,
                style: Style::NORMAL,
            };
            view.fallback(character, &request)
                .map(crate::FaceView::family)
        };
        // The breaker: by the index's order alone, Hebrew's first face is
        // the documents' serif.
        assert_eq!(
            view.faces()
                .iter()
                .find(|face| face.covers('\u{05D0}'))
                .map(crate::FaceView::family),
            Some("Noto Serif Hebrew")
        );
        assert_eq!(
            drawn('\u{05D0}', Generic::SansSerif, "he"),
            Some("DejaVu Sans")
        );
        assert_eq!(
            drawn('\u{05D0}', Generic::Serif, "he"),
            Some("Noto Serif Hebrew")
        );
        assert_eq!(
            drawn('\u{05D0}', Generic::Monospace, "he"),
            Some("DejaVu Sans Mono")
        );
        // Points of Hebrew DejaVu Sans Mono lacks: no fixed-pitch face has
        // them, so the first face that covers them.
        assert_eq!(
            drawn('\u{05B0}', Generic::Monospace, "he"),
            Some("Noto Serif Hebrew")
        );
        assert_eq!(
            drawn('\u{0E01}', Generic::Serif, "th"),
            Some("Noto Serif Thai")
        );
        assert_eq!(
            drawn('\u{0E01}', Generic::SansSerif, "th"),
            Some("Noto Sans Thai")
        );
        // No serif face of Bengali: the first face that covers it.
        assert_eq!(
            drawn('\u{0995}', Generic::Serif, "bn"),
            Some("Noto Sans Bengali")
        );
        // The chains stand first.
        assert_eq!(drawn('a', Generic::SansSerif, "he"), Some("Cantarell"));
        assert_eq!(drawn('a', Generic::Serif, "th"), Some("DejaVu Serif"));
    }
}
