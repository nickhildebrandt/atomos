// SPDX-License-Identifier: Apache-2.0

//! What each face of a font file says of itself: its names, its style, the
//! classifications its `OS/2` table gives, its variation axes and the
//! characters its map covers -- the font index's own [`Face`], which the
//! image builder writes (`atomos-font-index`, decision 0393 point 9), read
//! once at the build by decision 0254's reader and never at a program's
//! start.
//!
//! A file is a lone face or a collection (`.ttc`, `.otc`): each face is
//! read, in the collection's order. A name is the English one where the
//! face has one, else its first, as fontconfig and CSS take a face's
//! family. Nothing here parses a table itself.

use atomos_font_index::{Axis, Coverage, Face, Slant};
use skrifa::MetadataProvider;
use skrifa::attribute::Style;
use skrifa::raw::tables::os2::Os2;
use skrifa::raw::{FileRef, FontRef, TableProvider};
use skrifa::string::StringId;

use crate::Malformed;

/// The most faces of one file the reader reads: Noto Sans CJK's
/// collection holds ten, and OpenType's collection header has room for
/// more than any file a person meets.
pub const MOST_FACES: u32 = 256;

/// Every face of the font file at `path` on the image, `file` its bytes,
/// as the font index holds it.
///
/// # Errors
///
/// [`Malformed`] where `file` is no font or collection the reader knows,
/// holds more than [`MOST_FACES`] faces, or a face of it cannot be read,
/// has no family name or breaks a rule of the index
/// ([`Malformed::Face`] says which face and why).
pub fn faces(path: &str, file: &[u8]) -> Result<Vec<Face>, Malformed> {
    let file = FileRef::new(file).map_err(|error| Malformed::NoFont {
        reason: atomos_error::said(&error),
    })?;
    let fonts: Vec<_> = match &file {
        FileRef::Font(font) => vec![Ok(font.clone())],
        FileRef::Collection(collection) => {
            if collection.len() > MOST_FACES {
                return Err(Malformed::Faces {
                    count: collection.len(),
                });
            }
            collection.iter().collect()
        }
    };
    fonts
        .into_iter()
        .zip(0_u32..)
        .map(|(font, index)| {
            let in_face = |cause| Malformed::Face {
                index,
                cause: Box::new(cause),
            };
            let font = font.map_err(|error| {
                in_face(Malformed::NoFont {
                    reason: atomos_error::said(&error),
                })
            })?;
            face(path, &font, index).map_err(in_face)
        })
        .collect()
}

/// The face `font` is, the `index`th of the file at `path`.
fn face(path: &str, font: &FontRef<'_>, index: u32) -> Result<Face, Malformed> {
    let face = facts(path, font, index)?;
    face.check().map_err(Malformed::Unindexable)?;
    Ok(face)
}

/// What `font`, the `index`th face of the file at `path`, says of itself.
fn facts(path: &str, font: &FontRef<'_>, index: u32) -> Result<Face, Malformed> {
    let name = |id: StringId| -> Option<String> {
        let name: String = font
            .localized_strings(id)
            .english_or_first()?
            .chars()
            .collect();
        (!name.is_empty()).then_some(name)
    };
    let family_name = name(StringId::FAMILY_NAME);
    let family = name(StringId::TYPOGRAPHIC_FAMILY_NAME)
        .or_else(|| family_name.clone())
        .ok_or(Malformed::Table { table: "name" })?;
    let style = name(StringId::TYPOGRAPHIC_SUBFAMILY_NAME)
        .or_else(|| name(StringId::SUBFAMILY_NAME))
        .unwrap_or_default();
    let mut names: Vec<String> = Vec::new();
    for other in [
        family_name,
        name(StringId::FULL_NAME),
        name(StringId::POSTSCRIPT_NAME),
    ]
    .into_iter()
    .flatten()
    {
        if other != family && !names.contains(&other) {
            names.push(other);
        }
    }
    // A character counts where it maps to a glyph the face has, other than
    // `.notdef`: one mapped past `maxp`'s count draws nothing.
    let glyphs = font.maxp().map_or(0, |maxp| u32::from(maxp.num_glyphs()));
    let attributes = font.attributes();
    let os2 = font.os2().ok();
    let panose = os2
        .as_ref()
        .and_then(|os2| <[u8; 10]>::try_from(os2.panose_10()).ok())
        .unwrap_or_default();
    let code_pages = os2.as_ref().map_or(0, |os2: &Os2<'_>| {
        u64::from(os2.ul_code_page_range_1().unwrap_or_default())
            | u64::from(os2.ul_code_page_range_2().unwrap_or_default()) << 32
    });
    let axes = font
        .fvar()
        .ok()
        .and_then(|fvar| fvar.axes().ok())
        .map_or_else(Vec::new, |axes| {
            axes.iter()
                .map(|axis| Axis {
                    tag: axis.axis_tag().to_be_bytes(),
                    least: axis.min_value().to_bits(),
                    default: axis.default_value().to_bits(),
                    greatest: axis.max_value().to_bits(),
                })
                .collect()
        });
    Ok(Face {
        path: path.to_owned(),
        index,
        family,
        style,
        names,
        weight: weight(attributes.weight.value()),
        width: width(attributes.stretch.percentage()),
        slant: match attributes.style {
            Style::Normal => Slant::Upright,
            Style::Italic => Slant::Italic,
            Style::Oblique(_) => Slant::Oblique,
        },
        fixed_pitch: font.post().is_ok_and(|post| post.is_fixed_pitch() != 0)
            || matches!(panose, [2, _, _, 9, ..]),
        panose,
        family_class: os2.as_ref().map_or(0, Os2::s_family_class),
        code_pages,
        axes,
        coverage: Coverage::of_points(
            font.charmap()
                .mappings()
                .filter(|(_, glyph)| (1..glyphs).contains(&glyph.to_u32()))
                .map(|(c, _)| c)
                .collect(),
        ),
    })
}

/// A weight of 1 to 1000 from the style's, `usWeightClass` or the font's
/// other sources; one that is no number is the normal one, 400.
fn weight(value: f32) -> u16 {
    rounded(value, 400.0, 1.0, 1000.0)
}

/// A width of 50 to 200 per cent from the style's, `usWidthClass` or the
/// font's other sources; one that is no number is the normal one, 100.
fn width(percentage: f32) -> u16 {
    rounded(percentage, 100.0, 50.0, 200.0)
}

/// `value` rounded into `least` to `greatest`, or `otherwise` where it is
/// no number.
fn rounded(value: f32, otherwise: f32, least: f32, greatest: f32) -> u16 {
    let value = if value.is_nan() {
        otherwise
    } else {
        value.round().clamp(least, greatest)
    };
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "rounded and clamped into 1 to 1000 just above"
    )]
    let value = value as u16;
    value
}

#[cfg(test)]
mod tests {
    use atomos_font_index::{Axis, Coverage, Fault, Slant};
    use skrifa::Tag;
    use skrifa::raw::FontRef;

    use super::{MOST_FACES, faces, rounded};
    use crate::{Face, Malformed, sfnt};

    /// Liberation Sans with its `name` table one naming its family
    /// `family` alone, in the Windows platform's Unicode encoding.
    fn renamed(family: &str) -> Vec<u8> {
        let (name, font) = (name_of(family), sans());
        let tables = tables_of(&font, &name);
        sfnt::write(sfnt::TRUETYPE, &tables).expect("written")
    }

    /// Liberation Sans, read.
    fn sans() -> FontRef<'static> {
        FontRef::new(Face::SansRegular.program()).expect("reads")
    }

    /// A `name` table of one record naming the family `family`, in the
    /// Windows platform's Unicode encoding.
    fn name_of(family: &str) -> Vec<u8> {
        let text: Vec<u8> = family.encode_utf16().flat_map(u16::to_be_bytes).collect();
        let mut name = Vec::new();
        // Format 0, one record, its strings after the record's 12 bytes.
        let length = u16::try_from(text.len()).expect("a short name");
        for field in [0_u16, 1, 18, 3, 1, 0x0409, 1, length, 0] {
            name.extend_from_slice(&field.to_be_bytes());
        }
        name.extend_from_slice(&text);
        name
    }

    /// `font`'s tables, its `name` table `name`.
    fn tables_of<'f>(font: &FontRef<'f>, name: &'f [u8]) -> Vec<([u8; 4], &'f [u8])> {
        font.table_directory()
            .table_records()
            .iter()
            .map(|record| {
                let tag = record.tag();
                let table = if tag == Tag::new(b"name") {
                    name
                } else {
                    font.table_data(tag).expect("its table").as_bytes()
                };
                (tag.to_be_bytes(), table)
            })
            .collect()
    }

    /// Liberation Sans with `changed` in place of its tables of the same
    /// tags, and any other of `changed` added.
    fn changed(changed: &[([u8; 4], Vec<u8>)]) -> Vec<u8> {
        let font = sans();
        let name = font.table_data(Tag::new(b"name")).expect("its name");
        let mut tables: Vec<([u8; 4], &[u8])> = tables_of(&font, name.as_bytes())
            .into_iter()
            .filter(|(tag, _)| changed.iter().all(|(other, _)| other != tag))
            .collect();
        tables.extend(changed.iter().map(|(tag, table)| (*tag, table.as_slice())));
        sfnt::write(sfnt::TRUETYPE, &tables).expect("written")
    }

    /// Verifies: REQ-FONTINDEX-1. Technique: partition. Oracle:
    /// specification (`OS/2`'s `fsSelection`: bit 0 italic, bit 9
    /// oblique; `fvar`'s axis records, each its tag and its least, default
    /// and greatest values in 16.16).
    #[test]
    fn a_face_s_slant_and_axes_are_read_from_its_tables() {
        let font = sans();
        let os2 = font.table_data(Tag::new(b"OS/2")).expect("its OS/2");
        let selected = |bits: u16| {
            let mut table = os2.as_bytes().to_vec();
            table[62..64].copy_from_slice(&bits.to_be_bytes());
            changed(&[(*b"OS/2", table)])
        };
        let slant = |file: &[u8]| faces("/s.ttf", file).expect("reads")[0].slant;
        assert_eq!(slant(&selected(1 << 6)), Slant::Upright);
        assert_eq!(slant(&selected(1)), Slant::Italic);
        assert_eq!(slant(&selected(1 << 9)), Slant::Oblique);
        // Version 1.0, the axes at byte 16, one axis of 20 bytes and no
        // instance; the axis `wght`, 100 to 900 by 400, no flags, name 256.
        let mut fvar = Vec::new();
        for field in [1_u16, 0, 16, 2, 1, 20, 0, 8] {
            fvar.extend_from_slice(&field.to_be_bytes());
        }
        fvar.extend_from_slice(b"wght");
        for value in [100_i32, 400, 900] {
            fvar.extend_from_slice(&(value << 16).to_be_bytes());
        }
        fvar.extend_from_slice(&[0, 0, 1, 0]);
        let [variable] = faces("/v.ttf", &changed(&[(*b"fvar", fvar)]))
            .expect("reads")
            .try_into()
            .expect("one face");
        assert_eq!(
            variable.axes,
            [Axis {
                tag: *b"wght",
                least: 100 << 16,
                default: 400 << 16,
                greatest: 900 << 16,
            }]
        );
        assert_eq!(
            faces("/s.ttf", &changed(&[])).expect("reads")[0].axes,
            Vec::<Axis>::new()
        );
    }

    /// Verifies: REQ-FONTINDEX-1. Technique: partition. Oracle:
    /// specification (OpenType's collection: every face read, in its
    /// order, by its place; coretech-r59, every face of a collection).
    #[test]
    fn every_face_of_a_collection_is_read_by_its_place() {
        let (font, first, second) = (
            sans(),
            name_of("Noto Sans CJK JP"),
            name_of("Noto Sans CJK KR"),
        );
        let file = sfnt::collection(&[
            (sfnt::TRUETYPE, &tables_of(&font, &first)),
            (sfnt::TRUETYPE, &tables_of(&font, &second)),
        ])
        .expect("written");
        let read = faces("/usr/share/fonts/c.ttc", &file).expect("a collection reads");
        let said: Vec<(&str, u32, &str)> = read
            .iter()
            .map(|face| (face.path.as_str(), face.index, face.family.as_str()))
            .collect();
        assert_eq!(
            said,
            [
                ("/usr/share/fonts/c.ttc", 0, "Noto Sans CJK JP"),
                ("/usr/share/fonts/c.ttc", 1, "Noto Sans CJK KR")
            ]
        );
        assert_eq!(read[0].coverage, read[1].coverage);
    }

    /// Verifies: REQ-FONTINDEX-8. Technique: boundary. Oracle:
    /// specification (a text of the index holds 4,096 bytes at most; a
    /// face that breaks it is refused by its place, as the index would
    /// refuse it).
    #[test]
    fn a_face_the_index_would_refuse_is_refused_by_its_place() {
        let [longest] = faces("/s.ttf", &renamed(&"A".repeat(4096)))
            .expect("a family of 4,096 bytes")
            .try_into()
            .expect("one face");
        assert_eq!(longest.family.len(), 4096);
        assert_eq!(longest.names, Vec::<String>::new());
        let Err(Malformed::Face { index: 0, cause }) = faces("/s.ttf", &renamed(&"A".repeat(4097)))
        else {
            panic!("a family of 4,097 bytes is refused");
        };
        assert_eq!(*cause, Malformed::Unindexable(Fault::TooLong));
        assert_eq!(
            cause.to_string(),
            "the face breaks a rule of the font index"
        );
    }

    /// Verifies: REQ-FONTINDEX-1. Technique: partition. Oracle:
    /// specification (Liberation 2.1.5's own `name`, `OS/2` and `post`
    /// tables, as `ttx` shows them).
    #[test]
    fn a_face_says_its_family_style_names_and_classes() {
        let [sans] = faces("/s.ttf", Face::SansRegular.program())
            .expect("Liberation Sans reads")
            .try_into()
            .expect("one face");
        assert_eq!((sans.path.as_str(), sans.index), ("/s.ttf", 0));
        assert_eq!(sans.family, "Liberation Sans");
        assert_eq!(sans.style, "Regular");
        assert_eq!(sans.names, ["LiberationSans"]);
        assert_eq!(
            (sans.weight, sans.width, sans.slant),
            (400, 100, Slant::Upright)
        );
        assert!(!sans.fixed_pitch);
        assert_eq!(sans.panose[0], 2, "Latin text");
        assert_eq!(sans.axes, Vec::new());
        let bold = faces("/b.ttf", Face::SansBold.program()).expect("reads");
        assert_eq!((bold[0].style.as_str(), bold[0].weight), ("Bold", 700));
        let mono = faces("/m.ttf", Face::MonoRegular.program()).expect("reads");
        assert_eq!(mono[0].family, "Liberation Mono");
        assert!(mono[0].fixed_pitch);
    }

    /// Verifies: REQ-FONTINDEX-1. Technique: partition. Oracle: relation
    /// (the coverage is the map the metrics' reader answers by).
    #[test]
    fn a_face_s_coverage_is_every_character_its_map_maps() {
        let [sans] = faces("/s.ttf", Face::SansRegular.program())
            .expect("reads")
            .try_into()
            .expect("one face");
        let metrics = Face::SansRegular.metrics();
        for c in (0..0x3000).filter_map(char::from_u32) {
            assert_eq!(
                sans.coverage.covers(c),
                metrics.advance(c).is_some(),
                "{c:?}"
            );
        }
        assert_ne!(sans.coverage, Coverage::default());
    }

    /// Verifies: REQ-FONTINDEX-1. Technique: boundary. Oracle: specification.
    #[test]
    fn a_weight_and_a_width_are_rounded_into_their_scales() {
        assert_eq!(rounded(f32::NAN, 400.0, 1.0, 1000.0), 400);
        assert_eq!(rounded(1234.0, 400.0, 1.0, 1000.0), 1000);
        assert_eq!(rounded(0.2, 400.0, 1.0, 1000.0), 1);
        assert_eq!(rounded(87.5, 100.0, 50.0, 200.0), 88);
    }

    /// Verifies: REQ-FONTINDEX-8. Technique: partition. Oracle:
    /// specification (an `OTTO` header with no tables, and OpenType's
    /// collection header naming more faces than the bound).
    #[test]
    fn a_file_that_is_no_font_or_holds_too_many_faces_is_refused() {
        let Err(Malformed::NoFont { .. }) = faces("/x", b"no font") else {
            panic!("bytes that are no font are refused");
        };
        // `ttcf`, version 1.0, 257 faces, and no offsets.
        let mut collection = b"ttcf\x00\x01\x00\x00".to_vec();
        collection.extend_from_slice(&(MOST_FACES + 1).to_be_bytes());
        collection.extend(std::iter::repeat_n(0, 4 * 257));
        assert_eq!(
            faces("/x", &collection),
            Err(Malformed::Faces { count: 257 })
        );
        // One face whose offset leads nowhere.
        let mut one = b"ttcf\x00\x01\x00\x00\x00\x00\x00\x01".to_vec();
        one.extend_from_slice(&0x0100_u32.to_be_bytes());
        let Err(Malformed::Face { index: 0, cause }) = faces("/x", &one) else {
            panic!("a face that does not read is refused, by its place");
        };
        assert!(matches!(*cause, Malformed::NoFont { .. }), "{cause:?}");
        assert_eq!(
            Malformed::Face {
                index: 3,
                cause: Box::new(Malformed::Table { table: "name" })
            }
            .to_string(),
            "its face 3"
        );
        assert_eq!(
            Malformed::Faces { count: 300 }.to_string(),
            "the collection holds 300 faces, more than the 256 read of one file"
        );
    }
}
