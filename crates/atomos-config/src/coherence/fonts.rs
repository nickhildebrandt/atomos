// SPDX-License-Identifier: Apache-2.0

//! A project's own fonts against each other (D-20261227-1526-29): each is
//! laid under its file's own name, which is one every program of the image
//! finds, and no two share it.

use std::collections::BTreeMap;

use super::Anchor;
use crate::error::{Contradiction, Error, Invalid, Location};
use crate::schema::fonts::Font;
use crate::schema::{Config, at as location};

/// Every check of the fonts the machine's screen carries: a desktop's or a
/// kiosk's, which no machine has both of.
pub(super) fn validate(path: &str, config: &Config) -> Result<(), Error> {
    for (block, fonts) in crate::schema::fonts::carried(config) {
        each_is_laid_under_a_name_of_its_own(path, fonts, &format!("{block}.fonts"))?;
    }
    Ok(())
}

/// The name a font is laid under is its file's, a name every program that
/// looks for fonts reads: not empty, not `.` or `..`, not hidden, which
/// fontconfig passes over as it scans a directory, and ending in one of the
/// font reader's endings ([`atomos_font::EXTENSIONS`]), by which the PDF
/// engine's index of the machine's faces takes a file for a font
/// (`atomos_pdf_font`'s `SystemFonts`). And each is one font's: a second
/// laid under the same name would take the first one's place.
fn each_is_laid_under_a_name_of_its_own(
    path: &str,
    fonts: &[Font],
    field: &str,
) -> Result<(), Error> {
    let mut seen: BTreeMap<&str, Location> = BTreeMap::new();
    for font in fonts {
        let name = font.name();
        if name.starts_with('.') || !atomos_font::is_font_file_name(name) {
            return Err(Invalid {
                path: path.to_owned(),
                location: location(&font.file),
                field: format!("{field}.file"),
                problem: "a font file the image's programs would not find under its name"
                    .to_owned(),
                expected: "a file's path that ends in its name, which does not begin with a dot \
                           and ends in .ttf, .otf, .ttc or .otc"
                    .to_owned(),
                found: font.file.value.clone(),
                remedy: "a font is laid under its file's own name; fontconfig passes over a \
                         hidden one, and the PDF engine's index of the machine's fonts reads a \
                         file as a font by these endings alone: name the file itself, under a \
                         name of its kind"
                    .to_owned(),
            }
            .at());
        }
        if let Some(there) = seen.get(name) {
            return Err(Contradiction {
                path: path.to_owned(),
                problem: format!("two fonts are laid as {name}"),
                primary: Anchor {
                    file: None,
                    location: location(&font.file),
                    field: format!("{field}.file"),
                    note: format!("{} is laid as {}", font.file.value, font.path()),
                },
                related: vec![Anchor {
                    file: None,
                    location: *there,
                    field: format!("{field}.file"),
                    note: "and so is the font named here".to_owned(),
                }],
                remedy: "each font is laid under its file's own name: name one font once, or \
                         rename one of the two files"
                    .to_owned(),
            }
            .at());
        }
        seen.insert(name, location(&font.file));
    }
    Ok(())
}
