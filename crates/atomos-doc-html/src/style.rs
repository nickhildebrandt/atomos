// SPDX-License-Identifier: Apache-2.0

//! The page's one style sheet -- its faces, cut to the characters the page
//! sets and written as WOFF inside `data:` URLs, then `data/page.css` --
//! its one script, `data/page.js`, and the Content Security Policy that
//! allows exactly these two by their SHA-256 (CSP Level 3, "hash-source").

use std::collections::BTreeSet;

use atomos_font::{Face, subset, woff};

use crate::Error;
use crate::html::Raw;

/// The sheet the faces are declared before.
const SHEET: &str = include_str!("../data/page.css");

/// The script.
const SCRIPT: &str = include_str!("../data/page.js");

/// The page's script.
pub(crate) fn script() -> Raw {
    Raw::own(SCRIPT.to_owned())
}

/// The page's style sheet for a page that sets `characters`: a
/// `@font-face` of each face, its subset as a WOFF `data:` URL, then the
/// sheet.
///
/// # Errors
///
/// [`Error::Subset`] or [`Error::Woff`] where a face cannot be cut or
/// written.
pub(crate) fn sheet(characters: &BTreeSet<char>) -> Result<Raw, Error> {
    let mut text = String::new();
    for face in Face::ALL {
        let weight = if face == Face::SansBold { 700 } else { 400 };
        text.push_str(&declared(
            face.program(),
            face.renamed(),
            weight,
            characters,
        )?);
    }
    text.push_str(SHEET);
    Ok(Raw::own(text))
}

/// The `@font-face` rule of the face `program`, renamed `names`, of
/// `weight`, cut to `characters`.
///
/// # Errors
///
/// [`Error::Subset`] or [`Error::Woff`] where the face cannot be cut or
/// written.
fn declared(
    program: &[u8],
    names: &subset::Names,
    weight: u16,
    characters: &BTreeSet<char>,
) -> Result<String, Error> {
    let cut = subset::cut(program, characters, names).map_err(|error| Error::Subset {
        face: named(names),
        error,
    })?;
    let font = written(names, &cut)?;
    Ok(format!(
        "@font-face {{ font-family: \"{}\"; font-style: normal; font-weight: {weight}; font-display: block; src: url(\"data:font/woff;base64,{}\") format(\"woff\"); }}\n",
        names.family,
        atomos_cryptography::base64::encode(&font)
    ))
}

/// The subset `sfnt` of the face `names` as WOFF.
///
/// # Errors
///
/// [`Error::Woff`] where it cannot be written.
fn written(names: &subset::Names, sfnt: &[u8]) -> Result<Vec<u8>, Error> {
    woff::write(sfnt).map_err(|error| Error::Woff {
        face: named(names),
        error,
    })
}

/// The face's name as an error gives it: its family and its style.
fn named(names: &subset::Names) -> String {
    format!("{} {}", names.family, names.style)
}

/// The Content Security Policy that allows the page's sheet and script by
/// their SHA-256, pictures and fonts from `data:` alone, and nothing else.
pub(crate) fn policy(sheet: &Raw, script: &Raw) -> String {
    format!(
        "default-src 'none'; style-src '{}'; script-src '{}'; img-src data:; font-src data:; base-uri 'none'; form-action 'none'",
        hash_source(sheet),
        hash_source(script)
    )
}

/// The hash source of `raw`: `sha256-` and the base64 of its SHA-256 over
/// its UTF-8 bytes, as CSP Level 3 matches an inline element's text.
fn hash_source(raw: &Raw) -> String {
    format!(
        "sha256-{}",
        atomos_cryptography::base64::encode(&atomos_cryptography::digest::sha256(
            raw.text().as_bytes()
        ))
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use atomos_font::Face;

    use super::{Error, Raw, SCRIPT, SHEET, declared, hash_source, written};

    /// Verifies: REQ-DOCUMENT-12. Technique: partition. Oracle: specification.
    /// Construction (oracle: HTML's raw text elements, which end at the
    /// first `</style` or `</script`): neither the sheet nor the script
    /// holds an end tag, so each is the whole of its element's text.
    #[test]
    fn the_sheet_and_the_script_hold_no_end_tag() {
        for text in [SHEET, SCRIPT] {
            assert!(!text.to_ascii_lowercase().contains("</"));
        }
    }

    /// Verifies: REQ-DOCUMENT-14. Technique: fault-injection. Oracle: specification.
    /// Error path (oracle: the `Error::Subset` contract): bytes that are
    /// no font are refused, and the error names the face.
    #[test]
    fn a_program_that_is_no_font_is_refused_with_its_face() {
        let refused = declared(
            b"no font",
            Face::SansBold.renamed(),
            700,
            &BTreeSet::from(['a']),
        );
        let Err(Error::Subset { face, .. }) = refused else {
            panic!("bytes that are no font were cut: {refused:?}");
        };
        assert_eq!(face, "atomos Document Sans Bold");
    }

    /// Verifies: REQ-DOCUMENT-14. Technique: fault-injection. Oracle: specification.
    /// Error path (oracle: the `Error::Woff` contract): an sfnt that is no
    /// font is refused, and the error names the face.
    #[test]
    fn an_sfnt_that_is_no_font_is_refused_with_its_face() {
        let refused = written(Face::MonoRegular.renamed(), b"no font");
        let Err(Error::Woff { face, .. }) = refused else {
            panic!("bytes that are no font were written: {refused:?}");
        };
        assert_eq!(face, "atomos Document Mono Regular");
    }

    /// Verifies: REQ-DOCUMENT-13. Technique: boundary. Oracle: specification.
    /// Boundary (oracle: CSP Level 3's example hash of the empty string,
    /// SHA-256 `47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=`).
    #[test]
    fn a_hash_source_is_the_base64_of_the_text_s_sha_256() {
        assert_eq!(
            hash_source(&Raw::own(String::new())),
            "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
        );
    }
}
