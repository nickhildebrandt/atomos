// SPDX-License-Identifier: Apache-2.0

//! A type's description in the person's languages.

use super::{Undescribed, comment, document, tags};

/// A type's document as update-mime-database writes one: comments of no
/// language, of a language, of a region and of a script, `zh_CN` as one
/// definition writes its tag.
const DOCUMENT: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
<mime-type xmlns=\"http://www.freedesktop.org/standards/shared-mime-info\" type=\"image/png\">\n\
  <!--Created automatically by update-mime-database. DO NOT EDIT!-->\n\
  <comment>PNG image</comment>\n\
  <comment xml:lang=\"pt\">imagem PNG</comment>\n\
  <comment xml:lang=\"pt-BR\">Imagem PNG</comment>\n\
  <comment xml:lang=\"sr-Latn\">PNG slika</comment>\n\
  <comment xml:lang=\"zh_CN\">PNG \u{56fe}\u{50cf}</comment>\n\
  <comment xml:lang=\"de\">PNG-Bild &amp; mehr</comment>\n\
  <glob pattern=\"*.png\"/>\n\
</mime-type>\n";

/// The comment `DOCUMENT` gives in `languages`.
fn said(languages: &[&str]) -> Option<String> {
    comment(DOCUMENT.as_bytes(), languages).expect("read")
}

/// Verifies: a description is the comment of the first of the person's
/// languages the document has -- by language, script and region, then
/// language and script, then language and region, then language -- else the
/// comment of no language. Technique: equivalence classes of locales and
/// tags. Oracle: the specification's `comment` and BCP 47's fallback by
/// truncation (RFC 4647, section 3.4).
#[test]
fn a_description_is_in_the_first_language_the_document_has() {
    for (languages, wanted) in [
        (&["de_DE.UTF-8"][..], "PNG-Bild & mehr"),
        (&["pt_BR.UTF-8"], "Imagem PNG"),
        (&["pt-br"], "Imagem PNG"),
        (&["pt_PT"], "imagem PNG"),
        (&["sr_RS@latin"], "PNG slika"),
        (&["sr-Latn-RS"], "PNG slika"),
        (&["zh-CN"], "PNG \u{56fe}\u{50cf}"),
        (&["fr_FR", "de"], "PNG-Bild & mehr"),
        (&["fr_FR"], "PNG image"),
        (&["sr_RS@cyrillic"], "PNG image"),
        (&["C"], "PNG image"),
        (&[], "PNG image"),
    ] {
        assert_eq!(said(languages).as_deref(), Some(wanted), "{languages:?}");
    }
}

/// Verifies: a document with no comment gives no description, and one
/// that is no type's document is refused. Technique: error guessing. Oracle:
/// the specification's per-type document.
#[test]
fn no_comment_gives_none_and_no_type_s_document_is_refused() {
    let bare = "<mime-type xmlns=\"http://www.freedesktop.org/standards/shared-mime-info\" \
                type=\"x/y\"><comment xml:lang=\"de\">nur deutsch</comment></mime-type>";
    assert_eq!(comment(bare.as_bytes(), &["fr"]).expect("read"), None);
    assert!(matches!(
        comment(b"<mime-info/>", &[]),
        Err(Undescribed::Rooted(name)) if name == "mime-info"
    ));
    let unread = comment(b"<mime-type", &[]).expect_err("refused");
    assert!(matches!(unread, Undescribed::Unread(_)));
    assert_eq!(
        atomos_error::said(&unread),
        "in the type's document: line 1, column 1: a start tag is not closed before the document \
         ends"
    );
}

/// Verifies: a type's document is below the database's directory at its
/// type's name in lower case. Technique: a type with capitals. Oracle:
/// `write_out_type` in update-mime-database.cpp.
#[test]
fn a_type_s_document_is_at_its_name_in_lower_case() {
    assert_eq!(
        document("application/vnd.ms-excel.sheet.macroEnabled.12"),
        "application/vnd.ms-excel.sheet.macroenabled.12.xml"
    );
}

/// Verifies: a locale's name gives the tags it matches, most particular
/// first. Technique: a locale with each part. Oracle: RFC 4647's lookup.
#[test]
fn a_locale_gives_its_tags_most_particular_first() {
    assert_eq!(
        tags("sr_RS.UTF-8@latin"),
        ["sr-Latn-RS", "sr-Latn", "sr-RS", "sr"]
    );
    assert_eq!(tags("zh-Hans-CN"), ["zh-Hans-CN", "zh-Hans", "zh-CN", "zh"]);
    assert_eq!(tags("de"), ["de"]);
}
