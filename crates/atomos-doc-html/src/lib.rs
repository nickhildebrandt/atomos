// SPDX-License-Identifier: Apache-2.0

//! The release document's page ([decision
//! 0314](../../../docs/decisions/0314-the-release-document-a-signed-archive-of-json-and-html.md)
//! §5, roadmap M14.54): `index.html`, rendered from the model alone, one
//! file that works when copied out alone.
//!
//! - **Self-contained.** Its one style sheet, its one script and its fonts
//!   -- subsets of Liberation Sans and Liberation Mono cut to the
//!   characters the page sets, written as WOFF -- are inside it, the fonts
//!   as `data:` URLs -- and so is the model, its canonical JSON as a data
//!   block (`<script type="application/json" id="model">`), which no
//!   browser runs. It loads nothing from anywhere.
//! - **Locked.** The first `<meta>` after the character set is its Content
//!   Security Policy: nothing by default, the style and the script by their
//!   SHA-256, pictures and fonts from `data:` alone, no base and no form
//!   target. The writer, [`html`], has no way to write an inline style or
//!   an event handler.
//! - **Readable without scripts.** Every part is HTML; the script adds
//!   only the views, the search, the tables' filters, the light and dark
//!   switch and the contents' "you are here".
//! - **The same bytes for the same model.** No clock, locale,
//!   environment or map's order reaches it, and no version of its own:
//!   the renderer's identity is the signed archive's to name.
//! - **The first page in the organisation's language** (by the model's
//!   document control: each language the desktop speaks, from the crate's
//!   catalogue of it, `po/<code>.po`, and English for any other); the
//!   chapters in English. It never vouches for itself: it shows the
//!   model's SHA-512 and short code, to be compared outside it (§6).
//!
//! Its colours are mdBook's stock themes light and coal (Q-503), the
//! manual's, so the document and the manual look like one family.
//!
//! ```
//! use atomos_doc_model::{
//!     Applicability, Control, Design, Document, Language, List, Part, Parts, Text,
//! };
//!
//! let text = |words: &str| Text::new(words).expect("a text");
//! let document = Document {
//!     design: Design {
//!         control: Control {
//!             organisation: text("Example organisation"),
//!             title: text("The office network"),
//!             project: text("office"),
//!             language: Language::new("en").expect("a language tag"),
//!         },
//!         parts: Parts::new(
//!             List::new(vec![Part::EmergencyContacts(Applicability::NotApplicable(text(
//!                 "The office keeps none.",
//!             )))])
//!             .expect("a part"),
//!         )
//!         .expect("parts in order"),
//!     },
//! };
//! let page = atomos_doc_html::render(&document).expect("the page");
//! assert!(page.starts_with("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"));
//! assert_eq!(page, atomos_doc_html::render(&document).expect("the page again"));
//! ```

#![forbid(unsafe_code)]

pub mod html;
mod page;
mod style;
mod verdict;
mod words;

use std::collections::BTreeSet;

use atomos_doc_model::Document;

use crate::html::{Element, Name, Raw, Tag};
use crate::words::{Language, Words};

pub use crate::words::{DOMAIN, messages, note};

/// Why a page was not rendered: every cause is a part of atomos itself
/// that is broken, never the model.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The model has no canonical form, which a model of integers and
    /// strings alone never meets (`Document::canonical`).
    #[error("the release document's model has no canonical form")]
    Model(#[from] atomos_json::canonical::Error),
    /// The crate's own catalogue of a language is no catalogue.
    #[error("the release document's {language} catalogue is no PO file")]
    Catalogue {
        /// The language's tag.
        language: &'static str,
        /// Why it is none.
        #[source]
        error: atomos_gettext::Error,
    },
    /// A face the page carries could not be cut to its characters.
    #[error("the release document's face {face} could not be cut to the page's characters")]
    Subset {
        /// The face, by its family and style.
        face: String,
        /// Why.
        #[source]
        error: atomos_font::subset::Error,
    },
    /// A face's subset could not be written as WOFF.
    #[error("the release document's face {face} could not be written as WOFF")]
    Woff {
        /// The face, by its family and style.
        face: String,
        /// Why.
        #[source]
        error: atomos_font::woff::Error,
    },
}

/// The page of `document`: `index.html`'s bytes, as UTF-8 text.
///
/// # Errors
///
/// [`Error`] where a part of atomos the page is made with -- the
/// catalogue, a face, the model's canonical form -- is broken; the model
/// cannot make it fail.
pub fn render(document: &Document) -> Result<String, Error> {
    let control = &document.design.control;
    let words = Words::of(Language::of(&control.language))?;
    let model = document.canonical()?;
    let digests = page::Digests {
        model: atomos_cryptography::digest::content_sha512(model.as_bytes()),
        design: atomos_cryptography::digest::content_sha512(&atomos_json::canonical::to_vec(
            &document.design,
        )?),
    };
    let script = style::script();
    let body = page::body(document, &words, &digests, script.clone()).child(
        Element::new(Tag::Script)
            .attribute(Name::Type, "application/json")
            .attribute(Name::Id, "model")
            .raw(data_block(document)?),
    );
    let title = format!(
        "{} -- release document of {}",
        control.title.as_text(),
        control.organisation.as_text()
    );
    let mut characters = BTreeSet::new();
    body.characters(&mut characters);
    characters.extend(title.chars());
    let sheet = style::sheet(&characters)?;
    let head = Element::new(Tag::Head)
        .child(Element::new(Tag::Meta).attribute(Name::Charset, "utf-8"))
        .child(
            Element::new(Tag::Meta)
                .attribute(Name::HttpEquiv, "Content-Security-Policy")
                .attribute(Name::Content, style::policy(&sheet, &script)),
        )
        .child(
            Element::new(Tag::Meta)
                .attribute(Name::Name, "viewport")
                .attribute(Name::Content, "width=device-width, initial-scale=1"),
        )
        .child(
            Element::new(Tag::Meta)
                .attribute(Name::Name, "color-scheme")
                .attribute(Name::Content, "light dark"),
        )
        .child(Element::new(Tag::Title).text(title))
        .child(Element::new(Tag::Style).raw(sheet));
    let root = Element::new(Tag::Html)
        .attribute(Name::Lang, Language::ENGLISH.tag())
        .child(head)
        .child(body);
    Ok(html::document(&root))
}

/// The model's canonical JSON as the text of the page's data block
/// (HTML, 4.12.1.3, "data block"): every `<` written as JSON's `\u003c`,
/// so that no `</script` and no `<!--` ends or changes the element, and
/// every character HTML's input stream refuses that the canonical form
/// leaves as it is -- a C1 control, a noncharacter -- as JSON's escape of
/// it, by the one JSON crate's writer of strings. The text is the same JSON
/// value; `model.json` beside the page holds the canonical bytes the page's
/// digests are of.
///
/// # Errors
///
/// [`Error::Model`] where the canonical form holds no text of the model.
fn data_block(document: &Document) -> Result<Raw, Error> {
    let text = atomos_json::canonical::to_string_escaping(document, |character| {
        character == '<'
            || matches!(character, '\u{7f}'..='\u{9f}')
            || html::noncharacter(character)
    })?;
    Ok(Raw::own(text))
}

#[cfg(test)]
mod tests {
    use atomos_doc_model::{
        Applicability, Control, Design, Document, Language, List, Part, Parts, Text,
    };

    use super::data_block;

    /// A model of one part whose organisation is named `organisation`.
    fn model(organisation: &str) -> Document {
        let text = |words: &str| Text::new(words).expect("a text");
        Document {
            design: Design {
                control: Control {
                    organisation: text(organisation),
                    title: text("t"),
                    project: text("p"),
                    language: Language::new("en").expect("a language tag"),
                },
                parts: Parts::new(
                    List::new(vec![Part::EmergencyContacts(Applicability::NotApplicable(
                        text("none"),
                    ))])
                    .expect("a part"),
                )
                .expect("parts in order"),
            },
        }
    }

    /// The data block's text of `model`, the organisation's own string cut
    /// out of it.
    fn organisation(model: &Document) -> String {
        let block = data_block(model).expect("the data block");
        let text = block.text();
        let from = text.find("\"organisation\":\"").expect("the organisation") + 16;
        let to = from + text[from..].find("\",").expect("its end");
        text[from..to].to_owned()
    }

    /// Verifies: REQ-DOCUMENT-12. Technique: boundary. Oracle: specification.
    /// Boundary (oracle: HTML's script data state, which a data block's
    /// text ends at its first `</script` and changes at `<!--`, and
    /// RFC 8259 section 7, by which `\u003c` is `<`): a model text holding
    /// both reaches the block as JSON escapes, the same string.
    #[test]
    fn a_model_text_cannot_end_or_change_its_data_block() {
        assert_eq!(
            organisation(&model("</script><!--<SCRIPT")),
            r"\u003c/script>\u003c!--\u003cSCRIPT"
        );
    }

    /// Verifies: REQ-DOCUMENT-12. Technique: partition. Oracle: specification.
    /// Partition (oracle: HTML's input stream, which refuses a C1 control
    /// and a noncharacter, and RFC 8259 section 7, whose escapes of UTF-16
    /// units are the same string): such characters reach the block as JSON
    /// escapes, one beyond the basic plane as its surrogate pair; others
    /// stay as they are, and a quotation mark keeps the form's escape.
    #[test]
    fn a_character_html_refuses_reaches_the_data_block_as_its_json_escape() {
        assert_eq!(
            organisation(&model("a\u{7f}\u{85}\u{fffe}\u{1fffe}\u{e4}\"")),
            "a\\u007f\\u0085\\ufffe\\ud83f\\udffe\u{e4}\\\""
        );
    }
}
