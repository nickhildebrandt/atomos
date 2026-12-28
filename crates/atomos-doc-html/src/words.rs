// SPDX-License-Identifier: Apache-2.0

//! The first page's words in the organisation's language (decision 0314,
//! Q-504): English as written here, German from the crate's catalogue,
//! `po/de.po`, read by atomos's one reader of message catalogues -- the
//! way every translation of atomos is kept (CONTRIBUTING §1). The
//! chapters are English (the release document's design, §6, and its open
//! question 1 for the owner).

use atomos_gettext::Catalogue;

use crate::Error;

/// The languages the first page is written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Language {
    /// English, the language of the chapters, and of the first page for
    /// any organisation whose language atomos has no catalogue of.
    English,
    /// German.
    German,
}

impl Language {
    /// The language of the model's language tag `tag` (BCP 47, RFC 5646,
    /// in the model's forms): its primary subtag, `de` German and anything
    /// else English.
    pub(crate) fn of(tag: &atomos_doc_model::Language) -> Self {
        if tag.as_text().split('-').next() == Some("de") {
            Self::German
        } else {
            Self::English
        }
    }

    /// Its BCP 47 tag, the page's `lang`.
    pub(crate) fn tag(self) -> &'static str {
        match self {
            Self::English => "en",
            Self::German => "de",
        }
    }
}

/// The first page's words, said in one language.
#[derive(Debug, Clone)]
pub(crate) struct Words {
    language: Language,
    catalogue: Catalogue,
}

impl Words {
    /// The words of `language`.
    ///
    /// # Errors
    ///
    /// [`Error::Catalogue`] where the crate's own catalogue is no PO file.
    pub(crate) fn of(language: Language) -> Result<Self, Error> {
        let catalogue = match language {
            Language::English => Catalogue::default(),
            Language::German => catalogue(language, GERMAN)?,
        };
        Ok(Self {
            language,
            catalogue,
        })
    }

    /// The language they are said in.
    pub(crate) fn language(&self) -> Language {
        self.language
    }

    /// `message` in the language: the catalogue's translation, English
    /// where the language is English.
    pub(crate) fn say<'a>(&'a self, message: &'a str) -> &'a str {
        self.catalogue
            .entries
            .iter()
            .find(|entry| entry.context.is_none() && entry.identifier == message)
            .filter(|entry| entry.translated())
            .and_then(|entry| entry.translations.first())
            .map_or(message, String::as_str)
    }
}

/// The catalogue of `language`, read from `written`.
///
/// # Errors
///
/// [`Error::Catalogue`] where `written` is no PO file.
fn catalogue(language: Language, written: &[u8]) -> Result<Catalogue, Error> {
    atomos_gettext::read(written).map_err(|error| Error::Catalogue {
        language: language.tag(),
        error,
    })
}

/// The German catalogue.
pub(crate) const GERMAN: &[u8] = include_bytes!("../po/de.po");

/// The first line of the facts under the title.
pub(crate) const RELEASE_DOCUMENT: &str = "Release document of the project";
/// Who rendered the page.
pub(crate) const RENDERED_BY: &str = "Rendered by atomos";
/// The overall verdict's label.
pub(crate) const OVERALL_VERDICT: &str = "Overall verdict";
/// The ladder's first word (the release document's design, §3.2, chapter 1).
pub(crate) const SOUND: &str = "Sound";
/// The ladder's second word.
pub(crate) const SOUND_ACKNOWLEDGED: &str = "Sound with acknowledged weaknesses";
/// The ladder's third word.
pub(crate) const ATTENTION_NEEDED: &str = "Attention needed";
/// The ladder's fourth word.
pub(crate) const NOT_VERIFIABLE: &str = "Not verifiable";
/// Why the verdict is sound.
pub(crate) const WHY_SOUND: &str = "The risk analysis raises no finding.";
/// Why it is sound with acknowledged weaknesses.
pub(crate) const WHY_ACKNOWLEDGED: &str = "Every finding of the risk analysis is acknowledged, each with where its reason stands, who signed it and until when.";
/// Why attention is needed.
pub(crate) const WHY_ATTENTION: &str =
    "Findings of the risk analysis stand without an acknowledgement.";
/// Why the project cannot be judged.
pub(crate) const WHY_NOT_VERIFIABLE: &str =
    "This issue holds no risk analysis to judge the project by.";
/// What the verdict is judged from.
pub(crate) const JUDGED_FROM: &str = "The verdict is judged from the risk analysis; the other chapters state what the configuration and the build say.";
/// The link to the risk analysis.
pub(crate) const READ_RISK_ANALYSIS: &str = "Read the risk analysis";
/// The key figures' heading.
pub(crate) const KEY_FIGURES: &str = "Key figures";
/// A key figure.
pub(crate) const SITES: &str = "Sites";
/// A key figure.
pub(crate) const MACHINES: &str = "Machines";
/// A key figure.
pub(crate) const FINDINGS_OPEN: &str = "Findings without acknowledgement";
/// A key figure.
pub(crate) const FINDINGS_ACKNOWLEDGED: &str = "Acknowledged findings";
/// A key figure.
pub(crate) const CLAIMS: &str = "Claims the build tests";
/// A key figure.
pub(crate) const COMPONENTS: &str = "Components in the bills of materials";
/// A key figure.
pub(crate) const CONTACTS: &str = "Emergency contacts";
/// The largest risks' heading.
pub(crate) const LARGEST_RISKS: &str = "Largest risks";
/// A finding acknowledged.
pub(crate) const ACKNOWLEDGED: &str = "acknowledged";
/// A finding not acknowledged.
pub(crate) const NOT_ACKNOWLEDGED: &str = "not acknowledged";
/// A severity.
pub(crate) const CRITICAL: &str = "critical";
/// A severity.
pub(crate) const HIGH: &str = "high";
/// A severity.
pub(crate) const MEDIUM: &str = "medium";
/// A severity.
pub(crate) const LOW: &str = "low";
/// A finding the risk analysis did not weigh.
pub(crate) const NOT_WEIGHED: &str = "not weighed";
/// The emergency entry's heading.
pub(crate) const IN_AN_EMERGENCY: &str = "In an emergency";
/// A way of reaching a contact.
pub(crate) const PHONE: &str = "Phone";
/// A way of reaching a contact.
pub(crate) const MAIL: &str = "Mail";
/// The question of the genuineness card.
pub(crate) const GENUINE: &str = "Is this document genuine?";
/// Why the page cannot answer it.
pub(crate) const CANNOT_VOUCH: &str = "This page cannot vouch for itself: anyone can change a copy of it. Compare the values below with those you received by another way, such as a contract's annex or a call.";
/// The model's digest.
pub(crate) const MODEL_DIGEST: &str = "The model's SHA-512";
/// The short code.
pub(crate) const SHORT_CODE: &str =
    "Short code, for looking the document up; never a proof by itself";

/// Every message of the first page, which the catalogue translates whole.
#[cfg(test)]
const MESSAGES: [&str; 36] = [
    RELEASE_DOCUMENT,
    RENDERED_BY,
    OVERALL_VERDICT,
    SOUND,
    SOUND_ACKNOWLEDGED,
    ATTENTION_NEEDED,
    NOT_VERIFIABLE,
    WHY_SOUND,
    WHY_ACKNOWLEDGED,
    WHY_ATTENTION,
    WHY_NOT_VERIFIABLE,
    JUDGED_FROM,
    READ_RISK_ANALYSIS,
    KEY_FIGURES,
    SITES,
    MACHINES,
    FINDINGS_OPEN,
    FINDINGS_ACKNOWLEDGED,
    CLAIMS,
    COMPONENTS,
    CONTACTS,
    LARGEST_RISKS,
    ACKNOWLEDGED,
    NOT_ACKNOWLEDGED,
    CRITICAL,
    HIGH,
    MEDIUM,
    LOW,
    NOT_WEIGHED,
    IN_AN_EMERGENCY,
    PHONE,
    MAIL,
    GENUINE,
    CANNOT_VOUCH,
    MODEL_DIGEST,
    SHORT_CODE,
];

#[cfg(test)]
mod tests {
    use super::{Error, GERMAN, Language, MESSAGES, SOUND, Words, catalogue};

    /// Verifies: REQ-DOCUMENT-16. Technique: partition. Oracle: specification.
    /// Partition (oracle: RFC 5646's primary subtag): German for `de`
    /// with any script and region, English for every other language, also
    /// one whose primary subtag begins with `de`.
    #[test]
    fn a_tag_s_primary_subtag_chooses_the_language() {
        for (tag, language) in [
            ("de", Language::German),
            ("de-AT", Language::German),
            ("de-Latn-CH", Language::German),
            ("en", Language::English),
            ("en-GB", Language::English),
            ("fr", Language::English),
            ("dee", Language::English),
        ] {
            let model = atomos_doc_model::Language::new(tag).expect("a language tag");
            assert_eq!(Language::of(&model), language, "{tag}");
        }
    }

    /// Verifies: REQ-DOCUMENT-16. Technique: exhaustive. Oracle: specification.
    /// Property (oracle: the catalogue as a translator wrote it): every
    /// message of the first page is translated
    /// into German, and the catalogue holds no message the page does not
    /// say, so that no word of the first page falls back to English.
    #[test]
    fn the_german_catalogue_translates_every_message_of_the_first_page_and_no_other() {
        let catalogue = atomos_gettext::read(GERMAN).expect("the catalogue");
        for message in &MESSAGES {
            let entry = catalogue
                .entries
                .iter()
                .find(|entry| entry.identifier == *message);
            assert!(
                entry.is_some_and(atomos_gettext::Entry::translated),
                "{message:?} is not translated"
            );
        }
        let held: Vec<&str> = catalogue
            .entries
            .iter()
            .filter(|entry| !entry.identifier.is_empty())
            .map(|entry| entry.identifier.as_str())
            .collect();
        for identifier in held {
            assert!(
                MESSAGES.contains(&identifier),
                "{identifier:?} is said nowhere"
            );
        }
    }

    /// Verifies: REQ-DOCUMENT-16. Technique: fault-injection. Oracle: specification.
    /// Partition (oracle: the PO format, which a quote left open is not):
    /// a catalogue that is no PO file is refused with its language named.
    #[test]
    fn a_catalogue_that_is_no_po_file_is_refused_with_its_language() {
        let refused = catalogue(Language::German, b"msgid \"open").expect_err("no PO file");
        assert!(matches!(refused, Error::Catalogue { language: "de", .. }));
        assert_eq!(
            refused.to_string(),
            "the release document's de catalogue is no PO file"
        );
    }

    /// Verifies: REQ-DOCUMENT-16. Technique: partition. Oracle: specification.
    /// State (oracle: gettext's lookup): English says the message as
    /// written; German says the catalogue's translation.
    #[test]
    fn a_message_is_said_in_the_words_language() {
        let english = Words::of(Language::English).expect("English");
        assert_eq!(english.say(SOUND), "Sound");
        assert_eq!(english.language(), Language::English);
        let german = Words::of(Language::German).expect("German");
        assert_eq!(german.say(SOUND), "In Ordnung");
        assert_eq!(
            german.say("a message of no catalogue"),
            "a message of no catalogue"
        );
    }
}
