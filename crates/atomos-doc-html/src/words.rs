// SPDX-License-Identifier: Apache-2.0

//! The first page's words in the organisation's language (decision 0314,
//! Q-504): English as written here, and each other language the desktop
//! speaks (`atomos_gettext::languages`, D-20261227-2016) from the crate's
//! catalogue of it, `po/<code>.po`, read by atomos's one reader of message
//! catalogues -- the way every translation of atomos is kept (CONTRIBUTING
//! §1), every crate with messages shipping a catalogue of each language
//! (the desktop's rulebook, R9.5). The chapters are English (the release
//! document's design, §6, and its open question 1 for the owner).

use atomos_gettext::languages::SOURCE;
use atomos_gettext::{Catalogue, Message};

use crate::Error;

/// A language the first page is written in: English, the source, or a
/// language of the desktop's with the crate's catalogue of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Language {
    /// Its BCP 47 tag (RFC 5646), the page's `lang`.
    tag: &'static str,
    /// Its catalogue, as the crate holds it; none for English.
    written: Option<&'static [u8]>,
}

impl Language {
    /// English, the language of the chapters, and of the first page for
    /// any organisation whose language the desktop does not speak.
    pub(crate) const ENGLISH: Self = Self {
        tag: SOURCE,
        written: None,
    };

    /// The language of the model's language tag `tag` (BCP 47, RFC 5646,
    /// in the model's forms): the desktop's language its primary subtag
    /// names, its catalogue's code matched without regard to case --
    /// Brazilian Portuguese where `pt` has the region `BR`, written
    /// Norwegian (`nb`) for the macrolanguage `no` -- and English for any
    /// other.
    pub(crate) fn of(tag: &atomos_doc_model::Language) -> Self {
        let mut subtags = tag.as_text().split('-');
        let primary = subtags.next().unwrap_or_default().to_ascii_lowercase();
        // The region is a subtag of two letters before any extension's
        // singleton (RFC 5646 section 2.1).
        let brazil = subtags
            .take_while(|subtag| subtag.len() > 1)
            .any(|subtag| subtag.eq_ignore_ascii_case("BR"));
        let code = match primary.as_str() {
            "pt" if brazil => "pt_BR",
            "no" => "nb",
            primary => primary,
        };
        CATALOGUES
            .iter()
            .find(|catalogued| catalogued.code == code)
            .map_or(Self::ENGLISH, |catalogued| catalogued.language)
    }

    /// Its BCP 47 tag, the page's `lang`.
    pub(crate) fn tag(self) -> &'static str {
        self.tag
    }
}

/// A language of the desktop's, with the crate's catalogue of it.
struct Catalogued {
    /// The catalogue's code in the desktop's table (`pt_BR`): its file's
    /// name, `po/<code>.po`.
    code: &'static str,
    /// The language: its tag and its catalogue.
    language: Language,
}

/// The language of the code `code`, said by `tag`, whose catalogue is
/// `written`.
const fn catalogued(code: &'static str, tag: &'static str, written: &'static [u8]) -> Catalogued {
    Catalogued {
        code,
        language: Language {
            tag,
            written: Some(written),
        },
    }
}

/// Every catalogue of the crate, compiled in: one of each language the
/// desktop speaks but English, in the desktop's order
/// (`atomos_gettext::languages::catalogued`).
static CATALOGUES: [Catalogued; 24] = [
    catalogued("de", "de", include_bytes!("../po/de.po")),
    catalogued("fr", "fr", include_bytes!("../po/fr.po")),
    catalogued("es", "es", include_bytes!("../po/es.po")),
    catalogued("pt", "pt", include_bytes!("../po/pt.po")),
    catalogued("pt_BR", "pt-BR", include_bytes!("../po/pt_BR.po")),
    catalogued("it", "it", include_bytes!("../po/it.po")),
    catalogued("nl", "nl", include_bytes!("../po/nl.po")),
    catalogued("da", "da", include_bytes!("../po/da.po")),
    catalogued("sv", "sv", include_bytes!("../po/sv.po")),
    catalogued("nb", "nb", include_bytes!("../po/nb.po")),
    catalogued("fi", "fi", include_bytes!("../po/fi.po")),
    catalogued("pl", "pl", include_bytes!("../po/pl.po")),
    catalogued("cs", "cs", include_bytes!("../po/cs.po")),
    catalogued("hu", "hu", include_bytes!("../po/hu.po")),
    catalogued("ro", "ro", include_bytes!("../po/ro.po")),
    catalogued("sl", "sl", include_bytes!("../po/sl.po")),
    catalogued("sk", "sk", include_bytes!("../po/sk.po")),
    catalogued("uk", "uk", include_bytes!("../po/uk.po")),
    catalogued("el", "el", include_bytes!("../po/el.po")),
    catalogued("bg", "bg", include_bytes!("../po/bg.po")),
    catalogued("lt", "lt", include_bytes!("../po/lt.po")),
    catalogued("lv", "lv", include_bytes!("../po/lv.po")),
    catalogued("hr", "hr", include_bytes!("../po/hr.po")),
    catalogued("et", "et", include_bytes!("../po/et.po")),
];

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
        let catalogue = match language.written {
            None => Catalogue::default(),
            Some(written) => catalogue(language, written)?,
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

/// The crate's message domain: the name of its catalogues' template,
/// `po/atomos-doc-html.pot`.
pub const DOMAIN: &str = "atomos-doc-html";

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

/// Every message of the first page, which each catalogue translates whole.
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

/// Every message of the first page, in the page's order: what the crate's
/// template, `po/atomos-doc-html.pot`, is made from.
#[must_use]
pub fn messages() -> Vec<Message> {
    MESSAGES.into_iter().map(Message::new).collect()
}

/// The note to translators of `message`, where it has one: a word whose
/// sense its place alone says.
#[must_use]
pub fn note(message: Message) -> Option<&'static str> {
    match message.identifier {
        SOUND | SOUND_ACKNOWLEDGED | ATTENTION_NEEDED | NOT_VERIFIABLE => Some(
            "A step of the overall verdict's ladder: Sound, Sound with acknowledged weaknesses, Attention needed, Not verifiable.",
        ),
        ACKNOWLEDGED | NOT_ACKNOWLEDGED => Some(
            "A finding's status: its risk accepted by the organisation, signed and until a day, or not.",
        ),
        CRITICAL | HIGH | MEDIUM | LOW => Some("A finding's severity."),
        NOT_WEIGHED => Some("A finding the risk analysis gives no severity."),
        CLAIMS => Some(
            "A key figure: the count of claims the build carries, each a property of the image that a test breaks.",
        ),
        COMPONENTS => Some(
            "A key figure: the count of components in the images' software bills of materials (SBOM).",
        ),
        MAIL => Some("A way of reaching an emergency contact: electronic mail."),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{CATALOGUES, Error, Language, MESSAGES, SOUND, Words, catalogue};

    /// The language of the tag `tag`.
    fn of(tag: &str) -> Language {
        Language::of(&atomos_doc_model::Language::new(tag).expect("a language tag"))
    }

    /// Verifies: REQ-DOCUMENT-16. Technique: partition. Oracle: specification.
    /// Partition (oracle: RFC 5646's primary subtag and region, and the
    /// desktop's languages, D-20261227-2016): a language of the desktop's
    /// for its primary subtag with any script and region, Brazilian
    /// Portuguese for `pt` in Brazil alone, written Norwegian (`nb`) for
    /// `no`, and English for every other language, also one whose primary
    /// subtag begins with a desktop's code.
    #[test]
    fn a_tag_s_primary_subtag_chooses_the_language() {
        for (tag, said) in [
            ("de", "de"),
            ("de-AT", "de"),
            ("de-Latn-CH", "de"),
            ("fr", "fr"),
            ("fr-CA", "fr"),
            ("pt", "pt"),
            ("pt-PT", "pt"),
            ("pt-BR", "pt-BR"),
            ("pt-Latn-BR", "pt-BR"),
            ("no", "nb"),
            ("nb-NO", "nb"),
            ("el", "el"),
            ("en", "en"),
            ("en-GB", "en"),
            ("ja", "en"),
            ("dee", "en"),
        ] {
            assert_eq!(of(tag).tag(), said, "{tag}");
        }
        assert_eq!(of("en"), Language::ENGLISH);
    }

    /// Verifies: R9.5. Technique: exhaustive. Oracle: specification.
    /// Property (oracle: the desktop's one list of languages,
    /// D-20261227-2016): the crate compiles in a catalogue of each language
    /// the desktop speaks but the source, in the list's order, each said
    /// by its code's BCP 47 form.
    #[test]
    fn the_catalogues_are_the_desktop_s_languages_in_its_order() {
        let codes: Vec<&str> = CATALOGUES
            .iter()
            .map(|catalogued| catalogued.code)
            .collect();
        let desktop: Vec<&str> = atomos_gettext::languages::catalogued().collect();
        assert_eq!(codes, desktop);
        for catalogued in &CATALOGUES {
            assert_eq!(
                catalogued.language.tag(),
                catalogued.code.replace('_', "-"),
                "{}",
                catalogued.code
            );
        }
    }

    /// Verifies: REQ-DOCUMENT-16. Technique: exhaustive. Oracle: specification.
    /// Property (oracle: the catalogues as the translators wrote them):
    /// every catalogue reads, translates every message of the first page,
    /// and holds no message the page does not say, so that no word of the
    /// first page falls back to English.
    #[test]
    fn every_catalogue_translates_every_message_of_the_first_page_and_no_other() {
        for catalogued in &CATALOGUES {
            let written = catalogued.language.written.expect("a catalogue");
            let catalogue = atomos_gettext::read(written).expect("the catalogue");
            for message in &MESSAGES {
                let entry = catalogue
                    .entries
                    .iter()
                    .find(|entry| entry.identifier == *message);
                assert!(
                    entry.is_some_and(atomos_gettext::Entry::translated),
                    "{}: {message:?} is not translated",
                    catalogued.code
                );
            }
            for entry in &catalogue.entries {
                assert!(
                    entry.identifier.is_empty() || MESSAGES.contains(&entry.identifier.as_str()),
                    "{}: {:?} is said nowhere",
                    catalogued.code,
                    entry.identifier
                );
            }
        }
    }

    /// Verifies: REQ-DOCUMENT-16. Technique: fault-injection. Oracle: specification.
    /// Partition (oracle: the PO format, which a quote left open is not):
    /// a catalogue that is no PO file is refused with its language named.
    #[test]
    fn a_catalogue_that_is_no_po_file_is_refused_with_its_language() {
        let refused = catalogue(of("de"), b"msgid \"open").expect_err("no PO file");
        assert!(matches!(refused, Error::Catalogue { language: "de", .. }));
        assert_eq!(
            refused.to_string(),
            "the release document's de catalogue is no PO file"
        );
    }

    /// Verifies: REQ-DOCUMENT-16. Technique: partition. Oracle: specification.
    /// State (oracle: gettext's lookup): English says the message as
    /// written; German and French say their catalogue's translation, and a
    /// message of no catalogue as written.
    #[test]
    fn a_message_is_said_in_the_words_language() {
        let english = Words::of(Language::ENGLISH).expect("English");
        assert_eq!(english.say(SOUND), "Sound");
        assert_eq!(english.language(), Language::ENGLISH);
        let german = Words::of(of("de")).expect("German");
        assert_eq!(german.say(SOUND), "In Ordnung");
        assert_eq!(
            german.say("a message of no catalogue"),
            "a message of no catalogue"
        );
        let french = Words::of(of("fr")).expect("French");
        assert_eq!(french.say(SOUND), "Conforme");
        assert_eq!(french.language().tag(), "fr");
    }
}
