// SPDX-License-Identifier: Apache-2.0

//! The one table of the faces' order (decision 0393 point 9; the owner,
//! 2026-12-26 17:02, every face our languages and the web need): which
//! family a generic family asks first, and which face a language's text
//! takes before the rest. It is written once, here, and rendered twice:
//!
//! - into fontconfig's order, `/etc/fonts/conf.d/56-atomos-faces.conf`,
//!   which GTK, Chromium and every program that asks fontconfig read,
//!   by the fonts library of `atomos-modules` (`atomos_modules::fonts::order`);
//! - into the font index's chains ([`chains`]), which atomos's own
//!   programs read, by the image builder.
//!
//! So both kinds of program put the same faces first for the same
//! language, and a test of `atomos-modules` holds the two renderings
//! equal for every language tag the table names.
//!
//! **What the table says.** The interface's face ([`INTERFACE`]) first
//! wherever `sans-serif` is asked for, the serif face ([`SERIF`]) wherever
//! `serif` is, the monospace face ([`MONOSPACE`]) wherever `monospace` is
//! -- each first for what it holds, the language's face after it. Then,
//! for Han, the region's own forms: a Japanese, a Korean, a Simplified and
//! a Traditional Chinese text each the face of its region ([`HAN`]), where
//! fontconfig, by coverage alone, gives every one of them the first face of
//! the collection, the Japanese. Urdu, Pashto and Sindhi take Noto Sans
//! Arabic ([`ARABIC`]), so that a word is drawn in one face. Every other
//! script has one face the image carries, which is found by its coverage.
//!
//! The owner chose the Adwaita faces for the interface: Adwaita Sans first
//! and Adwaita Mono for fixed width, once the image lays them; until then
//! the table keeps the faces the image carries, Cantarell, `DejaVu` Serif
//! and `DejaVu` Sans Mono.

use crate::{Chain, Generic, Script};

/// The interface's face, which every app of the desktop asks for by name,
/// and the first face of `sans-serif`, which a web page asks for: first for
/// what it holds -- Latin, Greek, Cyrillic -- the language's face after it.
/// Chromium asks with the page's language only for what a run's first face
/// lacks, and a first face with every script's letters would keep them all:
/// `DejaVu` Sans would draw a page's Urdu, and its smileys, which it holds in
/// black, as it draws them in every other language.
pub const INTERFACE: &str = "Cantarell";

/// The monospace face: first for what it holds wherever monospace is asked
/// for, the language's face after it. fontconfig would otherwise put a face
/// that covers the language before it, a Latin letter of a Japanese
/// terminal in the CJK face's form.
pub const MONOSPACE: &str = "DejaVu Sans Mono";

/// The serif face: first for what it holds wherever `serif` is asked for,
/// the language's face after it, as the monospace face is: fontconfig
/// would otherwise rank a face that covers the language before it, a Latin
/// letter of a Hebrew or a Thai text in a serif face the image carries for
/// documents.
pub const SERIF: &str = "DejaVu Serif";

/// A face put first for the languages whose text it draws in their own
/// forms, or whole: the face, and the language tags as fontconfig is handed
/// them -- GTK's (Pango's) from the locale, `zh-cn`; Chromium's from a
/// page's or the browser's language, `zh-CN`, `zh-Hans` -- compared whole,
/// as fontconfig compares a language without regard to case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Preference {
    /// The face.
    pub family: &'static str,
    /// The language tags whose text takes it, lower-case.
    pub languages: &'static [&'static str],
}

/// Han by region: each language's own forms, the Japanese for every other
/// text, as the collection opens first.
pub const HAN: [Preference; 5] = [
    Preference {
        family: "Noto Sans CJK JP",
        languages: &["ja", "ja-jp"],
    },
    Preference {
        family: "Noto Sans CJK KR",
        languages: &["ko", "ko-kr", "ko-kp"],
    },
    Preference {
        family: "Noto Sans CJK SC",
        languages: &[
            "zh",
            "zh-cn",
            "zh-sg",
            "zh-hans",
            "zh-hans-cn",
            "zh-hans-sg",
        ],
    },
    Preference {
        family: "Noto Sans CJK TC",
        languages: &["zh-tw", "zh-hant", "zh-hant-tw"],
    },
    Preference {
        family: "Noto Sans CJK HK",
        languages: &["zh-hk", "zh-mo", "zh-hant-hk", "zh-hant-mo"],
    },
];

/// The Arabic-script languages whose letters `DejaVu` Sans has not all of --
/// Urdu's `\u{6c1}`, `\u{6d2}` and `\u{6d3}`, Pashto's `\u{6cd}`, Sindhi's
/// `\u{6fe}`, read from the catalogues (2026-12-26) -- drawn whole in Noto
/// Sans Arabic, so that no word of theirs changes face: fontconfig ranks it
/// first for Urdu and Pashto by its coverage, but `DejaVu` Sans first for
/// Sindhi.
pub const ARABIC: Preference = Preference {
    family: "Noto Sans Arabic",
    languages: &[
        "ur", "ur-pk", "ur-in", "ps", "ps-af", "ps-pk", "sd", "sd-pk", "sd-in",
    ],
};

/// Every face put first for its languages: Han by region, then [`ARABIC`].
pub fn preferences() -> impl Iterator<Item = &'static Preference> {
    HAN.iter().chain(std::iter::once(&ARABIC))
}

/// The family `generic` asks first, for every language: [`INTERFACE`],
/// [`SERIF`] or [`MONOSPACE`].
#[must_use]
pub const fn first(generic: Generic) -> &'static str {
    match generic {
        Generic::SansSerif => INTERFACE,
        Generic::Serif => SERIF,
        Generic::Monospace => MONOSPACE,
    }
}

/// The families `generic` asks in order for a text in `language` -- a tag
/// in small letters, empty for a text of no language the table names --
/// before the faces are searched by coverage: its first family, then the
/// face a preference puts first for the language. fontconfig's order says
/// the same: each preference's face put before the generic family, after
/// the first family a rule put there before it.
#[must_use]
pub fn asked(generic: Generic, language: &str) -> Vec<&'static str> {
    let mut families = vec![first(generic)];
    families.extend(
        preferences()
            .filter(|preference| preference.languages.contains(&language))
            .map(|preference| preference.family),
    );
    families
}

/// The table rendered as the font index's chains: for each generic family
/// the families it asks for any language, and for each language tag a
/// preference names the families it asks for that language ([`asked`]),
/// each for any script and each naming only a family of `carried`, the
/// families the image carries -- a family the image does not carry is asked
/// for by no program of it, as fontconfig passes over a family it does not
/// have. A chain left naming none is none.
#[must_use]
pub fn chains(carried: &[&str]) -> Vec<Chain> {
    let languages = std::iter::once("")
        .chain(preferences().flat_map(|preference| preference.languages.iter().copied()));
    let mut chains = Vec::new();
    for language in languages {
        for generic in Generic::ALL {
            let families: Vec<String> = asked(generic, language)
                .into_iter()
                .filter(|family| carried.contains(family))
                .map(str::to_owned)
                .collect();
            if !families.is_empty() {
                chains.push(Chain {
                    generic,
                    script: Script::ANY,
                    language: language.to_owned(),
                    families,
                });
            }
        }
    }
    chains
}

#[cfg(test)]
mod tests {
    use super::{ARABIC, HAN, INTERFACE, MONOSPACE, SERIF, asked, chains, first, preferences};
    use crate::tests::face;
    use crate::{Generic, Index, Request, Script, Style, read, write};

    /// Every family the table names, as an image that carries them all.
    fn every_family() -> Vec<&'static str> {
        [INTERFACE, SERIF, MONOSPACE]
            .into_iter()
            .chain(preferences().map(|preference| preference.family))
            .collect()
    }

    /// Verifies: REQ-FONTINDEX-7. Technique: exhaustive. Oracle:
    /// specification (each generic family's first face for any language,
    /// and for each language a preference names that face after it).
    #[test]
    fn each_language_asks_its_generic_s_first_face_then_its_own() {
        let carried = every_family();
        let all = chains(&carried);
        let languages: usize = preferences()
            .map(|preference| preference.languages.len())
            .sum();
        assert_eq!(all.len(), 3 * (1 + languages));
        for chain in &all {
            assert_eq!(chain.script, Script::ANY);
            assert_eq!(chain.families, asked(chain.generic, &chain.language));
            assert_eq!(chain.families[0], first(chain.generic));
        }
        let of = |generic: Generic, language: &str| {
            all.iter()
                .find(|chain| chain.generic == generic && chain.language == language)
                .map(|chain| chain.families.clone())
        };
        assert_eq!(of(Generic::SansSerif, ""), Some(vec![INTERFACE.to_owned()]));
        assert_eq!(of(Generic::Serif, ""), Some(vec![SERIF.to_owned()]));
        assert_eq!(
            of(Generic::Monospace, "zh-hant-hk"),
            Some(vec![MONOSPACE.to_owned(), "Noto Sans CJK HK".to_owned()])
        );
        assert_eq!(
            of(Generic::SansSerif, "sd"),
            Some(vec![INTERFACE.to_owned(), ARABIC.family.to_owned()])
        );
        // A language the table does not name has no chain of its own.
        assert_eq!(of(Generic::SansSerif, "de"), None);
    }

    /// Verifies: REQ-FONTINDEX-7. Technique: partition. Oracle:
    /// specification (a family the image does not carry is named by no
    /// chain, and a chain left naming none is none).
    #[test]
    fn a_chain_names_only_the_families_the_image_carries() {
        let some = chains(&[SERIF, "Noto Sans CJK KR"]);
        assert!(some.iter().all(|chain| {
            chain
                .families
                .iter()
                .all(|family| family == SERIF || family == "Noto Sans CJK KR")
        }));
        let korean = some
            .iter()
            .find(|chain| chain.generic == Generic::SansSerif && chain.language == "ko")
            .expect("Korean's own chain");
        assert_eq!(korean.families, ["Noto Sans CJK KR"]);
        assert!(
            !some
                .iter()
                .any(|chain| chain.generic == Generic::SansSerif && chain.language.is_empty())
        );
        assert_eq!(chains(&[]), Vec::new());
    }

    /// Verifies: REQ-FONTINDEX-7. Technique: exhaustive. Oracle:
    /// specification (no language tag is two preferences', so that a
    /// language's face is one; every tag is in small letters, as fontconfig
    /// is handed it).
    #[test]
    fn no_language_is_two_faces_and_every_tag_is_small() {
        let mut tags: Vec<&str> = preferences()
            .flat_map(|preference| preference.languages.iter().copied())
            .collect();
        assert!(tags.iter().all(|tag| *tag == tag.to_ascii_lowercase()));
        let count = tags.len();
        tags.sort_unstable();
        tags.dedup();
        assert_eq!(tags.len(), count);
        assert_eq!(HAN.len(), 5);
    }

    /// Verifies: REQ-FONTINDEX-7. Technique: exhaustive. Oracle:
    /// specification (decision 0254 section 5: Han in each region's own
    /// forms; fontconfig, by coverage alone, gives every Han text the
    /// collection's first face, the Japanese).
    ///
    /// An image of the interface's face and the CJK collection's five
    /// regional faces, the Japanese first, indexed with the table's chains:
    /// a Han character in every tag of each region's languages, in any case
    /// and with GTK's underscore, is drawn in that region's face, under each
    /// generic family; Latin in the generic's first face where it holds it;
    /// a Han text of no language, or one the table does not name, in the
    /// collection's first face, by coverage. The breaker: the index without
    /// the table's chains draws every region's Han in the Japanese face.
    #[test]
    fn han_is_drawn_in_its_region_s_face_by_its_language() {
        let han = vec![(0x3000, 0x303f), (0x4e00, 0x9fff)];
        let mut faces = vec![face(
            "/usr/share/fonts/c.otf",
            INTERFACE,
            vec![(0x20, 0x7e)],
        )];
        for (place, region) in HAN.iter().enumerate() {
            let mut regional = face(
                "/usr/share/fonts/noto/NotoSansCJK-VF.otf.ttc",
                region.family,
                han.clone(),
            );
            regional.index = u32::try_from(place).expect("five faces");
            faces.push(regional);
        }
        let carried: Vec<&str> = faces.iter().map(|face| face.family.as_str()).collect();
        let chained = write(&Index::new(faces.clone(), chains(&carried)).expect("an index"));
        let unchained = write(&Index::new(faces, Vec::new()).expect("an index"));
        let (chained, unchained) = (
            read(&chained).expect("an index"),
            read(&unchained).expect("an index"),
        );
        let drawn = |view: &crate::View<'_>, character: char, generic: Generic, language: &str| {
            let request = Request {
                generic,
                script: Script::new(*b"Hani").expect("a script"),
                language,
                style: Style::NORMAL,
            };
            view.fallback(character, &request)
                .map(|face| face.family().to_owned())
        };
        let bone = '\u{9aa8}';
        for region in HAN {
            for language in region.languages {
                let shouted = language.to_ascii_uppercase().replace('-', "_");
                for generic in Generic::ALL {
                    for tag in [*language, shouted.as_str()] {
                        assert_eq!(
                            drawn(&chained, bone, generic, tag).as_deref(),
                            Some(region.family),
                            "{tag} under {}",
                            generic.word()
                        );
                    }
                }
                assert_eq!(
                    drawn(&chained, 'A', Generic::SansSerif, language).as_deref(),
                    Some(INTERFACE)
                );
                assert_eq!(
                    drawn(&unchained, bone, Generic::SansSerif, language).as_deref(),
                    Some(HAN[0].family),
                    "the breaker, {language}"
                );
            }
        }
        for language in ["", "de", "vi"] {
            assert_eq!(
                drawn(&chained, bone, Generic::SansSerif, language).as_deref(),
                Some(HAN[0].family),
                "{language:?}"
            );
        }
    }
}
