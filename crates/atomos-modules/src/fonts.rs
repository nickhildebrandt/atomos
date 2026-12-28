// SPDX-License-Identifier: Apache-2.0

//! The faces every script of atomos's translations and of the web needs,
//! and colour emoji, wherever a screen shows a person's text (the owner,
//! 2026-12-26 17:02: every face our languages and the web need, and colour
//! emoji, are part of the desktop's image; decision 0254 §5).
//!
//! No module of its own: what shows the text lays them -- the `desktop`
//! module for a session, the `kiosk` module for a kiosk on its graphical
//! display, never both on one machine ([`Shown`]) -- by one step this library plans
//! ([`faces_step`]) and does ([`laid`]), so that the faces, the copyright
//! file and the order have one writer on every machine. The modules that
//! call it plan legacy steps (`ci/legacy-modules.tsv`); when they declare
//! their resources (decision 0275), they declare these through this
//! library, and the order stays written here alone.
//!
//! The image's own faces before this library -- Cantarell, the interface's,
//! and `DejaVu` Sans, Serif and Sans Mono, by Debian's packages the desktop
//! installs -- cover 102 of the 135 languages atomos ships translations in;
//! 28 had no face for their script at all, Urdu, Pashto and Sindhi lost
//! single letters, and Georgian and Greek one string each -- a capital of
//! Georgian's Mtavruli, and a private-use character in the Greek credits,
//! a defect of the catalogue mended where it was (the study
//! uifontcoverage). What this library lays closes
//! every gap, each face its project's own release as published (decision
//! 0300 point 2: fonts are taken as their makers' binaries), never a
//! distribution's build of it:
//!
//! - **Nineteen script faces** ([`FACES`]) of Noto's monthly release, its
//!   unhinted variable files -- every weight in one file, Shavian's one
//!   static Regular aside, which upstream publishes alone -- downloaded at
//!   build time from the release's tag and held to the SHA-256 written here
//!   ([`atomos_modulekit::download::Wanted::sha256`]);
//! - **Noto Sans CJK**, one OpenType collection of its five regional
//!   faces, Japanese, Korean, Simplified and Traditional Chinese and Hong
//!   Kong's, every weight, from noto-cjk's tagged release;
//! - **Noto Color Emoji** in its vector form, `COLRv1`, from noto-emoji's
//!   release for Unicode 18.0, the tree's version (decision 0205);
//! - **The documents' faces** ([`DOCUMENT_FACES`]), on a desktop alone,
//!   whose documents the PDF engine draws: the serif faces of Hebrew,
//!   Devanagari and Thai of the same release, and Noto Serif CJK's
//!   collection from noto-cjk's, which the engine's substitutes draw a
//!   document's serif fonts in where it embeds none (decision 0254 section
//!   5). The library is the image's one source of Noto: no image that lays
//!   it lists Debian's packages of Noto;
//! - **The licence** they are given under, SIL's Open Font License 1.1, as
//!   noto-cjk publishes its text, and a machine-readable copyright file
//!   that names every face, its release and its copyright
//!   ([`COPYRIGHT`]), where every package of the image keeps its own.
//!
//! **The order by language** ([`ORDER`], [`order`]) is written once, the
//! image's one order of faces: the interface's face, the monospace face and
//! the serif face ([`SERIF`]) first for what they hold, then
//! for Han the region's own forms -- a Japanese, a Korean, a Simplified and
//! a Traditional Chinese text each the face of its region ([`HAN`]) --
//! where fontconfig, by coverage alone, gives every one of them the first
//! face of the collection, the Japanese. Urdu, Pashto and Sindhi take Noto
//! Sans Arabic first ([`ARABIC`]), so that a word is drawn in one face:
//! `DejaVu` Sans, which fontconfig ranks first for Sindhi, lacks a letter of
//! each of them, and every other Arabic-script language of the catalogues
//! keeps `DejaVu` Sans, which has every letter of theirs. Every other script
//! has one face of the set, which fontconfig finds by its coverage of the
//! text's language. Emoji take colour where the
//! text asks for it by fontconfig's own generic family, `emoji`, which
//! names Noto Color Emoji first. Chromium, GTK and every program that asks
//! fontconfig read this one order; fontconfig's cache of the faces is built
//! with the image's others at the build's end
//! ([`atomos_modulekit::sandbox::Cache::Fonts`]).
//!
//! The order is one table of typed data: [`INTERFACE`], [`MONOSPACE`],
//! [`preferences`] -- each language tag's face in order -- and each face's
//! scripts in [`FACES`]. Today [`order`] is its one renderer, as fontconfig
//! reads it. The UI library's font index is to be its second: the queued
//! brief uifontindex reads these same items for it (roadmap M22.613), and
//! keeps no order of its own. Until that index is built, nothing reads
//! [`Face::scripts`] but this library's tests.

use atomos_config::error::Location;
use atomos_modulekit::build::Build;
use atomos_modulekit::download::Wanted;
use atomos_modulekit::effects::Place;
use atomos_modulekit::module::{Error, ModuleId};
use atomos_modulekit::step::Step;

use crate::systemfile::{self, SystemFile};

/// Where the faces are laid, beside the image's others.
pub const DIRECTORY: &str = "/usr/share/fonts/noto";

/// Where their copyright and licence are kept, as every package of the
/// image keeps its own under `/usr/share/doc`.
pub const DOCUMENTATION: &str = "/usr/share/doc/noto";

/// The machine-readable copyright file (Debian's copyright format 1.0): every
/// face, the release it is from, its copyright and its licence.
pub const COPYRIGHT: &str = "/usr/share/doc/noto/copyright";

/// The licence's text, as its projects publish it beside their faces.
pub const LICENCE: &str = "/usr/share/doc/noto/OFL-1.1";

/// The order by language, in fontconfig's directory of configuration: after
/// `49-sansserif.conf`, which gives a request without a generic family
/// `sans-serif`, so that every request has the generic it names.
pub const ORDER: &str = "/etc/fonts/conf.d/56-atomos-faces.conf";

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
/// documents ([`DOCUMENT_FACES`]).
pub const SERIF: &str = "DejaVu Serif";

/// The generic families the order is written for: whatever a program asks
/// for comes to one of them (`49-sansserif.conf` makes it `sans-serif`).
pub const GENERICS: [&str; 3] = ["sans-serif", "serif", "monospace"];

/// The release of Noto's script faces: the monthly release's tag.
pub const NOTO_RELEASE: &str = "noto-monthly-release-2026.12.01";

/// The release of Noto Sans CJK: its tag.
pub const CJK_RELEASE: &str = "Sans2.004";

/// The release of Noto Serif CJK: its tag.
pub const SERIF_CJK_RELEASE: &str = "Serif2.003";

/// The release of Noto Color Emoji: its tag, for Unicode 18.0.
pub const EMOJI_RELEASE: &str = "v2026-09-24-unicode18_0";

/// One face of the set: what fontconfig names it, the file it is laid as,
/// what it is carried for, and its download.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Face {
    /// Its family, as fontconfig names it (the face's `name` table): a
    /// collection's first face's.
    pub family: &'static str,
    /// The family of every face its file holds, [`Self::family`] first: a
    /// collection's regional faces each their own.
    pub families: &'static [&'static str],
    /// Its file's name under [`DIRECTORY`]: upstream's own.
    pub file: &'static str,
    /// The scripts it is carried for, by their ISO 15924 codes; for emoji,
    /// `Zsye`.
    pub scripts: &'static [&'static str],
    /// Its copyright, as the face's `name` table says it (name 0).
    pub copyright: &'static str,
    /// Its release, the project's tag.
    pub release: &'static str,
    /// Its download: the file at the tag, held to its SHA-256.
    pub download: Wanted,
}

impl Face {
    /// Where it is laid in the image.
    #[must_use]
    pub fn path(&self) -> String {
        format!("{DIRECTORY}/{}", self.file)
    }
}

/// A face of Noto's monthly release: its download's name, its family, its
/// family's directory, its file as upstream names it, its kind of build,
/// its file's name in the address (the brackets escaped), its scripts, the
/// year of its copyright and its project, its SHA-256 and its size.
macro_rules! noto {
    ($name:literal, $family:literal, $directory:literal, $file:literal, $kind:literal,
     $escaped:literal, [$($script:literal),+], $year:literal, $project:literal, $sha256:literal,
     $size:literal) => {
        Face {
            family: $family,
            families: &[$family],
            file: $file,
            scripts: &[$($script),+],
            copyright: concat!(
                "Copyright ",
                $year,
                " The Noto Project Authors (https://github.com/notofonts/",
                $project,
                ")"
            ),
            release: NOTO_RELEASE,
            download: Wanted {
                name: $name,
                template: concat!(
                    "https://raw.githubusercontent.com/notofonts/notofonts.github.io/",
                    "noto-monthly-release-2026.12.01/fonts/",
                    $directory,
                    "/unhinted/",
                    $kind,
                    "/",
                    $escaped
                ),
                most: $size,
                sha256: Some($sha256),
            },
        }
    };
}

/// The set, in the order of their families' names: nineteen script faces,
/// the CJK collection and the emoji (uifontcoverage §3; decision 0254 §5).
pub const FACES: [Face; 21] = [
    EMOJI,
    noto!(
        "noto-sans-arabic",
        "Noto Sans Arabic",
        "NotoSansArabic",
        "NotoSansArabic[wdth,wght].ttf",
        "variable-ttf",
        "NotoSansArabic%5Bwdth%2Cwght%5D.ttf",
        ["Arab"],
        "2022",
        "arabic",
        "3b735d0b7f04ddd5c6a3d7fafba8d8216420d3cbbba93ded80f34ba37369de00",
        682_836
    ),
    noto!(
        "noto-sans-bengali",
        "Noto Sans Bengali",
        "NotoSansBengali",
        "NotoSansBengali[wdth,wght].ttf",
        "variable-ttf",
        "NotoSansBengali%5Bwdth%2Cwght%5D.ttf",
        ["Beng"],
        "2025",
        "bengali",
        "f3d4a254574c1b93c2c98e2010818337e99c6a1351004e6da80a1e6cb841e8e2",
        372_212
    ),
    CJK,
    noto!(
        "noto-sans-devanagari",
        "Noto Sans Devanagari",
        "NotoSansDevanagari",
        "NotoSansDevanagari[wdth,wght].ttf",
        "variable-ttf",
        "NotoSansDevanagari%5Bwdth%2Cwght%5D.ttf",
        ["Deva"],
        "2022",
        "devanagari",
        "9f82923465ef82fb86c6b99cbdd4947ba832fe3335948de815b18adfd75947c7",
        564_240
    ),
    noto!(
        "noto-sans-ethiopic",
        "Noto Sans Ethiopic",
        "NotoSansEthiopic",
        "NotoSansEthiopic[wdth,wght].ttf",
        "variable-ttf",
        "NotoSansEthiopic%5Bwdth%2Cwght%5D.ttf",
        ["Ethi"],
        "2022",
        "ethiopic",
        "1f79abca0ecbd8d0746cd9a5493ba6cbcc7f49ce01f3f4a44f9f482c6cc9421a",
        995_404
    ),
    noto!(
        "noto-sans-georgian",
        "Noto Sans Georgian",
        "NotoSansGeorgian",
        "NotoSansGeorgian[wdth,wght].ttf",
        "variable-ttf",
        "NotoSansGeorgian%5Bwdth%2Cwght%5D.ttf",
        ["Geor"],
        "2022",
        "georgian",
        "80a8c24d6f7713a9f977ff29573b777a53aa1184e9a561e85fe31610819884b9",
        185_884
    ),
    noto!(
        "noto-sans-gujarati",
        "Noto Sans Gujarati",
        "NotoSansGujarati",
        "NotoSansGujarati[wdth,wght].ttf",
        "variable-ttf",
        "NotoSansGujarati%5Bwdth%2Cwght%5D.ttf",
        ["Gujr"],
        "2022",
        "gujarati",
        "66b5ad0c7613ce2f5e0fd7dccecbe4891b57e295c13cf2cedc96935bfd7b4681",
        574_628
    ),
    noto!(
        "noto-sans-gurmukhi",
        "Noto Sans Gurmukhi",
        "NotoSansGurmukhi",
        "NotoSansGurmukhi[wdth,wght].ttf",
        "variable-ttf",
        "NotoSansGurmukhi%5Bwdth%2Cwght%5D.ttf",
        ["Guru"],
        "2022",
        "gurmukhi",
        "7ed72759b71a49ff0179576a11d05914a378ee069b5f136a9c1cc9316ed7f7b6",
        154_552
    ),
    noto!(
        "noto-sans-kannada",
        "Noto Sans Kannada",
        "NotoSansKannada",
        "NotoSansKannada[wdth,wght].ttf",
        "variable-ttf",
        "NotoSansKannada%5Bwdth%2Cwght%5D.ttf",
        ["Knda"],
        "2022",
        "kannada",
        "9addc0d54716112ac85e11bf4f3ce5b167cb91c1337c152d854e878393b5662c",
        557_872
    ),
    noto!(
        "noto-sans-khmer",
        "Noto Sans Khmer",
        "NotoSansKhmer",
        "NotoSansKhmer[wdth,wght].ttf",
        "variable-ttf",
        "NotoSansKhmer%5Bwdth%2Cwght%5D.ttf",
        ["Khmr"],
        "2022",
        "khmer",
        "63999e7fb13866e7ba21ecc23f87ff16947d38475781a7dcb3c37808782f3609",
        259_980
    ),
    noto!(
        "noto-sans-malayalam",
        "Noto Sans Malayalam",
        "NotoSansMalayalam",
        "NotoSansMalayalam[wdth,wght].ttf",
        "variable-ttf",
        "NotoSansMalayalam%5Bwdth%2Cwght%5D.ttf",
        ["Mlym"],
        "2022",
        "malayalam",
        "021d71bd2437f79bdf7bcc8c6d4beec447387993fe0ae545360f79a8afe6fe4b",
        392_048
    ),
    noto!(
        "noto-sans-myanmar",
        "Noto Sans Myanmar",
        "NotoSansMyanmar",
        "NotoSansMyanmar[wdth,wght].ttf",
        "variable-ttf",
        "NotoSansMyanmar%5Bwdth%2Cwght%5D.ttf",
        ["Mymr"],
        "2022",
        "myanmar",
        "e343a0b4a348095f666ed54007a1bbde3a6d593ff6b2e3340d18c02766be7735",
        656_176
    ),
    noto!(
        "noto-sans-ol-chiki",
        "Noto Sans Ol Chiki",
        "NotoSansOlChiki",
        "NotoSansOlChiki[wght].ttf",
        "variable-ttf",
        "NotoSansOlChiki%5Bwght%5D.ttf",
        ["Olck"],
        "2022",
        "ol-chiki",
        "cfc9cde094b69ba06c0ea60cc28b837e73d6cb518d8c54cfa79ec3e705e0d10a",
        25_024
    ),
    noto!(
        "noto-sans-oriya",
        "Noto Sans Oriya",
        "NotoSansOriya",
        "NotoSansOriya[wdth,wght].ttf",
        "variable-ttf",
        "NotoSansOriya%5Bwdth%2Cwght%5D.ttf",
        ["Orya"],
        "2022",
        "oriya",
        "f347ec8e38979b89718c0b673e7fc532b98bbac6e7d958fc18256022c2090956",
        533_592
    ),
    noto!(
        "noto-sans-shavian",
        "Noto Sans Shavian",
        "NotoSansShavian",
        "NotoSansShavian-Regular.ttf",
        "ttf",
        "NotoSansShavian-Regular.ttf",
        ["Shaw"],
        "2022",
        "shavian",
        "d438d0b0df1fc1a70738418da70815336fa3b417b96323af7b9e3a678b9a5d56",
        6_328
    ),
    noto!(
        "noto-sans-sinhala",
        "Noto Sans Sinhala",
        "NotoSansSinhala",
        "NotoSansSinhala[wdth,wght].ttf",
        "variable-ttf",
        "NotoSansSinhala%5Bwdth%2Cwght%5D.ttf",
        ["Sinh"],
        "2022",
        "sinhala",
        "1fa6c155406689439bbe060b55ec085f25da7f0b0604e59681ae41b9bb9fedd4",
        433_652
    ),
    noto!(
        "noto-sans-tamil",
        "Noto Sans Tamil",
        "NotoSansTamil",
        "NotoSansTamil[wdth,wght].ttf",
        "variable-ttf",
        "NotoSansTamil%5Bwdth%2Cwght%5D.ttf",
        ["Taml"],
        "2022",
        "tamil",
        "1b29b0df004da1349788834621642324210cd7eec03ab060ce28babdc5f395e7",
        224_256
    ),
    noto!(
        "noto-sans-telugu",
        "Noto Sans Telugu",
        "NotoSansTelugu",
        "NotoSansTelugu[wdth,wght].ttf",
        "variable-ttf",
        "NotoSansTelugu%5Bwdth%2Cwght%5D.ttf",
        ["Telu"],
        "2022",
        "telugu",
        "fc68d38500ce2022ccb4c01265b0f3be2183a3adcf1466d46bae81e60887869e",
        787_664
    ),
    noto!(
        "noto-sans-thai",
        "Noto Sans Thai",
        "NotoSansThai",
        "NotoSansThai[wdth,wght].ttf",
        "variable-ttf",
        "NotoSansThai%5Bwdth%2Cwght%5D.ttf",
        ["Thai"],
        "2022",
        "thai",
        "70bcda1aae0976b35ff22660b918d0f610a4bd5c7136cf7313072c0fe0186825",
        94_872
    ),
    noto!(
        "noto-serif-tibetan",
        "Noto Serif Tibetan",
        "NotoSerifTibetan",
        "NotoSerifTibetan[wght].ttf",
        "variable-ttf",
        "NotoSerifTibetan%5Bwght%5D.ttf",
        ["Tibt"],
        "2022",
        "tibetan",
        "91f22dcbb8f53430bcae1ef994bf2ef892e4ebecefa7b3869fd6fc2bbb6aa7d3",
        1_968_044
    ),
];

/// Noto Sans CJK: one collection of the five regional faces, every weight.
/// The face its file opens first is the Japanese.
const CJK: Face = Face {
    family: "Noto Sans CJK JP",
    families: &[
        "Noto Sans CJK JP",
        "Noto Sans CJK KR",
        "Noto Sans CJK SC",
        "Noto Sans CJK TC",
        "Noto Sans CJK HK",
    ],
    file: "NotoSansCJK-VF.otf.ttc",
    scripts: &["Hani", "Hira", "Kana", "Hang", "Bopo"],
    copyright: "\u{a9} 2014-2021 Adobe (http://www.adobe.com/), with Reserved Font Name 'Source'.",
    release: CJK_RELEASE,
    download: Wanted {
        name: "noto-sans-cjk",
        template: "https://raw.githubusercontent.com/notofonts/noto-cjk/Sans2.004/Sans/Variable/OTC/NotoSansCJK-VF.otf.ttc",
        most: 32_682_580,
        sha256: Some("d3d8256cdec8dbcb3552284bc6b20c734dd60c2ee9df83b5758e34807c4bac32"),
    },
};

/// The faces the PDF engine's substitutes take that [`FACES`] has not
/// (decision 0254 section 5; `atomos_pdf_font::substitute::DRAWN`): the
/// serif face of each script whose serifs a document asks for and Noto
/// draws -- Hebrew, Devanagari, Thai and the Han script's regions --, as
/// the engine's index chose each among Debian's Noto faces before this
/// library was the image's one source of Noto (measured 2026-12-27; the
/// coordinator's ruling of that day). Laid where documents are drawn, on a
/// desktop ([`Shown::ScreenAndDocuments`]), and never on a kiosk.
pub const DOCUMENT_FACES: [Face; 4] = [
    noto!(
        "noto-serif-hebrew",
        "Noto Serif Hebrew",
        "NotoSerifHebrew",
        "NotoSerifHebrew[wdth,wght].ttf",
        "variable-ttf",
        "NotoSerifHebrew%5Bwdth%2Cwght%5D.ttf",
        ["Hebr"],
        "2022",
        "hebrew",
        "7f706322e67dd54500fe8ff02e9dd9728da1e6442b083d583efa4b07a9a6196e",
        65_584
    ),
    noto!(
        "noto-serif-devanagari",
        "Noto Serif Devanagari",
        "NotoSerifDevanagari",
        "NotoSerifDevanagari[wdth,wght].ttf",
        "variable-ttf",
        "NotoSerifDevanagari%5Bwdth%2Cwght%5D.ttf",
        ["Deva"],
        "2022",
        "devanagari",
        "bc80ac535c9a7000611d004a060a15af0aa91689a69009fd943f720be4df2586",
        653_808
    ),
    noto!(
        "noto-serif-thai",
        "Noto Serif Thai",
        "NotoSerifThai",
        "NotoSerifThai[wdth,wght].ttf",
        "variable-ttf",
        "NotoSerifThai%5Bwdth%2Cwght%5D.ttf",
        ["Thai"],
        "2022",
        "thai",
        "b0e508c83cde48206044f0cd293ccd9db39432902ef19213eb20c40a2b8c03eb",
        130_920
    ),
    SERIF_CJK,
];

/// Noto Serif CJK: one collection of the five regional faces, every weight.
/// The face its file opens first is the Japanese.
const SERIF_CJK: Face = Face {
    family: "Noto Serif CJK JP",
    families: &[
        "Noto Serif CJK JP",
        "Noto Serif CJK KR",
        "Noto Serif CJK SC",
        "Noto Serif CJK TC",
        "Noto Serif CJK HK",
    ],
    file: "NotoSerifCJK-VF.otf.ttc",
    scripts: &["Hani", "Hira", "Kana", "Hang", "Bopo"],
    copyright: "\u{a9} 2017-2024 Adobe (http://www.adobe.com/).",
    release: SERIF_CJK_RELEASE,
    download: Wanted {
        name: "noto-serif-cjk",
        template: "https://raw.githubusercontent.com/notofonts/noto-cjk/Serif2.003/Serif/Variable/OTC/NotoSerifCJK-VF.otf.ttc",
        most: 57_488_648,
        sha256: Some("24720ea76c8b13e822059d155cefb0f9f6be1cfdee1e2bb67b61c96067de42c9"),
    },
};

/// What a machine's screen shows the text of, and so which faces it lays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shown {
    /// A kiosk's page or program: the screen's faces, [`FACES`].
    Screen,
    /// A desktop session, whose documents the PDF engine draws too: the
    /// screen's faces and the documents', [`DOCUMENT_FACES`].
    ScreenAndDocuments,
}

impl Shown {
    /// Every face it lays, the screen's first.
    pub fn faces(self) -> impl Iterator<Item = &'static Face> {
        let documents: &'static [Face] = match self {
            Self::Screen => &[],
            Self::ScreenAndDocuments => &DOCUMENT_FACES,
        };
        FACES.iter().chain(documents)
    }

    /// How a step says it, and reads it back ([`Self::said`]).
    fn word(self) -> &'static str {
        match self {
            Self::Screen => "screen",
            Self::ScreenAndDocuments => "screen and documents",
        }
    }

    /// What a step's `word` says.
    fn said(word: &str) -> Option<Self> {
        [Self::Screen, Self::ScreenAndDocuments]
            .into_iter()
            .find(|shown| shown.word() == word)
    }
}

/// Noto Color Emoji, `COLRv1`: the vector form, a quarter of the bitmap
/// form's size and sharp at any scale (uifontcoverage §3).
const EMOJI: Face = Face {
    family: "Noto Color Emoji",
    families: &["Noto Color Emoji"],
    file: "Noto-COLRv1.ttf",
    scripts: &["Zsye"],
    copyright: "Copyright 2022 Google Inc.",
    release: EMOJI_RELEASE,
    download: Wanted {
        name: "noto-color-emoji",
        template: "https://raw.githubusercontent.com/googlefonts/noto-emoji/v2026-09-24-unicode18_0/2D/fonts/Noto-COLRv1.ttf",
        most: 5_038_236,
        sha256: Some("b8e25ea68db82f9e4d0aee921f4420be2be39887bd5c893a2ad98710531f9d0c"),
    },
};

/// The licence's text, SIL's Open Font License 1.1, as noto-cjk publishes it
/// at its release (noto-emoji's beside its faces is the same file, byte for
/// byte).
pub const LICENCE_TEXT: Wanted = Wanted {
    name: "noto-licence",
    template: "https://raw.githubusercontent.com/notofonts/noto-cjk/Sans2.004/LICENSE",
    most: 4_301,
    sha256: Some("6a73f9541c2de74158c0e7cf6b0a58ef774f5a780bf191f2d7ec9cc53efe2bf2"),
};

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

/// The order by language, as fontconfig reads it ([`ORDER`]): the monospace
/// face first wherever monospace is asked for, the interface's wherever
/// `sans-serif` is and [`SERIF`] wherever `serif` is, then, for each
/// preference's languages
/// ([`preferences`]), its face before the generic family -- after the face a
/// program asked for by name, or the interface's, and before every face the
/// generic stands for. Each a strong binding, so that it ranks above
/// fontconfig's own reckoning of a face's coverage of the language.
#[must_use]
pub fn order() -> String {
    let mut written = String::from(
        "<?xml version=\"1.0\"?>\n\
         <!DOCTYPE fontconfig SYSTEM \"urn:fontconfig:fonts.dtd\">\n\
         <!-- Written by atomos: the order of the faces by language, the \
         interface's face, the monospace face and the serif face first for \
         what they hold. Changes here are replaced on the next build. -->\n\
         <fontconfig>\n",
    );
    written.push_str(&prepended("monospace", None, MONOSPACE));
    written.push_str(&prepended("sans-serif", None, INTERFACE));
    written.push_str(&prepended("serif", None, SERIF));
    for preference in preferences() {
        for generic in GENERICS {
            for language in preference.languages {
                written.push_str(&prepended(generic, Some(language), preference.family));
            }
        }
    }
    written.push_str("</fontconfig>\n");
    written
}

/// One rule of [`order`]: `family` put before `generic` with a strong
/// binding, where the language is `language` -- any, where none is named.
fn prepended(generic: &str, language: Option<&str>, family: &str) -> String {
    let language = language.map_or_else(String::new, |language| {
        format!("    <test name=\"lang\" compare=\"eq\"><string>{language}</string></test>\n")
    });
    format!(
        "  <match target=\"pattern\">\n{language}    \
         <test name=\"family\"><string>{generic}</string></test>\n    \
         <edit name=\"family\" mode=\"prepend\" binding=\"strong\"><string>{family}</string></edit>\n  \
         </match>\n"
    )
}

/// The copyright file ([`COPYRIGHT`]), in Debian's machine-readable format
/// 1.0: one paragraph for each face `shown` lays, naming its file, its
/// address at its release and its copyright, and the licence's, which names
/// its text.
#[must_use]
pub fn copyright(shown: Shown) -> String {
    let faces: String = shown.faces().map(paragraph).collect();
    format!(
        "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n\
         Upstream-Name: Noto\n\
         Comment: Each face as its project publishes it at its release, laid by atomos.\n\
         {faces}\n\
         License: OFL-1.1\n SIL Open Font License, Version 1.1: its text is {LICENCE}, as \
         {} publishes it.\n",
        LICENCE_TEXT.template
    )
}

/// The copyright file's paragraph of `face`.
fn paragraph(face: &Face) -> String {
    format!(
        "\nFiles: {}\nSource: {}\nComment: release {}\nCopyright: {}\nLicense: OFL-1.1\n",
        face.path(),
        face.download.template,
        face.release,
        face.copyright
    )
}

/// The input that marks the step laying the faces among its module's
/// ([`lays`]), and what it says there.
const PART: (&str, &str) = ("part", "faces");

/// The input that says which faces the step lays ([`Shown`]).
const SHOWS: &str = "shows";

/// The step of `module` -- the desktop's for a session, the kiosk's for a
/// kiosk on its graphical display -- that lays the faces `shown` takes, the
/// licence, the copyright file and the order, declared by its block `field`
/// at `declared`. It writes files alone, so the order puts it after every
/// step that runs a program: fontconfig's directory of configuration is its
/// package's, which the module's install brings.
#[must_use]
pub fn faces_step(module: ModuleId, field: &str, declared: Location, shown: Shown) -> Step {
    let step = Step::new(
        module,
        "Lay the faces of every script the translations and the web need, and colour emoji",
        crate::limits::WRITES,
    )
    .declared(field, declared)
    .with(PART.0, PART.1)
    .with(SHOWS, shown.word())
    .downloading(LICENCE_TEXT);
    let step = shown.faces().fold(step, |step, face| {
        step.downloading(face.download)
            .writes(Place::path(face.path()))
    });
    [COPYRIGHT, LICENCE, ORDER]
        .into_iter()
        .map(Place::path)
        .fold(step, Step::writes)
}

/// Whether `step` is a [`faces_step`].
#[must_use]
pub fn lays(step: &Step) -> bool {
    step.inputs.get(PART.0).map(String::as_str) == Some(PART.1)
}

/// Do a [`faces_step`]: every download first, the faces' and the
/// licence's; then every file laid, one way for each.
///
/// # Errors
///
/// [`Error`] naming the step's module: a step that says no faces, a
/// download the build does not have, or a file it could not lay.
pub fn laid(build: &mut Build<'_>, step: &Step) -> Result<(), Error> {
    let module = step.module;
    let shown = step
        .inputs
        .get(SHOWS)
        .and_then(|word| Shown::said(word))
        .ok_or_else(|| Error::Unsupported {
            module,
            problem: format!("a step laying the faces that says none: {SHOWS} is not one of its inputs as `faces_step` writes them"),
        })?;
    let downloads = shown
        .faces()
        .map(|face| (face.path(), face.download.name))
        .chain(std::iter::once((LICENCE.to_owned(), LICENCE_TEXT.name)));
    let mut written = Vec::new();
    for (path, name) in downloads {
        let bytes = build
            .downloaded(name)
            .map_err(|refusal| Error::download(module, name, refusal))?;
        written.push((path, bytes));
    }
    written.push((COPYRIGHT.to_owned(), copyright(shown).into_bytes()));
    for (path, bytes) in written {
        build
            .image
            .write(&path, &bytes, 0o644)
            .map_err(|error| Error::tree(module, format!("laying {path} down"), error))?;
    }
    systemfile::install_value(
        build.image,
        &SystemFile {
            path: ORDER.to_owned(),
            contents: order(),
            because: "the order of the faces by language".to_owned(),
        },
    )
}

#[cfg(test)]
mod tests {
    use atomos_config::error::Location;
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Error;
    use atomos_modulekit::rootfs::Rootfs;
    use atomos_modulekit::sandbox::Refusing;
    use atomos_modulekit::sources::Sources;
    use atomos_modulekit::written::Written;

    use super::{
        ARABIC, CJK, DOCUMENT_FACES, FACES, GENERICS, HAN, INTERFACE, LICENCE_TEXT, MONOSPACE,
        SERIF, SHOWS, Shown, copyright, faces_step, laid, order, preferences, prepended,
    };

    /// Verifies: R9.7. Technique: exhaustive. Oracle: specification.
    ///
    /// Every face is a download its module pins: a name that is a word, an
    /// address at its project's tag, its SHA-256 and its size; no two
    /// faces share a name, a file or a family.
    #[test]
    fn every_face_is_a_release_its_module_pins_once() {
        let mut names = Vec::new();
        let mut files = Vec::new();
        let mut families = Vec::new();
        for face in Shown::ScreenAndDocuments.faces() {
            assert_eq!(face.download.checked(), Ok(()), "{face:?}");
            assert!(face.download.sha256.is_some(), "{face:?}");
            assert!(
                face.download.template.contains(face.release),
                "{} is fetched at its release {}",
                face.download.template,
                face.release
            );
            assert!(!face.copyright.is_empty(), "{face:?}");
            names.push(face.download.name);
            files.push(face.file);
            families.push(face.family);
        }
        assert_eq!(LICENCE_TEXT.checked(), Ok(()));
        for list in [&mut names, &mut files, &mut families] {
            let count = list.len();
            list.sort_unstable();
            list.dedup();
            assert_eq!(list.len(), count, "{list:?}");
        }
        assert_eq!(FACES.len(), 21);
        assert_eq!(DOCUMENT_FACES.len(), 4);
        assert_eq!(Shown::Screen.faces().count(), 21);
        assert_eq!(Shown::ScreenAndDocuments.faces().count(), 25);
    }

    /// Verifies: R9.7. Technique: exhaustive. Oracle: specification.
    ///
    /// The study's set: nineteen script faces, the CJK collection and the
    /// emoji, every script of the 33 languages the image could not draw.
    #[test]
    fn the_set_carries_every_script_the_study_found_without_a_face() {
        let carried: Vec<&str> = FACES
            .iter()
            .flat_map(|face| face.scripts.iter().copied())
            .collect();
        for script in [
            "Hani", "Hira", "Kana", "Hang", "Deva", "Beng", "Guru", "Gujr", "Orya", "Taml", "Telu",
            "Knda", "Mlym", "Sinh", "Thai", "Mymr", "Khmr", "Tibt", "Ethi", "Arab", "Geor", "Olck",
            "Shaw", "Zsye",
        ] {
            assert!(carried.contains(&script), "{script} is carried");
        }
    }

    /// Verifies: R9.7. Technique: exhaustive, syntax. Oracle: specification.
    ///
    /// The order: the monospace face first wherever monospace is asked
    /// for, the interface's wherever `sans-serif` is, [`SERIF`] wherever
    /// `serif` is, then each preferred face -- each region's, Arabic's -- for each
    /// of its languages, under every generic family; and the rule a
    /// language is written in has the language, the generic and the face,
    /// in fontconfig's form.
    #[test]
    fn the_order_puts_each_preferred_face_before_the_generic_for_its_languages() {
        let written = order();
        assert!(written.starts_with("<?xml version=\"1.0\"?>\n<!DOCTYPE fontconfig"));
        assert!(written.ends_with("</fontconfig>\n"));
        let first = prepended("monospace", None, MONOSPACE);
        let second = prepended("sans-serif", None, INTERFACE);
        let third = prepended("serif", None, SERIF);
        assert!(
            written.contains(&format!("<fontconfig>\n{first}{second}{third}")),
            "{written}"
        );
        assert_eq!(
            prepended("serif", Some("zh-tw"), "Noto Sans CJK TC"),
            "  <match target=\"pattern\">\n    \
             <test name=\"lang\" compare=\"eq\"><string>zh-tw</string></test>\n    \
             <test name=\"family\"><string>serif</string></test>\n    \
             <edit name=\"family\" mode=\"prepend\" binding=\"strong\"><string>Noto Sans CJK \
             TC</string></edit>\n  </match>\n"
        );
        let mut rules = 3;
        for preference in preferences() {
            for generic in GENERICS {
                for language in preference.languages {
                    assert!(
                        written.contains(&prepended(generic, Some(language), preference.family)),
                        "{language} under {generic}"
                    );
                    rules += 1;
                }
            }
        }
        assert_eq!(written.matches("<match ").count(), rules);
    }

    /// Verifies: R9.7. Technique: exhaustive. Oracle: specification.
    ///
    /// Every region's face is a face of the collection the set carries,
    /// Arabic's is a face of the set, and no language is two faces'.
    #[test]
    fn every_language_has_one_preference_and_its_face_is_the_set_s() {
        let mut languages: Vec<&str> = preferences()
            .flat_map(|preference| preference.languages.iter().copied())
            .collect();
        let count = languages.len();
        languages.sort_unstable();
        languages.dedup();
        assert_eq!(languages.len(), count);
        for region in HAN {
            assert!(region.family.starts_with("Noto Sans CJK "), "{region:?}");
        }
        for preference in preferences() {
            assert!(
                preference
                    .languages
                    .iter()
                    .all(|language| *language == language.to_ascii_lowercase()),
                "{preference:?}"
            );
        }
        assert_eq!(HAN[0].family, CJK.family);
        assert!(FACES.iter().any(|face| face.family == ARABIC.family));
    }

    /// Verifies: R9.7. Technique: exhaustive, syntax. Oracle: specification.
    ///
    /// The copyright file names every face laid with its release, its
    /// address and its copyright, under the one licence, whose text it
    /// names; a kiosk's names none of the documents' faces it does not lay.
    #[test]
    fn the_copyright_file_names_every_face_and_the_licence_s_text() {
        let written = copyright(Shown::ScreenAndDocuments);
        let screen = copyright(Shown::Screen);
        for face in DOCUMENT_FACES {
            assert!(!screen.contains(&face.path()), "{screen}");
        }
        for face in Shown::ScreenAndDocuments.faces() {
            let paragraph = format!(
                "Files: {}\nSource: {}\nComment: release {}\nCopyright: {}\nLicense: OFL-1.1\n",
                face.path(),
                face.download.template,
                face.release,
                face.copyright
            );
            assert!(written.contains(&paragraph), "{paragraph}");
        }
        assert!(written.starts_with(
            "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n"
        ));
        assert!(written.ends_with(&format!(
            "\nLicense: OFL-1.1\n SIL Open Font License, Version 1.1: its text is \
             /usr/share/doc/noto/OFL-1.1, as {} publishes it.\n",
            LICENCE_TEXT.template
        )));
    }

    /// Verifies: R9.7. Technique: error guessing -- a step that says faces
    /// no [`Shown`] is, which [`faces_step`] never writes. Oracle:
    /// specification -- such a step is refused naming its module and lays
    /// nothing.
    #[test]
    fn a_step_that_says_no_faces_it_knows_is_refused_and_lays_nothing() {
        let step = faces_step(
            crate::desktop::ID,
            "desktop",
            Location { line: 1, column: 1 },
            Shown::Screen,
        )
        .with(SHOWS, "every");
        let mut image = Rootfs::new();
        let mut build = Build {
            image: &mut image,
            sources: &Sources::new("/nonexistent"),
            sandbox: &Refusing,
            written: &Written::default(),
        };
        let Err(Error::Unsupported { module, problem }) = laid(&mut build, &step) else {
            panic!("a step that says no faces it knows is refused");
        };
        assert_eq!(module, crate::desktop::ID);
        assert!(problem.contains(SHOWS), "{problem}");
        assert!(image.changes().is_empty());
    }
}
