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
//! installs -- left the scripts of many of atomos's languages without a
//! face at all; Urdu, Pashto and Sindhi lost single letters, and Georgian
//! and Greek one string each -- a capital of Georgian's Mtavruli, and a
//! private-use character in the Greek credits, a defect of the catalogue
//! mended where it was (the study uifontcoverage). What this library lays
//! is every face our languages and the web need, and colour emoji
//! (D-20261226-1702): each face its project's own release as published
//! (decision 0300 point 2: fonts are taken as their makers' binaries),
//! never a distribution's build of it, the emoji among them
//! (D-20261230-2239):
//!
//! - **Nineteen script faces** ([`FACES`]), each from its family's own
//!   release, its unhinted variable file -- every weight in one file,
//!   Shavian's one static Regular aside, which upstream publishes alone;
//! - **Noto Sans CJK**, one OpenType collection of its five regional
//!   faces, Japanese, Korean, Simplified and Traditional Chinese and Hong
//!   Kong's, every weight, from noto-cjk's tagged release;
//! - **The documents' faces** ([`DOCUMENT_FACES`]), on a desktop alone,
//!   whose documents the PDF engine draws: the serif faces of Hebrew,
//!   Devanagari and Thai, each from its family's release, and Noto Serif
//!   CJK's collection from noto-cjk's, which the engine's substitutes draw a
//!   document's serif fonts in where it embeds none (decision 0254 section
//!   5). The library is the image's one source of Noto's script faces: no
//!   image that lays them lists Debian's packages of them;
//! - **The licence** they are given under, SIL's Open Font License 1.1, as
//!   noto-cjk publishes its text, and a machine-readable copyright file
//!   that names every face, its release, its archive and its copyright
//!   ([`COPYRIGHT`]), where every package of the image keeps its own;
//! - **Noto Color Emoji** in its vector form, `COLRv1`, of Unicode 18.0
//!   ([`EMOJI`]), from noto-emoji's repository at its release's tag, where
//!   alone noto-emoji publishes the face.
//!
//! Each script's face is a file of the ZIP its project releases it in, at
//! the release's tag on GitHub: the archive is the download, pinned by its
//! SHA-256 and size, and the face its entry, pinned by its own
//! ([`atomos_modulekit::download::Entry`]). The archive is a build's cost
//! alone, fetched once for each version pinned and kept in the build's
//! store, read from there and never whole into memory, and it never reaches
//! a machine: what is laid is the face ([`laid`]), by the one call that lays
//! a file of a download, as the step says at the plan
//! ([`atomos_modulekit::step::Step::laying_entry`]), so that the build's
//! record and the image's bill name every face and the licence as the file
//! laid, by its own SHA-256, a file of its release's archive. The emoji's
//! face is its download itself, one object of noto-emoji's repository
//! fetched by Git's protocol and held to the SHA-256 its module pins
//! ([`atomos_modulekit::download::GitObject`]), kept in the store as every
//! download is and laid whole
//! ([`atomos_modulekit::step::Step::laying`]).
//!
//! **The order by language** ([`ORDER`], [`order`]) is written once, the
//! image's one order of faces: the interface's face, the monospace face and
//! the serif face first for what they hold, then
//! for Han the region's own forms -- a Japanese, a Korean, a Simplified and
//! a Traditional Chinese text each the face of its region --
//! where fontconfig, by coverage alone, gives every one of them the first
//! face of the collection, the Japanese. Urdu, Pashto and Sindhi take Noto
//! Sans Arabic first, so that a word is drawn in one face:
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
//! The order is one table of typed data, the font index's crate's
//! [`atomos_font_index::order`] -- each generic family's first face and
//! each language tag's face in order -- so that the image builder, which
//! links no module, renders the same table into the font index's chains
//! (roadmap M22.477). [`order`] is its rendering as fontconfig reads it;
//! a test holds the two renderings equal for every language tag the table
//! names. Each face's scripts in [`FACES`] say what the set is carried for;
//! the faces' coverage, which the font index reads of every file, says
//! which face draws a character.

use atomos_config::error::Location;
use atomos_font_index::Generic;
use atomos_font_index::order::{first, preferences};
use atomos_modulekit::build::Build;
use atomos_modulekit::download::{Entry, GitObject, Wanted};
use atomos_modulekit::effects::Place;
use atomos_modulekit::module::{Error, ModuleId};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::step::Step;

use crate::systemfile::{self, SystemFile};

/// Where the faces are laid, beside the image's others.
pub const DIRECTORY: &str = "/usr/share/fonts/noto";

/// Where the image's faces are, the packages' and this library's: what
/// the step reads for a package's face of a family it lays
/// ([`no_second_face`]).
pub const FONTS: &str = "/usr/share/fonts";

/// The ends of a font file's name, as the font index finds the faces.
const FONT_FILES: [&str; 4] = ["ttf", "otf", "ttc", "otc"];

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

/// The release of Noto Sans CJK: its tag.
pub const CJK_RELEASE: &str = "Sans2.004";

/// The release of Noto Serif CJK: its tag.
pub const SERIF_CJK_RELEASE: &str = "Serif2.003";

/// One face of the set: what fontconfig names it, the file it is laid as,
/// what it is carried for, and where it comes from -- the archive its
/// project releases it in, and its file in that archive.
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
    /// The scripts it is carried for, by their ISO 15924 codes.
    pub scripts: &'static [&'static str],
    /// Its copyright, as the face's `name` table says it (name 0).
    pub copyright: &'static str,
    /// Its release, the project's tag.
    pub release: &'static str,
    /// Its download: the ZIP its project releases at the tag, held to its
    /// SHA-256 -- a build's cost alone, kept in the build's store, never
    /// on a machine; or, for the emoji, the face itself, one object of its
    /// project's repository at the tag ([`EMOJI`]).
    pub download: Wanted,
    /// Its file in that archive, held to its own SHA-256: the face as it
    /// was reviewed. None where the download is the face.
    pub entry: Option<Entry>,
}

impl Face {
    /// Where it is laid in the image.
    #[must_use]
    pub fn path(&self) -> String {
        format!("{DIRECTORY}/{}", self.file)
    }
}

/// A face of one of Noto's script projects, from its family's own release:
/// its download's name, its family, its family's directory -- the release's
/// tag is the directory and the version, and so is its archive's name --
/// its version, its kind of build, its file as upstream names it, its
/// scripts, the year of its copyright and its project, the archive's
/// SHA-256 and size, and the face's own.
macro_rules! noto {
    ($name:literal, $family:literal, $directory:literal, $version:literal, $kind:literal,
     $file:literal, [$($script:literal),+], $year:literal, $project:literal,
     ($archive_sha256:literal, $archive_size:literal), ($sha256:literal, $size:literal)) => {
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
            release: concat!($directory, "-", $version),
            download: Wanted {
                name: $name,
                template: concat!(
                    "https://github.com/notofonts/",
                    $project,
                    "/releases/download/",
                    $directory,
                    "-",
                    $version,
                    "/",
                    $directory,
                    "-",
                    $version,
                    ".zip"
                ),
                most: $archive_size,
                sha256: Some($archive_sha256),
                git: None,
                version: Some($version),
                purl: None,
                carried: None,
                module: None,
            },
            entry: Some(Entry {
                name: concat!($directory, "/unhinted/", $kind, "/", $file),
                size: $size,
                sha256: $sha256,
            }),
        }
    };
}

/// The set, in the order of their families' names: nineteen script faces
/// and the CJK collection (uifontcoverage §3; decision 0254 §5). The emoji
/// are a face of their own ([`EMOJI`]).
pub const FACES: [Face; 20] = [
    noto!(
        "noto-sans-arabic",
        "Noto Sans Arabic",
        "NotoSansArabic",
        "v2.013",
        "variable-ttf",
        "NotoSansArabic[wdth,wght].ttf",
        ["Arab"],
        "2022",
        "arabic",
        (
            "1301aceaea84c501cf2e6dcfb3182e2328c8eae5725817fcb239672bda7154f1",
            18_777_381
        ),
        (
            "3b735d0b7f04ddd5c6a3d7fafba8d8216420d3cbbba93ded80f34ba37369de00",
            682_836
        )
    ),
    noto!(
        "noto-sans-bengali",
        "Noto Sans Bengali",
        "NotoSansBengali",
        "v3.011",
        "variable-ttf",
        "NotoSansBengali[wdth,wght].ttf",
        ["Beng"],
        "2025",
        "bengali",
        (
            "2aca24bf71665e66c32e14862ee58857dd8b8b07b6321ec7c96f3121ad6683b1",
            14_185_062
        ),
        (
            "f3d4a254574c1b93c2c98e2010818337e99c6a1351004e6da80a1e6cb841e8e2",
            372_212
        )
    ),
    CJK,
    noto!(
        "noto-sans-devanagari",
        "Noto Sans Devanagari",
        "NotoSansDevanagari",
        "v2.007",
        "variable-ttf",
        "NotoSansDevanagari[wdth,wght].ttf",
        ["Deva"],
        "2022",
        "devanagari",
        (
            "820c7da45b1e63562cb41c0a8cac5d9a4202312043a3a040ed1325857ef469b1",
            18_449_254
        ),
        (
            "9f82923465ef82fb86c6b99cbdd4947ba832fe3335948de815b18adfd75947c7",
            564_240
        )
    ),
    noto!(
        "noto-sans-ethiopic",
        "Noto Sans Ethiopic",
        "NotoSansEthiopic",
        "v2.102",
        "variable-ttf",
        "NotoSansEthiopic[wdth,wght].ttf",
        ["Ethi"],
        "2022",
        "ethiopic",
        (
            "4e3e53aa1586344ba842f310ab35c65281fa11e8cc2d259613ad06a9ae994d52",
            29_992_463
        ),
        (
            "1f79abca0ecbd8d0746cd9a5493ba6cbcc7f49ce01f3f4a44f9f482c6cc9421a",
            995_404
        )
    ),
    noto!(
        "noto-sans-georgian",
        "Noto Sans Georgian",
        "NotoSansGeorgian",
        "v2.002",
        "variable-ttf",
        "NotoSansGeorgian[wdth,wght].ttf",
        ["Geor"],
        "2022",
        "georgian",
        (
            "ad322342b3382528193d3e3133f85bc634a585a1446ac6e7689fccafa4a675bd",
            8_622_208
        ),
        (
            "80a8c24d6f7713a9f977ff29573b777a53aa1184e9a561e85fe31610819884b9",
            185_884
        )
    ),
    noto!(
        "noto-sans-gujarati",
        "Noto Sans Gujarati",
        "NotoSansGujarati",
        "v2.104",
        "variable-ttf",
        "NotoSansGujarati[wdth,wght].ttf",
        ["Gujr"],
        "2022",
        "gujarati",
        (
            "3a03d082276468516c980fdccf693e037d2a28e57f181758226af5fa2b06d550",
            31_700_229
        ),
        (
            "66b5ad0c7613ce2f5e0fd7dccecbe4891b57e295c13cf2cedc96935bfd7b4681",
            574_628
        )
    ),
    noto!(
        "noto-sans-gurmukhi",
        "Noto Sans Gurmukhi",
        "NotoSansGurmukhi",
        "v2.004",
        "variable-ttf",
        "NotoSansGurmukhi[wdth,wght].ttf",
        ["Guru"],
        "2022",
        "gurmukhi",
        (
            "a55ee5ee831ce3a4bb73bdc46bd0a02db6eb9445c370a0afbc529379ed8cea52",
            12_566_618
        ),
        (
            "7ed72759b71a49ff0179576a11d05914a378ee069b5f136a9c1cc9316ed7f7b6",
            154_552
        )
    ),
    noto!(
        "noto-sans-kannada",
        "Noto Sans Kannada",
        "NotoSansKannada",
        "v2.006",
        "variable-ttf",
        "NotoSansKannada[wdth,wght].ttf",
        ["Knda"],
        "2022",
        "kannada",
        (
            "902b1b92018f7c96862d68d0a39ef03b978203cd4c3f55d6760f597657b51c44",
            27_782_627
        ),
        (
            "9addc0d54716112ac85e11bf4f3ce5b167cb91c1337c152d854e878393b5662c",
            557_872
        )
    ),
    noto!(
        "noto-sans-khmer",
        "Noto Sans Khmer",
        "NotoSansKhmer",
        "v2.003",
        "variable-ttf",
        "NotoSansKhmer[wdth,wght].ttf",
        ["Khmr"],
        "2022",
        "khmer",
        (
            "a4cd557fce13e1e7d65fad75282852360913331d952f87f3701e7a1bf519c2ca",
            8_936_208
        ),
        (
            "63999e7fb13866e7ba21ecc23f87ff16947d38475781a7dcb3c37808782f3609",
            259_980
        )
    ),
    noto!(
        "noto-sans-malayalam",
        "Noto Sans Malayalam",
        "NotoSansMalayalam",
        "v2.104",
        "variable-ttf",
        "NotoSansMalayalam[wdth,wght].ttf",
        ["Mlym"],
        "2022",
        "malayalam",
        (
            "2ebd31e79f2893025d659def7784e0ec3557e7ff9ac105adcc82d35782913bf2",
            21_451_358
        ),
        (
            "021d71bd2437f79bdf7bcc8c6d4beec447387993fe0ae545360f79a8afe6fe4b",
            392_048
        )
    ),
    noto!(
        "noto-sans-myanmar",
        "Noto Sans Myanmar",
        "NotoSansMyanmar",
        "v2.107",
        "variable-ttf",
        "NotoSansMyanmar[wdth,wght].ttf",
        ["Mymr"],
        "2022",
        "myanmar",
        (
            "c4995ee97f1f267b46cf83734dbf18a3cfd431e387b6fe38e90279546f260c4b",
            19_571_621
        ),
        (
            "e343a0b4a348095f666ed54007a1bbde3a6d593ff6b2e3340d18c02766be7735",
            656_176
        )
    ),
    noto!(
        "noto-sans-ol-chiki",
        "Noto Sans Ol Chiki",
        "NotoSansOlChiki",
        "v2.003",
        "variable-ttf",
        "NotoSansOlChiki[wght].ttf",
        ["Olck"],
        "2022",
        "ol-chiki",
        (
            "2fa03cf0917cd560f75a23b49e3bd9ecaed596b7a8b48894d064828a972520e1",
            632_111
        ),
        (
            "cfc9cde094b69ba06c0ea60cc28b837e73d6cb518d8c54cfa79ec3e705e0d10a",
            25_024
        )
    ),
    noto!(
        "noto-sans-oriya",
        "Noto Sans Oriya",
        "NotoSansOriya",
        "v2.007",
        "variable-ttf",
        "NotoSansOriya[wdth,wght].ttf",
        ["Orya"],
        "2022",
        "oriya",
        (
            "025b637e2d391f422ae12f4eb365876ce3b195283025ababb74ecf6baae35442",
            5_454_788
        ),
        (
            "f347ec8e38979b89718c0b673e7fc532b98bbac6e7d958fc18256022c2090956",
            533_592
        )
    ),
    noto!(
        "noto-sans-shavian",
        "Noto Sans Shavian",
        "NotoSansShavian",
        "v2.001",
        "ttf",
        "NotoSansShavian-Regular.ttf",
        ["Shaw"],
        "2022",
        "shavian",
        (
            "09a0559f05135635e74f2cf1679a59c9907a3f3c6622986ea4155839426a072c",
            104_841
        ),
        (
            "d438d0b0df1fc1a70738418da70815336fa3b417b96323af7b9e3a678b9a5d56",
            6_328
        )
    ),
    noto!(
        "noto-sans-sinhala",
        "Noto Sans Sinhala",
        "NotoSansSinhala",
        "v3.000",
        "variable-ttf",
        "NotoSansSinhala[wdth,wght].ttf",
        ["Sinh"],
        "2022",
        "sinhala",
        (
            "25b2c787e0b34b82ccedce026e6519cc535394a6bd8520d5a1df45c233807d8a",
            4_300_849
        ),
        (
            "1fa6c155406689439bbe060b55ec085f25da7f0b0604e59681ae41b9bb9fedd4",
            433_652
        )
    ),
    noto!(
        "noto-sans-tamil",
        "Noto Sans Tamil",
        "NotoSansTamil",
        "v2.004",
        "variable-ttf",
        "NotoSansTamil[wdth,wght].ttf",
        ["Taml"],
        "2022",
        "tamil",
        (
            "f8284e0f200a7f29a439b4ec88280d864b2b31f8479111c5b658ba6da38b3005",
            15_229_102
        ),
        (
            "1b29b0df004da1349788834621642324210cd7eec03ab060ce28babdc5f395e7",
            224_256
        )
    ),
    noto!(
        "noto-sans-telugu",
        "Noto Sans Telugu",
        "NotoSansTelugu",
        "v2.004",
        "variable-ttf",
        "NotoSansTelugu[wdth,wght].ttf",
        ["Telu"],
        "2022",
        "telugu",
        (
            "cca2661eaecea556428c651c40b1ea078c4c7278a3c3dd84007e564fd1f669a1",
            34_868_239
        ),
        (
            "fc68d38500ce2022ccb4c01265b0f3be2183a3adcf1466d46bae81e60887869e",
            787_664
        )
    ),
    noto!(
        "noto-sans-thai",
        "Noto Sans Thai",
        "NotoSansThai",
        "v2.001",
        "variable-ttf",
        "NotoSansThai[wdth,wght].ttf",
        ["Thai"],
        "2022",
        "thai",
        (
            "fe4bcdd9afadb1b76b55bbd8b6f3109f4728bbe2d4862f4d69e998e8518c0885",
            5_778_767
        ),
        (
            "70bcda1aae0976b35ff22660b918d0f610a4bd5c7136cf7313072c0fe0186825",
            94_872
        )
    ),
    noto!(
        "noto-serif-tibetan",
        "Noto Serif Tibetan",
        "NotoSerifTibetan",
        "v2.103",
        "variable-ttf",
        "NotoSerifTibetan[wght].ttf",
        ["Tibt"],
        "2022",
        "tibetan",
        (
            "4fba4a43cd61e68bc5b3a496f708ebce2c1937df02f2c8e81c4272b2b060a896",
            21_771_020
        ),
        (
            "91f22dcbb8f53430bcae1ef994bf2ef892e4ebecefa7b3869fd6fc2bbb6aa7d3",
            1_968_044
        )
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
        template: "https://github.com/notofonts/noto-cjk/releases/download/Sans2.004/01_NotoSansCJK-OTF-VF.zip",
        most: 259_440_949,
        sha256: Some("d5e33aebad9f8a0c0896a4a29199ef85ca966134db164426c74e83e6f13c43cd"),
        git: None,
        version: Some(CJK_RELEASE),
        purl: None,
        carried: None,
        module: None,
    },
    entry: Some(Entry {
        name: "Variable/OTC/NotoSansCJK-VF.otf.ttc",
        size: 32_682_580,
        sha256: "d3d8256cdec8dbcb3552284bc6b20c734dd60c2ee9df83b5758e34807c4bac32",
    }),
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
        "v2.003",
        "variable-ttf",
        "NotoSerifHebrew[wdth,wght].ttf",
        ["Hebr"],
        "2022",
        "hebrew",
        (
            "e45c149d6c29b38b8981401f875ab4304e73a366312783c41c082eb5366d3921",
            4_539_740
        ),
        (
            "7f706322e67dd54500fe8ff02e9dd9728da1e6442b083d583efa4b07a9a6196e",
            65_584
        )
    ),
    noto!(
        "noto-serif-devanagari",
        "Noto Serif Devanagari",
        "NotoSerifDevanagari",
        "v2.006",
        "variable-ttf",
        "NotoSerifDevanagari[wdth,wght].ttf",
        ["Deva"],
        "2022",
        "devanagari",
        (
            "b823456dfaf6ef8b438eeb906da42effe01927add1e3416ecc86c99c5f1cf098",
            22_142_117
        ),
        (
            "bc80ac535c9a7000611d004a060a15af0aa91689a69009fd943f720be4df2586",
            653_808
        )
    ),
    noto!(
        "noto-serif-thai",
        "Noto Serif Thai",
        "NotoSerifThai",
        "v2.001",
        "variable-ttf",
        "NotoSerifThai[wdth,wght].ttf",
        ["Thai"],
        "2022",
        "thai",
        (
            "8ced81fd64412ac8ecadca656158ef092d26eb5ef7ce6c82749dc219f6a88fc2",
            5_689_612
        ),
        (
            "b0e508c83cde48206044f0cd293ccd9db39432902ef19213eb20c40a2b8c03eb",
            130_920
        )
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
        template: "https://github.com/notofonts/noto-cjk/releases/download/Serif2.003/02_NotoSerifCJK-OTF-VF.zip",
        most: 224_945_129,
        sha256: Some("7898cfb54156cc0d8a2f2c00d5645c573ff367d03d29085bb495966d99d2529e"),
        git: None,
        version: Some(SERIF_CJK_RELEASE),
        purl: None,
        carried: None,
        module: None,
    },
    entry: Some(Entry {
        name: "Variable/OTC/NotoSerifCJK-VF.otf.ttc",
        size: 57_488_648,
        sha256: "24720ea76c8b13e822059d155cefb0f9f6be1cfdee1e2bb67b61c96067de42c9",
    }),
};

/// What a machine's screen shows the text of, and so which faces it lays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shown {
    /// A kiosk's page or program: the screen's faces, [`FACES`] and
    /// [`EMOJI`].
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
        FACES.iter().chain(std::iter::once(&EMOJI)).chain(documents)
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

/// The release of noto-emoji the emoji are from: its tag, of Unicode 18.0.
pub const EMOJI_RELEASE: &str = "v2026-09-24-unicode18_0";

/// Noto Color Emoji in its vector form, `COLRv1` -- the form the owner was
/// shown (D-20261226-1702) -- from noto-emoji's release of Unicode 18.0:
/// every emoji of Unicode 18.0, the 19 it added among them -- U+1FAEB
/// cracking face; U+1FAF9 and U+1FAFA, the left- and rightwards thumb
/// signs, each with its five skin tones; U+1FACC monarch butterfly, U+1FADD
/// pickle, U+1F6D9 lighthouse, U+1FA8B meteor, U+1FA8C eraser and U+1FA8D
/// net with handle --, drawn sharp at every size. noto-emoji publishes the
/// face in its repository alone, as no asset of a release: the download is
/// the file `2D/fonts/Noto-COLRv1.ttf` at the release's tag, one object of
/// the repository fetched by Git's protocol, pinned by its tag, the tag's
/// commit, its path, its object's name, its size and its SHA-256
/// (D-20261230-2239; [`atomos_modulekit::download::GitObject`]). Its
/// version is 2.057 (`noto-emoji:20260911`), its copyright and family its
/// `name` table's (read 2026-12-31).
pub const EMOJI: Face = Face {
    family: "Noto Color Emoji",
    families: &["Noto Color Emoji"],
    file: "Noto-COLRv1.ttf",
    scripts: &["Zsye"],
    copyright: "Copyright 2022 Google Inc.",
    release: EMOJI_RELEASE,
    download: Wanted {
        name: "noto-color-emoji",
        template: "https://github.com/googlefonts/noto-emoji.git",
        most: 5_038_236,
        sha256: Some("b8e25ea68db82f9e4d0aee921f4420be2be39887bd5c893a2ad98710531f9d0c"),
        git: Some(GitObject {
            tag: EMOJI_RELEASE,
            commit: "e20cbc2bbec1926686be9f9bee7d1d2cfa1fea0e",
            path: "2D/fonts/Noto-COLRv1.ttf",
            object: "d1c82373d26e6949d81bbaefa4323f1e19f77262",
        }),
        version: Some(EMOJI_RELEASE),
        purl: None,
        carried: None,
        module: None,
    },
    entry: None,
};

/// The licence's text, SIL's Open Font License 1.1, as noto-cjk publishes it
/// in its release's archive, beside the collection (`CJK`'s download): no
/// download of its own.
pub const LICENCE_TEXT: Entry = Entry {
    name: "LICENSE",
    size: 4_301,
    sha256: "6a73f9541c2de74158c0e7cf6b0a58ef774f5a780bf191f2d7ec9cc53efe2bf2",
};

/// The download the licence's text is an entry of: Noto Sans CJK's.
pub const LICENCE_ARCHIVE: &str = CJK.download.name;

/// The generic families in the order [`order`] writes their first faces:
/// monospace first, so that a request for it meets its own face before a
/// rule of another generic's.
const RULED: [Generic; 3] = [Generic::Monospace, Generic::SansSerif, Generic::Serif];

/// Why the image holds [`ORDER`], as its header says.
const ORDER_BECAUSE: &str = "the order of the faces by language";

/// The order by language, as fontconfig reads it ([`ORDER`]): the monospace
/// face first wherever monospace is asked for, the interface's wherever
/// `sans-serif` is and the serif face wherever `serif` is ([`first`]),
/// then, for each preference's languages ([`preferences`]), its face
/// before the generic family -- after the face a program asked for by
/// name, or the interface's, and before every face the generic stands for.
/// Each a strong binding, so that it ranks above fontconfig's own
/// reckoning of a face's coverage of the language.
#[must_use]
pub fn order() -> String {
    let mut written = format!(
        "<?xml version=\"1.0\"?>\n\
         <!DOCTYPE fontconfig SYSTEM \"urn:fontconfig:fonts.dtd\">\n\
         <!-- Written by atomos: {ORDER_BECAUSE}, the interface's face, the \
         monospace face and the serif face first for what they hold. Changes \
         here are replaced on the next build. -->\n\
         <fontconfig>\n",
    );
    for generic in RULED {
        written.push_str(&prepended(generic.word(), None, first(generic)));
    }
    for preference in preferences() {
        for generic in Generic::ALL {
            for language in preference.languages {
                written.push_str(&prepended(
                    generic.word(),
                    Some(language),
                    preference.family,
                ));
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
/// 1.0: one paragraph for each face `shown` lays, naming its file, the
/// archive of its release and its file there -- for the emoji, the
/// repository and the path at the tag's commit --, and its copyright, and
/// the licence's, which names its text.
#[must_use]
pub fn copyright(shown: Shown) -> String {
    let faces: String = shown.faces().map(paragraph).collect();
    format!(
        "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n\
         Upstream-Name: Noto\n\
         Comment: Each face as its project publishes it, in its release's archive or in its \
         repository at the release's tag, laid by atomos.\n\
         {faces}\n\
         License: OFL-1.1\n SIL Open Font License, Version 1.1: its text is {LICENCE}, as \
         noto-cjk publishes it in {}, as {}.\n",
        CJK.download.template, LICENCE_TEXT.name
    )
}

/// The copyright file's paragraph of `face`.
fn paragraph(face: &Face) -> String {
    format!(
        "\nFiles: {}\nSource: {}\nComment: release {}\nCopyright: {}\nLicense: OFL-1.1\n",
        face.path(),
        source(face),
        face.release,
        face.copyright
    )
}

/// Where `face` is from, as its paragraph of the copyright file says it:
/// its release's archive and its file there, or its repository and its path
/// at the tag's commit.
fn source(face: &Face) -> String {
    let within = face.entry.map_or_else(
        || {
            face.download.git.map_or_else(String::new, |object| {
                format!("{} at the commit {}", object.path, object.commit)
            })
        },
        |entry| entry.name.to_owned(),
    );
    format!("{}, as {within}", face.download.template)
}

/// The input that holds `face`'s file in its archive, as its module pins
/// it, so that the step's key covers it as it covers the archive's pin:
/// `entry.<download>`, its name, its size and its SHA-256. None for a face
/// that is its download, which the download's pin keys.
fn entry_input(face: &Face) -> Option<(String, String)> {
    face.entry.map(|entry| {
        (
            format!("entry.{}", face.download.name),
            format!("{} {} {}", entry.name, entry.size, entry.sha256),
        )
    })
}

/// The mode every file the step lays is given: read by all, written by
/// none but root.
const MODE: u32 = 0o644;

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
        "Lay the faces of every script the translations and the web need",
        crate::limits::WRITES,
    )
    .declared(field, declared)
    .with(PART.0, PART.1)
    .with(SHOWS, shown.word())
    .with(
        format!("entry.{LICENCE_ARCHIVE}.licence"),
        format!(
            "{} {} {}",
            LICENCE_TEXT.name, LICENCE_TEXT.size, LICENCE_TEXT.sha256
        ),
    );
    let step = shown.faces().fold(step, |step, face| {
        let step = match face.entry {
            Some(entry) => step.laying_entry(face.download, entry, face.path(), MODE),
            None => step.laying(face.download, face.path(), MODE),
        };
        let step = match entry_input(face) {
            Some((key, value)) => step.with(key, value),
            None => step,
        };
        step.writes(Place::path(face.path()))
    });
    let step = step.laying_entry(CJK.download, LICENCE_TEXT, LICENCE, MODE);
    [COPYRIGHT, LICENCE, ORDER]
        .into_iter()
        .map(Place::path)
        .fold(step, Step::writes)
        .reads(Place::under(FONTS))
}

/// Whether `step` is a [`faces_step`].
#[must_use]
pub fn lays(step: &Step) -> bool {
    step.inputs.get(PART.0).map(String::as_str) == Some(PART.1)
}

/// Do a [`faces_step`]: every face first, and the licence, each its file
/// out of its release's archive, laid where the step says by the one call
/// that lays a file of a download ([`Build::lay_entry`]: the archive held
/// to its pin, the file found by its name and held to its own) -- the emoji
/// the download itself, laid whole ([`Build::lay`], held to its pin) --;
/// then the copyright file and the order.
///
/// # Errors
///
/// [`Error`] naming the step's module: a step that says no faces, a
/// package's face of a family it lays ([`no_second_face`]), a download the
/// build does not have, an archive or a file that is not the one pinned,
/// or a file it could not lay.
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
    no_second_face(build.image, module, shown)?;
    let entries = shown
        .faces()
        .map(|face| (face.download.name, face.entry))
        .chain(std::iter::once((LICENCE_ARCHIVE, Some(LICENCE_TEXT))));
    for (name, entry) in entries {
        match &entry {
            Some(entry) => build.lay_entry(step, name, entry)?,
            None => build.lay(step, name)?,
        };
    }
    build
        .image
        .write(COPYRIGHT, copyright(shown).as_bytes(), MODE)
        .map_err(|error| Error::tree(module, format!("laying {COPYRIGHT} down"), error))?;
    systemfile::install_value(
        build.image,
        &SystemFile {
            path: ORDER.to_owned(),
            contents: order(),
            because: ORDER_BECAUSE.to_owned(),
        },
    )
}

/// Refuse a face a package laid beneath [`FONTS`] -- anywhere but the very
/// paths `shown` lays, which the step writes over, and so in
/// [`DIRECTORY`] too -- of a family `shown` lays: the library is the image's
/// one source of its families (D-20261226-2153; the coordinator's ruling
/// of 2026-12-27), and fontconfig and the font index would each hold two
/// faces of one family from two releases, the one they took unsaid. Each
/// family as atomos-font, the one reader of TrueType and OpenType, reads it
/// for the font index, every face of a collection; a file it cannot read
/// is the font index's to refuse, at the build's end.
///
/// # Errors
///
/// [`Error::Unsupported`] naming `module`, the file, its family and the
/// library's face of it.
pub fn no_second_face(image: &Rootfs, module: ModuleId, shown: Shown) -> Result<(), Error> {
    let own: Vec<String> = shown
        .faces()
        .map(|face| face.path().trim_start_matches('/').to_owned())
        .collect();
    for (key, _) in image.under(FONTS) {
        let is_font_file = key.rsplit_once('.').is_some_and(|(_, end)| {
            FONT_FILES
                .iter()
                .any(|known| end.eq_ignore_ascii_case(known))
        });
        if own.iter().any(|laid| *laid == key) || !is_font_file {
            continue;
        }
        let path = format!("/{key}");
        let Some(faces) = image
            .read(&path)
            .and_then(|bytes| atomos_font::facts::faces(&path, bytes).ok())
        else {
            continue;
        };
        for face in faces {
            if let Some(laid) = shown
                .faces()
                .find(|laid| laid.families.contains(&face.family.as_str()))
            {
                return Err(Error::Unsupported {
                    module,
                    problem: format!(
                        "{path}, a package's face, is of {}, which the fonts library lays from \
                         its project's release as {}: the image takes each of those families \
                         from the library alone, so the package that lays it is to be left out",
                        face.family,
                        laid.path()
                    ),
                });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use atomos_config::error::Location;
    use atomos_font_index::Generic;
    use atomos_font_index::order::{
        ARABIC, HAN, INTERFACE, MONOSPACE, SERIF, asked, chains, first, preferences,
    };
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Error;
    use atomos_modulekit::rootfs::Rootfs;
    use atomos_modulekit::sandbox::Refusing;
    use atomos_modulekit::sources::Sources;
    use atomos_modulekit::written::Written;

    use super::{
        CJK, DOCUMENT_FACES, EMOJI, FACES, LICENCE, LICENCE_ARCHIVE, LICENCE_TEXT, ORDER_BECAUSE,
        SHOWS, Shown, copyright, entry_input, faces_step, laid, no_second_face, order, prepended,
    };

    /// Whether `text` is a SHA-256 as a module pins one.
    fn is_sha256(text: &str) -> bool {
        text.len() == 64
            && text
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    }

    /// Verifies: R9.7. Technique: exhaustive. Oracle: specification.
    ///
    /// Every face is a file of a release archive its module pins: the
    /// archive a download of a name that is a word, at an address of its
    /// project's releases at its tag, of its SHA-256 and size; the file in it
    /// named below the archive's own top, never climbing out, of its own
    /// SHA-256 and size, smaller than the archive; no two faces share a
    /// name, a file or a family, and the licence is a file of a face's
    /// archive.
    #[test]
    fn every_face_is_a_release_its_module_pins_once() {
        let mut names = Vec::new();
        let mut files = Vec::new();
        let mut families = Vec::new();
        for face in Shown::ScreenAndDocuments.faces() {
            assert_eq!(face.download.checked(), Ok(()), "{face:?}");
            assert!(face.download.sha256.is_some_and(is_sha256), "{face:?}");
            assert!(!face.copyright.is_empty(), "{face:?}");
            names.push(face.download.name);
            files.push(face.file);
            families.push(face.family);
            let Some(entry) = face.entry else {
                // The face that is its download: the emoji's, the file at
                // its path in the repository at the release's tag.
                let object = face.download.git.expect("one object of a repository");
                assert_eq!(*face, EMOJI);
                assert_eq!(object.tag, face.release);
                assert!(
                    object.path.ends_with(&format!("/{}", face.file)),
                    "{face:?}"
                );
                continue;
            };
            assert!(
                face.download
                    .template
                    .starts_with("https://github.com/notofonts/")
                    && face
                        .download
                        .template
                        .contains(&format!("/releases/download/{}/", face.release))
                    && std::path::Path::new(face.download.template)
                        .extension()
                        .is_some_and(|extension| extension == "zip"),
                "{} is its project's release archive at {}",
                face.download.template,
                face.release
            );
            assert_eq!(face.download.git, None, "{face:?}");
            assert!(is_sha256(entry.sha256), "{face:?}");
            assert!(entry.size < face.download.most, "{face:?}");
            assert!(entry.name.ends_with(&format!("/{}", face.file)), "{face:?}");
            assert!(
                entry
                    .name
                    .split('/')
                    .all(|part| !matches!(part, "" | "." | "..")),
                "{face:?}"
            );
        }
        assert!(is_sha256(LICENCE_TEXT.sha256));
        assert_eq!(LICENCE_ARCHIVE, CJK.download.name);
        assert!(
            FACES.contains(&CJK),
            "every machine that lays faces has the licence's archive"
        );
        for list in [&mut names, &mut files, &mut families] {
            let count = list.len();
            list.sort_unstable();
            list.dedup();
            assert_eq!(list.len(), count, "{list:?}");
        }
        assert_eq!(FACES.len(), 20);
        assert_eq!(DOCUMENT_FACES.len(), 4);
        assert_eq!(Shown::Screen.faces().count(), 21);
        assert_eq!(Shown::ScreenAndDocuments.faces().count(), 25);
    }

    /// Verifies: R9.7. Technique: exhaustive. Oracle: specification.
    ///
    /// The step that lays the faces downloads each face's archive and says
    /// each face's file in it -- its name, size and SHA-256 -- and the
    /// licence's, so that its key changes when a file pinned in an archive
    /// does; the emoji's download is its face, which its pin keys alone.
    #[test]
    fn the_step_is_keyed_by_every_archive_and_every_file_it_takes_of_one() {
        let step = faces_step(
            crate::desktop::ID,
            "desktop",
            Location { line: 1, column: 1 },
            Shown::ScreenAndDocuments,
        );
        let downloaded: Vec<&str> = step
            .downloads
            .iter()
            .map(|download| download.wanted.name)
            .collect();
        for face in Shown::ScreenAndDocuments.faces() {
            assert!(downloaded.contains(&face.download.name), "{face:?}");
            match (entry_input(face), face.entry) {
                (Some((key, value)), Some(entry)) => {
                    assert_eq!(step.inputs.get(&key), Some(&value), "{key}");
                    assert!(value.contains(entry.sha256), "{value}");
                }
                (input, entry) => {
                    assert_eq!((input, entry, *face), (None, None, EMOJI));
                    assert!(!step.inputs.contains_key("entry.noto-color-emoji"));
                }
            }
            // Laid as the file it is, where the image carries it.
            let laying = step
                .laid(face.download.name, face.entry.as_ref())
                .unwrap_or_else(|| panic!("{face:?} is laid"));
            assert_eq!(
                (laying.path.as_str(), laying.mode),
                (face.path().as_str(), 0o644)
            );
        }
        assert_eq!(downloaded.len(), 25);
        assert_eq!(
            step.inputs.get(&format!("entry.{LICENCE_ARCHIVE}.licence")),
            Some(&format!("LICENSE 4301 {}", LICENCE_TEXT.sha256))
        );
        assert_eq!(
            step.laid(LICENCE_ARCHIVE, Some(&LICENCE_TEXT))
                .map(|laying| (laying.path.as_str(), laying.mode)),
            Some((LICENCE, 0o644))
        );
        // No archive is laid whole: the one download laid whole is the
        // emoji's face, which is no archive (asked above, with no entry).
        assert!(
            step.downloads
                .iter()
                .filter(|download| download.wanted.name != EMOJI.download.name)
                .flat_map(|download| &download.layings)
                .all(|laying| laying.entry.is_some())
        );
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
        let carried: Vec<&str> = carried
            .into_iter()
            .chain(EMOJI.scripts.iter().copied())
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
    fn the_order_of_the_fonts_says_why_it_is_there_as_every_system_file_does() {
        // Requirement: the file the image's order of the faces is read from
        // opens as every system file atomos writes does: the XML
        // declaration, then a comment naming atomos and the reason the
        // module gives. Technique: example. Oracle: the module's own reason.
        assert!(
            order().starts_with(&format!(
                "<?xml version=\"1.0\"?>\n<!DOCTYPE fontconfig SYSTEM \
                 \"urn:fontconfig:fonts.dtd\">\n<!-- Written by atomos: {ORDER_BECAUSE},"
            )),
            "{}",
            order()
        );
    }

    #[test]
    fn the_order_puts_each_preferred_face_before_the_generic_for_its_languages() {
        let written = order();
        assert!(written.starts_with("<?xml version=\"1.0\"?>\n<!DOCTYPE fontconfig"));
        assert!(written.ends_with("</fontconfig>\n"));
        let monospace = prepended("monospace", None, MONOSPACE);
        let sans = prepended("sans-serif", None, INTERFACE);
        let serif = prepended("serif", None, SERIF);
        assert!(
            written.contains(&format!("<fontconfig>\n{monospace}{sans}{serif}")),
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
            for generic in Generic::ALL.map(Generic::word) {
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

    /// The families fontconfig asks for `generic` in a text of `language`
    /// under the rules `written` holds, before the faces the generic stands
    /// for: each rule whose family test is the generic, and whose language
    /// test, if any, is the language, puts its family before the generic,
    /// after the families earlier rules put there -- fontconfig's `prepend`
    /// (fonts-conf(5), "edit": insert before the matching value).
    fn fontconfig_asks(written: &str, generic: &str, language: &str) -> Vec<String> {
        let mut asked = Vec::new();
        for rule in written.split("<match target=\"pattern\">").skip(1) {
            let between = |open: &str, close: &str| {
                rule.split_once(open)
                    .and_then(|(_, rest)| rest.split_once(close))
                    .map(|(inside, _)| inside.to_owned())
            };
            let ruled_language =
                between("<test name=\"lang\" compare=\"eq\"><string>", "</string>");
            let ruled_generic = between("<test name=\"family\"><string>", "</string>");
            let family = between(
                "<edit name=\"family\" mode=\"prepend\" binding=\"strong\"><string>",
                "</string>",
            )
            .expect("every rule puts a family first");
            if ruled_generic.as_deref() == Some(generic)
                && ruled_language
                    .as_deref()
                    .is_none_or(|ruled| ruled == language)
            {
                asked.push(family);
            }
        }
        asked
    }

    /// Verifies: R9.7, REQ-FONTINDEX-7. Technique: exhaustive. Oracle:
    /// specification (addendum A of the font index's brief: the fontconfig
    /// file and the font index are two renderings of one table, held equal).
    ///
    /// For every generic family and every language tag the table names --
    /// and no language, and tags it does not name -- the families
    /// fontconfig's order asks first are the families of the font index's
    /// chain for that language, or of its chain of no language where the
    /// table names none: the same faces first in both.
    #[test]
    fn fontconfig_s_order_and_the_font_index_s_chains_are_one_table() {
        let written = order();
        let carried: Vec<&str> = Generic::ALL
            .into_iter()
            .map(first)
            .chain(preferences().map(|preference| preference.family))
            .collect();
        let chains = chains(&carried);
        let named: Vec<&str> = preferences()
            .flat_map(|preference| preference.languages.iter().copied())
            .collect();
        let languages = named
            .iter()
            .copied()
            .chain(["", "de", "en-gb", "pt-br", "ar", "fa", "he", "th", "hi"]);
        let mut compared = 0;
        for language in languages {
            for generic in Generic::ALL {
                let chain = chains
                    .iter()
                    .find(|chain| chain.generic == generic && chain.language == language)
                    .or_else(|| {
                        chains
                            .iter()
                            .find(|chain| chain.generic == generic && chain.language.is_empty())
                    })
                    .expect("every generic has a chain of no language");
                assert_eq!(
                    fontconfig_asks(&written, generic.word(), language),
                    chain.families,
                    "{} in {language:?}",
                    generic.word()
                );
                assert_eq!(chain.families, asked(generic, language));
                compared += 1;
            }
        }
        assert_eq!(compared, 3 * (named.len() + 9));
        // The breaker: a rule fontconfig reads that the table does not hold
        // is seen.
        let broken = written.replacen(
            "<string>Noto Sans CJK TC</string>",
            "<string>Noto Sans CJK JP</string>",
            1,
        );
        assert_ne!(
            fontconfig_asks(&broken, "sans-serif", "zh-tw"),
            asked(Generic::SansSerif, "zh-tw")
        );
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
    /// archive, its file there and its copyright, under the one licence,
    /// whose text it names -- the emoji by their repository and their path
    /// at the tag's commit --; a kiosk's names none of the documents' faces
    /// it does not lay.
    #[test]
    fn the_copyright_file_names_every_face_and_the_licence_s_text() {
        let written = copyright(Shown::ScreenAndDocuments);
        let screen = copyright(Shown::Screen);
        for face in DOCUMENT_FACES {
            assert!(!screen.contains(&face.path()), "{screen}");
        }
        for face in Shown::ScreenAndDocuments
            .faces()
            .filter(|face| **face != EMOJI)
        {
            let paragraph = format!(
                "Files: {}\nSource: {}, as {}\nComment: release {}\nCopyright: {}\nLicense: \
                 OFL-1.1\n",
                face.path(),
                face.download.template,
                face.entry.expect("a file of its archive").name,
                face.release,
                face.copyright
            );
            assert!(written.contains(&paragraph), "{paragraph}");
        }
        let emoji = "Files: /usr/share/fonts/noto/Noto-COLRv1.ttf\nSource: \
                     https://github.com/googlefonts/noto-emoji.git, as 2D/fonts/Noto-COLRv1.ttf \
                     at the commit e20cbc2bbec1926686be9f9bee7d1d2cfa1fea0e\nComment: release \
                     v2026-09-24-unicode18_0\nCopyright: Copyright 2022 Google Inc.\nLicense: \
                     OFL-1.1\n";
        assert!(
            written.contains(emoji) && screen.contains(emoji),
            "{written}"
        );
        assert!(written.starts_with(
            "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n"
        ));
        assert!(written.ends_with(&format!(
            "\nLicense: OFL-1.1\n SIL Open Font License, Version 1.1: its text is \
             /usr/share/doc/noto/OFL-1.1, as noto-cjk publishes it in {}, as LICENSE.\n",
            CJK.download.template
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

    /// The tables of a face of `family`: Liberation Sans's own, its `name`
    /// table one record, the family (name 1) in Windows' Unicode for
    /// English.
    fn tables_of(family: &str) -> Vec<([u8; 4], Vec<u8>)> {
        let text: Vec<u8> = family.encode_utf16().flat_map(u16::to_be_bytes).collect();
        let length = u16::try_from(text.len()).expect("a short name");
        let mut name = Vec::new();
        for field in [0_u16, 1, 18, 3, 1, 0x0409, 1, length, 0] {
            name.extend_from_slice(&field.to_be_bytes());
        }
        name.extend_from_slice(&text);
        // The table directory of ISO/IEC 14496-22 section 5.1.2: a count at
        // byte 4, then sixteen bytes a table -- its tag, checksum, offset
        // and length.
        let program = atomos_font::Face::SansRegular.program();
        let word = |at: usize, width: usize| {
            program[at..at + width]
                .iter()
                .fold(0_usize, |value, byte| value << 8 | usize::from(*byte))
        };
        (0..word(4, 2))
            .map(|table| {
                let record = 12 + 16 * table;
                let tag: [u8; 4] = program[record..record + 4].try_into().expect("a tag");
                let (offset, length) = (word(record + 8, 4), word(record + 12, 4));
                let bytes = if &tag == b"name" {
                    name.clone()
                } else {
                    program[offset..offset + length].to_vec()
                };
                (tag, bytes)
            })
            .collect()
    }

    /// A collection of a face of each of `families`, in order, laid out by
    /// atomos-font's one writer of a font file; one family is a lone face.
    fn of_families(families: &[&str]) -> Vec<u8> {
        use atomos_font::sfnt;
        let owned: Vec<Vec<([u8; 4], Vec<u8>)>> =
            families.iter().map(|family| tables_of(family)).collect();
        let tables: Vec<Vec<([u8; 4], &[u8])>> = owned
            .iter()
            .map(|font| {
                font.iter()
                    .map(|(tag, bytes)| (*tag, bytes.as_slice()))
                    .collect()
            })
            .collect();
        match tables.as_slice() {
            [one] => sfnt::write(sfnt::TRUETYPE, one),
            many => sfnt::collection(
                &many
                    .iter()
                    .map(|font| (sfnt::TRUETYPE, font.as_slice()))
                    .collect::<Vec<_>>(),
            ),
        }
        .expect("written")
    }

    /// Verifies: R9.7. Technique: partition. Oracle: specification
    /// (D-20261226-2153: the fonts library is the image's one source of the
    /// families it lays; coretech-r59).
    ///
    /// A package's face of a family the step lays -- a collection's
    /// second face as well as its first, and in the library's own folder
    /// under a name the step does not lay -- is refused, naming the file,
    /// the family and the library's face; a face of another family, a file
    /// that is no font, a font file the reader cannot read (the font
    /// index's to refuse) and the very paths the step lays are not; a
    /// family of the documents' faces only where the step lays them.
    /// Through the step, the refusal comes before any download.
    #[test]
    fn a_package_s_face_of_a_family_the_library_lays_is_refused() {
        let mut image = Rootfs::new();
        for (path, bytes) in [
            (
                "/usr/share/fonts/truetype/liberation2/LiberationSans-Regular.ttf",
                atomos_font::Face::SansRegular.program().to_vec(),
            ),
            ("/usr/share/fonts/truetype/README", b"a text".to_vec()),
            ("/usr/share/fonts/truetype/broken.TTF", b"no font".to_vec()),
            (
                "/usr/share/fonts/noto/NotoSansArabic[wdth,wght].ttf",
                of_families(&["Noto Sans Arabic"]),
            ),
            (
                "/usr/share/fonts/truetype/noto/NotoSerifHebrew-Regular.ttf",
                of_families(&["Noto Serif Hebrew"]),
            ),
        ] {
            image.write(path, &bytes, 0o644).expect("written");
        }
        let module = crate::desktop::ID;
        assert!(no_second_face(&image, module, Shown::Screen).is_ok());
        let Err(Error::Unsupported { problem, .. }) =
            no_second_face(&image, module, Shown::ScreenAndDocuments)
        else {
            panic!("the documents' Hebrew serif from a package is refused where the step lays it");
        };
        assert!(
            problem.starts_with(
                "/usr/share/fonts/truetype/noto/NotoSerifHebrew-Regular.ttf, a package's face, \
                 is of Noto Serif Hebrew, which the fonts library lays from its project's \
                 release as /usr/share/fonts/noto/NotoSerifHebrew[wdth,wght].ttf"
            ),
            "{problem}"
        );
        image
            .remove("/usr/share/fonts/truetype/noto/NotoSerifHebrew-Regular.ttf")
            .expect("removed");
        // In the library's folder, but no path the step lays.
        image
            .write(
                "/usr/share/fonts/noto/NotoSansArabic-Regular.ttf",
                &of_families(&["Noto Sans Arabic"]),
                0o644,
            )
            .expect("written");
        let Err(Error::Unsupported { problem, .. }) = no_second_face(&image, module, Shown::Screen)
        else {
            panic!("a package's face in the library's folder is refused");
        };
        assert!(
            problem.starts_with(
                "/usr/share/fonts/noto/NotoSansArabic-Regular.ttf, a package's face, is of \
                 Noto Sans Arabic, "
            ),
            "{problem}"
        );
        image
            .remove("/usr/share/fonts/noto/NotoSansArabic-Regular.ttf")
            .expect("removed");
        // A collection whose second face is of a family the library lays.
        image
            .write(
                "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
                &of_families(&["Another Han", "Noto Sans CJK KR"]),
                0o644,
            )
            .expect("written");
        let step = faces_step(
            module,
            "desktop",
            Location { line: 1, column: 1 },
            Shown::Screen,
        );
        let mut build = Build {
            image: &mut image,
            sources: &Sources::new("/nonexistent"),
            sandbox: &Refusing,
            written: &Written::default(),
        };
        let Err(Error::Unsupported { problem, .. }) = laid(&mut build, &step) else {
            panic!("a collection's regional family from a package is refused");
        };
        assert!(problem.contains(" is of Noto Sans CJK KR, "), "{problem}");
    }
}
