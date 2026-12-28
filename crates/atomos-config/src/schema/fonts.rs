// SPDX-License-Identifier: Apache-2.0

//! A project's own fonts, which an image that shows text carries beside its
//! own (D-20261227-1526-29: no Fonts app; fonts are brought into an image
//! by a module).
//!
//! What shows text names them -- a desktop's `fonts`, a graphical kiosk's
//! `fonts`, the same entries on each (the rulebook's S-BLOCK-3) -- so that
//! an image without a screen carries none by construction. Each entry is a
//! font file of the project, the licence the project has it under and the
//! embedding right its maker states in it. The file is read by the one
//! reader of fonts, `atomos_font` ([`Font::checked`]): `validate` and the
//! build alike refuse a file that is no TrueType or OpenType font or
//! collection, and one whose faces state another right than the entry
//! names -- the entry names it so that whoever reads the project, and the
//! image's bill of materials, knows what a document made on the machine may
//! embed of the face, and the font holds the project to its word.
//!
//! The faces are laid where every program of the image finds them -- the
//! session's apps and the kiosk's and the desktop's browser through
//! fontconfig and its cache, which the build makes last over the finished
//! tree with the image's other caches (`atomos_modules::project_fonts`) --
//! and where the PDF engine's index of the machine's fonts walks.

use std::str::FromStr;

use atomos_font::{Held, Permission};
use atomos_yaml::Spanned;
use serde::{Deserialize, Deserializer};

use crate::error::Error;
use crate::schema::registry::{Absence, Block, Described, Field, Kind, Shape, Shaped, Value, Word};

/// Where a project's fonts are laid in the image: a directory of their own
/// below the one every program's fontconfig reads, `/usr/share/fonts`, so
/// that none is laid over a file of a package's.
pub const DIRECTORY: &str = "/usr/share/fonts/project";

/// A font of the project's.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Font {
    /// The font file, a path on the build machine, relative to the file
    /// that names it: a TrueType or OpenType font, or a collection of them.
    /// Laid under its own name, which no other font of the image's shares.
    pub file: Spanned<String>,

    /// The licence the project has the font under, an SPDX licence
    /// expression: `OFL-1.1`, `Apache-2.0`, or a maker's own terms as
    /// `LicenseRef-` and a name. Held to the expression's grammar alone:
    /// an identifier off the SPDX License List of an identifier's shape is
    /// read as written. What the image's bill of materials says it is
    /// under.
    pub licence: Spanned<Licence>,

    /// What a document made on the machine may do with the font, as its
    /// maker states it in the font (OpenType's `fsType`): `installable`,
    /// `editable`, `preview_and_print` or `restricted`. Every face of the
    /// file states it, or the font is refused.
    pub embedding: Spanned<Embedding>,
}

impl Described for Font {
    const BLOCK: &'static Block = {
        let (file, licence, embedding) = match None::<&Self> {
            Some(Self {
                file,
                licence,
                embedding,
            }) => (Some(file), Some(licence), Some(embedding)),
            None => (None, None, None),
        };
        &Block {
            name: "Font",
            help: "A font of the project's.",
            closed: true,
            fields: &[
                Field::of(
                    file,
                    "file",
                    Kind::Fact,
                    Absence::Refused("the font file; atomos cannot know which the project means"),
                    "The font file, a path on the build machine, relative to the file that names \
                        it: a TrueType or OpenType font, or a collection of them. Laid under its \
                        own name, which no other font of the image's shares.",
                ),
                Field::of(
                    licence,
                    "licence",
                    Kind::Fact,
                    Absence::Refused(
                        "the licence the project has the font under; atomos cannot know it, and \
                            the image's bill of materials says it",
                    ),
                    "The licence the project has the font under, an SPDX licence expression: \
                        `OFL-1.1`, `Apache-2.0`, or a maker's own terms as `LicenseRef-` and a \
                        name. Held to the expression's grammar alone: an identifier off the SPDX \
                        License List of an identifier's shape is read as written. What the \
                        image's bill of materials says it is under.",
                ),
                Field::of(
                    embedding,
                    "embedding",
                    Kind::Fact,
                    Absence::Refused(
                        "the embedding right the font's maker states in it, which the entry \
                            names so that the project says what a document may embed",
                    ),
                    "What a document made on the machine may do with the font, as its maker \
                        states it in the font (OpenType's `fsType`): `installable`, `editable`, \
                        `preview_and_print` or `restricted`. Every face of the file states it, \
                        or the font is refused.",
                ),
            ],
        }
    };
}

impl Font {
    /// The name it is laid under: its file's own.
    #[must_use]
    pub fn name(&self) -> &str {
        self.file
            .value
            .rsplit('/')
            .next()
            .unwrap_or(&self.file.value)
    }

    /// Where it is laid in the image: [`DIRECTORY`] and [`Font::name`].
    #[must_use]
    pub fn path(&self) -> String {
        format!("{DIRECTORY}/{}", self.name())
    }

    /// The faces of `program`, the bytes of [`Font::file`], each read by
    /// the one reader of fonts and held to the right the entry names.
    ///
    /// # Errors
    ///
    /// [`Unchecked`] where `program` is no font that reader reads, or where
    /// a face of it states another embedding right than
    /// [`Font::embedding`].
    pub fn checked(&self, program: &[u8]) -> Result<Vec<Held>, Unchecked> {
        checked(program, self.embedding.value.0)
    }
}

/// The faces of the font file `program`, each read by the one reader of
/// fonts and held to the usage permission `named`: what `validate` and the
/// build both hold a project's font to.
///
/// # Errors
///
/// [`Unchecked`] where `program` is no font that reader reads, or where a
/// face of it states another permission than `named`.
pub fn checked(program: &[u8], named: Permission) -> Result<Vec<Held>, Unchecked> {
    let held = atomos_font::faces(program).map_err(Unchecked::Unread)?;
    match held.iter().find(|face| face.embedding.permission != named) {
        Some(face) => Err(Unchecked::Embedding {
            family: face.family.clone(),
            style: face.style.clone(),
            stated: face.embedding.permission,
            named,
        }),
        None => Ok(held),
    }
}

/// The fonts each block of `config` that shows text carries, by the
/// block's name: a desktop's, then a kiosk's -- of which no machine has
/// both.
pub fn carried(config: &super::Config) -> impl Iterator<Item = (&'static str, &[Font])> {
    let desktop = config
        .desktop
        .as_ref()
        .map(|desktop| ("desktop", desktop.value.fonts.as_slice()));
    let kiosk = config
        .kiosk
        .as_ref()
        .map(|kiosk| ("kiosk", kiosk.value.fonts.as_slice()));
    desktop.into_iter().chain(kiosk)
}

/// Check each of `fonts`, written under `field`, as a file's text says it:
/// its file is a path on the build machine that does not climb out of the
/// configuration's directory, as every source the configuration names is
/// (`files.from`'s rule).
///
/// # Errors
///
/// The first [`Error::Invalid`] found.
pub(super) fn validate(path: &str, fonts: &[Font], field: &str) -> Result<(), Error> {
    for font in fonts {
        super::files::validate_source(path, &font.file, &format!("{field}.file"))?;
    }
    Ok(())
}

/// Why a project's font file is not one an image may carry as written.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unchecked {
    /// It is no font the one reader of fonts reads.
    #[error("the file is no TrueType or OpenType font or collection the font reader reads")]
    Unread(#[source] atomos_font::Malformed),
    /// A face states another embedding right than the entry names.
    #[error(
        "its face {family} {style} states the embedding right {stated} in its OS/2 table, and \
         the entry names {named}: name the right every face of the file states, as one \
         entry names one right for all of them"
    )]
    Embedding {
        /// The face's family.
        family: String,
        /// The face's style.
        style: String,
        /// What it states.
        stated: Permission,
        /// What the entry names.
        named: Permission,
    },
}

/// An SPDX licence expression, read into the one type of it,
/// [`atomos_cargo::licence::Licence`], which a recipe's licence is read
/// into too: by the expression's grammar alone, an identifier held to the
/// shape of one and not to the SPDX License List (roadmap M22.720's
/// **Left**).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Licence(pub atomos_cargo::licence::Licence);

impl Licence {
    /// What a licence is written as, said where something else is written.
    pub const EXPECTED: &'static str = "an SPDX licence expression by its grammar: identifiers \
                                        such as OFL-1.1 or Apache-2.0, or LicenseRef- and a \
                                        name for a maker's own terms, joined by AND, OR or WITH";
}

impl Shaped for Licence {
    const SHAPE: Shape = Shape::Value(Value::Text);
}

impl FromStr for Licence {
    type Err = atomos_cargo::licence::NoExpression;

    /// Read by the expression's one grammar,
    /// [`atomos_cargo::licence::is_expression`].
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        text.parse().map(Self)
    }
}

impl<'de> Deserialize<'de> for Licence {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        super::units::read(deserializer, Self::EXPECTED)
    }
}

/// An embedding right, by the words of [`Permission::word`]: one
/// vocabulary for the configuration, the font reader and the bill of
/// materials.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Embedding(pub Permission);

impl Embedding {
    /// What an embedding right is written as.
    pub const EXPECTED: &'static str = "an embedding right as OpenType's fsType states it: \
                                        installable, editable, preview_and_print or restricted";
}

impl Shaped for Embedding {
    const SHAPE: Shape = {
        let (Some(Self(
            Permission::Installable
            | Permission::Editable
            | Permission::PreviewAndPrint
            | Permission::Restricted,
        ))
        | None) = None::<Self>;
        Shape::Value(Value::Word(&[
            Word {
                word: "installable",
                help: "The face may be embedded in a document and installed from it on the \
                    machine that receives it.",
            },
            Word {
                word: "editable",
                help: "The face may be embedded in a document that is opened to be edited, and \
                    its text changed.",
            },
            Word {
                word: "preview_and_print",
                help: "The face may be embedded in a document that is opened read-only to be \
                    viewed or printed.",
            },
            Word {
                word: "restricted",
                help: "The face may not be embedded in a document at all.",
            },
        ]))
    };
}

impl FromStr for Embedding {
    type Err = ();

    fn from_str(word: &str) -> Result<Self, ()> {
        Permission::from_word(word).map(Self).ok_or(())
    }
}

impl<'de> Deserialize<'de> for Embedding {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        super::units::read(deserializer, Self::EXPECTED)
    }
}
