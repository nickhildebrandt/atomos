// SPDX-License-Identifier: Apache-2.0

//! A project's own fonts in its images (the owner, 2026-12-27 15:26,
//! D-20261227-1526-29: no Fonts app; fonts are brought into an image by a
//! module).
//!
//! No module of its own: what shows text lays them -- the `desktop` module
//! for a session, the `kiosk` module for a kiosk on its graphical display,
//! never both on one machine -- by the one step this library plans
//! (`step`) and does (`laid`), as the configuration names them on that
//! block (`atomos_config::schema::fonts`). A module of its own would plan a
//! legacy step, which `ci/legacy-modules.tsv` refuses a new module, or
//! declare its files as resources, which the engine does not realise yet
//! (roadmap M3.137, M3.218); and the block that shows text is the noun the
//! fonts are a property of (the rulebook's S-BLOCK-1 and S-BLOCK-3), so that
//! no image without a screen carries one by construction. When the desktop
//! and the kiosk declare their work (M3.215, M3.212), each font is a file
//! whose content is the project's (`atomos_composition`'s `Content::Project`).
//!
//! The step:
//!
//! - **reads each font's file from the project**, so that its bytes reach the
//!   step's key, and holds every face of it -- read by the one reader of
//!   fonts, `atomos_font` -- to the embedding right its entry names, as
//!   `validate` did, by the same function
//!   ([`atomos_config::schema::fonts::checked`]);
//! - **lays each** under its file's own name in a directory of their own,
//!   [`DIRECTORY`], below the one fontconfig reads for every program --
//!   the session's apps through GTK and Pango, Chromium as the desktop's
//!   browser and as a kiosk's page -- and below the one the PDF engine's
//!   index of the machine's faces walks itself (`atomos_pdf_font`'s
//!   `SystemFonts`, which only testd's `desktop:fonts/scripts` claim asks
//!   today), read-only for everyone, root's, as a package lays its fonts;
//! - **installs fontconfig's programs**, whose `fc-cache` builds the cache of
//!   the image's fonts last over the finished tree with every other cache of
//!   the image (`atomos_modulekit::sandbox::Cache::Fonts`, D-20261224-1356),
//!   so that no program builds one at its first start; already there on a
//!   desktop, which the toolkit's fonts bring it to.
//!
//! What the project names of each -- its licence, its embedding right --
//! the build's record and the image's bill of materials say beside its file
//! and its faces (`atomos_engine`'s `fonts`).

use atomos_config::error::Location;
use atomos_config::schema::fonts::{DIRECTORY, Embedding, Font, Unchecked, checked};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::module::{Error, ModuleId};
use atomos_modulekit::rootfs::Owner;
use atomos_modulekit::sources::{Need, Source};
use atomos_modulekit::step::Step;

use crate::apt::{self, Request};

/// fontconfig's programs, `fc-cache` among them: what builds the cache of
/// the image's fonts at the build's end.
pub const PACKAGE: &str = "fontconfig";

/// The step input that marks the step as this library's.
const PART: (&str, &str) = ("part", "project fonts");

/// The prefix of the input that names one font: `font <name>`, its file as
/// the configuration writes it.
const FONT: &str = "font ";

/// The prefix of the input that names one font's embedding right:
/// `embedding <name>`, its word.
const EMBEDDING: &str = "embedding ";

/// The mode a font is laid with: read by everyone, written by no one but
/// root, as a package lays its fonts.
const MODE: u32 = 0o644;

/// The mode of the directory they are laid in.
const DIRECTORY_MODE: u32 = 0o755;

/// The step of `module` that lays `fonts`, the project's own fonts its
/// block names at `declared` under `field`: none where it names none.
pub(crate) fn step(
    module: ModuleId,
    fonts: &[Font],
    (field, declared): (&'static str, Location),
) -> Option<Step> {
    if fonts.is_empty() {
        return None;
    }
    let names: Vec<&str> = fonts.iter().map(Font::name).collect();
    let step = apt::installing(
        Step::new(
            module,
            format!("Lay the project's fonts: {}", names.join(", ")),
            crate::limits::INSTALLS,
        ),
        [PACKAGE],
    )
    .writes(Place::under(DIRECTORY))
    .declared(field, declared)
    .with(PART.0, PART.1);
    Some(fonts.iter().fold(step, |step, font| {
        step.with(format!("{FONT}{}", font.name()), font.file.value.as_str())
            .with(
                format!("{EMBEDDING}{}", font.name()),
                font.embedding.value.0.word(),
            )
            .reading(Need::file(font.file.value.as_str()))
    }))
}

/// Whether `step` is a [`step`] of this library's.
pub(crate) fn lays(step: &Step) -> bool {
    step.inputs.get(PART.0).map(String::as_str) == Some(PART.1)
}

/// Do a [`step`] of `module`: fontconfig installed, and each font read from
/// the project, held to its right and laid.
///
/// # Errors
///
/// [`Error`] where a font's file cannot be read, is not a file, is no font
/// the reader reads or states another right than its entry, or the image
/// cannot be written.
pub(crate) fn laid(build: &mut Build<'_>, module: ModuleId, step: &Step) -> Result<(), Error> {
    let fonts = named(module, step)?;
    apt::install(build, &Request::declared(step)?)?;
    build
        .image
        .directory(DIRECTORY, DIRECTORY_MODE, Owner::ROOT)
        .map_err(|source| Error::tree(module, format!("making {DIRECTORY}"), source))?;
    for (name, file, right) in fonts {
        let program = match build
            .sources
            .read(file)
            .map_err(|error| Error::source(module, format!("reading {file}"), error))?
        {
            Source::File { contents, .. } => contents,
            Source::Directory | Source::Symlink { .. } => {
                return Err(Error::Unsupported {
                    module,
                    problem: format!(
                        "the font {file} is not a file: a font is laid from the file itself, \
                         never through a link or from a directory"
                    ),
                });
            }
        };
        checked(&program, right.0).map_err(|unchecked| unread(module, file, &unchecked))?;
        let path = format!("{DIRECTORY}/{name}");
        build
            .image
            .write(&path, &program, MODE)
            .map_err(|source| Error::tree(module, format!("laying {path}"), source))?;
    }
    Ok(())
}

/// Each font `step` names: its name, its file and the right it names.
fn named(module: ModuleId, step: &Step) -> Result<Vec<(&str, &str, Embedding)>, Error> {
    step.inputs
        .iter()
        .filter_map(|(key, file)| Some((key.strip_prefix(FONT)?, file.as_str())))
        .map(|(name, file)| {
            let right = step
                .inputs
                .get(&format!("{EMBEDDING}{name}"))
                .and_then(|word| word.parse::<Embedding>().ok())
                .ok_or_else(|| Error::Unsupported {
                    module,
                    problem: format!(
                        "a step naming the font {name} without its embedding right, which the \
                         planner does not produce"
                    ),
                })?;
            Ok((name, file, right))
        })
        .collect()
}

/// The refusal of the font `file` the reader refused or found stating
/// another right.
fn unread(module: ModuleId, file: &str, unchecked: &Unchecked) -> Error {
    Error::Unsupported {
        module,
        problem: format!(
            "the font {file} cannot be laid as its entry names it: {}",
            atomos_error::said(unchecked)
        ),
    }
}
