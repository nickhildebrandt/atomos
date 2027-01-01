// SPDX-License-Identifier: GPL-3.0-or-later

//! What Save, Save a Copy and Export write -- the owner's IQ-1 of
//! 2026-12-21: Save (`Ctrl+S`) replaces the photo and moves the original
//! to the Trash, where it can be restored; Save a Copy writes a new file
//! beside it; and the menu says "lossless" where the result is.
//!
//! A [`Plan`] is what the program carries out:
//!
//! - **Replace** writes the new file beside the original under a
//!   temporary name, with the original's mode and extended attributes,
//!   and syncs it; claims a name in the Trash of the original's own file
//!   system with its `.trashinfo` and links the original there (the
//!   freedesktop.org Trash specification); checks that the file linked is
//!   the one opened, unchanged by any other program; syncs the Trash; and
//!   only then renames the new file over the original's name ([`Step`]). The
//!   rename is atomic: the name holds the old photo or the new one at
//!   every moment, never nothing, so a crash leaves a whole photo under
//!   its name and a watcher sees a change, not a deletion. The original is
//!   never overwritten in place, so old bytes never linger in the new file
//!   (the aCropalypse lesson). Where the file system has no Trash, the
//!   plan stops before the original is touched and the program offers
//!   Save a Copy. The Trash is the desktop's one, `atomos-trash`, as Files
//!   and the Trash portal use it: `Trash::for_file` chooses the trash of
//!   the original's file system by its one rule, and one call of
//!   `Directory::put_at` claims the name, places the original and syncs
//!   the Trash -- [`Step::ClaimTrashName`],
//!   [`Step::LinkIntoTrash`] and [`Step::SyncTrash`] together, before
//!   [`Step::CheckOriginal`]; a check that fails removes the link from the
//!   Trash's `files` and then its `.trashinfo` (`Directory::forget`). The
//!   program that carries the plan out is not written yet: with its first
//!   call it gives `put_at` the placing by a second name (a hard link into
//!   `files`) that keeps the original's name for the rename over it, which
//!   `atomos-trash` holds no code for before that caller.
//! - **Lossless** is said of a plan whose file holds every pixel the
//!   original had: a JPEG turned, mirrored or unchanged keeps its
//!   compressed data, only its metadata written again
//!   ([`atomos_metadata::allowed::jpeg::with_exif`]); pixels written as PNG are
//!   lossless where the original's are 8-bit sRGB, all a
//!   [`crate::picture::Picture`] holds. A JPEG's pixels written again are
//!   not, and neither are a deeper photo's in any format, nor any save
//!   of a file that holds more images than the photo -- an HDR gain
//!   map, a motion photo's video, an animation -- which the editor
//!   neither shows nor writes ([`Record::more_images`]).
//! - **Metadata** is rebuilt from an allow-list, never copied, the
//!   lossless JPEG's too. Save and Save a Copy keep the photo's location,
//!   as it is the same photo; Export removes it and the personal data by
//!   default (the research's §5, "Remove location and personal data").

use std::str::FromStr;

use atomos_metadata::allowed::{Location, Record};

use crate::edit::Edit;

/// A picture format the editor reads or writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Format {
    /// JPEG (`image/jpeg`).
    Jpeg,
    /// PNG (`image/png`).
    Png,
    /// TIFF (`image/tiff`).
    Tiff,
    /// WebP (`image/webp`).
    Webp,
    /// AVIF (`image/avif`).
    Avif,
    /// JPEG XL (`image/jxl`).
    JpegXl,
    /// GIF (`image/gif`).
    Gif,
    /// BMP (`image/bmp`).
    Bmp,
}

impl FromStr for Format {
    type Err = Unknown;

    /// The format of a content type, as shared-mime-info names it.
    fn from_str(content_type: &str) -> Result<Self, Unknown> {
        Ok(match content_type {
            "image/jpeg" => Self::Jpeg,
            "image/png" => Self::Png,
            "image/tiff" => Self::Tiff,
            "image/webp" => Self::Webp,
            "image/avif" => Self::Avif,
            "image/jxl" => Self::JpegXl,
            "image/gif" => Self::Gif,
            "image/bmp" => Self::Bmp,
            _ => return Err(Unknown),
        })
    }
}

impl Format {
    /// Whether this slice writes the format with its metadata: JPEG and
    /// PNG, whose metadata `atomos_metadata` writes. TIFF waits for a
    /// writer of its own directories, the others for their encoders (the
    /// research's E10); until then a photo in one of them is saved
    /// through Export.
    #[must_use]
    pub fn is_written(self) -> bool {
        matches!(self, Self::Jpeg | Self::Png)
    }

    /// Whether the format keeps every 8-bit pixel it is given: not GIF,
    /// whose palette holds 256 colours.
    #[must_use]
    pub fn is_lossless(self) -> bool {
        matches!(self, Self::Png | Self::Tiff | Self::Bmp)
    }
}

atomos_error::error! {
    /// A content type that names no format the editor knows.
    #[error("the content type names no picture format the editor knows")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Unknown;
}

/// The photo as opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Original {
    /// Its format.
    pub format: Format,
    /// Whether its pixels are 8-bit sRGB, all a picture holds: a deeper
    /// or wider photo written again loses precision in any format.
    pub eight_bit: bool,
}

/// What a person asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Save: replace the photo, the original to the Trash.
    Save,
    /// Save a Copy: a new file in the photo's format.
    SaveCopy,
    /// Export: a new file in `format`, the location kept or not.
    Export {
        /// The format chosen.
        format: Format,
        /// Whether the location and the personal data stay.
        location: Location,
    },
}

/// Where the file goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// In the photo's place, the original to the Trash.
    Replace,
    /// A new file the person names.
    NewFile,
}

/// How the file's content is made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    /// The original JPEG's compressed data, its metadata written fresh
    /// with this EXIF orientation.
    Orientation(u16),
    /// The rendered pixels, encoded in this format.
    Pixels(Format),
}

/// What the program does to save.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plan {
    /// Where the file goes.
    pub target: Target,
    /// How it is made.
    pub encoding: Encoding,
    /// Whether it holds the edit without loss: without a compression's,
    /// and without leaving behind an image the original carried beside
    /// the photo ([`Record::more_images`]).
    pub lossless: bool,
    /// Whether the location stays.
    pub location: Location,
}

/// One step of replacing a photo, in the order they are taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Write the new file beside the original under a temporary name --
    /// for Save, with the original's mode and extended attributes.
    WriteBeside,
    /// Sync the new file to the disk.
    Sync,
    /// Claim a name in the Trash of the original's own file system: create
    /// its `.trashinfo` in the Trash's `info` folder exclusively
    /// (`O_EXCL`), the next free name where one is taken, and sync it --
    /// the specification's order, so that two programs never put files
    /// under one name. Where that Trash cannot be had, remove the new
    /// file and stop, the original untouched.
    ClaimTrashName,
    /// Link the original into the Trash's `files` folder under the
    /// claimed name; the original's name stays.
    LinkIntoTrash,
    /// Compare the file linked into the Trash -- its length and
    /// modification time -- with the [`crate::draft::Identity`] taken when
    /// the photo was opened. The link holds whatever the name held as it
    /// was made, so what is checked is what the Trash keeps. Where another
    /// program changed or replaced the photo since, remove the Trash's
    /// link and `.trashinfo` and the new file, and stop, so that the
    /// person decides.
    CheckOriginal,
    /// Sync the Trash's `files` and `info` folders, so that the original
    /// is on the disk in the Trash before its name is given to the new
    /// photo.
    SyncTrash,
    /// Rename the new file to its name: over the original's, atomically,
    /// for Save. A program that replaced the original's name in the
    /// moment since the check would lose its file to the rename: a rename
    /// takes no condition, so that moment is kept to this one step.
    RenameIntoPlace,
    /// Sync the folder, so that the rename is on the disk.
    SyncFolder,
}

impl Plan {
    /// The steps the plan is carried out in.
    #[must_use]
    pub fn steps(&self) -> &'static [Step] {
        match self.target {
            Target::Replace => &[
                Step::WriteBeside,
                Step::Sync,
                Step::ClaimTrashName,
                Step::LinkIntoTrash,
                Step::CheckOriginal,
                Step::SyncTrash,
                Step::RenameIntoPlace,
                Step::SyncFolder,
            ],
            Target::NewFile => &[
                Step::WriteBeside,
                Step::Sync,
                Step::RenameIntoPlace,
                Step::SyncFolder,
            ],
        }
    }
}

atomos_error::error! {
    /// Why there is nothing to save.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// The edit changes nothing, so Save would write the same photo.
        Unchanged,
        /// The format is not one the editor writes yet; Export writes the
        /// photo in another.
        Format(Format),
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unchanged => formatter.write_str("the photo is unchanged"),
            Self::Format(..) => formatter.write_str("the format is not written by the editor"),
        }
    }
}

/// The plan for `action` on `original`, whose metadata the one reader
/// read as `metadata` (decision 0233), edited by `edit`.
///
/// # Errors
///
/// [`Error::Unchanged`] for Save of a neutral edit, and
/// [`Error::Format`] for a format not written.
pub fn plan(
    original: Original,
    metadata: &Record,
    edit: &Edit,
    action: Action,
) -> Result<Plan, Error> {
    let (target, format, location) = match action {
        Action::Save => (Target::Replace, original.format, Location::Kept),
        Action::SaveCopy => (Target::NewFile, original.format, Location::Kept),
        Action::Export { format, location } => (Target::NewFile, format, location),
    };
    if target == Target::Replace && edit.is_neutral() {
        return Err(Error::Unchanged);
    }
    if !format.is_written() {
        return Err(Error::Format(format));
    }
    let keeps_data = format == Format::Jpeg
        && original.format == Format::Jpeg
        && edit.changes_the_orientation_at_most();
    let encoding = if keeps_data {
        let file = metadata.file_orientation();
        Encoding::Orientation(file.then(edit.framing.orientation).exif())
    } else {
        Encoding::Pixels(format)
    };
    Ok(Plan {
        target,
        encoding,
        lossless: !metadata.more_images
            && (keeps_data || (format.is_lossless() && original.eight_bit)),
        location,
    })
}

#[cfg(test)]
mod tests {
    use atomos_metadata::Orientation;
    use atomos_metadata::allowed::Record;

    use super::{
        Action, Encoding, Error, Format, Location, Original, Plan, Step, Target, Unknown, plan,
    };
    use crate::edit::Edit;

    fn turned() -> Edit {
        let mut edit = Edit::default();
        edit.framing.orientation = Orientation::UPRIGHT.turned_right();
        edit
    }

    /// An 8-bit photo in `format`.
    fn original(format: Format) -> Original {
        Original {
            format,
            eight_bit: true,
        }
    }

    /// The metadata of a file that asks for the EXIF `orientation`.
    fn record(orientation: u16) -> Record {
        Record {
            orientation: Some(orientation),
            ..Record::default()
        }
    }

    #[test]
    fn content_types_name_their_formats() {
        for (content_type, format) in [
            ("image/jpeg", Format::Jpeg),
            ("image/png", Format::Png),
            ("image/tiff", Format::Tiff),
            ("image/webp", Format::Webp),
            ("image/avif", Format::Avif),
            ("image/jxl", Format::JpegXl),
            ("image/gif", Format::Gif),
            ("image/bmp", Format::Bmp),
        ] {
            assert_eq!(content_type.parse(), Ok(format));
        }
        assert_eq!("text/plain".parse::<Format>(), Err(Unknown));
        assert!(!Format::Gif.is_lossless());
        assert!(Format::Tiff.is_lossless() && !Format::Tiff.is_written());
    }

    #[test]
    fn saving_a_turned_jpeg_keeps_its_data_losslessly() {
        let (jpeg, file) = (original(Format::Jpeg), record(6));
        let saved = plan(jpeg, &file, &turned(), Action::Save).expect("a plan");
        assert_eq!(
            saved,
            Plan {
                target: Target::Replace,
                encoding: Encoding::Orientation(3),
                lossless: true,
                location: Location::Kept,
            }
        );
        let copy = plan(
            original(Format::Jpeg),
            &record(0),
            &turned(),
            Action::SaveCopy,
        )
        .expect("a plan");
        assert_eq!(copy.encoding, Encoding::Orientation(6));
        assert_eq!(copy.target, Target::NewFile);
        let exported = plan(
            jpeg,
            &file,
            &turned(),
            Action::Export {
                format: Format::Jpeg,
                location: Location::Removed,
            },
        )
        .expect("a plan");
        assert_eq!(exported.encoding, Encoding::Orientation(3));
        assert!(exported.lossless);
        assert_eq!(exported.location, Location::Removed);
    }

    #[test]
    fn a_copy_of_an_unchanged_jpeg_keeps_its_data() {
        let copy = plan(
            original(Format::Jpeg),
            &record(6),
            &Edit::default(),
            Action::SaveCopy,
        )
        .expect("a plan");
        assert_eq!(copy.encoding, Encoding::Orientation(6));
        assert!(copy.lossless);
    }

    #[test]
    fn a_jpeg_whose_pixels_change_is_saved_lossy() {
        let mut edit = turned();
        edit.adjustments.light.exposure = 0.3;
        let saved = plan(original(Format::Jpeg), &record(1), &edit, Action::Save).expect("a plan");
        assert_eq!(saved.encoding, Encoding::Pixels(Format::Jpeg));
        assert!(!saved.lossless);
        let png = plan(original(Format::Png), &record(1), &edit, Action::Save).expect("a plan");
        assert!(png.lossless);
    }

    #[test]
    fn a_photo_with_more_images_is_never_called_lossless() {
        let gain_map = Record {
            more_images: true,
            ..record(1)
        };
        for format in [Format::Jpeg, Format::Png] {
            let saved = plan(original(format), &gain_map, &turned(), Action::Save).expect("a plan");
            assert!(!saved.lossless, "{format:?}");
        }
        // The compressed data is still kept: only the other images go.
        let turned_jpeg =
            plan(original(Format::Jpeg), &gain_map, &turned(), Action::Save).expect("a plan");
        assert_eq!(turned_jpeg.encoding, Encoding::Orientation(6));
    }

    #[test]
    fn a_deeper_photo_is_never_called_lossless() {
        let deep = Original {
            format: Format::Png,
            eight_bit: false,
        };
        let saved = plan(deep, &record(1), &turned(), Action::Save).expect("a plan");
        assert_eq!(saved.encoding, Encoding::Pixels(Format::Png));
        assert!(!saved.lossless);
    }

    #[test]
    fn export_removes_the_location_by_default_and_writes_pixels() {
        let exported = plan(
            original(Format::Png),
            &record(1),
            &turned(),
            Action::Export {
                format: Format::Jpeg,
                location: Location::default(),
            },
        )
        .expect("a plan");
        assert_eq!(exported.location, Location::Removed);
        assert_eq!(exported.encoding, Encoding::Pixels(Format::Jpeg));
        let unchanged = plan(
            original(Format::Avif),
            &record(1),
            &Edit::default(),
            Action::Export {
                format: Format::Png,
                location: Location::Kept,
            },
        )
        .expect("an export of an unchanged photo");
        assert!(unchanged.lossless);
    }

    #[test]
    fn nothing_is_saved_unchanged_or_in_a_format_not_written() {
        assert_eq!(
            plan(
                original(Format::Jpeg),
                &record(1),
                &Edit::default(),
                Action::Save
            ),
            Err(Error::Unchanged)
        );
        assert_eq!(
            plan(original(Format::Webp), &record(1), &turned(), Action::Save),
            Err(Error::Format(Format::Webp))
        );
        assert_eq!(
            plan(
                original(Format::Tiff),
                &record(1),
                &turned(),
                Action::SaveCopy
            ),
            Err(Error::Format(Format::Tiff))
        );
        assert_eq!(
            plan(
                original(Format::Jpeg),
                &record(1),
                &turned(),
                Action::Export {
                    format: Format::Avif,
                    location: Location::Removed
                }
            ),
            Err(Error::Format(Format::Avif))
        );
    }

    /// What the Trash holds of the original, each state reached only from
    /// the one before it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    enum Trash {
        /// Nothing.
        #[default]
        Empty,
        /// A `.trashinfo` claims a name.
        Claimed,
        /// The file is linked under the claimed name.
        Linked(&'static str),
        /// The linked file was checked against the one opened.
        Checked(&'static str),
        /// The checked entry is on the disk.
        Durable(&'static str),
    }

    /// A folder and its Trash as the steps see them: what the original's
    /// name, the temporary name and the Trash hold, and whether the new
    /// file is on the disk.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    struct Folder {
        name: Option<&'static str>,
        temporary: Option<&'static str>,
        trash: Trash,
        synced: bool,
    }

    /// `folder` after `step`, with "new" the saved photo.
    fn after(folder: Folder, step: Step) -> Folder {
        match step {
            Step::WriteBeside => Folder {
                temporary: Some("new"),
                synced: false,
                ..folder
            },
            Step::Sync => Folder {
                synced: true,
                ..folder
            },
            Step::ClaimTrashName | Step::LinkIntoTrash | Step::CheckOriginal | Step::SyncTrash => {
                let trash = match (step, folder.trash, folder.name) {
                    (Step::ClaimTrashName, Trash::Empty, _) => Trash::Claimed,
                    (Step::LinkIntoTrash, Trash::Claimed, Some(name)) => Trash::Linked(name),
                    (Step::CheckOriginal, Trash::Linked(name), _) => Trash::Checked(name),
                    (Step::SyncTrash, Trash::Checked(name), _) => Trash::Durable(name),
                    (step, trash, _) => panic!("{step:?} with the Trash at {trash:?}"),
                };
                Folder { trash, ..folder }
            }
            Step::RenameIntoPlace => Folder {
                name: folder.temporary,
                temporary: None,
                ..folder
            },
            Step::SyncFolder => folder,
        }
    }

    #[test]
    fn the_photo_has_its_name_at_every_step_and_the_original_ends_in_the_trash() {
        let saved =
            plan(original(Format::Png), &record(1), &turned(), Action::Save).expect("a plan");
        let mut folder = Folder {
            name: Some("old"),
            ..Folder::default()
        };
        for step in saved.steps() {
            folder = after(folder, *step);
            assert!(
                folder.name.is_some(),
                "no photo under its name after {step:?}"
            );
            if folder.name == Some("new") {
                assert!(
                    folder.synced,
                    "the new photo was renamed before it was synced"
                );
                assert_eq!(
                    folder.trash,
                    Trash::Durable("old"),
                    "the original is not checked and on the disk in the Trash"
                );
            }
        }
        assert_eq!(folder.name, Some("new"));
        assert_eq!(folder.trash, Trash::Durable("old"));
        let steps = saved.steps();
        let place = |step: Step| steps.iter().position(|taken| *taken == step);
        assert!(place(Step::RenameIntoPlace) < place(Step::SyncFolder));
        let copy = plan(
            original(Format::Png),
            &record(1),
            &turned(),
            Action::SaveCopy,
        )
        .expect("a plan");
        for step in [
            Step::ClaimTrashName,
            Step::LinkIntoTrash,
            Step::CheckOriginal,
            Step::SyncTrash,
        ] {
            assert!(!copy.steps().contains(&step), "{step:?}");
        }
    }

    /// Nothing to save says why: an edit that changes nothing, or a format
    /// the editor does not write. Oracle: the words Save shows.
    #[test]
    fn nothing_to_save_says_why() {
        assert_eq!(Error::Unchanged.to_string(), "the photo is unchanged");
        assert_eq!(
            Error::Format(Format::Gif).to_string(),
            "the format is not written by the editor"
        );
    }
}
