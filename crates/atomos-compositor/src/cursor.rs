// SPDX-License-Identifier: GPL-3.0-or-later

//! The pointer's own image, where no client sets one: GNOME's, the
//! `default` cursor of the Adwaita theme at 24 pixels
//! (`org.gnome.desktop.interface`'s `cursor-theme` and `cursor-size`), as
//! Mutter's `MetaCursorSpriteXcursor` loads it.
//!
//! Its file is the system's alone, [`path`]: the compositor sees every key
//! typed into the protected dialog and draws the pointer above it, so it
//! reads the system's cursors alone (decision 0297, point 2) -- never as
//! libXcursor finds a theme, first in `XCURSOR_PATH` and the person's
//! `~/.local/share/icons` and `~/.icons`, where a theme of the person's own
//! programs would draw the pointer the protected dialog is used with. The
//! file is read whole, up to [`FILE_BYTES`], parsed by the `xcursor`
//! crate, with every size it holds ([`Theme`]): an output
//! shows the image whose nominal size is nearest to [`SIZE`] at its scale
//! ([`Theme::nearest`]), as libXcursor picks one, drawn at the size the
//! scale asks of [`SIZE`] logical pixels ([`size_at`], [`scaled`]) -- pixel
//! for pixel where the theme has that size: Adwaita's 24, 30, 36, 48, 72
//! and 96 are scales 1, 1.25, 1.5, 2, 3 and 4 exactly; brought to it, its
//! hotspot with it, where it has none, so that the pointer is as large on
//! every output and on a cursor plane as in a frame. Its pixels are
//! already what `wl_shm`'s ARGB8888 is in memory: premultiplied, blue
//! first.

use std::io;
use std::path::{Path, PathBuf};

use atomos_display_scale::Scale;
use atomos_syscall_process::bounded;

/// Where the system's icon and cursor themes are: the one place a theme
/// is read from (the XDG icon theme specification's system data directory,
/// `/usr/share` with `icons`).
pub const THEMES: &str = "/usr/share/icons";

/// The theme.
pub const THEME: &str = "Adwaita";

/// The cursor of the theme shown where no client sets one.
pub const NAME: &str = "default";

/// The size asked for, in logical pixels: in pixels at scale 1, and at
/// each scale that many logical pixels.
pub const SIZE: u32 = 24;

/// The most bytes of a cursor file read: Adwaita's `default` is 78 KiB,
/// with every size from 24 to 96.
pub const FILE_BYTES: u64 = 4 * 1024 * 1024;

/// One cursor image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image {
    /// The size it is drawn for, in pixels: what a size asked is held to.
    pub nominal: u32,
    /// Its width in pixels.
    pub width: u32,
    /// Its height in pixels.
    pub height: u32,
    /// Where the pointer's point is, from its top left corner.
    pub hotspot: (u32, u32),
    /// Its pixels, four bytes each, rows without padding: ARGB8888.
    pub pixels: Vec<u8>,
}

atomos_error::error! {
    /// Why no cursor image was had.
    #[derive(Debug)]
    pub enum Error {
        /// Its file could not be read: missing where the image lacks the
        /// theme.
        #[error("the cursor file {path} could not be read", path = path.display())]
        Unreadable {
            /// The file.
            path: PathBuf,
            /// Why.
            #[source]
            source: io::Error,
        },
        /// Its file is larger than a cursor's is.
        #[error("the cursor file {path} is larger than {FILE_BYTES} bytes", path = path.display())]
        Large {
            /// The file.
            path: PathBuf,
        },
        /// Its content is no X cursor.
        #[error("the cursor file is no X cursor with an image")]
        Malformed,
    }
}

impl Error {
    /// What [`load`] says on a machine whose image lacks the theme: the
    /// system's [`path`] not found. The one stand-in the compositor's tests
    /// and its fuzz target give for a pointer without an image of its own.
    #[must_use]
    pub fn absent() -> Self {
        Self::Unreadable {
            path: path(),
            source: io::ErrorKind::NotFound.into(),
        }
    }
}

/// A cursor's images, one for each nominal size it has, the smallest
/// first; never none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Theme {
    pub(crate) images: Vec<Image>,
}

impl Theme {
    /// Its images, the smallest first.
    #[must_use]
    pub fn images(&self) -> &[Image] {
        &self.images
    }

    /// The index of the image of the size nearest to [`SIZE`] at `scale`,
    /// the larger of two as near, as libXcursor picks one.
    #[must_use]
    pub fn nearest(&self, scale: Scale) -> usize {
        // In 120ths: the nominal size times 120 against SIZE times the
        // scale.
        let wanted = u64::from(SIZE) * u64::from(scale.in_120ths());
        self.images
            .iter()
            .enumerate()
            .min_by_key(|(_, image)| {
                let offered = u64::from(image.nominal) * 120;
                (offered.abs_diff(wanted), std::cmp::Reverse(image.nominal))
            })
            .map_or(0, |(index, _)| index)
    }
}

/// The size, in pixels, of the cursor's [`SIZE`] logical pixels on an
/// output of `scale`, rounded to the nearest: at least [`SIZE`], since no
/// scale is below 1.
#[must_use]
pub const fn size_at(scale: Scale) -> u32 {
    (SIZE * scale.in_120ths() + 60) / 120
}

/// A length `pixels` of an image made for `nominal` pixels, at the size an
/// output of `scale` asks ([`size_at`]): unchanged where the image is made
/// for that size, else in proportion, rounded to the nearest.
#[must_use]
pub fn scaled(pixels: u32, nominal: u32, scale: Scale) -> u32 {
    let wanted = size_at(scale);
    if nominal == 0 || nominal == wanted {
        return pixels;
    }
    let product = u64::from(pixels) * u64::from(wanted);
    let nominal = u64::from(nominal);
    u32::try_from((product + nominal / 2) / nominal).unwrap_or(u32::MAX)
}

/// The file of [`NAME`] of [`THEME`] in [`THEMES`], as an Xcursor theme
/// lays its cursors (`<theme>/cursors/<name>`): the system's, whatever the
/// environment names.
#[must_use]
pub fn path() -> PathBuf {
    Path::new(THEMES).join(THEME).join("cursors").join(NAME)
}

/// [`NAME`] of [`THEME`], at every size its file holds, read from the
/// system's [`path`] alone.
///
/// # Errors
///
/// When its file cannot be read, is larger than [`FILE_BYTES`], or is no X
/// cursor.
pub fn load() -> Result<Theme, Error> {
    load_file(&path())
}

/// The X cursor file at `path`, at every size it holds: read through the
/// one bounded read (`atomos_syscall_process::bounded`).
///
/// # Errors
///
/// When the file cannot be read, is larger than [`FILE_BYTES`], or is no
/// X cursor.
pub fn load_file(path: &Path) -> Result<Theme, Error> {
    let bytes = bounded::read_file(path, FILE_BYTES).map_err(|error| match error {
        bounded::Error::Longer { .. } => Error::Large {
            path: path.to_owned(),
        },
        error @ bounded::Error::Unread { .. } => Error::Unreadable {
            path: path.to_owned(),
            source: error.into(),
        },
    })?;
    read(&bytes)
}

/// The X cursor `bytes`: the first image of each nominal size, the
/// smallest first -- an animated cursor's first frame.
///
/// # Errors
///
/// [`Error::Malformed`] when `bytes` is no X cursor, or holds no image.
pub fn read(bytes: &[u8]) -> Result<Theme, Error> {
    let mut images: Vec<Image> = Vec::new();
    for image in xcursor::parser::parse_xcursor(bytes).ok_or(Error::Malformed)? {
        if images.iter().any(|kept| kept.nominal == image.size) {
            continue;
        }
        images.push(Image {
            nominal: image.size,
            width: image.width,
            height: image.height,
            hotspot: (image.xhot, image.yhot),
            // The file's bytes, little-endian ARGB words: wl_shm's ARGB8888.
            pixels: image.pixels_rgba,
        });
    }
    if images.is_empty() {
        return Err(Error::Malformed);
    }
    images.sort_by_key(|image| image.nominal);
    Ok(Theme { images })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_display_scale::Scale;

    use super::{Error, FILE_BYTES, load_file, read, scaled, size_at};

    fn scale(value: u32) -> Scale {
        Scale::from_120ths(value).expect("a scale")
    }

    #[test]
    fn the_cursor_is_the_size_its_scale_asks_with_or_without_the_theme_s_own() {
        // Requirement: the coordinator's design of 2026-12-24, point 1 --
        // the theme's nearest size for 24 logical pixels at the output's
        // scale, brought to the exact size where the theme has none, the
        // hotspot with it. Technique: equivalence classes (a size the
        // theme has, one it lacks) at scales 1, 1.5 and 2; oracle: 24
        // times the scale, and the proportion.
        assert_eq!(size_at(scale(120)), 24);
        assert_eq!(size_at(scale(180)), 36);
        assert_eq!(size_at(scale(240)), 48);
        // Made for the size asked: pixel for pixel.
        assert_eq!(scaled(24, 24, scale(120)), 24);
        assert_eq!(scaled(36, 36, scale(180)), 36);
        assert_eq!(scaled(48, 48, scale(240)), 48);
        // A theme of 24 and 32 alone: 32 brought to 36 at 1.5, its hotspot
        // (4, 4) to (5, 5) (4.5 rounded up); 24 doubled at 2.
        assert_eq!(scaled(32, 32, scale(180)), 36);
        assert_eq!(scaled(4, 32, scale(180)), 5);
        assert_eq!(scaled(24, 24, scale(240)), 48);
        assert_eq!(scaled(7, 24, scale(240)), 14);
        // The scales' ends, 1 and 4, rounded to the nearest between.
        assert_eq!(size_at(Scale::ONE), 24);
        assert_eq!(size_at(Scale::LARGEST), 96);
        assert_eq!(size_at(scale(121)), 24);
        assert_eq!(size_at(scale(123)), 25);
    }

    /// An X cursor of one image per size in `sizes`, each `side` pixels
    /// square of one colour, with its hotspot at (1, 2).
    fn cursor(sizes: &[(u32, u32)]) -> Vec<u8> {
        let mut bytes = Vec::new();
        let words = |bytes: &mut Vec<u8>, words: &[u32]| {
            for word in words {
                bytes.extend_from_slice(&word.to_le_bytes());
            }
        };
        let count = u32::try_from(sizes.len()).expect("a count");
        words(&mut bytes, &[0x7275_6358, 16, 0x0001_0000, count]);
        let mut position = 16 + 12 * count;
        for (size, side) in sizes {
            words(&mut bytes, &[0xfffd_0002, *size, position]);
            position += 36 + side * side * 4;
        }
        for (size, side) in sizes {
            words(
                &mut bytes,
                &[36, 0xfffd_0002, *size, 1, *side, *side, 1, 2, 0],
            );
            for _ in 0..side * side {
                words(&mut bytes, &[0xff00_ff00 | size]);
            }
        }
        bytes
    }

    #[test]
    fn every_size_is_kept_and_the_nearest_to_a_scale_taken_the_larger_of_two_as_near() {
        // Requirement: the pointer is as large on every output, drawn pixel
        // for pixel. Technique: boundary values between the sizes held.
        // Oracle: libXcursor's rule -- the nominal size nearest to 24 at the
        // scale, the larger of two as near.
        let bytes = cursor(&[(48, 6), (24, 4), (32, 5), (24, 7)]);
        let theme = read(&bytes).expect("a theme");
        let nominal: Vec<u32> = theme.images().iter().map(|image| image.nominal).collect();
        // The smallest first; of a size twice, its first image.
        assert_eq!(nominal, [24, 32, 48]);
        let image = &theme.images()[0];
        assert_eq!((image.width, image.height, image.hotspot), (4, 4, (1, 2)));
        assert_eq!(image.pixels.len(), 4 * 4 * 4);
        assert_eq!(image.pixels[..4], (0xff00_ff00_u32 | 0x18).to_le_bytes());
        let picked = |value: u32| theme.images()[theme.nearest(scale(value))].nominal;
        // 24 at 1; 28 (1.1667) is as near to 24 as to 32: the larger.
        assert_eq!(picked(120), 24);
        assert_eq!(picked(139), 24);
        assert_eq!(picked(140), 32);
        // 40 at 1.6667 is as near to 32 as to 48: the larger.
        assert_eq!(picked(200), 48);
        assert_eq!(picked(480), 48);
    }

    #[test]
    fn what_is_no_cursor_or_holds_no_image_is_malformed() {
        assert!(matches!(read(b"not a cursor"), Err(Error::Malformed)));
        assert!(matches!(read(&cursor(&[])), Err(Error::Malformed)));
        let mut cut = cursor(&[(24, 4)]);
        cut.truncate(cut.len() - 1);
        assert!(matches!(read(&cut), Err(Error::Malformed)));
    }

    #[test]
    fn a_file_that_cannot_be_read_or_is_too_large_is_refused_before_it_is_parsed() {
        let directory = tempfile::tempdir().expect("a directory");
        let missing = directory.path().join("missing");
        let refused = load_file(&missing).expect_err("refused");
        assert!(matches!(&refused, Error::Unreadable { path, .. } if *path == missing));
        let large = directory.path().join("large");
        std::fs::write(
            &large,
            vec![0; usize::try_from(FILE_BYTES).expect("a length") + 1],
        )
        .expect("the file written");
        assert!(matches!(load_file(&large), Err(Error::Large { .. })));
        let fitting = directory.path().join("fitting");
        std::fs::write(&fitting, cursor(&[(24, 3)])).expect("the file written");
        assert_eq!(load_file(&fitting).expect("a theme").images()[0].width, 3);
    }

    /// Verifies: REQ-COMPOSITOR-21. Technique: partition. Oracle:
    /// specification -- [`load_file`]'s own refusal of a file not there.
    ///
    /// The stand-in for a pointer without an image is what loading says of
    /// the system's file where it is not there: unreadable, not found, at
    /// [`super::path`] -- never a cursor that was read and malformed.
    #[test]
    fn a_pointer_without_an_image_is_the_system_s_file_not_found() {
        let directory = tempfile::tempdir().expect("a directory");
        let missing = directory.path().join("default");
        let Err(Error::Unreadable { source: said, .. }) = load_file(&missing) else {
            panic!("a file not there was not unreadable");
        };
        let Error::Unreadable { path, source } = Error::absent() else {
            panic!("the stand-in is not unreadable");
        };
        assert_eq!(path, super::path());
        assert_eq!(source.kind(), said.kind());
        assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
    }

    /// Verifies: REQ-COMPOSITOR-21. Technique: exhaustive. Oracle: specification.
    ///
    /// The one place, as an Xcursor theme lays its cursors -- the system's
    /// icon directory, the theme, `cursors`, the cursor's name --, a path
    /// of no variable's, so that no theme of the person's (`XCURSOR_PATH`,
    /// `~/.icons`, `~/.local/share/icons`) is read (decision 0297, point 2).
    #[test]
    fn the_pointer_s_image_is_read_from_the_system_s_theme_alone() {
        assert_eq!(
            super::path(),
            Path::new("/usr/share/icons/Adwaita/cursors/default")
        );
    }

    #[test]
    fn the_theme_s_default_cursor_is_loaded_where_the_theme_is_installed() {
        // The build machines install GNOME's Adwaita theme
        // (ci/host-setup.sh), as an image with the desktop does.
        let theme = super::load().expect("Adwaita's default cursor");
        let nominal: Vec<u32> = theme.images().iter().map(|image| image.nominal).collect();
        assert_eq!(nominal, [24, 30, 36, 48, 72, 96]);
        for image in theme.images() {
            assert_eq!(image.width, image.nominal);
            assert!(image.hotspot.0 < image.width && image.hotspot.1 < image.height);
            assert_eq!(
                image.pixels.len(),
                usize::try_from(image.width * image.height * 4).expect("a length")
            );
        }
        // Scales 1, 1.25, 1.5 and 2 each have their size, pixel for pixel.
        for (value, nominal) in [(120, 24), (150, 30), (180, 36), (240, 48)] {
            assert_eq!(theme.images()[theme.nearest(scale(value))].nominal, nominal);
        }
    }
}
