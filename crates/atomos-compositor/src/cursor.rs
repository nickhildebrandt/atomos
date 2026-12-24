// SPDX-License-Identifier: GPL-3.0-or-later

//! The pointer's own image, where no client sets one: GNOME's, the
//! `default` cursor of the Adwaita theme at 24 pixels
//! (`org.gnome.desktop.interface`'s `cursor-theme` and `cursor-size`), as
//! Mutter's `MetaCursorSpriteXcursor` loads it.
//!
//! The theme is found as libXcursor finds it (`XCURSOR_PATH`, then the
//! icon directories), through the `xcursor` crate. Its file is read whole,
//! up to [`FILE_BYTES`], with every size it holds ([`Theme`]): an output
//! shows the image whose nominal size is nearest to [`SIZE`] at its scale
//! ([`Theme::nearest`]), as libXcursor picks one, drawn pixel for pixel --
//! Adwaita's 24, 30, 36, 48, 72 and 96 are scales 1, 1.25, 1.5, 2, 3 and 4
//! exactly. Its pixels are already what `wl_shm`'s ARGB8888 is in memory:
//! premultiplied, blue first.

use std::fs::File;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};

use atomos_wayland::output::Scale;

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

/// Why no cursor image was had.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The theme has no such cursor.
    #[error("the cursor theme {THEME} has no cursor {NAME}")]
    Missing,
    /// Its file could not be read.
    #[error("the cursor file {path} could not be read")]
    Unreadable {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: io::Error,
    },
    /// Its file is larger than a cursor's is.
    #[error("the cursor file {path} is larger than {FILE_BYTES} bytes")]
    Large {
        /// The file.
        path: PathBuf,
    },
    /// Its content is no X cursor.
    #[error("the cursor file is no X cursor with an image")]
    Malformed,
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

/// [`NAME`] of [`THEME`], at every size its file holds.
///
/// # Errors
///
/// When the theme has no such cursor, or its file cannot be read or is no
/// X cursor.
pub fn load() -> Result<Theme, Error> {
    let path = xcursor::CursorTheme::load(THEME)
        .load_icon(NAME)
        .ok_or(Error::Missing)?;
    load_file(&path)
}

/// The X cursor file at `path`, at every size it holds.
///
/// # Errors
///
/// When the file cannot be read, is larger than [`FILE_BYTES`], or is no
/// X cursor.
pub fn load_file(path: &Path) -> Result<Theme, Error> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(FILE_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|source| Error::Unreadable {
            path: path.to_owned(),
            source,
        })?;
    if bytes.len() as u64 > FILE_BYTES {
        return Err(Error::Large {
            path: path.to_owned(),
        });
    }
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
    use atomos_wayland::output::Scale;

    use super::{Error, FILE_BYTES, load_file, read};

    fn scale(value: u32) -> Scale {
        Scale::from_120ths(value).expect("a scale")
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
        assert_eq!(
            Error::Missing.to_string(),
            "the cursor theme Adwaita has no cursor default"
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
