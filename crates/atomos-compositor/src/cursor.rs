// SPDX-License-Identifier: GPL-3.0-or-later

//! The pointer's own image, where no client sets one: GNOME's, the
//! `default` cursor of the Adwaita theme at 24 pixels
//! (`org.gnome.desktop.interface`'s `cursor-theme` and `cursor-size`), as
//! Mutter's `MetaCursorSpriteXcursor` loads it.
//!
//! The theme is found as libXcursor finds it (`XCURSOR_PATH`, then the
//! icon directories), through the `xcursor` crate. Its file is read whole,
//! up to [`FILE_BYTES`], and [`read`] picks the image whose nominal size is
//! nearest to the size asked, as libXcursor does; its pixels are already
//! what `wl_shm`'s ARGB8888 is in memory: premultiplied, blue first.

use std::fs::File;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};

/// The theme.
pub const THEME: &str = "Adwaita";

/// The cursor of the theme shown where no client sets one.
pub const NAME: &str = "default";

/// The size asked for, in pixels at scale 1.
pub const SIZE: u32 = 24;

/// The most bytes of a cursor file read: Adwaita's `default` is 78 KiB,
/// with every size from 24 to 96.
pub const FILE_BYTES: u64 = 4 * 1024 * 1024;

/// One cursor image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image {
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

/// The image of [`NAME`] in [`THEME`] nearest to [`SIZE`].
///
/// # Errors
///
/// When the theme has no such cursor, or its file cannot be read or is no
/// X cursor.
pub fn load() -> Result<Image, Error> {
    let path = xcursor::CursorTheme::load(THEME)
        .load_icon(NAME)
        .ok_or(Error::Missing)?;
    load_file(&path, SIZE)
}

/// The image of the X cursor file at `path` nearest to `size`.
///
/// # Errors
///
/// When the file cannot be read, is larger than [`FILE_BYTES`], or is no
/// X cursor.
pub fn load_file(path: &Path, size: u32) -> Result<Image, Error> {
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
    read(&bytes, size)
}

/// The image of the X cursor `bytes` whose nominal size is nearest to
/// `size`, the larger where two are as near.
///
/// # Errors
///
/// [`Error::Malformed`] when `bytes` is no X cursor, or holds no image.
pub fn read(bytes: &[u8], size: u32) -> Result<Image, Error> {
    let images = xcursor::parser::parse_xcursor(bytes).ok_or(Error::Malformed)?;
    let nearest = images
        .into_iter()
        .min_by_key(|image| (image.size.abs_diff(size), std::cmp::Reverse(image.size)))
        .ok_or(Error::Malformed)?;
    Ok(Image {
        width: nearest.width,
        height: nearest.height,
        hotspot: (nearest.xhot, nearest.yhot),
        // The file's bytes, little-endian ARGB words: wl_shm's ARGB8888.
        pixels: nearest.pixels_rgba,
    })
}

#[cfg(test)]
mod tests {
    use super::{Error, FILE_BYTES, Image, load_file, read};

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
    fn the_nearest_size_is_taken_and_the_larger_of_two_as_near() {
        let bytes = cursor(&[(24, 4), (32, 5), (48, 6)]);
        let image = read(&bytes, 24).expect("an image");
        assert_eq!((image.width, image.height, image.hotspot), (4, 4, (1, 2)));
        assert_eq!(image.pixels.len(), 4 * 4 * 4);
        assert_eq!(image.pixels[..4], (0xff00_ff00_u32 | 0x18).to_le_bytes());
        assert_eq!(read(&bytes, 40).expect("an image").width, 6);
        assert_eq!(read(&bytes, 30).expect("an image").width, 5);
        assert_eq!(read(&bytes, 96).expect("an image").width, 6);
    }

    #[test]
    fn what_is_no_cursor_or_holds_no_image_is_malformed() {
        assert!(matches!(read(b"not a cursor", 24), Err(Error::Malformed)));
        assert!(matches!(read(&cursor(&[]), 24), Err(Error::Malformed)));
        let mut cut = cursor(&[(24, 4)]);
        cut.truncate(cut.len() - 1);
        assert!(matches!(read(&cut, 24), Err(Error::Malformed)));
    }

    #[test]
    fn a_file_that_cannot_be_read_or_is_too_large_is_refused_before_it_is_parsed() {
        let directory = tempfile::tempdir().expect("a directory");
        let missing = directory.path().join("missing");
        let refused = load_file(&missing, 24).expect_err("refused");
        assert!(matches!(&refused, Error::Unreadable { path, .. } if *path == missing));
        let large = directory.path().join("large");
        std::fs::write(
            &large,
            vec![0; usize::try_from(FILE_BYTES).expect("a length") + 1],
        )
        .expect("the file written");
        assert!(matches!(load_file(&large, 24), Err(Error::Large { .. })));
        let fitting = directory.path().join("fitting");
        std::fs::write(&fitting, cursor(&[(24, 3)])).expect("the file written");
        assert_eq!(load_file(&fitting, 24).expect("an image").width, 3);
        assert_eq!(
            Error::Missing.to_string(),
            "the cursor theme Adwaita has no cursor default"
        );
    }

    #[test]
    fn the_theme_s_default_cursor_is_loaded_where_the_theme_is_installed() {
        // The build machines install GNOME's Adwaita theme
        // (ci/host-setup.sh), as an image with the desktop does.
        let image: Image = super::load().expect("Adwaita's default cursor");
        assert_eq!(image.width, 24);
        assert!(image.hotspot.0 < image.width && image.hotspot.1 < image.height);
        assert_eq!(
            image.pixels.len(),
            usize::try_from(image.width * image.height * 4).expect("a length")
        );
    }
}
