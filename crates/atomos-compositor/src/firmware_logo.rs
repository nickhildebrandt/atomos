// SPDX-License-Identifier: GPL-3.0-or-later

//! The firmware's boot logo: the picture a machine's firmware shows from
//! power-on, as the Boot Graphics Resource Table describes it (ACPI 6.5,
//! section 5.2.23, "BGRT") and Linux hands it on under
//! `/sys/firmware/acpi/bgrt` ([`DIRECTORY`]): the image, a Windows bitmap
//! (`image`), where its top left corner was drawn on the screen the
//! firmware set up (`xoffset`, `yoffset`), and its `status`.
//!
//! The compositor draws it where the firmware did, on black, as its first
//! frame and as every handover frame (decision 0269), so that the screen
//! does not change when the compositor takes it from the firmware: the
//! picture plymouth's `bgrt` theme and Windows' boot draw again, for the
//! same reason.
//!
//! [`read`] reads no more of the bitmap than a logo holds, and [`decode`]
//! reads it -- a file of the machine's firmware, so of whoever wrote it --
//! held to every bound before the pixels are allocated. It reads the
//! formats a vendor's logo comes in: 24 and 32 bits a pixel, uncompressed
//! or with the standard bit fields, rows from the bottom or from the top --
//! the 24-bit uncompressed one OVMF's own logo is (measurement 0187),
//! and the 32-bit ones image editors write. It refuses the paletted ones of 1, 4
//! and 8 bits, which EDK II's `TranslateBmpToGopBlt` would draw but no
//! vendor's logo uses, and with them a palette's own bounds to check. A
//! pixel's fourth byte is not an alpha: the firmware drew the logo
//! opaque, and so is it here. [`place`] says where it goes on a
//! screen of another size than the firmware's.

use std::path::Path;

use atomos_syscall_process::bounded;

/// Where Linux describes the BGRT: `drivers/acpi/bgrt.c`.
pub const DIRECTORY: &str = "/sys/firmware/acpi/bgrt";

/// The largest image read, in bytes: a 4K screen's worth of 32-bit pixels
/// and the headers. A logo is a fraction of the screen; a larger file is
/// no logo of a firmware's.
pub const LARGEST_FILE: usize = 3840 * 2160 * 4 + 1024;

/// The widest and tallest logo, in pixels: an 8K screen's sides.
pub const LARGEST_SIDE: u32 = 7680;

/// The share of the screen's height above the logo's centre where its
/// place on a screen of another size is not known: 38.2 %, the golden
/// section, where Windows centres it and asks firmware to (Microsoft's
/// "Boot screen components", the logo's guidance).
pub const CENTRE_HEIGHT: f64 = 0.382;

atomos_error::error! {
    /// Why the firmware's logo could not be read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A file of the table could not be read.
        #[error("{file} could not be read: {reason}")]
        Unread {
            /// The file.
            file: String,
            /// Why, as the system said it.
            reason: String,
        },
        /// A number of the table is not one.
        #[error("{file} holds {held:?}, not a number")]
        NotANumber {
            /// The file.
            file: &'static str,
            /// What it holds.
            held: String,
        },
        /// The table names a kind of image other than a bitmap, the only one
        /// ACPI defines.
        #[error("the BGRT's image is of type {0}, and ACPI defines only 0, a bitmap")]
        NotABitmap(u64),
        /// The firmware drew the logo rotated, for a screen mounted so: it is
        /// not drawn, rather than drawn turned.
        #[error("the firmware drew its logo turned by {0} degrees")]
        Rotated(u32),
        /// The file is longer than any logo.
        #[error("the bitmap holds more than a logo's {LARGEST_FILE} bytes: {0} were read")]
        TooLarge(usize),
        /// The file ends before what its headers say it holds.
        #[error("the bitmap ends at byte {0}, before what its headers say it holds")]
        Truncated(usize),
        /// The file does not start as a Windows bitmap.
        #[error("the file is no Windows bitmap: it does not start with \"BM\"")]
        NoSignature,
        /// A header of a size no Windows bitmap has.
        #[error("a bitmap header of {0} bytes, which no supported bitmap has")]
        Header(u32),
        /// A side of no pixels, or of more than [`LARGEST_SIDE`].
        #[error("a bitmap of {width}x{height} pixels, outside 1 to {LARGEST_SIDE} a side")]
        Size {
            /// Its width, as the header says it.
            width: i64,
            /// Its height, as the header says it.
            height: i64,
        },
        /// A pixel format the firmware's decoder does not draw either.
        #[error(
            "a bitmap of {bits} bits a pixel and compression {compression}; only 24 or 32 bits, \
             uncompressed or in the standard bit fields, are drawn"
        )]
        Format {
            /// Bits a pixel.
            bits: u16,
            /// The compression's number.
            compression: u32,
        },
    }
}

/// A decoded image: its size, and its pixels from the top left, row by
/// row, four bytes each as the renderer's `Argb8888` holds them in memory
/// -- blue, green, red, and an alpha of 255.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image {
    /// Its width, in pixels.
    pub width: u32,
    /// Its height, in pixels.
    pub height: u32,
    /// The pixels.
    pub pixels: Vec<u8>,
}

/// The firmware's logo: the image, and where the firmware drew its top
/// left corner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Logo {
    /// The image.
    pub image: Image,
    /// Its left edge on the firmware's screen, in pixels.
    pub x: u32,
    /// Its top edge on the firmware's screen, in pixels.
    pub y: u32,
}

/// The firmware's logo as `directory` describes it -- [`DIRECTORY`] on a
/// machine --, or `None` where there is none: a machine whose firmware
/// published no BGRT, as on a machine without UEFI.
///
/// # Errors
///
/// When a file of the table cannot be read or says what is not a logo:
/// another kind of image, an image drawn rotated, or a bitmap
/// [`decode`] refuses.
pub fn read(directory: &Path) -> Result<Option<Logo>, Error> {
    if !directory.exists() {
        return Ok(None);
    }
    let number = |file: &'static str| -> Result<u64, Error> {
        let held = std::fs::read_to_string(directory.join(file))
            .map_err(|error| unread(directory, file, &error))?;
        held.trim().parse::<u64>().map_err(|_| Error::NotANumber {
            file,
            held: held.trim().to_owned(),
        })
    };
    let kind = number("type")?;
    if kind != 0 {
        return Err(Error::NotABitmap(kind));
    }
    // Bits 1 and 2 of the status: how far the firmware turned the image
    // clockwise (ACPI 6.2 and later); bit 0 says whether it is shown now,
    // which a boot menu may have cleared -- it is drawn either way.
    let turned = (number("status")? >> 1) & 0b11;
    if turned != 0 {
        return Err(Error::Rotated(
            u32::try_from(turned * 90).unwrap_or(u32::MAX),
        ));
    }
    let x = clamp(number("xoffset")?);
    let y = clamp(number("yoffset")?);
    // The file's size is the firmware's word (Linux sizes it from the
    // bitmap's header): read through the one bounded read
    // (`atomos_syscall_process::bounded`) no further than a logo holds and
    // one byte over, and refused as [`decode`] refuses it.
    let largest = u64::try_from(LARGEST_FILE).unwrap_or(u64::MAX);
    let image = directory.join("image");
    let bytes = bounded::read_file(&image, largest).map_err(|error| match error {
        bounded::Error::Longer { .. } => Error::TooLarge(LARGEST_FILE + 1),
        error @ bounded::Error::Unread { .. } => {
            unread(directory, "image", &std::io::Error::from(error))
        }
    })?;
    Ok(Some(Logo {
        image: decode(&bytes)?,
        x,
        y,
    }))
}

/// A file of `directory` that could not be read, and why.
fn unread(directory: &Path, file: &str, error: &std::io::Error) -> Error {
    Error::Unread {
        file: directory.join(file).display().to_string(),
        reason: error.to_string(),
    }
}

/// An offset held to what a screen has.
fn clamp(offset: u64) -> u32 {
    u32::try_from(offset).unwrap_or(u32::MAX)
}

/// The bit fields of a 32-bit bitmap whose channels are where an
/// uncompressed one has them: red, green, blue.
const STANDARD_FIELDS: [u32; 3] = [0x00ff_0000, 0x0000_ff00, 0x0000_00ff];

/// The image of the Windows bitmap `bytes`.
///
/// # Errors
///
/// When it is longer than any logo, is no bitmap, ends early, or holds a
/// size or a pixel format outside what is drawn ([`Error`]).
pub fn decode(bytes: &[u8]) -> Result<Image, Error> {
    if bytes.len() > LARGEST_FILE {
        return Err(Error::TooLarge(bytes.len()));
    }
    if bytes.get(..2) != Some(b"BM".as_slice()) {
        return Err(Error::NoSignature);
    }
    let start = usize::try_from(le32(bytes, 10)?).map_err(|_| Error::Truncated(bytes.len()))?;
    let header = le32(bytes, 14)?;
    // BITMAPINFOHEADER and its successors: 40 bytes, 52 and 56 with the
    // bit fields inside, 108 (V4) and 124 (V5). OS/2's 12 has no
    // compression and 16-bit sides, and no firmware writes it.
    if !matches!(header, 40 | 52 | 56 | 108 | 124) {
        return Err(Error::Header(header));
    }
    let width = i64::from(le32(bytes, 18)?.cast_signed());
    let height = i64::from(le32(bytes, 22)?.cast_signed());
    let bits = le16(bytes, 28)?;
    let compression = le32(bytes, 30)?;
    let side = |value: i64| {
        u32::try_from(value)
            .ok()
            .filter(|side| (1..=LARGEST_SIDE).contains(side))
    };
    let (Some(columns), Some(rows)) = (side(width), side(height.abs())) else {
        return Err(Error::Size { width, height });
    };
    let format = Error::Format { bits, compression };
    match (bits, compression) {
        (24 | 32, 0) => {}
        (32, 3) => {
            // The fields follow a 40-byte header, or are inside a longer.
            let fields = [le32(bytes, 54)?, le32(bytes, 58)?, le32(bytes, 62)?];
            if fields != STANDARD_FIELDS {
                return Err(format);
            }
        }
        _ => return Err(format),
    }
    // A positive height lists the rows from the bottom, a negative from
    // the top.
    let bottom_up = height > 0;
    let width = usize::try_from(columns).map_err(|_| format.clone())?;
    let height = usize::try_from(rows).map_err(|_| format.clone())?;
    let step = usize::from(bits / 8);
    // Each row is padded to four bytes.
    let stride = (width * step).div_ceil(4) * 4;
    let end = stride
        .checked_mul(height)
        .and_then(|size| size.checked_add(start))
        .ok_or(Error::Truncated(bytes.len()))?;
    let data = bytes.get(start..end).ok_or(Error::Truncated(bytes.len()))?;
    let mut pixels = Vec::with_capacity(width * height * 4);
    for row in 0..height {
        let stored = if bottom_up { height - 1 - row } else { row };
        let line = &data[stored * stride..stored * stride + width * step];
        for pixel in line.chunks_exact(step) {
            pixels.extend_from_slice(&[pixel[0], pixel[1], pixel[2], 0xff]);
        }
    }
    Ok(Image {
        width: columns,
        height: rows,
        pixels,
    })
}

/// The little-endian 32-bit word at `at`.
fn le32(bytes: &[u8], at: usize) -> Result<u32, Error> {
    bytes
        .get(at..at + 4)
        .and_then(|word| word.try_into().ok())
        .map(u32::from_le_bytes)
        .ok_or(Error::Truncated(bytes.len()))
}

/// The little-endian 16-bit word at `at`.
fn le16(bytes: &[u8], at: usize) -> Result<u16, Error> {
    bytes
        .get(at..at + 2)
        .and_then(|word| word.try_into().ok())
        .map(u16::from_le_bytes)
        .ok_or(Error::Truncated(bytes.len()))
}

/// Where a logo of `width` by `height` pixels, which the firmware drew at
/// `x`, `y`, goes on a screen of `screen_width` by `screen_height`: its
/// top left corner, or `None` where it does not fit.
///
/// The firmware centres its logo across the screen it set up (ACPI's
/// table and Microsoft's guidance ask it to), so the width of that screen
/// is twice `x` and the logo's width. Where it is the screen's own, the
/// screen is the firmware's, and the logo goes where the firmware drew it,
/// to the pixel. On another screen it is centred across and its centre
/// put at [`CENTRE_HEIGHT`], as plymouth's two-step plugin places it where
/// the screen is not the firmware's.
#[must_use]
pub fn place(
    (width, height): (u32, u32),
    (x, y): (u32, u32),
    (screen_width, screen_height): (u32, u32),
) -> Option<(u32, u32)> {
    if width > screen_width || height > screen_height {
        return None;
    }
    let firmware_width = u64::from(x) * 2 + u64::from(width);
    let fits = u64::from(x) + u64::from(width) <= u64::from(screen_width)
        && u64::from(y) + u64::from(height) <= u64::from(screen_height);
    if firmware_width.abs_diff(u64::from(screen_width)) <= 1 && fits {
        return Some((x, y));
    }
    let across = (screen_width - width) / 2;
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a height of at most a screen's, rounded and held to the screen"
    )]
    let down = (f64::from(screen_height) * CENTRE_HEIGHT - f64::from(height) / 2.0)
        .round()
        .clamp(0.0, f64::from(screen_height - height)) as u32;
    Some((across, down))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Error, Image, Logo, decode, place, read};

    /// A bitmap of `width` by `height` (negative: rows from the top),
    /// `bits` a pixel, with a header of `header` bytes, whose pixel at
    /// column `c`, row `r` from the top is `(c, r, c + r)` as blue, green,
    /// red.
    fn bitmap(width: i32, height: i32, bits: u16, header: u32) -> Vec<u8> {
        fielded(width, height, bits, header, if bits == 32 { 3 } else { 0 })
    }

    /// [`bitmap`] with the compression `compression`: 0, or 3 with the
    /// standard bit fields.
    fn fielded(width: i32, height: i32, bits: u16, header: u32, compression: u32) -> Vec<u8> {
        let step = usize::from(bits / 8);
        let columns = usize::try_from(width).expect("a width");
        let rows = usize::try_from(height.unsigned_abs()).expect("a height");
        let stride = (columns * step).div_ceil(4) * 4;
        let start = 14
            + header as usize
            + if compression == 3 && header == 40 {
                12
            } else {
                0
            };
        let mut file = vec![0_u8; start + stride * rows];
        file[..2].copy_from_slice(b"BM");
        let length = u32::try_from(file.len()).expect("a size");
        file[2..6].copy_from_slice(&length.to_le_bytes());
        file[10..14].copy_from_slice(&u32::try_from(start).expect("an offset").to_le_bytes());
        file[14..18].copy_from_slice(&header.to_le_bytes());
        file[18..22].copy_from_slice(&width.to_le_bytes());
        file[22..26].copy_from_slice(&height.to_le_bytes());
        file[26..28].copy_from_slice(&1_u16.to_le_bytes());
        file[28..30].copy_from_slice(&bits.to_le_bytes());
        if compression == 3 {
            file[30..34].copy_from_slice(&3_u32.to_le_bytes());
            for (at, field) in [54, 58, 62].into_iter().zip(super::STANDARD_FIELDS) {
                file[at..at + 4].copy_from_slice(&field.to_le_bytes());
            }
        }
        for row in 0..rows {
            let stored = if height > 0 { rows - 1 - row } else { row };
            for column in 0..columns {
                let at = start + stored * stride + column * step;
                let value = |n: usize| u8::try_from(n % 256).expect("a byte");
                file[at] = value(column);
                file[at + 1] = value(row);
                file[at + 2] = value(column + row);
                if bits == 32 {
                    // A fourth byte the firmware does not draw by.
                    file[at + 3] = 0x10;
                }
            }
        }
        file
    }

    /// The pixel at column `c`, row `r` of `image`, as blue, green, red,
    /// alpha.
    fn pixel(image: &Image, c: usize, r: usize) -> [u8; 4] {
        let at = (r * image.width as usize + c) * 4;
        image.pixels[at..at + 4].try_into().expect("four bytes")
    }

    #[test]
    fn every_supported_bitmap_reads_as_the_same_pixels_from_the_top() {
        for (bits, header, height) in [
            (24, 40, 3),
            (24, 40, -3),
            (24, 124, 3),
            (32, 40, 3),
            (32, 108, -3),
            (32, 56, 3),
        ] {
            let image = decode(&bitmap(5, height, bits, header)).expect("a bitmap");
            let plain = decode(&fielded(5, height, bits, header, 0)).expect("a bitmap");
            assert_eq!(plain, image, "{bits} {header} {height} uncompressed");
            assert_eq!(
                (image.width, image.height),
                (5, 3),
                "{bits} {header} {height}"
            );
            assert_eq!(image.pixels.len(), 5 * 3 * 4);
            for (c, r) in [(0, 0), (4, 0), (2, 1), (4, 2)] {
                let n = |v: usize| u8::try_from(v).expect("small");
                assert_eq!(
                    pixel(&image, c, r),
                    [n(c), n(r), n(c + r), 0xff],
                    "{bits} {header} {height} at {c},{r}"
                );
            }
        }
    }

    #[test]
    fn a_file_that_is_no_drawable_bitmap_is_refused_with_its_reason() {
        let good = bitmap(4, 2, 24, 40);
        let mut unsigned = good.clone();
        unsigned[0] = b'X';
        assert_eq!(decode(&unsigned), Err(Error::NoSignature));
        assert_eq!(
            decode(&good[..good.len() - 1]),
            Err(Error::Truncated(good.len() - 1))
        );
        assert_eq!(decode(&good[..20]), Err(Error::Truncated(20)));
        let mut core = good.clone();
        core[14..18].copy_from_slice(&12_u32.to_le_bytes());
        assert_eq!(decode(&core), Err(Error::Header(12)));
        let mut empty = good.clone();
        empty[18..22].copy_from_slice(&0_i32.to_le_bytes());
        assert_eq!(
            decode(&empty),
            Err(Error::Size {
                width: 0,
                height: 2
            })
        );
        let mut wide = good.clone();
        wide[18..22].copy_from_slice(&7681_i32.to_le_bytes());
        assert_eq!(
            decode(&wide).map_err(|error| atomos_error::said(&error)),
            Err("a bitmap of 7681x2 pixels, outside 1 to 7680 a side".to_owned())
        );
        let mut paletted = good.clone();
        paletted[28..30].copy_from_slice(&8_u16.to_le_bytes());
        assert_eq!(
            decode(&paletted),
            Err(Error::Format {
                bits: 8,
                compression: 0
            })
        );
        let mut compressed = good.clone();
        compressed[30..34].copy_from_slice(&1_u32.to_le_bytes());
        assert_eq!(
            decode(&compressed),
            Err(Error::Format {
                bits: 24,
                compression: 1
            })
        );
        let mut swapped = bitmap(4, 2, 32, 40);
        swapped[54..58].copy_from_slice(&0x0000_00ff_u32.to_le_bytes());
        assert_eq!(
            decode(&swapped),
            Err(Error::Format {
                bits: 32,
                compression: 3
            })
        );
        let huge = vec![0_u8; super::LARGEST_FILE + 1];
        assert_eq!(decode(&huge), Err(Error::TooLarge(super::LARGEST_FILE + 1)));
        let mut far = good;
        far[10..14].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(decode(&far), Err(Error::Truncated(_))));
    }

    #[test]
    fn the_logo_goes_where_the_firmware_drew_it_on_the_firmware_s_screen() {
        // 1920 wide, a 300x100 logo centred: 810 either side.
        assert_eq!(
            place((300, 100), (810, 362), (1920, 1080)),
            Some((810, 362))
        );
        // An odd remainder the firmware rounded either way.
        assert_eq!(
            place((301, 100), (810, 362), (1920, 1080)),
            Some((810, 362))
        );
    }

    #[test]
    fn on_another_screen_the_logo_is_centred_across_at_the_golden_section() {
        // Drawn for 1024 wide, shown on 1920x1080.
        assert_eq!(
            place((300, 100), (362, 250), (1920, 1080)),
            Some((810, 363))
        );
        // An offset that would not fit is never kept.
        assert_eq!(
            place((300, 100), (810, 1000), (1920, 1080)),
            Some((810, 363))
        );
        // Near the top, held to the screen.
        assert_eq!(place((300, 100), (0, 0), (400, 100)), Some((50, 0)));
        // A logo larger than the screen is not drawn.
        assert_eq!(place((300, 100), (0, 0), (200, 1080)), None);
        assert_eq!(place((300, 100), (0, 0), (1920, 99)), None);
    }

    /// A BGRT under a directory of the test's own, as Linux lays it out.
    fn table(status: &str, kind: &str, image: &[u8]) -> tempfile::TempDir {
        let at = tempfile::tempdir().expect("a directory");
        for (file, held) in [
            ("status", status),
            ("type", kind),
            ("version", "1"),
            ("xoffset", "810"),
            ("yoffset", "362\n"),
        ] {
            std::fs::write(at.path().join(file), format!("{held}\n")).expect("written");
        }
        std::fs::write(at.path().join("image"), image).expect("written");
        at
    }

    #[test]
    fn the_table_reads_as_the_logo_and_where_it_was_drawn() {
        let image = bitmap(3, 2, 24, 40);
        for status in ["1", "0"] {
            let at = table(status, "0", &image);
            let logo = read(at.path()).expect("read").expect("a logo");
            assert_eq!(
                logo,
                Logo {
                    image: decode(&image).expect("a bitmap"),
                    x: 810,
                    y: 362,
                }
            );
        }
        assert_eq!(read(Path::new("/nonexistent/bgrt")), Ok(None));
    }

    #[test]
    fn a_table_that_says_no_drawable_logo_is_refused_with_its_reason() {
        let image = bitmap(3, 2, 24, 40);
        let turned = table("3", "0", &image);
        assert_eq!(read(turned.path()), Err(Error::Rotated(90)));
        let upside = table("5", "0", &image);
        assert_eq!(
            read(upside.path()).map_err(|error| atomos_error::said(&error)),
            Err("the firmware drew its logo turned by 180 degrees".to_owned())
        );
        let other = table("1", "1", &image);
        assert_eq!(read(other.path()), Err(Error::NotABitmap(1)));
        let garbled = table("one", "0", &image);
        assert_eq!(
            read(garbled.path()),
            Err(Error::NotANumber {
                file: "status",
                held: "one".to_owned()
            })
        );
        let missing = table("1", "0", &image);
        std::fs::remove_file(missing.path().join("xoffset")).expect("removed");
        let why = read(missing.path())
            .map_err(|error| atomos_error::said(&error))
            .expect_err("unread");
        assert!(
            why.ends_with("xoffset could not be read: No such file or directory (os error 2)"),
            "{why}"
        );
        let imageless = table("1", "0", &image);
        std::fs::remove_file(imageless.path().join("image")).expect("removed");
        let why = read(imageless.path())
            .map_err(|error| atomos_error::said(&error))
            .expect_err("unread");
        assert!(
            why.ends_with("image could not be read: No such file or directory (os error 2)"),
            "{why}"
        );
        let broken = table("1", "0", b"BM");
        assert_eq!(read(broken.path()), Err(Error::Truncated(2)));
        // A file that opens but does not read, as a directory does.
        let unreadable = table("1", "0", &image);
        std::fs::remove_file(unreadable.path().join("image")).expect("removed");
        std::fs::create_dir(unreadable.path().join("image")).expect("made");
        let why = read(unreadable.path())
            .map_err(|error| atomos_error::said(&error))
            .expect_err("unread");
        assert!(
            why.ends_with("image could not be read: Is a directory (os error 21)"),
            "{why}"
        );
    }

    #[test]
    fn a_bitmap_longer_than_any_logo_is_read_no_further_than_one_byte_past_it() {
        let mut huge = bitmap(3, 2, 24, 40);
        huge.resize(super::LARGEST_FILE + 4096, 0);
        let at = table("1", "0", &huge);
        assert_eq!(
            read(at.path()),
            Err(Error::TooLarge(super::LARGEST_FILE + 1))
        );
    }
}
