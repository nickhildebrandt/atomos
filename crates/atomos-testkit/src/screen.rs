// SPDX-License-Identifier: Apache-2.0

//! What is on a machine's screen, and keys pressed on its keyboard.
//!
//! Asked of QEMU over its machine protocol, QMP, on a socket of the
//! machine's own: `screendump` writes what the display shows as a picture,
//! and `send-key` presses keys the way a keyboard does -- by where they are,
//! not by what they say, which is what makes the layout the machine has
//! loaded matter.
//!
//! Nothing here asserts.

use std::path::{Path, PathBuf};

use atomos_qemu::monitor::{self, Qmp};

/// Why a screen could not be read, or keys not pressed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// QEMU could not be asked.
    #[error(transparent)]
    Monitor(#[from] monitor::Error),
    /// The picture QEMU wrote could not be read.
    #[error("{}: {why}", file.display())]
    Unread {
        /// Where it was written.
        file: PathBuf,
        /// What the system said.
        why: std::io::Error,
    },
    /// The header ends before its four fields.
    #[error("the header ends before its four fields")]
    Headless,
    /// A field of the header that is no number.
    #[error("{field:?} is not a number")]
    Unnumbered {
        /// The field.
        field: String,
    },
    /// Another kind of picture than a binary PPM.
    #[error("{magic:?} is not a binary PPM")]
    NotPpm {
        /// What it begins with.
        magic: String,
    },
    /// A largest value other than 255.
    #[error("a largest value of {largest}, not 255")]
    Depth {
        /// What the header says.
        largest: String,
    },
    /// Other than three bytes for each pixel.
    #[error("{bytes} bytes of pixels for {width} by {height}")]
    Pixels {
        /// How many bytes there are.
        bytes: usize,
        /// The width the header says.
        width: usize,
        /// The height.
        height: usize,
    },
    /// A key that is no name, which would be read as more JSON.
    #[error("{key:?} is not a key QEMU names")]
    Unnamed {
        /// What was given.
        key: String,
    },
}

/// What a screen showed: its size, and every pixel, red, green and blue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Picture {
    /// Its width, in pixels.
    pub width: usize,
    /// Its height, in pixels.
    pub height: usize,
    /// Row by row, from the top left.
    pub pixels: Vec<[u8; 3]>,
}

impl Picture {
    /// Read a binary PPM, which is what QEMU's `screendump` writes: `P6`, the
    /// width, the height and a largest value of 255, then the pixels.
    ///
    /// # Errors
    ///
    /// [`Error`]: what about the file is not such a picture.
    pub fn from_ppm(bytes: &[u8]) -> Result<Self, Error> {
        let mut fields = Vec::with_capacity(4);
        let mut at = 0;
        while fields.len() < 4 {
            while bytes.get(at).is_some_and(u8::is_ascii_whitespace) {
                at += 1;
            }
            let start = at;
            while bytes.get(at).is_some_and(|b| !b.is_ascii_whitespace()) {
                at += 1;
            }
            if start == at {
                return Err(Error::Headless);
            }
            fields.push(String::from_utf8_lossy(&bytes[start..at]).into_owned());
        }
        // One whitespace byte, and then the pixels.
        at += 1;
        let number = |field: &str| {
            field.parse::<usize>().map_err(|_| Error::Unnumbered {
                field: field.to_owned(),
            })
        };
        if fields[0] != "P6" {
            return Err(Error::NotPpm {
                magic: fields[0].clone(),
            });
        }
        let (width, height) = (number(&fields[1])?, number(&fields[2])?);
        if fields[3] != "255" {
            return Err(Error::Depth {
                largest: fields[3].clone(),
            });
        }
        let data = bytes.get(at..).unwrap_or_default();
        if data.len() != width * height * 3 {
            return Err(Error::Pixels {
                bytes: data.len(),
                width,
                height,
            });
        }
        let pixels = data.as_chunks::<3>().0.to_vec();
        Ok(Self {
            width,
            height,
            pixels,
        })
    }

    /// How much of it is this colour, give or take `slack` in each channel,
    /// from 0 to 1.
    #[must_use]
    pub fn share_of(&self, colour: [u8; 3], slack: u8) -> f64 {
        if self.pixels.is_empty() {
            return 0.0;
        }
        let near = self
            .pixels
            .iter()
            .filter(|pixel| {
                pixel
                    .iter()
                    .zip(colour)
                    .all(|(&have, want)| have.abs_diff(want) <= slack)
            })
            .count();
        count(near) / count(self.pixels.len())
    }

    /// The colour most of it is, and how much of it that is: for a message
    /// that says what was on the screen instead.
    #[must_use]
    pub fn commonest(&self) -> ([u8; 3], f64) {
        let mut seen = std::collections::HashMap::<[u8; 3], usize>::new();
        for &pixel in &self.pixels {
            *seen.entry(pixel).or_default() += 1;
        }
        seen.into_iter()
            .max_by_key(|&(_, n)| n)
            .map_or(([0; 3], 0.0), |(colour, n)| {
                (colour, count(n) / count(self.pixels.len().max(1)))
            })
    }
}

/// A count as a fraction's half. A screen has a few million pixels, far
/// below where a float would round one away.
fn count(n: usize) -> f64 {
    f64::from(u32::try_from(n).unwrap_or(u32::MAX))
}

/// What the machine's display shows now.
///
/// # Errors
///
/// [`Error`] when QEMU cannot be asked, or what it wrote is not a picture.
pub fn shown(socket: &Path, file: &Path) -> Result<Picture, Error> {
    let _ = std::fs::remove_file(file);
    Qmp::connect(socket)?.execute(&format!(
        r#"{{"execute":"screendump","arguments":{{"filename":"{}"}}}}"#,
        file.display()
    ))?;
    let bytes = std::fs::read(file).map_err(|why| Error::Unread {
        file: file.to_owned(),
        why,
    })?;
    Picture::from_ppm(&bytes)
}

/// Press each key once, in order, as QEMU names keys: `y`, `ret`, `shift`.
///
/// # Errors
///
/// [`Error`] when QEMU cannot be asked, or does not know a key.
pub fn press(socket: &Path, keys: &[&str]) -> Result<(), Error> {
    let mut qmp = Qmp::connect(socket)?;
    for key in keys {
        qmp.execute(&format!(
            r#"{{"execute":"send-key","arguments":{{"keys":[{}]}}}}"#,
            qcode(key)?
        ))?;
    }
    Ok(())
}

/// Press the keys together and let them go: `alt` and `left` is a browser's
/// way back.
///
/// # Errors
///
/// [`Error`] when QEMU cannot be asked, or does not know a key.
pub fn press_together(socket: &Path, keys: &[&str]) -> Result<(), Error> {
    let pressed = keys
        .iter()
        .map(|key| qcode(key))
        .collect::<Result<Vec<String>, Error>>()?;
    Qmp::connect(socket)?.execute(&format!(
        r#"{{"execute":"send-key","arguments":{{"keys":[{}]}}}}"#,
        pressed.join(",")
    ))?;
    Ok(())
}

/// A key as QMP's `send-key` takes it -- refused when it is not a name, so
/// that nothing in it is read as more JSON.
fn qcode(key: &str) -> Result<String, Error> {
    if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err(Error::Unnamed {
            key: key.to_owned(),
        });
    }
    Ok(format!(r#"{{"type":"qcode","data":"{key}"}}"#))
}

#[cfg(test)]
mod tests {
    use super::{Picture, qcode};

    #[test]
    fn a_picture_is_read_as_qemu_writes_it() {
        let mut ppm = b"P6\n3 2\n255\n".to_vec();
        for pixel in [[0, 102, 204]; 5] {
            ppm.extend(pixel);
        }
        ppm.extend([255, 255, 255]);
        let picture = Picture::from_ppm(&ppm).expect("a picture");
        assert_eq!((picture.width, picture.height), (3, 2));
        assert!((picture.share_of([0, 102, 204], 0) - 5.0 / 6.0).abs() < 1e-9);
        assert!((picture.share_of([2, 100, 205], 2) - 5.0 / 6.0).abs() < 1e-9);
        assert!(
            picture.share_of([2, 100, 205], 1) < 1e-9,
            "outside the slack"
        );
        assert_eq!(picture.commonest().0, [0, 102, 204]);
    }

    #[test]
    fn what_is_not_such_a_picture_says_why() {
        for (bytes, why) in [
            (&b"P5\n1 1\n255\nx"[..], "not a binary PPM"),
            (b"P6\n1 1\n65535\nxxxxxx", "not 255"),
            (b"P6\n2 1\n255\nxxx", "bytes of pixels"),
            (b"P6\n1", "before its four fields"),
            (b"P6\nwide 1\n255\nxxx", "not a number"),
        ] {
            let said = Picture::from_ppm(bytes).expect_err(why).to_string();
            assert!(said.contains(why), "{said}");
        }
        let empty = Picture {
            width: 0,
            height: 0,
            pixels: Vec::new(),
        };
        assert!(empty.share_of([0; 3], 0) < 1e-9);
    }

    #[test]
    fn a_key_is_a_name_and_nothing_that_would_be_read_as_more() {
        assert_eq!(
            qcode("left").expect("a key"),
            r#"{"type":"qcode","data":"left"}"#
        );
        assert!(qcode("ctrl_r").is_ok());
        for refused in ["", "a\"", "a,b", "alt left", "\u{e4}"] {
            assert!(qcode(refused).is_err(), "{refused:?}");
        }
    }
}
