// SPDX-License-Identifier: Apache-2.0

//! What is on a machine's screen, and keys pressed on its keyboard.
//!
//! Asked of QEMU over its machine protocol, QMP, on a socket of the
//! machine's own: `screendump` writes what the display shows as a picture,
//! and `send-key` presses keys the way a keyboard does -- by where they are,
//! not by what they say, which is what makes the layout the machine has
//! loaded matter.
//!
//! Not a QMP library: the few commands this needs, each written out, and an
//! answer read as a line that says `return` or `error`. Nothing here asserts.

use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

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
    /// What about the file is not such a picture.
    pub fn from_ppm(bytes: &[u8]) -> Result<Self, String> {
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
                return Err("the header ends before its four fields".to_owned());
            }
            fields.push(String::from_utf8_lossy(&bytes[start..at]).into_owned());
        }
        // One whitespace byte, and then the pixels.
        at += 1;
        let number = |field: &str| {
            field
                .parse::<usize>()
                .map_err(|_| format!("{field:?} is not a number"))
        };
        if fields[0] != "P6" {
            return Err(format!("{:?} is not a binary PPM", fields[0]));
        }
        let (width, height) = (number(&fields[1])?, number(&fields[2])?);
        if fields[3] != "255" {
            return Err(format!("a largest value of {}, not 255", fields[3]));
        }
        let data = bytes.get(at..).unwrap_or_default();
        if data.len() != width * height * 3 {
            return Err(format!(
                "{} bytes of pixels for {width} by {height}",
                data.len()
            ));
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

/// A connection to a machine's QMP socket, ready for commands.
struct Qmp {
    writer: UnixStream,
    reader: BufReader<UnixStream>,
}

impl Qmp {
    /// Connect, read the greeting and leave negotiation mode -- waiting for
    /// the socket while QEMU is still starting.
    fn connect(socket: &Path) -> Result<Self, String> {
        let deadline = Instant::now() + Duration::from_secs(10);
        let stream = loop {
            match UnixStream::connect(socket) {
                Ok(stream) => break stream,
                Err(error) if Instant::now() > deadline => {
                    return Err(format!("QMP at {}: {error}", socket.display()));
                }
                Err(_) => std::thread::sleep(Duration::from_millis(100)),
            }
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .map_err(|error| format!("QMP: {error}"))?;
        let writer = stream
            .try_clone()
            .map_err(|error| format!("QMP: {error}"))?;
        let mut qmp = Self {
            writer,
            reader: BufReader::new(stream),
        };
        let mut greeting = String::new();
        qmp.reader
            .read_line(&mut greeting)
            .map_err(|error| format!("QMP's greeting: {error}"))?;
        qmp.execute(r#"{"execute":"qmp_capabilities"}"#)?;
        Ok(qmp)
    }

    /// Send one command and wait for its answer, passing over the events QEMU
    /// sends in between.
    fn execute(&mut self, command: &str) -> Result<(), String> {
        writeln!(self.writer, "{command}").map_err(|error| format!("QMP: {error}"))?;
        loop {
            let mut line = String::new();
            let read = self
                .reader
                .read_line(&mut line)
                .map_err(|error| format!("QMP, answering {command}: {error}"))?;
            if read == 0 {
                return Err(format!("QMP closed before answering {command}"));
            }
            if line.contains("\"return\"") {
                return Ok(());
            }
            if line.contains("\"error\"") {
                return Err(format!("QMP refused {command}: {}", line.trim()));
            }
        }
    }
}

/// What the machine's display shows now.
///
/// # Errors
///
/// When QEMU cannot be asked, or what it wrote is not a picture.
pub fn shown(socket: &Path, file: &Path) -> Result<Picture, String> {
    let _ = std::fs::remove_file(file);
    Qmp::connect(socket)?.execute(&format!(
        r#"{{"execute":"screendump","arguments":{{"filename":"{}"}}}}"#,
        file.display()
    ))?;
    let bytes = std::fs::read(file).map_err(|error| format!("{}: {error}", file.display()))?;
    Picture::from_ppm(&bytes)
}

/// Press each key once, in order, as QEMU names keys: `y`, `ret`, `shift`.
///
/// # Errors
///
/// When QEMU cannot be asked, or does not know a key.
pub fn press(socket: &Path, keys: &[&str]) -> Result<(), String> {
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
/// When QEMU cannot be asked, or does not know a key.
pub fn press_together(socket: &Path, keys: &[&str]) -> Result<(), String> {
    let pressed = keys
        .iter()
        .map(|key| qcode(key))
        .collect::<Result<Vec<String>, String>>()?;
    Qmp::connect(socket)?.execute(&format!(
        r#"{{"execute":"send-key","arguments":{{"keys":[{}]}}}}"#,
        pressed.join(",")
    ))
}

/// A key as QMP's `send-key` takes it -- refused when it is not a name, so
/// that nothing in it is read as more JSON.
fn qcode(key: &str) -> Result<String, String> {
    if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err(format!("{key:?} is not a key QEMU names"));
    }
    Ok(format!(r#"{{"type":"qcode","data":"{key}"}}"#))
}

/// Press the machine's power button: ACPI's, which a guest shuts down
/// cleanly on -- its filesystems committed and unmounted.
///
/// # Errors
///
/// When QEMU cannot be asked.
pub fn power_button(socket: &Path) -> Result<(), String> {
    Qmp::connect(socket)?.execute(r#"{"execute":"system_powerdown"}"#)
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
            let said = Picture::from_ppm(bytes).expect_err(why);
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
