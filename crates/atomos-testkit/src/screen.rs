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

use std::fmt::Write as _;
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
    /// A reference picture could not be read or written.
    #[error("the reference picture {}: {why}; {remedy}", file.display())]
    Reference {
        /// The picture.
        file: PathBuf,
        /// What the system said.
        why: std::io::Error,
        /// How the reference is made: [`BLESS`] for one a test writes, or
        /// what the caller of [`reference()`] names.
        remedy: &'static str,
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

    /// The part of it that `region` holds, as a picture of its own: for a
    /// question of one place on the screen, where the whole would count
    /// what stands elsewhere in the same colour. What of the region lies
    /// outside the picture is not in it.
    #[must_use]
    pub fn part(&self, region: Region) -> Self {
        let columns = region.left..self.width.min(region.right.saturating_add(1));
        let rows = region.top..self.height.min(region.bottom.saturating_add(1));
        let pixels = self
            .pixels
            .iter()
            .enumerate()
            .filter(|&(at, _)| {
                columns.contains(&(at % self.width)) && rows.contains(&(at / self.width))
            })
            .map(|(_, &pixel)| pixel)
            .collect();
        Self {
            width: columns.len(),
            height: rows.len(),
            pixels,
        }
    }

    /// The picture as a binary PPM, as QEMU's `screendump` writes one:
    /// what [`Picture::from_ppm`] reads back as this picture.
    #[must_use]
    pub fn ppm(&self) -> Vec<u8> {
        let mut out = format!("P6\n{} {}\n255\n", self.width, self.height).into_bytes();
        out.extend(self.pixels.iter().flatten());
        out
    }

    /// How many of its pixels differ from `other`'s at the same place by
    /// more than `slack` in some channel; `None` where the two are not the
    /// same size, which no count of pixels says.
    #[must_use]
    pub fn differing(&self, other: &Self, slack: u8) -> Option<usize> {
        (self.width == other.width && self.height == other.height).then(|| {
            self.pixels
                .iter()
                .zip(&other.pixels)
                .filter(|(one, two)| {
                    one.iter()
                        .zip(two.iter())
                        .any(|(&a, &b)| a.abs_diff(b) > slack)
                })
                .count()
        })
    }

    /// Where it differs from `other`: how many pixels, and the smallest
    /// [`Region`] that holds them all; none where the two are the same,
    /// and all of it where they are not the same size.
    #[must_use]
    pub fn changed(&self, other: &Self) -> Option<(usize, Region)> {
        if (self.width, self.height) != (other.width, other.height) {
            let whole = Region::at(0, 0).joined(Region::at(
                self.width.max(other.width).saturating_sub(1),
                self.height.max(other.height).saturating_sub(1),
            ));
            return Some((self.pixels.len().max(other.pixels.len()), whole));
        }
        let mut changed: Option<(usize, Region)> = None;
        for (at, _) in self
            .pixels
            .iter()
            .zip(&other.pixels)
            .enumerate()
            .filter(|(_, (one, two))| one != two)
        {
            let pixel = Region::at(at % self.width, at / self.width);
            changed = Some(changed.map_or((1, pixel), |(count, region)| {
                (count + 1, region.joined(pixel))
            }));
        }
        changed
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

/// How a reference a test writes is made: by the test itself.
pub const BLESS: &str = "write it with ATOMOS_BLESS=1 and look at it";

/// How many pixels of `picture` differ from its reference at `file` by
/// more than `slack` in some channel -- `None` where the two are not the
/// same size -- the reference being a binary PPM compressed by gzip. Where
/// `ATOMOS_BLESS=1`, `picture` is written as the reference instead, and
/// nothing differs: look at it.
///
/// # Errors
///
/// [`Error::Reference`] where the reference cannot be read or written, and
/// what reading a PPM can say of one that is no picture.
pub fn held_to(picture: &Picture, file: &Path, slack: u8) -> Result<Option<usize>, Error> {
    let blessing = std::env::var_os("ATOMOS_BLESS").is_some_and(|bless| bless == "1");
    held_or_blessed(picture, file, slack, blessing)
}

/// [`held_to`], blessing where `blessing` says.
fn held_or_blessed(
    picture: &Picture,
    file: &Path,
    slack: u8,
    blessing: bool,
) -> Result<Option<usize>, Error> {
    use std::io::Write as _;

    let failed = |why| Error::Reference {
        file: file.to_owned(),
        why,
        remedy: BLESS,
    };
    if blessing {
        if let Some(directory) = file.parent() {
            std::fs::create_dir_all(directory).map_err(failed)?;
        }
        let mut written = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        written.write_all(&picture.ppm()).map_err(failed)?;
        std::fs::write(file, written.finish().map_err(failed)?).map_err(failed)?;
        return Ok(Some(0));
    }
    Ok(picture.differing(&reference(file, BLESS)?, slack))
}

/// The reference picture at `file`, a binary PPM compressed by gzip, as
/// [`held_to`] holds a picture to it -- for a reference no test may bless,
/// one taken from another program's screen, read and never written; where
/// it cannot be read, `remedy` says how it is made.
///
/// # Errors
///
/// [`Error::Reference`] where it cannot be read or is no gzip, and what
/// reading a PPM can say of one that is no picture.
pub fn reference(file: &Path, remedy: &'static str) -> Result<Picture, Error> {
    use std::io::Read as _;

    let failed = |why| Error::Reference {
        file: file.to_owned(),
        why,
        remedy,
    };
    let mut ppm = Vec::new();
    flate2::read::GzDecoder::new(std::fs::File::open(file).map_err(failed)?)
        .read_to_end(&mut ppm)
        .map_err(failed)?;
    Picture::from_ppm(&ppm)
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

/// Hold the key `key` down, or let it go, as QEMU names keys: what a person
/// does who holds Alt while a switcher shows; asked over `qmp`, as
/// [`point`] is.
///
/// # Errors
///
/// [`Error`] when QEMU cannot be asked, or does not know the key.
pub fn hold(qmp: &mut Qmp, key: &str, down: bool) -> Result<(), Error> {
    qmp.execute(&format!(
        r#"{{"execute":"input-send-event","arguments":{{"events":[{{"type":"key","data":{{"down":{down},"key":{}}}}}]}}}}"#,
        qcode(key)?
    ))?;
    Ok(())
}

/// The largest coordinate QMP's absolute axes take, the far edge of the
/// screen (QEMU's `INPUT_EVENT_ABS_MAX`).
const ABSOLUTE: u64 = 0x7fff;

/// How many steps a drag moves the pointer in once it drags: a toolkit
/// follows each as a motion of its own.
const DRAG_STEPS: u32 = 16;

/// How long the pointer rests at each step of a drag, so that the machine
/// reads each as a motion of its own rather than one jump.
const DRAG_PAUSE: std::time::Duration = std::time::Duration::from_millis(40);

/// How far a drag first moves the pointer, at once, across: past the
/// threshold a toolkit starts a drag at (GTK's is 8 pixels).
const NUDGE: u32 = 24;

/// How long the pointer then rests: long enough for the toolkit to ask the
/// compositor to move its window and the compositor to start the move,
/// which takes the pointer where it is then as where the move starts.
const NUDGE_REST: std::time::Duration = std::time::Duration::from_millis(600);

/// The pixel `at` of a screen `size` pixels big as QMP's absolute axes
/// name it, as QEMU's own displays scale a pointer to them: each axis from
/// 0 to [`ABSOLUTE`] across the screen.
fn absolute(at: (u32, u32), size: (u32, u32)) -> (u64, u64) {
    let scaled = |at: u32, size: u32| u64::from(at) * ABSOLUTE / u64::from(size.max(1));
    (scaled(at.0, size.0), scaled(at.1, size.1))
}

/// QMP's `input-send-event` of the pointer moved to the pixel `at` of a
/// screen `size` big.
fn moved_to(at: (u32, u32), size: (u32, u32)) -> String {
    let (x, y) = absolute(at, size);
    format!(
        r#"{{"execute":"input-send-event","arguments":{{"events":[{{"type":"abs","data":{{"axis":"x","value":{x}}}}},{{"type":"abs","data":{{"axis":"y","value":{y}}}}}]}}}}"#
    )
}

/// A button of the pointer, as QMP names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Button {
    /// The left button: a click, a selection, a drag.
    Left,
    /// The middle button: where X11 and Wayland paste the primary
    /// selection.
    Middle,
}

impl Button {
    /// The button's name in QMP's `InputButton`.
    const fn word(self) -> &'static str {
        match self {
            Self::Left => "left",
            Self::Middle => "middle",
        }
    }
}

/// QMP's `input-send-event` of `button` pressed or let go.
fn button_event(button: Button, down: bool) -> String {
    let name = button.word();
    format!(
        r#"{{"execute":"input-send-event","arguments":{{"events":[{{"type":"btn","data":{{"down":{down},"button":"{name}"}}}}]}}}}"#
    )
}

/// QMP's `input-send-event` of the left button pressed or let go.
fn left_button(down: bool) -> String {
    button_event(Button::Left, down)
}

/// Move the pointer to the pixel `at` of a screen `size` pixels big, as an
/// absolute pointing device does -- a tablet, or the VMware mouse a q35
/// machine has -- and let it rest there; asked over `qmp`, a machine's
/// [`monitor`](crate::qemu::Machine::monitor).
///
/// # Errors
///
/// [`Error`] when QEMU cannot be asked.
pub fn point(qmp: &mut Qmp, at: (u32, u32), size: (u32, u32)) -> Result<(), Error> {
    qmp.execute(&moved_to(at, size))?;
    Ok(())
}

/// Hold the pointer's button `button` down where the pointer is, or let
/// it go, as [`hold`] holds a key: the start and the end of a drag whose
/// steps the caller paces with [`point`], as a toolkit that reads its input
/// late needs them paced. Asked over `qmp`, as [`point`] is.
///
/// # Errors
///
/// [`Error`] when QEMU cannot be asked.
pub fn hold_button(qmp: &mut Qmp, button: Button, down: bool) -> Result<(), Error> {
    qmp.execute(&button_event(button, down))?;
    Ok(())
}

/// Click `button` `times` times in a row at the pixel `at` of a screen
/// `size` pixels big: the pointer moved there and let rest, then each press
/// and release a short pause apart -- twice, a toolkit's double click,
/// which selects a word. Asked over `qmp`, as [`point`] is.
///
/// # Errors
///
/// [`Error`] when QEMU cannot be asked.
pub fn click(
    qmp: &mut Qmp,
    at: (u32, u32),
    size: (u32, u32),
    button: Button,
    times: u32,
) -> Result<(), Error> {
    qmp.execute(&moved_to(at, size))?;
    #[expect(
        clippy::disallowed_methods,
        reason = "input pacing: QMP hands the guest each event at once, and nothing says the guest's compositor has read one before the next"
    )]
    std::thread::sleep(DRAG_PAUSE);
    for _ in 0..times {
        qmp.execute(&button_event(button, true))?;
        #[expect(
            clippy::disallowed_methods,
            reason = "input pacing: QMP hands the guest each event at once, and nothing says the guest's compositor has read one before the next"
        )]
        std::thread::sleep(DRAG_PAUSE);
        qmp.execute(&button_event(button, false))?;
        #[expect(
            clippy::disallowed_methods,
            reason = "input pacing: QMP hands the guest each event at once, and nothing says the guest's compositor has read one before the next"
        )]
        std::thread::sleep(DRAG_PAUSE);
    }
    Ok(())
}

/// Drag with the left button whatever is at the pixel `from` of a screen
/// `size` pixels big by `to - from`: what a person does to a window's
/// header bar to move it. Pressed at `from`, the pointer is first nudged
/// 24 pixels across and let rest, so that the drag starts with the
/// pointer still and where it is known -- a compositor moves a window from
/// where the pointer is once the toolkit asks it to, not from where the
/// button went down -- then moved in 16 steps to `to`, nudged
/// the same, and let go: the window moves by exactly `to - from`, however
/// long the machine took to start the move. Asked over `qmp`, as [`point`]
/// is.
///
/// # Errors
///
/// [`Error`] when QEMU cannot be asked.
pub fn drag(
    qmp: &mut Qmp,
    from: (u32, u32),
    to: (u32, u32),
    size: (u32, u32),
) -> Result<(), Error> {
    qmp.execute(&moved_to(from, size))?;
    #[expect(
        clippy::disallowed_methods,
        reason = "input pacing: QMP hands the guest each event at once, and nothing says the guest's compositor has read one before the next"
    )]
    std::thread::sleep(DRAG_PAUSE);
    qmp.execute(&left_button(true))?;
    #[expect(
        clippy::disallowed_methods,
        reason = "input pacing: QMP hands the guest each event at once, and nothing says the guest's compositor has read one before the next"
    )]
    std::thread::sleep(DRAG_PAUSE);
    let (start, end) = (
        (from.0.saturating_add(NUDGE), from.1),
        (to.0.saturating_add(NUDGE), to.1),
    );
    qmp.execute(&moved_to(start, size))?;
    #[expect(
        clippy::disallowed_methods,
        reason = "input pacing: QMP hands the guest each event at once, and nothing says the guest's compositor has read one before the next"
    )]
    std::thread::sleep(NUDGE_REST);
    for step in 1..=DRAG_STEPS {
        let between = |from: u32, to: u32| {
            let moved = (i64::from(to) - i64::from(from)) * i64::from(step) / i64::from(DRAG_STEPS);
            u32::try_from(i64::from(from) + moved).unwrap_or(to)
        };
        qmp.execute(&moved_to(
            (between(start.0, end.0), between(start.1, end.1)),
            size,
        ))?;
        #[expect(
            clippy::disallowed_methods,
            reason = "input pacing: QMP hands the guest each event at once, and nothing says the guest's compositor has read one before the next"
        )]
        std::thread::sleep(DRAG_PAUSE);
    }
    qmp.execute(&left_button(false))?;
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

/// A rectangle of a screen, by the columns and rows of its edges, each
/// within it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Region {
    /// Its leftmost column.
    pub left: usize,
    /// Its top row.
    pub top: usize,
    /// Its rightmost column.
    pub right: usize,
    /// Its bottom row.
    pub bottom: usize,
}

impl Region {
    /// The one pixel at column `x` and row `y`.
    #[must_use]
    pub const fn at(x: usize, y: usize) -> Self {
        Self {
            left: x,
            top: y,
            right: x,
            bottom: y,
        }
    }

    /// The smallest region that holds it and `other`.
    #[must_use]
    pub fn joined(self, other: Self) -> Self {
        Self {
            left: self.left.min(other.left),
            top: self.top.min(other.top),
            right: self.right.max(other.right),
            bottom: self.bottom.max(other.bottom),
        }
    }
}

impl std::fmt::Display for Region {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "x {}..={}, y {}..={}",
            self.left, self.right, self.top, self.bottom
        )
    }
}

/// The recent pictures of a screen looked at picture by picture: the last
/// [`Recent::KEPT`] of them, and where each differed from the one before,
/// since the looking began -- what a wait for the screen that ran out
/// keeps ([`Recent::kept`]), so that its run says what moved, and where.
#[derive(Debug)]
pub struct Recent {
    /// When the looking began.
    begun: std::time::Instant,
    /// The last pictures, each with when it was taken.
    pictures: std::collections::VecDeque<(std::time::Duration, Picture)>,
    /// Each change from one picture to the next: when, how many pixels,
    /// and where.
    changes: Vec<(std::time::Duration, usize, Region)>,
}

impl Recent {
    /// How many of the last pictures are kept.
    pub const KEPT: usize = 10;

    /// How many of the last changes [`Recent::kept`] says one by one.
    pub const SAID: usize = 40;

    /// Looking that begins now.
    #[must_use]
    pub fn begun() -> Self {
        Self {
            begun: std::time::Instant::now(),
            pictures: std::collections::VecDeque::with_capacity(Self::KEPT + 1),
            changes: Vec::new(),
        }
    }

    /// `picture` seen now: kept among the last, and where it differs from
    /// the one before, noted.
    pub fn saw(&mut self, picture: &Picture) {
        let at = self.begun.elapsed();
        if let Some(change) = self
            .pictures
            .back()
            .and_then(|(_, before)| before.changed(picture))
        {
            self.changes.push((at, change.0, change.1));
        }
        self.pictures.push_back((at, picture.clone()));
        while self.pictures.len() > Self::KEPT {
            self.pictures.pop_front();
        }
    }

    /// The last pictures written among `machine`'s files as
    /// `<name>-00.ppm`, `<name>-01.ppm` and on, oldest first, by
    /// [`crate::qemu::Machine::keep`], and what was seen: each kept picture's file and when it was taken, how many
    /// changes there were, the region all of them lie in, and the last
    /// [`Recent::SAID`] of them one by one -- a picture that could not be
    /// written said in its place.
    #[must_use]
    pub fn kept(&self, machine: &crate::qemu::Machine, name: &str) -> String {
        let mut said = String::new();
        for (index, (at, picture)) in self.pictures.iter().enumerate() {
            let file = machine.keep(picture, &format!("{name}-{index:02}.ppm"));
            let _ = match file {
                Ok(file) => writeln!(said, "{:.3} s: {}", at.as_secs_f64(), file.display()),
                Err(error) => writeln!(
                    said,
                    "{:.3} s: not kept: {}",
                    at.as_secs_f64(),
                    atomos_error::said(&error)
                ),
            };
        }
        let whole = self
            .changes
            .iter()
            .map(|(_, _, region)| *region)
            .reduce(Region::joined);
        let _ = match whole {
            Some(whole) => writeln!(
                said,
                "{} change(s) in {:.3} s, all within {whole}; the last:",
                self.changes.len(),
                self.begun.elapsed().as_secs_f64()
            ),
            None => writeln!(
                said,
                "no change in {:.3} s",
                self.begun.elapsed().as_secs_f64()
            ),
        };
        for (at, count, region) in self.changes.iter().rev().take(Self::SAID).rev() {
            let _ = writeln!(
                said,
                "{:.3} s: {count} pixel(s), {region}",
                at.as_secs_f64()
            );
        }
        said
    }
}

#[cfg(test)]
mod tests {
    use super::{Picture, Region, qcode};

    #[test]
    fn a_part_of_a_picture_holds_its_region_s_pixels_alone() {
        let picture = super::Picture {
            width: 3,
            height: 2,
            pixels: vec![[1; 3], [2; 3], [3; 3], [4; 3], [5; 3], [6; 3]],
        };
        let part = picture.part(Region::at(1, 0).joined(Region::at(2, 1)));
        assert_eq!((part.width, part.height), (2, 2));
        assert_eq!(part.pixels, [[2; 3], [3; 3], [5; 3], [6; 3]]);
        // The colour that only the rest of the picture has is not in it.
        assert!(picture.share_of([4; 3], 0) > 0.0);
        assert!(part.share_of([4; 3], 0) <= 0.0);
        // A region that reaches past the picture ends with it; one that
        // lies outside it holds nothing.
        let clipped = picture.part(Region::at(2, 1).joined(Region::at(9, 9)));
        assert_eq!((clipped.width, clipped.height), (1, 1));
        assert_eq!(clipped.pixels, [[6; 3]]);
        assert_eq!(picture.part(Region::at(7, 7)).pixels, [[0_u8; 3]; 0]);
    }

    #[test]
    fn a_picture_is_written_as_qemu_writes_it_and_compared_pixel_by_pixel() {
        let picture = super::Picture {
            width: 2,
            height: 1,
            pixels: vec![[1, 2, 3], [250, 251, 252]],
        };
        let ppm = picture.ppm();
        assert_eq!(&ppm[..11], b"P6\n2 1\n255\n");
        let read = super::Picture::from_ppm(&ppm).expect("read back");
        assert_eq!(read.pixels, picture.pixels);
        assert_eq!(picture.differing(&read, 0), Some(0));
        let shifted = super::Picture {
            pixels: vec![[1, 2, 11], [250, 251, 253]],
            ..read
        };
        // The first by 8 in blue, the second by 1.
        assert_eq!(picture.differing(&shifted, 0), Some(2));
        assert_eq!(picture.differing(&shifted, 1), Some(1));
        assert_eq!(picture.differing(&shifted, 8), Some(0));
        let taller = super::Picture {
            width: 1,
            height: 2,
            pixels: picture.pixels.clone(),
        };
        assert_eq!(picture.differing(&taller, 255), None);
    }

    #[test]
    fn a_reference_that_cannot_be_written_is_said_with_its_file() {
        let picture = super::Picture {
            width: 1,
            height: 1,
            pixels: vec![[36, 31, 49]],
        };
        // No file at all, and so no directory to make for it.
        let nowhere = super::held_or_blessed(&picture, std::path::Path::new(""), 0, true)
            .expect_err("nothing is written to no file");
        assert!(
            matches!(&nowhere, super::Error::Reference { file, .. } if file.as_os_str().is_empty()),
            "{}",
            atomos_error::said(&nowhere)
        );
        // Its directory where a file is.
        let directory = tempfile::tempdir().expect("a directory");
        let taken = directory.path().join("taken");
        std::fs::write(&taken, b"a file").expect("written");
        let file = taken.join("reference.ppm.gz");
        let blocked = super::held_or_blessed(&picture, &file, 0, true)
            .expect_err("no directory under a file");
        assert!(
            matches!(&blocked, super::Error::Reference { file: said, .. } if *said == file),
            "{}",
            atomos_error::said(&blocked)
        );
    }

    #[test]
    fn a_picture_is_held_to_its_reference_and_blessed_where_asked() {
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("screen/reference.ppm.gz");
        let picture = super::Picture {
            width: 1,
            height: 1,
            pixels: vec![[36, 31, 49]],
        };
        let unread = super::held_to(&picture, &file, 0).expect_err("no reference yet");
        assert!(
            unread.to_string().contains("write it with ATOMOS_BLESS=1"),
            "{}",
            atomos_error::said(&unread)
        );
        assert_eq!(
            super::held_or_blessed(&picture, &file, 0, true).expect("blessed"),
            Some(0)
        );
        assert_eq!(super::held_to(&picture, &file, 0).expect("held"), Some(0));
        assert_eq!(
            super::reference(&file, super::BLESS).expect("read"),
            picture
        );
        let other = super::Picture {
            pixels: vec![[255, 255, 255]],
            ..picture
        };
        assert_eq!(super::held_to(&other, &file, 8).expect("held"), Some(1));
        std::fs::write(&file, b"not gzip").expect("written");
        assert!(matches!(
            super::held_to(&other, &file, 8),
            Err(super::Error::Reference { .. })
        ));
        // A reference no test writes is said with its own remedy, and never
        // with a blessing that would not make it.
        let taken = super::reference(&file, "take it again with ci/mutter-reference.sh")
            .expect_err("no gzip");
        let said = taken.to_string();
        assert!(
            said.ends_with("; take it again with ci/mutter-reference.sh"),
            "{said}"
        );
        assert!(!said.contains("ATOMOS_BLESS"), "{said}");
    }

    /// The pointer's buttons as QMP's `InputButton` names them (QEMU's QAPI
    /// schema, `qapi/ui.json`), pressed and let go.
    #[test]
    fn a_button_is_pressed_and_let_go_by_its_qmp_name() {
        assert!(
            super::button_event(super::Button::Middle, true)
                .ends_with(r#"{"type":"btn","data":{"down":true,"button":"middle"}}]}}"#)
        );
        assert!(
            super::left_button(false)
                .ends_with(r#"{"type":"btn","data":{"down":false,"button":"left"}}]}}"#)
        );
    }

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

    #[test]
    fn a_change_is_counted_and_boxed_and_none_between_equal_pictures() {
        let blank = Picture {
            width: 4,
            height: 3,
            pixels: vec![[0, 0, 0]; 12],
        };
        assert_eq!(blank.changed(&blank.clone()), None);
        let mut moved = blank.clone();
        moved.pixels[4 + 1] = [9, 9, 9];
        moved.pixels[2 * 4 + 3] = [0, 0, 1];
        assert_eq!(
            blank.changed(&moved),
            Some((
                2,
                Region {
                    left: 1,
                    top: 1,
                    right: 3,
                    bottom: 2
                }
            ))
        );
        let wider = Picture {
            width: 5,
            height: 3,
            pixels: vec![[0, 0, 0]; 15],
        };
        assert_eq!(
            blank.changed(&wider),
            Some((
                15,
                Region {
                    left: 0,
                    top: 0,
                    right: 4,
                    bottom: 2
                }
            ))
        );
        assert_eq!(
            Region {
                left: 1,
                top: 2,
                right: 3,
                bottom: 4
            }
            .to_string(),
            "x 1..=3, y 2..=4"
        );
    }
}
