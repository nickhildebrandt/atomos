// SPDX-License-Identifier: Apache-2.0

//! What is on a machine's screen, and keys pressed on its keyboard.
//!
//! A screen is read over QEMU's VNC server, one connection a machine held
//! for its life ([`crate::rfb`], [`crate::qemu::Machine::screen`]), as a
//! [`Picture`]; keys are pressed over QEMU's machine protocol, QMP, on a
//! socket of the machine's own: `send-key` presses keys the way a keyboard
//! does -- by where they are, not by what they say, which is what makes the
//! layout the machine has loaded matter.
//!
//! Nothing here asserts.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use atomos_archive_decoder::{Bounds, Decoder, PRESET_MEMORY};
use atomos_archive_encoder::{Encoder, Encoding};
use atomos_archive_methods::Gzip;
use atomos_png::picture::Pixels;
use atomos_qemu::monitor::{self, Qmp};

use crate::golden::{self, Judged, picture};

/// Why a screen could not be read, or keys not pressed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// QEMU could not be asked.
    #[error(transparent)]
    Monitor(#[from] monitor::Error),
    /// The machine's screen could not be read over its VNC server.
    #[error(transparent)]
    Rfb(#[from] crate::rfb::Error),
    /// The machine has no screen to read.
    #[error("the machine has no screen: its display is none")]
    NoScreen,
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
    /// The record of the drawer beside a directory of references is not
    /// there, or could not be read or written ([`drawn_by`]).
    #[error(transparent)]
    Golden(#[from] golden::Error),
    /// A reference picture a test writes is not there, or could not be
    /// read, written or read as a picture ([`held_to`]).
    #[error(transparent)]
    Picture(#[from] picture::Error),
    /// A reference picture no test writes could not be read, or is no
    /// gzip ([`reference()`]).
    #[error("the reference picture {}: {why}; {remedy}", file.display())]
    Reference {
        /// The picture.
        file: PathBuf,
        /// What the system said.
        why: std::io::Error,
        /// How the reference is made, as the caller of [`reference()`]
        /// names it.
        remedy: &'static str,
    },
    /// The references of a directory were blessed under another drawer
    /// than the one that drew the pictures held to them ([`drawn_by`]):
    /// never a pass, nor a skip.
    #[error(
        "the references beside {} were blessed drawn by {recorded:?}, and this run's pictures \
         are drawn by {here:?}: bless them here (ATOMOS_BLESS=1) and look at every picture \
         written, or run on a host whose drawer is the recorded one",
        file.display()
    )]
    OtherDrawer {
        /// The key of the references.
        file: PathBuf,
        /// The drawer it records, as written there; none where there is
        /// no key.
        recorded: String,
        /// This run's.
        here: String,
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
    /// Read a binary PPM, which is what a reference holds, compressed: `P6`,
    /// the width, the height and a largest value of 255, then the pixels.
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

    /// The picture as a binary PPM: what [`Picture::from_ppm`] reads back
    /// as this picture, and what a reference is, compressed.
    #[must_use]
    pub fn ppm(&self) -> Vec<u8> {
        let mut out = format!("P6\n{} {}\n255\n", self.width, self.height).into_bytes();
        out.extend(self.pixels.iter().flatten());
        out
    }

    /// How many of its pixels differ from `other`'s at the same place by
    /// more than `slack` in some channel, by the one comparison of pictures
    /// ([`picture::difference`]); `None` where the two are not the same
    /// size, which no count of pixels says.
    #[must_use]
    pub fn differing(&self, other: &Self, slack: u8) -> Option<usize> {
        picture::difference(&self.rgba(), &other.rgba(), slack).map(|found| found.pixels)
    }

    /// Where it differs from `other`: how many pixels, and the smallest
    /// [`Region`] that holds them all, as the one comparison of pictures
    /// finds them at no slack; none where the two are the same, and all of
    /// it where they are not the same size.
    #[must_use]
    pub fn changed(&self, other: &Self) -> Option<(usize, Region)> {
        let Some(found) = picture::difference(&self.rgba(), &other.rgba(), 0) else {
            let whole = Region::at(0, 0).joined(Region::at(
                self.width.max(other.width).saturating_sub(1),
                self.height.max(other.height).saturating_sub(1),
            ));
            return Some((self.pixels.len().max(other.pixels.len()), whole));
        };
        let place = |at: u32| usize::try_from(at).unwrap_or(usize::MAX);
        found.region.map(|region| {
            (
                found.pixels,
                Region {
                    left: place(region.left),
                    top: place(region.top),
                    right: place(region.right),
                    bottom: place(region.bottom),
                },
            )
        })
    }

    /// The picture as the one comparison of pictures holds one: straight
    /// RGBA, each pixel opaque. A size no PNG can say -- past 2^32 - 1
    /// pixels a side, which no screen is -- is said as the largest, and is
    /// then of no other picture's size.
    ///
    /// ```
    /// use atomos_testkit::screen::Picture;
    ///
    /// let screen = Picture { width: 1, height: 1, pixels: vec![[36, 31, 49]] };
    /// assert_eq!(screen.rgba().rgba, [36, 31, 49, 255]);
    /// assert_eq!(Picture::of_rgba(&screen.rgba()), screen);
    /// ```
    #[must_use]
    pub fn rgba(&self) -> Pixels {
        let side = |side: usize| u32::try_from(side).unwrap_or(u32::MAX);
        Pixels {
            width: side(self.width),
            height: side(self.height),
            rgba: self
                .pixels
                .iter()
                .flat_map(|&[red, green, blue]| [red, green, blue, u8::MAX])
                .collect(),
        }
    }

    /// The picture of `pixels`, its opacity left out: what a screen holds.
    ///
    /// ```
    /// use atomos_png::picture::Pixels;
    /// use atomos_testkit::screen::Picture;
    ///
    /// let pixels = Pixels { width: 2, height: 1, rgba: vec![1, 2, 3, 255, 4, 5, 6, 128] };
    /// assert_eq!(Picture::of_rgba(&pixels).pixels, [[1, 2, 3], [4, 5, 6]]);
    /// ```
    #[must_use]
    pub fn of_rgba(pixels: &Pixels) -> Self {
        let side = |side: u32| usize::try_from(side).unwrap_or(usize::MAX);
        Self {
            width: side(pixels.width),
            height: side(pixels.height),
            pixels: pixels
                .rgba
                .as_chunks::<4>()
                .0
                .iter()
                .map(|&[red, green, blue, _]| [red, green, blue])
                .collect(),
        }
    }

    /// The colour most of it is, and how much of it that is: for a message
    /// that says what was on the screen instead. Of colours as common, the
    /// greatest by its bytes.
    #[must_use]
    pub fn commonest(&self) -> ([u8; 3], f64) {
        let mut seen = std::collections::BTreeMap::<[u8; 3], usize>::new();
        for &pixel in &self.pixels {
            *seen.entry(pixel).or_default() += 1;
        }
        seen.into_iter()
            .max_by_key(|&(_, n)| n)
            .map_or(([0; 3], 0.0), |(colour, n)| {
                (colour, count(n) / count(self.pixels.len().max(1)))
            })
    }

    /// What a console drew on it, line by line: for each band of
    /// [`CONSOLE_LINE`] rows from its top, how many of its cells of
    /// [`CONSOLE_CHARACTER`] columns hold a pixel lit -- brighter than a
    /// console's black background in some channel --, a character drawn
    /// each in the smallest font.
    #[must_use]
    pub fn console_rows(&self) -> Vec<usize> {
        let width = self.width.max(1);
        self.pixels
            .chunks(width * CONSOLE_LINE)
            .map(|band| {
                let mut cells = vec![false; width.div_ceil(CONSOLE_CHARACTER)];
                for row in band.chunks(width) {
                    for (column, _) in row
                        .iter()
                        .enumerate()
                        .filter(|(_, pixel)| pixel.iter().any(|&value| value > UNLIT))
                    {
                        cells[column / CONSOLE_CHARACTER] = true;
                    }
                }
                cells.iter().filter(|&&lit| lit).count()
            })
            .collect()
    }

    /// How many of its lines a console drew anything on
    /// ([`Picture::console_rows`]).
    #[must_use]
    pub fn console_lines(&self) -> usize {
        self.console_rows()
            .iter()
            .filter(|&&cells| cells > 0)
            .count()
    }

    /// Whether a console of the smallest font shows `text` on it, line
    /// for line: the characters of each line it takes there
    /// ([`console_rows_of`]) lit on as many lines one beneath the other,
    /// each line's cells no more and no fewer -- which no console showing
    /// its cursor alone, no picture in the middle of the screen, and no
    /// text a character short or laid out otherwise are.
    #[must_use]
    pub fn shows_on_its_console(&self, text: &str) -> bool {
        let taken = console_rows_of(text, self.width);
        taken.is_empty()
            || self
                .console_rows()
                .windows(taken.len())
                .any(|rows| rows == taken.as_slice())
    }
}

/// The rows of a character of the kernel's smallest console font for a
/// screen of 400 rows or more, `VGA8x16`, the one its console takes on
/// QEMU's standard VGA: a band of them holds a line of a console's text.
pub const CONSOLE_LINE: usize = 16;

/// The columns of a character of that font: a line of a console on a
/// screen `width` pixels wide holds `width / CONSOLE_CHARACTER`
/// characters, and each character but white space lights a cell of its
/// own.
pub const CONSOLE_CHARACTER: usize = 8;

/// The brightest a channel of a pixel a console leaves black is, give or
/// take what a screen's dump makes of its black.
const UNLIT: u8 = 0x20;

/// The lines `text` takes on a console of the smallest font on a screen
/// `width` pixels wide, top to bottom, each the number of its characters
/// that are not white space: each of the text's lines begun anew at the
/// left edge -- an empty one a line of its own -- and wrapped every
/// `width / CONSOLE_CHARACTER` characters.
#[must_use]
pub fn console_rows_of(text: &str, width: usize) -> Vec<usize> {
    let columns = (width / CONSOLE_CHARACTER).max(1);
    let mut rows = Vec::new();
    for line in text.lines() {
        let characters: Vec<char> = line.chars().collect();
        if characters.is_empty() {
            rows.push(0);
        }
        rows.extend(characters.chunks(columns).map(|drawn| {
            drawn
                .iter()
                .filter(|character| !character.is_whitespace())
                .count()
        }));
    }
    rows
}

/// A count as a fraction's half. A screen has a few million pixels, far
/// below where a float would round one away.
fn count(n: usize) -> f64 {
    f64::from(u32::try_from(n).unwrap_or(u32::MAX))
}

/// What holding a picture to its reference found ([`held_to`]): the
/// comparison at the test's slack, which a run that blesses makes as a run
/// that does not, and whether the picture was written as the reference.
#[derive(Debug)]
#[must_use]
pub enum Held {
    /// No pixel differs from the reference by more than the slack; where
    /// the run blesses, the reference is left as it is.
    Same,
    /// So many pixels differ from the reference by more than the slack --
    /// `None` where the two are not the same size --, as the comparison
    /// said it, with where the pictures are kept.
    Differing {
        /// How many pixels differ beyond the slack.
        pixels: Option<usize>,
        /// The comparison's failure, said whole: where the pictures differ
        /// and where they are kept ([`picture::Kept`]).
        why: Box<picture::Error>,
    },
    /// Blessing: the picture differed from its reference beyond the slack,
    /// or there was none, and was written as it; so many of its pixels
    /// differed by more than the slack -- `None` where the two are not the
    /// same size, or no reference could be read.
    Written(Option<usize>),
}

impl Held {
    /// Whether the picture holds to its reference now: within the slack,
    /// or written as it.
    #[must_use]
    pub const fn holds(&self) -> bool {
        !matches!(self, Self::Differing { .. })
    }
}

impl std::fmt::Display for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Same => f.write_str("no pixel differs from its reference"),
            Self::Differing { why, .. } => f.write_str(&atomos_error::said(why)),
            Self::Written(Some(count)) => write!(
                f,
                "{count} pixel(s) differed from its reference beyond the slack, and it is \
                 written as its reference: look at it"
            ),
            Self::Written(None) => f.write_str(
                "it is written as its reference, where none of its size could be read: look at it",
            ),
        }
    }
}

/// `picture` held to its reference at `file`, a binary PPM compressed by
/// gzip ([`PpmGzip`]), by the one comparison of pictures
/// ([`picture::held_to`]) at `slack`: how many of its pixels differ from
/// the reference's by more than `slack` in some channel. The reference is
/// a golden of the one compare-or-bless ([`golden::compared`]), in the
/// mode the run was asked for: where the run blesses, a picture that
/// differs from its reference beyond the slack, or has none to be held to,
/// is written as its reference, so that every reference is one real
/// capture. Blessing only writes: the picture is held to the reference at
/// the slack as a run that does not bless holds it, so that both say the
/// same count of it, and a reference the picture holds to -- the same
/// pixels, or none beyond the slack -- is left as it is: a picture is held
/// to the capture it was blessed from, and does not drift by blessing
/// within the slack. A picture that does not hold keeps the screen, its
/// reference and where they differ in the CI driver's run, as the test's
/// thread names it ([`picture::Keeping::in_the_run`]): a test that takes
/// its screen again keeps its last failing attempt, and nothing once one
/// holds ([`picture::held_in`]).
///
/// # Errors
///
/// Not blessing, [`Error::Picture`] where there is no reference, or it
/// cannot be read or is no picture. Blessing, [`Error::Picture`] where the
/// picture cannot be written.
pub fn held_to(picture: &Picture, file: &Path, slack: u8) -> Result<Held, Error> {
    held_or_blessed(
        picture,
        file,
        slack,
        golden::Mode::asked(),
        &picture::Keeping::in_the_run(None),
    )
}

/// [`held_to`], in `mode`, its pictures kept as `keeping` says.
fn held_or_blessed(
    screen: &Picture,
    file: &Path,
    slack: u8,
    mode: golden::Mode,
    keeping: &picture::Keeping,
) -> Result<Held, Error> {
    match picture::held_in(mode, &screen.rgba(), file, &PpmGzip, slack, keeping) {
        Ok(picture::Held::Same | picture::Held::Alike(_)) => Ok(Held::Same),
        Ok(picture::Held::Written(difference)) => {
            Ok(Held::Written(difference.map(|found| found.pixels)))
        }
        Err(why @ picture::Error::Differs { pixels, .. }) => Ok(Held::Differing {
            pixels: Some(pixels),
            why: Box::new(why),
        }),
        Err(why @ picture::Error::Size { .. }) => Ok(Held::Differing {
            pixels: None,
            why: Box::new(why),
        }),
        Err(error) => Err(error.into()),
    }
}

/// A reference written as a screen's is, a binary PPM ([`Picture::ppm`]),
/// compressed by gzip: a twentieth of its size. A PPM holds no opacity: a picture
/// with a pixel that is not opaque is refused, where it would be written as
/// a reference it could never hold to.
///
/// ```
/// use atomos_png::picture::Pixels;
/// use atomos_testkit::golden::picture::Encoding;
/// use atomos_testkit::screen::PpmGzip;
///
/// let screen = Pixels { width: 1, height: 1, rgba: vec![36, 31, 49, 255] };
/// assert_eq!(PpmGzip.decoded(&PpmGzip.encoded(&screen)?)?, screen);
/// let translucent = Pixels { rgba: vec![36, 31, 49, 254], ..screen };
/// assert!(PpmGzip.encoded(&translucent).is_err());
/// # Ok::<(), atomos_testkit::golden::picture::Cause>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PpmGzip;

/// A picture a PPM cannot hold: a pixel of it is not opaque.
#[derive(Debug, thiserror::Error)]
#[error("a binary PPM holds no opacity, and a pixel of the picture is not opaque")]
struct Translucent;

impl picture::Encoding for PpmGzip {
    fn encoded(&self, picture: &Pixels) -> Result<Vec<u8>, picture::Cause> {
        let (pixels, _) = picture.rgba.as_chunks::<4>();
        if pixels.iter().any(|&[.., opacity]| opacity != u8::MAX) {
            return Err(Translucent.into());
        }
        Ok(encoded(&Picture::of_rgba(picture))?)
    }

    fn decoded(&self, file: &[u8]) -> Result<Pixels, picture::Cause> {
        Ok(decompressed(file)
            .map_err(picture::Cause::from)
            .and_then(|ppm| Ok(Picture::from_ppm(&ppm)?))?
            .rgba())
    }
}

/// `picture` as a reference is written: a binary PPM compressed by gzip.
fn encoded(picture: &Picture) -> Result<Vec<u8>, std::io::Error> {
    use std::io::Write as _;

    let mut encoded = Encoder::new(Encoding::Gzip(Gzip(9)), Vec::new())?;
    encoded.write_all(&picture.ppm())?;
    encoded.finish()
}

/// The binary PPM `compressed` holds: a screen of [`picture::LARGEST`]
/// pixels each way at most, three bytes a pixel, and its header, refused
/// past it by the one bounded decoder.
fn decompressed(compressed: &[u8]) -> Result<Vec<u8>, std::io::Error> {
    use std::io::Read as _;

    let side = u64::from(picture::LARGEST);
    let bounds = Bounds {
        expanded_bytes: 3 * side * side + 64,
        memory_bytes: PRESET_MEMORY,
    };
    let mut ppm = Vec::new();
    Decoder::new(Gzip::default(), compressed, bounds).read_to_end(&mut ppm)?;
    Ok(ppm)
}

/// The error of a reference at `file` that cannot be read or
/// decompressed, with `remedy`, which says how it is made.
fn unreadable(file: &Path, remedy: &'static str) -> impl FnOnce(std::io::Error) -> Error {
    let file = file.to_owned();
    move |why| Error::Reference { file, why, remedy }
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
    let compressed = std::fs::read(file).map_err(unreadable(file, remedy))?;
    Picture::from_ppm(&decompressed(&compressed).map_err(unreadable(file, remedy))?)
}

/// What drew the pictures a test holds to its references: the renderer the
/// machine's Mesa names on its virtio GPU, as its compositor said it --
/// `virgl (LLVMPIPE (LLVM 19.1.7, 256 bits))`, the host's own renderer in
/// brackets -- and the host's Mesa that drew virglrenderer's commands
/// ([`atomos_qemu::render::MESA`]). A picture's pixels are this drawer's,
/// a level here and there apart from another's; so the references of a
/// directory are blessed under one, recorded beside them ([`DRAWER`]), and
/// held only to pictures it drew.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drawer {
    /// The renderer the machine's Mesa names.
    pub renderer: String,
    /// The host's Mesa, as dpkg writes its version.
    pub host_mesa: &'static str,
}

impl Drawer {
    /// The drawer of a machine on this host whose Mesa names `renderer`:
    /// this host's Mesa is the version `ci/tools.tsv` pins, which the
    /// preflight holds it to.
    #[must_use]
    pub fn on_this_host(renderer: &str) -> Self {
        Self {
            renderer: renderer.to_owned(),
            host_mesa: atomos_qemu::render::MESA,
        }
    }

    /// Its record, as [`DRAWER`] holds it: a row of each, tab-separated.
    #[must_use]
    pub fn recorded(&self) -> String {
        format!(
            "renderer\t{}\nhost-mesa\t{}\n",
            self.renderer, self.host_mesa
        )
    }
}

/// The file beside a directory's references that records their drawer
/// ([`Drawer::recorded`]).
pub const DRAWER: &str = "drawer.tsv";

/// Whether the references in `references` were blessed under `drawer`, the
/// one that drew this run's pictures: their [`DRAWER`] is its record. A
/// golden of the one compare-or-bless ([`golden::compared`]): where the run
/// blesses, the record is written as the pictures are, so that every
/// reference blessed is keyed by its drawer.
///
/// # Errors
///
/// Not blessing, [`Error::OtherDrawer`] where the record names another
/// drawer or there is none; [`Error::Golden`] where it cannot be read, or,
/// blessing, written.
pub fn drawn_by(references: &Path, drawer: &Drawer) -> Result<(), Error> {
    keyed(references, drawer, golden::Mode::asked())
}

/// Whether the references in `references` were blessed under `drawer`, as
/// [`drawn_by`] judges it, read alone and never written, whether or not the
/// run blesses: references of other pictures than the run's own, which a
/// test holds its pictures' drawer to as a breaker.
///
/// # Errors
///
/// [`Error::OtherDrawer`] where the record names another drawer or there
/// is none; [`Error::Golden`] where it cannot be read.
pub fn recorded_for(references: &Path, drawer: &Drawer) -> Result<(), Error> {
    keyed(references, drawer, golden::Mode::Compare)
}

/// [`drawn_by`], in `mode`.
fn keyed(references: &Path, drawer: &Drawer, mode: golden::Mode) -> Result<(), Error> {
    let file = references.join(DRAWER);
    let here = drawer.recorded();
    let other = |recorded: String| Error::OtherDrawer {
        file: file.clone(),
        recorded,
        here: here.clone(),
    };
    match golden::compared(mode, &file, here.as_bytes(), |recorded| {
        Some(Judged::Differs(
            String::from_utf8_lossy(recorded).into_owned(),
        ))
    }) {
        Ok(_) => Ok(()),
        Err(golden::Error::Differs { difference, .. }) => Err(other(difference)),
        Err(golden::Error::Missing { .. }) => Err(other(String::new())),
        Err(error) => Err(error.into()),
    }
}

/// Press each key once, in order, as QEMU names keys: `y`, `ret`, `shift`.
///
/// # Errors
///
/// [`Error`] when QEMU cannot be asked, or does not know a key -- each key
/// named before any is pressed, so that none is pressed where one is no
/// key's name.
pub fn press(socket: &Path, keys: &[&str]) -> Result<(), Error> {
    let pressed = keys
        .iter()
        .map(|key| qcode(key))
        .collect::<Result<Vec<String>, Error>>()?;
    let mut qmp = Qmp::connect(socket)?;
    for key in pressed {
        qmp.execute(&format!(
            r#"{{"execute":"send-key","arguments":{{"keys":[{key}]}}}}"#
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
    qmp.execute(&key_event(key, down)?)?;
    Ok(())
}

/// QMP's `input-send-event` of the key `key` held down or let go.
fn key_event(key: &str, down: bool) -> Result<String, Error> {
    Ok(format!(
        r#"{{"execute":"input-send-event","arguments":{{"events":[{{"type":"key","data":{{"down":{down},"key":{}}}}}]}}}}"#,
        qcode(key)?
    ))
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
    /// The wheel turned down by one notch: QMP names a notch a button,
    /// `wheel-down`, whose press the guest reads as one click of the wheel.
    WheelDown,
}

impl Button {
    /// The button's name in QMP's `InputButton`.
    const fn word(self) -> &'static str {
        match self {
            Self::Left => "left",
            Self::Middle => "middle",
            Self::WheelDown => "wheel-down",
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

/// How long [`click_after_super`] holds a key or a button, and pauses
/// between the pointer's placing and a press: as fast as a person never
/// is, the hardware harness's pace of a click's events.
const STROKE: std::time::Duration = std::time::Duration::from_millis(2);

/// How long a person's quick click comes after Super: half a second, a
/// guest's click on the dock that opened nothing (the brief
/// firstoverviewclick, laptopappstarts' run 5).
const HALF_A_SECOND: std::time::Duration = std::time::Duration::from_millis(500);

/// How long a person holds Super to open the overview: QEMU's own hold of
/// a key it is asked to send (`send-key`'s `hold-time`, 100 ms), the hold
/// with which clicks on the dock 120 and 300 ms after Super's press were
/// lost on cut 4 (the brief dockclickearly, the clarity round 69's SP69-11).
const PERSON_HOLD: std::time::Duration = std::time::Duration::from_millis(100);

/// The quickest of those clicks, after Super's press: a person's hand going
/// on from Super to the dock.
const QUICK_AFTER_SUPER: std::time::Duration = std::time::Duration::from_millis(120);

/// The latest of those clicks, after Super's press.
const LATER_AFTER_SUPER: std::time::Duration = std::time::Duration::from_millis(300);

/// When [`click_after_super`] presses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AfterSuper {
    /// At once: Super held a stroke, and the press a stroke after it is let
    /// go, within the overview's passage.
    AtOnce,
    /// Super held a stroke, and the press half a second after it is let
    /// go.
    HalfASecond,
    /// Super held as a person holds it, 100 ms (`PERSON_HOLD`), and the
    /// press 120 ms (`QUICK_AFTER_SUPER`) after Super's press.
    HeldThenQuick,
    /// Super held as a person holds it, 100 ms, and the press 300 ms
    /// (`LATER_AFTER_SUPER`) after Super's press.
    HeldThenLater,
}

impl AfterSuper {
    /// How long Super is held.
    const fn hold(self) -> std::time::Duration {
        match self {
            Self::AtOnce | Self::HalfASecond => STROKE,
            Self::HeldThenQuick | Self::HeldThenLater => PERSON_HOLD,
        }
    }

    /// The pause after Super is let go, where there is one; a stroke more
    /// follows it where the pointer is moved for the press.
    const fn pause(self) -> Option<std::time::Duration> {
        match self {
            Self::AtOnce => None,
            Self::HalfASecond => Some(HALF_A_SECOND),
            Self::HeldThenQuick => Some(QUICK_AFTER_SUPER.saturating_sub(PERSON_HOLD)),
            Self::HeldThenLater => Some(LATER_AFTER_SUPER.saturating_sub(PERSON_HOLD)),
        }
    }
}

/// One step of a paced run of input: an event QMP is asked to send, or a
/// pause before the next.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Step {
    /// The event, as QMP's command.
    Event(String),
    /// The pause.
    Pause(std::time::Duration),
}

/// The steps of [`click_after_super`], in order.
fn after_super(
    from: (u32, u32),
    at: (u32, u32),
    size: (u32, u32),
    after: AfterSuper,
) -> Result<Vec<Step>, Error> {
    let mut steps = vec![
        Step::Event(moved_to(from, size)),
        Step::Pause(DRAG_PAUSE),
        Step::Event(key_event("meta_l", true)?),
        Step::Pause(after.hold()),
        Step::Event(key_event("meta_l", false)?),
    ];
    steps.extend(after.pause().map(Step::Pause));
    if from != at {
        steps.extend([Step::Event(moved_to(at, size)), Step::Pause(STROKE)]);
    }
    steps.extend([
        Step::Event(left_button(true)),
        Step::Pause(STROKE),
        Step::Event(left_button(false)),
    ]);
    Ok(steps)
}

/// Super pressed and let go, and the left button clicked at the pixel `at`
/// of a screen `size` pixels big as `after` says: the pointer let rest at
/// `from` before Super -- `at` itself, where it rests on what is clicked
/// since before Super --, and moved to `at` for the click where it was not
/// there. Each other event a stroke of 2 ms from the next, as fast as a
/// person never is, so that what the overview does with a click right
/// after Super is what is judged; Super held a stroke too, or as a person
/// holds it, 100 ms ([`AfterSuper::HeldThenQuick`] and
/// [`AfterSuper::HeldThenLater`]). Asked over `qmp`, as [`point`] is.
///
/// # Errors
///
/// [`Error`] when QEMU cannot be asked.
pub fn click_after_super(
    qmp: &mut Qmp,
    (from, at): ((u32, u32), (u32, u32)),
    size: (u32, u32),
    after: AfterSuper,
) -> Result<(), Error> {
    for step in after_super(from, at, size, after)? {
        match step {
            Step::Event(event) => {
                qmp.execute(&event)?;
            }
            Step::Pause(pause) => {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "input pacing: the time between Super and the click is what is judged, and QMP sends each event as it is asked"
                )]
                std::thread::sleep(pause);
            }
        }
    }
    Ok(())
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

/// Why a wait on a machine's screen ended without what it waited for
/// ([`settled`], [`first_that`]): the screen never stood still, or never
/// showed what was asked, within the patience -- with its last pictures
/// kept among the machine's files and where it moved ([`Recent::kept`]) --
/// or the screen could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Waited {
    /// It changed in the part looked at until the patience ran out.
    #[error(
        "the screen did not stand still for {still_for:?} within {patience:?}; its last \
         pictures, kept, and where it moved:\n{kept}"
    )]
    Unsettled {
        /// How long it was to stand still.
        still_for: std::time::Duration,
        /// How long it was waited for.
        patience: std::time::Duration,
        /// What [`Recent::kept`] said.
        kept: String,
    },
    /// No picture it showed held of what was asked.
    #[error(
        "never shown within {patience:?}; the screen is mostly {commonest:?}; its last \
         pictures, kept, and where it moved:\n{kept}"
    )]
    NeverShown {
        /// How long it was waited for.
        patience: std::time::Duration,
        /// The commonest colour of the last picture, and its share.
        commonest: ([u8; 3], f64),
        /// What [`Recent::kept`] said.
        kept: String,
    },
    /// The screen could not be read.
    #[error(transparent)]
    Unread(#[from] Error),
}

/// The screen of `machine` once the part of it `looked_at` makes of a
/// picture has not changed for `still_for`, waited for within `patience`:
/// what a test holds to a reference once what it did has been drawn whole.
/// Each change QEMU's VNC server sends is judged as it comes, in the part
/// looked at alone -- an idle desktop can redraw a part of itself by
/// itself, a graph or a clock, which the test leaves out of what it looks
/// at as it leaves it out of its reference -- and the screen is still where
/// no change of that part came for `still_for`. The picture answered is
/// one QEMU answered a request for the whole screen with, after the
/// stillness: a change in the last refresh before the stillness was judged
/// is in it, or the wait goes on.
///
/// # Errors
///
/// [`Waited::Unsettled`] where it never stood still within `patience`,
/// with its last pictures kept as `unsettled-<n>.ppm`; [`Waited::Unread`]
/// where the screen could not be read.
pub fn settled(
    machine: &crate::qemu::Machine,
    still_for: std::time::Duration,
    patience: std::time::Duration,
    looked_at: impl Fn(&Picture) -> Picture,
) -> Result<Picture, Waited> {
    let deadline = std::time::Instant::now() + patience;
    let mut recent = Recent::begun();
    let mut picture = machine.screen()?;
    recent.saw(&picture);
    let mut seen = looked_at(&picture);
    let mut since = std::time::Instant::now();
    loop {
        let still_until = since + still_for;
        if still_until > deadline {
            return Err(Waited::Unsettled {
                still_for,
                patience,
                kept: recent.kept(machine, "unsettled"),
            });
        }
        let changed = machine.screen_changed(still_until)?;
        picture = if changed.is_some() {
            machine.shown()?
        } else {
            // Still for as long as asked, as far as the updates sent say:
            // asked whole once more, after the stillness.
            machine.screen()?
        };
        recent.saw(&picture);
        let now = looked_at(&picture);
        if now != seen {
            seen = now;
            since = std::time::Instant::now();
        } else if changed.is_none() {
            return Ok(picture);
        }
    }
}

/// The first screen of `machine` that `shows` holds of, waited for within
/// `patience`: the screen now, and then each change of it QEMU's VNC server
/// sends, judged as it comes -- for a screen that means something before it
/// stands still, an app's window drawn, and one that may never stand still,
/// as a graph redrawn each second does not.
///
/// # Errors
///
/// [`Waited::NeverShown`] where no picture held of it within `patience`,
/// with its last pictures kept as `never-shown-<n>.ppm`; [`Waited::Unread`]
/// where the screen could not be read.
pub fn first_that(
    machine: &crate::qemu::Machine,
    patience: std::time::Duration,
    shows: impl Fn(&Picture) -> bool,
) -> Result<Picture, Waited> {
    let deadline = std::time::Instant::now() + patience;
    let mut recent = Recent::begun();
    let mut picture = machine.screen()?;
    loop {
        if shows(&picture) {
            return Ok(picture);
        }
        recent.saw(&picture);
        if machine.screen_changed(deadline)?.is_none() {
            return Err(Waited::NeverShown {
                patience,
                commonest: picture.commonest(),
                kept: recent.kept(machine, "never-shown"),
            });
        }
        picture = machine.shown()?;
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
    use atomos_archive_encoder::{Encoder, Encoding};
    use atomos_archive_methods::Gzip;
    use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};

    use super::{CONSOLE_CHARACTER, CONSOLE_LINE, Held, Picture, Region, console_rows_of, qcode};
    use crate::golden::{self, Mode, picture};

    /// A picture `width` by `height` big, its pixels the first of `pixels`.
    fn sized(width: usize, height: usize, pixels: &[[u8; 3]]) -> Picture {
        Picture {
            width,
            height,
            pixels: pixels
                .iter()
                .copied()
                .cycle()
                .take(width * height)
                .collect(),
        }
    }

    /// How a reference read back by a test is made: by the test itself.
    const REMEDY: &str = "write it with ATOMOS_BLESS=1 and look at it";

    /// What a run found, as the tests compare runs' findings: the same, so
    /// many pixels differing, or written with its count -- `None` where the
    /// two are not of one size.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Found {
        Same,
        Differing(Option<usize>),
        Written(Option<usize>),
    }

    /// What `held` found.
    fn found(held: &Held) -> Found {
        match held {
            Held::Same => Found::Same,
            Held::Differing { pixels, .. } => Found::Differing(*pixels),
            Held::Written(count) => Found::Written(*count),
        }
    }

    proptest! {
        #![proptest_config(crate::properties::configuration())]
        /// Blessing only writes (metamorphic, against the oracle of a run
        /// that does not bless): of the same picture and reference, a run
        /// that blesses says the count the plain run says, and writes the
        /// picture wherever the plain run finds it other -- beyond the
        /// slack, or of another size -- so that the reference then is the
        /// picture, which a plain run at no slack finds the same; a
        /// reference the plain run finds the same -- within the slack too
        /// -- is left byte for byte, and one that is not there is written
        /// by the blessing run alone.
        #[test]
        fn a_blessing_run_holds_a_picture_as_a_plain_run_does_and_only_writes(
            (width, height) in (1_usize..=4, 1_usize..=4),
            drawn in proptest::collection::vec(any::<[u8; 3]>(), 1..=16),
            before in proptest::option::of(
                (1_usize..=4, 1_usize..=4, proptest::collection::vec(any::<[u8; 3]>(), 1..=16))
            ),
            slack in any::<u8>(),
        ) {
            let directory = tempfile::tempdir().expect("a directory");
            let file = directory.path().join("reference.ppm.gz");
            let picture = sized(width, height, &drawn);
            let kept = before.map(|(width, height, pixels)| {
                let bytes = super::encoded(&sized(width, height, &pixels)).expect("encoded");
                std::fs::write(&file, &bytes).expect("a reference");
                bytes
            });
            let plain = super::held_or_blessed(&picture, &file, slack, Mode::Compare, &unkept());
            let blessed = super::held_or_blessed(&picture, &file, slack, Mode::Bless, &unkept())
                .expect("blessed");
            let said = match plain.as_ref().map(found) {
                Ok(Found::Differing(count)) => Found::Written(count),
                Ok(_) => Found::Same,
                Err(_) => Found::Written(None),
            };
            prop_assert_eq!(found(&blessed), said);
            if matches!(blessed, Held::Same) {
                prop_assert_eq!(Some(std::fs::read(&file).expect("its bytes")), kept);
            } else {
                prop_assert_eq!(
                    super::reference(&file, REMEDY).expect("read"),
                    picture.clone()
                );
                // Where it was written, a plain run finds it exactly.
                prop_assert!(matches!(
                    super::held_or_blessed(&picture, &file, 0, Mode::Compare, &unkept()),
                    Ok(Held::Same)
                ));
            }
        }

        /// Verifies: REQ-CI-796. Technique: property. Oracle: invariant.
        ///
        /// A screen whose pixels each differ from its reference's by at
        /// most the slack in every channel holds; one whose changed pixels
        /// differ by more does not, and says their count.
        #[test]
        fn a_screen_within_its_slack_holds_and_one_beyond_it_fails_with_its_count(
            (width, height) in (1_usize..=4, 1_usize..=4),
            drawn in proptest::collection::vec(any::<[u8; 3]>(), 16),
            changes in proptest::collection::btree_map(0_usize..16, (0_usize..3, 1_u8..=60), 0..=6),
            slack in 0_u8..=60,
            beyond in any::<bool>(),
        ) {
            let count = width * height;
            let reference = sized(width, height, &drawn[..count]);
            let mut shown = reference.clone();
            let mut touched = std::collections::BTreeSet::new();
            for (&at, &(channel, step)) in &changes {
                // One change a pixel, which a second could take further.
                let at = at % count;
                if !touched.insert(at) {
                    continue;
                }
                // Beyond: by more than the slack; within: by at most it.
                let by = if beyond { slack.saturating_add(step) } else { step.min(slack) };
                let value = &mut shown.pixels[at][channel];
                *value = if *value > 127 { *value - by } else { *value + by };
            }
            let moved = if beyond { touched } else { std::collections::BTreeSet::new() };
            let directory = tempfile::tempdir().expect("a directory");
            let file = directory.path().join("reference.ppm.gz");
            std::fs::write(&file, super::encoded(&reference).expect("encoded")).expect("written");
            let held = super::held_or_blessed(&shown, &file, slack, Mode::Compare, &unkept())
                .expect("held");
            if moved.is_empty() {
                prop_assert!(matches!(held, Held::Same), "{:?}", held);
            } else {
                prop_assert_eq!(found(&held), Found::Differing(Some(moved.len())));
            }
        }
    }

    /// `text` as a console of the smallest font draws it on a black screen
    /// `width` by `height`: each line begun anew at the left edge and
    /// wrapped every `width / 8` characters, each character but white space
    /// a grey block within its cell -- and, at `cursor`'s column and line,
    /// a cursor's underline in the cell's two last rows.
    fn on_a_console(
        (width, height): (usize, usize),
        text: &str,
        cursor: Option<(usize, usize)>,
    ) -> Picture {
        let columns = width / CONSOLE_CHARACTER;
        let mut pixels = vec![[0; 3]; width * height];
        let mut light = |column: usize, line: usize, rows: std::ops::Range<usize>| {
            for row in rows {
                let at = (line * CONSOLE_LINE + row) * width + column * CONSOLE_CHARACTER;
                pixels[at + 1..at + CONSOLE_CHARACTER - 1].fill([0xaa; 3]);
            }
        };
        let mut line = 0;
        for drawn in text.lines() {
            let characters: Vec<char> = drawn.chars().collect();
            for (at, character) in characters.iter().enumerate() {
                if !character.is_whitespace() {
                    light(at % columns, line + at / columns, 2..14);
                }
            }
            line += characters.len().div_ceil(columns).max(1);
        }
        if let Some((column, line)) = cursor {
            light(column, line, 14..16);
        }
        Picture {
            width,
            height,
            pixels,
        }
    }

    /// A screen of 1024 by 768: 128 characters of the smallest font
    /// across, 48 lines.
    const VGA: (usize, usize) = (1024, 768);

    /// Verifies: REQ-TEST-896. Technique: partition, boundary. Oracle: specification.
    ///
    /// A text's lines -- one shorter than the width, one a character past
    /// it, one as long as it, an empty one, one begun with white space --
    /// take the console's lines counted by hand, and a console drawn so
    /// shows them; no text at all is shown by any screen.
    #[test]
    fn a_text_takes_a_line_of_the_console_for_each_part_its_width_holds() {
        let text = format!("a\n{}\n{}\n\n  c d\n", "b".repeat(129), "e ".repeat(64));
        assert_eq!(console_rows_of(&text, 1024), [1, 128, 1, 64, 0, 2]);
        let drawn = on_a_console(VGA, &text, None);
        assert_eq!(drawn.console_rows()[..8], [1, 128, 1, 64, 0, 2, 0, 0]);
        assert_eq!(drawn.console_lines(), 5);
        assert!(drawn.shows_on_its_console(&text));
        assert!(on_a_console(VGA, "", None).shows_on_its_console(""));
    }

    /// Verifies: REQ-TEST-896. Technique: partition. Oracle: specification.
    ///
    /// The breaker of emergency mode's claim on the screen (clarity round
    /// 49, N49-2), where a screen mostly black and not wholly -- which an
    /// empty console with its cursor is -- stood for the mode's words: the
    /// cursor alone, a picture in the middle of the screen as a firmware's
    /// logo is, the words a line short, and the words a character short are
    /// refused; the words drawn whole, beneath other lines or not, are
    /// shown. The counts are the drawing's, by hand.
    #[test]
    fn a_console_shows_a_text_only_where_it_draws_it_line_for_line() {
        let text = format!(
            "atomos-init: the version is 20261230T1200Z, as its image says\n{}\natomos-init: \
             emergency mode: there is no login and no shell here\n",
            "atomos cannot start: starting the system failed. ".repeat(6)
        );
        // 53 characters that are not white space; of the sentence's 128,
        // 128 and 38, 110, 110 and 32; 54.
        assert_eq!(console_rows_of(&text, 1024), [53, 110, 110, 32, 54]);
        // An empty console: its cursor alone, at its first line's start.
        let cursor = on_a_console(VGA, "", Some((0, 0)));
        assert_eq!(cursor.console_rows()[..2], [1, 0]);
        assert!(!cursor.shows_on_its_console(&text));
        // A picture in the middle of the screen: rows 284 to 483, bands 17
        // to 30, and columns 412 to 611, cells 51 to 76.
        let mut logo = on_a_console(VGA, "", None);
        for row in 284..484 {
            logo.pixels[row * 1024 + 412..row * 1024 + 612].fill([0xc0, 0x20, 0x20]);
        }
        let mut bands = [0; 16];
        bands[1..15].fill(26);
        assert_eq!(logo.console_rows()[16..32], bands);
        assert_eq!(logo.console_lines(), 14);
        assert!(!logo.shows_on_its_console(&text));
        // Its last line not drawn, the cursor beneath the rest.
        let short = text.lines().take(2).collect::<Vec<_>>().join("\n");
        let short = on_a_console(VGA, &short, Some((0, 4)));
        assert_eq!(short.console_rows()[..6], [53, 110, 110, 32, 1, 0]);
        assert!(!short.shows_on_its_console(&text));
        // Its first character not drawn.
        assert!(!on_a_console(VGA, &text[1..], None).shows_on_its_console(&text));
        // Drawn whole beneath other lines, the cursor beneath it, on a
        // black a dump made a shade lighter.
        let mut drawn = on_a_console(VGA, &format!("[ ok ]\nx\n{text}"), Some((0, 7)));
        for pixel in drawn.pixels.iter_mut().filter(|pixel| **pixel == [0; 3]) {
            *pixel = [0x20; 3];
        }
        assert_eq!(
            drawn.console_rows()[..9],
            [4, 1, 53, 110, 110, 32, 54, 1, 0]
        );
        assert!(drawn.shows_on_its_console(&text));
    }

    proptest! {
        #![proptest_config(crate::properties::configuration())]
        /// Verifies: REQ-TEST-896. Technique: property. Oracle: invariant.
        ///
        /// Any text of printable characters, as a console draws it, is
        /// shown; with one of its characters not drawn, it is not. A
        /// screen of 256 by 320 -- 32 characters across, 20 lines -- holds
        /// three lines of 64 characters.
        #[test]
        fn a_console_shows_what_it_draws_and_not_a_character_more(
            lines in proptest::collection::vec(
                proptest::collection::vec(0x20_u8..0x7f, 0..=64),
                0..=3,
            ),
        ) {
            let text = lines
                .into_iter()
                .map(|line| String::from_utf8(line).expect("ASCII"))
                .collect::<Vec<_>>()
                .join("\n");
            prop_assert!(on_a_console((256, 320), &text, None).shows_on_its_console(&text));
            if let Some(at) = text.find(|character: char| !character.is_whitespace()) {
                let fewer = format!("{}{}", &text[..at], &text[at + 1..]);
                prop_assert!(!on_a_console((256, 320), &fewer, None).shows_on_its_console(&text));
            }
        }
    }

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

    /// Verifies: REQ-TEST-911. Technique: partition (opaque, one pixel
    /// short of it). Oracle: specification -- a PPM holds no opacity.
    #[test]
    fn a_picture_not_opaque_is_refused_as_a_screen_s_reference() {
        use picture::Encoding as _;

        let opaque = atomos_png::picture::Pixels {
            width: 2,
            height: 1,
            rgba: vec![1, 2, 3, 255, 4, 5, 6, 255],
        };
        let written = super::PpmGzip.encoded(&opaque).expect("opaque");
        assert_eq!(super::PpmGzip.decoded(&written).expect("read back"), opaque);
        let translucent = atomos_png::picture::Pixels {
            rgba: vec![1, 2, 3, 255, 4, 5, 6, 254],
            ..opaque
        };
        let refused = super::PpmGzip
            .encoded(&translucent)
            .expect_err("not opaque");
        assert_eq!(
            refused.to_string(),
            "a binary PPM holds no opacity, and a pixel of the picture is not opaque"
        );
    }

    #[test]
    fn a_reference_that_cannot_be_written_is_said_with_its_file() {
        let picture = super::Picture {
            width: 1,
            height: 1,
            pixels: vec![[36, 31, 49]],
        };
        // No file at all, and so no directory to make for it.
        let nowhere = super::held_or_blessed(
            &picture,
            std::path::Path::new(""),
            0,
            Mode::Bless,
            &unkept(),
        )
        .expect_err("nothing is written to no file");
        assert!(
            matches!(
                &nowhere,
                super::Error::Picture(picture::Error::Golden(golden::Error::Unwritten { path, .. }))
                    if path.as_os_str().is_empty()
            ),
            "{}",
            atomos_error::said(&nowhere)
        );
        // A link to a place in a directory that is not there: no reference
        // to read, and none to be written through it.
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("reference.ppm.gz");
        std::os::unix::fs::symlink(directory.path().join("nowhere/reference.ppm.gz"), &file)
            .expect("a link");
        let blocked = super::held_or_blessed(&picture, &file, 0, Mode::Bless, &unkept())
            .expect_err("nothing is written through the link");
        assert!(
            matches!(
                &blocked,
                super::Error::Picture(picture::Error::Golden(golden::Error::Unwritten { path, .. }))
                    if *path == file
            ),
            "{}",
            atomos_error::said(&blocked)
        );
    }

    /// Keeping nowhere: a comparison outside a run of the CI driver.
    fn unkept() -> picture::Keeping {
        picture::Keeping {
            evidence: None,
            test: "unnamed".to_owned(),
        }
    }

    /// Verifies: REQ-CI-796. Technique: state transition. Oracle: specification.
    #[test]
    fn a_picture_is_held_to_its_reference_and_blessed_where_asked() {
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("screen/reference.ppm.gz");
        let picture = super::Picture {
            width: 1,
            height: 1,
            pixels: vec![[36, 31, 49]],
        };
        let unread = super::held_or_blessed(&picture, &file, 0, Mode::Compare, &unkept())
            .expect_err("no reference");
        assert!(
            matches!(
                &unread,
                super::Error::Picture(picture::Error::Golden(golden::Error::Missing { path }))
                    if *path == file
            ),
            "{unread:?}"
        );
        assert!(
            unread.to_string().contains("ATOMOS_BLESS=1 writes it"),
            "{}",
            atomos_error::said(&unread)
        );
        // Blessed where there is none: written, its directory made.
        let blessed =
            super::held_or_blessed(&picture, &file, 0, Mode::Bless, &unkept()).expect("blessed");
        assert!(matches!(blessed, Held::Written(None)), "{blessed:?}");
        assert_eq!(
            blessed.to_string(),
            "it is written as its reference, where none of its size could be read: look at it"
        );
        assert_eq!(super::reference(&file, REMEDY).expect("read"), picture);
        let held = super::held_to(&picture, &file, 0).expect("held");
        assert!(matches!(held, Held::Same), "{held:?}");
        assert!(held.holds());
        assert_eq!(held.to_string(), "no pixel differs from its reference");
        // Another picture, 219 off in red alone: within no slack below that.
        let other = super::Picture {
            pixels: vec![[255, 31, 49]],
            ..picture
        };
        let differing =
            super::held_or_blessed(&other, &file, 8, Mode::Compare, &unkept()).expect("held");
        assert_eq!(found(&differing), Found::Differing(Some(1)));
        assert!(!differing.holds());
        assert!(
            differing.to_string().starts_with(&format!(
                "the picture differs from {} in 1 pixel(s) within columns 0 to 0",
                file.display()
            )),
            "{differing}"
        );
        assert!(
            matches!(
                super::held_or_blessed(&other, &file, 219, Mode::Compare, &unkept()),
                Ok(Held::Same)
            ),
            "within the slack"
        );
        let taller = super::Picture {
            width: 1,
            height: 2,
            pixels: vec![[36, 31, 49]; 2],
        };
        let other_size =
            super::held_or_blessed(&taller, &file, 255, Mode::Compare, &unkept()).expect("held");
        assert_eq!(found(&other_size), Found::Differing(None));
        assert!(
            other_size.to_string().starts_with(&format!(
                "the picture is (1, 2) and its reference {} is (1, 1)",
                file.display()
            )),
            "{other_size}"
        );
        // Blessed, the other picture is written.
        assert!(matches!(
            super::held_or_blessed(&other, &file, 8, Mode::Bless, &unkept()),
            Ok(Held::Written(Some(1)))
        ));
    }

    /// Verifies: REQ-CI-796. Technique: state transition. Oracle: specification.
    #[test]
    fn a_picture_blessed_beyond_its_slack_is_written_and_within_it_left() {
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("reference.ppm.gz");
        let picture = super::Picture {
            width: 1,
            height: 1,
            pixels: vec![[36, 31, 49]],
        };
        std::fs::write(&file, super::encoded(&picture).expect("encoded")).expect("written");
        let other = super::Picture {
            pixels: vec![[255, 31, 49]],
            ..picture
        };
        // Blessed, the other picture is written, and said with the count
        // a run that does not bless says.
        let written =
            super::held_or_blessed(&other, &file, 8, Mode::Bless, &unkept()).expect("blessed");
        assert!(matches!(written, Held::Written(Some(1))), "{written:?}");
        assert!(written.holds());
        assert_eq!(
            written.to_string(),
            "1 pixel(s) differed from its reference beyond the slack, and it is written as its \
             reference: look at it"
        );
        assert_eq!(super::reference(&file, REMEDY).expect("read"), other);
        // One step off in blue: the same at the slack, and blessed the
        // reference is left as it is, so that it does not drift by blessings
        // within the slack.
        let near = super::Picture {
            pixels: vec![[255, 31, 50]],
            ..other.clone()
        };
        assert!(matches!(
            super::held_or_blessed(&near, &file, 8, Mode::Compare, &unkept()),
            Ok(Held::Same)
        ));
        let bytes = std::fs::read(&file).expect("its bytes");
        assert!(matches!(
            super::held_or_blessed(&near, &file, 8, Mode::Bless, &unkept()),
            Ok(Held::Same)
        ));
        assert_eq!(std::fs::read(&file).expect("its bytes"), bytes);
        assert_eq!(super::reference(&file, REMEDY).expect("read"), other);
        // Blessed again, the reference that is the picture is left as it is.
        assert!(matches!(
            super::held_or_blessed(&other, &file, 8, Mode::Bless, &unkept()),
            Ok(Held::Same)
        ));
        assert_eq!(std::fs::read(&file).expect("its bytes"), bytes);
    }

    /// Verifies: REQ-CI-796. Technique: partition. Oracle: specification.
    ///
    /// A screen that does not hold keeps, in the run's evidence, the
    /// screen, its reference -- a gzip-compressed PPM, kept as a PNG as
    /// every picture is -- and where they differ, in the one kept form of
    /// every picture test.
    #[test]
    fn a_differing_screen_is_kept_with_its_reference_and_their_difference() {
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("screen.ppm.gz");
        let evidence = directory.path().join("atomos-pictures");
        let reference = sized(3, 2, &[[10, 10, 10]]);
        std::fs::write(&file, super::encoded(&reference).expect("encoded")).expect("written");
        let mut shown = reference.clone();
        shown.pixels[4] = [200, 10, 10];
        let keeping = picture::Keeping {
            evidence: Some(evidence.clone()),
            test: "a_screen".to_owned(),
        };
        let held = super::held_or_blessed(&shown, &file, 2, Mode::Compare, &keeping).expect("held");
        let Held::Differing {
            pixels: Some(1),
            why,
        } = &held
        else {
            panic!("{held:?}");
        };
        let picture::Error::Differs {
            kept: picture::Kept::At(drawn),
            ..
        } = why.as_ref()
        else {
            panic!("{}", atomos_error::said(why.as_ref()));
        };
        let read = |kind: &str| {
            let path = drawn
                .with_extension("")
                .with_extension(format!("{kind}.png"));
            atomos_png::picture::read(&std::fs::read(path).expect("kept"), picture::LARGEST)
                .expect("a PNG")
        };
        assert_eq!(read("drawn"), shown.rgba());
        assert_eq!(read("reference"), reference.rgba());
        let marks = read("difference");
        let marked_at: Vec<usize> = marks
            .rgba
            .as_chunks::<4>()
            .0
            .iter()
            .enumerate()
            .filter(|(_, mark)| **mark == [255, 0, 0, 255])
            .map(|(at, _)| at)
            .collect();
        assert_eq!(marked_at, [4]);
        assert!(
            held.to_string().contains("the picture drawn is kept at"),
            "{held}"
        );
    }

    /// Verifies: REQ-CI-796. Technique: partition. Oracle: specification.
    #[test]
    fn a_reference_compressed_otherwise_holds_and_a_missing_one_is_said() {
        use std::io::Write as _;

        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("reference.ppm.gz");
        let picture = super::Picture {
            width: 1,
            height: 1,
            pixels: vec![[36, 31, 49]],
        };
        let mut fast = Encoder::new(Encoding::Gzip(Gzip(1)), Vec::new()).expect("an encoder");
        fast.write_all(&picture.ppm()).expect("compressed");
        let fast = fast.finish().expect("compressed");
        assert_ne!(fast, super::encoded(&picture).expect("encoded"));
        std::fs::write(&file, &fast).expect("written");
        assert!(matches!(
            super::held_or_blessed(&picture, &file, 0, Mode::Compare, &unkept()),
            Ok(Held::Same)
        ));
        assert_eq!(std::fs::read(&file).expect("its bytes"), fast);
        let missing = directory.path().join("none.ppm.gz");
        let unread = super::reference(&missing, "take it with the tool").expect_err("missing");
        assert!(
            matches!(&unread, super::Error::Reference { file, .. } if *file == missing),
            "{unread:?}"
        );
    }

    /// Verifies: REQ-CI-796. Technique: partition. Oracle: specification.
    #[test]
    fn a_reference_that_is_no_picture_is_said_and_written_over_by_blessing() {
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("reference.ppm.gz");
        let other = super::Picture {
            width: 1,
            height: 1,
            pixels: vec![[255, 31, 49]],
        };
        std::fs::write(&file, b"not gzip").expect("written");
        let refused = super::held_or_blessed(&other, &file, 8, Mode::Compare, &unkept())
            .expect_err("no gzip");
        assert!(
            matches!(
                &refused,
                super::Error::Picture(picture::Error::Undecodable { path, .. }) if *path == file
            ),
            "{}",
            atomos_error::said(&refused)
        );
        // A gzip of what is no PPM is no picture either.
        let mut text = Encoder::new(Encoding::Gzip(Gzip(1)), Vec::new()).expect("an encoder");
        std::io::Write::write_all(&mut text, b"P5\n1 1\n255\nx").expect("compressed");
        std::fs::write(&file, text.finish().expect("compressed")).expect("written");
        let refused =
            super::held_or_blessed(&other, &file, 8, Mode::Compare, &unkept()).expect_err("no PPM");
        assert!(
            atomos_error::said(&refused).ends_with("\"P5\" is not a binary PPM"),
            "{}",
            atomos_error::said(&refused)
        );
        std::fs::write(&file, b"not gzip").expect("written");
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
        // What is no reference is written over, blessing.
        assert!(matches!(
            super::held_or_blessed(&other, &file, 8, Mode::Bless, &unkept()),
            Ok(Held::Written(None))
        ));
        assert_eq!(super::reference(&file, REMEDY).expect("read"), other);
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
        assert!(
            super::button_event(super::Button::WheelDown, true)
                .ends_with(r#"{"type":"btn","data":{"down":true,"button":"wheel-down"}}]}}"#)
        );
    }

    /// The paced Super-then-click: the pointer let rest, Super a stroke
    /// down, the pause the click comes after -- none at once --, the
    /// pointer moved onto what is clicked where it was not there, and the
    /// click a stroke long; never a pause beyond these.
    #[test]
    fn a_click_after_super_is_sent_in_order_at_its_pace() {
        use super::Step::{Event, Pause};
        let size = (1280, 800);
        let (centre, item) = ((640, 400), (42, 746));
        let key = |down| Event(super::key_event("meta_l", down).expect("a key"));
        let moved = super::after_super(centre, item, size, super::AfterSuper::HalfASecond)
            .expect("the steps");
        assert_eq!(
            moved,
            [
                Event(super::moved_to(centre, size)),
                Pause(super::DRAG_PAUSE),
                key(true),
                Pause(super::STROKE),
                key(false),
                Pause(super::HALF_A_SECOND),
                Event(super::moved_to(item, size)),
                Pause(super::STROKE),
                Event(super::left_button(true)),
                Pause(super::STROKE),
                Event(super::left_button(false)),
            ]
        );
        let resting =
            super::after_super(item, item, size, super::AfterSuper::AtOnce).expect("the steps");
        assert_eq!(
            resting,
            [
                Event(super::moved_to(item, size)),
                Pause(super::DRAG_PAUSE),
                key(true),
                Pause(super::STROKE),
                key(false),
                Event(super::left_button(true)),
                Pause(super::STROKE),
                Event(super::left_button(false)),
            ]
        );
    }

    /// Super held as a person holds it, QEMU's hold of a key: the press the
    /// time asked after Super's press -- the rest of it after the let-go,
    /// and a stroke more where the pointer is moved --, 120 and 300 ms.
    #[test]
    fn a_click_after_super_held_as_a_person_holds_it_comes_the_time_asked_after_its_press() {
        use super::Step::{Event, Pause};
        let size = (1280, 800);
        let (centre, item) = ((640, 400), (42, 746));
        let key = |down| Event(super::key_event("meta_l", down).expect("a key"));
        for (after, asked) in [
            (super::AfterSuper::HeldThenQuick, super::QUICK_AFTER_SUPER),
            (super::AfterSuper::HeldThenLater, super::LATER_AFTER_SUPER),
        ] {
            let moved = super::after_super(centre, item, size, after).expect("the steps");
            let held = super::PERSON_HOLD;
            let rest = asked.checked_sub(held).expect("asked after the hold");
            assert_eq!(
                moved,
                [
                    Event(super::moved_to(centre, size)),
                    Pause(super::DRAG_PAUSE),
                    key(true),
                    Pause(held),
                    key(false),
                    Pause(rest),
                    Event(super::moved_to(item, size)),
                    Pause(super::STROKE),
                    Event(super::left_button(true)),
                    Pause(super::STROKE),
                    Event(super::left_button(false)),
                ],
                "{after:?}"
            );
            // From Super's press to the button's: the time asked, and the
            // pointer's stroke.
            let pressed = moved
                .iter()
                .position(|step| *step == key(true))
                .expect("Super pressed");
            let clicked = moved
                .iter()
                .position(|step| *step == Event(super::left_button(true)))
                .expect("the button pressed");
            let between: std::time::Duration = moved[pressed..clicked]
                .iter()
                .filter_map(|step| match step {
                    Pause(pause) => Some(*pause),
                    Event(_) => None,
                })
                .sum();
            assert_eq!(between, asked + super::STROKE, "{after:?}");
            let resting = super::after_super(item, item, size, after).expect("the steps");
            assert_eq!(
                resting,
                [
                    Event(super::moved_to(item, size)),
                    Pause(super::DRAG_PAUSE),
                    key(true),
                    Pause(held),
                    key(false),
                    Pause(rest),
                    Event(super::left_button(true)),
                    Pause(super::STROKE),
                    Event(super::left_button(false)),
                ],
                "{after:?}"
            );
        }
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
        // Pressed keys named first: a name that is none refused before
        // QEMU is asked -- here, a socket nothing serves, never connected.
        let nowhere = std::path::Path::new("/nonexistent/qmp.sock");
        for keys in [&["y", "alt left"][..], &["alt left"]] {
            let refused = super::press(nowhere, keys).expect_err("no key's name");
            assert!(
                matches!(&refused, super::Error::Unnamed { key } if key == "alt left"),
                "{}",
                atomos_error::said(&refused)
            );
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

    /// Technique: state transition over the key of a directory of
    /// references -- none, blessed, this drawer's, another renderer's,
    /// another host Mesa's, blessed again. Oracle: the record's rows, and a
    /// run that does not bless refused by another drawer with the remedy,
    /// never passed.
    #[test]
    fn references_are_held_only_to_pictures_their_blessed_drawer_drew() {
        use super::{DRAWER, Drawer, Error};
        let directory = tempfile::tempdir().expect("a directory");
        let references = directory.path().join("desktop");
        let here = Drawer::on_this_host("virgl (LLVMPIPE (LLVM 19.1.7, 256 bits))");
        assert_eq!(here.host_mesa, atomos_qemu::render::MESA);
        assert_eq!(
            here.recorded(),
            format!(
                "renderer\tvirgl (LLVMPIPE (LLVM 19.1.7, 256 bits))\nhost-mesa\t{}\n",
                atomos_qemu::render::MESA
            )
        );
        // No key: refused, naming none.
        let unkeyed = super::keyed(&references, &here, Mode::Compare).expect_err("refused");
        assert!(
            matches!(&unkeyed, Error::OtherDrawer { recorded, .. } if recorded.is_empty()),
            "{unkeyed:?}"
        );
        // Blessed: the record written beside them, then held.
        super::keyed(&references, &here, Mode::Bless).expect("blessed");
        assert_eq!(
            std::fs::read_to_string(references.join(DRAWER)).expect("the record"),
            here.recorded()
        );
        super::keyed(&references, &here, Mode::Compare).expect("held");
        super::drawn_by(&references, &here).expect("held as the run asks");
        // Another renderer, and another host's Mesa: each refused, with
        // both drawers and the remedy said.
        for other in [
            Drawer::on_this_host("virgl (AMD Radeon 780M (radeonsi, gfx1103_r1, LLVM 19.1.7))"),
            Drawer {
                host_mesa: "25.2.6-1",
                ..here.clone()
            },
        ] {
            let refused = super::keyed(&references, &other, Mode::Compare).expect_err("refused");
            let said = refused.to_string();
            assert!(
                matches!(&refused, Error::OtherDrawer { recorded, here: theirs, .. }
                    if *recorded == here.recorded() && *theirs == other.recorded()),
                "{said}"
            );
            assert!(said.contains("bless them here (ATOMOS_BLESS=1)"), "{said}");
            assert!(
                said.contains("run on a host whose drawer is the recorded one"),
                "{said}"
            );
        }
        // Blessed under another drawer, the record is that drawer's.
        let other = Drawer::on_this_host("virgl (llvmpipe (LLVM 20.1.8, 256 bits))");
        super::keyed(&references, &other, Mode::Bless).expect("blessed again");
        super::keyed(&references, &other, Mode::Compare).expect("held");
        // Read alone, as a breaker reads another machine's references:
        // held where the record is the drawer's, refused where it is
        // another's or there is none, and never written.
        super::recorded_for(&references, &other).expect("held");
        assert!(matches!(
            super::recorded_for(&references, &here),
            Err(Error::OtherDrawer { .. })
        ));
        let elsewhere = directory.path().join("elsewhere");
        assert!(matches!(
            super::recorded_for(&elsewhere, &here),
            Err(Error::OtherDrawer { .. })
        ));
        assert!(!elsewhere.join(DRAWER).exists(), "a reading wrote a record");
        // A record that cannot be read is said as the golden's.
        let unreadable = directory.path().join("a-file");
        std::fs::write(&unreadable, b"").expect("a file");
        assert!(matches!(
            super::keyed(&unreadable, &here, Mode::Compare),
            Err(Error::Golden(_))
        ));
    }
}
