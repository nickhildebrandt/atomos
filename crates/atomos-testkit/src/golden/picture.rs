// SPDX-License-Identifier: Apache-2.0

//! A picture held to its reference picture: the one comparison of every
//! picture test -- a window as GTK draws it (`atomos-desktop-testkit`), a
//! compositor's screen read back, a QEMU machine's screen
//! ([`crate::screen`]) -- without a toolkit.
//!
//! A picture is straight RGBA, eight bits a channel, as `atomos-png` holds
//! one ([`Pixels`]). Its reference is a golden of the one compare-or-bless
//! ([`super::compared`], §5d rule 32), written as its [`Encoding`] writes
//! it: a PNG file ([`Png`]), or a gzip-compressed binary PPM, QEMU's own
//! format ([`crate::screen::PpmGzip`]). The picture is the same as its
//! reference where the reference is its bytes, or its pixels written
//! otherwise; alike where the two are of one size and no channel of a
//! pixel differs by more than the test's tolerance. The tolerance is each
//! test's own, and none by default: the window tests admit the last bit
//! of antialiasing a processor's SIMD unit rounds differently, a screen's
//! test the slack it allows. A reference the picture holds to is left as
//! it is by blessing (`ATOMOS_BLESS=1`), so that a picture is held to the
//! capture it was blessed from and does not drift by blessings within the
//! tolerance; one it does not hold to, or none, fails, and blessing writes
//! the picture as it.
//!
//! **Kept.** A comparison that fails keeps the picture drawn, its reference
//! and, where the two are of one size, where they differ -- each a PNG
//! file, whatever the reference's format, side by side as
//! `<name>.drawn.png`, `<name>.reference.png` and `<name>.difference.png`
//! (Playwright's actual, expected and diff) -- in `atomos-pictures/` of the
//! CI driver's run ([`evidence`]), which a gate brings home with its
//! evidence: a picture that differs only under a gate's load is read after
//! the fact from what was kept, or not at all. Each test keeps under its
//! own name ([`Keeping`]); a run keeps those of its first 40 failed
//! comparisons, 64 MiB at most, and counts and names the rest
//! ([`RUN_BOUND`], roadmap M0.254).
//!
//! ```
//! use atomos_png::picture::Pixels;
//! use atomos_testkit::golden::picture::{self, Held, Keeping, Png};
//!
//! let directory = tempfile::tempdir()?;
//! let reference = directory.path().join("label.png");
//! let drawn = Pixels { width: 2, height: 1, rgba: vec![36, 31, 49, 255, 255, 255, 255, 255] };
//! std::fs::write(&reference, atomos_png::picture::encoded(&drawn)?)?;
//! // One blue channel a step off: alike within a tolerance of 8.
//! let near = Pixels { rgba: vec![36, 31, 50, 255, 255, 255, 255, 255], ..drawn.clone() };
//! let kept = Keeping::in_the_run(Some("a_label"));
//! assert_eq!(picture::held_to(&near, &reference, &Png, 8, &kept)?, Held::Alike(1));
//! assert_eq!(picture::held_to(&drawn, &reference, &Png, 0, &kept)?, Held::Same);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::io::Write as _;
use std::path::{Path, PathBuf};

use atomos_png::picture::Pixels;

use super::{Judged, REMEDY};

/// The widest and tallest reference picture read, in pixels: a screen of
/// 8K's width, past which a reference is refused before its pixels are
/// inflated.
///
/// ```
/// use atomos_png::picture::Pixels;
/// use atomos_testkit::golden::picture::{Encoding, LARGEST, Png};
///
/// let wide = Pixels { width: LARGEST + 1, height: 1, rgba: vec![0; (LARGEST as usize + 1) * 4] };
/// assert!(Png.decoded(&Png.encoded(&wide)?).is_err());
/// # Ok::<(), atomos_testkit::golden::picture::Cause>(())
/// ```
pub const LARGEST: u32 = 8192;

/// Why a picture could not be written in its reference's format, or a
/// reference read as a picture: its format's own error.
///
/// ```
/// use atomos_testkit::golden::picture::Cause;
///
/// let cause: Cause = "no format holds it".into();
/// assert_eq!(cause.to_string(), "no format holds it");
/// ```
pub type Cause = Box<dyn std::error::Error + Send + Sync>;

/// How a reference picture is written as a file, and read back.
///
/// ```
/// use atomos_png::picture::Pixels;
/// use atomos_testkit::golden::picture::{Cause, Encoding};
///
/// /// A row of pixels as their bytes alone.
/// struct Row;
///
/// impl Encoding for Row {
///     fn encoded(&self, picture: &Pixels) -> Result<Vec<u8>, Cause> {
///         Ok(picture.rgba.clone())
///     }
///
///     fn decoded(&self, file: &[u8]) -> Result<Pixels, Cause> {
///         let width = u32::try_from(file.len() / 4)?;
///         Ok(Pixels { width, height: 1, rgba: file.to_vec() })
///     }
/// }
///
/// let row = Pixels { width: 2, height: 1, rgba: vec![1, 2, 3, 255, 4, 5, 6, 255] };
/// assert_eq!(Row.decoded(&Row.encoded(&row)?)?, row);
/// # Ok::<(), Cause>(())
/// ```
pub trait Encoding {
    /// The file `picture` is written as, where it is its reference.
    ///
    /// # Errors
    ///
    /// Where the format cannot hold the picture.
    fn encoded(&self, picture: &Pixels) -> Result<Vec<u8>, Cause>;

    /// The picture a reference's bytes, `file`, hold.
    ///
    /// # Errors
    ///
    /// Where `file` is no picture of the format.
    fn decoded(&self, file: &[u8]) -> Result<Pixels, Cause>;
}

/// A reference written as a PNG file, by the one reader and writer of
/// atomos's own pictures (`atomos-png`, decision 0251): a window's, a
/// compositor's screen's.
///
/// ```
/// use atomos_png::picture::Pixels;
/// use atomos_testkit::golden::picture::{Encoding, Png};
///
/// let dot = Pixels { width: 1, height: 1, rgba: vec![36, 31, 49, 255] };
/// assert_eq!(Png.decoded(&Png.encoded(&dot)?)?, dot);
/// # Ok::<(), atomos_testkit::golden::picture::Cause>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Png;

impl Encoding for Png {
    fn encoded(&self, picture: &Pixels) -> Result<Vec<u8>, Cause> {
        Ok(atomos_png::picture::encoded(picture)?)
    }

    fn decoded(&self, file: &[u8]) -> Result<Pixels, Cause> {
        Ok(atomos_png::picture::read(file, LARGEST)?)
    }
}

/// What holding a picture to its reference found, where it held or the
/// run blessed.
///
/// ```
/// use atomos_testkit::golden::picture::Held;
///
/// assert_eq!(Held::Alike(3).to_string(), "alike its reference, a channel differing by up to 3");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Held {
    /// The reference holds the picture's pixels: its bytes, or the same
    /// pixels written otherwise.
    Same,
    /// No channel of a pixel differs by more than the tolerance; by up to
    /// this much.
    Alike(u8),
    /// Blessing: the picture did not hold to its reference, or had none,
    /// and was written as it; how it differed, where a reference of its
    /// size could be read.
    Written(Option<Difference>),
}

impl std::fmt::Display for Held {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Same => formatter.write_str("the same pixels as its reference"),
            Self::Alike(largest) => write!(
                formatter,
                "alike its reference, a channel differing by up to {largest}"
            ),
            Self::Written(Some(difference)) => write!(
                formatter,
                "written as its reference, to be looked at: {} pixel(s) differed from the one \
                 before, by up to {} in a channel",
                difference.pixels, difference.largest
            ),
            Self::Written(None) => formatter.write_str(
                "written as its reference, to be looked at: there was none of its size to read",
            ),
        }
    }
}

/// Why a picture did not hold to its reference, or could not be held to
/// it.
///
/// ```
/// use atomos_png::picture::Pixels;
/// use atomos_testkit::golden::{self, Mode};
/// use atomos_testkit::golden::picture::{self, Error, Keeping, Png};
///
/// let directory = tempfile::tempdir()?;
/// let dot = Pixels { width: 1, height: 1, rgba: vec![0, 0, 0, 255] };
/// let keeping = Keeping { evidence: None, test: "a_dot".to_owned() };
/// let none = directory.path().join("none.png");
/// let missing = picture::held_in(Mode::Compare, &dot, &none, &Png, 0, &keeping);
/// assert!(matches!(missing, Err(Error::Golden(golden::Error::Missing { .. }))));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The reference is not there, and the run does not bless; or it
    /// could not be read, or, blessing, written.
    #[error(transparent)]
    Golden(super::Error),
    /// The picture could not be written in its reference's format.
    #[error("the picture could not be written in its reference's format")]
    Unencoded(#[source] Cause),
    /// The reference is no picture of its format.
    #[error("the reference {} is no picture of its format; {REMEDY}", path.display())]
    Undecodable {
        /// The reference.
        path: PathBuf,
        /// What its format's reader said.
        #[source]
        source: Cause,
    },
    /// The pictures differ in size.
    #[error(
        "the picture is {drawn:?} and its reference {} is {reference:?}; {REMEDY}",
        path.display()
    )]
    Size {
        /// The reference.
        path: PathBuf,
        /// The picture's width and height.
        drawn: (u32, u32),
        /// The reference's width and height.
        reference: (u32, u32),
        /// Where the pictures are kept.
        #[source]
        kept: Kept,
    },
    /// The pictures differ beyond the tolerance.
    #[error(
        "the picture differs from {} in {pixels} pixel(s) within {region}, by up to {largest} in \
         a channel; {REMEDY}",
        path.display()
    )]
    Differs {
        /// The reference.
        path: PathBuf,
        /// How many pixels differ by more than the tolerance.
        pixels: usize,
        /// The largest difference of a channel.
        largest: u8,
        /// Where they differ, and how the first pixel that differs does:
        /// boxed, as the error passes through every comparison's result.
        region: Box<Region>,
        /// Where the pictures are kept.
        #[source]
        kept: Kept,
    },
}

/// Where the pictures of a comparison that failed are kept: the picture
/// drawn, its reference and -- of one size -- where they differ, side by
/// side as `<name>.drawn.png`, `<name>.reference.png` and
/// `<name>.difference.png`.
///
/// It is the comparison's error's source, said after it, and its own
/// source is why the pictures could not be kept.
///
/// ```
/// use atomos_testkit::golden::picture::Kept;
///
/// let said = Kept::Unasked.to_string();
/// assert!(said.starts_with("the pictures are not kept outside a run of the CI driver"));
/// ```
#[derive(Debug, thiserror::Error)]
pub enum Kept {
    /// The picture drawn, at this path, the others beside it.
    #[error(
        "the picture drawn is kept at {}, beside its reference and, of one size, where they differ",
        .0.display()
    )]
    At(PathBuf),
    /// Not kept: they could not be written.
    #[error("the pictures could not be kept")]
    Not(#[source] Unwritten),
    /// Not kept: the run holds the pictures of as many failed comparisons,
    /// or as many bytes, as it keeps ([`RUN_BOUND`]); this one is counted
    /// beyond them, by a line of `list`.
    #[error(
        "the pictures are not kept: a run keeps those of its first {} failed comparisons, \
         {} MiB at most, and holds {kept} in {} KiB; {beyond} comparison(s) beyond that so far, \
         each a line of {}",
        RUN_BOUND.comparisons,
        RUN_BOUND.bytes >> 20,
        bytes >> 10,
        list.display()
    )]
    Beyond {
        /// How many comparisons' pictures the run holds.
        kept: usize,
        /// How many bytes they are.
        bytes: u64,
        /// How many comparisons were counted beyond the bound, this one
        /// among them.
        beyond: usize,
        /// The list that names each.
        list: PathBuf,
    },
    /// Not kept: the comparison ran outside a run of the CI driver.
    #[error(
        "the pictures are not kept outside a run of the CI driver: set {} to a directory to keep \
         them there",
        crate::driver_run::VARIABLE
    )]
    Unasked,
}

/// Why a picture of a comparison that failed could not be kept.
///
/// ```
/// use std::error::Error as _;
/// use atomos_testkit::golden::picture::Unwritten;
///
/// let unwritten = Unwritten::File(std::io::Error::other("the disk is full"));
/// assert_eq!(unwritten.to_string(), "its file could not be written");
/// assert_eq!(unwritten.source().map(ToString::to_string), Some("the disk is full".to_owned()));
/// ```
#[derive(Debug, thiserror::Error)]
pub enum Unwritten {
    /// Its directory could not be made.
    #[error("its directory could not be made")]
    Directory(#[source] std::io::Error),
    /// It could not be written as a PNG file.
    #[error("it could not be written as a PNG file")]
    Png(#[source] atomos_png::picture::Error),
    /// Its file could not be written.
    #[error("its file could not be written")]
    File(#[source] std::io::Error),
    /// Beyond the run's bound, it could not be counted in the list.
    #[error("it is beyond the run's bound, and could not be counted in its list")]
    Counted(#[source] std::io::Error),
}

/// Where the pictures of a comparison that fails are kept, and by which
/// test's name.
///
/// ```
/// use std::path::PathBuf;
/// use atomos_testkit::golden::picture::Keeping;
///
/// // Kept in a directory of the test's own choosing, under its name.
/// let keeping = Keeping { evidence: Some(PathBuf::from("/run/pictures")), test: "a_menu".to_owned() };
/// assert_eq!(keeping.evidence.as_deref(), Some(std::path::Path::new("/run/pictures")));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keeping {
    /// The directory the run keeps its pictures in; none outside a run of
    /// the CI driver, which keeps nothing.
    pub evidence: Option<PathBuf>,
    /// The name of the test that compares, one directory's name: each
    /// test keeps under its own, as the tests of a target share a process
    /// and two against one reference keep each its own.
    pub test: String,
}

impl Keeping {
    /// Keeping in the CI driver's run ([`evidence`]) for the test `test`
    /// names -- a harness's name of the test it runs, where its tests share
    /// a thread -- or, where it names none, the thread's, as libtest names
    /// a test's thread; `unnamed` where the thread has no name or is the
    /// process's `main`. A `/` in the name is made a `_`, so that it stays
    /// one directory.
    ///
    /// ```
    /// use atomos_testkit::golden::picture::Keeping;
    ///
    /// assert_eq!(Keeping::in_the_run(Some("menus/a_menu")).test, "menus_a_menu");
    /// ```
    #[must_use]
    pub fn in_the_run(test: Option<&str>) -> Self {
        Self {
            evidence: evidence(),
            test: test_name(test, std::thread::current().name()),
        }
    }
}

/// The name a comparison's pictures are kept under: `test`, else
/// `thread`'s but the process's `main`, else `unnamed`; each `/` a `_`.
fn test_name(test: Option<&str>, thread: Option<&str>) -> String {
    test.or(thread.filter(|name| *name != "main"))
        .map_or_else(|| "unnamed".to_owned(), |name| name.replace('/', "_"))
}

/// The directory, in the run's, the pictures of the comparisons that
/// failed are kept in.
const PICTURES: &str = "atomos-pictures";

/// Where the pictures of the comparisons that fail are kept ([`Kept`]):
/// `atomos-pictures/` of the CI driver's run, whose directory a gate
/// brings home with its evidence; outside a run, nowhere.
///
/// ```
/// // Outside a run of the CI driver no picture is kept.
/// if let Some(kept) = atomos_testkit::golden::picture::evidence() {
///     assert!(kept.ends_with("atomos-pictures"));
/// }
/// ```
#[must_use]
pub fn evidence() -> Option<PathBuf> {
    crate::driver_run::directory().map(|directory| directory.join(PICTURES))
}

/// How much of the pictures of failed comparisons one run keeps: a whole
/// window target fails at once where its theme or fonts change, and a
/// gate brings the run's directory home -- the first ones are kept, enough
/// to see what changed, and the rest counted and named, each a line of
/// `atomos-pictures/beyond-the-bound.txt`.
///
/// ```
/// use atomos_testkit::golden::picture::{Bound, RUN_BOUND};
///
/// assert_eq!(RUN_BOUND, Bound { comparisons: 40, bytes: 64 << 20 });
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bound {
    /// The most comparisons whose pictures a run keeps.
    pub comparisons: usize,
    /// The most bytes of pictures a run keeps; the comparison that passes
    /// it is still kept whole.
    pub bytes: u64,
}

/// A run's bound: 40 comparisons -- a window's three pictures are some
/// tens of KiB each -- and 64 MiB.
///
/// ```
/// use atomos_testkit::golden::picture::RUN_BOUND;
///
/// assert_eq!((RUN_BOUND.comparisons, RUN_BOUND.bytes >> 20), (40, 64));
/// ```
pub const RUN_BOUND: Bound = Bound {
    comparisons: 40,
    bytes: 64 << 20,
};

/// The list, in the run's pictures, of the comparisons counted beyond the
/// bound: a line each, the process, the test and the reference.
const BEYOND: &str = "beyond-the-bound.txt";

/// Holds `picture` to its reference at `reference`, written as `encoding`
/// writes it: the same bytes, the same pixels, or alike where the two are
/// of one size and no channel of a pixel differs by more than `tolerance`;
/// or, with `ATOMOS_BLESS=1`, writes it as the reference where it differs
/// beyond the tolerance or has none, and leaves one it holds to, as
/// [`super::compared`] does. The pictures of a comparison that fails are
/// kept as `keeping` says.
///
/// ```
/// use atomos_png::picture::Pixels;
/// use atomos_testkit::golden::picture::{self, Error, Keeping, Png};
///
/// let directory = tempfile::tempdir()?;
/// let reference = directory.path().join("dot.png");
/// let black = Pixels { width: 1, height: 1, rgba: vec![0, 0, 0, 255] };
/// std::fs::write(&reference, atomos_png::picture::encoded(&black)?)?;
/// let grey = Pixels { rgba: vec![9, 9, 9, 255], ..black.clone() };
/// let kept = Keeping { evidence: None, test: "a_dot".to_owned() };
/// // No tolerance by default: a step of 9 differs beyond one of 8.
/// let error = picture::held_to(&grey, &reference, &Png, 8, &kept).unwrap_err();
/// assert!(matches!(error, Error::Differs { pixels: 1, largest: 9, .. }));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// # Errors
///
/// Not blessing, [`Error::Differs`] and [`Error::Size`] where the picture
/// does not hold to its reference, [`Error::Undecodable`] where the
/// reference is no picture, and [`Error::Golden`] where there is none or
/// it cannot be read; blessing, [`Error::Golden`] where it cannot be
/// written. [`Error::Unencoded`] where the picture cannot be written in
/// the reference's format.
pub fn held_to(
    picture: &Pixels,
    reference: &Path,
    encoding: &impl Encoding,
    tolerance: u8,
    keeping: &Keeping,
) -> Result<Held, Error> {
    held_in(
        super::Mode::asked(),
        picture,
        reference,
        encoding,
        tolerance,
        keeping,
    )
}

/// [`held_to`], in `mode`: for a harness's own comparison, which takes the
/// mode the run was asked for through to it, and its tests, which name
/// one.
///
/// ```
/// use atomos_png::picture::Pixels;
/// use atomos_testkit::golden::Mode;
/// use atomos_testkit::golden::picture::{self, Held, Keeping, Png};
///
/// let directory = tempfile::tempdir()?;
/// let reference = directory.path().join("dot.png");
/// let dot = Pixels { width: 1, height: 1, rgba: vec![0, 0, 0, 255] };
/// let kept = Keeping { evidence: None, test: "a_dot".to_owned() };
/// // Blessing writes a reference that is not there; comparing then holds.
/// assert_eq!(picture::held_in(Mode::Bless, &dot, &reference, &Png, 0, &kept)?, Held::Written(None));
/// assert_eq!(picture::held_in(Mode::Compare, &dot, &reference, &Png, 0, &kept)?, Held::Same);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// # Errors
///
/// As [`held_to`]'s.
pub fn held_in(
    mode: super::Mode,
    picture: &Pixels,
    reference: &Path,
    encoding: &impl Encoding,
    tolerance: u8,
    keeping: &Keeping,
) -> Result<Held, Error> {
    // Comparing, the picture is judged by its pixels alone: written in its
    // reference's format only where blessing may write it -- its bytes
    // match no reference another writer wrote (GDK's PNG files carry its
    // colour chunks), and a screen's six filterings deflated at zlib's best
    // are the comparison's dearest part.
    let written = match mode {
        super::Mode::Bless => encoding.encoded(picture).map_err(Error::Unencoded)?,
        super::Mode::Compare => Vec::new(),
    };
    // What the judgement found of the reference, carried out of it.
    let mut found = None;
    let held = super::compared(mode, reference, &written, |golden| {
        let (said, judgement) = judged(picture, encoding.decoded(golden), tolerance);
        found = Some(judgement);
        Some(said)
    });
    // Comparing, the reference's bytes are the nothing passed for the
    // picture's only where the reference is an empty file: judged as any.
    let found = match (mode, &held, found) {
        (super::Mode::Compare, Ok(_), None) => {
            Some(judged(picture, encoding.decoded(&[]), tolerance).1)
        }
        (_, _, found) => found,
    };
    let held = match (held, found) {
        (Ok(super::Held { written: true, .. }), found) => Ok(Held::Written(match found {
            Some(Err(Unlike::Differs(_, difference, _))) => Some(difference),
            _ => None,
        })),
        (Ok(_), Some(Ok(largest))) if largest > 0 => Ok(Held::Alike(largest)),
        (Ok(_), Some(Err(unlike))) => Err(failed(picture, reference, keeping, unlike)),
        (Ok(_), _) => Ok(Held::Same),
        (Err(super::Error::Differs { .. }), Some(Err(unlike))) => {
            Err(failed(picture, reference, keeping, unlike))
        }
        (Err(error), _) => Err(Error::Golden(error)),
    };
    if let (Ok(Held::Same | Held::Alike(_)), Some(evidence)) = (&held, &keeping.evidence) {
        unkept(evidence, &keeping.test, reference);
    }
    held
}

/// Removes what an earlier comparison of the test `test` with `reference`
/// kept in `evidence` and failed, now that one held: a screen taken again
/// until it holds leaves no picture of an attempt that never failed the
/// test, none of them counts toward the run's bound ([`RUN_BOUND`]),
/// which is a failure's, and none stays listed beyond it ([`BEYOND`]). A
/// file that cannot be removed or rewritten is left: the comparison held
/// all the same. The list is rewritten as [`within`] appends to it, the
/// gate's and not a lock: a line another process appends meanwhile may be
/// lost with it.
fn unkept(evidence: &Path, test: &str, reference: &Path) {
    let current = std::env::current_dir().ok();
    let place = kept_place(
        evidence,
        std::process::id(),
        test,
        reference,
        current.as_deref(),
    );
    for kind in ["drawn", "reference", "difference"] {
        let _ = std::fs::remove_file(place.with_extension(format!("{kind}.png")));
    }
    let list = evidence.join(BEYOND);
    let named = place
        .strip_prefix(evidence)
        .unwrap_or(&place)
        .display()
        .to_string();
    let Ok(listed) = std::fs::read_to_string(&list) else {
        return;
    };
    if !listed.lines().any(|line| line == named) {
        return;
    }
    let others =
        listed
            .lines()
            .filter(|line| *line != named)
            .fold(String::new(), |mut others, line| {
                others.push_str(line);
                others.push('\n');
                others
            });
    let _ = if others.is_empty() {
        std::fs::remove_file(&list)
    } else {
        std::fs::write(&list, others)
    };
}

/// How a picture is unlike its reference.
enum Unlike {
    /// The reference is no picture of its format.
    Undecodable(Cause),
    /// The reference, of another size.
    Size(Pixels),
    /// The reference, from which the picture differs beyond the
    /// tolerance; how, and where.
    Differs(Pixels, Difference, Region),
}

/// How `picture` is to its reference, `decoded` from the reference's
/// bytes, which are not the bytes the picture is written as: alike where
/// the two are of one size and no channel of a pixel differs by more than
/// `tolerance` -- the same pixels written otherwise among them --, as
/// [`super`] judges; and the largest difference of a channel where they
/// are alike, or how they are unlike, for a failure to say and keep.
fn judged(
    picture: &Pixels,
    decoded: Result<Pixels, Cause>,
    tolerance: u8,
) -> (Judged, Result<u8, Unlike>) {
    let reference = match decoded {
        Ok(reference) => reference,
        Err(cause) => {
            return (
                Judged::Differs(format!(
                    "the reference is no picture of its format: {}",
                    atomos_error::said(&*cause)
                )),
                Err(Unlike::Undecodable(cause)),
            );
        }
    };
    let Some(difference) = difference(picture, &reference, tolerance) else {
        return (
            Judged::Differs(format!(
                "the picture is {:?} and its reference {:?}",
                (picture.width, picture.height),
                (reference.width, reference.height)
            )),
            Err(Unlike::Size(reference)),
        );
    };
    match difference.region {
        None if difference.largest == 0 => (
            Judged::Alike("the same pixels, written otherwise".to_owned()),
            Ok(0),
        ),
        None => (
            Judged::Alike(format!(
                "no channel of a pixel differs by more than {tolerance}; by up to {}",
                difference.largest
            )),
            Ok(difference.largest),
        ),
        Some(region) => (
            Judged::Differs(format!(
                "{} pixel(s) differ within {region}, by up to {} in a channel",
                difference.pixels, difference.largest
            )),
            Err(Unlike::Differs(reference, difference, region)),
        ),
    }
}

/// The failure of a comparison of `picture` with its reference at
/// `reference`, which it is `unlike`; its pictures kept as `keeping`
/// says, where the reference is a picture.
fn failed(picture: &Pixels, reference: &Path, keeping: &Keeping, unlike: Unlike) -> Error {
    let keep = |expected: &Pixels, difference: Option<&Pixels>| {
        keeping
            .evidence
            .as_deref()
            .map_or(Kept::Unasked, |evidence| {
                let current = std::env::current_dir().ok();
                let place = kept_place(
                    evidence,
                    std::process::id(),
                    &keeping.test,
                    reference,
                    current.as_deref(),
                );
                within(RUN_BOUND, evidence, &place, || {
                    kept(picture, expected, difference, &place)
                })
            })
    };
    let path = reference.to_owned();
    match unlike {
        Unlike::Undecodable(source) => Error::Undecodable { path, source },
        Unlike::Size(expected) => Error::Size {
            path,
            drawn: (picture.width, picture.height),
            reference: (expected.width, expected.height),
            kept: keep(&expected, None),
        },
        Unlike::Differs(expected, difference, region) => {
            let marks = marked(picture, &expected, difference.tolerance);
            Error::Differs {
                path,
                pixels: difference.pixels,
                largest: difference.largest,
                region: Box::new(region),
                kept: keep(&expected, marks.as_ref()),
            }
        }
    }
}

/// Where a comparison's pictures are kept in `evidence`: the process's
/// directory, `process`, the test's, `test`, and the reference's
/// [`kept_name`].
fn kept_place(
    evidence: &Path,
    process: u32,
    test: &str,
    reference: &Path,
    current: Option<&Path>,
) -> PathBuf {
    evidence
        .join(process.to_string())
        .join(test)
        .join(kept_name(reference, current))
}

/// What `keep` keeps at `place`, where the run's pictures in `evidence`
/// are within `bound`; else nothing, the comparison counted beyond it by
/// a line of [`BEYOND`]. Processes that keep at once may each pass the
/// bound by one comparison: the bound is the gate's, not a lock.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's log or fixture appended: no state of a machine (§5d rule 52)"
)]
fn within(bound: Bound, evidence: &Path, place: &Path, keep: impl FnOnce() -> Kept) -> Kept {
    let (kept, bytes) = held(evidence);
    if kept < bound.comparisons && bytes < bound.bytes {
        return keep();
    }
    let list = evidence.join(BEYOND);
    let named = place.strip_prefix(evidence).unwrap_or(place);
    let counted = std::fs::create_dir_all(evidence).and_then(|()| {
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&list)?
            .write_all(format!("{}\n", named.display()).as_bytes())
    });
    match counted {
        Ok(()) => Kept::Beyond {
            kept,
            bytes,
            beyond: std::fs::read_to_string(&list).map_or(0, |listed| listed.lines().count()),
            list,
        },
        Err(error) => Kept::Not(Unwritten::Counted(error)),
    }
}

/// How many comparisons' pictures `evidence` holds -- a picture drawn each
/// -- and how many bytes all its pictures are; nothing where it is none.
fn held(evidence: &Path) -> (usize, u64) {
    let mut held = (0, 0);
    let mut directories = vec![evidence.to_owned()];
    while let Some(directory) = directories.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            // An entry whose kind cannot be read is held as no directory.
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                directories.push(entry.path());
            } else if entry
                .path()
                .extension()
                .is_some_and(|extension| extension == "png")
            {
                held.1 += entry.metadata().map_or(0, |metadata| metadata.len());
                if entry.file_name().to_string_lossy().ends_with(".drawn.png") {
                    held.0 += 1;
                }
            }
        }
    }
    held
}

/// The name a comparison's pictures are kept by: `reference`'s path below
/// the parent of `current`, the directory the test runs in -- its
/// package's -- or, outside it, its whole path; only its names, never the
/// root or a `..`.
fn kept_name(reference: &Path, current: Option<&Path>) -> PathBuf {
    let within = current
        .and_then(Path::parent)
        .and_then(|above| reference.strip_prefix(above).ok());
    within
        .unwrap_or(reference)
        .components()
        .filter(|component| matches!(component, std::path::Component::Normal(_)))
        .collect()
}

/// Keeps `picture`, its reference `expected` and, where there is one, the
/// `difference`, each a PNG file named after `place`.
fn kept(picture: &Pixels, expected: &Pixels, difference: Option<&Pixels>, place: &Path) -> Kept {
    let named = |kind: &str| place.with_extension(format!("{kind}.png"));
    let written = || {
        // A name has a parent: the evidence's directory joined to it.
        let directory = place.parent().unwrap_or_else(|| Path::new(""));
        std::fs::create_dir_all(directory).map_err(Unwritten::Directory)?;
        let shown = [Some(("drawn", picture)), Some(("reference", expected))]
            .into_iter()
            .chain([difference.map(|difference| ("difference", difference))]);
        for (kind, pixels) in shown.flatten() {
            let png = atomos_png::picture::encoded(pixels).map_err(Unwritten::Png)?;
            std::fs::write(named(kind), png).map_err(Unwritten::File)?;
        }
        Ok(named("drawn"))
    };
    written().map_or_else(Kept::Not, Kept::At)
}

/// How two pictures of one size differ.
///
/// ```
/// use atomos_png::picture::Pixels;
/// use atomos_testkit::golden::picture::{Difference, difference};
///
/// let reference = Pixels { width: 1, height: 1, rgba: vec![0, 0, 0, 255] };
/// let drawn = Pixels { rgba: vec![0, 0, 3, 255], ..reference.clone() };
/// let within = Difference { tolerance: 8, pixels: 0, largest: 3, region: None };
/// assert_eq!(difference(&drawn, &reference, 8), Some(within));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Difference {
    /// The tolerance they were compared at: the largest difference of a
    /// channel two pixels may have and still be the same.
    pub tolerance: u8,
    /// How many pixels differ by more than the tolerance in a channel.
    pub pixels: usize,
    /// The largest difference of a channel.
    pub largest: u8,
    /// Where the pixels that differ by more than the tolerance are; none
    /// where no pixel does.
    pub region: Option<Region>,
}

/// Where two pictures differ: the smallest rectangle that holds every
/// pixel that differs by more than the tolerance, and the first of them
/// in reading order as each picture has it -- so that a failure says
/// what was drawn instead, not only that something was: a page drawn
/// blank where the reference holds its picture, a dialog not yet there.
///
/// ```
/// use atomos_testkit::golden::picture::Region;
///
/// let region = Region {
///     left: 3,
///     top: 7,
///     right: 4,
///     bottom: 7,
///     first: (3, 7),
///     drawn: [0xff, 0xff, 0xff, 0xff],
///     reference: [0x1c, 0x71, 0xd8, 0xff],
/// };
/// assert_eq!(
///     region.to_string(),
///     "columns 3 to 4 and rows 7 to 7, the first at (3, 7) drawn #ffffffff where the reference \
///      has #1c71d8ff"
/// );
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Region {
    /// The leftmost column that differs.
    pub left: u32,
    /// The topmost row that differs.
    pub top: u32,
    /// The rightmost column that differs.
    pub right: u32,
    /// The lowest row that differs.
    pub bottom: u32,
    /// The first pixel that differs, its column and row.
    pub first: (u32, u32),
    /// That pixel as drawn, straight RGBA.
    pub drawn: [u8; 4],
    /// That pixel in the reference, straight RGBA.
    pub reference: [u8; 4],
}

impl std::fmt::Display for Region {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let colour = |[red, green, blue, alpha]: [u8; 4]| {
            format!("#{red:02x}{green:02x}{blue:02x}{alpha:02x}")
        };
        write!(
            formatter,
            "columns {} to {} and rows {} to {}, the first at ({}, {}) drawn {} where the \
             reference has {}",
            self.left,
            self.right,
            self.top,
            self.bottom,
            self.first.0,
            self.first.1,
            colour(self.drawn),
            colour(self.reference)
        )
    }
}

/// How `drawn` differs from `reference` at `tolerance`, or nothing when
/// they differ in size -- their width, their height or their count of
/// pixels.
///
/// ```
/// use atomos_png::picture::Pixels;
/// use atomos_testkit::golden::picture::difference;
///
/// let reference = Pixels { width: 2, height: 1, rgba: vec![0, 0, 0, 255, 0, 0, 0, 255] };
/// let drawn = Pixels { rgba: vec![0, 0, 0, 255, 0, 20, 0, 255], ..reference.clone() };
/// let found = difference(&drawn, &reference, 8).expect("one size");
/// assert_eq!((found.pixels, found.largest), (1, 20));
/// assert_eq!(found.region.map(|region| region.first), Some((1, 0)));
/// let taller = Pixels { height: 2, rgba: drawn.rgba.repeat(2), ..drawn.clone() };
/// assert_eq!(difference(&taller, &reference, 8), None);
/// ```
#[must_use]
pub fn difference(drawn: &Pixels, reference: &Pixels, tolerance: u8) -> Option<Difference> {
    let mut difference = Difference {
        tolerance,
        pixels: 0,
        largest: 0,
        region: None,
    };
    paired(drawn, reference, |(x, y), one, other| {
        let largest = largest(one, other);
        difference.largest = difference.largest.max(largest);
        if largest > tolerance {
            difference.pixels += 1;
            difference.region = Some(difference.region.map_or(
                Region {
                    left: x,
                    top: y,
                    right: x,
                    bottom: y,
                    first: (x, y),
                    drawn: one,
                    reference: other,
                },
                |region| Region {
                    left: region.left.min(x),
                    right: region.right.max(x),
                    bottom: y,
                    ..region
                },
            ));
        }
    })?;
    Some(difference)
}

/// Where `drawn` differs from `reference`, as a picture of their size, or
/// nothing when they differ in size: each pixel that differs by more than
/// `tolerance` red, each other the reference's, pale grey.
///
/// ```
/// use atomos_png::picture::Pixels;
/// use atomos_testkit::golden::picture::marked;
///
/// let reference = Pixels { width: 2, height: 1, rgba: vec![255, 255, 255, 255, 0, 0, 0, 255] };
/// let drawn = Pixels { rgba: vec![255, 255, 255, 255, 90, 0, 0, 255], ..reference.clone() };
/// let marks = marked(&drawn, &reference, 0).expect("one size");
/// // White stays white; the pixel that differs is red.
/// assert_eq!(marks.rgba, [255, 255, 255, 255, 255, 0, 0, 255]);
/// ```
#[must_use]
pub fn marked(drawn: &Pixels, reference: &Pixels, tolerance: u8) -> Option<Pixels> {
    let mut marks = Vec::with_capacity(drawn.rgba.len());
    paired(drawn, reference, |_, one, other| {
        if largest(one, other) > tolerance {
            marks.extend_from_slice(&[u8::MAX, 0, 0, u8::MAX]);
        } else {
            let [red, green, blue, _] = other.map(u32::from);
            // Rec. 601 luma, lightened three quarters of the way to white.
            let luma = (red * 299 + green * 587 + blue * 114) / 1000;
            let pale = u8::try_from(255 - (255 - luma) / 4).unwrap_or(u8::MAX);
            marks.extend_from_slice(&[pale, pale, pale, u8::MAX]);
        }
    })?;
    Some(Pixels {
        width: drawn.width,
        height: drawn.height,
        rgba: marks,
    })
}

/// The largest difference of a channel of two pixels.
fn largest(one: [u8; 4], other: [u8; 4]) -> u8 {
    one.iter()
        .zip(other)
        .map(|(one, other)| one.abs_diff(other))
        .max()
        .unwrap_or(0)
}

/// Calls `each` with every place -- its column and row --, the pixel of
/// `one` there and the pixel of `other` there, row by row; nothing when
/// the pictures differ in size.
fn paired(
    one: &Pixels,
    other: &Pixels,
    mut each: impl FnMut((u32, u32), [u8; 4], [u8; 4]),
) -> Option<()> {
    if (one.width, one.height, one.rgba.len()) != (other.width, other.height, other.rgba.len()) {
        return None;
    }
    let width = usize::try_from(one.width).ok()?.max(1);
    let (one, other) = (one.rgba.as_chunks::<4>().0, other.rgba.as_chunks::<4>().0);
    for (at, (one, other)) in one.iter().zip(other).enumerate() {
        let (x, y) = (
            u32::try_from(at % width).ok()?,
            u32::try_from(at / width).ok()?,
        );
        each((x, y), *one, *other);
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_png::picture::Pixels;
    use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};

    use super::{
        BEYOND, Bound, Cause, Encoding, Error, Held, Keeping, Kept, Png, Region, Unwritten,
        difference, held, held_in, held_to, kept_name, kept_place, marked, test_name, within,
    };
    use crate::golden::{self, Mode};

    /// A picture one pixel high of `pixels`, each opaque.
    fn opaque_row(pixels: &[[u8; 3]]) -> Pixels {
        Pixels {
            width: u32::try_from(pixels.len()).expect("a width"),
            height: 1,
            rgba: pixels
                .iter()
                .flat_map(|&[red, green, blue]| [red, green, blue, u8::MAX])
                .collect(),
        }
    }

    /// Keeping in `evidence`, as the test `test`.
    fn keeping_in(evidence: &Path, test: &str) -> Keeping {
        Keeping {
            evidence: Some(evidence.to_owned()),
            test: test.to_owned(),
        }
    }

    /// Keeping nowhere, as a comparison outside a run of the CI driver.
    fn keeping_nowhere() -> Keeping {
        Keeping {
            evidence: None,
            test: "unnamed".to_owned(),
        }
    }

    /// The picture of the PNG file at `path`.
    fn png_at(path: &Path) -> Pixels {
        atomos_png::picture::read(&std::fs::read(path).expect("kept"), super::LARGEST)
            .expect("a PNG")
    }

    /// The modification time of `path`.
    fn modified(path: &Path) -> std::time::SystemTime {
        std::fs::metadata(path)
            .and_then(|metadata| metadata.modified())
            .expect("a time")
    }

    /// Dates the file at `path` to the epoch, which a write would date now:
    /// what shows it left untouched.
    fn to_the_epoch(path: &Path) -> std::time::SystemTime {
        let before = std::time::SystemTime::UNIX_EPOCH;
        std::fs::File::options()
            .write(true)
            .open(path)
            .and_then(|file| file.set_modified(before))
            .expect("dated");
        before
    }

    /// Verifies: REQ-CI-796, REQ-TEST-911, REQ-TEST-532. Technique: state
    /// transition. Oracle: specification.
    ///
    /// A reference through the golden modes: missing and refused, written
    /// by blessing, then held; a pixel changed beyond the tolerance refused
    /// and kept, written by blessing with the count a comparison said, then
    /// held; a pixel within the tolerance alike, and left by blessing, its
    /// bytes and its time too.
    #[test]
    fn a_reference_is_refused_written_held_and_left_through_the_golden_modes() {
        let directory = tempfile::tempdir().expect("a directory");
        let reference = directory.path().join("deep/label.png");
        let evidence = directory.path().join("atomos-pictures");
        let keeping = keeping_in(&evidence, "a_label");
        let drawn = opaque_row(&[[36, 31, 49], [255, 255, 255]]);
        let missing = held_in(Mode::Compare, &drawn, &reference, &Png, 8, &keeping)
            .expect_err("no reference");
        assert!(
            matches!(&missing, Error::Golden(golden::Error::Missing { path }) if *path == reference),
            "{}",
            atomos_error::said(&missing)
        );
        let written = held_in(Mode::Bless, &drawn, &reference, &Png, 8, &keeping).expect("blessed");
        assert_eq!(written, Held::Written(None));
        assert_eq!(
            written.to_string(),
            "written as its reference, to be looked at: there was none of its size to read"
        );
        assert_eq!(png_at(&reference), drawn);
        let same = held_in(Mode::Compare, &drawn, &reference, &Png, 0, &keeping).expect("held");
        assert_eq!(same, Held::Same);
        assert_eq!(same.to_string(), "the same pixels as its reference");
        // One pixel 219 off in red: beyond the tolerance, refused and kept.
        let changed = opaque_row(&[[255, 31, 49], [255, 255, 255]]);
        let refused =
            held_in(Mode::Compare, &changed, &reference, &Png, 8, &keeping).expect_err("differs");
        let Error::Differs {
            pixels: 1,
            largest: 219,
            region,
            kept: Kept::At(kept),
            ..
        } = &refused
        else {
            panic!("{}", atomos_error::said(&refused));
        };
        assert_eq!((region.left, region.right, region.first), (0, 0, (0, 0)));
        assert!(
            atomos_error::said(&refused).contains("in 1 pixel(s) within columns 0 to 0"),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(png_at(kept), changed);
        assert_eq!(
            png_at(&kept.with_extension("").with_extension("reference.png")),
            drawn
        );
        // Blessed, written with the count the comparison said.
        let rewritten =
            held_in(Mode::Bless, &changed, &reference, &Png, 8, &keeping).expect("blessed");
        let Held::Written(Some(difference)) = &rewritten else {
            panic!("{rewritten:?}");
        };
        assert_eq!((difference.pixels, difference.largest), (1, 219));
        assert_eq!(
            rewritten.to_string(),
            "written as its reference, to be looked at: 1 pixel(s) differed from the one before, \
             by up to 219 in a channel"
        );
        assert_eq!(png_at(&reference), changed);
        // One step off in blue: alike at the tolerance, and left by
        // blessing, its bytes and its time too.
        let near = opaque_row(&[[255, 31, 50], [255, 255, 255]]);
        let alike = held_in(Mode::Compare, &near, &reference, &Png, 8, &keeping).expect("alike");
        assert_eq!(alike, Held::Alike(1));
        assert_eq!(
            alike.to_string(),
            "alike its reference, a channel differing by up to 1"
        );
        let bytes = std::fs::read(&reference).expect("its bytes");
        let before = to_the_epoch(&reference);
        assert_eq!(
            held_in(Mode::Bless, &near, &reference, &Png, 8, &keeping).expect("left"),
            Held::Alike(1)
        );
        assert_eq!(std::fs::read(&reference).expect("its bytes"), bytes);
        assert_eq!(modified(&reference), before);
    }

    /// Verifies: REQ-CI-796, REQ-TEST-911. Technique: partition. Oracle: specification.
    ///
    /// The same pixels written otherwise -- a PNG with its opacity where
    /// every pixel is opaque, which the one writer would write without --
    /// are the same picture.
    #[test]
    fn the_same_pixels_written_otherwise_are_the_same_picture() {
        let directory = tempfile::tempdir().expect("a directory");
        let reference = directory.path().join("label.png");
        let drawn = opaque_row(&[[1, 2, 3]]);
        let mut png = atomos_png::picture::encoded(&drawn).expect("encoded");
        // The same pixels, with a chunk of text beside them, which a reader
        // passes over: other bytes, the same picture.
        let text = atomos_png::framed(*b"tEXt", b"Comment\0written otherwise").expect("framed");
        let end = png.len() - 12;
        png.splice(end..end, text);
        std::fs::write(&reference, &png).expect("written");
        assert_eq!(
            held_in(
                Mode::Compare,
                &drawn,
                &reference,
                &Png,
                0,
                &keeping_nowhere()
            )
            .expect("held"),
            Held::Same
        );
        let before = to_the_epoch(&reference);
        assert_eq!(
            held_in(Mode::Bless, &drawn, &reference, &Png, 0, &keeping_nowhere()).expect("left"),
            Held::Same
        );
        assert_eq!(std::fs::read(&reference).expect("its bytes"), png);
        assert_eq!(modified(&reference), before);
    }

    /// Verifies: REQ-TEST-911, REQ-TEST-532. Technique: partition. Oracle: specification.
    ///
    /// A reference of another size fails and keeps the picture and its
    /// reference, with no difference; one that is no picture is said with
    /// what its reader said, and keeps nothing; a comparison outside a run
    /// keeps nothing and says so.
    #[test]
    fn a_reference_of_another_size_or_none_is_said_and_kept_as_far_as_it_can_be() {
        let directory = tempfile::tempdir().expect("a directory");
        let reference = directory.path().join("label.png");
        let evidence = directory.path().join("atomos-pictures");
        std::fs::write(
            &reference,
            atomos_png::picture::encoded(&opaque_row(&[[9, 9, 9]])).expect("encoded"),
        )
        .expect("written");
        let wider = opaque_row(&[[9, 9, 9], [9, 9, 9]]);
        let sized = held_in(
            Mode::Compare,
            &wider,
            &reference,
            &Png,
            255,
            &keeping_in(&evidence, "wider"),
        )
        .expect_err("another size");
        let Error::Size {
            drawn: (2, 1),
            reference: (1, 1),
            kept: Kept::At(kept),
            ..
        } = &sized
        else {
            panic!("{}", atomos_error::said(&sized));
        };
        assert_eq!(png_at(kept), wider);
        assert!(
            !kept
                .with_extension("")
                .with_extension("difference.png")
                .exists()
        );
        let unasked = held_in(
            Mode::Compare,
            &wider,
            &reference,
            &Png,
            0,
            &keeping_nowhere(),
        )
        .expect_err("another size");
        assert!(
            atomos_error::said(&unasked)
                .ends_with("set ATOMOS_CI_RUN to a directory to keep them there"),
            "{}",
            atomos_error::said(&unasked)
        );
        std::fs::write(&reference, b"no picture").expect("written");
        let undecodable = held_in(
            Mode::Compare,
            &wider,
            &reference,
            &Png,
            0,
            &keeping_nowhere(),
        )
        .expect_err("no picture");
        assert!(
            matches!(&undecodable, Error::Undecodable { path, .. } if *path == reference),
            "{}",
            atomos_error::said(&undecodable)
        );
        assert!(
            atomos_error::said(&undecodable).contains("is no picture of its format"),
            "{}",
            atomos_error::said(&undecodable)
        );
        // Blessing writes over what is no picture, and over another size.
        assert_eq!(
            held_in(Mode::Bless, &wider, &reference, &Png, 0, &keeping_nowhere()).expect("written"),
            Held::Written(None)
        );
        assert_eq!(png_at(&reference), wider);
    }

    /// An encoding that writes nothing and reads nothing.
    struct Refusing;

    impl Encoding for Refusing {
        fn encoded(&self, _: &Pixels) -> Result<Vec<u8>, Cause> {
            Err("no format holds it".into())
        }

        fn decoded(&self, _: &[u8]) -> Result<Pixels, Cause> {
            Err("no format reads it".into())
        }
    }

    /// Verifies: REQ-TEST-911. Technique: error guessing. Oracle: specification.
    ///
    /// A picture its reference's format cannot hold -- none at all for a
    /// PNG, a stand-in that refuses every picture -- is said so before any
    /// reference is read or written.
    #[test]
    fn a_picture_its_format_cannot_hold_is_said_before_its_reference_is_read() {
        let directory = tempfile::tempdir().expect("a directory");
        let reference = directory.path().join("nothing.png");
        let nothing = Pixels {
            width: 0,
            height: 0,
            rgba: Vec::new(),
        };
        let refused = held_in(
            Mode::Bless,
            &nothing,
            &reference,
            &Png,
            0,
            &keeping_nowhere(),
        )
        .expect_err("no pixel");
        assert!(matches!(refused, Error::Unencoded(_)), "{refused:?}");
        let refused = held_in(
            Mode::Bless,
            &opaque_row(&[[1, 1, 1]]),
            &reference,
            &Refusing,
            0,
            &keeping_nowhere(),
        )
        .expect_err("no format");
        assert_eq!(
            atomos_error::said(&refused),
            "the picture could not be written in its reference's format: no format holds it"
        );
        assert!(!reference.exists());
        assert!(Refusing.decoded(b"").is_err());
    }

    /// Verifies: REQ-TEST-532. Technique: state transition (a test's
    /// comparison fails, then holds -- the same, or alike -- as a screen
    /// taken again until it holds). Oracle: specification -- the run keeps
    /// the pictures of comparisons that failed the test, and counts them
    /// alone toward its bound.
    #[test]
    fn a_comparison_that_holds_after_one_failed_leaves_nothing_kept_or_counted() {
        let directory = tempfile::tempdir().expect("a directory");
        let evidence = directory.path().join("pictures");
        let reference = directory.path().join("golden/screen.png");
        let drawn = opaque_row(&[[10, 10, 10], [200, 200, 200]]);
        let changed = opaque_row(&[[10, 10, 60], [200, 200, 200]]);
        let near = opaque_row(&[[10, 10, 14], [200, 200, 200]]);
        let blessed = held_in(Mode::Bless, &drawn, &reference, &Png, 8, &keeping_nowhere());
        assert_eq!(blessed.expect("written"), Held::Written(None));
        for test in ["a_test", "another_test"] {
            let failed = held_in(
                Mode::Compare,
                &changed,
                &reference,
                &Png,
                8,
                &keeping_in(&evidence, test),
            );
            assert!(
                matches!(
                    failed,
                    Err(Error::Differs {
                        kept: Kept::At(_),
                        ..
                    })
                ),
                "{test}"
            );
        }
        assert_eq!(held(&evidence).0, 2);
        // The first test's screen, taken again, is alike: its pictures go,
        // the other test's stay.
        let alike = held_in(
            Mode::Compare,
            &near,
            &reference,
            &Png,
            8,
            &keeping_in(&evidence, "a_test"),
        );
        assert_eq!(alike.expect("alike"), Held::Alike(4));
        assert_eq!(held(&evidence).0, 1);
        let same = held_in(
            Mode::Compare,
            &drawn,
            &reference,
            &Png,
            8,
            &keeping_in(&evidence, "another_test"),
        );
        assert_eq!(same.expect("the same"), Held::Same);
        assert_eq!(held(&evidence), (0, 0));
        // A run whose bound is one comparison still keeps the next failure.
        let place = evidence.join("a_place");
        let next = within(
            Bound {
                comparisons: 1,
                bytes: u64::MAX,
            },
            &evidence,
            &place,
            || Kept::Unasked,
        );
        assert!(
            matches!(next, Kept::Unasked),
            "kept within the bound of one"
        );
        assert!(!evidence.join(BEYOND).exists());
    }

    /// Verifies: REQ-TEST-532. Technique: state transition (a run at its
    /// bound lists a test's failure beyond it; the test's comparison then
    /// holds). Oracle: specification -- the list names the comparisons
    /// that failed the test alone.
    #[test]
    fn a_comparison_that_holds_leaves_the_bound_s_list_without_its_failure() {
        let directory = tempfile::tempdir().expect("a directory");
        let evidence = directory.path().join("pictures");
        let reference = directory.path().join("golden/screen.png");
        let drawn = opaque_row(&[[10, 10, 10], [200, 200, 200]]);
        let blessed = held_in(Mode::Bless, &drawn, &reference, &Png, 8, &keeping_nowhere());
        assert_eq!(blessed.expect("written"), Held::Written(None));
        // A run already at its bound lists each test's failure beyond it;
        // one that then holds leaves the list without its line, and the
        // list goes with the last.
        let current = std::env::current_dir().ok();
        let place_of = |test: &str| {
            kept_place(
                &evidence,
                std::process::id(),
                test,
                &reference,
                current.as_deref(),
            )
        };
        let none = Bound {
            comparisons: 0,
            bytes: u64::MAX,
        };
        for test in ["a_test", "another_test"] {
            let beyond = within(none, &evidence, &place_of(test), || Kept::Unasked);
            assert!(matches!(beyond, Kept::Beyond { .. }), "{test} listed");
        }
        let listed = || std::fs::read_to_string(evidence.join(BEYOND)).ok();
        let line = |test: &str| {
            let place = place_of(test);
            format!(
                "{}\n",
                place.strip_prefix(&evidence).unwrap_or(&place).display()
            )
        };
        assert_eq!(listed(), Some(line("a_test") + &line("another_test")));
        // A test the list does not name holds, and leaves the list as it
        // is, byte for byte: not rewritten, which would end its last line,
        // one another process has not finished appending.
        let unfinished = line("a_test") + &line("another_test") + "an_unfinished_line";
        std::fs::write(evidence.join(BEYOND), &unfinished).expect("the list written");
        let same = held_in(
            Mode::Compare,
            &drawn,
            &reference,
            &Png,
            8,
            &keeping_in(&evidence, "a_third_test"),
        );
        assert_eq!(same.expect("the same"), Held::Same);
        assert_eq!(listed(), Some(unfinished));
        std::fs::write(
            evidence.join(BEYOND),
            line("a_test") + &line("another_test"),
        )
        .expect("the list written");
        let same = held_in(
            Mode::Compare,
            &drawn,
            &reference,
            &Png,
            8,
            &keeping_in(&evidence, "a_test"),
        );
        assert_eq!(same.expect("the same"), Held::Same);
        assert_eq!(listed(), Some(line("another_test")));
        let same = held_in(
            Mode::Compare,
            &drawn,
            &reference,
            &Png,
            8,
            &keeping_in(&evidence, "another_test"),
        );
        assert_eq!(same.expect("the same"), Held::Same);
        assert_eq!(listed(), None);
    }

    /// Verifies: REQ-TEST-911. Technique: scenario (the run's own mode).
    /// Oracle: specification -- a picture its reference holds is the same
    /// whether the run compares or blesses, and blessing leaves the
    /// reference as it is.
    #[test]
    fn a_picture_is_held_in_the_run_s_own_mode() {
        let directory = tempfile::tempdir().expect("a directory");
        let reference = directory.path().join("golden/row.png");
        let drawn = opaque_row(&[[10, 10, 10], [200, 200, 200]]);
        let blessed = held_in(Mode::Bless, &drawn, &reference, &Png, 0, &keeping_nowhere());
        assert_eq!(blessed.expect("written"), Held::Written(None));
        let written = std::fs::read(&reference).expect("the reference");
        let held = held_to(&drawn, &reference, &Png, 0, &keeping_nowhere());
        assert_eq!(held.expect("held"), Held::Same);
        assert_eq!(std::fs::read(&reference).expect("the reference"), written);
    }

    /// Verifies: REQ-TEST-911. Technique: boundary (a reference of no
    /// byte, the nothing a comparison passes for the picture it does not
    /// write). Oracle: specification -- comparing judges by the pixels
    /// alone, and an empty file is no picture.
    #[test]
    fn comparing_writes_no_picture_and_takes_an_empty_reference_for_none() {
        let directory = tempfile::tempdir().expect("a directory");
        let reference = directory.path().join("empty.png");
        std::fs::write(&reference, b"").expect("an empty reference");
        let drawn = opaque_row(&[[1, 1, 1]]);
        // Its format refuses every picture, and no comparison asks it to.
        let refused = held_in(
            Mode::Compare,
            &drawn,
            &reference,
            &Refusing,
            0,
            &keeping_nowhere(),
        )
        .expect_err("no picture");
        assert!(
            matches!(refused, Error::Undecodable { .. }),
            "{}",
            atomos_error::said(&refused)
        );
        let refused = held_in(
            Mode::Compare,
            &drawn,
            &reference,
            &Png,
            0,
            &keeping_nowhere(),
        )
        .expect_err("no picture");
        assert!(
            matches!(refused, Error::Undecodable { .. }),
            "{}",
            atomos_error::said(&refused)
        );
        let blessed = held_in(Mode::Bless, &drawn, &reference, &Png, 0, &keeping_nowhere());
        assert_eq!(blessed.expect("written"), Held::Written(None));
        let held = held_in(
            Mode::Compare,
            &drawn,
            &reference,
            &Refusing,
            0,
            &keeping_nowhere(),
        );
        assert!(
            matches!(held, Err(Error::Undecodable { .. })),
            "its format reads nothing"
        );
        let held = held_in(
            Mode::Compare,
            &drawn,
            &reference,
            &Png,
            0,
            &keeping_nowhere(),
        );
        assert_eq!(held.expect("held"), Held::Same);
    }

    proptest! {
        #![proptest_config(crate::properties::configuration())]
        /// Verifies: REQ-TEST-911, REQ-TEST-532. Technique: property. Oracle: invariant.
        ///
        /// Of any picture and any pixels of it changed beyond the tolerance,
        /// the comparison finds exactly the pixels changed -- their count,
        /// the rectangle that holds them, the first in reading order -- and
        /// the difference it keeps marks them red and no other; a picture
        /// with none changed is the same.
        #[test]
        fn a_comparison_finds_exactly_the_pixels_changed_and_marks_them_alone(
            (width, height) in (1_u32..=6, 1_u32..=6),
            drawn in proptest::collection::vec(any::<[u8; 4]>(), 36),
            changes in proptest::collection::vec((0_usize..36, 0_usize..4, 0_u8..=127), 0..=6),
            tolerance in 0_u8..=126,
        ) {
            let count = usize::try_from(width * height).expect("a count");
            let reference = Pixels { width, height, rgba: drawn[..count].concat() };
            let mut changed = reference.clone();
            let mut places = std::collections::BTreeSet::new();
            for (at, channel, step) in changes {
                // One change a pixel, which a second could take back.
                let at = at % count;
                if !places.insert(at) {
                    continue;
                }
                // A change by more than the tolerance, within a byte.
                let by = tolerance.saturating_add(1).max(step);
                let value = &mut changed.rgba[at * 4 + channel];
                *value = if *value > 127 { *value - by } else { *value + by };
            }
            let directory = tempfile::tempdir().expect("a directory");
            let file = directory.path().join("reference.png");
            let evidence = directory.path().join("atomos-pictures");
            std::fs::write(&file, atomos_png::picture::encoded(&reference).expect("encoded")).expect("written");
            let found = difference(&changed, &reference, tolerance).expect("one size");
            prop_assert_eq!(found.pixels, places.len());
            let held = held_in(Mode::Compare, &changed, &file, &Png, tolerance, &keeping_in(&evidence, "a_test"));
            let Some(&first) = places.first() else {
                prop_assert_eq!(held.expect("the same"), Held::Same);
                prop_assert!(found.region.is_none());
                return Ok(());
            };
            let across = usize::try_from(width).expect("a width");
            let column = |at: usize| u32::try_from(at % across).expect("a column");
            let row = |at: usize| u32::try_from(at / across).expect("a row");
            let region = found.region.expect("a region");
            prop_assert_eq!(region.first, (column(first), row(first)));
            prop_assert_eq!(region.left, places.iter().map(|&at| column(at)).min().expect("one"));
            prop_assert_eq!(region.right, places.iter().map(|&at| column(at)).max().expect("one"));
            prop_assert_eq!((region.top, region.bottom), (row(first), row(*places.last().expect("one"))));
            let Err(Error::Differs { pixels, kept: Kept::At(kept), .. }) = held else {
                panic!("{held:?}");
            };
            prop_assert_eq!(pixels, places.len());
            let marks = png_at(&kept.with_extension("").with_extension("difference.png"));
            for (at, mark) in marks.rgba.as_chunks::<4>().0.iter().enumerate() {
                prop_assert_eq!(*mark == [u8::MAX, 0, 0, u8::MAX], places.contains(&at), "{}", at);
            }
        }
    }

    /// Verifies: REQ-TEST-911. Technique: partition. Oracle: specification.
    ///
    /// The difference of two pictures of one size marks what differs red
    /// and the rest pale; of two sizes, or pixels the size does not hold,
    /// there is none.
    #[test]
    fn a_difference_marks_red_what_differs_and_pale_the_rest() {
        let drawn = opaque_row(&[[0, 0, 0], [200, 200, 200]]);
        let reference = opaque_row(&[[0, 0, 0], [0, 0, 0]]);
        let marks = marked(&drawn, &reference, 8).expect("one size");
        assert_eq!(marks.rgba, [192, 192, 192, 255, 255, 0, 0, 255]);
        let wider = opaque_row(&[[0, 0, 0]; 3]);
        assert_eq!(difference(&drawn, &wider, 0), None);
        assert_eq!(marked(&drawn, &wider, 0), None);
        let short = Pixels {
            rgba: vec![0; 4],
            ..drawn.clone()
        };
        assert_eq!(difference(&drawn, &short, 0), None);
    }

    /// Verifies: REQ-TEST-532. Roadmap M0.254, as the coordinator widened
    /// it on 2026-12-24. Technique: partition.
    #[test]
    fn two_tests_against_one_reference_keep_each_its_own() {
        // A window target's tests share a process: each keeps under its
        // name, so neither overwrites the other's pictures.
        let reference = Path::new("/w/crates/atomos-alpha/tests/golden/label.png");
        let current = Some(Path::new("/w/crates/atomos-alpha"));
        let one = kept_place(Path::new("/run/p"), 7, "a_label", reference, current);
        let other = kept_place(Path::new("/run/p"), 7, "a_label_again", reference, current);
        assert_eq!(
            one,
            PathBuf::from("/run/p/7/a_label/atomos-alpha/tests/golden/label.png")
        );
        assert_ne!(one, other);
    }

    /// A comparison kept at `place`, as [`super::kept`] keeps one: its
    /// picture drawn, `bytes` long.
    fn kept_of(place: &Path, bytes: usize) -> Kept {
        let drawn = place.with_extension("drawn.png");
        std::fs::create_dir_all(drawn.parent().expect("a parent")).expect("its directory");
        std::fs::write(&drawn, vec![0; bytes]).expect("written");
        Kept::At(drawn)
    }

    /// Verifies: REQ-TEST-532. Roadmap M0.254, as the coordinator widened
    /// it on 2026-12-24. Technique: boundary.
    #[test]
    fn a_run_keeps_its_first_comparisons_and_counts_and_says_the_rest() {
        let run = crate::shallow::directory("pictures").expect("a directory");
        let evidence = run.path().join("atomos-pictures");
        let bound = Bound {
            comparisons: 2,
            bytes: 1 << 20,
        };
        let place = |test: &str| evidence.join("7").join(test).join("label.png");
        for test in ["first", "second"] {
            let kept = within(bound, &evidence, &place(test), || kept_of(&place(test), 10));
            assert!(matches!(kept, Kept::At(_)), "{kept:?}");
        }
        for (test, beyond) in [("third", 1), ("fourth", 2)] {
            let kept = within(bound, &evidence, &place(test), || kept_of(&place(test), 10));
            // Matched whole, so that no arm of the test is one it never runs.
            assert!(
                matches!(
                    &kept,
                    Kept::Beyond { kept: 2, bytes: 20, beyond: counted, list }
                        if *counted == beyond && *list == evidence.join(BEYOND)
                ),
                "{kept:?}"
            );
            let said = atomos_error::said(&kept);
            assert!(
                said.contains("a run keeps those of its first 40 failed comparisons")
                    && said.contains(&format!("{beyond} comparison(s) beyond that so far")),
                "{said}"
            );
        }
        assert_eq!(
            std::fs::read_to_string(evidence.join(BEYOND)).expect("the list"),
            "7/third/label.png\n7/fourth/label.png\n"
        );
        assert!(!place("third").with_extension("drawn.png").exists());
        assert_eq!(held(&evidence), (2, 20));
    }

    /// Verifies: REQ-TEST-532. Roadmap M0.254, as the coordinator widened
    /// it on 2026-12-24. Technique: boundary.
    #[test]
    fn a_run_s_bytes_bound_keeps_the_comparison_that_reaches_it_whole() {
        let run = crate::shallow::directory("pictures").expect("a directory");
        let evidence = run.path().join("atomos-pictures");
        let bound = Bound {
            comparisons: 100,
            bytes: 16,
        };
        let place = |test: &str| evidence.join("7").join(test).join("label.png");
        // 10 bytes held, under 16: kept whole, to 20; then none.
        for (test, is_kept) in [("first", true), ("second", true), ("third", false)] {
            let kept = within(bound, &evidence, &place(test), || kept_of(&place(test), 10));
            assert_eq!(matches!(kept, Kept::At(_)), is_kept, "{test}: {kept:?}");
        }
        assert_eq!(held(&evidence), (2, 20));
        // Where nothing is held -- no directory at all -- nothing counts.
        assert_eq!(held(&run.path().join("none")), (0, 0));
    }

    /// Verifies: REQ-TEST-532. Roadmap M0.254, as the coordinator widened
    /// it on 2026-12-24: a comparison is kept by the name its harness gives
    /// its test, else by its thread's, as libtest names a test's thread, its
    /// `/` made a `_` so that it stays one directory; by none, `unnamed`,
    /// where the thread has no name or is the process's `main`. Technique:
    /// partition. Oracle: the names the threads were given.
    #[test]
    fn a_comparison_is_kept_by_its_harness_s_name_or_its_thread_s() {
        let named = |name: Option<&str>| {
            let builder = std::thread::Builder::new();
            let builder = match name {
                Some(name) => builder.name(name.to_owned()),
                None => builder,
            };
            builder
                .spawn(|| Keeping::in_the_run(None).test)
                .expect("a thread")
                .join()
                .expect("its name")
        };
        assert_eq!(named(Some("window::a_label")), "window::a_label");
        assert_eq!(named(Some("a/b")), "a_b");
        assert_eq!(named(Some("main")), "unnamed");
        assert_eq!(named(None), "unnamed");
        assert_eq!(
            test_name(Some("harness/test"), Some("main")),
            "harness_test"
        );
        assert_eq!(
            Keeping::in_the_run(Some("a_label")).evidence,
            super::evidence()
        );
    }

    /// Verifies: REQ-TEST-532. Roadmap M0.254, as the coordinator widened
    /// it on 2026-12-24: a comparison beyond the bound whose line cannot be
    /// written is said so, never kept nor counted as if it were; and a
    /// comparison's pictures that cannot be written are said so. Technique:
    /// error guessing -- the run's directory a file. Oracle: the error the
    /// kernel gives.
    #[test]
    fn a_comparison_whose_pictures_cannot_be_kept_or_counted_says_so() {
        let run = crate::shallow::directory("pictures").expect("a directory");
        let file = run.path().join("a-file");
        std::fs::write(&file, b"").expect("written");
        let evidence = file.join("atomos-pictures");
        let none = Bound {
            comparisons: 0,
            bytes: 0,
        };
        let place = evidence.join("7").join("first").join("label.png");
        // Beyond the bound what keeps is never asked: were it, the kept
        // would be its `Unasked`.
        let kept = within(none, &evidence, &place, || Kept::Unasked);
        assert!(
            matches!(
                &kept,
                Kept::Not(Unwritten::Counted(error))
                    if error.kind() == std::io::ErrorKind::NotADirectory
            ),
            "{kept:?}"
        );
        assert!(
            atomos_error::said(&kept)
                .contains("it is beyond the run's bound, and could not be counted in its list"),
            "{}",
            atomos_error::said(&kept)
        );
        let picture = opaque_row(&[[1, 1, 1]]);
        let unmade = super::kept(&picture, &picture, None, &place);
        assert!(
            matches!(&unmade, Kept::Not(Unwritten::Directory(_))),
            "{unmade:?}"
        );
        // A directory where the picture's file would be.
        let taken = run.path().join("taken/label.png");
        std::fs::create_dir_all(taken.with_extension("drawn.png")).expect("a directory");
        let unwritten = super::kept(&picture, &picture, None, &taken);
        assert!(
            matches!(&unwritten, Kept::Not(Unwritten::File(_))),
            "{unwritten:?}"
        );
        let nothing = Pixels {
            width: 0,
            height: 0,
            rgba: Vec::new(),
        };
        let unencoded = super::kept(&nothing, &picture, None, &run.path().join("none/label.png"));
        assert!(
            matches!(&unencoded, Kept::Not(Unwritten::Png(_))),
            "{unencoded:?}"
        );
        assert!(
            atomos_error::said(&unencoded)
                .starts_with("the pictures could not be kept: it could not be written as a PNG"),
            "{}",
            atomos_error::said(&unencoded)
        );
    }

    /// Verifies: REQ-TEST-532. Technique: partition. Oracle: specification.
    #[test]
    fn a_reference_is_kept_by_its_path_from_its_package_s_parent() {
        assert_eq!(
            kept_name(
                Path::new("/w/crates/atomos-alpha/tests/golden/dark/document.png"),
                Some(Path::new("/w/crates/atomos-alpha")),
            ),
            PathBuf::from("atomos-alpha/tests/golden/dark/document.png")
        );
    }

    /// Verifies: REQ-TEST-532. Technique: partition. Oracle: specification.
    #[test]
    fn a_reference_elsewhere_is_kept_by_its_names_alone() {
        assert_eq!(
            kept_name(
                Path::new("/elsewhere/../golden/label.png"),
                Some(Path::new("/w/crates/atomos-alpha")),
            ),
            PathBuf::from("elsewhere/golden/label.png")
        );
        assert_eq!(
            kept_name(Path::new("tests/golden/label.png"), None),
            PathBuf::from("tests/golden/label.png")
        );
    }

    /// Verifies: REQ-TEST-532. Technique: scenario. Oracle: specification.
    #[test]
    fn a_region_says_where_the_pictures_differ_and_how_its_first_pixel_does() {
        let region = Region {
            left: 3,
            top: 7,
            right: 410,
            bottom: 599,
            first: (12, 7),
            drawn: [0xff, 0xff, 0xff, 0xff],
            reference: [0x1c, 0x71, 0xd8, 0xff],
        };
        assert_eq!(
            region.to_string(),
            "columns 3 to 410 and rows 7 to 599, the first at (12, 7) drawn #ffffffff where the \
             reference has #1c71d8ff"
        );
    }
}
