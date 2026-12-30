// SPDX-License-Identifier: Apache-2.0

//! The scenes the tests draw, frozen as `vello_cpu` 0.5.0 drew them through
//! the processor's rasteriser before it was removed (decision 0423): the
//! oracle of the drawers that follow it, the graphics card's and the print
//! processor's.
//!
//! Every scene whose pixels or departures a test asserts is drawn through
//! [`tile_of`] or [`pixels_of`], which name it by the test's file and the
//! test -- the name libtest gives the test's thread -- and its count among
//! the test's scenes, and read its two goldens under
//! `tests/golden/frozen/<file>/<test>.<count>.txt` and `.pam.gz`, blessed
//! by `ATOMOS_BLESS=1` while the rasteriser drew them: its record -- the
//! drawer, the request, the departures and the list, as their `Debug` says
//! them -- and its pixels, premultiplied RGBA in a portable arbitrary map
//! compressed by gzip. Since, the pixels, the request and the departures
//! are compared alone; the list's text may be blessed where the list's
//! types changed, never its count of items ([`blessable`]). What the
//! funnel answers is what the goldens say, read back from them, never a
//! drawing.
//!
//! The types of a request and its tile are those the rasteriser had, field
//! for field and variant for variant, so that their `Debug` is what it
//! wrote. Each scene's record is held to the list and the request a test
//! draws now, so that a scene changed since it was frozen fails; its
//! departures and pixels are read as they were frozen. The bless of a
//! list's text goes when the records become a text form of the list's own
//! that the encoder reads too (01-tileprogram).

use std::cell::Cell;
use std::fmt::Write as _;
use std::panic::Location;
use std::path::{Path, PathBuf};

use atomos_archive_decoder::{Bounds, Decoder, Gzip, PRESET_MEMORY};
use atomos_geometry::Affine;
use atomos_paint::list::{DisplayList, Provenance};

/// The first line of every record: what drew its scene.
pub(crate) const DRAWER: &str = "drawn by vello_cpu 0.5.0 through atomos-paint's rasteriser \
                                 (removed by 01-geometryadopt; decision 0423)";

/// The most bytes a picture decompresses to: a map of 4,096 pixels each
/// way, four bytes a pixel, and its header; a frozen scene is far smaller.
const EXPANDED: u64 = 4 * 4096 * 4096 + 256;

/// The side of a block of the rasteriser's grid, in device pixels: its
/// `BLOCK`, under which the scenes were drawn.
pub(crate) const BLOCK: u32 = 256;

/// The most patterns and soft masks the rasteriser drew within one
/// another: its `PATTERN_DEPTH`, under which the scenes were drawn.
pub(crate) const PATTERN_DEPTH: usize = 8;

/// A rectangle of device pixels: its top left pixel and its size. A
/// record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Region {
    /// The column of its left pixels.
    pub(crate) x: i32,
    /// The row of its top pixels.
    pub(crate) y: i32,
    /// Its width.
    pub(crate) width: u32,
    /// Its height.
    pub(crate) height: u32,
}

/// Which of `vello_cpu`'s pipelines composited: eight-bit integers, or
/// 32-bit floats for colour accuracy; both wrote eight-bit premultiplied
/// RGBA.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub(crate) enum Precision {
    /// Eight-bit integers.
    #[default]
    Eight,
    /// 32-bit floats.
    Float,
}

/// What a request draws: the list's space into the device's, the region
/// of the device, the colour under everything, and the pipeline. A
/// record.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Request {
    /// The list's space into device pixels.
    pub(crate) transform: Affine,
    /// The region drawn.
    pub(crate) region: Region,
    /// The colour every pixel starts as: red, green, blue and alpha
    /// straight, each from nought to one.
    pub(crate) background: [f32; 4],
    /// The pipeline that composites.
    pub(crate) precision: Precision,
}

/// A form of the imaging model the rasteriser drew only approximately.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Approximation {
    /// A non-isolated group whose items blend other than normally,
    /// composited with transparency, drawn as an isolated one.
    NonIsolatedGroup,
    /// A knockout group that is not isolated, drawn as an isolated one.
    NonIsolatedKnockout,
    /// A pattern within patterns deeper than [`PATTERN_DEPTH`], a soft
    /// mask within soft masks as deep, or a clip or group within more
    /// than `atomos_paint::list::NESTING` clips and groups, left out.
    TooDeep,
    /// An image whose source's pixels are not as many as its raster's size
    /// and layout make, left out.
    UnusableImage,
    /// A pattern whose cell's bounds are larger than its steps, each cell
    /// drawn within its step: what reaches into the next is cut.
    OverlappingCells,
    /// A group whose blending space is other than sRGB, blended in sRGB.
    BlendingSpace,
}

impl Approximation {
    /// Every approximation.
    const ALL: [Self; 6] = [
        Self::NonIsolatedGroup,
        Self::NonIsolatedKnockout,
        Self::TooDeep,
        Self::UnusableImage,
        Self::OverlappingCells,
        Self::BlendingSpace,
    ];

    /// The approximation whose `Debug` is `name`.
    fn named(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|approximation| format!("{approximation:?}") == name)
    }
}

/// An item drawn only approximately, and how. A record.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Departure {
    /// The item.
    pub(crate) provenance: Provenance,
    /// How it was drawn.
    pub(crate) approximation: Approximation,
}

/// A region drawn: its pixels, premultiplied RGBA of eight bits, rows of
/// four times its width bytes, and what was drawn approximately. A
/// record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Tile {
    /// The region.
    pub(crate) region: Region,
    /// Its pixels.
    pub(crate) pixels: Vec<u8>,
    /// Every item drawn approximately, once each.
    pub(crate) departures: Vec<Departure>,
}

/// A request for the region of `width` by `height` device pixels whose
/// top left pixel is `(x, y)`, of a list in device pixels, over white, by
/// the eight-bit pipeline.
pub(crate) fn on_white(x: i32, y: i32, width: u32, height: u32) -> Request {
    Request {
        transform: Affine::IDENTITY,
        region: Region {
            x,
            y,
            width,
            height,
        },
        background: [1.0, 1.0, 1.0, 1.0],
        precision: Precision::Eight,
    }
}

/// The tile of `request`'s region of `list`, as its frozen record says:
/// the scene's record held to the list and the request, and its pixels
/// read back.
///
/// # Panics
///
/// Where the record does not hold or a golden cannot be read, where the
/// scene has no record, or where the test runs on no thread of libtest's
/// naming.
#[track_caller]
pub(crate) fn tile_of(list: &DisplayList, request: &Request) -> Tile {
    let scene = Scene::next(Location::caller());
    let text = scene.text();
    let departures = recorded(&text, &scene.record).departures;
    let made = record(request, &departures, list);
    // No drawer is left to draw a scene again, so a request or items other
    // than those frozen are never blessed: their pixels would be another
    // scene's.
    if let Err(why) = blessable(&text, &made) {
        panic!(
            "{}: the scene is no longer the one frozen -- {why} -- and no drawer is left to \
             draw it again, so it is never blessed (decision 0423)",
            scene.record.display()
        );
    }
    // The list's text alone may differ, where its types changed: compared,
    // and blessed by `ATOMOS_BLESS=1` as the record's `list:` part, what
    // changed said in the test's log; the pixels are never written.
    atomos_testkit::golden::held(&scene.record, made);
    scene.frozen(request.region)
}

/// Whether the record `made` may stand for the frozen record `frozen` in a
/// bless ([`tile_of`]): its drawer, request and departures the same, and
/// as many items at the top of its list -- its list's text alone other
/// than the frozen one, as the list's types say it now. Until the records
/// are a text form of the list's own that the encoder reads too
/// (01-tileprogram, the coordinator's decision of 2026-12-30 02:50), this
/// is how a change of those types reaches them; it goes when that form
/// lands.
///
/// # Errors
///
/// What differs other than the list's text: the head or the count of
/// items; or a record of no `list:` part.
pub(crate) fn blessable(frozen: &str, made: &str) -> Result<(), String> {
    fn parts(record: &str) -> Result<(&str, &str), String> {
        record
            .split_once("\nlist: ")
            .ok_or_else(|| "a record of no list".to_owned())
    }
    let (frozen_head, frozen_list) = parts(frozen)?;
    let (made_head, made_list) = parts(made)?;
    if frozen_head != made_head {
        return Err("its drawer, its request or its departures changed".to_owned());
    }
    let items = |list: &str| list.lines().filter(|line| *line == ITEM).count();
    let (before, now) = (items(frozen_list), items(made_list));
    if before == now {
        Ok(())
    } else {
        Err(format!(
            "its list holds {now} items at its top, where {before} were frozen"
        ))
    }
}

/// The line an item at the top of a list opens in its record: its
/// `Debug`, two levels in.
const ITEM: &str = "        Item {";

/// The pixels of `request`'s region of `list`, as its frozen record says
/// ([`tile_of`]).
///
/// # Panics
///
/// As [`tile_of`].
#[track_caller]
pub(crate) fn pixels_of(list: &DisplayList, request: &Request) -> Vec<u8> {
    tile_of(list, request).pixels
}

/// The directory of the frozen scenes.
pub(crate) fn directory() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/frozen")
}

thread_local! {
    /// How many scenes the test on this thread has drawn.
    static DRAWN: Cell<usize> = const { Cell::new(0) };
}

/// A scene's two goldens.
#[derive(Debug)]
struct Scene {
    /// Its record: the drawer, the request, the departures and the list.
    record: PathBuf,
    /// Its pixels.
    picture: PathBuf,
}

impl Scene {
    /// The next scene of the test running on this thread, drawn from
    /// `caller`'s file.
    fn next(caller: &Location<'_>) -> Self {
        let target = Path::new(caller.file())
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or_else(|| panic!("{} names no test target", caller.file()));
        let thread = std::thread::current();
        let test = match thread.name() {
            Some(name) if name != "main" => name.replace("::", "."),
            _ => panic!(
                "a frozen scene is named by its test's thread, and this one has no test's \
                 name: run the test under libtest, which names each test's thread"
            ),
        };
        let count = DRAWN.with(|drawn| {
            drawn.set(drawn.get() + 1);
            drawn.get()
        });
        let stem = directory().join(target).join(format!("{test}.{count:04}"));
        let named = |extension: &str| {
            let mut path = stem.clone().into_os_string();
            path.push(extension);
            PathBuf::from(path)
        };
        Self {
            record: named(".txt"),
            picture: named(".pam.gz"),
        }
    }

    /// Its record's text.
    fn text(&self) -> String {
        std::fs::read_to_string(&self.record).unwrap_or_else(|error| {
            panic!(
                "{} could not be read ({}): a scene the rasteriser never drew has no \
                 frozen record, and no drawer is left to make one",
                self.record.display(),
                atomos_error::said(&error)
            )
        })
    }

    /// What its record says.
    fn recorded(&self) -> Recorded {
        recorded(&self.text(), &self.record)
    }

    /// Its tile of `region`, as its goldens say.
    fn frozen(&self, region: Region) -> Tile {
        let recorded = self.recorded();
        let bytes = std::fs::read(&self.picture).unwrap_or_else(|error| {
            panic!(
                "{} could not be read: {}",
                self.picture.display(),
                atomos_error::said(&error)
            )
        });
        let map = read_picture(&bytes, &self.picture);
        let sizes = [
            (map.width, map.height),
            (recorded.width, recorded.height),
            (region.width, region.height),
        ];
        assert!(
            sizes.iter().all(|&size| size == sizes[0]),
            "{}: the picture, the record and the request are of the sizes {sizes:?}",
            self.picture.display()
        );
        Tile {
            region,
            pixels: map.samples,
            departures: recorded.departures,
        }
    }
}

/// A scene's record: [`DRAWER`], then `request:` and the request,
/// `departures:` and each departure on a line of its own -- `- `, the
/// approximation, `: source `, the item's source, `, bytes `, its range,
/// `, tag ` and its tag --, then `list:` and the list.
fn record(request: &Request, departures: &[Departure], list: &DisplayList) -> String {
    let mut record = format!("{DRAWER}\nrequest: {request:#?}\ndepartures:\n");
    for departure in departures {
        let provenance = &departure.provenance;
        let _ = writeln!(
            record,
            "- {:?}: source {}, bytes {}..{}, tag {}",
            departure.approximation,
            provenance.source,
            provenance.bytes.start,
            provenance.bytes.end,
            provenance.tag
        );
    }
    let _ = writeln!(record, "list: {list:#?}");
    record
}

/// What a scene's record says of it.
#[derive(Debug)]
pub(crate) struct Recorded {
    /// Its first line: what drew it.
    pub(crate) drawer: String,
    /// The width of its request's region.
    pub(crate) width: u32,
    /// The height of its request's region.
    pub(crate) height: u32,
    /// What was drawn approximately.
    pub(crate) departures: Vec<Departure>,
}

/// What the record `text`, read from `path`, says ([`record`]'s form).
///
/// # Panics
///
/// Where it is not in that form, naming `path`.
pub(crate) fn recorded(text: &str, path: &Path) -> Recorded {
    let malformed = |what: &str| -> ! { panic!("{}: {what}", path.display()) };
    let (drawer, rest) = text
        .split_once('\n')
        .unwrap_or_else(|| malformed("no line"));
    let (request, rest) = rest
        .split_once("\ndepartures:\n")
        .unwrap_or_else(|| malformed("no departures: line"));
    let (departures, _) = rest
        .split_once("list: ")
        .unwrap_or_else(|| malformed("no list: line"));
    let region = request.split_once("region: Region {").map_or_else(
        || malformed("no region in its request"),
        |(_, region)| region,
    );
    let size = |key: &str| {
        region
            .lines()
            .find_map(|line| line.trim().strip_prefix(key))
            .and_then(|value| value.trim_end_matches(',').parse::<u32>().ok())
            .unwrap_or_else(|| malformed(&format!("no {key}in its region")))
    };
    let departures = departures
        .lines()
        .map(|line| {
            departure(line).unwrap_or_else(|| malformed(&format!("a departure of no form: {line}")))
        })
        .collect();
    Recorded {
        drawer: drawer.to_owned(),
        width: size("width: "),
        height: size("height: "),
        departures,
    }
}

/// The departure a line of a record says, if it is in [`record`]'s form.
fn departure(line: &str) -> Option<Departure> {
    let (name, item) = line.strip_prefix("- ")?.split_once(": source ")?;
    let (source, rest) = item.split_once(", bytes ")?;
    let (bytes, tag) = rest.split_once(", tag ")?;
    let (start, end) = bytes.split_once("..")?;
    Some(Departure {
        provenance: Provenance {
            source: source.parse().ok()?,
            bytes: start.parse().ok()?..end.parse().ok()?,
            tag: tag.parse().ok()?,
        },
        approximation: Approximation::named(name)?,
    })
}

/// A portable arbitrary map of four samples of eight bits a pixel.
#[derive(Debug)]
pub(crate) struct Map {
    /// Its width.
    pub(crate) width: u32,
    /// Its height.
    pub(crate) height: u32,
    /// Its samples, row by row.
    pub(crate) samples: Vec<u8>,
}

/// The map the gzip `compressed` holds, read from `path` ([`read_map`]).
///
/// # Panics
///
/// Where it is no gzip, decompresses to more than [`EXPANDED`] bytes or
/// holds no such map, naming `path`.
pub(crate) fn read_picture(compressed: &[u8], path: &Path) -> Map {
    read_map(&inflated(compressed, path), path)
}

/// What the gzip `compressed`, read from `path`, decompresses to, within
/// [`EXPANDED`] bytes.
///
/// # Panics
///
/// Where it is no gzip or decompresses to more, naming `path`.
fn inflated(compressed: &[u8], path: &Path) -> Vec<u8> {
    use std::io::Read as _;

    let bounds = Bounds {
        expanded_bytes: EXPANDED,
        memory_bytes: PRESET_MEMORY,
    };
    let mut map = Vec::new();
    Decoder::new(Gzip, compressed, bounds)
        .read_to_end(&mut map)
        .unwrap_or_else(|error| {
            panic!(
                "{} could not be decompressed: {}",
                path.display(),
                atomos_error::said(&error)
            )
        });
    map
}

/// The map `bytes` hold, read from `path`: a header of `P7`, `WIDTH`,
/// `HEIGHT`, `DEPTH 4`, `MAXVAL 255` and `TUPLTYPE RGB_ALPHA`, comments
/// among them, ended by `ENDHDR`, and as many samples as it says.
///
/// # Panics
///
/// Where they are not such a map, naming `path`.
fn read_map(bytes: &[u8], path: &Path) -> Map {
    let malformed = |what: &str| -> ! { panic!("{}: {what}", path.display()) };
    let mut rest = bytes;
    let mut header = Vec::new();
    loop {
        let end = rest
            .iter()
            .position(|&byte| byte == b'\n')
            .unwrap_or_else(|| malformed("a header with no ENDHDR"));
        let line = std::str::from_utf8(&rest[..end]).unwrap_or_else(|_| malformed("no text"));
        rest = &rest[end + 1..];
        if line == "ENDHDR" {
            break;
        }
        if !line.starts_with('#') {
            header.push(line.to_owned());
        }
    }
    let value = |key: &str| {
        header
            .iter()
            .find_map(|line| line.strip_prefix(key)?.strip_prefix(' '))
            .unwrap_or_else(|| malformed(&format!("no {key}")))
    };
    let number = |key: &str| {
        value(key)
            .parse::<u32>()
            .unwrap_or_else(|_| malformed(&format!("a {key} of no number")))
    };
    if header.first().map(String::as_str) != Some("P7")
        || number("DEPTH") != 4
        || number("MAXVAL") != 255
        || value("TUPLTYPE") != "RGB_ALPHA"
    {
        malformed("not a map of RGB_ALPHA of eight bits");
    }
    let (width, height) = (number("WIDTH"), number("HEIGHT"));
    if u64::try_from(rest.len()).ok() != Some(u64::from(width) * u64::from(height) * 4) {
        malformed(&format!(
            "{} bytes of samples for {width} by {height} pixels",
            rest.len()
        ));
    }
    Map {
        width,
        height,
        samples: rest.to_vec(),
    }
}
