// SPDX-License-Identifier: Apache-2.0

//! The strings frozen under one name laid out by Pango, and written as its golden.
//!
//! **The golden's form**, one record a line, its kind its first letter;
//! every length and position in Pango's units (1/1024 of a logical pixel,
//! `PANGO_SCALE`), every index a byte's in the string:
//!
//! - `F <face> <description>`: a face the runs name by number, as Pango
//!   describes the font it loaded (family, style, size).
//! - `N <face> <glyph>:<width> ...`: each glyph's width in that face where
//!   no glyph says another: the width it has most often in the file, the
//!   least of equals.
//! - `M <face> <character>:<glyph> ...`: each character's glyph in that
//!   face where no glyph says another, the character by its code point in
//!   hex: the glyph it is shaped to most often, one glyph a character, the
//!   least of equals.
//! - `S <text>`: a string, escaped (`\\`, `\n`, `\t`, `\r`, any other
//!   control or format character as `\u{<hex>}`, a blank at either end as
//!   `\u{20}`). **The string is laid out raw**, as its catalogue or its
//!   test writes it, with `pango_layout_set_text`: a mnemonic's `_`
//!   (`use-underline`), a tag and an entity of markup (`use-markup`) are
//!   laid out as the glyphs they are written in, not as a label that sets
//!   those properties shows them -- `Automatic _Date &amp; Time` is
//!   frozen with its `_` and its `&amp;`, where GTK draws "Automatic Date
//!   & Time". The goldens hold a layout to Pango's for the identical input;
//!   the form a label shows, traced from each widget's properties, is
//!   uiparagraph2's to compare.
//! - `L <start> <length> <x> <y> <width> <height> <baseline>`: a line of
//!   the string laid out unwrapped: its first byte and length, its logical
//!   rectangle and its baseline, from the layout's top left.
//! - `R <start> <length> <face> <level> <x> [c<cluster>,...] <glyphs>`: a
//!   run of that line, its bidi level and the logical x it starts at, and
//!   its glyphs in visual order, written one after another with nothing
//!   between: each `.` or `#<id>`, then `:<width>` where its width is not
//!   its `N`, then `@<dx>,<dy>` where its offsets are not 0. A `.` is the
//!   `M` glyph of its character; it is written only in a run of one glyph a
//!   character in the run's direction, the run's characters reversed where
//!   its level is odd. The clusters -- each glyph's first byte, from the
//!   run's start -- are written for any other run, whose glyphs are all
//!   `#<id>`.
//! - `P <width> <start>:<width>[-] ...`: the string wrapped at a width in
//!   logical pixels (`GtkLabel`'s `PANGO_WRAP_WORD`), where it takes more
//!   than one line: each line's first byte and logical width, `-` where
//!   Pango shaped a hyphen onto its end.
//! - `U <text>`: a string not frozen, as a glyph of it is in no face the
//!   image carries (`PANGO_GLYPH_UNKNOWN_FLAG`): the design's §5.3 freezes
//!   only the scripts the image's faces cover.
//! - `B <text>` and `b <index> ...`: a string's line break opportunities,
//!   as Pango's line breaking finds them (for Thai, libthai's dictionary):
//!   the first byte of each line when every opportunity is taken, which a
//!   width of one unit makes `PANGO_WRAP_WORD` do.
//!
//! **A glyph's position** follows from its records: x is its run's x plus
//! the widths of the glyphs before it in the run plus its `dx`; y is its
//! line's baseline plus its `dy`. Pango lays out in logical pixels, the
//! same at every scale: GTK 4.18 gives the context no scale
//! (`gtk_widget_update_pango_context`, gtkwidget.c:6589-6660: grayscale,
//! slight hinting, unhinted metrics, unrounded positions). On a screen of
//! scale `s`, GSK's GPU renderers -- the ones a desktop session draws
//! with; its Cairo renderer, which the reference pictures use, places
//! glyphs by Cairo's rules -- place each glyph at `floorf(v * a + 0.5) / a`
//! of its logical `v` with the text node's offset added -- `a` = 4s across
//! and s down, a quarter of a device pixel across and a whole one down, as
//! the hinting is slight (gsk/gpu/gskgpunodeprocessor.c:3127-3157, in
//! `float`) -- so 1x, 1.25x and 2x each follow from the one layout. The
//! golden's first lines name the Pango it was laid out by: another release
//! of Pango is blessed again knowingly, even where no position moves.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;

use gtk::pango;
use gtk::pango::prelude::FontExt as _;

/// Pango's mark on a glyph no face has (`PANGO_GLYPH_UNKNOWN_FLAG`).
const UNKNOWN: u32 = 0x1000_0000;

/// Pango's mark on an item a hyphen is shaped onto
/// (`PANGO_ANALYSIS_FLAG_NEED_HYPHEN`, pango-item.h:60).
const NEEDS_HYPHEN: u8 = 1 << 2;

/// A glyph of a run.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Glyph {
    /// Its index in its face, with Pango's marks.
    id: u32,
    /// Its advance.
    width: i32,
    /// Its offsets from where the advances put it.
    offset: (i32, i32),
}

/// A run of a line: glyphs of one face, script and direction.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Run {
    /// Its first byte and its length in the string.
    span: (i32, i32),
    /// Its face, by number.
    face: usize,
    /// Its bidi level.
    level: u8,
    /// The logical x it starts at.
    x: i32,
    /// Its glyphs, in visual order.
    glyphs: Vec<Glyph>,
    /// Each glyph's first byte, from the run's start.
    clusters: Vec<i32>,
}

/// A line of a layout.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Line {
    /// Its first byte and its length.
    span: (i32, i32),
    /// Its logical rectangle: x, y, width, height.
    logical: [i32; 4],
    /// Its baseline, from the layout's top.
    baseline: i32,
    /// Its runs.
    runs: Vec<Run>,
}

/// The lines of a wrapped string: each one's first byte, logical width,
/// and whether a hyphen ends it.
type Wrapped = Vec<(i32, i32, bool)>;

/// A string laid out, and how it wraps.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Laid {
    /// The string.
    text: String,
    /// Its lines unwrapped.
    lines: Vec<Line>,
    /// For each width it takes more than one line at: each line's first
    /// byte, logical width, and whether a hyphen ends it.
    wrapped: Vec<(i32, Wrapped)>,
    /// Its break opportunities, where they are asked for.
    breaks: Option<Vec<i32>>,
}

/// The faces a file's runs name, by number in the order they are met.
#[derive(Debug, Default)]
struct Faces {
    /// Each face's description.
    named: Vec<String>,
    /// Each description's number.
    numbers: HashMap<String, usize>,
}

impl Faces {
    /// `font`'s number.
    fn number(&mut self, font: &pango::Font) -> usize {
        let description = font.describe().to_string();
        if let Some(&number) = self.numbers.get(&description) {
            return number;
        }
        self.named.push(description.clone());
        self.numbers.insert(description, self.named.len() - 1);
        self.named.len() - 1
    }
}

/// `layout`'s lines, as it is laid out now.
fn lines(layout: &pango::Layout, faces: &mut Faces) -> Vec<Line> {
    let mut iter = layout.iter();
    let mut lines = Vec::new();
    loop {
        let line = iter
            .line_readonly()
            .unwrap_or_else(|| panic!("a layout without its line"));
        let (_, logical) = iter.line_extents();
        let mut read = Line {
            span: (line.start_index(), line.length()),
            logical: [logical.x(), logical.y(), logical.width(), logical.height()],
            baseline: iter.baseline(),
            runs: Vec::new(),
        };
        // A line's runs, then the empty run that ends it.
        while let Some(run) = iter.run_readonly() {
            let (_, extents) = iter.run_extents();
            read.runs.push(run_of(&run, extents.x(), faces));
            iter.next_run();
        }
        lines.push(read);
        if !iter.next_line() {
            return lines;
        }
    }
}

/// A run, read.
fn run_of(run: &pango::GlyphItem, x: i32, faces: &mut Faces) -> Run {
    let item = run.item();
    let analysis = item.analysis();
    let glyphs = run.glyph_string();
    Run {
        span: (item.offset(), item.length()),
        face: faces.number(&analysis.font()),
        level: analysis.level(),
        x,
        glyphs: glyphs
            .glyph_info()
            .iter()
            .map(|glyph| Glyph {
                id: glyph.glyph(),
                width: glyph.geometry().width(),
                offset: (glyph.geometry().x_offset(), glyph.geometry().y_offset()),
            })
            .collect(),
        clusters: glyphs.log_clusters().to_vec(),
    }
}

/// Each line's first byte, logical width and whether a hyphen ends it, of
/// `layout` as it is wrapped now.
fn wrapped(layout: &pango::Layout) -> Wrapped {
    let mut iter = layout.iter();
    let mut lines = Vec::new();
    loop {
        let line = iter
            .line_readonly()
            .unwrap_or_else(|| panic!("a layout without its line"));
        let (_, logical) = iter.line_extents();
        // The line's logical end: its run of the greatest offset, which on
        // a line right to left is not the last in visual order.
        let hyphen = line
            .runs()
            .iter()
            .max_by_key(|run| run.item().offset())
            .is_some_and(|run| run.item().analysis().flags() & NEEDS_HYPHEN != 0);
        lines.push((line.start_index(), logical.width(), hyphen));
        if !iter.next_line() {
            return lines;
        }
    }
}

/// `text` laid out in `layout`: unwrapped, wrapped at each of `widths` in
/// logical pixels, and its break opportunities where `breaks` asks.
fn laid(
    layout: &pango::Layout,
    text: &str,
    widths: &BTreeSet<i32>,
    breaks: bool,
    faces: &mut Faces,
) -> Laid {
    layout.set_wrap(pango::WrapMode::Word);
    layout.set_width(-1);
    layout.set_text(text);
    let lines = lines(layout, faces);
    let mut wraps = Vec::new();
    for &width in widths {
        layout.set_width(width * pango::SCALE);
        if layout.line_count() > 1 {
            wraps.push((width, wrapped(layout)));
        }
    }
    let breaks = breaks.then(|| {
        layout.set_width(1);
        wrapped(layout)
            .into_iter()
            .map(|(start, _, _)| start)
            .collect()
    });
    layout.set_width(-1);
    Laid {
        text: text.to_owned(),
        lines,
        wrapped: wraps,
        breaks,
    }
}

/// Whether a glyph of `laid` is in no face.
fn unknown(laid: &Laid) -> bool {
    laid.lines
        .iter()
        .flat_map(|line| &line.runs)
        .flat_map(|run| &run.glyphs)
        .any(|glyph| glyph.id & UNKNOWN != 0)
}

/// `text` escaped for a record: `\\`, `\n`, `\t`, `\r`, any other control
/// or format character as `\u{<hex>}`, and a blank at either end as
/// `\u{20}`, so that a line's end is the string's.
pub(crate) fn escaped(text: &str) -> String {
    let mut written = String::new();
    let last = text.chars().count().saturating_sub(1);
    for (at, character) in text.chars().enumerate() {
        match character {
            '\\' => written.push_str("\\\\"),
            '\n' => written.push_str("\\n"),
            '\t' => written.push_str("\\t"),
            '\r' => written.push_str("\\r"),
            ' ' if at == 0 || at == last => written.push_str("\\u{20}"),
            _ if character.is_control() || is_format(character) => {
                let _ = write!(written, "\\u{{{:x}}}", u32::from(character));
            }
            _ => written.push(character),
        }
    }
    written
}

/// `written` read back as [`escaped`] wrote it: the string itself.
///
/// # Panics
///
/// On an escape [`escaped`] does not write.
pub(crate) fn unescaped(written: &str) -> String {
    let mut text = String::new();
    let mut rest = written;
    while let Some((before, escape)) = rest.split_once('\\') {
        text.push_str(before);
        let mut characters = escape.chars();
        rest = match characters.next() {
            Some('\\') => {
                text.push('\\');
                characters.as_str()
            }
            Some('n') => {
                text.push('\n');
                characters.as_str()
            }
            Some('t') => {
                text.push('\t');
                characters.as_str()
            }
            Some('r') => {
                text.push('\r');
                characters.as_str()
            }
            Some('u') => {
                let (code, after) = characters
                    .as_str()
                    .strip_prefix('{')
                    .and_then(|braced| braced.split_once('}'))
                    .unwrap_or_else(|| panic!("an unclosed escape in {written}"));
                let character = u32::from_str_radix(code, 16)
                    .ok()
                    .and_then(char::from_u32)
                    .unwrap_or_else(|| panic!("no character \\u{{{code}}} in {written}"));
                text.push(character);
                after
            }
            other => panic!("no escape \\{other:?} in {written}"),
        };
    }
    text.push_str(rest);
    text
}

/// Whether `character` is one a reader does not see: Unicode's general
/// category Cf (format), as Unicode 16's `DerivedGeneralCategory.txt` lists
/// it -- marks of direction and of joining, the soft hyphen, the byte
/// order mark, the Arabic number signs, the tags -- which the repository's
/// English rule finds in any file (CONTRIBUTING §1).
fn is_format(character: char) -> bool {
    matches!(
        character,
        '\u{ad}'
            | '\u{600}'..='\u{605}'
            | '\u{61c}'
            | '\u{6dd}'
            | '\u{70f}'
            | '\u{890}'..='\u{891}'
            | '\u{8e2}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206f}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{110bd}'
            | '\u{110cd}'
            | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0001}'
            | '\u{e0020}'..='\u{e007f}'
    )
}

/// The golden of the `strings` frozen under `name`, each wrapped at its widths, laid
/// out in `context`; their break opportunities too where `breaks` asks.
pub(crate) fn frozen(
    context: &pango::Context,
    name: &str,
    strings: &BTreeMap<String, BTreeSet<i32>>,
    breaks: bool,
) -> String {
    let layout = pango::Layout::new(context);
    let mut faces = Faces::default();
    let all: Vec<Laid> = strings
        .iter()
        .map(|(text, widths)| laid(&layout, text, widths, breaks, &mut faces))
        .collect();
    let (frozen, unfrozen): (Vec<&Laid>, Vec<&Laid>) = all.iter().partition(|laid| !unknown(laid));
    let usual = nominal(&frozen);
    let mut written = header(context, name, frozen.len(), unfrozen.len());
    for (number, description) in faces.named.iter().enumerate() {
        let _ = writeln!(written, "F {number} {description}");
        let widths: Vec<String> = usual
            .widths
            .iter()
            .filter(|((face, _), _)| *face == number)
            .map(|((_, id), width)| format!("{id}:{width}"))
            .collect();
        if !widths.is_empty() {
            let _ = writeln!(written, "N {number} {}", widths.join(" "));
        }
        let glyphs: Vec<String> = usual
            .glyphs
            .iter()
            .filter(|((face, _), _)| *face == number)
            .map(|((_, character), id)| format!("{:x}:{id}", u32::from(*character)))
            .collect();
        if !glyphs.is_empty() {
            let _ = writeln!(written, "M {number} {}", glyphs.join(" "));
        }
    }
    for laid in &all {
        if unknown(laid) {
            let _ = writeln!(written, "U {}", escaped(&laid.text));
        } else {
            strung(&mut written, laid, &usual);
        }
        if let Some(breaks) = &laid.breaks {
            let _ = writeln!(written, "B {}", escaped(&laid.text));
            let starts: Vec<String> = breaks.iter().map(i32::to_string).collect();
            let _ = writeln!(written, "b {}", starts.join(" "));
        }
    }
    written
}

/// The commonest of each key's counted values, the least of equals.
fn commonest<K: Ord, V: Ord + Copy>(counted: BTreeMap<K, BTreeMap<V, usize>>) -> BTreeMap<K, V> {
    counted
        .into_iter()
        .filter_map(|(key, values)| {
            values
                .iter()
                .max_by_key(|&(value, count)| (*count, std::cmp::Reverse(*value)))
                .map(|(value, _)| (key, *value))
        })
        .collect()
}

/// The nominal widths and glyphs of `frozen`'s faces.
fn nominal(frozen: &[&Laid]) -> Nominal {
    let mut widths: BTreeMap<(usize, u32), BTreeMap<i32, usize>> = BTreeMap::new();
    let mut glyphs: BTreeMap<(usize, char), BTreeMap<u32, usize>> = BTreeMap::new();
    for laid in frozen {
        for run in laid.lines.iter().flat_map(|line| &line.runs) {
            for glyph in &run.glyphs {
                *widths
                    .entry((run.face, glyph.id))
                    .or_default()
                    .entry(glyph.width)
                    .or_default() += 1;
            }
            for (character, glyph) in characters(run, &laid.text)
                .unwrap_or_default()
                .into_iter()
                .zip(&run.glyphs)
            {
                *glyphs
                    .entry((run.face, character))
                    .or_default()
                    .entry(glyph.id)
                    .or_default() += 1;
            }
        }
    }
    Nominal {
        widths: commonest(widths),
        glyphs: commonest(glyphs),
    }
}

/// The file's first lines: what it is and what it was laid out with.
fn header(context: &pango::Context, name: &str, frozen: usize, unfrozen: usize) -> String {
    let font = context
        .font_description()
        .map_or_else(String::new, |font| font.to_string());
    let language = context
        .language()
        .map_or_else(String::new, |language| language.to_string());
    format!(
        "# Pango's layout of the strings `{name}`, in language `{language}`: atomos-desktop-testkit's\n\
         # tests/positions.rs, blessed with ATOMOS_BLESS=1 (roadmap M22.462). The form is\n\
         # tests/positions/record.rs's. Pango {}, GTK 4's automatic font rendering,\n\
         # the interface's font `{font}`, the desktop image's faces and configuration.\n\
         # Each string is laid out raw, as its catalogue or test writes it: a mnemonic's\n\
         # `_`, a tag and an entity of markup are glyphs here, not what a label shows.\n\
         # {frozen} strings frozen, {unfrozen} not (U: a glyph in no face).\n",
        pango::version_string()
    )
}

/// The nominal width of each glyph and glyph of each character, a face's.
struct Nominal {
    /// Each glyph's width.
    widths: BTreeMap<(usize, u32), i32>,
    /// Each character's glyph.
    glyphs: BTreeMap<(usize, char), u32>,
}

/// The characters of `run` in `text`, one a glyph in visual order, where
/// the run is one glyph a character in its direction.
fn characters(run: &Run, text: &str) -> Option<Vec<char>> {
    let start = usize::try_from(run.span.0).unwrap_or_default();
    let end = start + usize::try_from(run.span.1).unwrap_or_default();
    let mut read: Vec<(i32, char)> = text
        .get(start..end)
        .unwrap_or_default()
        .char_indices()
        .map(|(at, character)| (i32::try_from(at).unwrap_or(i32::MAX), character))
        .collect();
    if run.level % 2 == 1 {
        read.reverse();
    }
    let starts: Vec<i32> = read.iter().map(|&(at, _)| at).collect();
    (starts == run.clusters).then(|| read.into_iter().map(|(_, character)| character).collect())
}

/// `laid`'s records: the string, its lines and runs, and how it wraps.
fn strung(written: &mut String, laid: &Laid, nominal: &Nominal) {
    let _ = writeln!(written, "S {}", escaped(&laid.text));
    for line in &laid.lines {
        let [x, y, width, height] = line.logical;
        let _ = writeln!(
            written,
            "L {} {} {x} {y} {width} {height} {}",
            line.span.0, line.span.1, line.baseline
        );
        for run in &line.runs {
            let _ = write!(
                written,
                "R {} {} {} {} {} ",
                run.span.0, run.span.1, run.face, run.level, run.x
            );
            let characters = characters(run, &laid.text);
            if characters.is_none() {
                let clusters: Vec<String> = run.clusters.iter().map(i32::to_string).collect();
                let _ = write!(written, "c{} ", clusters.join(","));
            }
            for (at, glyph) in run.glyphs.iter().enumerate() {
                let character = characters.as_ref().and_then(|read| read.get(at));
                let usual =
                    character.and_then(|&character| nominal.glyphs.get(&(run.face, character)));
                if usual == Some(&glyph.id) {
                    written.push('.');
                } else {
                    let _ = write!(written, "#{}", glyph.id);
                }
                if nominal.widths.get(&(run.face, glyph.id)) != Some(&glyph.width) {
                    let _ = write!(written, ":{}", glyph.width);
                }
                if glyph.offset != (0, 0) {
                    let _ = write!(written, "@{},{}", glyph.offset.0, glyph.offset.1);
                }
            }
            written.push('\n');
        }
    }
    for (width, lines) in &laid.wrapped {
        let _ = write!(written, "P {width}");
        for (start, line_width, hyphen) in lines {
            let _ = write!(
                written,
                " {start}:{line_width}{}",
                if *hyphen { "-" } else { "" }
            );
        }
        written.push('\n');
    }
}
