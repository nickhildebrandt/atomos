// SPDX-License-Identifier: Apache-2.0

//! The coverage V8 keeps of the scripts it ran, as Node.js writes it into
//! the directory `NODE_V8_COVERAGE` names when a process exits: read by
//! [`read`] as Chrome's debugging protocol, the CDP, defines its parts --
//! `Profiler.ScriptCoverage`, `FunctionCoverage` and `CoverageRange` -- and
//! turned into a source file's lines and functions by [`file()`], with the
//! source the script was compiled from.
//!
//! A script's functions each hold ranges of the source with how often each
//! ran: a function's first range is the function itself, and the ranges
//! after it the blocks within it whose count differs from what encloses
//! them. Ranges nest, and their offsets count UTF-16 code units, as a
//! JavaScript string does. A line that holds more than white space counts
//! what the innermost range around all of it counts -- so a line a request
//! never reached is 0 although the function around it ran, and a line that
//! only ends one block and begins another, `} else {`, counts its
//! enclosing block. That is the rule v8-to-istanbul, which c8 reports with,
//! applies; Debian packages neither as a command, so atomos reads V8's
//! coverage itself.
//!
//! A function is named as V8 names it, each control character and the
//! white space that ends the name as its escape (`\u{a}`), so that every
//! report can write it; one without a name, and one whose name another
//! function of the file has already, is named with the line and column it
//! starts on (`(anonymous)@12:5`, `handle@40:3`), and one whose name is
//! taken even so with an ordinal after it (`handle@40:3#2`): each is a
//! function of its own. The script's own top-level function is no function
//! of the source and is not one of them. V8's blocks are not branches LCOV
//! can name, and are read only as the lines they count.

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::{File, Function, Line};

/// What a process's coverage file holds: the scripts it ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    /// Each script, as V8 reported it.
    pub scripts: Vec<Script>,
}

/// One script's coverage: `Profiler.ScriptCoverage`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Script {
    /// The script's URL: `file:///...` for a file Node.js loaded,
    /// `node:...` for its own.
    pub url: String,
    /// Its functions.
    pub functions: Vec<FunctionCoverage>,
}

/// One function's coverage: `Profiler.FunctionCoverage`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionCoverage {
    /// Its name, empty for one without.
    pub name: String,
    /// Its ranges, the function's own first.
    pub ranges: Vec<Range>,
}

/// A range of a script's source and how often it ran:
/// `Profiler.CoverageRange`, its offsets in UTF-16 code units.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range {
    /// Where it starts.
    pub start: u64,
    /// Where it ends, past its last code unit.
    pub end: u64,
    /// How often it ran.
    pub count: u64,
}

/// Why a coverage file could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// It is not V8's coverage as Node.js writes it.
    #[error("not V8's coverage as Node.js writes it: {why}")]
    Malformed {
        /// What `atomos-json` says, at which line and column.
        why: String,
    },
    /// A function with no range, or a range that ends before it starts.
    #[error("the coverage of {url:?} has a function {name:?} {what}")]
    Unfit {
        /// The script's URL.
        url: String,
        /// The function's name.
        name: String,
        /// What is wrong with it.
        what: &'static str,
    },
}

/// Why a script's coverage does not fit the source it is said of.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "the coverage of {url:?} reaches offset {offset}, past the end of its source at {length}: the \
     source is not the one that ran"
)]
pub struct Unmatched {
    /// The script's URL.
    pub url: String,
    /// The offset past the source.
    pub offset: u64,
    /// The source's length, in UTF-16 code units.
    pub length: u64,
}

/// The file as Node.js writes it; members it adds beside these
/// (`timestamp`, `source-map-cache`) are passed over.
#[derive(Deserialize)]
struct Written {
    result: Vec<WrittenScript>,
}

/// `Profiler.ScriptCoverage` as written.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WrittenScript {
    #[expect(
        dead_code,
        reason = "a member the protocol requires, read so that one without is refused"
    )]
    script_id: String,
    url: String,
    functions: Vec<WrittenFunction>,
}

/// `Profiler.FunctionCoverage` as written.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WrittenFunction {
    function_name: String,
    ranges: Vec<WrittenRange>,
    #[expect(
        dead_code,
        reason = "a member the protocol requires, read so that one without is refused"
    )]
    is_block_coverage: bool,
}

/// `Profiler.CoverageRange` as written.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WrittenRange {
    start_offset: u64,
    end_offset: u64,
    count: u64,
}

/// The scripts the coverage file `input` holds.
///
/// # Errors
///
/// [`Error::Malformed`] for what is not the protocol's coverage, and
/// [`Error::Unfit`] for a function without a range or a range that ends
/// before it starts.
pub fn read(input: &[u8]) -> Result<Profile, Error> {
    let written: Written = atomos_json::from_slice(input).map_err(|error| Error::Malformed {
        why: atomos_error::said(&error),
    })?;
    let mut scripts = Vec::with_capacity(written.result.len());
    for script in written.result {
        let mut functions = Vec::with_capacity(script.functions.len());
        for function in script.functions {
            let unfit = |what| Error::Unfit {
                url: script.url.clone(),
                name: function.function_name.clone(),
                what,
            };
            if function.ranges.is_empty() {
                return Err(unfit("without a range"));
            }
            let mut ranges = Vec::with_capacity(function.ranges.len());
            for range in &function.ranges {
                if range.end_offset < range.start_offset {
                    return Err(unfit("with a range that ends before it starts"));
                }
                ranges.push(Range {
                    start: range.start_offset,
                    end: range.end_offset,
                    count: range.count,
                });
            }
            functions.push(FunctionCoverage {
                name: function.function_name,
                ranges,
            });
        }
        scripts.push(Script {
            url: script.url,
            functions,
        });
    }
    Ok(Profile { scripts })
}

/// The path on the machine of the script at `url`, where it is a file's:
/// `file://` and an absolute path, its percent-encoding decoded -- two
/// hexadecimal digits each, and neither an encoded `/` nor NUL, which
/// Node.js refuses too. Node.js's own scripts (`node:`) and code compiled
/// from a string (no URL) are no file's.
#[must_use]
pub fn path(url: &str) -> Option<String> {
    let encoded = url.strip_prefix("file://")?;
    if !encoded.starts_with('/') {
        return None;
    }
    let bytes = encoded.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        if byte == b'%' {
            let pair = bytes.get(at + 1..at + 3)?;
            if !pair.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            let value = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
            // As Node.js turns a URL into a path: an encoded `/` or NUL
            // names no file.
            if value == b'/' || value == 0 {
                return None;
            }
            decoded.push(value);
            at += 3;
        } else {
            decoded.push(byte);
            at += 1;
        }
    }
    String::from_utf8(decoded).ok()
}

/// A line of the source that holds text: where its text other than white
/// space starts and ends, in UTF-16 code units.
struct Extent {
    line: Line,
    start: u64,
    end: u64,
}

/// The source as its lines: those that hold text, where every line starts,
/// and its length, each in UTF-16 code units.
struct Lines {
    texts: Vec<Extent>,
    starts: Vec<u64>,
    length: u64,
}

/// What `script`'s coverage counts of `source`, the text it was compiled
/// from: each line that holds more than white space, by the innermost
/// range around all of it -- a line no range holds is none of the code --
/// and each function. A byte order mark that begins the source is not
/// counted, as Node.js takes it off before V8 compiles the source.
///
/// # Errors
///
/// [`Unmatched`] where a range reaches past the source's end.
pub fn file(script: &Script, source: &str) -> Result<File, Unmatched> {
    let source = source.strip_prefix('\u{feff}').unwrap_or(source);
    let lines = lines(source);
    let length = lines.length;
    let mut ranges: Vec<(Range, usize)> = Vec::new();
    for function in &script.functions {
        for range in &function.ranges {
            if range.end > length {
                return Err(Unmatched {
                    url: script.url.clone(),
                    offset: range.end,
                    length,
                });
            }
            ranges.push((*range, ranges.len()));
        }
    }
    // Outer before inner: by where each starts, the longer first, and of
    // two alike the one V8 gave later -- a block it says of its function --
    // last, where the walk below meets it first.
    ranges.sort_by(|(a, a_order), (b, b_order)| {
        a.start
            .cmp(&b.start)
            .then(b.end.cmp(&a.end))
            .then(a_order.cmp(b_order))
    });
    let mut file = File::default();
    let mut open: Vec<Range> = Vec::new();
    let mut next = 0;
    for extent in &lines.texts {
        while let Some((range, _)) = ranges.get(next) {
            if range.start > extent.start {
                break;
            }
            open.push(*range);
            next += 1;
        }
        while open.last().is_some_and(|range| range.end <= extent.start) {
            open.pop();
        }
        if let Some(range) = open
            .iter()
            .rev()
            .find(|range| range.start <= extent.start && range.end >= extent.end)
        {
            file.lines.insert(extent.line, range.count);
        }
    }
    file.functions = functions(script, &lines);
    Ok(file)
}

/// The functions of `script`, each named apart from every other, with the
/// line each starts and ends on; the script's own top level left out.
fn functions(script: &Script, lines: &Lines) -> BTreeMap<String, Function> {
    let mut named = BTreeMap::new();
    for function in &script.functions {
        let Some(whole) = function.ranges.first() else {
            continue;
        };
        if function.name.is_empty() && whole.start == 0 && whole.end >= lines.length {
            continue;
        }
        let (line, column) = at(lines, whole.start);
        let (end, _) = at(lines, whole.end.saturating_sub(1).max(whole.start));
        let given = writable(&function.name);
        let mut name = if given.is_empty() {
            format!("(anonymous)@{line}:{column}")
        } else if named.contains_key(&given) {
            format!("{given}@{line}:{column}")
        } else {
            given
        };
        let first = name.clone();
        let mut ordinal = 2;
        while named.contains_key(&name) {
            name = format!("{first}#{ordinal}");
            ordinal += 1;
        }
        named.insert(
            name,
            Function {
                line,
                end: Some(end),
                count: whole.count,
            },
        );
    }
    named
}

/// `name` as every report can write it: each control character, and the
/// white space that ends it, as its escape `\u{..}`.
fn writable(name: &str) -> String {
    let kept = name.trim_end().len();
    let mut out = String::with_capacity(name.len());
    for (at, character) in name.char_indices() {
        if character.is_control() || matches!(character, '\u{fffe}' | '\u{ffff}') || at >= kept {
            out.extend(character.escape_unicode());
        } else {
            out.push(character);
        }
    }
    out
}

/// The line, and the column counted from 1 in UTF-16 code units, of
/// `offset`.
fn at(lines: &Lines, offset: u64) -> (Line, u64) {
    let index = lines.starts.partition_point(|start| *start <= offset);
    let start = index
        .checked_sub(1)
        .and_then(|index| lines.starts.get(index))
        .copied()
        .unwrap_or_default();
    let number = u32::try_from(index)
        .ok()
        .and_then(Line::new)
        .unwrap_or(Line::MIN);
    (number, offset - start + 1)
}

/// Every line of `source`, as [`Lines`] holds them. A line ends at a line
/// feed, a carriage return, a line separator or a paragraph separator, as
/// ECMAScript ends one, a carriage return and a line feed ending one line;
/// its white space is ECMAScript's, the byte order mark among it.
fn lines(source: &str) -> Lines {
    let mut texts = Vec::new();
    let mut starts = vec![0];
    let mut offset: u64 = 0;
    let mut number = Line::MIN;
    let mut text: Option<(u64, u64)> = None;
    let mut characters = source.chars().peekable();
    while let Some(character) = characters.next() {
        let width = u64::try_from(character.len_utf16()).unwrap_or(2);
        offset += width;
        match character {
            '\r' | '\n' | '\u{2028}' | '\u{2029}' => {
                if character == '\r' && characters.next_if_eq(&'\n').is_some() {
                    offset += 1;
                }
                if let Some((start, end)) = text.take() {
                    texts.push(Extent {
                        line: number,
                        start,
                        end,
                    });
                }
                number = number.saturating_add(1);
                starts.push(offset);
            }
            other if other.is_whitespace() || other == '\u{feff}' => {}
            _ => text = Some((text.map_or(offset - width, |(start, _)| start), offset)),
        }
    }
    if let Some((start, end)) = text {
        texts.push(Extent {
            line: number,
            start,
            end,
        });
    }
    Lines {
        texts,
        starts,
        length: offset,
    }
}
