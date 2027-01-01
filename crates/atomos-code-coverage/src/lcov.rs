// SPDX-License-Identifier: Apache-2.0

//! LCOV's tracefile, as geninfo(1) describes it ("TRACEFILE FORMAT", LCOV
//! 2.3): read whole by [`read`], written by [`tracefile`].
//!
//! A tracefile is lines of text, a section for each source file: `SF:` opens
//! it and `end_of_record` ends it, and between them its version (`VER:`),
//! its functions -- LCOV 2.2's leaders and aliases (`FNL:`, `FNA:`) or the
//! form before (`FN:`, `FNDA:`) -- its branches (`BRDA:`), its MC/DC
//! conditions (`MCDC:`) and its lines (`DA:`), each kind with its summary
//! (`FNF:`/`FNH:`, `BRF:`/`BRH:`, `MRF:`/`MRH:`, `LF:`/`LH:`). A test's
//! name (`TN:`) may stand before a section, and a line that begins with `#`
//! is a comment. Each record is read by the pattern lcov's own reader holds
//! it to (`lcovutil.pm`, `_read_info` and `define_function`), and what that
//! reader refuses is refused here too, with the line it is on: a line
//! numbered 0, a function index given twice or never given, a record it
//! does not know, a tracefile with no section, one function starting on two
//! lines, functions of one start line ending on two, and a decision whose
//! conditions are given two expressions, one missing, or none. Beyond it, a
//! record outside a section, a section never ended, a carriage return
//! within a line and a count that is no number are refused as well, since
//! each is a file cut short or written by mistake, never coverage.
//!
//! What a section counts is kept; what only describes it is not: a test's
//! name, a version and a line's checksum are passed over, and a summary is
//! read as a number but never believed -- what is found and hit is counted
//! from the records themselves. A file given in two sections, and a line,
//! function, branch or condition given twice, is joined as
//! [`Coverage::join`] joins, its count the higher, where lcov would add
//! the two. A branch is told by its line, its block, whether an exception
//! takes it and its name: two of one name on a line and block are one,
//! where lcov tells them apart by their order.
//!
//! The writer writes LCOV 2.2's form of functions, which lcov itself now
//! writes alone -- a leader for each line functions start on, each name an
//! alias of it, the latest end where they say several -- so that a name
//! holding a comma, or digits before one, reads back as itself: the form
//! before cannot say `FN:12,3,x` apart from `FN:12,` and a name `3,x`.
//! Branches named by numbers alone are written in their numbers' order,
//! as gcc and LLVM write theirs.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::{Branch, Condition, Coverage, File, Function, Line};

atomos_error::error! {
    /// Why a tracefile could not be read: the line, counted from 1 -- 0 for an
    /// input with no line at all -- and what is wrong with it.
    #[error("line {line} of the tracefile: {refusal}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Error {
        /// The line it is on, counted from 1.
        pub line: usize,
        /// What is wrong.
        pub refusal: Refusal,
    }
}

atomos_error::error! {
    /// What is wrong with a line of a tracefile.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refusal {
        /// A line that is no record of the format.
        #[error("{0:?} is no record of geninfo(1)'s tracefile format")]
        Unknown(String),
        /// A record of a section where no section is open.
        #[error(
            "{0:?} stands outside a source file's section: before its SF: or after its end_of_record"
        )]
        Outside(String),
        /// `SF:` naming no file.
        #[error("SF: names no source file")]
        Unnamed,
        /// `SF:` while the section before is still open.
        #[error("SF:{0} opens a section while the one of {1:?} is not ended by end_of_record")]
        Unended(String, String),
        /// A record whose fields are not what the format writes.
        #[error("{0:?} is no {1} record: geninfo(1) writes it as {2}")]
        Malformed(String, &'static str, &'static str),
        /// A line numbered 0.
        #[error("{0:?} names line 0, where lines are counted from 1")]
        LineZero(String),
        /// `FNL:` giving an index another gave already.
        #[error("FNL: gives the function index {0} a second time")]
        IndexTwice(u32),
        /// `FNA:` or `FNDA:` naming a function no record before it gives.
        #[error("{0:?} counts a function no FNL: or FN: of its section gives")]
        UnknownFunction(String),
        /// A carriage return within a line, which no record holds: a line ends
        /// at a line feed, a carriage return before it taken off.
        #[error("{0:?} holds a carriage return within it, which no record of the format holds")]
        CarriageReturn(String),
        /// No section at all: lcov's "no valid records found".
        #[error("it holds no source file's section, so no coverage at all")]
        Empty,
        /// One function said to start on two lines.
        #[error("the function {0:?} starts on line {1} and again on line {2}")]
        FunctionStartsTwice(String, u32, u32),
        /// Functions starting on one line said to end on different lines.
        #[error("the functions that start on line {0} end on different lines")]
        EndsDisagree(u32),
        /// One condition of a group given two expressions.
        #[error("condition {1} of the decision on line {0} is given two expressions")]
        ExpressionsDisagree(u32, u32),
        /// A group of conditions with an index missing.
        #[error("the decision on line {0} has {1} conditions, and not every one of them is given")]
        ConditionsMissing(u32, u32),
        /// The input ends inside a section.
        #[error("the tracefile ends inside the section of {0:?}, which no end_of_record ends")]
        Unterminated(String),
    }
}

atomos_error::error! {
    /// Why a coverage cannot be written as a tracefile: a text a line of the
    /// format cannot hold.
    #[error("{what} {text:?} cannot be written in a tracefile: {why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unwritable {
        /// What the text names: a source file, a function, a branch or a
        /// condition.
        pub what: &'static str,
        /// The text.
        pub text: String,
        /// Why not.
        pub why: &'static str,
    }
}

/// The section being read: its file, and the function leaders of LCOV
/// 2.2's form by their index.
struct Section {
    path: String,
    file: File,
    leaders: BTreeMap<u32, (Line, Option<Line>)>,
}

/// The coverage `input` holds, every section joined.
///
/// # Errors
///
/// [`Error`], with the first line that is not geninfo(1)'s format.
pub fn read(input: &str) -> Result<Coverage, Error> {
    let mut coverage = Coverage::default();
    let mut open: Option<Section> = None;
    let mut last = 0;
    for (index, raw) in input.lines().enumerate() {
        last = index + 1;
        // As lcov reads a line: its trailing white space taken off.
        let line = raw.trim_end();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let at = |refusal| Error {
            line: index + 1,
            refusal,
        };
        if line.contains('\r') {
            return Err(at(Refusal::CarriageReturn(line.to_owned())));
        }
        if let Some(path) = line.strip_prefix("SF:") {
            if path.trim().is_empty() {
                return Err(at(Refusal::Unnamed));
            }
            if let Some(section) = &open {
                return Err(at(Refusal::Unended(path.to_owned(), section.path.clone())));
            }
            open = Some(Section {
                path: path.to_owned(),
                file: File::default(),
                leaders: BTreeMap::new(),
            });
            continue;
        }
        if line == "end_of_record" {
            let Some(section) = open.take() else {
                return Err(at(Refusal::Outside(line.to_owned())));
            };
            let kept = coverage.files.entry(section.path).or_default();
            for (name, function) in &section.file.functions {
                if let Some(before) = kept.functions.get(name)
                    && before.line != function.line
                {
                    return Err(at(Refusal::FunctionStartsTwice(
                        name.clone(),
                        before.line.get(),
                        function.line.get(),
                    )));
                }
            }
            let joined = kept.join(&section.file);
            checked(&joined).map_err(at)?;
            *kept = joined;
            continue;
        }
        let Some((keyword, value)) = line.split_once(':') else {
            return Err(at(Refusal::Unknown(line.to_owned())));
        };
        if keyword == "TN" {
            // A test's name, before a section or within one.
            continue;
        }
        if !KEYWORDS.contains(&keyword) {
            return Err(at(Refusal::Unknown(line.to_owned())));
        }
        let Some(section) = open.as_mut() else {
            return Err(at(Refusal::Outside(line.to_owned())));
        };
        recorded(section, keyword, value, line).map_err(at)?;
    }
    if let Some(section) = open {
        return Err(Error {
            line: last,
            refusal: Refusal::Unterminated(section.path),
        });
    }
    if coverage.files.is_empty() {
        return Err(Error {
            line: last,
            refusal: Refusal::Empty,
        });
    }
    Ok(coverage)
}

/// The keywords a section's records begin with, `SF` and `TN` read apart.
const KEYWORDS: [&str; 16] = [
    "VER", "FNL", "FNA", "FN", "FNDA", "FNF", "FNH", "BRDA", "BRF", "BRH", "MCDC", "MRF", "MRH",
    "DA", "LF", "LH",
];

/// `line`, a record `keyword` with `value` after its colon, taken into
/// `section`.
fn recorded(section: &mut Section, keyword: &str, value: &str, line: &str) -> Result<(), Refusal> {
    match keyword {
        "VER" if value.is_empty() => Err(Refusal::Malformed(
            line.to_owned(),
            "VER",
            "VER:<version ID>",
        )),
        "VER" => Ok(()),
        "DA" => counted_line(&mut section.file, value, line),
        "FNL" => leader(section, value, line),
        "FNA" => alias(section, value, line),
        "FN" => function_before(&mut section.file, value, line),
        "FNDA" => called(&mut section.file, value, line),
        "BRDA" => branch(&mut section.file, value, line),
        "MCDC" => condition(&mut section.file, value, line),
        // The summaries -- `FNF`, `FNH`, `BRF`, `BRH`, `MRF`, `MRH`, `LF`
        // and `LH` -- numbers, never believed.
        _ => match digits::<u64>(value) {
            Some(_) => Ok(()),
            None => Err(Refusal::Malformed(
                line.to_owned(),
                "summary",
                "<keyword>:<number>",
            )),
        },
    }
}

/// `DA:`, a line's count, taken into `file`.
fn counted_line(file: &mut File, value: &str, line: &str) -> Result<(), Refusal> {
    let malformed = || {
        Refusal::Malformed(
            line.to_owned(),
            "DA",
            "DA:<line number>,<execution count>[,<checksum>]",
        )
    };
    let mut fields = value.splitn(3, ',');
    let number = fields.next().and_then(digits::<u32>);
    let count = fields.next().and_then(digits::<u64>);
    let checksum = fields.next();
    let (Some(number), Some(count)) = (number, count) else {
        return Err(malformed());
    };
    if checksum.is_some_and(|sum| sum.is_empty() || sum.contains(char::is_whitespace)) {
        return Err(malformed());
    }
    let kept = file.lines.entry(numbered(number, line)?).or_default();
    *kept = (*kept).max(count);
    Ok(())
}

/// `FNL:`, a function's leader in LCOV 2.2's form, kept in `section` for
/// the aliases after it.
fn leader(section: &mut Section, value: &str, line: &str) -> Result<(), Refusal> {
    let fields: Vec<&str> = value.split(',').collect();
    let (index, start, end) = match fields.as_slice() {
        [index, start] => (digits::<u32>(index), digits::<u32>(start), Some(None)),
        [index, start, end] => (
            digits::<u32>(index),
            digits::<u32>(start),
            digits::<u32>(end).map(Some),
        ),
        _ => (None, None, None),
    };
    let (Some(index), Some(start), Some(end)) = (index, start, end) else {
        return Err(Refusal::Malformed(
            line.to_owned(),
            "FNL",
            "FNL:<index>,<line number of function start>[,<line number of function end>]",
        ));
    };
    let start = numbered(start, line)?;
    let end = end.map(|end| numbered(end, line)).transpose()?;
    if section.leaders.insert(index, (start, end)).is_some() {
        return Err(Refusal::IndexTwice(index));
    }
    Ok(())
}

/// `FNA:`, an alias of a leader before it, with its count, taken into
/// `section`'s file.
fn alias(section: &mut Section, value: &str, line: &str) -> Result<(), Refusal> {
    let mut fields = value.splitn(3, ',');
    let index = fields.next().and_then(digits::<u32>);
    let count = fields.next().and_then(digits::<u64>);
    let name = fields.next().filter(|name| !name.is_empty());
    let (Some(index), Some(count), Some(name)) = (index, count, name) else {
        return Err(Refusal::Malformed(
            line.to_owned(),
            "FNA",
            "FNA:<index>,<execution count>,<name>",
        ));
    };
    let Some((start, end)) = section.leaders.get(&index).copied() else {
        return Err(Refusal::UnknownFunction(line.to_owned()));
    };
    function(&mut section.file, name, start, end, count)
}

/// `FN:`, a function in the form before LCOV 2.2, taken into `file`
/// uncalled until its `FNDA:` counts it -- read as lcov's own pattern
/// takes it, `FN:(\d+),((\d+),)?(.+)`: an end where digits and a comma
/// follow the start.
fn function_before(file: &mut File, value: &str, line: &str) -> Result<(), Refusal> {
    let malformed = || {
        Refusal::Malformed(
            line.to_owned(),
            "FN",
            "FN:<line number of function start>,[<line number of function end>,]<name>",
        )
    };
    let (start, rest) = value.split_once(',').ok_or_else(malformed)?;
    let start = digits::<u32>(start).ok_or_else(malformed)?;
    let (end, name) = match rest.split_once(',') {
        Some((end, name)) if !name.is_empty() && digits::<u32>(end).is_some() => {
            (digits::<u32>(end), name)
        }
        _ => (None, rest),
    };
    if name.is_empty() {
        return Err(malformed());
    }
    let start = numbered(start, line)?;
    let end = end.map(|end| numbered(end, line)).transpose()?;
    function(file, name, start, end, 0)
}

/// `FNDA:`, how often a function `FN:` gave was called, taken into `file`.
fn called(file: &mut File, value: &str, line: &str) -> Result<(), Refusal> {
    let malformed = || Refusal::Malformed(line.to_owned(), "FNDA", "FNDA:<execution count>,<name>");
    let (count, name) = value
        .split_once(',')
        .filter(|(_, name)| !name.is_empty())
        .ok_or_else(malformed)?;
    let count = digits::<u64>(count).ok_or_else(malformed)?;
    let Some(kept) = file.functions.get_mut(name) else {
        return Err(Refusal::UnknownFunction(line.to_owned()));
    };
    kept.count = kept.count.max(count);
    Ok(())
}

/// `BRDA:`, a branch and how often it was taken, taken into `file`.
fn branch(file: &mut File, value: &str, line: &str) -> Result<(), Refusal> {
    let malformed = || {
        Refusal::Malformed(
            line.to_owned(),
            "BRDA",
            "BRDA:<line number>,[<exception>]<block>,<branch>,<taken>",
        )
    };
    let (number, rest) = value.split_once(',').ok_or_else(malformed)?;
    let (block, rest) = rest.split_once(',').ok_or_else(malformed)?;
    let (branch, taken) = rest.rsplit_once(',').ok_or_else(malformed)?;
    let (exception, block) = match block.strip_prefix('e') {
        Some(block) => (true, block),
        None => (false, block),
    };
    let number = digits::<u32>(number).ok_or_else(malformed)?;
    let block = digits::<u32>(block).ok_or_else(malformed)?;
    let taken = match taken {
        "-" => None,
        count => Some(digits::<u64>(count).ok_or_else(malformed)?),
    };
    let branch = Branch {
        line: numbered(number, line)?,
        block,
        exception,
        branch: branch.to_owned(),
    };
    file.branches
        .entry(branch)
        .and_modify(|kept| *kept = (*kept).max(taken))
        .or_insert(taken);
    Ok(())
}

/// `MCDC:`, a condition and how often it was shown to decide, taken into
/// `file`.
fn condition(file: &mut File, value: &str, line: &str) -> Result<(), Refusal> {
    let malformed = || {
        Refusal::Malformed(
            line.to_owned(),
            "MCDC",
            "MCDC:<line number>,<groupSize>,<sense>,<taken>,<index>,<expression>, the index \
             below the group's size",
        )
    };
    let mut fields = value.splitn(6, ',');
    let number = fields.next().and_then(digits::<u32>);
    let group = fields.next().and_then(digits::<u32>);
    let to_true = match fields.next() {
        Some("t") => Some(true),
        Some("f") => Some(false),
        _ => None,
    };
    let taken = fields.next().and_then(digits::<u64>);
    let index = fields.next().and_then(digits::<u32>);
    let expression = fields.next().filter(|expression| !expression.is_empty());
    let (Some(number), Some(group), Some(to_true), Some(taken), Some(index), Some(expression)) =
        (number, group, to_true, taken, index, expression)
    else {
        return Err(malformed());
    };
    if index >= group {
        return Err(malformed());
    }
    let condition = Condition {
        line: numbered(number, line)?,
        group,
        index,
        to_true,
        expression: expression.to_owned(),
    };
    let kept = file.conditions.entry(condition).or_default();
    *kept = (*kept).max(taken);
    Ok(())
}

/// The function `name` of `file`, starting on `start` and ending on `end`,
/// called `count` times, joined with what `file` says of it already.
fn function(
    file: &mut File,
    name: &str,
    start: Line,
    end: Option<Line>,
    count: u64,
) -> Result<(), Refusal> {
    let function = Function {
        line: start,
        end,
        count,
    };
    match file.functions.get_mut(name) {
        Some(kept) if kept.line != start => Err(Refusal::FunctionStartsTwice(
            name.to_owned(),
            kept.line.get(),
            start.get(),
        )),
        Some(kept) => {
            *kept = kept.join(function);
            Ok(())
        }
        None => {
            file.functions.insert(name.to_owned(), function);
            Ok(())
        }
    }
}

/// `file`, refused where lcov's reader finds it inconsistent: functions
/// that start on one line and end on different lines -- lcov keeps one
/// function a start line, its names aliases -- and a decision's
/// conditions where one is given two expressions or one of the group is
/// missing.
fn checked(file: &File) -> Result<(), Refusal> {
    let mut ends: BTreeMap<Line, Option<Line>> = BTreeMap::new();
    for function in file.functions.values() {
        if *ends.entry(function.line).or_insert(function.end) != function.end {
            return Err(Refusal::EndsDisagree(function.line.get()));
        }
    }
    let mut expressions: BTreeMap<(Line, u32, u32), &str> = BTreeMap::new();
    let mut given: BTreeMap<(Line, u32), BTreeSet<u32>> = BTreeMap::new();
    for condition in file.conditions.keys() {
        let said = expressions
            .entry((condition.line, condition.group, condition.index))
            .or_insert(&condition.expression);
        if *said != condition.expression.as_str() {
            return Err(Refusal::ExpressionsDisagree(
                condition.line.get(),
                condition.index,
            ));
        }
        given
            .entry((condition.line, condition.group))
            .or_default()
            .insert(condition.index);
    }
    for ((line, group), indices) in given {
        if u32::try_from(indices.len()) != Ok(group) {
            return Err(Refusal::ConditionsMissing(line.get(), group));
        }
    }
    Ok(())
}

/// `text` as a number written in decimal digits alone, as the format's
/// `\d+` takes one: no sign, no space, and within the type's range.
fn digits<T: std::str::FromStr>(text: &str) -> Option<T> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// `number` as a line, refused where it is 0.
fn numbered(number: u32, line: &str) -> Result<Line, Refusal> {
    Line::new(number).ok_or_else(|| Refusal::LineZero(line.to_owned()))
}

/// `coverage` as a tracefile: a section for each file, in the order of
/// their paths, each record in the order geninfo(1) lists them -- functions
/// in LCOV 2.2's form, then branches, conditions and lines, each with its
/// summary.
///
/// # Errors
///
/// [`Unwritable`] for a path, a name, a branch or an expression that holds
/// a line's end, which no record can hold; for a path, a name or an
/// expression that ends a record and ends with white space, which a reader
/// takes off; and for an empty path or name.
pub fn tracefile(coverage: &Coverage) -> Result<String, Unwritable> {
    let mut out = String::new();
    for (path, file) in &coverage.files {
        last("the source file", path)?;
        if path.is_empty() {
            return Err(Unwritable {
                what: "the source file",
                text: String::new(),
                why: "SF: names a file by at least one character",
            });
        }
        let _ = writeln!(out, "SF:{path}");
        functions(&mut out, file)?;
        let mut branches: Vec<(&Branch, &Option<u64>)> = file.branches.iter().collect();
        branches.sort_by(|(a, _), (b, _)| {
            written_order(a)
                .cmp(&written_order(b))
                .then_with(|| a.branch.cmp(&b.branch))
        });
        for (branch, taken) in branches {
            writable("the branch", &branch.branch)?;
            let _ = writeln!(
                out,
                "BRDA:{},{}{},{},{}",
                branch.line,
                if branch.exception { "e" } else { "" },
                branch.block,
                branch.branch,
                taken.map_or_else(|| "-".to_owned(), |count| count.to_string())
            );
        }
        if !file.branches.is_empty() {
            let (hit, found) = file.branches_hit();
            let _ = writeln!(out, "BRF:{found}\nBRH:{hit}");
        }
        for (condition, taken) in &file.conditions {
            last("the condition", &condition.expression)?;
            let _ = writeln!(
                out,
                "MCDC:{},{},{},{taken},{},{}",
                condition.line,
                condition.group,
                if condition.to_true { "t" } else { "f" },
                condition.index,
                condition.expression
            );
        }
        if !file.conditions.is_empty() {
            let (hit, found) = file.conditions_hit();
            let _ = writeln!(out, "MRF:{found}\nMRH:{hit}");
        }
        for (line, count) in &file.lines {
            let _ = writeln!(out, "DA:{line},{count}");
        }
        let (hit, found) = file.lines_hit();
        let _ = writeln!(out, "LF:{found}\nLH:{hit}\nend_of_record");
    }
    Ok(out)
}

/// `file`'s functions in LCOV 2.2's form, then their summary: a leader for
/// each line a function starts on and each name starting there an alias of
/// it, as lcov keeps them -- one function a start line, so that a second
/// starting there is a name of the first. Where they say different ends,
/// the leader says the latest, the end lcov keeps.
fn functions(out: &mut String, file: &File) -> Result<(), Unwritable> {
    if file.functions.is_empty() {
        return Ok(());
    }
    let mut leaders: BTreeMap<Line, Leader<'_>> = BTreeMap::new();
    for (name, function) in &file.functions {
        last("the function", name)?;
        if name.is_empty() {
            return Err(Unwritable {
                what: "the function",
                text: String::new(),
                why: "FNA: names a function by at least one character",
            });
        }
        let leader = leaders.entry(function.line).or_default();
        leader.end = leader.end.max(function.end);
        leader.aliases.push((name.as_str(), function.count));
    }
    for (index, (line, Leader { end, aliases })) in leaders.into_iter().enumerate() {
        let _ = match end {
            Some(end) => writeln!(out, "FNL:{index},{line},{end}"),
            None => writeln!(out, "FNL:{index},{line}"),
        };
        for (name, count) in aliases {
            let _ = writeln!(out, "FNA:{index},{count},{name}");
        }
    }
    let (hit, found) = file.functions_hit();
    let _ = writeln!(out, "FNF:{found}\nFNH:{hit}");
    Ok(())
}

/// A leader of LCOV 2.2's form as it is written: the latest end its
/// functions say, and each name with its count.
#[derive(Default)]
struct Leader<'a> {
    end: Option<Line>,
    aliases: Vec<(&'a str, u64)>,
}

/// The order a branch is written in: by its line, its block and whether an
/// exception takes it, then its name -- a name of digits alone by its
/// number, as gcc and LLVM number their edges, before any other, so that a
/// tracefile's branches stand where theirs do.
fn written_order(branch: &Branch) -> (Line, u32, bool, bool, usize, &str) {
    let digits = branch.branch.trim_start_matches('0');
    let numbered =
        !branch.branch.is_empty() && branch.branch.bytes().all(|byte| byte.is_ascii_digit());
    (
        branch.line,
        branch.block,
        branch.exception,
        !numbered,
        if numbered { digits.len() } else { 0 },
        if numbered { digits } else { &branch.branch },
    )
}

/// `text`, which `what` names, refused where it holds a line's end.
fn writable(what: &'static str, text: &str) -> Result<(), Unwritable> {
    if text.contains(['\n', '\r']) {
        return Err(Unwritable {
            what,
            text: text.to_owned(),
            why: "a record is one line",
        });
    }
    Ok(())
}

/// `text`, which `what` names and a record ends with, refused where it
/// holds a line's end or ends with white space, which a reader takes off a
/// line as lcov's does.
fn last(what: &'static str, text: &str) -> Result<(), Unwritable> {
    writable(what, text)?;
    if text.ends_with(char::is_whitespace) {
        return Err(Unwritable {
            what,
            text: text.to_owned(),
            why: "a reader takes the white space at a line's end off",
        });
    }
    Ok(())
}
