// SPDX-License-Identifier: Apache-2.0

//! Cobertura's XML, valid against its document type `coverage-04.dtd`, the
//! one GitLab's and GitHub's coverage views read: [`document`].
//!
//! The DTD says which elements there are; what they mean is the practice of
//! the writers forges read, coverage.py's first, which this writer follows:
//! a `package` for each directory, its name the directory with its `/` as
//! `.` (`.` for the files at the top); a `class` for each source file,
//! named for the file, its `filename` the path as the coverage gives it; a
//! `method` for each function, holding its first line with its count, its
//! branch rate that of the branches leaving its lines -- from its first to
//! its end, or its first alone where its tool gave no end; a
//! `line` for each line that holds code, `branch="true"` with its
//! `condition-coverage` -- `50% (1/2)` -- where branches leave it. A rate is
//! a share between 0 and 1 in at most four decimals; the share of nothing
//! is 1, as nothing is missed -- a method whose lines no branch leaves --
//! but the branch rates are all 0 where the coverage counts no branch
//! anywhere, as a tool that measures none writes them. `complexity` says 0: no tool here measures it.
//!
//! A branch counts in the branch rates wherever it is; one whose line holds
//! no count -- a tracefile may say a branch of a line it gives no `DA:` --
//! has no `line` element of its own, as Cobertura's `line` says hits, which
//! no record gave.
//!
//! No document type is declared, as coverage.py declares none: a reader
//! that fetched one would reach the network for it, and atomos's own XML
//! reader refuses one. The one `source` is `.`: the paths are the
//! repository's, relative to its root, which is where a forge reads them
//! from. A path the coverage could not make the repository's is written as
//! it is -- a forge shows its lines but finds no file of the repository
//! for it.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::{Coverage, File};

atomos_error::error! {
    /// Why a coverage cannot be written as Cobertura's XML: a path, a
    /// function's name or the version holding a character XML 1.0 cannot hold.
    #[error("{what} {text:?} holds a character XML 1.0 cannot hold")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unwritable {
        /// What the text names: a source file, a function or the version.
        pub what: &'static str,
        /// The text.
        pub text: String,
    }
}

/// `coverage` as Cobertura's XML, ended by a newline: `version` the
/// writer's, `timestamp` when the coverage was taken, in milliseconds since
/// the epoch, as Cobertura writes it.
///
/// # Errors
///
/// [`Unwritable`] for a path, a function's name or a version that XML
/// cannot hold.
pub fn document(coverage: &Coverage, version: &str, timestamp: u64) -> Result<String, Unwritable> {
    let branched = coverage
        .files
        .values()
        .any(|file| !file.branches.is_empty());
    held("the version", version)?;
    let mut packages: BTreeMap<String, Vec<(&String, &File)>> = BTreeMap::new();
    for (path, file) in &coverage.files {
        held("the source file", path)?;
        for name in file.functions.keys() {
            held("the function", name)?;
        }
        packages
            .entry(package(path))
            .or_default()
            .push((path, file));
    }
    let (lines_hit, lines_found) = coverage.lines_hit();
    let (branches_hit, branches_found) = coverage.branches_hit();
    let mut out = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <coverage line-rate=\"{}\" branch-rate=\"{}\" lines-covered=\"{lines_hit}\" \
         lines-valid=\"{lines_found}\" branches-covered=\"{branches_hit}\" \
         branches-valid=\"{branches_found}\" complexity=\"0\" version=\"{}\" \
         timestamp=\"{timestamp}\">\n\
         \x20 <sources>\n    <source>.</source>\n  </sources>\n  <packages>\n",
        rate(lines_hit, lines_found, true),
        rate(branches_hit, branches_found, branched),
        atomos_xml::escaped(version),
    );
    for (name, files) in &packages {
        let (hit, found) = summed(files.iter().map(|(_, file)| file.lines_hit()));
        let (branch_hit, branch_found) = summed(files.iter().map(|(_, file)| file.branches_hit()));
        let _ = writeln!(
            out,
            "    <package name=\"{}\" line-rate=\"{}\" branch-rate=\"{}\" complexity=\"0\">\n      <classes>",
            atomos_xml::escaped(name),
            rate(hit, found, true),
            rate(branch_hit, branch_found, branched),
        );
        for (path, file) in files {
            class(&mut out, path, file, branched);
        }
        out.push_str("      </classes>\n    </package>\n");
    }
    out.push_str("  </packages>\n</coverage>\n");
    Ok(out)
}

/// The class of the source file `path`, `file`, written to `out`.
fn class(out: &mut String, path: &str, file: &File, branched: bool) {
    let (hit, found) = file.lines_hit();
    let (branch_hit, branch_found) = file.branches_hit();
    let name = path.rsplit('/').next().unwrap_or(path);
    let _ = writeln!(
        out,
        "        <class name=\"{}\" filename=\"{}\" line-rate=\"{}\" branch-rate=\"{}\" complexity=\"0\">\n          <methods>",
        atomos_xml::escaped(name),
        atomos_xml::escaped(path),
        rate(hit, found, true),
        rate(branch_hit, branch_found, branched),
    );
    let mut functions: Vec<_> = file.functions.iter().collect();
    functions.sort_by_key(|(name, function)| (function.line, *name));
    for (name, function) in functions {
        let called = usize::from(function.count > 0);
        // Its branches: those leaving its lines, from its first to its end,
        // or its first alone where no end is known.
        let lines = function.line..=function.end.unwrap_or(function.line);
        let (branch_hit, branch_found) = summed(
            file.branches
                .iter()
                .filter(|(branch, _)| lines.contains(&branch.line))
                .map(|(_, taken)| (usize::from(taken.is_some_and(|count| count > 0)), 1)),
        );
        let _ = writeln!(
            out,
            "            <method name=\"{}\" signature=\"\" line-rate=\"{}\" branch-rate=\"{}\">\n              \
             <lines>\n                <line number=\"{}\" hits=\"{}\"/>\n              </lines>\n            </method>",
            atomos_xml::escaped(name),
            rate(called, 1, true),
            rate(branch_hit, branch_found, branched),
            function.line,
            function.count,
        );
    }
    out.push_str("          </methods>\n          <lines>\n");
    // The branches leaving each line, taken and in all.
    let mut leaving: BTreeMap<crate::Line, (usize, usize)> = BTreeMap::new();
    for (branch, taken) in &file.branches {
        let (taken_here, all) = leaving.entry(branch.line).or_default();
        *all += 1;
        if taken.is_some_and(|count| count > 0) {
            *taken_here += 1;
        }
    }
    for (line, count) in &file.lines {
        match leaving.get(line) {
            Some((taken, all)) => {
                let _ = writeln!(
                    out,
                    "            <line number=\"{line}\" hits=\"{count}\" branch=\"true\" \
                     condition-coverage=\"{}% ({taken}/{all})\"/>",
                    taken * 100 / all
                );
            }
            None => {
                let _ = writeln!(
                    out,
                    "            <line number=\"{line}\" hits=\"{count}\"/>"
                );
            }
        }
    }
    out.push_str("          </lines>\n        </class>\n");
}

/// The package of the file `path`: its directory, each `/` a `.`, and `.`
/// for a file at the top.
fn package(path: &str) -> String {
    match path.rsplit_once('/') {
        Some((directory, _)) if !directory.is_empty() => directory.replace('/', "."),
        _ => ".".to_owned(),
    }
}

/// Every `(hit, found)` of `counts`, added.
fn summed(counts: impl Iterator<Item = (usize, usize)>) -> (usize, usize) {
    counts.fold((0, 0), |(hit, found), (more, more_found)| {
        (hit + more, found + more_found)
    })
}

/// `hit` of `found` as a share between 0 and 1, in at most four decimals,
/// rounded to the nearest; of nothing, 1 where the kind is counted and 0
/// where it is not.
fn rate(hit: usize, found: usize, counted: bool) -> String {
    if found == 0 {
        return if counted { "1" } else { "0" }.to_owned();
    }
    // In ten-thousandths, rounded half up, by integers alone; no count of
    // lines comes near where the products saturate.
    let share = hit
        .saturating_mul(20_000)
        .saturating_add(found)
        .checked_div(found.saturating_mul(2))
        .unwrap_or_default();
    match share {
        0 => "0".to_owned(),
        10_000.. => "1".to_owned(),
        share => format!("0.{share:04}").trim_end_matches('0').to_owned(),
    }
}

/// `text`, which `what` names, refused where XML cannot hold a character
/// of it.
fn held(what: &'static str, text: &str) -> Result<(), Unwritable> {
    if text.chars().all(atomos_xml::holds) {
        Ok(())
    } else {
        Err(Unwritable {
            what,
            text: text.to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::rate;

    #[test]
    fn a_rate_is_a_share_in_at_most_four_decimals_rounded_half_up() {
        // Technique: boundary values of the rounding: none, all, a share
        // that ends in a zero, one exactly half a ten-thousandth up and one
        // just below, one past 9999.5, and nothing counted or not. Oracle:
        // arithmetic, the share rounded half up to four decimals.
        assert_eq!(rate(0, 3, true), "0");
        assert_eq!(rate(3, 3, true), "1");
        assert_eq!(rate(1, 2, true), "0.5");
        assert_eq!(rate(2, 3, true), "0.6667");
        assert_eq!(rate(1, 20_000, true), "0.0001");
        assert_eq!(rate(1, 20_001, true), "0");
        assert_eq!(rate(19_999, 20_000, true), "1");
        assert_eq!(rate(0, 0, true), "1");
        assert_eq!(rate(0, 0, false), "0");
    }
}
