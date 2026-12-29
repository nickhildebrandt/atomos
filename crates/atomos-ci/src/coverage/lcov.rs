// SPDX-License-Identifier: Apache-2.0

//! An lcov export, as `cargo llvm-cov report --lcov` writes it: a record a
//! source file, `SF:<path>`, then a line `FN:<line>,<name>` for each
//! function -- its first line and the name its profile records it by,
//! `FN:<line>,<last line>,<name>` in lcov's second form -- and a line
//! `DA:<line>,<count>` for each line that holds code, then
//! `end_of_record`.
//!
//! The export is lcov rather than llvm-cov's JSON summary, which counts a
//! generic function's body once for each of its instances: one the tests
//! do not reach would leave a source line that ran uncovered.

use std::collections::BTreeMap;
use std::path::Path;

/// A count at or above this is one below zero, as LLVM's lcov export prints
/// it: a function a process never left, summed where it is to be set aside
/// (`cargo xtask __conservation`).
pub const BELOW_ZERO: u64 = 1 << 63;

/// An lcov export, read.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Export {
    /// Its name, as a finding says it: the file it was read from.
    pub name: String,
    /// Each file under the root it names, by its path from the root, and
    /// each of its lines that holds code with its count.
    pub files: BTreeMap<String, BTreeMap<usize, u64>>,
    /// Each line whose count reads below zero, by its file and line: read
    /// as reached by none.
    pub below_zero: Vec<(String, usize)>,
    /// Each function under the root, by the name its profile records it
    /// by: its file, from the root, and its first line.
    pub functions: BTreeMap<String, (String, usize)>,
}

/// The export `text`, named `name`, of the tree at `root`: a file outside
/// the root, and every line that is not a record's, passed over.
#[must_use]
pub fn read(text: &str, root: &Path, name: &str) -> Export {
    let mut export = Export {
        name: Path::new(name).file_name().map_or_else(
            || name.to_owned(),
            |file| file.to_string_lossy().into_owned(),
        ),
        ..Export::default()
    };
    let mut current: Option<String> = None;
    for line in text.lines() {
        if let Some(path) = line.strip_prefix("SF:") {
            current = Path::new(path.trim())
                .strip_prefix(root)
                .ok()
                .and_then(Path::to_str)
                .map(ToOwned::to_owned);
            if let Some(path) = &current {
                export.files.entry(path.clone()).or_default();
            }
        } else if let (Some(said), Some(path)) = (line.strip_prefix("DA:"), &current) {
            let mut fields = said.trim().split(',');
            let (Some(Ok(number)), Some(Ok(count))) = (
                fields.next().map(str::parse::<usize>),
                fields.next().map(str::parse::<u64>),
            ) else {
                continue;
            };
            let count = if count >= BELOW_ZERO {
                export.below_zero.push((path.clone(), number));
                0
            } else {
                count
            };
            let kept = export
                .files
                .entry(path.clone())
                .or_default()
                .entry(number)
                .or_insert(0);
            *kept = kept.saturating_add(count);
        } else if let (Some(said), Some(path)) = (line.strip_prefix("FN:"), &current) {
            // The first line, then the last where lcov's second form says
            // it, then the name, which may hold a comma itself.
            let Some((first, after)) = said.split_once(',') else {
                continue;
            };
            let Ok(first) = first.trim().parse::<usize>() else {
                continue;
            };
            let name = match after.split_once(',') {
                Some((last, name)) if last.trim().parse::<usize>().is_ok() => name,
                _ => after,
            };
            export
                .functions
                .insert(name.to_owned(), (path.clone(), first));
        } else if line == "end_of_record" {
            current = None;
        }
    }
    export
}
