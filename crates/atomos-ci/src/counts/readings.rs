// SPDX-License-Identifier: Apache-2.0

//! What valgrind's tools write, read: each reader takes the text of one
//! file and answers its count, or refuses it, said with what it lacked.
//!
//! - [`instructions`]: a callgrind output file's total of the event `Ir`,
//!   the instructions a process executed -- its `totals:` line, or its
//!   `summary:` line where it writes none (the Callgrind format's
//!   specification, valgrind's manual chapter 7.1); the bench's count of
//!   `atomos validate` reads its file by it too ([`crate::bench`]).
//! - [`calls`]: the system calls a valgrind log holds traced
//!   (`--trace-syscalls=yes`): one `SYSCALL[<pid>,<tid>](<number>)` line
//!   each.
//! - [`heap`]: the allocations and their bytes a dhat log says of its
//!   process: its `Total:` line, `<bytes> bytes in <blocks> blocks`.
//! - [`functions`]: the instructions `callgrind_annotate` says of each
//!   function, `<count> (<share>%)  <file>:<function> [<object>]`, by its
//!   file and name -- the object's path differs between two trees' builds
//!   -- the program's totals left out.
//! - [`passed`]: the tests libtest's summary line says passed,
//!   `test result: ok. <n> passed; ...`.
//! - [`processors`]: the processors a process may run on, the line
//!   `Cpus_allowed_list:` of its `/proc/<pid>/status`, a list of numbers
//!   and ranges (the kernel's cpulist format, `0-3,8,10-11`).
//!
//! Numbers are read as written, digits with or without a thousands'
//! comma, and refused past a `u64`. The fuzz target `count_valgrind_outputs`
//! runs every reader on any bytes.

use std::collections::BTreeMap;

/// Why a file says no count.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unread {
    /// No line the count is read from.
    #[error("it holds no line {0}")]
    Lineless(&'static str),
    /// The line holds no number of the form, or one past a `u64`.
    #[error("its line `{0}` holds no count")]
    Countless(String),
}

/// The number `text` writes in digits, a thousands' comma between them
/// allowed; none where it is no such number or one past a `u64`.
fn number(text: &str) -> Option<u64> {
    let digits: String = text.chars().filter(|character| *character != ',').collect();
    if digits.is_empty()
        || !digits.bytes().all(|byte| byte.is_ascii_digit())
        || text.starts_with(',')
        || text.ends_with(',')
        || text.contains(",,")
    {
        return None;
    }
    digits.parse().ok()
}

/// The instructions a callgrind output file's text `text` says its process
/// executed: the first number of its `totals:` line, or of its `summary:`
/// line where it has no `totals:`, the event `Ir` its `events:` line names
/// first.
///
/// # Errors
///
/// [`Unread`]: neither line, or one holding no count.
pub fn instructions(text: &str) -> Result<u64, Unread> {
    let line = |key: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(key))
            .map(str::trim)
    };
    let Some(said) = line("totals:").or_else(|| line("summary:")) else {
        return Err(Unread::Lineless("totals: or summary:"));
    };
    said.split_whitespace()
        .next()
        .and_then(number)
        .ok_or_else(|| Unread::Countless(said.to_owned()))
}

/// The system calls a valgrind log's text `text` holds traced: its lines
/// that begin `SYSCALL[`, as `--trace-syscalls=yes` writes one for each
/// call of the program it runs -- but the second line of a call that
/// blocked, which says its end (`... [async] --> Success(...)`) after the
/// first said it went to the kernel (`--> [async] ...`).
#[must_use]
pub fn calls(text: &str) -> u64 {
    let traced = text
        .lines()
        .filter(|line| line.starts_with("SYSCALL[") && !line.contains("[async] -->"))
        .count();
    u64::try_from(traced).unwrap_or(u64::MAX)
}

/// The allocations and their bytes, in that order, a dhat log's text
/// `text` says its process made: its line `==<pid>== Total: <bytes> bytes
/// in <blocks> blocks`.
///
/// # Errors
///
/// [`Unread`]: no `Total:` line, or one out of its form.
pub fn heap(text: &str) -> Result<(u64, u64), Unread> {
    let Some(said) = text.lines().find_map(|line| {
        let rest = line.strip_prefix("==")?;
        let (pid, rest) = rest.split_once("==")?;
        (!pid.is_empty() && pid.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| rest.trim_start().strip_prefix("Total:"))
            .flatten()
            .map(str::trim)
    }) else {
        return Err(Unread::Lineless("==<pid>== Total:"));
    };
    let words: Vec<&str> = said.split_whitespace().collect();
    match words.as_slice() {
        [bytes, "bytes", "in", blocks, "blocks"] => number(blocks)
            .zip(number(bytes))
            .ok_or_else(|| Unread::Countless(said.to_owned())),
        _ => Err(Unread::Countless(said.to_owned())),
    }
}

/// The instructions `callgrind_annotate`'s text `text` says of each
/// function, by its file and name, `<file>:<function>`, the object it
/// writes after them in brackets left out -- a path of the tree it was
/// built in, which differs between the base's and the candidate's --
/// summed where it names one twice; the program's totals left out.
#[must_use]
pub fn functions(text: &str) -> BTreeMap<String, u64> {
    let mut functions = BTreeMap::new();
    for line in text.lines() {
        let Some((count, rest)) = line.trim_start().split_once(" (") else {
            continue;
        };
        let Some((share, name)) = rest.split_once(')') else {
            continue;
        };
        let share = share.trim_start().trim_end_matches('%');
        let is_share = !share.is_empty()
            && share
                .bytes()
                .all(|byte| byte.is_ascii_digit() || byte == b'.');
        let name = name.trim();
        let name = match name.rsplit_once(" [") {
            Some((function, object)) if object.ends_with(']') => function.trim_end(),
            _ => name,
        };
        let (Some(count), true) = (number(count), is_share) else {
            continue;
        };
        if name.is_empty() || name == "PROGRAM TOTALS" {
            continue;
        }
        let summed: &mut u64 = functions.entry(name.to_owned()).or_default();
        *summed = summed.saturating_add(count);
    }
    functions
}

/// The tests libtest's last summary in `text`, a test program's standard
/// output, says passed: its line `test result: ok. <n> passed; ...`; none
/// where it wrote no such line, or said the run failed.
#[must_use]
pub fn passed(text: &str) -> Option<u64> {
    let summary = text
        .lines()
        .rfind(|line| line.starts_with("test result: "))?;
    let rest = summary.strip_prefix("test result: ok. ")?;
    let (count, _) = rest.split_once(" passed;")?;
    number(count)
}

/// The processors the text of a `/proc/<pid>/status`, `status`, says its
/// process may run on, in their order: its line `Cpus_allowed_list:`, each
/// number or range `<first>-<last>` of it; none where it has no such line
/// or one out of the form.
#[must_use]
pub fn processors(status: &str) -> Option<Vec<usize>> {
    let listed = status
        .lines()
        .find_map(|line| line.strip_prefix("Cpus_allowed_list:"))?
        .trim();
    let mut processors = Vec::new();
    for part in listed.split(',') {
        let read = |text: &str| -> Option<usize> {
            (!text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()))
                .then(|| text.parse().ok())
                .flatten()
        };
        match part.split_once('-') {
            Some((first, last)) => {
                let (first, last) = (read(first)?, read(last)?);
                if first > last || last - first > 1 << 13 {
                    return None;
                }
                processors.extend(first..=last);
            }
            None => processors.push(read(part)?),
        }
    }
    (!processors.is_empty()).then_some(processors)
}
