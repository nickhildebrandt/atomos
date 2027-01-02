// SPDX-License-Identifier: Apache-2.0

//! The reader of the sanitizers' reports: what AddressSanitizer,
//! LeakSanitizer and ThreadSanitizer write into a log file
//! (`log_path=<prefix>`, a file `<prefix>.<pid>` a process), read as the
//! reports it holds -- each its runtime, its kind, the line that began
//! it, its stack and its summary.
//!
//! The form is the runtime's own, as compiler-rt writes it and the
//! sanitizers' documentation shows it (AddressSanitizer's and
//! ThreadSanitizer's pages of google/sanitizers, "Reports"):
//!
//! - AddressSanitizer: a line `==<pid>==ERROR: AddressSanitizer: <what>`,
//!   its frames `#<n> 0x<address> in <function> <file>:<line>:<column>`
//!   or `... in <function> (<module>+0x<offset>)`, and a last line
//!   `SUMMARY: AddressSanitizer: <kind> <place> in <function>`, whose first
//!   word is the error's kind (`heap-use-after-free`, `stack-overflow`,
//!   `SEGV`, `double-free`, `allocation-size-too-big`);
//! - LeakSanitizer: `==<pid>==ERROR: LeakSanitizer: detected memory leaks`,
//!   then a block a leak, `Direct leak of <n> byte(s) in <m> object(s)
//!   allocated from:` or `Indirect leak ...` with the allocation's stack,
//!   and a summary of the bytes; each direct leak is a report of its own,
//!   and an indirect one none -- an object reachable only from a leaked
//!   one is lost with it, one root cause (Q-338);
//! - ThreadSanitizer: `WARNING: ThreadSanitizer: <kind> (pid=<pid>)`, its
//!   kind words of their own (`data race`, `heap-use-after-free`,
//!   `lock-order-inversion (potential deadlock)`), its frames without an
//!   address -- `#<n> <function> <file>:<line>:<column> (<module>+0x<offset>)`
//!   -- the stack of each access in turn, and `SUMMARY: ThreadSanitizer:
//!   <kind> <place> in <function>`.
//!
//! A report that has begun and has no summary was cut short -- its process
//! killed while it wrote -- and is read as far as it goes: a report all the
//! same, said to be incomplete. Anything else in the file -- the test
//! harness's own words, a panic -- is no report's and is passed over.
//!
//! Frames name their source file as the debug information has it: an
//! absolute path in the checkout, in Cargo's registry, or rustc's own
//! (`/rustc/<commit>/library/...`). A frame's file under the checkout's
//! root is read relative to it, so that the place a report names in
//! atomos's own code is the repository's path, the same on every machine.

use std::fmt;

/// The runtime that wrote a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Runtime {
    /// AddressSanitizer: an access outside what was allocated, or after it
    /// was freed, and the allocator's misuse.
    Address,
    /// LeakSanitizer, which AddressSanitizer's runtime carries: memory no
    /// pointer reaches at the process's end.
    Leak,
    /// ThreadSanitizer: an access of two threads, one a write, in no order.
    Thread,
}

impl Runtime {
    /// The runtime's own name, as its reports say it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Address => "AddressSanitizer",
            Self::Leak => "LeakSanitizer",
            Self::Thread => "ThreadSanitizer",
        }
    }
}

impl fmt::Display for Runtime {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// A source file's place, as a frame names it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Source {
    /// The file: from the checkout's root where it is under it, else as
    /// the debug information names it.
    pub file: String,
    /// The line, from one.
    pub line: u32,
    /// The column, from one, where the frame names it.
    pub column: Option<u32>,
}

impl fmt::Display for Source {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.column {
            Some(column) => write!(formatter, "{}:{}:{column}", self.file, self.line),
            None => write!(formatter, "{}:{}", self.file, self.line),
        }
    }
}

/// A frame of a report's stack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// The function, as the symbolizer names it; empty where it named
    /// none.
    pub function: String,
    /// Its source's place, where the debug information gives one.
    pub source: Option<Source>,
    /// The program or library it is in, where the frame names that
    /// instead of a source: `libstdc++.so.6`, `<unknown module>`.
    pub module: Option<String>,
}

impl Frame {
    /// Whether the frame is in atomos's own code: its source a file of a
    /// crate of the workspace or of a fuzz target.
    #[must_use]
    pub fn is_own(&self) -> bool {
        self.source
            .as_ref()
            .is_some_and(|source| OWN.iter().any(|place| source.file.starts_with(place)))
    }
}

impl Frame {
    /// Whether the frame is the sanitizer's runtime's, compiler-rt's.
    #[must_use]
    pub fn is_runtime(&self) -> bool {
        self.source
            .as_ref()
            .is_some_and(|source| source.file.contains(RUNTIME))
    }

    /// Whether the frame is in Rust's code: atomos's, a crate's or Rust's
    /// own library's, a source of which it names.
    #[must_use]
    pub fn is_rust(&self) -> bool {
        self.source
            .as_ref()
            .is_some_and(|source| is_rust(&source.file))
    }
}

/// What the sanitizers' runtime's sources hold in their path: compiler-rt,
/// as rustc's build of it names it (`/rustc/llvm/src/llvm-project/
/// compiler-rt/lib/asan/...`).
pub const RUNTIME: &str = "/compiler-rt/lib/";

/// Where atomos's own sources are, from the checkout's root.
pub const OWN: [&str; 2] = ["crates/", atomos_conformance::FUZZ_TARGETS];

/// A report of a sanitizer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// The runtime that wrote it.
    pub runtime: Runtime,
    /// Its kind, in the runtime's words: the summary's first word for
    /// AddressSanitizer (`heap-use-after-free`); the words before
    /// `(pid=` for ThreadSanitizer (`data race`); `direct leak` for
    /// LeakSanitizer. Of a report cut short before its summary, the words
    /// of the line that began it, up to its address.
    pub kind: String,
    /// The line that began it, after the runtime's prefix.
    pub header: String,
    /// Its frames, every stack of it in order.
    pub frames: Vec<Frame>,
    /// Its summary, after `SUMMARY: <runtime>: `; none where it was cut
    /// short.
    pub summary: Option<String>,
}

impl Report {
    /// Whether the runtime wrote the report to its end.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.summary.is_some()
    }

    /// The frame that names where the defect is, the sanitizer's own
    /// runtime passed over -- its allocator and its interceptors, where
    /// every stack of an allocation begins: the first in atomos's own code,
    /// else the first with a source of any crate's or of Rust's own
    /// library, else the first.
    #[must_use]
    pub fn culprit(&self) -> Option<&Frame> {
        let mut frames = self.frames.iter().filter(|frame| !frame.is_runtime());
        frames
            .clone()
            .find(|frame| frame.is_own())
            .or_else(|| frames.clone().find(|frame| frame.source.is_some()))
            .or_else(|| frames.next())
    }

    /// Whether it is a foreign library's to answer, and gets no verdict
    /// (decision 0259 §10: the C and C++ libraries atomos links are
    /// Debian's, tested by Debian), the sanitizer's runtime passed over.
    /// ThreadSanitizer sees none of the synchronisation inside a library
    /// not built for it, so that a race whose top frame is there may be no
    /// race at all (its blind spot): such a report is foreign. An
    /// AddressSanitizer report is a defect wherever it is seen -- a library
    /// reading past a buffer Rust's code handed it is that code's defect
    /// too -- and is foreign only where no frame of its stacks is Rust's: a
    /// library's own thread, or its own memory. A report with no frame is
    /// not foreign: nothing says where it is.
    #[must_use]
    pub fn is_foreign(&self) -> bool {
        let mut frames = self.frames.iter().filter(|frame| !frame.is_runtime());
        match self.runtime {
            Runtime::Thread => frames.next().is_some_and(|top| !top.is_rust()),
            Runtime::Address | Runtime::Leak => {
                !self.frames.iter().all(Frame::is_runtime) && frames.all(|frame| !frame.is_rust())
            }
        }
    }

    /// The place the report is filed under: its culprit's source --
    /// `<file>:<line>`, the column left out, as a defect's line is its
    /// place and the column only of the expression -- else its module,
    /// else `unknown`.
    #[must_use]
    pub fn place(&self) -> String {
        match self.culprit() {
            Some(Frame {
                source: Some(source),
                ..
            }) => format!("{}:{}", source.file, source.line),
            Some(Frame {
                module: Some(module),
                ..
            }) => module.clone(),
            _ => "unknown".to_owned(),
        }
    }
}

/// Whether `file` is Rust's.
fn is_rust(file: &str) -> bool {
    std::path::Path::new(file)
        .extension()
        .is_some_and(|extension| extension == "rs")
}

/// The reports `text` holds, as the sanitizers wrote them into a log file,
/// in order; none where it holds none. `root` is the checkout's root, as
/// the frames' absolute paths begin with it: a frame's file under it is
/// read relative to it.
#[must_use]
pub fn read(text: &str, root: &str) -> Vec<Report> {
    let mut reports = Vec::new();
    let mut open: Option<Report> = None;
    let mut leaks: Option<Leaks> = None;
    // Whether the open report began as a warning, which says its kind in
    // its first line, not its summary's first word.
    let mut warning = false;
    for line in text.lines() {
        let line = line.trim_end();
        if let Some((runtime, warned, header)) = begun(line) {
            close(&mut open, &mut leaks, &mut reports);
            warning = warned;
            if runtime == Runtime::Leak {
                leaks = Some(Leaks::default());
            } else {
                open = Some(Report {
                    runtime,
                    kind: kind_of_header(warned, header),
                    header: public_words(header, root),
                    frames: Vec::new(),
                    summary: None,
                });
            }
            continue;
        }
        if let Some(leaking) = leaks.as_mut() {
            leaking.read(line, root);
            if let Some(summary) = line.strip_prefix("SUMMARY: AddressSanitizer: ") {
                leaking.summary = Some(public_words(summary, root));
                close(&mut open, &mut leaks, &mut reports);
            }
            continue;
        }
        let Some(report) = open.as_mut() else {
            continue;
        };
        if let Some(summary) = line.strip_prefix(&format!("SUMMARY: {}: ", report.runtime)) {
            if !warning && let Some(word) = summary.split_whitespace().next() {
                word.clone_into(&mut report.kind);
            }
            report.summary = Some(public_words(summary, root));
            close(&mut open, &mut leaks, &mut reports);
        } else if let Some(frame) = frame(line, root) {
            report.frames.push(frame);
        }
    }
    close(&mut open, &mut leaks, &mut reports);
    reports
}

/// The report a line begins: its runtime, whether it is a warning --
/// ThreadSanitizer's form, which names its kind first -- and its words
/// after the runtime's prefix.
fn begun(line: &str) -> Option<(Runtime, bool, &str)> {
    if let Some(rest) = line.strip_prefix("WARNING: ThreadSanitizer: ") {
        return Some((Runtime::Thread, true, rest));
    }
    // `==<pid>==ERROR: <runtime>: <what>`.
    let rest = line.strip_prefix("==")?;
    let (pid, rest) = rest.split_once("==ERROR: ")?;
    if pid.is_empty() || !pid.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    [Runtime::Address, Runtime::Leak, Runtime::Thread]
        .into_iter()
        .find_map(|runtime| {
            let words = rest.strip_prefix(runtime.word())?.strip_prefix(": ")?;
            Some((runtime, false, words))
        })
}

/// The kind the line that began a report says, until its summary says
/// it: a warning's words before `(pid=`; an error's before the address it
/// names (` on `, ` at `) or its thread (` (`).
fn kind_of_header(warning: bool, header: &str) -> String {
    let ends: &[&str] = if warning {
        &[" (pid="]
    } else {
        &[" on ", " at ", " (", ":"]
    };
    let end = ends
        .iter()
        .filter_map(|end| header.find(end))
        .min()
        .unwrap_or(header.len());
    // A header that names no kind before its end: `unknown`, as a place
    // that names none.
    Some(header[..end].trim())
        .filter(|kind| !kind.is_empty())
        .unwrap_or("unknown")
        .to_owned()
}

/// A leak report being read: each direct leak's stack, and whether the
/// block being read is one.
#[derive(Debug, Default)]
struct Leaks {
    /// Each direct leak: its block's first line and its frames.
    direct: Vec<(String, Vec<Frame>)>,
    /// Whether the block being read is a direct leak's.
    reading: bool,
    /// The summary, once read.
    summary: Option<String>,
}

impl Leaks {
    /// One line of the report read.
    fn read(&mut self, line: &str, root: &str) {
        if let Some(rest) = line.strip_prefix("Direct leak of ") {
            self.direct
                .push((format!("Direct leak of {rest}"), Vec::new()));
            self.reading = true;
        } else if line.starts_with("Indirect leak of ") {
            self.reading = false;
        } else if self.reading
            && let (Some(frame), Some((_, frames))) = (frame(line, root), self.direct.last_mut())
        {
            frames.push(frame);
        }
    }
}

/// The report being read, and the leaks, closed into `reports`.
fn close(open: &mut Option<Report>, leaks: &mut Option<Leaks>, reports: &mut Vec<Report>) {
    reports.extend(open.take());
    if let Some(leaks) = leaks.take() {
        let summary = leaks.summary;
        reports.extend(leaks.direct.into_iter().map(|(header, frames)| Report {
            runtime: Runtime::Leak,
            kind: "direct leak".to_owned(),
            header,
            frames,
            summary: summary.clone(),
        }));
    }
}

/// The frame a line of a stack is: `#<n>`, then AddressSanitizer's
/// address and `in`, then the function, its source's place or its module,
/// and ThreadSanitizer's module and build ID after them.
fn frame(line: &str, root: &str) -> Option<Frame> {
    let rest = line.trim_start().strip_prefix('#')?;
    let (number, rest) = rest.split_once(' ')?;
    if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let mut rest = rest.trim_start();
    if let Some(after) = rest.strip_prefix("0x") {
        let (_, after) = after.split_once(' ').unwrap_or((after, ""));
        rest = after.trim_start();
        rest = rest.strip_prefix("in ").unwrap_or(rest);
    }
    // What closes the line in parentheses -- a build ID, a module -- from
    // its end.
    let mut module = None;
    loop {
        let trimmed = rest.trim_end();
        let Some(open) = trimmed.strip_suffix(')').and_then(|inner| inner.rfind('(')) else {
            break;
        };
        let inner = &trimmed[open + 1..trimmed.len() - 1];
        if inner.starts_with("BuildId: ") {
            rest = &trimmed[..open];
        } else if inner.starts_with('<') || inner.contains("+0x") {
            // Of two, the last the line names that names a file.
            module = module.or_else(|| module_of(inner));
            rest = &trimmed[..open];
        } else {
            break;
        }
    }
    // ThreadSanitizer writes `<null>` for a function or a file it cannot
    // name.
    let rest = rest.trim();
    let rest = rest.strip_suffix(" <null>").unwrap_or(rest);
    let rest = if rest == "<null>" { "" } else { rest };
    let (function, source) = match rest.rsplit_once(' ') {
        Some((function, last)) => match source_of(last, root) {
            Some(source) => (function.trim(), Some(source)),
            None => (rest, None),
        },
        None => match source_of(rest, root) {
            Some(source) => ("", Some(source)),
            None => (rest, None),
        },
    };
    Some(Frame {
        function: function.to_owned(),
        module: if source.is_some() { None } else { module },
        source,
    })
}

/// The module the parentheses closing a frame's line name, `inner` what
/// they hold: its file's name, the offset after `+0x` left out; none where
/// it names no file -- `+0x10`, a path that ends in `/`, blanks.
fn module_of(inner: &str) -> Option<String> {
    inner
        .split_once("+0x")
        .map_or(inner, |(name, _)| name)
        .rsplit('/')
        .map(str::trim)
        .find(|part| !part.is_empty())
        .map(str::to_owned)
}

/// The source place `word` names, `<file>:<line>` or
/// `<file>:<line>:<column>`, its file read relative to `root` where it is
/// under it.
fn source_of(word: &str, root: &str) -> Option<Source> {
    let number = |text: &str| -> Option<u32> {
        (!text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| text.parse().ok())
            .flatten()
    };
    let (file, line, column) = match word.rsplitn(3, ':').collect::<Vec<_>>().as_slice() {
        [last, middle, file] => match (number(middle), number(last)) {
            (Some(line), Some(column)) => (*file, line, Some(column)),
            // `<file>:<word>:<line>`: a file holding `:`, which is no path.
            _ => return None,
        },
        [last, file] => (*file, number(last)?, None),
        _ => return None,
    };
    if !file.contains('/') || file.contains(':') {
        return None;
    }
    Some(Source {
        file: public(file, root),
        line,
        column,
    })
}

/// Where a path of a machine's own begins, and the word it is written
/// from instead: a crate of the registry, a checkout of a git
/// dependency, the standard library's sources under rustup's toolchain.
const MACHINES: [(&str, &str); 3] = [
    ("/.cargo/registry/src/", "registry/"),
    ("/.cargo/git/checkouts/", "git/"),
    ("/lib/rustlib/src/rust/", ""),
];

/// `path` as a table that is published may hold it, the same on every
/// machine: from the checkout's `root` where it is under it; from the
/// registry's crate (`registry/<crate>-<version>/...`), the git checkout
/// (`git/...`) or the standard library (`library/...`) where it is a
/// path of the machine's Cargo or rustup; a home directory's owner left
/// out (`~/...`); any other path as it is -- the system's libraries are
/// the same on every machine.
#[must_use]
pub fn public(path: &str, root: &str) -> String {
    let root = root.trim_end_matches('/');
    if let Some(rest) = path
        .strip_prefix(root)
        .and_then(|rest| rest.strip_prefix('/'))
        .filter(|_| !root.is_empty())
    {
        return rest.to_owned();
    }
    for (marker, word) in MACHINES {
        if let Some((_, rest)) = path.split_once(marker) {
            // The registry's index is a directory of the machine's.
            let rest = if word == "registry/" {
                rest.split_once('/').map_or(rest, |(_, crate_)| crate_)
            } else {
                rest
            };
            return format!("{word}{rest}");
        }
    }
    match path
        .strip_prefix("/home/")
        .and_then(|rest| rest.split_once('/'))
    {
        Some((_, rest)) => format!("~/{rest}"),
        None => path.to_owned(),
    }
}

/// `text`, a line a runtime wrote, with each path in it made as
/// [`public`] makes it: a word from its first `/` to the first `:`, `+`
/// or `)` after it.
#[must_use]
pub fn public_words(text: &str, root: &str) -> String {
    text.split(' ')
        .map(|word| match word.find('/') {
            Some(start) => {
                let end = word[start..]
                    .find([':', '+', ')'])
                    .map_or(word.len(), |end| start + end);
                format!(
                    "{}{}{}",
                    &word[..start],
                    public(&word[start..end], root),
                    &word[end..]
                )
            }
            None => word.to_owned(),
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::{Frame, Report, Runtime, Source, public, public_words, read};

    const ROOT: &str = "/srv/work/blocks/atomos";

    /// AddressSanitizer's report of a read after free, as the stable
    /// toolchain's `-gnuasan` target wrote it on 1.101.0 (a planted test
    /// on atomos-build8, 2026-12-25), its stack shortened.
    const AFTER_FREE: &str = "\
running 1 test
=================================================================
==3900589==ERROR: AddressSanitizer: heap-use-after-free on address 0x7c58f45e3020 at pc 0x561c4be8feec bp 0x7bf8f1ffe290 sp 0x7bf8f1ffe288
READ of size 1 at 0x7c58f45e3020 thread T1
    #0 0x561c4be8feeb in core::ptr::read_volatile::<u8> /home/x/.rustup/toolchains/1.101.0-x86_64-unknown-linux-gnu/lib/rustlib/src/rust/library/core/src/ptr/mod.rs:2159:9
    #1 0x561c4be8feeb in atomos_syscall::raw::io::read /srv/work/blocks/atomos/crates/atomos-syscall/src/raw/io.rs:25:24
    #2 0x561c4be89ae6 in <test::types::RunnableTest>::run /rustc/4fe83d837d4fb63f0c49e9bf5c74ea07cb8ced25/library/test/src/types.rs:147:40

0x7c58f45e3020 is located 0 bytes inside of 64-byte region [0x7c58f45e3020,0x7c58f45e3060)
freed by thread T1 here:
    #0 0x561c4be4a9b7 in free /rustc/llvm/src/llvm-project/compiler-rt/lib/asan/asan_malloc_linux.cpp:51:3

SUMMARY: AddressSanitizer: heap-use-after-free /srv/work/blocks/atomos/crates/atomos-syscall/src/raw/io.rs:25:24 in atomos_syscall::raw::io::read
Shadow bytes around the buggy address:
==3900589==ABORTING
";

    /// ThreadSanitizer's report of a data race, as the `-gnutsan` target
    /// wrote it on 1.101.0 (atomos-build8, 2026-12-25), shortened.
    const RACE: &str = "\
==================
WARNING: ThreadSanitizer: data race (pid=3900928)
  Read of size 8 at 0x55efc3c34768 by thread T2:
    #0 atomos_openssl::raw::context::count /srv/work/blocks/atomos/crates/atomos-openssl/src/raw/context.rs:38:44 (planted-f069f0ddc90b6bd3+0x10feab) (BuildId: bed9f36ddd5afad4dee685d6dc06bc1f59274533)
    #1 <std::sys::thread::unix::Thread>::new::thread_start /rustc/4fe83d837d4fb63f0c49e9bf5c74ea07cb8ced25/library/std/src/sys/thread/unix.rs:127:17 (planted-f069f0ddc90b6bd3+0x1bfe6f)

  Previous write of size 8 at 0x55efc3c34768 by thread T1:
    #0 atomos_openssl::raw::context::bump /srv/work/blocks/atomos/crates/atomos-openssl/src/raw/context.rs:39:14 (planted-f069f0ddc90b6bd3+0x110575) (BuildId: bed9f36ddd5afad4dee685d6dc06bc1f59274533)

SUMMARY: ThreadSanitizer: data race /srv/work/blocks/atomos/crates/atomos-openssl/src/raw/context.rs:38:44 in atomos_openssl::raw::context::count
==================
ThreadSanitizer: reported 1 warnings
";

    /// LeakSanitizer's report of two direct leaks and an indirect one, in
    /// the form 1.101.0's runtime writes it.
    const LEAKS: &str = "\
=================================================================
==3900490==ERROR: LeakSanitizer: detected memory leaks

Direct leak of 4096 byte(s) in 1 object(s) allocated from:
    #0 0x5588fb94a7e7 in malloc /rustc/llvm/src/llvm-project/compiler-rt/lib/asan/asan_malloc_linux.cpp:109:3
    #1 0x5588fb987416 in atomos_giac::raw::evaluate /srv/work/blocks/atomos/crates/atomos-giac/src/raw.rs:80:9

Indirect leak of 64 byte(s) in 1 object(s) allocated from:
    #0 0x5588fb94a7e7 in malloc /rustc/llvm/src/llvm-project/compiler-rt/lib/asan/asan_malloc_linux.cpp:109:3
    #1 0x5588fb987416 in atomos_giac::raw::child /srv/work/blocks/atomos/crates/atomos-giac/src/raw.rs:90:9

Direct leak of 32 byte(s) in 1 object(s) allocated from:
    #0 0x562c42a078b7 in malloc /rustc/llvm/src/llvm-project/compiler-rt/lib/asan/asan_malloc_linux.cpp:109:3
    #1 0x7fcd1f8b3bab in operator new(unsigned long) (/lib/x86_64-linux-gnu/libstdc++.so.6+0xb3bab) (BuildId: 133b71e0013695cc7832680a74edb51008c4fc4c)
    #2 0x0001ffffffff  (<unknown module>)

SUMMARY: AddressSanitizer: 4128 byte(s) leaked in 2 allocation(s).
";

    /// Verifies: REQ-CI-789. Technique: equivalence partitioning of the
    /// report kinds -- AddressSanitizer's error. Oracle: the report format
    /// compiler-rt documents: the summary's first word is the kind, the
    /// frames each a function and a source, a path under the checkout read
    /// from its root.
    #[test]
    fn an_address_error_is_read_with_its_kind_its_stack_and_its_place() {
        let reports = read(AFTER_FREE, ROOT);
        assert_eq!(reports.len(), 1);
        let report = &reports[0];
        assert_eq!(report.runtime, Runtime::Address);
        assert_eq!(report.kind, "heap-use-after-free");
        assert!(report.is_complete());
        assert!(report.header.starts_with("heap-use-after-free on address"));
        // Both stacks, the access's and the free's, in order.
        assert_eq!(report.frames.len(), 4);
        assert_eq!(
            report.frames[1],
            Frame {
                function: "atomos_syscall::raw::io::read".to_owned(),
                source: Some(Source {
                    file: "crates/atomos-syscall/src/raw/io.rs".to_owned(),
                    line: 25,
                    column: Some(24),
                }),
                module: None,
            }
        );
        assert_eq!(report.place(), "crates/atomos-syscall/src/raw/io.rs:25");
        assert!(!report.is_foreign());
    }

    /// Verifies: REQ-CI-789. Technique: equivalence partitioning -- the
    /// report kind of ThreadSanitizer. Oracle: its documented form: the
    /// kind's words before `(pid=`, frames with no address and a module
    /// and build ID after the source.
    #[test]
    fn a_data_race_is_read_with_both_accesses_and_its_place() {
        let reports = read(RACE, ROOT);
        assert_eq!(reports.len(), 1);
        let race = &reports[0];
        assert_eq!(race.runtime, Runtime::Thread);
        assert_eq!(race.kind, "data race");
        assert_eq!(race.frames.len(), 3);
        assert_eq!(
            race.frames[2].function,
            "atomos_openssl::raw::context::bump"
        );
        assert_eq!(race.frames[2].module, None);
        assert_eq!(race.place(), "crates/atomos-openssl/src/raw/context.rs:38");
        assert!(!race.is_foreign());
        // A race whose access is inside a C library the sanitizer does not
        // see into, below the runtime's interceptor: foreign.
        let inside = read(
            "WARNING: ThreadSanitizer: data race (pid=129138)\n\
             \x20   #0 memcmp /rustc/llvm/src/llvm-project/compiler-rt/lib/tsan/rtl/../../sanitizer_common/sanitizer_common_interceptors.inc:882:3 (atomos_openssl+0x2d6330)\n\
             \x20   #2 <null> <null> (libcrypto.so.3+0x26540a) (BuildId: 799633d5ff109cfb886a0b60a2506d2f4a852350)\n\
             \x20   #3 atomos_openssl::raw::kdf::argon2id /srv/work/blocks/atomos/crates/atomos-openssl/src/raw/kdf.rs:156:5 (atomos_openssl+0x390da4)\n",
            ROOT,
        );
        assert_eq!(inside[0].frames[1].function, "");
        assert_eq!(
            inside[0].frames[1].module.as_deref(),
            Some("libcrypto.so.3")
        );
        assert!(inside[0].is_foreign());
        assert_eq!(
            inside[0].place(),
            "crates/atomos-openssl/src/raw/kdf.rs:156"
        );
        assert!(!inside[0].is_complete());
        assert_eq!(
            race.summary.as_deref(),
            Some(
                "data race crates/atomos-openssl/src/raw/context.rs:38:44 in \
                 atomos_openssl::raw::context::count"
            )
        );
    }

    /// Verifies: REQ-CI-789. Technique: decision table over the runtime and
    /// where Rust's frames stand -- the top frame a C library's with Rust's
    /// below it, every frame a C library's. Oracle: decision 0259 §10 as the
    /// module reads it: AddressSanitizer's report is a C library's only
    /// where no frame is Rust's, ThreadSanitizer's wherever its top frame is
    /// a C library's, its blind spot.
    #[test]
    fn a_report_is_a_c_library_s_by_the_runtime_s_rule() {
        let below = "    #0 0x5 in memcpy (/lib/x86_64-linux-gnu/libz.so.1+0x10)\n    #1 0x6 in atomos_a::inflate /srv/work/blocks/atomos/crates/atomos-a/src/lib.rs:7:3\n";
        let alone = "    #0 0x5 in memcpy (/lib/x86_64-linux-gnu/libz.so.1+0x10)\n    #1 0x6 in start_thread (/lib/x86_64-linux-gnu/libc.so.6+0x20)\n";
        let address = |frames: &str| {
            read(
                &format!(
                    "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\n{frames}"
                ),
                ROOT,
            )
            .remove(0)
        };
        let thread = |frames: &str| {
            read(
                &format!("WARNING: ThreadSanitizer: data race (pid=1)\n{frames}"),
                ROOT,
            )
            .remove(0)
        };
        assert!(!address(below).is_foreign());
        assert_eq!(address(below).place(), "crates/atomos-a/src/lib.rs:7");
        assert!(address(alone).is_foreign());
        assert!(thread(below).is_foreign());
        assert!(thread(alone).is_foreign());
    }

    /// Verifies: REQ-CI-789. Technique: equivalence partitioning -- the
    /// leak report, its direct and indirect blocks. Oracle: Q-338's one
    /// finding per root cause: each direct leak a report, an indirect one
    /// none; a stack wholly in foreign libraries is foreign.
    #[test]
    fn each_direct_leak_is_a_report_and_an_indirect_one_none() {
        let reports = read(LEAKS, ROOT);
        assert_eq!(reports.len(), 2);
        assert!(reports.iter().all(|report| report.runtime == Runtime::Leak));
        assert!(reports.iter().all(|report| report.kind == "direct leak"));
        assert_eq!(reports[0].place(), "crates/atomos-giac/src/raw.rs:80");
        assert!(!reports[0].is_foreign());
        assert_eq!(
            reports[1].header,
            "Direct leak of 32 byte(s) in 1 object(s) allocated from:"
        );
        assert!(reports[1].frames[0].is_runtime());
        assert_eq!(reports[1].place(), "libstdc++.so.6");
        assert_eq!(
            reports[1].frames[1].module.as_deref(),
            Some("libstdc++.so.6")
        );
        assert_eq!(
            reports[1].frames[2].module.as_deref(),
            Some("<unknown module>")
        );
        assert!(reports[1].is_foreign());
        assert_eq!(
            reports[1].summary.as_deref(),
            Some("4128 byte(s) leaked in 2 allocation(s).")
        );
    }

    /// Verifies: REQ-CI-789. Technique: boundary -- a report whose process
    /// ended while it wrote, the summary missing. Oracle: a report begun is
    /// a report: read as far as it goes, its kind from its first line,
    /// said incomplete.
    #[test]
    fn a_report_cut_short_is_read_as_far_as_it_goes() {
        let cut = AFTER_FREE.lines().take(6).collect::<Vec<_>>().join("\n");
        let reports = read(&cut, ROOT);
        assert_eq!(reports.len(), 1);
        assert!(!reports[0].is_complete());
        assert_eq!(reports[0].kind, "heap-use-after-free");
        assert_eq!(reports[0].frames.len(), 2);
        let double = read(
            "==7==ERROR: AddressSanitizer: attempting double-free on 0x602000000010 in thread T0:\n",
            ROOT,
        );
        assert_eq!(double[0].kind, "attempting double-free");
        assert_eq!(double[0].place(), "unknown");
        // A header that names no kind before its end.
        let unnamed = read("==7==ERROR: AddressSanitizer: : x\n", ROOT);
        assert_eq!(unnamed[0].kind, "unknown");
        let big = read(
            "==108166==ERROR: ThreadSanitizer: requested allocation size 0xffffffffffffffff exceeds maximum supported size of 0x10000000000\n\
             SUMMARY: ThreadSanitizer: allocation-size-too-big /srv/work/blocks/atomos/crates/atomos-syscall/src/raw/pam.rs:241:27 in atomos_syscall::raw::pam::allocate\n",
            ROOT,
        );
        assert_eq!(big[0].runtime, Runtime::Thread);
        assert_eq!(big[0].kind, "allocation-size-too-big");
        let race = read(
            "WARNING: ThreadSanitizer: lock-order-inversion (potential deadlock) (pid=9)\n",
            ROOT,
        );
        assert_eq!(race[0].kind, "lock-order-inversion (potential deadlock)");
        assert!(!race[0].is_foreign());
    }

    /// Verifies: REQ-CI-789. Technique: equivalence partitioning of a
    /// path's origin -- the checkout, the registry, a git checkout, rustup's
    /// standard library, a home directory, the system -- and of the words
    /// of a summary. Oracle: a published table holds no machine's own path
    /// (`ci/sanitizer-finds.tsv` is mirrored publicly): the same find reads
    /// the same on every machine, and the system's paths, the same
    /// everywhere, stay.
    #[test]
    fn a_path_of_the_machine_s_own_is_written_the_same_on_every_machine() {
        for (path, public_path) in [
            (
                "/srv/work/blocks/atomos/crates/a/src/b.rs",
                "crates/a/src/b.rs",
            ),
            (
                "/home/u/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/flate2-1.1.2/src/lib.rs",
                "registry/flate2-1.1.2/src/lib.rs",
            ),
            (
                "/home/u/.cargo/git/checkouts/gtk-rs-1a2b/3c4d/src/lib.rs",
                "git/gtk-rs-1a2b/3c4d/src/lib.rs",
            ),
            (
                "/home/u/.rustup/toolchains/1.101.0-x86_64-unknown-linux-gnu/lib/rustlib/src/rust/library/core/src/ptr/mod.rs",
                "library/core/src/ptr/mod.rs",
            ),
            ("/home/u/elsewhere/x.rs", "~/elsewhere/x.rs"),
            ("/home/u", "/home/u"),
            (
                "/lib/x86_64-linux-gnu/libz.so.1",
                "/lib/x86_64-linux-gnu/libz.so.1",
            ),
            (
                "/rustc/4fe83d837d4f/library/std/src/alloc.rs",
                "/rustc/4fe83d837d4f/library/std/src/alloc.rs",
            ),
        ] {
            assert_eq!(public(path, ROOT), public_path, "{path}");
        }
        assert_eq!(
            public("/srv/work/blocks/atomos/x.rs", ""),
            "/srv/work/blocks/atomos/x.rs"
        );
        assert_eq!(
            public_words(
                "stack-overflow /srv/work/blocks/atomos/crates/a/src/b.rs:8:17 in a::b \
                 (/home/u/.cargo/registry/src/index.x/c-1.0.0/src/d.rs+0x10) (+0x2)",
                ROOT
            ),
            "stack-overflow crates/a/src/b.rs:8:17 in a::b (registry/c-1.0.0/src/d.rs+0x10) (+0x2)"
        );
        // Read from a report: its summary and its frames alike.
        let reports = read(
            "==1==ERROR: AddressSanitizer: SEGV on unknown address 0x0\n    \
             #0 0x1 in f /home/u/elsewhere/x.rs:2:3\n\
             SUMMARY: AddressSanitizer: SEGV /home/u/elsewhere/x.rs:2:3 in f\n",
            ROOT,
        );
        assert_eq!(reports[0].place(), "~/elsewhere/x.rs:2");
        assert_eq!(
            reports[0].summary.as_deref(),
            Some("SEGV ~/elsewhere/x.rs:2:3 in f")
        );
    }

    /// Verifies: REQ-CI-789. Technique: boundary -- a stack whose frames
    /// name no source and only modules that name no file, the class of the
    /// fuzz target's find of 2026-12-25 (`read_sanitizer_report`, a leak
    /// whose frames were `(+0xb3bab)` and `(/x86_64-linux-gnu/)`: its place
    /// was empty). Oracle: every report is filed under a place, `unknown`
    /// where its frames name none.
    #[test]
    fn a_report_whose_frames_name_no_place_is_filed_as_unknown() {
        let reports = read(
            "==1==ERROR: LeakSanitizer: detected memory leaks\n\n\
             Direct leak of 8 byte(s) in 1 object(s) allocated from:\n    \
             #0 0x1 in f (+0x10)\n    \
             #1 0x2 in g (/lib/x86_64-linux-gnu/)\n\n\
             SUMMARY: AddressSanitizer: 8 byte(s) leaked in 1 allocation(s).\n",
            ROOT,
        );
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].frames.len(), 2);
        assert!(reports[0].frames.iter().all(|frame| frame.module.is_none()));
        assert_eq!(reports[0].place(), "unknown");
    }

    /// Verifies: REQ-CI-789. Technique: equivalence partitioning -- a log
    /// with no report: a test's own words, a panic, a line that looks
    /// like a runtime's and is not. Oracle: only the runtime's own lines
    /// begin a report.
    #[test]
    fn a_log_without_a_report_holds_none() {
        assert_eq!(read("", ROOT), Vec::<Report>::new());
        assert_eq!(
            read(
                "test a ... ok\nthread 'a' panicked at src/x.rs:1:1:\n==x==ERROR: AddressSanitizer: y\n\
                 ==12==ERROR: UndefinedBehaviorSanitizer: z\n    #0 0x1 in f /a/b.rs:1:1\n\
                 SUMMARY: AddressSanitizer: SEGV\n",
                ROOT
            ),
            Vec::<Report>::new()
        );
    }

    /// Verifies: REQ-CI-789. Technique: equivalence partitioning of the
    /// frames' forms -- with a column and without, a module for a source,
    /// two modules, a module that names no file, no function, a path outside the checkout -- and of what is no frame.
    /// Oracle: the symbolizer's documented forms.
    #[test]
    fn each_form_of_a_frame_is_read() {
        let text = "==1==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000 (pc 0x1 bp 0x2 sp 0x3 T0)\n\
            #0 0x1 in f /home/p/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/flate2-1.1.2/src/lib.rs:7\n\
            #1 0x2 in g (/lib/x86_64-linux-gnu/libgiac.so.0+0x10)\n\
            #2 0x3  (<unknown module>)\n\
            #3 0x4 in /srv/work/blocks/atomos/fuzz/src/bin/read_x.rs:3:1\n\
            #x 0x5 in nothing\n\
            #4\n\
            #5 0x6 in h (<unknown module>) (BuildId: 00)\n\
            #6 0x7 in <a as b>::c (d) /srv/work/blocks/atomos/crates/atomos-x/src/lib.rs:x:1\n\
            #7 0x8 in k file.rs:1:1\n\
            #8 0x9 in m (a.so+0x1) (b.so+0x2)\n\
            #9 0xa in n (+0x1)\n\
            #10 0xc in p (a.so+0x1) ( +0x2)\n\
            #11 0xb in o (/lib/x86_64-linux-gnu/libz.so.1/+0x2)\n\
            SUMMARY: AddressSanitizer: SEGV /srv/work/blocks/atomos/fuzz/src/bin/read_x.rs:3:1\n";
        let reports = read(text, ROOT);
        assert_eq!(reports.len(), 1);
        let frames = &reports[0].frames;
        assert_eq!(reports[0].kind, "SEGV");
        assert_eq!(frames.len(), 11);
        let source = frames[0].source.as_ref().expect("a source");
        assert_eq!(source.to_string(), "registry/flate2-1.1.2/src/lib.rs:7");
        assert_eq!(source.column, None);
        assert_eq!(frames[1].module.as_deref(), Some("libgiac.so.0"));
        assert_eq!(frames[1].function, "g");
        assert_eq!(frames[2].function, "");
        assert_eq!(frames[2].module.as_deref(), Some("<unknown module>"));
        assert_eq!(frames[3].function, "");
        assert!(frames[3].is_own());
        assert_eq!(
            frames[3]
                .source
                .as_ref()
                .map(ToString::to_string)
                .as_deref(),
            Some("fuzz/src/bin/read_x.rs:3:1")
        );
        assert_eq!(frames[4].function, "h");
        assert_eq!(frames[5].source, None);
        assert_eq!(frames[6].source, None);
        // Of two modules, the last the line names.
        assert_eq!(frames[7].module.as_deref(), Some("b.so"));
        // A module that names no file is none; a path ending in `/` names
        // its last.
        assert_eq!(frames[8].module, None);
        // A module of blanks names none: the one before it is the frame's.
        assert_eq!(frames[9].module.as_deref(), Some("a.so"));
        assert_eq!(frames[10].module.as_deref(), Some("libz.so.1"));
        assert_eq!(reports[0].place(), "fuzz/src/bin/read_x.rs:3");
        assert_eq!(Runtime::Thread.to_string(), "ThreadSanitizer");
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-789. Technique: property -- a report read from
        /// any text, and from any text with a report inside it. Oracle: the
        /// reader never fails, and a whole report among other lines is read
        /// as it is read alone.
        #[test]
        fn a_report_among_any_lines_is_read_as_alone(
            before in "[ -~\n]{0,200}",
            after in "[ -~\n]{0,200}",
        ) {
            let _ = read(&before, ROOT);
            let alone = read(RACE, ROOT);
            let text = format!(
                "{}\n{RACE}{}",
                before.replace("Sanitizer", "S"),
                after.replace("Sanitizer", "S")
            );
            let among = read(&text, ROOT);
            proptest::prop_assert_eq!(among, alone);
        }
    }
}
