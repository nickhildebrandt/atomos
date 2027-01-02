// SPDX-License-Identifier: Apache-2.0

//! What a meson build found to compile and link against, read back from
//! its records and held to where the line lays it: each header and library
//! directory, and each library meson took by its path, below the
//! toolchain's root the build is compiled against ([`ROOT`]) -- where its
//! `link` inputs and theirs lie over it at the paths they were built for
//! (`atomos_engine::line`) --, at a `run` input's place
//! (`/inputs/<recipe>`), at the line's compiler's (`/opt/llvm`), or in the
//! build's own source or build directory; or, for a library, one of the
//! toolchain's by its name ([`TOOLCHAIN`]).
//!
//! Laid so, every pkg-config file of the closure is true as it stands, and
//! pkg-config answers with the root before each path it names
//! (`-I/sysroot/usr/include/libmount`). Before the line laid its closure as
//! one root, each input lay at a place of its own while its pkg-config file
//! named `/usr`, the prefix it was built for, and on a build host with the
//! same library's development files meson took the host's, under the
//! input's soname, while its log said it found the input (GLib's build,
//! 2026-12-28). No check of the files a build made can see that. So the
//! plan reads what the build was given, where meson says it ([`Record`]),
//! and refuses every path outside those places, naming it with where it
//! stands ([`held`]): whatever of the build environment a build still
//! finds -- by a directory meson or a `CMake` find module searches of its
//! own, or a library a recipe forgot to declare -- ends it.
//!
//! A build compiled against its environment, a part of the line, has its
//! closure laid over the environment's own paths, where this check could
//! not tell the two apart: the plan reads no graph of it
//! ([`super::plan::Logged::graph`]), and the line's door refuses an
//! environment that holds a package or a library where the closure's lies
//! (`atomos_engine::line`).
//!
//! What is read, and nothing more: in `meson-logs/meson-log.txt`,
//! pkg-config's answer to a `--cflags` or `--libs` question, each check's
//! `Command line:`, and a `CMake` dependency's `Include Dirs:`, `Compiler
//! Options:` and `Libraries:`; in `build.ninja`, each target's `ARGS` and
//! `LINK_ARGS` and each custom target's `COMMAND`. In each, every directory
//! the compiler or the linker is told to search ([`SEARCHED`]: headers,
//! libraries, run paths), and every path to a library or an object file
//! (`<name>.so`, with or without its version, `<name>.a`, `<name>.o`).
//!
//! What it does not see: a library the linker finds by `-l<name>` in its
//! own directories, or a header the compiler finds in its own, which no
//! record names by its path; a pkg-config variable's answer
//! (`--variable=includedir`), held where the build uses it, in an
//! argument; and a shared library of the toolchain's names, taken as the
//! toolchain's wherever it lies. In the Debian environment recipes
//! are built in today, those directories and files are the environment's:
//! the hermetic sandbox (roadmap M24.72), whose build root holds nothing
//! else, is what closes them.

use std::fmt;

use super::key::INPUTS;
use super::plan::{BUILD, ROOT, SOURCE};
use super::toolchain::LLVM;

/// The libraries of the toolchain's root, by their names up to `.so`: the
/// C library's and the compiler's runtime, which a build links by `-lm` or
/// `-lc++` from wherever its build root lays them -- every file and link
/// `.so` the toolchain's passes declare, a test holding the two equal.
pub const TOOLCHAIN: [&str; 10] = [
    "libc++.so",
    "libc.so",
    "libgcc_s.so",
    "libm.so",
    "libmvec.so",
    "libnss_dns.so",
    "libnss_files.so",
    "libresolv.so",
    "libthread_db.so",
    "libunwind.so",
];

/// A record of meson's that says what a build was given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Record {
    /// `meson-logs/meson-log.txt`: what `meson setup` found.
    Log,
    /// `build.ninja`: what each target is compiled and linked with.
    Graph,
}

impl fmt::Display for Record {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Log => "meson-log.txt",
            Self::Graph => "build.ninja",
        })
    }
}

/// A directory or a library a build was given outside the places it may
/// take them from, with where its record first says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Foreign {
    /// The argument as it is read: its quotes taken out, a linker's option
    /// out of the compiler's or rustc's wrapping, a run path's directory
    /// apart from the others, the flag before a directory -- joined to it,
    /// or with a blank where the record has two words -- and a library's
    /// path as the record has it: `-I/usr/include/libmount`, `-isystem
    /// /usr/include/tss2`, `-rpath /usr/lib/x86_64-linux-gnu`,
    /// `/usr/lib/x86_64-linux-gnu/libmount.so`.
    pub found: String,
    /// The record.
    pub record: Record,
    /// Its line there, from 1.
    pub line: usize,
}

impl fmt::Display for Foreign {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} ({}, line {})",
            self.found, self.record, self.line
        )
    }
}

/// Why what a build found is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "the build was given what it compiles or links against outside its closure's root, its run \
     inputs' places and the toolchain -- {}: the build environment's own files were found there",
    .0.iter().map(ToString::to_string).collect::<Vec<_>>().join("; ")
)]
pub struct Refused(pub Vec<Foreign>);

/// What `log`, meson's `meson-log.txt`, and `graph`, its `build.ninja`,
/// say the build was given outside its places: each argument once, where
/// it stands first, the log's before the graph's.
#[must_use]
pub fn foreign(log: &str, graph: &str) -> Vec<Foreign> {
    let mut found: Vec<Foreign> = Vec::new();
    let read = (said_in_log(log).into_iter())
        .map(|(line, text, said)| (Record::Log, line, text, said))
        .chain(said_in_graph(graph).map(|(line, text, said)| (Record::Graph, line, text, said)));
    for (record, line, text, said) in read {
        for argument in outside(text, said) {
            if !found.iter().any(|each| each.found == argument) {
                found.push(Foreign {
                    found: argument,
                    record,
                    line,
                });
            }
        }
    }
    found
}

/// `log` and `graph` held: nothing found outside the build's places.
///
/// # Errors
///
/// [`Refused`], naming each argument outside them ([`foreign`]).
pub fn held(log: &str, graph: &str) -> Result<(), Refused> {
    let found = foreign(log, graph);
    if found.is_empty() {
        Ok(())
    } else {
        Err(Refused(found))
    }
}

/// How a line of a record says what the build was given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Said {
    /// A compiler's or linker's arguments.
    Arguments,
    /// Directories alone: a `CMake` dependency's `Include Dirs:`.
    Directories,
}

/// The lines of meson's log that say what the build was given, each with
/// its number: pkg-config's answers, the checks' command lines and a
/// `CMake` dependency's directories, options and libraries.
fn said_in_log(log: &str) -> Vec<(usize, &str, Said)> {
    let lines: Vec<&str> = log.lines().collect();
    // A line is pkg-config's answer where the one before it is `stdout:`
    // and the one before that asks pkg-config for flags.
    let answer = |at: usize| {
        let before = |back: usize| at.checked_sub(back).and_then(|line| lines.get(line));
        before(1).is_some_and(|line| *line == "stdout:")
            && before(2).is_some_and(|question| {
                question.starts_with("Called: `")
                    && question.contains("pkg-config")
                    && (question.contains(" --cflags ") || question.contains(" --libs "))
            })
    };
    let arguments = ["Command line: `", "Compiler Options:", "Libraries:"];
    (lines.iter().enumerate())
        .filter_map(|(at, line)| {
            let said = if line.starts_with("Include Dirs:") {
                Said::Directories
            } else if answer(at) || arguments.iter().any(|start| line.starts_with(start)) {
                Said::Arguments
            } else {
                return None;
            };
            Some((at + 1, *line, said))
        })
        .collect()
}

/// The lines of `build.ninja` that say what a target is compiled and
/// linked with, or what a custom target runs, each with its number.
fn said_in_graph(graph: &str) -> impl Iterator<Item = (usize, &str, Said)> {
    (graph.lines().enumerate())
        .filter(|(_, line)| {
            let line = line.trim_start();
            ["ARGS = ", "LINK_ARGS = ", "COMMAND = "]
                .iter()
                .any(|start| line.starts_with(start))
        })
        .map(|(at, line)| (at + 1, line, Said::Arguments))
}

/// The flags that name a directory the compiler or the linker searches,
/// joined to it or as the next word: the compiler's for headers, the
/// linker's for libraries and run paths, and the compiler's `-B`, a prefix
/// of its own programs, start files and libraries; of two that begin alike
/// the longer first.
pub const SEARCHED: [&str; 13] = [
    "-isystem-after",
    "-isystem",
    "-idirafter",
    "-iquote",
    "--library-path",
    "--rpath-link",
    "--rpath",
    "-rpath-link",
    "-rpath",
    "-I",
    "-L",
    "-R",
    "-B",
];

/// What wraps a linker's options in a compiler's or rustc's argument, each
/// option after it apart by a comma or as a word of its own.
const WRAPPED: [&str; 5] = [
    "-Clink-args=",
    "-Clink-arg=",
    "link-args=",
    "link-arg=",
    "-Wl,",
];

/// The words of `text` as the compiler and the linker read them: quotes
/// taken out, a linker's options out of their wrapping (`-Wl,-L/usr/lib`,
/// `-Clink-arg=-Wl,-rpath,/usr/lib`, `-Xlinker -rpath -Xlinker /usr/lib`),
/// a list's brackets off, every comma a word's end.
fn words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    for word in text.split_whitespace() {
        let mut word: String = (word.chars())
            .filter(|each| !matches!(each, '\'' | '"' | '`'))
            .collect();
        while let Some(options) = WRAPPED
            .iter()
            .find_map(|wrapping| word.strip_prefix(wrapping))
        {
            word = options.to_owned();
        }
        words.extend(
            (word.split(','))
                .map(|word| word.trim_matches(['[', ']']))
                .filter(|word| !word.is_empty() && *word != "-Xlinker")
                .map(str::to_owned),
        );
    }
    words
}

/// Each argument of `text` that names a directory or a library outside
/// the build's places ([`Foreign::found`]): a directory a flag of
/// [`SEARCHED`] names, joined or as the next word, a run path's one by one
/// but those from `$ORIGIN`, `=` or a kind before it (`-L=/usr/lib`,
/// rustc's `-Lnative=/usr/lib`) read as the directory after it; and every
/// path to a library or an object file -- each made absolute against the
/// build directory first, its `..` taken out.
fn outside(text: &str, said: Said) -> Vec<String> {
    let words = words(text);
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(word) = words.get(at) {
        at += 1;
        if said == Said::Directories {
            if !placed(&resolved(word)) {
                out.push(word.clone());
            }
            continue;
        }
        let searched = (SEARCHED.iter())
            .find_map(|flag| word.strip_prefix(*flag).map(|joined| (flag, joined)));
        if let Some((flag, joined)) = searched {
            let (directories, said) = if joined.is_empty() {
                let next = words.get(at).map_or("", String::as_str);
                at += 1;
                (next, format!("{flag} "))
            } else {
                (joined, (*flag).to_owned())
            };
            out.extend(
                (directories.split(':'))
                    .filter(|entry| !(entry.trim_start_matches(['$', '{'])).starts_with("ORIGIN"))
                    .filter(|entry| !placed(&resolved(kindless(entry))))
                    .map(|entry| format!("{said}{entry}")),
            );
        } else if word.contains('/') {
            let path = resolved(word);
            if library(&path).is_some_and(|name| !TOOLCHAIN.contains(&name)) && !placed(&path) {
                out.push(word.clone());
            }
        }
    }
    out
}

/// The directory `entry` names, `=` or a kind before it taken off: the
/// root's `=` (`-L=/usr/lib`), rustc's kind (`-Lnative=/usr/lib`).
fn kindless(entry: &str) -> &str {
    match entry.split_once('=') {
        Some((kind, directory)) if kind.bytes().all(|byte| byte.is_ascii_lowercase()) => directory,
        _ => entry,
    }
}

/// `path` made absolute against the build directory, where meson runs
/// what it writes, with its `.` and `..` taken out, `..` at the root
/// staying there.
fn resolved(path: &str) -> String {
    let whole = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("{BUILD}/{path}")
    };
    let mut parts: Vec<&str> = Vec::new();
    for part in whole.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    format!("/{}", parts.join("/"))
}

/// Whether `path`, absolute and resolved, lies where the build may take
/// what it compiles and links against: the toolchain's root with its
/// closure laid over it, a `run` input's place, the line's compiler's, the
/// build's own.
fn placed(path: &str) -> bool {
    [ROOT, INPUTS, LLVM, SOURCE, BUILD].iter().any(|place| {
        path.strip_prefix(place)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

/// The name up to `.so` of the library or the object file an absolute
/// `path` is -- its file `<name>.so`, `<name>.so.<version>`, `<name>.a` or
/// `<name>.o`, which the linker takes by its path whatever it is called
/// -- or none.
fn library(path: &str) -> Option<&str> {
    let (_, file) = path.rsplit_once('/')?;
    let extension = std::path::Path::new(file).extension();
    if extension.is_some_and(|extension| extension == "a" || extension == "o") {
        return Some(file);
    }
    let end = file.find(".so")? + ".so".len();
    let (name, version) = file.split_at(end);
    let numbered = version
        .split('.')
        .skip(1)
        .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()));
    (name.len() > ".so".len() && (version.is_empty() || (version.starts_with('.') && numbered)))
        .then_some(name)
}

#[cfg(test)]
mod tests {
    use super::{Foreign, Record, Refused, foreign, held, library, resolved};

    /// Requirement: what meson's log says a build was given is held to the
    /// build's places -- pkg-config's answers, a check's command line and
    /// a `CMake` dependency's directories and libraries -- and nothing else
    /// of the log is read (REQ-BUILD-704; the coordinator's ruling of
    /// 2026-12-28 on the glib block). Technique: equivalence partitioning
    /// over the lines GLib's log has, quoted from it, and the lines it is
    /// not to read. Oracle: the places the plan lays.
    #[test]
    fn what_a_log_says_the_build_was_given_is_held_to_its_places() {
        let log = "Called: `/usr/bin/pkg-config --cflags mount` -> 0\nstdout:\n\
                   -I/usr/include/libmount -I/usr/include/blkid\n-----------\n\
                   Called: `/usr/bin/pkg-config --libs libffi` -> 0\nstdout:\n\
                   -L/usr/lib -lffi\n-----------\n\
                   Called: `/usr/bin/pkg-config --modversion mount` -> 0\nstdout:\n\
                   -L/usr/lib/unread\n\
                   Command line: `clang -L/inputs/pcre2/usr/lib -I/inputs/pcre2/usr/include \
                   /build/meson-private/tmp/testfile.c -o /build/meson-private/tmp/output.exe \
                   /usr/lib/x86_64-linux-gnu/libmount.so /usr/lib/x86_64-linux-gnu/libm.so \
                   /usr/lib/x86_64-linux-gnu/libunwind.so.1.0` -> 0\n\
                   Include Dirs:         ['/inputs/zlib-rs/usr/include']\n\
                   Libraries:            ['/inputs/zlib-rs/usr/lib/libz.so']\n\
                   libraries: =/usr/lib/llvm-19/lib/clang/19:/usr/lib/x86_64-linux-gnu\n \
                   /usr/bin/ld -L/usr/lib/gcc/x86_64-linux-gnu/14 \
                   /usr/libexec/gcc/x86_64-linux-gnu/14/liblto_plugin.so\n";
        let at = |found: &str, line| Foreign {
            found: found.to_owned(),
            record: Record::Log,
            line,
        };
        assert_eq!(
            foreign(log, ""),
            [
                at("-I/usr/include/libmount", 3),
                at("-I/usr/include/blkid", 3),
                at("-L/usr/lib", 7),
                at("/usr/lib/x86_64-linux-gnu/libmount.so", 12),
            ]
        );
        assert_eq!(
            at("-L/usr/lib", 7).to_string(),
            "-L/usr/lib (meson-log.txt, line 7)"
        );
        // An answer to a question of another program's is not read.
        assert_eq!(
            foreign(
                "Called: `/usr/bin/cmake --cflags x` -> 0\nstdout:\n-I/usr/include/x\n",
                ""
            ),
            []
        );
        // Each once, where it stands first.
        let twice = format!("{log}{log}");
        assert_eq!(foreign(&twice, ""), foreign(log, ""));
        // A log of the build's places alone holds: the closure's below the
        // toolchain's root among them, as pkg-config answers for it.
        assert_eq!(
            held(
                "Command line: `clang -I/source/glib -L/build -I/opt/llvm/lib/clang/23/include \
                 -I/sysroot/usr/include/libmount /sysroot/usr/lib/libmount.so \
                 /inputs/zlib-rs/usr/lib/libz.so` -> 0\n",
                ""
            ),
            Ok(())
        );
    }

    /// Requirement: what `build.ninja` compiles and links each target with
    /// is held as the log is, its own relative paths and other variables
    /// unread, and what a custom target runs held as well -- systemd's BPF
    /// programs are compiled so, with `-I/usr/include`. Technique:
    /// equivalence partitioning over lines quoted from GLib's `build.ninja`
    /// (2026-12-28), a `-isystem` of each spelling, a custom target's
    /// command, and the refusal said whole. Oracle: the places the plan lays.
    #[test]
    fn what_build_ninja_compiles_and_links_with_is_held_to_its_places() {
        let graph = "build gio/libgio.so: c_LINKER gio/a.o\n \
                     LINK_ARGS = -L/inputs/pcre2/usr/lib -Wl,--as-needed -shared \
                     '-Wl,-rpath,$$ORIGIN/../glib:/inputs/zlib-rs/usr/lib' \
                     -Wl,-rpath-link,/build/glib /inputs/zlib-rs/usr/lib/libz.so \
                     /usr/lib/x86_64-linux-gnu/libmount.so -lm\n\
                     build gio/a.o: c_COMPILER ../source/gio/a.c\n \
                     ARGS = -Igio -I../source/gio -I/inputs/zlib-rs/usr/include \
                     -I/usr/include/libmount '-DGIO_LAUNCH_DESKTOP=\"/usr/libexec/gio-launch-desktop\"' \
                     -isystem /usr/include/tss2 -isystem/opt/llvm/include\n \
                     DESC = Compiling -I/usr/include/unread\n \
                     COMMAND = /opt/llvm/bin/clang -target bpf -I/usr/include -c /source/a.bpf.c\n";
        let at = |found: &str, line| Foreign {
            found: found.to_owned(),
            record: Record::Graph,
            line,
        };
        let found = foreign("", graph);
        assert_eq!(
            found,
            [
                at("/usr/lib/x86_64-linux-gnu/libmount.so", 2),
                at("-I/usr/include/libmount", 4),
                at("-isystem /usr/include/tss2", 4),
                at("-I/usr/include", 6),
            ]
        );
        let refused = held("", graph).expect_err("refused");
        assert_eq!(refused, Refused(found));
        assert_eq!(
            refused.to_string(),
            "the build was given what it compiles or links against outside its closure's root, \
             its run inputs' places and the toolchain -- /usr/lib/x86_64-linux-gnu/libmount.so \
             (build.ninja, line 2); -I/usr/include/libmount (build.ninja, line 4); -isystem \
             /usr/include/tss2 (build.ninja, line 4); -I/usr/include (build.ninja, line 6): the \
             build environment's own files were found there"
        );
    }

    /// Requirement: a `CMake` dependency's lines are held as the rest of
    /// the log is -- its `Include Dirs:` as bare directories, its `Compiler
    /// Options:` and `Libraries:` as arguments. Technique: equivalence
    /// partitioning, each line with a place of the host's and one of an
    /// input's. Oracle: the places the plan lays.
    #[test]
    fn a_cmake_dependency_s_directories_options_and_libraries_are_held() {
        let log = "Include Dirs:         ['/inputs/zlib-rs/usr/include', '/usr/include/zlib']\n\
                   Compiler Options:     ['-I/usr/include/opts', '-DZ=1']\n\
                   Libraries:            ['/inputs/zlib-rs/usr/lib/libz.so', \
                   '/usr/lib/x86_64-linux-gnu/libz.so']\n\
                   Include Dirs:         []\n";
        let at = |found: &str, line| Foreign {
            found: found.to_owned(),
            record: Record::Log,
            line,
        };
        assert_eq!(
            foreign(log, ""),
            [
                at("/usr/include/zlib", 1),
                at("-I/usr/include/opts", 2),
                at("/usr/lib/x86_64-linux-gnu/libz.so", 3),
            ]
        );
    }

    /// Requirement: every spelling of a searched directory is read -- the
    /// flag and its directory as one word or two, `=` for the root, a
    /// directory quoted within the word, a linker's options through the
    /// compiler, rustc or `-Xlinker`, a run path's entries one by one but
    /// `$ORIGIN`'s, rustc's kind before a directory, a library or an object
    /// file by any name and a static one of the toolchain's names, and a
    /// path that leaves its place by `..` or is relative to the build
    /// directory. Technique: equivalence partitioning, one word of each
    /// spelling outside the places and one inside. Oracle: the places the
    /// plan lays, the path resolved by hand.
    #[test]
    fn every_spelling_of_a_searched_directory_is_read() {
        let graph = " ARGS = -I /usr/include/a -I /inputs/x/usr/include -L /usr/lib/b \
                     -idirafter /usr/include/c -iquote/usr/include/d -I=/usr/include/e \
                     -I\"/usr/include/f\" -isystem /inputs/x/usr/include -Iglib \
                     -I../source/glib -I../../usr/include/g -I/inputs/../usr/include/h -I..\n \
                     LINK_ARGS = -Wl,-L/usr/lib/i -Wl,-rpath-link,/usr/lib/j \
                     '-Wl,-rpath,$$ORIGIN/../k:$${ORIGIN}/l:/usr/lib/m' -Wl,-rpath=/build/n \
                     /inputs/../usr/lib/libo.so ../../usr/lib/libp.so.1 glib/libglib-2.0.so.0 \
                     /usr/lib/x86_64-linux-gnu/libm.so /usr/lib/libq.a /usr/lib/libm.a \
                     /usr/lib/r.so /usr/lib/crt1.o /libs.so -Wl,--library-path=/usr/lib/t \
                     -Wl,--rpath=/usr/lib/u -Wl,--rpath-link,/usr/lib/v -Wl,-R,/usr/lib/w \
                     -Wl,-R/usr/lib/x -Xlinker -rpath -Xlinker /usr/lib/y \
                     -Clink-arg=-Wl,-rpath,/usr/lib/z -Clink-arg=/usr/lib/libaa.so \
                     -Lnative=/usr/lib/bb -Lnative=/inputs/x/usr/lib -isystem-after /usr/include/cc \
                     -B/usr/lib/dd -Wl,-soname,libglib-2.0.so.0 -Wl,--version-script,/source/a.map \
                     -I -I\n";
        let said: Vec<String> = (foreign("", graph).iter())
            .map(|each| format!("{}@{}", each.found, each.line))
            .collect();
        assert_eq!(
            said,
            [
                "-I /usr/include/a@1",
                "-L /usr/lib/b@1",
                "-idirafter /usr/include/c@1",
                "-iquote/usr/include/d@1",
                "-I=/usr/include/e@1",
                "-I/usr/include/f@1",
                "-I../../usr/include/g@1",
                "-I/inputs/../usr/include/h@1",
                "-I..@1",
                "-L/usr/lib/i@2",
                "-rpath-link /usr/lib/j@2",
                "-rpath /usr/lib/m@2",
                "/inputs/../usr/lib/libo.so@2",
                "../../usr/lib/libp.so.1@2",
                "/usr/lib/libq.a@2",
                "/usr/lib/libm.a@2",
                "/usr/lib/r.so@2",
                "/usr/lib/crt1.o@2",
                "/libs.so@2",
                "--library-path=/usr/lib/t@2",
                "--rpath=/usr/lib/u@2",
                "--rpath-link /usr/lib/v@2",
                "-R /usr/lib/w@2",
                "-R/usr/lib/x@2",
                "-rpath /usr/lib/y@2",
                "-rpath /usr/lib/z@2",
                "/usr/lib/libaa.so@2",
                "-Lnative=/usr/lib/bb@2",
                "-isystem-after /usr/include/cc@2",
                "-B/usr/lib/dd@2",
            ]
        );
        assert_eq!(resolved("glib/./a/../b"), "/build/glib/b");
        assert_eq!(resolved("/../../usr"), "/usr");
    }

    /// Requirement: a library or an object file is known by its file's
    /// name -- `<name>.so` with or without its version, `<name>.a` or
    /// `<name>.o` -- and nothing else is taken for one. Technique: boundary values. Oracle: the ELF
    /// shared library and `ar` archive naming conventions.
    #[test]
    fn a_library_is_known_by_its_file_s_name() {
        assert_eq!(library("/usr/lib/libz.so"), Some("libz.so"));
        assert_eq!(library("/usr/lib/libatomic.so.1.2.0"), Some("libatomic.so"));
        assert_eq!(library("/usr/lib/libcmph.a"), Some("libcmph.a"));
        assert_eq!(library("/usr/lib/crti.o"), Some("crti.o"));
        assert_eq!(library("/usr/lib/z.so"), Some("z.so"));
        assert_eq!(library("/libz.so"), Some("libz.so"));
        for not in [
            "/usr/lib/libz.so.1.x",
            "/usr/lib/libz.so.",
            "/usr/lib/libz.sox",
            "/usr/lib/.so",
            "libz.so",
            "/usr/lib/libstdc++.so.6.0.36-gdb.py",
            "/usr/lib/libz.so.1..2",
            "/usr/lib/a.c",
            "/usr/lib/noextension",
        ] {
            assert_eq!(library(not), None, "{not}");
        }
    }
}
