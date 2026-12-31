// SPDX-License-Identifier: Apache-2.0

//! The first line of a script as Linux runs it (REQ-IMAGE-6): each case's
//! bytes written as an executable file and executed on the machine that runs
//! the test, and what its kernel ran -- the interpreter and the one optional
//! argument execve(2) hands it -- or the error it refused the file with, held
//! to its golden, `tests/golden/interpreter-lines/linux.txt`. That file is
//! the oracle the build's own reading of a line, `Shebang::of`, is held to:
//! what the kernel does, asked by running it, never read from its source.
//!
//! Every interpreter a case names is "show", a script of its own whose line
//! is `#!/usr/bin/printf %s\n`: the kernel runs printf with the format, the
//! interpreter as the case's line named it, the case's argument where it
//! hands one, and the case's path, and printf writes each of those on a line
//! of its own. A case's interpreter is named relative to the working
//! directory, which the kernel resolves it against, so that the golden's
//! bytes are the same on every machine; a copy of "show" lies there under
//! every name the case's line could give it (`interpreter_names`), so that
//! the kernel finds one wherever it ends the name, and which name it took is
//! what printf says.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::process::Stdio;

use atomos_syscall_process::Errno;
use atomos_testkit::timeout::Timeout;

use Part::{Run, Text};

/// The length the man page gives the text after `#!` that the kernel reads:
/// "Since Linux 5.1, the limit is 255 characters" (execve(2), NOTES); the
/// bytes past it are ignored. The long cases lie around it.
const READ_LIMIT: usize = 255;

/// The longest name of one component of a path, as Linux's file systems
/// take it (`NAME_MAX`): no interpreter can be placed under a longer one.
const NAME_MAX: usize = 255;

/// A run of this many of one byte, or more, is written in the golden in
/// its short form.
const SHORT_RUN: usize = 8;

/// The interpreter every case names, and whose name it prints: printf, given
/// a format that writes each word after it on a line of its own.
const SHOW: &[u8] = b"#!/usr/bin/printf %s\\n\n";

/// What the golden says before its cases: where it comes from and how its
/// lines are written.
const HEADER: &str = "\
# The first line of a script as Linux's execve(2) runs it: one case a line,
# made by running the kernel of the machine that ran the test (a Debian 13
# build VM). Each case's bytes were written as an executable file and
# executed; what the kernel ran, or the error it refused the file with, is
# written beside them. No kernel source was read to make it: the kernel was
# asked by running it.
#
# Made and held by atomos-engine's test target interpreter_lines, an oracle
# run with --ignored. Written anew, after a change of the cases or of the
# kernel, by
#   ATOMOS_BLESS=1 cargo test -p atomos-engine --test interpreter_lines -- --ignored
# (cargo xtask bless --ignored atomos-engine interpreter_lines), its
# difference read before it is committed.
#
# A case is one line:
#   <case> line <bytes> -> run <interpreter>
#   <case> line <bytes> -> run <interpreter> arg <argument>
#   <case> line <bytes> -> refused <error>
# <case> is the case's name: where it says at-<n>, <n> counts the bytes of
# the first line after #!. <bytes> are every byte the case's file holds,
# its first line and any that follow; <interpreter> is the name the kernel
# ran the interpreter by, as it handed it over; <argument> is the one
# optional argument it handed the interpreter, where it handed one; <error>
# is errno(3)'s name of what execve(2) failed with. Bytes are written
# escaped: a byte 0x21 to 0x7e as itself, but for a backslash, written \\\\,
# and > and {, written \\x3e and \\x7b; a space as itself, but as the last
# byte of its field, written \\x20; every other byte \\xNN, two lowercase
# hexadecimal digits; a run of 8 or more of one byte {<the byte,
# escaped>*<count>}, the count in decimal, a space within the braces as
# itself; and a field of no bytes {}.
";

/// A piece of a case's file.
#[derive(Debug, Clone, Copy)]
enum Part {
    /// These bytes.
    Text(&'static [u8]),
    /// This byte, this many times.
    Run(u8, usize),
}

/// The cases: a name each, the golden's key, and the bytes of its file.
///
/// They partition the line as execve(2) describes it, `#!interpreter
/// [optional-arg]`: the interpreter alone and with its argument, an
/// argument of several words, and spaces and tabs before the name, between
/// the name and the argument, inside the argument and after it; a line
/// without its newline; the forms that are no such line (`#!` alone or with
/// blanks only, `#` alone, an empty file, a file without `#!`); a NUL in the
/// name, in the argument and right after `#!`; a carriage return before the
/// newline; the other control bytes where blanks stand (a vertical tab, a
/// form feed); bytes outside ASCII in the name and the argument; and a
/// first line followed by others. The long ones lie on the boundaries of
/// the man page's limit, [`READ_LIMIT`] bytes after `#!`: an argument whose
/// text ends two before it, one before it, at it, one past it and two past
/// it, and far past it; a name that ends at those places, and one longer
/// than a name can be; blanks alone past the limit; a blank at the limit
/// with more after it; blanks before a name that reach it. The kernel that
/// made the golden ends its reading two bytes before the man page's limit,
/// so a name, an argument's blank and blanks before a name lie on that
/// place too, and one and two bytes before it; and a file that ends there,
/// or a byte before, without a newline. Blanks right before a NUL in the
/// argument are cases of their own.
///
/// One case is the control of the harness itself, `control-a-shell-script`:
/// see [`kernel_s_answer`].
const CASES: &[(&str, &[Part])] = &[
    ("alone", &[Text(b"#!show\n")]),
    ("one-argument", &[Text(b"#!show -x\n")]),
    ("argument-of-words", &[Text(b"#!show a b  c\n")]),
    ("space-before-name", &[Text(b"#! show\n")]),
    ("tab-before-name", &[Text(b"#!\tshow\n")]),
    ("blanks-before-name", &[Text(b"#! \t \tshow -x\n")]),
    ("tab-between", &[Text(b"#!show\t-x\n")]),
    ("blanks-between", &[Text(b"#!show \t \t-x\n")]),
    ("tab-inside-argument", &[Text(b"#!show a\tb\n")]),
    ("blanks-inside-argument", &[Text(b"#!show a \t b\n")]),
    ("space-after-argument", &[Text(b"#!show -x \n")]),
    ("blanks-after-argument", &[Text(b"#!show -x \t \t\n")]),
    ("blanks-after-name", &[Text(b"#!show \t \n")]),
    ("name-like-an-option", &[Text(b"#! -x\n")]),
    ("argument-with-a-hash", &[Text(b"#!show # a comment\n")]),
    ("no-newline", &[Text(b"#!show")]),
    ("no-newline-argument", &[Text(b"#!show -x")]),
    ("no-newline-blanks-after", &[Text(b"#!show -x \t ")]),
    ("no-newline-space-after-name", &[Text(b"#!show ")]),
    ("no-newline-blanks-after-name", &[Text(b"#!show \t ")]),
    ("no-newline-tab-after-name", &[Text(b"#!show\t")]),
    ("hash-bang-alone", &[Text(b"#!\n")]),
    ("hash-bang-no-newline", &[Text(b"#!")]),
    ("hash-bang-blanks", &[Text(b"#! \t \n")]),
    ("hash-bang-blanks-no-newline", &[Text(b"#! \t ")]),
    ("hash-bang-newline-then-name", &[Text(b"#!\nshow\n")]),
    ("hash-alone", &[Text(b"#\n")]),
    ("hash-no-newline", &[Text(b"#")]),
    ("empty", &[]),
    ("bang-hash", &[Text(b"!#show\n")]),
    ("space-before-hash-bang", &[Text(b" #!show\n")]),
    (
        "control-a-shell-script",
        &[Text(b"echo a shell ran this\n")],
    ),
    ("nul-in-name", &[Text(b"#!sh\0ow\n")]),
    ("nul-after-name", &[Text(b"#!show\0 -x\n")]),
    ("nul-after-blank", &[Text(b"#!show \0-x\n")]),
    ("nul-in-argument", &[Text(b"#!show a\0b\n")]),
    ("nul-after-hash-bang", &[Text(b"#!\0show\n")]),
    ("blanks-then-nul-after-name", &[Text(b"#!show \t \0-x\n")]),
    ("space-then-nul-in-argument", &[Text(b"#!show -x \0y\n")]),
    ("tab-then-nul-in-argument", &[Text(b"#!show -x\t\0y\n")]),
    (
        "blanks-then-nul-in-argument",
        &[Text(b"#!show a b \t \0c\n")],
    ),
    ("space-then-nul-ending-argument", &[Text(b"#!show -x \0\n")]),
    ("space-then-nul-no-newline", &[Text(b"#!show -x \0")]),
    ("space-then-nul-then-blanks", &[Text(b"#!show -x \0 \t\n")]),
    ("carriage-return-after-name", &[Text(b"#!show\r\n")]),
    ("carriage-return-after-argument", &[Text(b"#!show -x\r\n")]),
    ("carriage-return-between", &[Text(b"#!show\r-x\n")]),
    ("vertical-tab-before-name", &[Text(b"#!\x0bshow\n")]),
    ("vertical-tab-between", &[Text(b"#!show\x0b-x\n")]),
    ("form-feed-between", &[Text(b"#!show\x0c-x\n")]),
    ("form-feed-after-argument", &[Text(b"#!show -x\x0c\n")]),
    ("non-ascii-name", &[Text(b"#!sh\xc3\xb6w\n")]),
    ("non-utf-8-name", &[Text(b"#!\xff\xfe\n")]),
    ("non-ascii-argument", &[Text(b"#!show \xc3\xa4\xff\n")]),
    ("second-line", &[Text(b"#!show -x\n#!other -y\n")]),
    ("body-after-line", &[Text(b"#!show\necho a body\n")]),
    ("empty-second-line", &[Text(b"#!show\n\n")]),
    (
        "long-second-line",
        &[Text(b"#!show -x\n"), Run(b'z', 300), Text(b"\n")],
    ),
    // An argument whose text, "show " and its bytes, ends around the limit,
    // the newline right after it.
    (
        "argument-ends-at-253",
        &[Text(b"#!show "), Run(b'a', READ_LIMIT - 2 - 5), Text(b"\n")],
    ),
    (
        "argument-ends-at-254",
        &[Text(b"#!show "), Run(b'a', READ_LIMIT - 1 - 5), Text(b"\n")],
    ),
    (
        "argument-ends-at-255",
        &[Text(b"#!show "), Run(b'a', READ_LIMIT - 5), Text(b"\n")],
    ),
    (
        "argument-ends-at-256",
        &[Text(b"#!show "), Run(b'a', READ_LIMIT + 1 - 5), Text(b"\n")],
    ),
    (
        "argument-ends-at-257",
        &[Text(b"#!show "), Run(b'a', READ_LIMIT + 2 - 5), Text(b"\n")],
    ),
    (
        "argument-ends-at-300",
        &[Text(b"#!show "), Run(b'a', 300 - 5), Text(b"\n")],
    ),
    (
        "argument-ends-at-300-no-newline",
        &[Text(b"#!show "), Run(b'a', 300 - 5)],
    ),
    (
        "argument-ends-at-255-no-newline",
        &[Text(b"#!show "), Run(b'a', READ_LIMIT - 5)],
    ),
    // A file that ends at the place the kernel's reading ends, or one
    // byte before it, without a newline.
    (
        "argument-ends-at-253-no-newline",
        &[Text(b"#!show "), Run(b'a', READ_LIMIT - 2 - 5)],
    ),
    (
        "blanks-to-253-no-newline",
        &[
            Text(b"#!show "),
            Run(b'a', READ_LIMIT - 2 - 5 - 3),
            Text(b"   "),
        ],
    ),
    (
        "blanks-to-252-no-newline",
        &[
            Text(b"#!show "),
            Run(b'a', READ_LIMIT - 3 - 5 - 3),
            Text(b"   "),
        ],
    ),
    (
        "space-at-253-no-newline",
        &[
            Text(b"#!show "),
            Run(b'a', READ_LIMIT - 2 - 5 - 1),
            Text(b" "),
        ],
    ),
    (
        "tab-at-253-no-newline",
        &[
            Text(b"#!show "),
            Run(b'a', READ_LIMIT - 2 - 5 - 1),
            Text(b"\t"),
        ],
    ),
    (
        "name-ends-at-253-no-newline",
        &[Text(b"#!"), Run(b'n', READ_LIMIT - 2)],
    ),
    (
        "name-ends-at-252-no-newline",
        &[Text(b"#!"), Run(b'n', READ_LIMIT - 3)],
    ),
    (
        "name-and-blanks-to-253-no-newline",
        &[Text(b"#!"), Run(b'n', READ_LIMIT - 2 - 3), Text(b" \t ")],
    ),
    (
        "name-and-argument-to-253-no-newline",
        &[Text(b"#!"), Run(b'n', READ_LIMIT - 2 - 3), Text(b" -x")],
    ),
    (
        "name-and-argument-to-252-no-newline",
        &[Text(b"#!"), Run(b'n', READ_LIMIT - 3 - 3), Text(b" -x")],
    ),
    (
        "blanks-before-name-to-253-no-newline",
        &[Text(b"#!"), Run(b' ', READ_LIMIT - 2 - 4), Text(b"show")],
    ),
    (
        "argument-of-words-ends-at-256",
        &[
            Text(b"#!show a b "),
            Run(b'c', READ_LIMIT + 1 - 9 - 2),
            Text(b" d\n"),
        ],
    ),
    // A name that ends around the limit, alone and with an argument after.
    (
        "name-ends-at-253",
        &[Text(b"#!"), Run(b'n', READ_LIMIT - 2), Text(b"\n")],
    ),
    (
        "name-ends-at-254",
        &[Text(b"#!"), Run(b'n', READ_LIMIT - 1), Text(b"\n")],
    ),
    (
        "name-ends-at-255",
        &[Text(b"#!"), Run(b'n', READ_LIMIT), Text(b"\n")],
    ),
    (
        "name-ends-at-256",
        &[Text(b"#!"), Run(b'n', READ_LIMIT + 1), Text(b"\n")],
    ),
    (
        "name-ends-at-257",
        &[Text(b"#!"), Run(b'n', READ_LIMIT + 2), Text(b"\n")],
    ),
    (
        "name-ends-at-300",
        &[Text(b"#!"), Run(b'n', 300), Text(b"\n")],
    ),
    (
        "name-ends-at-300-no-newline",
        &[Text(b"#!"), Run(b'n', 300)],
    ),
    (
        "name-ends-at-251-then-argument",
        &[Text(b"#!"), Run(b'n', READ_LIMIT - 4), Text(b" -x\n")],
    ),
    (
        "name-ends-at-252-then-argument",
        &[Text(b"#!"), Run(b'n', READ_LIMIT - 3), Text(b" -x\n")],
    ),
    (
        "name-ends-at-253-then-argument",
        &[Text(b"#!"), Run(b'n', READ_LIMIT - 2), Text(b" -x\n")],
    ),
    (
        "name-ends-at-254-then-argument",
        &[Text(b"#!"), Run(b'n', READ_LIMIT - 1), Text(b" -x\n")],
    ),
    (
        "name-ends-at-255-then-argument",
        &[Text(b"#!"), Run(b'n', READ_LIMIT), Text(b" -x\n")],
    ),
    // Blanks before the name that reach the limit.
    (
        "blanks-before-name-ending-at-253",
        &[Text(b"#!"), Run(b' ', READ_LIMIT - 2 - 4), Text(b"show\n")],
    ),
    (
        "blanks-before-name-ending-at-254",
        &[Text(b"#!"), Run(b' ', READ_LIMIT - 1 - 4), Text(b"show\n")],
    ),
    (
        "blanks-before-name-ending-at-255",
        &[Text(b"#!"), Run(b' ', READ_LIMIT - 4), Text(b"show\n")],
    ),
    (
        "blanks-before-name-ending-at-256",
        &[Text(b"#!"), Run(b' ', READ_LIMIT + 1 - 4), Text(b"show\n")],
    ),
    (
        "blanks-before-name-past-limit",
        &[Text(b"#!"), Run(b' ', READ_LIMIT + 5), Text(b"show\n")],
    ),
    (
        "blanks-only-past-limit",
        &[Text(b"#!"), Run(b' ', 300), Text(b"\n")],
    ),
    // Blanks around the limit after an argument.
    (
        "blanks-after-argument-to-300",
        &[Text(b"#!show -x"), Run(b' ', 300 - 7), Text(b"\n")],
    ),
    (
        "blanks-from-255-after-argument",
        &[
            Text(b"#!show "),
            Run(b'a', READ_LIMIT - 5 - 1),
            Run(b' ', 20),
            Text(b"\n"),
        ],
    ),
    (
        "space-at-253-then-more",
        &[
            Text(b"#!show "),
            Run(b'a', READ_LIMIT - 5 - 3),
            Text(b" bbbb\n"),
        ],
    ),
    (
        "space-at-254-then-more",
        &[
            Text(b"#!show "),
            Run(b'a', READ_LIMIT - 5 - 2),
            Text(b" bbbb\n"),
        ],
    ),
    (
        "space-at-255-then-more",
        &[
            Text(b"#!show "),
            Run(b'a', READ_LIMIT - 5 - 1),
            Text(b" bbbb\n"),
        ],
    ),
    (
        "space-at-256-then-more",
        &[
            Text(b"#!show "),
            Run(b'a', READ_LIMIT - 5),
            Text(b" bbbb\n"),
        ],
    ),
    (
        "tab-at-255-then-more",
        &[
            Text(b"#!show "),
            Run(b'a', READ_LIMIT - 5 - 1),
            Text(b"\tbbbb\n"),
        ],
    ),
    (
        "blanks-across-limit-then-more",
        &[
            Text(b"#!show "),
            Run(b'a', READ_LIMIT - 5 - 5),
            Run(b' ', 10),
            Text(b"b\n"),
        ],
    ),
    (
        "newline-at-255-then-more",
        &[
            Text(b"#!show "),
            Run(b'a', READ_LIMIT - 5 - 1),
            Text(b"\nbbbb\n"),
        ],
    ),
];

/// What the kernel did with a case's file.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Answer {
    /// It ran the interpreter, named so, with the argument where it handed
    /// one.
    Ran {
        /// The interpreter's name, as the kernel handed it over.
        interpreter: Vec<u8>,
        /// The one optional argument, where the kernel handed one over.
        argument: Option<Vec<u8>>,
    },
    /// It refused the file, with this error: errno(3)'s name.
    Refused(&'static str),
}

/// The bytes of a case's file.
fn bytes_of(parts: &[Part]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for part in parts {
        match *part {
            Text(text) => bytes.extend_from_slice(text),
            Run(byte, count) => bytes.extend(std::iter::repeat_n(byte, count)),
        }
    }
    bytes
}

/// Every name the kernel could take for the interpreter of a file that
/// starts with `#!`: each run of the first line's bytes after `#!` -- from
/// right after it, from after the spaces and tabs there, and from after
/// every control byte and space there -- up to [`NAME_MAX`] bytes, as far
/// as a NUL or a slash, which no name of a file holds. A name of this
/// test's own, never the kernel's reading of a line: it only places "show"
/// wherever the kernel could look.
fn interpreter_names(bytes: &[u8]) -> BTreeSet<Vec<u8>> {
    let mut names = BTreeSet::new();
    let Some(text) = bytes.strip_prefix(b"#!") else {
        return names;
    };
    let line = text.split(|&byte| byte == b'\n').next().unwrap_or_default();
    let after = |blank: fn(u8) -> bool| line.iter().take_while(|&&byte| blank(byte)).count();
    let starts = [
        0,
        after(|byte| byte == b' ' || byte == b'\t'),
        after(|byte| (1..=b' ').contains(&byte)),
    ];
    for start in starts {
        for end in start + 1..=line.len().min(start + NAME_MAX) {
            let name = &line[start..end];
            if name.contains(&0) || name.contains(&b'/') {
                break;
            }
            if name != b"." && name != b".." {
                names.insert(name.to_vec());
            }
        }
    }
    names
}

/// What the kernel does with the file at `script`, executed with
/// `directory` as its working directory and no argument but its own path.
///
/// The file is executed by `std::process::Command`, which on Linux with
/// glibc starts a program by `posix_spawnp(3)`, whose child calls
/// `execve(2)` and hands back the error it failed with. A file the kernel
/// refuses as no program it can run fails with `ENOEXEC`. Where the
/// standard library cannot spawn so, it forks and calls glibc's
/// `execvp(3)` instead, which on `ENOEXEC` runs `/bin/sh` on the file: what
/// this test recorded would then be the shell's answer, not the kernel's.
/// The case `control-a-shell-script`, a file without `#!` that is a shell's
/// script (it prints a line), proves which happened: the test asserts it is
/// refused with `ENOEXEC`, which only the kernel answers -- a shell would
/// have run it and printed. Every refusal recorded is so the kernel's own.
fn kernel_s_answer(script: &Path, directory: &Path) -> Answer {
    let child = match atomos_testkit::run::command(script)
        .current_dir(directory)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(error) => {
            let word = Errno::from_io_error(&error).and_then(Errno::word);
            return Answer::Refused(word.unwrap_or_else(|| {
                panic!(
                    "{} failed with no error errno(3) names: {}",
                    script.display(),
                    atomos_error::said(&error)
                )
            }));
        }
    };
    // Its end waited for within its deadline, killed past it; what it says,
    // a few lines, fits in its pipes meanwhile.
    let ended = atomos_testkit::run::ended(&child, Timeout::Start).unwrap_or_else(|error| {
        panic!(
            "{} was not waited for: {}",
            script.display(),
            atomos_error::said(&error)
        )
    });
    assert!(
        ended,
        "{} did not end within {:?}",
        script.display(),
        Timeout::Start.duration()
    );
    let output = child.wait_with_output().unwrap_or_else(|error| {
        panic!(
            "{} was not read to its end: {}",
            script.display(),
            atomos_error::said(&error)
        )
    });
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{} ran, and its interpreter failed ({}): {said:?}, {:?}",
        script.display(),
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    // printf ends each word with a newline: the last piece is empty, the
    // one before it the script's path, and before it the interpreter and
    // the argument the kernel handed over.
    let mut words: Vec<&[u8]> = output.stdout.split(|&byte| byte == b'\n').collect();
    let (end, path) = (words.pop(), words.pop());
    assert_eq!(
        (end, path),
        (Some(&b""[..]), Some(script.as_os_str().as_bytes())),
        "{} ran an interpreter that printed {said:?}, not its words and the script",
        script.display()
    );
    match words.as_slice() {
        [interpreter] => Answer::Ran {
            interpreter: interpreter.to_vec(),
            argument: None,
        },
        [interpreter, argument] => Answer::Ran {
            interpreter: interpreter.to_vec(),
            argument: Some(argument.to_vec()),
        },
        _ => panic!(
            "{} ran an interpreter that printed {said:?}: one or two words before the script \
             are the kernel's",
            script.display()
        ),
    }
}

/// `bytes` written as the golden's header says, one field.
fn escape(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "{}".to_owned();
    }
    let mut escaped = String::new();
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        let run = bytes[at..].iter().take_while(|&&next| next == byte).count();
        if run >= SHORT_RUN {
            let byte = escape_byte(byte, false);
            write!(escaped, "{{{byte}*{run}}}").expect("written to a string");
        } else {
            for each in at..at + run {
                escaped.push_str(&escape_byte(byte, each + 1 == bytes.len()));
            }
        }
        at += run;
    }
    escaped
}

/// One byte written as the golden's header says, `last` where it ends its
/// field.
fn escape_byte(byte: u8, last: bool) -> String {
    match byte {
        b'\\' => "\\\\".to_owned(),
        b' ' if !last => " ".to_owned(),
        b'>' | b'{' => format!("\\x{byte:02x}"),
        b'!'..=b'~' => char::from(byte).to_string(),
        _ => format!("\\x{byte:02x}"),
    }
}

/// Verifies: REQ-IMAGE-6, the oracle the build's reading of a script's
/// first line is held to. Technique: equivalence partitioning of the line
/// as execve(2) describes it -- its name, its argument, the blanks around
/// them, the bytes that end them -- and boundary value analysis around the
/// man page's limit of 255 bytes after `#!`, at it, one and two before and
/// after it, and far past it ([`CASES`]). Oracle: reference -- the kernel
/// of the machine that runs the test, asked by executing each file, and
/// printf, the interpreter's interpreter, saying what it was handed; the
/// control case proves the answer is the kernel's, not a shell's.
#[test]
#[ignore = "an oracle: needs the machine's kernel and /usr/bin/printf, and the mechanism stage runs it"]
fn the_kernel_runs_each_interpreter_line_as_its_golden_says() {
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let (interpreters, scripts) = (
        directory.path().join("interpreters"),
        directory.path().join("scripts"),
    );
    std::fs::create_dir(&interpreters).expect("the interpreters' directory");
    std::fs::create_dir(&scripts).expect("the scripts' directory");
    let show = interpreters.join("show");
    atomos_testkit_programs::executable::write(&show, SHOW, 0o755);
    let names: BTreeSet<Vec<u8>> = (CASES.iter())
        .flat_map(|(_, parts)| interpreter_names(&bytes_of(parts)))
        .filter(|name| name.as_slice() != b"show")
        .collect();
    for name in names {
        let copy = interpreters.join(OsStr::from_bytes(&name));
        atomos_testkit::links::hard(&show, &copy).unwrap_or_else(|error| {
            panic!(
                "show is not placed as {}: {}",
                copy.display(),
                atomos_error::said(&error)
            )
        });
    }
    let mut lines = HEADER.to_owned();
    for (name, parts) in CASES {
        let bytes = bytes_of(parts);
        let script = scripts.join(name);
        atomos_testkit_programs::executable::write(&script, &bytes, 0o755);
        let answer = kernel_s_answer(&script, &interpreters);
        if *name == "control-a-shell-script" {
            assert_eq!(
                answer,
                Answer::Refused("ENOEXEC"),
                "a file without #! is refused by the kernel; any other answer is a shell's"
            );
        }
        let said = match answer {
            Answer::Ran {
                interpreter,
                argument: None,
            } => format!("run {}", escape(&interpreter)),
            Answer::Ran {
                interpreter,
                argument: Some(argument),
            } => format!("run {} arg {}", escape(&interpreter), escape(&argument)),
            Answer::Refused(name) => format!("refused {name}"),
        };
        writeln!(lines, "{name} line {} -> {said}", escape(&bytes)).expect("written to a string");
    }
    atomos_testkit::golden::held(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/interpreter-lines/linux.txt"),
        lines,
    );
}
