// SPDX-License-Identifier: Apache-2.0
//
// From jaq 3.2.0's `src/cli.rs` by Michael Faerber, under the MIT licence,
// whose notice is in this crate's ATTRIBUTION.md; adopted and changed for
// atomos as roadmap M24.46 records.

//! Follows `jaq`: `src/cli.rs`; read by atomos-arguments, with no `--from`,
//! `--to`, `-L`, `--seq`, `--stream`, `--in-place` or interactive loop.
//!
//! jq's command line, read by atomos's one reader of command lines,
//! GNU's `getopt_long` (atomos-arguments): letters cluster, a long name is
//! taken by any prefix that names one option alone, options and operands
//! mix, `--` ends the options. jq's options that take two words --
//! `--arg NAME VALUE` and its kin -- take their second by the scanner's
//! one named departure from GNU's grammar, for jq alone
//! ([`Scanner::take_word`]).
//!
//! The first operand is the filter, or with `--from-file` the file it is
//! read from; the rest are the files the input is read from, or after
//! `--args` and `--jsonargs` the positional arguments.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use atomos_arguments::{Letter, Order, Refused, Scanner, Switch, Takes};

/// An option of jq's, as the scanner gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Key {
    NullInput,
    RawInput,
    Slurp,
    CompactOutput,
    RawOutput,
    RawOutputNul,
    JoinOutput,
    Ascii,
    SortKeys,
    ColourOutput,
    MonochromeOutput,
    Tab,
    Indent,
    Unbuffered,
    FromFile,
    Arg,
    ArgJson,
    SlurpFile,
    RawFile,
    Args,
    JsonArgs,
    ExitStatus,
    Version,
    Help,
}

/// A switch of the table: its letter, its long name, what it takes.
const fn switch(short: Option<u8>, long: &'static str, takes: Takes, key: Key) -> Switch<Key> {
    Switch {
        short: match short {
            Some(letter) => Some(Letter::new(letter)),
            None => None,
        },
        long: Some(long),
        takes,
        key,
    }
}

/// jq's options, in the order its help lists them.
const TABLE: &[Switch<Key>] = &[
    switch(Some(b'n'), "null-input", Takes::Nothing, Key::NullInput),
    switch(Some(b'R'), "raw-input", Takes::Nothing, Key::RawInput),
    switch(Some(b's'), "slurp", Takes::Nothing, Key::Slurp),
    switch(
        Some(b'c'),
        "compact-output",
        Takes::Nothing,
        Key::CompactOutput,
    ),
    switch(Some(b'r'), "raw-output", Takes::Nothing, Key::RawOutput),
    switch(None, "raw-output0", Takes::Nothing, Key::RawOutputNul),
    switch(Some(b'j'), "join-output", Takes::Nothing, Key::JoinOutput),
    switch(Some(b'a'), "ascii-output", Takes::Nothing, Key::Ascii),
    switch(Some(b'S'), "sort-keys", Takes::Nothing, Key::SortKeys),
    switch(
        Some(b'C'),
        "color-output",
        Takes::Nothing,
        Key::ColourOutput,
    ),
    switch(
        Some(b'M'),
        "monochrome-output",
        Takes::Nothing,
        Key::MonochromeOutput,
    ),
    switch(None, "tab", Takes::Nothing, Key::Tab),
    switch(None, "indent", Takes::Required, Key::Indent),
    switch(None, "unbuffered", Takes::Nothing, Key::Unbuffered),
    switch(Some(b'f'), "from-file", Takes::Nothing, Key::FromFile),
    switch(None, "arg", Takes::Required, Key::Arg),
    switch(None, "argjson", Takes::Required, Key::ArgJson),
    switch(None, "slurpfile", Takes::Required, Key::SlurpFile),
    switch(None, "rawfile", Takes::Required, Key::RawFile),
    switch(None, "args", Takes::Nothing, Key::Args),
    switch(None, "jsonargs", Takes::Nothing, Key::JsonArgs),
    switch(Some(b'e'), "exit-status", Takes::Nothing, Key::ExitStatus),
    switch(Some(b'V'), "version", Takes::Nothing, Key::Version),
    switch(Some(b'h'), "help", Takes::Nothing, Key::Help),
];

/// Whether output is coloured; of two given, the later in this order
/// holds whatever their order on the command line, as in jq (`-M` over
/// `-C`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub(crate) enum Colour {
    /// Where standard output is a terminal and `NO_COLOR` is not set.
    #[default]
    Terminal,
    /// Always (`--color-output`).
    Always,
    /// Never (`--monochrome-output`).
    Never,
}

/// How strings are written; of two given, the later in this order holds
/// whatever their order on the command line, as in jq (`-j` over `-r`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub(crate) enum Raw {
    /// As JSON.
    #[default]
    No,
    /// Their text, a newline after each output (`--raw-output`).
    Lines,
    /// Their text, nothing after each output (`--join-output`).
    Joined,
    /// Their text, a NUL after each output (`--raw-output0`).
    Nul,
}

/// What the operands after the filter are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Mode {
    /// Files to read the input from.
    #[default]
    Files,
    /// Positional arguments, strings (`--args`).
    Strings,
    /// Positional arguments, JSON texts (`--jsonargs`).
    Texts,
}

/// A positional argument, as given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Positional {
    /// A string (`--args`).
    String(String),
    /// A JSON text (`--jsonargs`).
    Text(String),
}

/// A variable a two-word option binds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Binding {
    /// `--arg NAME VALUE`: the string.
    String(String, String),
    /// `--argjson NAME TEXT`: the JSON text.
    Text(String, String),
    /// `--slurpfile NAME FILE`: the array of the file's JSON texts.
    Slurped(String, PathBuf),
    /// `--rawfile NAME FILE`: the file's text.
    Raw(String, PathBuf),
}

/// Where the filter comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Program {
    /// The operand itself.
    Given(String),
    /// The file the operand names (`--from-file`).
    File(PathBuf),
}

/// How each output is laid out. Of `--compact-output`, `--tab` and
/// `--indent`, the last given holds, as in jq 1.7.1 (`--tab -c` is compact,
/// `-c --tab` indented by tabs, `-c --indent 4` by four spaces), and
/// `--indent 0` is compact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Layout {
    /// Each output on one line, no white space.
    Compact,
    /// Indented by a tab a level.
    Tab,
    /// Indented by so many spaces a level, from 1 to 7.
    Spaces(usize),
}

impl Default for Layout {
    /// jq's: two spaces a level.
    fn default() -> Self {
        Self::Spaces(2)
    }
}

/// jq's command line, read.
#[expect(
    clippy::struct_excessive_bools,
    reason = "jq's switches, each an option of its own that the run reads as it is"
)]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Options {
    /// `--null-input`.
    pub(crate) null_input: bool,
    /// `--raw-input`.
    pub(crate) raw_input: bool,
    /// `--slurp`.
    pub(crate) slurp: bool,
    /// How strings are written.
    pub(crate) raw: Raw,
    /// `--ascii-output`.
    pub(crate) ascii: bool,
    /// `--sort-keys`.
    pub(crate) sort_keys: bool,
    /// Whether output is coloured.
    pub(crate) colour: Colour,
    /// How each output is laid out.
    pub(crate) layout: Layout,
    /// `--unbuffered`: output flushed after each value.
    pub(crate) unbuffered: bool,
    /// `--exit-status`.
    pub(crate) exit_status: bool,
    /// The filter; `.` where none is given.
    pub(crate) program: Option<Program>,
    /// The files the input is read from; standard input where none.
    pub(crate) files: Vec<PathBuf>,
    /// The variables the two-word options bind, in their order.
    pub(crate) bindings: Vec<Binding>,
    /// The positional arguments, `$ARGS.positional`.
    pub(crate) positional: Vec<Positional>,
    /// `--version`.
    pub(crate) version: bool,
    /// `--help`.
    pub(crate) help: bool,
}

atomos_error::error! {
    /// What is wrong with a command line.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) enum Error {
        /// A word the scanner refused, as glibc's getopt says it.
        #[error("{0}")]
        Refused(Refused),
        /// A two-word option without its second word.
        #[error("option '--{0}' requires two arguments")]
        Second(&'static str),
        /// `--indent` with no number from 0 to 7.
        #[error("cannot indent by '{0}': the indent is a number from 0 to 7")]
        Indent(String),
        /// A word that is not UTF-8 where jq takes text.
        #[error("'{0}' is not UTF-8")]
        Text(String),
    }
}

/// The text of `word`, which jq takes as text.
fn text(word: &OsStr) -> Result<String, Error> {
    word.to_str()
        .map(str::to_owned)
        .ok_or_else(|| Error::Text(String::from_utf8_lossy(word.as_bytes()).into_owned()))
}

/// The long name a two-word option is named by.
const fn long(key: Key) -> &'static str {
    match key {
        Key::ArgJson => "argjson",
        Key::SlurpFile => "slurpfile",
        Key::RawFile => "rawfile",
        _ => "arg",
    }
}

impl Options {
    /// The command line `words`, the program's name not among them.
    ///
    /// # Errors
    ///
    /// [`Error`]: the first word refused.
    pub(crate) fn read(words: &[OsString]) -> Result<Self, Error> {
        let mut options = Self::default();
        let mut mode = Mode::Files;
        let mut scanner = Scanner::new(TABLE, words, Order::Permute);
        while let Some(item) = scanner.next() {
            match item.map_err(Error::Refused)? {
                atomos_arguments::Item::Operand(word) => options.operand(mode, &word)?,
                atomos_arguments::Item::Option { key, argument, .. } => {
                    let argument = argument.unwrap_or_default();
                    match key {
                        Key::Args => mode = Mode::Strings,
                        Key::JsonArgs => mode = Mode::Texts,
                        Key::Arg | Key::ArgJson | Key::SlurpFile | Key::RawFile => {
                            let second = scanner.take_word().ok_or(Error::Second(long(key)))?;
                            options.bind(key, &argument, second)?;
                        }
                        Key::Indent => options.layout = indent(&argument)?,
                        flag => options.flag(flag),
                    }
                }
            }
        }
        Ok(options)
    }

    /// Takes an option that takes nothing.
    fn flag(&mut self, key: Key) {
        match key {
            Key::NullInput => self.null_input = true,
            Key::RawInput => self.raw_input = true,
            Key::Slurp => self.slurp = true,
            Key::CompactOutput => self.layout = Layout::Compact,
            Key::RawOutput => self.raw = self.raw.max(Raw::Lines),
            Key::RawOutputNul => self.raw = self.raw.max(Raw::Nul),
            Key::JoinOutput => self.raw = self.raw.max(Raw::Joined),
            Key::Ascii => self.ascii = true,
            Key::SortKeys => self.sort_keys = true,
            Key::ColourOutput => self.colour = self.colour.max(Colour::Always),
            Key::MonochromeOutput => self.colour = self.colour.max(Colour::Never),
            Key::Tab => self.layout = Layout::Tab,
            Key::Unbuffered => self.unbuffered = true,
            Key::FromFile => {
                if let Some(Program::Given(path)) = self.program.take() {
                    self.program = Some(Program::File(PathBuf::from(path)));
                } else {
                    self.program = Some(Program::File(PathBuf::new()));
                }
            }
            Key::ExitStatus => self.exit_status = true,
            Key::Version => self.version = true,
            _ => self.help = true,
        }
    }

    /// Takes a two-word option.
    fn bind(&mut self, key: Key, name: &OsStr, second: &OsStr) -> Result<(), Error> {
        let name = text(name)?;
        self.bindings.push(match key {
            Key::Arg => Binding::String(name, text(second)?),
            Key::ArgJson => Binding::Text(name, text(second)?),
            Key::SlurpFile => Binding::Slurped(name, PathBuf::from(second)),
            _ => Binding::Raw(name, PathBuf::from(second)),
        });
        Ok(())
    }

    /// Takes an operand: the filter first, then a file or a positional
    /// argument.
    fn operand(&mut self, mode: Mode, word: &OsStr) -> Result<(), Error> {
        match self.program {
            None => self.program = Some(Program::Given(text(word)?)),
            // `--from-file` before the filter's operand.
            Some(Program::File(ref path)) if path.as_os_str().is_empty() => {
                self.program = Some(Program::File(PathBuf::from(word)));
            }
            Some(_) => match mode {
                Mode::Files => self.files.push(PathBuf::from(word)),
                Mode::Strings => self.positional.push(Positional::String(text(word)?)),
                Mode::Texts => self.positional.push(Positional::Text(text(word)?)),
            },
        }
        Ok(())
    }
}

/// The layout `--indent`'s number names, from 0 to 7 as jq takes it, 0
/// being compact.
fn indent(argument: &OsStr) -> Result<Layout, Error> {
    let given = String::from_utf8_lossy(argument.as_bytes()).into_owned();
    match given.parse::<usize>() {
        Ok(0) => Ok(Layout::Compact),
        Ok(spaces @ 1..=7) => Ok(Layout::Spaces(spaces)),
        _ => Err(Error::Indent(given)),
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::{OsStr, OsString};
    use std::os::unix::ffi::OsStrExt;
    use std::path::PathBuf;

    use atomos_arguments::{Refused, Takes};

    use crate::command::options::{
        Binding, Colour, Error, Key, Layout, Options, Positional, Program, Raw, TABLE, switch,
    };

    fn read(words: &[&str]) -> Result<Options, Error> {
        let words: Vec<OsString> = words.iter().map(OsString::from).collect();
        Options::read(&words)
    }

    /// Verifies: REQ-JQ-3. Technique: partition. Oracle: specification
    /// (POSIX's utility syntax guidelines 5 and GNU's `getopt_long`:
    /// letters cluster, options and operands mix; jq's manual: the first
    /// operand the filter, the rest files).
    #[test]
    fn letters_cluster_and_options_mix_with_the_operands() {
        let options = read(&["-nr", ".a", "-S", "file", "--tab"]).expect("read");
        assert!(options.null_input);
        assert_eq!(options.raw, Raw::Lines);
        assert!(options.sort_keys);
        assert_eq!(options.layout, Layout::Tab);
        assert_eq!(options.program, Some(Program::Given(".a".to_owned())));
        assert_eq!(options.files, [PathBuf::from("file")]);
    }

    /// Verifies: REQ-JQ-3, REQ-JQ-4. Technique: partition, each switch
    /// that takes nothing. Oracle: specification (jq's manual, each
    /// option's own sentence).
    #[test]
    fn every_flag_sets_what_it_names() {
        let options = read(&[
            "-R",
            "-s",
            "-c",
            "-a",
            "-C",
            "-e",
            "-V",
            "-h",
            "--unbuffered",
            "--slurp",
        ])
        .expect("read");
        assert!(options.raw_input && options.slurp && options.ascii);
        assert_eq!(options.layout, Layout::Compact);
        assert_eq!(options.colour, Colour::Always);
        assert!(options.exit_status && options.version && options.help && options.unbuffered);
        let options = read(&["-M", "-j"]).expect("read");
        assert_eq!(options.colour, Colour::Never);
        assert_eq!(options.raw, Raw::Joined);
        assert_eq!(read(&["--raw-output0"]).expect("read").raw, Raw::Nul);
    }

    /// Verifies: REQ-JQ-4. Technique: decision-table, each order of two
    /// of the three layouts. Oracle: jq 1.7.1 as a black box, measured
    /// on a build VM (2026-12-29): the last of `-c`, `--tab` and
    /// `--indent` holds, `--indent 0` compact.
    #[test]
    fn of_the_layouts_the_last_given_holds() {
        let cases: [(&[&str], Layout); 13] = [
            (&[], Layout::Spaces(2)),
            (&["-c", "--tab"], Layout::Tab),
            (&["--tab", "-c"], Layout::Compact),
            (&["--tab", "--indent", "4"], Layout::Spaces(4)),
            (&["--indent", "4", "--tab"], Layout::Tab),
            (&["-c", "--indent", "4"], Layout::Spaces(4)),
            (&["--indent", "4", "-c"], Layout::Compact),
            (&["--indent", "0"], Layout::Compact),
            (&["--indent", "0", "--tab"], Layout::Tab),
            (&["--tab", "--indent", "0"], Layout::Compact),
            (&["--indent", "1"], Layout::Spaces(1)),
            (&["--indent", "0", "-c"], Layout::Compact),
            (&["-c", "--indent", "0"], Layout::Compact),
        ];
        for (words, layout) in cases {
            assert_eq!(read(words).expect("read").layout, layout, "{words:?}");
        }
    }

    /// Verifies: REQ-JQ-4. Technique: decision-table. Oracle: reference
    /// implementation (jq 1.7.1: `-M` holds over `-C`, `--raw-output0`
    /// over `-j` and `-j` over `-r`, in either order).
    #[test]
    fn of_two_output_switches_jq_s_stronger_holds_in_either_order() {
        let cases: [(&[&str], Colour, Raw); 8] = [
            (&["-C", "-M"], Colour::Never, Raw::No),
            (&["-M", "-C"], Colour::Never, Raw::No),
            (&["-r", "-j"], Colour::Terminal, Raw::Joined),
            (&["-j", "-r"], Colour::Terminal, Raw::Joined),
            (&["-r", "--raw-output0"], Colour::Terminal, Raw::Nul),
            (&["--raw-output0", "-r"], Colour::Terminal, Raw::Nul),
            (&["--raw-output0", "-j"], Colour::Terminal, Raw::Nul),
            (&["-C", "-r"], Colour::Always, Raw::Lines),
        ];
        for (words, colour, raw) in cases {
            let options = read(words).expect("read");
            assert_eq!((options.colour, options.raw), (colour, raw), "{words:?}");
        }
    }

    /// Verifies: REQ-JQ-3. Technique: partition, each two-word option
    /// whole and short of its second word. Oracle: specification (jq's
    /// manual: `--arg name value` and its kin), and jq 1.7.1 as a black box
    /// (`--arg a` refused with the status 2, measured 2026-12-29).
    #[test]
    fn a_two_word_option_takes_the_word_after_its_argument() {
        let options = read(&[
            "--arg",
            "a",
            "1",
            "--argjson",
            "b",
            "[2]",
            ".",
            "--slurpfile",
            "c",
            "f",
            "--rawfile",
            "d",
            "g",
        ])
        .expect("read");
        assert_eq!(
            options.bindings,
            [
                Binding::String("a".to_owned(), "1".to_owned()),
                Binding::Text("b".to_owned(), "[2]".to_owned()),
                Binding::Slurped("c".to_owned(), PathBuf::from("f")),
                Binding::Raw("d".to_owned(), PathBuf::from("g")),
            ]
        );
        assert_eq!(read(&["--arg", "a"]), Err(Error::Second("arg")));
        assert_eq!(read(&["--argjson", "a"]), Err(Error::Second("argjson")));
        assert_eq!(read(&["--slurpfile", "a"]), Err(Error::Second("slurpfile")));
        assert_eq!(read(&["--rawfile", "a"]), Err(Error::Second("rawfile")));
    }

    /// Verifies: REQ-JQ-3. Technique: partition. Oracle: specification
    /// (jq's manual: `--args` and `--jsonargs`, "remaining arguments are
    /// positional", into `$ARGS.positional`).
    #[test]
    fn after_args_and_jsonargs_the_operands_are_positional_arguments() {
        let options = read(&[".", "file", "--args", "x", "--jsonargs", "{}"]).expect("read");
        assert_eq!(options.files, [PathBuf::from("file")]);
        assert_eq!(
            options.positional,
            [
                Positional::String("x".to_owned()),
                Positional::Text("{}".to_owned())
            ]
        );
    }

    /// Verifies: REQ-JQ-3. Technique: partition, `-f` before and after
    /// its file. Oracle: specification (jq's manual: `--from-file file`,
    /// "read filter from the file rather than from a command line").
    #[test]
    fn from_file_takes_the_filter_s_operand_as_its_file_before_or_after_it() {
        let after = read(&["prog.jq", "-f", "input"]).expect("read");
        assert_eq!(after.program, Some(Program::File(PathBuf::from("prog.jq"))));
        assert_eq!(after.files, [PathBuf::from("input")]);
        let before = read(&["-f", "prog.jq", "input"]).expect("read");
        assert_eq!(
            before.program,
            Some(Program::File(PathBuf::from("prog.jq")))
        );
        assert_eq!(before.files, [PathBuf::from("input")]);
    }

    /// Verifies: REQ-JQ-4. Technique: boundary, 0 and 7 and the words
    /// beyond. Oracle: specification (jq's manual: `--indent n`, "no more
    /// than 7"), jq 1.7.1 as a black box (`--indent 0` writes compactly).
    #[test]
    fn the_indent_is_a_number_from_zero_to_seven() {
        assert_eq!(
            read(&["--indent", "7"]).expect("read").layout,
            Layout::Spaces(7)
        );
        assert_eq!(
            read(&["--indent", "1"]).expect("read").layout,
            Layout::Spaces(1)
        );
        assert_eq!(read(&["--indent=0"]).expect("read").layout, Layout::Compact);
        assert_eq!(read(&["--indent", "8"]), Err(Error::Indent("8".to_owned())));
        assert_eq!(read(&["--indent", "x"]), Err(Error::Indent("x".to_owned())));
    }

    /// Verifies: REQ-JQ-3, REQ-JQ-6. Technique: error-guessing. Oracle:
    /// specification (GNU's `getopt_long`: an unknown letter refused, a
    /// prefix naming one option taking it; jq's manual: a filter and the
    /// words `--arg` binds are text).
    #[test]
    fn a_refused_word_and_a_word_that_is_no_text_are_errors() {
        assert_eq!(
            read(&["-x"]),
            Err(Error::Refused(Refused::InvalidShort(b'x')))
        );
        assert!(
            read(&["--sort"])
                .expect("a prefix naming one option")
                .sort_keys
        );
        let invalid = OsStr::from_bytes(b"\xff").to_os_string();
        assert_eq!(
            Options::read(&[invalid]),
            Err(Error::Text("\u{fffd}".to_owned()))
        );
    }

    /// Verifies: REQ-JQ-3. Technique: partition. Oracle: relation (the
    /// table is made by `switch` at compile time; made again at run time,
    /// with a letter and without one, it is the same).
    #[test]
    fn the_table_s_switches_are_what_switch_makes() {
        assert_eq!(
            [
                switch(Some(b'n'), "null-input", Takes::Nothing, Key::NullInput),
                switch(None, "tab", Takes::Nothing, Key::Tab),
            ],
            [
                TABLE[0],
                TABLE
                    .iter()
                    .copied()
                    .find(|made| made.key == Key::Tab)
                    .unwrap_or(TABLE[0])
            ]
        );
    }
}
