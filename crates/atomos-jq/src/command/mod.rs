// SPDX-License-Identifier: Apache-2.0
//
// From jaq 3.2.0's `src/main.rs` and `src/filter.rs` and jaq-all 0.4.0's
// `src/lib.rs` by Michael Faerber, under the MIT licence, whose notice is in
// this crate's ATTRIBUTION.md; adopted and changed for atomos as roadmap
// M24.46 records.

//! Follows `jaq`: `src/filter.rs`, `src/main.rs`; `jaq-all`: `src/lib.rs`; the
//! run a library function over an explicit context, with jq's statuses and
//! output styles.
//!
//! The command `jq`: its command line read, its filter compiled, its input
//! read and every output written, as a library function over an explicit
//! [`Context`] -- standard input, output and error, whether output is a
//! terminal, and the environment -- with no state of the process's but the
//! clock and the local time zone (`now`, `localtime`, `strflocaltime`,
//! `strptime`'s `%Z`), which jq too reads from the system: the zone from
//! the process's `TZ` and the system's zone files, not the context's
//! environment.
//!
//! Exit statuses are jq's: 0, or with `--exit-status` 1 where the last
//! output was `false` or `null` and 4 where there was none; 2 for a
//! command line or an input jq cannot read; 3 for a filter that does not
//! compile; 5 for an error a filter raised; and the status `halt` and
//! `halt_error` name.

mod data;
mod options;
mod reports;

use std::cell::RefCell;
use std::ffi::OsString;
use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use atomos_json::{Colours, Deserializer, Style};
use serde::Deserialize as _;

use crate::language::compile::Compiler;
use crate::language::load::{File, Loader};
use crate::language::{Ctx, ValT as _, Vars};
use crate::library::input::RcIter;
use crate::value::serde::Written;
use crate::value::{Error, Map, Value, ValueResult};
use data::{Data, Filter, Inputs, Kind};
use options::{Binding, Colour, Layout, Options, Positional, Program, Raw};

/// What a run of `jq` reads, writes and is told: its standard streams,
/// whether its output is a terminal, and its environment.
pub struct Context<'a> {
    /// Standard input.
    pub input: &'a mut dyn Read,
    /// Standard output.
    pub output: &'a mut dyn Write,
    /// Standard error.
    pub error: &'a mut dyn Write,
    /// Whether standard output is a terminal: output is coloured there
    /// unless `NO_COLOR` is set or an option says otherwise.
    pub terminal: bool,
    /// The environment, `$ENV`, in the order the process was given it.
    pub environment: &'a [(OsString, OsString)],
}

impl std::fmt::Debug for Context<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Context")
            .field("terminal", &self.terminal)
            .field("environment", &self.environment)
            .finish_non_exhaustive()
    }
}

/// The program's name, as diagnostics begin.
const PROGRAM: &str = "jq";

/// What ended a run early, with its status.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Ended {
    /// The command line, or an input or file jq cannot read: 2.
    Usage(String),
    /// A filter that does not compile, its reports said: 3.
    Compile(String),
    /// An error a filter raised: 5.
    Raised(String),
    /// `halt` or `halt_error`, with the status it names.
    Halted(i32),
    /// Standard output closed or failing: nothing more is said.
    Output,
}

/// Runs `jq` with `words`, the program's name not among them, in
/// `context`, and gives its exit status.
pub fn run(words: &[OsString], context: &mut Context<'_>) -> u8 {
    let ended = match Options::read(words) {
        Ok(options) if options.help => write_all(context.output, HELP.as_bytes()),
        Ok(options) if options.version => write_all(
            context.output,
            format!(
                "{}, from jaq 3.2.0\n",
                atomos_version::Identity::of(PROGRAM)
            )
            .as_bytes(),
        ),
        Ok(options) => main(&options, context),
        Err(error) => Err(Ended::Usage(format!(
            "{}\nTry '{PROGRAM} --help' for more information.",
            atomos_error::said(&error)
        ))),
    };
    match ended {
        Ok(status) => status,
        Err(Ended::Output) => 2,
        Err(Ended::Halted(status)) => u8::try_from(status.rem_euclid(256)).unwrap_or(5),
        Err(Ended::Usage(message)) => say(context.error, &message, 2),
        Err(Ended::Compile(message)) => say(context.error, &message, 3),
        Err(Ended::Raised(message)) => say(context.error, &message, 5),
    }
}

/// Whether `filter` compiles as `jq` compiles it -- lexed, parsed within
/// its nesting's bound and compiled with every definition and native filter
/// of the command and `$ENV` -- never run: the reader of filters alone, as
/// its fuzz target asks (`compile_jq_filter`).
#[must_use]
pub fn compiles(filter: &str) -> bool {
    compile(filter, "<top-level>", &["$ENV".to_owned()]).is_ok()
}

/// Runs `run` on a thread of `stack` bytes, the program's own, and gives
/// its status: 5 where the run panicked, and 2, said on `error`, where no
/// such thread could be started.
pub fn on_a_thread(
    stack: usize,
    run: impl FnOnce() -> u8 + Send + 'static,
    error: &mut dyn Write,
) -> u8 {
    let builder = std::thread::Builder::new().name(PROGRAM.to_owned());
    match builder.stack_size(stack).spawn(run) {
        Ok(running) => running.join().unwrap_or(5),
        Err(cause) => {
            let why = atomos_error::said(&cause);
            say(error, &format!("cannot start its run: {why}"), 2)
        }
    }
}

/// Says `message` on standard error after the program's name, and gives
/// `status`.
fn say(error: &mut dyn Write, message: &str, status: u8) -> u8 {
    // Standard error failing leaves nothing to say it on.
    let _ = writeln!(error, "{PROGRAM}: {message}");
    status
}

/// Writes `bytes` to standard output: the status 0, or the end of a run
/// whose output failed.
fn write_all(output: &mut dyn Write, bytes: &[u8]) -> Result<u8, Ended> {
    output
        .write_all(bytes)
        .and_then(|()| output.flush())
        .map_err(|_| Ended::Output)?;
    Ok(0)
}

/// The run itself, once the command line is read.
fn main(options: &Options, context: &mut Context<'_>) -> Result<u8, Ended> {
    let (code, path) = match &options.program {
        None => (".".to_owned(), "<top-level>".to_owned()),
        Some(Program::Given(code)) => (code.clone(), "<top-level>".to_owned()),
        Some(Program::File(path)) => (read_text(path)?, path.display().to_string()),
    };
    let mut names = Vec::new();
    let mut values = Vec::new();
    for (name, value) in bindings(options)? {
        names.push(format!("${name}"));
        values.push(value);
    }
    names.push("$ENV".to_owned());
    let environment = environment(context.environment);
    values.push(environment.clone());
    let filter = compile(&code, &path, &names)?;
    let style = OutputStyle::of(options, context);
    let messages: RefCell<&mut dyn Write> = RefCell::new(&mut *context.error);
    let filename = RefCell::new(Value::Null);
    let unopened = RefCell::new(Vec::new());
    let sources = RcIter::new(Sources::new(
        options,
        &mut *context.input,
        &filename,
        &unopened,
    ));
    let inputs: &Inputs<'_> = &sources;
    let data = Data {
        lut: &filter.lut,
        inputs,
        filename: &filename,
        environment,
        messages: &messages,
    };
    let context_output: &mut dyn Write = context.output;
    let mut last = None;
    // The run of one input: whether it ended by an error the filter raised,
    // which is said and ends that input's run alone, as in jq.
    let mut each = |input: Value| -> Result<bool, Ended> {
        let ctx = Ctx::<Kind>::new(&data, Vars::new(values.iter().cloned()));
        for output in filter.id.run((ctx, input)) {
            match output {
                Ok(value) => {
                    last = Some(value.as_bool());
                    style.write(context_output, &value)?;
                }
                Err(exception) => match exception.get_error() {
                    Ok(error) => {
                        let error =
                            raised(filename.borrow().as_text_or("<stdin>"), error.into_val());
                        say(&mut **messages.borrow_mut(), &error, 5);
                        return Ok(true);
                    }
                    Err(exception) => {
                        return Err(Ended::Halted(exception.get_halt().unwrap_or(5)));
                    }
                },
            }
        }
        Ok(false)
    };
    // Says each file that could not be opened since it was last asked, as
    // jq says it, before what follows it.
    let mut any_unopened = false;
    let mut say_unopened = || {
        for message in unopened.borrow_mut().drain(..) {
            say(&mut **messages.borrow_mut(), &message, 2);
            any_unopened = true;
        }
    };
    let mut ran = Ok(false);
    if options.null_input {
        ran = each(Value::Null);
    } else if options.slurp {
        ran = slurp(options, inputs).and_then(&mut each);
    } else {
        for input in inputs {
            say_unopened();
            ran = input.map_err(unreadable).and_then(&mut each);
            if ran.is_err() {
                break;
            }
        }
    }
    say_unopened();
    let failed = ran?;
    context_output.flush().map_err(|_| Ended::Output)?;
    // jq's status is 2 where a file named could not be opened, else the
    // last input's: 5 where its run raised an error.
    Ok(match (failed, options.exit_status, last) {
        _ if any_unopened => 2,
        (true, ..) => 5,
        (false, false, _) | (false, true, Some(true)) => 0,
        (false, true, None) => 4,
        (false, true, Some(false)) => 1,
    })
}

/// The end of a run whose input could not be read.
fn unreadable(error: Error) -> Ended {
    // Every error of reading is made of a text (`Error::str`).
    Ended::Usage(format!("error: {}", error.into_val().as_text_or("")))
}

/// What is said of an error a filter raised while reading `filename`: a
/// string's own text, any other value as JSON, as jq says them.
fn raised(filename: &str, error: Value) -> String {
    match error {
        Value::String(text) => format!("error (at {filename}): {text}"),
        value => format!("error (at {filename}) (not a string): {value}"),
    }
}

/// The inputs as one value: an array of every value read, or with
/// `--raw-input` the whole text as one string.
fn slurp(options: &Options, inputs: &Inputs<'_>) -> Result<Value, Ended> {
    let values = inputs
        .map(|input| input.map_err(unreadable))
        .collect::<Result<Vec<_>, _>>()?;
    if options.raw_input {
        // Each source is read as one string (`Reading::Text`).
        Ok(Value::from(
            values
                .iter()
                .map(|value| value.as_text_or(""))
                .collect::<String>(),
        ))
    } else {
        Ok(values.into_iter().collect())
    }
}

/// The text of the file at `path`.
fn read_text(path: &Path) -> Result<String, Ended> {
    fs::read_to_string(path).map_err(|error| {
        let why = atomos_error::said(&error);
        Ended::Usage(format!("error: could not open {}: {why}", path.display()))
    })
}

/// The variables the two-word options bind, and `$ARGS`, in their order.
fn bindings(options: &Options) -> Result<Vec<(String, Value)>, Ended> {
    let mut bound = Vec::new();
    for binding in &options.bindings {
        bound.push(match binding {
            Binding::String(name, text) => (name.clone(), Value::from(text.as_str())),
            Binding::Text(name, text) => (
                name.clone(),
                read_one(text).map_err(|error| {
                    let why = atomos_error::said(&error);
                    Ended::Usage(format!("--argjson {name}: invalid JSON text passed: {why}"))
                })?,
            ),
            Binding::Slurped(name, path) => {
                let text = read_text(path)?;
                (
                    name.clone(),
                    read_many(&text)
                        .map_err(|error| {
                            let why = atomos_error::said(&error);
                            Ended::Usage(format!(
                                "--slurpfile {name}: invalid JSON text in {}: {why}",
                                path.display()
                            ))
                        })?
                        .into_iter()
                        .collect(),
                )
            }
            Binding::Raw(name, path) => (name.clone(), Value::from(read_text(path)?)),
        });
    }
    let positional = options
        .positional
        .iter()
        .map(|positional| match positional {
            Positional::String(text) => Ok(Value::from(text.as_str())),
            Positional::Text(text) => read_one(text).map_err(|error| {
                let why = atomos_error::said(&error);
                Ended::Usage(format!("--jsonargs: invalid JSON text passed: {why}"))
            }),
        })
        .collect::<Result<Value, Ended>>()?;
    let named: Map = bound
        .iter()
        .map(|(name, value)| (Rc::from(name.as_str()), value.clone()))
        .collect();
    let arguments: Map = [
        (Rc::from("positional"), positional),
        (Rc::from("named"), Value::object(named)),
    ]
    .into_iter()
    .collect();
    bound.push(("ARGS".to_owned(), Value::object(arguments)));
    Ok(bound)
}

/// The one JSON text `text` is.
fn read_one(text: &str) -> Result<Value, atomos_json::Error> {
    let mut deserializer = Deserializer::from_slice(text.as_bytes()).numbers_as_written();
    let value = Value::deserialize(&mut deserializer)?;
    deserializer.end()?;
    Ok(value)
}

/// Every JSON text of `text`, one after another.
fn read_many(text: &str) -> Result<Vec<Value>, atomos_json::Error> {
    Deserializer::from_slice(text.as_bytes())
        .numbers_as_written()
        .into_stream::<Value>()
        .collect()
}

/// The environment as an object, `$ENV`: each variable's name and value,
/// as text where they are not UTF-8.
fn environment(variables: &[(OsString, OsString)]) -> Value {
    Value::object(
        variables
            .iter()
            .map(|(name, value)| {
                (
                    Rc::from(String::from_utf8_lossy(name.as_bytes()).as_ref()),
                    Value::from(String::from_utf8_lossy(value.as_bytes()).into_owned()),
                )
            })
            .collect(),
    )
}

/// The filter `code` from `path`, compiled with the variables `names`.
fn compile(code: &str, path: &str, names: &[String]) -> Result<Filter, Ended> {
    let loader = Loader::new(data::definitions());
    let modules = loader
        .load(File { code, path })
        .map_err(|errors| Ended::Compile(reports::loading(&errors)))?;
    Compiler::default()
        .with_funs(data::natives())
        .with_global_vars(names.iter().map(String::as_str))
        .compile(modules)
        .map_err(|errors| Ended::Compile(reports::compiling(&errors)))
}

/// The values one source gives, each or the error that it could not be
/// read.
type Values<'a> = Box<dyn Iterator<Item = ValueResult> + 'a>;

/// Where the input is read from, one source after another: standard input
/// where no file is named. The file being read is `input_filename`. A file
/// that cannot be opened is passed over, what is to be said of it kept for
/// the run to say, its status then 2, as in jq; an input that cannot be
/// read ends the reading.
struct Sources<'a> {
    standard: Option<&'a mut dyn Read>,
    files: std::vec::IntoIter<PathBuf>,
    current: Option<Values<'a>>,
    reading: Reading,
    filename: &'a RefCell<Value>,
    unopened: &'a RefCell<Vec<String>>,
    failed: bool,
}

impl<'a> Sources<'a> {
    fn new(
        options: &Options,
        standard: &'a mut dyn Read,
        filename: &'a RefCell<Value>,
        unopened: &'a RefCell<Vec<String>>,
    ) -> Self {
        Self {
            standard: options.files.is_empty().then_some(standard),
            files: options.files.clone().into_iter(),
            current: None,
            reading: match (options.raw_input, options.slurp) {
                (false, _) => Reading::Json,
                (true, false) => Reading::Lines,
                (true, true) => Reading::Text,
            },
            filename,
            unopened,
            failed: false,
        }
    }

    /// The next source's values, its name made `input_filename`; `None`
    /// once every source is read.
    fn open(&mut self) -> Option<Values<'a>> {
        if let Some(standard) = self.standard.take() {
            *self.filename.borrow_mut() = Value::Null;
            return Some(values(BufReader::new(standard), self.reading));
        }
        loop {
            let path = self.files.next()?;
            *self.filename.borrow_mut() = Value::from(path.display().to_string());
            match fs::File::open(&path) {
                Ok(file) => return Some(values(BufReader::new(file), self.reading)),
                Err(cause) => {
                    let why = atomos_error::said(&cause);
                    let message = format!("error: could not open {}: {why}", path.display());
                    self.unopened.borrow_mut().push(message);
                }
            }
        }
    }
}

impl Iterator for Sources<'_> {
    type Item = ValueResult;

    /// The next input, from the next source where one ends; nothing after
    /// the first that cannot be read.
    fn next(&mut self) -> Option<Self::Item> {
        while !self.failed {
            let mut current = match self.current.take() {
                Some(current) => current,
                None => self.open()?,
            };
            if let Some(read) = current.next() {
                self.failed = read.is_err();
                self.current = Some(current);
                return Some(read);
            }
        }
        None
    }
}

/// How an input is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reading {
    /// As JSON texts, one after another.
    Json,
    /// As lines, each a string without its line feed (`--raw-input`).
    Lines,
    /// As one string, the whole text (`--raw-input --slurp`).
    Text,
}

/// The values of `stream`, read as `reading` says.
fn values<'a, R: BufRead + 'a>(mut stream: R, reading: Reading) -> Values<'a> {
    let unreadable =
        |error: std::io::Error| Error::str(format_args!("cannot read the input: {error}"));
    match reading {
        Reading::Json => {}
        Reading::Lines => {
            return Box::new(stream.split(b'\n').map(move |line| {
                line.map(|line| Value::from(String::from_utf8_lossy(&line).into_owned()))
                    .map_err(unreadable)
            }));
        }
        Reading::Text => {
            return Box::new(std::iter::once_with(move || {
                let mut text = Vec::new();
                stream
                    .read_to_end(&mut text)
                    .map(|_| Value::from(String::from_utf8_lossy(&text).into_owned()))
                    .map_err(unreadable)
            }));
        }
    }
    Box::new(
        Deserializer::from_reader(stream)
            .numbers_as_written()
            .into_stream::<Value>()
            .map(|read| {
                read.map_err(|error| Error::str(format_args!("cannot read the input: {error}")))
            }),
    )
}

/// An output that tells whether a write or a flush of it failed, an
/// interruption, which is tried again, aside: what the writer refused apart
/// from what standard output could not take.
struct Watched<'a> {
    output: &'a mut dyn Write,
    failed: bool,
}

impl Write for Watched<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let written = self.output.write(bytes);
        self.failed |= written
            .as_ref()
            .is_err_and(|error| error.kind() != ErrorKind::Interrupted);
        written
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let flushed = self.output.flush();
        self.failed |= flushed
            .as_ref()
            .is_err_and(|error| error.kind() != ErrorKind::Interrupted);
        flushed
    }
}

/// How each output is written.
struct OutputStyle {
    raw: Raw,
    ascii: bool,
    sorted: bool,
    indent: Option<String>,
    colours: Option<Colours>,
    unbuffered: bool,
}

impl OutputStyle {
    fn of(options: &Options, context: &mut Context<'_>) -> Self {
        let variable = |name: &str| {
            context
                .environment
                .iter()
                .find(|(variable, _)| variable == name)
                .map(|(_, value)| value)
        };
        let coloured = match options.colour {
            Colour::Always => true,
            Colour::Never => false,
            Colour::Terminal => {
                context.terminal && variable("NO_COLOR").is_none_or(|value| value.is_empty())
            }
        };
        let indent = match options.layout {
            Layout::Compact => None,
            Layout::Tab => Some("\t".to_owned()),
            Layout::Spaces(spaces) => Some(" ".repeat(spaces)),
        };
        Self {
            raw: options.raw,
            ascii: options.ascii,
            sorted: options.sort_keys,
            indent,
            colours: coloured.then(|| {
                variable("JQ_COLORS").map_or_else(Colours::default, |given| {
                    colours(&String::from_utf8_lossy(given.as_bytes())).unwrap_or_else(|refused| {
                        let why = atomos_error::said(&refused);
                        let warning = format!(
                            "warning: JQ_COLORS is refused: {why}; the default colours are used"
                        );
                        say(context.error, &warning, 0);
                        Colours::default()
                    })
                })
            }),
            unbuffered: options.unbuffered,
        }
    }

    /// Writes `value` to `output`, and what follows it.
    fn write(&self, output: &mut dyn Write, value: &Value) -> Result<(), Ended> {
        match value {
            Value::String(text) if self.raw != Raw::No && !self.ascii => {
                if self.raw == Raw::Nul && text.contains('\0') {
                    return Err(Ended::Raised(
                        "error: cannot write a string that holds a NUL with --raw-output0"
                            .to_owned(),
                    ));
                }
                output
                    .write_all(text.as_bytes())
                    .map_err(|_| Ended::Output)?;
            }
            _ => {
                let style = Style {
                    indent: self.indent.as_deref(),
                    ascii: self.ascii,
                    colours: self.colours.as_ref(),
                };
                let written = Written {
                    value,
                    sorted: self.sorted,
                };
                // An output not written ends the run with the status 2;
                // the writer's refusal of a value nested past the depth its
                // reader reads is said, a failed output not.
                let mut watched = Watched {
                    output: &mut *output,
                    failed: false,
                };
                if let Err(error) = atomos_json::to_writer_styled(&mut watched, &written, &style) {
                    return Err(if watched.failed {
                        Ended::Output
                    } else {
                        Ended::Usage(format!(
                            "error: cannot write the value: {}",
                            atomos_error::said(&error)
                        ))
                    });
                }
            }
        }
        let after: &[u8] = match self.raw {
            Raw::No | Raw::Lines => b"\n",
            Raw::Joined => b"",
            Raw::Nul => b"\0",
        };
        output.write_all(after).map_err(|_| Ended::Output)?;
        if self.unbuffered {
            output.flush().map_err(|_| Ended::Output)?;
        }
        Ok(())
    }
}

/// The longest field of `JQ_COLORS` jq takes, in bytes.
const LONGEST_COLOUR: usize = 12;

/// Why `JQ_COLORS` is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
enum RefusedColours {
    /// A field that is no Select Graphic Rendition's parameters, or longer
    /// than jq takes.
    #[error(
        "its field '{0}' is no colour of digits and semicolons, {LONGEST_COLOUR} bytes at most"
    )]
    NoColour(String),
}

/// jq's colours with those `JQ_COLORS` gives in its order -- `null`,
/// `false`, `true`, numbers, strings, arrays, objects, names -- each a
/// Select Graphic Rendition's parameters, an empty one no colour, the
/// fields past the eighth not read; or, where a field is no such
/// parameters of at most [`LONGEST_COLOUR`] bytes, [`RefusedColours`]: the
/// whole variable refused, as jq 1.7.1 refuses it.
fn colours(given: &str) -> Result<Colours, RefusedColours> {
    let mut colours = Colours::default();
    let fields = [
        &mut colours.null,
        &mut colours.false_value,
        &mut colours.true_value,
        &mut colours.number,
        &mut colours.string,
        &mut colours.array,
        &mut colours.object,
        &mut colours.name,
    ];
    for (field, colour) in fields.into_iter().zip(given.split(':')) {
        let parameters = colour
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b';');
        if !parameters || colour.len() > LONGEST_COLOUR {
            return Err(RefusedColours::NoColour(colour.to_owned()));
        }
        colour.clone_into(field);
    }
    Ok(colours)
}

/// What `--help` says.
const HELP: &str = "\
Usage: jq [OPTION]... [FILTER] [FILE]...
   or: jq [OPTION]... [FILTER] --args [STRING]...
   or: jq [OPTION]... [FILTER] --jsonargs [JSON]...
Run FILTER, a program of the jq language, on each JSON text read from the
FILEs (standard input where there is none) and write what it outputs as
JSON. Without a FILTER, the identity '.' runs.

Input:
  -n, --null-input          run the filter once, on null, reading nothing
  -R, --raw-input           read each line as a string, not as JSON
  -s, --slurp               run the filter once, on the array of every input
                              (with -R, on the whole text as one string)

Output:
  -c, --compact-output      write each output on one line, no white space
      --tab                 indent by a tab
      --indent N            indent by N spaces, 0 to 7 (default 2)
  -r, --raw-output          write a string output as its text, not as JSON
  -j, --join-output         as -r, and nothing after each output
      --raw-output0         as -r, and a NUL after each output
  -a, --ascii-output        escape every character beyond ASCII
  -S, --sort-keys           write each object's members sorted by name
  -C, --color-output        colour the output, even off a terminal
  -M, --monochrome-output   never colour the output
      --unbuffered          flush the output after each value

Filter and variables:
  -f, --from-file           read the filter from the file FILTER names
      --arg NAME VALUE      bind $NAME to the string VALUE
      --argjson NAME JSON   bind $NAME to the JSON text JSON
      --slurpfile NAME FILE bind $NAME to the array of FILE's JSON texts
      --rawfile NAME FILE   bind $NAME to FILE's text
      --args                take the remaining operands as strings,
                              $ARGS.positional
      --jsonargs            take the remaining operands as JSON texts,
                              $ARGS.positional

  -e, --exit-status         exit 1 where the last output is false or null,
                              4 where there is no output
  -h, --help                show this help and exit
  -V, --version             show the version and exit

Exit status: 0 on success; 2 where the command line or an input cannot be
read; 3 where the filter does not compile; 5 where the filter raises an
error; with -e as said; the status halt and halt_error name.
";

impl Value {
    /// The text it is, else `default`.
    fn as_text_or<'a>(&'a self, default: &'a str) -> &'a str {
        match self {
            Self::String(text) => text,
            _ => default,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::fs;
    use std::path::Path;

    use proptest::prelude::*;

    use super::{Context, run};

    /// What a run said: its status, its standard output and its standard
    /// error.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Ran {
        status: u8,
        output: String,
        error: String,
    }

    /// Runs `jq` with `words` on `input`, its output no terminal and its
    /// environment `environment`.
    fn ran_in(words: &[&str], input: &[u8], terminal: bool, environment: &[(&str, &str)]) -> Ran {
        let words: Vec<OsString> = words.iter().map(OsString::from).collect();
        let environment: Vec<(OsString, OsString)> = environment
            .iter()
            .map(|(name, value)| (OsString::from(name), OsString::from(value)))
            .collect();
        let mut output = Vec::new();
        let mut error = Vec::new();
        let status = run(
            &words,
            &mut Context {
                input: &mut &input[..],
                output: &mut output,
                error: &mut error,
                terminal,
                environment: &environment,
            },
        );
        Ran {
            status,
            output: String::from_utf8_lossy(&output).into_owned(),
            error: String::from_utf8_lossy(&error).into_owned(),
        }
    }

    /// Runs `jq` with `words` on `input`, its output no terminal and its
    /// environment empty.
    fn ran(words: &[&str], input: &str) -> Ran {
        ran_in(words, input.as_bytes(), false, &[])
    }

    /// Holds each case's words and input to the output it writes, with
    /// the status 0 and nothing said on standard error.
    fn outputs(cases: &[(&[&str], &str, &str)]) {
        for &(words, input, output) in cases {
            assert_eq!(
                ran(words, input),
                Ran {
                    status: 0,
                    output: output.to_owned(),
                    error: String::new(),
                },
                "{words:?} on {input:?}"
            );
        }
    }

    /// A folder of the test's own.
    fn scratch() -> tempfile::TempDir {
        tempfile::tempdir().expect("a folder of the test's own")
    }

    /// Writes `text` to `name` in `folder`, and gives its path as a word.
    fn file(folder: &Path, name: &str, text: &[u8]) -> String {
        let path = folder.join(name);
        fs::write(&path, text).expect("the test's file is written");
        path.display().to_string()
    }

    mod running {
        use super::{file, outputs, ran, scratch};

        /// Verifies: REQ-JQ-1. Technique: scenario. Oracle: reference
        /// (jaq 3.2.0's `tests/golden.rs`, each case it holds of jq's
        /// options this command takes).
        #[test]
        fn jaq_s_golden_cases_write_what_jaq_writes() {
            outputs(&[
                (&[], "[0, 1]", "[\n  0,\n  1\n]\n"),
                (&["1"], "0", "1\n"),
                (&["."], "[2,3]", "[\n  2,\n  3\n]\n"),
                (
                    &["--arg", "x", "y", "--arg", "a", "b", "$x + $a"],
                    "0",
                    "\"yb\"\n",
                ),
                (
                    &[
                        "--argjson",
                        "a",
                        "[1,2,3]",
                        "--argjson",
                        "b",
                        "\"abc\"",
                        "$a,$b",
                    ],
                    "0",
                    "[\n  1,\n  2,\n  3\n]\n\"abc\"\n",
                ),
                (
                    &[
                        "-c", "--args", "--arg", "x", "y", "$ARGS", "a", "--", "--test", "--",
                    ],
                    "0",
                    "{\"positional\":[\"a\",\"--test\",\"--\"],\"named\":{\"x\":\"y\"}}\n",
                ),
                (&["-j", "."], "[] \"foo\" \"bar\" 1 2 {}", "[]foobar12{}"),
                (
                    &["-r", "."],
                    "\"foo\" \"bar\" [\"baz\"]",
                    "foo\nbar\n[\n  \"baz\"\n]\n",
                ),
                (
                    &["-c", "."],
                    "[2,3]\n{\"a\":1,   \"b\":[\"c\"   ]}",
                    "[2,3]\n{\"a\":1,\"b\":[\"c\"]}\n",
                ),
                (&["-Sc", "."], "{\"b\": 1, \"a\": 2}", "{\"a\":2,\"b\":1}\n"),
                (
                    &["-c", "{\".\": .}, {input: input}"],
                    "0\n1\n2\n3",
                    "{\".\":0}\n{\"input\":1}\n{\".\":2}\n{\"input\":3}\n",
                ),
                (
                    &["-nc", "{\".\": .}, {inputs: [inputs]}"],
                    "0\n1\n2\n3",
                    "{\".\":null}\n{\"inputs\":[0,1,2,3]}\n",
                ),
                (&["-Rs"], "One\nTwo\nThree\n", "\"One\\nTwo\\nThree\\n\"\n"),
                (
                    &["-R"],
                    "One\nTwo\nThree\n",
                    "\"One\"\n\"Two\"\n\"Three\"\n",
                ),
                (
                    &[],
                    "\"\\u0000\\u200b\\r\\t\\n asdf\"",
                    "\"\\u0000\u{200b}\\r\\t\\n asdf\"\n",
                ),
                (
                    &["-c"],
                    "{\"\u{935}\u{93f}\u{936}\\u094d\u{935}\": 1}",
                    "{\"\u{935}\u{93f}\u{936}\u{94d}\u{935}\":1}\n",
                ),
                (&[], "\"\\uD801\\uDC37\"", "\"\u{10437}\"\n"),
            ]);
        }

        /// Verifies: REQ-JQ-1. Technique: scenario. Oracle: specification
        /// (jq's manual: the files named are read in turn, and
        /// `input_filename` names the one being read).
        #[test]
        fn the_files_named_are_read_in_turn_each_named_while_it_is_read() {
            let folder = scratch();
            let first = file(folder.path(), "first.json", b"1 2");
            let second = file(folder.path(), "second.json", b"[3]");
            let ran = ran(
                &["-c", "[., input_filename]", &first, &second],
                "\"unread\"",
            );
            assert_eq!(
                (ran.status, ran.output, ran.error),
                (
                    0,
                    format!("[1,\"{first}\"]\n[2,\"{first}\"]\n[[3],\"{second}\"]\n"),
                    String::new()
                )
            );
        }

        /// Verifies: REQ-JQ-1. Technique: partition. Oracle: specification
        /// (jq's manual: `--slurp` runs once on the array of the inputs,
        /// with `--raw-input` on the whole text; `--null-input` once on
        /// `null`; no filter is `.`).
        #[test]
        fn slurp_and_null_input_run_the_filter_once() {
            outputs(&[
                (&["-c", "-s"], "1 [2] {\"a\":3}", "[1,[2],{\"a\":3}]\n"),
                (&["-s", "length"], "", "0\n"),
                (&["-n"], "1", "null\n"),
                (&["-n", "[inputs]", "-c"], "1 2", "[1,2]\n"),
                (
                    &["-c"],
                    "{\"a\":[1,{\"b\":null}]}",
                    "{\"a\":[1,{\"b\":null}]}\n",
                ),
                (
                    &["-R", "-s", "-c", "split(\"\\n\")"],
                    "a\nb",
                    "[\"a\",\"b\"]\n",
                ),
                (&["-r", ".[]"], "[\"a\",\"b\"]", "a\nb\n"),
            ]);
        }
    }

    mod statuses {
        use std::ffi::OsString;
        use std::io::{Read, Write};

        use super::{Context, file, ran, run, scratch};

        /// A stream that fails at its first read or write, as a full device
        /// (`/dev/full`) does; a flush, with nothing to write, succeeds there.
        struct Failing;

        impl Read for Failing {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("the stream fails"))
            }
        }

        impl Write for Failing {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("the stream fails"))
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        /// Runs `jq` with `words` on standard input `input`, standard output
        /// `output`, and gives its status and what it said on standard
        /// error.
        fn ran_on(words: &[&str], input: &mut dyn Read, output: &mut dyn Write) -> (u8, String) {
            let words: Vec<OsString> = words.iter().map(OsString::from).collect();
            let mut error = Vec::new();
            let mut context = Context {
                input,
                output,
                error: &mut error,
                terminal: false,
                environment: &[],
            };
            assert!(format!("{context:?}").starts_with("Context { terminal: false"));
            let status = run(&words, &mut context);
            (status, String::from_utf8_lossy(&error).into_owned())
        }

        /// Verifies: REQ-JQ-2. Technique: fault-injection. Oracle: jq 1.7.1
        /// as a black box on `/dev/full`, measured on a build VM
        /// (2026-12-29): an output that cannot be written ends the run with
        /// the status 2, a run that writes nothing with 0 (`--help` jq ends
        /// with 0 as well, which ATTRIBUTION.md lists); an input that cannot
        /// be read is said and ends it with 2 (REQ-JQ-2).
        #[test]
        fn a_failing_stream_ends_the_run_with_the_status_2() {
            assert_eq!(
                ran_on(&["-n", "empty"], &mut &b""[..], &mut Failing),
                (0, String::new())
            );
            for words in [
                &["--help"][..],
                &["-n", "1"],
                &["-n", "-r", "\"a\""],
                &["-n", "--unbuffered", "1"],
            ] {
                assert_eq!(
                    ran_on(words, &mut &b""[..], &mut Failing),
                    (2, String::new()),
                    "{words:?}"
                );
            }
            for words in [&["."][..], &["-R"], &["-R", "-s"]] {
                assert_eq!(
                    ran_on(words, &mut Failing, &mut Vec::new()),
                    (
                        2,
                        "jq: error: cannot read the input: the stream fails\n".to_owned()
                    ),
                    "{words:?}"
                );
            }
        }

        /// Verifies: REQ-JQ-2. Technique: partition. Oracle: jq 1.7.1 as a
        /// black box, measured on a build VM (2026-12-29): a filter that
        /// does not compile is said where it stands and ends the run with
        /// the status 3; the words said are jaq's (ATTRIBUTION.md).
        #[test]
        fn a_filter_that_does_not_compile_is_said_where_it_stands() {
            for (filter, said) in [
                (
                    "reduce .[] as $x (0)",
                    "wrong number of arguments to reduce (expected 2, found 1)",
                ),
                (
                    "foreach .[] as $x (0; 1; 2; 3)",
                    "wrong number of arguments to foreach (expected 2 or 3, found 4)",
                ),
                ("no_such_filter", "undefined filter no_such_filter"),
                ("$no_such_variable", "undefined variable $no_such_variable"),
                ("[1", "expected closing bracket"),
                ("1 +", "expected term, found the end of the filter"),
                ("1 2", "expected nothing, found an unexpected token"),
                ("\"\\q\"", "expected string escape sequence"),
                (
                    "import \"a\" as $a; .",
                    "cannot load a: file loading not supported",
                ),
                (
                    "include \"a\"; .",
                    "cannot load a: module loading not supported",
                ),
            ] {
                let refused = ran(&["-n", "--", filter], "");
                assert_eq!(refused.status, 3, "{filter}: {refused:?}");
                assert!(
                    refused.error.starts_with("jq: error: ")
                        && refused.error.contains(said)
                        && refused.error.ends_with(" compile error\n"),
                    "{filter}: {refused:?}"
                );
            }
        }

        /// Verifies: REQ-JQ-2. Technique: partition. Oracle: specification
        /// (jq's manual, `input`: an input that cannot be read is an error
        /// a filter may catch, and after it there is no more input).
        #[test]
        fn an_input_that_cannot_be_read_is_an_error_input_raises() {
            let ran = ran(
                &[
                    "-n",
                    "-c",
                    "(try input catch \"a\"), (try input catch \"b\")",
                ],
                "{",
            );
            assert_eq!((ran.status, ran.output.as_str()), (0, "\"a\"\n\"b\"\n"));
        }

        /// Verifies: REQ-JQ-2. Technique: decision-table. Oracle:
        /// specification (jq's manual, `--exit-status` and `halt_error`;
        /// jq 1.7.1's statuses 2, 3 and 5).
        #[test]
        fn every_end_of_a_run_exits_with_jq_s_status() {
            let folder = scratch();
            let missing = folder.path().join("missing.json").display().to_string();
            let cases: &[(&[&str], &str, u8)] = &[
                (&["."], "1", 0),
                (&["--no-such-option"], "1", 2),
                (&[".", &missing], "", 2),
                (&["."], "{", 2),
                (&["."], "1 }", 2),
                (&[".["], "1", 3),
                (&["no_such_filter"], "1", 3),
                (&["error(\"no\")"], "1", 5),
                (&["error({})"], "1", 5),
                (&["halt"], "1", 0),
                (&["halt_error"], "\"bye\"", 5),
                (&["halt_error(1)"], "\"bye\"", 1),
                (&["halt_error(300)"], "{}", 44),
                (&["halt_error(-1)"], "\"\"", 255),
                (&["-e", "."], "1", 0),
                (&["-e", "."], "false", 1),
                (&["-e", "."], "null", 1),
                (&["-e", "empty"], "1", 4),
                (&["-e", ".[]"], "[null, 1]", 0),
                (&["-e", ".[]"], "[1, null]", 1),
                (&["--exit-status", "."], "", 4),
            ];
            for &(words, input, status) in cases {
                assert_eq!(ran(words, input).status, status, "{words:?} on {input:?}");
            }
        }

        /// Verifies: REQ-JQ-2. Technique: decision-table, a file that
        /// cannot be opened before, between and after files that can, under
        /// each way of reading. Oracle: jq 1.7.1 as a black box, measured on
        /// a build VM (2026-12-29): the file is said, the rest are read and
        /// their outputs written, and the status is 2, `-e` and an error
        /// the filter raised notwithstanding.
        #[test]
        fn a_file_that_cannot_be_opened_is_said_and_the_rest_are_read() {
            let folder = scratch();
            let missing = folder.path().join("missing.json").display().to_string();
            let one = file(folder.path(), "one.json", b"1");
            let cases: &[(&[&str], &str)] = &[
                (&["-c", ".", &missing, &one, &missing], "1\n"),
                (&["-c", "-n", "input", &missing, &one], "1\n"),
                (&["-c", "-s", ".", &missing, &one], "[1]\n"),
                (&["-c", "-e", ".", &missing, &one], "1\n"),
                (&["-c", "-R", ".", &missing, &one], "\"1\"\n"),
                (&["-c", "., error(\"no\")", &one, &missing], "1\n"),
            ];
            for &(words, output) in cases {
                let ran = ran(words, "");
                assert_eq!((ran.status, ran.output.as_str()), (2, output), "{words:?}");
                let said = format!("jq: error: could not open {missing}: ");
                assert!(ran.error.contains(&said), "{words:?}: {ran:?}");
            }
            let twice = ran(&[".", &missing, &missing], "");
            assert_eq!(
                twice.error.matches("could not open").count(),
                2,
                "{twice:?}"
            );
        }

        /// Verifies: REQ-JQ-2. Technique: partition. Oracle: reference
        /// implementation (jq 1.7.1: an error ends the run of its input
        /// alone, is said at once, and the status is the last input's).
        #[test]
        fn an_error_ends_its_input_s_run_alone_and_the_last_input_s_status_holds() {
            let filter = "if . == 2 then error(\"no\") else ., . end";
            let went_on = ran(&["-c", filter], "1 2 3");
            assert_eq!(
                (
                    went_on.status,
                    went_on.output.as_str(),
                    went_on.error.as_str()
                ),
                (0, "1\n1\n3\n3\n", "jq: error (at <stdin>): no\n")
            );
            let ended = ran(&["-c", filter], "1 2");
            assert_eq!(
                (ended.status, ended.output.as_str(), ended.error.as_str()),
                (5, "1\n1\n", "jq: error (at <stdin>): no\n")
            );
            let twice = ran(&["-e", filter], "2 2 false");
            assert_eq!((twice.status, twice.output.as_str()), (1, "false\nfalse\n"));
            assert_eq!(twice.error.matches("jq: error").count(), 2, "{twice:?}");
        }

        /// Verifies: REQ-JQ-2. Technique: partition. Oracle: specification
        /// (jq's messages: `jq: error (at <file>): <text>`, a value not a
        /// string said as JSON, `halt_error`'s string as it is and any
        /// other value as JSON and a line feed).
        #[test]
        fn an_error_says_where_it_was_raised_and_what_it_is() {
            let folder = scratch();
            let named = file(folder.path(), "named.json", b"1");
            let cases: &[(&[&str], &str, &str)] = &[
                (&["error(\"no\")"], "1", "jq: error (at <stdin>): no\n"),
                (
                    &["error({\"a\":1})"],
                    "1",
                    "jq: error (at <stdin>) (not a string): {\"a\":1}\n",
                ),
                (
                    &["error(\"no\")", &named],
                    "",
                    &format!("jq: error (at {named}): no\n"),
                ),
                (&["halt_error"], "\"bye\\n\"", "bye\n"),
                (&["halt_error"], "{\"a\":1}", "{\"a\":1}\n"),
            ];
            for &(words, input, said) in cases {
                assert_eq!(ran(words, input).error, said, "{words:?} on {input:?}");
            }
        }

        /// Verifies: REQ-JQ-2. Technique: partition. Oracle: specification
        /// (GNU's usage message, the command's `--help` and `--version`).
        #[test]
        fn a_refused_command_line_says_why_and_where_help_is() {
            let refused = ran(&["--no-such-option"], "");
            assert_eq!(refused.status, 2);
            assert_eq!(refused.output, "");
            assert!(
                refused.error.starts_with("jq: ")
                    && refused
                        .error
                        .ends_with("\nTry 'jq --help' for more information.\n"),
                "{refused:?}"
            );
            let help = ran(&["--help"], "");
            assert_eq!((help.status, help.error.as_str()), (0, ""));
            assert!(help.output.starts_with("Usage: jq [OPTION]..."), "{help:?}");
            let version = ran(&["--version"], "");
            assert_eq!((version.status, version.error.as_str()), (0, ""));
            assert!(
                version.output.starts_with("jq ") && version.output.ends_with(", from jaq 3.2.0\n"),
                "{version:?}"
            );
        }

        /// Verifies: REQ-JQ-2. Technique: partition. Oracle: jq 1.7.1 as a
        /// black box, measured on a build VM (2026-12-29): an input it
        /// cannot read ends the run, the outputs before it written (its
        /// status 5 there, 2 here, as ATTRIBUTION.md lists).
        #[test]
        fn an_unreadable_input_ends_the_run_after_the_outputs_before_it() {
            let ended = ran(&["-c", "."], "[1] [2] {");
            assert_eq!((ended.status, ended.output.as_str()), (2, "[1]\n[2]\n"));
            assert_eq!(
                ended.error,
                "jq: error: cannot read the input: EOF while parsing an object at line 1 column 9\n"
            );
        }
    }

    mod command_line {
        use super::{file, outputs, ran, ran_in, scratch};

        /// Verifies: REQ-JQ-3. Technique: partition. Oracle: specification
        /// (jq's manual: `--arg`, `--argjson`, `--slurpfile`, `--rawfile`,
        /// `--args`, `--jsonargs`, `$ARGS`, `--from-file`).
        #[test]
        fn the_two_word_options_bind_their_variables() {
            let folder = scratch();
            let values = file(folder.path(), "values.json", b"1 [2]");
            let text = file(folder.path(), "text.txt", b"a\nb\n");
            let program = file(folder.path(), "program.jq", b"[$a, $b]");
            outputs(&[
                (&["-nc", "--slurpfile", "v", &values, "$v"], "", "[1,[2]]\n"),
                (&["-n", "--rawfile", "t", &text, "$t"], "", "\"a\\nb\\n\"\n"),
                (
                    &["-nc", "--jsonargs", "$ARGS.positional", "1", "{\"a\":2}"],
                    "",
                    "[1,{\"a\":2}]\n",
                ),
                (
                    &["-nc", "$ARGS", "--args", "x"],
                    "",
                    "{\"positional\":[\"x\"],\"named\":{}}\n",
                ),
                (
                    &[
                        "-nc",
                        "--arg",
                        "a",
                        "1",
                        "--argjson",
                        "b",
                        "2",
                        "-f",
                        &program,
                    ],
                    "",
                    "[\"1\",2]\n",
                ),
                (&["-nc", "--arg", "a", "--arg", "$a"], "", "\"--arg\"\n"),
            ]);
        }

        /// Verifies: REQ-JQ-3. Technique: partition. Oracle: jq 1.7.1 as a
        /// black box, measured on a build VM (2026-12-29): an option short
        /// of its two words, a JSON text that does not read and a file that
        /// cannot be read are each refused with the status 2.
        #[test]
        fn a_two_word_option_short_or_unreadable_is_refused() {
            let folder = scratch();
            let missing = folder.path().join("missing").display().to_string();
            let broken = file(folder.path(), "broken.json", b"1 {");
            for words in [
                &["--arg", "a"][..],
                &["--slurpfile", "a", &broken],
                &["--argjson", "a", "{"],
                &["--slurpfile", "a", &missing],
                &["--rawfile", "a", &missing],
                &["-n", "--jsonargs", ".", "{"],
                &["-f", &missing],
                &["--indent", "8"],
                &["--indent", "x"],
            ] {
                let refused = ran(words, "");
                assert_eq!(refused.status, 2, "{words:?}: {refused:?}");
                assert!(refused.output.is_empty(), "{words:?}: {refused:?}");
            }
            assert_eq!(
                ran(&["--arg", "a"], "").error,
                "jq: option '--arg' requires two arguments\nTry 'jq --help' for more information.\n"
            );
        }

        /// Verifies: REQ-JQ-3. Technique: partition. Oracle: specification
        /// (jq's manual: `$ENV` and `env` are the environment).
        #[test]
        fn the_environment_is_env_and_dollar_env() {
            let ran = ran_in(
                &["-nc", "[$ENV.HOME, env.LANG, ($ENV | length)]"],
                b"",
                false,
                &[("HOME", "/home/someone"), ("LANG", "C")],
            );
            assert_eq!(ran.output, "[\"/home/someone\",\"C\",2]\n");
        }
    }

    mod styles {
        use super::{outputs, ran, ran_in};

        /// A case of colour: the words, whether the output is a terminal,
        /// the environment, and the output written.
        type Coloured<'a> = (&'a [&'a str], bool, &'a [(&'a str, &'a str)], &'a str);

        /// What jq 1.7.1 writes of `[1]` with `-c -C`, its bytes measured on
        /// a build VM (2026-12-29).
        const JQ_COMPACT: &str =
            "\u{1b}[1;39m[\u{1b}[0;39m1\u{1b}[0m\u{1b}[1;39m\u{1b}[1;39m]\u{1b}[0m\n";

        /// What jq 1.7.1 writes of `[1,null,"a",{"b":true,"c":false}]`
        /// with `-C`, its bytes measured on a build VM (2026-12-29).
        const JQ_INDENTED: &str = concat!(
            "\u{1b}[1;39m[\n  \u{1b}[0;39m1\u{1b}[0m\u{1b}[1;39m,\n  ",
            "\u{1b}[0;90mnull\u{1b}[0m\u{1b}[1;39m,\n  ",
            "\u{1b}[0;32m\"a\"\u{1b}[0m\u{1b}[1;39m,\n  ",
            "\u{1b}[1;39m{\n    \u{1b}[0m\u{1b}[1;34m\"b\"\u{1b}[0m\u{1b}[1;39m: \u{1b}[0m",
            "\u{1b}[0;39mtrue\u{1b}[0m\u{1b}[1;39m,\n    \u{1b}[0m",
            "\u{1b}[1;34m\"c\"\u{1b}[0m\u{1b}[1;39m: \u{1b}[0m\u{1b}[0;39mfalse\u{1b}[0m",
            "\u{1b}[1;39m\n  \u{1b}[1;39m}\u{1b}[0m\u{1b}[1;39m\n\u{1b}[1;39m]\u{1b}[0m\n",
        );

        /// What a terminal shows of `text`: the text without its control
        /// sequences, and each character that is not white space with the
        /// Select Graphic Rendition it is shown in (ECMA-48 section
        /// 8.3.117: `0` resets, a colour of the foreground -- 30 to 39, 90
        /// to 97 -- takes the place of the one before, any other parameter
        /// adds itself).
        fn shown(text: &str) -> (String, Vec<(char, Vec<u16>)>) {
            let foreground = |parameter: &u16| matches!(parameter, 30..=39 | 90..=97);
            let mut rendition: Vec<u16> = Vec::new();
            let mut plain = String::new();
            let mut characters = Vec::new();
            let mut text = text.chars();
            while let Some(character) = text.next() {
                if character == '\u{1b}' {
                    let sequence: String = text.by_ref().take_while(|&c| c != 'm').collect();
                    for parameter in sequence.trim_start_matches('[').split(';') {
                        // An empty parameter is 0 (ECMA-48 section 5.4.2).
                        let parameter: u16 = if parameter.is_empty() {
                            0
                        } else {
                            parameter.parse().expect("a parameter is a number")
                        };
                        if parameter == 0 {
                            rendition.clear();
                        } else {
                            if foreground(&parameter) {
                                rendition.retain(|held| !foreground(held));
                            }
                            rendition.push(parameter);
                        }
                    }
                    rendition.sort_unstable();
                    rendition.dedup();
                } else {
                    plain.push(character);
                    if !character.is_whitespace() {
                        characters.push((character, rendition.clone()));
                    }
                }
            }
            (plain, characters)
        }

        /// Verifies: REQ-JQ-4. Technique: partition, each kind of value,
        /// compact and indented. Oracle: jq 1.7.1 as a black box, its bytes
        /// measured on a build VM (2026-12-29): the same text, each
        /// character shown in the rendition jq shows it in; where the
        /// control sequences stand differs, jq leaving a colour open into
        /// the white space after a token.
        #[test]
        fn coloured_output_shows_each_character_as_jq_shows_it() {
            let cases: [(&[&str], &str, &str); 2] = [
                (&["-c", "-C"], "[1]", JQ_COMPACT),
                (
                    &["-C"],
                    "[1,null,\"a\",{\"b\":true,\"c\":false}]",
                    JQ_INDENTED,
                ),
            ];
            for (words, input, jq) in cases {
                let ran = ran_in(words, input.as_bytes(), false, &[]);
                assert_eq!(shown(&ran.output), shown(jq), "{words:?}: {ran:?}");
            }
        }

        /// Verifies: REQ-JQ-4. Technique: partition. Oracle: specification
        /// (jq's manual: `--indent`, `--tab`, `--compact-output`,
        /// `--ascii-output`, `--sort-keys`, the raw outputs).
        #[test]
        fn each_style_writes_as_jq_writes() {
            outputs(&[
                (
                    &["--indent", "4"],
                    "{\"a\":[1]}",
                    "{\n    \"a\": [\n        1\n    ]\n}\n",
                ),
                (&["--indent", "0"], "{\"a\":[1]}", "{\"a\":[1]}\n"),
                (&["--tab"], "[1]", "[\n\t1\n]\n"),
                (&["-c"], "[ ]", "[]\n"),
                (
                    &["-a", "-c"],
                    "[\"\u{e9}\u{1f600}\"]",
                    "[\"\\u00e9\\ud83d\\ude00\"]\n",
                ),
                (&["-r", "-a"], "\"\u{e9}\"", "\"\\u00e9\"\n"),
                (
                    &["-S", "-c"],
                    "{\"b\":{\"d\":1,\"c\":2},\"a\":0}",
                    "{\"a\":0,\"b\":{\"c\":2,\"d\":1}}\n",
                ),
                (&["--raw-output0"], "\"a\" 1", "a\u{0}1\u{0}"),
                (&["-j"], "\"a\" \"b\"", "ab"),
                (&["--unbuffered", "-c"], "[1]", "[1]\n"),
            ]);
        }

        /// Verifies: REQ-JQ-4. Technique: boundary. Oracle: jq 1.7.1 as a
        /// black box, measured on a build VM (2026-12-29): the strings
        /// before one holding a NUL written by `--raw-output0`, that one
        /// refused with the status 5.
        #[test]
        fn a_string_holding_a_nul_is_refused_by_raw_output0() {
            let refused = ran(&["--raw-output0"], "\"a\" \"b\\u0000c\"");
            assert_eq!((refused.status, refused.output.as_str()), (5, "a\u{0}"));
        }

        /// Verifies: REQ-JQ-4. Technique: decision-table. Oracle:
        /// specification (jq's manual: colours by `-C`, on a terminal, never
        /// by `-M`; `NO_COLOR`, <https://no-color.org>), and jq 1.7.1 as a
        /// black box for what the coloured text shows (`JQ_COMPACT`).
        #[test]
        fn colour_is_chosen_by_the_options_the_terminal_and_the_no_colour_variable() {
            let coloured = JQ_COMPACT;
            let plain = "[1]\n";
            let cases: &[Coloured] = &[
                (&["-c", "-C"], false, &[], coloured),
                (&["-c"], false, &[], plain),
                (&["-c"], true, &[], coloured),
                (&["-c"], true, &[("NO_COLOR", "1")], plain),
                (&["-c"], true, &[("NO_COLOR", "")], coloured),
                (&["-c", "-M"], true, &[], plain),
                (&["-c", "-C", "-M"], false, &[], plain),
                (&["-c", "-C"], false, &[("NO_COLOR", "1")], coloured),
            ];
            for &(words, terminal, environment, output) in cases {
                assert_eq!(
                    shown(&ran_in(words, b"[1]", terminal, environment).output),
                    shown(output),
                    "{words:?}, terminal {terminal}, {environment:?}"
                );
            }
        }

        /// Verifies: REQ-JQ-4. Technique: partition, boundary (a field of
        /// 12 bytes and of 13, ten fields). Oracle: jq 1.7.1 as a black box,
        /// its bytes measured on a build VM (2026-12-29): the fields in the
        /// order null, false, true, numbers, strings, arrays, objects, names;
        /// an empty field no colour; the fields past the eighth not read; a
        /// field that is no colour, or longer than 12 bytes, refusing the
        /// whole variable, said, jq's own colours used.
        #[test]
        fn the_jq_colours_variable_names_each_kind_s_colour_in_its_order() {
            let defaults = "\u{1b}[1;39m{\u{1b}[0m\u{1b}[1;34m\"a\"\u{1b}[0m\u{1b}[1;39m:\u{1b}[0m\
                            \u{1b}[0;90mnull\u{1b}[0m\u{1b}[1;39m\u{1b}[1;39m}\u{1b}[0m\n";
            let cases: [(&str, &str, bool); 6] = [
                (
                    "4;31::::::7:35",
                    "\u{1b}[7m{\u{1b}[0m\u{1b}[35m\"a\"\u{1b}[0m\u{1b}[7m:\u{1b}[0m\
                     \u{1b}[4;31mnull\u{1b}[0m\u{1b}[7m\u{1b}[7m}\u{1b}[0m\n",
                    false,
                ),
                (
                    "4;31:::::::35",
                    "\u{1b}[m{\u{1b}[0m\u{1b}[35m\"a\"\u{1b}[0m\u{1b}[m:\u{1b}[0m\
                     \u{1b}[4;31mnull\u{1b}[0m\u{1b}[m\u{1b}[m}\u{1b}[0m\n",
                    false,
                ),
                (
                    "4;31:1:1:1:1:1:1:1:1:1",
                    "\u{1b}[1m{\u{1b}[0m\u{1b}[1m\"a\"\u{1b}[0m\u{1b}[1m:\u{1b}[0m\
                     \u{1b}[4;31mnull\u{1b}[0m\u{1b}[1m\u{1b}[1m}\u{1b}[0m\n",
                    false,
                ),
                (
                    "1;2;3;4;5;66",
                    "\u{1b}[1;39m{\u{1b}[0m\u{1b}[1;34m\"a\"\u{1b}[0m\u{1b}[1;39m:\u{1b}[0m\
                     \u{1b}[1;2;3;4;5;66mnull\u{1b}[0m\u{1b}[1;39m\u{1b}[1;39m}\u{1b}[0m\n",
                    false,
                ),
                ("1;2;3;4;5;666", defaults, true),
                ("4;31::x::::7:35", defaults, true),
            ];
            for (variable, jq, refused) in cases {
                let ran = ran_in(
                    &["-c", "-C"],
                    b"{\"a\":null}",
                    false,
                    &[("JQ_COLORS", variable)],
                );
                assert_eq!(
                    (ran.status, shown(&ran.output)),
                    (0, shown(jq)),
                    "{variable}"
                );
                assert_eq!(
                    ran.error.contains("JQ_COLORS is refused"),
                    refused,
                    "{variable}: {ran:?}"
                );
            }
        }
    }

    mod values {
        use super::outputs;

        /// Verifies: REQ-JQ-5. Technique: boundary. Oracle: specification
        /// (REQ-JQ-5: integers of 64 bits kept exactly, as jaq keeps them,
        /// where jq 1.7.1 computes `9007199254740992 + 1` as a double, as
        /// ATTRIBUTION.md lists; NaN written `null` and an infinity the
        /// largest double of its sign, as jq 1.7.1 writes them).
        #[test]
        fn integers_within_64_bits_stay_exact_and_non_finite_numbers_are_written_as_jq_writes() {
            outputs(&[
                (&["."], "9007199254740993", "9007199254740993\n"),
                (&["."], "-9223372036854775808", "-9223372036854775808\n"),
                (&[". + 1"], "9007199254740992", "9007199254740993\n"),
                (&["-c"], "[0.5, -0, 1e3]", "[0.5,-0.0,1000.0]\n"),
                (&["-n", "nan"], "", "null\n"),
                (
                    &["-c", "-n", "[infinite, -infinite]"],
                    "",
                    "[1.7976931348623157e+308,-1.7976931348623157e+308]\n",
                ),
            ]);
        }

        /// Verifies: REQ-JQ-5. Technique: boundary, the integers past 64
        /// bits on either side, a 40-digit integer, a number past the
        /// largest double, and one with more digits than a double keeps.
        /// Oracle: jq 1.7.1 as a black box, its text byte for byte
        /// (measured on the workstation, 2026-12-31; jq 1.8 was not at hand
        /// to record): each number given back as it was read through `.`,
        /// `.a`, `sort` and `tojson`, in jq's form (`1e400` as `1E+400`),
        /// and equal to itself written in a filter; jq writes the double
        /// `. + 0` makes in 17 digits, this command in its shortest, as
        /// ATTRIBUTION.md lists.
        #[test]
        fn a_number_no_integer_or_double_holds_is_given_back_as_it_was_read() {
            outputs(&[
                (&["."], "18446744073709551615", "18446744073709551615\n"),
                (&["."], "18446744073709551616", "18446744073709551616\n"),
                (&["."], "-9223372036854775809", "-9223372036854775809\n"),
                (
                    &["."],
                    "1234567890123456789012345678901234567890",
                    "1234567890123456789012345678901234567890\n",
                ),
                (&["."], "1e400", "1E+400\n"),
                (
                    &["."],
                    "1.000000000000000000001",
                    "1.000000000000000000001\n",
                ),
                (
                    &[".a"],
                    "{\"a\":18446744073709551616}",
                    "18446744073709551616\n",
                ),
                (&[".a"], "{\"a\":1e400}", "1E+400\n"),
                (
                    &["-c", "sort"],
                    "[18446744073709551616,1,-9223372036854775809,0,1e400]",
                    "[-9223372036854775809,0,1,18446744073709551616,1E+400]\n",
                ),
                (
                    &["-c", "unique"],
                    "[18446744073709551616, 18446744073709551615, 1e400, -9223372036854775809, 1.000000000000000000001]",
                    "[-9223372036854775809,1.000000000000000000001,18446744073709551615,18446744073709551616,1E+400]\n",
                ),
                (
                    &[". == 18446744073709551616"],
                    "18446744073709551616",
                    "true\n",
                ),
                (
                    &[". == -9223372036854775809"],
                    "-9223372036854775809",
                    "true\n",
                ),
                (&[". == 1e400"], "1e400", "true\n"),
                (
                    &["-c", "[.[0] == .[1], .[0] < .[1]]"],
                    "[18446744073709551615, 18446744073709551616]",
                    "[false,true]\n",
                ),
                (&["tojson"], "1e400", "\"1E+400\"\n"),
                (
                    &["tojson"],
                    "-9223372036854775809",
                    "\"-9223372036854775809\"\n",
                ),
                (
                    &["-c", "[., 1] | tojson"],
                    "18446744073709551616",
                    "\"[18446744073709551616,1]\"\n",
                ),
                (&[". + 0"], "1e400", "1.7976931348623157e+308\n"),
                (
                    &[". + 0"],
                    "18446744073709551615",
                    "1.8446744073709552e+19\n",
                ),
            ]);
        }

        /// Verifies: REQ-JQ-1. Technique: partition, boundary. Oracle:
        /// reference (jq 1.7.1: an update of `null` makes an object or an
        /// array, past the end fills with `null` up to 536,870,911, before
        /// the start is refused; a slice's path names both bounds; a
        /// `ltrimstr` of no string leaves its input).
        #[test]
        fn an_update_of_null_or_past_the_end_makes_what_jq_makes() {
            outputs(&[
                (&["-c", ".a = 1"], "null", "{\"a\":1}\n"),
                (&["-c", ".a.b |= 2"], "{}", "{\"a\":{\"b\":2}}\n"),
                (&["-c", ".[2] = 1"], "null", "[null,null,1]\n"),
                (&["-c", ".[3] = 2"], "[1]", "[1,null,null,2]\n"),
                (&["-c", ".[3] |= empty"], "[1]", "[1]\n"),
                (
                    &["-c", "try (.[-3] = 2) catch \"raised\""],
                    "[1]",
                    "\"raised\"\n",
                ),
                (
                    &["-c", "try (.[536870912] = 1) catch \"raised\""],
                    "[]",
                    "\"raised\"\n",
                ),
                (
                    &["-c", "[path(.[1:])]"],
                    "[1,2,3]",
                    "[[{\"start\":1,\"end\":null}]]\n",
                ),
                (&["-c", "[ltrimstr(\"a\"), rtrimstr(1)]"], "1", "[1,1]\n"),
            ]);
        }

        /// Verifies: REQ-JQ-5. Technique: partition. Oracle: specification
        /// (jq keeps an object's members in the order they were read or
        /// made; a name read twice keeps its first place and its last
        /// value).
        #[test]
        fn an_object_s_members_keep_their_order() {
            outputs(&[
                (
                    &["-c"],
                    "{\"b\":1,\"a\":2,\"c\":3}",
                    "{\"b\":1,\"a\":2,\"c\":3}\n",
                ),
                (&["-c"], "{\"b\":1,\"a\":2,\"b\":3}", "{\"b\":3,\"a\":2}\n"),
                (
                    &["-c", ". + {a: 0, d: 4}"],
                    "{\"b\":1,\"a\":2}",
                    "{\"b\":1,\"a\":0,\"d\":4}\n",
                ),
                (
                    &["-c", "del(.b)"],
                    "{\"b\":1,\"a\":2,\"c\":3}",
                    "{\"a\":2,\"c\":3}\n",
                ),
                (
                    &["-c", "keys_unsorted"],
                    "{\"b\":1,\"a\":2}",
                    "[\"b\",\"a\"]\n",
                ),
                (&["-c", "keys"], "{\"b\":1,\"a\":2}", "[\"a\",\"b\"]\n"),
            ]);
        }
    }

    mod effects {
        use super::{Ran, ran};

        /// Verifies: REQ-JQ-8. Technique: partition. Oracle: specification
        /// (jq's manual: `debug` says `["DEBUG:",<value>]` and `stderr` its
        /// input's text on standard error, each passing its input on).
        #[test]
        fn debug_and_stderr_say_their_input_on_standard_error_alone() {
            assert_eq!(
                ran(&["-c", "debug, stderr, (\"x\" | stderr)"], "[1]"),
                Ran {
                    status: 0,
                    output: "[1]\n[1]\n\"x\"\n".to_owned(),
                    error: "[\"DEBUG:\",[1]]\n[1]x".to_owned(),
                }
            );
        }

        /// Verifies: REQ-JQ-8. Technique: partition. Oracle: specification
        /// (the module files of jq's manual are read by no filter of this
        /// command: `import` and `include` are refused when it compiles).
        #[test]
        fn a_filter_reads_no_module_file() {
            assert_eq!(ran(&["include \"a\"; ."], "1").status, 3);
            assert_eq!(ran(&["import \"a\" as a; ."], "1").status, 3);
        }
    }

    mod bounds {
        use super::ran;
        use crate::language::load::MOST_DEPTH;

        /// Verifies: REQ-JQ-9. Technique: boundary. Oracle: specification
        /// (atomos-json's depth of 127 nested arrays and objects).
        #[test]
        fn an_input_nested_past_the_reader_s_depth_is_refused() {
            let nested = |depth: usize| format!("{}{}", "[".repeat(depth), "]".repeat(depth));
            assert_eq!(ran(&["-c", "length"], &nested(127)).output, "1\n");
            let refused = ran(&["-c", "length"], &nested(128));
            assert_eq!((refused.status, refused.output.as_str()), (2, ""));
        }

        /// Verifies: REQ-JQ-2. Technique: boundary. Oracle: specification
        /// (an output not written ends the run with the status 2; atomos-json
        /// writes no deeper than it reads, 127 nested arrays and objects, and
        /// refuses a value made deeper, which is said).
        #[test]
        fn a_value_made_past_the_writer_s_depth_is_refused_in_words() {
            let nested = |depth: usize| format!("{}{}", "[".repeat(depth), "]".repeat(depth));
            let written = ran(&["-c", "[.]"], &nested(126));
            assert_eq!(
                (written.status, written.output),
                (0, format!("{}\n", nested(127)))
            );
            let refused = ran(&["-c", "[.]"], &nested(127));
            assert_eq!(refused.status, 2, "{refused:?}");
            assert!(
                refused
                    .error
                    .starts_with("jq: error: cannot write the value: "),
                "{refused:?}"
            );
        }

        /// Verifies: REQ-JQ-6. Technique: boundary. Oracle: specification
        /// (C-DEPTH-1: the filter's reader counts its nesting against
        /// `MOST_DEPTH`, 128, each operator of a chain but `,` one level,
        /// each `elif` and each part of a path one; a filter at the bound is
        /// read, compiled and run on a thread of `crate::STACK`, the
        /// program's, and one past it is refused as a filter that does not
        /// compile).
        #[test]
        fn a_filter_nested_to_the_bound_runs_and_one_past_it_is_refused() {
            let shapes: [fn(usize) -> String; 9] = [
                |depth| format!("{}1{}", "(".repeat(depth), ")".repeat(depth)),
                |depth| format!("1{}", " | 1".repeat(depth)),
                |depth| {
                    format!(
                        "if false then 0{} else 1 end",
                        " elif false then 0".repeat(depth - 1)
                    )
                },
                |depth| format!(".a{}", ".a".repeat(depth)),
                |depth| format!("{}1", "-".repeat(depth)),
                |depth| format!("{}1{}", "\"\\(".repeat(depth), ")\"".repeat(depth)),
                // An array one level shallower, its element in parentheses:
                // the filter nests to the bound, the value it makes stays
                // within the writer's depth, 127 levels.
                |depth| format!("{}(1){}", "[".repeat(depth - 1), "]".repeat(depth - 1)),
                |depth| format!("{}1", "try ".repeat(depth)),
                |depth| {
                    format!(
                        "{}1{}",
                        "if true then ".repeat(depth),
                        " else 0 end".repeat(depth)
                    )
                },
            ];
            let judged = std::thread::Builder::new()
                .stack_size(crate::STACK)
                .spawn(move || {
                    shapes.map(|shape| {
                        (
                            ran(&["-n", "--", &shape(MOST_DEPTH)], ""),
                            ran(&["-n", "--", &shape(MOST_DEPTH + 1)], ""),
                        )
                    })
                })
                .expect("a thread of the program's stack")
                .join()
                .expect("the runs end");
            for (at, past) in judged {
                assert_eq!((at.status, at.error.as_str()), (0, ""), "{at:?}");
                assert_eq!(past.status, 3, "{past:?}");
                assert!(
                    past.error.starts_with(
                        "jq: error: the filter nests deeper than 128 levels at <top-level>:1:"
                    ),
                    "{past:?}"
                );
            }
        }

        /// Verifies: REQ-JQ-6. Technique: boundary. Oracle: specification
        /// (jq's manual: a list, an object and a string of any length;
        /// C-DEPTH-1: a list's commas, an object's entries and a string's
        /// parts are grouped as a balanced tree, so that their length is
        /// no nesting).
        #[test]
        fn a_list_an_object_and_a_string_of_a_hundred_thousand_are_no_nesting() {
            const LENGTH: usize = 100_000;
            let list = format!("[{}] | length", vec!["1"; LENGTH].join(","));
            let entries: Vec<_> = (0..LENGTH).map(|n| format!("\"k{n}\": {n}")).collect();
            let object = format!("{{{}}} | [length, .k0, .k99999]", entries.join(", "));
            let string = format!("\"{}\" | length", "\\n".repeat(LENGTH));
            let sums = format!(
                "[{}] | length",
                vec![".a + 1 * 2 // 3"; LENGTH / 100].join(", ")
            );
            let outputs =
                [list, object, string, sums].map(|filter| ran(&["-n", "-c", "--", &filter], ""));
            let outputs = outputs.map(|ran| (ran.status, ran.output, ran.error));
            assert_eq!(
                outputs,
                [
                    (0, "100000\n".to_owned(), String::new()),
                    (0, "[100000,0,99999]\n".to_owned(), String::new()),
                    (0, "100000\n".to_owned(), String::new()),
                    (0, "1000\n".to_owned(), String::new()),
                ]
            );
        }

        /// Verifies: REQ-JQ-6. Technique: partition. Oracle: specification
        /// (`compiles` reads a filter as the command does -- lexed, parsed
        /// within the bound and compiled with `$ENV` -- and never runs it).
        #[test]
        fn compiles_judges_a_filter_as_the_command_reads_it_and_never_runs_it() {
            assert!(crate::compiles(".a | $ENV"));
            assert!(crate::compiles("error(\"compiled, never run\")"));
            assert!(!crate::compiles(".["));
            assert!(!crate::compiles("$undefined"));
            // At the bound on the program's stack: a build without
            // optimisation needs more than a test thread's 2 MiB.
            let nested = |depth: usize| format!("{}1{}", "(".repeat(depth), ")".repeat(depth));
            let judged = std::thread::Builder::new()
                .stack_size(crate::STACK)
                .spawn(move || {
                    [MOST_DEPTH, MOST_DEPTH + 1].map(|depth| crate::compiles(&nested(depth)))
                })
                .expect("a thread of the program's stack")
                .join()
                .expect("the reading ends");
            assert_eq!(judged, [true, false]);
        }

        /// Verifies: REQ-JQ-2. Technique: fault-injection. Oracle:
        /// specification (a run's status is its thread's, 5 where it
        /// panicked, and a thread that cannot be started -- a stack beyond
        /// the address space -- is said, with the status 2).
        #[test]
        fn a_run_gives_its_thread_s_status_and_a_thread_not_started_is_said() {
            let mut said = Vec::new();
            assert_eq!(crate::on_a_thread(crate::STACK, || 7, &mut said), 7);
            assert_eq!(
                crate::on_a_thread(1 << 20, || panic!("the run panics"), &mut said),
                5
            );
            assert_eq!(said, b"");
            assert_eq!(crate::on_a_thread(1 << 62, || 0, &mut said), 2);
            let said = String::from_utf8_lossy(&said);
            assert!(said.starts_with("jq: cannot start its run: "), "{said}");
        }
    }

    mod upstream {
        use serde::Deserialize as _;

        use super::ran;
        use crate::value::{Number, Value};

        /// One case of a file in jq's test format.
        #[derive(Debug)]
        enum Case<'a> {
            /// A filter run on an input, and the outputs it writes.
            Runs {
                filter: &'a str,
                input: &'a str,
                outputs: Vec<&'a str>,
            },
            /// A filter that does not compile.
            Fails(&'a str),
        }

        /// The cases of `text`, a file in jq's test format: a filter, its
        /// input and its outputs, a line each, or `%%FAIL` and a filter,
        /// each case ended by a blank line, `#` beginning a comment.
        fn cases(text: &str) -> Vec<Case<'_>> {
            let mut cases = Vec::new();
            let mut lines = text.lines().filter(|line| !line.starts_with('#'));
            while let Some(first) = lines.next() {
                if first.is_empty() {
                    continue;
                }
                if first == "%%FAIL" {
                    cases.push(Case::Fails(lines.next().unwrap_or_default()));
                    continue;
                }
                let input = lines.next().unwrap_or_default();
                let outputs = lines.by_ref().take_while(|line| !line.is_empty()).collect();
                cases.push(Case::Runs {
                    filter: first,
                    input,
                    outputs,
                });
            }
            cases
        }

        /// The value the JSON text `text` is.
        fn value(text: &str) -> Value {
            let mut deserializer =
                atomos_json::Deserializer::from_slice(text.as_bytes()).numbers_as_written();
            Value::deserialize(&mut deserializer).expect("each output of a case is a JSON text")
        }

        /// Whether `written` is `expected` with every object's members in
        /// the same order -- `==` holds objects equal in any order -- and
        /// numbers equal by value; a double written as jq writes it, in 17
        /// digits (`18446744073709552000`), read as a number as written
        /// and compared as the double it is nearest.
        fn same(written: &Value, expected: &Value) -> bool {
            match (written, expected) {
                (Value::Number(left), Value::Number(right))
                    if matches!(
                        (left, right),
                        (Number::Double(_), Number::Literal(_))
                            | (Number::Literal(_), Number::Double(_))
                    ) =>
                {
                    left.as_double().to_bits() == right.as_double().to_bits()
                }
                (Value::Array(written), Value::Array(expected)) => {
                    written.len() == expected.len()
                        && written.iter().zip(expected.iter()).all(|(a, b)| same(a, b))
                }
                (Value::Object(written), Value::Object(expected)) => {
                    written.len() == expected.len()
                        && written
                            .iter()
                            .zip(expected.iter())
                            .all(|((name, a), (other, b))| name == other && same(a, b))
                }
                _ => written == expected,
            }
        }

        /// Holds every case of `text` and names each that fails.
        fn holds(text: &str) {
            let cases = cases(text);
            assert!(!cases.is_empty(), "the file holds cases");
            let mut failed = Vec::new();
            for case in &cases {
                match case {
                    Case::Runs {
                        filter,
                        input,
                        outputs,
                    } => {
                        let ran = ran(&["-c", "--", filter], input);
                        let written: Vec<Value> = ran.output.lines().map(value).collect();
                        let expected: Vec<Value> =
                            outputs.iter().map(|output| value(output)).collect();
                        let held = ran.status == 0
                            && written.len() == expected.len()
                            && written.iter().zip(&expected).all(|(a, b)| same(a, b));
                        failed.extend((!held).then(|| format!("{case:?}: {ran:?}")));
                    }
                    Case::Fails(filter) => {
                        let ran = ran(&["-n", "--", filter], "");
                        failed.extend((ran.status != 3).then(|| format!("{case:?}: {ran:?}")));
                    }
                }
            }
            assert!(
                failed.is_empty(),
                "{} of {} cases fail:\n{}",
                failed.len(),
                cases.len(),
                failed.join("\n")
            );
        }

        /// Verifies: REQ-JQ-1. Technique: scenario. Oracle: reference
        /// (jaq-core 3.1.2's tests, each case of the language this command
        /// takes in, in jq's test format).
        #[test]
        fn the_language_s_cases_of_jaq_core_hold() {
            holds(include_str!("../../data/tests/core.test"));
        }

        /// Verifies: REQ-JQ-1. Technique: scenario. Oracle: reference
        /// (jaq-std 3.0.4's tests, each case of the standard library this
        /// command takes in, in jq's test format).
        #[test]
        fn the_library_s_cases_of_jaq_std_hold() {
            holds(include_str!("../../data/tests/library.test"));
        }

        /// Verifies: REQ-JQ-1, REQ-JQ-5. Technique: scenario. Oracle:
        /// reference (jaq-json 2.0.3's tests, each case of the values this
        /// command takes in, in jq's test format).
        #[test]
        fn the_values_cases_of_jaq_json_hold() {
            holds(include_str!("../../data/tests/value.test"));
        }

        /// Verifies: REQ-JQ-1. Technique: partition. Oracle: reference
        /// (jq 1.7.1, Debian's: each output the one it gives for the case,
        /// a case of every path of the language).
        #[test]
        fn the_language_s_paths_answer_as_jq_answers() {
            holds(include_str!("../../data/tests/language.test"));
        }

        /// Verifies: REQ-JQ-1. Technique: partition. Oracle: reference
        /// (jq 1.7.1, Debian's: each output the one it gives for the case,
        /// a case of every path of the library and the values).
        #[test]
        fn the_library_s_and_the_values_paths_answer_as_jq_answers() {
            holds(include_str!("../../data/tests/library-and-values.test"));
        }

        /// Verifies: REQ-JQ-1, REQ-FORMAT-308, REQ-FORMAT-309. Technique:
        /// partition (jq's own form, a leap second in and out of its place,
        /// RFC 3339's other forms, forms it lacks, RFC 9557's suffix
        /// elective and critical). Oracle: reference (jq 1.7.1, Debian's,
        /// where RFC 3339 reads the instant jq reads; atomos-timestamp's
        /// refusals, RFC 3339 sections 5.6 and 5.7 and RFC 9557 section 3,
        /// elsewhere: the 24 inputs of the lane norms-r70's capture).
        #[test]
        fn fromdateiso8601_answers_as_jq_where_rfc_3339_reads_alike() {
            holds(include_str!("../../data/tests/dates.test"));
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-JQ-6. Technique: property. Oracle: relation (a
        /// run ends with one of jq's statuses, whatever its words, filter
        /// and input, none of which halts).
        #[test]
        fn any_words_and_input_end_with_a_status_and_no_panic(
            words in proptest::collection::vec(
                prop_oneof![
                    Just("-n".to_owned()), Just("-c".to_owned()), Just("-r".to_owned()),
                    Just("-s".to_owned()), Just("-R".to_owned()), Just("-e".to_owned()),
                    Just("--arg".to_owned()), Just("--argjson".to_owned()),
                    Just("--indent".to_owned()), Just("--args".to_owned()),
                    "[ -~]{0,12}",
                ],
                0..6,
            ),
            input in proptest::collection::vec(any::<u8>(), 0..64),
        ) {
            let words: Vec<&str> = words.iter().map(String::as_str).collect();
            let ran = ran_in(&words, &input, false, &[]);
            prop_assert!(ran.status <= 5, "{words:?}: {ran:?}");
        }
    }
}
