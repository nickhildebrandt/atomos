// SPDX-License-Identifier: Apache-2.0

//! The resolution phase: everything is looked up once, before anything is built.
//!
//! §14b in one file. A build starts by resolving every variable — a literal, a
//! file on the build machine, a command run there — and then renders the
//! configuration with the values. What comes out has nothing left to look up, and
//! everything after it only executes.
//!
//! ## Why it is a phase and not a convenience
//!
//! A value resolved late is a value that can be resolved differently twice in one
//! build: two modules reading the same variable would write two different files,
//! and nothing in the build would say which one the machine got. Resolving once,
//! at the start, makes that impossible rather than unlikely.
//!
//! It also settles the cache without any special handling. The variables are part
//! of what the configuration *is*, so a changed value changes the rendered text,
//! which changes the inputs of every step derived from it, which changes their
//! keys (§13). Nothing has to remember that a template read a variable.
//!
//! ## This is the one file that runs a command
//!
//! §15.7 grants exactly this and its conditions are the contract of this module:
//!
//! - **Never through a shell.** A program and an explicit argument list. The
//!   program is an absolute path, which the check step enforces, so which program
//!   ran does not depend on the `PATH` the build happened to have.
//! - **On the build machine**, in the configuration's own directory unless the
//!   declaration names another — the values an operator wants are the revision a
//!   source tree is at or the name of a branch, and neither exists in an image.
//! - **In a fixed environment**, so that what a command prints does not depend on
//!   the locale of the machine the build ran on.
//! - **In the build log**, by name and arguments: a value that came from
//!   somewhere is a value somebody will want to trace, and a command's output is
//!   an *input* recorded like a package version rather than a third exception to
//!   byte identity (§13).
//! - **Never on the target machine.** Nothing here runs at boot.
//!
//! What this module does not do is render: that is
//! [`atomos_template`]'s, which knows no process and no filesystem.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use atomos_config::schema::Variable;
use atomos_config::schema::variables::From as Source;

/// How long a command may take before the build gives up on it.
///
/// Not enforced here: `std::process` has no timeout and a thread that waits is a
/// second failure mode. What is enforced is that nothing can ask a question —
/// standard input is closed, so a command that would prompt reads end-of-file and
/// stops instead of hanging in somebody's pipeline.
const NOTHING_TO_ANSWER: () = ();

/// The environment every command runs in.
///
/// Fixed for the same reason the package module fixes one: what a program prints
/// must not depend on the machine the build ran on. `PATH` is here even though
/// the program itself is named absolutely, because a program may start another.
const ENVIRONMENT: &[(&str, &str)] = &[
    ("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"),
    ("LC_ALL", "C.UTF-8"),
    ("LANG", "C.UTF-8"),
    // Nothing interactive, for anything that reads it: `git` in particular.
    ("GIT_TERMINAL_PROMPT", "0"),
];

/// What a variable was filled from, for the build log and the manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filled {
    /// The variable's name.
    pub name: String,
    /// Where the value came from, in the words a person would want: `a literal`,
    /// a path, or the command with its arguments.
    pub from: String,
    /// The value itself. Recorded because it is an input (§13).
    pub value: String,
}

/// Every variable, resolved.
#[derive(Debug, Clone, Default)]
pub struct Resolved {
    /// Name to value, for the renderer.
    pub values: BTreeMap<String, String>,
    /// What each one came from, in declaration order, for the log.
    pub how: Vec<Filled>,
}

/// What can go wrong resolving or rendering.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file a variable reads could not be read.
    #[error(
        "the variable {name:?} reads {path}, which cannot be read: {because}\n  \
         expected: a file beside the configuration, or an absolute path\n  \
         it is read on the build machine, before anything is built (§14b)"
    )]
    Unreadable {
        /// The variable.
        name: String,
        /// The path, as resolved against the configuration's directory.
        path: String,
        /// What the operating system said.
        because: String,
    },

    /// A command could not be started.
    #[error(
        "the variable {name:?} runs {argv}, which could not be started: {because}\n  \
         expected: a program at that exact path, since §15.7 forbids a PATH lookup\n  \
         check the path, or install what it names"
    )]
    Unstartable {
        /// The variable.
        name: String,
        /// The command, as it was written.
        argv: String,
        /// What the operating system said.
        because: String,
    },

    /// A command ran and failed.
    #[error(
        "the variable {name:?} ran {argv}, which failed: {status}\n  \
         it said: {said}\n  \
         a variable is resolved before anything is built, so nothing was built"
    )]
    Refused {
        /// The variable.
        name: String,
        /// The command, as it was written.
        argv: String,
        /// How it exited.
        status: String,
        /// What it wrote on standard error, trimmed and shortened.
        said: String,
    },

    /// A value is not a value a line of YAML can hold.
    #[error(
        "the variable {name:?} is {what}\n  \
         expected: one line of text\n  \
         a variable fills a field in a line, and a value with a line break in it \
         would move every line after it -- so an error would be reported against \
         a line nobody wrote"
    )]
    NotOneLine {
        /// The variable.
        name: String,
        /// What is wrong with it, in words.
        what: String,
    },

    /// The configuration could not be rendered with the values.
    #[error("{0}")]
    Rendering(String),
}

/// Resolve every variable, in the directory the configuration lives in.
///
/// # Errors
///
/// [`Error`] naming the variable, what it was asked to do, and what happened.
pub fn resolve(variables: &BTreeMap<String, Variable>, beside: &Path) -> Result<Resolved, Error> {
    let () = NOTHING_TO_ANSWER;
    let mut resolved = Resolved::default();

    for (name, variable) in variables {
        // A variable with no source, or two, is refused by the check step; a
        // caller that skipped it gets the same refusal rather than a guess.
        let Some(source) = variable.from() else {
            return Err(Error::NotOneLine {
                name: name.clone(),
                what: "a variable without exactly one source, which the check step refuses"
                    .to_owned(),
            });
        };

        let (value, from) = match source {
            Source::Literal(value) => (value, "a literal".to_owned()),
            Source::File(path) => {
                let whole = beside.join(&path);
                let read = std::fs::read_to_string(&whole).map_err(|error| Error::Unreadable {
                    name: name.clone(),
                    path: whole.display().to_string(),
                    because: error.to_string(),
                })?;
                (read, format!("the file {path}"))
            }
            Source::Command {
                argv,
                working_directory,
            } => {
                let directory = working_directory
                    .as_ref()
                    .map_or_else(|| beside.to_path_buf(), |named| beside.join(named));
                let printed = ran(name, &argv, &directory)?;
                (printed, argv.join(" "))
            }
        };

        let value = one_line(name, &value)?;
        resolved.how.push(Filled {
            name: name.clone(),
            from,
            value: value.clone(),
        });
        resolved.values.insert(name.clone(), value);
    }

    Ok(resolved)
}

/// Run one command and take what it printed.
fn ran(name: &str, argv: &[String], directory: &PathBuf) -> Result<String, Error> {
    let (program, arguments) = argv.split_first().ok_or_else(|| Error::Unstartable {
        name: name.to_owned(),
        argv: String::new(),
        because: "an empty command, which the check step refuses".to_owned(),
    })?;

    let mut command = Command::new(program);
    command.args(arguments);
    command.current_dir(directory);
    // Nothing inherited: not the locale, not a variable somebody exported, not
    // the terminal. What a build does must not depend on the shell it started in.
    command.env_clear();
    for (variable, value) in ENVIRONMENT {
        command.env(variable, value);
    }
    // Closed rather than inherited, so a command that would ask a question reads
    // end-of-file and stops instead of waiting for somebody who is not there.
    command.stdin(Stdio::null());

    let finished = command.output().map_err(|error| Error::Unstartable {
        name: name.to_owned(),
        argv: argv.join(" "),
        because: error.to_string(),
    })?;

    if !finished.status.success() {
        let said = String::from_utf8_lossy(&finished.stderr)
            .trim()
            .chars()
            .take(400)
            .collect::<String>();
        return Err(Error::Refused {
            name: name.to_owned(),
            argv: argv.join(" "),
            status: finished.status.to_string(),
            said: if said.is_empty() {
                "nothing".to_owned()
            } else {
                said
            },
        });
    }

    String::from_utf8(finished.stdout).map_err(|_| Error::NotOneLine {
        name: name.to_owned(),
        what: "not text: the command printed bytes that are not UTF-8".to_owned(),
    })
}

/// One line, or a refusal saying why.
fn one_line(name: &str, value: &str) -> Result<String, Error> {
    let trimmed = value.trim_end_matches(['\n', '\r']);
    if trimmed.contains('\n') {
        return Err(Error::NotOneLine {
            name: name.to_owned(),
            what: format!("{} lines of text", trimmed.lines().count()),
        });
    }
    Ok(trimmed.to_owned())
}

/// Render a configuration with the resolved values.
///
/// The text that comes out is what is checked, what is planned, what is cached
/// and what a person can be shown (§14b).
///
/// # Errors
///
/// [`Error::Rendering`] if the file uses a template *statement* rather than a
/// value, or names a variable the block does not declare.
pub fn rendered(display: &str, source: &str, resolved: &Resolved) -> Result<String, Error> {
    // A configuration says what the system *is*; it is not a program. A loop or
    // a condition in it would be a step list with an ordering somebody can get
    // wrong, which is the one thing the schema exists to avoid -- so the two
    // constructs that would make it one are refused by name rather than
    // rendered.
    for (opening, what) in [("{%", "a statement"), ("{#", "a comment")] {
        if source.contains(opening) {
            return Err(Error::Rendering(format!(
                "{display}: {what} -- `{opening}` -- in a configuration file\n  \
                 expected: `{{{{ name }}}}` and nothing else\n  \
                 a configuration says what the system is; a loop or a condition in it \
                 would make it a program with an order to get wrong. YAML has its own \
                 comments, which are `#`"
            )));
        }
    }

    if !source.contains("{{") {
        return Ok(source.to_owned());
    }

    // Every tag holds a declared name and nothing else. Checked here rather than
    // left to the renderer for two reasons: a configuration is not a program, so
    // `{{ a + b }}` and `{{ name | upper }}` are expressions that have no business
    // in one -- and the renderer's own message for a name nobody declared is
    // "undefined value", which names neither the variable nor the line (§6).
    for (line, tag) in tags(source) {
        let name = tag.trim();
        if resolved.values.contains_key(name) {
            continue;
        }
        let known = if resolved.values.is_empty() {
            "the file declares no variables at all".to_owned()
        } else {
            format!(
                "declared: {}",
                resolved
                    .values
                    .keys()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        let a_name = name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
        return Err(Error::Rendering(format!(
            "{display}:{line}: {}\n  \
             expected: {{{{ name }}}}, where the name is a variable this file declares\n  \
             found:    {{{{ {name} }}}}\n  \
             {known}",
            if a_name {
                "a variable nothing declares"
            } else {
                "an expression in a configuration file, which says what the system is rather \
                 than how to work it out"
            }
        )));
    }

    let mut context = atomos_template::Context::new();
    for (name, value) in &resolved.values {
        context.set(name, atomos_template::Value::Text(value.clone()));
    }
    atomos_template::render(display, source, &context)
        .map_err(|error| Error::Rendering(format!("{display}: {error}")))
}

/// Every `{{ … }}` in the source, with the line it is on.
///
/// Written here rather than taken from the renderer because it is asked *before*
/// rendering, to give a name nobody declared a message that names it and the line
/// (§6). A tag that is never closed is left to the renderer, which has the better
/// message for that one.
fn tags(source: &str) -> Vec<(usize, &str)> {
    let mut found = Vec::new();
    for (index, line) in source.lines().enumerate() {
        let mut rest = line;
        while let Some(start) = rest.find("{{") {
            let after = &rest[start + 2..];
            let Some(end) = after.find("}}") else { break };
            found.push((index + 1, &after[..end]));
            rest = &after[end + 2..];
        }
    }
    found
}
