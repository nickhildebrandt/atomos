// SPDX-License-Identifier: GPL-3.0-or-later

//! The person's variables and functions: one store every window of the
//! application shares, as every window's equation shared upstream's
//! `MathVariables` and `FunctionManager` (`lib/math-variables.vala`,
//! `lib/function-manager.vala`), read from their files once and written
//! back as they change.
//!
//! The files are read after the first window's first frame, and read and
//! written off the main thread (the rulebook, R12.4). The engine's store
//! reads a file only where it is a regular one of at most a mebibyte. A file
//! that cannot be read is never written over: it is renamed
//! `<file>.unreadable` (`.unreadable.2`, and on, where that name is taken)
//! and kept for the person, who is told in a toast; where even the rename
//! fails, the file is never written. What the person sets before the files
//! are read stays, over what the files held.
//!
//! The writes of a file run one at a time, each of the store as it is when
//! it starts, so that the last change is the one kept; the application is
//! held while one runs, so that quitting does not cut it off. A failure is
//! said in the journal and, in a toast, in the window the person works in.
//!
//! A function is kept as the text of its definition. One that does not
//! parse as the file is read -- it calls a function defined after it, or a
//! variable deleted since -- is defined again as the others come, until no
//! more parse; the rest stay as they were written, listed, and are written
//! back unchanged (upstream parsed a function only where it was called).

use std::any::Any;
use std::cell::RefCell;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use atomos_calculator_model::budget::{Budget, Limits};
use atomos_calculator_model::constants;
use atomos_calculator_model::equation::{self, Environment, Settings};
use atomos_calculator_model::functions::user::{Definition, UserFunction};
use atomos_calculator_model::functions::{Function, Functions};
use atomos_calculator_model::number::Number;
use atomos_calculator_model::session::{Job, Session};
use atomos_calculator_model::store;
use atomos_calculator_model::text::Text;
use atomos_calculator_model::units::Units;
use atomos_calculator_model::variables::Variables;
use atomos_desktop_kit::journal;
use atomos_gettext::Message;
use atomos_journal::Priority;
use gtk::prelude::*;

use crate::messages::{self, translated};
use crate::window::Window;

/// The directory under the user's data directory the names are kept in.
const DIRECTORY: &str = "atomos-calculator";

/// The directory the person's names are kept in.
#[must_use]
pub fn directory() -> PathBuf {
    glib::user_data_dir().join(DIRECTORY)
}

/// The person's variables and functions, shared by the windows' equations.
#[derive(Debug, Clone)]
pub struct Names(Rc<RefCell<Store>>);

/// What the names are, and where they are kept.
#[derive(Debug)]
struct Store {
    /// The variables.
    variables: Variables,
    /// The functions that parse.
    functions: Functions,
    /// The definitions read that do not parse yet, as they were written.
    unresolved: Vec<Definition>,
    /// The units, with their symbols in the person's language.
    units: Units,
    /// The conversion keywords in the person's language, lower-cased.
    keywords: Vec<String>,
    /// How a definition read is parsed: the first window's settings.
    settings: Settings,
    /// The files, for names that are kept.
    files: Option<Files>,
}

/// The files of kept names.
#[derive(Debug)]
struct Files {
    /// The directory they are in.
    directory: PathBuf,
    /// The application, held while a write runs; its window says failures.
    application: glib::WeakRef<gtk::Application>,
    /// Whether they are being read, or have been.
    read: bool,
    /// The variables' file.
    variables: File,
    /// The functions' file.
    functions: File,
    /// The application's hold while a write runs.
    hold: Option<gio::ApplicationHoldGuard>,
}

/// One file's state.
#[derive(Debug, Default)]
struct File {
    /// Whether it may be written.
    state: State,
    /// Whether the names changed since it was last written.
    changed: bool,
    /// Whether a write runs.
    writing: bool,
}

/// Whether a file may be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum State {
    /// Not yet: it is not read.
    #[default]
    Unread,
    /// It was read, set aside, or never there.
    Writable,
    /// It could neither be read nor set aside, and is never written.
    Refused,
}

/// The two files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// The variables'.
    Variables,
    /// The functions'.
    Functions,
}

/// What is said of a file.
#[derive(Debug)]
struct Said {
    /// Its name in the directory.
    file: &'static str,
    /// The journal's words where it could not be read.
    unread: &'static str,
    /// The journal's words where it could not be set aside either.
    unmoved: &'static str,
    /// The journal's words where it could not be written.
    unwritten: &'static str,
    /// The toast where it was set aside, `%s` its new name.
    set_aside: Message,
    /// The toast where it is never written.
    refused: Message,
    /// The toast where a write failed.
    unsaved: Message,
}

/// What is said of the variables' file.
static VARIABLES: Said = Said {
    file: "variables",
    unread: "the variables could not be read",
    unmoved: "the unreadable variables could not be set aside",
    unwritten: "the variables could not be kept",
    set_aside: messages::VARIABLES_SET_ASIDE,
    refused: messages::VARIABLES_REFUSED,
    unsaved: messages::VARIABLES_UNSAVED,
};

/// What is said of the functions' file.
static FUNCTIONS: Said = Said {
    file: "functions",
    unread: "the functions could not be read",
    unmoved: "the unreadable functions could not be set aside",
    unwritten: "the functions could not be kept",
    set_aside: messages::FUNCTIONS_SET_ASIDE,
    refused: messages::FUNCTIONS_REFUSED,
    unsaved: messages::FUNCTIONS_UNSAVED,
};

impl Kind {
    /// What is said of the file.
    fn said(self) -> &'static Said {
        match self {
            Self::Variables => &VARIABLES,
            Self::Functions => &FUNCTIONS,
        }
    }
}

/// What a file's write is of.
#[derive(Debug)]
enum Content {
    /// The variables.
    Variables(Variables),
    /// The definitions of the functions.
    Functions(Vec<Definition>),
}

impl Content {
    /// Writes the content to its file.
    fn write(&self, path: &Path) -> Result<(), store::Error> {
        match self {
            Self::Variables(variables) => store::write_variables(path, variables),
            Self::Functions(definitions) => store::write_functions(path, definitions),
        }
    }
}

/// What reading the files came to.
#[derive(Debug)]
struct Read {
    /// The variables' file.
    variables: Reading<Variables>,
    /// The functions' file.
    functions: Reading<Vec<Definition>>,
}

/// What reading a file came to.
#[derive(Debug)]
enum Reading<T> {
    /// Its content: none where there is no file.
    Read(T),
    /// It could not be read, and was renamed.
    SetAside {
        /// Why it could not be read.
        error: Failure,
        /// Its new name.
        aside: String,
    },
    /// It could not be read, nor renamed: it is never written.
    Refused {
        /// Why it could not be read.
        error: Failure,
        /// Why it could not be renamed, where it was tried.
        moving: Option<io::Error>,
    },
}

/// A failure of a task on another thread.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Failure {
    /// The store refused a file.
    #[error(transparent)]
    Store(#[from] store::Error),
    /// The task panicked.
    #[error(transparent)]
    Panicked(#[from] Panicked),
}

/// A task on another thread that panicked: its panic, as an error (the
/// rulebook, R12.2).
#[derive(Debug, Clone, thiserror::Error)]
#[error("a task panicked: {said}")]
pub(crate) struct Panicked {
    /// What the panic said, where it said a text.
    pub(crate) said: String,
}

impl From<Box<dyn Any + Send>> for Panicked {
    fn from(payload: Box<dyn Any + Send>) -> Self {
        let said = payload
            .downcast_ref::<&str>()
            .map(|said| (*said).to_owned())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_default();
        Self { said }
    }
}

/// What a task on another thread came to: its value, or its panic.
pub(crate) fn joined<T>(result: std::thread::Result<T>) -> Result<T, Panicked> {
    result.map_err(Panicked::from)
}

impl Names {
    /// Names kept in no file: the command line's, and an equation's
    /// outside a window.
    #[must_use]
    pub fn detached() -> Self {
        Self(Rc::new(RefCell::new(Store {
            variables: Variables::new(),
            functions: Functions::new(),
            unresolved: Vec::new(),
            units: Units::with_translations(|symbols| translated(*symbols)),
            keywords: [messages::IN, messages::TO]
                .into_iter()
                .map(|keyword| translated(keyword).to_lowercase())
                .collect(),
            settings: Settings::default(),
            files: None,
        })))
    }

    /// Names kept in files under `directory`, which are read with the
    /// first load, after a window's first frame; the application's window says what
    /// fails.
    #[must_use]
    pub fn kept_in(directory: &Path, application: &impl IsA<gtk::Application>) -> Self {
        let names = Self::detached();
        names.0.borrow_mut().files = Some(Files {
            directory: directory.to_owned(),
            application: application.as_ref().downgrade(),
            read: false,
            variables: File::default(),
            functions: File::default(),
            hold: None,
        });
        names
    }

    /// Reads the files off the main thread, the first time; definitions
    /// read are parsed with `settings`.
    pub(crate) fn load(&self, settings: Settings) {
        let directory = {
            let mut store = self.0.borrow_mut();
            store.settings = settings;
            let Some(files) = store.files.as_mut().filter(|files| !files.read) else {
                return;
            };
            files.read = true;
            files.directory.clone()
        };
        let read = gio::spawn_blocking(move || Read::of(&directory));
        let names = self.clone();
        glib::spawn_future_local(async move { names.loaded(read.await) });
    }

    /// Takes the files' names in, under what was set meanwhile, and writes
    /// back what changed.
    fn loaded(&self, read: std::thread::Result<Read>) {
        let read = joined(read).unwrap_or_else(Read::lost);
        let variables = self.took(Kind::Variables, read.variables);
        let definitions = self.took(Kind::Functions, read.functions);
        let writes = {
            let mut store = self.0.borrow_mut();
            let mut merged = variables.unwrap_or_default();
            for (name, value) in store.variables.iter() {
                merged.set(name, value.clone());
            }
            store.variables = merged;
            let definitions: Vec<Definition> = definitions
                .unwrap_or_default()
                .into_iter()
                .filter(|definition| {
                    !matches!(
                        store.functions.get(&definition.name),
                        Some(Function::User(_))
                    )
                })
                .collect();
            store.unresolved.extend(definitions);
            store.resolve();
            store
                .files
                .as_mut()
                .map_or_else(Vec::new, Files::changed_since_read)
        };
        for (kind, path) in writes {
            self.write(kind, path);
        }
    }

    /// Says what reading a file came to, marks whether it may be written,
    /// and returns its content where it was read.
    fn took<T>(&self, kind: Kind, reading: Reading<T>) -> Option<T> {
        let said = kind.said();
        let (content, state) = match reading {
            Reading::Read(content) => (Some(content), State::Writable),
            Reading::SetAside { error, aside } => {
                journal::failed(Priority::Warning, said.unread, &error);
                self.say(&Text::with(said.set_aside, &[&aside]));
                (None, State::Writable)
            }
            Reading::Refused { error, moving } => {
                journal::failed(Priority::Warning, said.unread, &error);
                if let Some(error) = &moving {
                    journal::failed(Priority::Warning, said.unmoved, error);
                }
                self.say(&Text::of(said.refused));
                (None, State::Refused)
            }
        };
        self.0
            .borrow_mut()
            .files
            .iter_mut()
            .for_each(|files| files.file(kind).state = state);
        content
    }

    /// Notes that a file's names changed, and writes it where it may be.
    fn keep(&self, kind: Kind) {
        let path = self
            .0
            .borrow_mut()
            .files
            .as_mut()
            .and_then(|files| files.changed(kind));
        if let Some(path) = path {
            self.write(kind, path);
        }
    }

    /// Writes a file off the main thread, of the names as they are now.
    fn write(&self, kind: Kind, path: PathBuf) {
        let content = self.0.borrow().content(kind);
        let written = gio::spawn_blocking(move || content.write(&path));
        let names = self.clone();
        glib::spawn_future_local(async move { names.written(kind, written.await) });
    }

    /// Says a write's failure, and writes again where the names changed
    /// meanwhile.
    fn written(&self, kind: Kind, written: std::thread::Result<Result<(), store::Error>>) {
        if let Err(error) = outcome(written) {
            let said = kind.said();
            journal::failed(Priority::Warning, said.unwritten, &error);
            self.say(&Text::of(said.unsaved));
        }
        let next = self
            .0
            .borrow_mut()
            .files
            .as_mut()
            .and_then(|files| files.written(kind));
        if let Some(path) = next {
            self.write(kind, path);
        }
    }

    /// Says a failure in a toast of the window the person works in.
    fn say(&self, text: &Text) {
        let application = self
            .0
            .borrow()
            .files
            .as_ref()
            .and_then(|files| files.application.upgrade());
        let window = application
            .and_then(|application| application.active_window())
            .and_downcast::<Window>();
        if let Some(window) = window {
            window.toast(&messages::text(text));
        }
    }

    /// Starts a solve of the session with the names.
    pub(crate) fn solve(&self, session: &mut Session) -> Option<Job> {
        let store = self.0.borrow();
        let keywords: Vec<&str> = store.keywords.iter().map(String::as_str).collect();
        session.solve(&store.variables, &store.functions, &store.units, &keywords)
    }

    /// Sets a variable, and keeps it.
    pub(crate) fn assign(&self, name: &str, value: Number) {
        {
            let mut store = self.0.borrow_mut();
            store.variables.set(name, value);
            store.resolve();
        }
        self.keep(Kind::Variables);
    }

    /// Defines a function, in place of any of its name, and keeps it.
    pub(crate) fn define(&self, function: UserFunction) {
        {
            let mut store = self.0.borrow_mut();
            let name = function.name().to_owned();
            store
                .unresolved
                .retain(|definition| definition.name != name);
            // The solve refuses a built-in function's name before it asks
            // for a definition, so the definition is taken.
            let _ = store.functions.define(function);
            store.resolve();
        }
        self.keep(Kind::Functions);
    }

    /// Deletes a variable.
    pub(crate) fn delete_variable(&self, name: &str) {
        self.0.borrow_mut().variables.remove(name);
        self.keep(Kind::Variables);
    }

    /// Deletes a function, parsed or not.
    pub(crate) fn delete_function(&self, name: &str) {
        {
            let mut store = self.0.borrow_mut();
            store.functions.remove(name);
            store
                .unresolved
                .retain(|definition| definition.name != name);
        }
        self.keep(Kind::Functions);
    }

    /// The variables, by name.
    pub(crate) fn variables(&self) -> Vec<(String, Number)> {
        self.0
            .borrow()
            .variables
            .iter()
            .map(|(name, value)| (name.to_owned(), value.clone()))
            .collect()
    }

    /// The definitions of the person's functions, those that do not parse
    /// among them, by name.
    pub(crate) fn user_functions(&self) -> Vec<Definition> {
        self.0.borrow().definitions()
    }

    /// Whether a name is a variable or a constant.
    pub(crate) fn is_variable_or_constant(&self, name: &str) -> bool {
        self.0.borrow().variables.contains(name) || constants::is_constant(name)
    }

    /// Whether a name is a built-in function's.
    pub(crate) fn is_built_in_function(&self, name: &str) -> bool {
        matches!(
            self.0.borrow().functions.get(name),
            Some(Function::Builtin(_))
        )
    }

    /// Whether a name calls a function.
    pub(crate) fn is_function(&self, name: &str) -> bool {
        self.0.borrow().functions.is_defined(name)
    }

    /// The functions a typed prefix begins, each with what the completion
    /// says of it: a built-in one's description, a person's definition.
    pub(crate) fn function_completions(&self, typed: &str) -> Vec<(String, String)> {
        self.0
            .borrow()
            .functions
            .completions(typed)
            .into_iter()
            .map(|function| {
                let details = match function {
                    Function::Builtin(builtin) => translated(builtin.description),
                    Function::User(user) => {
                        let definition = user.definition();
                        let written = format!(
                            "{}({})={}",
                            definition.name,
                            definition.parameters.join(";"),
                            definition.expression
                        );
                        if definition.description.is_empty() {
                            written
                        } else {
                            format!("{written}\n{}", definition.description)
                        }
                    }
                };
                (format!("{}()", function.name()), details)
            })
            .collect()
    }

    /// The variables a typed prefix begins, with their values.
    pub(crate) fn variable_completions(&self, typed: &str) -> Vec<(String, Number)> {
        let store = self.0.borrow();
        store
            .variables
            .completions(typed)
            .into_iter()
            .filter_map(|name| {
                store
                    .variables
                    .get(name)
                    .map(|value| (name.to_owned(), value.clone()))
            })
            .collect()
    }
}

impl Store {
    /// Parses the definitions that do not parse yet, again and again while
    /// one more does: one may call a function another defines.
    fn resolve(&mut self) {
        loop {
            let waiting = std::mem::take(&mut self.unresolved);
            let count = waiting.len();
            for definition in waiting {
                match self.parsed(definition.clone()) {
                    Ok(function) => {
                        let _ = self.functions.define(function);
                    }
                    Err(_) => self.unresolved.push(definition),
                }
            }
            if self.unresolved.len() == count {
                break;
            }
        }
    }

    /// A definition parsed with the names there are.
    fn parsed(
        &self,
        definition: Definition,
    ) -> Result<UserFunction, atomos_calculator_model::error::Error> {
        let keywords: Vec<&str> = self.keywords.iter().map(String::as_str).collect();
        let environment = Environment {
            settings: self.settings,
            variables: &self.variables,
            functions: &self.functions,
            units: &self.units,
            answer: None,
            keywords: &keywords,
        };
        equation::define(
            definition,
            &environment,
            &mut Budget::new(Limits::interactive()),
        )
    }

    /// Every definition, by name.
    fn definitions(&self) -> Vec<Definition> {
        let mut definitions: Vec<Definition> = self
            .functions
            .user_functions()
            .map(|function| function.definition().clone())
            .chain(self.unresolved.iter().cloned())
            .collect();
        definitions.sort_by(|left, right| left.name.cmp(&right.name));
        definitions
    }

    /// What a file is written with.
    fn content(&self, kind: Kind) -> Content {
        match kind {
            Kind::Variables => Content::Variables(self.variables.clone()),
            Kind::Functions => Content::Functions(self.definitions()),
        }
    }
}

impl Files {
    /// A file's state.
    fn file(&mut self, kind: Kind) -> &mut File {
        match kind {
            Kind::Variables => &mut self.variables,
            Kind::Functions => &mut self.functions,
        }
    }

    /// Notes that a file's names changed: the file to write now, where it
    /// may be written and no write of it runs.
    fn changed(&mut self, kind: Kind) -> Option<PathBuf> {
        let file = self.file(kind);
        file.changed = true;
        let start = file.state == State::Writable && !file.writing;
        start.then(|| self.start(kind))
    }

    /// The files whose names changed before they were read, to write now.
    fn changed_since_read(&mut self) -> Vec<(Kind, PathBuf)> {
        [Kind::Variables, Kind::Functions]
            .into_iter()
            .filter(|kind| {
                let file = self.file(*kind);
                file.changed && file.state == State::Writable
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|kind| (kind, self.start(kind)))
            .collect()
    }

    /// Notes that a write of a file starts, holding the application: the
    /// file's path.
    fn start(&mut self, kind: Kind) -> PathBuf {
        let file = self.file(kind);
        file.changed = false;
        file.writing = true;
        self.hold = self.hold.take().or_else(|| {
            self.application
                .upgrade()
                .map(|application| application.hold())
        });
        self.directory.join(kind.said().file)
    }

    /// Notes that a write of a file ended: the file to write again, where
    /// its names changed meanwhile. The application is let go once no
    /// write runs.
    fn written(&mut self, kind: Kind) -> Option<PathBuf> {
        let file = self.file(kind);
        file.writing = false;
        let again = file.changed;
        let next = again.then(|| self.start(kind));
        self.hold = self
            .hold
            .take()
            .filter(|_| self.variables.writing || self.functions.writing);
        next
    }
}

impl Read {
    /// Reads the files of a directory, setting aside each that cannot be
    /// read.
    fn of(directory: &Path) -> Self {
        Self {
            variables: reading(&directory.join(VARIABLES.file), store::read_variables),
            functions: reading(&directory.join(FUNCTIONS.file), store::read_functions),
        }
    }

    /// The files of a read that panicked: neither is known, so neither is
    /// written.
    fn lost(panicked: Panicked) -> Self {
        Self {
            variables: Reading::Refused {
                error: Failure::Panicked(panicked.clone()),
                moving: None,
            },
            functions: Reading::Refused {
                error: Failure::Panicked(panicked),
                moving: None,
            },
        }
    }
}

/// Reads a file, setting it aside where it cannot be read.
fn reading<T>(path: &Path, read: fn(&Path) -> Result<T, store::Error>) -> Reading<T> {
    match read(path) {
        Ok(content) => Reading::Read(content),
        Err(error) => match set_aside(path) {
            Ok(aside) => Reading::SetAside {
                error: error.into(),
                aside,
            },
            Err(moving) => Reading::Refused {
                error: error.into(),
                moving: Some(moving),
            },
        },
    }
}

/// Renames a file that cannot be read to the first free name of
/// `<file>.unreadable`, `<file>.unreadable.2`, and on: its new name.
fn set_aside(path: &Path) -> io::Result<String> {
    let name = path
        .file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
    let aside = (1..=u32::MAX)
        .map(|number| match number {
            1 => format!("{name}.unreadable"),
            _ => format!("{name}.unreadable.{number}"),
        })
        .find(|aside| fs::symlink_metadata(path.with_file_name(aside)).is_err())
        .unwrap_or_default();
    fs::rename(path, path.with_file_name(&aside))?;
    Ok(aside)
}

/// What a write on another thread came to.
fn outcome(written: std::thread::Result<Result<(), store::Error>>) -> Result<(), Failure> {
    Ok(joined(written)??)
}

#[cfg(test)]
mod tests {
    use super::{Failure, Names, Panicked, Read, Reading, joined, outcome};

    #[test]
    fn a_panic_is_said_as_an_error() {
        let said = |payload: Box<dyn std::any::Any + Send>| Panicked::from(payload).said;
        assert_eq!(said(Box::new("a text")), "a text");
        assert_eq!(said(Box::new(String::from("a string"))), "a string");
        assert_eq!(said(Box::new(7_u8)), "");
        assert!(joined(Ok::<u8, _>(1)).is_ok());
        let panicked: std::thread::Result<Result<(), _>> = Err(Box::new("lost"));
        assert!(matches!(outcome(panicked), Err(Failure::Panicked(_))));
    }

    #[test]
    fn a_read_that_panicked_is_taken_as_unreadable() {
        let names = Names::detached();
        names.loaded(Err(Box::new("lost")));
        let variables: Vec<String> = names
            .variables()
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        assert_eq!(variables, Vec::<String>::new());
        assert_eq!(names.user_functions(), Vec::new());
    }

    #[test]
    fn a_read_that_panicked_writes_neither_file() {
        let read = Read::lost(Panicked {
            said: "lost".to_owned(),
        });
        assert!(matches!(
            read.variables,
            Reading::Refused { moving: None, .. }
        ));
        assert!(matches!(
            read.functions,
            Reading::Refused { moving: None, .. }
        ));
    }
}
