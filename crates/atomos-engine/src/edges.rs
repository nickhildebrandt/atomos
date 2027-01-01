// SPDX-License-Identifier: Apache-2.0

//! The edges a tree's files draw by what they start and load (decision
//! 0264, its derivations `needed`, `interpreter`, `note-*`, `shebang` and
//! `exec`; roadmap M15.62), each through the composition's grammar with its
//! evidence:
//!
//! - an ELF file needs each soname of its `DT_NEEDED` and the path of its
//!   interpreter, hard; and the libraries its dlopen notes name at their
//!   priority, `required` hard and the others soft -- through the feature
//!   the note names where the feature is that one note's, so that a module
//!   can ask for the feature (`systemd:tpm`), and by its soname where a
//!   feature is several notes, each of which is wanted (systemd's `tpm` is
//!   three); every file read by the one reader, `atomos_elf`;
//! - a script needs the interpreter its `#!` names, as the kernel reads the
//!   line (`Shebang`), and, where that is `env`, the program `env` finds
//!   by the name it is given (0064 point 7);
//! - a unit needs each program its `Exec*` lines start, as systemd reads
//!   them -- the reader of units, the crate's `units::reader` -- by its
//!   path or by systemd's search for a name (0064 point 8);
//! - a library needs what it loads and no metadata declares, by the
//!   composition's one table of such loads, each with its cause
//!   (`atomos_composition::undeclared`, the derivation `undeclared`);
//! - a plugin registry needs the plugins it names, and each plugin's
//!   package is a member of its slot (`crate::registries`, the derivation
//!   `registry`; roadmap M15.63).
//!
//! What the tree does not say is never guessed: a file the reader refuses,
//! a note that is no list of libraries, a word only the machine fills in, a
//! name nothing in the search holds, a note whose feature the grammar
//! cannot say -- each is an [`Undrawn`], said to the caller with its file.
//! Who provides a soname or a path is the owners' lists' to draw
//! (`listed`), not this.

use std::collections::{BTreeMap, VecDeque};

use atomos_composition::{
    Builder, Component, Derivation, Feature, File, Interface, Node, Reason, Tree,
};
use atomos_elf::dlopen::{Dlopen, Priority};
use atomos_graph::{Relation, Strength};
use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_objects::{NormalPath, TreePath};

use crate::units::SEARCHED;
use crate::units::reader::{a_drop_in, a_unit, unit_of, unit_starts};

pub use crate::registries::Refused;

/// A script's interpreter line as the kernel reads it (`binfmt_script`):
/// after `#!` and any blanks, the interpreter up to the next blank, and the
/// rest of the line, its blanks at both ends taken off, as one argument.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Shebang {
    /// The interpreter, as the line names it.
    pub(crate) interpreter: String,
    /// The one argument the kernel hands it before the script, where the
    /// line has one.
    pub(crate) argument: Option<String>,
}

/// The longest interpreter line the kernel reads (`BINPRM_BUF_SIZE`): an
/// interpreter's name that does not end within it is refused.
const LINE: usize = 256;

impl Shebang {
    /// The interpreter line of `contents`, read from its first
    /// [`LINE`] bytes as the kernel reads it: none for a file that does
    /// not begin with `#!`, for one that names no interpreter, and for one
    /// whose interpreter's name runs past them, which the kernel refuses
    /// rather than cut.
    pub(crate) fn of(contents: &[u8]) -> Option<Self> {
        let mut buffer = [0u8; LINE];
        let read = contents.len().min(LINE);
        buffer[..read].copy_from_slice(&contents[..read]);
        if !buffer.starts_with(b"#!") {
            return None;
        }
        let blank = |byte: u8| byte == b' ' || byte == b'\t';
        let ends = |byte: u8| blank(byte) || byte == 0;
        let last = LINE - 1;
        let mut end = if let Some(newline) = buffer.iter().position(|byte| *byte == b'\n') {
            newline
        } else {
            let name = (2..last).find(|at| !blank(buffer[*at]))?;
            (name..=last).find(|at| ends(buffer[*at]))?;
            last
        };
        while end > 2 && blank(buffer[end - 1]) {
            end -= 1;
        }
        let name = (2..end).find(|at| !blank(buffer[*at]))?;
        let separator = (name..end).find(|at| ends(buffer[*at]));
        let interpreter = String::from_utf8_lossy(&buffer[name..separator.unwrap_or(end)]);
        let argument = separator
            .filter(|at| buffer[*at] != 0)
            .and_then(|at| (at..end).find(|from| !blank(buffer[*from])))
            .map(|from| {
                let bytes = &buffer[from..end];
                let cut = bytes
                    .iter()
                    .position(|byte| *byte == 0)
                    .unwrap_or(bytes.len());
                String::from_utf8_lossy(&bytes[..cut]).into_owned()
            });
        Some(Self {
            interpreter: interpreter.into_owned(),
            argument,
        })
    }

    /// The line as the kernel read it: `#!`, the interpreter, and its
    /// argument after one blank.
    pub(crate) fn line(&self) -> String {
        match &self.argument {
            Some(argument) => format!("#!{} {argument}", self.interpreter),
            None => format!("#!{}", self.interpreter),
        }
    }

    /// The program `env` runs, where the interpreter is `env`, as GNU
    /// `env` reads the one argument the kernel hands it: one word, split
    /// into words only where `-S` (`--split-string`) hands a string; its
    /// options read as getopt reads them (clusters, a long option by a
    /// prefix only it starts, a value attached or the next word) up to the
    /// first other word; `-` and each `NAME=VALUE` then passed by; the first
    /// other word the program. None where `env` runs no program or the
    /// script itself, where an option is unknown, and where the words quote,
    /// escape or name a variable, which this reading does not decode.
    pub(crate) fn through_env(&self) -> Option<&str> {
        if self.interpreter.rsplit('/').next() != Some("env") {
            return None;
        }
        let mut words = VecDeque::from([self.argument.as_deref()?]);
        while let Some(word) = words.pop_front() {
            if word.contains(['"', '\'', '\\', '$']) {
                return None;
            }
            if word == "--" {
                break;
            }
            if word == "-" || !word.starts_with('-') {
                words.push_front(word);
                break;
            }
            if let Some(long) = word.strip_prefix("--") {
                let (name, value) = long
                    .split_once('=')
                    .map_or((long, None), |(name, value)| (name, Some(value)));
                match (value, long_option(name)?) {
                    (Some(value), Value::Split) => split(&mut words, value),
                    (None, Value::Split) => {
                        let value = words.pop_front()?;
                        split(&mut words, value);
                    }
                    (None, Value::Required) => {
                        words.pop_front()?;
                    }
                    (_, Value::Refused) | (Some(_), Value::Flag) => return None,
                    _ => {}
                }
                continue;
            }
            for (at, option) in word.char_indices().skip(1) {
                let rest = &word[at + option.len_utf8()..];
                match option {
                    'i' | 'v' => continue,
                    'u' | 'C' | 'a' if rest.is_empty() => {
                        words.pop_front()?;
                    }
                    'u' | 'C' | 'a' => {}
                    'S' if rest.is_empty() => {
                        let value = words.pop_front()?;
                        split(&mut words, value);
                    }
                    'S' => split(&mut words, rest),
                    _ => return None,
                }
                break;
            }
        }
        let mut operands = words.into_iter().peekable();
        operands.next_if_eq(&"-");
        operands.find(|word| !word.contains('='))
    }
}

/// What a long option of GNU `env` does with a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Value {
    /// It takes none; one attached by `=` is refused.
    Flag,
    /// It takes one only attached by `=`.
    Optional,
    /// It takes one, attached or the next word.
    Required,
    /// It takes one and splits it into words in front of the rest.
    Split,
    /// `env` runs no program under it.
    Refused,
}

/// GNU `env`'s long options (coreutils' `longopts`).
const LONG_OPTIONS: [(&str, Value); 13] = [
    ("ignore-environment", Value::Flag),
    ("null", Value::Refused),
    ("unset", Value::Required),
    ("chdir", Value::Required),
    ("default-signal", Value::Optional),
    ("ignore-signal", Value::Optional),
    ("block-signal", Value::Optional),
    ("list-signal-handling", Value::Flag),
    ("debug", Value::Flag),
    ("split-string", Value::Split),
    ("argv0", Value::Required),
    ("help", Value::Refused),
    ("version", Value::Refused),
];

/// The long option `name` spells, as getopt finds it: by its whole name,
/// else by a prefix of only one; None where no option or several start so.
fn long_option(name: &str) -> Option<Value> {
    if let Some((_, exact)) = LONG_OPTIONS.iter().find(|(option, _)| *option == name) {
        return Some(*exact);
    }
    let mut prefixed = LONG_OPTIONS
        .iter()
        .filter(|(option, _)| option.starts_with(name));
    match (prefixed.next(), prefixed.next()) {
        (Some((_, only)), None) => Some(*only),
        _ => None,
    }
}

/// Puts the words of the string `-S` hands `env` in front of the rest.
fn split<'a>(words: &mut VecDeque<&'a str>, value: &'a str) {
    for word in value.split_whitespace().rev() {
        words.push_front(word);
    }
}

/// One program a unit's `Exec*` line starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Started {
    /// The line, its continuations joined.
    pub(crate) line: String,
    /// The program, as the command names it once its prefixes, specifiers
    /// and escapes are read.
    pub(crate) program: String,
    /// Where the tree holds it as systemd finds it: by its path, or the
    /// first directory of systemd's search that holds a file of its name;
    /// none where the tree holds none.
    pub(crate) found: Option<String>,
}

/// Every program the unit file at `path`, whose text is `text`, starts by
/// its `Exec*` lines, as systemd reads them: a line only the machine
/// decides -- a variable, a specifier the tree does not determine, an
/// escape systemd does not decode -- in `undecided`, and a command a shell
/// runs (`|`) as none, the shell's line being the shell's; and the line
/// systemd refuses, past which it reads nothing of the file -- of a unit's
/// own file, nothing at all.
pub(crate) fn started(
    rootfs: &Rootfs,
    path: &str,
    text: &str,
) -> (Vec<Started>, Vec<String>, Option<atomos_unit_file::Refused>) {
    let unit = unit_of(path, path);
    let mut out = Vec::new();
    let mut undecided = Vec::new();
    let (starts, refused) = unit_starts(text, &unit, a_drop_in(path));
    for (line, commands) in starts {
        let Ok(commands) = commands else {
            undecided.push(line);
            continue;
        };
        let programs = commands
            .into_iter()
            .filter(|command| !command.prefixes.contains('|'))
            .filter_map(|command| command.words.into_iter().next());
        for program in programs {
            let found = searched(rootfs, &program, SEARCHED);
            out.push(Started {
                line: line.clone(),
                program,
                found,
            });
        }
    }
    (out, undecided, refused)
}

/// The key of the file `path` names in the tree, every link on the way
/// followed by the one walk ([`crate::deliver::file`]); `None` where it
/// names no file -- or goes round the tree's links, which the audit refuses
/// with the links where a unit starts it (`crate::audit`).
fn held(rootfs: &Rootfs, path: &str) -> Option<String> {
    crate::deliver::file(rootfs, path)
        .ok()
        .flatten()
        .map(|(resolved, _)| resolved.key)
}

/// Where `program` is in the tree: by its path where it is one, else in the
/// first of `directories` that holds a file of its name anyone may run --
/// followed through every link, as the kernel finds it. None for a
/// relative path, which no search resolves.
pub(crate) fn searched(rootfs: &Rootfs, program: &str, directories: &[&str]) -> Option<String> {
    if program.starts_with('/') {
        return held(rootfs, program).map(|_| program.to_owned());
    }
    if program.contains('/') {
        return None;
    }
    copies(rootfs, program, directories).into_iter().next()
}

/// Every file of the name `program` in `directories` anyone may run, in
/// their order: the first is the one `execvp` and systemd run, and the
/// next the one they run once it is gone. A file no one may run is passed
/// by, as they pass it by.
pub(crate) fn copies(rootfs: &Rootfs, program: &str, directories: &[&str]) -> Vec<String> {
    let runnable = |candidate: &String| {
        held(rootfs, candidate).is_some_and(|at| {
            rootfs
                .entries()
                .get(&at)
                .is_some_and(|it| it.mode & 0o111 != 0)
        })
    };
    files(rootfs, program, directories)
        .into_iter()
        .filter(runnable)
        .collect()
}

/// Every file of the name `program` in `directories`, followed through
/// every link, whoever may run it, in their order: where none of them may
/// be run, systemd says so (`EACCES`) rather than that there is none.
pub(crate) fn files(rootfs: &Rootfs, program: &str, directories: &[&str]) -> Vec<String> {
    directories
        .iter()
        .map(|directory| format!("/{directory}/{program}"))
        .filter(|candidate| held(rootfs, candidate).is_some())
        .collect()
}

atomos_error::error! {
    /// What a file of the tree does not say, which no edge is drawn for.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Undrawn {
        /// An ELF file the one reader refuses.
        #[error("{path} is no program or library the loader reads")]
        Unreadable {
            /// The file.
            path: String,
            /// Why.
            #[source]
            why: atomos_elf::Error,
        },
        /// A path a file names that is no path in its one spelling.
        #[error("{path} names {named}, which is no absolute path in its one spelling")]
        Unspelled {
            /// The file.
            path: String,
            /// What it names.
            named: String,
        },
        /// A plugin a registry names by a name no slot's key can carry: empty,
        /// with a control character, or a role's own key.
        #[error("{path} names {named}, which no slot's key can carry")]
        Unkeyed {
            /// The registry.
            path: String,
            /// What it names.
            named: String,
        },
        /// A program a script or a unit starts by a name that no directory of
        /// the search holds.
        #[error("{path} starts {program}, which no directory searched for it holds")]
        Unfound {
            /// The file.
            path: String,
            /// The name.
            program: String,
        },
        /// A unit file or a drop-in holding a line systemd refuses: past it,
        /// systemd reads nothing of a drop-in, and of a unit's own file it loads
        /// nothing at all, so that nothing there starts.
        #[error("{path} holds a line systemd refuses, past which it starts nothing")]
        Refused {
            /// The file.
            path: String,
            /// The line, and why.
            #[source]
            why: atomos_unit_file::Refused,
        },
        /// A unit's line that only the machine decides.
        #[error("{path} starts what only the machine decides: {line}")]
        Undecided {
            /// The unit.
            path: String,
            /// Its line.
            line: String,
        },
        /// A file's feature of several dlopen notes, one of which names
        /// several libraries: the feature requires each note (decision 0264 as
        /// amended 2026-12-24), and a note of alternatives is met by one of
        /// them, which needs a group of its own the grammar does not have.
        #[error(
            "{path}'s feature {feature} is several dlopen notes, one with several alternatives, \
             which the composition's grammar cannot say"
        )]
        Alternatives {
            /// The file.
            path: String,
            /// The feature, as the notes name it.
            feature: String,
        },
        /// A file's dlopen note of several libraries that names no feature:
        /// alternatives no interface groups.
        #[error(
            "{path} has a dlopen note of the alternatives {} that names no feature, which no \
             interface groups",
            sonames.join(", ")
        )]
        Ungrouped {
            /// The file.
            path: String,
            /// The note's libraries, in the order they are tried.
            sonames: Vec<String>,
        },
        /// A file's feature of dlopen notes that differ in priority, which one
        /// edge to the feature cannot say.
        #[error(
            "{path}'s feature {feature} is dlopen notes of different priorities, which one edge to \
             the feature cannot say"
        )]
        Priorities {
            /// The file.
            path: String,
            /// The feature, as the notes name it.
            feature: String,
        },
        /// A file with dlopen notes that belongs to no package, whose project
        /// a feature is owned by.
        #[error("{path} has dlopen notes and belongs to no package, whose project owns its features")]
        Unowned {
            /// The file.
            path: String,
        },
        /// A plugin registry its reader refuses.
        #[error("{path} is no registry its program reads as it is written")]
        Registry {
            /// The registry.
            path: String,
            /// Why.
            #[source]
            why: Refused,
        },
        /// A plugin a cache lists that the tree lacks: a cache made for
        /// another tree.
        #[error("{registry} lists {plugin}, which the tree lacks")]
        Unfilled {
            /// The cache.
            registry: String,
            /// The plugin.
            plugin: String,
        },
        /// A plugin of a cache's directory that the cache does not list, or a
        /// directory with plugins and no cache: what its program loads the tree
        /// does not say.
        #[error("{plugin} is not in {registry}")]
        Unlisted {
            /// The cache.
            registry: String,
            /// The plugin.
            plugin: String,
        },
        /// An extension point a module of GTK's media directory implements
        /// other than GTK's own, met only in GTK's processes after their scan,
        /// which no slot holds.
        #[error(
            "{registry} lists the extension point {point}, which only GTK's own scan of its \
             directory loads and no slot holds"
        )]
        Unloaded {
            /// The cache.
            registry: String,
            /// The extension point.
            point: String,
        },
        /// A plugin a registry names, a manifest that makes its package a
        /// role's member, or a catalogue whose place makes its package a text
        /// domain's member, that belongs to no package, which a slot's member is.
        #[error("{file} is a plugin, a manifest or a catalogue and belongs to no package")]
        Unpackaged {
            /// The file, where it really is.
            file: String,
        },
        /// A fragment of WirePlumber's configuration, which merges into its
        /// sections and is not read here.
        #[error("{path} is a fragment of WirePlumber's configuration, which is not read here")]
        Fragment {
            /// The fragment.
            path: String,
        },
        /// A p11-kit module of a name another directory's module has too,
        /// whose keys p11-kit merges, which is not read here.
        #[error("{path} is a p11-kit module of a name another one has, whose keys p11-kit merges")]
        Merged {
            /// The module's file.
            path: String,
        },
        /// A p11-kit module whose file's name p11-kit warns of and reads under
        /// its whole name.
        #[error("{path} is no name p11-kit reads a module by")]
        Misnamed {
            /// The module's file.
            path: String,
        },
    }
}

/// What a file of a tree belongs to: the component that ships it, which a
/// plugin's slot has as its member, and the upstream project whose release
/// it is, which owns the features its dlopen notes name -- never the
/// component's name, so that a recipe split from one release, or renamed,
/// keeps meeting a need on the feature (roadmap M15.65).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    /// The component that ships the file.
    pub component: Component,
    /// The upstream project whose release the file is: `systemd`.
    pub project: String,
}

/// Draws the edges of every file of `rootfs`, as the tree `tree` of the
/// composition, into `builder`: each ELF file's, each script's and each
/// unit's, each plugin registry's, each edge with the nodes it joins and
/// its evidence. `owner` gives what a file belongs to ([`Owner`]): its
/// project owns the features its dlopen notes name, its component is the
/// member of the slot of a plugin it holds.
///
/// What a file does not say is no edge: every such file is in the answer,
/// in the tree's order, for the caller to report.
pub fn draw(
    rootfs: &Rootfs,
    tree: &Tree,
    owner: &dyn Fn(&str) -> Option<Owner>,
    builder: &mut Builder,
) -> Vec<Undrawn> {
    let entries = rootfs.entries();
    let mut undrawn = Vec::new();
    for (key, entry) in entries {
        let Content::File(contents) = &entry.content else {
            continue;
        };
        let path = format!("/{key}");
        let Ok(file) = TreePath::read(&path).map(|path| File {
            tree: tree.clone(),
            path,
        }) else {
            undrawn.push(Undrawn::Unspelled {
                path: path.clone(),
                named: path,
            });
            continue;
        };
        let mut drawing = Drawing {
            builder: &mut *builder,
            file,
            path: &path,
            undrawn: &mut undrawn,
        };
        if atomos_elf::is_elf(contents) {
            drawing.binary(contents, owner);
        } else if let Some(shebang) = (entry.mode & 0o111 != 0)
            .then(|| Shebang::of(contents))
            .flatten()
        {
            drawing.script(rootfs, &shebang);
        }
        if a_unit(key) {
            drawing.unit(rootfs, &String::from_utf8_lossy(contents));
        }
    }
    crate::registries::draw(rootfs, tree, owner, builder, &mut undrawn);
    undrawn
}

/// The edges of one file being drawn.
struct Drawing<'a> {
    builder: &'a mut Builder,
    file: File,
    path: &'a str,
    undrawn: &'a mut Vec<Undrawn>,
}

impl Drawing<'_> {
    /// An edge from the file to `to`.
    fn edge(
        &mut self,
        strength: Strength,
        to: Interface,
        derivation: Derivation,
        evidence: String,
    ) {
        let to = Node::Interface(to);
        let from = Node::File(self.file.clone());
        self.builder.node(from.clone()).node(to.clone()).edge(
            from,
            Relation::Requires(strength),
            to,
            Reason {
                derivation,
                evidence,
            },
        );
    }

    /// An edge to the path `named`, refused where it is no path in its one
    /// spelling.
    fn edge_to_path(&mut self, named: &str, derivation: Derivation, evidence: String) {
        match NormalPath::read(named) {
            Ok(path) => self.edge(Strength::Hard, Interface::Path(path), derivation, evidence),
            Err(_) => self.undrawn.push(Undrawn::Unspelled {
                path: self.path.to_owned(),
                named: named.to_owned(),
            }),
        }
    }

    /// An ELF file's edges: its libraries, its interpreter, its dlopen
    /// notes. One for another machine, an object file and a kernel module
    /// load nothing the loader loads here, and draw none.
    fn binary(&mut self, contents: &[u8], owner: &dyn Fn(&str) -> Option<Owner>) {
        let path = self.path;
        let unreadable = |why| Undrawn::Unreadable {
            path: path.to_owned(),
            why,
        };
        let object = match atomos_elf::read(contents) {
            Ok(object) => object,
            // Another machine's -- another class, another machine, or
            // big-endian, which no loader of this machine loads -- or no
            // program: an object file, a core, or a file of another type.
            // No edges of this tree's.
            Err(why)
                if why.foreign()
                    || matches!(
                        why,
                        atomos_elf::Error::NotProgram
                            | atomos_elf::Error::NotObject
                            | atomos_elf::Error::BigEndian
                    ) =>
            {
                return;
            }
            Err(why) => return self.undrawn.push(unreadable(why)),
        };
        for library in object.needed {
            self.edge(
                Strength::Hard,
                Interface::Soname(library),
                Derivation::Needed,
                String::new(),
            );
        }
        if let Some(interpreter) = object.interpreter {
            self.edge_to_path(&interpreter, Derivation::Interpreter, String::new());
        }
        self.undeclared(
            object.soname.as_deref(),
            atomos_recipe::BASE.layout.libraries,
        );
        // Notes it cannot read leave what the loader reads drawn.
        let notes = match atomos_elf::dlopen(contents) {
            Ok(notes) if notes.is_empty() => return,
            Ok(notes) => notes,
            Err(why) => return self.undrawn.push(unreadable(why)),
        };
        let Some(Owner {
            component: Component::Debian(_) | Component::Local(_),
            project,
        }) = owner(self.path)
        else {
            return self.undrawn.push(Undrawn::Unowned {
                path: self.path.to_owned(),
            });
        };
        self.notes(&project, &notes);
    }

    /// The loads of a library, by its `soname` or its path below
    /// `libraries`, the libraries' directory, that no metadata declares.
    fn undeclared(&mut self, soname: Option<&str>, libraries: &str) {
        let below = self
            .path
            .strip_prefix(libraries)
            .and_then(|rest| rest.strip_prefix('/'));
        let drawn = atomos_composition::undeclared::draw(
            &self.file,
            soname,
            below,
            libraries,
            self.builder,
        );
        if let Err(unspelled) = drawn {
            self.undrawn.push(Undrawn::Unspelled {
                path: self.path.to_owned(),
                named: unspelled.text,
            });
        }
    }

    /// The edges of a file's dlopen notes, its features owned by `owner`,
    /// the file's project.
    fn notes(&mut self, owner: &str, notes: &[Dlopen]) {
        let mut by_feature: BTreeMap<Option<&str>, Vec<&Dlopen>> = BTreeMap::new();
        for note in notes {
            by_feature
                .entry(note.feature.as_deref())
                .or_default()
                .push(note);
        }
        let derivation = |note: &Dlopen| Derivation::Note(note.priority);
        let strength = |note: &Dlopen| match note.priority {
            Priority::Required => Strength::Hard,
            Priority::Recommended | Priority::Suggested => Strength::Soft,
        };
        let sentence = |note: &Dlopen| note.description.clone().unwrap_or_default();
        for (feature, notes) in by_feature {
            let Some(name) = feature else {
                // Notes that name no feature: each its own need, of its one
                // library.
                for note in notes {
                    match note.sonames.as_slice() {
                        [soname] => self.edge(
                            strength(note),
                            Interface::Soname(soname.clone()),
                            derivation(note),
                            sentence(note),
                        ),
                        sonames => self.undrawn.push(Undrawn::Ungrouped {
                            path: self.path.to_owned(),
                            sonames: sonames.to_vec(),
                        }),
                    }
                }
                continue;
            };
            let first = notes[0];
            if notes.iter().any(|note| note.priority != first.priority) {
                self.undrawn.push(Undrawn::Priorities {
                    path: self.path.to_owned(),
                    feature: name.to_owned(),
                });
                continue;
            }
            // A feature of one note is met by one of its libraries; one of
            // several requires each note's one library (decision 0264 as
            // amended 2026-12-24).
            let relation = if let [_] = notes.as_slice() {
                Relation::HasMember
            } else if notes.iter().all(|note| note.sonames.len() == 1) {
                Relation::Requires(Strength::Hard)
            } else {
                self.undrawn.push(Undrawn::Alternatives {
                    path: self.path.to_owned(),
                    feature: name.to_owned(),
                });
                continue;
            };
            let interface = Interface::Feature(Feature {
                owner: owner.to_owned(),
                name: name.to_owned(),
            });
            let mut sentences: Vec<String> = notes.iter().map(|note| sentence(note)).collect();
            sentences.dedup();
            self.edge(
                strength(first),
                interface.clone(),
                derivation(first),
                sentences.join("; "),
            );
            let group = Node::Interface(interface);
            for note in &notes {
                for soname in &note.sonames {
                    let member = Node::Interface(Interface::Soname(soname.clone()));
                    let evidence = if relation == Relation::HasMember {
                        String::new()
                    } else {
                        sentence(note)
                    };
                    self.builder.node(member.clone()).edge(
                        group.clone(),
                        relation,
                        member,
                        Reason {
                            derivation: derivation(note),
                            evidence,
                        },
                    );
                }
            }
        }
    }

    /// A script's edges: its interpreter, and what `env` runs for it.
    fn script(&mut self, rootfs: &Rootfs, shebang: &Shebang) {
        let line = shebang.line();
        self.edge_to_path(&shebang.interpreter, Derivation::Shebang, line.clone());
        if let Some(program) = shebang.through_env() {
            match searched(rootfs, program, SEARCHED) {
                Some(found) => self.edge_to_path(&found, Derivation::Shebang, line),
                None => self.undrawn.push(Undrawn::Unfound {
                    path: self.path.to_owned(),
                    program: program.to_owned(),
                }),
            }
        }
    }

    /// A unit's edges: every program its `Exec*` lines start.
    fn unit(&mut self, rootfs: &Rootfs, text: &str) {
        let (started, undecided, refused) =
            started(rootfs, self.path.trim_start_matches('/'), text);
        if let Some(why) = refused {
            self.undrawn.push(Undrawn::Refused {
                path: self.path.to_owned(),
                why,
            });
        }
        for line in undecided {
            self.undrawn.push(Undrawn::Undecided {
                path: self.path.to_owned(),
                line,
            });
        }
        for Started {
            line,
            program,
            found,
        } in started
        {
            match found {
                Some(found) => self.edge_to_path(&found, Derivation::Exec, line),
                // By its path, the path is the need, there or not.
                None if program.starts_with('/') => {
                    self.edge_to_path(&program, Derivation::Exec, line);
                }
                None => self.undrawn.push(Undrawn::Unfound {
                    path: self.path.to_owned(),
                    program,
                }),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_composition::{Builder, Composition, File, Tree};
    use atomos_modulekit::rootfs::Rootfs;
    use atomos_objects::TreePath;
    use atomos_testkit::elf::Builder as Object;

    use super::{Drawing, Owner, Shebang, Undrawn, draw, started};

    /// Verifies: REQ-IMAGE-335. Technique: fault-injection. Oracle: specification.
    /// A load no metadata declares whose file the libraries' directory makes
    /// no path of is said with the library, never drawn.
    #[test]
    fn an_undeclared_load_of_no_path_is_said() {
        let mut builder = Builder::new();
        let mut undrawn = Vec::new();
        let path = "/lib/libpipewire-0.3.so.0";
        let mut drawing = Drawing {
            builder: &mut builder,
            file: File {
                tree: Tree::System,
                path: TreePath::read(path).expect("a path"),
            },
            path,
            undrawn: &mut undrawn,
        };
        drawing.undeclared(Some("libpipewire-0.3.so.0"), "lib");
        assert_eq!(
            undrawn,
            [Undrawn::Unspelled {
                path: path.to_owned(),
                named: "lib/spa-0.2/support/libspa-support.so".to_owned(),
            }]
        );
    }

    /// The line `text` read as the kernel reads it, as its interpreter and
    /// argument.
    fn read(text: &[u8]) -> Option<(String, Option<String>)> {
        Shebang::of(text).map(|shebang| (shebang.interpreter, shebang.argument))
    }

    fn said(interpreter: &str, argument: Option<&str>) -> (String, Option<String>) {
        (interpreter.to_owned(), argument.map(str::to_owned))
    }

    /// Verifies: REQ-IMAGE-6. Technique: partition. Oracle: specification.
    /// A script's interpreter is read as the kernel reads it (0064 point 7):
    /// the interpreter up to a blank, the rest of the line one argument, blanks
    /// at its ends taken off; no interpreter where the line names none. Held
    /// to: Linux's `fs/binfmt_script.c`.
    #[test]
    fn a_script_s_interpreter_and_its_one_argument_are_read_as_the_kernel_reads_them() {
        assert_eq!(read(b"#!/bin/sh\necho"), Some(said("/bin/sh", None)));
        assert_eq!(
            read(b"#! \t/usr/bin/perl -w -T \t\nprint"),
            Some(said("/usr/bin/perl", Some("-w -T")))
        );
        assert_eq!(
            read(b"#!/usr/bin/env python3"),
            Some(said("/usr/bin/env", Some("python3")))
        );
        // A NUL ends the interpreter's name and leaves no argument.
        assert_eq!(read(b"#!/bin/sh\0 -e\n"), Some(said("/bin/sh", None)));
        // And an argument at its NUL.
        assert_eq!(
            read(b"#!/bin/sh -e\0x\n"),
            Some(said("/bin/sh", Some("-e")))
        );
        for none in [&b"#!\n"[..], b"#!  \t\n", b"#", b"echo", b""] {
            assert_eq!(read(none), None, "{none:?}");
        }
    }

    /// Verifies: REQ-IMAGE-6. Technique: boundary. Oracle: specification.
    /// The kernel reads 256 bytes of the line: an argument is cut there, and an
    /// interpreter's name that does not end within them is refused rather than
    /// cut. Held to: Linux's `BINPRM_BUF_SIZE` and `binfmt_script.c`.
    #[test]
    fn a_line_longer_than_the_kernel_reads_cuts_its_argument_and_refuses_a_cut_name() {
        let long = |name: usize, argument: usize| {
            let mut line = b"#!/".to_vec();
            line.extend(std::iter::repeat_n(b'i', name));
            line.push(b' ');
            line.extend(std::iter::repeat_n(b'a', argument));
            line.push(b'\n');
            line
        };
        // The argument cut at the 255th byte.
        let cut = Shebang::of(&long(10, 400)).expect("read");
        assert_eq!(cut.argument.map(|argument| argument.len()), Some(255 - 14));
        // A name that ends before the 256th byte, and one that does not end.
        assert!(Shebang::of(&long(250, 0)).is_some());
        assert_eq!(Shebang::of(&long(260, 0)), None);
        // A name the 256th byte ends, a blank, is read whole and without an
        // argument; one that byte continues is refused.
        let last = Shebang::of(&long(252, 400)).expect("read");
        assert_eq!((last.interpreter.len(), last.argument), (253, None));
        assert_eq!(Shebang::of(&long(253, 400)), None);
        // Blanks alone past the marker, without a newline.
        let mut blanks = b"#!".to_vec();
        blanks.extend(std::iter::repeat_n(b' ', 300));
        assert_eq!(Shebang::of(&blanks), None);
    }

    /// Verifies: REQ-IMAGE-6. Technique: partition. Oracle: specification.
    /// `env` runs the first word of its argument that is no option, no option's
    /// value and no variable it sets, the argument split only behind `-S` (0064
    /// point 7: what `env` finds is the interpreter). Held to: GNU env(1) and
    /// its getopt.
    #[test]
    fn env_runs_the_first_word_that_is_no_option_of_its_own() {
        let env = |text: &[u8]| {
            Shebang::of(text).and_then(|shebang| shebang.through_env().map(str::to_owned))
        };
        let runs = |line: &[u8], program: &str| {
            assert_eq!(env(line).as_deref(), Some(program), "{line:?}");
        };
        runs(b"#!/usr/bin/env perl", "perl");
        runs(b"#!/usr/bin/env -S perl -w", "perl");
        runs(b"#!/usr/bin/env -iS LC_ALL=C python3 -u", "python3");
        runs(
            b"#!/usr/bin/env --split-string=-u HOME -C /srv -- ruby",
            "ruby",
        );
        runs(
            b"#!/usr/bin/env -S -uHOME -Cdir -v --unset X --chdir=/ tclsh",
            "tclsh",
        );
        runs(b"#!/usr/bin/env -S -a name wish", "wish");
        // Without `-S` the argument is one word, a program of that name.
        runs(b"#!/usr/bin/env perl -w", "perl -w");
        // A string `-S` hands again goes in front of the rest.
        runs(b"#!/usr/bin/env -S -S perl", "perl");
        runs(b"#!/usr/bin/env -S -Sperl tclsh", "perl");
        runs(b"#!/usr/bin/env -S --split-string perl tclsh", "perl");
        // A long option by a prefix only it starts, its value as it takes one.
        runs(
            b"#!/usr/bin/env -S --chd / --ignore-sig=INT --deb perl",
            "perl",
        );
        // Options end at the first other word; `-` then stands for `-i`.
        runs(b"#!/usr/bin/env -S -- - A=1 perl", "perl");
        runs(b"#!/usr/bin/env -S A=1 -i perl", "-i");
        for line in [
            &b"#!/usr/bin/env"[..],
            b"#!/usr/bin/env -i",
            b"#!/usr/bin/env -uHOME",
            b"#!/usr/bin/env A=1",
            b"#!/usr/bin/env -x perl",
            b"#!/usr/bin/env -S -x perl",
            b"#!/usr/bin/env -S A=1",
            b"#!/usr/bin/env -S --",
            b"#!/usr/bin/env -S \"$PERL\"",
            b"#!/usr/bin/env -S -0 perl",
            b"#!/usr/bin/env -S --null perl",
            b"#!/usr/bin/env -S --debug=1 perl",
            b"#!/usr/bin/env -S --d perl",
            b"#!/usr/bin/env -S --frobnicate perl",
            b"#!/usr/bin/env -S -u",
            b"#!/usr/bin/env -S --unset",
            b"#!/usr/bin/env -S",
            b"#!/bin/environment perl",
        ] {
            assert_eq!(env(line), None, "{line:?}");
        }
    }

    /// A library with dlopen notes: systemd's `tpm`, three notes of one
    /// library each; its `bpf`, one note of two alternatives; and a
    /// required note without a feature.
    fn noted() -> Vec<u8> {
        let note = |feature: Option<&str>, priority: &str, sonames: &[&str]| {
            let feature =
                feature.map_or_else(String::new, |name| format!("\"feature\":\"{name}\","));
            let sonames: Vec<String> = sonames.iter().map(|name| format!("\"{name}\"")).collect();
            format!(
                "[{{{feature}\"description\":\"Support\",\"priority\":\"{priority}\",\"soname\":[{}]}}]\0",
                sonames.join(",")
            )
        };
        let mut library = Object::new();
        library
            .named(14, "libsystemd-shared-257.so")
            .named(1, "libc.so.6");
        for (feature, priority, sonames) in [
            (Some("tpm"), "suggested", &["libtss2-esys.so.0"][..]),
            (Some("tpm"), "suggested", &["libtss2-rc.so.0"]),
            (Some("bpf"), "recommended", &["libbpf.so.1", "libbpf.so.0"]),
            (None, "required", &["libz.so.1"]),
        ] {
            library.note(
                b"FDO",
                0x407c_0c0a,
                note(feature, priority, sonames).as_bytes(),
            );
        }
        library.bytes()
    }

    /// The package of Debian's named `name`, a file's owner.
    fn package(name: &str) -> atomos_composition::Component {
        atomos_composition::Component::Debian(atomos_composition::Package {
            name: name.to_owned(),
            version: "1".to_owned(),
            architecture: "amd64".to_owned(),
        })
    }

    /// The tree every drawing test draws from: a program, its library with
    /// notes, scripts, units, and files that draw nothing.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays a tree as the package manager does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn tree() -> Rootfs {
        let mut program = Object::new();
        program
            .interpreter("/lib64/ld-linux-x86-64.so.2")
            .named(1, "libsystemd-shared-257.so")
            .named(1, "libc.so.6");
        let mut i386 = Object::new().bytes();
        i386[4] = 1;
        let mut big_endian = Object::new().bytes();
        big_endian[5] = 2;
        let mut object = Object::new();
        object.file_type(1);
        let mut core = Object::new();
        core.file_type(4);
        let mut broken = Object::new().bytes();
        broken.truncate(0x50);
        let mut badly_noted = Object::new();
        badly_noted
            .named(1, "libc.so.6")
            .note(b"FDO", 0x407c_0c0a, b"not json\0");
        let mut rootfs = Rootfs::new();
        for (path, contents, mode) in [
            ("/usr/bin/systemctl", program.bytes(), 0o755),
            ("/usr/lib/libsystemd-shared-257.so", noted(), 0o644),
            ("/usr/lib/i386/libc.so.6", i386, 0o644),
            ("/usr/lib/firmware/coprocessor.elf", big_endian, 0o644),
            ("/usr/lib/crt1.o", object.bytes(), 0o644),
            ("/usr/lib/core", core.bytes(), 0o644),
            ("/usr/lib/broken.so", broken, 0o644),
            ("/usr/lib/badnote.so", badly_noted.bytes(), 0o644),
            ("/usr/bin/python3", b"python".to_vec(), 0o755),
            ("/usr/sbin/helper", b"helper".to_vec(), 0o755),
            ("/usr/bin/tool", b"#!/usr/bin/env python3\n".to_vec(), 0o755),
            ("/usr/bin/lost", b"#!/usr/bin/env ruby\n".to_vec(), 0o755),
            ("/usr/bin/near", b"#!sh\n".to_vec(), 0o755),
            ("/usr/share/doc.sh", b"#!/bin/sh\n".to_vec(), 0o644),
            (
                "/usr/lib/systemd/system/a.service",
                b"[Service]\nExecStartPre=-helper\nExecStart=/usr/bin/systemctl \\\n  start\n\
                  ExecStop=|echo stop\nExecReload=/usr/bin/%H\nExecStopPost=absent\n\
                  ExecCondition=/usr/bin/gone\n"
                    .to_vec(),
                0o644,
            ),
            (
                "/usr/lib/systemd/system/a.service.d/b.conf",
                b"[Service]\nExecStart=\nExecStart=/usr/bin/tool %n\n".to_vec(),
                0o644,
            ),
        ] {
            rootfs
                .undergo(
                    &[],
                    vec![(
                        path.trim_start_matches('/').to_owned(),
                        atomos_modulekit::rootfs::Entry::file(contents, mode),
                    )],
                )
                .expect("laid as a package lays it");
        }
        rootfs
    }

    /// The composition of `tree()`'s edges, every file owned by one
    /// package, and what was not drawn.
    fn composed() -> (Result<Composition, atomos_composition::Error>, Vec<Undrawn>) {
        use atomos_composition::{Component, Derivation, File, Node, Package, Reason};
        let rootfs = tree();
        let mut builder = Builder::new();
        // The library's package is named for its file, its project is
        // systemd: the features are the project's.
        let owner = |path: &str| {
            path.contains("systemd").then(|| Owner {
                component: package("libsystemd-shared"),
                project: "systemd".to_owned(),
            })
        };
        let undrawn = draw(&rootfs, &Tree::System, &owner, &mut builder);
        let package = Node::Component(Component::Debian(Package {
            name: "base".to_owned(),
            version: "1".to_owned(),
            architecture: "amd64".to_owned(),
        }));
        for key in rootfs.entries().keys() {
            let file = Node::File(File {
                tree: Tree::System,
                path: atomos_objects::TreePath::read(&format!("/{key}")).expect("a path"),
            });
            builder.node(package.clone()).node(file.clone()).edge(
                package.clone(),
                atomos_graph::Relation::Contains,
                file,
                Reason {
                    derivation: Derivation::Listed,
                    evidence: String::new(),
                },
            );
        }
        (builder.build(), undrawn)
    }

    /// Verifies: REQ-IMAGE-8. Technique: partition by the file's kind.
    /// Oracle: systemd 257 as measured (2026-12-28): a drop-in keeps its
    /// lines before a header systemd refuses, a unit's own file loads
    /// nothing; each such file is said, never passed over.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays a tree as the package manager does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn a_unit_file_systemd_refuses_a_line_of_is_said_and_a_drop_in_s_lines_before_it_drawn() {
        let mut rootfs = Rootfs::new();
        let broken =
            b"[Service]\nExecStartPre=/usr/sbin/prep\n[Broken\nExecStart=/usr/sbin/after\n";
        for (path, contents, mode) in [
            ("/usr/sbin/prep", &b"prep"[..], 0o755),
            (
                "/usr/lib/systemd/system/foo.service.d/10.conf",
                broken,
                0o644,
            ),
            ("/usr/lib/systemd/system/bar.service", broken, 0o644),
        ] {
            rootfs
                .undergo(
                    &[],
                    vec![(
                        path.trim_start_matches('/').to_owned(),
                        atomos_modulekit::rootfs::Entry::file(contents, mode),
                    )],
                )
                .expect("laid as a package lays it");
        }
        let mut builder = Builder::new();
        let undrawn = draw(&rootfs, &Tree::System, &|_: &str| None, &mut builder);
        let said: Vec<String> = undrawn
            .iter()
            .map(|undrawn| atomos_error::said(undrawn))
            .collect();
        let refusal = "3:1: the section header \"[Broken\" does not end in `]`";
        assert_eq!(
            said,
            [
                format!(
                    "/usr/lib/systemd/system/bar.service holds a line systemd refuses, past which \
                     it starts nothing: {refusal}"
                ),
                format!(
                    "/usr/lib/systemd/system/foo.service.d/10.conf holds a line systemd refuses, \
                     past which it starts nothing: {refusal}"
                ),
            ]
        );
        let (started, _, _) = started(
            &rootfs,
            "usr/lib/systemd/system/foo.service.d/10.conf",
            std::str::from_utf8(broken).expect("text"),
        );
        assert_eq!(
            started
                .iter()
                .map(|started| started.program.as_str())
                .collect::<Vec<_>>(),
            ["/usr/sbin/prep"]
        );
    }

    /// Verifies: REQ-IMAGE-8, REQ-IMAGE-7. Technique: scenario, partition. Oracle: specification.
    /// Every edge a file draws is one the composition's grammar admits, with
    /// its evidence (decision 0264's table of edges): an ELF file's libraries
    /// and interpreter, its notes at their priorities -- a feature that is one
    /// note through the feature, one that is several by each library --, a
    /// script's interpreter and what `env` finds, and a unit's programs by
    /// their paths or systemd's search. Held to: decision 0264's table, and the
    /// composition's grammar, which refuses any other.
    #[test]
    fn every_file_draws_the_edges_the_grammar_admits_with_their_evidence() {
        let (composition, _) = composed();
        let composition = composition.expect("the grammar admits every edge");
        let graph = composition.graph();
        let canonical = graph
            .nodes()
            .flat_map(|at| {
                graph
                    .dependencies(at)
                    .map(|step| {
                        format!(
                            "{} {} {} {}",
                            step.from, step.relation, step.to, step.reason
                        )
                    })
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>()
            .join("\n");
        let systemctl = "file:system:/usr/bin/systemctl";
        let shared = "file:system:/usr/lib/libsystemd-shared-257.so";
        for edge in [
            format!("{systemctl} requires interface:soname:libsystemd-shared-257.so needed"),
            format!("{systemctl} requires interface:soname:libc.so.6 needed"),
            format!("{systemctl} requires interface:path:/usr/lib64/ld-linux-x86-64.so.2 interpreter"),
            // A feature of several notes requires each note's library
            // (decision 0264 as amended 2026-12-24).
            format!("{shared} wants interface:feature:systemd:tpm note-suggested: Support"),
            "interface:feature:systemd:tpm requires interface:soname:libtss2-esys.so.0 \
             note-suggested: Support"
                .to_owned(),
            "interface:feature:systemd:tpm requires interface:soname:libtss2-rc.so.0 \
             note-suggested: Support"
                .to_owned(),
            format!("{shared} wants interface:feature:systemd:bpf note-recommended: Support"),
            "interface:feature:systemd:bpf has the member interface:soname:libbpf.so.1 \
             note-recommended"
                .to_owned(),
            "interface:feature:systemd:bpf has the member interface:soname:libbpf.so.0 \
             note-recommended"
                .to_owned(),
            format!("{shared} requires interface:soname:libz.so.1 note-required: Support"),
            // What the loader reads of a file whose notes are unreadable.
            "file:system:/usr/lib/badnote.so requires interface:soname:libc.so.6 needed"
                .to_owned(),
            "file:system:/usr/bin/tool requires interface:path:/usr/bin/env shebang: \
             #!/usr/bin/env python3"
                .to_owned(),
            "file:system:/usr/bin/tool requires interface:path:/usr/bin/python3 shebang: \
             #!/usr/bin/env python3"
                .to_owned(),
            "file:system:/usr/lib/systemd/system/a.service requires interface:path:/usr/sbin/helper \
             exec: ExecStartPre=-helper"
                .to_owned(),
            // systemd joins a continued line as written: its backslash
            // becomes a blank, the next line's leading blanks stay.
            "file:system:/usr/lib/systemd/system/a.service requires \
             interface:path:/usr/bin/systemctl exec: ExecStart=/usr/bin/systemctl    start"
                .to_owned(),
            "file:system:/usr/lib/systemd/system/a.service requires interface:path:/usr/bin/gone \
             exec: ExecCondition=/usr/bin/gone"
                .to_owned(),
            "file:system:/usr/lib/systemd/system/a.service.d/b.conf requires \
             interface:path:/usr/bin/tool exec: ExecStart=/usr/bin/tool %n"
                .to_owned(),
        ] {
            assert!(canonical.lines().any(|line| line == edge), "{edge}\nin\n{canonical}");
        }
        // A file another machine runs, an object file, a core, a script no
        // one may run, data: none of their edges.
        for quiet in [
            "file:system:/usr/lib/i386/libc.so.6 ",
            "file:system:/usr/lib/firmware/coprocessor.elf ",
            "file:system:/usr/lib/crt1.o ",
            "file:system:/usr/lib/core ",
            "file:system:/usr/share/doc.sh ",
            "file:system:/usr/bin/python3 ",
        ] {
            assert!(
                !canonical
                    .lines()
                    .any(|line| line.starts_with(quiet) && line.contains(" requires ")),
                "{quiet}"
            );
        }
    }

    /// Verifies: REQ-IMAGE-8. Technique: partition. Oracle: specification.
    /// What a file does not say is never drawn as a guess but said, with its
    /// file (the owner's 2026-12-23: detect, never repair). Held to: the kinds
    /// of [`Undrawn`].
    #[test]
    fn what_a_file_does_not_say_is_said_never_drawn() {
        let (_, undrawn) = composed();
        let said: Vec<String> = undrawn
            .iter()
            .map(|undrawn| atomos_error::said(undrawn))
            .collect();
        assert_eq!(
            said,
            [
                "/usr/bin/lost starts ruby, which no directory searched for it holds",
                "/usr/bin/near names sh, which is no absolute path in its one spelling",
                "/usr/lib/badnote.so is no program or library the loader reads: its dlopen \
                 note is no list of libraries: it is not JSON",
                "/usr/lib/broken.so is no program or library the loader reads: its program \
                 headers are outside the file",
                "/usr/lib/systemd/system/a.service starts what only the machine decides: \
                 ExecReload=/usr/bin/%H",
                "/usr/lib/systemd/system/a.service starts absent, which no directory searched \
                 for it holds",
            ]
        );
        // A library with notes that belongs to nothing; a feature of
        // several notes, one with alternatives; a feature of notes of two
        // priorities; and alternatives no feature groups.
        let mut rootfs = Rootfs::new();
        rootfs
            .write("/usr/lib/libnoted.so", &noted(), 0o644)
            .expect("written");
        let mut alternatives = Object::new();
        for (keys, sonames) in [
            ("\"feature\":\"x\",", "[\"a.so.1\"]"),
            ("\"feature\":\"x\",", "[\"b.so.1\",\"b.so.0\"]"),
            (
                "\"feature\":\"y\",\"priority\":\"suggested\",",
                "[\"d.so.1\"]",
            ),
            (
                "\"feature\":\"y\",\"priority\":\"required\",",
                "[\"e.so.1\"]",
            ),
            ("", "[\"c.so.1\",\"c.so.0\"]"),
        ] {
            alternatives.note(
                b"FDO",
                0x407c_0c0a,
                format!("[{{{keys}\"soname\":{sonames}}}]\0").as_bytes(),
            );
        }
        rootfs
            .write("/usr/lib/libx.so", &alternatives.bytes(), 0o644)
            .expect("written");
        // And a file whose path the composition cannot spell.
        rootfs
            .write("/usr/share/a\u{7}b", b"", 0o644)
            .expect("written");
        let undrawn = draw(
            &rootfs,
            &Tree::System,
            &|path: &str| {
                path.ends_with("libx.so").then(|| Owner {
                    component: package("x"),
                    project: "x".to_owned(),
                })
            },
            &mut Builder::new(),
        );
        assert_eq!(
            undrawn,
            [
                Undrawn::Unowned {
                    path: "/usr/lib/libnoted.so".to_owned()
                },
                Undrawn::Ungrouped {
                    path: "/usr/lib/libx.so".to_owned(),
                    sonames: vec!["c.so.1".to_owned(), "c.so.0".to_owned()],
                },
                Undrawn::Alternatives {
                    path: "/usr/lib/libx.so".to_owned(),
                    feature: "x".to_owned(),
                },
                Undrawn::Priorities {
                    path: "/usr/lib/libx.so".to_owned(),
                    feature: "y".to_owned(),
                },
                Undrawn::Unspelled {
                    path: "/usr/share/a\u{7}b".to_owned(),
                    named: "/usr/share/a\u{7}b".to_owned(),
                },
            ]
        );
        let said: Vec<String> = undrawn[1..4]
            .iter()
            .map(|undrawn| atomos_error::said(undrawn))
            .collect();
        assert_eq!(
            said,
            [
                "/usr/lib/libx.so has a dlopen note of the alternatives c.so.1, c.so.0 that \
                 names no feature, which no interface groups",
                "/usr/lib/libx.so's feature x is several dlopen notes, one with several \
                 alternatives, which the composition's grammar cannot say",
                "/usr/lib/libx.so's feature y is dlopen notes of different priorities, which \
                 one edge to the feature cannot say",
            ]
        );
    }
}
