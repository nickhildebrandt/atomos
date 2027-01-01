// SPDX-License-Identifier: Apache-2.0

//! The compiler: a bus's files, read where the bus reads them, into its
//! [`Policy`] -- the one code path the image build, a module's plan and the
//! launcher run, each over its own [`Sources`]: the image's tree, a text
//! the module writes, the machine's files.
//!
//! **Which files, in which order.** As `dbus-daemon`'s own `system.conf`
//! and `session.conf` include them: every `.conf` file of
//! `/usr/share/dbus-1/<bus>.d`, then of `/etc/dbus-1/<bus>.d`, each
//! directory's in the order of their names, then `/etc/dbus-1/<bus>-local.conf`
//! where there is one -- `<bus>` being `system` or `session`. The two main
//! files themselves are `dbus-daemon`'s and are not read: what they say of
//! policy is the bus's defaults ([`Policy::of`]), and the rest is the bus's
//! own configuration, atomos's.
//!
//! **Includes, within the policy's directories.** An `<include>` or an
//! `<includedir>` names a file or a directory relative to the including
//! file's directory, or absolutely; it is read where it stands, as
//! `dbus-daemon` reads it, and only within `/usr/share/dbus-1/` and
//! `/etc/dbus-1/`: a name that leads out of them is refused, and so is a
//! file that includes itself, however far round.
//!
//! **Users and groups, by the machine's accounts.** A `<policy>`'s user or
//! group is its id, or its name looked up in the machine's `passwd(5)` and
//! `group(5)` ([`Accounts`]); a name the machine does not have is set
//! aside with its `<policy>`, as `dbus-daemon` sets it aside: it applies to
//! nobody ([`SetAside`]).

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use atomos_accounts::Database;
use atomos_text_location::Location;

use super::document::{self, Document, Holder as Written, Malformed, Part, Why};
use super::{Holder, Origin, Policy, Rule, Scope};

/// The directories a policy's files are read from, and included from.
pub const DIRECTORIES: [&str; 2] = ["/usr/share/dbus-1/", "/etc/dbus-1/"];

/// How deep includes may nest: deeper than any file needs, and short of
/// what a reader's stack would mind.
const DEEPEST: usize = 16;

/// Where a compiler reads files: the machine's, an image's tree, or a
/// text a test or a module holds.
pub trait Sources {
    /// The file at `path`, absolute as the machine names it; `None` where
    /// there is none.
    ///
    /// # Errors
    ///
    /// Where it is there and cannot be read.
    fn file(&self, path: &str) -> Result<Option<Vec<u8>>, io::Error>;

    /// The names of the entries of the directory at `path`, absolute, in
    /// any order; none where there is no directory.
    ///
    /// # Errors
    ///
    /// Where it is there and cannot be read.
    fn directory(&self, path: &str) -> Result<Vec<String>, io::Error>;
}

/// The files under a directory of the machine's, `/` on a machine, a test's
/// directory in a test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tree {
    /// What `/` is.
    pub root: PathBuf,
}

impl Tree {
    /// Where `path`, absolute, is under the root.
    fn place(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }
}

impl Sources for Tree {
    fn file(&self, path: &str) -> Result<Option<Vec<u8>>, io::Error> {
        match std::fs::read(self.place(path)) {
            Ok(contents) => Ok(Some(contents)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn directory(&self, path: &str) -> Result<Vec<String>, io::Error> {
        let entries = match std::fs::read_dir(self.place(path)) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error),
        };
        entries
            .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
            .collect()
    }
}

/// The machine's users and groups, by name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Accounts {
    /// Each user's id, by their name.
    pub users: BTreeMap<String, u32>,
    /// Each group's id, by its name.
    pub groups: BTreeMap<String, u32>,
}

impl Accounts {
    /// The accounts the texts of `passwd(5)` and `group(5)` hold; a line
    /// that is no entry names nobody.
    #[must_use]
    pub fn of(passwd: &str, group: &str) -> Self {
        let by_name = |database: Database, text: &str| {
            database
                .identities(text)
                .map(|identity| (identity.name.to_owned(), identity.id))
                .collect()
        };
        Self {
            users: by_name(Database::Passwd, passwd),
            groups: by_name(Database::Group, group),
        }
    }

    /// The accounts of the machine `sources` read: its `/etc/passwd` and
    /// `/etc/group`, none where it has neither.
    ///
    /// # Errors
    ///
    /// [`Error::Unreadable`] where either is there and cannot be read.
    pub fn read(sources: &dyn Sources) -> Result<Self, Error> {
        let text = |database: Database| {
            let path = database.path();
            sources
                .file(path)
                .map(|contents| {
                    contents.map_or_else(String::new, |contents| {
                        String::from_utf8_lossy(&contents).into_owned()
                    })
                })
                .map_err(|source| Error::Unreadable {
                    file: path.to_owned(),
                    source,
                })
        };
        Ok(Self::of(&text(Database::Passwd)?, &text(Database::Group)?))
    }

    /// The id `written` names in `table`: an id as decimal digits, or a
    /// name the table holds.
    fn id(written: &str, table: &BTreeMap<String, u32>) -> Option<u32> {
        if !written.is_empty() && written.bytes().all(|byte| byte.is_ascii_digit()) {
            return written.parse().ok();
        }
        table.get(written).copied()
    }
}

/// What the compiler read and set aside, where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetAside {
    /// The file.
    pub file: String,
    /// The line.
    pub line: u64,
    /// What.
    pub what: Aside,
}

/// What a compiler sets aside.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Aside {
    /// A `<limit>`, by its name.
    Limit(String),
    /// A `<policy>` of a user the machine does not have.
    User(String),
    /// A `<policy>` of a group the machine does not have.
    Group(String),
}

impl fmt::Display for SetAside {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { file, line, what } = self;
        match what {
            Aside::Limit(name) => write!(
                formatter,
                "{file}, line {line}: the limit {name} is set aside: a connection's budget is \
                 its bus's kind's (decision 0240)"
            ),
            Aside::User(name) => write!(
                formatter,
                "{file}, line {line}: the policy of the user {name} is set aside: the machine \
                 has no such user"
            ),
            Aside::Group(name) => write!(
                formatter,
                "{file}, line {line}: the policy of the group {name} is set aside: the machine \
                 has no such group"
            ),
        }
    }
}

/// A bus's policy, compiled, and what was set aside.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Compiled {
    /// The policy.
    pub policy: Policy,
    /// What was read and set aside, in order.
    pub set_aside: Vec<SetAside>,
}

atomos_error::error! {
    /// Why a bus's files do not compile.
    #[derive(Debug)]
    pub enum Error {
        /// A file is refused, at a place.
        #[error("{file}, {at}")]
        Refused {
            /// The file.
            file: String,
            /// Where in it.
            at: Location,
            /// Why, boxed: a refusal is rare, and the error small.
            #[source]
            why: Box<Why>,
        },
        /// A file or a directory is there and cannot be read.
        #[error("{file} cannot be read")]
        Unreadable {
            /// The file or the directory.
            file: String,
            /// Why.
            #[source]
            source: io::Error,
        },
        /// An `<include>` of a file that is not there, without
        /// `ignore_missing="yes"`.
        #[error("{file}, line {line}: it includes {target}, which is not there")]
        Missing {
            /// The including file.
            file: String,
            /// The include's line.
            line: u64,
            /// The file it names.
            target: String,
        },
        /// An include that leads out of the policy's directories.
        #[error(
            "{file}, line {line}: it includes {target}, which is outside /usr/share/dbus-1/ and \
             /etc/dbus-1/, where a bus's policy is read"
        )]
        Outside {
            /// The including file.
            file: String,
            /// The include's line.
            line: u64,
            /// The file or directory it names.
            target: String,
        },
        /// A file that includes itself, however far round, or includes nested
        /// deeper than 16 files.
        #[error("{file}, line {line}: it includes {target}, which is being read already, or too deep")]
        Circular {
            /// The including file.
            file: String,
            /// The include's line.
            line: u64,
            /// The file it names.
            target: String,
        },
    }
}

/// The policy of the bus `scope` names on the machine `sources` read,
/// whose accounts are `accounts`: its defaults, then its files in the
/// module's order.
///
/// # Errors
///
/// [`Error`], naming the first file that does not compile, the line and
/// why.
pub fn compile(
    scope: Scope,
    sources: &dyn Sources,
    accounts: &Accounts,
) -> Result<Compiled, Error> {
    let mut compiler = Compiler::new(Policy::of(scope), sources, accounts);
    let bus = scope.word();
    for directory in DIRECTORIES {
        compiler.directory(&format!("{directory}{bus}.d"))?;
    }
    compiler.file(&format!("/etc/dbus-1/{bus}-local.conf"), true)?;
    Ok(compiler.compiled)
}

/// A compiler under way: what it compiled so far, and the files it reads
/// now, the outermost first.
struct Compiler<'a> {
    sources: &'a dyn Sources,
    accounts: &'a Accounts,
    compiled: Compiled,
    reading: Vec<String>,
}

impl<'a> Compiler<'a> {
    /// A compiler that adds to `policy`.
    fn new(policy: Policy, sources: &'a dyn Sources, accounts: &'a Accounts) -> Self {
        Self {
            sources,
            accounts,
            compiled: Compiled {
                policy,
                set_aside: Vec::new(),
            },
            reading: Vec::new(),
        }
    }

    /// Every `.conf` file of the directory `path`, in the order of their
    /// names.
    fn directory(&mut self, path: &str) -> Result<(), Error> {
        for file in self.files_of(path)? {
            self.file(&file, true)?;
        }
        Ok(())
    }

    /// The path of every `.conf` file of the directory `path`, in the order
    /// of their names, as `dbus-daemon` reads a directory.
    #[expect(
        clippy::case_sensitive_file_extension_comparisons,
        reason = "dbus-daemon takes a directory's file by its name's ending, `.conf`, case and all"
    )]
    fn files_of(&self, path: &str) -> Result<Vec<String>, Error> {
        let mut names = self
            .sources
            .directory(path)
            .map_err(|source| Error::Unreadable {
                file: path.to_owned(),
                source,
            })?;
        names.retain(|name| name.ends_with(".conf"));
        names.sort_unstable();
        Ok(names
            .into_iter()
            .map(|name| format!("{}/{name}", path.trim_end_matches('/')))
            .collect())
    }

    /// The file at `path` compiled; one that is not there passed over
    /// where `missing_passed`, else refused.
    fn file(&mut self, path: &str, missing_passed: bool) -> Result<bool, Error> {
        let Some(contents) = self
            .sources
            .file(path)
            .map_err(|source| Error::Unreadable {
                file: path.to_owned(),
                source,
            })?
        else {
            return Ok(missing_passed);
        };
        let document = document::read(&contents).map_err(|malformed| refused(path, malformed))?;
        self.reading.push(path.to_owned());
        let compiled = self.document(path, document);
        self.reading.pop();
        compiled.map(|()| true)
    }

    /// What `document`, the file at `path`, says, compiled.
    fn document(&mut self, path: &str, document: Document) -> Result<(), Error> {
        let here = Path::new(path).parent().unwrap_or_else(|| Path::new("/"));
        for part in document.parts {
            match part {
                Part::Policy { holder, rules, at } => {
                    let Some(holder) = self.holder(path, at.line(), holder) else {
                        continue;
                    };
                    if rules.is_empty() {
                        // An empty context decides nothing, and a policy
                        // holds none (its wire form has no place for one).
                        continue;
                    }
                    let context = self.compiled.policy.context(holder);
                    context.extend(rules.into_iter().map(|stated| Rule {
                        verdict: stated.verdict,
                        permission: stated.permission,
                        origin: Origin::Written {
                            file: path.to_owned(),
                            line: stated.at.line(),
                        },
                    }));
                }
                Part::Include {
                    path: target,
                    missing_passed,
                    at,
                } => {
                    let target = Self::inside(path, at.line(), here, &target)?;
                    if self.reading.contains(&target) || self.reading.len() >= DEEPEST {
                        return Err(Error::Circular {
                            file: path.to_owned(),
                            line: at.line(),
                            target,
                        });
                    }
                    if !self.file(&target, missing_passed)? {
                        return Err(Error::Missing {
                            file: path.to_owned(),
                            line: at.line(),
                            target,
                        });
                    }
                }
                Part::Directory { path: target, at } => {
                    let target = Self::inside(path, at.line(), here, &target)?;
                    if self.reading.len() >= DEEPEST {
                        return Err(Error::Circular {
                            file: path.to_owned(),
                            line: at.line(),
                            target,
                        });
                    }
                    self.directory_within(path, at.line(), &target)?;
                }
                Part::Limit { name, at } => self.compiled.set_aside.push(SetAside {
                    file: path.to_owned(),
                    line: at.line(),
                    what: Aside::Limit(name),
                }),
            }
        }
        Ok(())
    }

    /// An `<includedir>`'s directory `target`, from the file `path` at
    /// `line`: each file of it refused where it is being read already.
    fn directory_within(&mut self, path: &str, line: u64, target: &str) -> Result<(), Error> {
        for file in self.files_of(target)? {
            if self.reading.contains(&file) {
                return Err(Error::Circular {
                    file: path.to_owned(),
                    line,
                    target: file,
                });
            }
            self.file(&file, true)?;
        }
        Ok(())
    }

    /// The absolute path `written` names from the directory `here`, within
    /// the policy's directories.
    fn inside(path: &str, line: u64, here: &Path, written: &str) -> Result<String, Error> {
        let mut resolved = PathBuf::from("/");
        for component in here.join(written).components() {
            match component {
                std::path::Component::ParentDir => {
                    resolved.pop();
                }
                std::path::Component::Normal(part) => resolved.push(part),
                std::path::Component::RootDir
                | std::path::Component::CurDir
                | std::path::Component::Prefix(_) => {}
            }
        }
        let resolved = resolved.to_string_lossy().into_owned();
        let within = DIRECTORIES.iter().any(|directory| {
            resolved
                .strip_prefix(directory)
                .is_some_and(|rest| !rest.is_empty())
        });
        if within {
            Ok(resolved)
        } else {
            Err(Error::Outside {
                file: path.to_owned(),
                line,
                target: written.to_owned(),
            })
        }
    }

    /// The context `written` names, resolved; `None` where the machine has
    /// no such user or group, set aside.
    fn holder(&mut self, path: &str, line: u64, written: Written) -> Option<Holder> {
        let (resolved, aside) = match written {
            Written::Default => return Some(Holder::Default),
            Written::User(name) => (
                Accounts::id(&name, &self.accounts.users).map(Holder::User),
                Aside::User(name),
            ),
            Written::Group(name) => (
                Accounts::id(&name, &self.accounts.groups).map(Holder::Group),
                Aside::Group(name),
            ),
        };
        if resolved.is_none() {
            self.compiled.set_aside.push(SetAside {
                file: path.to_owned(),
                line,
                what: aside,
            });
        }
        resolved
    }
}

/// No file at all: where a text is compiled alone, an include in it names
/// nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Nothing;

impl Sources for Nothing {
    fn file(&self, _: &str) -> Result<Option<Vec<u8>>, io::Error> {
        Ok(None)
    }

    fn directory(&self, _: &str) -> Result<Vec<String>, io::Error> {
        Ok(Vec::new())
    }
}

/// `policy` with `text` compiled after it, as the file `file` -- whose
/// includes name nothing -- on a machine whose accounts are `accounts`:
/// what a test's bus is compiled with, and a module the one file it writes.
///
/// # Errors
///
/// [`Error`], as [`compile`] says it.
pub fn compile_text(
    policy: Policy,
    file: &str,
    text: &str,
    accounts: &Accounts,
) -> Result<Compiled, Error> {
    let mut compiler = Compiler::new(policy, &Nothing, accounts);
    let document = document::read(text.as_bytes()).map_err(|malformed| refused(file, malformed))?;
    compiler.reading.push(file.to_owned());
    compiler.document(file, document)?;
    Ok(compiler.compiled)
}

/// The file `file` refused as `malformed` says.
fn refused(file: &str, malformed: Malformed) -> Error {
    Error::Refused {
        file: file.to_owned(),
        at: malformed.at,
        why: Box::new(malformed.why),
    }
}
